<?php
/**
 * Orchestrates a malware scan: verify file integrity against wordpress.org
 * (Layer A), then walk the site looking for malware signatures (Layer B), and
 * report the result to the hub.
 *
 * **Why this runs in batches.** A full-site signature scan reads every PHP file
 * on disk, which on a real site is tens of thousands of files. That comfortably
 * outlives any PHP max_execution_time on shared hosting, so the run is spread
 * over successive wp-cron ticks: each tick works until its time budget is spent,
 * saves a resumable cursor, and schedules the next one. Only when the walk
 * completes is a result compiled and reported — a partial scan is never
 * presented as a clean one.
 *
 * The cursor is a **stack of pending directories**, not a file offset: the stack
 * stays proportional to the directory count (small) rather than the file count,
 * so it fits comfortably in an option and resuming costs nothing.
 *
 * @package JGMaintenance
 */

namespace JGMaintenance\Scan;

use JGMaintenance\Support\Audit_Log;
use JGMaintenance\Support\Settings_Store;

defined( 'ABSPATH' ) || exit;

/**
 * Runs the malware scan across wp-cron ticks and reports the outcome.
 */
class Scan_Manager {

	/** WP-cron hook that advances a scan. */
	const CRON_HOOK = 'bulw_run_scan';

	/** Transient prefix marking a scan id that was cancelled. */
	const CANCELLED_PREFIX = 'bulw_scan_cancelled_';

	/**
	 * How long that marker lives.
	 *
	 * Only has to outlive the cron ticks already queued when a cancel landed —
	 * they reschedule five seconds apart — so an hour is generous. A permanent
	 * record of "this scan was cancelled" belongs on the hub, which is the side
	 * that has a row for it.
	 */
	const CANCELLED_TTL = 3600;

	/**
	 * Wall-clock seconds one tick may spend before saving state and rescheduling.
	 * Kept well under a typical 60s max_execution_time / 30s FastCGI timeout.
	 */
	const TIME_BUDGET = 20;

	/** Abandon a run whose state is older than this (seconds) — a stuck scan must not block future ones. */
	const STATE_TTL = 3600;

	/**
	 * Schedule a scan. Called from the REST trigger so the request returns at once.
	 *
	 * @param string $result_url Absolute hub result URL.
	 * @param string $token      Single-use scan token.
	 * @param int    $scan_id    Hub-side scan id (for reporting).
	 * @param string $rules_version Signature-table version the hub publishes, or ''.
	 */
	public static function schedule( $result_url, $token, $scan_id = 0, $rules_version = '' ) {
		// Refresh the signature table *here*, once, rather than inside `run()`:
		// a scan spans several cron ticks, and a table that changed between two
		// of them would produce one scan's findings from two different
		// signature sets. A failed fetch is a no-op — the stored table keeps
		// scanning, which is what makes a hub outage cost a scan nothing.
		Rule_Sync::before_scan( $rules_version );

		// A fresh trigger supersedes any half-finished run.
		Scan_Store::clear_state();
		Scan_Store::clear_verified_paths();
		wp_schedule_single_event( time(), self::CRON_HOOK, array( $result_url, $token, (int) $scan_id ) );
		spawn_cron();
	}

	/**
	 * Stop a scan that is part-way through, and forget where it had got to.
	 *
	 * A full-site scan spans many cron ticks, and on a large or slow site one
	 * can sit half-finished long enough that an agency wants it gone — a
	 * migration started underneath it, a host throttling the walk, a run that
	 * simply will not finish. Until now there was nothing to press: the hub
	 * could mark its own row failed, but the *site* went on walking, and the
	 * next trigger would find a live run and be refused.
	 *
	 * Three things, in this order and for this reason:
	 *
	 * 1. **The state goes first.** `run()` reads it at the top of every tick;
	 *    with it gone, a tick already in flight starts a fresh run rather than
	 *    resuming, and the unscheduled hook below means there is no next tick to
	 *    do that. Unscheduling first would leave the state behind for the *next*
	 *    scan to resume into, which is the one outcome worse than not cancelling.
	 * 2. **Every queued tick is unscheduled**, whatever arguments it carries:
	 *    `wp_clear_scheduled_hook` without them clears the lot, and a scan
	 *    reschedules itself with the same three arguments each time, so there is
	 *    never a tick worth keeping.
	 * 3. **The last stored result is left alone.** Cancelling a scan is not
	 *    discarding what the last completed one found, and `GET /jgm/v1/scan` is
	 *    how a lost callback is reconciled — clearing it would turn a cancel into
	 *    a quiet loss of the site's only stored security answer.
	 *
	 * Idempotent, and honest about it: cancelling a scan that is not running is
	 * reported as `was_running => false` rather than as an error, because two
	 * hub workers racing on one button, or a scan that finished in the second
	 * between the click and the request, are both ordinary.
	 *
	 * @return array{cancelled:bool,was_running:bool}
	 */
	public static function cancel() {
		$state       = Scan_Store::get_state();
		$was_running = is_array( $state );

		Scan_Store::clear_state();
		Scan_Store::clear_verified_paths();
		wp_clear_scheduled_hook( self::CRON_HOOK );

		if ( $was_running && ! empty( $state['scan_id'] ) ) {
			set_transient( self::CANCELLED_PREFIX . (int) $state['scan_id'], 1, self::CANCELLED_TTL );
		}

		if ( $was_running ) {
			Audit_Log::record(
				Audit_Log::SCAN_CANCELLED,
				array(
					'scan_id' => isset( $state['scan_id'] ) ? (int) $state['scan_id'] : 0,
					'files'   => isset( $state['files_scanned'] ) ? (int) $state['files_scanned'] : 0,
				)
			);
		}

		return array(
			'cancelled'   => true,
			'was_running' => $was_running,
		);
	}

	/**
	 * Advance the scan by one tick. Reschedules itself until the walk completes.
	 *
	 * Never throws: any failure is reported to the hub so a scan row can't hang
	 * in "running" forever.
	 *
	 * @param string $result_url Absolute hub result URL.
	 * @param string $token      Single-use scan token.
	 * @param int    $scan_id    Hub-side scan id.
	 */
	public static function run( $result_url, $token, $scan_id = 0 ) {
		@set_time_limit( 0 ); // phpcs:ignore WordPress.PHP.NoSilencedErrors.Discouraged, WordPress.PHP.DiscouragedPHPFunctions.runtime_configuration_set_time_limit, Squiz.PHP.DiscouragedFunctions.Discouraged -- each tick works to its own TIME_BUDGET and reschedules itself; this only guards against a host default well under that budget. Runs in background wp-cron, not a user-facing request.
		ignore_user_abort( true );

		try {
			$state = Scan_Store::get_state();
			if ( ! is_array( $state ) || empty( $state['started_at'] )
				|| ( time() - (int) $state['started_at'] ) > self::STATE_TTL ) {
				// No state and a scan id already assigned means this run was
				// cancelled between two ticks: `cancel()` cleared the state and
				// unscheduled the queue, and a tick already in flight would
				// otherwise land here and cheerfully start the whole walk again.
				// A *fresh* trigger arrives with no state either, which is why
				// the scan id is what tells the two apart.
				if ( ! is_array( $state ) && $scan_id > 0 && self::was_cancelled( $scan_id ) ) {
					return;
				}
				$state = self::initial_state();
			}
			$state['scan_id'] = (int) $scan_id;

			$deadline = microtime( true ) + self::TIME_BUDGET;

			if ( 'checksums' === $state['phase'] ) {
				$state = self::run_checksums( $state );
				// Checksum verification is network-bound and done in one pass;
				// hand the rest of this tick to the file walk.
			}

			$state = self::walk( $state, $deadline );

			// The database is read once the walk is done, as the scan's last
			// phase and across as many ticks as it takes (`Database_Scanner`).
			if ( empty( $state['dirs'] ) ) {
				$state = self::scan_database( $state, $deadline );
			}

			if ( ! empty( $state['dirs'] ) || ( isset( $state['db'] ) && empty( $state['db']['done'] ) ) ) {
				// More to do: persist and come back on the next tick.
				Scan_Store::save_state( $state );
				wp_schedule_single_event( time() + 5, self::CRON_HOOK, array( $result_url, $token, (int) $scan_id ) );
				spawn_cron();
				return;
			}

			$result = self::compile( $state, $scan_id );
			Scan_Store::save_result( $result );
			Scan_Store::clear_state();
			Scan_Store::clear_verified_paths();

			Audit_Log::record(
				Audit_Log::SCAN_COMPLETED,
				array(
					'scan_id'  => (int) $scan_id,
					'critical' => $result['counts']['critical'],
					'warning'  => $result['counts']['warning'],
					'files'    => $result['files_scanned'],
				)
			);

			Scan_Reporter::report( $result_url, $token, array_merge( array( 'status' => 'done' ), $result ) );
		} catch ( \Throwable $e ) {
			Scan_Store::clear_state();
			Scan_Store::clear_verified_paths();
			Audit_Log::record(
				Audit_Log::SCAN_FAILED,
				array(
					'scan_id' => (int) $scan_id,
					'error'   => $e->getMessage(),
				)
			);
			Scan_Reporter::report_failure( $result_url, $token, $e->getMessage() );
		}
	}

	/**
	 * Whether this scan id was cancelled, rather than never started.
	 *
	 * A short-lived marker rather than a stored flag: it only has to outlive the
	 * cron ticks already queued when the cancel landed, and a permanent record
	 * of "scan 412 was cancelled" is the hub's to keep, not the site's.
	 *
	 * @param int $scan_id Hub-side scan id.
	 * @return bool
	 */
	private static function was_cancelled( $scan_id ) {
		return (bool) get_transient( self::CANCELLED_PREFIX . (int) $scan_id );
	}

	/**
	 * Fresh run state.
	 *
	 * @return array
	 */
	private static function initial_state() {
		return array(
			'phase'         => 'checksums',
			'started_at'    => time(),
			'dirs'          => array( wp_normalize_path( untrailingslashit( ABSPATH ) ) ),
			'findings'      => array(),
			'files_scanned' => 0,
			'verified'      => 0,
			'unverifiable'  => array(),
			'core_checked'  => false,
		);
	}

	/**
	 * Layer A: verify core, plugin, and active-theme files against published
	 * (or, for the theme, locally rebuilt — see `Checksum_Verifier::verify_theme()`)
	 * checksums.
	 *
	 * Also persists the set of paths that verified clean (`Scan_Store`'s own
	 * option, not `$state`) so Layer B can skip them — see `Checksum_Verifier`'s
	 * docblock for why a checksum match makes a signature match moot.
	 *
	 * @param array $state Run state.
	 * @return array Updated state.
	 */
	private static function run_checksums( array $state ) {
		$core                  = Checksum_Verifier::verify_core();
		$state['findings']     = array_merge( $state['findings'], $core['findings'] );
		$state['verified']    += (int) $core['verified'];
		$state['core_checked'] = (bool) $core['checked'];

		$verified_paths = array_fill_keys( $core['verified_paths'], true );

		// Count the plugins on disk before trusting the list WordPress reports.
		// A plugin that has hidden itself from `get_plugins()` would otherwise
		// not merely go unreported — it would go *unverified*, since the loop
		// below only ever hashes the plugins that list names.
		$census            = Plugin_Census::take();
		$state['findings'] = array_merge( $state['findings'], $census['findings'] );

		// The one look outside ABSPATH a scan takes: exploit chains that include
		// a local file stage their payload in the server's temp folder, which the
		// walk below never reaches. Bounded and one-shot, so it rides this phase.
		$state['findings'] = array_merge( $state['findings'], Exploit_Traces::scan_temp_dirs() );

		foreach ( self::installed_plugins( $census['plugins'] ) as $slug => $version ) {
			$result             = Checksum_Verifier::verify_plugin( $slug, $version );
			$state['findings']  = array_merge( $state['findings'], $result['findings'] );
			$state['verified'] += (int) $result['verified'];
			if ( ! $result['checked'] ) {
				// Not a finding — just an honest note about coverage.
				$state['unverifiable'][] = $slug;
			}
			foreach ( $result['verified_paths'] as $path ) {
				$verified_paths[ $path ] = true;
			}
		}

		$theme = wp_get_theme();
		if ( $theme->exists() ) {
			$result             = Checksum_Verifier::verify_theme( $theme->get_stylesheet(), (string) $theme->get( 'Version' ) );
			$state['findings']  = array_merge( $state['findings'], $result['findings'] );
			$state['verified'] += (int) $result['verified'];
			if ( ! $result['checked'] ) {
				$state['unverifiable'][] = $theme->get_stylesheet();
			}
			foreach ( $result['verified_paths'] as $path ) {
				$verified_paths[ $path ] = true;
			}
		}

		Scan_Store::save_verified_paths( $verified_paths );

		$state['phase'] = 'files';
		return $state;
	}

	/**
	 * Installed plugins as slug => version, skipping single-file plugins (which
	 * have no checksum manifest).
	 *
	 * Takes `get_plugins()` as the base and *adds* anything the disk census found
	 * that it left out — additive only, so a census that reads a header more
	 * strictly than core does can never shrink what gets verified. A plugin
	 * missing from WordPress' own list is the one most worth hashing, not least.
	 *
	 * @param array $census `Plugin_Census` result: plugin file => { name, version }.
	 * @return array
	 */
	private static function installed_plugins( array $census = array() ) {
		require_once ABSPATH . 'wp-admin/includes/plugin.php';

		$plugins = array();
		foreach ( get_plugins() as $file => $data ) {
			$parts = explode( '/', $file );
			if ( count( $parts ) < 2 ) {
				continue; // Single-file plugin: no checksum manifest exists.
			}
			$slug = $parts[0];
			if ( '' !== $slug && ! empty( $data['Version'] ) ) {
				$plugins[ $slug ] = $data['Version'];
			}
		}

		foreach ( $census as $file => $header ) {
			$parts = explode( '/', $file );
			if ( count( $parts ) < 2 ) {
				continue;
			}
			$slug = $parts[0];
			if ( '' !== $slug && ! isset( $plugins[ $slug ] ) && '' !== $header['version'] ) {
				$plugins[ $slug ] = $header['version'];
			}
		}

		return $plugins;
	}

	/**
	 * Layer B: walk pending directories until the time budget is spent.
	 *
	 * @param array $state    Run state.
	 * @param float $deadline microtime(true) at which to stop.
	 * @return array Updated state.
	 */
	private static function walk( array $state, $deadline ) {
		$root     = trailingslashit( wp_normalize_path( ABSPATH ) );
		$skip     = self::skip_dirs();
		$uploads  = self::uploads_dir();
		$verified = Scan_Store::get_verified_paths();

		while ( ! empty( $state['dirs'] ) ) {
			if ( microtime( true ) >= $deadline ) {
				return $state; // Out of time; the caller persists and reschedules.
			}

			$dir    = array_pop( $state['dirs'] );
			$handle = @opendir( $dir ); // phpcs:ignore WordPress.PHP.NoSilencedErrors.Discouraged, WordPress.WP.AlternativeFunctions.directory_opendir
			if ( ! $handle ) {
				continue;
			}

			// Assignment-in-condition is the idiomatic readdir() loop.
			while ( false !== ( $entry = readdir( $handle ) ) ) { // phpcs:ignore WordPress.CodeAnalysis.AssignmentInCondition.FoundInWhileCondition, Generic.CodeAnalysis.AssignmentInCondition.FoundInWhileCondition, WordPress.WP.AlternativeFunctions.directory_readdir
				if ( '.' === $entry || '..' === $entry ) {
					continue;
				}
				$path = $dir . '/' . $entry;

				if ( is_link( $path ) ) {
					continue; // Never follow symlinks out of the site tree.
				}

				if ( is_dir( $path ) ) {
					if ( ! self::is_skipped( $path, $skip ) ) {
						$state['dirs'][] = $path;
					}
					continue;
				}

				if ( ! is_file( $path ) ) {
					continue;
				}

				$relative = 0 === strpos( $path, $root ) ? substr( $path, strlen( $root ) ) : $path;

				if ( isset( $verified[ $relative ] ) ) {
					// Layer A already proved this file byte-identical to the
					// published release — a Layer B pattern match here can only
					// be part of that release itself, not evidence of compromise
					// on this site.
					++$state['files_scanned'];
					continue;
				}

				$in_uploads = '' !== $uploads && 0 === strpos( $path, $uploads );

				// Asked before Layer B's own gate, which skips anything over
				// 3 MB and anything outside its source-file extension list — and
				// a 60 MB installer is precisely the file this asks about. Below
				// the `verified` check on purpose: a platform binary shipped
				// inside a published plugin release is not a finding.
				$binary = Executable_Scanner::inspect( $path, $relative, $in_uploads );
				if ( ! empty( $binary ) ) {
					$state['findings'] = array_merge( $state['findings'], $binary );
				}

				// A PHP file with code in the uploads folder (1.32.0): what every
				// arbitrary-upload exploit leaves, and what the signature table
				// misses whenever the dropped code is plain. Guarded like every
				// optional collaborator here, for an interrupted file swap.
				if ( $in_uploads && class_exists( __NAMESPACE__ . '\Upload_Php' ) ) {
					$upload_php = Upload_Php::inspect( $path, $relative, $in_uploads );
					if ( ! empty( $upload_php ) ) {
						$state['findings'] = array_merge( $state['findings'], $upload_php );
					}
				}

				// A name a known exploit drops. Asked before Layer B's gate for the
				// same reason: the name is the finding whatever the file holds.
				$trace = Exploit_Traces::inspect( $path, $relative );
				if ( ! empty( $trace ) ) {
					$state['findings'] = array_merge( $state['findings'], $trace );
				}

				if ( ! Signature_Scanner::should_scan( $path, $in_uploads ) ) {
					continue;
				}

				$found = Signature_Scanner::scan_file( $path, $relative, $in_uploads );
				if ( ! empty( $found ) ) {
					$state['findings'] = array_merge( $state['findings'], $found );
				}
				++$state['files_scanned'];

				if ( microtime( true ) >= $deadline ) {
					// Stop mid-directory: push it back so the remaining entries
					// are picked up next tick. Re-reading the ones already done
					// is cheap next to losing the whole directory.
					closedir( $handle ); // phpcs:ignore WordPress.WP.AlternativeFunctions.directory_closedir
					$state['dirs'][] = $dir;
					return $state;
				}
			}
			closedir( $handle ); // phpcs:ignore WordPress.WP.AlternativeFunctions.directory_closedir
		}

		return $state;
	}

	/**
	 * The database phase: options, posts, users and cron entries.
	 *
	 * Guarded like every other optional collaborator here — an interrupted
	 * manual file swap can leave this file beside a tree without the class, and
	 * a scan that fatals is worse than one that reads no database. The cursor
	 * lives in the run state, so a tick that runs out of time resumes where it
	 * stopped rather than rereading a table.
	 *
	 * @param array $state    Run state.
	 * @param float $deadline microtime(true) at which to stop.
	 * @return array Updated state.
	 */
	private static function scan_database( array $state, $deadline ) {
		if ( ! class_exists( __NAMESPACE__ . '\Database_Scanner' ) ) {
			return $state;
		}
		if ( ! isset( $state['db'] ) || ! is_array( $state['db'] ) ) {
			$state['db'] = Database_Scanner::start();
		}
		if ( ! empty( $state['db']['done'] ) || microtime( true ) >= $deadline ) {
			return $state;
		}
		$step              = Database_Scanner::step( $state['db'], $deadline );
		$state['db']       = $step['cursor'];
		$state['findings'] = array_merge( $state['findings'], $step['findings'] );
		return $state;
	}

	/**
	 * Absolute, normalized uploads directory (or '' if unavailable).
	 *
	 * @return string
	 */
	private static function uploads_dir() {
		$uploads = wp_upload_dir();
		return empty( $uploads['basedir'] ) ? '' : wp_normalize_path( $uploads['basedir'] );
	}

	/**
	 * Directories never walked. Reuses the backup exclusions — an admin who
	 * excluded a folder from backups (a legacy backup plugin's dump directory,
	 * say) does not want it scanned either.
	 *
	 * @return array
	 */
	private static function skip_dirs() {
		$uploads = wp_upload_dir();
		$dirs    = array(
			trailingslashit( $uploads['basedir'] ) . 'bulw-backups',
			trailingslashit( WP_CONTENT_DIR ) . 'cache',
			trailingslashit( WP_CONTENT_DIR ) . 'upgrade',
			trailingslashit( ABSPATH ) . 'node_modules',
			// This plugin's own directory. It isn't on wordpress.org, so Layer A
			// can never verify it — and its own source (this file's docblocks and
			// pattern labels, which quote the very strings Layer B looks for, as
			// documentation) would otherwise flag itself every run.
			untrailingslashit( BULW_PLUGIN_DIR ),
		);

		foreach ( (array) Settings_Store::get( 'backup.exclude_paths', array() ) as $relative ) {
			$relative = ltrim( (string) $relative, '/' );
			if ( '' !== $relative ) {
				$dirs[] = trailingslashit( ABSPATH ) . $relative;
			}
		}

		return array_map( 'wp_normalize_path', array_map( 'untrailingslashit', $dirs ) );
	}

	/**
	 * Whether a directory is excluded.
	 *
	 * @param string $path Normalized absolute path.
	 * @param array  $skip Normalized skip list.
	 * @return bool
	 */
	private static function is_skipped( $path, array $skip ) {
		$path = wp_normalize_path( untrailingslashit( $path ) );
		foreach ( $skip as $dir ) {
			if ( '' !== $dir && ( $path === $dir || 0 === strpos( $path, $dir . '/' ) ) ) {
				return true;
			}
		}
		// Skip anything named like a VCS/dependency directory wherever it appears.
		$name = basename( $path );
		return in_array( $name, array( '.git', '.svn', 'node_modules', '.wp-cli' ), true );
	}

	/**
	 * Turn finished run state into the reportable result payload.
	 *
	 * @param array $state   Completed run state.
	 * @param int   $scan_id Hub-side scan id.
	 * @return array
	 */
	private static function compile( array $state, $scan_id ) {
		$counts = array(
			'critical' => 0,
			'warning'  => 0,
			'info'     => 0,
		);
		foreach ( $state['findings'] as $finding ) {
			$severity = isset( $finding['severity'] ) ? $finding['severity'] : 'info';
			if ( isset( $counts[ $severity ] ) ) {
				++$counts[ $severity ];
			}
		}

		// Worst first, so a truncated list still leads with what matters.
		$order    = array(
			'critical' => 0,
			'warning'  => 1,
			'info'     => 2,
		);
		$findings = $state['findings'];
		usort(
			$findings,
			function ( $a, $b ) use ( $order ) {
				$rank_a = isset( $order[ $a['severity'] ] ) ? $order[ $a['severity'] ] : 3;
				$rank_b = isset( $order[ $b['severity'] ] ) ? $order[ $b['severity'] ] : 3;
				if ( $rank_a === $rank_b ) {
					return strcmp( (string) $a['path'], (string) $b['path'] );
				}
				return $rank_a - $rank_b;
			}
		);

		return array(
			'scan_id'        => (int) $scan_id,
			'generated_at'   => time(),
			'plugin_version' => BULW_VERSION,
			'files_scanned'  => (int) $state['files_scanned'],
			'files_verified' => (int) $state['verified'],
			'core_checked'   => (bool) $state['core_checked'],
			// Plugins with no published checksums (premium/bespoke). Reported so
			// the hub can state honestly how much of the site was verifiable,
			// rather than implying full coverage.
			'unverifiable'   => array_values( array_unique( $state['unverifiable'] ) ),
			'counts'         => $counts,
			'total_findings' => count( $findings ),
			'findings'       => $findings,
		);
	}
}
