<?php
/**
 * Orchestrates a full-site backup: dump the database, archive every file,
 * encrypt the archive with the site's passphrase, and upload the ciphertext to
 * the hub. Runs in the background (wp-cron single event) because it can take far
 * longer than the hub's trigger request.
 *
 * The passphrase lives only in this plugin's settings — the hub never sees it,
 * so a backup can only be restored by someone who knows it (zero-knowledge).
 *
 * @package JGMaintenance
 */

namespace JGMaintenance\Backup;

use JGMaintenance\Client\Auth;
use JGMaintenance\Support\Audit_Log;
use JGMaintenance\Support\Settings_Store;
use WP_Error;

defined( 'ABSPATH' ) || exit;

/**
 * Builds, encrypts, and uploads a full-site backup on demand from the hub.
 */
class Backup_Manager {

	/** WP-cron hook that runs a backup in the background. */
	const CRON_HOOK = 'bulw_run_backup';

	/**
	 * Minimum seconds between Backup_Status progress writes. Archiving/dumping/
	 * encrypting/uploading can each tick far more often than this (per file, per
	 * table, per chunk) — writing to the options table on every one of those
	 * would be its own bottleneck on a large site.
	 */
	const PROGRESS_THROTTLE = 3;

	/**
	 * Schedule a background backup. Called from the REST trigger so the request
	 * can return immediately.
	 *
	 * @param string $upload_url Absolute hub upload URL.
	 * @param string $token      Single-use upload token.
	 * @param int    $backup_id  Hub-side backup id (for logging only).
	 * @return bool True if scheduled; false if a backup is already running.
	 */
	public static function schedule( $upload_url, $token, $backup_id ) {
		if ( Backup_Status::is_running() || \JGMaintenance\Restore\Restore_Status::is_running() ) {
			return false;
		}
		wp_schedule_single_event( time(), self::CRON_HOOK, array( $upload_url, $token, (int) $backup_id ) );
		// Nudge wp-cron so it runs promptly rather than on next visitor traffic.
		spawn_cron();
		return true;
	}

	/**
	 * Start a backup the site triggers itself (admin "Back up now"): ask the hub
	 * for an upload slot, then schedule the background run against it.
	 *
	 * Signs the request to the hub's `/api/backup/request` with this site's secret
	 * (the same reverse-HMAC scheme used for branding/whitelabel). Returns true on
	 * success, or a WP_Error describing why it couldn't start.
	 *
	 * @return true|WP_Error
	 */
	public static function start_via_hub() {
		if ( Backup_Status::is_running() || \JGMaintenance\Restore\Restore_Status::is_running() ) {
			return new WP_Error( 'bulw_backup_running', __( 'This site is already busy with a backup or restore.', 'bulwarden' ) );
		}

		$hub_url = rtrim( (string) Settings_Store::get( 'client.hub_url' ), '/' );
		$api_key = (string) Settings_Store::get( 'client.api_key' );
		$secret  = (string) Settings_Store::get( 'client.secret' );

		if ( '' === $hub_url ) {
			return new WP_Error( 'bulw_no_hub', __( 'This site is not connected to a hub yet, so it cannot start a backup. Connect it in the hub first.', 'bulwarden' ) );
		}
		if ( '' === $api_key || '' === $secret ) {
			return new WP_Error( 'bulw_not_provisioned', __( 'Client credentials are missing.', 'bulwarden' ) );
		}

		$route     = '/api/backup/request';
		$timestamp = time();
		$nonce     = Auth::new_nonce();
		$signature = Auth::sign( $secret, 'POST', $route, $timestamp, $nonce, '' );

		$response = wp_remote_post(
			$hub_url . $route,
			array(
				'timeout' => 20,
				'headers' => array(
					'X-JGM-Key'       => $api_key,
					'X-JGM-Timestamp' => (string) $timestamp,
					'X-JGM-Nonce'     => $nonce,
					'X-JGM-Signature' => $signature,
				),
			)
		);

		if ( is_wp_error( $response ) ) {
			return $response;
		}

		$code = (int) wp_remote_retrieve_response_code( $response );
		$data = json_decode( wp_remote_retrieve_body( $response ), true );

		if ( $code < 200 || $code >= 300 || ! is_array( $data ) || empty( $data['upload_url'] ) || empty( $data['upload_token'] ) ) {
			return new WP_Error( 'bulw_request_failed', __( 'The hub did not accept the backup request.', 'bulwarden' ) );
		}

		$scheduled = self::schedule(
			esc_url_raw( $data['upload_url'] ),
			sanitize_text_field( $data['upload_token'] ),
			isset( $data['backup_id'] ) ? (int) $data['backup_id'] : 0
		);
		if ( ! $scheduled ) {
			return new WP_Error( 'bulw_backup_running', __( 'A backup is already running on this site.', 'bulwarden' ) );
		}
		return true;
	}

	/**
	 * Run a backup end to end. Errors are reported to the hub, never thrown.
	 *
	 * @param string $upload_url Absolute hub upload URL.
	 * @param string $token      Single-use upload token.
	 * @param int    $backup_id  Hub-side backup id.
	 */
	public static function run( $upload_url, $token, $backup_id = 0 ) {
		@set_time_limit( 0 ); // phpcs:ignore WordPress.PHP.NoSilencedErrors.Discouraged, WordPress.PHP.DiscouragedPHPFunctions.runtime_configuration_set_time_limit, Squiz.PHP.DiscouragedFunctions.Discouraged -- a full-site backup routinely outlasts the host's default max_execution_time; this runs in a background wp-cron event, not a user-facing request.
		ignore_user_abort( true );

		// The authoritative concurrency check: schedule()/start_via_hub() also
		// check Backup_Status::is_running() early (for a fast rejection), but
		// the only moment that can't race is right here, where work actually
		// begins. Losing this attempt is reported like any other failure so its
		// hub-side row doesn't sit in "running" forever.
		if ( ! Backup_Status::try_start( $backup_id, $upload_url, $token ) ) {
			Uploader::report_failure( $upload_url, $token, 'This site is already busy with another backup or with a restore, so this backup was not started.' );
			return;
		}

		// Every run keeps its own log, snapshotted into Backup_Status at each
		// phase (visible live to the admin screen and the hub) and sent along
		// with the finished upload or the failure report — a run on a customer
		// site is diagnosable without shell access.
		Backup_Log::start();
		Backup_Log::add( sprintf( 'Triggered with hub backup id %d.', (int) $backup_id ) );

		// A previous run's work-* directory can only still exist if that run
		// died without cleaning up (host-killed process, hard crash) — we hold
		// the one-backup-at-a-time lock, so nothing live owns one. Left alone,
		// every crash would leak a plaintext copy of the site (archive + SQL
		// dump) under the web root, forever.
		self::reap_orphaned_work_dirs();

		$passphrase = (string) Settings_Store::get( 'backup.passphrase' );
		if ( '' === $passphrase ) {
			self::abort_run( $upload_url, $token, 'No backup passphrase is set on the site.' );
			return;
		}
		if ( ! Cipher::is_supported() || ! Archiver::is_supported() ) {
			self::abort_run( $upload_url, $token, 'Server is missing libsodium, or both zlib and ZipArchive.' );
			return;
		}

		$disk_error = self::insufficient_disk_space();
		if ( null !== $disk_error ) {
			self::abort_run( $upload_url, $token, $disk_error );
			return;
		}

		$work = self::work_dir();
		// Random inner filenames, defence in depth for hosts where the
		// .htaccess/web.config protections don't apply (nginx serves
		// wp-content/uploads directly): with the directory name *and* the file
		// names random, there is no fixed path component left to guess while
		// the plaintext artifacts exist.
		$run_id = wp_generate_password( 12, false, false );
		$sql    = $work . '/database-' . $run_id . '.sql';
		$zip    = $work . '/archive-' . $run_id . '.zip';
		$enc    = $work . '/backup-' . $run_id . '.enc';
		Backup_Status::update( array( 'work_dir' => $work ) );

		try {
			$manifest = self::manifest();

			self::check_cancelled();
			Backup_Log::add( 'Dumping the database.' );
			Backup_Status::update(
				array(
					'step' => Backup_Status::STEP_DUMPING_DB,
					'log'  => Backup_Log::lines(),
				)
			);
			Database_Dumper::dump( $sql, self::progress_reporter() );

			self::check_cancelled();
			Backup_Log::add( 'Archiving the site files.' );
			Backup_Status::update(
				array(
					'step'       => Backup_Status::STEP_ARCHIVING,
					'bytes_done' => 0,
					'log'        => Backup_Log::lines(),
				)
			);
			$archive_report = array_filter( Archiver::build( $zip, $sql, $manifest, ABSPATH, self::skip_dirs( $work ), self::progress_reporter() ) );
			if ( ! empty( $archive_report ) ) {
				// Full path lists go to the local audit log; the run log gets
				// counts plus a few examples so the hub-visible record still
				// says *what kind* of gap the archive has and roughly where.
				Audit_Log::record( Audit_Log::BACKUP_FILES_SKIPPED, $archive_report );
				foreach ( $archive_report as $kind => $paths ) {
					Backup_Log::add( sprintf( '%s: %d — %s%s', str_replace( '_', ' ', $kind ), count( $paths ), implode( ', ', array_slice( $paths, 0, 5 ) ), count( $paths ) > 5 ? ', …' : '' ) );
				}
			}

			self::check_cancelled();
			// Known as soon as archiving finishes — close enough to the final
			// encrypted size (chunk framing/auth-tag overhead is small and
			// predictable) to give an honest "size so far" during encryption.
			$archive_bytes = @filesize( $zip ); // phpcs:ignore WordPress.PHP.NoSilencedErrors.Discouraged
			Backup_Log::add( sprintf( 'Encrypting the archive (%s).', size_format( false !== $archive_bytes ? (int) $archive_bytes : 0 ) ) );
			Backup_Status::update(
				array(
					'step'        => Backup_Status::STEP_ENCRYPTING,
					'bytes_done'  => 0,
					'bytes_total' => false !== $archive_bytes ? (int) $archive_bytes : 0,
					'log'         => Backup_Log::lines(),
				)
			);
			Cipher::encrypt_file( $zip, $enc, $passphrase, self::progress_reporter() );

			// Free the plaintext archive + dump before the (slow) upload.
			self::cleanup( array( $sql, $zip ) );

			self::check_cancelled();
			$bytes        = @filesize( $enc ); // phpcs:ignore WordPress.PHP.NoSilencedErrors.Discouraged
			$size         = false !== $bytes ? (int) $bytes : 0;
			$upload_error = null;

			// End-to-end integrity: the hub can compare this digest against
			// the bytes it actually received and stored, instead of the first
			// corruption check being a restore attempt months later. Additive
			// manifest field — hub-side verification is the follow-up there.
			$manifest['ciphertext_sha256'] = (string) hash_file( 'sha256', $enc );
			Backup_Log::add( sprintf( 'Uploading %s (sha256 %s).', size_format( $size ), substr( $manifest['ciphertext_sha256'], 0, 16 ) . '…' ) );

			Backup_Status::update(
				array(
					'step'        => Backup_Status::STEP_UPLOADING,
					'bytes_done'  => 0,
					'bytes_total' => $size,
					'speed_bps'   => 0,
					'log'         => Backup_Log::lines(),
				)
			);
			// The run log travels with the backup itself, so every stored
			// backup on the hub carries the story of how it was made.
			$manifest['log'] = Backup_Log::lines();
			$ok              = Uploader::upload( $upload_url, $token, $enc, $manifest, $upload_error, self::upload_progress_reporter() );

			if ( $ok ) {
				Backup_Log::add( sprintf( 'Upload accepted by the hub (%s).', size_format( $size ) ) );
				self::sync_log();
				Backup_Status::finish( $size );
				Settings_Store::save(
					array(
						'backup' => array(
							'last_success' => array(
								'time'      => time(),
								'size'      => $size,
								'backup_id' => (int) $backup_id,
							),
						),
					)
				);
			} else {
				$reason = $upload_error
					? sprintf( 'Upload to the hub failed: %s', $upload_error )
					: 'Upload to the hub failed.';
				self::abort_run( $upload_url, $token, $reason );
			}
		} catch ( Backup_Cancelled_Exception $e ) {
			// The admin's "Cancel backup" click already marks the status
			// cancelled and reports it to the hub itself (it can't wait on this
			// process, which may be wedged) — Backup_Status::cancel()'s
			// terminal-step guard makes this a harmless no-op if so. Reporting
			// it here too covers the case where cancellation is noticed here
			// first (the process was alive and responsive after all).
			Backup_Log::add( 'Cancelled by admin.' );
			self::sync_log();
			Backup_Status::cancel();
			Uploader::report_failure( $upload_url, $token, 'Cancelled by admin.', Backup_Log::text() );
		} catch ( \Throwable $e ) {
			self::abort_run( $upload_url, $token, $e->getMessage() );
		} finally {
			self::remove_work_dir( $work );
		}
	}

	/**
	 * Fail the run in one consistent way: last log line, log snapshot into the
	 * status (must happen *before* the status turns terminal — updates to a
	 * terminal status are refused), terminal status, and a failure report to
	 * the hub carrying the full run log for remote diagnosis.
	 *
	 * @param string $upload_url Hub upload URL.
	 * @param string $token      Single-use upload token.
	 * @param string $reason     Human-readable failure reason.
	 */
	private static function abort_run( $upload_url, $token, $reason ) {
		Backup_Log::add( 'FAILED: ' . $reason );
		self::sync_log();
		Backup_Status::fail( $reason );
		Uploader::report_failure( $upload_url, $token, $reason, Backup_Log::text() );
	}

	/**
	 * Snapshot the run log into the live status, where the Settings screen's
	 * polling and the hub's `GET /jgm/v1/backup` can see it.
	 */
	private static function sync_log() {
		Backup_Status::update( array( 'log' => Backup_Log::lines() ) );
	}

	/**
	 * Delete work-* directories left behind by runs that died without cleaning
	 * up. Safe to call only while holding the run lock (see run()): with the
	 * lock held, no other backup is live, so every existing work dir is an
	 * orphan holding a plaintext site copy that must not persist.
	 */
	private static function reap_orphaned_work_dirs() {
		$uploads = wp_upload_dir();
		$base    = trailingslashit( $uploads['basedir'] ) . 'bulw-backups';
		if ( ! is_dir( $base ) ) {
			return;
		}

		$entries = @scandir( $base ); // phpcs:ignore WordPress.PHP.NoSilencedErrors.Discouraged, WordPress.WP.AlternativeFunctions.file_system_operations_scandir
		foreach ( (array) $entries as $entry ) {
			if ( 0 !== strpos( (string) $entry, 'work-' ) ) {
				continue;
			}
			$path = $base . '/' . $entry;
			if ( is_dir( $path ) ) {
				Backup_Log::add( 'Removed leftover working directory from a crashed run: ' . $entry );
				self::remove_work_dir( $path );
			}
		}
	}

	/**
	 * Preflight: refuse to start a run that would clearly run the disk out.
	 *
	 * The peak transient usage is roughly archive + ciphertext (they coexist
	 * during encryption), and the previous run's encrypted size is a good
	 * proxy for both — so require twice that. Deliberately conservative: only
	 * a clear shortfall refuses, everything uncertain (no previous backup, no
	 * disk_free_space()) proceeds as before, and the run still fails cleanly
	 * mid-way if the estimate was wrong. Failing in seconds with a clear
	 * message beats failing after an hour of work — or filling the disk out
	 * from under the live site.
	 *
	 * @return string|null Failure message, or null to proceed.
	 */
	private static function insufficient_disk_space() {
		$last = Settings_Store::get( 'backup.last_success' );
		if ( ! is_array( $last ) || empty( $last['size'] ) ) {
			return null;
		}

		$uploads = wp_upload_dir();
		$free    = function_exists( 'disk_free_space' ) ? @disk_free_space( $uploads['basedir'] ) : false; // phpcs:ignore WordPress.PHP.NoSilencedErrors.Discouraged
		if ( false === $free ) {
			return null;
		}

		$needed = 2 * (int) $last['size'];
		if ( (float) $free >= (float) $needed ) {
			return null;
		}

		return sprintf(
			'Not enough free disk space to build a backup: %1$s free, but the last backup needed roughly %2$s of working space (its encrypted size was %3$s). Free up disk space or add exclusions.',
			size_format( (float) $free ),
			size_format( $needed ),
			size_format( (int) $last['size'] )
		);
	}

	/**
	 * Throw if the admin has requested cancellation. Checked at each phase
	 * boundary and from inside the progress-reporting closures below (on
	 * every call, not just throttled ticks — cheap: a cache-served option
	 * read, not a query), so a cancel click takes effect within a few seconds
	 * of the current file/table/chunk rather than only between whole phases.
	 * For the upload phase this unwinds out of a curl callback, which PHP
	 * propagates correctly once curl_exec() returns control.
	 *
	 * @throws Backup_Cancelled_Exception If the admin has requested cancellation.
	 */
	private static function check_cancelled() {
		if ( Backup_Status::is_cancel_requested() ) {
			throw new Backup_Cancelled_Exception( 'Cancelled by admin.' );
		}
	}

	/**
	 * A throttled progress callback for phases reporting cumulative bytes
	 * processed (dumping/archiving/encrypting) — see PROGRESS_THROTTLE.
	 *
	 * @return callable
	 */
	private static function progress_reporter() {
		$last = 0.0;
		return static function ( $bytes_done ) use ( &$last ) {
			self::check_cancelled();
			$now = microtime( true );
			if ( $now - $last < self::PROGRESS_THROTTLE ) {
				return;
			}
			$last = $now;
			Backup_Status::update( array( 'bytes_done' => (int) $bytes_done ) );
		};
	}

	/**
	 * A throttled progress callback for the upload phase, which additionally
	 * reports transfer speed.
	 *
	 * @return callable
	 */
	private static function upload_progress_reporter() {
		$last = 0.0;
		return static function ( $uploaded, $total, $speed_bps ) use ( &$last ) {
			self::check_cancelled();
			$now = microtime( true );
			if ( $now - $last < self::PROGRESS_THROTTLE ) {
				return;
			}
			$last = $now;
			Backup_Status::update(
				array(
					'bytes_done'  => (int) $uploaded,
					'bytes_total' => (int) $total,
					'speed_bps'   => (int) $speed_bps,
				)
			);
		};
	}

	/**
	 * Build the manifest describing this site (used by restore).
	 *
	 * The two addresses come from `get_option()` rather than `site_url()` and
	 * `home_url()`, and the difference matters because a restore search-replaces
	 * the database for exactly these strings. The wrappers force the *current
	 * request's* scheme onto the stored value, and a backup runs inside a wp-cron
	 * loopback whose scheme is a fact about the loopback — so the same site
	 * backed up twice could record `http://site` once and `https://site` the
	 * next time, and a needle carrying the scheme the site does not actually
	 * store matches nothing in the dump it was taken from: the restore rewrites
	 * no address at all and reports success. The option is what the rows being
	 * replaced hold, and is what `WP_HOME`/`WP_SITEURL` answer with for a site
	 * that sets its address in `wp-config.php`. The other half of this pairing is
	 * `Restore_Manager::own_addresses()`.
	 *
	 * @return array
	 */
	private static function manifest() {
		global $wpdb;

		return array(
			'format'         => 'jgm-backup',
			'format_version' => 1,
			'archive'        => 'zip',
			'created_at'     => gmdate( 'c' ),
			'site_url'       => untrailingslashit( (string) get_option( 'siteurl' ) ),
			'home_url'       => untrailingslashit( (string) get_option( 'home' ) ),
			'wp_version'     => get_bloginfo( 'version' ),
			'php_version'    => PHP_VERSION,
			'db_name'        => DB_NAME,
			'table_prefix'   => $wpdb->prefix,
			'charset'        => $wpdb->charset,
			'abspath'        => wp_normalize_path( ABSPATH ),
			'plugin_version' => BULW_VERSION,
		);
	}

	/**
	 * Ensure and return a protected working directory for backup artifacts.
	 *
	 * @return string
	 */
	private static function work_dir() {
		$uploads = wp_upload_dir();
		$base    = trailingslashit( $uploads['basedir'] ) . 'bulw-backups';

		if ( ! is_dir( $base ) ) {
			wp_mkdir_p( $base );
		}

		// Keep backup artifacts off the web on every server that honours
		// per-directory config: .htaccess covers Apache 2.2 ("Deny") and 2.4
		// ("Require"), web.config covers IIS. nginx reads neither — there the
		// randomised directory and file names are the remaining barrier (see
		// run()). Checked on every call, not only at creation, so sites that
		// created the folder before a protection existed get it backfilled.
		if ( ! file_exists( $base . '/.htaccess' ) ) {
			file_put_contents( $base . '/.htaccess', "Require all denied\nDeny from all\n" ); // phpcs:ignore WordPress.WP.AlternativeFunctions.file_system_operations_file_put_contents
		}
		if ( ! file_exists( $base . '/index.html' ) ) {
			file_put_contents( $base . '/index.html', '' ); // phpcs:ignore WordPress.WP.AlternativeFunctions.file_system_operations_file_put_contents
		}
		if ( ! file_exists( $base . '/web.config' ) ) {
			$web_config = '<?xml version="1.0" encoding="UTF-8"?>' . "\n"
				. "<!-- Bulwarden: deny all web access to backup artifacts. -->\n"
				. "<configuration>\n"
				. "\t<system.webServer>\n"
				. "\t\t<authorization>\n"
				. "\t\t\t" . '<deny users="*" />' . "\n"
				. "\t\t</authorization>\n"
				. "\t</system.webServer>\n"
				. "</configuration>\n";
			file_put_contents( $base . '/web.config', $web_config ); // phpcs:ignore WordPress.WP.AlternativeFunctions.file_system_operations_file_put_contents
		}

		$work = $base . '/work-' . wp_generate_password( 8, false, false );
		wp_mkdir_p( $work );
		return $work;
	}

	/**
	 * Directories excluded from the file archive: this plugin's own working
	 * folder (unconditional — it holds the archive being built, so archiving it
	 * would try to zip the zip into itself), plus the admin-configured list in
	 * `backup.exclude_paths` (cache/upgrade/.git/common backup-plugin folders by
	 * default, fully editable from the Settings screen — see
	 * Settings_Store::default_backup_excludes()).
	 *
	 * @param string $work Current working dir (must never archive itself).
	 * @return array
	 */
	private static function skip_dirs( $work ) {
		$uploads = wp_upload_dir();
		$dirs    = array(
			trailingslashit( $uploads['basedir'] ) . 'bulw-backups',
			// The pre-rename working folder. Nothing deletes it automatically,
			// so on a site updated from a `jgm_`-prefixed release it is still
			// sitting there — and archiving a backup into a backup is exactly
			// what excluding the current one prevents.
			trailingslashit( $uploads['basedir'] ) . 'jgm-backups',
			$work,
		);

		foreach ( (array) Settings_Store::get( 'backup.exclude_paths', array() ) as $relative ) {
			$relative = ltrim( (string) $relative, '/' );
			if ( '' !== $relative ) {
				$dirs[] = trailingslashit( ABSPATH ) . $relative;
			}
		}

		return $dirs;
	}

	/**
	 * Delete a list of files if present.
	 *
	 * @param array $files Absolute paths.
	 */
	private static function cleanup( array $files ) {
		foreach ( $files as $file ) {
			if ( $file && is_file( $file ) ) {
				@unlink( $file ); // phpcs:ignore WordPress.PHP.NoSilencedErrors.Discouraged, WordPress.WP.AlternativeFunctions.unlink_unlink
			}
		}
	}

	/**
	 * Remove a backup's working directory entirely — every file it holds (a
	 * partial dump/archive/ciphertext, or anything else) plus the directory
	 * itself, not just the three paths this run happens to know about. Used
	 * in run()'s finally block on every exit path (success, failure, or
	 * cancellation), and by the admin "Cancel backup" button, which is why
	 * it's public: this is the one place both call sites need. Safe to call
	 * on an already-gone directory (the two can race each other against the
	 * same one) or when $work is empty (a run that failed before work_dir()
	 * ran at all — see the early returns in run() above).
	 *
	 * @param string $work Absolute path to the work-* directory.
	 */
	public static function remove_work_dir( $work ) {
		$work = (string) $work;
		if ( '' === $work || ! is_dir( $work ) ) {
			return;
		}
		$entries = @scandir( $work ); // phpcs:ignore WordPress.PHP.NoSilencedErrors.Discouraged, WordPress.WP.AlternativeFunctions.file_system_operations_scandir
		foreach ( (array) $entries as $entry ) {
			if ( '.' === $entry || '..' === $entry ) {
				continue;
			}
			$path = trailingslashit( $work ) . $entry;
			if ( is_file( $path ) ) {
				@unlink( $path ); // phpcs:ignore WordPress.PHP.NoSilencedErrors.Discouraged, WordPress.WP.AlternativeFunctions.unlink_unlink
			}
		}
		@rmdir( $work ); // phpcs:ignore WordPress.PHP.NoSilencedErrors.Discouraged, WordPress.WP.AlternativeFunctions.file_system_operations_rmdir
	}
}
