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
use JGMaintenance\Support\Cron_Kick;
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

	/**
	 * Give up on a run that has not *progressed* for this long (seconds).
	 *
	 * Measured from `progress_at`, which every tick that saves state moves —
	 * never from `started_at`. Keyed on the start, a walk needing more than an
	 * hour of wall clock was thrown away every hour and begun again from the
	 * top, re-fetching every checksum manifest, and never reported at all. A
	 * run that really has stopped is reported as failed rather than silently
	 * restarted, so the hub's row ends instead of spinning.
	 */
	const STATE_TTL = 3600;

	/**
	 * Seconds after a tick begins that its fallback tick fires (1.37.1).
	 *
	 * A tick reschedules itself only when it *returns*, so a process the host
	 * killed outright — php-fpm's `request_terminate_timeout`, a CPU-time
	 * limit, the OOM killer, none of which runs a shutdown function -- left the
	 * state behind with no tick queued to resume it. Nothing ever looked at it
	 * again: the stale verdict is only reached by a tick, so the site reported
	 * the scan "stalled" for ever and the hub's row waited out its reaper.
	 * Every tick now queues a successor *before* it works — the restore's
	 * watchdog rule — and swaps it for the prompt one when it returns. Far
	 * above `TIME_BUDGET`, so a slow tick is not joined by a second; far below
	 * `STATE_TTL`, so a killed one is resumed long before it would be called
	 * stale. A tick killed at the same file every time moves nothing, and is
	 * reported stale an hour later, which is the honest answer.
	 */
	const FALLBACK_DELAY = 600;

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

		// A fresh trigger supersedes any half-finished run — and its *chain*.
		// Clearing only the state left the previous run's queued tick in the
		// cron array, so two chains then alternated over one state option,
		// popping each other's directories, and whichever finished reported
		// both runs' findings under its own token. The superseded id is marked
		// the way `cancel()` marks one, so a tick of it already in flight exits
		// instead of resuming into the new run's state.
		$previous = Scan_Store::get_state();
		if ( is_array( $previous ) && ! empty( $previous['scan_id'] ) && (int) $previous['scan_id'] !== (int) $scan_id ) {
			set_transient( self::CANCELLED_PREFIX . (int) $previous['scan_id'], 1, self::CANCELLED_TTL );
		}
		self::fresh_cron();
		wp_clear_scheduled_hook( self::CRON_HOOK );
		Scan_Store::clear_state();
		Scan_Store::clear_verified_paths();
		wp_schedule_single_event( time(), self::CRON_HOOK, array( $result_url, $token, (int) $scan_id ) );
		// `Install_Watch` starts a scan from inside its own cron event, where
		// `spawn_cron()` returns before doing anything -- so the scan it asked
		// for waited for a visitor (`Support\Cron_Kick`). The REST trigger and
		// the admin button are ordinary requests, and core's spawn is right there.
		if ( wp_doing_cron() ) {
			Cron_Kick::successor( site_url() );
		} else {
			spawn_cron();
		}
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
		self::fresh_cron();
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
		// Before anything else: a `doing_cron` lock older than this is the one
		// the wp-cron run executing this tick took, and is ours to hand on.
		$tick_started = microtime( true );
		@set_time_limit( 0 ); // phpcs:ignore WordPress.PHP.NoSilencedErrors.Discouraged, WordPress.PHP.DiscouragedPHPFunctions.runtime_configuration_set_time_limit, Squiz.PHP.DiscouragedFunctions.Discouraged -- each tick works to its own TIME_BUDGET and reschedules itself; this only guards against a host default well under that budget. Runs in background wp-cron, not a user-facing request.
		ignore_user_abort( true );

		// A fatal error — memory, a timeout the host enforces — is not a
		// `Throwable`, so the `catch` below never sees it, no state is saved
		// and the hub's row waits for a result that is never coming. The
		// shutdown handler reports it instead (1.34.0); `$finished` keeps it
		// silent on every ordinary exit.
		$finished = false;
		register_shutdown_function(
			static function () use ( &$finished, $result_url, $token, $scan_id ) {
				if ( $finished ) {
					return;
				}
				$error = error_get_last();
				if ( ! is_array( $error ) || ! in_array( (int) $error['type'], array( E_ERROR, E_PARSE, E_CORE_ERROR, E_COMPILE_ERROR ), true ) ) {
					return;
				}
				Scan_Store::clear_state();
				Scan_Store::clear_verified_paths();
				self::fresh_cron();
				wp_clear_scheduled_hook( self::CRON_HOOK, array( $result_url, $token, (int) $scan_id ) );
				Scan_Reporter::report_failure( $result_url, $token, 'The scan stopped with a fatal error on the site: ' . substr( (string) $error['message'], 0, 300 ) );
			}
		);

		try {
			$state   = Scan_Store::get_state();
			$verdict = self::resume_verdict( $state, (int) $scan_id, time() );

			// A cancelled or superseded scan id: `cancel()` or a newer trigger
			// emptied the queue, and this is a tick that was already in flight.
			// It must neither resume into the state (which may by now be the
			// newer run's) nor start the whole walk again.
			if ( 'cancelled' === $verdict ) {
				return;
			}
			// A newer scan owns the state, or this tick reports to a hub the
			// site has been paired away from: it belongs to a run that was
			// replaced while its trigger found no state to mark as cancelled
			// (its first tick had not run yet). Stand down, and take this
			// run's own queued ticks with it, so the two chains do not keep
			// restarting each other.
			if ( 'superseded' === $verdict || self::for_another_hub( $result_url ) ) {
				self::fresh_cron();
				wp_clear_scheduled_hook( self::CRON_HOOK, array( $result_url, $token, (int) $scan_id ) );
				return;
			}
			if ( 'stale' === $verdict ) {
				Scan_Store::clear_state();
				Scan_Store::clear_verified_paths();
				$error = 'The scan made no progress on the site for over an hour and was abandoned.';
				Audit_Log::record(
					Audit_Log::SCAN_FAILED,
					array(
						'scan_id' => (int) $scan_id,
						'error'   => $error,
					)
				);
				Scan_Reporter::report_failure( $result_url, $token, $error );
				return;
			}
			if ( 'fresh' === $verdict ) {
				$state = self::initial_state();
			}
			$state['scan_id'] = (int) $scan_id;

			// Queued before any work, so a process killed mid-tick still has a
			// successor (`FALLBACK_DELAY`). Every way out below clears it.
			$args = array( $result_url, $token, (int) $scan_id );
			self::fresh_cron();
			wp_schedule_single_event( time() + self::FALLBACK_DELAY, self::CRON_HOOK, $args );

			$deadline = microtime( true ) + self::TIME_BUDGET;

			if ( 'checksums' === $state['phase'] ) {
				// Network-bound, one plugin at a time; honours the deadline
				// between plugins and resumes on the next tick where it stopped.
				$state = self::run_checksums( $state, $deadline );
			}

			if ( 'checksums' !== $state['phase'] ) {
				$state = self::walk( $state, $deadline );

				// The database is read once the walk is done, as the scan's
				// last phase and across as many ticks as it takes
				// (`Database_Scanner`).
				if ( empty( $state['dirs'] ) ) {
					$state = self::scan_database( $state, $deadline );
				}
			}

			if ( 'checksums' === $state['phase'] || ! empty( $state['dirs'] )
				|| ( isset( $state['db'] ) && empty( $state['db']['done'] ) ) ) {
				// Cancelled or superseded while this tick ran: the state option
				// now belongs to nobody, or to the newer run, and writing ours
				// back would resurrect a scan somebody stopped.
				if ( $scan_id > 0 && self::was_cancelled( $scan_id ) ) {
					self::fresh_cron();
					wp_clear_scheduled_hook( self::CRON_HOOK, $args );
					return;
				}
				// More to do: persist and come back on the next tick. The
				// fallback goes first: core refuses a single event within ten
				// minutes of an identical one, so leaving it queued would
				// silently drop the prompt tick and every tick would wait it out.
				$state['progress_at'] = time();
				$state                = self::cap_findings( $state );
				Scan_Store::save_state( $state );
				self::fresh_cron();
				wp_clear_scheduled_hook( self::CRON_HOOK, $args );
				// Due *now*, and asked for directly (1.37.4). This used to queue
				// the tick five seconds out and call `spawn_cron()`, which
				// returns under `DOING_CRON` -- and would have found nothing due
				// anyway. So every tick waited for a visitor, and on a site
				// behind a full-page cache a 7-minute scan took a day.
				wp_schedule_single_event( time(), self::CRON_HOOK, $args );
				Cron_Kick::successor( site_url(), $tick_started );
				return;
			}

			$result = self::compile( $state, $scan_id );
			Scan_Store::save_result( $result );
			// This result still stands and is still reported — the hub's row
			// for it is waiting on exactly this — even if a newer trigger
			// superseded it meanwhile; but it clears only what is its own.
			self::clear_own_state( (int) $scan_id );
			self::fresh_cron();
			wp_clear_scheduled_hook( self::CRON_HOOK, $args );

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
			self::clear_own_state( (int) $scan_id );
			self::fresh_cron();
			wp_clear_scheduled_hook( self::CRON_HOOK, array( $result_url, $token, (int) $scan_id ) );
			Audit_Log::record(
				Audit_Log::SCAN_FAILED,
				array(
					'scan_id' => (int) $scan_id,
					'error'   => $e->getMessage(),
				)
			);
			Scan_Reporter::report_failure( $result_url, $token, $e->getMessage() );
		} finally {
			// Every way out of this tick, the early returns included: wp-cron
			// runs other plugins' events in the same request, and a fatal in
			// one of those must not be reported as this scan's.
			$finished = true;
		}
	}

	/** Most findings carried between ticks: the stored result's cap, four times over. */
	const MAX_STATE_FINDINGS = 2000;

	/**
	 * Bound the findings a run carries in its state option (1.34.0).
	 *
	 * The stored *result* was capped at `Scan_Store::MAX_FINDINGS`, but the
	 * state saved between ticks was not, and on a badly infected site it grew
	 * until the options row could not be written. Past the cap the worst are
	 * kept — the result takes the worst 500 of these — and the rest counted in
	 * `findings_dropped`, which the result reports.
	 *
	 * @param array $state Run state.
	 * @return array
	 */
	private static function cap_findings( array $state ) {
		if ( count( $state['findings'] ) <= self::MAX_STATE_FINDINGS ) {
			return $state;
		}
		$rank = array(
			'critical' => 0,
			'warning'  => 1,
			'info'     => 2,
		);
		usort(
			$state['findings'],
			static function ( $a, $b ) use ( $rank ) {
				$ra = isset( $a['severity'], $rank[ $a['severity'] ] ) ? $rank[ $a['severity'] ] : 3;
				$rb = isset( $b['severity'], $rank[ $b['severity'] ] ) ? $rank[ $b['severity'] ] : 3;
				return $ra - $rb;
			}
		);
		$dropped                   = count( $state['findings'] ) - self::MAX_STATE_FINDINGS;
		$state['findings']         = array_slice( $state['findings'], 0, self::MAX_STATE_FINDINGS );
		$state['findings_dropped'] = ( isset( $state['findings_dropped'] ) ? (int) $state['findings_dropped'] : 0 ) + $dropped;
		return $state;
	}

	/**
	 * What a tick should do with the state it found.
	 *
	 * - `cancelled`: this scan id was cancelled or superseded; do nothing.
	 * - `superseded`: the state belongs to a *newer* scan id (the hub's ids
	 *   only grow), so this tick is from a run the hub has replaced; stand
	 *   down. Resetting here made two chains restart each other for ever.
	 * - `fresh`: no usable state — a new trigger, or state an older run
	 *   left behind (its id is lower than this one) — so start over.
	 * - `stale`: this run's state has not moved for `STATE_TTL`; report it.
	 * - `resume`: carry on where the last tick stopped.
	 *
	 * @param mixed $state   Stored state, or null.
	 * @param int   $scan_id This tick's scan id (0 from a hub too old to send one).
	 * @param int   $now     Current time.
	 * @return string
	 */
	public static function resume_verdict( $state, $scan_id, $now ) {
		if ( $scan_id > 0 && self::was_cancelled( $scan_id ) ) {
			return 'cancelled';
		}
		if ( ! is_array( $state ) || empty( $state['started_at'] ) ) {
			return 'fresh';
		}
		if ( $scan_id > 0 && ! empty( $state['scan_id'] ) && (int) $state['scan_id'] !== (int) $scan_id ) {
			return (int) $state['scan_id'] > (int) $scan_id ? 'superseded' : 'fresh';
		}
		$last = ! empty( $state['progress_at'] ) ? (int) $state['progress_at'] : (int) $state['started_at'];
		if ( ( (int) $now - $last ) > self::STATE_TTL ) {
			return 'stale';
		}
		return 'resume';
	}

	/**
	 * Whether a tick reports to a hub this site no longer reports to.
	 *
	 * Scan ids only order runs of one hub, so `resume_verdict()` cannot tell
	 * a tick left over from a hub the site has since been paired away from
	 * — queued, and never run while wp-cron was not firing — from a newer
	 * run. Its result address can: it names the hub that asked. Compared by
	 * host, and by port only when both addresses name one; the scheme is
	 * ignored (a hub moving to https is the same hub). No hub address known
	 * = no opinion, the tick runs.
	 *
	 * @param string $result_url Where this run reports.
	 * @return bool
	 */
	public static function for_another_hub( $result_url ) {
		$hub_url = (string) Settings_Store::get( 'client.hub_url', '' );
		if ( '' === $hub_url ) {
			return false;
		}
		$hub = wp_parse_url( $hub_url );
		if ( ! is_array( $hub ) || empty( $hub['host'] ) ) {
			return false;
		}
		$run = wp_parse_url( (string) $result_url );
		if ( ! is_array( $run ) || empty( $run['host'] ) || strtolower( $run['host'] ) !== strtolower( $hub['host'] ) ) {
			return true;
		}
		return isset( $run['port'], $hub['port'] ) && (int) $run['port'] !== (int) $hub['port'];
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
	 * Drop this process's cached copy of the cron array before changing it.
	 *
	 * WordPress reads `cron` once per request into its options cache, and every
	 * schedule or unschedule writes that whole cached array back. A scan tick
	 * lives for up to `TIME_BUDGET` inside a wp-cron request, and a newer
	 * trigger that arrives meanwhile queues its first tick from another
	 * request. The tick then finishes and unschedules its own fallback from the
	 * copy it loaded when it began — which does not have the new tick in it —
	 * and the write erased it: the new run never started and its hub row
	 * waited, "running", for the reaper (1.55.2; two plugins arriving seconds
	 * apart, each starting a scan, was enough). Reading the array fresh before
	 * each write narrows that window from a whole tick to the write itself.
	 * A persistent object cache shares one copy between requests already, so
	 * this costs it a re-read and nothing else.
	 */
	private static function fresh_cron() {
		if ( function_exists( 'wp_cache_delete' ) ) {
			wp_cache_delete( 'alloptions', 'options' );
			wp_cache_delete( 'cron', 'options' );
		}
	}

	/**
	 * The stored run state as the database holds it now, not as this request
	 * first read it — the same staleness as `fresh_cron()`, for the question
	 * "is the state still this run's?". A state option this request found
	 * missing is remembered as missing (`notoptions`) until that is dropped.
	 *
	 * @return array|null
	 */
	private static function fresh_state() {
		if ( function_exists( 'wp_cache_delete' ) ) {
			wp_cache_delete( Scan_Store::STATE_OPTION, 'options' );
			wp_cache_delete( 'notoptions', 'options' );
		}
		return Scan_Store::get_state();
	}

	/**
	 * Clear the run state and verified paths — unless they now belong to a
	 * newer run. A trigger that superseded this one while its tick ran has
	 * started its own run over the same options; a finishing (or failing) tick
	 * of the old one that cleared them anyway made the new run start its walk
	 * again from nothing (1.55.2).
	 *
	 * @param int $scan_id This tick's scan id.
	 */
	private static function clear_own_state( $scan_id ) {
		$stored = self::fresh_state();
		if ( null !== $stored && ! empty( $stored['scan_id'] ) && (int) $stored['scan_id'] !== (int) $scan_id ) {
			return;
		}
		Scan_Store::clear_state();
		Scan_Store::clear_verified_paths();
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
			'progress_at'   => time(),
			'dirs'          => array( wp_normalize_path( untrailingslashit( ABSPATH ) ) ),
			'findings'      => array(),
			'files_scanned' => 0,
			'verified'      => 0,
			'unverifiable'  => array(),
			'core_checked'  => false,
			'cache_entries' => 0,
			// Which signature table this scan runs with, taken once at the start
			// (1.42.0). The plugin ships none, so a site that has not fetched the
			// hub's runs without one; the result says so and the hub does not
			// call such a scan clean (`Rule_Set::status()`).
			'signatures'    => method_exists( __NAMESPACE__ . '\Rule_Set', 'status' ) ? Rule_Set::status() : array(
				'state'   => 'missing',
				'version' => '',
				'count'   => 0,
			),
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
	 * Resumable across ticks (`$state['ck']`): core, the census and the temp
	 * folders run once, then one plugin at a time until `$deadline`, so a site
	 * with a hundred plugins and a slow link to wordpress.org no longer spends
	 * one unbounded tick here. The verified-path set accumulates in its own
	 * option between ticks; the phase stays `checksums` until the theme is done.
	 *
	 * @param array      $state    Run state.
	 * @param float|null $deadline microtime() after which to stop between plugins.
	 * @return array Updated state.
	 */
	private static function run_checksums( array $state, $deadline = null ) {
		$ck = isset( $state['ck'] ) && is_array( $state['ck'] ) ? $state['ck'] : array();

		if ( empty( $ck['core'] ) ) {
			$core                  = Checksum_Verifier::verify_core();
			$state['findings']     = array_merge( $state['findings'], $core['findings'] );
			$state['verified']    += (int) $core['verified'];
			$state['core_checked'] = (bool) $core['checked'];

			$verified_paths = array_fill_keys( $core['verified_paths'], true );

			// Count the plugins on disk before trusting the list WordPress
			// reports. A plugin that has hidden itself from `get_plugins()` would
			// otherwise not merely go unreported — it would go *unverified*,
			// since the loop below only ever hashes the plugins that list names.
			$census            = Plugin_Census::take();
			$state['findings'] = array_merge( $state['findings'], $census['findings'] );

			// The one look outside ABSPATH a scan takes: exploit chains that
			// include a local file stage their payload in the server's temp
			// folder, which the walk never reaches. Bounded and one-shot, so it
			// rides this phase.
			$state['findings'] = array_merge( $state['findings'], Exploit_Traces::scan_temp_dirs() );

			// Folders in the web root named like one of the site's own addresses
			// (1.38.0): one directory read and a lookup per folder, so it rides
			// this phase too.
			if ( class_exists( __NAMESPACE__ . '\Shadow_Dirs' ) ) {
				$state['findings'] = array_merge( $state['findings'], Shadow_Dirs::scan() );
			}

			// PHP code in the plugins and themes folders that no plugin or theme
			// owns (1.41.0): two directory reads and a hidden-folder walk with a
			// budget, so it rides this phase as well.
			if ( class_exists( __NAMESPACE__ . '\Stray_Php' ) ) {
				$state['findings'] = array_merge( $state['findings'], Stray_Php::scan() );
			}

			$ck = array(
				'core'    => true,
				'census'  => $census['plugins'],
				'plugins' => array(),
			);
		} else {
			$verified_paths = Scan_Store::get_verified_paths();
		}

		foreach ( self::installed_plugins( isset( $ck['census'] ) ? (array) $ck['census'] : array() ) as $slug => $version ) {
			if ( isset( $ck['plugins'][ $slug ] ) ) {
				continue;
			}
			if ( null !== $deadline && microtime( true ) > $deadline ) {
				Scan_Store::save_verified_paths( $verified_paths );
				$state['ck'] = $ck;
				return $state;
			}
			$ck['plugins'][ $slug ] = true;
			$result                 = Checksum_Verifier::verify_plugin( $slug, $version );
			$state['findings']      = array_merge( $state['findings'], $result['findings'] );
			$state['verified']     += (int) $result['verified'];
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

		// `ck` goes with the phase, and the status route counted that, so it
		// reported "0 plugins verified" for the whole of the walk.
		$state['plugins_checked'] = isset( $ck['plugins'] ) && is_array( $ck['plugins'] ) ? count( $ck['plugins'] ) : 0;
		unset( $state['ck'] );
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
		$cache    = self::cache_dir();
		$skip     = self::skip_dirs( '' === $cache );
		$uploads  = self::uploads_dir();
		$verified = Scan_Store::get_verified_paths();

		while ( ! empty( $state['dirs'] ) ) {
			if ( microtime( true ) >= $deadline ) {
				return $state; // Out of time; the caller persists and reschedules.
			}

			$dir = array_pop( $state['dirs'] );

			// Where an earlier tick stopped inside this folder (1.37.1). It
			// used to push the folder back and start it again from the top,
			// so a folder needing more than one tick's budget — an uploads
			// month of large images, every one of which is read — was begun
			// again on every tick and never finished: `progress_at` moved, so
			// it was never stale either, and "files read" climbed for ever.
			// Only ever the folder pushed back last, so one cursor is enough.
			// readdir() order is stable for a folder nobody writes to; one that
			// changed between ticks may have an entry read twice or missed,
			// which is the price of finishing at all.
			$resume = 0;
			if ( isset( $state['dir_cursor']['dir'], $state['dir_cursor']['entries'] ) && $state['dir_cursor']['dir'] === $dir ) {
				$resume = max( 0, (int) $state['dir_cursor']['entries'] );
			}
			unset( $state['dir_cursor'] );

			$in_cache = '' !== $cache && ( $dir === $cache || 0 === strpos( $dir, $cache . '/' ) );
			if ( $in_cache && ! empty( $state['cache_truncated'] ) ) {
				continue;
			}
			$handle = @opendir( $dir ); // phpcs:ignore WordPress.PHP.NoSilencedErrors.Discouraged, WordPress.WP.AlternativeFunctions.directory_opendir
			if ( ! $handle ) {
				continue;
			}

			// What this folder's .htaccess, and every one above it, hands to PHP
			// (1.38.0). Read before the folder's files, and folders are walked
			// top-down, so a file's governing rules are known when it is reached.
			$nonphp    = class_exists( __NAMESPACE__ . '\Nonphp_Php' ) && class_exists( __NAMESPACE__ . '\Handler_Map' );
			$governing = $nonphp ? Nonphp_Php::governing( $state, $dir ) : array();

			$seen = 0;
			// Assignment-in-condition is the idiomatic readdir() loop.
			while ( false !== ( $entry = readdir( $handle ) ) ) { // phpcs:ignore WordPress.CodeAnalysis.AssignmentInCondition.FoundInWhileCondition, Generic.CodeAnalysis.AssignmentInCondition.FoundInWhileCondition, WordPress.WP.AlternativeFunctions.directory_readdir
				if ( '.' === $entry || '..' === $entry ) {
					continue;
				}
				++$seen;
				if ( $seen <= $resume ) {
					continue; // Done by an earlier tick.
				}

				// Asked before every entry, not only after a file the signature
				// table read: a folder of entries that are each cheap but never
				// scanned had no deadline at all. At least one entry per tick,
				// so a resumed folder always moves.
				if ( $seen > $resume + 1 && microtime( true ) >= $deadline ) {
					closedir( $handle ); // phpcs:ignore WordPress.WP.AlternativeFunctions.directory_closedir
					$state['dirs'][]     = $dir;
					$state['dir_cursor'] = array(
						'dir'     => $dir,
						'entries' => $seen - 1,
					);
					return $state;
				}

				$path = $dir . '/' . $entry;

				// The cache is walked for PHP files only, and only so far (1.35.0).
				if ( $in_cache ) {
					$state['cache_entries'] = ( isset( $state['cache_entries'] ) ? (int) $state['cache_entries'] : 0 ) + 1;
					if ( $state['cache_entries'] > Cache_Php::MAX_ENTRIES ) {
						$state['cache_truncated'] = true;
						$state['findings'][]      = Cache_Php::truncated( substr( $cache, strlen( $root ) ) );
						break; // Every entry left in this folder is in the cache too.
					}
				}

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

				$in_uploads = '' !== $uploads && 0 === strpos( $path, $uploads );

				// A `.cache` file, or one an .htaccess runs as PHP. Not in uploads,
				// where `php_in_uploads` already reads every file.
				$candidate = $nonphp && ! $in_uploads && Nonphp_Php::is_candidate( $path, $governing );

				if ( $in_cache && ! Cache_Php::is_candidate( $path ) && ! $candidate ) {
					continue; // Generated pages, stylesheets, images: never opened.
				}

				if ( isset( $verified[ $relative ] ) ) {
					// Layer A already proved this file byte-identical to the
					// published release — a Layer B pattern match here can only
					// be part of that release itself, not evidence of compromise
					// on this site.
					++$state['files_scanned'];
					continue;
				}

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

				// A PHP file with code in wp-content/cache (1.35.0): where a
				// caching plugin's file-write bug puts its shell.
				if ( $in_cache ) {
					$cache_php = Cache_Php::inspect( $path, $relative );
					if ( ! empty( $cache_php ) ) {
						$state['findings'] = array_merge( $state['findings'], $cache_php );
					}
				}

				// PHP code inside a non-PHP file the server may run (1.38.0). One that
				// holds PHP also goes through the signature table below.
				$holds_php = false;
				if ( $candidate ) {
					$inspected         = Nonphp_Php::inspect( $path, $relative, $governing, $state );
					$holds_php         = $inspected['php'];
					$state['findings'] = array_merge( $state['findings'], $inspected['findings'] );
				}

				// A name a known exploit drops. Asked before Layer B's gate for the
				// same reason: the name is the finding whatever the file holds.
				$trace = Exploit_Traces::inspect( $path, $relative );
				if ( ! empty( $trace ) ) {
					$state['findings'] = array_merge( $state['findings'], $trace );
				}

				if ( ! Signature_Scanner::should_scan( $path, $in_uploads )
					&& ! ( $holds_php && Signature_Scanner::should_scan( $path, true ) ) ) {
					continue;
				}

				$found = Signature_Scanner::scan_file( $path, $relative, $in_uploads );
				if ( ! empty( $found ) ) {
					$state['findings'] = array_merge( $state['findings'], $found );
				}
				++$state['files_scanned'];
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
	 * Absolute, normalized `wp-content/cache`, which the walk enters for PHP
	 * files only — or '' when it is not to be entered at all: the class is
	 * missing (an interrupted file swap), or a backup exclusion covers it from
	 * further up (`wp-content` itself). An exclusion of `wp-content/cache`
	 * itself does not count — see `skip_dirs()`.
	 *
	 * @return string
	 */
	private static function cache_dir() {
		if ( ! class_exists( __NAMESPACE__ . '\Cache_Php' ) ) {
			return '';
		}
		$cache = wp_normalize_path( untrailingslashit( trailingslashit( WP_CONTENT_DIR ) . 'cache' ) );
		if ( self::is_skipped( $cache, self::skip_dirs( false ) ) ) {
			return '';
		}
		return $cache;
	}

	/**
	 * Directories never walked. Reuses the backup exclusions — an admin who
	 * excluded a folder from backups (a legacy backup plugin's dump directory,
	 * say) does not want it scanned either. The one exception is the
	 * `wp-content/cache` row itself, which every site carries by default.
	 *
	 * `wp-content/cache` is on the list only when the walk is not entering it
	 * for PHP files (`cache_dir()`): a page cache holds tens of thousands of
	 * generated files, and none of them but a PHP one is worth opening.
	 *
	 * @param bool $with_cache Whether to skip wp-content/cache entirely.
	 * @return array
	 */
	private static function skip_dirs( $with_cache = true ) {
		$uploads = wp_upload_dir();
		$dirs    = array(
			trailingslashit( $uploads['basedir'] ) . 'bulw-backups',
			trailingslashit( $uploads['basedir'] ) . 'bulw-packages',
			trailingslashit( WP_CONTENT_DIR ) . 'upgrade',
			trailingslashit( ABSPATH ) . 'node_modules',
			// This plugin's own directory. It isn't on wordpress.org, so Layer A
			// can never verify it — and its own source (this file's docblocks and
			// pattern labels, which quote the very strings Layer B looks for, as
			// documentation) would otherwise flag itself every run.
			untrailingslashit( BULW_PLUGIN_DIR ),
		);

		$cache = wp_normalize_path( trailingslashit( WP_CONTENT_DIR ) . 'cache' );
		if ( $with_cache ) {
			$dirs[] = $cache;
		}

		foreach ( (array) Settings_Store::get( 'backup.exclude_paths', array() ) as $relative ) {
			$relative = ltrim( (string) $relative, '/' );
			if ( '' === $relative ) {
				continue;
			}
			$dir = wp_normalize_path( untrailingslashit( trailingslashit( ABSPATH ) . $relative ) );
			// `wp-content/cache` itself is a backup decision, not a scan one
			// (1.37.2). It is in `default_backup_excludes()`, so every site
			// carries it whether anybody chose it or not, and honouring it here
			// switched the 1.35.0 cache pass off on every default install — the
			// folder wp2shell and WP-SHELLSTORM write their shells to. A folder
			// *inside* the cache is still an exclusion like any other.
			if ( $dir === $cache ) {
				continue;
			}
			$dirs[] = $dir;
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
			// `{state: ok|missing, version, count}`. A run state saved by a build
			// before 1.42.0 has none, and that build shipped its own table.
			'signatures'     => isset( $state['signatures'] ) && is_array( $state['signatures'] ) ? $state['signatures'] : array(
				'state'   => 'ok',
				'version' => '',
				'count'   => 0,
			),
			'counts'         => $counts,
			// Findings past the per-tick cap were counted, not kept (1.34.0):
			// the total says how many the site really found.
			'total_findings' => count( $findings ) + ( isset( $state['findings_dropped'] ) ? (int) $state['findings_dropped'] : 0 ),
			'findings'       => $findings,
		);
	}
}
