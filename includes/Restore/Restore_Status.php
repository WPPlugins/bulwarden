<?php
/**
 * Live run state for a restore: which step it is on, how far through that step
 * it got, the per-run log, and everything a *resumption* needs to pick the job
 * back up after the host killed the process.
 *
 * This is the restore's counterpart to `Backup\Backup_Status` + `Backup\Backup_Log`
 * and is deliberately shaped like them (same option-as-mutex trick, same stale
 * reclaim, same bounded log, same public/internal split). It is a separate class
 * rather than a shared one because the two carry different cursors and the
 * backup half is already shipped and stable; the shape is copied, not the
 * storage.
 *
 * Three jobs, and each of them is load-bearing:
 *
 * 1. **The mutex.** `try_start()` is the only way a restore may begin. Without
 *    it two hub containers polling the same site independently could each start
 *    a restore of the same backup — they carry the same single-use token and the
 *    download route accepts it while the row is `running` — and both would
 *    `DROP`/`CREATE` into the same tables. It also refuses while a *backup* is
 *    running and vice versa, because a backup taken during a restore uploads a
 *    half-restored database and the hub stores it as a good one: the quietest
 *    data-loss path in the product.
 *
 * 2. **The cursor.** A restore is not a function call, it is a resumable job.
 *    `@set_time_limit( 0 )` does not survive php-fpm's `request_terminate_timeout`,
 *    and wp-cron is itself a loopback HTTP request with the web server's own
 *    timeout on top. So every phase records where it got to, frequently, and a
 *    watchdog event is kept scheduled ahead of the run: if the process is killed
 *    without warning, the next tick resumes from the last saved cursor rather
 *    than starting a destructive operation again from the beginning.
 *
 * 3. **The log.** A failed restore on a customer site has to be diagnosable from
 *    the hub without shell access, exactly as a failed backup already is.
 *
 * Not part of `bulw_settings` (`Support\Settings_Store`): that option is
 * deep-merged configuration, and this is high-churn ephemeral run state.
 *
 * @package JGMaintenance
 */

namespace JGMaintenance\Restore;

use JGMaintenance\Backup\Backup_Status;

defined( 'ABSPATH' ) || exit;

/**
 * Reads/writes the single in-progress-or-last-run restore status.
 */
class Restore_Status {

	/** Option holding the current/last restore status. */
	const OPTION = 'bulw_restore_status';

	/**
	 * How long a non-terminal status may go without a progress update before it
	 * is treated as abandoned and reclaimable. Generous, because a legitimate
	 * tick on a large table is slow — but finite, because a crashed run must not
	 * block every future restore for ever.
	 */
	const STALE_TTL = HOUR_IN_SECONDS;

	/**
	 * Seconds of wall clock one tick may use before it saves its cursor and
	 * hands over to the next one.
	 *
	 * Above `WP_CRON_LOCK_TIMEOUT` (60s) on purpose: `spawn_cron()` refuses to
	 * fire again inside that window, so a shorter budget would pause and then
	 * wait for a passing visitor to advance the job. A host that kills us before
	 * we reach this is exactly the case the watchdog covers.
	 */
	const TICK_BUDGET = 90;

	/**
	 * How far ahead the watchdog resumption event is kept scheduled. If the
	 * process dies without pausing, this is what picks the job back up.
	 */
	const WATCHDOG_DELAY = 180;

	/** Most log lines kept; older lines are dropped (a marker records how many). */
	const MAX_LOG_LINES = 200;

	/** Rough cap on the log's total size, so the option stays small. */
	const MAX_LOG_BYTES = 32768;

	const STEP_STARTING  = 'starting';
	const STEP_CHECKING  = 'checking';
	const STEP_DOWNLOAD  = 'downloading';
	const STEP_DECRYPT   = 'decrypting';
	const STEP_DATABASE  = 'importing_database';
	const STEP_FILES     = 'restoring_files';
	const STEP_URLS      = 'rewriting_urls';
	const STEP_FINISHING = 'finishing';
	const STEP_DONE      = 'done';
	const STEP_FAILED    = 'failed';

	/** Steps that mean "nothing is currently running". */
	const TERMINAL_STEPS = array( self::STEP_DONE, self::STEP_FAILED );

	/**
	 * Log lines for the current tick, plus whatever earlier ticks recorded.
	 *
	 * @var array
	 */
	private static $lines = array();

	/**
	 * Cumulative size of the kept lines, in bytes.
	 *
	 * @var int
	 */
	private static $bytes = 0;

	/**
	 * Lines dropped to stay within the caps.
	 *
	 * @var int
	 */
	private static $dropped = 0;

	/**
	 * Microtime this tick began, for the per-line elapsed prefix and the budget.
	 *
	 * @var float
	 */
	private static $tick_started = 0.0;

	/**
	 * Claim the "this site is busy with its own data" lock and write a fresh
	 * status carrying everything a resumption needs.
	 *
	 * Refuses when a restore is genuinely still in progress, or when a backup is
	 * — the two are mutually exclusive.
	 *
	 * @param array $job Job description: download_url, download_token, result_url,
	 *                   restore_id, rewrite_urls, scope, files_mode,
	 *                   ciphertext_sha256, size_bytes.
	 * @return bool True if the lock was acquired.
	 */
	public static function try_start( array $job ) {
		if ( Backup_Status::is_running() ) {
			return false;
		}

		$status = array(
			'restore_id'  => isset( $job['restore_id'] ) ? (int) $job['restore_id'] : 0,
			'step'        => self::STEP_STARTING,
			'started_at'  => time(),
			'updated_at'  => time(),
			'job'         => $job,
			'work_dir'    => '',
			'cursor'      => array(),
			'report'      => array(),
			'error'       => '',
			'log'         => array(),
			'log_dropped' => 0,
		);

		// add_option() is a no-op (returns false) when the row already exists —
		// the same atomic "insert if absent" trick WP core relies on elsewhere
		// as a poor-man's mutex, since two competing requests cannot both win it.
		if ( add_option( self::OPTION, $status, '', false ) ) {
			self::begin_tick( array() );
			return true;
		}

		if ( self::is_running() ) {
			return false;
		}

		update_option( self::OPTION, $status, false );
		self::begin_tick( array() );
		return true;
	}

	/**
	 * Start (or resume) a tick: reset the wall-clock budget and adopt the log
	 * lines earlier ticks recorded, so the log reads as one run rather than
	 * restarting at every resumption.
	 *
	 * @param array $lines Log lines carried over from the stored status.
	 */
	public static function begin_tick( array $lines ) {
		self::$tick_started = microtime( true );
		self::$lines        = $lines;
		self::$bytes        = 0;
		foreach ( $lines as $line ) {
			self::$bytes += strlen( (string) $line );
		}
	}

	/**
	 * Whether this tick has used its wall-clock budget and should save its
	 * cursor and hand over.
	 *
	 * @return bool
	 */
	public static function tick_expired() {
		if ( self::$tick_started <= 0 ) {
			return false;
		}
		return ( microtime( true ) - self::$tick_started ) >= self::TICK_BUDGET;
	}

	/**
	 * Merge fields into the current status. No-op once a terminal step has been
	 * reached: a killed tick's late write must not resurrect a run that
	 * something else already resolved.
	 *
	 * @param array $fields Fields to overwrite.
	 */
	public static function update( array $fields ) {
		$status = self::get();
		if ( null === $status || in_array( $status['step'], self::TERMINAL_STEPS, true ) ) {
			return;
		}

		$status                = array_merge( $status, $fields );
		$status['updated_at']  = time();
		$status['log']         = self::$lines;
		$status['log_dropped'] = self::$dropped;
		update_option( self::OPTION, $status, false );
	}

	/**
	 * Record the cursor for the current step and touch `updated_at`, so the
	 * next tick knows where to resume and the hub can tell a slow restore from
	 * a dead one.
	 *
	 * @param string $step   Step the cursor belongs to.
	 * @param array  $cursor Step-specific resumption state.
	 */
	public static function save_cursor( $step, array $cursor ) {
		self::update(
			array(
				'step'   => $step,
				'cursor' => $cursor,
			)
		);
		self::arm_watchdog();
	}

	/**
	 * Ensure a resumption event is scheduled ahead of this run.
	 *
	 * This is what makes a hard kill survivable: the dying process cannot
	 * reschedule itself, so the event has to already exist. Re-armed on every
	 * cursor save, and cleared when the run reaches a terminal step.
	 */
	public static function arm_watchdog() {
		if ( wp_next_scheduled( Restore_Manager::CRON_HOOK_RESUME ) ) {
			return;
		}
		wp_schedule_single_event( time() + self::WATCHDOG_DELAY, Restore_Manager::CRON_HOOK_RESUME );
	}

	/**
	 * Remove any pending resumption event (the run is finished, one way or the
	 * other).
	 */
	public static function disarm_watchdog() {
		$next = wp_next_scheduled( Restore_Manager::CRON_HOOK_RESUME );
		while ( $next ) {
			wp_unschedule_event( $next, Restore_Manager::CRON_HOOK_RESUME );
			$next = wp_next_scheduled( Restore_Manager::CRON_HOOK_RESUME );
		}
	}

	/**
	 * Mark the run finished. `$report` is the same structure the hub receives.
	 *
	 * @param array $report Final report.
	 */
	public static function finish( array $report ) {
		self::update(
			array(
				'step'   => self::STEP_DONE,
				'report' => $report,
				'error'  => '',
			)
		);
		self::disarm_watchdog();
	}

	/**
	 * Mark the run failed.
	 *
	 * @param string $error  Human-readable reason.
	 * @param array  $report Partial report, if there is one worth keeping.
	 */
	public static function fail( $error, array $report = array() ) {
		self::update(
			array(
				'step'   => self::STEP_FAILED,
				'error'  => (string) $error,
				'report' => $report,
			)
		);
		self::disarm_watchdog();
	}

	/**
	 * Append a log line, prefixed with seconds elapsed in this tick.
	 *
	 * Never throws — logging must not be able to break the restore it describes.
	 *
	 * @param string $message One line of plain text.
	 */
	public static function log( $message ) {
		try {
			$elapsed = self::$tick_started > 0 ? microtime( true ) - self::$tick_started : 0;
			$line    = sprintf( '[%8.2fs] %s', $elapsed, (string) $message );

			self::$lines[] = $line;
			self::$bytes  += strlen( $line );

			$count = count( self::$lines );
			while ( $count > self::MAX_LOG_LINES || self::$bytes > self::MAX_LOG_BYTES ) {
				$removed = array_shift( self::$lines );
				if ( null === $removed ) {
					break;
				}
				--$count;
				self::$bytes -= strlen( (string) $removed );
				++self::$dropped;
			}
		} catch ( \Throwable $e ) {
			return;
		}
	}

	/**
	 * The kept log lines, oldest first, with a marker when earlier ones were
	 * dropped.
	 *
	 * @return array
	 */
	public static function log_lines() {
		if ( self::$dropped > 0 ) {
			return array_merge(
				array( sprintf( '… %d earlier lines dropped to bound the log …', self::$dropped ) ),
				self::$lines
			);
		}
		return self::$lines;
	}

	/**
	 * The current (or most recently finished) status, including internal-only
	 * fields (the download bearer token, the server's absolute working path).
	 * For anything leaving this plugin use get_public().
	 *
	 * @return array|null
	 */
	public static function get() {
		$status = get_option( self::OPTION );
		return is_array( $status ) ? $status : null;
	}

	/**
	 * The current/last status with internal-only fields stripped, safe to hand
	 * to the hub or the admin's browser: neither needs the restore bearer token
	 * or an absolute filesystem path, and neither should see them.
	 *
	 * @return array|null
	 */
	public static function get_public() {
		$status = self::get();
		if ( null === $status ) {
			return null;
		}

		$job = isset( $status['job'] ) && is_array( $status['job'] ) ? $status['job'] : array();
		unset( $status['job'], $status['work_dir'] );

		// The *shape* of the job is useful to the hub (what was asked for);
		// the credentials in it are not.
		$status['scope']      = isset( $job['scope'] ) ? $job['scope'] : '';
		$status['files_mode'] = isset( $job['files_mode'] ) ? $job['files_mode'] : '';
		$status['log']        = self::stored_log( $status );

		return $status;
	}

	/**
	 * Log lines as stored, with the dropped-lines marker applied.
	 *
	 * @param array $status A status array as returned by get().
	 * @return array
	 */
	public static function stored_log( array $status ) {
		$lines   = isset( $status['log'] ) && is_array( $status['log'] ) ? $status['log'] : array();
		$dropped = isset( $status['log_dropped'] ) ? (int) $status['log_dropped'] : 0;
		if ( $dropped > 0 ) {
			return array_merge(
				array( sprintf( '… %d earlier lines dropped to bound the log …', $dropped ) ),
				$lines
			);
		}
		return $lines;
	}

	/**
	 * Whether a restore is genuinely in progress right now: a non-terminal step
	 * updated recently enough not to be presumed crashed.
	 *
	 * @return bool
	 */
	public static function is_running() {
		$status = self::get();
		if ( null === $status || in_array( $status['step'], self::TERMINAL_STEPS, true ) ) {
			return false;
		}
		return ( time() - (int) $status['updated_at'] ) <= self::STALE_TTL;
	}

	/**
	 * Remove the stored status entirely (used on uninstall).
	 */
	public static function purge() {
		delete_option( self::OPTION );
	}

	/**
	 * Human-readable label for a step (mirrors Backup_Status::label()).
	 *
	 * @param string $step One of the STEP_* constants.
	 * @return string
	 */
	public static function label( $step ) {
		$labels = array(
			self::STEP_STARTING  => __( 'Starting…', 'bulwarden' ),
			self::STEP_CHECKING  => __( 'Checking this site can be restored…', 'bulwarden' ),
			self::STEP_DOWNLOAD  => __( 'Downloading the backup…', 'bulwarden' ),
			self::STEP_DECRYPT   => __( 'Decrypting…', 'bulwarden' ),
			self::STEP_DATABASE  => __( 'Restoring the database…', 'bulwarden' ),
			self::STEP_FILES     => __( 'Restoring files…', 'bulwarden' ),
			self::STEP_URLS      => __( 'Rewriting URLs…', 'bulwarden' ),
			self::STEP_FINISHING => __( 'Finishing up…', 'bulwarden' ),
			self::STEP_DONE      => __( 'Completed', 'bulwarden' ),
			self::STEP_FAILED    => __( 'Failed', 'bulwarden' ),
		);
		return isset( $labels[ $step ] ) ? $labels[ $step ] : $step;
	}
}
