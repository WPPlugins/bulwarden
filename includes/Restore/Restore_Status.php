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
	 * 25 since 1.54.0 (it was 90). Shared hosts that end a PHP process after
	 * about a minute exist (umtrans.eu on IONOS killed every backup ~65 s in,
	 * whatever it was doing), and a tick that is always killed before its
	 * budget runs out never saves the cursor that would let the next one get
	 * further — the watchdog then restarts the same work for ever. The old
	 * reason for staying above `WP_CRON_LOCK_TIMEOUT` (60s) is gone:
	 * `Restore_Manager::kick_cron()` treats a lock this tick inherited as its
	 * own. Same figure as `Backup_Manager::TICK_BUDGET`.
	 */
	const TICK_BUDGET = 25;

	/**
	 * How far ahead the watchdog resumption event is kept scheduled. If the
	 * process dies without pausing, this is what picks the job back up.
	 */
	const WATCHDOG_DELAY = 180;

	/**
	 * The two resumption events, told apart by their arguments.
	 *
	 * Both fire `Restore_Manager::CRON_HOOK_RESUME`. They need different
	 * arguments because WordPress refuses to schedule a single event within ten
	 * minutes of an identical one (same hook, same args) — so with the watchdog
	 * sitting three minutes ahead, the "come back now" event a pausing tick
	 * asked for was silently dropped, and every tick was followed by ninety
	 * seconds of waiting for the watchdog, and then for something to spawn
	 * wp-cron at all. With distinct args they coexist: the prompt one runs the
	 * next tick immediately, the watchdog stays ahead in case that tick dies.
	 */
	const ARGS_WATCHDOG = array( 'watchdog' );
	const ARGS_NOW      = array( 'now' );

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
	 * The working steps, in the order a run walks them. `starting` is not in it
	 * — that is the state before the first step, not a step — and neither are
	 * the terminal two.
	 *
	 * This is the list the hub draws: every step of a restore is shown from the
	 * first tick, including the ones that will be skipped, because an agency
	 * watching a restore needs to know what is *going* to happen as much as what
	 * already has. Keep it in the same order as `Restore_Manager::before()`'s
	 * rank map — the two describe one sequence and a disagreement between them
	 * would show as a step that never finishes.
	 */
	const STEP_ORDER = array(
		self::STEP_CHECKING,
		self::STEP_DOWNLOAD,
		self::STEP_DECRYPT,
		self::STEP_DATABASE,
		self::STEP_FILES,
		self::STEP_URLS,
		self::STEP_FINISHING,
	);

	/**
	 * Why a step will not run. Machine-readable on purpose: the hub renders the
	 * sentence, in the *agency's* language, which is not this site's.
	 *
	 * - `database_only`  — a database-scoped restore never touches a file.
	 * - `not_requested`  — the agency turned the address rewrite off.
	 * - `no_addresses`   — the rewrite was asked for and the backup's recorded
	 *                      address already matches this site's, so there is
	 *                      nothing to replace.
	 * - `unknown_addresses` — the rewrite was asked for and this site's *own*
	 *                      address was never recorded, so there was nothing to
	 *                      rewrite to. Kept apart from `no_addresses` because
	 *                      they are opposite facts: one says the site is already
	 *                      addressed correctly, the other that nobody could tell.
	 *                      See `Restore_Manager::rewrite_pairs()`.
	 *
	 * A step skipped for a reason the hub has never heard of still renders as
	 * skipped; only the sentence goes generic.
	 */
	const SKIP_DATABASE_ONLY     = 'database_only';
	const SKIP_NOT_REQUESTED     = 'not_requested';
	const SKIP_NO_ADDRESSES      = 'no_addresses';
	const SKIP_UNKNOWN_ADDRESSES = 'unknown_addresses';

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
	 * The status this process last read or wrote. What `write()` carries on
	 * from when the row itself has been swapped away by the import.
	 *
	 * @var array|null
	 */
	private static $current = null;

	/**
	 * Claim the "this site is busy with its own data" lock and write a fresh
	 * status carrying everything a resumption needs.
	 *
	 * Refuses when a restore is genuinely still in progress, or when a backup is
	 * — the two are mutually exclusive.
	 *
	 * @param array $job Job description: download_url, download_token, result_url,
	 *                   restore_id, rewrite_urls, scope, files_mode, prefix_mode,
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
			// Per-step figures, keyed by step: when it began and ended, how far
			// through it got, and the counters that step measures itself in.
			// Seeded with whatever this job already rules out, so the hub can
			// draw a database-only restore's file step as *skipped* from the
			// first tick rather than as a step that is about to happen. The
			// alternative — showing it pending and silently never running it —
			// is the same failure as rendering "we could not look" as "nothing
			// found", one step down.
			'progress'    => self::planned_skips( $job ),
			// Which step a failed run was on when it failed. Recorded because
			// `step` itself becomes `failed`, and "the restore failed" is a much
			// less useful thing to tell an agency than "the restore failed while
			// writing files back".
			'failed_step' => '',
			'report'      => array(),
			'error'       => '',
			'log'         => array(),
			'log_dropped' => 0,
		);

		// add_option() is a no-op (returns false) when the row already exists --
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
	 * Microtime this tick began, or 0.0 outside one.
	 *
	 * Read by `Restore_Manager::kick_cron()`, which uses it to tell the
	 * `doing_cron` lock this tick inherited from the `wp-cron.php` run it is
	 * executing inside — replaceable, whatever its age — from one another
	 * process took while this tick was working, which is not.
	 *
	 * @return float
	 */
	public static function tick_started() {
		return self::$tick_started;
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
		return ( microtime( true ) - self::$tick_started ) >= self::tick_budget();
	}

	/**
	 * The tick budget in seconds. `BULW_RESTORE_TICK_BUDGET` overrides it so a
	 * multi-tick restore can be produced on a small lab site — the resumption
	 * paths are otherwise only ever exercised by a site large enough to need
	 * them, which is the site nobody wants to debug on.
	 *
	 * @return int
	 */
	public static function tick_budget() {
		if ( defined( 'BULW_RESTORE_TICK_BUDGET' ) && (int) BULW_RESTORE_TICK_BUDGET > 0 ) {
			return (int) BULW_RESTORE_TICK_BUDGET;
		}
		return self::TICK_BUDGET;
	}

	/**
	 * Merge fields into the current status. No-op once a terminal step has been
	 * reached: a killed tick's late write must not resurrect a run that
	 * something else already resolved.
	 *
	 * @param array $fields Fields to overwrite.
	 */
	public static function update( array $fields ) {
		self::write( $fields );
	}

	/**
	 * The one writer. Merges fields into the stored status and, when a step is
	 * named, merges `$progress` into that step's entry in the same pass — one
	 * option write rather than two, since a progress tick already happens every
	 * few hundred statements on a large import.
	 *
	 * No-op once a terminal step has been reached, for `update()`'s reason: a
	 * killed tick's late write must not resurrect a run something else resolved.
	 *
	 * @param array  $fields   Fields to overwrite on the status.
	 * @param string $step     Step the progress belongs to, or '' for none.
	 * @param array  $progress Progress fields to merge into that step's entry.
	 */
	private static function write( array $fields, $step = '', array $progress = array() ) {
		// Ask the table, not the cache. The row this writes can vanish under a
		// running tick: the import swaps the restored options table into place
		// and the dumper leaves this row out of every dump on purpose. With the
		// cached copy still answering, `update_option()` then ran an UPDATE
		// that matched no row, returned false, and every cursor save from the
		// swap onward was silently lost — the next tick found no status at all
		// and quietly stopped. Reading from the table lets `update_option()`
		// notice the row is gone and recreate it.
		wp_cache_delete( self::OPTION, 'options' );

		$status = self::get();
		if ( null === $status ) {
			// Gone from the table. What this process last read or wrote is the
			// run in progress, and is what carries on; a process that never
			// held a status has nothing to write.
			if ( null === self::$current ) {
				return;
			}
			$status = self::$current;
		}
		if ( in_array( $status['step'], self::TERMINAL_STEPS, true ) ) {
			return;
		}

		if ( '' !== $step ) {
			$fields['progress'] = self::merged_progress( $status, $step, $progress );
		}

		$status                = array_merge( $status, $fields );
		$status['updated_at']  = time();
		$status['log']         = self::$lines;
		$status['log_dropped'] = self::$dropped;
		self::$current         = $status;
		update_option( self::OPTION, $status, false );
	}

	/**
	 * Put the run's own state back after the import swapped the options table.
	 *
	 * Three things in that table belonged to this run and are now the backup's:
	 * this status row (absent from every dump on purpose), the cron array
	 * holding the resumption events, and the transient wp-cron uses as its
	 * lock. Every cache still describes the table that was just retired, so
	 * they are dropped first — a persistent object cache would otherwise keep
	 * answering `get_option()` with rows that no longer exist, for the whole
	 * site, not only for this class.
	 */
	public static function after_options_swap() {
		wp_cache_flush();
		self::write( array() );
		self::arm_watchdog();
	}

	/**
	 * A step's progress entry, merged with what it already holds.
	 *
	 * @param array  $status Stored status.
	 * @param string $step   Step the entry belongs to.
	 * @param array  $fields Fields to merge in.
	 * @return array The whole progress map, with that entry updated.
	 */
	private static function merged_progress( array $status, $step, array $fields ) {
		$progress = isset( $status['progress'] ) && is_array( $status['progress'] ) ? $status['progress'] : array();
		$entry    = isset( $progress[ $step ] ) && is_array( $progress[ $step ] ) ? $progress[ $step ] : self::blank_entry();

		foreach ( $fields as $key => $value ) {
			// A phase that reports no total must never erase one already
			// recorded. `Url_Rewriter`'s final report carries its counters but
			// not the table count they are out of — it was recorded when the
			// step began and has not changed since — and a bar that dropped back
			// to "we cannot tell" as a step closed would read as the step going
			// backwards.
			if ( 'total' === $key && ! (int) $value && (int) $entry['total'] ) {
				continue;
			}
			$entry[ $key ] = $value;
		}

		$progress[ $step ] = $entry;
		return $progress;
	}

	/**
	 * A step's progress entry before anything has measured it.
	 *
	 * `total` of 0 means *not knowable*, never "nothing to do" — the hub shows
	 * such a step's figure without a percentage rather than drawing an empty
	 * bar, since a restore that cannot say how far through it is and one that
	 * has not started must not look the same.
	 *
	 * @return array
	 */
	private static function blank_entry() {
		return array(
			'started_at'  => time(),
			'finished_at' => 0,
			'done'        => 0,
			'total'       => 0,
			'unit'        => '',
			// Whether `total` is a close approximation rather than a measured
			// fact. Only the decrypt step sets it: the plaintext size is not
			// knowable until the archive exists, and the ciphertext it comes
			// from is within a fraction of a percent of it.
			'estimated'   => false,
			'skipped'     => '',
			'detail'      => array(),
		);
	}

	/**
	 * The steps this job already rules out, as progress entries marked skipped.
	 *
	 * Written at `try_start()` so a database-only restore's file step reads as
	 * *skipped* from the first tick rather than as one that is about to happen.
	 *
	 * @param array $job Job description.
	 * @return array
	 */
	private static function planned_skips( array $job ) {
		$skipped = array();

		if ( isset( $job['scope'] ) && Restore_Manager::SCOPE_DATABASE === $job['scope'] ) {
			$skipped[ self::STEP_FILES ] = self::SKIP_DATABASE_ONLY;
		}
		if ( empty( $job['rewrite_urls'] ) ) {
			$skipped[ self::STEP_URLS ] = self::SKIP_NOT_REQUESTED;
		}

		$progress = array();
		foreach ( $skipped as $step => $reason ) {
			$progress[ $step ] = array_merge(
				self::blank_entry(),
				array(
					// Never began, so it has no start time to report; a step
					// that was skipped took no time rather than all of it.
					'started_at' => 0,
					'skipped'    => $reason,
				)
			);
		}
		return $progress;
	}

	/**
	 * Enter a step: record it as current and stamp its start time.
	 *
	 * Idempotent, which matters because a resumed tick re-enters whichever step
	 * it stopped in — `started_at` survives the merge, so "how long has this
	 * step been going" measures the whole step and not the current tick.
	 *
	 * @param string $step     Step being entered.
	 * @param array  $progress Anything already known about its size.
	 */
	public static function begin_step( $step, array $progress = array() ) {
		self::write( array( 'step' => $step ), $step, $progress );
		self::arm_watchdog();
	}

	/**
	 * Mark a step finished, with its final figures.
	 *
	 * @param string $step     Step that completed.
	 * @param array  $progress Final figures for it.
	 */
	public static function finish_step( $step, array $progress = array() ) {
		$progress['finished_at'] = time();
		self::write( array(), $step, $progress );
	}

	/**
	 * Mark a step as one this run will not perform, and why.
	 *
	 * @param string $step   Step being skipped.
	 * @param string $reason One of the SKIP_* reasons.
	 */
	public static function skip_step( $step, $reason ) {
		self::write(
			array(),
			$step,
			array(
				'skipped'     => (string) $reason,
				'started_at'  => 0,
				'finished_at' => time(),
			)
		);
	}

	/**
	 * Record the cursor for the current step and touch `updated_at`, so the
	 * next tick knows where to resume and the hub can tell a slow restore from
	 * a dead one.
	 *
	 * @param string $step     Step the cursor belongs to.
	 * @param array  $cursor   Step-specific resumption state.
	 * @param array  $progress The same moment expressed for a reader: how far
	 *                         through this step, in whatever unit it counts in.
	 *                         The cursor itself is never shown — it holds
	 *                         temporary table names and the whole table list,
	 *                         which is resumption state and not a progress bar.
	 */
	public static function save_cursor( $step, array $cursor, array $progress = array() ) {
		self::write(
			array(
				'step'   => $step,
				'cursor' => $cursor,
			),
			$step,
			$progress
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
		if ( wp_next_scheduled( Restore_Manager::CRON_HOOK_RESUME, self::ARGS_WATCHDOG ) ) {
			return;
		}
		wp_schedule_single_event( time() + self::WATCHDOG_DELAY, Restore_Manager::CRON_HOOK_RESUME, self::ARGS_WATCHDOG );
	}

	/**
	 * Ask for the next tick right away, alongside the watchdog rather than
	 * instead of it. See `ARGS_NOW` for why the two must carry different
	 * arguments.
	 */
	public static function schedule_resume_now() {
		wp_schedule_single_event( time(), Restore_Manager::CRON_HOOK_RESUME, self::ARGS_NOW );
	}

	/**
	 * Remove every pending resumption event (the run is finished, one way or
	 * the other) — both kinds, and the argument-less one earlier releases
	 * scheduled.
	 */
	public static function disarm_watchdog() {
		foreach ( array( self::ARGS_WATCHDOG, self::ARGS_NOW, array() ) as $args ) {
			$next = wp_next_scheduled( Restore_Manager::CRON_HOOK_RESUME, $args );
			while ( $next ) {
				wp_unschedule_event( $next, Restore_Manager::CRON_HOOK_RESUME, $args );
				$next = wp_next_scheduled( Restore_Manager::CRON_HOOK_RESUME, $args );
			}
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
				'step'     => self::STEP_DONE,
				'report'   => $report,
				'error'    => '',
				// Everything that got as far as being begun is finished, by
				// definition of having reached this line. Stamping it here is
				// what lets a finished restore's timeline still say how long
				// each of its steps took.
				'progress' => self::closed_progress(),
			)
		);
		self::disarm_watchdog();
	}

	/**
	 * The progress map with an end time on every step that has begun and not
	 * already ended. Skipped steps are left exactly as they are.
	 *
	 * @return array
	 */
	private static function closed_progress() {
		$status   = self::get();
		$progress = ( null !== $status && isset( $status['progress'] ) && is_array( $status['progress'] ) )
			? $status['progress']
			: array();

		foreach ( $progress as $step => $entry ) {
			if ( is_array( $entry ) && empty( $entry['finished_at'] ) && empty( $entry['skipped'] ) ) {
				$progress[ $step ]['finished_at'] = time();
			}
		}
		return $progress;
	}

	/**
	 * Mark the run failed.
	 *
	 * @param string $error  Human-readable reason.
	 * @param array  $report Partial report, if there is one worth keeping.
	 */
	public static function fail( $error, array $report = array() ) {
		// Read before the write, because the write is what destroys it: `step`
		// becomes `failed`, and "the restore failed" is a far less useful thing
		// to hand an agency than "it failed while writing the files back".
		$status = self::get();
		$where  = ( null !== $status && isset( $status['step'] ) ) ? (string) $status['step'] : '';

		self::update(
			array(
				'step'        => self::STEP_FAILED,
				'failed_step' => in_array( $where, self::TERMINAL_STEPS, true ) ? '' : $where,
				'error'       => (string) $error,
				'report'      => $report,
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
		if ( ! is_array( $status ) ) {
			return null;
		}
		self::$current = $status;
		return $status;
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

		$job   = isset( $status['job'] ) && is_array( $status['job'] ) ? $status['job'] : array();
		$steps = self::steps_from( $status );

		// `cursor` and `progress` go with them, for different reasons. The
		// cursor is resumption state — temporary table names, the completed
		// list, the kept error strings — which says nothing a reader wants and
		// whose shape is free to change; `progress` is the same figures `steps`
		// presents in order, and two spellings of one fact on the wire is how
		// the two drift apart.
		unset( $status['job'], $status['work_dir'], $status['work_tag'], $status['cursor'], $status['progress'] );

		// The *shape* of the job is useful to the hub (what was asked for);
		// the credentials in it are not.
		$status['scope']        = isset( $job['scope'] ) ? $job['scope'] : '';
		$status['files_mode']   = isset( $job['files_mode'] ) ? $job['files_mode'] : '';
		$status['prefix_mode']  = isset( $job['prefix_mode'] ) ? $job['prefix_mode'] : '';
		$status['safe_boot']    = ! empty( $job['safe_boot'] );
		$status['rewrite_urls'] = ! empty( $job['rewrite_urls'] );
		$status['steps']        = $steps;
		$status['log']          = self::stored_log( $status );

		return $status;
	}

	/**
	 * Every step of the run, in order, each with its state and its figures.
	 *
	 * This is what the hub draws. It lists the whole sequence from the first
	 * tick — including the steps still to come and the ones that will never run
	 * — because an agency watching a restore of a live site is asking "what is
	 * left", and a list that grows a step at a time answers only "what has
	 * happened". A step carries:
	 *
	 * - `step`        one of the STEP_* ids (the hub holds the wording).
	 * - `state`       pending | running | done | skipped | failed.
	 * - `skipped`     why, when it is skipped; '' otherwise.
	 * - `started_at`  / `finished_at`, unix seconds, 0 when not applicable.
	 * - `done`/`total`/`unit`  how far, in what. `total` 0 means *not knowable*.
	 * - `estimated`   `total` is close but not measured.
	 * - `detail`      the counters that step is really measured in.
	 *
	 * @param array $status A status array as returned by get().
	 * @return array
	 */
	private static function steps_from( array $status ) {
		$progress  = isset( $status['progress'] ) && is_array( $status['progress'] ) ? $status['progress'] : array();
		$current   = isset( $status['step'] ) ? (string) $status['step'] : self::STEP_STARTING;
		$failed_at = isset( $status['failed_step'] ) ? (string) $status['failed_step'] : '';
		$failed    = self::STEP_FAILED === $current;
		$live      = self::live_bytes( $status );

		$rank = array_flip( self::STEP_ORDER );
		$at   = isset( $rank[ $current ] ) ? $rank[ $current ] : -1;

		$steps = array();
		foreach ( self::STEP_ORDER as $i => $step ) {
			$entry = isset( $progress[ $step ] ) && is_array( $progress[ $step ] )
				? array_merge( self::blank_entry(), $progress[ $step ] )
				: null;

			// Download and decrypt each block inside a single tick and save no
			// cursor while they do, so their only honest progress figure is the
			// size of the file they are writing, read as the hub asks. Applied
			// only while the step is open — the blob is deleted once it has been
			// decrypted, and a finished step must not report its bytes going
			// back to zero.
			if ( null !== $entry && ! $entry['finished_at'] && isset( $live[ $step ] ) ) {
				$entry = array_merge( $entry, $live[ $step ] );
			}

			if ( null !== $entry && '' !== $entry['skipped'] ) {
				$state = 'skipped';
			} elseif ( $failed && $step === $failed_at ) {
				$state = 'failed';
			} elseif ( null !== $entry && $entry['finished_at'] ) {
				$state = 'done';
			} elseif ( $step === $current ) {
				$state = 'running';
			} elseif ( $at >= 0 && $i < $at ) {
				// Passed without leaving an entry. Nothing does that today, but
				// a step that ran is not a step that is pending.
				$state = 'done';
			} else {
				$state = 'pending';
			}

			$steps[] = array_merge(
				array(
					'step'  => $step,
					'state' => $state,
				),
				null === $entry ? self::blank_entry_public() : self::entry_public( $entry )
			);
		}

		return $steps;
	}

	/**
	 * A step nothing has measured yet, as it leaves the site.
	 *
	 * @return array
	 */
	private static function blank_entry_public() {
		$entry               = self::blank_entry();
		$entry['started_at'] = 0;
		return self::entry_public( $entry );
	}

	/**
	 * One progress entry, typed for the wire.
	 *
	 * @param array $entry Internal entry.
	 * @return array
	 */
	private static function entry_public( array $entry ) {
		return array(
			'started_at'  => (int) $entry['started_at'],
			'finished_at' => (int) $entry['finished_at'],
			'done'        => (int) $entry['done'],
			'total'       => (int) $entry['total'],
			'unit'        => (string) $entry['unit'],
			'estimated'   => (bool) $entry['estimated'],
			'skipped'     => (string) $entry['skipped'],
			'detail'      => is_array( $entry['detail'] ) ? $entry['detail'] : array(),
		);
	}

	/**
	 * Byte counts read off the working directory, for the steps that have no
	 * cursor to report one.
	 *
	 * `Downloader::download()` is a single blocking `wp_remote_get()` streaming
	 * to a file, and `Cipher::decrypt_file()` is a single pass over that file:
	 * both can run for many minutes on a large site without the process doing
	 * the work being in any position to write a progress figure down. What it
	 * *is* doing is growing a file, and this request — a separate PHP process,
	 * since WordPress holds no session lock — can simply look at it.
	 *
	 * @param array $status Stored status.
	 * @return array Keyed by step.
	 */
	private static function live_bytes( array $status ) {
		$work = isset( $status['work_dir'] ) ? (string) $status['work_dir'] : '';
		if ( '' === $work || ! is_dir( $work ) ) {
			return array();
		}

		$job      = isset( $status['job'] ) && is_array( $status['job'] ) ? $status['job'] : array();
		$declared = isset( $job['size_bytes'] ) ? (int) $job['size_bytes'] : 0;
		$blob     = self::file_size( $work . '/' . Restore_Manager::work_file( $status, 'blob' ) );
		$archive  = self::file_size( $work . '/' . Restore_Manager::work_file( $status, 'archive' ) );

		return array(
			self::STEP_DOWNLOAD => array(
				'done'  => $blob,
				// What the hub said it stored. 0 when this hub sent no size,
				// which is "no opinion" and not "an empty file" — the same
				// asymmetry as the digest it travels beside.
				'total' => $declared,
				'unit'  => 'bytes',
			),
			// The plaintext size cannot be known before the archive exists, and
			// the ciphertext it is being read from is within a fraction of a
			// percent of it (secretstream adds one tag per 64 KB chunk).
			// Reported as an estimate rather than withheld: a step with no
			// figure at all is the one an operator assumes has hung.
			self::STEP_DECRYPT  => array(
				'done'      => $archive,
				'total'     => $blob > 0 ? $blob : $declared,
				'unit'      => 'bytes',
				'estimated' => true,
			),
		);
	}

	/**
	 * Size of a file right now, or 0.
	 *
	 * `clearstatcache()` first, and that is the whole reason this is a helper:
	 * PHP caches `filesize()` per request, so a handler that asked twice would
	 * be told the same number by its own cache while the file grew.
	 *
	 * @param string $path Absolute path.
	 * @return int
	 */
	private static function file_size( $path ) {
		clearstatcache( true, $path );
		$size = @filesize( $path ); // phpcs:ignore WordPress.PHP.NoSilencedErrors.Discouraged -- a file that does not exist yet is the normal case here, not an error.
		return is_int( $size ) && $size > 0 ? $size : 0;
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
