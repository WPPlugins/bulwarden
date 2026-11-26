<?php
/**
 * Persists the live status of a backup currently being built/uploaded, plus
 * the outcome of the most recently finished run, so both the admin (Settings
 * screen) and the hub (`GET /jgm/v1/backup`) can see progress without waiting
 * for the final upload/failure callback. Deliberately not part of
 * `bulw_settings` (Support\Settings_Store) — that option is deep-merged
 * configuration, and this is high-churn, ephemeral run state.
 *
 * This also doubles as the mutex that keeps only one backup running at a
 * time: `try_start()` is the sole way a run is allowed to begin. And it
 * carries the "Cancel backup" button's request_cancel() flag plus the
 * upload_url/token/work_dir a cancellation needs, so cancelling doesn't
 * depend on the (possibly wedged) background process ever noticing.
 *
 * @package JGMaintenance
 */

namespace JGMaintenance\Backup;

defined( 'ABSPATH' ) || exit;

/**
 * Reads/writes the single in-progress-or-last-run backup status.
 */
class Backup_Status {

	/** Option holding the current/last backup status. */
	const OPTION = 'bulw_backup_status';

	/**
	 * How long a non-terminal status can go without a progress update before
	 * it's treated as abandoned. A crashed run (host-killed process, raw PHP
	 * fatal that bypasses Backup_Manager's own catch) must not block every
	 * future backup forever just because it never reached a terminal step.
	 */
	const STALE_TTL = HOUR_IN_SECONDS;

	const STEP_STARTING   = 'starting';
	const STEP_DUMPING_DB = 'dumping_database';
	const STEP_ARCHIVING  = 'archiving_files';
	const STEP_ENCRYPTING = 'encrypting';
	const STEP_UPLOADING  = 'uploading';
	const STEP_DONE       = 'done';
	const STEP_FAILED     = 'failed';
	const STEP_CANCELLED  = 'cancelled';

	/** Steps that mean "nothing is currently running". */
	const TERMINAL_STEPS = array( self::STEP_DONE, self::STEP_FAILED, self::STEP_CANCELLED );

	/**
	 * Claim the "a backup is running" lock for $backup_id and write a fresh
	 * 'starting' status. Refuses only when an existing status is both
	 * non-terminal and fresh (i.e. genuinely still in progress); a stale
	 * status from a crashed run is silently reclaimed rather than left to
	 * block backups indefinitely.
	 *
	 * @param int    $backup_id  Hub-side backup id (0 if unknown).
	 * @param string $upload_url Absolute hub upload URL for this run (kept so
	 *                           a later "Cancel backup" click can report the
	 *                           cancellation without waiting for the run
	 *                           itself to notice).
	 * @param string $token      Single-use upload token for this run.
	 * @return bool True if the lock was acquired.
	 */
	public static function try_start( $backup_id, $upload_url = '', $token = '' ) {
		self::$cancel_seen = null;

		// A restore holds the same conceptual lock: "this site is busy with its
		// own data". A backup taken while one is in flight dumps a half-restored
		// database, encrypts it, uploads it, and the hub stores it as a good
		// backup — indistinguishable from a healthy one until somebody restores
		// it. Checked here because this is the one place every backup entry point
		// must pass through.
		if ( \JGMaintenance\Restore\Restore_Status::is_running() ) {
			return false;
		}

		$status = array(
			'backup_id'        => (int) $backup_id,
			'step'             => self::STEP_STARTING,
			'started_at'       => time(),
			'updated_at'       => time(),
			'bytes_done'       => 0,
			'bytes_total'      => 0,
			'speed_bps'        => 0,
			'error'            => '',
			'cancel_requested' => false,
			'work_dir'         => '',
			'upload_url'       => (string) $upload_url,
			'token'            => (string) $token,
		);

		// add_option() is a no-op (returns false) when the row already exists --
		// the same atomic "insert if absent" trick WP core relies on elsewhere
		// as a poor-man's mutex, since two competing requests can't both win it.
		if ( add_option( self::OPTION, $status, '', false ) ) {
			return true;
		}

		if ( self::is_running() ) {
			return false;
		}

		update_option( self::OPTION, $status, false );
		return true;
	}

	/**
	 * Merge fields into the current status (step transitions, progress ticks).
	 * No-op if no status is recorded — should not happen once try_start() has
	 * run, but a stray cron/callback firing after purge() must not resurrect
	 * one. Also a no-op once the status has reached a terminal step: a
	 * cancelled (or otherwise finished) run's own background process may still
	 * be mid-flight and unaware for a few seconds, and a late progress tick
	 * from it must not resurrect a "running" status out from under whatever
	 * already resolved it (the admin's "Cancel backup" click, most notably).
	 *
	 * @param array $fields Fields to overwrite.
	 */
	public static function update( array $fields ) {
		$status = self::get_fresh();
		if ( null === $status || in_array( $status['step'], self::TERMINAL_STEPS, true ) ) {
			return;
		}
		$status               = array_merge( $status, $fields );
		$status['updated_at'] = time();
		update_option( self::OPTION, $status, false );
	}

	/**
	 * Mark the run finished successfully.
	 *
	 * @param int $size Final encrypted backup size, in bytes.
	 */
	public static function finish( $size ) {
		self::update(
			array(
				'step'        => self::STEP_DONE,
				'bytes_done'  => (int) $size,
				'bytes_total' => (int) $size,
				'speed_bps'   => 0,
				'error'       => '',
			)
		);
	}

	/**
	 * Mark the run failed.
	 *
	 * @param string $error Human-readable reason.
	 */
	public static function fail( $error ) {
		self::update(
			array(
				'step'      => self::STEP_FAILED,
				'speed_bps' => 0,
				'error'     => (string) $error,
			)
		);
	}

	/**
	 * Mark the run cancelled. Called both by the admin's "Cancel backup"
	 * click (immediately, so the UI reflects it without waiting) and by
	 * Backup_Manager's own catch block if the run notices the request itself
	 * and unwinds cleanly — safe to call from both, or twice: update()'s
	 * terminal-step guard makes the second call a no-op.
	 */
	public static function cancel() {
		self::update(
			array(
				'step'      => self::STEP_CANCELLED,
				'speed_bps' => 0,
				'error'     => __( 'Cancelled by admin.', 'bulwarden' ),
			)
		);
	}

	/**
	 * Flag the running backup for cooperative cancellation. Checked by
	 * Backup_Manager's progress-reporting closures (and at phase boundaries),
	 * so a run notices within a few seconds and unwinds itself rather than
	 * the only sign of cancellation being the admin's own cleanup.
	 */
	public static function request_cancel() {
		self::$cancel_seen = null;
		self::update( array( 'cancel_requested' => true ) );
	}

	/**
	 * Whether the running backup has been flagged for cancellation.
	 *
	 * @return bool
	 */
	public static function is_cancel_requested() {
		// Read fresh (see get_fresh()), at most once a second: this runs from
		// every progress callback, and a cancel noticed a second late costs
		// nothing.
		$now = microtime( true );
		if ( null === self::$cancel_seen || $now - self::$cancel_checked_at >= 1.0 ) {
			$status                  = self::get_fresh();
			self::$cancel_seen       = is_array( $status ) && ! empty( $status['cancel_requested'] );
			self::$cancel_checked_at = $now;
		}
		return self::$cancel_seen;
	}

	/**
	 * Last answer of is_cancel_requested(), and when it was read.
	 *
	 * @var bool|null
	 */
	private static $cancel_seen = null;

	/**
	 * When is_cancel_requested() last read the database (microtime()).
	 *
	 * @var float
	 */
	private static $cancel_checked_at = 0.0;

	/**
	 * The current (or most recently finished) status, or null if no backup has
	 * ever run on this site. Includes internal-only fields (the upload bearer
	 * token, the server's absolute working-directory path) — for anything
	 * exposed outside this plugin (the hub, the admin's browser), use
	 * get_public() instead.
	 *
	 * @return array|null
	 */
	public static function get() {
		$status = get_option( self::OPTION );
		return is_array( $status ) ? $status : null;
	}

	/**
	 * The status as the database holds it now, not as this request first read
	 * it (1.66.0).
	 *
	 * WordPress caches an option for the rest of the request after the first
	 * read, and a backup tick lives for up to TICK_BUDGET inside one wp-cron
	 * request. Read from that cache, a tick never saw the admin's cancel flag
	 * until its next request, and a checkpoint it wrote afterwards could put a
	 * non-terminal step back over the status the cancel had just closed. Every
	 * write, every "is a backup running?" and the cancel check read it fresh.
	 *
	 * @return array|null
	 */
	public static function get_fresh() {
		if ( function_exists( 'wp_cache_delete' ) ) {
			wp_cache_delete( self::OPTION, 'options' );
			wp_cache_delete( 'notoptions', 'options' );
		}
		return self::get();
	}

	/**
	 * The current/last status with internal-only fields stripped, safe to
	 * hand to the hub (`GET /jgm/v1/backup`) or the admin's browser (AJAX
	 * polling) — neither needs the upload bearer token or the server's
	 * absolute filesystem path, and shouldn't see them.
	 *
	 * @return array|null
	 */
	public static function get_public() {
		$status = self::get();
		if ( null === $status ) {
			return null;
		}
		unset( $status['upload_url'], $status['token'], $status['work_dir'], $status['cancel_requested'], $status['run_id'], $status['tick_mark'] );
		return $status;
	}

	/**
	 * Whether a backup is genuinely in progress right now: a non-terminal step
	 * that has also been updated recently enough not to be presumed crashed.
	 *
	 * @return bool
	 */
	public static function is_running() {
		$status = self::get_fresh();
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
	 * Human-readable label for a status step (mirrors Support\Audit_Log::label()).
	 *
	 * @param string $step One of the STEP_* constants.
	 * @return string
	 */
	public static function label( $step ) {
		$labels = array(
			self::STEP_STARTING   => __( 'Starting…', 'bulwarden' ),
			self::STEP_DUMPING_DB => __( 'Dumping the database…', 'bulwarden' ),
			self::STEP_ARCHIVING  => __( 'Archiving files…', 'bulwarden' ),
			self::STEP_ENCRYPTING => __( 'Encrypting…', 'bulwarden' ),
			self::STEP_UPLOADING  => __( 'Uploading to your provider…', 'bulwarden' ),
			self::STEP_DONE       => __( 'Completed', 'bulwarden' ),
			self::STEP_FAILED     => __( 'Failed', 'bulwarden' ),
			self::STEP_CANCELLED  => __( 'Cancelled', 'bulwarden' ),
		);
		return isset( $labels[ $step ] ) ? $labels[ $step ] : $step;
	}
}
