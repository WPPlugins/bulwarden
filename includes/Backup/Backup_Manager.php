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
use JGMaintenance\Support\Cron_Kick;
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
	 * The last accepted trigger, kept outside the cron array (rearm_pending()).
	 */
	const PENDING_OPTION = 'bulw_backup_pending';

	/** A pending trigger older than this is dropped, never re-queued (seconds). */
	const PENDING_TTL = 7200;

	/** A pending trigger younger than this is left to its own event (seconds). */
	const PENDING_GRACE = 60;

	/** Refusals of schedule(), sent to the hub as `reason`. */
	const REFUSED_BUSY          = 'busy';
	const REFUSED_NOT_SCHEDULED = 'not_scheduled';

	/**
	 * Why the last schedule() call refused.
	 *
	 * @var string
	 */
	private static $refusal = '';

	/** WP-cron hook that continues a backup already in progress (1.53.0). */
	const CRON_HOOK_RESUME = 'bulw_resume_backup';

	/**
	 * Seconds of wall clock one tick may use before it checkpoints and hands
	 * over. Well under the minute some shared hosts allow a PHP process, and
	 * long enough that a tick spends its time on work rather than on starting
	 * WordPress. A tick can overrun it by one file, table dump or upload chunk.
	 */
	const TICK_BUDGET = 25;

	/** Seconds ahead the watchdog resumption event is kept scheduled. */
	const WATCHDOG_DELAY = 180;

	/** The two resumption events, told apart by their arguments (see schedule_resume_now()). */
	const ARGS_WATCHDOG = array( 'watchdog' );
	const ARGS_NOW      = array( 'now' );

	/**
	 * Ticks in a row that may end without moving the run forward (killed
	 * before their first checkpoint) before the run is failed.
	 */
	const MAX_STALLED_TICKS = 3;

	/** The job file in the work folder that every tick resumes from. */
	const JOB_FILE = 'job.json';

	const PHASE_DUMP    = 'dump';
	const PHASE_LIST    = 'list';
	const PHASE_ARCHIVE = 'archive';
	const PHASE_ENCRYPT = 'encrypt';
	const PHASE_HASH    = 'hash';
	const PHASE_UPLOAD  = 'upload';

	/**
	 * Minimum seconds between Backup_Status progress writes. Archiving/dumping/
	 * encrypting/uploading can each tick far more often than this (per file, per
	 * table, per chunk) — writing to the options table on every one of those
	 * would be its own bottleneck on a large site.
	 */
	const PROGRESS_THROTTLE = 3;

	/** PHP error types that end the request (the same set as Crash_Guard). */
	const FATAL_TYPES = array( E_ERROR, E_PARSE, E_CORE_ERROR, E_COMPILE_ERROR, E_USER_ERROR, E_RECOVERABLE_ERROR );

	/**
	 * Hub backup id of the run this request is executing, or null.
	 *
	 * Set when a tick starts, cleared when it ends (paused or finished). Still
	 * set at shutdown means the tick never got there, so on_shutdown() reports it.
	 *
	 * @var int|null
	 */
	private static $active_backup = null;

	/**
	 * Whether on_shutdown() is registered for this request.
	 *
	 * @var bool
	 */
	private static $shutdown_armed = false;

	/**
	 * When this tick began (microtime()), or 0.0 outside one.
	 *
	 * @var float
	 */
	private static $tick_started = 0.0;

	/**
	 * Where the run stood when this tick began (the status's `tick_mark`).
	 *
	 * @var string
	 */
	private static $start_mark = '';

	/**
	 * Whether this tick has moved the run forward yet.
	 *
	 * @var bool
	 */
	private static $progress_made = false;

	/**
	 * Handle on the tick lock file while this process holds it.
	 *
	 * @var resource|null
	 */
	private static $lease = null;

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
		self::$refusal = '';
		if ( Backup_Status::is_running() || \JGMaintenance\Restore\Restore_Status::is_running() ) {
			self::$refusal = self::REFUSED_BUSY;
			return false;
		}
		$args = array( (string) $upload_url, (string) $token, (int) $backup_id );

		// Checked, not assumed (1.66.0): WordPress can refuse an event (a
		// `pre_schedule_event` filter, a cron row that would not save), and an
		// accepted trigger with nothing queued behind it is a hub row that
		// waits hours for the reaper. Refused here, the hub fails it at once.
		self::fresh_cron();
		$queued = wp_schedule_single_event( time(), self::CRON_HOOK, $args );
		if ( false === $queued || is_wp_error( $queued ) || ! self::start_queued( $args ) ) {
			self::$refusal = self::REFUSED_NOT_SCHEDULED;
			return false;
		}

		// Kept in its own option row as well, which no cron rewrite can erase:
		// see rearm_pending().
		update_option(
			self::PENDING_OPTION,
			array(
				'args' => $args,
				'at'   => time(),
			),
			false
		);

		// Nudge wp-cron so it runs promptly rather than on next visitor traffic.
		spawn_cron();
		return true;
	}

	/**
	 * Why the last schedule() returned false: REFUSED_BUSY or
	 * REFUSED_NOT_SCHEDULED.
	 *
	 * @return string
	 */
	public static function refusal() {
		return self::$refusal;
	}

	/**
	 * Re-queue a backup whose start event was lost (1.66.0).
	 *
	 * The cron array is one option row that every request rewrites whole from
	 * the copy it loaded. A request that loaded it before a trigger and wrote
	 * it back after (a long backup tick, another plugin's cron job) erases the
	 * trigger's start event, and nothing on the site would ever start that
	 * backup. fresh_cron() narrows the window; this closes it: schedule()
	 * also records the trigger in PENDING_OPTION, and every wp-cron request
	 * and every hub-driven cron run (`POST /cron`) calls this first, which
	 * queues the event again if the run has not started and nothing is queued.
	 *
	 * A record older than PENDING_TTL is dropped: the hub has given up on that
	 * backup by then, and its upload would be refused.
	 *
	 * @return bool True when it queued the event again.
	 */
	public static function rearm_pending() {
		if ( function_exists( 'wp_cache_delete' ) ) {
			wp_cache_delete( self::PENDING_OPTION, 'options' );
			wp_cache_delete( 'notoptions', 'options' );
		}
		$pending = get_option( self::PENDING_OPTION );
		if ( ! is_array( $pending ) || ! isset( $pending['args'] ) || ! is_array( $pending['args'] ) || 3 !== count( $pending['args'] ) ) {
			return false;
		}
		$args      = array_values( $pending['args'] );
		$backup_id = (int) $args[2];

		$status = Backup_Status::get_fresh();
		$age    = time() - (int) ( $pending['at'] ?? 0 );
		if ( $age > self::PENDING_TTL || ( is_array( $status ) && (int) ( $status['backup_id'] ?? 0 ) === $backup_id ) ) {
			// Too old to be wanted, or the run has started (its own status
			// row names it): nothing left to guard.
			delete_option( self::PENDING_OPTION );
			return false;
		}
		if ( $age < self::PENDING_GRACE || Backup_Status::is_running() || \JGMaintenance\Restore\Restore_Status::is_running() ) {
			// The trigger's own request may still be saving its event, and a
			// running job is picked up by the start event's busy refusal.
			return false;
		}
		if ( self::start_queued( $args ) ) {
			return false;
		}
		// One second in the past, so the wp-cron pass running this request
		// (which read "now" before `init`) takes it rather than the next one.
		wp_schedule_single_event( time() - 1, self::CRON_HOOK, $args );
		\JGMaintenance\Support\Audit_Log::record(
			\JGMaintenance\Support\Audit_Log::BACKUP_REARMED,
			array(
				'backup_id' => $backup_id,
				'after'     => $age,
			)
		);
		return true;
	}

	/**
	 * Drop the pending record if it is this backup's.
	 *
	 * @param int $backup_id Hub-side backup id.
	 */
	private static function forget_pending( $backup_id ) {
		if ( function_exists( 'wp_cache_delete' ) ) {
			wp_cache_delete( self::PENDING_OPTION, 'options' );
		}
		$pending = get_option( self::PENDING_OPTION );
		if ( is_array( $pending ) && isset( $pending['args'][2] ) && (int) $pending['args'][2] === (int) $backup_id ) {
			delete_option( self::PENDING_OPTION );
		}
	}

	/**
	 * Whether the start event for `$args` is in the cron array as the database
	 * holds it now.
	 *
	 * @param array $args The event's arguments.
	 * @return bool
	 */
	private static function start_queued( array $args ) {
		self::fresh_cron();
		return (bool) wp_next_scheduled( self::CRON_HOOK, $args );
	}

	/**
	 * Drop this process's cached copy of the cron array before reading or
	 * changing it (1.66.0) — Scan_Manager::fresh_cron(), for the same reason:
	 * WordPress reads `cron` once per request and writes that whole cached
	 * array back on every schedule/unschedule, so a tick that began before a
	 * trigger and disarmed its watchdog after it wrote the trigger's start
	 * event away.
	 */
	private static function fresh_cron() {
		if ( function_exists( 'wp_cache_delete' ) ) {
			wp_cache_delete( 'alloptions', 'options' );
			wp_cache_delete( 'cron', 'options' );
		}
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
			if ( self::REFUSED_NOT_SCHEDULED === self::$refusal ) {
				return new WP_Error( 'bulw_not_scheduled', __( 'WordPress did not queue the backup, so it was not started. Try again in a minute.', 'bulwarden' ) );
			}
			return new WP_Error( 'bulw_backup_running', __( 'A backup is already running on this site.', 'bulwarden' ) );
		}
		return true;
	}

	/**
	 * Start a backup: claim the one-backup lock, then run its first tick.
	 * Errors are reported to the hub, never thrown.
	 *
	 * **A backup is a resumable job, not a function call** (1.53.0). Before,
	 * the whole run (dump, archive, encrypt, upload) happened inside this one
	 * wp-cron request, and a host that kills PHP processes after a minute or
	 * so of CPU or wall time killed every backup of a site that took longer —
	 * at the same point, every time, with no PHP error and no report. Now each
	 * tick works to TICK_BUDGET, checkpoints into the working directory, and
	 * hands over to the next tick through `CRON_HOOK_RESUME`, the same way
	 * restores and scans do. A watchdog event is armed before every tick, so a
	 * tick the host kills is picked up from its last checkpoint;
	 * MAX_STALLED_TICKS in a row that die without moving the run forward fail
	 * it, naming the step (and the file) it died on.
	 *
	 * @param string $upload_url Absolute hub upload URL.
	 * @param string $token      Single-use upload token.
	 * @param int    $backup_id  Hub-side backup id.
	 */
	public static function run( $upload_url, $token, $backup_id = 0 ) {
		// The authoritative concurrency check: schedule()/start_via_hub() also
		// check Backup_Status::is_running() early (for a fast rejection), but
		// the only moment that can't race is right here, where work actually
		// begins. Losing this attempt is reported like any other failure so its
		// hub-side row doesn't sit in "running" forever.
		// The start event fired: whatever happens next, it is no longer a
		// trigger that could have been lost (rearm_pending()).
		self::forget_pending( (int) $backup_id );

		if ( ! Backup_Status::try_start( $backup_id, $upload_url, $token ) ) {
			Uploader::report_failure( $upload_url, $token, 'This site is already busy with another backup or with a restore, so this backup was not started.' );
			return;
		}

		// Every run keeps its own log, snapshotted into Backup_Status at each
		// checkpoint (visible live to the admin screen and the hub) and sent
		// along with the finished upload or the failure report — a run on a
		// customer site is diagnosable without shell access.
		Backup_Log::start();
		Backup_Log::add( sprintf( 'Triggered with hub backup id %d.', (int) $backup_id ) );
		self::sync_log();

		self::execute( false );
	}

	/**
	 * Continue a backup that paused, or whose tick was killed (1.53.0).
	 *
	 * @param string $why The event's argument: 'watchdog' or 'now'.
	 */
	public static function resume( $why = '' ) {
		$status = Backup_Status::get();
		if ( null === $status || in_array( $status['step'], Backup_Status::TERMINAL_STEPS, true ) ) {
			self::disarm_watchdog();
			return;
		}
		self::execute( true, (string) $why );
	}

	/**
	 * Run as much of the backup as this tick has time for.
	 *
	 * @param bool   $resumed Whether this is a later tick (resume()) rather than run().
	 * @param string $why     The resumption event's argument, for the log.
	 */
	private static function execute( $resumed, $why = '' ) {
		@set_time_limit( 0 ); // phpcs:ignore WordPress.PHP.NoSilencedErrors.Discouraged, WordPress.PHP.DiscouragedPHPFunctions.runtime_configuration_set_time_limit, Squiz.PHP.DiscouragedFunctions.Discouraged -- a backup tick works to its own budget (TICK_BUDGET); this runs in a background wp-cron event, not a user-facing request.
		ignore_user_abort( true );

		$status = Backup_Status::get();
		if ( null === $status || in_array( $status['step'], Backup_Status::TERMINAL_STEPS, true ) ) {
			return;
		}

		if ( ! self::acquire_lease() ) {
			// A tick of this backup is still running in another process (the
			// watchdog firing while a slow tick overran). Two ticks working one
			// cursor would write the same archive twice; this one stands down.
			self::arm_watchdog();
			return;
		}

		self::$tick_started  = microtime( true );
		self::$start_mark    = (string) ( $status['tick_mark'] ?? '' );
		self::$progress_made = false;
		$upload_url          = (string) ( $status['upload_url'] ?? '' );
		$token               = (string) ( $status['token'] ?? '' );
		self::watch_run( (int) ( $status['backup_id'] ?? 0 ) );

		if ( $resumed ) {
			Backup_Log::resume( isset( $status['log'] ) && is_array( $status['log'] ) ? $status['log'] : array(), (int) ( $status['started_at'] ?? 0 ) );
			Backup_Log::add( sprintf( 'Resuming at step "%s"%s.', $status['step'], 'watchdog' === $why ? ' (watchdog: the previous request stopped without handing over)' : '' ) );
		}

		// Counted before any work, so a tick the host kills still counts.
		$attempts = (int) ( $status['tick_attempts'] ?? 0 ) + 1;
		if ( $attempts > self::MAX_STALLED_TICKS ) {
			$reason = self::stall_reason( $status );
			self::remove_work_dir( (string) ( $status['work_dir'] ?? '' ) );
			self::abort_run( $upload_url, $token, $reason );
			self::finish_tick( false );
			return;
		}
		Backup_Status::update(
			array(
				'tick_attempts' => $attempts,
				'log'           => Backup_Log::lines(),
			)
		);
		self::arm_watchdog();

		$paused = false;
		try {
			$paused = self::phases();
		} catch ( Backup_Cancelled_Exception $e ) {
			// The admin's "Cancel backup" click already marks the status
			// cancelled and reports it to the hub itself (it can't wait on this
			// process, which may be wedged) — Backup_Status::cancel()'s
			// terminal-step guard makes this a harmless no-op if so.
			Backup_Log::add( 'Cancelled by admin.' );
			self::sync_log();
			Backup_Status::cancel();
			Uploader::report_failure( $upload_url, $token, 'Cancelled by admin.', Backup_Log::text() );
			self::remove_work_dir( self::current_work_dir() );
		} catch ( \Throwable $e ) {
			self::abort_run( $upload_url, $token, $e->getMessage() );
			self::remove_work_dir( self::current_work_dir() );
		}

		self::finish_tick( $paused );
	}

	/**
	 * End a tick: hand over to the next one, or put the timers away.
	 *
	 * @param bool $paused Whether the run has more to do.
	 */
	private static function finish_tick( $paused ) {
		self::$active_backup = null;
		if ( $paused ) {
			self::sync_log();
			self::arm_watchdog();
			self::schedule_resume_now();
		} else {
			self::disarm_watchdog();
		}

		// Released before the next tick is asked for, or it would find the
		// lease held by this process — wp-cron goes on running other plugins'
		// events for a while after this returns.
		self::release_lease();

		if ( $paused ) {
			Cron_Kick::successor( untrailingslashit( (string) site_url() ), self::$tick_started );
		}
		self::$tick_started = 0.0;
	}

	/**
	 * Walk the phases from wherever the job left off.
	 *
	 * @return bool True when the tick paused and the run goes on in another.
	 * @throws \RuntimeException On any failure (Backup_Cancelled_Exception, a
	 *                           subclass, when the admin cancelled).
	 */
	private static function phases() {
		$status = (array) Backup_Status::get();
		$work   = (string) ( $status['work_dir'] ?? '' );

		if ( '' === $work ) {
			$work = self::prepare();
			if ( null === $work ) {
				return false;
			}
		} elseif ( ! is_dir( $work ) ) {
			throw new \RuntimeException( 'The backup\'s working folder disappeared between two of its steps (another tool may have cleaned up the uploads folder).' );
		}

		$job = self::load_job( $work );
		if ( null === $job ) {
			throw new \RuntimeException( 'The backup\'s progress file is missing or damaged, so it cannot be continued.' );
		}
		$files = self::job_files( $work, (string) $job['run_id'] );

		while ( true ) {
			self::check_cancelled();
			$phase = (string) $job['phase'];

			if ( self::tick_expired() ) {
				return true;
			}

			switch ( $phase ) {
				case self::PHASE_DUMP:
					// One tick, always: the dump is one consistent snapshot of
					// the database, which a pause would break. A dump the host
					// kills is started again, and MAX_STALLED_TICKS bounds that.
					Backup_Log::add( 'Dumping the database.' );
					self::set_step( Backup_Status::STEP_DUMPING_DB );
					Database_Dumper::dump( $files['sql'], self::progress_reporter() );
					$job['phase'] = self::PHASE_LIST;
					self::save_job( $work, $job );
					self::mark( 'dump:done' );
					break;

				case self::PHASE_LIST:
					Backup_Log::add( 'Archiving the site files.' );
					self::set_step( Backup_Status::STEP_ARCHIVING );
					if ( ! Archiver::is_resumable() ) {
						Backup_Log::add( 'This server builds the archive in one go (no streaming zlib, or 32-bit PHP), so a host time limit can still stop it.' );
						self::record_archive_report( array_filter( Archiver::build( $files['zip'], $files['sql'], $job['manifest'], ABSPATH, self::skip_dirs( $work ), self::progress_reporter() ) ) );
						$job['phase'] = self::PHASE_ENCRYPT;
						self::save_job( $work, $job );
						self::mark( 'archive:done' );
						self::cleanup( array( $files['sql'] ) );
						break;
					}
					$listing        = Archiver::list_files( ABSPATH, self::skip_dirs( $work ), $files['list'] );
					$job['listing'] = $listing;
					$job['archive'] = array();
					$job['phase']   = self::PHASE_ARCHIVE;
					Backup_Log::add( sprintf( 'Files to archive: %d (%s).', $listing['files'], size_format( $listing['bytes'] ) ) );
					Backup_Status::update(
						array(
							'bytes_done'  => 0,
							'bytes_total' => (int) $listing['bytes'],
						)
					);
					self::save_job( $work, $job );
					self::mark( 'list:done' );
					break;

				case self::PHASE_ARCHIVE:
					self::set_step( Backup_Status::STEP_ARCHIVING );
					$cursor   = is_array( $job['archive'] ?? null ) ? $job['archive'] : array();
					$finished = Archiver::build_step(
						$files,
						$job['manifest'],
						ABSPATH,
						$cursor,
						array( __CLASS__, 'tick_expired' ),
						static function ( array $cursor ) use ( &$job, $work ) {
							$job['archive'] = $cursor;
							self::save_job( $work, $job );
							self::mark( 'archive:' . (int) $cursor['list_pos'] . ':' . (int) ( $cursor['zip']['offset'] ?? 0 ) );
							self::sync_log();
						},
						self::progress_reporter()
					);
					if ( ! $finished ) {
						return true;
					}
					$listing = is_array( $job['listing'] ?? null ) ? $job['listing'] : array();
					self::record_archive_report(
						array_filter(
							array(
								'files'           => $cursor['skipped'],
								'truncated'       => $cursor['truncated'],
								'symlinked_dirs'  => $listing['symlinked_dirs'] ?? array(),
								'symlinked_files' => $listing['symlinked_files'] ?? array(),
								'unreadable_dirs' => $listing['unreadable_dirs'] ?? array(),
							)
						)
					);
					// The next phase is recorded *before* anything it no longer
					// needs is deleted: a tick killed in between must find
					// either the old phase with all its files or the new one.
					unset( $job['archive'], $job['listing'] );
					$job['phase'] = self::PHASE_ENCRYPT;
					self::save_job( $work, $job );
					self::mark( 'archive:done' );
					self::cleanup( array( $files['sql'], $files['list'], $files['central'] ) );
					break;

				case self::PHASE_ENCRYPT:
					self::set_step( Backup_Status::STEP_ENCRYPTING );
					if ( empty( $job['cipher'] ) ) {
						$passphrase = (string) Settings_Store::get( 'backup.passphrase' );
						if ( '' === $passphrase ) {
							throw new \RuntimeException( 'No backup passphrase is set on the site.' );
						}
						clearstatcache( true, $files['zip'] );
						$archive_bytes = (int) @filesize( $files['zip'] ); // phpcs:ignore WordPress.PHP.NoSilencedErrors.Discouraged
						Backup_Log::add( sprintf( 'Encrypting the archive (%s).', size_format( $archive_bytes ) ) );
						// The cipher state is key material for this one stream:
						// it lives in the work folder beside the plaintext it
						// encrypts, never in the database (Cipher::start_stream()).
						$job['cipher'] = Cipher::start_stream( $files['enc'], $passphrase );
						self::save_job( $work, $job );
						Backup_Status::update(
							array(
								'bytes_done'  => 0,
								'bytes_total' => $archive_bytes,
							)
						);
					}
					$cipher   = $job['cipher'];
					$finished = Cipher::encrypt_step(
						$files['zip'],
						$files['enc'],
						$cipher,
						array( __CLASS__, 'tick_expired' ),
						static function ( array $cursor ) use ( &$job, $work ) {
							$job['cipher'] = $cursor;
							self::save_job( $work, $job );
							self::mark( 'encrypt:' . (int) $cursor['in'] );
							self::sync_log();
						},
						self::progress_reporter()
					);
					if ( ! $finished ) {
						return true;
					}
					// Free the plaintext archive before the (slow) upload, and
					// drop the stream state with it — after the next phase is
					// recorded, or a tick killed in between would resume an
					// encryption whose source is gone.
					unset( $job['cipher'] );
					$job['phase'] = self::PHASE_HASH;
					self::save_job( $work, $job );
					self::mark( 'encrypt:done' );
					self::cleanup( array( $files['zip'] ) );
					break;

				case self::PHASE_HASH:
					// End-to-end integrity: the hub compares this digest against
					// the bytes it actually received and stored.
					clearstatcache( true, $files['enc'] );
					$job['size']   = (int) @filesize( $files['enc'] ); // phpcs:ignore WordPress.PHP.NoSilencedErrors.Discouraged
					$job['sha256'] = (string) hash_file( 'sha256', $files['enc'] );
					$job['phase']  = self::PHASE_UPLOAD;
					Backup_Log::add( sprintf( 'Uploading %s (sha256 %s).', size_format( $job['size'] ), substr( $job['sha256'], 0, 16 ) . '…' ) );
					self::save_job( $work, $job );
					self::mark( 'hash:done' );
					Backup_Status::update(
						array(
							'step'        => Backup_Status::STEP_UPLOADING,
							'bytes_done'  => 0,
							'bytes_total' => $job['size'],
							'speed_bps'   => 0,
							'log'         => Backup_Log::lines(),
						)
					);
					break;

				case self::PHASE_UPLOAD:
					self::set_step( Backup_Status::STEP_UPLOADING );
					// A tick can die after the hub stored the blob and before
					// this site wrote that down. The token is consumed exactly
					// when the hub stores, so a resumed upload asks first.
					if ( ! empty( $job['upload_started'] ) && Uploader::already_stored( (string) ( $status['upload_url'] ?? '' ), (string) ( $status['token'] ?? '' ) ) ) {
						Backup_Log::add( 'The hub had already stored this backup (its upload token is used up); nothing left to send.' );
						self::finish_success( $work, $job, $status );
						return false;
					}
					if ( empty( $job['upload_started'] ) ) {
						$job['upload_started'] = true;
						self::save_job( $work, $job );
					}
					$manifest                      = $job['manifest'];
					$manifest['ciphertext_sha256'] = (string) $job['sha256'];
					// The run log travels with the backup itself, so every stored
					// backup on the hub carries the story of how it was made.
					$manifest['log'] = Backup_Log::lines();
					$upload_error    = null;
					$paused          = false;
					$reporter        = self::upload_progress_reporter();
					$marked_at       = 0.0;
					$sent            = 0;
					$ok              = Uploader::upload(
						(string) ( $status['upload_url'] ?? '' ),
						(string) ( $status['token'] ?? '' ),
						$files['enc'],
						$manifest,
						$upload_error,
						// Upload ticks count as progress too, or a long upload
						// with a killed tick or two would be failed as stalled.
						static function ( $uploaded, $total, $speed ) use ( $reporter, &$marked_at, &$sent ) {
							$sent = (int) $uploaded;
							if ( microtime( true ) - $marked_at >= 2 ) {
								$marked_at = microtime( true );
								self::mark( 'upload:' . $sent );
							}
							$reporter( $uploaded, $total, $speed );
						},
						array( __CLASS__, 'tick_expired' ),
						$paused
					);
					if ( $paused ) {
						self::mark( 'upload:' . $sent );
						return true;
					}
					if ( ! $ok ) {
						throw new \RuntimeException( $upload_error ? sprintf( 'Upload to the hub failed: %s', $upload_error ) : 'Upload to the hub failed.' ); // phpcs:ignore WordPress.Security.EscapeOutput.ExceptionNotEscaped -- reported to the hub as data, escaped where it is rendered.
					}
					Backup_Log::add( sprintf( 'Upload accepted by the hub (%s).', size_format( (int) $job['size'] ) ) );
					self::finish_success( $work, $job, $status );
					return false;

				default:
					throw new \RuntimeException( sprintf( 'The backup\'s progress file names an unknown step (%s).', $phase ) ); // phpcs:ignore WordPress.Security.EscapeOutput.ExceptionNotEscaped -- reported to the hub as data.
			}
		}
	}

	/**
	 * Record a backup the hub has stored.
	 *
	 * @param string $work   Work folder.
	 * @param array  $job    Job state.
	 * @param array  $status Stored status (for the backup id).
	 */
	private static function finish_success( $work, array $job, array $status ) {
		$size = (int) ( $job['size'] ?? 0 );
		self::sync_log();
		Backup_Status::finish( $size );
		Settings_Store::save(
			array(
				'backup' => array(
					'last_success' => array(
						'time'      => time(),
						'size'      => $size,
						'backup_id' => (int) ( $status['backup_id'] ?? 0 ),
					),
				),
			)
		);
		self::remove_work_dir( $work );
	}

	/**
	 * First tick only: the checks that refuse a run, the work folder, and the
	 * job file every later tick reads.
	 *
	 * @return string|null The work folder, or null when the run was refused
	 *                     (already reported as failed).
	 */
	private static function prepare() {
		$status     = (array) Backup_Status::get();
		$upload_url = (string) ( $status['upload_url'] ?? '' );
		$token      = (string) ( $status['token'] ?? '' );

		// A previous run's work-* directory can only still exist if that run
		// died without cleaning up (host-killed process, hard crash) — we hold
		// the one-backup-at-a-time lock, so nothing live owns one. Left alone,
		// every crash would leak a plaintext copy of the site (archive + SQL
		// dump) under the web root, forever.
		self::reap_orphaned_work_dirs();

		if ( '' === (string) Settings_Store::get( 'backup.passphrase' ) ) {
			self::abort_run( $upload_url, $token, 'No backup passphrase is set on the site.' );
			return null;
		}
		if ( ! Cipher::is_supported() || ! Archiver::is_supported() ) {
			self::abort_run( $upload_url, $token, 'Server is missing libsodium, or both zlib and ZipArchive.' );
			return null;
		}
		$disk_error = self::insufficient_disk_space();
		if ( null !== $disk_error ) {
			self::abort_run( $upload_url, $token, $disk_error );
			return null;
		}

		$work = self::work_dir();
		// Random inner filenames, defence in depth for hosts where the
		// .htaccess/web.config protections don't apply (nginx serves
		// wp-content/uploads directly): with the directory name *and* the file
		// names random, there is no fixed path component left to guess while
		// the plaintext artifacts exist.
		self::save_job(
			$work,
			array(
				'run_id'   => wp_generate_password( 12, false, false ),
				'phase'    => self::PHASE_DUMP,
				'manifest' => self::manifest(),
			)
		);
		Backup_Status::update( array( 'work_dir' => $work ) );
		return $work;
	}

	/**
	 * The working files of a run, by role.
	 *
	 * @param string $work   Work folder.
	 * @param string $run_id The run's random file-name tag.
	 * @return array<string,string>
	 */
	private static function job_files( $work, $run_id ) {
		return array(
			'sql'     => $work . '/database-' . $run_id . '.sql',
			'zip'     => $work . '/archive-' . $run_id . '.zip',
			'enc'     => $work . '/backup-' . $run_id . '.enc',
			'list'    => $work . '/files-' . $run_id . '.lst',
			'central' => $work . '/central-' . $run_id . '.bin',
		);
	}

	/**
	 * Write the job file atomically: a request killed mid-write leaves the
	 * previous checkpoint, never half of a new one.
	 *
	 * Kept in the work folder rather than an option: it holds the cipher
	 * state, and the database is what other backup tools copy.
	 *
	 * @param string $work Work folder.
	 * @param array  $job  Job state.
	 * @throws \RuntimeException If it cannot be written.
	 */
	private static function save_job( $work, array $job ) {
		$path = $work . '/' . self::JOB_FILE;
		$json = wp_json_encode( $job );
		// phpcs:disable WordPress.WP.AlternativeFunctions -- a checkpoint in the backup's own working folder, rewritten every few seconds; WP_Filesystem has no atomic rename.
		if ( false === $json || false === file_put_contents( $path . '.tmp', $json ) || ! rename( $path . '.tmp', $path ) ) {
			throw new \RuntimeException( 'Could not save the backup\'s progress (out of disk space?).' );
		}
		// phpcs:enable WordPress.WP.AlternativeFunctions
	}

	/**
	 * Read the job file.
	 *
	 * @param string $work Work folder.
	 * @return array|null Null when missing or unreadable.
	 */
	private static function load_job( $work ) {
		$raw = @file_get_contents( $work . '/' . self::JOB_FILE ); // phpcs:ignore WordPress.PHP.NoSilencedErrors.Discouraged, WordPress.WP.AlternativeFunctions.file_get_contents_file_get_contents
		$job = false === $raw ? null : json_decode( $raw, true );
		return is_array( $job ) && ! empty( $job['run_id'] ) && isset( $job['phase'] ) ? $job : null;
	}

	/**
	 * The current run's work folder, read off the status.
	 *
	 * @return string
	 */
	private static function current_work_dir() {
		$status = Backup_Status::get();
		return is_array( $status ) ? (string) ( $status['work_dir'] ?? '' ) : '';
	}

	/**
	 * Move the status to a step, once per step.
	 *
	 * @param string $step Backup_Status::STEP_*.
	 */
	private static function set_step( $step ) {
		$status = Backup_Status::get();
		if ( is_array( $status ) && ( $status['step'] ?? '' ) === $step ) {
			return;
		}
		Backup_Status::update(
			array(
				'step'       => $step,
				'bytes_done' => 0,
				'log'        => Backup_Log::lines(),
			)
		);
	}

	/**
	 * Record that the run moved forward to `$mark`. The first move in a tick
	 * clears the stalled-tick count; a mark equal to where the tick started
	 * is not progress (a resumed tick checkpoints once before working).
	 *
	 * @param string $mark Where the run now stands.
	 */
	private static function mark( $mark ) {
		if ( $mark === self::$start_mark ) {
			return;
		}
		$fields = array( 'tick_mark' => $mark );
		if ( ! self::$progress_made ) {
			self::$progress_made     = true;
			$fields['tick_attempts'] = 0;
		}
		Backup_Status::update( $fields );
	}

	/**
	 * Log the archive's skip report, in the run log (counts and examples) and
	 * the audit log (every path).
	 *
	 * @param array $report Non-empty lists keyed by kind.
	 */
	private static function record_archive_report( array $report ) {
		if ( empty( $report ) ) {
			return;
		}
		// Full path lists go to the local audit log; the run log gets counts
		// plus a few examples so the hub-visible record still says *what kind*
		// of gap the archive has and roughly where.
		Audit_Log::record( Audit_Log::BACKUP_FILES_SKIPPED, $report );
		foreach ( $report as $kind => $paths ) {
			Backup_Log::add( sprintf( '%s: %d — %s%s', str_replace( '_', ' ', $kind ), count( $paths ), implode( ', ', array_slice( $paths, 0, 5 ) ), count( $paths ) > 5 ? ', …' : '' ) );
		}
	}

	/**
	 * Why a run is being failed after MAX_STALLED_TICKS ticks that ended
	 * without moving it forward — usually the host stopping PHP.
	 *
	 * @param array $status Stored status.
	 * @return string
	 */
	private static function stall_reason( array $status ) {
		$step  = (string) ( $status['step'] ?? '' );
		$where = '';
		if ( Backup_Status::STEP_ARCHIVING === $step ) {
			$file = self::next_listed_file( (string) ( $status['work_dir'] ?? '' ) );
			if ( '' !== $file ) {
				$where = sprintf( ', at the file %s', str_replace( wp_normalize_path( ABSPATH ), '', $file ) );
			}
		}
		return sprintf(
			'The server stopped this backup %1$d times in a row during step "%2$s"%3$s without it getting any further, and without a PHP error. The host most likely ends PHP processes after a fixed time or amount of CPU, and this part of the backup takes longer than that on its own. Excluding the folder concerned, or asking the host about its process limits, will let the backup finish.',
			self::MAX_STALLED_TICKS,
			$step,
			$where
		);
	}

	/**
	 * The file the archive would add next, from the stored job.
	 *
	 * @param string $work Work folder.
	 * @return string Absolute path, or '' when unknown.
	 */
	private static function next_listed_file( $work ) {
		$job = '' === $work ? null : self::load_job( $work );
		if ( null === $job || ! isset( $job['archive'] ) ) {
			return '';
		}
		$files = self::job_files( $work, (string) $job['run_id'] );
		// phpcs:disable WordPress.WP.AlternativeFunctions -- reads one line of the run's own file list.
		$list = @fopen( $files['list'], 'rb' ); // phpcs:ignore WordPress.PHP.NoSilencedErrors.Discouraged
		if ( ! $list ) {
			return '';
		}
		fseek( $list, (int) ( $job['archive']['list_pos'] ?? 0 ) );
		$line = fgets( $list );
		fclose( $list );
		// phpcs:enable WordPress.WP.AlternativeFunctions
		$parts = false === $line ? array() : explode( "\t", rtrim( $line, "\n" ), 2 );
		$path  = 2 === count( $parts ) ? base64_decode( $parts[1], true ) : false;
		return false === $path ? '' : (string) $path;
	}

	/**
	 * Whether this tick has used its budget and should checkpoint and hand
	 * over. Public because it is handed to the phases as a callable.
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
	 * The tick budget in seconds; `BULW_BACKUP_TICK_BUDGET` overrides it
	 * (fractions allowed), so a lab site or a test can be made to pause
	 * between every few files.
	 *
	 * @return float
	 */
	public static function tick_budget() {
		if ( defined( 'BULW_BACKUP_TICK_BUDGET' ) && (float) BULW_BACKUP_TICK_BUDGET > 0 ) {
			return (float) BULW_BACKUP_TICK_BUDGET;
		}
		return (float) self::TICK_BUDGET;
	}

	/**
	 * Keep a resumption event scheduled ahead of the run: the dying process
	 * cannot reschedule itself, so the event has to exist already.
	 */
	private static function arm_watchdog() {
		self::fresh_cron();
		if ( wp_next_scheduled( self::CRON_HOOK_RESUME, self::ARGS_WATCHDOG ) ) {
			return;
		}
		wp_schedule_single_event( time() + self::WATCHDOG_DELAY, self::CRON_HOOK_RESUME, self::ARGS_WATCHDOG );
	}

	/**
	 * Ask for the next tick right away, beside the watchdog. Different args,
	 * because core drops a single event within ten minutes of an identical one.
	 */
	private static function schedule_resume_now() {
		self::fresh_cron();
		wp_schedule_single_event( time(), self::CRON_HOOK_RESUME, self::ARGS_NOW );
	}

	/**
	 * Remove every pending resumption event (the run is over).
	 */
	public static function disarm_watchdog() {
		self::fresh_cron();
		foreach ( array( self::ARGS_WATCHDOG, self::ARGS_NOW ) as $args ) {
			$next = wp_next_scheduled( self::CRON_HOOK_RESUME, $args );
			while ( $next ) {
				wp_unschedule_event( $next, self::CRON_HOOK_RESUME, $args );
				$next = wp_next_scheduled( self::CRON_HOOK_RESUME, $args );
			}
		}
	}

	/**
	 * Claim the right to run a tick (see Restore_Manager::acquire_lease(), the
	 * same file lock: the OS drops it for a process that was killed).
	 *
	 * @return bool True when this process may run a tick.
	 */
	private static function acquire_lease() {
		if ( null !== self::$lease ) {
			return true;
		}
		$uploads = wp_upload_dir();
		$base    = trailingslashit( $uploads['basedir'] ) . 'bulw-backups';
		if ( ! is_dir( $base ) ) {
			wp_mkdir_p( $base );
		}
		// phpcs:disable WordPress.PHP.NoSilencedErrors.Discouraged, WordPress.WP.AlternativeFunctions -- a lock file in the backup's own working area; WP_Filesystem has no flock().
		$handle = @fopen( $base . '/tick.lock', 'c' );
		if ( ! $handle ) {
			return true;
		}
		$would_block = 0;
		if ( ! flock( $handle, LOCK_EX | LOCK_NB, $would_block ) ) {
			fclose( $handle );
			return 0 === (int) $would_block;
		}
		// phpcs:enable WordPress.PHP.NoSilencedErrors.Discouraged, WordPress.WP.AlternativeFunctions
		self::$lease = $handle;
		return true;
	}

	/**
	 * Give the tick lease back.
	 */
	private static function release_lease() {
		if ( null === self::$lease ) {
			return;
		}
		// phpcs:disable WordPress.WP.AlternativeFunctions -- see acquire_lease().
		flock( self::$lease, LOCK_UN );
		fclose( self::$lease );
		// phpcs:enable WordPress.WP.AlternativeFunctions
		self::$lease = null;
	}

	/**
	 * Arm the shutdown report for the run this request now owns. Public for
	 * the tests.
	 *
	 * @param int $backup_id Hub backup id of the run.
	 */
	public static function watch_run( $backup_id ) {
		self::$active_backup = (int) $backup_id;
		if ( ! self::$shutdown_armed ) {
			self::$shutdown_armed = true;
			register_shutdown_function( array( __CLASS__, 'on_shutdown' ) );
		}
	}

	/**
	 * Report a run whose request ended before run() returned.
	 *
	 * A PHP fatal error (memory, execution time) skips every catch and finally
	 * in run(): the status used to stay on its step until it went stale, the
	 * hub said only "no longer working", and the plaintext work directory
	 * waited for the next run to reap it. This handler fails the run with
	 * PHP's message (or says there was none), cleans up the work directory,
	 * and sends the run log to the hub.
	 *
	 * A process the host kills with a signal runs no PHP at all. That case
	 * still looks like a stalled run.
	 */
	public static function on_shutdown() {
		$backup_id = self::$active_backup;
		if ( null === $backup_id ) {
			return;
		}
		self::$active_backup = null;

		try {
			$status = Backup_Status::get();
			if ( null === $status
				|| (int) ( $status['backup_id'] ?? 0 ) !== $backup_id
				|| in_array( $status['step'] ?? '', Backup_Status::TERMINAL_STEPS, true ) ) {
				return;
			}

			$error = error_get_last();
			if ( is_array( $error ) && 0 === strpos( (string) $error['message'], 'Allowed memory size' ) ) {
				// Some room to report in; the run's own buffers are not freed yet.
				$limit = function_exists( 'wp_convert_hr_to_bytes' ) ? wp_convert_hr_to_bytes( (string) ini_get( 'memory_limit' ) ) : 0;
				if ( $limit > 0 ) {
					@ini_set( 'memory_limit', (string) ( $limit + 32 * MB_IN_BYTES ) ); // phpcs:ignore WordPress.PHP.NoSilencedErrors.Discouraged, WordPress.PHP.IniSet.memory_limit_Disallowed
				}
			}
			@set_time_limit( 30 ); // phpcs:ignore WordPress.PHP.NoSilencedErrors.Discouraged, WordPress.PHP.DiscouragedPHPFunctions.runtime_configuration_set_time_limit, Squiz.PHP.DiscouragedFunctions.Discouraged -- the report and cleanup need a few seconds after an execution-time fatal.

			$reason = self::shutdown_reason(
				$error,
				(string) $status['step'],
				time() - (int) ( $status['started_at'] ?? time() )
			);

			// The plaintext goes first: it is local and quick, the report is not.
			if ( ! empty( $status['work_dir'] ) ) {
				self::remove_work_dir( (string) $status['work_dir'] );
			}
			self::abort_run( (string) ( $status['upload_url'] ?? '' ), (string) ( $status['token'] ?? '' ), $reason );
			self::disarm_watchdog();
			self::release_lease();
		} catch ( \Throwable $e ) {
			// The request is already over; a second fatal here would only
			// replace the first one in the server's log.
			return;
		}
	}

	/**
	 * The failure reason for a run that ended without returning. Public for
	 * the tests.
	 *
	 * @param array|null $error   error_get_last() at shutdown.
	 * @param string     $step    The run's last recorded step.
	 * @param int        $elapsed Seconds since the run started.
	 * @return string
	 */
	public static function shutdown_reason( $error, $step, $elapsed ) {
		$elapsed = max( 0, (int) $elapsed );
		if ( is_array( $error ) && in_array( (int) ( $error['type'] ?? 0 ), self::FATAL_TYPES, true ) ) {
			$message = self::site_relative( (string) ( $error['message'] ?? '' ) );
			if ( strlen( $message ) > 400 ) {
				$message = substr( $message, 0, 400 ) . '…';
			}
			return sprintf(
				'PHP stopped the backup with a fatal error during step "%1$s", %2$d s into the run: %3$s (%4$s:%5$d)',
				$step,
				$elapsed,
				$message,
				self::site_relative( (string) ( $error['file'] ?? '' ) ),
				(int) ( $error['line'] ?? 0 )
			);
		}
		return sprintf(
			'The backup process ended during step "%1$s", %2$d s into the run, without a PHP error. Something ended the request early: a plugin calling exit, or the server closing it.',
			$step,
			$elapsed
		);
	}

	/**
	 * Strip the site's own root from paths in a message.
	 *
	 * @param string $text Text that may hold absolute paths.
	 * @return string
	 */
	private static function site_relative( $text ) {
		return defined( 'ABSPATH' ) ? str_replace( ABSPATH, '', $text ) : $text;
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
			// A restore's working folder holds a downloaded blob, a decrypted
			// archive and a plaintext dump of *another* backup — never
			// something to fold into this one (1.34.0).
			trailingslashit( $uploads['basedir'] ) . 'bulw-restore',
			trailingslashit( $uploads['basedir'] ) . 'jgm-restore',
			// A plugin zip waiting for the hub to read it (Support\Plugin_Package).
			trailingslashit( $uploads['basedir'] ) . 'bulw-packages',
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
