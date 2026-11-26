<?php
/**
 * Runs a restore from a hub-hosted encrypted backup.
 *
 * @package JGMaintenance
 */

namespace JGMaintenance\Restore;

use JGMaintenance\Backup\Cipher;
use JGMaintenance\Support\Audit_Log;
use JGMaintenance\Support\Cron_Kick;
use JGMaintenance\Support\Safe_Boot;
use JGMaintenance\Support\Settings_Store;
use ZipArchive;

defined( 'ABSPATH' ) || exit;

/**
 * Runs a restore from a hub-hosted encrypted backup.
 *
 * Orchestrates a hub-triggered restore: download the encrypted backup this
 * site itself produced, decrypt it with the locally-configured passphrase,
 * import the database, write the files back, repair what the new data broke, and
 * report the outcome to the hub. No passphrase ever travels over the wire — this
 * only works because the backup being restored was encrypted with the same
 * `backup.passphrase` still configured on this site.
 *
 * **Scope.** A restore is either `full` (database + files, the default and the
 * only behaviour before 1.13.0) or `database`. Database-only exists because the
 * two halves fail for different reasons and are usually wanted back
 * separately: a bad content edit, a plugin that mangled its own tables, or a
 * botched migration are all database problems, and rolling the *files* back
 * with them would also undo every plugin, theme and core update made since the
 * backup — re-opening whatever those updates fixed, including security fixes.
 * The URL rewrite is a database operation and still applies at either scope.
 *
 * **Files mode.** Within a full restore, files are either merged over the live
 * tree (the default, and the only behaviour before 1.22.0) or `replace`d, which
 * also deletes what the backup does not contain. See `File_Restorer`, including
 * why its normalisation falls the opposite way from `normalize_scope()`.
 *
 * **Table prefix.** A backup whose tables are not named the way this install
 * reads them is either refused (`keep`, the behaviour of every release before
 * 1.25.0) or renamed on the way in (`adopt`), which is what makes a backup
 * restorable onto a staging twin or a rebuilt site at all. See `Prefix_Remap`,
 * including why the old refusal's advice — edit `wp-config.php` — took the site
 * down along with the agent that was meant to perform the restore.
 *
 * **Addresses.** With `rewrite_urls` on, the backup's recorded home URL, admin
 * URL and filesystem path are replaced throughout the database with this
 * install's own. *This install's own* are read at pre-flight, before anything is
 * replaced, and carried to the rewrite in the report: `home` and `siteurl` are
 * rows in the options table, so from the swap onward the live ones are the
 * backup's, and a rewrite that reads them there points the restored site back at
 * the domain it was copied from. See `own_addresses()` and `rewrite_pairs()`.
 *
 * The scope, mode and prefix decision actually performed are reported back in
 * `report.scope`, `report.files.mode` and `report.prefix`, so the hub records
 * what happened rather than what it asked for.
 *
 * **A restore is a resumable job, not a function call.** `@set_time_limit( 0 )`
 * does not survive php-fpm's `request_terminate_timeout`, and wp-cron is itself a
 * loopback HTTP request with the web server's own timeout on top of it. So each
 * phase records its cursor as it goes (`Restore_Status`), stops when the tick's
 * budget is spent, and a watchdog event picks the job back up — including after a
 * kill the dying process could not react to.
 *
 * **Maintenance mode brackets each working tick, not the whole job**, and that is
 * forced by core: `wp_maintenance()` runs at `wp-settings.php` line ~79, long
 * before plugins load and with no carve-out for cron, so a lock held between
 * ticks would stop the very cron run that resumes the restore. Lifting it is also
 * *correct* for the database, because `Database_Importer` builds each table under
 * a temporary name and swaps it in atomically: between ticks the live tables are
 * untouched and the site is consistent. The file phase is the exception — a paused
 * file restore genuinely has a half-written tree — and it is accepted because the
 * alternative is a restore that cannot finish at all.
 *
 * **A failure message here is data, not output.** A restore runs under wp-cron with
 * nobody watching: the message a `RuntimeException` carries is reported to the hub as
 * a JSON string and escaped by whatever finally renders it. Escaping it at the throw
 * as well is what put `This backup&#039;s tables are named &quot;wp_...&quot;` in front
 * of an agency, so the `phpcs:ignore`s below are deliberate — `Database_Importer`
 * disables the same sniff for its whole file.
 */
class Restore_Manager {

	/** WP-cron hook that starts a restore in the background. */
	const CRON_HOOK = 'bulw_run_restore';

	/** WP-cron hook that continues a restore already in progress. */
	const CRON_HOOK_RESUME = 'bulw_resume_restore';

	/** Restore the database and the files (the historical behaviour). */
	const SCOPE_FULL = 'full';

	/** Restore only the database, leaving every file on disk untouched. */
	const SCOPE_DATABASE = 'database';

	/**
	 * The three files a run builds inside its working directory, in the order
	 * it builds them: the downloaded ciphertext, the archive it decrypts to,
	 * and the dump extracted out of that.
	 *
	 * Named constants because `Restore_Status` reads two of them as well — the
	 * download and decrypt phases block inside a single tick and save no cursor
	 * while they run, so the size of the file being written is the only honest
	 * progress figure either of them has, and a poller reads it directly.
	 */
	const WORK_BLOB    = 'backup.enc';
	const WORK_ARCHIVE = 'archive.zip';
	const WORK_SQL     = 'database.sql';

	/**
	 * Where a decryption paused between ticks keeps its stream state (1.54.0):
	 * key material, so a file in the working folder and never an option.
	 */
	const WORK_DECRYPT_STATE = 'decrypt.json';

	/**
	 * Ticks in a row whose download broke off before the run gives up on it
	 * (1.54.0). The bytes that did arrive are kept between them.
	 */
	const DOWNLOAD_RETRIES = 3;

	/**
	 * Headroom required over the measured need before a phase that writes to
	 * disk is allowed to start. A restore that runs out of space midway is the
	 * worst outcome in this file: a half-written file tree with nothing to go
	 * back to.
	 */
	const DISK_MARGIN = 1.15;

	/**
	 * Coerce a scope to one this build understands.
	 *
	 * Anything unrecognised becomes `full`, which is what every release before
	 * 1.13.0 did with any value at all — so an unknown scope can never
	 * silently skip work the caller expected to happen.
	 *
	 * @param string $scope Requested scope.
	 * @return string
	 */
	public static function normalize_scope( $scope ) {
		return self::SCOPE_DATABASE === $scope ? self::SCOPE_DATABASE : self::SCOPE_FULL;
	}

	/**
	 * Coerce a files mode to one this build understands.
	 *
	 * @see File_Restorer::normalize_mode() for why this one falls the other way.
	 *
	 * @param string $mode Requested mode.
	 * @return string
	 */
	public static function normalize_files_mode( $mode ) {
		return File_Restorer::normalize_mode( $mode );
	}

	/**
	 * Coerce a prefix mode to one this build understands.
	 *
	 * @see Prefix_Remap::normalize_mode() for why an unrecognised value is the
	 *      refusal rather than the rename.
	 *
	 * @param string $mode Requested mode.
	 * @return string
	 */
	public static function normalize_prefix_mode( $mode ) {
		return Prefix_Remap::normalize_mode( $mode );
	}

	/**
	 * Schedule a background restore. Called from the REST trigger so the
	 * request can return immediately.
	 *
	 * @param string $download_url      Absolute hub download URL for the backup blob.
	 * @param string $token             Single-use restore token.
	 * @param string $result_url        Absolute hub URL to report the outcome to.
	 * @param int    $restore_id        Hub-side restore id (for logging only).
	 * @param bool   $rewrite_urls      Whether to search/replace the backup's embedded URL for this site's own.
	 * @param string $scope             'full' (database + files) or 'database'.
	 * @param string $files_mode        'merge' or 'replace'.
	 * @param string $ciphertext_sha256 Digest the hub recorded for the blob, or ''.
	 * @param int    $size_bytes        Size the hub recorded for the blob, or 0.
	 * @param string $prefix_mode       'keep' (refuse a prefix mismatch) or 'adopt'.
	 */
	public static function schedule( $download_url, $token, $result_url, $restore_id, $rewrite_urls = true, $scope = self::SCOPE_FULL, $files_mode = File_Restorer::MODE_MERGE, $ciphertext_sha256 = '', $size_bytes = 0, $prefix_mode = Prefix_Remap::MODE_KEEP ) {
		wp_schedule_single_event(
			time(),
			self::CRON_HOOK,
			array(
				$download_url,
				$token,
				$result_url,
				(int) $restore_id,
				(bool) $rewrite_urls,
				self::normalize_scope( $scope ),
				self::normalize_files_mode( $files_mode ),
				(string) $ciphertext_sha256,
				(int) $size_bytes,
				self::normalize_prefix_mode( $prefix_mode ),
			)
		);
		// Nudge wp-cron so it runs promptly rather than on next visitor traffic.
		spawn_cron();
	}

	/**
	 * Whether this site is busy with its own data and must refuse another job.
	 *
	 * @return bool
	 */
	public static function is_running() {
		return Restore_Status::is_running();
	}

	/**
	 * Start a restore. Errors are reported to the hub, never thrown.
	 *
	 * @param string $download_url      Absolute hub download URL for the backup blob.
	 * @param string $token             Single-use restore token.
	 * @param string $result_url        Absolute hub URL to report the outcome to.
	 * @param int    $restore_id        Hub-side restore id.
	 * @param bool   $rewrite_urls      Whether to search/replace the backup's embedded URL for this site's own current one.
	 * @param string $scope             'full' (database + files) or 'database'.
	 * @param string $files_mode        'merge' or 'replace'.
	 * @param string $ciphertext_sha256 Digest the hub recorded for the blob, or ''.
	 * @param int    $size_bytes        Size the hub recorded for the blob, or 0.
	 * @param string $prefix_mode       'keep' (refuse a prefix mismatch) or 'adopt'.
	 */
	public static function run( $download_url, $token, $result_url, $restore_id = 0, $rewrite_urls = true, $scope = self::SCOPE_FULL, $files_mode = File_Restorer::MODE_MERGE, $ciphertext_sha256 = '', $size_bytes = 0, $prefix_mode = Prefix_Remap::MODE_KEEP ) {
		$job = array(
			'download_url'      => (string) $download_url,
			'download_token'    => (string) $token,
			'result_url'        => (string) $result_url,
			'restore_id'        => (int) $restore_id,
			'rewrite_urls'      => (bool) $rewrite_urls,
			'scope'             => self::normalize_scope( $scope ),
			'files_mode'        => self::normalize_files_mode( $files_mode ),
			'ciphertext_sha256' => (string) $ciphertext_sha256,
			'size_bytes'        => (int) $size_bytes,
			'prefix_mode'       => self::normalize_prefix_mode( $prefix_mode ),
			// Asked for by the trigger (Support\Safe_Boot::arm()); from here on
			// the status row carries it, which is what the safe-boot file reads
			// for every later tick — and what survives the options table swap.
			'safe_boot'         => class_exists( Safe_Boot::class ) && Safe_Boot::armed(),
		);
		if ( class_exists( Safe_Boot::class ) ) {
			Safe_Boot::disarm();
		}

		if ( ! Restore_Status::try_start( $job ) ) {
			// Refused, not failed: something else is already working on this
			// site's data. Saying so is the whole point — two restores of the
			// same backup would interleave their DROPs and CREATEs, and a backup
			// taken mid-restore would be stored as a good one.
			Downloader::report_result(
				$job['result_url'],
				$job['download_token'],
				array(
					'status' => 'failed',
					'error'  => 'This site is already busy with a backup or restore; nothing was changed. Try again once it has finished.',
				)
			);
			Audit_Log::record(
				Audit_Log::RESTORE_FAILED,
				array(
					'restore_id' => $job['restore_id'],
					'error'      => 'refused: another backup or restore is already running',
				)
			);
			return;
		}

		Restore_Status::log( sprintf( 'Restore started (%s UTC, plugin %s, PHP %s).', gmdate( 'Y-m-d H:i:s' ), defined( 'BULW_VERSION' ) ? BULW_VERSION : '?', PHP_VERSION ) );
		Restore_Status::log( sprintf( 'Scope %s, files %s, URL rewrite %s, table prefix %s.', $job['scope'], $job['files_mode'], $job['rewrite_urls'] ? 'on' : 'off', $job['prefix_mode'] ) );
		self::log_safe_boot( $job );

		self::execute();
	}

	/**
	 * Continue a restore that paused, or that was killed without pausing.
	 *
	 * Fired by the watchdog event `Restore_Status` keeps scheduled ahead of the
	 * run, which is what makes a hard kill survivable: the dying process cannot
	 * reschedule itself, so the event has to already exist — and by the prompt
	 * event a pausing tick schedules for its successor (`ARGS_NOW`).
	 *
	 * @param string $why The event's argument: 'watchdog' or 'now' (see
	 *                    `Restore_Status::ARGS_WATCHDOG`), or '' from a release
	 *                    that scheduled the hook without one.
	 */
	public static function resume( $why = '' ) {
		$status = Restore_Status::get();
		if ( null === $status || in_array( $status['step'], Restore_Status::TERMINAL_STEPS, true ) ) {
			Restore_Status::disarm_watchdog();
			return;
		}

		if ( ! self::acquire_lease() ) {
			// A tick of this restore is still running in another process — the
			// watchdog firing while a slow tick overran, most likely. Two ticks
			// replaying one cursor would insert the same rows twice, so this one
			// stands down; the running tick schedules its own successor when it
			// pauses, and re-arms the watchdog at every save in case it dies.
			Restore_Status::arm_watchdog();
			return;
		}

		Restore_Status::begin_tick( isset( $status['log'] ) && is_array( $status['log'] ) ? $status['log'] : array() );
		Restore_Status::log( sprintf( 'Resuming at step "%s"%s.', $status['step'], 'watchdog' === $why ? ' (watchdog)' : '' ) );
		self::log_safe_boot( isset( $status['job'] ) && is_array( $status['job'] ) ? $status['job'] : array() );
		self::execute();
	}

	/**
	 * Say in the run log whether this tick ran without the other plugins.
	 *
	 * Asked for and not active is the line worth having: the safe-boot file is
	 * missing or out of date, and a plugin that fatals on load will end this
	 * tick the way it ends every other request.
	 *
	 * @param array $job The job.
	 * @return void
	 */
	private static function log_safe_boot( array $job ) {
		if ( empty( $job['safe_boot'] ) || ! class_exists( Safe_Boot::class ) ) {
			return;
		}
		Restore_Status::log(
			Safe_Boot::active()
				? 'Safe boot: no plugin but Bulwarden was loaded for this tick.'
				: 'Safe boot was asked for, but this tick loaded every plugin (the safe-boot file is missing or out of date).'
		);
	}

	/**
	 * Run as much of the job as this tick has time for.
	 *
	 * Never throws: every failure is reported to the hub and recorded locally,
	 * because a restore that fails silently is indistinguishable from one that
	 * is still running.
	 */
	private static function execute() {
		@set_time_limit( 0 ); // phpcs:ignore WordPress.PHP.NoSilencedErrors.Discouraged, WordPress.PHP.DiscouragedPHPFunctions.runtime_configuration_set_time_limit, Squiz.PHP.DiscouragedFunctions.Discouraged -- a full-site restore routinely outlasts the host's default max_execution_time; this runs in a background wp-cron event, not a user-facing request.
		ignore_user_abort( true );

		$status = Restore_Status::get();
		if ( null === $status ) {
			self::release_lease();
			return;
		}

		// The first tick arrives through run(), which never asked; a resumed
		// one already holds it.
		if ( null === self::$lease && ! self::acquire_lease() ) {
			Restore_Status::arm_watchdog();
			return;
		}

		$job    = isset( $status['job'] ) && is_array( $status['job'] ) ? $status['job'] : array();
		$maint  = false;
		$paused = false;
		$failed = false;

		try {
			$paused = self::phases( $status, $job, $maint );
		} catch ( \Throwable $e ) {
			self::fail( $job, $e->getMessage() );
			self::maintenance_mode( false );
			self::drop_temp_tables();
			self::cleanup_work_dir();
			$failed = true;
		} finally {
			// Always lifted at the end of a tick — see the class docblock: a lock
			// held between ticks would stop the cron run that resumes the job.
			if ( $maint ) {
				self::maintenance_mode( false );
			}
		}

		if ( $paused && ! $failed ) {
			Restore_Status::arm_watchdog();
			// Ask wp-cron to come back promptly rather than waiting for traffic.
			Restore_Status::schedule_resume_now();
		}

		// Released before the next tick is spawned, or it would find the lease
		// held by a process that has finished with the restore and stand down —
		// wp-cron goes on running other plugins' events for a while after this
		// returns, and the process is alive for all of it.
		self::release_lease();

		if ( $paused && ! $failed ) {
			self::kick_cron();
		}
	}

	/**
	 * Ask wp-cron to come straight back for the next tick.
	 *
	 * **`spawn_cron()` cannot do this from here** — its first line returns under
	 * `DOING_CRON`, and a tick of a restore is by definition running inside
	 * `wp-cron.php`. `Support\Cron_Kick` carries the whole argument, the lock
	 * rules and the `DISABLE_WP_CRON` half; the scan's ticks use the same copy
	 * since 1.37.4. What is the restore's own is below.
	 *
	 * **The address comes from `report.destination`, never from `site_url()`**,
	 * and that is 1.27.2's rule one call site further on: `siteurl` is a row in
	 * the options table, so from the import's swap onward the wrapper answers
	 * with the *backup's* address — and a loopback sent there would be a request
	 * to somebody else's WordPress, while this restore sat waiting for the
	 * watchdog it could have skipped. The recording is made at pre-flight and
	 * persisted before any phase that can pause, so every tick that reaches this
	 * has one; a status without one is not guessed at, it simply does not kick.
	 *
	 * **A `doing_cron` lock that predates this tick is ours**, measured from
	 * `Restore_Status::tick_started()`: without that the throttle would only
	 * clear once `WP_CRON_LOCK_TIMEOUT` (60s) had passed, and every tick of the
	 * 25-second budget (1.54.0) would fall back to the watchdog.
	 *
	 * Called after the `finally` above has lifted maintenance mode, or core's 503
	 * splash answers the loopback instead of WordPress (the 1.27.3 wedge).
	 *
	 * @return bool Whether a successor was asked for. A refusal is not a
	 *              failure: the watchdog is armed behind this either way.
	 */
	private static function kick_cron() {
		return Cron_Kick::successor( self::recorded_site_url(), Restore_Status::tick_started() );
	}

	/**
	 * This install's own `siteurl`, as it was before the import could replace
	 * it — `own_addresses()`' recording, read back off the status row.
	 *
	 * `Restore_Status::after_options_swap()` is what carries the report across
	 * the swap, so this answers the same thing on either side of it. Returns ''
	 * when there is nothing recorded, which is the answer for a restore that
	 * has not reached pre-flight and for a status written by an older release.
	 *
	 * @return string Address with no trailing slash, or ''.
	 */
	private static function recorded_site_url() {
		$status = Restore_Status::get();
		if ( ! is_array( $status ) || ! isset( $status['report']['destination']['site'] ) ) {
			return '';
		}
		return untrailingslashit( (string) $status['report']['destination']['site'] );
	}

	/**
	 * Handle on the lock file while this process holds the tick lease.
	 *
	 * @var resource|null
	 */
	private static $lease = null;

	/**
	 * Claim the right to run a tick of the restore.
	 *
	 * The status row is the mutex between *runs*; this is the mutex between
	 * *ticks* of one run. The watchdog fires three minutes after it was armed
	 * whether or not the tick that armed it has finished, and a tick can outrun
	 * its budget — the pause check sits between statements, and a single swap
	 * of a large table, or a `RENAME` waiting on a metadata lock, can take
	 * longer than the margin. Two processes replaying one cursor would each
	 * insert the same rows.
	 *
	 * A file lock rather than an option, because the options table is exactly
	 * what the import replaces mid-run. Held until the process ends or
	 * `release_lease()` runs; the operating system drops it for a process that
	 * was killed. A filesystem that cannot lock at all (`$would_block` never
	 * set) is treated as unlocked, which is how every release before this
	 * behaved.
	 *
	 * @return bool True when this process may run a tick.
	 */
	private static function acquire_lease() {
		if ( null !== self::$lease ) {
			return true;
		}

		$base = self::prepare_base();
		$path = $base . '/tick.lock';

		// phpcs:disable WordPress.PHP.NoSilencedErrors.Discouraged, WordPress.WP.AlternativeFunctions -- a lock file in the restore's own working area; WP_Filesystem has no flock() and this must work inside a wp-cron request with no credentials.
		$handle = @fopen( $path, 'c' );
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
	 * Walk the phases from wherever the cursor left off.
	 *
	 * @param array $status Stored status.
	 * @param array $job    Job description.
	 * @param bool  $maint  Out param: whether maintenance mode was entered.
	 * @return bool True when the tick paused and should be resumed.
	 * @throws \RuntimeException On any unrecoverable failure.
	 */
	private static function phases( array $status, array $job, &$maint ) {
		$work = self::work_dir( $status );
		// work_dir() may have just recorded the directory and its name tag.
		$named  = Restore_Status::get();
		$named  = is_array( $named ) ? $named : $status;
		$enc    = $work . '/' . self::work_file( $named, 'blob' );
		$zip    = $work . '/' . self::work_file( $named, 'archive' );
		$sql    = $work . '/' . self::work_file( $named, 'sql' );
		$id_as  = self::work_file( $named, 'identity' );
		$report = isset( $status['report'] ) && is_array( $status['report'] ) ? $status['report'] : array();
		$cursor = isset( $status['cursor'] ) && is_array( $status['cursor'] ) ? $status['cursor'] : array();
		$step   = isset( $status['step'] ) ? (string) $status['step'] : Restore_Status::STEP_STARTING;

		$scope      = self::normalize_scope( isset( $job['scope'] ) ? $job['scope'] : self::SCOPE_FULL );
		$files_mode = self::normalize_files_mode( isset( $job['files_mode'] ) ? $job['files_mode'] : File_Restorer::MODE_MERGE );
		$do_files   = self::SCOPE_DATABASE !== $scope;

		$log   = static function ( $line ) {
			Restore_Status::log( $line );
		};
		$pause = static function () {
			return Restore_Status::tick_expired();
		};

		// ---- Pre-flight -----------------------------------------------------
		if ( self::before( $step, Restore_Status::STEP_DOWNLOAD ) ) {
			Restore_Status::begin_step( Restore_Status::STEP_CHECKING );

			// Before anything is downloaded, let alone replaced: the settings
			// row holding this site's pairing is about to be overwritten by the
			// backup's, and after that instant there is nothing left to read it
			// from. Into the working directory rather than an option, because
			// the swap destroys every option row there is. See `Identity`.
			if ( ! Identity::capture( $work, $id_as ) ) {
				Restore_Status::log( 'Could not record this site\'s own credentials before restoring; if this backup came from another site, the hub may not be able to reach this one afterwards.' );
			}

			// The same argument one row over. `home` and `siteurl` are option
			// rows too, so the addresses the rewrite has to rewrite *to* only
			// exist to be read until the import swaps the table in. Recorded in
			// the report rather than a file, because the report is what
			// `Restore_Status::after_options_swap()` puts back across the swap
			// and what every later tick reads — the same way the prefix decision
			// is made once and read back rather than made twice.
			$report['destination'] = self::own_addresses();

			$report = array_merge( $report, self::preflight( $job ) );
			Restore_Status::update( array( 'report' => $report ) );
			Restore_Status::finish_step( Restore_Status::STEP_CHECKING );
			$step = Restore_Status::STEP_DOWNLOAD;
		}

		// ---- Download -------------------------------------------------------
		if ( self::before( $step, Restore_Status::STEP_DECRYPT ) ) {
			// The size the hub recorded for the blob, which is what makes the
			// download the one step of a restore with an honest percentage from
			// its first second. 0 when this hub sent none — "no opinion", and
			// the hub renders bytes-so-far with no bar rather than a bar at 0%.
			Restore_Status::begin_step(
				Restore_Status::STEP_DOWNLOAD,
				array(
					'unit'  => 'bytes',
					'total' => isset( $job['size_bytes'] ) ? (int) $job['size_bytes'] : 0,
				)
			);
			// Resumable since 1.54.0: the bytes on disk are where the next
			// ranged request starts, and the cursor says when they are all
			// there (a hub that sent no size leaves nothing else to tell by).
			$cursor = Restore_Status::STEP_DOWNLOAD === ( $status['step'] ?? '' ) ? $cursor : array();
			if ( empty( $cursor['complete'] ) ) {
				if ( ! is_file( $enc ) ) {
					Restore_Status::log( 'Downloading the encrypted backup from the hub.' );
				}
				$error  = null;
				$result = Downloader::download_step( $job['download_url'], $job['download_token'], $enc, $pause, $error );
				clearstatcache( true, $enc );
				$have = is_file( $enc ) ? (int) filesize( $enc ) : 0;
				if ( Downloader::PAUSED === $result ) {
					Restore_Status::log( sprintf( 'Downloaded %s so far; continuing in the next round.', size_format( $have ) ) );
					Restore_Status::save_cursor( Restore_Status::STEP_DOWNLOAD, array( 'retries' => 0 ), array( 'done' => $have ) );
					return true;
				}
				if ( Downloader::RETRY === $result ) {
					$retries = (int) ( $cursor['retries'] ?? 0 ) + 1;
					if ( $retries > self::DOWNLOAD_RETRIES ) {
						throw new \RuntimeException( sprintf( 'The backup could not be downloaded from the hub, so nothing on this site was changed: %s', (string) $error ) ); // phpcs:ignore WordPress.Security.EscapeOutput.ExceptionNotEscaped -- reported to the hub, not rendered here; see the file docblock.
					}
					Restore_Status::log( sprintf( '%s Trying again (%d of %d).', (string) $error, $retries, self::DOWNLOAD_RETRIES ) );
					Restore_Status::save_cursor( Restore_Status::STEP_DOWNLOAD, array( 'retries' => $retries ), array( 'done' => $have ) );
					return true;
				}
				if ( Downloader::DONE !== $result ) {
					throw new \RuntimeException( $error ? $error : 'Could not download the backup from the hub.' ); // phpcs:ignore WordPress.Security.EscapeOutput.ExceptionNotEscaped -- reported to the hub, not rendered here; see the file docblock.
				}
				Restore_Status::save_cursor( Restore_Status::STEP_DOWNLOAD, array( 'complete' => true ), array( 'done' => $have ) );
			}

			$verify_error = null;
			$verified     = Downloader::verify( $enc, isset( $job['ciphertext_sha256'] ) ? $job['ciphertext_sha256'] : '', $verify_error );
			if ( false === $verified ) {
				throw new \RuntimeException( (string) $verify_error ); // phpcs:ignore WordPress.Security.EscapeOutput.ExceptionNotEscaped -- reported to the hub, not rendered here; see the file docblock.
			}
			// null means the hub told us no digest — "no opinion", not "failed".
			$report['blob_verified'] = ( true === $verified );
			Restore_Status::log(
				true === $verified
					? 'Downloaded backup verified against the digest the hub recorded.'
					: 'This hub did not send a digest for the backup, so its contents could not be checked before use.'
			);
			$downloaded = (int) @filesize( $enc ); // phpcs:ignore WordPress.PHP.NoSilencedErrors.Discouraged
			Restore_Status::finish_step(
				Restore_Status::STEP_DOWNLOAD,
				array(
					'done'  => $downloaded,
					// Measured, now that the file is here: a hub that declared
					// no size still ends this step with a real total rather than
					// a permanent "we cannot tell".
					'total' => $downloaded,
				)
			);
			$step = Restore_Status::STEP_DECRYPT;
			if ( self::out_of_time( $step ) ) {
				return true;
			}
		}

		// ---- Decrypt --------------------------------------------------------
		if ( self::before( $step, Restore_Status::STEP_DATABASE ) ) {
			Restore_Status::begin_step( Restore_Status::STEP_DECRYPT, array( 'unit' => 'bytes' ) );
			// Resumable since 1.54.0. The stream state is key material, so it
			// is kept in a file in the working folder beside the blob it
			// decrypts — never in the status option (Cipher::decrypt_start()).
			$cursor = Restore_Status::STEP_DECRYPT === ( $status['step'] ?? '' ) ? $cursor : array();
			if ( empty( $cursor['complete'] ) ) {
				$state_file = $work . '/' . self::work_file( $named, 'decrypt' );
				$decrypt    = self::read_decrypt_state( $state_file );
				if ( null === $decrypt ) {
					// No saved state: start from the beginning, whatever is on
					// disk (decrypt_step() cuts the archive back to `out`).
					self::require_space( dirname( $zip ), (int) @filesize( $enc ), 'decrypt the backup' ); // phpcs:ignore WordPress.PHP.NoSilencedErrors.Discouraged
					Restore_Status::log( 'Decrypting the backup.' );
					$decrypt = Cipher::decrypt_start( $enc, (string) Settings_Store::get( 'backup.passphrase' ) );
					self::write_decrypt_state( $state_file, $decrypt );
				}
				$finished = Cipher::decrypt_step(
					$enc,
					$zip,
					$decrypt,
					$pause,
					static function ( array $c ) use ( $state_file ) {
						self::write_decrypt_state( $state_file, $c );
						Restore_Status::save_cursor( Restore_Status::STEP_DECRYPT, array( 'in' => (int) $c['in'] ) );
					}
				);
				if ( ! $finished ) {
					Restore_Status::log( sprintf( 'Decrypted %s so far; continuing in the next round.', size_format( (int) $decrypt['out'] ) ) );
					return true;
				}
				Restore_Status::save_cursor( Restore_Status::STEP_DECRYPT, array( 'complete' => true ) );
				@unlink( $state_file ); // phpcs:ignore WordPress.PHP.NoSilencedErrors.Discouraged, WordPress.WP.AlternativeFunctions.unlink_unlink
			}

			$manifest = self::manifest_from_zip( $zip );

			// Decided here because this is the first moment the manifest exists,
			// and before the first DROP for the same reason every other
			// pre-flight is: a refusal has to cost nothing. Stored in the report
			// so a later tick, which skips this block entirely, reads back the
			// same decision rather than making a second one.
			$report['prefix'] = Prefix_Remap::plan( $manifest, isset( $job['prefix_mode'] ) ? $job['prefix_mode'] : Prefix_Remap::MODE_KEEP );

			// `new_url` is the address recorded at pre-flight rather than one read
			// here: it is the same figure the rewrite works from, and by now
			// `home_url()` may already be answering out of the backup's options
			// table.
			$report['old_url']      = isset( $manifest['home_url'] ) ? $manifest['home_url'] : '';
			$report['new_url']      = isset( $report['destination']['home'] ) ? (string) $report['destination']['home'] : '';
			$report['scope']        = $scope;
			$report['rewrite_urls'] = ! empty( $job['rewrite_urls'] );
			$report['manifest']     = array(
				'created_at' => isset( $manifest['created_at'] ) ? $manifest['created_at'] : '',
				'wp_version' => isset( $manifest['wp_version'] ) ? $manifest['wp_version'] : '',
				'agent'      => isset( $manifest['plugin_version'] ) ? $manifest['plugin_version'] : '',
			);
			Restore_Status::update( array( 'report' => $report ) );

			$decrypted = (int) @filesize( $zip ); // phpcs:ignore WordPress.PHP.NoSilencedErrors.Discouraged
			Restore_Status::finish_step(
				Restore_Status::STEP_DECRYPT,
				array(
					'done'      => $decrypted,
					'total'     => $decrypted,
					// It was an estimate while it ran, against the ciphertext.
					// The archive now exists, so its size is a measurement.
					'estimated' => false,
				)
			);

			// The blob is no longer needed, and it is the largest thing on disk.
			if ( is_file( $enc ) ) {
				@unlink( $enc ); // phpcs:ignore WordPress.PHP.NoSilencedErrors.Discouraged, WordPress.WP.AlternativeFunctions.unlink_unlink
			}

			$step   = Restore_Status::STEP_DATABASE;
			$cursor = array();
			if ( self::out_of_time( $step ) ) {
				return true;
			}
		}

		// ---- Database -------------------------------------------------------
		if ( self::before( $step, Restore_Status::STEP_FILES ) ) {
			Restore_Status::begin_step( Restore_Status::STEP_DATABASE, array( 'unit' => 'bytes' ) );

			if ( ! is_file( $sql ) || ! filesize( $sql ) ) {
				self::extract_member( $zip, 'database.sql', $sql );
			}

			// The importer's cursor counts bytes replayed out of the dump, so
			// the dump's own size is the denominator — the one figure that makes
			// the longest phase of a restore readable as a fraction rather than
			// as a statement count nobody can scale. Recorded once the dump is
			// on disk, which is the first moment it can be measured.
			Restore_Status::save_cursor(
				Restore_Status::STEP_DATABASE,
				$cursor,
				array( 'total' => (int) @filesize( $sql ) ) // phpcs:ignore WordPress.PHP.NoSilencedErrors.Discouraged
			);

			global $wpdb;
			$maint = self::maintenance_mode( true );

			$result = Database_Importer::import(
				$sql,
				array(
					'atomic'           => ! empty( $report['atomic_possible'] ),
					'options_table'    => $wpdb->options,
					// Empty unless the backup's prefix is not this site's and
					// the hub asked for the rename; see Prefix_Remap.
					'prefix'           => isset( $report['prefix'] ) && is_array( $report['prefix'] ) ? $report['prefix'] : array(),
					'cursor'           => $cursor,
					'should_pause'     => $pause,
					'log'              => $log,
					'on_progress'      => static function ( $c, $stats ) {
						Restore_Status::save_cursor( Restore_Status::STEP_DATABASE, $c, self::db_progress( $stats ) );
					},
					// The restored options table has just become the live one,
					// and with it every option row this site had is the
					// backup's — including the ones this restore runs on. Put
					// those back now, in this tick, rather than at the end of
					// the phase: on a large site the end is many ticks away,
					// and in between the next tick would find no status row to
					// resume from, no resumption event in the cron array, and
					// the hub would find a site answering under another site's
					// key.
					'on_options_table' => static function () use ( &$report, $work, $log, $id_as ) {
						Restore_Status::after_options_swap();
						Restore_Status::log( 'Options table swapped in; this restore\'s own state was put back so the next tick can find it.' );
						$changed = false;
						if ( ! isset( $report['identity'] ) ) {
							$report['identity'] = Identity::reapply( $work, $log, $id_as );
							$changed            = true;
						}
						// `active_plugins` is the backup's from this instant too.
						// If it does not name this plugin, the next tick loads
						// WordPress without the code that resumes the restore —
						// so this cannot wait for Post_Restore at the end of
						// the job. See Post_Restore::reactivate_self().
						if ( Post_Restore::reactivate_self( $log ) ) {
							$report['post'] = array_merge(
								isset( $report['post'] ) && is_array( $report['post'] ) ? $report['post'] : array(),
								array( 'reactivated_self' => true )
							);
							$changed        = true;
						}
						if ( $changed ) {
							Restore_Status::update( array( 'report' => $report ) );
						}
					},
				)
			);

			if ( empty( $result['done'] ) ) {
				// Lifted here rather than left to the tick's `finally`, and what
				// the difference buys is the length of the window in which a
				// request that dies leaves the lock behind. The import has
				// stopped; everything below this is option writes, and a lock
				// that outlives the request stops the wp-cron run that would
				// resume the restore — see out_of_time().
				self::maintenance_mode( false );
				$maint = false;
			}

			$report['db'] = self::db_report( $result );
			Restore_Status::update( array( 'report' => $report ) );

			if ( empty( $result['done'] ) ) {
				Restore_Status::save_cursor( Restore_Status::STEP_DATABASE, $result['cursor'], self::db_progress( $result ) );
				return true;
			}

			// Still inside maintenance mode, and deliberately: between the import
			// finishing and this running, every user on the site has no role at
			// all, because their capabilities are stored under a key built from
			// the old prefix. That window must not be one anybody can see.
			if ( ! empty( $report['prefix']['remap'] ) ) {
				$report['prefix']['tables'] = isset( $result['remapped'] ) ? (int) $result['remapped'] : 0;
				$report['prefix']           = Prefix_Remap::repair_keys( $report['prefix'], $log );
			}

			// Normally already done the moment the options table was swapped in
			// (above). This is the backstop for a dump that never named one, or
			// an import that reached here without the swap firing the callback.
			if ( ! isset( $report['identity'] ) ) {
				$report['identity'] = Identity::reapply( $work, $log, $id_as );
			}
			Restore_Status::update( array( 'report' => $report ) );

			Restore_Status::finish_step( Restore_Status::STEP_DATABASE, self::db_progress( $result ) );

			self::maintenance_mode( false );
			$maint = false;

			if ( is_file( $sql ) ) {
				@unlink( $sql ); // phpcs:ignore WordPress.PHP.NoSilencedErrors.Discouraged, WordPress.WP.AlternativeFunctions.unlink_unlink
			}

			$step   = Restore_Status::STEP_FILES;
			$cursor = array();
			Restore_Status::save_cursor( $step, $cursor );
			if ( self::out_of_time( $step ) ) {
				return true;
			}
		}

		// ---- Files ----------------------------------------------------------
		if ( self::before( $step, Restore_Status::STEP_URLS ) ) {
			if ( $do_files ) {
				Restore_Status::begin_step( Restore_Status::STEP_FILES, array( 'unit' => 'files' ) );
				if ( empty( $cursor ) ) {
					self::require_space( ABSPATH, self::uncompressed_bytes( $zip ), 'write the restored files' );
				}

				// Bracketed per tick exactly like the database phase: core and
				// plugin files are truncated and rewritten in place here, and a
				// visitor requesting a page mid-write gets a fatal error or a
				// half-old site. Taken for this tick only and given back the
				// moment the pass stops (below, and in the tick's `finally`),
				// because a lock held between ticks stops the cron run that
				// resumes the restore — the 1.27.3 lesson.
				$maint = self::maintenance_mode( true );

				$result = File_Restorer::restore(
					$zip,
					ABSPATH,
					array(
						'mode'         => $files_mode,
						'cursor'       => $cursor,
						'should_pause' => $pause,
						'log'          => $log,
						'on_progress'  => static function ( $c, $stats ) {
							Restore_Status::save_cursor( Restore_Status::STEP_FILES, $c, self::files_progress( $stats ) );
						},
					)
				);

				// The pass has stopped, finished or paused: everything below is
				// option writes, so the lock goes now rather than in `finally`,
				// which a killed request never reaches.
				self::maintenance_mode( false );
				$maint = false;

				$report['files'] = self::files_report( $result );
				Restore_Status::update( array( 'report' => $report ) );

				if ( empty( $result['done'] ) ) {
					Restore_Status::save_cursor( Restore_Status::STEP_FILES, $result['cursor'], self::files_progress( $result ) );
					return true;
				}

				Restore_Status::finish_step( Restore_Status::STEP_FILES, self::files_progress( $result ) );
			} else {
				// Database-only. `written` (not `restored`) is the key the hub
				// reads and the one `Restore.report` has always documented.
				$report['files'] = array(
					'written'          => 0,
					'skipped'          => 0,
					// `(object)`, matching files_report() above: the same key
					// must not be a JSON list here and a JSON object there.
					'skipped_reasons'  => (object) array(),
					'roots_not_pruned' => array(),
					'deleted'          => 0,
					'freed'            => 0,
					'mode'             => 'none',
					'scope'            => self::SCOPE_DATABASE,
				);
				Restore_Status::log( 'Database-only restore: every file on disk was left exactly as it was.' );
				Restore_Status::skip_step( Restore_Status::STEP_FILES, Restore_Status::SKIP_DATABASE_ONLY );
			}

			$step   = Restore_Status::STEP_URLS;
			$cursor = array();
			Restore_Status::save_cursor( $step, $cursor );
			if ( self::out_of_time( $step ) ) {
				return true;
			}
		}

		// ---- URL rewrite ----------------------------------------------------
		if ( self::before( $step, Restore_Status::STEP_FINISHING ) ) {
			$destination = isset( $report['destination'] ) && is_array( $report['destination'] ) ? $report['destination'] : array();
			$pairs       = ! empty( $job['rewrite_urls'] ) ? self::rewrite_pairs( self::manifest_from_zip( $zip ), $destination ) : array();

			if ( $pairs ) {
				Restore_Status::begin_step( Restore_Status::STEP_URLS, array( 'unit' => 'tables' ) );
				if ( empty( $cursor ) ) {
					Restore_Status::log( sprintf( 'Rewriting %d address pair(s) across the database.', count( $pairs ) ) );
					foreach ( $pairs as $pair ) {
						Restore_Status::log( sprintf( '  %s: %s → %s', $pair[2], $pair[0], $pair[1] ) );
					}
				}

				$result = Url_Rewriter::replace_pairs(
					$pairs,
					array(
						'cursor'       => $cursor,
						'should_pause' => $pause,
						'log'          => $log,
						'on_progress'  => static function ( $c, $stats ) {
							Restore_Status::save_cursor( Restore_Status::STEP_URLS, $c, self::urls_progress( $stats ) );
						},
					)
				);

				$report['urls'] = array(
					'tables'       => $result['tables'],
					'cells'        => $result['cells'],
					'cells_failed' => $result['cells_failed'],
					'pairs'        => $result['pairs'],
				);
				Restore_Status::update( array( 'report' => $report ) );

				if ( empty( $result['done'] ) ) {
					Restore_Status::save_cursor( Restore_Status::STEP_URLS, $result['cursor'], self::urls_progress( $result ) );
					return true;
				}

				Restore_Status::finish_step( Restore_Status::STEP_URLS, self::urls_progress( $result ) );
			} else {
				$report['urls'] = array(
					'tables'       => 0,
					'cells'        => 0,
					'cells_failed' => 0,
					'pairs'        => 0,
				);
				// Three different facts, and an agency reading the timeline is
				// owed the difference: the rewrite was turned off; or it was
				// asked for and the backup's recorded address already matches
				// this site's, so there was nothing to replace; or this site's
				// own address was never recorded, so there was nothing to
				// rewrite *to* that was not a guess.
				$reason = self::urls_skip_reason( $job, $destination );
				if ( Restore_Status::SKIP_UNKNOWN_ADDRESSES === $reason ) {
					Restore_Status::log( 'This site\'s own addresses were not recorded before the database was restored, so the backup\'s addresses were left in place rather than rewritten to a guess.' );
				}
				Restore_Status::skip_step( Restore_Status::STEP_URLS, $reason );
			}

			$step   = Restore_Status::STEP_FINISHING;
			$cursor = array();
			Restore_Status::save_cursor( $step, $cursor );
		}

		// ---- Finish ---------------------------------------------------------
		Restore_Status::begin_step( Restore_Status::STEP_FINISHING );

		$report['post']        = Post_Restore::run(
			array(
				'database'         => true,
				'files'            => $do_files,
				'log'              => $log,
				// Put back at the options-table swap, ticks ago; the final
				// report still has to say so.
				'reactivated_self' => ! empty( $report['post']['reactivated_self'] ),
			)
		);
		$report['maintenance'] = \JGMaintenance\Client\Maintenance_State::collect();
		$report['log']         = Restore_Status::log_lines();

		Settings_Store::save(
			array(
				'restore' => array(
					'last_result' => array(
						'time'       => time(),
						'restore_id' => (int) $job['restore_id'],
						'report'     => $report,
					),
				),
			)
		);

		$failed = isset( $report['db']['failed'] ) ? (int) $report['db']['failed'] : 0;
		Audit_Log::record(
			Audit_Log::RESTORE_SUCCEEDED,
			array(
				'restore_id' => (int) $job['restore_id'],
				'scope'      => $scope,
				'files_mode' => $do_files ? $files_mode : 'none',
				'db_failed'  => $failed,
				// Only when it happened: a row saying "prefix: keep" on every
				// ordinary restore is noise in a log read after an incident.
				'prefix'     => ! empty( $report['prefix']['remap'] )
					? $report['prefix']['from'] . ' → ' . $report['prefix']['to']
					: '',
			)
		);
		Restore_Status::finish( $report );
		Restore_Status::log( $failed > 0 ? sprintf( 'Restore finished with %d database error(s).', $failed ) : 'Restore finished cleanly.' );

		Downloader::report_result(
			$job['result_url'],
			$job['download_token'],
			array(
				'status' => 'success',
				'report' => $report,
			)
		);

		self::cleanup_work_dir();
		return false;
	}

	/**
	 * The importer's figures as a progress entry.
	 *
	 * Takes either the per-tick `stats()` or the final report — both carry the
	 * same four keys, which is what makes one reader enough.
	 *
	 * @param array $stats Importer stats or report.
	 * @return array
	 */
	private static function db_progress( array $stats ) {
		return array(
			'done'   => isset( $stats['offset'] ) ? (int) $stats['offset'] : 0,
			'detail' => array(
				'statements' => isset( $stats['statements'] ) ? (int) $stats['statements'] : 0,
				'tables'     => isset( $stats['tables'] ) ? (int) $stats['tables'] : 0,
				'failed'     => isset( $stats['failed'] ) ? (int) $stats['failed'] : 0,
			),
		);
	}

	/**
	 * The file restorer's figures as a progress entry.
	 *
	 * Takes either the per-tick `stats()` or the final report, exactly as
	 * `db_progress()` does — both carry the same five keys, which is what makes
	 * one reader enough and what stopped a finished step reporting itself at
	 * zero.
	 *
	 * **The three counters are one arithmetic, and the page is where that
	 * shows.** `done` counts the archive entries this pass has considered, so
	 * `written` plus `skipped` is `done` and every file the restore declined to
	 * write — this plugin's own directory, `wp-config.php`, the drop-ins — is
	 * accounted for beside the ones it wrote instead of being an unexplained
	 * shortfall. `deleted` belongs to the prune, which walks the live tree
	 * rather than the archive and therefore moves with `done` already at
	 * `total`.
	 *
	 * @param array $stats File restorer stats or report.
	 * @return array
	 */
	private static function files_progress( array $stats ) {
		return array(
			'done'   => isset( $stats['seen'] ) ? (int) $stats['seen'] : 0,
			'total'  => isset( $stats['entries'] ) ? (int) $stats['entries'] : 0,
			'detail' => array(
				'written' => isset( $stats['written'] ) ? (int) $stats['written'] : 0,
				'skipped' => isset( $stats['skipped'] ) ? (int) $stats['skipped'] : 0,
				'deleted' => isset( $stats['deleted'] ) ? (int) $stats['deleted'] : 0,
			),
		);
	}

	/**
	 * The address rewriter's figures as a progress entry.
	 *
	 * Counted in tables, not rows: the rewriter walks every table in the
	 * database and only it knows how many rows each holds, so tables is the
	 * only denominator that exists before the walk starts.
	 *
	 * @param array $stats Rewriter stats or report.
	 * @return array
	 */
	private static function urls_progress( array $stats ) {
		return array(
			'done'   => isset( $stats['tables'] ) ? (int) $stats['tables'] : 0,
			'total'  => isset( $stats['of'] ) ? (int) $stats['of'] : 0,
			'detail' => array(
				'cells'        => isset( $stats['cells'] ) ? (int) $stats['cells'] : 0,
				'cells_failed' => isset( $stats['cells_failed'] ) ? (int) $stats['cells_failed'] : 0,
			),
		);
	}

	/**
	 * Checks that must pass before anything is written or dropped.
	 *
	 * @param array $job Job description.
	 * @return array Fields to merge into the report.
	 * @throws \RuntimeException When the restore must not proceed.
	 */
	private static function preflight( array $job ) {
		$passphrase = (string) Settings_Store::get( 'backup.passphrase' );
		if ( '' === $passphrase ) {
			throw new \RuntimeException( 'No backup passphrase is set on the site.' );
		}
		if ( ! Cipher::is_supported() || ! class_exists( 'ZipArchive' ) ) {
			throw new \RuntimeException( 'Server is missing ZipArchive or libsodium.' );
		}

		// Two copies of the blob live on disk at once (encrypted + decrypted), so
		// twice its size is the floor before the first byte is fetched.
		$expected = isset( $job['size_bytes'] ) ? (int) $job['size_bytes'] : 0;
		if ( $expected > 0 ) {
			self::require_space( self::uploads_base(), $expected * 2, 'download and decrypt the backup' );
		}

		$caps    = Db_Capabilities::probe();
		$refusal = Db_Capabilities::refusal( $caps );
		if ( '' !== $refusal ) {
			throw new \RuntimeException( $refusal ); // phpcs:ignore WordPress.Security.EscapeOutput.ExceptionNotEscaped -- reported to the hub, not rendered here; see the file docblock.
		}

		Restore_Status::log(
			sprintf(
				'Database privileges: create %s, drop %s, rename %s.',
				$caps['create'] ? 'yes' : 'no',
				$caps['drop'] ? 'yes' : 'no',
				$caps['rename'] ? 'yes' : 'no'
			)
		);
		if ( empty( $caps['rename'] ) ) {
			Restore_Status::log( 'This database user cannot rename tables, so the restore cannot be atomic: a failure partway through will leave the database partly restored.' );
		}

		return array(
			'atomic_possible' => ! empty( $caps['rename'] ),
		);
	}

	/**
	 * Whether this tick is out of time to *begin* the phase it has reached.
	 *
	 * The budget is otherwise only consulted between statements, files and rows
	 * — inside a phase — and the two phases that cannot consult it at all are
	 * download and decrypt: each blocks in a single call for as long as the blob
	 * takes. So a tick routinely reaches the next boundary minutes past a
	 * 90-second budget, and before this it went straight on into whatever came
	 * next.
	 *
	 * **For the database phase that was actively harmful.** Its first act is to
	 * take WordPress' `.maintenance` lock; with the budget already spent it then
	 * ran one statement, found the budget spent and paused. The lock bought that
	 * one statement — and if the request did not survive the bookkeeping that
	 * follows the pause (a 150-second request being killed by php-fpm's
	 * `request_terminate_timeout` is the ordinary way that happens), nothing
	 * lifted it. `wp_maintenance()` runs at `wp-settings.php` line ~79 with no
	 * carve-out for cron, so from that moment the site answered core's 503 to
	 * *everything*, the wp-cron loopback that is the only thing that could
	 * resume the restore included, until core's own ten-minute staleness window
	 * let a request through. One slow download therefore wedged the restore for
	 * ten minutes at a time, with the site serving a maintenance splash to its
	 * visitors throughout and the hub's progress poll answered by core rather
	 * than by this plugin.
	 *
	 * The step is recorded before the pause, so the next tick begins that phase
	 * rather than repeating the one that has just finished.
	 *
	 * @param string $step   The phase about to be entered.
	 * @param array  $cursor Cursor for that phase — empty at a boundary.
	 * @return bool True when the caller should pause instead.
	 */
	private static function out_of_time( $step, array $cursor = array() ) {
		if ( ! Restore_Status::tick_expired() ) {
			return false;
		}
		Restore_Status::log( sprintf( 'This round is out of time before "%s" begins; will resume.', $step ) );
		Restore_Status::save_cursor( $step, $cursor );
		return true;
	}

	/**
	 * The addresses this install answers on, as its own database records them.
	 *
	 * **Read at pre-flight, before the import replaces them.** `home` and
	 * `siteurl` are ordinary option rows, and the restored options table carries
	 * the backup's — so this is only answerable before the swap, and the answer
	 * has to travel to the rewrite rather than be asked for again there.
	 *
	 * **`get_option()`, never `home_url()`/`site_url()`.** Those two force the
	 * *current request's* scheme onto the stored value (`is_ssl()`), and a
	 * restore runs inside a wp-cron loopback whose scheme is a fact about the
	 * loopback and not about the site: on a site whose recorded address is
	 * `http://` it hands back `https://`, and a rewrite built from that moves
	 * every address in the database to a scheme the server may not serve. The
	 * option is also what the `option_home`/`option_siteurl` filters answer with
	 * for a site that sets `WP_HOME`/`WP_SITEURL` in `wp-config.php`, so nothing
	 * is lost by not going through the wrappers.
	 *
	 * @return array{home:string,site:string}
	 */
	private static function own_addresses() {
		return array(
			'home' => untrailingslashit( (string) get_option( 'home' ) ),
			'site' => untrailingslashit( (string) get_option( 'siteurl' ) ),
		);
	}

	/**
	 * Why the address rewrite did nothing, as an id the hub holds the wording for.
	 *
	 * @param array $job         Job description.
	 * @param array $destination This site's own addresses, as recorded at pre-flight.
	 * @return string One of `Restore_Status`'s SKIP_* reasons.
	 */
	private static function urls_skip_reason( array $job, array $destination ) {
		if ( empty( $job['rewrite_urls'] ) ) {
			return Restore_Status::SKIP_NOT_REQUESTED;
		}
		if ( empty( $destination['home'] ) && empty( $destination['site'] ) ) {
			return Restore_Status::SKIP_UNKNOWN_ADDRESSES;
		}
		return Restore_Status::SKIP_NO_ADDRESSES;
	}

	/**
	 * The address pairs to rewrite, longest-needle-first ordering handled by the
	 * rewriter.
	 *
	 * Three pairs, not one. `home_url` alone leaves a WordPress-in-a-subdirectory
	 * install with its admin address still pointing at the old domain, and leaves
	 * the old absolute filesystem path in every plugin that stored one — which
	 * after a host move names a directory that no longer exists.
	 *
	 * **The addresses rewritten *to* are passed in and never read here, and that
	 * is the whole of this method's history.** This step runs after the database
	 * import, usually ticks after it, and by then `home_url()` and `site_url()`
	 * are answering out of the *backup's* options table. So the rewrite asked the
	 * backup where the backup had come from, and did one of two things: agreed
	 * with itself and rewrote nothing, leaving a restored site addressing the
	 * domain it was copied from; or — because `home_url()` forces the current
	 * request's scheme onto the value — differed from it by the scheme alone and
	 * rewrote the whole database from `http://old-site` to `https://old-site`,
	 * reporting every cell it changed as a success. Both outcomes look like a
	 * clean restore in the report and in the log.
	 *
	 * **An address that was never recorded produces no pair at all.** By the time
	 * this runs there is nowhere left to recover it from, and the guess is the
	 * bug above; the step is skipped as `unknown_addresses` and says so, which is
	 * this package's "nothing to do" and "we could not look" rule one more time.
	 * The filesystem path is the exception and is still read live: `ABSPATH` is a
	 * constant this request defined for itself, and no restore can change it.
	 *
	 * @param array $manifest    Backup manifest.
	 * @param array $destination This site's own addresses, as recorded at pre-flight.
	 * @return array Array of array( from, to, label ).
	 */
	private static function rewrite_pairs( array $manifest, array $destination ) {
		$pairs = array();

		$old_home = isset( $manifest['home_url'] ) ? untrailingslashit( (string) $manifest['home_url'] ) : '';
		$new_home = isset( $destination['home'] ) ? untrailingslashit( (string) $destination['home'] ) : '';
		if ( '' !== $old_home && '' !== $new_home && $old_home !== $new_home ) {
			$pairs[] = array( $old_home, $new_home, 'home URL' );
		}

		$old_site = isset( $manifest['site_url'] ) ? untrailingslashit( (string) $manifest['site_url'] ) : '';
		$new_site = isset( $destination['site'] ) ? untrailingslashit( (string) $destination['site'] ) : '';
		if ( '' !== $old_site && '' !== $new_site && $old_site !== $new_site ) {
			$pairs[] = array( $old_site, $new_site, 'WordPress address' );
		}

		// Trailing slashes are trimmed off both sides: replacing "/old/root/"
		// with "/new/root" (or the reverse) is how a rewrite leaves a doubled or
		// missing separator in every path it touches.
		$old_path = isset( $manifest['abspath'] ) ? untrailingslashit( wp_normalize_path( (string) $manifest['abspath'] ) ) : '';
		$new_path = untrailingslashit( wp_normalize_path( ABSPATH ) );
		if ( '' !== $old_path && $old_path !== $new_path ) {
			$pairs[] = array( $old_path, $new_path, 'site directory' );
		}

		return $pairs;
	}

	/**
	 * Normalise the importer's result into the report's `db` block.
	 *
	 * @param array $result Importer result.
	 * @return array
	 */
	private static function db_report( array $result ) {
		return array(
			// `statements` has always meant "executed"; it used to be
			// incremented for failures too, which read on the hub as success.
			'statements'       => (int) $result['statements'],
			'attempted'        => (int) $result['attempted'],
			'failed'           => (int) $result['failed'],
			'tables'           => (int) $result['tables'],
			'views'            => (int) $result['views'],
			'routines'         => (int) $result['routines'],
			'routines_failed'  => (int) $result['routines_failed'],
			'oversized'        => (int) $result['oversized'],
			// Rows a killed tick had already written, met again on the resume
			// and skipped. Additive; an older hub ignores it.
			'replayed'         => isset( $result['replayed'] ) ? (int) $result['replayed'] : 0,
			'errors'           => $result['errors'],
			'errors_truncated' => ! empty( $result['errors_truncated'] ),
			'atomic'           => ! empty( $result['atomic'] ),
			'atomic_skipped'   => $result['atomic_skipped'],
		);
	}

	/**
	 * Normalise the file restorer's result into the report's `files` block.
	 *
	 * @param array $result File restorer result.
	 * @return array
	 */
	private static function files_report( array $result ) {
		return array(
			'written'          => (int) $result['written'],
			'skipped'          => (int) $result['skipped'],
			// An *object* on the wire, always. PHP encodes an empty array as
			// `[]` and a populated one as `{}`, so this key changed JSON type
			// with its own contents — harmless for the hub, which checks before
			// it indexes, and a trap for anything that does not.
			'skipped_reasons'  => (object) $result['skipped_reasons'],
			// Managed roots `replace` left alone because the backup holds
			// nothing for them. Additive: an older hub ignores the key, and a
			// merge restore sends an empty list.
			'roots_not_pruned' => isset( $result['roots_not_pruned'] )
				? array_values( (array) $result['roots_not_pruned'] )
				: array(),
			'deleted'          => (int) $result['deleted'],
			'freed'            => (int) $result['freed'],
			'outside_root'     => (int) $result['outside_root'],
			'mode'             => (string) $result['mode'],
		);
	}

	/**
	 * Whether the run has not yet reached a given step.
	 *
	 * @param string $step   Current step.
	 * @param string $target Step to compare against.
	 * @return bool
	 */
	private static function before( $step, $target ) {
		$order = array(
			Restore_Status::STEP_STARTING  => 0,
			Restore_Status::STEP_CHECKING  => 1,
			Restore_Status::STEP_DOWNLOAD  => 2,
			Restore_Status::STEP_DECRYPT   => 3,
			Restore_Status::STEP_DATABASE  => 4,
			Restore_Status::STEP_FILES     => 5,
			Restore_Status::STEP_URLS      => 6,
			Restore_Status::STEP_FINISHING => 7,
		);

		$at = isset( $order[ $step ] ) ? $order[ $step ] : 0;
		$to = isset( $order[ $target ] ) ? $order[ $target ] : 0;
		return $at < $to;
	}

	/**
	 * Refuse a phase that cannot fit on disk.
	 *
	 * The backup half of this landed first (`Backup_Manager` refuses when free
	 * space is under twice the last encrypted size); the restore never got the
	 * counterpart, and it is the side where running out is unrecoverable. An
	 * unreadable `disk_free_space()` proceeds rather than blocking the restore on
	 * a number we could not get — the same call the backup side made.
	 *
	 * @param string $path   Directory whose filesystem is measured.
	 * @param int    $needed Bytes required.
	 * @param string $what   What the space is for, for the error text.
	 * @throws \RuntimeException When there is demonstrably not enough room.
	 */
	private static function require_space( $path, $needed, $what ) {
		if ( $needed <= 0 ) {
			return;
		}

		$free = @disk_free_space( $path ); // phpcs:ignore WordPress.PHP.NoSilencedErrors.Discouraged
		if ( ! is_numeric( $free ) || $free <= 0 ) {
			return;
		}

		$required = (int) ( $needed * self::DISK_MARGIN );
		if ( $free >= $required ) {
			Restore_Status::log( sprintf( 'Disk check for %s: %s free, %s needed.', $what, size_format( (int) $free ), size_format( $required ) ) );
			return;
		}

		$message = sprintf(
			'Not enough disk space to %1$s: %2$s free, about %3$s needed. Nothing was changed.',
			$what,
			size_format( (int) $free ),
			size_format( $required )
		);
		throw new \RuntimeException( $message ); // phpcs:ignore WordPress.Security.EscapeOutput.ExceptionNotEscaped -- reported to the hub, not rendered here; see the file docblock.
	}

	/**
	 * Total uncompressed size of the archive's `files/` entries.
	 *
	 * @param string $zip_path Archive path.
	 * @return int Bytes, or 0 if the archive cannot be read.
	 */
	private static function uncompressed_bytes( $zip_path ) {
		$zip = new ZipArchive();
		if ( true !== $zip->open( $zip_path ) ) {
			return 0;
		}

		$total = 0;
		for ( $i = 0; $i < $zip->numFiles; $i++ ) {
			$stat = $zip->statIndex( $i );
			if ( is_array( $stat ) && isset( $stat['name'], $stat['size'] ) && 0 === strpos( $stat['name'], 'files/' ) ) {
				$total += (int) $stat['size'];
			}
		}
		$zip->close();

		return $total;
	}

	/**
	 * Record and report a restore failure.
	 *
	 * @param array  $job    Job description.
	 * @param string $reason Human-readable error.
	 */
	private static function fail( array $job, $reason ) {
		$report = array();
		$status = Restore_Status::get();
		if ( is_array( $status ) && isset( $status['report'] ) && is_array( $status['report'] ) ) {
			$report = $status['report'];
		}
		$report['log'] = Restore_Status::log_lines();

		Restore_Status::log( 'Restore failed: ' . $reason );
		Restore_Status::fail( $reason, $report );

		Audit_Log::record(
			Audit_Log::RESTORE_FAILED,
			array(
				'restore_id' => isset( $job['restore_id'] ) ? (int) $job['restore_id'] : 0,
				'error'      => $reason,
			)
		);
		Downloader::report_result(
			isset( $job['result_url'] ) ? $job['result_url'] : '',
			isset( $job['download_token'] ) ? $job['download_token'] : '',
			array(
				'status' => 'failed',
				'error'  => $reason,
				'report' => $report,
			)
		);
	}

	/**
	 * Read manifest.json out of the decrypted archive.
	 *
	 * @param string $zip_path Path to the .zip.
	 * @return array
	 * @throws \RuntimeException When the manifest is missing/invalid.
	 */
	private static function manifest_from_zip( $zip_path ) {
		$zip = new ZipArchive();
		if ( true !== $zip->open( $zip_path ) ) {
			throw new \RuntimeException( 'Decrypted file is not a valid backup archive (wrong passphrase?).' );
		}
		$raw = $zip->getFromName( 'manifest.json' );
		$zip->close();

		$manifest = json_decode( (string) $raw, true );
		if ( ! is_array( $manifest ) ) {
			throw new \RuntimeException( 'Backup manifest is missing or unreadable.' );
		}
		return $manifest;
	}

	/**
	 * Stream one archive member to a destination file.
	 *
	 * @param string $zip_path Archive path.
	 * @param string $member   Member name inside the zip.
	 * @param string $dest     Destination path.
	 * @throws \RuntimeException When the member is missing.
	 */
	private static function extract_member( $zip_path, $member, $dest ) {
		$zip = new ZipArchive();
		if ( true !== $zip->open( $zip_path ) ) {
			throw new \RuntimeException( 'Cannot open backup archive.' );
		}
		$stream = $zip->getStream( $member );
		if ( ! $stream ) {
			$zip->close();
			throw new \RuntimeException( "Backup is missing $member." ); // phpcs:ignore WordPress.Security.EscapeOutput.ExceptionNotEscaped -- reported to the hub, not rendered here; see the file docblock.
		}
		$stat     = $zip->statName( $member );
		$expected = is_array( $stat ) && isset( $stat['size'] ) ? (int) $stat['size'] : -1;
		$out      = fopen( $dest, 'wb' ); // phpcs:ignore WordPress.WP.AlternativeFunctions.file_system_operations_fopen
		$copied   = $out ? stream_copy_to_stream( $stream, $out ) : false;
		fclose( $stream ); // phpcs:ignore WordPress.WP.AlternativeFunctions.file_system_operations_fclose
		$closed = $out ? fclose( $out ) : false; // phpcs:ignore WordPress.WP.AlternativeFunctions.file_system_operations_fclose
		$zip->close();
		// A short dump imports as a dump that simply ends early: the last
		// statement is lost and nothing says so (1.34.0). Measured against
		// the size the archive declares before a byte of it is imported.
		if ( false === $copied || ! $closed || ( $expected >= 0 && (int) $copied !== $expected ) ) {
			@unlink( $dest ); // phpcs:ignore WordPress.PHP.NoSilencedErrors.Discouraged, WordPress.WP.AlternativeFunctions.unlink_unlink
			throw new \RuntimeException( "Could not write $member in full — the disk is probably full." ); // phpcs:ignore WordPress.Security.EscapeOutput.ExceptionNotEscaped -- reported to the hub, not rendered here.
		}
	}

	/**
	 * Read a paused decryption's state, or null when there is none (or it
	 * cannot be read, which restarts the decryption rather than guessing).
	 *
	 * @param string $path State file.
	 * @return array|null
	 */
	private static function read_decrypt_state( $path ) {
		$raw   = is_file( $path ) ? @file_get_contents( $path ) : false; // phpcs:ignore WordPress.PHP.NoSilencedErrors.Discouraged, WordPress.WP.AlternativeFunctions.file_get_contents_file_get_contents
		$state = false === $raw ? null : json_decode( $raw, true );
		return is_array( $state ) && ! empty( $state['state'] ) && isset( $state['in'], $state['out'] ) ? $state : null;
	}

	/**
	 * Save a paused decryption's state atomically: a tick killed mid-write
	 * leaves the previous state, never half of a new one.
	 *
	 * @param string $path  State file.
	 * @param array  $state Cursor from Cipher::decrypt_start()/decrypt_step().
	 * @throws \RuntimeException When it cannot be written.
	 */
	private static function write_decrypt_state( $path, array $state ) {
		// phpcs:disable WordPress.WP.AlternativeFunctions -- a checkpoint in the restore's own working folder; WP_Filesystem has no atomic rename.
		if ( false === file_put_contents( $path . '.tmp', wp_json_encode( $state ) ) || ! rename( $path . '.tmp', $path ) ) {
			throw new \RuntimeException( 'Could not save the decryption\'s progress (out of disk space?).' );
		}
		// phpcs:enable WordPress.WP.AlternativeFunctions
	}

	/**
	 * Enter or leave WordPress' own maintenance mode.
	 *
	 * Written and removed exactly as core's `wp_maintenance()` reads it: raw file
	 * operations at the web root, silenced so a read-only root cannot fatal the
	 * restore. Core ignores a lock older than ten minutes, which means a lock left
	 * behind by a killed tick expires on its own — and until it does, it is the
	 * `maintenance` state the health snapshot already reports and `Repair_Manager`
	 * already clears.
	 *
	 * @param bool $enable Whether to enter (true) or leave (false).
	 * @return bool Whether the lock is now believed to be in place.
	 */
	private static function maintenance_mode( $enable ) {
		$file = ABSPATH . '.maintenance';

		// phpcs:disable WordPress.PHP.NoSilencedErrors.Discouraged, WordPress.WP.AlternativeFunctions, PluginCheck.CodeAnalysis.WriteFile.ABSPATHDetected -- the .maintenance sentinel must live at ABSPATH root exactly as core's wp_maintenance() reads it; wp_upload_dir() is not where WordPress looks for it.
		if ( $enable ) {
			$written = @file_put_contents( $file, '<?php $upgrading = ' . time() . '; ?>' );
			return false !== $written;
		}
		if ( file_exists( $file ) ) {
			@unlink( $file );
		}
		// phpcs:enable WordPress.PHP.NoSilencedErrors.Discouraged, WordPress.WP.AlternativeFunctions, PluginCheck.CodeAnalysis.WriteFile.ABSPATHDetected
		return false;
	}

	/**
	 * The uploads base directory, where restore working files live.
	 *
	 * @return string
	 */
	private static function uploads_base() {
		$uploads = wp_upload_dir();
		return trailingslashit( $uploads['basedir'] ) . 'bulw-restore';
	}

	/**
	 * The base directory, created and sealed against the web server on first
	 * use. Both the working directories and the tick lease live under it.
	 *
	 * @return string
	 */
	private static function prepare_base() {
		$base = self::uploads_base();
		if ( ! is_dir( $base ) ) {
			wp_mkdir_p( $base );
			file_put_contents( $base . '/.htaccess', "Require all denied\nDeny from all\n" ); // phpcs:ignore WordPress.WP.AlternativeFunctions.file_system_operations_file_put_contents
		}
		self::seal( $base );
		return $base;
	}

	/**
	 * Refuse the web server a directory, as far as a file can (1.34.0).
	 *
	 * `.htaccess` is Apache's; IIS reads `web.config` and ignores it, and nginx
	 * reads neither — which is why the working files also get names nobody can
	 * guess (`work_file()`) and why each working directory carries an empty
	 * `index.html` of its own, so a server with listings on shows nothing.
	 * Written only when missing, so an operator's own copy is left alone.
	 *
	 * @param string $dir Directory to seal.
	 */
	private static function seal( $dir ) {
		// phpcs:disable WordPress.WP.AlternativeFunctions.file_system_operations_file_put_contents, WordPress.PHP.NoSilencedErrors.Discouraged
		if ( ! file_exists( $dir . '/index.html' ) ) {
			@file_put_contents( $dir . '/index.html', '' );
		}
		if ( ! file_exists( $dir . '/web.config' ) ) {
			@file_put_contents(
				$dir . '/web.config',
				"<?xml version=\"1.0\" encoding=\"UTF-8\"?>\n<configuration>\n  <system.webServer>\n    <authorization>\n      <deny users=\"*\" />\n    </authorization>\n  </system.webServer>\n</configuration>\n"
			);
		}
		// phpcs:enable WordPress.WP.AlternativeFunctions.file_system_operations_file_put_contents, WordPress.PHP.NoSilencedErrors.Discouraged
	}

	/**
	 * The name of one of this run's working files (1.34.0).
	 *
	 * Random per run, like the backup's own (`Backup_Manager`): the blob, the
	 * archive, the dump and the captured identity used to sit at fixed names,
	 * so on a server that ignores `.htaccess` the one unknown in their URL was
	 * the eight characters of the directory. A run that began before this
	 * carries no tag and keeps the fixed names, so it resumes into its own
	 * files.
	 *
	 * @param array  $status Stored status.
	 * @param string $kind   blob | archive | sql | identity.
	 * @return string Basename.
	 */
	public static function work_file( array $status, $kind ) {
		$legacy = array(
			'blob'     => self::WORK_BLOB,
			'archive'  => self::WORK_ARCHIVE,
			'sql'      => self::WORK_SQL,
			'identity' => Identity::FILE,
			'decrypt'  => self::WORK_DECRYPT_STATE,
		);
		$tag    = isset( $status['work_tag'] ) ? (string) $status['work_tag'] : '';
		if ( ! isset( $legacy[ $kind ] ) ) {
			return '';
		}
		if ( ! preg_match( '/\A[a-z0-9]{12,40}\z/i', $tag ) ) {
			return $legacy[ $kind ];
		}
		$dot = strrpos( $legacy[ $kind ], '.' );
		return substr( $legacy[ $kind ], 0, $dot ) . '-' . $tag . substr( $legacy[ $kind ], $dot );
	}

	/**
	 * The working directory for this run, creating and recording it on the first
	 * tick and reusing it on every later one — the decrypted archive is the most
	 * expensive thing here to produce twice.
	 *
	 * @param array $status Stored status.
	 * @return string
	 */
	private static function work_dir( array $status ) {
		$base = self::prepare_base();

		$work = isset( $status['work_dir'] ) ? (string) $status['work_dir'] : '';
		if ( '' !== $work && is_dir( $work ) ) {
			return $work;
		}

		// Nothing else is running (the status row is the mutex), so any leftover
		// work directory belongs to a dead run and is holding a plaintext copy of
		// a site — the same argument as Backup_Manager::reap_orphaned_work_dirs().
		self::reap_orphans( $base );

		$work = $base . '/work-' . wp_generate_password( 8, false, false );
		wp_mkdir_p( $work );
		self::seal( $work );
		Restore_Status::update(
			array(
				'work_dir' => $work,
				'work_tag' => strtolower( wp_generate_password( 20, false, false ) ),
			)
		);
		return $work;
	}

	/**
	 * Drop the temporary tables this run's import built, if it built any.
	 *
	 * The prefix is read from the saved database cursor. Never throws: this
	 * runs on the way out of a failure, and must not become a second one.
	 */
	private static function drop_temp_tables() {
		try {
			$status = Restore_Status::get();
			$cursor = is_array( $status ) && isset( $status['cursor'] ) && is_array( $status['cursor'] ) ? $status['cursor'] : array();
			$prefix = isset( $cursor['tmp_prefix'] ) ? (string) $cursor['tmp_prefix'] : '';
			if ( '' !== $prefix ) {
				$gone = Database_Importer::drop_temp_tables( $prefix );
				if ( $gone ) {
					Restore_Status::log( sprintf( 'Dropped %d temporary table(s) the interrupted import had built.', $gone ) );
				}
			}
		} catch ( \Throwable $e ) {
			Restore_Status::log( 'Could not drop the temporary tables: ' . $e->getMessage() );
		}
	}

	/**
	 * Delete work-* directories left by runs that died without cleaning up.
	 *
	 * @param string $base Restore working base directory.
	 */
	private static function reap_orphans( $base ) {
		$entries = @scandir( $base ); // phpcs:ignore WordPress.PHP.NoSilencedErrors.Discouraged, WordPress.WP.AlternativeFunctions.file_system_operations_scandir
		foreach ( (array) $entries as $entry ) {
			if ( 0 !== strpos( (string) $entry, 'work-' ) ) {
				continue;
			}
			$path = $base . '/' . $entry;
			if ( is_dir( $path ) ) {
				self::delete_dir( $path );
				Restore_Status::log( 'Removed a leftover working directory from a run that did not finish: ' . $entry );
			}
		}

		// The database half of the same argument: a run that died mid-import
		// left its temporary tables behind, and nothing else is running.
		try {
			$gone = Database_Importer::drop_temp_tables();
			if ( $gone ) {
				Restore_Status::log( sprintf( 'Dropped %d temporary table(s) left by a restore that did not finish.', $gone ) );
			}
		} catch ( \Throwable $e ) {
			Restore_Status::log( 'Could not drop leftover temporary tables: ' . $e->getMessage() );
		}
	}

	/**
	 * Remove this run's working directory and everything in it.
	 */
	private static function cleanup_work_dir() {
		$status = Restore_Status::get();
		$work   = ( is_array( $status ) && isset( $status['work_dir'] ) ) ? (string) $status['work_dir'] : '';
		if ( '' !== $work && is_dir( $work ) ) {
			self::delete_dir( $work );
		}
	}

	/**
	 * Recursively delete a directory.
	 *
	 * @param string $path Absolute directory path.
	 */
	private static function delete_dir( $path ) {
		try {
			$iterator = new \RecursiveIteratorIterator(
				new \RecursiveDirectoryIterator( $path, \FilesystemIterator::SKIP_DOTS | \FilesystemIterator::UNIX_PATHS ),
				\RecursiveIteratorIterator::CHILD_FIRST,
				\RecursiveIteratorIterator::CATCH_GET_CHILD
			);
			foreach ( $iterator as $item ) {
				if ( $item->isDir() ) {
					@rmdir( (string) $item->getPathname() ); // phpcs:ignore WordPress.PHP.NoSilencedErrors.Discouraged, WordPress.WP.AlternativeFunctions.file_system_operations_rmdir
				} else {
					@unlink( (string) $item->getPathname() ); // phpcs:ignore WordPress.PHP.NoSilencedErrors.Discouraged, WordPress.WP.AlternativeFunctions.unlink_unlink
				}
			}
		} catch ( \Throwable $e ) {
			return;
		}
		@rmdir( $path ); // phpcs:ignore WordPress.PHP.NoSilencedErrors.Discouraged, WordPress.WP.AlternativeFunctions.file_system_operations_rmdir
	}
}
