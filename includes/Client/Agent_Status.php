<?php
/**
 * What the agent itself is doing right now — `GET /jgm/v1/status` (1.37.0).
 *
 * The health snapshot (`GET /health`) describes the *site*: versions,
 * inventory, disk, Site Health. Nothing in it says whether *this plugin* is
 * working — whether a scan the hub started an hour ago is still walking, which
 * phase it is in and how many files it has read; whether a backup is uploading
 * or has sat at "archiving" since the host killed it; whether the wp-cron tick
 * every one of those jobs waits for is overdue by forty minutes because the
 * site gets no traffic and `DISABLE_WP_CRON` is set. Each answer already exists
 * somewhere on the site (`Backup_Status`, `Scan_Store`'s run state,
 * `Restore_Status`, the cron array), and each had a reader only for its own
 * job. This is the one place they are read together, so a hub operator asking
 * "is the agent on this site stuck?" gets the whole answer in one round trip.
 *
 * **Read-only, and it starts nothing.** Asking must never be the thing that
 * changes the answer: no cron is spawned, no stale run is reaped, no rule table
 * is fetched.
 *
 * **Ids, never sentences**, the `Restore_Status` rule: a job's `state` is one of
 * `idle | queued | running | stalled | done | failed | cancelled` and the hub
 * holds the wording, in the reader's language.
 *
 * **Nothing that is a secret leaves**, and the cron half is where that takes
 * care: a scan's and a backup's queued event carries the hub's single-use
 * bearer token in its *arguments*, so an event is reported by hook, time and
 * count and its arguments are never read out. A backup's status goes through
 * `Backup_Status::get_public()` and a restore's through
 * `Restore_Status::get_public()`, which already strip their tokens and working
 * paths; the restore's run log is left to `GET /restore`, which exists for it.
 * Pinned by `tests/standalone/agent_status_test.php`.
 *
 * @package JGMaintenance
 */

namespace JGMaintenance\Client;

use JGMaintenance\Backup\Backup_Manager;
use JGMaintenance\Backup\Backup_Status;
use JGMaintenance\Restore\Restore_Manager;
use JGMaintenance\Restore\Restore_Status;
use JGMaintenance\Scan\Rule_Sync;
use JGMaintenance\Scan\Scan_Manager;
use JGMaintenance\Scan\Scan_Store;
use JGMaintenance\Support\Settings_Store;

defined( 'ABSPATH' ) || exit;

/**
 * Builds the agent-status payload.
 */
class Agent_Status {

	/**
	 * Prefix every cron hook of this plugin carries. Only these are listed: the
	 * rest of the site's cron array is other plugins' business, and is counted
	 * (for `overdue`) but never named.
	 */
	const HOOK_PREFIX = 'bulw_';

	/**
	 * An event this far past its time has been missed rather than merely not
	 * reached yet: wp-cron runs on the next request after an event falls due, so
	 * a minute late is ordinary on any site and an hour late is a site whose
	 * cron is not being run.
	 */
	const OVERDUE_GRACE = 60;

	/** Most cron rows listed — one per distinct hook. */
	const MAX_EVENTS = 50;

	/**
	 * The whole payload.
	 *
	 * @return array
	 */
	public static function collect() {
		$now  = time();
		$cron = function_exists( '_get_cron_array' ) ? _get_cron_array() : array();
		$cron = is_array( $cron ) ? $cron : array();

		$rules = class_exists( Rule_Sync::class ) ? Rule_Sync::summary() : array();

		return array(
			'generated_at'  => $now,
			'agent_version' => BULW_VERSION,
			'agent'         => array(
				'version'           => BULW_VERSION,
				'connected'         => (bool) Settings_Store::get( 'client.connected', false ),
				// The hub's own address as this site learned it from the branding
				// push. Not a secret — the hub sent it — and the one thing that
				// tells an operator a site is reporting to a different hub (a
				// staging copy, an old domain) than the one asking.
				'hub_url'           => (string) Settings_Store::get( 'client.hub_url', '' ),
				'passphrase_set'    => '' !== trim( (string) Settings_Store::get( 'backup.passphrase', '' ) ),
				'hub_login_enabled' => Hub_Login::is_enabled(),
				'rules'             => array(
					'version'    => isset( $rules['version'] ) ? (string) $rules['version'] : '',
					'fetched_at' => isset( $rules['fetched_at'] ) ? (int) $rules['fetched_at'] : 0,
					'added'      => isset( $rules['added'] ) ? (int) $rules['added'] : 0,
					'withdrawn'  => isset( $rules['withdrawn'] ) ? (int) $rules['withdrawn'] : 0,
				),
				'maintenance'       => self::maintenance_state(),
			),
			'runtime'       => self::runtime(),
			'jobs'          => array(
				'backup'  => self::backup_job(
					Backup_Status::get_public(),
					Backup_Status::is_running(),
					self::next_run( $cron, Backup_Manager::CRON_HOOK ),
					$now
				),
				'scan'    => self::scan_job(
					Scan_Store::get_state(),
					Scan_Store::get_result(),
					self::next_run( $cron, Scan_Manager::CRON_HOOK ),
					Scan_Manager::STATE_TTL,
					$now
				),
				'restore' => self::restore_job(
					Restore_Status::get_public(),
					Restore_Status::is_running(),
					self::next_run( $cron, Restore_Manager::CRON_HOOK ),
					$now
				),
			),
			'cron'          => self::cron_summary( $cron, self::cron_lock(), self::constant_true( 'DISABLE_WP_CRON' ), self::constant_true( 'ALTERNATE_WP_CRON' ), $now ),
		);
	}

	/**
	 * A backup, from `Backup_Status::get_public()`.
	 *
	 * @param array|null $status    Public status, or null when no backup ever ran.
	 * @param bool       $is_running Backup_Status::is_running().
	 * @param int        $queued_at  Next scheduled `bulw_run_backup`, 0 for none.
	 * @param int        $now        Current time.
	 * @return array
	 */
	public static function backup_job( $status, $is_running, $queued_at, $now ) {
		$job = array(
			'state'     => 'idle',
			'queued_at' => (int) $queued_at,
		);
		if ( ! is_array( $status ) ) {
			return $queued_at > 0 ? array_merge( $job, array( 'state' => 'queued' ) ) : $job;
		}

		$step    = isset( $status['step'] ) ? (string) $status['step'] : '';
		$updated = isset( $status['updated_at'] ) ? (int) $status['updated_at'] : 0;

		if ( Backup_Status::STEP_DONE === $step ) {
			$state = 'done';
		} elseif ( Backup_Status::STEP_FAILED === $step ) {
			$state = 'failed';
		} elseif ( Backup_Status::STEP_CANCELLED === $step ) {
			$state = 'cancelled';
		} else {
			// Non-terminal: the plugin's own staleness rule decides, the one
			// every backup entry point is refused or let through on.
			$state = $is_running ? 'running' : 'stalled';
		}
		// A finished run with a new one already queued behind it: the queue is
		// the news.
		if ( $queued_at > 0 && in_array( $state, array( 'done', 'failed', 'cancelled', 'stalled' ), true ) ) {
			$state = 'queued';
		}

		return array_merge(
			$job,
			array(
				'state'         => $state,
				'backup_id'     => isset( $status['backup_id'] ) ? (int) $status['backup_id'] : 0,
				'step'          => $step,
				'started_at'    => isset( $status['started_at'] ) ? (int) $status['started_at'] : 0,
				'updated_at'    => $updated,
				'quiet_seconds' => $updated > 0 ? max( 0, (int) $now - $updated ) : 0,
				'bytes_done'    => isset( $status['bytes_done'] ) ? (int) $status['bytes_done'] : 0,
				'bytes_total'   => isset( $status['bytes_total'] ) ? (int) $status['bytes_total'] : 0,
				'speed_bps'     => isset( $status['speed_bps'] ) ? (int) $status['speed_bps'] : 0,
				'error'         => isset( $status['error'] ) ? (string) $status['error'] : '',
			)
		);
	}

	/**
	 * A malware scan, from its in-progress state and its last stored result.
	 *
	 * A scan keeps state only while it runs and stores nothing about one that
	 * failed (the failure goes straight to the hub), so the shape is "the run
	 * now, if any" plus "the last one that finished".
	 *
	 * @param array|null $state     Scan_Store::get_state().
	 * @param array|null $result    Scan_Store::get_result().
	 * @param int        $next_tick Next scheduled `bulw_run_scan`, 0 for none.
	 * @param int        $stale_ttl Seconds without progress after which the next tick abandons the run.
	 * @param int        $now       Current time.
	 * @return array
	 */
	public static function scan_job( $state, $result, $next_tick, $stale_ttl, $now ) {
		$job = array(
			'state'     => 'idle',
			'next_tick' => (int) $next_tick,
			'last'      => self::scan_last( $result ),
		);

		if ( ! is_array( $state ) || empty( $state['started_at'] ) ) {
			// Triggered, first tick not yet run: the event exists, the state
			// does not.
			if ( $next_tick > 0 ) {
				$job['state'] = 'queued';
			}
			return $job;
		}

		$started  = (int) $state['started_at'];
		$progress = ! empty( $state['progress_at'] ) ? (int) $state['progress_at'] : $started;
		$quiet    = max( 0, (int) $now - $progress );
		$phase    = isset( $state['phase'] ) ? (string) $state['phase'] : '';

		if ( 'checksums' !== $phase && empty( $state['dirs'] ) ) {
			$phase = 'database';
		}

		$ck = isset( $state['ck'] ) && is_array( $state['ck'] ) ? $state['ck'] : array();
		$db = isset( $state['db'] ) && is_array( $state['db'] ) ? $state['db'] : array();

		return array_merge(
			$job,
			array(
				// Past the TTL the next tick will report the run failed rather
				// than resume it; until then it is running, however quietly,
				// and `quiet_seconds` beside `next_tick` is what tells a slow
				// run from one whose cron never fires.
				'state'           => $quiet > (int) $stale_ttl ? 'stalled' : 'running',
				'scan_id'         => isset( $state['scan_id'] ) ? (int) $state['scan_id'] : 0,
				'phase'           => $phase,
				'started_at'      => $started,
				'progress_at'     => $progress,
				'quiet_seconds'   => $quiet,
				'files_scanned'   => isset( $state['files_scanned'] ) ? (int) $state['files_scanned'] : 0,
				'files_verified'  => isset( $state['verified'] ) ? (int) $state['verified'] : 0,
				'dirs_pending'    => isset( $state['dirs'] ) && is_array( $state['dirs'] ) ? count( $state['dirs'] ) : 0,
				'findings'        => ( isset( $state['findings'] ) && is_array( $state['findings'] ) ? count( $state['findings'] ) : 0 )
					+ ( isset( $state['findings_dropped'] ) ? (int) $state['findings_dropped'] : 0 ),
				'core_checked'    => ! empty( $state['core_checked'] ) || ! empty( $ck['core'] ),
				// `ck` lives only through the checksum phase; the walk carries the count.
				'plugins_checked' => isset( $ck['plugins'] ) && is_array( $ck['plugins'] ) ? count( $ck['plugins'] ) : ( isset( $state['plugins_checked'] ) ? (int) $state['plugins_checked'] : 0 ),
				'database_done'   => ! empty( $db['done'] ),
			)
		);
	}

	/**
	 * The last finished scan, summarised (never its findings — `GET /scan`).
	 *
	 * @param array|null $result Scan_Store::get_result().
	 * @return array|null
	 */
	private static function scan_last( $result ) {
		if ( ! is_array( $result ) ) {
			return null;
		}
		$counts = isset( $result['counts'] ) && is_array( $result['counts'] ) ? $result['counts'] : array();
		return array(
			'scan_id'        => isset( $result['scan_id'] ) ? (int) $result['scan_id'] : 0,
			'generated_at'   => isset( $result['generated_at'] ) ? (int) $result['generated_at'] : 0,
			'files_scanned'  => isset( $result['files_scanned'] ) ? (int) $result['files_scanned'] : 0,
			'total_findings' => isset( $result['total_findings'] ) ? (int) $result['total_findings'] : 0,
			'counts'         => array(
				'critical' => isset( $counts['critical'] ) ? (int) $counts['critical'] : 0,
				'warning'  => isset( $counts['warning'] ) ? (int) $counts['warning'] : 0,
				'info'     => isset( $counts['info'] ) ? (int) $counts['info'] : 0,
			),
		);
	}

	/**
	 * A restore, from `Restore_Status::get_public()`, without its log or report.
	 *
	 * @param array|null $status     Public status, or null when none ever ran.
	 * @param bool       $is_running Restore_Status::is_running().
	 * @param int        $queued_at  Next scheduled `bulw_run_restore`, 0 for none.
	 * @param int        $now        Current time.
	 * @return array
	 */
	public static function restore_job( $status, $is_running, $queued_at, $now ) {
		$job = array(
			'state'     => 'idle',
			'queued_at' => (int) $queued_at,
		);
		if ( ! is_array( $status ) ) {
			return $queued_at > 0 ? array_merge( $job, array( 'state' => 'queued' ) ) : $job;
		}

		$step    = isset( $status['step'] ) ? (string) $status['step'] : '';
		$updated = isset( $status['updated_at'] ) ? (int) $status['updated_at'] : 0;
		if ( Restore_Status::STEP_DONE === $step ) {
			$state = 'done';
		} elseif ( Restore_Status::STEP_FAILED === $step ) {
			$state = 'failed';
		} else {
			$state = $is_running ? 'running' : 'stalled';
		}

		$steps = array();
		if ( isset( $status['steps'] ) && is_array( $status['steps'] ) ) {
			foreach ( $status['steps'] as $row ) {
				if ( ! is_array( $row ) ) {
					continue;
				}
				$steps[] = array(
					'step'      => isset( $row['step'] ) ? (string) $row['step'] : '',
					'state'     => isset( $row['state'] ) ? (string) $row['state'] : '',
					'skipped'   => isset( $row['skipped'] ) ? (string) $row['skipped'] : '',
					'done'      => isset( $row['done'] ) ? (int) $row['done'] : 0,
					'total'     => isset( $row['total'] ) ? (int) $row['total'] : 0,
					'unit'      => isset( $row['unit'] ) ? (string) $row['unit'] : '',
					'estimated' => ! empty( $row['estimated'] ),
				);
			}
		}

		return array_merge(
			$job,
			array(
				'state'         => $state,
				'restore_id'    => isset( $status['restore_id'] ) ? (int) $status['restore_id'] : 0,
				'step'          => $step,
				'failed_step'   => isset( $status['failed_step'] ) ? (string) $status['failed_step'] : '',
				'started_at'    => isset( $status['started_at'] ) ? (int) $status['started_at'] : 0,
				'updated_at'    => $updated,
				'quiet_seconds' => $updated > 0 ? max( 0, (int) $now - $updated ) : 0,
				'error'         => isset( $status['error'] ) ? (string) $status['error'] : '',
				'scope'         => isset( $status['scope'] ) ? (string) $status['scope'] : '',
				'steps'         => $steps,
			)
		);
	}

	/**
	 * The site's cron queue as far as this plugin is concerned.
	 *
	 * @param array $cron      `_get_cron_array()`: timestamp => hook => key => event.
	 * @param int   $lock      When the running wp-cron pass started (`doing_cron`), 0 for none.
	 * @param bool  $disabled  DISABLE_WP_CRON.
	 * @param bool  $alternate ALTERNATE_WP_CRON.
	 * @param int   $now       Current time.
	 * @return array
	 */
	public static function cron_summary( array $cron, $lock, $disabled, $alternate, $now ) {
		$events  = array();
		$overdue = 0;
		$oldest  = 0;

		foreach ( $cron as $timestamp => $hooks ) {
			if ( ! is_numeric( $timestamp ) || ! is_array( $hooks ) ) {
				continue; // The array's own 'version' key, and anything malformed.
			}
			$timestamp = (int) $timestamp;
			$late      = (int) $now - $timestamp > self::OVERDUE_GRACE;
			foreach ( $hooks as $hook => $instances ) {
				$count = is_array( $instances ) ? count( $instances ) : 0;
				if ( $late ) {
					$overdue += $count;
					if ( 0 === $oldest || $timestamp < $oldest ) {
						$oldest = $timestamp;
					}
				}
				$hook = (string) $hook;
				if ( 0 !== strpos( $hook, self::HOOK_PREFIX ) ) {
					continue;
				}
				// Hook, time and count only. The arguments of a queued scan or
				// backup tick carry the hub's single-use bearer token.
				if ( ! isset( $events[ $hook ] ) ) {
					$events[ $hook ] = array(
						'hook'     => $hook,
						'next_run' => $timestamp,
						'count'    => 0,
					);
				}
				$events[ $hook ]['count']   += $count;
				$events[ $hook ]['next_run'] = min( $events[ $hook ]['next_run'], $timestamp );
			}
		}

		$rows = array();
		foreach ( $events as $row ) {
			$late                   = (int) $now - $row['next_run'];
			$row['overdue_seconds'] = $late > self::OVERDUE_GRACE ? $late : 0;
			$rows[]                 = $row;
		}
		usort(
			$rows,
			static function ( $a, $b ) {
				return $a['next_run'] - $b['next_run'];
			}
		);

		return array(
			'disabled'       => (bool) $disabled,
			'alternate'      => (bool) $alternate,
			'running_since'  => (int) $lock,
			'overdue'        => $overdue,
			'oldest_overdue' => $oldest,
			'events'         => array_slice( $rows, 0, self::MAX_EVENTS ),
		);
	}

	/**
	 * The earliest scheduled run of one hook, whatever its arguments.
	 *
	 * @param array  $cron `_get_cron_array()`.
	 * @param string $hook Hook name.
	 * @return int 0 when none is scheduled.
	 */
	public static function next_run( array $cron, $hook ) {
		$next = 0;
		foreach ( $cron as $timestamp => $hooks ) {
			if ( is_numeric( $timestamp ) && is_array( $hooks ) && ! empty( $hooks[ $hook ] ) ) {
				$next = 0 === $next ? (int) $timestamp : min( $next, (int) $timestamp );
			}
		}
		return $next;
	}

	/**
	 * The PHP and WordPress limits every job here runs inside.
	 *
	 * @return array
	 */
	private static function runtime() {
		return array(
			'php_version'        => PHP_VERSION,
			'wp_version'         => function_exists( 'get_bloginfo' ) ? (string) get_bloginfo( 'version' ) : '',
			'multisite'          => function_exists( 'is_multisite' ) && is_multisite(),
			'memory_limit'       => (string) ini_get( 'memory_limit' ),
			'memory_peak'        => (int) memory_get_peak_usage( true ),
			'max_execution_time' => (int) ini_get( 'max_execution_time' ),
			'sodium'             => function_exists( 'sodium_crypto_secretstream_xchacha20poly1305_init_push' ),
		);
	}

	/**
	 * The unfinished-update state id from `Maintenance_State` ('' when none).
	 *
	 * @return string
	 */
	private static function maintenance_state() {
		try {
			$state = Maintenance_State::collect();
			return isset( $state['state'] ) ? (string) $state['state'] : '';
		} catch ( \Throwable $e ) {
			return '';
		}
	}

	/**
	 * When the wp-cron pass now running started, from core's `doing_cron` lock.
	 *
	 * @return int 0 when no pass holds the lock.
	 */
	private static function cron_lock() {
		$lock = function_exists( 'get_transient' ) ? get_transient( 'doing_cron' ) : false;
		return $lock ? (int) $lock : 0;
	}

	/**
	 * Whether a constant is defined and truthy.
	 *
	 * @param string $name Constant name.
	 * @return bool
	 */
	private static function constant_true( $name ) {
		return defined( $name ) && constant( $name );
	}
}
