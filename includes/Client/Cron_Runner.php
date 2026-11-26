<?php
/**
 * Runs WordPress' due cron events on demand and reports the outcome, so the hub
 * can drive scheduling instead of relying on WP's own visitor-traffic pseudo-cron
 * (which is unreliable on low-traffic sites and is usually turned off with
 * `DISABLE_WP_CRON` once a real trigger exists).
 *
 * This mirrors what `wp-cron.php` does — reschedule recurring events, unschedule
 * the fired occurrence, and dispatch the hook — but synchronously, within a time
 * budget, capturing per-hook timing and any failures so the hub can display them.
 *
 * @package JGMaintenance
 */

namespace JGMaintenance\Client;

defined( 'ABSPATH' ) || exit;

/**
 * Executes due wp-cron events and returns a structured report of the run.
 */
class Cron_Runner {

	/**
	 * Run every event that is currently due, oldest first, until the budget is
	 * spent. Recurring events are rescheduled exactly as core does.
	 *
	 * @param int $budget_seconds Soft wall-clock budget for the whole run.
	 * @return array {
	 *     ran, failed, due_total, over_budget, duration_ms, ran_at,
	 *     events[]  each: { hook, args_count, duration_ms, ok, error, recurring }
	 * }
	 */
	public function run( $budget_seconds = 20 ) {
		// phpcs:ignore WordPress.PHP.NoSilencedErrors.Discouraged, WordPress.PHP.DiscouragedPHPFunctions.runtime_configuration_set_time_limit, Squiz.PHP.DiscouragedFunctions.Discouraged -- bounded by $budget_seconds, called synchronously from a hub-triggered REST request that intentionally outlives the host's default max_execution_time.
		@set_time_limit( $budget_seconds + 30 );
		ignore_user_abort( true );

		$started    = microtime( true );
		$now        = time();
		$crons      = _get_cron_array();
		$events     = array();
		$ran        = 0;
		$failed     = 0;
		$due_total  = 0;
		$overbudget = false;

		if ( empty( $crons ) || ! is_array( $crons ) ) {
			return $this->report( $events, $ran, $failed, $due_total, false, $started );
		}

		foreach ( $crons as $timestamp => $hooks ) {
			if ( $timestamp > $now ) {
				break; // Cron array is timestamp-ordered; nothing further is due.
			}
			foreach ( (array) $hooks as $hook => $keys ) {
				foreach ( (array) $keys as $key => $event ) {
					++$due_total;

					// Respect the time budget: stop dispatching once it's spent, but
					// still count what remained due so the hub knows there's more.
					if ( ( microtime( true ) - $started ) >= $budget_seconds ) {
						$overbudget = true;
						continue;
					}

					$args      = isset( $event['args'] ) ? (array) $event['args'] : array();
					$recurring = ! empty( $event['schedule'] );

					// The array above is this request's copy from when the run
					// began, and every unschedule below writes a whole array
					// back. A scan or backup tick runs ~20 s inside this loop,
					// and a cancel or a new trigger that cleared events from
					// another request meanwhile was written over by the next
					// unschedule — the cleared ticks came back. Read it fresh
					// before each change, and skip an event no longer queued:
					// someone cleared it, or another cron request ran it.
					self::fresh_cron();
					$current = _get_cron_array();
					if ( ! isset( $current[ $timestamp ][ $hook ][ $key ] ) ) {
						continue;
					}

					// Reschedule a recurring event before firing it (core order), so
					// a hook that fatals still has its next occurrence queued. The
					// interval comes from the named schedule, not a parameter — this
					// mirrors wp-cron.php exactly.
					if ( $recurring ) {
						$schedules = wp_get_schedules();
						if ( isset( $schedules[ $event['schedule'] ] ) ) {
							wp_reschedule_event( $timestamp, $event['schedule'], $hook, $args );
						}
					}
					wp_unschedule_event( $timestamp, $hook, $args );

					$hook_started = microtime( true );
					$ok           = true;
					$error        = '';
					try {
						// phpcs:ignore WordPress.NamingConventions.PrefixAllGlobals.DynamicHooknameFound -- re-dispatching a hook that is already due in WordPress' own cron array (mirrors wp-cron.php), not defining a new one.
						do_action_ref_array( $hook, $args );
					} catch ( \Throwable $e ) {
						$ok    = false;
						$error = $e->getMessage();
					}

					if ( $ok ) {
						++$ran;
					} else {
						++$failed;
					}

					$events[] = array(
						'hook'        => (string) $hook,
						'args_count'  => count( $args ),
						'duration_ms' => (int) round( ( microtime( true ) - $hook_started ) * 1000 ),
						'ok'          => $ok,
						'error'       => (string) $error,
						'recurring'   => (bool) $recurring,
					);
				}
			}
			if ( $overbudget ) {
				break;
			}
		}

		return $this->report( $events, $ran, $failed, $due_total, $overbudget, $started );
	}

	/**
	 * Drop this request's cached copy of the cron array (as
	 * `Scan_Manager::fresh_cron()` and the backup do), so the next read is
	 * the database's. A persistent object cache shares one copy already;
	 * this costs it a re-read.
	 */
	private static function fresh_cron() {
		if ( function_exists( 'wp_cache_delete' ) ) {
			wp_cache_delete( 'alloptions', 'options' );
			wp_cache_delete( 'cron', 'options' );
		}
	}

	/**
	 * Assemble the run report.
	 *
	 * @param array $events      Per-hook records.
	 * @param int   $ran         Successful dispatch count.
	 * @param int   $failed      Failed dispatch count.
	 * @param int   $due_total   Total events that were due when the run began.
	 * @param bool  $overbudget  Whether the budget cut the run short.
	 * @param float $started     microtime(true) at start.
	 * @return array
	 */
	private function report( $events, $ran, $failed, $due_total, $overbudget, $started ) {
		return array(
			'ran'         => (int) $ran,
			'failed'      => (int) $failed,
			'due_total'   => (int) $due_total,
			'over_budget' => (bool) $overbudget,
			'duration_ms' => (int) round( ( microtime( true ) - $started ) * 1000 ),
			'ran_at'      => time(),
			'events'      => $events,
		);
	}
}
