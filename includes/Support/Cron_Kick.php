<?php
/**
 * Ask wp-cron to come straight back, from inside a wp-cron run.
 *
 * Every job here that spans several ticks — a restore, a malware scan — ends a
 * tick that has more to do by asking for the next one. **`spawn_cron()` cannot
 * do that from a tick**: its first line is
 * `if ( defined( 'DOING_CRON' ) || isset( $_GET['doing_wp_cron'] ) ) return false;`,
 * and a tick is by definition running inside `wp-cron.php`. So the nudge
 * returned false before it looked at anything, and what actually advanced the
 * job was a passing visitor — which on a site behind a full-page cache is
 * nobody at all, since `advanced-cache.php` answers before WordPress loads and
 * so before `_wp_cron()` can spawn anything. A scan of a cached site profiled at
 * 7 minutes of work took 17 to 26 hours of wall clock that way. The restore had
 * this first (`Restore_Manager::kick_cron()`, 1.27.x); the scan has it since
 * 1.37.4, and this is the one copy both use.
 *
 * That guard is about *re-entrancy*, not about us: it stops a cron run spawning
 * itself for ever. Here the successor is asked for exactly once, by a tick that
 * has already saved its progress, so the loop it prevents cannot form.
 *
 * **It is also the entire fix for a `DISABLE_WP_CRON` site**, where
 * `_wp_cron()` returns before spawning on every request there is: requesting
 * `wp-cron.php` directly still runs due events there, which is exactly what the
 * host's external cron job does.
 *
 * Core's lock rules are kept, with one addition: **a `doing_cron` lock that is
 * ours may be replaced whatever its age.** It is ours when it predates the tick
 * (the `wp-cron.php` run the handler is executing inside took it at its request
 * start), or when it is the very key that run holds. Without that the throttle
 * would clear only once `WP_CRON_LOCK_TIMEOUT` (60s) had passed, which a
 * 20-second scan tick never reaches. A lock somebody else took *after* the tick
 * began, and still young, is left alone: another cron run is live right now.
 * Replacing our own lock is also what hands over cleanly — `wp-cron.php` checks
 * the lock after every event it runs and stops once it is no longer its own, so
 * whatever else was due is run by the successor rather than by both.
 *
 * The caller must schedule the event it wants run **due now** before calling
 * this: `wp-cron.php` only runs what is due when it starts, and a successor that
 * arrives before its event is due finds nothing to do.
 *
 * @package JGMaintenance
 */

namespace JGMaintenance\Support;

defined( 'ABSPATH' ) || exit;

/**
 * Fires the one loopback to `wp-cron.php` that runs a multi-tick job's next tick.
 */
class Cron_Kick {

	/**
	 * Ask for the next wp-cron run now.
	 *
	 * @param string $base         The site's own address, no trailing path. The
	 *                             restore passes the one it recorded before the
	 *                             import, since `site_url()` answers with the
	 *                             backup's from the options swap onward.
	 * @param float  $tick_started microtime() at which the calling tick began, or
	 *                             0 when there is no tick (then only the key the
	 *                             running `wp-cron.php` holds counts as ours).
	 * @return bool Whether a successor was asked for. A refusal is not a failure:
	 *              the event stays due and the next cron run of any kind runs it.
	 */
	public static function successor( $base, $tick_started = 0.0 ) {
		$base = untrailingslashit( (string) $base );
		if ( '' === $base ) {
			return false;
		}

		$now  = microtime( true );
		$held = get_transient( 'doing_cron' );
		$lock = (float) $held;
		if ( $lock > $now + 10 * MINUTE_IN_SECONDS ) {
			$lock = 0; // Core's own guard against a lock written by a skewed clock.
		}

		$tick_started = (float) $tick_started;
		$ours         = ( $tick_started > 0 && $lock <= $tick_started ) || self::held_by_this_run( $held );
		if ( ! $ours && $lock + WP_CRON_LOCK_TIMEOUT > $now ) {
			return false;
		}

		$key = sprintf( '%.22F', $now );
		set_transient( 'doing_cron', $key );

		$url = add_query_arg( 'doing_wp_cron', $key, $base . '/wp-cron.php' );

		// Filtered exactly as core filters it, and passing the lock we just took
		// exactly as core passes it: a host that routes its cron requests
		// somewhere else has this one hook for it, and a request that arrived
		// without the key would be refused by `wp-cron.php`'s own lock check.
		$request = apply_filters(
			'cron_request', // phpcs:ignore WordPress.NamingConventions.PrefixAllGlobals.NonPrefixedHooknameFound -- core's own cron hook, re-applied here so a host that redirects its cron requests is still obeyed; not a hook this plugin defines.
			array(
				'url'  => $url,
				'key'  => $key,
				'args' => array(
					'timeout'   => 0.01,
					'blocking'  => false,
					/** This filter is documented in wp-includes/class-wp-http-streams.php */
					'sslverify' => apply_filters( 'https_local_ssl_verify', false, $url ), // phpcs:ignore WordPress.NamingConventions.PrefixAllGlobals.NonPrefixedHooknameFound -- core's, for the same reason.
				),
			),
			$key
		);

		wp_remote_post( $request['url'], $request['args'] );
		return true;
	}

	/**
	 * Whether the lock is the key the `wp-cron.php` run serving this request took.
	 *
	 * `wp-cron.php` is the entry script, so its `$doing_wp_cron` is a global, and
	 * it holds the key that run compares the lock against after every event. A
	 * caller with no tick of its own to measure from (a job scheduled from inside
	 * somebody else's cron event) is inside our run exactly when the two match.
	 *
	 * @param mixed $held The `doing_cron` transient as read.
	 * @return bool
	 */
	private static function held_by_this_run( $held ) {
		if ( ! isset( $GLOBALS['doing_wp_cron'] ) || false === $held || '' === (string) $held ) {
			return false;
		}
		return (string) $GLOBALS['doing_wp_cron'] === (string) $held;
	}
}
