<?php
/**
 * "Has this happened before?" answered atomically.
 *
 * The replay guard (`Client\Auth`) and the one-click sign-in link
 * (`Client\Hub_Login`) both asked it as a read followed by a write — a
 * transient checked, then set or deleted — so two requests arriving together
 * could both read "not yet" and both proceed: one signed request accepted
 * twice, one sign-in link used twice (September 2026 security review, C3).
 *
 * `claim()` asks it as one operation. With a persistent object cache that is
 * `wp_cache_add()`, which the backends implement as an add-if-absent. Without
 * one it is an `INSERT IGNORE` of a row of its own in the options table, whose
 * unique key on `option_name` makes the database the arbiter — and not
 * `add_option()`, which since WordPress 4.x writes with `ON DUPLICATE KEY
 * UPDATE` and so succeeds for the second caller too. Where neither is
 * available (the standalone tests) it falls back to the old transient read and
 * write, which is what every release before this did.
 *
 * The rows are never read through `get_option()` and never autoloaded; each
 * carries its own expiry as its value, and a claim now and then sweeps the
 * expired ones.
 *
 * @package JGMaintenance
 */

namespace JGMaintenance\Support;

defined( 'ABSPATH' ) || exit;

/**
 * Atomic single-use markers.
 */
class Once {

	/** Option-name prefix of the database rows. */
	const PREFIX = 'bulw_once_';

	/** One claim in this many also sweeps expired rows. */
	const SWEEP_ONE_IN = 50;

	/**
	 * Claim `$key` for `$ttl` seconds. True for exactly one caller.
	 *
	 * @param string $key Marker name (short, `[a-z0-9_]`).
	 * @param int    $ttl Seconds the claim holds.
	 * @return bool Whether this call made the claim (false: it was already held).
	 */
	public static function claim( $key, $ttl ) {
		$key = (string) $key;
		$ttl = max( 1, (int) $ttl );

		if ( function_exists( 'wp_using_ext_object_cache' ) && wp_using_ext_object_cache() ) {
			return (bool) wp_cache_add( $key, 1, 'bulw_once', $ttl );
		}

		global $wpdb;
		if ( ! is_object( $wpdb ) || ! method_exists( $wpdb, 'query' ) || empty( $wpdb->options ) ) {
			// No database handle: the check-then-set this replaced.
			if ( false !== get_transient( self::PREFIX . $key ) ) {
				return false;
			}
			set_transient( self::PREFIX . $key, 1, $ttl );
			return true;
		}

		if ( 1 === wp_rand( 1, self::SWEEP_ONE_IN ) ) {
			self::sweep();
		}

		$name = self::PREFIX . $key;
		if ( self::insert( $name, time() + $ttl ) ) {
			return true;
		}
		// Held — unless the holder has expired and nothing has swept it yet.
		// Deleted only with the value read, so a fresh claim somebody else
		// made in between is never the one removed.
		$held = $wpdb->get_var( $wpdb->prepare( "SELECT option_value FROM {$wpdb->options} WHERE option_name = %s", $name ) ); // phpcs:ignore WordPress.DB.DirectDatabaseQuery
		if ( null !== $held && (int) $held < time() ) {
			$wpdb->query( $wpdb->prepare( "DELETE FROM {$wpdb->options} WHERE option_name = %s AND option_value = %s", $name, (string) $held ) ); // phpcs:ignore WordPress.DB.DirectDatabaseQuery
			return self::insert( $name, time() + $ttl );
		}
		return false;
	}

	/**
	 * Insert one marker row; true only when this call created it.
	 *
	 * @param string $name    Option name.
	 * @param int    $expires Unix time it expires.
	 * @return bool
	 */
	private static function insert( $name, $expires ) {
		global $wpdb;
		$wpdb->query( // phpcs:ignore WordPress.DB.DirectDatabaseQuery
			$wpdb->prepare(
				"INSERT IGNORE INTO {$wpdb->options} (option_name, option_value, autoload) VALUES (%s, %s, 'no')",
				$name,
				(string) (int) $expires
			)
		);
		return 1 === (int) $wpdb->rows_affected;
	}

	/**
	 * Delete expired marker rows, a bounded batch at a time.
	 */
	public static function sweep() {
		global $wpdb;
		$wpdb->query( // phpcs:ignore WordPress.DB.DirectDatabaseQuery
			$wpdb->prepare(
				"DELETE FROM {$wpdb->options} WHERE option_name LIKE %s AND CAST(option_value AS UNSIGNED) < %d LIMIT 500",
				$wpdb->esc_like( self::PREFIX ) . '%',
				time()
			)
		);
	}
}
