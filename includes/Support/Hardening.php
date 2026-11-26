<?php
/**
 * One-click fixes for the configuration checks the hub shows on its Security tab.
 *
 * `Client\Security_Scanner` reports the posture checks. Seven of them can be
 * fixed from inside a plugin, safely and reversibly, without touching
 * `wp-config.php` or the server's configuration; this class is those seven, and
 * only those. The hub offers the button (`POST /jgm/v1/hardening`, umbrella
 * contract #18) and words every outcome; the site decides and remembers.
 *
 * | Fix                | What it does while switched on                                            |
 * |--------------------|---------------------------------------------------------------------------|
 * | `xmlrpc`           | `xmlrpc_enabled` answers false and `xmlrpc_methods` is empty (1.64.0)     |
 * | `user_enumeration` | the public `wp/v2/users` routes are not registered for signed-out visitors |
 * | `file_editor`      | `DISALLOW_FILE_EDIT` is defined true, unless `wp-config.php` already set it |
 * | `registration`     | `users_can_register` off; a default role of administrator becomes subscriber |
 * | `pingbacks`        | no `pingback.*` XML-RPC methods, no `X-Pingback` header, pings closed (1.64.0) |
 * | `script_concat`    | `CONCATENATE_SCRIPTS` defined false, unless `wp-config.php` set it (1.64.0) |
 * | `author_scans`     | `?author=N` is a 404 for signed-out visitors; no users sitemap (1.64.0)    |
 *
 * **Every fix can be undone from the hub**, because each has a cost for some
 * site: XML-RPC is how the WordPress mobile apps and some older integrations
 * sign in, a membership site wants open registration. The three that act
 * through hooks stop the moment they are reverted. `registration` changes two
 * options, so it records what they were and `revert()` puts those values back —
 * unless somebody changed them since, in which case their choice stands.
 *
 * `xmlrpc` empties the method list too since 1.64.0: `xmlrpc_enabled` alone
 * only stops the methods that need a login, so `xmlrpc.php` went on answering
 * `pingback.ping` and `system.multicall`.
 *
 * **Why these and not the rest.** `debug_display`, `force_ssl_admin` and
 * `security_keys` are constants in `wp-config.php` that are read before any
 * plugin loads; a plugin defining them would be too late or would lock people
 * out over a broken certificate. `dir_listing` is the web server's. Renaming
 * the `admin` account and changing the table prefix are migrations, not
 * switches. The hub explains how to fix those by hand.
 *
 * State lives in its own autoloaded option, read on every request (the hooks
 * have to be in place before core asks). Every change is audited.
 *
 * @package JGMaintenance
 */

namespace JGMaintenance\Support;

use WP_Query;

defined( 'ABSPATH' ) || exit;

/**
 * Applies and reverts the reversible posture fixes.
 */
class Hardening {

	/** Own option: `{ <fix>: {on: bool, at: int, previous?: array} }`. */
	const OPTION = 'bulw_hardening';

	/** The fixes this site can apply. Order is the order the hub lists them. */
	const FIXES = array( 'xmlrpc', 'user_enumeration', 'file_editor', 'registration', 'pingbacks', 'script_concat', 'author_scans' );

	/** Fixes that define a core constant `wp-config.php` may already decide: fix => [name, safe value]. */
	const CONSTANTS = array(
		'file_editor'   => array( 'DISALLOW_FILE_EDIT', true ),
		'script_concat' => array( 'CONCATENATE_SCRIPTS', false ),
	);

	/**
	 * Register the hooks for every fix that is switched on.
	 *
	 * Called from `Plugin::boot()`. Cheap when nothing is on: one autoloaded
	 * option read.
	 *
	 * @return void
	 */
	public static function init() {
		$state = self::stored();
		if ( self::is_on( $state, 'xmlrpc' ) ) {
			// phpcs:ignore WordPress.NamingConventions.PrefixAllGlobals.NonPrefixedHooknameFound -- core's own filter.
			add_filter( 'xmlrpc_enabled', '__return_false' );
			// phpcs:ignore WordPress.NamingConventions.PrefixAllGlobals.NonPrefixedHooknameFound -- core's own filter.
			add_filter( 'xmlrpc_methods', '__return_empty_array', PHP_INT_MAX );
		}
		if ( self::is_on( $state, 'pingbacks' ) ) {
			// phpcs:ignore WordPress.NamingConventions.PrefixAllGlobals.NonPrefixedHooknameFound -- core's own filter.
			add_filter( 'xmlrpc_methods', array( __CLASS__, 'drop_pingback_methods' ), PHP_INT_MAX );
			add_filter( 'wp_headers', array( __CLASS__, 'drop_pingback_header' ) );
			add_filter( 'pings_open', '__return_false', PHP_INT_MAX );
		}
		if ( self::is_on( $state, 'author_scans' ) ) {
			add_action( 'template_redirect', array( __CLASS__, 'refuse_author_scan' ), 0 );
			add_filter( 'wp_sitemaps_add_provider', array( __CLASS__, 'drop_user_sitemap' ), 10, 2 );
		}
		if ( self::is_on( $state, 'user_enumeration' ) ) {
			add_filter( 'rest_endpoints', array( __CLASS__, 'hide_user_routes' ) );
		}
		foreach ( self::CONSTANTS as $fix => $constant ) {
			if ( self::is_on( $state, $fix ) && ! defined( $constant[0] ) ) {
				// phpcs:ignore WordPress.NamingConventions.PrefixAllGlobals.VariableConstantNameFound -- core's own constant (CONSTANTS); defining it is the fix.
				define( $constant[0], $constant[1] );
			}
		}
	}

	/**
	 * Drop the pingback methods from the XML-RPC server.
	 *
	 * @param array $methods Method name => callback.
	 * @return array
	 */
	public static function drop_pingback_methods( $methods ) {
		if ( ! is_array( $methods ) ) {
			return $methods;
		}
		unset( $methods['pingback.ping'], $methods['pingback.extensions.getPingbacks'] );
		return $methods;
	}

	/**
	 * Stop advertising the pingback address in the response headers.
	 *
	 * @param array $headers Response headers.
	 * @return array
	 */
	public static function drop_pingback_header( $headers ) {
		if ( is_array( $headers ) ) {
			unset( $headers['X-Pingback'] );
		}
		return $headers;
	}

	/**
	 * Answer `?author=N` with a 404 for signed-out visitors.
	 *
	 * Core redirects `?author=1` to `/author/<slug>/`, and the slug is the
	 * account's login name more often than not. Runs before core's canonical
	 * redirect (`template_redirect` priority 10), which no longer sees an
	 * author query. Signed-in users keep the redirect; author archives at
	 * their pretty address keep working.
	 *
	 * @return void
	 */
	public static function refuse_author_scan() {
		// phpcs:ignore WordPress.Security.NonceVerification.Recommended -- read-only: whether the address names an author number.
		if ( is_user_logged_in() || ! isset( $_GET['author'] ) ) {
			return;
		}
		global $wp_query;
		if ( $wp_query instanceof WP_Query ) {
			$wp_query->set_404();
		}
		status_header( 404 );
		nocache_headers();
	}

	/**
	 * Leave the users list out of core's sitemap (`wp-sitemap-users-1.xml`).
	 *
	 * @param mixed  $provider Sitemap provider.
	 * @param string $name     Provider name.
	 * @return mixed False for the users provider.
	 */
	public static function drop_user_sitemap( $provider, $name ) {
		return 'users' === $name ? false : $provider;
	}

	/**
	 * Drop the user routes from the REST index for signed-out visitors.
	 *
	 * Signed-in users keep them: the block editor's author picker reads
	 * `wp/v2/users` as an editor, and breaking the editor is not the price of
	 * hiding usernames from strangers.
	 *
	 * @param array $endpoints Registered routes.
	 * @return array
	 */
	public static function hide_user_routes( $endpoints ) {
		if ( ! is_array( $endpoints ) || is_user_logged_in() ) {
			return $endpoints;
		}
		foreach ( array_keys( $endpoints ) as $route ) {
			if ( 0 === strpos( (string) $route, '/wp/v2/users' ) ) {
				unset( $endpoints[ $route ] );
			}
		}
		return $endpoints;
	}

	/**
	 * Which fixes are switched on, for the security report: `{<fix>: bool}`.
	 *
	 * `file_editor` and `script_concat` read true only while this plugin is
	 * what defines the constant — a `wp-config.php` that already says so needs
	 * no fix, and one that says otherwise cannot be overridden from here.
	 *
	 * @return array
	 */
	public static function state() {
		$state = self::stored();
		$out   = array();
		foreach ( self::FIXES as $fix ) {
			$out[ $fix ] = self::is_on( $state, $fix );
		}
		return $out;
	}

	/**
	 * Switch one fix on.
	 *
	 * @param string $fix One of FIXES.
	 * @return array `{ok, fix, outcome: applied|already_applied}` or `{ok: false, fix, refused}`.
	 */
	public static function apply( $fix ) {
		$fix = (string) $fix;
		if ( ! in_array( $fix, self::FIXES, true ) ) {
			return self::refused( $fix, 'unknown_fix' );
		}
		$state = self::stored();
		if ( self::is_on( $state, $fix ) ) {
			return self::answer( $fix, 'already_applied' );
		}
		// The constant is already decided by wp-config.php. The safe value there
		// means there is nothing to fix; the other cannot be overridden by a
		// plugin.
		if ( isset( self::CONSTANTS[ $fix ] ) && defined( self::CONSTANTS[ $fix ][0] ) ) {
			return (bool) constant( self::CONSTANTS[ $fix ][0] ) === self::CONSTANTS[ $fix ][1]
				? self::answer( $fix, 'already_applied' )
				: self::refused( $fix, 'defined_in_config' );
		}

		$entry = array(
			'on' => true,
			'at' => time(),
		);
		if ( 'registration' === $fix ) {
			$entry['previous'] = array(
				'users_can_register' => (int) get_option( 'users_can_register' ),
				'default_role'       => (string) get_option( 'default_role' ),
			);
			update_option( 'users_can_register', 0 );
			if ( 'administrator' === $entry['previous']['default_role'] ) {
				update_option( 'default_role', 'subscriber' );
			}
		}

		$state[ $fix ] = $entry;
		self::save( $state );
		Audit_Log::record( Audit_Log::HARDENING_APPLIED, array( 'fix' => $fix ) );
		return self::answer( $fix, 'applied' );
	}

	/**
	 * Switch one fix off again.
	 *
	 * @param string $fix One of FIXES.
	 * @return array `{ok, fix, outcome: reverted|not_applied}` or `{ok: false, fix, refused}`.
	 */
	public static function revert( $fix ) {
		$fix = (string) $fix;
		if ( ! in_array( $fix, self::FIXES, true ) ) {
			return self::refused( $fix, 'unknown_fix' );
		}
		$state = self::stored();
		if ( ! self::is_on( $state, $fix ) ) {
			return self::answer( $fix, 'not_applied' );
		}

		if ( 'registration' === $fix && isset( $state[ $fix ]['previous'] ) && is_array( $state[ $fix ]['previous'] ) ) {
			$previous = $state[ $fix ]['previous'];
			// Put back only what is still as this fix left it: a setting
			// somebody changed in wp-admin since is their decision now.
			if ( 0 === (int) get_option( 'users_can_register' ) && ! empty( $previous['users_can_register'] ) ) {
				update_option( 'users_can_register', 1 );
			}
			if ( 'administrator' === ( isset( $previous['default_role'] ) ? $previous['default_role'] : '' )
				&& 'subscriber' === get_option( 'default_role' ) ) {
				update_option( 'default_role', 'administrator' );
			}
		}

		unset( $state[ $fix ] );
		self::save( $state );
		Audit_Log::record( Audit_Log::HARDENING_REVERTED, array( 'fix' => $fix ) );
		return self::answer( $fix, 'reverted' );
	}

	/**
	 * Whether `$fix` is switched on in `$state`.
	 *
	 * @param array  $state Stored state.
	 * @param string $fix   Fix id.
	 * @return bool
	 */
	private static function is_on( array $state, $fix ) {
		return isset( $state[ $fix ] ) && is_array( $state[ $fix ] ) && ! empty( $state[ $fix ]['on'] );
	}

	/**
	 * The stored state, always an array.
	 *
	 * @return array
	 */
	private static function stored() {
		$state = get_option( self::OPTION, array() );
		return is_array( $state ) ? $state : array();
	}

	/**
	 * Persist the state (autoloaded: `init()` reads it on every request).
	 *
	 * @param array $state State.
	 * @return void
	 */
	private static function save( array $state ) {
		update_option( self::OPTION, $state, true );
	}

	/**
	 * A successful answer.
	 *
	 * @param string $fix     Fix id.
	 * @param string $outcome Outcome id.
	 * @return array
	 */
	private static function answer( $fix, $outcome ) {
		return array(
			'ok'      => true,
			'fix'     => $fix,
			'outcome' => $outcome,
		);
	}

	/**
	 * A refusal.
	 *
	 * @param string $fix    Fix id as received.
	 * @param string $reason Refusal id.
	 * @return array
	 */
	private static function refused( $fix, $reason ) {
		return array(
			'ok'      => false,
			'fix'     => substr( (string) $fix, 0, 64 ),
			'refused' => $reason,
		);
	}
}
