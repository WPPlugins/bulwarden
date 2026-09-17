<?php
/**
 * One-click sign-in from the hub: a single-use login link this site mints for
 * an administrator, on a signed request from the hub it is paired with.
 *
 * The hub already updates this site, restores backups over it and reads every
 * credential it stores, all over the signed channel. What it could not do was
 * the thing an agency does forty times a day: open wp-admin without typing a
 * password. So the hub asks, over that same signed channel, for a login link —
 * and gets one that works exactly once, for sixty seconds, for one named
 * administrator, and is consumed (deleted) *before* the auth cookie is set, so
 * a request that dies halfway through leaves nothing behind to reuse.
 *
 * Three things bound it. **The setting** (`client.hub_login_enabled`, on the
 * plugin's own screen, default on): a site owner who does not want their
 * provider signing in as them switches it off, and the switch closes the route,
 * not only the button — `mint()` refuses and `maybe_consume()` refuses, so a
 * token minted before the switch was flipped is dead too. **The user**: only an
 * account with `manage_options`, and by default the longest-standing
 * administrator; a hub may name one, but cannot name a subscriber and be given
 * an admin session. **The token**: 32 lowercase hex — `Auth::NONCE_PATTERN`,
 * since it becomes a transient key — stored server-side against the user id,
 * never derived from anything, and never accepted twice.
 *
 * Every mint, use and refusal lands in the site's own audit log, with the
 * hub's request marked as such, so the site owner can see who signed in as
 * them and when.
 *
 * @package JGMaintenance
 */

namespace JGMaintenance\Client;

use JGMaintenance\Support\Audit_Log;
use JGMaintenance\Support\Settings_Store;
use WP_Error;

defined( 'ABSPATH' ) || exit;

/**
 * Mints and consumes single-use administrator login links for the hub.
 */
class Hub_Login {

	/**
	 * Transient key prefix for a minted token.
	 */
	const TOKEN_PREFIX = 'bulw_login_';

	/**
	 * How long a minted link stays valid, in seconds. Long enough for a
	 * browser redirect; too short to be worth passing around.
	 */
	const TTL = 60;

	/**
	 * The query argument the link carries.
	 */
	const QUERY_ARG = 'bulw_login';

	/**
	 * Settings_Store path of the site owner's switch.
	 */
	const SETTING = 'client.hub_login_enabled';

	/**
	 * Hook the consumer as early as the request has a database.
	 */
	public static function init() {
		add_action( 'init', array( __CLASS__, 'maybe_consume' ), 1 );
	}

	/**
	 * Whether the site owner allows the hub to sign in.
	 *
	 * Absent means on: every site paired before the switch existed was one whose
	 * hub could already do everything else, and reading absence as "off" would
	 * make the feature dead on arrival for the whole fleet.
	 *
	 * @return bool
	 */
	public static function is_enabled() {
		return (bool) Settings_Store::get( self::SETTING, true );
	}

	/**
	 * Mint a login link for an administrator.
	 *
	 * @param string $user_login Optional account to sign in as. Must hold
	 *                           `manage_options`; empty picks the oldest admin.
	 * @return array|WP_Error {login_url, expires_in, user_login, user_id}.
	 */
	public static function mint( $user_login = '' ) {
		if ( ! self::is_enabled() ) {
			Audit_Log::record(
				Audit_Log::LOGIN_REFUSED,
				array(
					'source' => 'hub',
					'reason' => 'disabled',
				)
			);
			return new WP_Error(
				'bulw_login_disabled',
				__( 'One-click sign-in has been switched off on this site.', 'bulwarden' ),
				array( 'status' => 403 )
			);
		}

		$user = self::pick_user( $user_login );
		if ( null === $user ) {
			Audit_Log::record(
				Audit_Log::LOGIN_REFUSED,
				array(
					'source'     => 'hub',
					'reason'     => 'no_admin',
					'user_login' => (string) $user_login,
				)
			);
			return new WP_Error(
				'bulw_login_no_admin',
				__( 'No administrator account matches that request.', 'bulwarden' ),
				array( 'status' => 404 )
			);
		}

		$token = Auth::new_nonce();
		set_transient(
			self::TOKEN_PREFIX . $token,
			array(
				'user_id' => (int) $user->ID,
				'issued'  => time(),
			),
			self::TTL
		);

		Audit_Log::record(
			Audit_Log::LOGIN_MINTED,
			array(
				'source'     => 'hub',
				'user_login' => $user->user_login,
				'expires_in' => self::TTL,
			)
		);

		return array(
			'login_url'  => add_query_arg( self::QUERY_ARG, $token, home_url( '/' ) ),
			'expires_in' => self::TTL,
			'user_login' => $user->user_login,
			'user_id'    => (int) $user->ID,
		);
	}

	/**
	 * The administrator a link is minted for.
	 *
	 * A named account must exist *and* hold `manage_options`; anything else is
	 * refused rather than downgraded to the default, since "sign in as X" that
	 * silently signs in as Y is the wrong kind of surprise. With no name, the
	 * lowest-ID administrator — the account that installed the site, as often
	 * as not, and the one least likely to be a client's own login.
	 *
	 * @param string $user_login Requested login, or ''.
	 * @return \WP_User|null
	 */
	private static function pick_user( $user_login ) {
		$user_login = (string) $user_login;
		if ( '' !== $user_login ) {
			$user = get_user_by( 'login', $user_login );
			if ( ! $user || ! user_can( $user, 'manage_options' ) ) {
				return null;
			}
			return $user;
		}

		$admins = get_users(
			array(
				'role'    => 'administrator',
				'orderby' => 'ID',
				'order'   => 'ASC',
				'number'  => 1,
			)
		);
		foreach ( (array) $admins as $candidate ) {
			if ( user_can( $candidate, 'manage_options' ) ) {
				return $candidate;
			}
		}
		return null;
	}

	/**
	 * Consume a login link if this request carries one.
	 *
	 * Runs on `init` at priority 1 — after WordPress can read users and set
	 * cookies, before any plugin has drawn a page. The token is deleted the
	 * moment it is read, so it is single-use whatever happens next.
	 *
	 * @return void
	 */
	public static function maybe_consume() {
		// phpcs:ignore WordPress.Security.NonceVerification.Recommended -- the token IS the credential; it is verified below.
		if ( ! isset( $_GET[ self::QUERY_ARG ] ) ) {
			return;
		}
		// phpcs:ignore WordPress.Security.NonceVerification.Recommended, WordPress.Security.ValidatedSanitizedInput.InputNotSanitized
		$token = (string) wp_unslash( $_GET[ self::QUERY_ARG ] );
		$user  = self::consume( $token );
		if ( is_wp_error( $user ) ) {
			wp_die(
				esc_html( $user->get_error_message() ),
				esc_html__( 'Sign-in link not accepted', 'bulwarden' ),
				array( 'response' => 403 )
			);
		}

		wp_set_current_user( $user->ID );
		wp_set_auth_cookie( $user->ID, false, is_ssl() );
		// phpcs:ignore WordPress.NamingConventions.PrefixAllGlobals.NonPrefixedHooknameFound -- core's own login hook, fired so activity logs, session limiters and 2FA plugins see this sign-in exactly as they see a form login.
		do_action( 'wp_login', $user->user_login, $user );

		Audit_Log::record(
			Audit_Log::LOGIN_USED,
			array(
				'source'     => 'hub',
				'user_login' => $user->user_login,
			)
		);

		wp_safe_redirect( admin_url() );
		exit;
	}

	/**
	 * Validate and consume one token, returning the user to sign in.
	 *
	 * Separated from the redirect so it can be tested without a browser. The
	 * transient is deleted before any other check: a token that reached this
	 * line is spent, whether or not it turns out to be usable.
	 *
	 * @param string $token Raw query value.
	 * @return \WP_User|WP_Error
	 */
	public static function consume( $token ) {
		$token = (string) $token;
		if ( ! Auth::valid_nonce( $token ) ) {
			return self::refuse( 'malformed' );
		}

		$key    = self::TOKEN_PREFIX . $token;
		$record = get_transient( $key );
		delete_transient( $key );

		if ( ! is_array( $record ) || empty( $record['user_id'] ) ) {
			return self::refuse( 'unknown_or_expired' );
		}
		if ( ! self::is_enabled() ) {
			return self::refuse( 'disabled' );
		}

		$user = get_user_by( 'id', (int) $record['user_id'] );
		if ( ! $user || ! user_can( $user, 'manage_options' ) ) {
			return self::refuse( 'not_admin' );
		}
		return $user;
	}

	/**
	 * Record a refused consumption and build its error.
	 *
	 * One message for every reason: the person holding a link that did not
	 * work is told it did not work, not which of the four ways.
	 *
	 * @param string $reason Machine reason, for the audit row only.
	 * @return WP_Error
	 */
	private static function refuse( $reason ) {
		Audit_Log::record(
			Audit_Log::LOGIN_REFUSED,
			array(
				'source' => 'link',
				'reason' => $reason,
			)
		);
		return new WP_Error(
			'bulw_login_refused',
			__( 'This sign-in link is not valid any more. Ask your maintenance provider for a fresh one.', 'bulwarden' )
		);
	}
}
