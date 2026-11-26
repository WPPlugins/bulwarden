<?php
/**
 * The account the hub checks member-only pages as: a dedicated, read-only
 * WordPress user this site creates on the hub's request, and signs the hub in
 * as for a few minutes at a time.
 *
 * After an update the hub fetches the pages an agency marked as important and
 * compares them with how they looked before. Some of those pages only show
 * their real content to a signed-in visitor — a shop's account area, a members'
 * page — and anonymously they are a login form that no update could break. So
 * the hub may ask for a **session**: a real `logged_in` cookie for one account,
 * valid for `SESSION_TTL` seconds. A real cookie rather than a token of our own,
 * because page caches decide whether to serve a cached page on exactly that
 * cookie's name, and a check that is handed the anonymous cached copy is not a
 * check of the signed-in page at all.
 *
 * **Which account is the whole of the security model.** Never an existing
 * user, and never one that can do anything: only an account holding exactly the
 * `bulwarden_check` role, which carries `read` and nothing else, and which
 * cannot `edit_posts` at the moment the session is minted — so a role somebody
 * later widened, or a second role added beside it, turns the session off rather
 * than handing the hub more than it asked for. The account has a random
 * password nobody is told, cannot sign in through the login form at all
 * (`block_form_login`), and is kept away from application passwords. What the
 * hub holds for fifteen minutes is therefore a subscriber's view of the site.
 *
 * The account is created only when the hub asks (`create()`), visibly, under a
 * name the site owner can recognise — deleting it in wp-admin switches the
 * feature off, and the hub reads that back as "no test user" rather than as an
 * error. Every creation, session and refusal lands in the site's audit log.
 *
 * @package JGMaintenance
 */

namespace JGMaintenance\Client;

use JGMaintenance\Support\Audit_Log;
use WP_Error;

defined( 'ABSPATH' ) || exit;

/**
 * Creates the hub's read-only check account and mints short sessions for it.
 */
class Check_User {

	/**
	 * The role the account holds. Its only capability is `read`.
	 */
	const ROLE = 'bulwarden_check';

	/**
	 * The login the account is created under.
	 */
	const LOGIN = 'bulwarden-check';

	/**
	 * How long a minted session lasts, in seconds. Long enough for one
	 * snapshot pass over ten pages with their retries; short enough that a
	 * copied cookie is not worth much.
	 */
	const SESSION_TTL = 900;

	/**
	 * Hook the guards that keep the account from being anything but a check.
	 */
	public static function init() {
		add_filter( 'authenticate', array( __CLASS__, 'block_form_login' ), 100, 1 );
		add_filter( 'show_admin_bar', array( __CLASS__, 'hide_admin_bar' ), 100, 1 );
		add_filter( 'wp_is_application_passwords_available_for_user', array( __CLASS__, 'no_app_passwords' ), 100, 2 );
	}

	/**
	 * The account, if this site has one.
	 *
	 * Found by role, not by login: a user who merely happens to be called
	 * `bulwarden-check` is not ours and must never be signed in as.
	 *
	 * @return \WP_User|null
	 */
	public static function find() {
		$users = get_users(
			array(
				'role'    => self::ROLE,
				'orderby' => 'ID',
				'order'   => 'ASC',
				'number'  => 1,
			)
		);
		foreach ( (array) $users as $user ) {
			return $user;
		}
		return null;
	}

	/**
	 * Whether `$user` is still nothing more than a check account.
	 *
	 * @param \WP_User $user Candidate.
	 * @return bool
	 */
	public static function is_harmless( $user ) {
		if ( ! $user || empty( $user->ID ) ) {
			return false;
		}
		$roles = array_values( (array) $user->roles );
		if ( array( self::ROLE ) !== $roles ) {
			return false;
		}
		if ( function_exists( 'is_super_admin' ) && is_super_admin( $user->ID ) ) {
			return false;
		}
		foreach ( array( 'edit_posts', 'manage_options', 'list_users', 'upload_files', 'manage_woocommerce' ) as $cap ) {
			if ( user_can( $user, $cap ) ) {
				return false;
			}
		}
		return true;
	}

	/**
	 * What the hub is told about the account: `{exists, usable, user_login}`.
	 *
	 * `usable` false with `exists` true is the widened-role case — the account
	 * is there, and the site will not sign anybody in as it.
	 *
	 * @return array
	 */
	public static function status() {
		$user = self::find();
		return array(
			'exists'     => null !== $user,
			'usable'     => null !== $user && self::is_harmless( $user ),
			'user_login' => $user ? (string) $user->user_login : '',
		);
	}

	/**
	 * Create the account, or report the one that already exists.
	 *
	 * @return array|WP_Error The status after the call.
	 */
	public static function create() {
		if ( null !== self::find() ) {
			return self::status();
		}

		if ( ! get_role( self::ROLE ) ) {
			add_role( self::ROLE, 'Bulwarden check', array( 'read' => true ) );
		}

		// Somebody's own account of that name is not ours to take over.
		if ( get_user_by( 'login', self::LOGIN ) ) {
			Audit_Log::record(
				Audit_Log::CHECK_USER_REFUSED,
				array(
					'source' => 'hub',
					'reason' => 'login_taken',
				)
			);
			return new WP_Error(
				'bulw_check_user_taken',
				__( 'An account called bulwarden-check already exists on this site and was not created by Bulwarden.', 'bulwarden' ),
				array( 'status' => 409 )
			);
		}

		$user_id = wp_insert_user(
			array(
				'user_login'   => self::LOGIN,
				'user_pass'    => wp_generate_password( 48, true, true ),
				'display_name' => 'Bulwarden check',
				'role'         => self::ROLE,
			)
		);
		if ( is_wp_error( $user_id ) ) {
			return new WP_Error(
				'bulw_check_user_failed',
				$user_id->get_error_message(),
				array( 'status' => 500 )
			);
		}

		Audit_Log::record(
			Audit_Log::CHECK_USER_CREATED,
			array(
				'source'     => 'hub',
				'user_login' => self::LOGIN,
			)
		);
		return self::status();
	}

	/**
	 * Mint a short session for the account.
	 *
	 * @return array|WP_Error {cookies: [{name, value, path}], expires_in, user_login}.
	 */
	public static function session() {
		$user = self::find();
		if ( null === $user ) {
			return self::refuse( 'no_user', 'bulw_check_user_missing', __( 'This site has no Bulwarden check account.', 'bulwarden' ), 404 );
		}
		if ( ! self::is_harmless( $user ) ) {
			return self::refuse( 'not_harmless', 'bulw_check_user_widened', __( 'The Bulwarden check account can do more than read this site, so the site will not sign anybody in as it.', 'bulwarden' ), 403 );
		}

		$expiration = time() + self::SESSION_TTL;
		$manager    = \WP_Session_Tokens::get_instance( $user->ID );
		$token      = $manager->create( $expiration );
		$value      = wp_generate_auth_cookie( $user->ID, $expiration, 'logged_in', $token );

		Audit_Log::record(
			Audit_Log::CHECK_SESSION_MINTED,
			array(
				'source'     => 'hub',
				'user_login' => $user->user_login,
				'expires_in' => self::SESSION_TTL,
			)
		);

		return array(
			'cookies'    => array(
				array(
					'name'  => LOGGED_IN_COOKIE,
					'value' => $value,
					'path'  => COOKIEPATH ? COOKIEPATH : '/',
				),
			),
			'expires_in' => self::SESSION_TTL,
			'user_login' => (string) $user->user_login,
		);
	}

	/**
	 * Record a refusal and build its error.
	 *
	 * @param string $reason  Audit reason.
	 * @param string $code    WP_Error code the hub reads.
	 * @param string $message Sentence.
	 * @param int    $status  HTTP status.
	 * @return WP_Error
	 */
	private static function refuse( $reason, $code, $message, $status ) {
		Audit_Log::record(
			Audit_Log::CHECK_USER_REFUSED,
			array(
				'source' => 'hub',
				'reason' => $reason,
			)
		);
		return new WP_Error( $code, $message, array( 'status' => $status ) );
	}

	/**
	 * `authenticate` filter: the check account never signs in with a password.
	 *
	 * @param mixed $user Whatever earlier filters decided.
	 * @return mixed
	 */
	public static function block_form_login( $user ) {
		if ( $user instanceof \WP_User && in_array( self::ROLE, (array) $user->roles, true ) ) {
			return new WP_Error(
				'bulw_check_user_no_login',
				__( 'This account is used by your maintenance provider for automatic checks and cannot sign in.', 'bulwarden' )
			);
		}
		return $user;
	}

	/**
	 * `show_admin_bar` filter: a check sees the page a visitor sees.
	 *
	 * @param bool $show Current decision.
	 * @return bool
	 */
	public static function hide_admin_bar( $show ) {
		$user = wp_get_current_user();
		if ( $user && in_array( self::ROLE, (array) $user->roles, true ) ) {
			return false;
		}
		return $show;
	}

	/**
	 * `wp_is_application_passwords_available_for_user` filter.
	 *
	 * @param bool     $available Current decision.
	 * @param \WP_User $user      The user.
	 * @return bool
	 */
	public static function no_app_passwords( $available, $user ) {
		if ( $user instanceof \WP_User && in_array( self::ROLE, (array) $user->roles, true ) ) {
			return false;
		}
		return $available;
	}
}
