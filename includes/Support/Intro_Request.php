<?php
/**
 * "I have installed this and nobody looks after my site" — the doorbell.
 *
 * `Help_Request` is the button on a *managed* site: it signs with the pairing
 * this site already holds and arrives at the agency that already manages it.
 * This is the other case entirely, and the one a fresh install is always in —
 * the plugin is active, nothing is paired, and the person looking at the
 * dashboard has no provider to press a button towards. Without this the plugin
 * can only tell them they are not connected to anything and stop.
 *
 * **Nothing here is signed, and nothing can be.** The site holds no shared
 * secret with the hub it is ringing — that secret is what pairing creates, and
 * pairing is the thing being asked for. So this posts plain JSON to a fixed
 * address and the hub treats every field in it as a claim (see the hub's
 * `api.support_hello` and `support.open_lead_request`). What stands in for a
 * signature is bounding on both sides: a local throttle here, a per-address
 * limit and a per-site dedup there.
 *
 * **The address is a constant, not a setting.** `client.hub_url` is learned
 * from the branding the hub pushes on connect, so an unpaired site has none by
 * definition; a free-text field asking a site owner to type a URL before they
 * can ask for help is both a worse experience and an open redirect waiting to
 * be filled in by whoever is already on the site. `BULW_HUB_URL` overrides it
 * for a test lab, and the filter exists for a reseller running their own hub.
 *
 * @package JGMaintenance
 */

namespace JGMaintenance\Support;

use WP_Error;

defined( 'ABSPATH' ) || exit;

/**
 * Sends a first-contact request from an unpaired site to Bulwarden.
 */
class Intro_Request {

	/** Hub route this posts to. Unsigned — see the class docblock. */
	const ROUTE = '/api/support/hello';

	/** Where an unpaired site asks, when nothing has told it otherwise. */
	const DEFAULT_HUB = 'https://hub.bulwarden.net';

	/** The hub's public page where a trial starts. */
	const SIGNUP_PATH = '/pricing/';

	/** Longest message accepted, in characters. */
	const MAX_MESSAGE = 2000;

	/**
	 * Minimum seconds between two intro requests from one site.
	 *
	 * Longer than `Help_Request`'s, because the far end of this one is a small
	 * team's inbox rather than the agency that already works for this site, and
	 * because nothing on the hub can tell two presses apart by key.
	 */
	const THROTTLE_SECONDS = 900;

	/** Transient holding the last-sent timestamp. */
	const THROTTLE_KEY = 'bulw_intro_request_sent';

	/**
	 * The hub an unpaired site talks to.
	 *
	 * @return string Base URL with no trailing slash, or '' if it is unusable.
	 */
	public static function hub_url() {
		$url = defined( 'BULW_HUB_URL' ) ? (string) BULW_HUB_URL : self::DEFAULT_HUB;

		/**
		 * Filters the hub an unpaired site sends a first-contact request to.
		 *
		 * @param string $url Base URL, no trailing slash expected.
		 */
		$url = (string) apply_filters( 'bulw_intro_hub_url', $url );

		return rtrim( esc_url_raw( $url ), '/' );
	}

	/**
	 * Whether this form should be offered at all.
	 *
	 * Only on a site that is **not** paired. Once it is, the request belongs to
	 * the agency that manages it and `Help_Request` is the route that reaches
	 * them — offering both would put a "contact the vendor" button on somebody
	 * else's customer's dashboard, next to the provider's own.
	 *
	 * @return bool
	 */
	public static function is_available() {
		return '' === rtrim( (string) Settings_Store::get( 'client.hub_url' ), '/' )
			&& '' !== self::hub_url();
	}

	/**
	 * Where somebody who wants to run this site from a hub themselves signs up.
	 *
	 * The doorbell above is for an owner who wants the site looked after; this
	 * is for one who wants the tool. Most people who find the plugin in the
	 * directory are the second, and until this nothing told them a hub account
	 * was something they could simply open — the connect string pointed at a
	 * "Connect a site" form they had no way to reach. The hub's public pricing
	 * page is where a trial starts, and its welcome email is what hands them a
	 * password.
	 *
	 * Same gate as the doorbell: a paired site already has somebody, and a
	 * vendor's sign-up button on an agency's customer's dashboard is exactly
	 * what `is_available()` exists to keep off it.
	 *
	 * @return string Absolute URL, or '' when nothing should be offered.
	 */
	public static function signup_url() {
		if ( ! self::is_available() ) {
			return '';
		}

		/**
		 * Filters the page an unpaired site sends a new hub customer to.
		 *
		 * A reseller whose hub has no public sign-up returns '' and the button
		 * disappears; the doorbell and the connect string are unaffected.
		 *
		 * @param string $url The hub's public pricing page.
		 */
		$url = (string) apply_filters( 'bulw_signup_url', self::hub_url() . self::SIGNUP_PATH );

		return esc_url_raw( $url );
	}

	/**
	 * Seconds until this site may send another request, or 0 if it may now.
	 *
	 * @return int
	 */
	public static function cooldown_remaining() {
		$last = (int) get_transient( self::THROTTLE_KEY );
		if ( ! $last ) {
			return 0;
		}
		$elapsed = time() - $last;
		return $elapsed >= self::THROTTLE_SECONDS ? 0 : ( self::THROTTLE_SECONDS - $elapsed );
	}

	/**
	 * Send the request.
	 *
	 * @param string $message Note from the site owner.
	 * @param string $email   Address to reply to; falls back to the current user's.
	 * @return true|WP_Error
	 */
	public static function send( $message = '', $email = '' ) {
		if ( ! self::is_available() ) {
			return new WP_Error(
				'bulw_intro_unavailable',
				__( 'This site is already connected to a maintenance provider — use the Request help button on the dashboard instead.', 'bulwarden' )
			);
		}

		$last = (int) get_transient( self::THROTTLE_KEY );
		if ( $last && ( time() - $last ) < self::THROTTLE_SECONDS ) {
			return new WP_Error(
				'bulw_intro_throttled',
				__( 'A request from this site was sent a few minutes ago. It has arrived — please give us a little time to reply.', 'bulwarden' )
			);
		}

		$body = wp_json_encode( self::payload( $message, $email, wp_get_current_user() ) );
		if ( ! is_string( $body ) ) {
			return new WP_Error( 'bulw_encode_failed', __( 'The request could not be prepared.', 'bulwarden' ) );
		}

		$response = wp_remote_post(
			self::hub_url() . self::ROUTE,
			array(
				'timeout' => 20,
				'headers' => array( 'Content-Type' => 'application/json' ),
				'body'    => $body,
			)
		);

		if ( is_wp_error( $response ) ) {
			Audit_Log::record( Audit_Log::INTRO_REQUEST_FAILED, array( 'error' => $response->get_error_message() ) );
			return $response;
		}

		$code = (int) wp_remote_retrieve_response_code( $response );
		if ( $code < 200 || $code >= 300 ) {
			$data   = json_decode( wp_remote_retrieve_body( $response ), true );
			$detail = ( is_array( $data ) && ! empty( $data['error'] ) ) ? (string) $data['error'] : '';
			Audit_Log::record(
				Audit_Log::INTRO_REQUEST_FAILED,
				array(
					'status' => $code,
					'error'  => $detail,
				)
			);
			return new WP_Error(
				'bulw_intro_rejected',
				$detail ? $detail : __( 'Bulwarden did not accept the request. Please try again later, or email hello@bulwarden.net.', 'bulwarden' )
			);
		}

		set_transient( self::THROTTLE_KEY, time(), self::THROTTLE_SECONDS );
		Audit_Log::record( Audit_Log::INTRO_REQUESTED, array( 'has_message' => '' !== trim( (string) $message ) ) );
		return true;
	}

	/**
	 * The request body.
	 *
	 * The same shape `Help_Request` sends, so the hub reads one set of keys
	 * whichever door the request came through. The difference is entirely in
	 * what the hub may believe about it.
	 *
	 * @param string   $message Note from the site owner.
	 * @param string   $email   Address the sender typed, if any.
	 * @param \WP_User $user    The acting user.
	 * @return array
	 */
	private static function payload( $message, $email, $user ) {
		$message = trim( wp_strip_all_tags( (string) $message ) );
		if ( strlen( $message ) > self::MAX_MESSAGE ) {
			$message = substr( $message, 0, self::MAX_MESSAGE );
		}

		$typed = sanitize_email( (string) $email );
		if ( '' === $typed && $user && $user->exists() ) {
			$typed = (string) $user->user_email;
		}

		return array(
			'message'         => $message,
			'requester_name'  => ( $user && $user->exists() ) ? $user->display_name : '',
			'requester_email' => $typed,
			'site_name'       => get_bloginfo( 'name' ),
			'site_url'        => home_url(),
			'admin_url'       => admin_url(),
			'wp_version'      => get_bloginfo( 'version' ),
			'php_version'     => PHP_VERSION,
			'agent_version'   => BULW_VERSION,
			'locale'          => get_locale(),
		);
	}
}
