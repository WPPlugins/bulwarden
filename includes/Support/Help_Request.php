<?php
/**
 * Sends "the person who owns this site would like some help" to the hub.
 *
 * The dashboard support card already tells a site owner *who* maintains their
 * site and gives them a mailto: link. That link is where the request usually
 * dies: it opens whatever mail client the browser is configured for (often
 * none), it lands in one person's inbox rather than the agency's, and the
 * agency learns nothing about which site it came from unless the owner
 * remembers to say. This route replaces the guesswork with a button — one
 * click, from inside the site, arriving at the hub already attached to the
 * right site and telling every member of the agency at once.
 *
 * **It is deliberately a notification, not a mailbox.** The plugin sends the
 * request and forgets it; the conversation that follows happens in the hub and
 * in the agency's own email. Building an inbox into the plugin would mean
 * polling the hub from every managed site forever to display messages a site
 * owner is not waiting on this screen to read.
 *
 * Signed with the site's own secret over the route `/api/support/request` —
 * the same reverse HMAC direction as `POST /api/backup/request`. Nothing about
 * the requester is trusted for authentication: the *site* is authenticated by
 * the signature, and the name and email travel only so the agency knows which
 * human to answer.
 *
 * @package JGMaintenance
 */

namespace JGMaintenance\Support;

use JGMaintenance\Client\Auth;
use WP_Error;

defined( 'ABSPATH' ) || exit;

/**
 * Signs and sends a help request from this site to its managing agency.
 */
class Help_Request {

	/** Hub route this posts to. Part of the signature — see Auth::sign(). */
	const ROUTE = '/api/support/request';

	/** Longest message accepted, in characters. */
	const MAX_MESSAGE = 2000;

	/**
	 * Minimum seconds between two help requests from one site.
	 *
	 * A button that mails an entire agency is a button somebody will press four
	 * times when the first press doesn't visibly do anything. The throttle is on
	 * the plugin because that is the side that knows a human just clicked;
	 * the hub deduplicates as well, but only after the request has arrived.
	 */
	const THROTTLE_SECONDS = 300;

	/** Transient holding the last-sent timestamp. */
	const THROTTLE_KEY = 'bulw_help_request_sent';

	/**
	 * Send a help request for the current user.
	 *
	 * @param string $message Optional note from the site owner.
	 * @return true|WP_Error
	 */
	public static function send( $message = '' ) {
		// The agency's own switch, pushed with the branding. Checked here and
		// not only in the view: a form that has merely been removed from the
		// page is still postable, and "the button does not exist" has to mean
		// the route does not either.
		if ( ! \JGMaintenance\Admin\Support_Card::help_enabled() ) {
			return new WP_Error(
				'bulw_help_disabled',
				__( 'Your maintenance provider has turned this off. Contact them directly instead.', 'bulwarden' )
			);
		}

		$hub_url = rtrim( (string) Settings_Store::get( 'client.hub_url' ), '/' );
		$api_key = (string) Settings_Store::get( 'client.api_key' );
		$secret  = (string) Settings_Store::get( 'client.secret' );

		if ( '' === $hub_url ) {
			return new WP_Error(
				'bulw_no_hub',
				__( 'This site is not connected to a maintenance hub yet, so there is nobody to send the request to.', 'bulwarden' )
			);
		}
		if ( '' === $api_key || '' === $secret ) {
			return new WP_Error( 'bulw_not_provisioned', __( 'Client credentials are missing.', 'bulwarden' ) );
		}

		$last = (int) get_transient( self::THROTTLE_KEY );
		if ( $last && ( time() - $last ) < self::THROTTLE_SECONDS ) {
			return new WP_Error(
				'bulw_help_throttled',
				__( 'A help request from this site was sent a moment ago. Your provider already has it — please give them a little time to reply.', 'bulwarden' )
			);
		}

		$user = wp_get_current_user();
		$body = wp_json_encode( self::payload( $message, $user ) );
		if ( ! is_string( $body ) ) {
			return new WP_Error( 'bulw_encode_failed', __( 'The request could not be prepared.', 'bulwarden' ) );
		}

		$timestamp = time();
		$nonce     = Auth::new_nonce();
		// The exact bytes sent are the exact bytes signed — see the signing
		// contract; re-encoding for one and not the other is the classic way to
		// produce a signature the other side cannot reproduce.
		$signature = Auth::sign( $secret, 'POST', self::ROUTE, $timestamp, $nonce, $body );

		$response = wp_remote_post(
			$hub_url . self::ROUTE,
			array(
				'timeout' => 20,
				'headers' => array(
					'Content-Type'    => 'application/json',
					'X-JGM-Key'       => $api_key,
					'X-JGM-Timestamp' => (string) $timestamp,
					'X-JGM-Nonce'     => $nonce,
					'X-JGM-Signature' => $signature,
				),
				'body'    => $body,
			)
		);

		if ( is_wp_error( $response ) ) {
			Audit_Log::record( Audit_Log::HELP_REQUEST_FAILED, array( 'error' => $response->get_error_message() ) );
			return $response;
		}

		$code = (int) wp_remote_retrieve_response_code( $response );
		if ( $code < 200 || $code >= 300 ) {
			$data   = json_decode( wp_remote_retrieve_body( $response ), true );
			$detail = ( is_array( $data ) && ! empty( $data['error'] ) ) ? (string) $data['error'] : '';
			Audit_Log::record(
				Audit_Log::HELP_REQUEST_FAILED,
				array(
					'status' => $code,
					'error'  => $detail,
				)
			);
			return new WP_Error(
				'bulw_help_rejected',
				$detail ? $detail : __( 'The maintenance hub did not accept the request. Please contact your provider directly.', 'bulwarden' )
			);
		}

		set_transient( self::THROTTLE_KEY, time(), self::THROTTLE_SECONDS );
		Audit_Log::record( Audit_Log::HELP_REQUESTED, array( 'has_message' => '' !== trim( (string) $message ) ) );
		return true;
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
	 * Whether the button should be offered at all.
	 *
	 * Two ways it should not be. **The site has no hub** — a button whose only
	 * possible outcome is an error message teaches the site owner that this
	 * plugin does not work. Or **the agency switched it off**, which is a
	 * decision they made in their own settings and pushed here with the
	 * branding.
	 *
	 * @return bool
	 */
	public static function is_available() {
		return \JGMaintenance\Admin\Support_Card::help_enabled()
			&& '' !== rtrim( (string) Settings_Store::get( 'client.hub_url' ), '/' )
			&& '' !== (string) Settings_Store::get( 'client.api_key' );
	}

	/**
	 * The request body.
	 *
	 * @param string   $message Note from the site owner.
	 * @param \WP_User $user    The acting user (may be a logged-out placeholder).
	 * @return array
	 */
	private static function payload( $message, $user ) {
		$message = trim( wp_strip_all_tags( (string) $message ) );
		if ( strlen( $message ) > self::MAX_MESSAGE ) {
			$message = substr( $message, 0, self::MAX_MESSAGE );
		}

		return array(
			'message'         => $message,
			'requester_name'  => ( $user && $user->exists() ) ? $user->display_name : '',
			'requester_email' => ( $user && $user->exists() ) ? $user->user_email : '',
			// Context the agency would otherwise have to ask for, and which
			// answers most "is it just me?" questions before anyone replies.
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
