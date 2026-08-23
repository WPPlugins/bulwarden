<?php
/**
 * Verifies signed requests coming from the hub webapp.
 *
 * Scheme (the hub webapp must mirror this exactly when signing):
 *   X-JGM-Key        public api_key identifying this client
 *   X-JGM-Timestamp  unix seconds; rejected if skew > self::MAX_SKEW
 *   X-JGM-Nonce      32 lowercase hex characters, fresh for every request
 *   X-JGM-Signature  hex HMAC-SHA256 over "METHOD\nROUTE\nTIMESTAMP\nNONCE\nBODY"
 *                    keyed with the shared secret
 *
 * The secret never travels; it lives only here and in the hub webapp. Only the
 * signature is sent on the wire.
 *
 * **The nonce is what makes a signature single-use.** Without it the signature
 * was a pure function of method, route, timestamp and body, and the timestamp
 * has only one-second resolution — so two *legitimate* calls of the same shape
 * in the same second produced identical bytes, and the replay guard below could
 * not tell those apart from a captured request being replayed. It refused them,
 * which is how a hub polling one site from two of its own processes turned into
 * "maintenance plugin not responding" for an entire fleet. The nonce is fresh
 * per request, so a repeat is unambiguously a replay and the guard can be
 * trusted to mean what it says.
 *
 * @package JGMaintenance
 */

namespace JGMaintenance\Client;

use JGMaintenance\Support\Settings_Store;
use WP_Error;
use WP_REST_Request;

defined( 'ABSPATH' ) || exit;

/**
 * Verifies inbound hub requests and signs the plugin's own outbound calls.
 */
class Auth {

	/** Maximum allowed clock skew, in seconds, to mitigate replay. */
	const MAX_SKEW = 300;

	/** Bytes of entropy per nonce. Hex-encoded, so the header is twice this. */
	const NONCE_BYTES = 16;

	/**
	 * Accepted nonce shape: 32 lowercase hex characters, exactly. \A and \z
	 * rather than ^ and $, which would also accept a trailing newline — this
	 * value becomes part of a transient key.
	 */
	const NONCE_PATTERN = '/\A[a-f0-9]{32}\z/';

	/**
	 * REST permission_callback. Returns true when the request is correctly
	 * signed by an allowed hub, otherwise a WP_Error (surfaced as 401/403).
	 *
	 * @param WP_REST_Request $request Incoming request.
	 * @return true|WP_Error
	 */
	public function authorize( WP_REST_Request $request ) {
		$api_key = Settings_Store::get( 'client.api_key' );
		$secret  = Settings_Store::get( 'client.secret' );

		if ( empty( $api_key ) || empty( $secret ) ) {
			return new WP_Error( 'bulw_not_provisioned', __( 'Client is not provisioned.', 'bulwarden' ), array( 'status' => 503 ) );
		}

		$key       = $request->get_header( 'x-jgm-key' );
		$timestamp = (int) $request->get_header( 'x-jgm-timestamp' );
		$nonce     = (string) $request->get_header( 'x-jgm-nonce' );
		$signature = (string) $request->get_header( 'x-jgm-signature' );

		if ( ! $key || ! $timestamp || ! $nonce || ! $signature ) {
			return new WP_Error( 'bulw_missing_auth', __( 'Missing authentication headers.', 'bulwarden' ), array( 'status' => 401 ) );
		}

		// Validated before it is signed over or stored: the nonce becomes part of
		// a transient key, so its shape has to be one we chose.
		if ( ! self::valid_nonce( $nonce ) ) {
			return new WP_Error( 'bulw_bad_nonce', __( 'Malformed request nonce.', 'bulwarden' ), array( 'status' => 401 ) );
		}

		if ( ! hash_equals( (string) $api_key, (string) $key ) ) {
			return new WP_Error( 'bulw_bad_key', __( 'Unknown API key.', 'bulwarden' ), array( 'status' => 403 ) );
		}

		if ( abs( time() - $timestamp ) > self::MAX_SKEW ) {
			return new WP_Error( 'bulw_stale', __( 'Request timestamp outside allowed window.', 'bulwarden' ), array( 'status' => 401 ) );
		}

		$expected = self::sign( $secret, $request->get_method(), $request->get_route(), $timestamp, $nonce, $request->get_body() );

		if ( ! hash_equals( $expected, $signature ) ) {
			return new WP_Error( 'bulw_bad_signature', __( 'Invalid request signature.', 'bulwarden' ), array( 'status' => 403 ) );
		}

		if ( $this->is_replay( $nonce ) ) {
			return new WP_Error( 'bulw_replay', __( 'Request has already been used.', 'bulwarden' ), array( 'status' => 403 ) );
		}

		return true;
	}

	/**
	 * Replay guard: a validly-signed request may be used only once within the
	 * skew window.
	 *
	 * Keyed on the nonce, not on the signature. The signature is derived from the
	 * nonce anyway, but it is *also* derived from fields two honest requests can
	 * share — method, route, one-second timestamp, body — which is exactly why
	 * the signature-keyed version of this guard rejected legitimate traffic. The
	 * nonce is recorded for MAX_SKEW seconds, after which the timestamp check
	 * would reject the request anyway.
	 *
	 * @param string $nonce Request nonce, already validated by self::valid_nonce().
	 * @return bool True if this nonce was already seen (a replay).
	 */
	private function is_replay( $nonce ) {
		$key = 'bulw_nonce_' . $nonce;
		if ( false !== get_transient( $key ) ) {
			return true;
		}
		set_transient( $key, 1, self::MAX_SKEW );
		return false;
	}

	/**
	 * A fresh single-use nonce for one outbound signed request.
	 *
	 * @return string 32 lowercase hex characters.
	 */
	public static function new_nonce() {
		return bin2hex( random_bytes( self::NONCE_BYTES ) );
	}

	/**
	 * Whether a nonce is well-formed enough to sign over and to store.
	 *
	 * @param string $nonce Candidate nonce.
	 * @return bool
	 */
	public static function valid_nonce( $nonce ) {
		return 1 === preg_match( self::NONCE_PATTERN, (string) $nonce );
	}

	/**
	 * Compute the canonical signature. Shared by client (verify) and hub (sign).
	 *
	 * $nonce sits ahead of $body deliberately: the body is arbitrary text that may
	 * contain newlines, so keeping it last means it cannot shift any field in
	 * front of it.
	 *
	 * @param string $secret    Shared secret.
	 * @param string $method    HTTP method.
	 * @param string $route     REST route path.
	 * @param int    $timestamp Unix seconds.
	 * @param string $nonce     Single-use request nonce.
	 * @param string $body      Raw request body.
	 * @return string Hex HMAC-SHA256.
	 */
	public static function sign( $secret, $method, $route, $timestamp, $nonce, $body ) {
		$canonical = strtoupper( $method ) . "\n" . $route . "\n" . $timestamp . "\n" . $nonce . "\n" . (string) $body;
		return hash_hmac( 'sha256', $canonical, $secret );
	}
}
