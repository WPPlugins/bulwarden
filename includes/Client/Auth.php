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
		$verified = self::verify_request( $request );
		if ( true !== $verified ) {
			return $verified;
		}

		if ( $this->is_replay( (string) $request->get_header( 'x-jgm-nonce' ), (int) $request->get_header( 'x-jgm-timestamp' ) ) ) {
			return new WP_Error( 'bulw_replay', __( 'Request has already been used.', 'bulwarden' ), array( 'status' => 403 ) );
		}

		return true;
	}

	/**
	 * `verify()` over a request object.
	 *
	 * @param WP_REST_Request $request Incoming request.
	 * @return true|WP_Error
	 */
	private static function verify_request( WP_REST_Request $request ) {
		return self::verify(
			$request->get_method(),
			$request->get_route(),
			array(
				'key'       => $request->get_header( 'x-jgm-key' ),
				'timestamp' => $request->get_header( 'x-jgm-timestamp' ),
				'nonce'     => $request->get_header( 'x-jgm-nonce' ),
				'signature' => $request->get_header( 'x-jgm-signature' ),
			),
			(array) $request->get_query_params(),
			$request->get_body()
		);
	}

	/**
	 * Every check `authorize()` makes except the replay claim: whether these
	 * parts are a request the hub signed, inside the window.
	 *
	 * Split out so a request can be recognised as the hub's *without* spending
	 * its nonce — which is what `lift_lockdown()` needs, since it runs before
	 * `authorize()` on the same request, and a nonce claimed there would turn
	 * the real check into `bulw_replay`.
	 *
	 * @param string $method  HTTP method.
	 * @param string $route   Full namespaced route, as `get_route()` reports it.
	 * @param array  $headers `key`, `timestamp`, `nonce`, `signature`.
	 * @param array  $query   Query parameters.
	 * @param string $body    Raw request body.
	 * @return true|WP_Error
	 */
	public static function verify( $method, $route, array $headers, array $query, $body ) {
		$api_key = Settings_Store::get( 'client.api_key' );
		$secret  = Settings_Store::get( 'client.secret' );

		if ( empty( $api_key ) || empty( $secret ) ) {
			return new WP_Error( 'bulw_not_provisioned', __( 'Client is not provisioned.', 'bulwarden' ), array( 'status' => 503 ) );
		}

		$key       = isset( $headers['key'] ) ? $headers['key'] : null;
		$timestamp = isset( $headers['timestamp'] ) ? (int) $headers['timestamp'] : 0;
		$nonce     = isset( $headers['nonce'] ) ? (string) $headers['nonce'] : '';
		$signature = isset( $headers['signature'] ) ? (string) $headers['signature'] : '';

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

		// The signature covers method, route, timestamp, nonce and body — and
		// nothing in the query string. Every handler reads `get_param()`, which
		// falls back to query parameters for a key the JSON body does not carry,
		// so an on-path party on a plain-http site could append
		// `?files_mode=replace` to a restore the hub signed without one. The hub
		// never sends a query parameter beyond the `rest_route` that addresses
		// the route (and that one *is* covered, as the route), so anything else
		// is refused rather than ignored.
		if ( self::unsigned_query( $query ) ) {
			return new WP_Error( 'bulw_bad_query', __( 'Unexpected query parameters on a signed request.', 'bulwarden' ), array( 'status' => 400 ) );
		}

		$expected = self::sign( $secret, $method, $route, $timestamp, $nonce, $body );

		if ( ! hash_equals( $expected, $signature ) ) {
			return new WP_Error( 'bulw_bad_signature', __( 'Invalid request signature.', 'bulwarden' ), array( 'status' => 403 ) );
		}

		return true;
	}

	/**
	 * `rest_authentication_errors`, last: let a signed `jgm/v1` request past a
	 * plugin that restricts the REST API to logged-in users.
	 *
	 * Those plugins (and the hand-written snippets doing the same) answer this
	 * filter with a WP_Error whenever nobody is logged in, and core consults it
	 * in `WP_REST_Server::check_authentication()` *before* any route is
	 * dispatched — so on such a site every hub call was refused with the other
	 * plugin's 401 (`rest_api_authentication_required` on the site that
	 * surfaced this) and `authorize()` never ran. The hub logs in as nobody and
	 * sends no cookie, by design, so there was nothing it could do differently.
	 *
	 * The error is replaced only when all three hold: it is an error, the route
	 * is in this plugin's namespace, and the request carries a signature
	 * `verify()` accepts. Everywhere else the other plugin's answer stands, and
	 * an unsigned `jgm/v1` request still gets its 401. **Nothing about the
	 * current user changes** — the hub is let through, never logged in — and
	 * `authorize()` still runs in full, replay claim included, as the route's
	 * permission callback. Every `jgm/v1` route already refuses an unsigned
	 * caller, so "is somebody logged in?" added nothing to them, and the
	 * signature is the stronger of the two questions.
	 *
	 * Core builds the request and then calls this filter without it, so the
	 * parts are read the way `rest_api_loaded()` and `serve_request()` read
	 * them. Any disagreement between the two readings fails safe: the error
	 * stands, or `authorize()` refuses afterwards.
	 *
	 * @param mixed $result Null, true, or a WP_Error from an earlier callback.
	 * @return mixed
	 */
	public function lift_lockdown( $result ) {
		if ( ! ( $result instanceof WP_Error ) ) {
			return $result;
		}
		try {
			$route = self::current_route();
			if ( ! self::is_own_route( $route ) ) {
				return $result;
			}
			// phpcs:ignore WordPress.Security.ValidatedSanitizedInput.InputNotSanitized -- compared against an HMAC, never stored or echoed.
			$server = isset( $_SERVER ) ? wp_unslash( $_SERVER ) : array();
			$method = isset( $server['REQUEST_METHOD'] ) ? (string) $server['REQUEST_METHOD'] : 'GET';
			if ( ! empty( $server['HTTP_X_HTTP_METHOD_OVERRIDE'] ) ) {
				$method = (string) $server['HTTP_X_HTTP_METHOD_OVERRIDE'];
			}
			$headers = array();
			foreach ( array( 'key', 'timestamp', 'nonce', 'signature' ) as $name ) {
				$var              = 'HTTP_X_JGM_' . strtoupper( $name );
				$headers[ $name ] = isset( $server[ $var ] ) ? (string) $server[ $var ] : null;
			}
			// phpcs:ignore WordPress.Security.NonceVerification.Recommended -- the request is authenticated by its HMAC, checked here.
			$query = isset( $_GET ) ? wp_unslash( $_GET ) : array();
			$body  = \WP_REST_Server::get_raw_data();

			return true === self::verify( $method, $route, $headers, (array) $query, $body ) ? true : $result;
		} catch ( \Throwable $e ) {
			return $result;
		}
	}

	/**
	 * `rest_pre_dispatch`, last: `lift_lockdown()` for the plugins that impose
	 * the same restriction one step later, where the request is in hand.
	 *
	 * Only a WP_Error is ever replaced — a cached response a caching plugin
	 * answers with here is left exactly as it is.
	 *
	 * @param mixed $result  Null, a response, or a WP_Error.
	 * @param mixed $server  The REST server.
	 * @param mixed $request The request.
	 * @return mixed
	 */
	public function lift_lockdown_on_dispatch( $result, $server = null, $request = null ) {
		if ( ! ( $result instanceof WP_Error ) || ! ( $request instanceof WP_REST_Request ) ) {
			return $result;
		}
		try {
			if ( ! self::is_own_route( $request->get_route() ) ) {
				return $result;
			}
			return true === self::verify_request( $request ) ? null : $result;
		} catch ( \Throwable $e ) {
			return $result;
		}
	}

	/**
	 * The route being served, as `rest_api_loaded()` hands it to the server.
	 *
	 * @return string
	 */
	private static function current_route() {
		if ( empty( $GLOBALS['wp'] ) || ! isset( $GLOBALS['wp']->query_vars['rest_route'] ) ) {
			return '';
		}
		$route = untrailingslashit( (string) $GLOBALS['wp']->query_vars['rest_route'] );
		return '' === $route ? '/' : $route;
	}

	/**
	 * Whether a route is one of this plugin's own.
	 *
	 * @param string $route Full route.
	 * @return bool
	 */
	public static function is_own_route( $route ) {
		$namespace = defined( 'BULW_REST_NAMESPACE' ) ? BULW_REST_NAMESPACE : 'jgm/v1';
		return 0 === strpos( (string) $route, '/' . $namespace . '/' );
	}

	/**
	 * Replay guard: a validly-signed request may be used only once within the
	 * skew window.
	 *
	 * Keyed on the nonce, not on the signature. The signature is derived from the
	 * nonce anyway, but it is *also* derived from fields two honest requests can
	 * share — method, route, one-second timestamp, body — which is exactly why
	 * the signature-keyed version of this guard rejected legitimate traffic.
	 *
	 * The nonce is recorded until its *timestamp* stops being accepted —
	 * `timestamp + MAX_SKEW` — not for MAX_SKEW from now: a request stamped
	 * ahead of this clock is still inside the window after `now + MAX_SKEW`,
	 * and a guard that had forgotten it by then let it be replayed for exactly
	 * as long as the two clocks disagree (see `replay_ttl()`).
	 *
	 * @param string $nonce     Request nonce, already validated by self::valid_nonce().
	 * @param int    $timestamp The request's own timestamp, already inside the window.
	 * @return bool True if this nonce was already seen (a replay).
	 */
	private function is_replay( $nonce, $timestamp = 0 ) {
		// One atomic claim rather than a read and a write, which two copies
		// of the same request arriving together could both pass (1.34.0).
		return ! \JGMaintenance\Support\Once::claim( 'nonce_' . $nonce, self::replay_ttl( (int) $timestamp, time() ) );
	}

	/**
	 * Seconds to remember a nonce: until `timestamp + MAX_SKEW`, never less
	 * than MAX_SKEW (a clock running behind must not shorten the guard).
	 *
	 * @param int $timestamp The request's timestamp.
	 * @param int $now       The current time.
	 * @return int
	 */
	public static function replay_ttl( $timestamp, $now ) {
		return max( self::MAX_SKEW, (int) $timestamp + self::MAX_SKEW - (int) $now + 1 );
	}

	/**
	 * Whether a request carries a query parameter the signature does not cover.
	 *
	 * `rest_route` is the route itself (signed as ROUTE), so it is the one
	 * parameter allowed.
	 *
	 * @param WP_REST_Request $request Incoming request.
	 * @return bool
	 */
	public static function has_unsigned_query( WP_REST_Request $request ) {
		return self::unsigned_query( (array) $request->get_query_params() );
	}

	/**
	 * `has_unsigned_query()` over a plain array of query parameters.
	 *
	 * @param array $query Query parameters.
	 * @return bool
	 */
	private static function unsigned_query( array $query ) {
		unset( $query['rest_route'] );
		return ! empty( $query );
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
