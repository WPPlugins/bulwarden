<?php
/**
 * Reports a finished malware scan back to the hub, and asks the hub for a scan
 * slot when the site starts a scan itself.
 *
 * Mirrors `Backup\Uploader` / `Restore\Downloader`: the hub hands over an
 * absolute result URL and a single-use bearer token when it triggers the scan,
 * so the plugin needs no stored hub URL for that direction. The reverse
 * direction (site-initiated "Scan now") signs with the site's secret, exactly
 * like `/api/backup/request`.
 *
 * @package JGMaintenance
 */

namespace JGMaintenance\Scan;

use JGMaintenance\Client\Auth;
use JGMaintenance\Support\Settings_Store;
use WP_Error;

defined( 'ABSPATH' ) || exit;

/**
 * Sends scan outcomes to the hub.
 */
class Scan_Reporter {

	/** Route the site signs when asking the hub to start a scan. */
	const REQUEST_ROUTE = '/api/scan/request';

	/**
	 * POST a finished scan result to the hub.
	 *
	 * @param string $result_url Absolute hub result URL.
	 * @param string $token      Single-use scan token.
	 * @param array  $payload    Result payload.
	 * @return bool True on a 2xx response.
	 */
	public static function report( $result_url, $token, array $payload ) {
		if ( '' === (string) $result_url || '' === (string) $token ) {
			return false;
		}

		$response = wp_remote_post(
			$result_url,
			array(
				'timeout' => 60,
				'headers' => array(
					'X-JGM-Key'        => Settings_Store::get( 'client.api_key' ),
					'X-JGM-Scan-Token' => $token,
					'Content-Type'     => 'application/json',
				),
				'body'    => wp_json_encode( $payload ),
			)
		);

		if ( is_wp_error( $response ) ) {
			return false;
		}
		$code = (int) wp_remote_retrieve_response_code( $response );
		return $code >= 200 && $code < 300;
	}

	/**
	 * Report that the scan failed outright.
	 *
	 * @param string $result_url Absolute hub result URL.
	 * @param string $token      Single-use scan token.
	 * @param string $reason     Human-readable failure reason.
	 */
	public static function report_failure( $result_url, $token, $reason ) {
		self::report(
			$result_url,
			$token,
			array(
				'status' => 'failed',
				'error'  => (string) $reason,
			)
		);
	}

	/**
	 * Ask the hub for a scan slot, then schedule the background run against the
	 * result URL it returns.
	 *
	 * Two callers: the admin "Scan now" button, which asks for nothing in
	 * particular, and `Install_Watch`, which asks because something arrived on
	 * the site. The second passes a reason and the arrivals that produced it, so
	 * the hub's scan row can say why it exists rather than presenting a scan
	 * nobody pressed anything for.
	 *
	 * **The empty case sends no body at all**, byte-for-byte the request this
	 * has always made. The signature has always covered the body, so a request
	 * carrying one verifies against an older hub too — that hub simply never
	 * reads it, and the scan runs exactly as it did before. And a hub that
	 * *does* read it has to be able to tell "no reason given" from "a reason I
	 * don't recognise", which is why the empty case sends nothing rather than
	 * an empty reason.
	 *
	 * @param string $reason Why the scan is being asked for, or '' for no reason.
	 * @param array  $items  What produced it: { kind, file, name, version }.
	 * @return true|WP_Error
	 */
	public static function start_via_hub( $reason = '', array $items = array() ) {
		$hub_url = rtrim( (string) Settings_Store::get( 'client.hub_url' ), '/' );
		$api_key = (string) Settings_Store::get( 'client.api_key' );
		$secret  = (string) Settings_Store::get( 'client.secret' );

		if ( '' === $hub_url ) {
			return new WP_Error( 'bulw_no_hub', __( 'This site is not connected to a hub yet, so it cannot start a scan. Connect it in the hub first.', 'bulwarden' ) );
		}
		if ( '' === $api_key || '' === $secret ) {
			return new WP_Error( 'bulw_not_provisioned', __( 'Client credentials are missing.', 'bulwarden' ) );
		}

		$body = '';
		if ( '' !== (string) $reason ) {
			$body = (string) wp_json_encode(
				array(
					'reason' => (string) $reason,
					'items'  => array_values( $items ),
				)
			);
		}

		$timestamp = time();
		$nonce     = Auth::new_nonce();
		$signature = Auth::sign( $secret, 'POST', self::REQUEST_ROUTE, $timestamp, $nonce, $body );

		$args = array(
			'timeout' => 20,
			'headers' => array(
				'X-JGM-Key'       => $api_key,
				'X-JGM-Timestamp' => (string) $timestamp,
				'X-JGM-Nonce'     => $nonce,
				'X-JGM-Signature' => $signature,
			),
		);
		if ( '' !== $body ) {
			$args['headers']['Content-Type'] = 'application/json';
			$args['body']                    = $body;
		}

		$response = wp_remote_post( $hub_url . self::REQUEST_ROUTE, $args );

		if ( is_wp_error( $response ) ) {
			return $response;
		}

		$code = (int) wp_remote_retrieve_response_code( $response );
		$data = json_decode( wp_remote_retrieve_body( $response ), true );

		if ( $code < 200 || $code >= 300 || ! is_array( $data ) || empty( $data['result_url'] ) || empty( $data['result_token'] ) ) {
			return new WP_Error( 'bulw_request_failed', __( 'The hub did not accept the scan request.', 'bulwarden' ) );
		}

		Scan_Manager::schedule(
			esc_url_raw( $data['result_url'] ),
			sanitize_text_field( $data['result_token'] ),
			isset( $data['scan_id'] ) ? (int) $data['scan_id'] : 0,
			isset( $data['rules_version'] ) && is_string( $data['rules_version'] ) ? sanitize_key( $data['rules_version'] ) : ''
		);
		return true;
	}
}
