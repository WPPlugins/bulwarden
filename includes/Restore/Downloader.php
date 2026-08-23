<?php
/**
 * Downloads an encrypted backup blob from the hub, and reports the restore
 * result back once it's known.
 *
 * The hub told us where to download from (an absolute URL) and gave us a
 * single-use bearer token when it triggered the restore, so the plugin needs
 * no stored hub URL. The blob is streamed straight to disk via the WP HTTP
 * API's `stream`/`filename` support rather than loaded into memory.
 *
 * @package JGMaintenance
 */

namespace JGMaintenance\Restore;

use JGMaintenance\Support\Settings_Store;

defined( 'ABSPATH' ) || exit;

/**
 * Pulls the encrypted backup blob and reports restore outcomes to the hub.
 */
class Downloader {

	/**
	 * Download the encrypted backup blob to a local path.
	 *
	 * @param string      $download_url Absolute hub download URL.
	 * @param string      $token        Single-use restore token from the trigger.
	 * @param string      $dest         Destination path for the encrypted blob.
	 * @param string|null $error        Out param: set to a human-readable reason on failure.
	 * @return bool True on a 2xx response.
	 */
	public static function download( $download_url, $token, $dest, &$error = null ) {
		$response = wp_remote_get(
			$download_url,
			array(
				'timeout'  => 1800, // Large blobs; no total-time budget shorter than that is safe.
				'stream'   => true,
				'filename' => $dest,
				'headers'  => array(
					'X-JGM-Key'           => Settings_Store::get( 'client.api_key' ),
					'X-JGM-Restore-Token' => $token,
				),
			)
		);

		if ( is_wp_error( $response ) ) {
			$error = $response->get_error_message();
			return false;
		}

		$code = (int) wp_remote_retrieve_response_code( $response );
		if ( $code < 200 || $code >= 300 ) {
			$error = sprintf( 'HTTP %d while downloading the backup.', $code );
			if ( is_file( $dest ) ) {
				@unlink( $dest ); // phpcs:ignore WordPress.PHP.NoSilencedErrors.Discouraged, WordPress.WP.AlternativeFunctions.unlink_unlink
			}
			return false;
		}

		if ( ! is_file( $dest ) || ! filesize( $dest ) ) {
			$error = 'Downloaded backup file is empty.';
			return false;
		}

		return true;
	}

	/**
	 * Tell the hub how the restore turned out.
	 *
	 * @param string $result_url Absolute hub result URL.
	 * @param string $token      Restore token.
	 * @param array  $payload    {status: 'success'|'failed', error?: string, report?: array}.
	 */
	public static function report_result( $result_url, $token, array $payload ) {
		wp_remote_post(
			$result_url,
			array(
				'timeout' => 20,
				'headers' => array(
					'X-JGM-Key'           => Settings_Store::get( 'client.api_key' ),
					'X-JGM-Restore-Token' => $token,
					'Content-Type'        => 'application/json',
				),
				'body'    => wp_json_encode( $payload ),
			)
		);
	}
}
