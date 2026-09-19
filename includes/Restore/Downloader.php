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
			// **Said, not reprinted.** This message is what the hub records as
			// the restore's error and what an agency reads on the restore page,
			// and what `wp_remote_get()` hands back for a transfer that died is
			// the transport's own words — `cURL error 18: end of response with
			// 200000 bytes missing`, `cURL error 28: Operation timed out`. Each
			// is exact and none of them says the thing the reader needs, which
			// is that *the backup did not arrive* and that nothing on this site
			// has been touched. The underlying text is kept after the colon,
			// because two downloads that both failed are told apart by nothing
			// else. Same division the hub already makes in
			// `restores._poll_error`: name the failure, keep the detail behind
			// it.
			$error = sprintf(
				'The backup could not be downloaded from the hub, so nothing on this site was changed: %s',
				$response->get_error_message()
			);
			if ( is_file( $dest ) ) {
				@unlink( $dest ); // phpcs:ignore WordPress.PHP.NoSilencedErrors.Discouraged, WordPress.WP.AlternativeFunctions.unlink_unlink
			}
			return false;
		}

		$code = (int) wp_remote_retrieve_response_code( $response );
		if ( $code < 200 || $code >= 300 ) {
			$error = sprintf(
				'The hub answered HTTP %d for the backup, so nothing on this site was changed.',
				$code
			);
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
	 * Check a downloaded blob against the digest the hub recorded for it.
	 *
	 * The hub hashes every backup's ciphertext as it receives it and stores the
	 * digest (`Backup.ciphertext_sha256`), so it can hand it back when it asks
	 * for a restore. Checking it here catches a truncated or mangled transfer
	 * *before* the passphrase, the archive and the database are blamed for it.
	 *
	 * **An absent digest is not a failed check.** A hub older than this feature
	 * sends nothing, which means "this hub has no opinion" — the same asymmetry as
	 * the branding switches — so the restore proceeds and reports
	 * `blob_verified: false`. What must never happen is a restore that could not
	 * verify its blob rendering identically to one that did.
	 *
	 * @param string      $path     Path to the downloaded blob.
	 * @param string      $expected Expected lowercase hex SHA-256, or '' if unknown.
	 * @param string|null $error    Out param: set to a human-readable reason on mismatch.
	 * @return bool|null True when verified, null when there was nothing to verify
	 *                   against, false on mismatch.
	 */
	public static function verify( $path, $expected, &$error = null ) {
		$expected = strtolower( trim( (string) $expected ) );
		if ( ! preg_match( '/^[0-9a-f]{64}$/', $expected ) ) {
			return null;
		}

		$actual = hash_file( 'sha256', $path );
		if ( ! is_string( $actual ) ) {
			$error = 'Could not read the downloaded backup back to check it.';
			return false;
		}

		if ( ! hash_equals( $expected, $actual ) ) {
			$error = sprintf(
				'The downloaded backup does not match what the hub stored (expected %s…, got %s…), so it was not used.',
				substr( $expected, 0, 12 ),
				substr( $actual, 0, 12 )
			);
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
