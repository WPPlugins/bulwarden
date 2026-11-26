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

	/** Result of download_step(): the blob is complete on disk. */
	const DONE = 'done';

	/** Result of download_step(): the tick ran out; call again to continue from the bytes on disk. */
	const PAUSED = 'paused';

	/** Result of download_step(): the transfer broke off; the bytes on disk are kept for a retry. */
	const RETRY = 'retry';

	/** Result of download_step(): a definite refusal; the partial file was deleted. */
	const FAILED = 'failed';

	/**
	 * Download what is still missing of the blob, from the bytes already on
	 * disk, until it is complete or `$should_pause` says to stop (1.54.0).
	 *
	 * A restore downloads inside wp-cron ticks, and a host that ends PHP after
	 * a minute (the case that made backups resumable in 1.53.0) ends a
	 * download of a few hundred megabytes too — at which point the old
	 * single request had to start again from byte 0 on the next tick, and
	 * died at the same place. This asks for `Range: bytes=<on disk>-`, always,
	 * even from 0: a hub that can resume answers 206 and the transfer may stop
	 * at the tick's budget and pick up later; an older hub ignores the header
	 * and answers 200 with the whole blob, which is then written from the
	 * start and **never paused** (it could not be resumed), exactly the
	 * transfer every earlier release made.
	 *
	 * Without curl the old single request is used.
	 *
	 * @param string      $download_url Absolute hub download URL.
	 * @param string      $token        Restore token from the trigger.
	 * @param string      $dest         Path of the blob being assembled.
	 * @param callable    $should_pause Returns true when the request must stop.
	 * @param string|null $error        Out param: reason for RETRY or FAILED.
	 * @return string One of DONE, PAUSED, RETRY, FAILED.
	 */
	public static function download_step( $download_url, $token, $dest, callable $should_pause, &$error = null ) {
		if ( ! function_exists( 'curl_init' ) ) {
			return self::download( $download_url, $token, $dest, $error ) ? self::DONE : self::FAILED;
		}

		clearstatcache( true, $dest );
		$offset = is_file( $dest ) ? (int) filesize( $dest ) : 0;
		// phpcs:disable WordPress.WP.AlternativeFunctions -- streams a multi-gigabyte blob to disk in pieces; the WP HTTP API can neither append nor stop a transfer part-way.
		$out = fopen( $dest, 'c+b' );
		if ( ! $out || -1 === fseek( $out, $offset ) ) {
			$error = 'Could not write the downloaded backup to disk.';
			return self::FAILED;
		}

		$code         = 0;
		$range_start  = null;
		$range_total  = null;
		$started      = false;
		$paused       = false;
		$failed_write = false;
		$body         = '';

		$ch = curl_init( $download_url );
		\JGMaintenance\Backup\Uploader::apply_wp_http_environment( $ch, $download_url );
		curl_setopt_array(
			$ch,
			array(
				CURLOPT_HTTPHEADER      => array(
					'X-JGM-Key: ' . Settings_Store::get( 'client.api_key' ),
					'X-JGM-Restore-Token: ' . $token,
					'Range: bytes=' . $offset . '-',
				),
				CURLOPT_CONNECTTIMEOUT  => 30,
				// No overall cap, as for the upload: the tick's budget stops a
				// healthy transfer, and this catches one that has stalled.
				CURLOPT_LOW_SPEED_LIMIT => 1024,
				CURLOPT_LOW_SPEED_TIME  => 120,
				CURLOPT_HEADERFUNCTION  => static function ( $handle, $line ) use ( &$code, &$range_start, &$range_total ) {
					if ( preg_match( '#^HTTP/\S+\s+(\d{3})#', $line, $m ) ) {
						$code        = (int) $m[1];
						$range_start = null;
						$range_total = null;
					} elseif ( preg_match( '#^Content-Range:\s*bytes\s+(\d+)-\d+/(\d+|\*)#i', $line, $m ) ) {
						$range_start = (int) $m[1];
						$range_total = '*' === $m[2] ? null : (int) $m[2];
					} elseif ( preg_match( '#^Content-Range:\s*bytes\s+\*/(\d+)#i', $line, $m ) ) {
						$range_total = (int) $m[1];
					}
					return strlen( $line );
				},
				CURLOPT_WRITEFUNCTION   => static function ( $handle, $data ) use ( &$code, &$range_start, &$started, &$paused, &$failed_write, &$body, $out, $offset, $should_pause ) {
					if ( $code < 200 || $code >= 300 ) {
						$body .= substr( $data, 0, max( 0, 2048 - strlen( $body ) ) );
						return strlen( $data );
					}
					if ( ! $started ) {
						$started = true;
						if ( 206 === $code && $range_start !== $offset ) {
							$failed_write = true; // The hub answered for another offset.
							return 0;
						}
						if ( 200 === $code && $offset > 0 ) {
							// An older hub sent the whole blob: start again.
							ftruncate( $out, 0 );
							fseek( $out, 0 );
						}
					}
					if ( fwrite( $out, $data ) !== strlen( $data ) ) {
						$failed_write = true;
						return 0;
					}
					// Only a ranged answer can be resumed, so only it may stop here.
					if ( 206 === $code && $should_pause() ) {
						$paused = true;
						return 0;
					}
					return strlen( $data );
				},
			)
		);

		curl_exec( $ch );
		$errno   = curl_errno( $ch );
		$message = curl_error( $ch );
		fflush( $out );
		fclose( $out );
		// phpcs:enable WordPress.WP.AlternativeFunctions

		if ( $paused ) {
			return self::PAUSED;
		}

		if ( 416 === $code ) {
			// Nothing left to send from this offset: complete if the hub's
			// total is what we hold, otherwise the file is not this blob.
			if ( null !== $range_total && $range_total === $offset && $offset > 0 ) {
				return self::DONE;
			}
			@unlink( $dest ); // phpcs:ignore WordPress.PHP.NoSilencedErrors.Discouraged, WordPress.WP.AlternativeFunctions.unlink_unlink
			$error = 'The partly downloaded backup did not match the one on the hub; it was deleted and will be downloaded again.';
			return self::RETRY;
		}

		if ( $failed_write ) {
			@unlink( $dest ); // phpcs:ignore WordPress.PHP.NoSilencedErrors.Discouraged, WordPress.WP.AlternativeFunctions.unlink_unlink
			$error = 206 === $code
				? 'The hub answered for a different part of the backup than was asked for; the download starts again.'
				: 'Could not write the downloaded backup to disk (out of disk space?).';
			return 206 === $code ? self::RETRY : self::FAILED;
		}

		if ( 0 !== $errno ) {
			// The transfer broke off (network drop, the hub restarting). What
			// arrived is a valid prefix of the blob, so it is kept for a retry.
			$error = sprintf( 'The download of the backup broke off: %s', $message );
			return self::RETRY;
		}

		if ( $code < 200 || $code >= 300 ) {
			@unlink( $dest ); // phpcs:ignore WordPress.PHP.NoSilencedErrors.Discouraged, WordPress.WP.AlternativeFunctions.unlink_unlink
			$error = sprintf( 'The hub answered HTTP %d for the backup, so nothing on this site was changed.', $code );
			return self::FAILED;
		}

		clearstatcache( true, $dest );
		if ( ! is_file( $dest ) || ! filesize( $dest ) ) {
			$error = 'Downloaded backup file is empty.';
			return self::FAILED;
		}
		return self::DONE;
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
