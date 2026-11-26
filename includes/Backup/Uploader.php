<?php
/**
 * Uploads a finished encrypted backup to the hub, and reports failures.
 *
 * The hub told us where to upload (an absolute URL) and gave us a single-use
 * bearer token when it triggered the backup, so the plugin needs no stored hub
 * URL. Two transfer paths:
 *
 * - **Chunked** (the one large backups take): the ciphertext is sent as a
 *   sequence of bounded POSTs to `<upload_url with /upload→/chunk>`, each
 *   carrying its byte offset, then finalized at `/complete` with the total
 *   size + SHA-256 the hub verifies before storing. Every request is small
 *   enough for any proxy's body cap, individually retryable with backoff, and
 *   resumable mid-file (the hub answers a stale offset with the authoritative
 *   one). Support is probed with a `GET` to the chunk URL — an older hub 404s
 *   and the transfer falls back to the single-request path below.
 * - **Monolithic** (small blobs, or a hub without chunk support): one
 *   multipart POST streamed from disk via CURLFile — the WP HTTP API can't
 *   stream a request body, so this calls curl directly and replicates the
 *   pieces of WP_Http's environment handling (proxy, cert verification) that
 *   bypassing it would lose; see apply_wp_http_environment(). There is
 *   deliberately no overall time cap: the low-speed abort catches genuine
 *   stalls, and a hard cap only kills healthy-but-slow transfers. Falls back
 *   to the WP HTTP API (loading the file into memory) only when curl is
 *   unavailable.
 *
 * @package JGMaintenance
 */

namespace JGMaintenance\Backup;

use JGMaintenance\Support\Settings_Store;

defined( 'ABSPATH' ) || exit;

// phpcs:disable WordPress.WP.AlternativeFunctions -- streams the encrypted blob straight from disk via CURLFile rather than buffering it in memory, which the WP HTTP API's request body can't do (see class docblock). Mirrors the directory-level exclusion in phpcs.xml.dist, which the standalone Plugin Check tool does not read.

/**
 * Streams the encrypted backup blob to the hub's upload endpoint.
 */
class Uploader {

	/** Bytes per chunk on the chunked path. Small enough for any sane proxy
	 * body cap and cheap to retry; large enough that round-trips don't matter. */
	const CHUNK_SIZE = 8388608;

	/** Consecutive failed attempts on one chunk/completion before giving up. */
	const MAX_ATTEMPTS = 5;

	/**
	 * Upload the encrypted backup file to the hub.
	 *
	 * @param string        $upload_url  Absolute hub upload URL.
	 * @param string        $token       Single-use upload token from the trigger.
	 * @param string        $file        Path to the encrypted blob.
	 * @param array         $manifest    Manifest data (sent alongside as a form field).
	 * @param string|null   $error       Out param: set to a human-readable reason on failure.
	 * @param callable|null $on_progress Optional callback invoked periodically during
	 *                                   the transfer as ($uploaded_bytes, $total_bytes, $speed_bps).
	 *                                   Honored on the chunked and curl paths.
	 * @param callable|null $should_pause Optional; on the chunked path, checked
	 *                                    after each chunk the hub accepted. When
	 *                                    it returns true the transfer stops and
	 *                                    `$paused` is set: a later call picks up
	 *                                    where the hub's spool stands (1.53.0).
	 * @param bool          $paused       Out param: true when the call stopped
	 *                                    for `$should_pause` rather than failing.
	 * @return bool True once the hub confirmed storage.
	 */
	public static function upload( $upload_url, $token, $file, array $manifest, &$error = null, ?callable $on_progress = null, ?callable $should_pause = null, &$paused = false ) {
		$paused  = false;
		$api_key = Settings_Store::get( 'client.api_key' );
		$bytes   = @filesize( $file ); // phpcs:ignore WordPress.PHP.NoSilencedErrors.Discouraged
		$size    = false !== $bytes ? (int) $bytes : 0;

		// A blob bigger than one chunk takes the chunked path when the hub
		// supports it (probe: GET on the chunk URL; an older hub 404s).
		if ( $size > self::CHUNK_SIZE ) {
			$status = self::chunk_status( $upload_url, $token, $api_key );
			if ( 200 === $status['code'] && null !== $status['offset'] ) {
				return self::upload_chunked( $upload_url, $token, $api_key, $file, $size, $status['offset'], $manifest, $error, $on_progress, $should_pause, $paused );
			}
			Backup_Log::add( 'Hub has no chunked-upload support (or the probe failed) - using the single-request upload.' );
		}

		if ( ! function_exists( 'curl_init' ) ) {
			return self::upload_via_http_api( $upload_url, $token, $api_key, $file, $manifest, $error );
		}

		$ch = curl_init( $upload_url );
		self::apply_wp_http_environment( $ch, $upload_url );
		curl_setopt_array(
			$ch,
			array(
				CURLOPT_POST            => true,
				CURLOPT_RETURNTRANSFER  => true,
				CURLOPT_HTTPHEADER      => array(
					'X-JGM-Key: ' . $api_key,
					'X-JGM-Backup-Token: ' . $token,
				),
				CURLOPT_POSTFIELDS      => array(
					'manifest' => wp_json_encode( $manifest ),
					'file'     => new \CURLFile( $file, 'application/octet-stream', 'backup.enc' ),
				),
				CURLOPT_CONNECTTIMEOUT  => 30,
				// Deliberately no CURLOPT_TIMEOUT: a hard overall cap kills
				// healthy-but-slow transfers at exactly the moment they'd have
				// finished (an hour cap = a ~size ceiling at any given uplink
				// speed), while contributing nothing the low-speed abort below
				// doesn't already cover. A genuinely stalled connection (a
				// proxy/load-balancer silently dropping an idle transfer,
				// rather than sending a clean error) is aborted when the
				// average speed sits near zero for a sustained stretch; a
				// merely slow (but moving) connection is unaffected.
				CURLOPT_LOW_SPEED_LIMIT => 1024, // Bytes/sec floor.
				CURLOPT_LOW_SPEED_TIME  => 120,  // ...sustained for this many seconds.
			)
		);

		if ( null !== $on_progress ) {
			// CURLOPT_NOPROGRESS defaults to true (progress callbacks otherwise
			// ignored). CURLINFO_SPEED_UPLOAD reads curl's own rolling-average
			// upload speed rather than hand-rolling one from successive deltas.
			curl_setopt( $ch, CURLOPT_NOPROGRESS, false );
			curl_setopt(
				$ch,
				CURLOPT_XFERINFOFUNCTION,
				static function ( $curl_handle, $download_size, $downloaded, $upload_size, $uploaded ) use ( $on_progress ) {
					$on_progress( (int) $uploaded, (int) $upload_size, (int) curl_getinfo( $curl_handle, CURLINFO_SPEED_UPLOAD ) );
					return 0; // Must return 0, or the transfer is aborted.
				}
			);
		}

		$response = curl_exec( $ch );
		$code     = (int) curl_getinfo( $ch, CURLINFO_RESPONSE_CODE );

		if ( false === $response ) {
			$error = sprintf( 'curl error %d: %s', curl_errno( $ch ), curl_error( $ch ) );
			// No curl_close(): deprecated in PHP 8+, where the handle frees itself.
			return false;
		}
		if ( $code < 200 || $code >= 300 ) {
			$error = sprintf( 'HTTP %d: %s', $code, self::excerpt( $response ) );
			return false;
		}
		return true;
	}

	/**
	 * Whether the hub has already stored the backup this token belongs to
	 * (1.54.0): the token is consumed exactly on a successful store, so a 403
	 * from the chunk probe of a run that had begun uploading means it landed.
	 * Only meaningful for a run that started uploading — any other refusal
	 * (cancelled, failed) consumes the token too.
	 *
	 * @param string $upload_url Absolute hub upload URL.
	 * @param string $token      Upload token.
	 * @return bool
	 */
	public static function already_stored( $upload_url, $token ) {
		if ( '' === (string) $upload_url || '' === (string) $token ) {
			return false;
		}
		$status = self::chunk_status( $upload_url, $token, Settings_Store::get( 'client.api_key' ) );
		return 403 === $status['code'];
	}

	/**
	 * Ask the hub's chunk endpoint where the upload stands.
	 *
	 * One call, three uses: the feature probe (an older hub 404s), the resume
	 * point after a network error, and — via a 403 — proof that a completion
	 * whose response was lost actually succeeded (the upload token is consumed
	 * exactly when the blob is stored).
	 *
	 * @param string $upload_url Absolute hub upload URL.
	 * @param string $token      Upload token.
	 * @param string $api_key    Client API key.
	 * @return array{code:int,offset:int|null} HTTP code (0 = no response) and
	 *                                         the spool offset when the code is 200.
	 */
	private static function chunk_status( $upload_url, $token, $api_key ) {
		$response = wp_remote_get(
			preg_replace( '#/upload$#', '/chunk', $upload_url ),
			array(
				'timeout' => 15,
				'headers' => array(
					'X-JGM-Key'          => $api_key,
					'X-JGM-Backup-Token' => $token,
				),
			)
		);
		if ( is_wp_error( $response ) ) {
			return array(
				'code'   => 0,
				'offset' => null,
			);
		}
		$code = (int) wp_remote_retrieve_response_code( $response );
		$data = json_decode( wp_remote_retrieve_body( $response ), true );
		return array(
			'code'   => $code,
			'offset' => ( 200 === $code && is_array( $data ) && isset( $data['offset'] ) && is_numeric( $data['offset'] ) )
				? (int) $data['offset']
				: null,
		);
	}

	/**
	 * Send the blob as a sequence of offset-addressed chunks, then finalize.
	 *
	 * Each chunk is its own bounded request (retryable with backoff, no proxy
	 * body-cap or connection-lifetime exposure), and the hub's 409 responses
	 * carry the authoritative offset, so a lost response resumes exactly where
	 * the spool actually is instead of restarting the transfer.
	 *
	 * @param string        $upload_url  Absolute hub upload URL.
	 * @param string        $token       Upload token.
	 * @param string        $api_key     Client API key.
	 * @param string        $file        Path to the encrypted blob.
	 * @param int           $size        Blob size in bytes.
	 * @param int           $offset      Starting offset (from the probe; 0 normally).
	 * @param array         $manifest    Manifest data (sent with the completion).
	 * @param string|null   $error       Out param: failure reason.
	 * @param callable|null $on_progress  Progress callback ($uploaded, $total, $speed_bps).
	 * @param callable|null $should_pause See upload().
	 * @param bool          $paused       Out param: see upload().
	 * @return bool
	 */
	private static function upload_chunked( $upload_url, $token, $api_key, $file, $size, $offset, array $manifest, &$error = null, ?callable $on_progress = null, ?callable $should_pause = null, &$paused = false ) {
		$chunk_url = preg_replace( '#/upload$#', '/chunk', $upload_url );
		$in        = fopen( $file, 'rb' );
		if ( ! $in ) {
			$error = 'Could not open the encrypted backup for upload.';
			return false;
		}

		if ( $offset > $size ) {
			// A leftover spool bigger than this run's blob can't be ours — restart.
			$offset = 0;
		}
		Backup_Log::add( sprintf( 'Chunked upload: %s in %d chunks of up to %s%s.', size_format( $size ), (int) ceil( $size / self::CHUNK_SIZE ), size_format( self::CHUNK_SIZE ), $offset > 0 ? sprintf( ', resuming at %s', size_format( $offset ) ) : '' ) );

		$started  = microtime( true );
		$attempts = 0;

		try {
			while ( $offset < $size ) {
				if ( -1 === fseek( $in, $offset ) ) {
					$error = 'Could not seek within the encrypted backup.';
					return false;
				}
				$chunk = fread( $in, (int) min( self::CHUNK_SIZE, $size - $offset ) );
				if ( false === $chunk || '' === $chunk ) {
					$error = 'Could not read the encrypted backup for upload.';
					return false;
				}

				$response = wp_remote_post(
					$chunk_url,
					array(
						'timeout' => 120,
						'headers' => array(
							'X-JGM-Key'          => $api_key,
							'X-JGM-Backup-Token' => $token,
							'X-JGM-Chunk-Offset' => (string) $offset,
							'Content-Type'       => 'application/octet-stream',
						),
						'body'    => $chunk,
					)
				);
				$code     = is_wp_error( $response ) ? 0 : (int) wp_remote_retrieve_response_code( $response );
				$data     = is_wp_error( $response ) ? null : json_decode( wp_remote_retrieve_body( $response ), true );

				if ( 200 === $code && is_array( $data ) && isset( $data['offset'] ) ) {
					$offset   = (int) $data['offset'];
					$attempts = 0;
					if ( null !== $on_progress ) {
						$elapsed = max( microtime( true ) - $started, 0.001 );
						$on_progress( $offset, $size, (int) ( $offset / $elapsed ) );
					}
					if ( $offset < $size && null !== $should_pause && $should_pause() ) {
						Backup_Log::add( sprintf( 'Upload paused at %s; the next run continues from there.', size_format( $offset ) ) );
						$paused = true;
						return false;
					}
					continue;
				}

				if ( 409 === $code && is_array( $data ) && isset( $data['offset'] ) ) {
					// The hub told us where the spool actually is (typically a
					// retried chunk whose first response was lost). Resync — but
					// a 409 that doesn't move us counts as a failed attempt, so
					// a disagreeing hub can't spin this loop forever.
					$authoritative = (int) $data['offset'];
					if ( $authoritative === $offset && ++$attempts >= self::MAX_ATTEMPTS ) {
						$error = sprintf( 'Chunk upload stuck at byte %d: the hub keeps reporting the same offset.', $offset );
						return false;
					}
					Backup_Log::add( sprintf( 'Chunk offset resynced by the hub: %d -> %d.', $offset, $authoritative ) );
					$offset = $authoritative;
					continue;
				}

				if ( 0 === $code || $code >= 500 ) {
					// Transient (network drop, gateway hiccup): back off, ask the
					// hub where things stand, and retry from there.
					if ( ++$attempts >= self::MAX_ATTEMPTS ) {
						$reason = is_wp_error( $response ) ? $response->get_error_message() : sprintf( 'HTTP %d', $code );
						$error  = sprintf( 'Chunk upload failed %d times in a row at byte %d: %s', self::MAX_ATTEMPTS, $offset, $reason );
						return false;
					}
					Backup_Log::add( sprintf( 'Chunk at byte %d failed (%s) - retrying (attempt %d).', $offset, is_wp_error( $response ) ? 'no response' : 'HTTP ' . $code, $attempts + 1 ) );
					sleep( (int) min( 2 ** $attempts, 30 ) );
					$status = self::chunk_status( $upload_url, $token, $api_key );
					if ( 200 === $status['code'] && null !== $status['offset'] ) {
						$offset = min( $status['offset'], $size );
					}
					continue;
				}

				// A definite refusal (413/507/400/403): not retryable.
				$error = sprintf( 'HTTP %d: %s', $code, self::excerpt( (string) wp_remote_retrieve_body( $response ) ) );
				return false;
			}
		} finally {
			fclose( $in );
		}

		return self::complete_chunked( $upload_url, $token, $api_key, $file, $size, $manifest, $error );
	}

	/**
	 * Finalize a chunked upload: declare size + SHA-256, let the hub verify
	 * the assembled spool and store it.
	 *
	 * The one delicate case is a completion whose response is lost after the
	 * hub already stored the blob. The upload token disambiguates: it is
	 * consumed exactly on a successful store, so when a completion attempt got
	 * no response and the follow-up probe now 403s, the store succeeded.
	 *
	 * @param string      $upload_url Absolute hub upload URL.
	 * @param string      $token      Upload token.
	 * @param string      $api_key    Client API key.
	 * @param string      $file       Path to the encrypted blob.
	 * @param int         $size       Blob size in bytes.
	 * @param array       $manifest   Manifest data.
	 * @param string|null $error      Out param: failure reason.
	 * @return bool
	 */
	private static function complete_chunked( $upload_url, $token, $api_key, $file, $size, array $manifest, &$error = null ) {
		$sha = isset( $manifest['ciphertext_sha256'] ) && is_string( $manifest['ciphertext_sha256'] ) && '' !== $manifest['ciphertext_sha256']
			? $manifest['ciphertext_sha256']
			: (string) hash_file( 'sha256', $file );

		$manifest['ciphertext_sha256'] = $sha;
		// Refresh the log snapshot so the stored backup's story includes the
		// chunk phase (resyncs, retries) that happened after upload() began.
		$manifest['log'] = Backup_Log::lines();

		for ( $attempt = 1; $attempt <= self::MAX_ATTEMPTS; $attempt++ ) {
			$response = wp_remote_post(
				preg_replace( '#/upload$#', '/complete', $upload_url ),
				array(
					// Generous: the hub hashes the assembled spool and streams
					// it into storage inside this request.
					'timeout' => 600,
					'headers' => array(
						'X-JGM-Key'          => $api_key,
						'X-JGM-Backup-Token' => $token,
						'Content-Type'       => 'application/json',
					),
					'body'    => wp_json_encode(
						array(
							'size'     => $size,
							'sha256'   => $sha,
							'manifest' => $manifest,
						)
					),
				)
			);

			if ( ! is_wp_error( $response ) ) {
				$code = (int) wp_remote_retrieve_response_code( $response );
				if ( $code >= 200 && $code < 300 ) {
					Backup_Log::add( 'Chunked upload completed and verified by the hub.' );
					return true;
				}
				// Any actual response that isn't 2xx is a definite verdict
				// (checksum/size mismatch, quota, storage error) — the hub has
				// already recorded the failure; retrying can't change it.
				$error = sprintf( 'HTTP %d: %s', $code, self::excerpt( (string) wp_remote_retrieve_body( $response ) ) );
				return false;
			}

			// No response at all. The store may have succeeded before the
			// connection died — probe: a 403 means the token was consumed,
			// which only happens on success.
			$status = self::chunk_status( $upload_url, $token, $api_key );
			if ( 403 === $status['code'] ) {
				Backup_Log::add( 'Completion response was lost, but the hub confirmed storage (upload token consumed).' );
				return true;
			}
			if ( $attempt < self::MAX_ATTEMPTS ) {
				Backup_Log::add( sprintf( 'Completion attempt %d got no response - retrying.', $attempt ) );
				sleep( (int) min( 2 ** $attempt, 30 ) );
			}
		}

		$error = 'The hub did not confirm the completed upload.';
		return false;
	}

	/**
	 * Make the raw curl handle behave like the WP HTTP API: honor a
	 * site-configured HTTP proxy and verify certificates the way core does.
	 * Needed because this upload bypasses wp_remote_post() (see class docblock
	 * for why), which means none of WP_Http's usual environment handling
	 * applies unless it's replicated here — otherwise a site behind a required
	 * outbound proxy would silently fail to back up, and cert verification
	 * would depend on whatever the host's curl build defaults to.
	 *
	 * @param \CurlHandle|resource $ch  Curl handle from curl_init().
	 * @param string               $url Request URL (used for proxy bypass rules).
	 */
	public static function apply_wp_http_environment( $ch, $url ) {
		$proxy = new \WP_HTTP_Proxy();
		if ( $proxy->is_enabled() && $proxy->send_through_proxy( $url ) ) {
			curl_setopt( $ch, CURLOPT_PROXYTYPE, CURLPROXY_HTTP );
			curl_setopt( $ch, CURLOPT_PROXY, $proxy->host() );
			curl_setopt( $ch, CURLOPT_PROXYPORT, $proxy->port() );
			if ( $proxy->use_authentication() ) {
				curl_setopt( $ch, CURLOPT_PROXYAUTH, CURLAUTH_BASIC );
				curl_setopt( $ch, CURLOPT_PROXYUSERPWD, $proxy->authentication() );
			}
		}

		curl_setopt( $ch, CURLOPT_SSL_VERIFYHOST, 2 );
		curl_setopt( $ch, CURLOPT_SSL_VERIFYPEER, true );
		curl_setopt( $ch, CURLOPT_CAINFO, ABSPATH . WPINC . '/certificates/ca-bundle.crt' );
		curl_setopt(
			$ch,
			CURLOPT_USERAGENT,
			// phpcs:ignore WordPress.NamingConventions.PrefixAllGlobals.NonPrefixedHooknameFound -- querying WordPress core's own `http_headers_useragent` filter to reproduce WP_Http's user agent, not defining a new hook.
			apply_filters( 'http_headers_useragent', 'WordPress/' . get_bloginfo( 'version' ) . '; ' . home_url() )
		);
	}

	/**
	 * Trim a response body down to something safe to log/report.
	 *
	 * @param string $body Raw response body.
	 * @return string
	 */
	private static function excerpt( $body ) {
		$body = trim( wp_strip_all_tags( (string) $body ) );
		return strlen( $body ) > 300 ? substr( $body, 0, 300 ) . '...' : $body;
	}

	/**
	 * Tell the hub the backup failed so its row isn't left running.
	 *
	 * @param string $upload_url Hub upload URL (the failure URL is derived from it).
	 * @param string $token      Upload token.
	 * @param string $reason     Human-readable error.
	 * @param string $log        Optional run log (plain text) so the failure is
	 *                           diagnosable from the hub. Additive body field —
	 *                           a hub that doesn't know it ignores it.
	 */
	public static function report_failure( $upload_url, $token, $reason, $log = '' ) {
		$failed_url = preg_replace( '#/upload$#', '/failed', $upload_url );
		$body       = array( 'error' => $reason );
		if ( '' !== (string) $log ) {
			$body['log'] = (string) $log;
		}
		wp_remote_post(
			$failed_url,
			array(
				'timeout' => 15,
				'headers' => array(
					'X-JGM-Key'          => Settings_Store::get( 'client.api_key' ),
					'X-JGM-Backup-Token' => $token,
				),
				'body'    => $body,
			)
		);
	}

	/**
	 * Fallback upload using the WP HTTP API (loads the file into memory; only
	 * used when cURL is unavailable).
	 *
	 * @param string      $upload_url Upload URL.
	 * @param string      $token      Upload token.
	 * @param string      $api_key    Client API key.
	 * @param string      $file       Encrypted blob path.
	 * @param array       $manifest   Manifest data.
	 * @param string|null $error      Out param: set to a human-readable reason on failure.
	 * @return bool
	 */
	private static function upload_via_http_api( $upload_url, $token, $api_key, $file, array $manifest, &$error = null ) {
		$boundary = wp_generate_password( 24, false );
		$body     = '';
		$body    .= "--$boundary\r\nContent-Disposition: form-data; name=\"manifest\"\r\n\r\n" . wp_json_encode( $manifest ) . "\r\n";
		$body    .= "--$boundary\r\nContent-Disposition: form-data; name=\"file\"; filename=\"backup.enc\"\r\n";
		$body    .= "Content-Type: application/octet-stream\r\n\r\n";
		$body    .= file_get_contents( $file ) . "\r\n"; // phpcs:ignore WordPress.WP.AlternativeFunctions.file_get_contents_file_get_contents
		$body    .= "--$boundary--\r\n";

		$response = wp_remote_post(
			$upload_url,
			array(
				'timeout' => 300,
				'headers' => array(
					'X-JGM-Key'          => $api_key,
					'X-JGM-Backup-Token' => $token,
					'Content-Type'       => "multipart/form-data; boundary=$boundary",
				),
				'body'    => $body,
			)
		);

		if ( is_wp_error( $response ) ) {
			$error = $response->get_error_message();
			return false;
		}
		$code = wp_remote_retrieve_response_code( $response );
		if ( $code < 200 || $code >= 300 ) {
			$error = sprintf( 'HTTP %d: %s', $code, self::excerpt( wp_remote_retrieve_body( $response ) ) );
			return false;
		}
		return true;
	}
}
