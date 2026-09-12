<?php
/**
 * Streaming authenticated encryption for backup archives.
 *
 * This is the cross-plugin encryption CONTRACT: the JG Maintenance client
 * plugin encrypts with it, and the JG Restore plugin decrypts with an identical
 * implementation. The hub never holds the passphrase or key — it stores only
 * the ciphertext produced here (zero-knowledge).
 *
 * Container format (all integers big-endian):
 *
 *   "JGMBK1\n"            7-byte magic + version
 *   uint32 header_len     length of the JSON header that follows
 *   header_json           {"kdf","salt","opslimit","memlimit","ss_header","chunk"}
 *                         (salt + ss_header are base64; chunk = plaintext chunk size)
 *   repeated:
 *     uint32 ct_len       length of the next ciphertext chunk
 *     ct                  secretstream chunk (includes its auth tag)
 *
 * Key derivation: libsodium Argon2id (sodium_crypto_pwhash) over the passphrase
 * and a random salt, producing a 32-byte secretstream key. Stream encryption:
 * sodium_crypto_secretstream_xchacha20poly1305, last chunk tagged FINAL.
 *
 * @package JGMaintenance
 */

namespace JGMaintenance\Backup;

defined( 'ABSPATH' ) || exit;

// phpcs:disable WordPress.WP.AlternativeFunctions -- streams multi-gigabyte archives chunk-by-chunk; WP_Filesystem has no streaming/handle API. Mirrors the directory-level exclusion in phpcs.xml.dist, which the standalone Plugin Check tool does not read.

/**
 * Passphrase-based streaming AEAD used for backup archives (shared contract
 * with the restore plugin).
 */
class Cipher {

	const MAGIC = "JGMBK1\n";
	const CHUNK = 1048576; // 1 MiB plaintext chunks.

	/**
	 * Whether the runtime can perform backup encryption.
	 *
	 * @return bool
	 */
	public static function is_supported() {
		return function_exists( 'sodium_crypto_secretstream_xchacha20poly1305_init_push' )
			&& function_exists( 'sodium_crypto_pwhash' );
	}

	/**
	 * Encrypt a plaintext file to an encrypted container file.
	 *
	 * @param string        $source      Path to the plaintext input.
	 * @param string        $dest        Path to write the encrypted container.
	 * @param string        $passphrase  Secret passphrase.
	 * @param callable|null $on_progress Optional callback invoked after each
	 *                                   chunk with plaintext bytes processed so far.
	 * @throws \RuntimeException On any I/O or crypto failure.
	 */
	public static function encrypt_file( $source, $dest, $passphrase, callable $on_progress = null ) {
		if ( ! self::is_supported() ) {
			throw new \RuntimeException( 'libsodium with Argon2id and secretstream is required for backups.' );
		}

		$salt     = random_bytes( SODIUM_CRYPTO_PWHASH_SALTBYTES );
		$opslimit = SODIUM_CRYPTO_PWHASH_OPSLIMIT_INTERACTIVE;
		$memlimit = SODIUM_CRYPTO_PWHASH_MEMLIMIT_INTERACTIVE;
		$key      = sodium_crypto_pwhash(
			SODIUM_CRYPTO_SECRETSTREAM_XCHACHA20POLY1305_KEYBYTES,
			$passphrase,
			$salt,
			$opslimit,
			$memlimit,
			SODIUM_CRYPTO_PWHASH_ALG_ARGON2ID13
		);

		list( $state, $stream_header ) = sodium_crypto_secretstream_xchacha20poly1305_init_push( $key );

		$header = wp_json_encode(
			array(
				'kdf'       => 'argon2id',
				'salt'      => base64_encode( $salt ),
				'opslimit'  => $opslimit,
				'memlimit'  => $memlimit,
				'ss_header' => base64_encode( $stream_header ),
				'chunk'     => self::CHUNK,
			)
		);

		$in = fopen( $source, 'rb' );
		if ( ! $in ) {
			throw new \RuntimeException( 'Cannot open backup archive for encryption.' );
		}
		$out = fopen( $dest, 'wb' );
		if ( ! $out ) {
			fclose( $in );
			throw new \RuntimeException( 'Cannot open destination for encryption.' );
		}

		try {
			fwrite( $out, self::MAGIC );
			fwrite( $out, pack( 'N', strlen( $header ) ) );
			fwrite( $out, $header );

			while ( ! feof( $in ) ) {
				$chunk = fread( $in, self::CHUNK );
				if ( false === $chunk ) {
					throw new \RuntimeException( 'Read error while encrypting backup.' );
				}
				$tag        = feof( $in )
					? SODIUM_CRYPTO_SECRETSTREAM_XCHACHA20POLY1305_TAG_FINAL
					: SODIUM_CRYPTO_SECRETSTREAM_XCHACHA20POLY1305_TAG_MESSAGE;
				$ciphertext = sodium_crypto_secretstream_xchacha20poly1305_push( $state, $chunk, '', $tag );
				fwrite( $out, pack( 'N', strlen( $ciphertext ) ) );
				fwrite( $out, $ciphertext );

				if ( null !== $on_progress ) {
					$on_progress( ftell( $in ) );
				}
			}
		} finally {
			fclose( $in );
			fclose( $out );
			sodium_memzero( $key );
		}
	}

	/**
	 * Decrypt an encrypted container file back to plaintext.
	 *
	 * (Used by the restore plugin; included here so the contract lives in one
	 * place.)
	 *
	 * @param string $source     Path to the encrypted container.
	 * @param string $dest       Path to write the recovered plaintext.
	 * @param string $passphrase Secret passphrase.
	 * @throws \RuntimeException On any I/O, format, or crypto failure.
	 */
	public static function decrypt_file( $source, $dest, $passphrase ) {
		if ( ! self::is_supported() ) {
			throw new \RuntimeException( 'libsodium with Argon2id and secretstream is required to decrypt backups.' );
		}

		$in = fopen( $source, 'rb' );
		if ( ! $in ) {
			throw new \RuntimeException( 'Cannot open encrypted backup.' );
		}

		try {
			$magic = fread( $in, strlen( self::MAGIC ) );
			if ( self::MAGIC !== $magic ) {
				throw new \RuntimeException( 'Not a Bulwarden backup (bad magic).' );
			}

			$len_bytes = fread( $in, 4 );
			$unpacked  = unpack( 'Nlen', $len_bytes );
			$header    = json_decode( fread( $in, $unpacked['len'] ), true );
			if ( ! is_array( $header ) || empty( $header['salt'] ) || empty( $header['ss_header'] ) ) {
				throw new \RuntimeException( 'Corrupt backup header.' );
			}

			$key = sodium_crypto_pwhash(
				SODIUM_CRYPTO_SECRETSTREAM_XCHACHA20POLY1305_KEYBYTES,
				$passphrase,
				base64_decode( $header['salt'] ),
				(int) $header['opslimit'],
				(int) $header['memlimit'],
				SODIUM_CRYPTO_PWHASH_ALG_ARGON2ID13
			);

			$state = sodium_crypto_secretstream_xchacha20poly1305_init_pull(
				base64_decode( $header['ss_header'] ),
				$key
			);

			$out = fopen( $dest, 'wb' );
			if ( ! $out ) {
				throw new \RuntimeException( 'Cannot open destination for decryption.' );
			}

			try {
				$saw_final = false;
				while ( ! feof( $in ) ) {
					$len_bytes = fread( $in, 4 );
					if ( '' === $len_bytes || false === $len_bytes ) {
						break;
					}
					$meta       = unpack( 'Nlen', $len_bytes );
					$ciphertext = self::read_exact( $in, $meta['len'] );
					$result     = sodium_crypto_secretstream_xchacha20poly1305_pull( $state, $ciphertext );
					if ( false === $result ) {
						throw new \RuntimeException( 'Wrong passphrase or corrupt backup.' );
					}
					fwrite( $out, $result[0] );
					$saw_final = SODIUM_CRYPTO_SECRETSTREAM_XCHACHA20POLY1305_TAG_FINAL === (int) $result[1];
				}

				// encrypt_file() tags the last chunk FINAL. Every chunk
				// authenticates individually, so a blob truncated on a chunk
				// boundary decrypts without complaint — and then produces a zip
				// with no central directory, which surfaces as "not a valid
				// backup archive (wrong passphrase?)": the one diagnosis
				// guaranteed to send whoever reads it after the wrong problem.
				// The tag is the only thing that can tell a short download from
				// a bad passphrase, so it is checked.
				if ( ! $saw_final ) {
					throw new \RuntimeException( 'The backup is incomplete — the download ended early. Nothing was restored; try again.' );
				}
			} finally {
				fclose( $out );
			}
		} finally {
			fclose( $in );
			if ( isset( $key ) ) {
				sodium_memzero( $key );
			}
		}
	}

	/**
	 * Read exactly $length bytes or throw (chunks must arrive whole).
	 *
	 * @param resource $handle Open read handle.
	 * @param int      $length Bytes to read.
	 * @return string
	 * @throws \RuntimeException When the stream ends early.
	 */
	private static function read_exact( $handle, $length ) {
		$buffer = '';
		$have   = 0;
		while ( $have < $length ) {
			$part = fread( $handle, $length - $have );
			if ( '' === $part || false === $part ) {
				throw new \RuntimeException( 'Unexpected end of backup data.' );
			}
			$buffer .= $part;
			$have    = strlen( $buffer );
		}
		return $buffer;
	}
}
