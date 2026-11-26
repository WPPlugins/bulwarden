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
	 * The largest JSON header a blob may declare (1.34.0).
	 *
	 * Every length in a blob is read from the blob, and a restore downloads the
	 * blob from somewhere: `header_len` and each chunk's `ct_len` were believed
	 * up to 4 GiB, which is a memory exhaustion before a single byte is
	 * authenticated, and the Argon2 limits were passed to libsodium as sent — a
	 * `memlimit` of the whole host's memory is the same fault by another road.
	 * The standalone decryptor (`tools/jgm-decrypt`) applies the same caps.
	 */
	const MAX_HEADER = 4096;

	/**
	 * The libsodium floor for Argon2id (`crypto_pwhash_argon2id_OPSLIMIT_MIN`,
	 * `_MEMLIMIT_MIN`). PHP's extension exports the interactive/moderate/
	 * sensitive presets and not these, so they are written out.
	 */
	const ARGON2ID_OPSLIMIT_MIN = 1;
	const ARGON2ID_MEMLIMIT_MIN = 8192;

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
	public static function encrypt_file( $source, $dest, $passphrase, ?callable $on_progress = null ) {
		$cursor = self::start_stream( $dest, $passphrase );
		self::encrypt_step(
			$source,
			$dest,
			$cursor,
			static function () {
				return false;
			},
			null,
			$on_progress
		);
	}

	/**
	 * Begin an encryption that may span several requests (1.53.0): derive the
	 * key, write the container header to `$dest`, and return the cursor
	 * encrypt_step() continues from.
	 *
	 * The cursor's `state` is the secretstream state, which **is key
	 * material**: whoever holds it can decrypt the rest of this one stream.
	 * Callers keep it beside the plaintext archive it encrypts (never in the
	 * database, which other backup tools copy), and delete both together.
	 *
	 * @param string $dest       Path to write the encrypted container.
	 * @param string $passphrase Secret passphrase.
	 * @return array{state:string,in:int,out:int} `state` base64-encoded.
	 * @throws \RuntimeException On any I/O or crypto failure.
	 */
	public static function start_stream( $dest, $passphrase ) {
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

		sodium_memzero( $key );

		$out = fopen( $dest, 'wb' );
		if ( ! $out ) {
			throw new \RuntimeException( 'Cannot open destination for encryption.' );
		}
		try {
			self::write_all( $out, self::MAGIC . pack( 'N', strlen( $header ) ) . $header );
			fflush( $out );
			$written = (int) ftell( $out );
		} finally {
			fclose( $out );
		}

		return array(
			'state' => base64_encode( $state ),
			'in'    => 0,
			'out'   => $written,
		);
	}

	/**
	 * Encrypt from `$cursor['in']` onwards until the source ends or
	 * `$should_pause` says to stop (1.53.0).
	 *
	 * The output is cut back to `$cursor['out']` first, so a request killed
	 * after its last checkpoint leaves nothing behind that the next one would
	 * append to. Chunks and tags are exactly what encrypt_file() always wrote:
	 * the tag is decided by the source handle's end-of-file flag after each
	 * read, so pausing between chunks changes nothing in the container.
	 *
	 * @param string        $source       Plaintext input.
	 * @param string        $dest         Container being written (start_stream() made it).
	 * @param array         $cursor       By reference: `state`, `in`, `out`.
	 * @param callable      $should_pause Returns true when the request must stop.
	 * @param callable|null $checkpoint   Receives the cursor to store; called
	 *                                    every few seconds and before pausing.
	 * @param callable|null $on_progress  Plaintext bytes encrypted so far.
	 * @return bool True when the whole source is encrypted (the cursor's
	 *              state is then wiped).
	 * @throws \RuntimeException On any I/O or crypto failure.
	 */
	public static function encrypt_step( $source, $dest, array &$cursor, callable $should_pause, ?callable $checkpoint = null, ?callable $on_progress = null ) {
		$state = base64_decode( (string) ( $cursor['state'] ?? '' ), true );
		if ( false === $state || '' === $state ) {
			throw new \RuntimeException( 'The encryption state of this backup is missing.' );
		}

		$in = fopen( $source, 'rb' );
		if ( ! $in || -1 === fseek( $in, (int) $cursor['in'] ) ) {
			throw new \RuntimeException( 'Cannot open backup archive for encryption.' );
		}
		$out = fopen( $dest, 'c+b' );
		if ( ! $out || ! ftruncate( $out, (int) $cursor['out'] ) || -1 === fseek( $out, (int) $cursor['out'] ) ) {
			fclose( $in );
			throw new \RuntimeException( 'Cannot open destination for encryption.' );
		}

		$save     = static function () use ( &$cursor, &$state, $in, $out, $checkpoint ) {
			fflush( $out );
			$cursor['state'] = base64_encode( $state );
			$cursor['in']    = (int) ftell( $in );
			$cursor['out']   = (int) ftell( $out );
			if ( null !== $checkpoint ) {
				$checkpoint( $cursor );
			}
		};
		$saved_at = microtime( true );

		try {
			while ( ! feof( $in ) ) {
				$chunk = fread( $in, self::CHUNK );
				if ( false === $chunk ) {
					throw new \RuntimeException( 'Read error while encrypting backup.' );
				}
				$tag        = feof( $in )
					? SODIUM_CRYPTO_SECRETSTREAM_XCHACHA20POLY1305_TAG_FINAL
					: SODIUM_CRYPTO_SECRETSTREAM_XCHACHA20POLY1305_TAG_MESSAGE;
				$ciphertext = sodium_crypto_secretstream_xchacha20poly1305_push( $state, $chunk, '', $tag );
				self::write_all( $out, pack( 'N', strlen( $ciphertext ) ) . $ciphertext );

				if ( null !== $on_progress ) {
					$on_progress( ftell( $in ) );
				}
				if ( feof( $in ) ) {
					break;
				}
				if ( $should_pause() ) {
					$save();
					return false;
				}
				if ( microtime( true ) - $saved_at >= 2 ) {
					$save();
					$saved_at = microtime( true );
				}
			}
			fflush( $out );
			$cursor['in']    = (int) ftell( $in );
			$cursor['out']   = (int) ftell( $out );
			$cursor['state'] = '';
			return true;
		} finally {
			fclose( $in );
			fclose( $out );
			sodium_memzero( $state );
		}
	}

	/**
	 * Write all of `$bytes` or throw.
	 *
	 * @param resource $handle Output handle.
	 * @param string   $bytes  Bytes to write.
	 * @throws \RuntimeException On a short write (typically a full disk).
	 */
	private static function write_all( $handle, $bytes ) {
		if ( fwrite( $handle, $bytes ) !== strlen( $bytes ) ) {
			throw new \RuntimeException( 'Write error while encrypting the backup (out of disk space?).' );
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
		$cursor = self::decrypt_start( $source, $passphrase );
		self::decrypt_step(
			$source,
			$dest,
			$cursor,
			static function () {
				return false;
			}
		);
	}

	/**
	 * Begin a decryption that may span several requests (1.54.0): read and
	 * check the header, derive the key, and return the cursor decrypt_step()
	 * continues from.
	 *
	 * As with start_stream(), the cursor's `state` **is key material** for
	 * this one stream; the restore keeps it in its working folder beside the
	 * blob, never in the database.
	 *
	 * @param string $source     Path to the encrypted container.
	 * @param string $passphrase Secret passphrase.
	 * @return array{state:string,in:int,out:int,final:bool}
	 * @throws \RuntimeException On any I/O, format, or crypto failure.
	 */
	public static function decrypt_start( $source, $passphrase ) {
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
			if ( ! is_string( $len_bytes ) || 4 !== strlen( $len_bytes ) ) {
				throw new \RuntimeException( 'The backup is incomplete — it ends inside its header.' );
			}
			$unpacked = unpack( 'Nlen', $len_bytes );
			if ( $unpacked['len'] < 2 || $unpacked['len'] > self::MAX_HEADER ) {
				throw new \RuntimeException( 'Corrupt backup header (impossible length).' );
			}
			$header = json_decode( self::read_exact( $in, $unpacked['len'] ), true );
			if ( ! is_array( $header ) || empty( $header['salt'] ) || empty( $header['ss_header'] ) ) {
				throw new \RuntimeException( 'Corrupt backup header.' );
			}
			if ( isset( $header['kdf'] ) && 'argon2id' !== $header['kdf'] ) {
				throw new \RuntimeException( 'This backup names a key derivation this plugin does not use.' );
			}

			$key = sodium_crypto_pwhash(
				SODIUM_CRYPTO_SECRETSTREAM_XCHACHA20POLY1305_KEYBYTES,
				$passphrase,
				base64_decode( $header['salt'] ),
				self::clamp( (int) $header['opslimit'], self::ARGON2ID_OPSLIMIT_MIN, SODIUM_CRYPTO_PWHASH_OPSLIMIT_MODERATE ),
				self::clamp( (int) $header['memlimit'], self::ARGON2ID_MEMLIMIT_MIN, SODIUM_CRYPTO_PWHASH_MEMLIMIT_MODERATE ),
				SODIUM_CRYPTO_PWHASH_ALG_ARGON2ID13
			);

			$state = sodium_crypto_secretstream_xchacha20poly1305_init_pull(
				base64_decode( $header['ss_header'] ),
				$key
			);

			return array(
				'state' => base64_encode( $state ),
				'in'    => (int) ftell( $in ),
				'out'   => 0,
				'final' => false,
			);
		} finally {
			fclose( $in );
			if ( isset( $key ) ) {
				sodium_memzero( $key );
			}
		}
	}

	/**
	 * Decrypt from `$cursor['in']` onwards until the container ends or
	 * `$should_pause` says to stop (1.54.0).
	 *
	 * The plaintext is cut back to `$cursor['out']` first, so a request killed
	 * after its last checkpoint leaves nothing the next one would append to.
	 *
	 * @param string        $source       Path to the encrypted container.
	 * @param string        $dest         Plaintext being written.
	 * @param array         $cursor       By reference: `state`, `in`, `out`, `final`.
	 * @param callable      $should_pause Returns true when the request must stop.
	 * @param callable|null $checkpoint   Receives the cursor to store; called
	 *                                    every few seconds and before pausing.
	 * @return bool True once the whole container is decrypted and its last
	 *              chunk carried the FINAL tag (the state is then wiped).
	 * @throws \RuntimeException On any I/O, format, or crypto failure,
	 *                           including a container that ends without its
	 *                           FINAL chunk (a short download).
	 */
	public static function decrypt_step( $source, $dest, array &$cursor, callable $should_pause, ?callable $checkpoint = null ) {
		$state = base64_decode( (string) ( $cursor['state'] ?? '' ), true );
		if ( false === $state || '' === $state ) {
			throw new \RuntimeException( 'The decryption state of this backup is missing.' );
		}

		$in = fopen( $source, 'rb' );
		if ( ! $in || -1 === fseek( $in, (int) $cursor['in'] ) ) {
			throw new \RuntimeException( 'Cannot open encrypted backup.' );
		}
		$out = fopen( $dest, 'c+b' );
		if ( ! $out || ! ftruncate( $out, (int) $cursor['out'] ) || -1 === fseek( $out, (int) $cursor['out'] ) ) {
			fclose( $in );
			throw new \RuntimeException( 'Cannot open destination for decryption.' );
		}

		$saw_final = ! empty( $cursor['final'] );
		$save      = static function () use ( &$cursor, &$state, &$saw_final, $in, $out, $checkpoint ) {
			fflush( $out );
			$cursor['state'] = base64_encode( $state );
			$cursor['in']    = (int) ftell( $in );
			$cursor['out']   = (int) ftell( $out );
			$cursor['final'] = $saw_final;
			if ( null !== $checkpoint ) {
				$checkpoint( $cursor );
			}
		};
		$saved_at  = microtime( true );

		try {
			while ( ! feof( $in ) ) {
				$len_bytes = fread( $in, 4 );
				if ( '' === $len_bytes || false === $len_bytes ) {
					break;
				}
				if ( 4 !== strlen( $len_bytes ) ) {
					throw new \RuntimeException( 'The backup is incomplete — the download ended early. Nothing was restored; try again.' );
				}
				$meta = unpack( 'Nlen', $len_bytes );
				// No chunk this format writes is longer than one plaintext
				// chunk plus its authentication tag.
				if ( $meta['len'] < SODIUM_CRYPTO_SECRETSTREAM_XCHACHA20POLY1305_ABYTES
					|| $meta['len'] > self::CHUNK + SODIUM_CRYPTO_SECRETSTREAM_XCHACHA20POLY1305_ABYTES ) {
					throw new \RuntimeException( 'Corrupt backup (impossible chunk length).' );
				}
				$ciphertext = self::read_exact( $in, $meta['len'] );
				$result     = sodium_crypto_secretstream_xchacha20poly1305_pull( $state, $ciphertext );
				if ( false === $result ) {
					throw new \RuntimeException( 'Wrong passphrase or corrupt backup.' );
				}
				if ( fwrite( $out, $result[0] ) !== strlen( $result[0] ) ) {
					throw new \RuntimeException( 'Write error while decrypting the backup (out of disk space?).' );
				}
				$saw_final = SODIUM_CRYPTO_SECRETSTREAM_XCHACHA20POLY1305_TAG_FINAL === (int) $result[1];

				if ( $saw_final ) {
					continue; // Anything after FINAL is read (and refused) by the next pull.
				}
				if ( $should_pause() ) {
					$save();
					return false;
				}
				if ( microtime( true ) - $saved_at >= 2 ) {
					$save();
					$saved_at = microtime( true );
				}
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
			fflush( $out );
			$cursor['in']    = (int) ftell( $in );
			$cursor['out']   = (int) ftell( $out );
			$cursor['final'] = true;
			$cursor['state'] = '';
			return true;
		} finally {
			fclose( $in );
			fclose( $out );
			sodium_memzero( $state );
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

	/**
	 * A header-supplied Argon2 limit, held inside what libsodium accepts and
	 * what a restore can afford. The ceiling is the MODERATE preset: this
	 * plugin writes INTERACTIVE, so every genuine blob is inside it, and
	 * SENSITIVE's 1 GiB would be a memory fatal on the hosting a restore
	 * usually runs on.
	 *
	 * @param int $value Declared value.
	 * @param int $min   Smallest allowed.
	 * @param int $max   Largest allowed.
	 * @return int
	 */
	private static function clamp( $value, $min, $max ) {
		return max( (int) $min, min( (int) $max, (int) $value ) );
	}
}
