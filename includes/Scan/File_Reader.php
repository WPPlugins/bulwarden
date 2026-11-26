<?php
/**
 * Hands the hub the current contents of one file the last scan flagged.
 *
 * This exists so the hub can show a **diff** for a checksum mismatch. Layer A
 * can only ever report a fact — "this file is not byte-for-byte what was
 * published" — and that fact is unactionable on its own: a caching plugin
 * rewriting a bundled stylesheet and planted code appended to a core file produce
 * the identical finding. The only thing that separates them is *what changed*,
 * which nobody can see without both versions of the file. The hub already knows
 * where to fetch the published original (the finding's `reference`, see
 * `Checksum_Verifier::reference()`); this is the other half.
 *
 * **Why this is not a general file-read route.** A signed endpoint that returns
 * any file under ABSPATH is an arbitrary-read primitive, and the fact that only
 * a hub holding the shared secret can call it does not make it one worth
 * shipping — a plugin submitted to the wordpress.org directory should not carry
 * one at all. So the gate is the narrowest thing that still serves the feature:
 * **a path is readable only while it is named by a finding in the last stored
 * scan result.** The hub can read exactly the files it has already been told
 * are wrong, and nothing else.
 *
 * A file that has since been deleted is not an error: `core_missing` is a real
 * finding, and "the release ships these 300 lines and the site has no file at
 * all" is exactly the diff the operator wants. It comes back `exists => false`.
 *
 * @package JGMaintenance
 */

namespace JGMaintenance\Scan;

use WP_Error;

defined( 'ABSPATH' ) || exit;

/**
 * Reads one scan-flagged file for the hub's diff view.
 */
class File_Reader {

	/**
	 * Largest file returned, in bytes.
	 *
	 * A diff of anything approaching this is unreadable anyway, and the payload
	 * is base64 inside a JSON body the hub holds in memory. Files above it are
	 * refused *with their size*, so the hub can say why rather than fail blankly.
	 */
	const MAX_BYTES = 1048576;

	/**
	 * Paths never returned, whatever the scan says. Matched case-insensitively
	 * against the site-relative path.
	 *
	 * Belt and braces: none of these can be named by a finding in the first
	 * place — `Checksum_Verifier::$core_mutable` excludes them from comparison,
	 * so no mismatch for them can exist to unlock them — and this only starts
	 * mattering if some future scan layer begins reporting them.
	 *
	 * @var array
	 */
	private static $never = array(
		'wp-config.php',
		'wp-config-sample.php',
	);

	/**
	 * Basename shapes never returned, whatever the scan says (case-insensitive).
	 *
	 * The finding gate below used to be the whole model, and the hub's own rule
	 * channel defeated it: a hub filename rule naming `.env` or an SSH private key, or a
	 * content rule matching everything, makes that file a finding, and a
	 * finding made the file readable. Rule authoring is a lower privilege than
	 * holding a site's pairing, so it must not buy a read of a secret. Every
	 * shape here is a credential, a key, a dump or a copy of one, and none is
	 * a file a checksum diff is ever about.
	 *
	 * @var string[]
	 */
	const NEVER_PATTERNS = array(
		'/^wp-config/i',
		'/^local-config\.php$/i',
		'/^\.env/i',
		'/^\.htpasswd/i',
		'/^\.git-credentials$/i',
		'/^id_(rsa|dsa|ecdsa|ed25519)/i',
		'/\.(pem|key|p12|pfx|jks|keystore)$/i',
		'/\.sql(\.gz|\.bz2|\.zip)?$/i',
		'/\.(zip|tar|tgz|gz|bz2|7z|rar)$/i',
		'/\.tar\./i',
		'/\.(bak|old|orig|save|swp)$/i',
		'/~$/',
	);

	/**
	 * The finding ids whose file the hub may read — the integrity ids, which
	 * are the only findings the hub offers a diff for (`malware.INTEGRITY_IDS`
	 * on its side). Any other id is a claim about a file the hub already
	 * describes by its path and excerpt, and a finding raised by a hub rule
	 * (content or filename) must never unlock a read of the file it names.
	 *
	 * @var string[]
	 */
	const READABLE_IDS = array(
		'core_modified',
		'core_missing',
		'plugin_modified',
		'theme_modified',
		'asset_file_modified',
		'doc_file_modified',
		'core_host_modified',
	);

	/**
	 * Read a flagged file.
	 *
	 * @param string $relative Site-relative path, as it appears in the finding.
	 * @return array|WP_Error {
	 *     @type string $path     The path echoed back, normalized.
	 *     @type bool   $exists   Whether the file is on disk at all.
	 *     @type int    $size     Size in bytes (0 when missing).
	 *     @type string $md5      MD5 of the current contents ('' when missing).
	 *     @type string $encoding Always 'base64' — the file may be binary.
	 *     @type string $contents Base64 of the current contents ('' when missing).
	 * }
	 */
	public static function read( $relative ) {
		$relative = self::normalize( $relative );

		if ( '' === $relative ) {
			return new WP_Error( 'bulw_bad_path', __( 'No usable file path was given.', 'bulwarden' ), array( 'status' => 400 ) );
		}

		if ( in_array( strtolower( $relative ), self::$never, true ) || self::is_secret_shaped( $relative ) ) {
			return new WP_Error( 'bulw_path_denied', __( 'That file is never readable.', 'bulwarden' ), array( 'status' => 403 ) );
		}

		if ( ! self::is_flagged( $relative ) ) {
			return new WP_Error(
				'bulw_not_flagged',
				__( 'That file is not among the findings of the last scan.', 'bulwarden' ),
				array( 'status' => 403 )
			);
		}

		$root = trailingslashit( wp_normalize_path( ABSPATH ) );
		$path = $root . $relative;

		if ( ! file_exists( $path ) ) {
			return array(
				'path'     => $relative,
				'exists'   => false,
				'size'     => 0,
				'md5'      => '',
				'encoding' => 'base64',
				'contents' => '',
			);
		}

		// Resolved only now that we know it exists: realpath() returns false for
		// a missing file, which would otherwise read as an escape attempt.
		$real = realpath( $path );
		if ( false === $real || 0 !== strpos( wp_normalize_path( $real ), $root ) ) {
			return new WP_Error( 'bulw_path_denied', __( 'That path resolves outside this site.', 'bulwarden' ), array( 'status' => 403 ) );
		}

		if ( is_link( $path ) || ! is_file( $path ) ) {
			return new WP_Error( 'bulw_not_a_file', __( 'That path is not a regular file.', 'bulwarden' ), array( 'status' => 403 ) );
		}

		$size = (int) filesize( $path );
		if ( $size > self::MAX_BYTES ) {
			return new WP_Error(
				'bulw_too_large',
				sprintf(
					/* translators: 1: file size in bytes, 2: the size limit in bytes. */
					__( 'That file is %1$d bytes; the limit is %2$d.', 'bulwarden' ),
					$size,
					self::MAX_BYTES
				),
				array(
					'status' => 413,
					'size'   => $size,
					'limit'  => self::MAX_BYTES,
				)
			);
		}

		$contents = @file_get_contents( $path ); // phpcs:ignore WordPress.PHP.NoSilencedErrors.Discouraged, WordPress.WP.AlternativeFunctions.file_get_contents_file_get_contents -- local filesystem read, not a remote request.
		if ( false === $contents ) {
			return new WP_Error( 'bulw_unreadable', __( 'That file could not be read.', 'bulwarden' ), array( 'status' => 500 ) );
		}

		return array(
			'path'     => $relative,
			'exists'   => true,
			'size'     => strlen( $contents ),
			'md5'      => md5( $contents ),
			// Always base64: a modified file is as likely to be a rewritten image
			// or a binary-padded remote-control script as it is to be valid UTF-8, and a JSON
			// body cannot carry arbitrary bytes any other way.
			'encoding' => 'base64',
			'contents' => base64_encode( $contents ), // phpcs:ignore WordPress.PHP.DiscouragedPHPFunctions.obfuscation_base64_encode -- transport encoding for a binary-safe JSON payload, not obfuscation.
		);
	}

	/**
	 * Site-relative, forward-slashed, and provably inside the site.
	 *
	 * Returns '' for anything that tries to leave ABSPATH — an absolute path, a
	 * Windows drive letter, or any `..` segment — rather than attempting to
	 * repair it, because a path that needed repairing was not one of ours. The
	 * caller turns '' into a refusal.
	 *
	 * @param string $relative Raw path from the request.
	 * @return string Normalized site-relative path, or '' if unusable.
	 */
	private static function normalize( $relative ) {
		$relative = wp_normalize_path( (string) $relative );
		$relative = ltrim( $relative, '/' );

		if ( '' === $relative || preg_match( '#^[a-zA-Z]:#', $relative ) ) {
			return '';
		}

		foreach ( explode( '/', $relative ) as $segment ) {
			if ( '..' === $segment ) {
				return '';
			}
		}

		return $relative;
	}

	/**
	 * Whether the last stored scan result names this exact path in a finding.
	 *
	 * The whole access-control model of this class — see the file docblock.
	 * Compared against the finding's `path` after the same normalization the
	 * request went through, so the two can't disagree over a leading slash.
	 *
	 * @param string $relative Normalized site-relative path.
	 * @return bool
	 */
	private static function is_flagged( $relative ) {
		$result = Scan_Store::get_result();
		if ( ! is_array( $result ) || empty( $result['findings'] ) || ! is_array( $result['findings'] ) ) {
			return false;
		}

		foreach ( $result['findings'] as $finding ) {
			if ( ! is_array( $finding ) || empty( $finding['path'] ) ) {
				continue;
			}
			$id = isset( $finding['id'] ) ? (string) $finding['id'] : '';
			if ( ! in_array( $id, self::READABLE_IDS, true ) ) {
				continue;
			}
			if ( self::normalize( $finding['path'] ) === $relative ) {
				return true;
			}
		}

		return false;
	}

	/**
	 * Whether a path's basename has the shape of a secret (`NEVER_PATTERNS`).
	 *
	 * @param string $relative Normalized site-relative path.
	 * @return bool
	 */
	public static function is_secret_shaped( $relative ) {
		$base = basename( str_replace( '\\', '/', (string) $relative ) );
		foreach ( self::NEVER_PATTERNS as $pattern ) {
			if ( preg_match( $pattern, $base ) ) {
				return true;
			}
		}
		return false;
	}
}
