<?php
/**
 * A core file a hosting provider changed, told apart from one somebody else did.
 *
 * GoDaddy's Managed WordPress edits core on every site it hosts: a handful of
 * files in `wp-includes/` get one-line `apply_filters( 'godaddy/…' )` and
 * `do_action( 'godaddy/…' )` calls, which its own platform plugin hooks into
 * for caching. The files then no longer match wordpress.org, and the scan used
 * to say so as a *critical* `core_modified` on every scan of every GoDaddy
 * site: "A WordPress core file no longer matches the official release", over
 * a change the site owner cannot undo and the host will put back on the next
 * core update.
 *
 * **Exempting those files by name would be the wrong fix**, because it would
 * blind the scan to exactly the files an attacker would then choose: planted code
 * appended to `wp-includes/post.php` on a GoDaddy site would be reported as
 * GoDaddy's. So the claim is proved, file by file, against the release itself:
 *
 *  1. the published copy is fetched from wordpress.org's core svn tag and its
 *     MD5 checked against the manifest's — the hash the mismatch was measured
 *     against, so this is provably the release and not a file we merely hope is;
 *  2. every line of the site's copy that is *exactly* a host hook call is
 *     removed — a whole line, a hook name under the host's own prefix, and
 *     nothing as arguments but plain variables (and an assignment only back
 *     into the variable being filtered), so no code can ride along on one;
 *  3. both copies are tokenized and compared with comments and whitespace
 *     dropped. Tokens rather than lines, because GoDaddy also deletes a few
 *     docblock lines (`post.php`), and because only the tokenizer can say what
 *     is a comment: a line-based "ignore comment-looking lines" rule would let
 *     code that closes a comment and carries on along the same line through.
 *
 * Anything left over — one token — and the file is `core_modified` exactly as
 * before. So is every case where the answer cannot be had (no network, the
 * fetched copy fails its hash, the file is too big): a file is only ever
 * *downgraded* on proof.
 *
 * The verdict is cached per (version, path, site file hash), so a site pays the
 * fetch once per core release, not once per scan.
 *
 * @package JGMaintenance
 */

namespace JGMaintenance\Scan;

defined( 'ABSPATH' ) || exit;

/**
 * Recognise hosting providers' own edits to core.
 */
class Host_Patch {

	/** The finding id a proved host edit is reported under. */
	const ID = 'core_host_modified';

	/**
	 * Hosts whose edits are recognised: hook-name prefix => display name.
	 *
	 * The prefix is the whole of the recognition, so it must be one only that
	 * host's platform code uses.
	 */
	const HOSTS = array(
		'godaddy/' => 'GoDaddy',
	);

	/** Where the published core files are served, per tag. */
	const CORE_SVN = 'https://core.svn.wordpress.org/tags/';

	/** Network timeout for one published file. */
	const TIMEOUT = 10;

	/** Bigger than any core PHP file; past it we do not try. */
	const MAX_BYTES = 2097152;

	/** Published copies fetched per scan, at most. */
	const MAX_FETCHES = 12;

	/** How long a verdict is kept. A release's contents never change. */
	const CACHE_TTL = 30 * 86400;

	/**
	 * Fetches made in this request.
	 *
	 * @var int
	 */
	private static $fetches = 0;

	/**
	 * Which host, if any, made the only changes to a mismatched core file.
	 *
	 * @param string $path     Absolute path of the site's copy.
	 * @param string $relative Core-relative path.
	 * @param string $version  WordPress version on disk.
	 * @param array  $accepted Published MD5s for the file (lowercase hex).
	 * @return string Host display name, or '' when not proved.
	 */
	public static function host_for( $path, $relative, $version, array $accepted ) {
		if ( empty( $accepted ) || '' === (string) $version || '.php' !== strtolower( substr( $relative, -4 ) ) ) {
			return '';
		}
		$size = @filesize( $path ); // phpcs:ignore WordPress.PHP.NoSilencedErrors.Discouraged
		if ( false === $size || $size > self::MAX_BYTES ) {
			return '';
		}
		$site = @file_get_contents( $path ); // phpcs:ignore WordPress.PHP.NoSilencedErrors.Discouraged,WordPress.WP.AlternativeFunctions.file_get_contents_file_get_contents
		if ( false === $site || '' === self::prefix_in( $site ) ) {
			return ''; // No host hook in it at all: nothing to prove.
		}

		$key    = 'bulw_hostpatch_' . md5( $version . '|' . $relative . '|' . md5( $site ) );
		$cached = function_exists( 'get_transient' ) ? get_transient( $key ) : false;
		if ( is_array( $cached ) && isset( $cached['host'] ) ) {
			return (string) $cached['host'];
		}

		$official = self::fetch_published( $relative, $version, $accepted );
		if ( null === $official ) {
			return ''; // Could not have the release; not cached, try next scan.
		}

		$host = self::only_host_hooks( $site, $official );
		if ( function_exists( 'set_transient' ) ) {
			set_transient( $key, array( 'host' => $host ), self::CACHE_TTL );
		}
		return $host;
	}

	/**
	 * Whether two sources differ by nothing but one host's hook lines (and
	 * comments/whitespace). Pure: no WordPress, no network.
	 *
	 * @param string $site     The site's copy.
	 * @param string $official The published copy.
	 * @return string Host display name, or ''.
	 */
	public static function only_host_hooks( $site, $official ) {
		$prefix = self::prefix_in( $site );
		if ( '' === $prefix ) {
			return '';
		}
		// The release itself must not already use the prefix, or "removing the
		// host's lines" could remove the release's own.
		if ( false !== strpos( $official, "'" . $prefix ) ) {
			return '';
		}

		$stripped = self::strip_hook_lines( $site, $prefix );
		if ( false !== strpos( $stripped, "'" . $prefix ) ) {
			return ''; // A hook call in a shape we do not accept.
		}
		if ( self::code_tokens( $stripped ) !== self::code_tokens( $official ) ) {
			return '';
		}
		return self::HOSTS[ $prefix ];
	}

	/**
	 * Remove every line that is exactly one accepted host hook call.
	 *
	 * Accepted, with `P` the host's prefix and `$v` a variable or `$this->prop`:
	 *   do_action( 'P…' [, $v]* );
	 *   $v = apply_filters( 'P…', $v [, $v]* );   — same variable both sides
	 *
	 * @param string $source Site copy.
	 * @param string $prefix Host hook prefix.
	 * @return string
	 */
	public static function strip_hook_lines( $source, $prefix ) {
		$var  = '\$[A-Za-z_][A-Za-z0-9_]*(?:->[A-Za-z_][A-Za-z0-9_]*)?';
		$name = "'" . preg_quote( $prefix, '/' ) . "[a-z0-9_\\/]+'";
		$args = '(?:[ \t]*,[ \t]*' . $var . ')*';

		// Assembled with sprintf rather than a chain of concatenations: same
		// patterns, and %1$s/%2$s/%3$s say which slot is the variable, the hook
		// name and the extra arguments.
		$action = sprintf( '/^[ \t]*do_action\([ \t]*%2$s%3$s[ \t]*\);[ \t]*$/', $var, $name, $args );
		$filter = sprintf( '/^[ \t]*(%1$s)[ \t]*=[ \t]*apply_filters\([ \t]*%2$s[ \t]*,[ \t]*(%1$s)%3$s[ \t]*\);[ \t]*$/', $var, $name, $args );

		$lines = preg_split( '/(?<=\n)/', $source );
		$kept  = array();
		foreach ( $lines as $line ) {
			$bare = rtrim( $line, "\r\n" );
			if ( preg_match( $action, $bare ) ) {
				continue;
			}
			if ( preg_match( $filter, $bare, $m ) && $m[1] === $m[2] ) {
				continue;
			}
			$kept[] = $line;
		}
		return implode( '', $kept );
	}

	/**
	 * The host prefix a source uses, if any.
	 *
	 * @param string $source PHP source.
	 * @return string
	 */
	private static function prefix_in( $source ) {
		foreach ( array_keys( self::HOSTS ) as $prefix ) {
			if ( false !== strpos( $source, "'" . $prefix ) ) {
				return $prefix;
			}
		}
		return '';
	}

	/**
	 * A source's tokens with comments and whitespace dropped.
	 *
	 * @param string $source PHP source.
	 * @return array List of [token id, text].
	 */
	private static function code_tokens( $source ) {
		$out = array();
		foreach ( token_get_all( $source ) as $token ) {
			if ( is_array( $token ) ) {
				if ( in_array( $token[0], array( T_COMMENT, T_DOC_COMMENT, T_WHITESPACE ), true ) ) {
					continue;
				}
				// The open tag carries its own line ending; CRLF and LF are the
				// same code.
				$out[] = array( $token[0], T_OPEN_TAG === $token[0] ? rtrim( $token[1] ) : $token[1] );
			} else {
				$out[] = array( 0, $token );
			}
		}
		return $out;
	}

	/**
	 * The published copy of a core file, verified against the manifest.
	 *
	 * @param string $relative Core-relative path.
	 * @param string $version  WordPress version.
	 * @param array  $accepted Published MD5s.
	 * @return string|null Source, or null when it could not be had or verified.
	 */
	private static function fetch_published( $relative, $version, array $accepted ) {
		if ( self::$fetches >= self::MAX_FETCHES || ! function_exists( 'wp_remote_get' ) ) {
			return null;
		}
		++self::$fetches;

		$segments = array_map( 'rawurlencode', explode( '/', ltrim( $relative, '/' ) ) );
		$url      = self::CORE_SVN . rawurlencode( $version ) . '/' . implode( '/', $segments );
		$response = wp_remote_get(
			$url,
			array(
				'timeout'             => self::TIMEOUT,
				'limit_response_size' => self::MAX_BYTES,
			)
		);
		if ( is_wp_error( $response ) || 200 !== (int) wp_remote_retrieve_response_code( $response ) ) {
			return null;
		}
		$body = (string) wp_remote_retrieve_body( $response );
		if ( ! in_array( md5( $body ), $accepted, true ) ) {
			return null; // Not provably the release; prove nothing with it.
		}
		return $body;
	}
}
