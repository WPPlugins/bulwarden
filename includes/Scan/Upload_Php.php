<?php
/**
 * A PHP file with code in it, sitting in the uploads folder (scan Layer B,
 * beside the signatures; 1.32.0).
 *
 * Every arbitrary-file-upload vulnerability ends the same way: a `.php` file
 * written under `wp-content/uploads`, then requested to run. The signature table
 * only catches that file when its *contents* are ones somebody wrote a rule for,
 * and the commonest drop is a ten-line uploader no rule can call malicious
 * without also calling half of WordPress malicious. `php_in_uploads` does not
 * reach it either: that one is PHP hidden inside an image, a *non*-PHP
 * extension. And the vulnerability matching stops reporting the site the moment
 * the plugin is updated — which is exactly when the shell it left becomes the
 * only way back in. The first threat-watch runs found this one gap under every
 * upload advisory they read (Elementor Pro, Super Forms, WooCommerce Wholesale
 * Lead Capture …).
 *
 * **The question is not "is there a .php file in uploads" but "does it do
 * anything".** Plugins put PHP files there on purpose, and nearly all of them
 * are one of two harmless shapes:
 *
 * - a *guard* — `<?php // Silence is golden.` — which stops directory listings;
 * - a *data file* — `<?php exit; ?>` followed by JSON or a serialized array —
 *   which a security or form plugin uses so the web server runs the file (and
 *   stops at once) instead of serving its contents.
 *
 * `classify()` reads the file with PHP's own tokenizer and accepts exactly
 * those: nothing but comments and whitespace; or an **unconditional** `exit` /
 * `die` first (after at most a `header()` call), after which nothing can run;
 * or a **conditional** `ABSPATH` guard with *nothing* after it; or (1.35.0) a
 * lone `return` of a literal, the shape of a generated data file. A conditional
 * guard followed by code is not accepted, because planted code `include`d from
 * elsewhere runs straight past it — that is the shape the check exists for. An
 * `exit()` whose argument is a call (`die(system('id'))`) is not accepted
 * either. A file that cannot be read or tokenized is reported: the exemption has
 * to fail towards reporting, `Plugin_Census::is_inert()`'s rule.
 *
 * **`warning`, not critical.** A PHP file with real code in the media library
 * has no business being there, but "no business" is not "never": an old
 * plugin's cache or a hand-copied script is possible, and a critical is what the
 * hub announces as malware. Withdrawable fleet-wide (`Rule_Set::is_withdrawn()`),
 * with a row in the hub's `sync_scanner_builtins.STRUCTURAL`.
 *
 * @package JGMaintenance
 */

namespace JGMaintenance\Scan;

defined( 'ABSPATH' ) || exit;

/**
 * Reports PHP files with executable code under the uploads directory.
 */
class Upload_Php {

	/** The finding id. */
	const ID = 'php_file_in_uploads';

	/** Extensions a web server runs as PHP in a default configuration. */
	const EXTENSIONS = array( 'php', 'phtml', 'php3', 'php4', 'php5', 'php7', 'phar' );

	/** Largest file tokenized. A bigger one is reported unread: size is not innocence. */
	const MAX_BYTES = 1048576; // 1 MB.

	/**
	 * Status headers, which may make up a whole guard or precede an exit.
	 * Tokens are concatenated lower-case with whitespace and comments dropped.
	 * The only non-literal allowed is the protocol — WPForms' cache guard is
	 * `header( $_SERVER['SERVER_PROTOCOL'] . ' 404 Not Found' )` and nothing
	 * else, measured on a real install before this shipped.
	 */
	const PRELUDE = '(?:header\((?:\$_server\[[\'"]server_protocol[\'"]\]\.)?(?:\'[^\'();]{0,160}\'|"[^"();]{0,160}")(?:,(?:true|false|\d{1,3})){0,2}\);|http_response_code\(\d{3}\);)*';

	/**
	 * Plugins known to keep real PHP code in uploads on purpose, by where they
	 * put it *and* how each file opens — both, so that neither the folder nor
	 * the guard alone lets anything else through. Each guard makes a direct
	 * request stop before any code runs, so the file cannot serve as a shell;
	 * the signature table still reads every one of them.
	 *
	 * Measured, not guessed: Borlabs Cookie — the commonest consent plugin in
	 * the German market — stores its compatibility patches this way.
	 */
	const KNOWN_WRITERS = array(
		'borlabs-cookie' => array(
			'path' => '#(?:^|/)borlabs-cookie/\d+/[0-9a-f]{8}-[0-9a-f]{4}-[0-9a-f]{4}-[0-9a-f]{4}-[0-9a-f]{12}\.php$#i',
			'code' => '/\Aif\(defined\(\'borlabs_cookie_compatibility_patch_\'\.strtoupper\(basename\(__file__\)\)\)!==true\)\{error_log\([^;]{0,120}\);return(?:null)?;\}/',
		),
	);

	/** `exit` / `die`, with at most a literal argument — never a call. */
	const EXIT = '(?:exit|die)(?:\((?:\'[^\']{0,200}\'|"[^"]{0,200}"|\d{1,3})?\))?(?:;|$)';

	/** A conditional ABSPATH guard, in the spellings plugins actually use. */
	const GUARD = '(?:if\(!defined\([\'"][a-z_]{3,40}[\'"]\)\)\{?(?:exit|die)(?:\(\))?;?\}?|defined\([\'"][a-z_]{3,40}[\'"]\)(?:\|\||or)(?:exit|die)(?:\(\))?;?)';

	/**
	 * Inspect one file during the walk.
	 *
	 * @param string $path       Absolute path.
	 * @param string $relative   Site-relative path (what gets reported).
	 * @param bool   $in_uploads Whether the file lives under the uploads dir.
	 * @return array List of finding arrays (empty, or exactly one).
	 */
	public static function inspect( $path, $relative, $in_uploads ) {
		if ( ! $in_uploads ) {
			return array();
		}
		$ext = strtolower( (string) pathinfo( $path, PATHINFO_EXTENSION ) );
		if ( ! in_array( $ext, self::EXTENSIONS, true ) ) {
			return array();
		}
		if ( class_exists( __NAMESPACE__ . '\Rule_Set' ) && Rule_Set::is_withdrawn( self::ID ) ) {
			return array();
		}

		$size = @filesize( $path ); // phpcs:ignore WordPress.PHP.NoSilencedErrors.Discouraged
		if ( false !== $size && $size > self::MAX_BYTES ) {
			return self::finding( $relative, $path, sprintf( 'Not inspected: %d bytes', (int) $size ) );
		}
		$source = @file_get_contents( $path ); // phpcs:ignore WordPress.PHP.NoSilencedErrors.Discouraged, WordPress.WP.AlternativeFunctions.file_get_contents_file_get_contents
		if ( false === $source ) {
			return self::finding( $relative, $path, 'Not inspected: the file could not be read' );
		}

		$code = self::classify( $source, $relative );
		if ( '' === $code ) {
			return array();
		}
		return self::finding( $relative, $path, $code );
	}

	/**
	 * `''` when the source is a guard or a data file, else a short excerpt of the
	 * first code in it.
	 *
	 * Public so a test can drive it without writing PHP files to disk.
	 *
	 * @param string $source   File contents.
	 * @param string $relative Site-relative path, for `KNOWN_WRITERS`.
	 * @return string
	 */
	public static function classify( $source, $relative = '' ) {
		$tokens = @token_get_all( (string) $source ); // phpcs:ignore WordPress.PHP.NoSilencedErrors.Discouraged
		if ( ! is_array( $tokens ) ) {
			return 'Not inspected: the file could not be tokenized';
		}

		$quiet = array( T_OPEN_TAG, T_CLOSE_TAG, T_WHITESPACE, T_COMMENT, T_DOC_COMMENT, T_INLINE_HTML );
		$code  = '';
		$raw   = '';
		foreach ( $tokens as $token ) {
			$text = is_array( $token ) ? $token[1] : $token;
			if ( is_array( $token ) && in_array( $token[0], $quiet, true ) ) {
				continue;
			}
			$code .= strtolower( $text );
			if ( strlen( $raw ) < 160 ) {
				$raw .= ( '' === $raw ? '' : ' ' ) . trim( $text );
			}
		}

		if ( '' === $code ) {
			return ''; // Comments, whitespace and inert text only: a guard.
		}
		// Status headers and nothing else: a guard in WPForms' spelling.
		if ( preg_match( '/\A' . self::PRELUDE . '\z/', $code ) ) {
			return '';
		}
		// An unconditional exit first: nothing after it can run, whatever it is.
		if ( preg_match( '/\A' . self::PRELUDE . self::EXIT . '/', $code ) ) {
			return '';
		}
		$relative = str_replace( chr( 92 ), '/', (string) $relative );
		foreach ( self::KNOWN_WRITERS as $writer ) {
			if ( preg_match( $writer['path'], $relative ) && preg_match( $writer['code'], $code ) ) {
				return '';
			}
		}
		// A conditional guard, and nothing else at all.
		if ( preg_match( '/\A' . self::GUARD . '\z/', $code ) ) {
			return '';
		}
		// A file that returns a literal and does nothing else (1.35.0).
		if ( self::is_literal_return( $tokens ) ) {
			return '';
		}
		return substr( preg_replace( '/\s+/', ' ', $raw ), 0, 160 );
	}

	/**
	 * The lower-cased code of a file with whitespace, comments and inline text
	 * dropped — the form `classify()` and `KNOWN_WRITERS` match against.
	 *
	 * @param string $source File contents.
	 * @return string `''` when the file could not be tokenized, or holds no code.
	 */
	public static function code_of( $source ) {
		$tokens = @token_get_all( (string) $source ); // phpcs:ignore WordPress.PHP.NoSilencedErrors.Discouraged
		if ( ! is_array( $tokens ) ) {
			return '';
		}
		$quiet = array( T_OPEN_TAG, T_CLOSE_TAG, T_WHITESPACE, T_COMMENT, T_DOC_COMMENT, T_INLINE_HTML );
		$code  = '';
		foreach ( $tokens as $token ) {
			if ( is_array( $token ) && in_array( $token[0], $quiet, true ) ) {
				continue;
			}
			$code .= strtolower( is_array( $token ) ? $token[1] : $token );
		}
		return $code;
	}

	/**
	 * Whether the file's only statement is `return` of a literal: strings,
	 * numbers, `true`/`false`/`null` and arrays of them.
	 *
	 * The shape of a generated data file — Acorn's package and service
	 * manifests, a config cache — and inert however it is reached: requested
	 * directly it outputs nothing, and `include`d it only hands data back, so a
	 * implant would have to live in whatever includes it. Decided token by
	 * token rather than by regex, because a string literal can hold anything:
	 * a double-quoted string that interpolates is a different token and fails.
	 *
	 * @param array $tokens `token_get_all()` output.
	 * @return bool
	 */
	private static function is_literal_return( array $tokens ) {
		$quiet    = array( T_OPEN_TAG, T_CLOSE_TAG, T_WHITESPACE, T_COMMENT, T_DOC_COMMENT, T_INLINE_HTML );
		$literals = array( T_ARRAY, T_CONSTANT_ENCAPSED_STRING, T_LNUMBER, T_DNUMBER, T_DOUBLE_ARROW );
		$state    = 'start';
		foreach ( $tokens as $token ) {
			if ( is_array( $token ) && in_array( $token[0], $quiet, true ) ) {
				continue;
			}
			if ( 'end' === $state ) {
				return false; // Anything after the return's semicolon.
			}
			if ( 'start' === $state ) {
				if ( ! is_array( $token ) || T_RETURN !== $token[0] ) {
					return false;
				}
				$state = 'value';
				continue;
			}
			if ( ! is_array( $token ) ) {
				if ( ';' === $token ) {
					$state = 'end';
					continue;
				}
				if ( ! in_array( $token, array( '[', ']', '(', ')', ',', '-' ), true ) ) {
					return false;
				}
				continue;
			}
			if ( in_array( $token[0], $literals, true ) ) {
				continue;
			}
			if ( T_STRING === $token[0] && in_array( strtolower( $token[1] ), array( 'true', 'false', 'null' ), true ) ) {
				continue;
			}
			return false;
		}
		return 'end' === $state;
	}

	/**
	 * The finding, with the file's SHA-256 for `Executable_Scanner`'s reason:
	 * the hash is what identifies the same dropper on two sites.
	 *
	 * @param string $relative Site-relative path.
	 * @param string $path     Absolute path.
	 * @param string $excerpt  What the code starts with, or why it was not read.
	 * @return array
	 */
	private static function finding( $relative, $path, $excerpt ) {
		$digest  = @hash_file( 'sha256', $path ); // phpcs:ignore WordPress.PHP.NoSilencedErrors.Discouraged
		$finding = array(
			'type'     => 'upload_php',
			'id'       => self::ID,
			'severity' => 'warning',
			'label'    => 'A PHP file with code in it is stored in the uploads folder',
			'path'     => $relative,
			'line'     => 0,
			'excerpt'  => (string) $excerpt,
			'sha256'   => is_string( $digest ) && 64 === strlen( $digest ) ? strtolower( $digest ) : '',
		);
		if ( '' === $finding['sha256'] ) {
			$finding['sha256_note'] = 'unreadable';
		}
		return array( $finding );
	}
}
