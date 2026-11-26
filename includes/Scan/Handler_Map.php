<?php
/**
 * Which file extensions an `.htaccess` hands to the PHP interpreter (1.38.0).
 *
 * The Rank Math SEO PRO 3.0.123 malware (CVE-2026-111862, October 2026) keeps
 * its persistence in `.cache` files holding PHP, and writes `.htaccess` rules
 * that make the server run them. Two things missed it. `Config_Scanner` read
 * `.htaccess` one line at a time, so a `<FilesMatch "\.cache$">` block with its
 * `SetHandler` on the next line said "some handler is PHP" and never *which
 * files*; and the walk read no `.cache` file at all — content rules only open
 * PHP, JS, HTML and `.htaccess`, and in `wp-content/cache` only PHP. Any
 * attacker who picks an extension that is neither an image nor PHP got past
 * both.
 *
 * **This answers the one question both halves need**: for each `.htaccess`,
 * the extensions that end up executed as PHP and the line that does it. It
 * reads `<Files>`/`<FilesMatch>` blocks across lines (and on one line), the
 * `AddHandler`/`AddType` extension lists, and a `SetHandler`/`ForceType` either
 * inside a block (the block's names) or on its own (every file in the folder).
 * A block's pattern is not parsed as a regex grammar; it is *asked* about a
 * list of names (`PROBES`), which is the only reading that cannot disagree with
 * Apache about what the pattern matches.
 *
 * `Config_Scanner` turns a non-PHP extension into `htaccess_nonphp_handler`;
 * `Scan_Manager::walk()` uses the same answer to decide which files of those
 * extensions to read for PHP code (`Nonphp_Php`).
 *
 * @package JGMaintenance
 */

namespace JGMaintenance\Scan;

defined( 'ABSPATH' ) || exit;

/**
 * Reads PHP handler mappings out of `.htaccess` contents.
 */
class Handler_Map {

	/** Every file in the folder: a `SetHandler` outside any block. */
	const ALL = '*';

	/**
	 * Extensions that are PHP already. Mapping one of these to PHP is what a
	 * host's own `.htaccess` does to choose a PHP version, and is not news.
	 * `inc` is here too: old applications run their includes as PHP on purpose.
	 * `phps` is not — it is the *source viewer*, and a handler making it run is
	 * no ordinary configuration.
	 */
	const PHP_EXTENSIONS = array( 'php', 'phtml', 'php3', 'php4', 'php5', 'php7', 'php8', 'phar', 'pht', 'phtm', 'inc' );

	/**
	 * Extensions where "runs as PHP" has no honest reading at all: data and
	 * scratch files, and the media an upload form accepts. Mapping anything else
	 * (`.html` is the usual one, the "parse HTML as PHP" trick of old sites) is
	 * unusual rather than an attack.
	 */
	const HIGH_RISK = array(
		'cache',
		'tmp',
		'temp',
		'log',
		'dat',
		'txt',
		'bak',
		'old',
		'ini',
		'json',
		'csv',
		'xml',
		'jpg',
		'jpeg',
		'png',
		'gif',
		'webp',
		'bmp',
		'ico',
		'svg',
		'pdf',
		'zip',
		'mp3',
		'mp4',
		'woff',
		'woff2',
		'ttf',
	);

	/** Names a `<Files>`/`<FilesMatch>` pattern is asked about, besides `HIGH_RISK`. */
	const PROBES = array( 'html', 'htm', 'js', 'css', 'md', 'shtml', 'cgi', 'pl', 'py', 'sh' );

	/** An extension nobody uses: a pattern matching it matches everything. */
	const NONSENSE = 'q7zqx';

	/**
	 * Every PHP handler mapping in one `.htaccess`.
	 *
	 * @param string $content File contents.
	 * @return array List of `{line, directive, extensions}`; `extensions` holds
	 *               lower-case extensions without the dot, `ALL` for every file,
	 *               or `''` for a file with no extension.
	 */
	public static function mappings( $content ) {
		$out   = array();
		$stack = array();
		$lines = preg_split( "/\r\n|\n|\r/", (string) $content );
		foreach ( $lines as $index => $line ) {
			if ( '' === trim( $line ) || 0 === strpos( ltrim( $line ), '#' ) ) {
				continue;
			}
			// A block may open, hold its directive and close on one line, so the
			// line is read as segments split on the block tags themselves.
			$segments = preg_split( '~(</?Files(?:Match)?\b[^>]*>)~i', $line, -1, PREG_SPLIT_DELIM_CAPTURE | PREG_SPLIT_NO_EMPTY );
			foreach ( (array) $segments as $segment ) {
				if ( preg_match( '~^\s*</Files(?:Match)?\s*>~i', $segment ) ) {
					array_pop( $stack );
					continue;
				}
				if ( preg_match( '#^\s*<(Files|FilesMatch)\s+(~\s+)?(.*?)\s*>#i', $segment, $m ) ) {
					$stack[] = array(
						'regex'   => 'filesmatch' === strtolower( $m[1] ) || '' !== $m[2],
						'pattern' => trim( $m[3], " \t\"'" ),
					);
					continue;
				}
				$extensions = self::directive( $segment, $stack );
				if ( null === $extensions ) {
					continue;
				}
				$out[] = array(
					'line'       => $index + 1,
					'directive'  => trim( $line ),
					'extensions' => $extensions,
				);
			}
		}
		return $out;
	}

	/**
	 * The non-PHP extensions of a list of mappings, merged.
	 *
	 * @param array $mappings `mappings()` output.
	 * @return array
	 */
	public static function non_php( array $mappings ) {
		$out = array();
		foreach ( $mappings as $mapping ) {
			foreach ( $mapping['extensions'] as $ext ) {
				if ( ! in_array( $ext, self::PHP_EXTENSIONS, true ) ) {
					$out[ $ext ] = true;
				}
			}
		}
		return array_keys( $out );
	}

	/**
	 * Whether a set of mapped extensions is the kind nothing honest writes.
	 *
	 * @param array $extensions Non-PHP extensions.
	 * @return bool
	 */
	public static function is_high_risk( array $extensions ) {
		foreach ( $extensions as $ext ) {
			if ( self::ALL === $ext || '' === $ext || in_array( $ext, self::HIGH_RISK, true ) ) {
				return true;
			}
		}
		return false;
	}

	/**
	 * Whether a handler or MIME type names the PHP interpreter.
	 *
	 * Anything carrying "php" — `application/x-httpd-php`, `x-httpd-php81`,
	 * LiteSpeed's `lsphp`, cPanel's `application/x-httpd-ea-php74`, an FPM proxy
	 * socket — except the source highlighter, which shows code instead of
	 * running it.
	 *
	 * @param string $value Handler or type.
	 * @return bool
	 */
	public static function is_php_handler( $value ) {
		$value = strtolower( (string) $value );
		return false !== strpos( $value, 'php' ) && ! preg_match( '/php-source|phps\b/', $value );
	}

	/**
	 * The extensions one directive hands to PHP, or null when it hands none.
	 *
	 * @param string $segment Directive text.
	 * @param array  $stack   Open `<Files>` blocks, innermost last.
	 * @return array|null
	 */
	private static function directive( $segment, array $stack ) {
		if ( preg_match( '/^\s*(?:AddHandler|AddType)\s+(\S+)\s+(.+?)\s*$/i', $segment, $m ) ) {
			if ( ! self::is_php_handler( $m[1] ) ) {
				return null;
			}
			$extensions = array();
			foreach ( preg_split( '/\s+/', $m[2] ) as $ext ) {
				$ext = strtolower( ltrim( trim( $ext, "\"'" ), '.' ) );
				if ( preg_match( '/^[a-z0-9_-]{1,16}$/', $ext ) ) {
					$extensions[] = $ext;
				}
			}
			return $extensions ? array_values( array_unique( $extensions ) ) : null;
		}
		if ( preg_match( '/^\s*(?:SetHandler|ForceType)\s+(.+?)\s*$/i', $segment, $m ) ) {
			if ( ! self::is_php_handler( $m[1] ) ) {
				return null;
			}
			if ( empty( $stack ) ) {
				return array( self::ALL );
			}
			$extensions = self::block_extensions( end( $stack ) );
			return $extensions ? $extensions : null;
		}
		return null;
	}

	/**
	 * The extensions a `<Files>`/`<FilesMatch>` block's pattern matches.
	 *
	 * @param array $block `{regex, pattern}`.
	 * @return array
	 */
	private static function block_extensions( array $block ) {
		$matches = self::matcher( $block );
		if ( null === $matches ) {
			return array();
		}
		if ( $matches( 'x.' . self::NONSENSE ) ) {
			return array( self::ALL );
		}
		$out = array();
		foreach ( array_merge( self::PHP_EXTENSIONS, self::HIGH_RISK, self::PROBES ) as $ext ) {
			if ( $matches( 'x.' . $ext ) ) {
				$out[] = $ext;
			}
		}
		// A block naming one file (`<Files "stored.cache">`, `^stored\.cache$`)
		// matches no probe name; the name it spells out is the one to ask.
		$literal = str_replace( array( '\\.', '^', '$', '\\', '(', ')', '?', '"', "'" ), array( '.', '', '', '', '', '', '', '', '' ), $block['pattern'] );
		if ( preg_match( '/^[A-Za-z0-9._-]{1,128}$/', $literal ) && $matches( $literal ) ) {
			$dot   = strrpos( $literal, '.' );
			$out[] = false === $dot ? '' : strtolower( substr( $literal, $dot + 1 ) );
		}
		return array_values( array_unique( $out ) );
	}

	/**
	 * A callable answering whether a block's pattern matches a file name, or
	 * null when the pattern is not one PHP can compile.
	 *
	 * @param array $block `{regex, pattern}`.
	 * @return callable|null
	 */
	private static function matcher( array $block ) {
		$pattern = (string) $block['pattern'];
		if ( '' === $pattern ) {
			return null;
		}
		if ( $block['regex'] ) {
			$regex = '~' . str_replace( '~', '\\~', $pattern ) . '~';
		} else {
			// A `<Files>` wildcard: `*` and `?` within one name, nothing else special.
			$regex = '~^' . str_replace( array( '\\*', '\\?' ), array( '.*', '.' ), preg_quote( $pattern, '~' ) ) . '$~';
		}
		if ( false === @preg_match( $regex, '' ) ) { // phpcs:ignore WordPress.PHP.NoSilencedErrors.Discouraged -- an attacker's pattern that does not compile is a fact, not an error.
			return null;
		}
		return static function ( $name ) use ( $regex ) {
			return 1 === preg_match( $regex, $name );
		};
	}
}
