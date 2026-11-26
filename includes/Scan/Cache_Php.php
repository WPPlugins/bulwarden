<?php
/**
 * A PHP file with code in it, sitting in `wp-content/cache` (scan Layer B,
 * beside the signatures; 1.35.0).
 *
 * The walk has always skipped `wp-content/cache`: a page cache holds tens of
 * thousands of generated HTML files and none of them is worth a signature pass.
 * That made the folder the one writable place on a site the scan could not see
 * at all — and it is exactly where a file-write bug in a caching plugin lands.
 * The WP-SHELLSTORM operator (Ctrl-Alt-Intel, June 2026) wrote its shells to
 * `wp-content/cache/berqwp/` through BerqWP, and neither a filename rule nor a
 * content rule could reach them there. The threat-watch agent named the gap on
 * two runs in a row.
 *
 * **So the cache is walked for PHP files only.** Everything else in it is
 * passed over without being opened, which keeps the cost at one directory read
 * per folder; a PHP file is asked `Upload_Php::classify()`'s question — does it
 * do anything? — and then goes through the filename rules and the whole
 * signature table like any other file. Bounded by `MAX_ENTRIES`: a cache past
 * that is reported as not fully checked (`TRUNCATED_ID`, info) rather than
 * silently treated as clean.
 *
 * **What a cache honestly holds is not what uploads holds.** Besides the guards
 * and exit-first data files `classify()` already accepts (W3 Total Cache's
 * object cache, WP Super Cache's meta files), caches hold compiled templates:
 * Blade views (Sage/Acorn, `cache/acorn/framework/views/<sha1>.php`) and Twig
 * templates (Timber, `<xx>/<hash>.php` declaring `__TwigTemplate_<hash>`). Those
 * are real code, and `KNOWN_WRITERS` recognises them by path shape *and* by the
 * shape the template engine gives the file — the uploads check's rule. Unlike
 * Borlabs' patches there, a compiled view is not inert; what keeps the
 * exemption honest is that it only lifts *this* finding, and the signature table
 * still reads every one of them.
 *
 * **`warning`**, for `Upload_Php`'s reason: code in a cache folder has no
 * business being there outside those shapes, but a warning is not the hub
 * saying "malware". Withdrawable fleet-wide (`Rule_Set::is_withdrawn()`), with
 * a row in the hub's `sync_scanner_builtins.STRUCTURAL`.
 *
 * @package JGMaintenance
 */

namespace JGMaintenance\Scan;

defined( 'ABSPATH' ) || exit;

/**
 * Reports PHP files with executable code under wp-content/cache.
 */
class Cache_Php {

	/** The finding id. */
	const ID = 'php_file_in_cache';

	/** The id of the "not fully checked" note. */
	const TRUNCATED_ID = 'cache_walk_truncated';

	/**
	 * Entries (files and folders) visited under the cache before giving up.
	 * A page cache for a ten-thousand-page site with mobile and gzip copies is
	 * around fifty thousand; this is twice that, and every one of them costs a
	 * directory read and a stat, never an open.
	 */
	const MAX_ENTRIES = 100000;

	/**
	 * Template engines that compile into the cache, by path shape and by how the
	 * compiled file looks. `code` is matched against the lower-cased code with
	 * whitespace and comments dropped (`Upload_Php::classify()`'s form), `tail`
	 * against the raw end of the file.
	 */
	const KNOWN_WRITERS = array(
		// Laravel's Blade compiler, as Sage 10 / Acorn runs it: the file is named
		// by the SHA-1 of the view's path and ends with the path it came from.
		'blade' => array(
			'path' => '#(?:^|/)views/[0-9a-f]{40}\.php$#',
			'tail' => '#<\?php /\*\*PATH [^\n]{1,1024}\.blade\.php ENDPATH\*\*/ \?>\s*\z#',
		),
		// Twig's filesystem cache (Timber and friends): `<first two>/<hash>.php`,
		// opening with Twig `use` imports and one `__TwigTemplate_` class.
		'twig'  => array(
			'path' => '#(?:^|/)[0-9a-f]{2}/[0-9a-f]{32,64}\.php$#',
			'code' => '/\A(?:usetwig\\\\[^;]{1,200};)*class__twigtemplate_[0-9a-f]{32,64}extends/',
		),
	);

	/**
	 * Whether a file under the cache is one this check reads at all. Anything
	 * else in the cache is passed over unopened.
	 *
	 * @param string $path Absolute path.
	 * @return bool
	 */
	public static function is_candidate( $path ) {
		$ext = strtolower( (string) pathinfo( $path, PATHINFO_EXTENSION ) );
		return in_array( $ext, Upload_Php::EXTENSIONS, true );
	}

	/**
	 * Inspect one file during the walk.
	 *
	 * @param string $path     Absolute path.
	 * @param string $relative Site-relative path (what gets reported).
	 * @return array List of finding arrays (empty, or exactly one).
	 */
	public static function inspect( $path, $relative ) {
		if ( ! self::is_candidate( $path ) ) {
			return array();
		}
		if ( class_exists( __NAMESPACE__ . '\Rule_Set' ) && Rule_Set::is_withdrawn( self::ID ) ) {
			return array();
		}

		$size = @filesize( $path ); // phpcs:ignore WordPress.PHP.NoSilencedErrors.Discouraged
		if ( false !== $size && $size > Upload_Php::MAX_BYTES ) {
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
	 * `''` when the source is harmless or a known template engine's output, else
	 * a short excerpt of the first code in it.
	 *
	 * Public so a test can drive it without writing PHP files to disk.
	 *
	 * @param string $source   File contents.
	 * @param string $relative Site-relative path, for `KNOWN_WRITERS`.
	 * @return string
	 */
	public static function classify( $source, $relative = '' ) {
		$excerpt = Upload_Php::classify( $source, $relative );
		if ( '' === $excerpt || 0 === strpos( $excerpt, 'Not inspected' ) ) {
			return $excerpt;
		}
		$relative = str_replace( chr( 92 ), '/', (string) $relative );
		foreach ( self::KNOWN_WRITERS as $writer ) {
			if ( ! preg_match( $writer['path'], $relative ) ) {
				continue;
			}
			if ( isset( $writer['tail'] ) && preg_match( $writer['tail'], substr( (string) $source, -2048 ) ) ) {
				return '';
			}
			if ( isset( $writer['code'] ) && preg_match( $writer['code'], Upload_Php::code_of( $source ) ) ) {
				return '';
			}
		}
		return $excerpt;
	}

	/**
	 * The note that the cache was too large to check completely.
	 *
	 * `info`: it says what the scan could not see, which the hub shows without
	 * badging the site. A cache folder this size is not a finding, and treating
	 * the unread part as clean would be.
	 *
	 * @param string $relative Site-relative path of the cache folder.
	 * @return array
	 */
	public static function truncated( $relative ) {
		return array(
			'type'     => 'cache_php',
			'id'       => self::TRUNCATED_ID,
			'severity' => 'info',
			'label'    => 'The cache folder was too large to check completely for PHP files',
			'path'     => rtrim( (string) $relative, '/' ) . '/',
			'line'     => 0,
			'excerpt'  => sprintf( 'Stopped after %d entries; PHP files past that point were not checked', self::MAX_ENTRIES ),
		);
	}

	/**
	 * The finding, with the file's SHA-256 (`Upload_Php`'s reason).
	 *
	 * @param string $relative Site-relative path.
	 * @param string $path     Absolute path.
	 * @param string $excerpt  What the code starts with, or why it was not read.
	 * @return array
	 */
	private static function finding( $relative, $path, $excerpt ) {
		$digest  = @hash_file( 'sha256', $path ); // phpcs:ignore WordPress.PHP.NoSilencedErrors.Discouraged
		$finding = array(
			'type'     => 'cache_php',
			'id'       => self::ID,
			'severity' => 'warning',
			'label'    => 'A PHP file with code in it is stored in the cache folder',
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
