<?php
/**
 * PHP code in a file whose extension says it is not PHP (scan Layer B, beside
 * the signatures; 1.38.0).
 *
 * The Rank Math SEO PRO 3.0.123 malware (CVE-2026-111862) stored its
 * persistence as PHP inside `.cache` files and wrote an `.htaccess` making the
 * server run them. The walk never opened one: the signature table reads PHP,
 * JS, HTML and `.htaccess` (and everything in uploads), and the cache pass only
 * PHP files. So planted code needed nothing cleverer than a different extension.
 *
 * **Two kinds of file are read now, outside uploads** (where `php_in_uploads`
 * already reads every file): any `.cache` file, because that is the extension
 * this campaign chose and caching plugins never put PHP in one; and any file of
 * an extension that an `.htaccess` in its own folder or above hands to PHP
 * (`Handler_Map`), because those *are* PHP files to the server whatever they
 * are called. `Scan_Manager::walk()` reads each folder's `.htaccess` before the
 * folder's files, and folders are walked top-down, so the rules governing a
 * file are always known by the time it is reached.
 *
 * **Only the head is opened unless it holds a PHP tag**, and the question then
 * is `Upload_Php::classify()`'s — does the code do anything? — so a data file
 * opening with `<?php exit; ?>` (what caches put in front of serialized data)
 * is quiet. **`warning`**, raised to `critical` when an `.htaccess` makes the
 * file executable: PHP in a `.cache` file is odd; PHP the server will run from
 * one is the attack. What the code *does* is the signature table's question,
 * not this class's: a file that holds PHP goes through the whole table, which
 * raises its own finding (critical where the rule is) for attack code. This
 * class held a list of dangerous function names until 1.45.0 to grade that
 * itself, and a list of those names in a shipped file is exactly what a
 * hosting provider's malware scanner counts — the 1.42.0 reason the
 * signatures moved to the hub.
 *
 * Bounded at `MAX_FILES` reads a scan; past it `TRUNCATED_ID` says so at
 * `info`, since an unread file must not pass as a clean one. Withdrawable
 * fleet-wide (`Rule_Set::is_withdrawn()`), with a row in the hub's
 * `sync_scanner_builtins.STRUCTURAL`.
 *
 * @package JGMaintenance
 */

namespace JGMaintenance\Scan;

defined( 'ABSPATH' ) || exit;

/**
 * Reports PHP code inside non-PHP files the server may execute.
 */
class Nonphp_Php {

	/** The finding id. */
	const ID = 'php_in_nonphp_file';

	/** The id of the "not every candidate was read" note. */
	const TRUNCATED_ID = 'nonphp_walk_truncated';

	/** Extensions read wherever they are, whether or not anything maps them. */
	const ALWAYS = array( 'cache' );

	/** Candidates read in one scan. */
	const MAX_FILES = 2000;

	/** Folders whose `.htaccess` mappings are remembered in one scan. */
	const MAX_DIRS = 200;

	/** Bytes read to look for a PHP open tag. */
	const HEAD_BYTES = 65536;

	/**
	 * The non-PHP extensions a folder's own `.htaccess` hands to PHP.
	 *
	 * @param string $dir Absolute, normalized folder.
	 * @return array
	 */
	public static function folder_rules( $dir ) {
		$file = rtrim( $dir, '/' ) . '/.htaccess';
		if ( ! is_file( $file ) || ! is_readable( $file ) ) {
			return array();
		}
		$handle = @fopen( $file, 'rb' ); // phpcs:ignore WordPress.PHP.NoSilencedErrors.Discouraged, WordPress.WP.AlternativeFunctions.file_system_operations_fopen
		if ( ! $handle ) {
			return array();
		}
		$content = (string) fread( $handle, Config_Scanner::MAX_BYTES ); // phpcs:ignore WordPress.WP.AlternativeFunctions.file_system_operations_fread
		fclose( $handle ); // phpcs:ignore WordPress.WP.AlternativeFunctions.file_system_operations_fclose
		return Handler_Map::non_php( Handler_Map::mappings( $content ) );
	}

	/**
	 * Remember a folder's mappings in the run state, and return the extensions
	 * governing files directly in it (its own and every ancestor's).
	 *
	 * @param array  $state Run state, by reference.
	 * @param string $dir   Absolute, normalized folder.
	 * @return array
	 */
	public static function governing( array &$state, $dir ) {
		if ( ! isset( $state['handlers'] ) || ! is_array( $state['handlers'] ) ) {
			$state['handlers'] = array();
		}
		if ( ! array_key_exists( $dir, $state['handlers'] ) && count( $state['handlers'] ) < self::MAX_DIRS ) {
			$rules = self::folder_rules( $dir );
			if ( $rules ) {
				$state['handlers'][ $dir ] = $rules;
			}
		}
		$out = array();
		foreach ( $state['handlers'] as $folder => $extensions ) {
			if ( $dir === $folder || 0 === strpos( $dir, rtrim( $folder, '/' ) . '/' ) ) {
				foreach ( (array) $extensions as $ext ) {
					$out[ $ext ] = true;
				}
			}
		}
		return array_keys( $out );
	}

	/**
	 * Whether a file is one this check reads.
	 *
	 * @param string $path      Absolute path.
	 * @param array  $governing `governing()` for the file's folder.
	 * @return bool
	 */
	public static function is_candidate( $path, array $governing ) {
		$ext = strtolower( (string) pathinfo( $path, PATHINFO_EXTENSION ) );
		if ( in_array( $ext, Handler_Map::PHP_EXTENSIONS, true ) || 'htaccess' === $ext ) {
			return false;
		}
		return in_array( $ext, self::ALWAYS, true ) || self::is_governed( $path, $governing );
	}

	/**
	 * Whether an `.htaccess` above the file makes it run as PHP.
	 *
	 * @param string $path      Absolute path.
	 * @param array  $governing `governing()` for the file's folder.
	 * @return bool
	 */
	public static function is_governed( $path, array $governing ) {
		$ext = strtolower( (string) pathinfo( $path, PATHINFO_EXTENSION ) );
		return in_array( Handler_Map::ALL, $governing, true ) || in_array( $ext, $governing, true );
	}

	/**
	 * Inspect one candidate during the walk.
	 *
	 * @param string $path      Absolute path.
	 * @param string $relative  Site-relative path (what gets reported).
	 * @param array  $governing `governing()` for the file's folder.
	 * @param array  $state     Run state, by reference (counts reads).
	 * @return array `{findings, php}`: `php` says the file holds a PHP tag, so the
	 *               walk runs the signature table over it too.
	 */
	public static function inspect( $path, $relative, array $governing, array &$state ) {
		$none = array(
			'findings' => array(),
			'php'      => false,
		);
		if ( class_exists( __NAMESPACE__ . '\Rule_Set' ) && Rule_Set::is_withdrawn( self::ID ) ) {
			return $none;
		}
		$read = isset( $state['nonphp_read'] ) ? (int) $state['nonphp_read'] : 0;
		if ( $read >= self::MAX_FILES ) {
			if ( empty( $state['nonphp_truncated'] ) ) {
				$state['nonphp_truncated'] = true;
				$none['findings'][]        = self::truncated();
			}
			return $none;
		}
		$state['nonphp_read'] = $read + 1;

		$size = @filesize( $path ); // phpcs:ignore WordPress.PHP.NoSilencedErrors.Discouraged
		if ( ! $size ) {
			return $none;
		}
		$handle = @fopen( $path, 'rb' ); // phpcs:ignore WordPress.PHP.NoSilencedErrors.Discouraged, WordPress.WP.AlternativeFunctions.file_system_operations_fopen
		if ( ! $handle ) {
			return $none;
		}
		$head = (string) fread( $handle, self::HEAD_BYTES ); // phpcs:ignore WordPress.WP.AlternativeFunctions.file_system_operations_fread
		fclose( $handle ); // phpcs:ignore WordPress.WP.AlternativeFunctions.file_system_operations_fclose
		if ( ! preg_match( '/<\?(?:php\b|=)/i', $head ) ) {
			return $none;
		}

		$governed = self::is_governed( $path, $governing );
		if ( $size > Upload_Php::MAX_BYTES ) {
			return array(
				'findings' => array( self::finding( $relative, $path, sprintf( 'Not inspected: %d bytes', (int) $size ), $governed ) ),
				'php'      => true,
			);
		}
		$source = @file_get_contents( $path ); // phpcs:ignore WordPress.PHP.NoSilencedErrors.Discouraged, WordPress.WP.AlternativeFunctions.file_get_contents_file_get_contents
		if ( false === $source ) {
			return $none;
		}
		$code = Upload_Php::classify( $source, $relative );
		if ( '' === $code ) {
			return array(
				'findings' => array(),
				'php'      => true,
			);
		}
		return array(
			'findings' => array( self::finding( $relative, $path, $code, $governed ) ),
			'php'      => true,
		);
	}

	/**
	 * The note that more candidates existed than one scan reads.
	 *
	 * @return array
	 */
	public static function truncated() {
		return array(
			'type'     => 'nonphp_php',
			'id'       => self::TRUNCATED_ID,
			'severity' => 'info',
			'label'    => 'Not every .cache file, or file an .htaccess runs as PHP, could be checked',
			'path'     => '',
			'line'     => 0,
			'excerpt'  => sprintf( 'Stopped after %d files; the rest were not checked for PHP code', self::MAX_FILES ),
		);
	}

	/**
	 * The finding, with the file's SHA-256 (`Upload_Php`'s reason).
	 *
	 * @param string $relative Site-relative path.
	 * @param string $path     Absolute path.
	 * @param string $excerpt  What the code starts with, or why it was not read.
	 * @param bool   $critical Whether an `.htaccess` makes the server run it.
	 * @return array
	 */
	private static function finding( $relative, $path, $excerpt, $critical ) {
		$digest  = @hash_file( 'sha256', $path ); // phpcs:ignore WordPress.PHP.NoSilencedErrors.Discouraged
		$finding = array(
			'type'     => 'nonphp_php',
			'id'       => self::ID,
			'severity' => $critical ? 'critical' : 'warning',
			'label'    => 'A file that is not a PHP file holds PHP code',
			'path'     => $relative,
			'line'     => 0,
			'excerpt'  => (string) $excerpt,
			'sha256'   => is_string( $digest ) && 64 === strlen( $digest ) ? strtolower( $digest ) : '',
		);
		if ( '' === $finding['sha256'] ) {
			$finding['sha256_note'] = 'unreadable';
		}
		return $finding;
	}
}
