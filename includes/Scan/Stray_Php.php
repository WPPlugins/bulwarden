<?php
/**
 * PHP code in the plugins or themes folder that belongs to no plugin and no
 * theme (1.41.0).
 *
 * WordPress gives a file in `wp-content/plugins` meaning only through a
 * `Plugin Name:` header in a top-level file of a plugin folder (or of the
 * folder itself, for a single-file plugin), and skips every folder whose name
 * starts with a dot. In `wp-content/themes` a theme is a folder; nothing at the
 * top level of `themes` is ever loaded. So PHP code anywhere else in those two
 * places is code WordPress never runs, and the only way it ever does run is by
 * being requested by its URL — which is what a planted shell is for.
 *
 * The wp2shell kit (October 2026) is why this exists: it hid its loader in
 * `plugins/.wp2p_<hex>/`, a dot-folder no plugin list shows, put a second
 * loader in `plugins/mu-plugins/` (a folder that looks like the must-use
 * directory and is not), and copied its file manager to the top level of both
 * `plugins` and `themes` as `index-config.php` and `class-query-config.php`.
 * Signatures caught most of those *contents*; none of them asked where the
 * file was, and that is the part the next kit will not change.
 *
 * **Code only.** Every place this looks may hold an `index.php` guard, and
 * `Upload_Php::classify()` already knows a guard, a data file and a literal
 * return from code -- the same exemptions, so the two checks cannot disagree.
 * **A file `active_plugins` names is left out**: that is `Plugin_Census`'s
 * `plugin_active_unlisted`, the same file under its own id.
 *
 * **`warning`.** "WordPress never loads it" is a strong reason to look, not
 * proof of malware: a plugin folder left without its main file by a botched
 * update holds dead code too. Bounded (`MAX_ENTRIES` entries read inside
 * hidden folders, `MAX_FINDINGS` reported). Withdrawable fleet-wide
 * (`Rule_Set::is_withdrawn()`), with a row in the hub's
 * `sync_scanner_builtins.STRUCTURAL`.
 *
 * @package JGMaintenance
 */

namespace JGMaintenance\Scan;

defined( 'ABSPATH' ) || exit;

/**
 * Reports PHP code in the plugins and themes folders that no plugin or theme owns.
 */
class Stray_Php {

	/** The finding id. */
	const ID = 'php_outside_package';

	/** Most findings one scan reports. */
	const MAX_FINDINGS = 50;

	/** Most directory entries read inside hidden plugin folders, together. */
	const MAX_ENTRIES = 5000;

	/** Bytes read for a plugin header — core's `get_file_data()` reads 8 KB. */
	const HEADER_BYTES = 8192;

	/** Largest file classified; a bigger one is reported unread. */
	const MAX_BYTES = 1048576; // 1 MB.

	/**
	 * Every stray PHP file, as findings.
	 *
	 * @return array
	 */
	public static function scan() {
		if ( class_exists( __NAMESPACE__ . '\Rule_Set' ) && Rule_Set::is_withdrawn( self::ID ) ) {
			return array();
		}
		if ( ! class_exists( __NAMESPACE__ . '\Upload_Php' ) ) {
			return array(); // An interrupted file swap: no classifier, no claims.
		}

		$findings = array();
		$plugins  = self::normalize( defined( 'WP_PLUGIN_DIR' ) ? WP_PLUGIN_DIR : WP_CONTENT_DIR . '/plugins' );
		$themes   = self::normalize( function_exists( 'get_theme_root' ) ? get_theme_root() : WP_CONTENT_DIR . '/themes' );
		$active   = array_flip( array_map( 'strval', (array) get_option( 'active_plugins', array() ) ) );
		$budget   = self::MAX_ENTRIES;

		foreach ( self::entries( $plugins ) as $entry ) {
			$path = $plugins . '/' . $entry;
			if ( is_link( $path ) ) {
				continue;
			}
			if ( is_file( $path ) ) {
				if ( self::is_php( $entry ) && ! isset( $active[ $entry ] ) && ! self::has_plugin_header( $path ) ) {
					self::add( $findings, $path, 'is loose in the plugins folder without a plugin header, so WordPress never loads it' );
				}
				continue;
			}
			if ( ! is_dir( $path ) ) {
				continue;
			}
			if ( '.' === $entry[0] ) {
				foreach ( self::php_files_under( $path, $budget ) as $file ) {
					self::add( $findings, $file, sprintf( 'is in the hidden folder plugins/%s, which WordPress skips', $entry ) );
				}
				continue;
			}
			$top = self::php_files_in( $path );
			if ( empty( $top ) || self::folder_has_plugin( $path, $top ) ) {
				continue;
			}
			foreach ( $top as $name ) {
				if ( ! isset( $active[ $entry . '/' . $name ] ) ) {
					self::add( $findings, $path . '/' . $name, sprintf( 'is in plugins/%s, a folder with no plugin header, so WordPress never loads it', $entry ) );
				}
			}
		}

		foreach ( self::entries( $themes ) as $entry ) {
			$path = $themes . '/' . $entry;
			if ( ! is_link( $path ) && is_file( $path ) && self::is_php( $entry ) ) {
				self::add( $findings, $path, 'is loose in the themes folder, where WordPress loads nothing' );
			}
		}

		return array_slice( $findings, 0, self::MAX_FINDINGS );
	}

	/**
	 * Add a finding for the file if it holds code.
	 *
	 * @param array  $findings Findings so far.
	 * @param string $path     Absolute path.
	 * @param string $why      Where it sits, as the end of a sentence.
	 */
	private static function add( array &$findings, $path, $why ) {
		if ( count( $findings ) >= self::MAX_FINDINGS ) {
			return;
		}
		$size = @filesize( $path ); // phpcs:ignore WordPress.PHP.NoSilencedErrors.Discouraged
		if ( false !== $size && $size > self::MAX_BYTES ) {
			$code = sprintf( 'Not inspected: %d bytes', (int) $size );
		} else {
			$source = @file_get_contents( $path ); // phpcs:ignore WordPress.PHP.NoSilencedErrors.Discouraged, WordPress.WP.AlternativeFunctions.file_get_contents_file_get_contents
			$code   = false === $source ? 'Not inspected: the file could not be read' : Upload_Php::classify( $source );
		}
		if ( '' === $code ) {
			return; // A guard, a data file or a literal return.
		}

		$digest  = @hash_file( 'sha256', $path ); // phpcs:ignore WordPress.PHP.NoSilencedErrors.Discouraged
		$finding = array(
			'type'     => 'stray_php',
			'id'       => self::ID,
			'severity' => 'warning',
			'label'    => 'PHP code in the plugins or themes folder that belongs to no plugin or theme',
			'path'     => self::relative( $path ),
			'line'     => 0,
			'excerpt'  => sprintf( 'This file %s. Code: %s', $why, $code ),
			'sha256'   => is_string( $digest ) && 64 === strlen( $digest ) ? strtolower( $digest ) : '',
		);
		if ( '' === $finding['sha256'] ) {
			$finding['sha256_note'] = 'unreadable';
		}
		$findings[] = $finding;
	}

	/**
	 * Whether any of a folder's top-level PHP files carries a plugin header —
	 * the test core's `get_plugins()` applies.
	 *
	 * @param string $dir   Folder.
	 * @param array  $names Its top-level PHP file names.
	 * @return bool
	 */
	private static function folder_has_plugin( $dir, array $names ) {
		foreach ( $names as $name ) {
			if ( self::has_plugin_header( $dir . '/' . $name ) ) {
				return true;
			}
		}
		return false;
	}

	/**
	 * Whether a file's first 8 KB carry a `Plugin Name:` header.
	 *
	 * The test core's `get_file_data()` applies, read directly so it costs one
	 * bounded read and no WordPress function. A file that cannot be read is
	 * treated as having one: what cannot be read cannot be judged.
	 *
	 * @param string $path File.
	 * @return bool
	 */
	private static function has_plugin_header( $path ) {
		$head = @file_get_contents( $path, false, null, 0, self::HEADER_BYTES ); // phpcs:ignore WordPress.PHP.NoSilencedErrors.Discouraged, WordPress.WP.AlternativeFunctions.file_get_contents_file_get_contents
		if ( false === $head ) {
			return true;
		}
		return (bool) preg_match( '/^(?:[ \t]*<\?php)?[ \t\/*#@]*Plugin Name:(.*)$/mi', $head, $m ) && '' !== trim( $m[1] );
	}

	/**
	 * Top-level PHP file names of a folder, sorted.
	 *
	 * @param string $dir Folder.
	 * @return array
	 */
	private static function php_files_in( $dir ) {
		$out = array();
		foreach ( self::entries( $dir ) as $entry ) {
			$path = $dir . '/' . $entry;
			if ( self::is_php( $entry ) && ! is_link( $path ) && is_file( $path ) ) {
				$out[] = $entry;
			}
		}
		return $out;
	}

	/**
	 * Every PHP file below a folder, depth first, within the entry budget.
	 *
	 * @param string $dir    Folder.
	 * @param int    $budget Entries left to read; decremented.
	 * @return array Absolute paths.
	 */
	private static function php_files_under( $dir, &$budget ) {
		$out   = array();
		$stack = array( $dir );
		while ( $stack && $budget > 0 ) {
			$current = array_pop( $stack );
			foreach ( self::entries( $current ) as $entry ) {
				if ( --$budget < 0 ) {
					break;
				}
				$path = $current . '/' . $entry;
				if ( is_link( $path ) ) {
					continue;
				}
				if ( is_dir( $path ) ) {
					$stack[] = $path;
				} elseif ( self::is_php( $entry ) && is_file( $path ) ) {
					$out[] = $path;
				}
			}
		}
		sort( $out );
		return $out;
	}

	/**
	 * A folder's entries without `.` and `..`, sorted; empty when unreadable.
	 *
	 * @param string $dir Folder.
	 * @return array
	 */
	private static function entries( $dir ) {
		$entries = @scandir( $dir ); // phpcs:ignore WordPress.PHP.NoSilencedErrors.Discouraged -- an unreadable folder is a fact, not an error.
		if ( ! is_array( $entries ) ) {
			return array();
		}
		return array_values( array_diff( $entries, array( '.', '..' ) ) );
	}

	/**
	 * Whether a name has an extension a web server runs as PHP.
	 *
	 * @param string $name File name.
	 * @return bool
	 */
	private static function is_php( $name ) {
		return in_array( strtolower( (string) pathinfo( $name, PATHINFO_EXTENSION ) ), Upload_Php::EXTENSIONS, true );
	}

	/**
	 * A forward-slashed path without a trailing slash.
	 *
	 * @param string $path Path.
	 * @return string
	 */
	private static function normalize( $path ) {
		return rtrim( str_replace( '\\', '/', (string) $path ), '/' );
	}

	/**
	 * A path relative to ABSPATH (the scan-finding privacy posture); the folder
	 * and file name alone when it lies outside.
	 *
	 * @param string $absolute Absolute path.
	 * @return string
	 */
	private static function relative( $absolute ) {
		$absolute = self::normalize( $absolute );
		$root     = self::normalize( ABSPATH ) . '/';
		if ( 0 === strpos( $absolute, $root ) ) {
			return substr( $absolute, strlen( $root ) );
		}
		return basename( dirname( $absolute ) ) . '/' . basename( $absolute );
	}
}
