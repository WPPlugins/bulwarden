<?php
/**
 * A folder in the web root that takes over one of the site's own addresses
 * (1.38.0).
 *
 * Sucuri's "Shadow Directories" write-up (January 2026) describes cloaking kits
 * that create real folders in the WordPress root named like the site's
 * published pages — `about-us/`, `contact-us/`, `privacy-policy/` — each with an
 * `index.php`. The web server serves an existing folder's index before
 * WordPress' rewrite rules ever run, so the page is hijacked without touching
 * the database, a post or a core file, and the kit typically shows the real page
 * to people and its spam to crawlers. Nothing in the scan looked: the checksum
 * check only reports extra files under `wp-admin/` and `wp-includes/`, the
 * hub's outside check fetches only the homepage, and no rule kind can compare a
 * folder's name with the site's own addresses.
 *
 * **The question is narrow on purpose**: a top-level folder holding an index
 * file *whose name is an address WordPress answers* — a published top-level
 * page (or post, under a `/%postname%/` structure), a public post type's or
 * taxonomy's base, or the fixed first segment of the permalink structure. A folder that shadows nothing (`cgi-bin`,
 * a stats tool, a second app) is none of this check's business, and a folder
 * holding its own `wp-config.php` or `wp-load.php` is a separate install.
 *
 * **`warning`**, because an agency can put a static landing page in a folder on
 * purpose; **`critical`** when the index branches on a crawler's user agent or
 * the folder carries a large `.txt`/`.html` beside it — the kit's spam page.
 * Bounded (`MAX_DIRS` folders, one indexed query each). Withdrawable
 * fleet-wide (`Rule_Set::is_withdrawn()`), with a row in the hub's
 * `sync_scanner_builtins.STRUCTURAL`.
 *
 * @package JGMaintenance
 */

namespace JGMaintenance\Scan;

defined( 'ABSPATH' ) || exit;

/**
 * Reports top-level folders that shadow one of the site's own addresses.
 */
class Shadow_Dirs {

	/** The finding id. */
	const ID = 'permalink_shadow_directory';

	/** Top-level folders examined. */
	const MAX_DIRS = 200;

	/** Index files a web server serves for a folder. */
	const INDEXES = array( 'index.php', 'index.html', 'index.htm' );

	/** Bytes of the index read to look for crawler cloaking. */
	const INDEX_BYTES = 262144;

	/** A spam page beside the index is at least this large. */
	const SPAM_BYTES = 20480;

	/** Folders that are never a shadow. */
	const NEVER = array( 'wp-admin', 'wp-includes', 'wp-content', '.well-known', 'cgi-bin', '.git', '.svn', 'node_modules' );

	/**
	 * The hub's check (`Rule_Set::check_pattern()`) for an index that branches
	 * on a crawler (1.55.0; the pattern used to live here). Without it the
	 * finding is still raised, graded only by the spam pages beside it.
	 */
	const CLOAKING_CHECK = 'shadow_index_cloaking';

	/**
	 * Every shadowing folder, as findings.
	 *
	 * @return array
	 */
	public static function scan() {
		if ( class_exists( __NAMESPACE__ . '\Rule_Set' ) && Rule_Set::is_withdrawn( self::ID ) ) {
			return array();
		}
		$root    = self::web_root();
		$entries = @scandir( $root ); // phpcs:ignore WordPress.PHP.NoSilencedErrors.Discouraged -- an unreadable root is a fact, not an error.
		if ( ! is_array( $entries ) ) {
			return array();
		}
		$never = array_merge( self::NEVER, self::own_folders( $root ) );

		$findings = array();
		$seen     = 0;
		foreach ( $entries as $entry ) {
			if ( '.' === $entry || '..' === $entry || in_array( $entry, $never, true ) ) {
				continue;
			}
			$dir = $root . $entry;
			if ( ! is_dir( $dir ) || is_link( $dir ) ) {
				continue;
			}
			if ( ++$seen > self::MAX_DIRS ) {
				break;
			}
			$index = self::index_of( $dir );
			if ( '' === $index || self::is_separate_app( $dir ) ) {
				continue;
			}
			$shadowed = self::shadowed( $entry );
			if ( '' === $shadowed ) {
				continue;
			}
			$findings[] = self::finding( $entry, $dir, $index, $shadowed );
		}
		return $findings;
	}

	/**
	 * The folder WordPress' own `index.php` is served from — the site's address,
	 * which is ABSPATH unless WordPress lives in a subfolder of it.
	 *
	 * @return string Normalized, with a trailing slash.
	 */
	private static function web_root() {
		if ( ! function_exists( 'get_home_path' ) && defined( 'ABSPATH' ) && is_file( ABSPATH . 'wp-admin/includes/file.php' ) ) {
			require_once ABSPATH . 'wp-admin/includes/file.php';
		}
		$root = function_exists( 'get_home_path' ) ? (string) get_home_path() : '';
		if ( '' === $root || ! is_dir( $root ) ) {
			$root = ABSPATH;
		}
		return rtrim( str_replace( '\\', '/', $root ), '/' ) . '/';
	}

	/**
	 * Folders the site itself lives in, seen from the web root: WordPress'
	 * own folder when it is installed in a subfolder, and wherever the content
	 * and uploads folders were moved to.
	 *
	 * @param string $root Web root.
	 * @return array Top-level folder names.
	 */
	private static function own_folders( $root ) {
		$out = array();
		$own = array( ABSPATH );
		if ( defined( 'WP_CONTENT_DIR' ) ) {
			$own[] = WP_CONTENT_DIR;
		}
		if ( function_exists( 'wp_upload_dir' ) ) {
			$uploads = wp_upload_dir( null, false );
			if ( is_array( $uploads ) && ! empty( $uploads['basedir'] ) ) {
				$own[] = $uploads['basedir'];
			}
		}
		foreach ( $own as $path ) {
			$path = str_replace( '\\', '/', (string) $path );
			if ( 0 === strpos( $path, $root ) ) {
				$first = strtok( substr( $path, strlen( $root ) ), '/' );
				if ( false !== $first && '' !== $first ) {
					$out[] = $first;
				}
			}
		}
		return $out;
	}

	/**
	 * The index file a web server would serve for the folder, or ''.
	 *
	 * @param string $dir Folder.
	 * @return string
	 */
	private static function index_of( $dir ) {
		foreach ( self::INDEXES as $name ) {
			if ( is_file( $dir . '/' . $name ) ) {
				return $name;
			}
		}
		return '';
	}

	/**
	 * Whether the folder is an application of its own rather than a shadow.
	 *
	 * @param string $dir Folder.
	 * @return bool
	 */
	private static function is_separate_app( $dir ) {
		return is_file( $dir . '/wp-config.php' ) || is_file( $dir . '/wp-load.php' );
	}

	/**
	 * What WordPress answers at `/<name>/`, or '' when it answers nothing there.
	 *
	 * @param string $name Folder name.
	 * @return string A sentence naming what is shadowed.
	 */
	public static function shadowed( $name ) {
		$name = strtolower( (string) $name );
		if ( ! preg_match( '/^[a-z0-9][a-z0-9_.%-]{0,199}$/', $name ) ) {
			return '';
		}

		// The fixed first segment of the permalink structure (`/blog/%postname%/`),
		// and the bases WordPress answers under: every post behind them is shadowed.
		$structure = trim( (string) get_option( 'permalink_structure', '' ), '/' );
		$first     = strtok( $structure, '/' );
		if ( false !== $first && false === strpos( $first, '%' ) && strtolower( $first ) === $name ) {
			return sprintf( 'the permalink base /%s/, in front of every post', $name );
		}
		foreach ( array(
			'category_base' => 'category',
			'tag_base'      => 'tag',
		) as $option => $default ) {
			$base = trim( (string) get_option( $option, '' ), '/' );
			if ( strtolower( '' === $base ? $default : $base ) === $name ) {
				return sprintf( 'the %s archive base /%s/', $default, $name );
			}
		}
		$types = function_exists( 'get_post_types' ) ? (array) get_post_types( array( 'public' => true ), 'objects' ) : array();
		foreach ( $types as $type => $object ) {
			$slug = is_object( $object ) && isset( $object->rewrite['slug'] ) ? strtolower( trim( (string) $object->rewrite['slug'], '/' ) ) : '';
			if ( '' !== $slug && 'post' !== $type && 'page' !== $type && $slug === $name ) {
				return sprintf( 'the %s address base /%s/', $type, $name );
			}
		}

		// Only what WordPress answers at /<name>/ itself: a top-level page, and a
		// post when the structure is /%postname%/. A post under /2026/10/<name>/
		// is not shadowed by a folder called <name>.
		global $wpdb;
		if ( ! is_object( $wpdb ) ) {
			return '';
		}
		$names = '%postname%' === $structure ? array( 'page', 'post' ) : array( 'page' );
		$in    = implode( ', ', array_fill( 0, count( $names ), '%s' ) );
		// phpcs:ignore WordPress.DB.DirectDatabaseQuery.DirectQuery, WordPress.DB.DirectDatabaseQuery.NoCaching, WordPress.DB.PreparedSQLPlaceholders.UnfinishedPrepare, WordPress.DB.PreparedSQL.InterpolatedNotPrepared -- one indexed lookup per candidate folder; the IN list is placeholders.
		$row = $wpdb->get_row( $wpdb->prepare( "SELECT ID, post_title, post_type FROM {$wpdb->posts} WHERE post_name = %s AND post_status = 'publish' AND post_parent = 0 AND post_type IN ($in) LIMIT 1", array_merge( array( $name ), $names ) ) );
		if ( ! $row ) {
			return '';
		}
		return sprintf( 'the published %s "%s" (/%s/, ID %d)', $row->post_type, wp_strip_all_tags( (string) $row->post_title ), $name, (int) $row->ID );
	}

	/**
	 * The finding.
	 *
	 * @param string $name     Folder name.
	 * @param string $dir      Absolute folder.
	 * @param string $index    The index file's name.
	 * @param string $shadowed What it shadows.
	 * @return array
	 */
	private static function finding( $name, $dir, $index, $shadowed ) {
		$files   = array();
		$spam    = false;
		$entries = @scandir( $dir ); // phpcs:ignore WordPress.PHP.NoSilencedErrors.Discouraged
		foreach ( is_array( $entries ) ? $entries : array() as $entry ) {
			if ( '.' === $entry || '..' === $entry || ! is_file( $dir . '/' . $entry ) ) {
				continue;
			}
			if ( count( $files ) < 6 ) {
				$files[] = $entry;
			}
			$ext = strtolower( (string) pathinfo( $entry, PATHINFO_EXTENSION ) );
			if ( $entry !== $index && in_array( $ext, array( 'txt', 'html', 'htm' ), true )
				&& (int) @filesize( $dir . '/' . $entry ) >= self::SPAM_BYTES ) { // phpcs:ignore WordPress.PHP.NoSilencedErrors.Discouraged
				$spam = true;
			}
		}
		$head   = (string) @file_get_contents( $dir . '/' . $index, false, null, 0, self::INDEX_BYTES ); // phpcs:ignore WordPress.PHP.NoSilencedErrors.Discouraged, WordPress.WP.AlternativeFunctions.file_get_contents_file_get_contents
		$cloaks = false;
		if ( method_exists( __NAMESPACE__ . '\Rule_Set', 'check_pattern' ) ) {
			$pattern = Rule_Set::check_pattern( self::CLOAKING_CHECK );
			$cloaks  = '' !== $pattern && 1 === @preg_match( $pattern, $head ); // phpcs:ignore WordPress.PHP.NoSilencedErrors.Discouraged -- validated on store; a failure is a non-match.
		}
		$digest = @hash_file( 'sha256', $dir . '/' . $index ); // phpcs:ignore WordPress.PHP.NoSilencedErrors.Discouraged

		$finding = array(
			'type'     => 'shadow_dir',
			'id'       => self::ID,
			'severity' => $cloaks || $spam ? 'critical' : 'warning',
			'label'    => 'A folder in the web root takes over one of the site\'s own addresses',
			'path'     => self::relative( $dir . '/' . $index ),
			'line'     => 0,
			'excerpt'  => sprintf(
				'The server answers /%s/ from this folder instead of WordPress, shadowing %s.%s Files: %s',
				$name,
				$shadowed,
				$cloaks ? ' The index branches on a search engine\'s user agent.' : '',
				implode( ', ', $files )
			),
			'sha256'   => is_string( $digest ) && 64 === strlen( $digest ) ? strtolower( $digest ) : '',
		);
		if ( '' === $finding['sha256'] ) {
			$finding['sha256_note'] = 'unreadable';
		}
		return $finding;
	}

	/**
	 * A path relative to ABSPATH, or relative to the web root when WordPress
	 * lives in a subfolder of it (the scan-finding privacy posture).
	 *
	 * @param string $absolute Absolute path.
	 * @return string
	 */
	private static function relative( $absolute ) {
		$absolute = str_replace( '\\', '/', $absolute );
		foreach ( array( ABSPATH, self::web_root() ) as $base ) {
			$base = rtrim( str_replace( '\\', '/', $base ), '/' ) . '/';
			if ( 0 === strpos( $absolute, $base ) ) {
				return substr( $absolute, strlen( $base ) );
			}
		}
		return basename( dirname( $absolute ) ) . '/' . basename( $absolute );
	}
}
