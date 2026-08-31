<?php
/**
 * Turns an absolute file path into the *thing* that owns it — this plugin, that
 * theme, WordPress itself — plus the site-relative path the hub is allowed to
 * see.
 *
 * A trace is only useful once "wp-content/plugins/seo-thing/frontend.php" has
 * been read as "the SEO Thing plugin, version 3.1". That mapping is entirely a
 * matter of which root a path sits under, and the order the roots are tried in
 * is the whole of the logic: `wp-content/themes/child/functions.php` is under
 * the theme root *and* under `WP_CONTENT_DIR`, and only the most specific
 * answer is the right one.
 *
 * **Paths leave this site relative to ABSPATH, never absolute** — the same
 * privacy posture as a scan finding, and for the same reason: the hub has no
 * business learning a customer's server layout. A file outside ABSPATH entirely
 * (a Composer autoloader one directory up, a system include) is reported by
 * basename alone.
 *
 * Nothing here reads a file's *contents*. The whole feature is paths and line
 * numbers, which is deliberately weaker than `Scan\File_Reader`'s already
 * scan-gated read.
 *
 * The roots are injected rather than read from constants at call time, so the
 * classification can be exercised without a WordPress install (see
 * `tests/standalone/tracer_test.php`) and so `Trace_Manager` resolves each of
 * them exactly once per trace instead of once per file.
 *
 * @package JGMaintenance
 */

namespace JGMaintenance\Trace;

defined( 'ABSPATH' ) || exit;

/**
 * Classifies absolute file paths into components.
 */
class Attributor {

	/** Component types. Mirrored on the hub, which renders each differently. */
	const CORE        = 'core';
	const PLUGIN      = 'plugin';
	const MU_PLUGIN   = 'mu-plugin';
	const THEME       = 'theme';
	const CHILD_THEME = 'child-theme';
	const DROPIN      = 'dropin';
	const OTHER       = 'other';
	const EXTERNAL    = 'external';

	/**
	 * Slug every core file is reported under.
	 *
	 * Lowercase because it is a wire value the hub matches on, not prose.
	 */
	const CORE_SLUG = 'wordpress'; // phpcs:ignore WordPress.WP.CapitalPDangit.MisspelledInText -- a wire value, not prose.

	/**
	 * Normalized, trailing-slashed roots this class matches against.
	 *
	 * @var array<string,string>
	 */
	private $roots;

	/**
	 * Components seen so far, in the order they were first seen. Keyed by
	 * `type|slug`; the value is the index into self::$components.
	 *
	 * @var array<string,int>
	 */
	private $seen = array();

	/**
	 * The component table, in index order.
	 *
	 * @var array<int,array>
	 */
	private $components = array();

	/**
	 * `get_plugins()`, once per trace. Null until first needed.
	 *
	 * @var array|null
	 */
	private $plugins = null;

	/**
	 * Constructor.
	 *
	 * @param array $roots {
	 *     Absolute directory paths. Missing keys simply never match.
	 *
	 *     @type string $abspath    Site root.
	 *     @type string $content    WP_CONTENT_DIR.
	 *     @type string $plugins    WP_PLUGIN_DIR.
	 *     @type string $mu_plugins WPMU_PLUGIN_DIR.
	 *     @type string $themes     Theme root.
	 *     @type string $stylesheet Active stylesheet (child) directory.
	 *     @type string $template   Active template (parent) directory.
	 *     @type string $includes   ABSPATH . WPINC.
	 *     @type string $admin      ABSPATH . 'wp-admin'.
	 * }
	 */
	public function __construct( array $roots ) {
		$this->roots = array();
		foreach ( $roots as $key => $path ) {
			if ( ! is_string( $path ) || '' === $path ) {
				continue;
			}
			$this->roots[ $key ] = self::slashed( $path );
		}
	}

	/**
	 * Build an attributor from this site's own constants and active theme.
	 *
	 * Only ever called on the trigger request: `wp_get_theme()` is not something
	 * to touch from inside an output-buffer callback.
	 *
	 * @return Attributor
	 */
	public static function for_site() {
		$theme = function_exists( 'wp_get_theme' ) ? wp_get_theme() : null;

		return new self(
			array(
				'abspath'    => defined( 'ABSPATH' ) ? ABSPATH : '',
				'content'    => defined( 'WP_CONTENT_DIR' ) ? WP_CONTENT_DIR : '',
				'plugins'    => defined( 'WP_PLUGIN_DIR' ) ? WP_PLUGIN_DIR : '',
				'mu_plugins' => defined( 'WPMU_PLUGIN_DIR' ) ? WPMU_PLUGIN_DIR : '',
				'themes'     => function_exists( 'get_theme_root' ) ? get_theme_root() : '',
				'stylesheet' => $theme ? $theme->get_stylesheet_directory() : '',
				'template'   => $theme ? $theme->get_template_directory() : '',
				'includes'   => defined( 'ABSPATH' ) && defined( 'WPINC' ) ? ABSPATH . WPINC : '',
				'admin'      => defined( 'ABSPATH' ) ? ABSPATH . 'wp-admin' : '',
			)
		);
	}

	/**
	 * Which component owns one absolute file.
	 *
	 * Roots are tried most-specific first, because the general ones contain the
	 * specific ones: every plugin, theme and drop-in lives under
	 * `WP_CONTENT_DIR`, and all of that usually lives under ABSPATH.
	 *
	 * @param string $absolute Absolute path, as PHP reported it.
	 * @return array{type:string,slug:string,path:string} The component's type,
	 *         its slug (the name a plugin/theme is looked up by), and the path
	 *         to report — site-relative, or a bare basename when the file lives
	 *         outside the site.
	 */
	public function classify( $absolute ) {
		$path = self::normalize( (string) $absolute );

		if ( '' === $path ) {
			return $this->result( self::OTHER, '', '' );
		}

		// 1. Must-use plugins. Presence is activation there, so a file
		// directly in the directory is its own component.
		$under = $this->under( 'mu_plugins', $path );
		if ( null !== $under ) {
			return $this->result( self::MU_PLUGIN, self::first_segment( $under ), $path );
		}

		// 2. Ordinary plugins: the first segment is the slug, which for a
		// single-file plugin is the filename — the same convention
		// `Scan\Plugin_Census` and `Scan\Scan_Manager` already use.
		$under = $this->under( 'plugins', $path );
		if ( null !== $under ) {
			return $this->result( self::PLUGIN, self::first_segment( $under ), $path );
		}

		// 3. Themes. The active pair is named exactly, because "which of these
		// two is the child?" is the first thing anybody asks of a trace.
		if ( null !== $this->under( 'stylesheet', $path ) ) {
			$type = $this->has_child_theme() ? self::CHILD_THEME : self::THEME;
			return $this->result( $type, $this->basename_of( 'stylesheet' ), $path );
		}
		if ( null !== $this->under( 'template', $path ) ) {
			return $this->result( self::THEME, $this->basename_of( 'template' ), $path );
		}
		$under = $this->under( 'themes', $path );
		if ( null !== $under ) {
			return $this->result( self::THEME, self::first_segment( $under ), $path );
		}

		// 4. Drop-ins: a file *directly* in wp-content. `advanced-cache.php`,
		// `object-cache.php` and `db.php` all run before anything can list
		// them, which is exactly why they are worth naming separately.
		$under = $this->under( 'content', $path );
		if ( null !== $under && false === strpos( $under, '/' ) ) {
			return $this->result( self::DROPIN, $under, $path );
		}

		// 5. WordPress itself: wp-includes, wp-admin, and the loader files in
		// the site root. CORE_SLUG is a wire value the hub matches on, so it
		// stays lowercase.
		if ( null !== $this->under( 'includes', $path ) || null !== $this->under( 'admin', $path ) ) {
			return $this->result( self::CORE, self::CORE_SLUG, $path );
		}
		$under = $this->under( 'abspath', $path );
		if ( null !== $under && false === strpos( $under, '/' ) ) {
			return $this->result( self::CORE, self::CORE_SLUG, $path );
		}

		// 6. Everything else. Under ABSPATH it is *something* on this site we
		// have no name for; outside it, the hub gets a basename and nothing
		// that would describe the server's layout.
		if ( null !== $under ) {
			return $this->result( self::OTHER, self::first_segment( $under ), $path );
		}

		return array(
			'type' => self::EXTERNAL,
			'slug' => self::basename_of_path( $path ),
			'path' => self::basename_of_path( $path ),
		);
	}

	/**
	 * One row of the payload's `files` table, registering its component.
	 *
	 * The index a file has in that table is the one the traced request handed
	 * out, so callers append and never reorder — every region and every span
	 * points at it by number.
	 *
	 * @param string $absolute Absolute path.
	 * @return array{path:string,component:int}
	 */
	public function file( $absolute ) {
		$classified = $this->classify( $absolute );

		return array(
			'path'      => $classified['path'],
			'component' => $this->component_index( $classified['type'], $classified['slug'] ),
		);
	}

	/**
	 * The component table built up by self::file().
	 *
	 * @return array<int,array>
	 */
	public function components() {
		return $this->components;
	}

	/**
	 * Index of one component, describing it the first time it is seen.
	 *
	 * @param string $type Component type.
	 * @param string $slug Component slug.
	 * @return int
	 */
	private function component_index( $type, $slug ) {
		$key = $type . '|' . $slug;
		if ( isset( $this->seen[ $key ] ) ) {
			return $this->seen[ $key ];
		}

		$index              = count( $this->components );
		$this->components[] = $this->describe( $type, $slug );
		$this->seen[ $key ] = $index;

		return $index;
	}

	/**
	 * Name and version one component by the site's own account of it.
	 *
	 * Deliberately the same vocabulary `Client\Health_Collector::inventory()`
	 * uses, so the hub sees one naming scheme across the two payloads rather
	 * than having to reconcile "Twenty Twenty-Five" with "twentytwentyfive".
	 *
	 * @param string $type Component type.
	 * @param string $slug Component slug.
	 * @return array
	 */
	private function describe( $type, $slug ) {
		$component = array(
			'type'    => $type,
			'slug'    => $slug,
			'name'    => $slug,
			'version' => '',
		);

		if ( self::CORE === $type ) {
			$component['name']    = 'WordPress';
			$component['version'] = function_exists( 'get_bloginfo' ) ? (string) get_bloginfo( 'version' ) : '';
			return $component;
		}

		if ( self::PLUGIN === $type ) {
			$header = $this->plugin_header( $slug );
			if ( null !== $header ) {
				$component['name']    = isset( $header['data']['Name'] ) ? (string) $header['data']['Name'] : $slug;
				$component['version'] = isset( $header['data']['Version'] ) ? (string) $header['data']['Version'] : '';
				$component['active']  = function_exists( 'is_plugin_active' )
					? (bool) is_plugin_active( $header['file'] )
					: false;
			} else {
				$component['active'] = false;
			}
			return $component;
		}

		if ( self::THEME === $type || self::CHILD_THEME === $type ) {
			if ( function_exists( 'wp_get_theme' ) ) {
				$theme = wp_get_theme( $slug );
				if ( $theme && $theme->exists() ) {
					$component['name']    = (string) $theme->get( 'Name' );
					$component['version'] = (string) $theme->get( 'Version' );
				}
			}
			$component['active'] = function_exists( 'get_stylesheet' )
				&& ( get_stylesheet() === $slug || get_template() === $slug );
			return $component;
		}

		return $component;
	}

	/**
	 * The `get_plugins()` entry whose directory (or filename) is `$slug`.
	 *
	 * `wp-admin/includes/plugin.php` is required here and nowhere else: this
	 * only ever runs on the trigger request, never on the traced one.
	 *
	 * @param string $slug Plugin slug — its directory, or its filename for a
	 *                     single-file plugin.
	 * @return array{file:string,data:array}|null
	 */
	private function plugin_header( $slug ) {
		if ( null === $this->plugins ) {
			if ( ! function_exists( 'get_plugins' ) ) {
				if ( ! defined( 'ABSPATH' ) || ! file_exists( ABSPATH . 'wp-admin/includes/plugin.php' ) ) {
					$this->plugins = array();
					return null;
				}
				require_once ABSPATH . 'wp-admin/includes/plugin.php';
			}
			$this->plugins = (array) get_plugins();
		}

		foreach ( $this->plugins as $file => $data ) {
			$directory = dirname( (string) $file );
			if ( $slug === $directory || ( '.' === $directory && $slug === $file ) ) {
				return array(
					'file' => (string) $file,
					'data' => (array) $data,
				);
			}
		}

		return null;
	}

	/**
	 * A path relative to ABSPATH, or the path itself when it lives outside.
	 *
	 * @param string $absolute Absolute path.
	 * @return string
	 */
	public function site_path( $absolute ) {
		$path  = self::normalize( (string) $absolute );
		$under = $this->under( 'abspath', $path );
		return null === $under ? $path : $under;
	}

	/**
	 * Whether the active theme is a child of another.
	 *
	 * @return bool
	 */
	private function has_child_theme() {
		return isset( $this->roots['stylesheet'], $this->roots['template'] )
			&& $this->roots['stylesheet'] !== $this->roots['template'];
	}

	/**
	 * Assemble one classification result.
	 *
	 * @param string $type     Component type.
	 * @param string $slug     Component slug.
	 * @param string $absolute Normalized absolute path.
	 * @return array{type:string,slug:string,path:string}
	 */
	private function result( $type, $slug, $absolute ) {
		return array(
			'type' => $type,
			'slug' => $slug,
			'path' => $this->site_path( $absolute ),
		);
	}

	/**
	 * The part of `$path` below one named root, or null if it is not under it.
	 *
	 * @param string $key  Root key.
	 * @param string $path Normalized absolute path.
	 * @return string|null
	 */
	private function under( $key, $path ) {
		if ( ! isset( $this->roots[ $key ] ) ) {
			return null;
		}
		$root = $this->roots[ $key ];
		if ( 0 !== strpos( $path, $root ) ) {
			return null;
		}
		return substr( $path, strlen( $root ) );
	}

	/**
	 * The basename of one named root.
	 *
	 * @param string $key Root key.
	 * @return string
	 */
	private function basename_of( $key ) {
		return isset( $this->roots[ $key ] ) ? self::basename_of_path( $this->roots[ $key ] ) : '';
	}

	/**
	 * Last path segment of a (possibly trailing-slashed) path.
	 *
	 * @param string $path Path.
	 * @return string
	 */
	private static function basename_of_path( $path ) {
		$path = rtrim( (string) $path, '/' );
		$cut  = strrpos( $path, '/' );
		return false === $cut ? $path : substr( $path, $cut + 1 );
	}

	/**
	 * First segment of a relative path — a directory name, or the filename when
	 * there is no directory.
	 *
	 * @param string $relative Relative path.
	 * @return string
	 */
	private static function first_segment( $relative ) {
		$relative = ltrim( (string) $relative, '/' );
		$cut      = strpos( $relative, '/' );
		return false === $cut ? $relative : substr( $relative, 0, $cut );
	}

	/**
	 * Forward slashes, no duplicate separators.
	 *
	 * Hand-rolled rather than `wp_normalize_path()` so this class stays usable
	 * from the standalone harness, which loads no WordPress at all.
	 *
	 * @param string $path Path.
	 * @return string
	 */
	private static function normalize( $path ) {
		$path = str_replace( '\\', '/', (string) $path );
		return (string) preg_replace( '#(?<=.)/+#', '/', $path );
	}

	/**
	 * Normalized and trailing-slashed.
	 *
	 * @param string $path Path.
	 * @return string
	 */
	private static function slashed( $path ) {
		return rtrim( self::normalize( $path ), '/' ) . '/';
	}
}
