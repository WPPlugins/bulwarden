<?php
/**
 * Counts the plugins on disk and reports where WordPress' own list disagrees.
 *
 * @package JGMaintenance
 */

namespace JGMaintenance\Scan;

defined( 'ABSPATH' ) || exit;

/**
 * Counts the plugins on disk and reports where WordPress' own list disagrees.
 *
 * An independent count of the plugins on disk, taken without asking WordPress —
 * and compared against the answer WordPress gives.
 *
 * **Why this exists.** Every other part of this plugin learns what is installed
 * by calling `get_plugins()`, and a compromised site is exactly the situation in
 * which that answer cannot be trusted. `get_plugins()` memoises its result in
 * the object cache (`wp_cache_get( 'plugins', 'plugins' )`) *before* it ever
 * looks at the filesystem, so any code that runs earlier in the request — an
 * mu-plugin, or the malicious plugin itself, loading at `plugins_loaded` — can
 * seed that key with a list it has removed itself from. Every consumer
 * downstream then agrees the plugin is not installed: the Plugins screen, the
 * health inventory this plugin sends the hub, and `Checksum_Verifier`, which
 * only verifies the plugins `get_plugins()` named and so never hashes a single
 * file of the one that is hiding.
 *
 * The census reads `WP_PLUGIN_DIR` itself, walking it the way core's
 * `get_plugins()` walks it and parsing headers the way core's `get_file_data()`
 * parses them, and reports the difference. Two shapes of difference are worth an
 * operator's time:
 *
 * - **`plugin_hidden`** — a plugin header on disk that WordPress' list does not
 *   mention. This is cache poisoning, the case above.
 * - **`plugin_active_unlisted`** — a file in `active_plugins` that exists on disk
 *   but declares no plugin header at all. WordPress includes it on every single
 *   request and nothing anywhere lists it, because `get_plugins()` skips a file
 *   with an empty `Name`. Stripping the header is the cheaper way to do the same
 *   thing and needs no early-running code at all.
 *
 * **The second opinion is what keeps this honest.** A discrepancy is only
 * reported after the `plugins` cache key is dropped and `get_plugins()` is asked
 * again: core reading disk uncached is the arbiter. A file this class calls a
 * plugin that core *still* declines to list after that is a disagreement between
 * two header parsers, not evidence about the site, and is dropped silently — a
 * scanner that reports its own bugs as break-ins stops being read. What is left
 * is precisely "the list WordPress handed out disagrees with the list WordPress
 * builds from disk", which nothing legitimate does.
 *
 * The remaining way to falsify the list — patching `wp-admin/includes/plugin.php`
 * itself — is not this class's job and does not need to be: that file is core,
 * and `Checksum_Verifier` hashes it against wordpress.org every scan.
 *
 * **Must-use plugins are a different problem with the same shape.** There is no
 * cache to poison — `get_mu_plugins()` is uncached, unfiltered, and lists even a
 * file with no header (under its own filename). What makes `mu-plugins` the
 * favourite place to put planted code is the loader instead: `wp_get_mu_plugins()`
 * `include_once`s **every `.php` file directly in the directory**, so presence
 * *is* activation. No `active_plugins` row is written, no admin action is
 * needed, wordpress.org publishes no checksums to verify any of it against, and
 * the WordPress admin offers no way to deactivate one. So this class reports
 * every must-use plugin it finds, as `info` — nothing else in this product has
 * ever mentioned them, and code that runs on every request with no record an
 * administrator can see is worth an operator's eyes even when it is fine.
 *
 * Two of them are louder than that:
 *
 * - **`mu_plugin_hidden`** — a file the loader runs that `get_mu_plugins()` does
 *   not list. Core hides one case by size alone: an `index.php` of 30 bytes or
 *   less is dropped from the list as "silence is golden", and `<?php include"x";`
 *   is eighteen. So the exemption is re-derived from what the file *does*
 *   (`is_inert()`) rather than from how big it is.
 * - **`mu_plugin_dotfile`** — `wp_get_mu_plugins()` has no dotfile skip (it does
 *   not need one; `.` and `..` do not end in `.php`), so a `.hidden.php` here is
 *   executed on every request while staying out of a plain directory listing.
 *
 * **And a list can be true and still not be what the administrator sees.**
 * `get_plugins()` is not what the Plugins screen renders: the screen renders
 * `apply_filters( 'all_plugins', get_plugins() )`, and the Must-Use and Drop-ins
 * tabs appear only if `show_advanced_plugins` lets them. Both are ordinary
 * filters, so both are reported as **`info`** rather than as evidence —
 * white-label plugins remove rows from the Plugins screen on purpose, and
 * managed hosts hide the Must-Use tab to keep their own platform code out of a
 * customer's way. Grading either louder would have the hub announce "Malware
 * found" over a white-labelled site, which is the exact failure `INTEGRITY_IDS`
 * exists to prevent. `info` keeps them off the alert path (`alert_kind()` only
 * considers critical and warning) while still putting them, and the names of
 * whatever they conceal, in front of an operator.
 */
class Plugin_Census {

	/**
	 * Bytes read from a plugin file when looking for its header. Must stay equal
	 * to what `get_file_data()` reads (`8 * KB_IN_BYTES`): a header pushed past
	 * that boundary is invisible to core, so it must be invisible here too, or
	 * every plugin with a long licence preamble becomes a critical finding.
	 */
	const HEADER_BYTES = 8192;

	/**
	 * Largest file `is_inert()` will tokenize. Anything bigger is not exempted —
	 * "too large to be sure it does nothing" must read as *does something*, since
	 * the exemption is what keeps a finding quiet.
	 */
	const INERT_MAX_BYTES = 65536;

	/**
	 * Take the census and diff it against what WordPress reports.
	 *
	 * @return array {
	 *     @type array $plugins  Plugin file => { name, version }, read from disk.
	 *     @type array $findings Scan findings for the discrepancies.
	 * }
	 */
	public static function take() {
		require_once ABSPATH . 'wp-admin/includes/plugin.php';

		$disk = self::read_disk();
		$raw  = get_plugins();

		return array(
			'plugins'  => $disk,
			'findings' => array_merge(
				self::plugin_findings( $disk, $raw ),
				self::mu_plugin_findings(),
				self::screen_findings( $raw )
			),
		);
	}

	/**
	 * Where the plugin directory and WordPress' list of it disagree.
	 *
	 * @param array $disk Census result.
	 * @param array $raw  `get_plugins()` as WordPress answered it.
	 * @return array
	 */
	private static function plugin_findings( array $disk, array $raw ) {
		$reported = self::versions( $raw );

		$hidden = array_diff_key( $disk, $reported );
		$silent = self::active_without_header( $disk, $reported );

		if ( empty( $hidden ) && empty( $silent ) ) {
			return array();
		}

		// Second opinion: make core rebuild the list from disk and ask again. The
		// `plugins` group is non-persistent (core registers it in
		// `wp_start_object_cache()`), so this drops a per-request memo, not
		// anything another request is relying on.
		wp_cache_delete( 'plugins', 'plugins' );
		$fresh = self::versions( get_plugins() );

		$findings = array();

		foreach ( $hidden as $file => $header ) {
			if ( ! isset( $fresh[ $file ] ) ) {
				// Core, reading disk with no cache in the way, still does not call
				// this a plugin. Our parser is the outlier — say nothing.
				continue;
			}
			$findings[] = array(
				'type'     => 'plugin_hidden',
				'id'       => 'plugin_hidden',
				'severity' => 'critical',
				// Names the category, not this plugin: the hub groups findings by
				// `id` and titles each group with one label.
				'label'    => 'A plugin installed on this site is missing from the plugin list WordPress reports',
				'path'     => self::site_path( $file ),
				'line'     => 0,
				// What the file says it is — the name and version an operator will
				// look for on the Plugins screen and not find.
				'excerpt'  => self::identity( $header ),
			);
		}

		foreach ( $silent as $file ) {
			if ( isset( $fresh[ $file ] ) ) {
				continue; // Listed once the cache was out of the way; not header-less.
			}
			$findings[] = array(
				'type'     => 'plugin_active_unlisted',
				'id'       => 'plugin_active_unlisted',
				'severity' => 'critical',
				'label'    => 'WordPress loads this file on every request, but it declares no plugin so nothing lists it',
				'path'     => self::site_path( $file ),
				'line'     => 0,
				'excerpt'  => '',
			);
		}

		return $findings;
	}

	/**
	 * Walk `WP_PLUGIN_DIR` and return every file that carries a plugin header.
	 *
	 * Deliberately mirrors core's `get_plugins()` traversal rather than improving
	 * on it — files directly in the plugin root and one level down inside each
	 * directory, `.php` only, dotfiles skipped, no deeper recursion. A traversal
	 * that finds *more* than core would produces differences that are ours, not
	 * the site's, and every one of them would be reported as a break-in.
	 *
	 * @return array Plugin file (`slug/file.php` or `file.php`) => { name, version }.
	 */
	private static function read_disk() {
		$root  = wp_normalize_path( untrailingslashit( WP_PLUGIN_DIR ) );
		$found = array();

		$handle = @opendir( $root ); // phpcs:ignore WordPress.PHP.NoSilencedErrors.Discouraged, WordPress.WP.AlternativeFunctions.directory_opendir
		if ( ! $handle ) {
			return $found;
		}

		// Assignment-in-condition is the idiomatic readdir() loop.
		while ( false !== ( $entry = readdir( $handle ) ) ) { // phpcs:ignore WordPress.CodeAnalysis.AssignmentInCondition.FoundInWhileCondition, Generic.CodeAnalysis.AssignmentInCondition.FoundInWhileCondition, WordPress.WP.AlternativeFunctions.directory_readdir
			if ( '' === $entry || '.' === $entry[0] ) {
				continue;
			}
			$path = $root . '/' . $entry;

			if ( is_dir( $path ) ) {
				$sub = @opendir( $path ); // phpcs:ignore WordPress.PHP.NoSilencedErrors.Discouraged, WordPress.WP.AlternativeFunctions.directory_opendir
				if ( ! $sub ) {
					continue;
				}
				while ( false !== ( $child = readdir( $sub ) ) ) { // phpcs:ignore WordPress.CodeAnalysis.AssignmentInCondition.FoundInWhileCondition, Generic.CodeAnalysis.AssignmentInCondition.FoundInWhileCondition, WordPress.WP.AlternativeFunctions.directory_readdir
					if ( '' === $child || '.' === $child[0] || ! self::is_php( $child ) ) {
						continue;
					}
					$header = self::read_header( $path . '/' . $child );
					if ( null !== $header ) {
						$found[ $entry . '/' . $child ] = $header;
					}
				}
				closedir( $sub ); // phpcs:ignore WordPress.WP.AlternativeFunctions.directory_closedir
				continue;
			}

			if ( self::is_php( $entry ) ) {
				$header = self::read_header( $path );
				if ( null !== $header ) {
					$found[ $entry ] = $header;
				}
			}
		}
		closedir( $handle ); // phpcs:ignore WordPress.WP.AlternativeFunctions.directory_closedir

		return $found;
	}

	/**
	 * Whether a filename is one core would treat as a plugin candidate.
	 *
	 * Case-sensitive, because core's own `str_ends_with( $file, '.php' )` is:
	 * a `Plugin.PHP` that core ignores must be ignored here as well.
	 *
	 * @param string $name Filename.
	 * @return bool
	 */
	private static function is_php( $name ) {
		return '.php' === substr( $name, -4 );
	}

	/**
	 * A file's plugin header, or null if it has none (which is what makes core
	 * leave it out of `get_plugins()`).
	 *
	 * @param string $path Absolute path.
	 * @return array|null { name, version }
	 */
	private static function read_header( $path ) {
		if ( ! is_file( $path ) || ! is_readable( $path ) ) {
			return null; // `get_plugins()` skips an unreadable file too.
		}

		$handle = @fopen( $path, 'r' ); // phpcs:ignore WordPress.PHP.NoSilencedErrors.Discouraged, WordPress.WP.AlternativeFunctions.file_system_operations_fopen
		if ( ! $handle ) {
			return null;
		}
		$data = fread( $handle, self::HEADER_BYTES ); // phpcs:ignore WordPress.WP.AlternativeFunctions.file_system_operations_fread
		fclose( $handle ); // phpcs:ignore WordPress.WP.AlternativeFunctions.file_system_operations_fclose

		if ( false === $data || '' === $data ) {
			return null;
		}

		// `get_file_data()` normalizes line endings before matching and so must
		// this: a file saved with CR-only endings is otherwise one long line, and
		// the end-of-line anchor in the header pattern never matches.
		$data = str_replace( "\r", "\n", $data );

		$name = self::header_value( $data, 'Plugin Name' );
		if ( '' === $name ) {
			return null;
		}

		return array(
			'name'    => $name,
			'version' => self::header_value( $data, 'Version' ),
		);
	}

	/**
	 * One header field, extracted exactly as `get_file_data()` extracts it.
	 *
	 * The pattern and the trailing cleanup are core's, copied rather than
	 * approximated: this class exists to compare its answer with core's, and a
	 * parser that differs in the corners is a false-positive generator.
	 *
	 * @param string $data  Normalized header bytes.
	 * @param string $field Header name, e.g. `Plugin Name`.
	 * @return string Value, or '' when absent.
	 */
	private static function header_value( $data, $field ) {
		$pattern = '/^(?:[ \t]*<\?php)?[ \t\/*#@]*' . preg_quote( $field, '/' ) . ':(.*)$/mi';
		if ( ! preg_match( $pattern, $data, $match ) || empty( $match[1] ) ) {
			return '';
		}
		return trim( preg_replace( '/\s*(?:\*\/|\?>).*/', '', $match[1] ) );
	}

	/**
	 * A `get_plugins()` result flattened to plugin file => version.
	 *
	 * The first read of it is taken without clearing the cache, on purpose — a
	 * poisoned list is the thing being looked for, and refreshing it before
	 * reading would hide exactly what this class is here to see.
	 *
	 * @param array $raw `get_plugins()` result.
	 * @return array
	 */
	private static function versions( array $raw ) {
		$listed = array();
		foreach ( $raw as $file => $data ) {
			$listed[ (string) $file ] = isset( $data['Version'] ) ? (string) $data['Version'] : '';
		}
		return $listed;
	}

	/**
	 * Every must-use plugin on this site: what WordPress will run, married to
	 * what `get_mu_plugins()` says about it.
	 *
	 * Public because the health snapshot reports the same list
	 * (`Client\Health_Collector::inventory()`) — the scan and the inventory must
	 * not enumerate `mu-plugins` twice and drift, since the whole value of the
	 * pair is that a finding and an inventory row describe the same file.
	 *
	 * `name` is deliberately `''` for a file with no plugin header rather than
	 * the filename `get_mu_plugins()` substitutes there: a consumer has to be
	 * able to tell "this is what it calls itself" from "it calls itself
	 * nothing", and a name echoing the path is not a name.
	 *
	 * @return array List of { file, name, version, listed, size, modified }.
	 */
	public static function mu_plugins() {
		if ( ! defined( 'WPMU_PLUGIN_DIR' ) || ! is_dir( WPMU_PLUGIN_DIR ) ) {
			return array();
		}

		$root   = wp_normalize_path( untrailingslashit( WPMU_PLUGIN_DIR ) );
		$listed = self::mu_listed();
		$out    = array();

		foreach ( self::mu_loaded( $root ) as $file ) {
			$path = $root . '/' . $file;
			$data = isset( $listed[ $file ] ) ? $listed[ $file ] : array();
			$name = isset( $data['Name'] ) ? (string) $data['Name'] : '';

			$out[] = array(
				'file'     => $file,
				'name'     => ( '' === $name || $name === $file ) ? '' : $name,
				'version'  => isset( $data['Version'] ) ? (string) $data['Version'] : '',
				'listed'   => isset( $listed[ $file ] ),
				'size'     => (int) @filesize( $path ), // phpcs:ignore WordPress.PHP.NoSilencedErrors.Discouraged
				// The most useful single fact about a must-use plugin: nothing
				// installs one, so "this appeared on Tuesday" is worth knowing.
				'modified' => (int) @filemtime( $path ), // phpcs:ignore WordPress.PHP.NoSilencedErrors.Discouraged
			);
		}

		return $out;
	}

	/**
	 * Every must-use plugin, and the two ways one can be running without being
	 * shown.
	 *
	 * Nothing here is verified against wordpress.org — a must-use plugin is
	 * bespoke by definition and publishes no checksums — but everything here is
	 * still pattern-scanned by Layer B, which walks `wp-content` like any other
	 * directory. What this adds is the list itself: presence is activation, and
	 * an administrator has no screen that offers to turn any of it off.
	 *
	 * @return array
	 */
	private static function mu_plugin_findings() {
		$mu = self::mu_plugins();
		if ( empty( $mu ) ) {
			return array();
		}

		$root     = wp_normalize_path( untrailingslashit( WPMU_PLUGIN_DIR ) );
		$findings = array();

		foreach ( $mu as $entry ) {
			$file = $entry['file'];
			$path = $root . '/' . $file;

			// The safe-boot file this build wrote, byte for byte. Anything else
			// of that name is graded like every other must-use plugin.
			if ( class_exists( \JGMaintenance\Support\Safe_Boot::class )
				&& \JGMaintenance\Support\Safe_Boot::FILE === $file
				&& \JGMaintenance\Support\Safe_Boot::is_ours( $path ) ) {
				continue;
			}

			if ( ! $entry['listed'] ) {
				if ( ! is_readable( $path ) ) {
					// `include_once` cannot run it either, and we cannot read it
					// to say what it is. A broken file, not a hidden one.
					continue;
				}
				if ( self::is_inert( $path ) ) {
					continue; // The "silence is golden" index.php core drops by size.
				}
				$findings[] = array(
					'type'     => 'mu_plugin_hidden',
					'id'       => 'mu_plugin_hidden',
					'severity' => 'critical',
					'label'    => 'WordPress runs this file on every request and leaves it out of the must-use plugin list',
					'path'     => self::mu_site_path( $file ),
					'line'     => 0,
					'excerpt'  => '',
				);
				continue;
			}

			if ( '.' === $file[0] ) {
				$findings[] = self::dotfile_finding( $file );
				continue;
			}

			$findings[] = array(
				'type'     => 'info',
				'id'       => 'mu_plugin',
				'severity' => 'info',
				'label'    => 'A must-use plugin: code that runs on every request and cannot be deactivated from the WordPress admin',
				'path'     => self::mu_site_path( $file ),
				'line'     => 0,
				'excerpt'  => self::mu_identity( $entry ),
			);
		}

		return $findings;
	}

	/**
	 * A must-use plugin whose name starts with a dot.
	 *
	 * `wp_get_mu_plugins()` includes it anyway — it has no dotfile skip, and does
	 * not need one, since `.` and `..` do not end in `.php`. Two very different
	 * things land here, so they are graded apart: `._name.php` is the resource
	 * fork a Mac leaves behind when files are copied over SMB, junk that core
	 * will nonetheless try to execute, while any other dot-name is a file
	 * deliberately kept out of a directory listing that WordPress runs on every
	 * request.
	 *
	 * @param string $file Filename within the mu-plugins directory.
	 * @return array
	 */
	private static function dotfile_finding( $file ) {
		if ( 0 === strpos( $file, '._' ) ) {
			return array(
				'type'     => 'info',
				'id'       => 'mu_plugin_resource_fork',
				'severity' => 'info',
				'label'    => 'A macOS resource-fork file that WordPress tries to run as a must-use plugin (harmless, but it should not be there)',
				'path'     => self::mu_site_path( $file ),
				'line'     => 0,
				'excerpt'  => '',
			);
		}

		return array(
			'type'     => 'mu_plugin_dotfile',
			'id'       => 'mu_plugin_dotfile',
			'severity' => 'warning',
			'label'    => 'A must-use plugin named to stay out of directory listings, which WordPress runs on every request',
			'path'     => self::mu_site_path( $file ),
			'line'     => 0,
			'excerpt'  => '',
		);
	}

	/**
	 * Files `wp_get_mu_plugins()` will `include_once` — every `.php` directly in
	 * the directory, dotfiles included, no recursion.
	 *
	 * Mirrors core, for the same reason `read_disk()` does — with one guard core
	 * lacks: a *directory* called something`.php` is handed to `include_once` by
	 * core and simply fails, and calling that a hidden must-use plugin would be
	 * reporting a curiosity as a break-in. A file one level down
	 * (`mu-plugins/vendor/thing.php`) is not loaded by core and so is not counted
	 * here either: loading it is the job of a depth-one loader, which is a normal
	 * and common way to organise must-use code.
	 *
	 * Public because `Scan\Install_Watch` watches the same directory for
	 * arrivals: what counts as a must-use plugin is "what core `include_once`s",
	 * and two answers to that would eventually disagree — one about a file
	 * appearing, the other about the same file being hidden.
	 *
	 * @param string $root Normalized mu-plugins directory.
	 * @return array Filenames.
	 */
	public static function mu_loaded( $root ) {
		$files = array();

		$handle = @opendir( $root ); // phpcs:ignore WordPress.PHP.NoSilencedErrors.Discouraged, WordPress.WP.AlternativeFunctions.directory_opendir
		if ( ! $handle ) {
			return $files;
		}
		while ( false !== ( $entry = readdir( $handle ) ) ) { // phpcs:ignore WordPress.CodeAnalysis.AssignmentInCondition.FoundInWhileCondition, Generic.CodeAnalysis.AssignmentInCondition.FoundInWhileCondition, WordPress.WP.AlternativeFunctions.directory_readdir
			if ( self::is_php( $entry ) && is_file( $root . '/' . $entry ) ) {
				$files[] = $entry;
			}
		}
		closedir( $handle ); // phpcs:ignore WordPress.WP.AlternativeFunctions.directory_closedir

		sort( $files );

		return $files;
	}

	/**
	 * What `get_mu_plugins()` shows: filename => plugin data.
	 *
	 * No cache to work around and no filter to defeat, unlike `get_plugins()` —
	 * the only files it drops are ones it cannot read and an `index.php` of 30
	 * bytes or less.
	 *
	 * @return array
	 */
	private static function mu_listed() {
		$listed = array();
		foreach ( get_mu_plugins() as $file => $data ) {
			$listed[ (string) $file ] = is_array( $data ) ? $data : array();
		}
		return $listed;
	}

	/**
	 * Whether a file contains no executable statement at all — only an opening
	 * tag, comments and whitespace.
	 *
	 * This re-derives core's "silence is golden" exemption from what the file
	 * does instead of from its size. Core drops `index.php` from the must-use
	 * list whenever it is 30 bytes or less, and `<?php include"x";` is eighteen
	 * of them, so size alone is a gap somebody can fit planted code through. A file
	 * that cannot be read or tokenized is **not** inert: the exemption has to
	 * fail towards reporting.
	 *
	 * @param string $path Absolute path.
	 * @return bool
	 */
	private static function is_inert( $path ) {
		$size = @filesize( $path ); // phpcs:ignore WordPress.PHP.NoSilencedErrors.Discouraged
		if ( false === $size || $size > self::INERT_MAX_BYTES ) {
			return false;
		}

		$source = @file_get_contents( $path ); // phpcs:ignore WordPress.PHP.NoSilencedErrors.Discouraged, WordPress.WP.AlternativeFunctions.file_get_contents_file_get_contents
		if ( false === $source ) {
			return false;
		}

		$tokens = @token_get_all( $source ); // phpcs:ignore WordPress.PHP.NoSilencedErrors.Discouraged
		if ( ! is_array( $tokens ) ) {
			return false;
		}

		$quiet = array( T_OPEN_TAG, T_CLOSE_TAG, T_WHITESPACE, T_COMMENT, T_DOC_COMMENT );

		foreach ( $tokens as $token ) {
			if ( ! is_array( $token ) ) {
				return false; // A bare `;` or `(` is already a statement.
			}
			if ( T_INLINE_HTML === $token[0] ) {
				// Text outside the PHP tags is output, and output is not nothing —
				// unless it is only whitespace, which is what a trailing newline is.
				if ( '' === trim( $token[1] ) ) {
					continue;
				}
				return false;
			}
			if ( ! in_array( $token[0], $quiet, true ) ) {
				return false;
			}
		}

		return true;
	}

	/**
	 * Where the list WordPress builds and the list it *shows an administrator*
	 * part company.
	 *
	 * Neither of these is `get_plugins()` lying — both are documented filters
	 * doing exactly what they are for, which is why both are informational. What
	 * they change is who can see what, and that is worth reporting to the one
	 * person looking at the site from outside it.
	 *
	 * @param array $raw `get_plugins()` as WordPress answered it.
	 * @return array
	 */
	private static function screen_findings( array $raw ) {
		$findings = array();

		// The Plugins screen renders `apply_filters( 'all_plugins', … )`, not
		// `get_plugins()` — so a row removed here is gone from the administrator's
		// screen while every API on the site still reports the plugin, which is
		// the opposite way round from `plugin_hidden` and needs saying differently.
		if ( has_filter( 'all_plugins' ) ) {
			$shown = self::filtered( 'all_plugins', $raw );
			if ( is_array( $shown ) ) {
				foreach ( array_diff_key( $raw, $shown ) as $file => $data ) {
					$findings[] = array(
						'type'     => 'info',
						'id'       => 'plugin_list_filtered',
						'severity' => 'info',
						'label'    => 'Something removes this plugin from the Plugins screen, so an administrator on the site cannot see it',
						'path'     => self::site_path( (string) $file ),
						'line'     => 0,
						'excerpt'  => self::identity(
							array(
								'name'    => isset( $data['Name'] ) ? (string) $data['Name'] : (string) $file,
								'version' => isset( $data['Version'] ) ? (string) $data['Version'] : '',
							)
						),
					);
				}
			}
		}

		if ( has_filter( 'show_advanced_plugins' ) ) {
			$hidden = array();
			foreach ( array(
				'mustuse' => 'Must-Use',
				'dropins' => 'Drop-ins',
			) as $context => $tab ) {
				if ( false === self::filtered( 'show_advanced_plugins', true, $context ) ) {
					$hidden[] = $tab;
				}
			}
			// One finding however many tabs are hidden, because the hub derives a
			// finding's anchor from its id, path and line — and a tab has no path,
			// so two of these would be one DOM id claimed by two rows.
			if ( ! empty( $hidden ) ) {
				$findings[] = array(
					'type'     => 'info',
					'id'       => 'plugin_screen_hidden',
					'severity' => 'info',
					'label'    => 'A whole tab of the Plugins screen is hidden, so an administrator on the site cannot see what it lists',
					'path'     => '',
					'line'     => 0,
					'excerpt'  => implode( ' and ', $hidden ) . ( 1 === count( $hidden ) ? ' tab' : ' tabs' ),
				);
			}
		}

		return $findings;
	}

	/**
	 * Apply a filter without letting a third party's handler take the scan down
	 * with it.
	 *
	 * These two hooks are normally only fired inside wp-admin, and a scan runs in
	 * wp-cron. A handler that assumes otherwise is a bug in *that* plugin, but
	 * the cost of it landing here would be a whole malware scan reported as
	 * failed, so the result is simply discarded instead.
	 *
	 * @param string     $hook    Filter name.
	 * @param mixed      $value   Value to filter.
	 * @param mixed|null $context Optional second argument.
	 * @return mixed Filtered value, or null if the handler threw.
	 */
	private static function filtered( $hook, $value, $context = null ) {
		try {
			// phpcs:disable WordPress.NamingConventions.PrefixAllGlobals.DynamicHooknameFound -- Not our hooks to name: these are core's `all_plugins` and `show_advanced_plugins`, re-applied here to observe what the Plugins screen would be shown.
			return null === $context
				? apply_filters( $hook, $value )
				: apply_filters( $hook, $value, $context );
			// phpcs:enable WordPress.NamingConventions.PrefixAllGlobals.DynamicHooknameFound
		} catch ( \Throwable $e ) {
			return null;
		}
	}

	/**
	 * A must-use plugin file's path relative to the site root.
	 *
	 * @param string $file Filename within the mu-plugins directory.
	 * @return string
	 */
	private static function mu_site_path( $file ) {
		$root     = trailingslashit( wp_normalize_path( ABSPATH ) );
		$absolute = wp_normalize_path( untrailingslashit( WPMU_PLUGIN_DIR ) ) . '/' . $file;

		return 0 === strpos( $absolute, $root ) ? substr( $absolute, strlen( $root ) ) : $absolute;
	}

	/**
	 * What a must-use plugin says it is, for a finding's excerpt.
	 *
	 * A file with no header has no name to print — `get_mu_plugins()` fills that
	 * gap with the filename, which as an excerpt would only repeat the path
	 * rendered directly above it — so that case says what is true of the file
	 * instead.
	 *
	 * @param array $entry `mu_plugins()` entry.
	 * @return string
	 */
	private static function mu_identity( array $entry ) {
		if ( '' === $entry['name'] ) {
			return 'No plugin header; WordPress lists this one under its filename.';
		}

		$identity = 'Plugin Name: ' . $entry['name'];
		if ( '' !== $entry['version'] ) {
			$identity .= "\nVersion: " . $entry['version'];
		}
		return $identity;
	}

	/**
	 * Active plugin files that exist on disk but carry no plugin header — so
	 * WordPress includes them every request while listing them nowhere.
	 *
	 * A file that is *missing* from disk is not one of these: an entry left in
	 * `active_plugins` for a plugin someone deleted over FTP is untidy and
	 * completely ordinary, and reporting it as malware would bury the real thing.
	 *
	 * @param array $disk     Census result.
	 * @param array $reported `get_plugins()` result.
	 * @return array Plugin files.
	 */
	private static function active_without_header( array $disk, array $reported ) {
		$root  = wp_normalize_path( untrailingslashit( WP_PLUGIN_DIR ) );
		$found = array();

		foreach ( self::active_files() as $file ) {
			if ( isset( $disk[ $file ] ) || isset( $reported[ $file ] ) ) {
				continue;
			}
			// `active_plugins` is written by core, but it is still a stored value
			// naming a path to include — refuse a traversal rather than stat it.
			if ( 0 !== validate_file( $file ) ) {
				continue;
			}
			if ( is_file( $root . '/' . $file ) ) {
				$found[] = $file;
			}
		}

		return $found;
	}

	/**
	 * Every plugin file WordPress will load: the site's own active list, plus the
	 * network-activated ones on multisite.
	 *
	 * @return array
	 */
	private static function active_files() {
		$active = array_map( 'strval', (array) get_option( 'active_plugins', array() ) );

		if ( is_multisite() ) {
			$network = array_keys( (array) get_site_option( 'active_sitewide_plugins', array() ) );
			$active  = array_merge( $active, array_map( 'strval', $network ) );
		}

		return array_values( array_unique( array_filter( $active ) ) );
	}

	/**
	 * A plugin file's path relative to the site root, for the finding.
	 *
	 * Derived from `WP_PLUGIN_DIR` rather than assuming `wp-content/plugins`,
	 * which a site is free to move.
	 *
	 * @param string $file Plugin file, relative to the plugin directory.
	 * @return string
	 */
	private static function site_path( $file ) {
		$root     = trailingslashit( wp_normalize_path( ABSPATH ) );
		$absolute = wp_normalize_path( untrailingslashit( WP_PLUGIN_DIR ) ) . '/' . $file;

		return 0 === strpos( $absolute, $root ) ? substr( $absolute, strlen( $root ) ) : $absolute;
	}

	/**
	 * What a hidden plugin says it is, for the finding's excerpt.
	 *
	 * @param array $header Census header.
	 * @return string
	 */
	private static function identity( array $header ) {
		$identity = 'Plugin Name: ' . $header['name'];
		if ( '' !== $header['version'] ) {
			$identity .= "\nVersion: " . $header['version'];
		}
		return $identity;
	}
}
