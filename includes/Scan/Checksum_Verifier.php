<?php
/**
 * Verifies core and plugin files against their published checksums.
 *
 * @package JGMaintenance
 */

namespace JGMaintenance\Scan;

defined( 'ABSPATH' ) || exit;

/**
 * Verifies core and plugin files against their published checksums.
 *
 * File-integrity verification against wordpress.org (scan Layer A).
 *
 * The highest-confidence check in the whole scan: WordPress publishes an
 * authoritative MD5 for every file it ships, and so does every plugin hosted on
 * wordpress.org. A mismatch is not a heuristic guess — the file on disk is
 * provably not the file that was released.
 *
 * Three deliberate restraints:
 *
 * - **Only files the release actually owns.** `wp-config.php`, `.htaccess`,
 *   everything under `wp-content/` and the release's own root-level
 *   documentation are legitimately rewritten or deleted, so they are never
 *   compared. The "unexpected file" check likewise covers only `wp-admin/` and
 *   `wp-includes/`, where nothing should ever be added.
 * - **A plugin we can't verify is not a finding.** Premium and bespoke plugins
 *   aren't on wordpress.org; a 404 means "no reference data", not "modified".
 *   Those are recorded as informational so the hub can say honestly how much of
 *   the site was actually verified. The active theme gets the same treatment,
 *   with one difference: wordpress.org never published a checksums manifest
 *   for themes the way it does for plugins, so `verify_theme()` builds one
 *   itself by downloading and hashing the theme's own release zip, caching
 *   the result per `slug + version` since a published release never changes.
 * - **A mismatch is graded by what the file can do**, because "this file was
 *   changed after it was installed" is a fact, not a verdict. A readme is
 *   informational (`$package_docs`), a stylesheet, image or font is a warning
 *   (`$inert_assets`) — neither can execute, and both are routinely rewritten
 *   by optimisation plugins. Only a file that can actually run is critical.
 *   None of them are added to `verified_paths`, so Layer B still pattern-scans
 *   every one of them.
 * - **The build the site installed, not the language it displays.** WordPress
 *   publishes a package per locale, and they differ in exactly one file outside
 *   `wp-content/`: `LOCALIZED_CORE_FILE`. The manifest is therefore chosen by
 *   `$wp_local_package` — the build's own declaration of what it is — and never
 *   by `get_locale()`, which is a display setting that changes without a single
 *   core file changing with it. See `core_package_locale()`.
 *
 * Every mismatch also carries a `reference` naming the exact release it was
 * compared against, and the hash it should have had — that is what lets the hub
 * fetch the published original and show the operator the diff instead of only
 * the verdict. See `reference()`.
 *
 * Every file that verifies clean also comes back in `verified_paths`: a checksum
 * match proves the file is byte-identical to what was published, so `Scan_Manager`
 * skips Layer B's pattern matching on it entirely — a signature inside code the
 * vendor actually shipped is not evidence of anything on this particular site.
 */
class Checksum_Verifier {

	/** Core checksum API. */
	const CORE_API = 'https://api.wordpress.org/core/checksums/1.0/';

	/** Per-plugin checksum manifests. */
	const PLUGIN_API = 'https://downloads.wordpress.org/plugin-checksums/';

	/**
	 * Theme release zips. wordpress.org never shipped the equivalent of
	 * `PLUGIN_API` for themes (see https://meta.trac.wordpress.org/ticket/3192 —
	 * theme support was explicitly postponed and never followed up), so a
	 * theme's manifest has to be built locally by downloading and hashing its
	 * own published release instead of fetching a pre-computed one.
	 */
	const THEME_ZIP_URL = 'https://downloads.wordpress.org/theme/';

	/** HTTP timeout for a checksum fetch (seconds). */
	const TIMEOUT = 20;

	/** HTTP timeout for a theme zip download (seconds) — bigger payload than a JSON manifest. */
	const THEME_ZIP_TIMEOUT = 60;

	/** How long a successfully built theme manifest is cached — a published release's contents never change. */
	const THEME_MANIFEST_CACHE_TTL = MONTH_IN_SECONDS;

	/** How long a "not hosted on wordpress.org" result is cached before retrying. */
	const THEME_MANIFEST_NEGATIVE_TTL = DAY_IN_SECONDS;

	/**
	 * Pause before re-checking a hash mismatch, in microseconds.
	 *
	 * Guards against a torn read: WordPress's own core/plugin auto-updater
	 * can run the same moment as a scan, and `wp-includes/version.php` is
	 * deliberately the last file core's updater writes (a completion
	 * marker), making it the file most likely to be caught mid-write.
	 */
	const MISMATCH_RECHECK_DELAY_US = 500000;

	/**
	 * The one core file whose published bytes depend on *which build* of a
	 * release a site installed, and not on the version alone.
	 *
	 * A localized package is the en_US release with one line appended here:
	 *
	 *     $wp_local_package = 'de_DE';
	 *
	 * Nothing else the manifest covers differs between builds. The localized
	 * packages do ship 200-odd extra translation files, but every one of them
	 * lives under `wp-content/languages/`, which `is_core_mutable()` skips
	 * wholesale — so this file alone decides whether picking the wrong build's
	 * checksums turns an untouched WordPress into a critical finding.
	 *
	 * @var string
	 */
	const LOCALIZED_CORE_FILE = 'wp-includes/version.php';

	/**
	 * Paths under the core release that are expected to differ on a live site.
	 * Compared as site-relative, forward-slashed paths.
	 *
	 * The release's root-level documentation — `readme.html`, `license.txt` and
	 * the translated twins a localized package ships beside them — is not
	 * listed here. It is matched by shape instead, in `is_core_doc()`, which
	 * explains why a list of names was the wrong tool for it.
	 *
	 * @var array
	 */
	private static $core_mutable = array(
		'wp-config.php',
		'wp-config-sample.php',
		'.htaccess',
		'web.config',
		'wp-content/index.php',
	);

	/**
	 * Basenames inside a plugin/theme release that are compared but never
	 * treated as an integrity failure. Matched case-insensitively.
	 *
	 * A plugin's checksum manifest is generated once, from the tag as it stood
	 * at release — but the tag itself keeps being edited afterwards. Bumping
	 * "Tested up to", fixing a changelog typo or a FAQ entry all rewrite
	 * `readme.txt` in place without a version bump, and the manifest is never
	 * regenerated, so the file the site legitimately installed stops matching
	 * it. That happens on a large share of perfectly healthy plugins (four of
	 * the five findings on the first real site this was pointed at), and "your
	 * plugin has been modified" said about a readme is exactly the kind of
	 * noise that teaches people to stop reading a scan.
	 *
	 * The list is limited to files that cannot execute, and these are
	 * *downgraded to informational*, not dropped: the mismatch is still real
	 * and still reported, it just doesn't call a site infected. They are also
	 * still kept out of `verified_paths`, so Layer B pattern-scans them like
	 * any other unverified file — nothing gains a place to hide.
	 *
	 * @var array
	 */
	private static $package_docs = array(
		'readme.txt',
		'readme.md',
		'changelog.txt',
		'changelog.md',
		'license.txt',
		'license.md',
	);

	/**
	 * Extensions inside a plugin/theme release that cannot execute anywhere —
	 * not on the server, not in the browser. A mismatch on one of these is
	 * reported as a **warning**, not as a critical finding.
	 *
	 * Same reasoning as `$package_docs`, one step further out. The single most
	 * common cause of a stylesheet or image drifting from its published release
	 * is not an attacker: it is a caching/optimisation plugin (Autoptimize,
	 * WP Rocket, LiteSpeed, a host's own "speed" layer) rewriting a bundled
	 * asset in place, or a deploy that translated line endings. `style.min.css`
	 * under a stock theme is the textbook case. Calling that "your site is
	 * infected" — which is what a `critical` does, since the hub turns any
	 * critical into an infected badge and an alert email — is wrong about the
	 * fact and trains people to ignore the scan.
	 *
	 * The downgrade is safe because it is *only* about what the file can do,
	 * never about how it got there:
	 *
	 * - The finding is still reported, still counted, still shown. It just no
	 *   longer calls the site infected on its own.
	 * - The file is still kept out of `verified_paths`, so Layer B pattern-scans
	 *   it like any other unverified file.
	 * - Anything that *can* run — `.php`, `.js`, `.html`, `.svg` (which can
	 *   carry a `<script>`), `.htaccess` — is deliberately absent from this
	 *   list and stays critical.
	 *
	 * Core is deliberately not subject to this: nothing legitimately rewrites a
	 * file under `wp-admin/`/`wp-includes/`, so a core mismatch of any kind
	 * keeps its severity (the hub words it honestly instead — a modified file
	 * is reported as a modified file, not as malware).
	 *
	 * @var array
	 */
	private static $inert_assets = array(
		'css',
		'scss',
		'less',
		'map',
		'png',
		'jpg',
		'jpeg',
		'gif',
		'webp',
		'avif',
		'bmp',
		'ico',
		'woff',
		'woff2',
		'ttf',
		'otf',
		'eot',
		'mo',
		'po',
		'pot',
		'csv',
	);

	/**
	 * Verify WordPress core files.
	 *
	 * @return array { findings: array, verified: int, checked: bool, verified_paths: array }
	 */
	public static function verify_core() {
		$root     = trailingslashit( wp_normalize_path( ABSPATH ) );
		$version  = self::core_version_from_disk( $root );
		$locale   = self::core_package_locale( $root );
		$fetched  = self::fetch_core_checksums( $version, $locale );
		$manifest = $fetched['checksums'];
		// Which build the checksums in hand actually describe — normally the
		// site's own. `fetch_core_checksums()` explains when it isn't.
		$measured = $fetched['locale'];

		if ( empty( $manifest ) ) {
			return array(
				'findings'       => array(
					self::info( 'core_unverifiable', sprintf( 'Could not fetch core checksums for WordPress %s.', $version ) ),
				),
				'verified'       => 0,
				'checked'        => false,
				'verified_paths' => array(),
			);
		}

		$findings       = array();
		$verified       = 0;
		$verified_paths = array();

		foreach ( $manifest as $relative => $expected ) {
			$relative = ltrim( wp_normalize_path( (string) $relative ), '/' );
			if ( self::is_core_mutable( $relative ) ) {
				continue;
			}
			if ( self::LOCALIZED_CORE_FILE === $relative && $measured !== $locale ) {
				// Another build's copy of the only file that differs between
				// builds. Reporting it would say "modified" about nothing but
				// which manifest happened to be available; not checking it is
				// the honest answer.
				continue;
			}
			$path = $root . $relative;
			if ( ! is_file( $path ) ) {
				// A missing core file is usually a broken update, not malware —
				// but it's still not the release that was shipped.
				$findings[] = array(
					'type'      => 'core_missing',
					'id'        => 'core_missing',
					'severity'  => 'warning',
					'label'     => 'A WordPress core file is missing',
					'path'      => $relative,
					'line'      => 0,
					'excerpt'   => '',
					'reference' => self::reference( 'core', '', $version, $relative, $expected, $measured ),
				);
				continue;
			}
			$modified = self::is_modified( $path, $expected );
			if ( null === $modified ) {
				continue; // Unreadable; not evidence of anything.
			}
			if ( $modified ) {
				// A hosting provider's own hook lines (GoDaddy) and nothing else:
				// proved against the published file, never assumed from the
				// path. See Host_Patch for why the name alone must not decide.
				$host = Host_Patch::host_for( $path, $relative, $version, self::acceptable_hashes( $expected ) );
				if ( '' !== $host ) {
					if ( ! ( class_exists( __NAMESPACE__ . '\Rule_Set' ) && Rule_Set::is_withdrawn( Host_Patch::ID ) ) ) {
						$findings[] = array(
							'type'      => Host_Patch::ID,
							'id'        => Host_Patch::ID,
							'severity'  => 'info',
							'label'     => 'A WordPress core file carries changes made by the hosting provider',
							'path'      => $relative,
							'line'      => 0,
							'excerpt'   => sprintf( 'Changed by %s: only the host\'s own hooks were added; everything else matches WordPress %s.', $host, $version ),
							'host'      => $host,
							'reference' => self::reference( 'core', '', $version, $relative, $expected, $measured ),
						);
					}
					continue;
				}
				$findings[] = array(
					'type'      => 'core_modified',
					'id'        => 'core_modified',
					'severity'  => 'critical',
					'label'     => 'A WordPress core file no longer matches the official release',
					'path'      => $relative,
					'line'      => 0,
					'excerpt'   => '',
					'reference' => self::reference( 'core', '', $version, $relative, $expected, $measured ),
				);
				continue;
			}
			++$verified;
			$verified_paths[] = $relative;
		}

		$findings = array_merge( $findings, self::find_unexpected_core_files( $manifest, $root ) );

		return array(
			'findings'       => $findings,
			'verified'       => $verified,
			'checked'        => true,
			'verified_paths' => $verified_paths,
		);
	}

	/**
	 * Files present in wp-admin/ or wp-includes/ that the release doesn't ship.
	 *
	 * Scoped to those two directories only: nothing legitimately adds files
	 * there, whereas wp-content is the whole point of WordPress.
	 *
	 * @param array  $manifest Core checksum manifest (relative path => md5).
	 * @param string $root     Normalized ABSPATH with trailing slash.
	 * @return array
	 */
	private static function find_unexpected_core_files( array $manifest, $root ) {
		$known = array();
		foreach ( array_keys( $manifest ) as $relative ) {
			$known[ ltrim( wp_normalize_path( (string) $relative ), '/' ) ] = true;
		}

		$findings = array();
		foreach ( array( 'wp-admin', 'wp-includes' ) as $dir ) {
			$base = $root . $dir;
			if ( ! is_dir( $base ) ) {
				continue;
			}
			try {
				$iterator = new \RecursiveIteratorIterator(
					new \RecursiveDirectoryIterator( $base, \FilesystemIterator::SKIP_DOTS ),
					\RecursiveIteratorIterator::LEAVES_ONLY
				);
			} catch ( \Throwable $e ) {
				continue;
			}
			foreach ( $iterator as $file ) {
				if ( ! $file->isFile() ) {
					continue;
				}
				$path = wp_normalize_path( $file->getPathname() );
				if ( 0 !== strpos( $path, $root ) ) {
					continue;
				}
				$relative = substr( $path, strlen( $root ) );
				if ( isset( $known[ $relative ] ) ) {
					continue;
				}
				// Only executable file types are worth flagging — a stray .txt
				// in wp-includes is untidy, a stray .php is planted code.
				$ext = strtolower( (string) pathinfo( $path, PATHINFO_EXTENSION ) );
				if ( ! in_array( $ext, array( 'php', 'phtml', 'phar', 'inc', 'js' ), true ) ) {
					continue;
				}
				$findings[] = array(
					'type'     => 'core_unknown',
					'id'       => 'core_unknown',
					'severity' => 'critical',
					'label'    => 'An unexpected executable file was found in a WordPress core directory',
					'path'     => $relative,
					'line'     => 0,
					'excerpt'  => '',
				);
			}
		}
		return $findings;
	}

	/** Extensions a web server runs as PHP, for the unexpected-file check. */
	const EXECUTABLE_EXTENSIONS = array( 'php', 'phtml', 'php3', 'php4', 'php5', 'php7', 'phar', 'inc' );

	/** Most files looked at in one plugin or theme folder, and most reported from it. */
	const MAX_UNEXPECTED_WALK     = 50000;
	const MAX_UNEXPECTED_FINDINGS = 25;

	/**
	 * Executable files in a verified plugin or theme folder that its published
	 * release does not contain (1.33.0).
	 *
	 * The checksum check proves every file the release *lists* is untouched,
	 * and until this it asked nothing about a file the release does not list —
	 * so a shell dropped into `wp-content/plugins/<slug>/` next to verified
	 * files was invisible to Layer A, and reported only if a signature happened
	 * to match its contents. Core has had the same question asked of
	 * `wp-admin/` and `wp-includes/` all along (`find_unexpected_core_files`).
	 *
	 * **Only a file that does something is reported.** Plugins do write into
	 * their own folders — a guard `index.php`, an exit-first data file — and
	 * `Upload_Php::classify()` already knows those shapes, so an extra file is a
	 * finding only when it holds real code (or cannot be read). Measured before
	 * shipping: across 130 wordpress.org plugin installs on eight real sites,
	 * not one extra executable file of any kind.
	 *
	 * **`warning`, not `core_unknown`'s critical**: nothing honest writes into
	 * `wp-includes`, but a plugin patched by hand or updated over FTP without
	 * deleting the old version leaves real, honest code behind. A malicious one
	 * is usually also a signature's critical. Neither id is an integrity id —
	 * there is no published copy of a file the release never had to diff.
	 *
	 * @param string $base     Absolute folder, trailing slash.
	 * @param string $prefix   Site-relative prefix for reported paths.
	 * @param array  $known    Release-relative paths the manifest lists => true.
	 * @param string $kind     `plugin` or `theme`.
	 * @return array Findings.
	 */
	private static function find_unexpected_files( $base, $prefix, array $known, $kind ) {
		$id = $kind . '_unknown';
		if ( class_exists( __NAMESPACE__ . '\Rule_Set' ) && Rule_Set::is_withdrawn( $id ) ) {
			return array();
		}
		try {
			$iterator = new \RecursiveIteratorIterator(
				new \RecursiveDirectoryIterator( $base, \FilesystemIterator::SKIP_DOTS ),
				\RecursiveIteratorIterator::LEAVES_ONLY
			);
		} catch ( \Throwable $e ) {
			return array();
		}

		$findings = array();
		$walked   = 0;
		try {
			foreach ( $iterator as $file ) {
				if ( ++$walked > self::MAX_UNEXPECTED_WALK || count( $findings ) >= self::MAX_UNEXPECTED_FINDINGS ) {
					break;
				}
				if ( $file->isLink() || ! $file->isFile() ) {
					continue;
				}
				$ext = strtolower( (string) $file->getExtension() );
				if ( ! in_array( $ext, self::EXECUTABLE_EXTENSIONS, true ) ) {
					continue;
				}
				$path     = wp_normalize_path( $file->getPathname() );
				$relative = ltrim( substr( $path, strlen( $base ) ), '/' );
				if ( isset( $known[ $relative ] ) ) {
					continue;
				}
				$excerpt = self::unexpected_code( $path, $prefix . $relative );
				if ( '' === $excerpt ) {
					continue; // A guard or a data file: nothing to run.
				}
				$digest     = @hash_file( 'sha256', $path ); // phpcs:ignore WordPress.PHP.NoSilencedErrors.Discouraged
				$findings[] = array(
					'type'     => $id,
					'id'       => $id,
					'severity' => 'warning',
					// Category, not this plugin — see `verify_plugin()`.
					'label'    => 'plugin' === $kind
						? 'An executable file that the published plugin release does not contain was found in its folder'
						: 'An executable file that the published theme release does not contain was found in its folder',
					'path'     => $prefix . $relative,
					'line'     => 0,
					'excerpt'  => $excerpt,
					'sha256'   => is_string( $digest ) && 64 === strlen( $digest ) ? strtolower( $digest ) : '',
				);
			}
		} catch ( \Throwable $e ) {
			// An unreadable subfolder ends the walk; what was found still counts.
			return $findings;
		}
		return $findings;
	}

	/**
	 * What an unexpected file's code starts with, or '' if it does nothing.
	 *
	 * @param string $path     Absolute path.
	 * @param string $relative Site-relative path, for `Upload_Php`'s known writers.
	 * @return string
	 */
	private static function unexpected_code( $path, $relative ) {
		if ( ! class_exists( __NAMESPACE__ . '\Upload_Php' ) ) {
			return 'Not inspected';
		}
		$size = @filesize( $path ); // phpcs:ignore WordPress.PHP.NoSilencedErrors.Discouraged
		if ( false !== $size && $size > Upload_Php::MAX_BYTES ) {
			return sprintf( 'Not inspected: %d bytes', (int) $size );
		}
		$source = @file_get_contents( $path ); // phpcs:ignore WordPress.PHP.NoSilencedErrors.Discouraged, WordPress.WP.AlternativeFunctions.file_get_contents_file_get_contents
		if ( false === $source ) {
			return 'Not inspected: the file could not be read';
		}
		return Upload_Php::classify( $source, $relative );
	}

	/**
	 * Verify one plugin against its published checksums.
	 *
	 * @param string $slug    Plugin slug (directory name).
	 * @param string $version Installed version.
	 * @return array { findings: array, verified: int, checked: bool, verified_paths: array }
	 */
	public static function verify_plugin( $slug, $version ) {
		$manifest = self::fetch_plugin_checksums( $slug, $version );
		if ( empty( $manifest ) ) {
			// Premium or bespoke: no reference data exists. Not a finding.
			return array(
				'findings'       => array(),
				'verified'       => 0,
				'checked'        => false,
				'verified_paths' => array(),
			);
		}

		$base = trailingslashit( wp_normalize_path( WP_PLUGIN_DIR ) ) . $slug . '/';
		if ( ! is_dir( $base ) ) {
			return array(
				'findings'       => array(),
				'verified'       => 0,
				'checked'        => false,
				'verified_paths' => array(),
			);
		}

		$findings       = array();
		$verified       = 0;
		$verified_paths = array();
		$known          = array();

		foreach ( $manifest as $relative => $hashes ) {
			$known[ ltrim( wp_normalize_path( (string) $relative ), '/' ) ] = true;
			$relative = ltrim( wp_normalize_path( (string) $relative ), '/' );
			$path     = $base . $relative;
			$expected = is_array( $hashes ) && isset( $hashes['md5'] ) ? $hashes['md5'] : null;
			if ( null === $expected ) {
				continue;
			}
			// The manifest lists removed files with a null hash; skip those.
			if ( ! is_file( $path ) ) {
				continue;
			}
			$modified = self::is_modified( $path, $expected );
			if ( null === $modified ) {
				continue;
			}
			if ( $modified && self::shipped_by_core( $path, 'wp-content/plugins/' . $slug . '/' . $relative ) ) {
				$modified = false; // Core's own bundled copy — see shipped_by_core().
			}
			if ( $modified ) {
				$site_path = 'wp-content/plugins/' . $slug . '/' . $relative;
				$reference = self::reference( 'plugin', $slug, $version, $relative, $expected );
				if ( self::is_package_doc( $relative ) ) {
					$findings[] = self::doc_mismatch( $site_path, $reference );
					continue;
				}
				if ( self::is_inert_asset( $relative ) ) {
					$findings[] = self::asset_mismatch( $site_path, $reference );
					continue;
				}
				$findings[] = array(
					'type'      => 'plugin_modified',
					'id'        => 'plugin_modified',
					'severity'  => 'critical',
					// Names the category, not this plugin: the hub groups findings by
					// `id` and titles each group with one label, so a slug in here
					// would title a group that spans several plugins. The affected
					// plugin is in `path`, which is rendered on every finding.
					'label'     => 'A plugin file no longer matches the version published on WordPress.org',
					'path'      => $site_path,
					'line'      => 0,
					'excerpt'   => '',
					'reference' => $reference,
				);
				continue;
			}
			++$verified;
			$verified_paths[] = 'wp-content/plugins/' . $slug . '/' . $relative;
		}

		$findings = array_merge(
			$findings,
			self::find_unexpected_files( $base, 'wp-content/plugins/' . $slug . '/', $known, 'plugin' )
		);

		return array(
			'findings'       => $findings,
			'verified'       => $verified,
			'checked'        => true,
			'verified_paths' => $verified_paths,
		);
	}

	/**
	 * Verify the active theme against its own published release.
	 *
	 * @param string $slug    Theme slug (stylesheet directory name).
	 * @param string $version Installed version.
	 * @return array { findings: array, verified: int, checked: bool, verified_paths: array }
	 */
	public static function verify_theme( $slug, $version ) {
		$manifest = self::fetch_theme_checksums( $slug, $version );
		if ( empty( $manifest ) ) {
			// Not hosted on wordpress.org, or this version was never published there.
			return array(
				'findings'       => array(),
				'verified'       => 0,
				'checked'        => false,
				'verified_paths' => array(),
			);
		}

		$base = trailingslashit( wp_normalize_path( get_theme_root( $slug ) ) ) . $slug . '/';
		if ( ! is_dir( $base ) ) {
			return array(
				'findings'       => array(),
				'verified'       => 0,
				'checked'        => false,
				'verified_paths' => array(),
			);
		}

		$findings       = array();
		$verified       = 0;
		$verified_paths = array();
		$known          = array();

		foreach ( $manifest as $relative => $expected ) {
			$known[ ltrim( wp_normalize_path( (string) $relative ), '/' ) ] = true;
			$relative = ltrim( wp_normalize_path( (string) $relative ), '/' );
			$path     = $base . $relative;
			if ( ! is_file( $path ) ) {
				continue;
			}
			$modified = self::is_modified( $path, $expected );
			if ( null === $modified ) {
				continue;
			}
			if ( $modified && self::shipped_by_core( $path, 'wp-content/themes/' . $slug . '/' . $relative ) ) {
				$modified = false; // Core's own bundled copy — see shipped_by_core().
			}
			if ( $modified ) {
				$site_path = 'wp-content/themes/' . $slug . '/' . $relative;
				$reference = self::reference( 'theme', $slug, $version, $relative, $expected );
				if ( self::is_package_doc( $relative ) ) {
					$findings[] = self::doc_mismatch( $site_path, $reference );
					continue;
				}
				if ( self::is_inert_asset( $relative ) ) {
					$findings[] = self::asset_mismatch( $site_path, $reference );
					continue;
				}
				$findings[] = array(
					'type'      => 'theme_modified',
					'id'        => 'theme_modified',
					'severity'  => 'critical',
					// Category name, not this theme's — see `verify_plugin()`.
					'label'     => 'A theme file no longer matches the version published on WordPress.org',
					'path'      => $site_path,
					'line'      => 0,
					'excerpt'   => '',
					'reference' => $reference,
				);
				continue;
			}
			++$verified;
			$verified_paths[] = 'wp-content/themes/' . $slug . '/' . $relative;
		}

		$findings = array_merge(
			$findings,
			self::find_unexpected_files( $base, 'wp-content/themes/' . $slug . '/', $known, 'theme' )
		);

		return array(
			'findings'       => $findings,
			'verified'       => $verified,
			'checked'        => true,
			'verified_paths' => $verified_paths,
		);
	}

	/**
	 * Core manifests already fetched in this request, keyed `version|locale`.
	 *
	 * @var array
	 */
	private static $core_manifests = array();

	/**
	 * Whether a plugin or theme file is byte-for-byte the copy WordPress core
	 * itself installed with the release on disk.
	 *
	 * Core bundles a default theme or two (and Akismet, Hello Dolly) and lists
	 * every one of their files in its *own* manifest. Those copies are not
	 * always the bytes of the same version's package on wordpress.org: WordPress
	 * 7.1 ships Twenty Twenty-Five 1.5 with `Tested up to: 7.1` in its
	 * `style.css` header and a `style.min.css` minified with two properties the
	 * other way round, where the theme's own 1.5 zip says `7.0` and has them in
	 * source order. Judged against the package alone, every untouched 7.1 site
	 * then carried an `asset_file_modified` warning — an alert and a badge on a
	 * fresh install. Matching the core manifest for the same site path is
	 * matching a hash wordpress.org published for this exact release, so it is
	 * as clean as matching the package's.
	 *
	 * Asked only for a file that already failed its package hash, so a scan of a
	 * site with nothing modified fetches no core manifest it would not otherwise
	 * have fetched. A file that matches neither is still the finding it was.
	 *
	 * @param string $path      Absolute file path.
	 * @param string $site_path Site-relative path, as core's manifest keys it.
	 * @return bool
	 */
	private static function shipped_by_core( $path, $site_path ) {
		$root    = trailingslashit( wp_normalize_path( ABSPATH ) );
		$version = (string) self::core_version_from_disk( $root );
		$locale  = self::core_package_locale( $root );
		if ( '' === $version ) {
			return false;
		}
		$key = $version . '|' . $locale;
		if ( ! array_key_exists( $key, self::$core_manifests ) ) {
			$fetched                      = self::fetch_core_checksums( $version, $locale );
			self::$core_manifests[ $key ] = $fetched['checksums'];
		}
		if ( ! isset( self::$core_manifests[ $key ][ $site_path ] ) ) {
			return false;
		}
		return false === self::is_modified( $path, self::$core_manifests[ $key ][ $site_path ] );
	}

	/**
	 * Fetch the core checksum manifest for the build installed on disk, falling
	 * back to the unlocalized one.
	 *
	 * The locale the manifest actually describes comes back with it, because
	 * the fallback can hand over a *different* build's checksums — for a locale
	 * wordpress.org publishes no manifest for, or a release old enough not to
	 * have been built in it. That fallback is worth taking: every core file
	 * except `LOCALIZED_CORE_FILE` is byte-identical across builds, so en_US
	 * still verifies all but one of them, and refusing it would leave the whole
	 * of core unchecked over a single file. The caller needs to know which
	 * manifest it got, so it can leave that one file alone.
	 *
	 * @param string $version WordPress version.
	 * @param string $locale  Locale of the package installed on disk.
	 * @return array { checksums: array, locale: string } Relative path => md5,
	 *               and the build those hashes are for ('' when none were had).
	 */
	private static function fetch_core_checksums( $version, $locale ) {
		$manifest = self::request_core( $version, $locale );
		if ( ! empty( $manifest ) ) {
			return array(
				'checksums' => $manifest,
				'locale'    => $locale,
			);
		}

		if ( 'en_US' !== $locale ) {
			$manifest = self::request_core( $version, 'en_US' );
			if ( ! empty( $manifest ) ) {
				return array(
					'checksums' => $manifest,
					'locale'    => 'en_US',
				);
			}
		}

		return array(
			'checksums' => array(),
			'locale'    => '',
		);
	}

	/**
	 * One core checksum API request.
	 *
	 * @param string $version WordPress version.
	 * @param string $locale  Locale.
	 * @return array
	 */
	private static function request_core( $version, $locale ) {
		$url      = add_query_arg(
			array(
				'version' => rawurlencode( $version ),
				'locale'  => rawurlencode( $locale ),
			),
			self::CORE_API
		);
		$response = wp_remote_get( $url, array( 'timeout' => self::TIMEOUT ) );
		if ( is_wp_error( $response ) || 200 !== (int) wp_remote_retrieve_response_code( $response ) ) {
			return array();
		}
		$body = json_decode( wp_remote_retrieve_body( $response ), true );
		return isset( $body['checksums'] ) && is_array( $body['checksums'] ) ? $body['checksums'] : array();
	}

	/**
	 * Fetch a plugin's checksum manifest. A 404 means the plugin isn't hosted on
	 * wordpress.org (premium/custom), which is not an error.
	 *
	 * @param string $slug    Plugin slug.
	 * @param string $version Installed version.
	 * @return array Relative path => { md5, sha256 }.
	 */
	private static function fetch_plugin_checksums( $slug, $version ) {
		if ( '' === $slug || '' === $version ) {
			return array();
		}
		$url      = self::PLUGIN_API . rawurlencode( $slug ) . '/' . rawurlencode( $version ) . '.json';
		$response = wp_remote_get( $url, array( 'timeout' => self::TIMEOUT ) );
		if ( is_wp_error( $response ) || 200 !== (int) wp_remote_retrieve_response_code( $response ) ) {
			return array();
		}
		$body = json_decode( wp_remote_retrieve_body( $response ), true );
		return isset( $body['files'] ) && is_array( $body['files'] ) ? $body['files'] : array();
	}

	/**
	 * Fetch (or build and cache) a theme's checksum manifest.
	 *
	 * There's no published manifest to fetch, so the first check for a given
	 * `slug + version` downloads and hashes that theme's own release zip, and
	 * the result — positive or negative — is cached under a transient keyed to
	 * that exact version, since a specific published release's contents never
	 * change. A negative result (not hosted / never published) is cached for
	 * a day rather than a month, in case the theme becomes available later or
	 * the earlier attempt hit a transient wordpress.org error.
	 *
	 * @param string $slug    Theme slug.
	 * @param string $version Installed version.
	 * @return array Relative path => md5.
	 */
	private static function fetch_theme_checksums( $slug, $version ) {
		if ( '' === $slug || '' === $version ) {
			return array();
		}

		$cache_key = 'bulw_theme_ck_' . md5( $slug . '_' . $version );
		$cached    = get_transient( $cache_key );
		if ( is_array( $cached ) ) {
			return $cached;
		}

		$manifest = self::build_theme_manifest( $slug, $version );
		set_transient( $cache_key, $manifest, empty( $manifest ) ? self::THEME_MANIFEST_NEGATIVE_TTL : self::THEME_MANIFEST_CACHE_TTL );
		return $manifest;
	}

	/**
	 * Download a theme's published release zip and hash every file in it.
	 *
	 * Mirrors what `PLUGIN_API` hands over pre-computed for plugins, built
	 * locally instead since wordpress.org never published the equivalent for
	 * themes. A 404 (unpublished version, or a premium/custom theme entirely)
	 * is not an error — it just means there's nothing to verify against.
	 *
	 * @param string $slug    Theme slug.
	 * @param string $version Installed version.
	 * @return array Relative path => md5.
	 */
	private static function build_theme_manifest( $slug, $version ) {
		require_once ABSPATH . 'wp-admin/includes/file.php';

		$url      = self::THEME_ZIP_URL . rawurlencode( $slug ) . '.' . rawurlencode( $version ) . '.zip';
		$zip_file = download_url( $url, self::THEME_ZIP_TIMEOUT );
		if ( is_wp_error( $zip_file ) ) {
			return array();
		}

		global $wp_filesystem;
		WP_Filesystem();

		$work_dir = trailingslashit( wp_normalize_path( get_temp_dir() ) ) . 'bulw-theme-ck-' . wp_generate_password( 12, false, false ) . '/';
		$unzipped = unzip_file( $zip_file, $work_dir );
		wp_delete_file( $zip_file );

		if ( is_wp_error( $unzipped ) ) {
			if ( $wp_filesystem ) {
				$wp_filesystem->delete( $work_dir, true );
			}
			return array();
		}

		// wordpress.org theme zips nest one top-level folder named for the slug,
		// same convention as plugin zips; fall back to the extraction root if not.
		$root = is_dir( $work_dir . $slug ) ? trailingslashit( $work_dir . $slug ) : $work_dir;

		$manifest = array();
		try {
			$iterator = new \RecursiveIteratorIterator(
				new \RecursiveDirectoryIterator( $root, \FilesystemIterator::SKIP_DOTS ),
				\RecursiveIteratorIterator::LEAVES_ONLY
			);
			foreach ( $iterator as $file ) {
				if ( ! $file->isFile() ) {
					continue;
				}
				$path = wp_normalize_path( $file->getPathname() );
				if ( 0 !== strpos( $path, $root ) ) {
					continue;
				}
				$hash = @md5_file( $path ); // phpcs:ignore WordPress.PHP.NoSilencedErrors.Discouraged
				if ( false !== $hash ) {
					$manifest[ substr( $path, strlen( $root ) ) ] = $hash;
				}
			}
		} catch ( \Throwable $e ) {
			$manifest = array();
		}

		if ( $wp_filesystem ) {
			$wp_filesystem->delete( $work_dir, true );
		}

		return $manifest;
	}

	/**
	 * The WordPress version as declared by the on-disk `wp-includes/version.php`,
	 * read directly rather than via `get_bloginfo( 'version' )`.
	 *
	 * `get_bloginfo()` reflects `$wp_version` as PHP's `require` of that file
	 * loaded it at bootstrap — which can be served stale from opcode cache
	 * (`opcache.validate_timestamps=0`, common on performance-tuned hosts)
	 * after core has legitimately auto-updated on disk. That mismatch picks
	 * the wrong checksum manifest and `version.php` is the one file
	 * guaranteed to fail the comparison, since its content differs by
	 * definition between any two versions — reading the version the same way
	 * `is_modified()` reads the file (raw, uncached) keeps the two consistent.
	 *
	 * @param string $root Normalized ABSPATH with trailing slash.
	 * @return string WordPress version.
	 */
	private static function core_version_from_disk( $root ) {
		$path     = $root . 'wp-includes/version.php';
		$contents = is_file( $path ) ? @file_get_contents( $path ) : false; // phpcs:ignore WordPress.PHP.NoSilencedErrors.Discouraged, WordPress.WP.AlternativeFunctions.file_get_contents_file_get_contents -- local filesystem read, not a remote request.
		if ( false !== $contents && preg_match( '/\$wp_version\s*=\s*\'([^\']+)\'/', $contents, $matches ) ) {
			return $matches[1];
		}
		return get_bloginfo( 'version' );
	}

	/**
	 * The locale of the WordPress *package* on disk — the build, not the
	 * language the site is displayed in.
	 *
	 * `get_locale()` is the wrong question, and asking it is the single most
	 * effective way to make this scanner cry wolf. It returns a *setting*: one
	 * an administrator changes at will, which installs language packs under
	 * `wp-content/languages/` and never rewrites a core file. The two disagree
	 * on a large share of real sites — an English install later switched to
	 * German, or a German install switched to "Deutsch (Sie)" (`de_DE_formal`)
	 * — and asking wordpress.org for a build the site never installed hands
	 * back the wrong hash for `LOCALIZED_CORE_FILE`, the one file whose bytes
	 * differ between builds. What comes of it is a *critical* "a WordPress core
	 * file no longer matches the official release" on an untouched WordPress,
	 * on every scan, that no amount of re-scanning or re-installing can clear.
	 *
	 * `$wp_local_package` is what actually identifies the build: every
	 * localized package declares it in `version.php`, and the en_US package has
	 * no such line. Read straight off disk for the same reason
	 * `core_version_from_disk()` is — the manifest has to describe the file
	 * that is about to be hashed, not whatever PHP loaded at bootstrap.
	 *
	 * @param string $root Normalized ABSPATH with trailing slash.
	 * @return string Package locale, e.g. `de_DE`; `en_US` for the unlocalized build.
	 */
	private static function core_package_locale( $root ) {
		$path     = $root . self::LOCALIZED_CORE_FILE;
		$contents = is_file( $path ) ? @file_get_contents( $path ) : false; // phpcs:ignore WordPress.PHP.NoSilencedErrors.Discouraged, WordPress.WP.AlternativeFunctions.file_get_contents_file_get_contents -- local filesystem read, not a remote request.

		if ( false !== $contents ) {
			// Deliberately narrow: this ends up in a wordpress.org URL, and
			// `version.php` is exactly the file a mismatch says may have been
			// tampered with. Anything that isn't shaped like a locale is not
			// one, and the unlocalized build is the safe reading.
			if ( preg_match( '/\$wp_local_package\s*=\s*\'([A-Za-z0-9_-]{2,20})\'/', $contents, $matches ) ) {
				return $matches[1];
			}
			return 'en_US';
		}

		// Unreadable: fall back to the global core itself sets from this file.
		global $wp_local_package;
		return empty( $wp_local_package ) ? 'en_US' : (string) $wp_local_package;
	}

	/**
	 * Whether a file's contents differ from every MD5 published for it,
	 * tolerating a torn read from a file that's mid-write. A mismatch is
	 * confirmed with a second read after `MISMATCH_RECHECK_DELAY_US` before
	 * being treated as real — a file that's genuinely been replaced still fails
	 * both reads identically, so this only filters out the torn-read case.
	 *
	 * **A file can have more than one published hash and still be untouched.**
	 * wordpress.org's plugin manifest lists an array whenever a release's svn
	 * tag and its distributed zip drifted apart — an author committing to the
	 * tag after the zip was built, which happens on every plugin released from
	 * trunk. Both copies were genuinely published and either can be what a site
	 * installed, so matching *any* of them is a clean file. Comparing against
	 * the array as though it were one hash reports every such file as modified
	 * — a critical malware-shaped finding on an untouched plugin.
	 *
	 * @param string       $path     Absolute file path.
	 * @param string|array $expected Published MD5, or every published MD5.
	 * @return bool|null True if modified, false if it matches one, null if
	 *                   unreadable or there is nothing to compare against.
	 */
	private static function is_modified( $path, $expected ) {
		$accepted = self::acceptable_hashes( $expected );
		if ( empty( $accepted ) ) {
			return null; // No usable reference; not evidence of anything.
		}

		$actual = @md5_file( $path ); // phpcs:ignore WordPress.PHP.NoSilencedErrors.Discouraged
		if ( false === $actual ) {
			return null;
		}
		if ( self::matches_any( $actual, $accepted ) ) {
			return false;
		}

		usleep( self::MISMATCH_RECHECK_DELAY_US );
		clearstatcache( true, $path );

		$actual = @md5_file( $path ); // phpcs:ignore WordPress.PHP.NoSilencedErrors.Discouraged
		if ( false === $actual ) {
			return null;
		}
		return ! self::matches_any( $actual, $accepted );
	}

	/**
	 * Every well-formed MD5 in a manifest entry, however it was expressed.
	 *
	 * One hash or a list of them; anything that isn't a 32-character hex digest
	 * is dropped rather than compared against, since the manifest also uses
	 * null to mark a file the release removed.
	 *
	 * @param string|array $expected Manifest hash value.
	 * @return array List of lowercase MD5 strings.
	 */
	private static function acceptable_hashes( $expected ) {
		$values = is_array( $expected ) ? $expected : array( $expected );
		$hashes = array();
		foreach ( $values as $value ) {
			if ( ! is_string( $value ) ) {
				continue;
			}
			$value = strtolower( trim( $value ) );
			if ( preg_match( '/^[a-f0-9]{32}$/', $value ) ) {
				$hashes[] = $value;
			}
		}
		return array_values( array_unique( $hashes ) );
	}

	/**
	 * Whether a file's hash is one of the published ones.
	 *
	 * @param string $actual   MD5 of the file on disk.
	 * @param array  $accepted Published MD5s.
	 * @return bool
	 */
	private static function matches_any( $actual, array $accepted ) {
		$actual = strtolower( (string) $actual );
		foreach ( $accepted as $hash ) {
			if ( hash_equals( $hash, $actual ) ) {
				return true;
			}
		}
		return false;
	}

	/**
	 * Whether a core-relative path is one the site is expected to change.
	 *
	 * @param string $relative Site-relative path.
	 * @return bool
	 */
	private static function is_core_mutable( $relative ) {
		if ( in_array( $relative, self::$core_mutable, true ) ) {
			return true;
		}
		// wp-content is the site's own; the release's copy is only a starting point.
		if ( 0 === strpos( $relative, 'wp-content/' ) ) {
			return true;
		}
		return self::is_core_doc( $relative );
	}

	/**
	 * Is this documentation the release drops in the site root?
	 *
	 * `readme.html` and `license.txt` were exempt from the start, for the
	 * ordinary reason: they name the WordPress version to anyone who asks for
	 * them, so every hardening guide and a fair number of managed hosts delete
	 * them. Their absence is a decision somebody made, not a broken install.
	 *
	 * What naming those two missed is that **a localized package ships the same
	 * two files under translated names as well, and the checksum manifest lists
	 * them**: `liesmich.html` on de_DE and de_CH, `licenza.html` on it_IT,
	 * `olvasdel.html` and `licenc.txt` on hu_HU, `procitajme.html` and
	 * `licenca.txt` on hr, `lisenssi.html` on fi, `licens.html` on da_DK,
	 * `trwydded.txt` on cy, `licencia.txt` on es_ES — ten names across the
	 * builds up to 6.0, none in the packages since, and all of them still on
	 * the disk of every site installed while they were shipped.
	 *
	 * A twin under a name nobody thought of got none of the exemption its
	 * English original has. So the same host that deleted `readme.html` on a
	 * German site produced a `core_missing` for `liesmich.html`, and a copy
	 * that no longer matches its release — edited to strip the version banner,
	 * rewritten line-ending-for-line-ending by an ASCII-mode FTP transfer, or
	 * simply left at an older release's contents — produced a **critical**
	 * `core_modified` on an untouched WordPress. Neither is clearable: there is
	 * nothing an operator can do about a file the localized package stopped
	 * shipping years ago.
	 *
	 * Matched by shape rather than by that list of ten, because the list is a
	 * moving target across 128 locales and the shape is not: **the root of a
	 * WordPress release holds nothing but PHP bootstrap files and
	 * documentation.** Every root-level entry in every core manifest is either
	 * a `.php` or one of these; no build of any locale has ever put something
	 * executable there. An extension test therefore covers the twins that
	 * exist, the ones that only ever existed in an older release still sitting
	 * on someone's disk, and any a future locale adds — with no table to keep
	 * current. Deliberately root-only: `wp-admin/` and `wp-includes/` ship
	 * `.html` and `.txt` files too, and nothing legitimately rewrites one of
	 * those.
	 *
	 * Nothing is given up by it. These paths never reach `verified_paths`
	 * either, so the `.html` ones are pattern-scanned by Layer B like any other
	 * unverified file (`html` and `htm` are both in its `SCAN_EXTENSIONS`) —
	 * which is the check that would actually catch something hidden in one —
	 * and a `.txt` in the site root can't execute anywhere to begin with. What
	 * is dropped is only the claim that a documentation file differing from its
	 * published copy says anything about the site.
	 *
	 * @param string $relative Site-relative, forward-slashed path.
	 * @return bool
	 */
	private static function is_core_doc( $relative ) {
		if ( false !== strpos( $relative, '/' ) ) {
			return false;
		}
		$ext = strtolower( (string) pathinfo( $relative, PATHINFO_EXTENSION ) );
		return in_array( $ext, array( 'html', 'htm', 'txt' ), true );
	}

	/**
	 * Whether a path inside a plugin/theme release is documentation rather than
	 * code — see `$package_docs` for why those are informational.
	 *
	 * @param string $relative Path relative to the plugin/theme directory.
	 * @return bool
	 */
	private static function is_package_doc( $relative ) {
		return in_array( strtolower( basename( $relative ) ), self::$package_docs, true );
	}

	/**
	 * Whether a path inside a plugin/theme release is a file that cannot execute
	 * — see `$inert_assets` for why those are downgraded to a warning.
	 *
	 * @param string $relative Path relative to the plugin/theme directory.
	 * @return bool
	 */
	private static function is_inert_asset( $relative ) {
		$ext = strtolower( (string) pathinfo( $relative, PATHINFO_EXTENSION ) );
		return '' !== $ext && in_array( $ext, self::$inert_assets, true );
	}

	/**
	 * Build the warning finding for a non-executable asset that doesn't match
	 * its published release.
	 *
	 * Shares one id across plugins and themes, like `doc_mismatch()`: the hub
	 * groups by id, and "a stylesheet or image was rewritten after install" is
	 * one category of thing to look at whichever package it came from.
	 *
	 * @param string $path      Site-relative path.
	 * @param array  $reference Where the published original lives — see `reference()`.
	 * @return array
	 */
	private static function asset_mismatch( $path, array $reference ) {
		return array(
			'type'      => 'asset_file_modified',
			'id'        => 'asset_file_modified',
			'severity'  => 'warning',
			'label'     => 'A stylesheet, image or font differs from the published release (usually a caching or optimisation plugin)',
			'path'      => $path,
			'line'      => 0,
			'excerpt'   => '',
			'reference' => $reference,
		);
	}

	/**
	 * Build the informational finding for a documentation file that doesn't
	 * match its published release.
	 *
	 * Shares one id across plugins and themes so the hub groups every such file
	 * into a single, honestly-titled section.
	 *
	 * @param string $path      Site-relative path.
	 * @param array  $reference Where the published original lives — see `reference()`.
	 * @return array
	 */
	private static function doc_mismatch( $path, array $reference ) {
		return array(
			'type'      => 'info',
			'id'        => 'doc_file_modified',
			'severity'  => 'info',
			'label'     => 'A readme or licence file differs from the published release (usually harmless)',
			'path'      => $path,
			'line'      => 0,
			'excerpt'   => '',
			'reference' => $reference,
		);
	}

	/**
	 * Where the published original of a mismatched file can be fetched from,
	 * and the hash it must have.
	 *
	 * Attached to every integrity finding so the hub can show the operator the
	 * *diff* rather than only the verdict: "this file changed after it was
	 * installed" is a fact nobody can act on until they can see which lines
	 * changed. The hub downloads the release this names, checks what it got
	 * against `md5` — the very hash the mismatch was measured against — and
	 * only then puts it side by side with the copy on the site. Without the
	 * hash the hub would be comparing against a file it merely *hopes* is the
	 * published one, and a mismatch caused by fetching the wrong version would
	 * be indistinguishable from a real modification.
	 *
	 * Carried on the finding rather than looked up on the hub because the
	 * release identity is only knowable *here, at scan time*: by the time an
	 * operator opens the diff the site may have been updated, and the hub's
	 * inventory would then name a version whose files never had this hash.
	 *
	 * Additive: a hub that predates this key ignores it, and this plugin
	 * against an older hub simply doesn't get the diff view.
	 *
	 * `md5` is a single hash in the ordinary case and the whole list when
	 * wordpress.org published several for this file (see `is_modified()`) —
	 * the hub has to check what it fetched against all of them, or a release
	 * whose zip and svn tag differ renders as an unconfirmed original. Casting
	 * the list to a string instead would send the literal `Array`, which is
	 * both unverifiable and indistinguishable from a corrupt hash.
	 *
	 * `locale` is carried for core only, and names the *build* the hashes came
	 * from (see `core_package_locale()`). WordPress.org serves individual core
	 * files out of the en_US tag alone, so a hub diffing a file from a
	 * localized build needs to be told that before it decides whether what it
	 * fetched failing the hash means the site's file was modified.
	 *
	 * @param string       $source  'core', 'plugin' or 'theme'.
	 * @param string       $slug    Plugin/theme slug; '' for core.
	 * @param string       $version Version of the release the file was compared against.
	 * @param string       $file    Path *within* that release (site-relative for core).
	 * @param string|array $md5     Published MD5(s) the on-disk file failed to match.
	 * @param string       $locale  Build the hashes are for; '' to omit (plugins, themes).
	 * @return array
	 */
	private static function reference( $source, $slug, $version, $file, $md5, $locale = '' ) {
		$hashes = self::acceptable_hashes( $md5 );
		if ( empty( $hashes ) ) {
			$published = '';
		} elseif ( 1 === count( $hashes ) ) {
			$published = $hashes[0];
		} else {
			$published = $hashes;
		}

		$reference = array(
			'source'  => (string) $source,
			'slug'    => (string) $slug,
			'version' => (string) $version,
			'file'    => (string) $file,
			'md5'     => $published,
		);

		if ( '' !== (string) $locale ) {
			$reference['locale'] = (string) $locale;
		}

		return $reference;
	}

	/**
	 * Build an informational finding.
	 *
	 * @param string $id    Stable id.
	 * @param string $label Human label.
	 * @return array
	 */
	private static function info( $id, $label ) {
		return array(
			'type'     => 'info',
			'id'       => $id,
			'severity' => 'info',
			'label'    => $label,
			'path'     => '',
			'line'     => 0,
			'excerpt'  => '',
		);
	}
}
