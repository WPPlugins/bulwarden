<?php
/**
 * The server-configuration files sitting inside WordPress, sent to the hub.
 *
 * `.htaccess`, `php.ini` and `.user.ini` are the one part of a WordPress
 * install that changes what the *server* does rather than what WordPress does,
 * and nothing in wp-admin shows them. This finds them and sends their contents
 * to the hub over `GET /config`, which keeps their history and judges them.
 *
 * **The plugin holds no rules for them** (1.55.0). The line rules and the
 * uploads checks this class used to run live on the hub
 * (`sites/scanner_builtins.json`, `server_config`), which reads the same
 * contents this sends: a table of the directives an attacker writes is, by
 * construction, a file full of the strings a host's own malware scanner looks
 * for, and hosts quarantined the plugin over it. One finding is still raised
 * here, `htaccess_nonphp_handler`, because `Handler_Map` already parses each
 * `.htaccess` on the site for `Nonphp_Php` and that answer names the files a
 * handler reaches; the hub's handler rule steps aside for it on its line.
 *
 * **This is reported, never repaired.** Every directive the hub flags is also
 * something a host, a security plugin or a developer legitimately writes, and
 * a maintenance product that silently rewrote a customer's server
 * configuration would break sites in a way nobody could diagnose.
 *
 * **The scan is bounded and shallow-ish.** Config files live where the server
 * looks for them: the site root and the handful of directories below it that
 * matter, plus a bounded walk of `wp-content` one level down. It does not walk
 * the whole tree, because a `.htaccess` in `wp-content/plugins/foo/vendor/bar/`
 * is not a directive Apache applies to anything anybody visits.
 *
 * @package JGMaintenance
 */

namespace JGMaintenance\Scan;

defined( 'ABSPATH' ) || exit;

/**
 * Finds and analyses the server-configuration files inside a WordPress tree.
 */
class Config_Scanner {

	/** Severity levels. */
	const CRITICAL = 'critical';
	const WARNING  = 'warning';
	const INFO     = 'info';

	/** Filenames this looks for. */
	const NAMES = array( '.htaccess', 'php.ini', '.user.ini', '.htpasswd', 'web.config' );

	/** Largest file read whole. Past this the head is read and the rest reported as truncated. */
	const MAX_BYTES = 65536; // 64 KB.

	/** Most files reported in one scan. */
	const MAX_FILES = 40;

	/** How deep below wp-content to look. */
	const MAX_DEPTH = 2;

	/**
	 * Directories never descended into.
	 *
	 * `plugins` and `themes` are excluded for the same reason the walk is
	 * shallow: a `.htaccess` shipped inside a plugin's vendor directory is a
	 * library's own file, it applies to a directory nobody requests, and there
	 * are hundreds of them. Reporting those would bury the four that matter.
	 *
	 * @var array
	 */
	private static $skip = array( 'plugins', 'themes', 'node_modules', '.git', '.svn' );

	/**
	 * Scan the site's configuration files.
	 *
	 * Returns `{files, findings, generated_at}` — the files for the hub to keep
	 * a history of and judge, and the one finding only the site can raise.
	 *
	 * @return array
	 */
	public static function scan() {
		$files    = array();
		$findings = array();

		foreach ( self::locate() as $absolute ) {
			$file = self::read( $absolute );
			if ( null === $file ) {
				continue;
			}
			foreach ( self::analyse( $file ) as $finding ) {
				$findings[] = $finding;
			}
			// Analysed whole, sent redacted: the hub's rules need the directives,
			// its copy must not carry the credentials beside them.
			$files[] = self::redact_file( $file );
			if ( count( $files ) >= self::MAX_FILES ) {
				break;
			}
		}

		// Worst first, then by path, so the list reads as a work queue and two
		// scans of an unchanged site produce the same order.
		$rank = array(
			self::CRITICAL => 0,
			self::WARNING  => 1,
			self::INFO     => 2,
		);
		usort(
			$findings,
			function ( $a, $b ) use ( $rank ) {
				$byrank = $rank[ $a['severity'] ] <=> $rank[ $b['severity'] ];
				if ( 0 !== $byrank ) {
					return $byrank;
				}
				return strcmp( $a['path'] . ':' . $a['line'], $b['path'] . ':' . $b['line'] );
			}
		);

		return array(
			'files'        => $files,
			'findings'     => $findings,
			'generated_at' => time(),
		);
	}

	/**
	 * Absolute paths of every configuration file worth reporting.
	 *
	 * @return array
	 */
	private static function locate() {
		$roots = array( ABSPATH );
		foreach ( array( 'wp-admin', 'wp-includes' ) as $dir ) {
			$roots[] = ABSPATH . $dir;
		}
		if ( defined( 'WP_CONTENT_DIR' ) ) {
			$roots = array_merge( $roots, self::descend( WP_CONTENT_DIR, self::MAX_DEPTH ) );
		}

		$found = array();
		foreach ( $roots as $dir ) {
			foreach ( self::NAMES as $name ) {
				$path = rtrim( $dir, '/\\' ) . DIRECTORY_SEPARATOR . $name;
				if ( is_file( $path ) && is_readable( $path ) ) {
					$found[ $path ] = true;
				}
			}
		}
		return array_keys( $found );
	}

	/**
	 * Directories under `$root`, `$depth` levels deep, skipping the noisy ones.
	 *
	 * @param string $root  Absolute directory.
	 * @param int    $depth Levels remaining.
	 * @return array
	 */
	private static function descend( $root, $depth ) {
		$out = array( $root );
		if ( $depth <= 0 || ! is_dir( $root ) ) {
			return $out;
		}
		$entries = @scandir( $root ); // phpcs:ignore WordPress.PHP.NoSilencedErrors.Discouraged -- an unreadable directory is a fact, not an error.
		if ( ! is_array( $entries ) ) {
			return $out;
		}
		foreach ( $entries as $entry ) {
			if ( '.' === $entry || '..' === $entry || in_array( $entry, self::$skip, true ) ) {
				continue;
			}
			$path = $root . DIRECTORY_SEPARATOR . $entry;
			if ( is_dir( $path ) && ! is_link( $path ) ) {
				$out = array_merge( $out, self::descend( $path, $depth - 1 ) );
			}
		}
		return $out;
	}

	/**
	 * Read one configuration file into the shape the hub stores.
	 *
	 * The **content is included**, which is the whole reason the hub can keep a
	 * history and show a diff. These are small text files that decide what the
	 * server does; a history of hashes would answer "did it change" and never
	 * "what changed", and the second is the only one anybody can act on.
	 *
	 * @param string $absolute Absolute path.
	 * @return array|null
	 */
	private static function read( $absolute ) {
		$size = @filesize( $absolute ); // phpcs:ignore WordPress.PHP.NoSilencedErrors.Discouraged
		if ( false === $size ) {
			return null;
		}

		$handle = @fopen( $absolute, 'rb' ); // phpcs:ignore WordPress.PHP.NoSilencedErrors.Discouraged, WordPress.WP.AlternativeFunctions.file_system_operations_fopen
		if ( ! $handle ) {
			return null;
		}
		$content = (string) fread( $handle, self::MAX_BYTES ); // phpcs:ignore WordPress.WP.AlternativeFunctions.file_system_operations_fread
		fclose( $handle ); // phpcs:ignore WordPress.WP.AlternativeFunctions.file_system_operations_fclose

		$relative = self::relative( $absolute );
		return array(
			'path'       => $relative,
			'name'       => basename( $absolute ),
			'bytes'      => (int) $size,
			// Over the *whole* file, not over what was read: a hash that only
			// covers the first 64 KB would report a truncated file as unchanged
			// when its tail was rewritten.
			'sha256'     => (string) @hash_file( 'sha256', $absolute ), // phpcs:ignore WordPress.PHP.NoSilencedErrors.Discouraged
			'modified'   => (int) @filemtime( $absolute ), // phpcs:ignore WordPress.PHP.NoSilencedErrors.Discouraged
			'truncated'  => $size > self::MAX_BYTES,
			'content'    => $content,
			'in_uploads' => self::in_uploads( $absolute ),
		);
	}

	/**
	 * What of a file may leave the site (1.34.0).
	 *
	 * `.htpasswd` is a list of users and password hashes, and nothing about it
	 * is worth a diff — so it travels as its presence, size, hash and line
	 * count, with no content and `redacted: htpasswd` saying why. `web.config`
	 * is IIS's `.htaccess` *and* its application settings, so a connection
	 * string, a password attribute or an `<appSettings>` value is replaced by
	 * its length and the rest is kept. `.htaccess`, `php.ini` and `.user.ini`
	 * are sent as they are: what they carry is directives, which are the
	 * point, and the hub's diff depends on them.
	 *
	 * @param array $file File as `read()` returned it.
	 * @return array
	 */
	public static function redact_file( array $file ) {
		$name = strtolower( (string) $file['name'] );
		if ( '.htpasswd' === $name ) {
			$lines            = '' === trim( (string) $file['content'] ) ? 0 : count( preg_split( '/\r\n|\r|\n/', trim( (string) $file['content'] ) ) );
			$file['content']  = '';
			$file['redacted'] = 'htpasswd';
			$file['lines']    = $lines;
			return $file;
		}
		if ( 'web.config' === $name ) {
			$file['content'] = self::redact_web_config( (string) $file['content'] );
		}
		return $file;
	}

	/**
	 * `web.config` with every credential-bearing attribute value replaced.
	 *
	 * @param string $xml File contents.
	 * @return string
	 */
	public static function redact_web_config( $xml ) {
		$hide = static function ( $m ) {
			return $m[1] . '[' . strlen( $m[3] ) . ' characters]' . $m[4];
		};
		// Attributes that are credentials by name, on any element.
		$xml = (string) preg_replace_callback(
			'/(\b(connectionString|password|pwd|secret|token|apiKey|accessKey|clientSecret)\s*=\s*["\'])([^"\']*)(["\'])/i',
			$hide,
			$xml
		);
		// `<add key="…" value="…"/>`: an application setting, whose value is
		// whatever the application keeps there — API keys, more often than not.
		return (string) preg_replace_callback(
			'/(<add\b[^>]*?\bkey\s*=\s*["\'][^"\']*["\'][^>]*?\bvalue\s*=\s*["\'])([^"\']*)(["\'])/i',
			static function ( $m ) {
				return $m[1] . '[' . strlen( $m[2] ) . ' characters]' . $m[3];
			},
			$xml
		);
	}

	/**
	 * Findings for one file: which non-PHP files a `.htaccess` hands to PHP.
	 *
	 * Read across lines by `Handler_Map` (1.38.0). It separates a host choosing
	 * its PHP version from a `.cache` implant, and it is the same parse
	 * `Nonphp_Php` uses to decide which files to read, so it stays on the site.
	 * Everything else about these files is judged on the hub.
	 *
	 * @param array $file File as `read()` returned it.
	 * @return array
	 */
	private static function analyse( array $file ) {
		$findings = array();
		if ( '.htaccess' !== strtolower( $file['name'] ) || ! class_exists( __NAMESPACE__ . '\Handler_Map' ) ) {
			return $findings;
		}
		$mapped = array();
		foreach ( Handler_Map::mappings( $file['content'] ) as $mapping ) {
			$extensions = Handler_Map::non_php( array( $mapping ) );
			if ( empty( $extensions ) || isset( $mapped[ $mapping['line'] ] ) ) {
				continue;
			}
			$mapped[ $mapping['line'] ] = true;
			$findings[]                 = self::finding(
				array(
					'id'       => 'htaccess_nonphp_handler',
					'severity' => Handler_Map::is_high_risk( $extensions ) ? self::CRITICAL : self::WARNING,
					'label'    => 'Makes files that are not PHP run as PHP',
					'detail'   => sprintf(
						'%s run as PHP in this folder and below. A server that executes a data, '
						. 'cache or media file is how planted code hides in a file no scanner reads '
						. 'as code; unless you put this line here on purpose, remove it.',
						self::describe_extensions( $extensions )
					),
				),
				$file,
				$mapping['line'],
				$mapping['directive']
			);
		}
		return $findings;
	}

	/**
	 * "Files ending in .cache and .tmp", for a finding's detail.
	 *
	 * @param array $extensions Non-PHP extensions from `Handler_Map`.
	 * @return string
	 */
	private static function describe_extensions( array $extensions ) {
		if ( in_array( Handler_Map::ALL, $extensions, true ) ) {
			return 'All files';
		}
		$names = array();
		foreach ( array_slice( $extensions, 0, 8 ) as $ext ) {
			$names[] = '' === $ext ? '(no extension)' : '.' . $ext;
		}
		return 'Files ending in ' . implode( ', ', $names );
	}

	/**
	 * One finding, in the shape the hub already reads for a scan.
	 *
	 * Deliberately the same seven keys `Signature_Scanner` produces plus a
	 * `detail`: the hub groups by `id`, titles by `label` and renders `excerpt`
	 * as evidence, and a second shape would need a second renderer for the same
	 * kind of fact.
	 *
	 * @param array  $rule    `{id, severity, label, detail}`.
	 * @param array  $file    File it matched in.
	 * @param int    $line    1-based line number, or 0 for a whole-file finding.
	 * @param string $excerpt The line itself.
	 * @return array
	 */
	private static function finding( array $rule, array $file, $line, $excerpt ) {
		return array(
			'type'     => 'config',
			'id'       => $rule['id'],
			'severity' => $rule['severity'],
			'label'    => $rule['label'],
			'detail'   => isset( $rule['detail'] ) ? $rule['detail'] : '',
			'path'     => $file['path'],
			'line'     => (int) $line,
			'excerpt'  => self::bound( trim( $excerpt ), 300 ),
		);
	}

	/**
	 * Whether a path is inside the uploads directory.
	 *
	 * @param string $absolute Absolute path.
	 * @return bool
	 */
	private static function in_uploads( $absolute ) {
		$uploads = wp_upload_dir( null, false );
		if ( ! is_array( $uploads ) || empty( $uploads['basedir'] ) ) {
			return false;
		}
		$base = rtrim( wp_normalize_path( $uploads['basedir'] ), '/' ) . '/';
		return 0 === strpos( wp_normalize_path( $absolute ), $base );
	}

	/**
	 * A path relative to ABSPATH, or the basename if it lies outside.
	 *
	 * The scan-finding privacy posture: the hub has no business learning a
	 * customer's server layout.
	 *
	 * @param string $absolute Absolute path.
	 * @return string
	 */
	private static function relative( $absolute ) {
		$root = rtrim( wp_normalize_path( ABSPATH ), '/' ) . '/';
		$path = wp_normalize_path( $absolute );
		return 0 === strpos( $path, $root ) ? substr( $path, strlen( $root ) ) : basename( $path );
	}

	/**
	 * Bound a string.
	 *
	 * @param string $value  Value.
	 * @param int    $length Maximum length.
	 * @return string
	 */
	private static function bound( $value, $length ) {
		return strlen( $value ) > $length ? substr( $value, 0, $length ) : $value;
	}
}
