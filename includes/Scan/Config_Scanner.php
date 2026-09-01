<?php
/**
 * The server-configuration files sitting inside WordPress, and what is in them.
 *
 * `.htaccess`, `php.ini` and `.user.ini` are the one part of a WordPress
 * install that changes what the *server* does rather than what WordPress does,
 * and that makes them the quietest place on a compromised site to leave
 * something behind. Nothing in wp-admin shows them. The malware scanner reads
 * `.htaccess` — it is in `SCAN_EXTENSIONS` — but it is looking for webshell
 * fingerprints in PHP, and the interesting lines here are not PHP:
 *
 * * `php_value auto_prepend_file /path/to/x.php` runs a file before **every**
 *   request on the site. Delete every infected PHP file, leave that line, and
 *   the site is still compromised.
 * * `AddType application/x-httpd-php .jpg` makes the uploads folder execute
 *   images. The payload then passes every "is this a PHP file" check there is.
 * * A `RewriteCond` on the user agent that sends Googlebot somewhere else is
 *   SEO cloaking, invisible to the owner by construction, and it is why the
 *   hub fetches the homepage twice.
 * * A `php.ini` in `wp-content/uploads` has no legitimate reason to exist. PHP
 *   only reads it there under CGI/FastCGI, which is exactly the configuration
 *   the attacker checked for first.
 *
 * **This is reported, never repaired.** Every one of these directives is also
 * something a host, a security plugin or a developer legitimately writes —
 * `auto_prepend_file` is how half the WAF plugins on the market install
 * themselves — and a maintenance product that silently rewrote a customer's
 * server configuration would break sites in a way nobody could diagnose. What
 * it does is *show* them, with the line and the reason, and let the hub keep
 * the history so "when did this appear?" has an answer.
 *
 * **The scan is bounded and shallow-ish.** Config files live where the server
 * looks for them: the site root and the handful of directories below it that
 * matter, plus a bounded walk of `wp-content` one level down. It does not walk
 * the whole tree — that is the malware scanner's job and it takes several cron
 * ticks — because a `.htaccess` in `wp-content/plugins/foo/vendor/bar/` is not
 * a directive Apache applies to anything anybody visits.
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
	 * Suspicious `.htaccess` directives.
	 *
	 * Each entry: id, severity, a case-insensitive regex matched per *line*,
	 * and the sentence an operator reads. Matched per line rather than over the
	 * whole file so the finding can carry the line number and the line itself —
	 * "your .htaccess is suspicious" helps nobody.
	 *
	 * @return array
	 */
	private static function htaccess_rules() {
		return array(
			array(
				'id'       => 'htaccess_auto_prepend',
				'severity' => self::CRITICAL,
				'pattern'  => '/^\s*php_(?:admin_)?value\s+auto_(?:pre|ap)pend_file\s+\S/i',
				'label'    => 'Runs a PHP file on every request',
				'detail'   => 'This line makes the server include a PHP file before or after every '
					. 'request to the site. It is how a backdoor survives every infected file being '
					. 'deleted — and also how several security plugins install themselves, so check '
					. 'what the named file is before removing it.',
			),
			array(
				'id'       => 'htaccess_php_handler',
				'severity' => self::CRITICAL,
				'pattern'  => '/^\s*(?:AddType|AddHandler|SetHandler)\s+.*(?:x-httpd-php|php[0-9-]*-script|application\/x-php)/i',
				'label'    => 'Makes non-PHP files execute as PHP',
				'detail'   => 'This tells the server to run some other kind of file as PHP. In an '
					. 'uploads folder that turns every image anybody can upload into executable code, '
					. 'which is the most common way a site is re-infected after a clean-up.',
			),
			array(
				'id'       => 'htaccess_exec_cgi',
				'severity' => self::WARNING,
				'pattern'  => '/^\s*Options\s+.*\+ExecCGI/i',
				'label'    => 'Allows CGI programs to run in this directory',
				'detail'   => 'Combined with a handler for an ordinary file extension this is remote '
					. 'code execution. On its own it is unusual inside a WordPress tree and worth '
					. 'knowing about.',
			),
			array(
				'id'       => 'htaccess_crawler_rewrite',
				'severity' => self::CRITICAL,
				'pattern'  => '/^\s*RewriteCond\s+%\{HTTP_USER_AGENT\}.*(?:googlebot|bingbot|yandex|baiduspider|slurp)/i',
				'label'    => 'Serves search engines something different',
				'detail'   => 'A rewrite rule that branches on the crawler\'s user agent is how SEO '
					. 'spam stays invisible: the owner sees a normal site for months while search '
					. 'results fill with somebody else\'s pages.',
			),
			array(
				'id'       => 'htaccess_referer_rewrite',
				'severity' => self::WARNING,
				'pattern'  => '/^\s*RewriteCond\s+%\{HTTP_REFERER\}.*(?:google|bing|yahoo|yandex)/i',
				'label'    => 'Sends search-engine visitors somewhere else',
				'detail'   => 'Branching on where a visitor came from is the other half of the same '
					. 'trick: only people arriving from a search result are redirected, so nobody '
					. 'who types the address ever sees it.',
			),
			array(
				'id'       => 'htaccess_external_redirect',
				'severity' => self::WARNING,
				'pattern'  => '/^\s*(?:RewriteRule|Redirect(?:Match|Permanent|Temp)?)\s+\S+\s+https?:\/\/(?!(?:www\.)?(?:localhost|127\.0\.0\.1))\S+/i',
				'label'    => 'Redirects to another site',
				'detail'   => 'A rule sending visitors to a different domain. Perfectly ordinary after '
					. 'a migration, and exactly what an injected redirect looks like — the difference '
					. 'is whether you recognise the address.',
			),
			array(
				'id'       => 'htaccess_encoded_payload',
				'severity' => self::CRITICAL,
				'pattern'  => '/(?:base64_decode|eval\s*\(|gzinflate\s*\(|str_rot13\s*\()/i',
				'label'    => 'Contains obfuscated code',
				'detail'   => 'PHP obfuscation functions have no business in a server configuration '
					. 'file. Anything matching this is worth reading in full before anything else.',
			),
			array(
				'id'       => 'htaccess_error_document_php',
				'severity' => self::WARNING,
				'pattern'  => '/^\s*ErrorDocument\s+\d{3}\s+\/?\S*\.(?:php|phtml)\b/i',
				'label'    => 'Points an error page at a PHP file',
				'detail'   => 'An ErrorDocument aimed at a script is a way to reach that script from '
					. 'any URL that 404s, which makes it a convenient front door for a shell.',
			),
		);
	}

	/**
	 * Suspicious `php.ini` / `.user.ini` directives.
	 *
	 * @return array
	 */
	private static function ini_rules() {
		return array(
			array(
				'id'       => 'ini_auto_prepend',
				'severity' => self::CRITICAL,
				'pattern'  => '/^\s*auto_(?:pre|ap)pend_file\s*=\s*\S/i',
				'label'    => 'Runs a PHP file on every request',
				'detail'   => 'The same persistence trick as the .htaccess directive of this name: '
					. 'a file included before or after every request, which survives every infected '
					. 'file being deleted.',
			),
			array(
				'id'       => 'ini_url_include',
				'severity' => self::CRITICAL,
				'pattern'  => '/^\s*allow_url_include\s*=\s*(?:1|on|true|yes)\b/i',
				'label'    => 'Allows code to be included from a URL',
				'detail'   => 'This turns any file-inclusion bug on the site into remote code '
					. 'execution. PHP has defaulted it off for fifteen years and nothing legitimate '
					. 'turns it back on.',
			),
			array(
				'id'       => 'ini_disable_functions_cleared',
				'severity' => self::WARNING,
				'pattern'  => '/^\s*disable_functions\s*=\s*$/i',
				'label'    => 'Clears the list of disabled PHP functions',
				'detail'   => 'An empty disable_functions re-enables exec(), system() and the rest. '
					. 'It only takes effect where PHP reads a per-directory ini at all, which is '
					. 'exactly the hosting an attacker checks for first.',
			),
			array(
				'id'       => 'ini_extension_load',
				'severity' => self::WARNING,
				'pattern'  => '/^\s*(?:zend_)?extension\s*=\s*\S/i',
				'label'    => 'Loads a PHP extension',
				'detail'   => 'Loading a native extension from a file inside the web root is not '
					. 'something a WordPress site does. Check what the named library is.',
			),
			array(
				'id'       => 'ini_open_basedir_cleared',
				'severity' => self::WARNING,
				'pattern'  => '/^\s*open_basedir\s*=\s*$/i',
				'label'    => 'Removes the open_basedir restriction',
				'detail'   => 'open_basedir is what stops PHP reading outside the site\'s own '
					. 'directory. Clearing it widens what any bug on the site can reach.',
			),
		);
	}

	/**
	 * Scan the site's configuration files.
	 *
	 * Returns `{files, findings, truncated, generated_at}` — the files for the
	 * hub to keep a history of, the findings for its security tab.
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
			$files[] = $file;
			foreach ( self::analyse( $file ) as $finding ) {
				$findings[] = $finding;
			}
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
	 * Findings for one file.
	 *
	 * @param array $file File as `read()` returned it.
	 * @return array
	 */
	private static function analyse( array $file ) {
		$name  = strtolower( $file['name'] );
		$rules = ( '.htaccess' === $name || 'web.config' === $name )
			? self::htaccess_rules()
			: self::ini_rules();

		$findings = array();

		// A php.ini or .user.ini under uploads is reported for *existing*, before
		// anything in it is read. There is no version of "a PHP configuration
		// file in the media library" that is somebody's deliberate work, and the
		// file that carries no recognised directive is the one worth reading by
		// hand.
		if ( $file['in_uploads'] && ( 'php.ini' === $name || '.user.ini' === $name ) ) {
			$findings[] = self::finding(
				array(
					'id'       => 'ini_in_uploads',
					'severity' => self::CRITICAL,
					'label'    => 'PHP configuration file in the uploads folder',
					'detail'   => 'Nothing legitimate puts a php.ini in the media library. Where the '
						. 'host runs PHP as CGI or FastCGI this file changes how PHP behaves for '
						. 'everything in that folder — which is exactly the configuration an '
						. 'attacker checks for before dropping one.',
				),
				$file,
				0,
				''
			);
		}

		$seen  = array();
		$lines = preg_split( "/\r\n|\n|\r/", $file['content'] );
		foreach ( $lines as $index => $line ) {
			if ( '' === trim( $line ) || 0 === strpos( ltrim( $line ), '#' ) ) {
				continue;
			}
			foreach ( $rules as $rule ) {
				if ( isset( $seen[ $rule['id'] ] ) ) {
					continue; // One finding per rule per file: the first line is the evidence.
				}
				if ( ! empty( $rule['uploads_only'] ) && ! $file['in_uploads'] ) {
					continue;
				}
				if ( preg_match( $rule['pattern'], $line ) ) {
					$seen[ $rule['id'] ] = true;
					$findings[]          = self::finding( $rule, $file, $index + 1, $line );
				}
			}
		}

		// A `<Files>` block naming PHP inside the uploads folder is one decision
		// with two opposite answers, which is why it is not a line rule: the
		// standard hardening snippet and the thing it defends against have
		// almost the same first line, and matching that line alone reported the
		// fix as the problem.
		//
		// The extension pattern is deliberately just `.ph` — the WordPress
		// hardening block everybody copies writes `\.ph(p[3457]?|t|tml)$`, so
		// anchoring on a literal `.php` misses the most common form of both.
		if ( $file['in_uploads'] && '.htaccess' === $name
			&& preg_match( '/^\s*<Files(?:Match)?\s+[^>]*\.ph/im', $file['content'] ) ) {
			$denies     = preg_match(
				'/^\s*(?:Deny\s+from\s+all|Require\s+all\s+denied|Require\s+ip)/im',
				$file['content']
			);
			$findings[] = $denies
				? self::finding(
					array(
						'id'       => 'htaccess_uploads_hardened',
						'severity' => self::INFO,
						'label'    => 'PHP execution is blocked in the uploads folder',
						'detail'   => 'This folder refuses to run PHP files, which is the standard '
							. 'fix for the most common way a WordPress site is re-infected. '
							. 'Nothing to do.',
					),
					$file,
					0,
					''
				)
				: self::finding(
					array(
						'id'       => 'htaccess_uploads_php_allowed',
						'severity' => self::CRITICAL,
						'label'    => 'PHP files are named in the uploads folder without being denied',
						'detail'   => 'A rule about PHP files in a folder that should not contain '
							. 'any, and it does not deny access to them. The hardening block '
							. 'everyone copies ends in "Deny from all" or "Require all denied"; '
							. 'without one of those this is granting something instead.',
					),
					$file,
					0,
					''
				);
		}

		return $findings;
	}

	/**
	 * One finding, in the shape the hub already reads for a scan.
	 *
	 * Deliberately the same seven keys `Signature_Scanner` produces plus a
	 * `detail`: the hub groups by `id`, titles by `label` and renders `excerpt`
	 * as evidence, and a second shape would need a second renderer for the same
	 * kind of fact.
	 *
	 * @param array  $rule    Rule that matched.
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
