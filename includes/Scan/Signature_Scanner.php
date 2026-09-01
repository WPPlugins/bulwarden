<?php
/**
 * Heuristic malware signature scanning (scan Layer B).
 *
 * Walks the site's files looking for the code patterns webshells and injected
 * backdoors actually use. This is deliberately *narrow*: every pattern here
 * describes something with no legitimate reason to appear in WordPress code.
 * `base64_decode` on its own is common and honest; `eval(base64_decode(` is not.
 *
 * A heuristic scanner earns its keep only if agencies keep reading its output,
 * so a false positive is treated as expensive. Broad patterns are either scored
 * `warning` rather than `critical`, or left out entirely — the checksum
 * verifier (Layer A) is the high-confidence half of the scan.
 *
 * **The table below is the floor, not the whole of it** (1.19.0). The hub
 * publishes signatures too, and can withdraw one of these; `Rule_Set` is where
 * the two are merged and `Rule_Sync` is what fetches them. That exists because
 * holding every pattern here made each new detection a plugin release across
 * every fleet — and each detection that turned out to be *wrong* a release too,
 * while every agency dismissed the same false positive by hand in the meantime.
 * A site that has never reached a hub runs exactly this table and nothing else.
 *
 * @package JGMaintenance
 */

namespace JGMaintenance\Scan;

defined( 'ABSPATH' ) || exit;

/**
 * Scans individual files for malware signatures.
 */
class Signature_Scanner {

	/**
	 * Skip files larger than this (bytes). Malware is small; multi-megabyte PHP
	 * is almost always a legitimate generated/vendored file, and scanning it
	 * costs far more than it finds.
	 */
	const MAX_FILE_SIZE = 3145728; // 3 MB

	/** Read files in chunks this size, with an overlap so a pattern can't hide on a boundary. */
	const CHUNK_SIZE = 262144; // 256 KB

	/** Overlap between chunks — comfortably longer than the longest pattern. */
	const CHUNK_OVERLAP = 1024;

	/**
	 * Minimum identifier letters (a-zA-Z) required in the readable run after a bare
	 * `<?php`/`<?=` tag before it's treated as real PHP hidden in an uploads file.
	 * Real code always has letters (a function name, a keyword, at least a
	 * superglobal like $_GET); structured-but-coincidental binary (a gamma curve,
	 * an ICC colour profile) that happens to land in printable ASCII usually
	 * doesn't.
	 */
	const MIN_LETTERS_AFTER_TAG = 3;

	/** Extensions always worth scanning, wherever they live. */
	const SCAN_EXTENSIONS = array( 'php', 'phtml', 'php3', 'php4', 'php5', 'php7', 'phar', 'inc', 'js', 'html', 'htm', 'htaccess' );

	/**
	 * The signature table this scan actually runs.
	 *
	 * The built-in table below, merged with whatever the hub publishes and
	 * minus whatever it has withdrawn — see `Rule_Set`. Kept as a thin wrapper
	 * so every caller reads the merged answer and nobody can accidentally scan
	 * with the built-ins alone.
	 *
	 * @return array
	 */
	private static function patterns() {
		// Guarded like `Plugin::safe_init`: an interrupted manual file swap can
		// leave this file next to an older tree with no `Rule_Set` in it, and a
		// scan that fatals mid-walk is worse than one running the built-in
		// table. Falling back is also exactly what an unpaired site does, so the
		// degraded behaviour is a behaviour the product already has.
		if ( ! class_exists( __NAMESPACE__ . '\Rule_Set' ) ) {
			return self::builtin_patterns();
		}
		return Rule_Set::patterns( self::builtin_patterns() );
	}

	/**
	 * Signature table. Each entry: id, severity, a case-insensitive regex, and a
	 * human label. Patterns are matched against raw file text.
	 *
	 * **This is what a site scans with when it has never reached a hub**, which
	 * is why it stays here rather than moving to the hub entirely: a fresh
	 * install, or one whose hub is down, must not be scanning for nothing.
	 *
	 * @return array
	 */
	private static function builtin_patterns() {
		return array(
			// --- Obfuscated execution: no legitimate use in WordPress code. ---
			array(
				'id'       => 'eval_base64',
				'severity' => 'critical',
				'pattern'  => '/eval\s*\(\s*base64_decode\s*\(/i',
				'label'    => 'Executes base64-encoded code (eval(base64_decode(...)))',
			),
			array(
				'id'       => 'eval_gzinflate',
				'severity' => 'critical',
				'pattern'  => '/eval\s*\(\s*gz(inflate|uncompress)\s*\(/i',
				'label'    => 'Executes compressed code (eval(gzinflate(...)))',
			),
			array(
				'id'       => 'eval_rot13',
				'severity' => 'critical',
				'pattern'  => '/eval\s*\(\s*str_rot13\s*\(/i',
				'label'    => 'Executes ROT13-obfuscated code',
			),
			array(
				'id'       => 'gzinflate_base64',
				'severity' => 'critical',
				'pattern'  => '/gz(inflate|uncompress)\s*\(\s*base64_decode\s*\(/i',
				'label'    => 'Layered obfuscation (gzinflate(base64_decode(...)))',
			),
			array(
				// Only reversed names long and odd enough to be unambiguous. NOT
				// "lave" (eval backwards) — that matches "slave", "enclave" and
				// would fire a critical finding on ordinary code.
				'id'       => 'reversed_function_name',
				'severity' => 'critical',
				'pattern'  => '/edoced_46esab|cexe_llehs|ecalper_gerp|noitcnuf_etaerc/i',
				'label'    => 'Reversed function name used to evade scanners',
			),
			array(
				// The /e modifier was removed in PHP 7, so on a supported site this
				// is dead code — but it is still evidence of a past compromise,
				// which is worth surfacing without screaming about it.
				'id'       => 'preg_replace_eval',
				'severity' => 'warning',
				'pattern'  => '/preg_replace\s*\(\s*([\'"])(?:\\\\.|(?!\1).)*[\/#~|!\]}]\w*e\w*\1\s*,/i',
				'label'    => 'preg_replace() with the /e modifier (dead on PHP 7+, but a sign of past infection)',
			),
			array(
				'id'       => 'assert_superglobal',
				'severity' => 'critical',
				'pattern'  => '/assert\s*\(\s*\$_(POST|GET|REQUEST|COOKIE|SERVER)/i',
				'label'    => 'assert() executing request data',
			),

			// --- Direct request-to-execution: the shape of a backdoor. ---
			array(
				'id'       => 'request_to_eval',
				'severity' => 'critical',
				'pattern'  => '/\b(eval|system|exec|passthru|shell_exec|popen|proc_open|pcntl_exec)\s*\(\s*(stripslashes\s*\(\s*)?\$_(POST|GET|REQUEST|COOKIE)\b/i',
				'label'    => 'Runs request data as code or a shell command',
			),
			array(
				'id'       => 'backtick_request',
				'severity' => 'critical',
				'pattern'  => '/`\s*\$_(POST|GET|REQUEST|COOKIE)\s*\[/i',
				'label'    => 'Shell backtick execution of request data',
			),
			array(
				// eval() is not the only way to run request data. A gadget shell
				// hands a superglobal straight to call_user_func[_array]() as the
				// *callable*; nothing legitimate names its function from the
				// request body.
				'id'       => 'request_to_call',
				'severity' => 'critical',
				'pattern'  => '/\bcall_user_func(?:_array)?\s*\(\s*(?:stripslashes\s*\(\s*)?\$_(?:POST|GET|REQUEST|COOKIE|SERVER)\b/i',
				'label'    => 'Runs request data through a dynamic function call',
			),
			array(
				// The variable-function form of the same thing: $_GET['f']().
				'id'       => 'dynamic_call_request',
				'severity' => 'critical',
				'pattern'  => '/\$_(?:POST|GET|REQUEST|COOKIE)\s*\[[^\]\n]{1,60}\]\s*\(/',
				'label'    => 'Calls request data as a function name',
			),

			// --- Authentication & privilege backdoors. ---
			// A plugin is not a webshell to be a backdoor: the second-most common
			// shape of WordPress malware is a plausible-looking plugin that forges
			// a login, plants a hidden administrator, or gates a privileged action
			// on a hard-coded key. Layer A cannot see any of it (this code is not
			// published on wordpress.org, so it has no checksums), and the eval/
			// shell patterns above do not describe it. Each rule here pairs the
			// privileged sink with the thing that makes its use illegitimate, so a
			// legitimate auth/SSO plugin — which sets a session only after checking
			// a password, and never selects the account for the caller — does not
			// match.
			array(
				// wp_set_auth_cookie()/wp_set_current_user() is legitimate in an
				// SSO or magic-link plugin, but only for an account the request
				// authenticated *as*. Selecting the target administrator on the
				// caller's behalf — array_rand() over the admins, or a query keyed
				// to the administrator role — and then forging a session for it is
				// an authentication bypass with no honest form.
				'id'       => 'admin_session_forge',
				'severity' => 'critical',
				'pattern'  => '/(?:[\'"]role[\'"]\s*=>\s*[\'"]administrator[\'"]|array_rand)\s*[\s\S]{0,500}?wp_set_(?:auth_cookie|current_user)\s*\(/i',
				'label'    => 'Forges a login session for an administrator account',
			),
			array(
				// A request value compared to a *string literal* and then, within
				// reach, a privileged sink is the "backdoor password" shape. An
				// OAuth/nonce check compares the request against a stored or
				// session value (a variable), never a constant baked into the file.
				'id'       => 'hardcoded_backdoor_key',
				'severity' => 'critical',
				'pattern'  => '/\$_(?:GET|POST|REQUEST|COOKIE)\b[\s\S]{0,160}?(?:===?|!==?)\s*[\'"][^\'"\n]{6,}[\'"][\s\S]{0,500}?(?:wp_set_auth_cookie|wp_set_current_user|\beval\s*\(|\bcall_user_func|\bassert\s*\(|shell_exec|passthru|proc_open|\bsystem\s*\()/i',
				'label'    => 'Runs a privileged action when request data matches a hard-coded key',
			),
			array(
				// Rewriting the users query to drop rows by a hidden meta flag —
				// the raw NOT IN (SELECT ... usermeta ...) spliced into
				// pre_user_query, or a NOT EXISTS meta clause added in
				// rest_user_query — hides an account from every administrator who
				// looks. Legitimate code adds columns and filters to that screen;
				// it does not subtract users from it.
				'id'       => 'hidden_user_query',
				'severity' => 'critical',
				'pattern'  => '/(?:pre_user_query|rest_user_query)[\s\S]{0,800}?(?:NOT\s+IN\s*\(\s*SELECT[\s\S]{0,200}?usermeta|[\'"]compare[\'"]\s*=>\s*[\'"]NOT\s+EXISTS[\'"])/i',
				'label'    => 'Hides user accounts from the WordPress users list',
			),
			array(
				// wp_create_user()/wp_insert_user() with the administrator role is
				// how core's own installer seeds the first admin — so the honest
				// form passes the credentials as form *variables*. Passing them as
				// a constant or string literal (\s*+(?!\$) — possessive, so the
				// whitespace cannot be given back to slip the lookahead past a
				// leading $) is a self-planting admin, not a registration flow.
				'id'       => 'silent_admin_creation',
				'severity' => 'critical',
				'pattern'  => '/wp_(?:create_user|insert_user)\s*\(\s*+(?!\$)[\s\S]{0,900}?(?:set_role\s*\(\s*[\'"]administrator[\'"]|[\'"]role[\'"]\s*=>\s*[\'"]administrator[\'"])/i',
				'label'    => 'Creates an administrator account from hard-coded credentials',
			),

			// --- Known webshell fingerprints. ---
			array(
				'id'       => 'webshell_marker',
				'severity' => 'critical',
				'pattern'  => '/\b(FilesMan|WSOsetcookie|b374k|c99shell|r57shell|IndoXploit|MiniShell|AnonymousFox)\b/i',
				'label'    => 'Known webshell fingerprint',
			),
			array(
				'id'       => 'php_uname_shell',
				'severity' => 'warning',
				'pattern'  => '/php_uname\s*\(.{0,200}?(shell_exec|passthru|system)\s*\(/is',
				'label'    => 'System fingerprinting next to command execution',
			),

			// --- Obfuscation techniques. ---
			array(
				'id'       => 'obfuscated_superglobal',
				'severity' => 'warning',
				'pattern'  => '/\$\{\s*[\'"]_(?:POST|GET|REQUEST|COOKIE)[\'"]\s*\}|\$GLOBALS\s*\[\s*[\'"]\\\\x/i',
				'label'    => 'Superglobal accessed through an obfuscated name',
			),
			array(
				'id'       => 'long_hex_string',
				'severity' => 'warning',
				'pattern'  => '/(?:\\\\x[0-9a-f]{2}){40,}/i',
				'label'    => 'Long hex-escaped string (common in packed malware)',
			),
			array(
				'id'       => 'long_base64_blob',
				'severity' => 'warning',
				'pattern'  => '/[\'"][A-Za-z0-9+\/]{500,}={0,2}[\'"]/',
				'label'    => 'Very long base64 blob embedded in code',
			),
			array(
				'id'       => 'hidden_iframe',
				'severity' => 'warning',
				'pattern'  => '/<iframe[^>]*(?:width\s*=\s*[\'"]?[01][\'"]?|display\s*:\s*none|visibility\s*:\s*hidden)/i',
				'label'    => 'Hidden iframe',
			),
		);
	}

	/**
	 * Whether the hub has withdrawn a signature raised outside the table.
	 *
	 * Guarded like `patterns()`, and for the same reason: a missing `Rule_Set`
	 * must degrade to "nothing is withdrawn", never to a fatal inside a scan.
	 *
	 * @param string $id Finding id.
	 * @return bool
	 */
	private static function withdrawn( $id ) {
		if ( ! class_exists( __NAMESPACE__ . '\Rule_Set' ) ) {
			return false;
		}
		return Rule_Set::is_withdrawn( $id );
	}

	/**
	 * Whether a file is worth scanning at all.
	 *
	 * Anything with a scannable extension qualifies; so does *every* file under
	 * wp-content/uploads, because that is precisely where PHP hides inside a
	 * `.jpg`. Media files elsewhere are skipped.
	 *
	 * @param string $path       Absolute path.
	 * @param bool   $in_uploads Whether the path is under the uploads dir.
	 * @return bool
	 */
	public static function should_scan( $path, $in_uploads = false ) {
		$size = @filesize( $path ); // phpcs:ignore WordPress.PHP.NoSilencedErrors.Discouraged
		if ( false === $size || $size > self::MAX_FILE_SIZE || 0 === $size ) {
			return false;
		}
		if ( $in_uploads ) {
			return true;
		}
		$ext = strtolower( (string) pathinfo( $path, PATHINFO_EXTENSION ) );
		if ( '' === $ext ) {
			// Extensionless dotfiles like .htaccess report an empty extension.
			$ext = ltrim( strtolower( basename( $path ) ), '.' );
		}
		return in_array( $ext, self::SCAN_EXTENSIONS, true );
	}

	/**
	 * Scan one file and return any findings.
	 *
	 * @param string $path       Absolute path.
	 * @param string $relative   Site-relative path (what gets reported).
	 * @param bool   $in_uploads Whether the file lives under wp-content/uploads.
	 * @return array List of finding arrays.
	 */
	public static function scan_file( $path, $relative, $in_uploads = false ) {
		$handle = @fopen( $path, 'rb' ); // phpcs:ignore WordPress.PHP.NoSilencedErrors.Discouraged, WordPress.WP.AlternativeFunctions.file_system_operations_fopen
		if ( ! $handle ) {
			return array();
		}

		$findings = array();
		$seen     = array();
		$patterns = self::patterns();
		$carry    = '';
		// Line number the current window starts on. Kept explicitly because a
		// match offset is relative to the window, not the file — without this,
		// every finding past the first 256 KB would report a wrong line.
		$base_line = 1;

		while ( ! feof( $handle ) ) {
			$chunk = fread( $handle, self::CHUNK_SIZE ); // phpcs:ignore WordPress.WP.AlternativeFunctions.file_system_operations_fread
			if ( false === $chunk || '' === $chunk ) {
				break;
			}
			// Prepend the tail of the previous chunk so a signature straddling
			// the boundary is still matched exactly once.
			$text = $carry . $chunk;

			foreach ( $patterns as $rule ) {
				if ( isset( $seen[ $rule['id'] ] ) ) {
					continue; // One finding per pattern per file is enough.
				}
				if ( preg_match( $rule['pattern'], $text, $matches, PREG_OFFSET_CAPTURE ) ) {
					$seen[ $rule['id'] ] = true;
					$findings[]          = self::finding(
						$rule,
						$relative,
						$base_line + self::newlines_before( $text, (int) $matches[0][1] ),
						$matches[0][0]
					);
				}
			}

			// PHP hidden inside a non-PHP file under uploads is unambiguous — but a bare
			// tag match is not: JPEG/PNG/WebP data is compressed binary, and a large
			// image has a real chance of containing the 3 bytes "<?=" by pure coincidence.
			// Requiring readable text after the tag isn't enough on its own, either: a
			// gamma curve or ICC colour profile is *structured* binary (bytes clustered in
			// a narrow range, e.g. a slow ramp like "<;<=>>==>>>>>") and can land entirely
			// inside the printable-ASCII range while still being nothing but noise — and
			// because it's copied verbatim into every thumbnail size WordPress generates
			// from the original, the same coincidental match then shows up identically
			// across a whole set of derivative files. Real injected PHP always contains
			// identifier letters — a function name, a keyword, or at minimum a superglobal
			// like $_GET — so on top of the printable-run requirement, require the run to
			// contain actual letters. Random/structured binary noise essentially never
			// does; an image-polyglot webshell (a real image with PHP appended, the actual
			// common attack) still does.
			// Raised from this logic rather than from the table, so the merge in
			// `Rule_Set` has no row to drop — but a signature an operator switched
			// off fleet-wide has to actually stop firing, whichever mechanism
			// raises it.
			if ( $in_uploads && ! isset( $seen['php_in_uploads'] ) && ! self::withdrawn( 'php_in_uploads' )
				&& self::is_non_php_extension( $path )
				&& preg_match( '/<\?(?:php|=)([\x09\x0A\x0D\x20-\x7E]{10,})/i', $text, $m, PREG_OFFSET_CAPTURE )
				&& preg_match_all( '/[A-Za-z]/', $m[1][0] ) >= self::MIN_LETTERS_AFTER_TAG ) {
				$seen['php_in_uploads'] = true;
				$findings[]             = self::finding(
					array(
						'id'       => 'php_in_uploads',
						'severity' => 'critical',
						'label'    => 'PHP code inside a non-PHP file in the uploads folder',
					),
					$relative,
					$base_line + self::newlines_before( $text, (int) $m[0][1] ),
					$m[0][0]
				);
			}

			// Advance past everything except the overlap we're carrying forward.
			$consumed   = max( 0, strlen( $text ) - self::CHUNK_OVERLAP );
			$base_line += substr_count( substr( $text, 0, $consumed ), "\n" );
			$carry      = substr( $text, $consumed );
		}

		fclose( $handle ); // phpcs:ignore WordPress.WP.AlternativeFunctions.file_system_operations_fclose
		return $findings;
	}

	/**
	 * Whether the file's extension is something other than a PHP one.
	 *
	 * @param string $path Absolute path.
	 * @return bool
	 */
	private static function is_non_php_extension( $path ) {
		$ext = strtolower( (string) pathinfo( $path, PATHINFO_EXTENSION ) );
		return '' !== $ext && ! in_array( $ext, array( 'php', 'phtml', 'php3', 'php4', 'php5', 'php7', 'inc' ), true );
	}

	/**
	 * Build a finding row.
	 *
	 * @param array  $rule     Pattern rule (id, severity, label).
	 * @param string $relative Site-relative path.
	 * @param int    $line     1-based line number.
	 * @param string $matched  The matched text.
	 * @return array
	 */
	private static function finding( array $rule, $relative, $line, $matched ) {
		return array(
			'type'     => 'signature',
			'id'       => $rule['id'],
			'severity' => $rule['severity'],
			'label'    => $rule['label'],
			'path'     => $relative,
			'line'     => $line,
			// Truncated and stripped of newlines: this is displayed in the hub,
			// and a matched blob can be arbitrarily long.
			'excerpt'  => self::excerpt( $matched ),
		);
	}

	/**
	 * Shorten and flatten a matched snippet for display.
	 *
	 * @param string $matched Matched text.
	 * @return string
	 */
	private static function excerpt( $matched ) {
		$flat = preg_replace( '/\s+/', ' ', (string) $matched );
		return function_exists( 'mb_substr' ) ? mb_substr( $flat, 0, 200 ) : substr( $flat, 0, 200 );
	}

	/**
	 * Newlines before a byte offset within a string.
	 *
	 * @param string $text   Haystack.
	 * @param int    $offset Byte offset.
	 * @return int
	 */
	private static function newlines_before( $text, $offset ) {
		return substr_count( substr( $text, 0, $offset ), "\n" );
	}
}
