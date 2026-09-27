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
				// The layered decode on its own is **not** a signature, and the
				// corpus is unanimous about why: page-optimize and jetpack-boost
				// both read their asset list out of `-<gzuncompress(base64)>` in
				// a URL, admin-menu-editor stores its options compressed, and
				// UpdraftPlus Premium's addon installer decompresses each addon
				// and writes it to disk. That last one is byte-for-byte a
				// dropper — decode, sanity-check, `file_put_contents` — so
				// "writes the decoded bytes out" cannot be the discriminator
				// without calling UpdraftPlus malware on every site that runs
				// it, and UpdraftPlus Premium is not on wordpress.org, so Layer
				// A can never suppress that finding. What separates the two is
				// the **execution sink**: the decode is wrapped in one, or
				// reaches one within a couple of lines. `eval(gz…(` is already
				// `eval_gzinflate`'s job; this rule is the rest of the sinks.
				'id'       => 'gzinflate_base64',
				'severity' => 'critical',
				'pattern'  => '/(?:(?:\b(?:eval|assert|create_function|call_user_func(?:_array)?|include(?:_once)?|require(?:_once)?)|\$\w{1,32})\s*\(\s*@?\s*gz(?:inflate|uncompress)\s*\(\s*base64_decode\s*\(|gz(?:inflate|uncompress)\s*\(\s*base64_decode\s*\([\s\S]{0,200}?(?:\b(?:eval|assert|create_function|include(?:_once)?|require(?:_once)?)\b|\bcall_user_func|\$\w{1,32}\s*\())/i',
				'label'    => 'Layered obfuscation (gzinflate(base64_decode(...))) feeding code execution',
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
				//
				// A backslash is consumed by `\\.` and by nothing else. When the
				// other branch was `(?!\1).` it could take one too, so every
				// escape in the string doubled the ways to split it, and a long
				// regex literal that was not an /e call backtracked exponentially
				// — past PCRE's limit here, and without end in the hub's Python
				// copy of this table, which has none.
				'id'       => 'preg_replace_eval',
				'severity' => 'warning',
				'pattern'  => '/preg_replace\s*\(\s*([\'"])(?:\\\\.|(?!\1)[^\\\\\n])*[\/#~|!\]}]\w*e\w*\1\s*,/i',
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
				// PHP's backtick operator is `shell_exec()` with no name on it,
				// so a superglobal directly inside one is a command shell. The
				// **shape is right and the context was not**: a docblock writes
				// the same four tokens to *quote* a superglobal in prose —
				// "`$_POST['field']` is unslashed here" — which is how this
				// fired on WooCommerce, WPForms, Jetpack, ACF and nine files of
				// core itself, every one of them a comment. Since a package
				// carrying one critical finding is refused by the hub's
				// pre-scan, that made this rule a block on updating WooCommerce.
				// So the match is anchored per line (`/m`) and lines opening a
				// comment are refused. What may sit between the backtick and
				// the superglobal is deliberately *not* widened: `"`" . $_POST[
				// 'col'] . "`"` is honest SQL identifier quoting, and it is only
				// the absence of anything between them that makes this a shell.
				'id'       => 'backtick_request',
				'severity' => 'critical',
				'pattern'  => '/^(?![ \t]*(?:\*|\/\/|#|\/\*))[^\n]{0,400}?`\s*\$_(?:POST|GET|REQUEST|COOKIE)\s*\[/im',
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
				// **Creating an administrator is not selecting one**, which is
				// where the first version of this went wrong: a PHPUnit test
				// building a fixture (`$this->factory->user->create_and_get(
				// array( 'role' => 'administrator' ) )` then `wp_set_current_user`)
				// has the role literal and the sink next to each other and does
				// nothing at all wrong — it is impersonating an account it just
				// made. So the role literal now only counts when it is the
				// *query* that went looking for one, and `array_rand` keeps its
				// own arm, since picking an admin at random out of a list has no
				// honest reading whatever built the list.
				// **The role key is the scalar one only.** Widening it to
				// `role__in` and a wrapping array put a critical on Backuply,
				// whose restore flow looks up an administrator by exactly that
				// key and then logs the caller in as one — guarded by a
				// restore-time token no pattern can see. A critical there is a
				// hub-side block on updating the plugin, so the rule stays on
				// the shape the three real samples actually use.
				'id'       => 'admin_session_forge',
				'severity' => 'critical',
				'pattern'  => '/(?:\barray_rand\b|(?:new\s+\\\\?WP_User_Query|\bget_users)\s*\([\s\S]{0,200}?[\'"]role[\'"]\s*=>\s*[\'"]administrator[\'"])[\s\S]{0,500}?wp_set_(?:auth_cookie|current_user)\s*\(/i',
				'label'    => 'Forges a login session for an administrator account',
			),
			array(
				// A request value compared to a *string literal* and then, within
				// reach, a privileged sink is the "backdoor password" shape. An
				// OAuth/nonce check compares the request against a stored or
				// session value (a variable), never a constant baked into the file.
				// **The literal has to look like a key, not like an action
				// name**, and that is a positive test on the string itself
				// rather than a negative one on its surroundings. Every honest
				// match in the corpus compared a request against a *name* —
				// `'wpsclogout'` in WP Super Cache, `'subscriptions_api'` in
				// WooCommerce PayPal Payments, `'wp_kses_scripts'` in a
				// shapepress-dsgvo sanitiser loop — all of them plain lowercase
				// words. Every backdoor key is a password: `ingSojSZe*))vlv`,
				// `8quk07&Un2bZdRY`, a 64-character hex digest. So the lookahead
				// asks for one character that an action name does not have, a
				// digit or a symbol. A nonce-or-capability lookahead was the
				// other candidate and was **not** taken: two of the three honest
				// matches guard properly and would have been cleared by it, but
				// the third has no guard in the window at all, and a negative
				// lookahead is evadable by writing the word `wp_verify_nonce`
				// into a comment — a positive test on the key cannot be talked
				// out of firing by anything the file merely says.
				'id'       => 'hardcoded_backdoor_key',
				'severity' => 'critical',
				'pattern'  => '/\$_(?:GET|POST|REQUEST|COOKIE)\b[\s\S]{0,160}?(?:===?|!==?)\s*[\'"](?=[^\'"\n]{0,80}[\d!@#$%^&*()+=\[\]{}<>?~|,;])[^\'"\n]{6,}[\'"][\s\S]{0,500}?(?:wp_set_auth_cookie|wp_set_current_user|\beval\s*\(|\bcall_user_func|\bassert\s*\(|shell_exec|passthru|proc_open|\bsystem\s*\()/i',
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
				// wp_create_user/wp_insert_user with the administrator role is
				// how core's own installer seeds the first admin — so the honest
				// form passes the credentials as form *variables*, and the
				// hard-coded form is a self-planting admin, not a registration
				// flow. **The test has to be on the credential values, not on
				// the first character after the opening bracket.** The old
				// possessive-whitespace lookahead read exactly one character and
				// so answered a different question. The name of the function
				// written in prose inside a comment passed it, since an empty
				// argument list has nothing there to be a dollar sign, and the
				// match then ran on to an unrelated administrator role 900 bytes
				// further down; the Temporary Login plugin passed it too, since
				// its array literal opens with a bracket while every credential
				// inside is a variable. So the rule now reads the values: a
				// first positional argument that is a quoted string or an
				// ALL-CAPS constant — the status-page-widget-z shape, three
				// constants for login, password and address — or an array whose
				// user_login/user_pass is one of those. The scoped
				// case-sensitivity flag keeps the constant arm upper-case under
				// the rule's own /i, so the word array is not read as one.
				'id'       => 'silent_admin_creation',
				'severity' => 'critical',
				'pattern'  => '/wp_(?:create_user|insert_user)\s*\(\s*+(?:(?:[\'"][^\'"\n]{1,64}[\'"]|(?-i:[A-Z_][A-Z0-9_]{2,}))\s*,|(?:array\s*\(|\[)[^;]{0,300}?[\'"]user_(?:login|pass)[\'"]\s*=>\s*(?:[\'"][^\'"\n]{0,64}[\'"]|(?-i:[A-Z_][A-Z0-9_]{2,})))[\s\S]{0,900}?(?:set_role\s*\(\s*[\'"]administrator[\'"]|[\'"]role[\'"]\s*=>\s*[\'"]administrator[\'"])/i',
				'label'    => 'Creates an administrator account from hard-coded credentials',
			),
			array(
				// The June 2024 wordpress.org wave did not call wp_insert_user at
				// all — it wrote the rows itself, which skips every hook, every
				// capability check and every plugin watching for a new account.
				// Nothing honest does: a plugin that wants a user calls the API,
				// and a plugin with its own `users` table does not write
				// `wp_capabilities` or the administrator role into it. The
				// pairing is the discriminator, so a plugin merely *reading*
				// $wpdb->users (a user exporter, a login-log) does not match.
				// **The role token is spelled the way the payload spells it, not
				// the way WordPress does.** social-warfare 4.4.7.1 opens its own
				// mysqli connection and writes `'{$config['prefix']}capabilities'`
				// — so a literal `wp_capabilities` never appears — and puts the
				// role inside a double-quoted PHP string as
				// `'a:1:{s:13:\"administrator\";b:1;}'`, where the character in
				// front of `administrator` is a backslash, not a quote. Asking
				// for `wp_capabilities` or `['"]administrator['"]` missed the
				// one sample this rule was written for; `capabilities['"]` and a
				// backslash-or-quote prefix catch both spellings.
				'id'       => 'sql_admin_insert',
				'severity' => 'critical',
				'pattern'  => '/(?:INSERT\s+INTO\s+[^;\n]{0,60}?users?(?:meta)?\b[\s\S]{0,400}?(?:capabilities[\'"]|[\'"\\\\]administrator)|\$wpdb\s*->\s*insert\s*\(\s*\$wpdb\s*->\s*user(?:s|meta)\b[\s\S]{0,300}?(?:capabilities[\'"]|[\'"\\\\]administrator))/i',
				'label'    => 'Creates an administrator by writing directly to the user tables',
			),
			array(
				// The hidden administrator that comes back: `wp-compat`,
				// `sitespeed`, `php-ini.php` and `DebugMaster` all check for
				// their account on every load and recreate it if an operator
				// deleted it. `silent_admin_creation` catches the form that
				// passes the credentials inline; this catches the one that
				// builds them into a variable first, which that rule's
				// `(?!\$)` deliberately steps over.
				// The discriminator is that the guard names a *literal* account:
				// an honest registration flow asks `username_exists( $login )`
				// about the login somebody just typed, never about a constant.
				'id'       => 'recreated_hidden_user',
				'severity' => 'warning',
				'pattern'  => '/(?:username_exists|email_exists)\s*\(\s*[\'"][^\'"\n]{3,60}[\'"]\s*\)[\s\S]{0,400}?wp_(?:create_user|insert_user)\s*\(/i',
				'label'    => 'Recreates a hard-coded user account whenever it is missing',
			),
			array(
				// `lakit_bkrole`: a request parameter that decides the role of
				// the account being created, which turns self-registration into
				// unauthenticated administrator. Honest user management also
				// takes a role from a form — so the discriminator is *directly*:
				// the superglobal has to reach the role with nothing but
				// sanitizers in between. Graded `warning` rather than
				// `critical` because an admin-side role editor guarded by
				// `current_user_can` can still be written this way, and it is
				// the capability check — which no pattern can see from here —
				// that makes it legitimate.
				'id'       => 'request_role_assignment',
				'severity' => 'warning',
				'pattern'  => '/(?:wp_(?:insert|create|update)_user\s*\([\s\S]{0,300}?[\'"]role[\'"]\s*=>|(?:->|::)\s*(?:set_role|add_role)\s*\()\s*(?:[a-z_]{2,24}\s*\(\s*){0,2}\$_(?:GET|POST|REQUEST)\b/i',
				'label'    => 'Takes a user role straight from request data',
			),
			array(
				// Hiding is not the finding. White-label plugins remove their
				// own row from the plugins list on purpose and managed hosts
				// hide the Must-Use tab, which is why `Plugin_Census` reports
				// the bare filter at `info` as `plugin_list_filtered`. What has
				// no honest form is hiding *and* a privileged sink in the same
				// file — the Balada/`wp-engine-fast-action` shape. Superglobal
				// reads are deliberately not in the sink list: a white-label
				// plugin's admin code reads `$_GET['page']` a few lines from
				// its own filter, and that would be a critical finding on an
				// honest plugin.
				'id'       => 'self_hiding_backdoor',
				'severity' => 'critical',
				'pattern'  => '/(?:pre_current_active_plugins|[\'"]all_plugins[\'"]|show_advanced_plugins)[\s\S]{0,400}?(?:wp_set_auth_cookie|wp_set_current_user|wp_(?:create|insert)_user|\beval\s*\(|file_put_contents|\bunlink\s*\(|\bassert\s*\(|shell_exec|\bsystem\s*\(|base64_decode|curl_exec|wp_remote_post)/i',
				'label'    => 'Hides itself from the plugins list next to a privileged action',
			),

			// --- Code arriving from somewhere other than wordpress.org. ---
			// A plugin that installs code it downloaded, or that runs a
			// structure it downloaded, is how three of the wordpress.org
			// incidents worked. The sinks themselves are ordinary, so each rule
			// pairs the fetch with the thing done to what came back.
			array(
				// `captcha` 4.3.7 and `custom-content-type-manager` 0.9.8.8 both
				// pulled a zip from the author's own host and unpacked it as
				// code — a self-update that wordpress.org neither published nor
				// could withdraw. Demo-content importers download and unzip too,
				// legitimately, which is why the *destination* is the
				// discriminator: a demo importer unpacks into uploads, and
				// premium self-hosting goes through core's upgrader.
				// **The destination is the plugin directories only.** A theme
				// target was in here and had to come out: ocean-extra installs
				// its bundled child theme exactly that way, and both documented
				// incidents unpacked into `wp-content/plugins`. So did
				// `plugin_dir_path`, which names the plugin's *own* folder —
				// where a template-library plugin legitimately unpacks assets.
				// **And the destination is looked for on either side of the
				// call**, because captcha 4.3.6 sets
				// `$extractPath = ABSPATH .'wp-content/plugins/';` two lines
				// above `unzip_file( $zipFile, $extractPath )`; reading only the
				// call's own arguments missed the sample the rule exists for.
				'id'       => 'remote_archive_install',
				'severity' => 'warning',
				'pattern'  => '/(?:download_url|wp_remote_get|curl_exec|file_get_contents)\s*\([\s\S]{0,400}?(?:(?:unzip_file|extractTo)\s*\([^;\n]{0,160}?(?:WPMU_PLUGIN_DIR|WP_PLUGIN_DIR|wp-content\/(?:mu-)?plugins)|(?:WPMU_PLUGIN_DIR|WP_PLUGIN_DIR|wp-content\/(?:mu-)?plugins)[\s\S]{0,200}?(?:unzip_file|extractTo)\s*\()/i',
				'label'    => 'Downloads an archive and unpacks it over the plugin directories',
			),
			array(
				// EssentialPlugin's `class-anylc-admin.php` fetched a body and
				// handed it to `unserialize()`, which is PHP object injection
				// against your own site by design. Core asks its own API in JSON
				// and `maybe_unserialize()` — which this deliberately does not
				// match, the `\b` refusing the `_` in front of it — is for
				// values this site stored itself. `warning` rather than
				// `critical`: a handful of older licensing libraries really did
				// serialize their responses.
				// Both spellings, because `unserialize( curl_exec( $ch ) )` puts
				// the fetch *after* the call in source order and is the more
				// idiomatic of the two — a rule that only read the sequential
				// form would miss the way most people would actually write it.
				// **The URL has to be a literal, and a variable one was tried and
				// reverted.** EssentialPlugin's backdoor reads its endpoint with
				// `file_get_contents( $url )`, so allowing a variable there is
				// the only way this rule sees it — but it also matches
				// `unserialize( file_get_contents( $file ) )`, which is what an
				// honest settings importer does with an uploaded file, often
				// with `allowed_classes => false` right beside it. Ocean Extra
				// alone produced three such warnings, and a warning badges the
				// site. The trade was not worth it: the backdoor's *critical*
				// finding comes from `unserialize_to_dynamic_call` below, which
				// needs no fetch at all, so nothing is lost by keeping this arm
				// narrow.
				'id'       => 'remote_unserialize',
				'severity' => 'warning',
				'pattern'  => '/(?:(?:wp_remote_retrieve_body|curl_exec|file_get_contents\s*\(\s*[\'"]https?:)[\s\S]{0,300}?\bunserialize\s*\(|\bunserialize\s*\(\s*@?(?:[a-z_]{2,24}\s*\(\s*){0,2}(?:wp_remote_retrieve_body|curl_exec|file_get_contents\s*\(\s*[\'"]https?:))/i',
				'label'    => 'Unserializes data fetched from a remote server',
			),
			array(
				// The second half of the same file, and the half with no honest
				// reading at all: `@$clean( $this->version_cache, ... )` — a
				// function *named* by the unserialized remote body. The variable
				// call has to be the whole callee (`$fn(`), so `$this->fn(`,
				// `$wpdb->get_row(` and `$args['cb'](` are all outside it.
				// Carries the same two spellings of the fetch as the rule above.
				// **The third arm is what catches the real EssentialPlugin
				// sample, and it is shaped by two facts about it.** The call is
				// in a *different method* from the `unserialize` — the remote
				// object overwrites `$this->write`, and a later method does
				// `$clean = $this->write; @$clean( … )` — so the window has to
				// reach 800 bytes, far past what a fetch-anchored arm can
				// justify. What pays for that reach is `@`: an error-suppressed
				// call to a function whose *name* is in a variable appears
				// nowhere in 250 popular plugins or eight real installs, which
				// is the measurement that made this arm shippable.
				// The arm is **tempered against line comments** (`\n` then
				// characters that are not `//`, `#` or `*`), because the
				// vendor's fix neuters the backdoor by commenting that one line
				// out. Without the temper the *fixed* release is a critical
				// finding — and since the hub's package pre-scan refuses an
				// update carrying one, the rule would block the patch.
				'id'       => 'unserialize_to_dynamic_call',
				'severity' => 'critical',
				'pattern'  => '/(?:(?:wp_remote_retrieve_body|curl_exec|file_get_contents\s*\(\s*[\'"]https?:)[\s\S]{0,300}?\bunserialize\s*\(|\bunserialize\s*\(\s*@?(?:[a-z_]{2,24}\s*\(\s*){0,2}(?:wp_remote_retrieve_body|curl_exec|file_get_contents\s*\(\s*[\'"]https?:))[\s\S]{0,300}?@?\$[a-z_]\w{0,40}\s*\(|\bunserialize\s*\([\s\S]{0,800}?\n(?:(?!\/\/|\#|\*)[^\n]){0,160}?@\s*\$[a-z_]\w{0,40}\s*\(/i',
				'label'    => 'Calls a function named by data fetched from a remote server',
			),

			// --- Rewriting the site's own plumbing. ---
			array(
				// `WP-antymalwary-bot` put its own reinstaller in `wp-cron.php`,
				// which survives every infected plugin being deleted and runs on
				// a schedule nobody reads. Nothing legitimate writes that file:
				// the plugins that care about cron write `DISABLE_WP_CRON` into
				// wp-config and then *request* `wp-cron.php` over HTTP, which is
				// why only the write sinks are here and `wp_remote_post` is not.
				// `fopen` has to carry a write mode, or reading the file's own
				// size would be a critical finding.
				'id'       => 'wp_cron_overwrite',
				'severity' => 'critical',
				'pattern'  => '/(?:file_put_contents|put_contents)\s*\([^;\n]{0,140}wp-cron\.php|fopen\s*\([^;\n]{0,120}wp-cron\.php[^;\n]{0,24}[\'"][waxc]\+?[\'"]/i',
				'label'    => 'Rewrites wp-cron.php from plugin code',
			),
			array(
				// The June 2024 second wave and EssentialPlugin's payload both
				// ended in wp-config.php, because it is included before anything
				// on every request and no integrity check covers it (Layer A
				// never compares it, by design — it is legitimately edited).
				// But caching plugins write `define( 'WP_CACHE', true )` there
				// and security plugins write constants, so writing the file is
				// not the finding: writing it *next to* obfuscation, a remote
				// fetch, a shell or an account is. Superglobals are deliberately
				// not in that list — a security plugin's settings handler reads
				// `$_POST` a few lines from the write it performs.
				'id'       => 'wp_config_code_write',
				'severity' => 'warning',
				'pattern'  => '/(?:file_put_contents|put_contents|fwrite)\s*\([^;\n]{0,140}wp-config\.php[\s\S]{0,400}?(?:base64_decode|\beval\s*\(|gzinflate|str_rot13|shell_exec|curl_exec|wp_set_auth_cookie|wp_(?:create|insert)_user)|(?:base64_decode|\beval\s*\(|gzinflate|str_rot13|shell_exec|curl_exec|wp_set_auth_cookie|wp_(?:create|insert)_user)[\s\S]{0,400}?(?:file_put_contents|put_contents|fwrite)\s*\([^;\n]{0,140}wp-config\.php/i',
				'label'    => 'Writes code into wp-config.php alongside obfuscation or a remote fetch',
			),
			array(
				// The quietest thing the June 2024 second wave did: rewrite the
				// `Version:` header of every *other* plugin on the site to
				// `999.99.9`, so WordPress believes each one is newer than
				// anything wordpress.org can offer and the site never updates
				// out of the compromise again. A generator writing a fresh
				// `Version:` header into a new style.css is not this; the rule
				// needs a *replace* of an existing one, and a write back to disk
				// within reach of it, in either order.
				// **It also needs a plugin-directory walk in reach, and that is
				// not optional.** UpdraftPlus Premium's addon installer rewrites
				// the `Version:` header of `updraftplus.php` and writes it into
				// `UPDRAFTPLUS_DIR` — its *own* folder — which is an honest
				// plugin doing an honest thing, and it fired this rule as a
				// critical. That plugin is not on wordpress.org, so Layer A can
				// never suppress it: every site running it would have been told
				// it had malware, on every scan, for ever. Requiring
				// `WP_PLUGIN_DIR`/`WPMU_PLUGIN_DIR`/`get_plugins()`/a literal
				// plugins path keeps a plugin rewriting a header inside its own
				// directory silent, while the June 2024 shape — walk every
				// *other* plugin and stamp `999.99.9` on it — still fires.
				'id'       => 'plugin_version_rewrite',
				'severity' => 'critical',
				'pattern'  => '/(?:WP_PLUGIN_DIR|WPMU_PLUGIN_DIR|get_plugins\s*\(|wp-content\/(?:mu-)?plugins)[\s\S]{0,400}?(?:(?:preg_replace|str_i?replace)\s*\([^;\n]{0,100}Version\s*:[\s\S]{0,300}?(?:file_put_contents|fwrite|put_contents)|(?:file_put_contents|fwrite|put_contents)\s*\([\s\S]{0,300}?(?:preg_replace|str_i?replace)\s*\([^;\n]{0,100}Version\s*:)/i',
				'label'    => 'Rewrites the Version: header of files on disk so updates stop',
			),

			// --- Content shown to somebody other than the site's owner. ---
			array(
				// SEO spam is invisible to the person paying for the site by
				// construction: Display Widgets and EssentialPlugin's payload
				// both served the injected pages to crawlers (or to logged-out
				// visitors) and the ordinary page to everybody else, so nobody
				// with a login ever saw it. Caching plugins, bot blockers and
				// analytics all read the user agent honestly, which is why the
				// discriminator is the remote fetch beside it: an honest
				// crawler check decides what to *skip*, not what to download.
				'id'       => 'seo_cloaking',
				'severity' => 'warning',
				'pattern'  => '/HTTP_USER_AGENT[\s\S]{0,200}?(?:googlebot|bingbot|yandex(?:bot)?|baiduspider|slurp)[\s\S]{0,400}?(?:wp_remote_retrieve_body|curl_exec|file_get_contents\s*\(\s*[\'"]https?:)/i',
				'label'    => 'Serves search-engine crawlers remotely fetched content',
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

			// --- Techniques named in Kasturi et al., "Mistrust Plugins You
			// Must" (IEEE S&P / USENIX Sec 2022), whose YODA study of 400K
			// production webservers modelled fourteen malicious-plugin
			// behaviours as dataflows. Four of those had no rule here, and the
			// four below are them; the other ten are covered by the table above
			// or were judged unshippable against this corpus. The paper's own
			// numbers set the grades: the behaviour it reported the most false
			// positives on is the one graded lowest here.
			array(
				// "LibraryFunctionExists". A plugin that finds a PHP library
				// function missing and *reimplements* it rather than including
				// the library — which is how a payload gets `base64_decode` onto
				// a host whose `disable_functions` removed it, and how an older
				// generation of shells hid the decode step from a scanner
				// reading function names. Benign code checks `function_exists`
				// constantly; what it does next is `return`, or include a
				// polyfill package, not define its own `gzinflate`.
				//
				// **`warning`, and the paper is why.** Four of the five false
				// positives in its evaluation were exactly this — real plugins
				// that redefine `base64_decode` when it is absent — so the shape
				// is rare rather than impossible in honest code. The function
				// list is therefore restricted to ones that have existed since
				// PHP 4/5.0 and are never legitimately polyfilled; the genuinely
				// polyfilled names (`str_contains`, `hex2bin`, `random_bytes`,
				// `array_key_first`) are deliberately absent, since a Composer
				// polyfill package is the commonest honest form of this shape
				// and would fire on a large share of any fleet.
				'id'       => 'library_function_redefine',
				'severity' => 'warning',
				'pattern'  => '/function_exists\s*\(\s*([\'"])(base64_decode|base64_encode|gzinflate|gzuncompress|str_rot13|create_function|assert|preg_replace|shell_exec|passthru|system|curl_exec|file_get_contents|file_put_contents)\1\s*\)[\s\S]{0,240}?\bfunction\s+\2\s*\(/i',
				'label'    => 'Redefines a built-in PHP function instead of including the library',
			),
			array(
				// "FunctionReconstruction". A dangerous function's name split
				// across string literals, concatenated into a variable and then
				// called through it — the standard way to keep `eval`,
				// `shell_exec` or `base64_decode` out of a scanner's reach
				// without obfuscating anything else. `reversed_function_name`
				// above catches the same intent spelled backwards; this catches
				// it spelled in pieces.
				//
				// Three or more literals, and the *call* is what makes it a
				// finding: building a string out of fragments is ordinary, and
				// calling that string as a function is not. Kept to `warning`
				// rather than `critical` because obfuscated licensing code in
				// premium plugins uses the same trick, Layer A can never clear a
				// plugin wordpress.org does not publish, and a critical is what
				// the hub's package pre-scan refuses an update on.
				'id'       => 'function_name_reconstruction',
				'severity' => 'warning',
				'pattern'  => '/\$([a-z_]\w{0,32})\s*=\s*(?:[\'"][^\'"\n]{0,24}[\'"]\s*\.\s*){2,}[\'"][^\'"\n]{0,24}[\'"]\s*;[\s\S]{0,400}?@?\$\1\s*\(/i',
				'label'    => 'Builds a function name from string fragments and calls it',
			),
			array(
				// "Cryptominer": write a file, make it executable, run it. The
				// paper's own sequence, and the dynamic twin of
				// `Executable_Scanner`'s `executable_file` — that one finds the
				// binary sitting on the disk, this one finds the code that put
				// it there and started it.
				//
				// **`info`, for `executable_file`'s exact reason.** An image
				// optimiser that fetches platform binaries at runtime does all
				// three of these, correctly, on every install that needs its
				// tools — and it is among the most installed plugins there are.
				// Nothing separates its sequence from a miner's, so a `warning`
				// would badge "Malware found" across most of a fleet. `info`
				// reaches the security tab, badges nothing and alerts nobody,
				// which is the right grade for a fact an operator should see on
				// a site that has no business doing this.
				'id'       => 'executable_dropper',
				'severity' => 'info',
				'pattern'  => '/(?:file_put_contents|fwrite|move_uploaded_file|\bcopy)\s*\([\s\S]{0,300}?\bchmod\s*\([^;\n]{0,120}?0?7[0-7][0-7]\s*[,)][\s\S]{0,300}?(?:\bshell_exec|\bpassthru|\bproc_open|\bpopen|\bsystem|\bexec)\s*\(/i',
				'label'    => 'Writes a file, makes it executable and runs it',
			),
			array(
				// "FakePlugin", the half of it that is a shape rather than a
				// name: run something, then erase the file that ran it. The
				// paper describes the payload arriving in a superglobal, being
				// decoded, executed and deleted — and the deletion is the part
				// with no honest reading, because a plugin file that removes
				// itself after executing code leaves the site with the effect
				// and none of the evidence.
				//
				// Anchored on the *execution* sink rather than on a decode, so
				// an installer that unpacks something and then tidies itself up
				// does not match unless it also ran code. `critical`.
				'id'       => 'self_deleting_payload',
				'severity' => 'critical',
				'pattern'  => '/(?:\beval\s*\(|\bassert\s*\(|\bcreate_function\s*\(|\bshell_exec\s*\(|\bsystem\s*\(|\bpassthru\s*\(|\bproc_open\s*\()[\s\S]{0,400}?\bunlink\s*\(\s*@?\s*(?:__FILE__|\$_SERVER\s*\[\s*[\'"]SCRIPT_FILENAME[\'"]\s*\])/i',
				'label'    => 'Runs code and then deletes the file that ran it',
			),
			array(
				// Where a plugin came from, which the same paper found to be the
				// single largest source of malicious plugins in the wild: a
				// "nulled" marketplace redistributing a paid plugin with a
				// payload added. Those sites stamp their own name into the file
				// they repackage, so the marker is `webshell_marker`'s method
				// pointed at provenance rather than at behaviour — a literal
				// honest code has no reason to contain.
				//
				// **`warning`, not `critical`: this is not a claim that the file
				// is malicious.** The paper is explicit that not every plugin
				// carrying nulled metadata carries malware. What it is is a
				// plugin nobody supports, that will never receive a security
				// update, and that an agency has to know is on a site they are
				// responsible for.
				'id'       => 'nulled_marketplace_marker',
				'severity' => 'warning',
				'pattern'  => '/(?:nulled\s+(?:by|from|version|release)\b|shared\s+on\s+[\w-]+\.(?:com|net|org|co|io)|vestathemes|downloadfreethemes|weadown|wplocker|gplvault|festingervault|nulledteam|themesdad|null24|\bgpldl\b)/i',
				'label'    => 'Carries the branding of a “nulled” plugin marketplace',
			),

			// --- Campaign fingerprints. ---
			// `webshell_marker`'s method applied to WordPress malware rather than
			// to generic shells: a literal that published research ties to one
			// family and that honest code has no reason to contain — a username
			// the payload creates, an option key it writes, a file it drops, the
			// host it reports to. No technique is described and no inference is
			// made, so these are the cheapest rules in the table and the ones
			// least able to be wrong; the price is that they stop working the
			// day a campaign changes a string.
			//
			// They are grouped **by family, not one id per literal**, because
			// the hub groups findings by `id` and titles each group with one
			// label — forty ids would be forty one-line sections. Anything too
			// generic to be safe at `critical` is deliberately left out
			// (`counts.php`, `index.php`, `help`, `Options`, `FCS`, and the fake
			// CVE numbers, which a security plugin's own advisory list would
			// carry). Defanged hosts are written here with the dot escaped; the
			// research that names them writes `example[.]com` only so the text
			// does not auto-link.
			array(
				// **The usernames the payload creates are not in here, and the
				// reason is the sharpest lesson this family has to teach.**
				// `PluginAUTH` and `PluginGuest` were, and they fired on
				// social-warfare **4.4.7.3 — the fixed release** — whose admin
				// notice reads *"you can remove the users with the name
				// PluginAUTH, PluginGuest and/or Options"* and whose cleanup
				// code lists them in an array. A marker naming what an attacker
				// *called* something also matches everybody who writes about it
				// afterwards: the vendor's own remediation, a security plugin's
				// IoC list, a hardening guide pasted into a snippet plugin. What
				// does not get quoted in a cleanup notice is where the payload
				// *phoned*, so the C2 address carries this rule instead — and it
				// still catches every affected release in the wave.
				'id'       => 'campaign_wporg_2024',
				'severity' => 'critical',
				'pattern'  => '/94\.156\.79\.8|\bhostpdf\.co\b|Version\s*:\s*999\.99\.9/i',
				'label'    => 'Indicator of the June 2024 wordpress.org supply-chain malware',
			),
			array(
				// **Payload artefacts only — never the compromised vendor's own
				// identifiers.** `essentialplugin.com`, `wpos-analytics` and
				// `class-anylc-admin` were all in here and all had to come out:
				// the vendor domain is in the `Plugin URI`/`Author URI` header
				// of every one of their 31 plugins, the `wpos-analytics/`
				// directory ships in the *clean* 2.6.6 release, and the fixed
				// 2.6.9.1 still contains the file and the domain with only the
				// call commented out. Matching any of them reports a critical
				// on every site running any of those plugins at any version —
				// and, because the hub's package pre-scan refuses an update
				// carrying a critical finding, also **blocks the very update
				// that fixes it**. The dormant `unserialize` in the fixed
				// release is correctly a `remote_unserialize` warning and that
				// is the right loudness for it.
				'id'       => 'campaign_supply_chain_2026',
				'severity' => 'critical',
				'pattern'  => '/wp-comments-posts\.php|nw9xQmK4|\b_wpc_(?:ak|uid)\b|class-wp-locale-helper\.php|\blakit_bkrole\b|gravityapi\.org|bookmark-canonical\.php|194\.76\.217\.28|\btidio\.cc\b|content-delivery-helper|\bdeveloper_api1\b|emer-run\.php|\bfontswp\.com/i',
				'label'    => 'Indicator of the 2025-26 plugin supply-chain compromises',
			),
			array(
				'id'       => 'campaign_wp_vcd',
				'severity' => 'critical',
				'pattern'  => '/WP_CD_CODE|WP_URL_CD|wp-vcd\.php|class\.(?:theme|plugin)-modules\.php|\barilns\.(?:com|pw|top)|\btrilns\.com|\bratots\.com|ins\.spekt\.pw|vestathemes\.com/i',
				'label'    => 'Indicator of the WP-VCD malware carried by nulled plugins and themes',
			),
			array(
				'id'       => 'campaign_fake_admin_plugin',
				'severity' => 'critical',
				'pattern'  => '/emergency_login_all_admins|adminbackup@wordpress\.org|\bmr_administartor\b|\bwpsecuritypatch\b|wpress-security-wordpress|\bpedro68\b|wp-engine-fast-action|\b94uh9ubh6e1x\b/i',
				'label'    => 'Indicator of a fake plugin that plants a hidden administrator',
			),
			array(
				// Four markers were dropped from this rule under one test —
				// *could honest code contain this?* — and all four failed it.
				// `custom_js_for_specific_pages` and
				// `Flexible_js_for_specific_pages` are what a per-page JavaScript
				// plugin would genuinely call that function; `wp_is_mobile_fix`
				// is shaped exactly like a compatibility shim for core's own
				// `wp_is_mobile()`; `inital.php` is a typo, and a typo is
				// something honest code demonstrably can contain; `DebugMaster`
				// is an ordinary product name. None of them cost coverage:
				// SocGholish, AccessPress and the DebugMaster campaign are each
				// still caught by their C2 hosts in `malware_c2_host`, which is
				// the more durable half of a fingerprint anyway.
				'id'       => 'campaign_planted_plugin',
				'severity' => 'critical',
				'pattern'  => '/\bwp-zexit\b|\bwp-felody\b|\bbeloved-pbn\b|WP-antymalwary-bot|WordfenceSecurity\.php|\bDEpjndDbNc\b|\btEcaKKXEsb\b/i',
				'label'    => 'Indicator of a plugin-shaped payload planted after a break-in',
			),
			array(
				'id'       => 'campaign_legacy_wporg',
				'severity' => 'critical',
				'pattern'  => '/CCTM_Communicator|cptch_wp_auto_update|\bwordpresscore\.com|\bsimplywordpress\.net|\bstopspam\.io|\bgeoip2\.io|\bmaxmind\.io|\bw-p\.io|\bcloud-wp\.org|cloud\.wpserve\.org|\bwpconnect\.org|wp-theme-connect\.com/i',
				'label'    => 'Indicator of the 2016-2019 wordpress.org plugin compromises',
			),
			array(
				'id'       => 'malware_c2_host',
				'severity' => 'critical',
				'pattern'  => '/xfer\.abcxyz\.stream|decentralappps\.com|https?:\/\/(?:[\w-]+\.)*wp(?:gate|srv|sys|ops)\.zip|eeatgoodx\.com|gitbrancher\.com|funcallback\.com|asyncfunctionapi\.com|woocommerce-check\.com|steamycomfort\.fun|kickstar-xbloom\.info|persistancejs\.store|phnwcloud\.qpon|hello-mywordl\.info|\bwp-tracker\.com/i',
				'label'    => 'Contacts a command-and-control host named in published malware research',
			),

			// --- Obfuscation techniques. ---
			array(
				'id'       => 'obfuscated_superglobal',
				'severity' => 'warning',
				'pattern'  => '/\$\{\s*[\'"]_(?:POST|GET|REQUEST|COOKIE)[\'"]\s*\}|\$GLOBALS\s*\[\s*[\'"]\\\\x/i',
				'label'    => 'Superglobal accessed through an obfuscated name',
			),
			array(
				// **Length was the wrong question.** A run of forty `\xNN`
				// escapes is how Symfony's Normalizer and AbstractUnicodeString
				// write their frequency-ordered ASCII table and how Zend's Mime
				// writes its byte table — printable ASCII, so no "is it binary?"
				// test separates them either. What no table can do is *spell*
				// something: a frequency-ordered alphabet holds each character
				// once and an ascending one is monotonic, so neither can put
				// `e`,`v`,`a`,`l` next to each other. The rule therefore asks
				// what the escapes decode to, four characters at a time, with
				// each letter written as the hex class covering both its cases
				// (`e` is `\x65` or `\x45`, hence `\x[46]5`) — `eval`, `se64`
				// (base64), `_POS`/`_GET`/`_REQ`/`_COO`, `sser` (assert),
				// `syst`, `hell` (shell_exec), `ssth` (passthru), `zinf`
				// (gzinflate), `_rot` (str_rot13), `e_fu` (create_function) and
				// `e_pu` (file_put_contents). It overlaps `obfuscated_superglobal`
				// on exactly one shape — `$GLOBALS['\x5f\x50…']` raises both —
				// and the two are asking different questions on purpose: that
				// rule fires on the `$GLOBALS['\x` *context* whatever the
				// escapes say, this one on what they say wherever they are, so
				// `${"\x5f\x50\x4f\x53\x54"}` is caught here and nowhere else.
				'id'       => 'long_hex_string',
				'severity' => 'warning',
				'pattern'  => '/\\\\x(?:[46]5\\\\x[57]6\\\\x[46]1\\\\x[46]c|5f\\\\x(?:[57]0\\\\x[46]f\\\\x[57]3|[46]7\\\\x[46]5\\\\x[57]4|[57]2\\\\x[46]5\\\\x[57]1|[46]3\\\\x[46]f\\\\x[46]f|[57]2\\\\x[46]f\\\\x[57]4)|[57]3\\\\x(?:[46]5\\\\x36\\\\x34|[57]3\\\\x(?:[46]5\\\\x[57]2|[57]4\\\\x[46]8)|[57]9\\\\x[57]3\\\\x[57]4)|[46]8\\\\x[46]5\\\\x[46]c\\\\x[46]c|[57]a\\\\x[46]9\\\\x[46]e\\\\x[46]6|[46]5\\\\x5f\\\\x[57]0\\\\x[57]5|[46]5\\\\x5f\\\\x[46]6\\\\x[57]5)/i',
				'label'    => 'Hex-escaped run spelling a dangerous function or superglobal name',
			),
			array(
				// A 500-character base64 literal is a font, a wasm module, an
				// icon or a lookup table far more often than it is a payload —
				// 38 of them across 250 plugins, six in core, none of them
				// malware. **The blob is only interesting if the file decodes
				// it**, so the rule now wants a `base64_decode(` wrapped around
				// it or following within a couple of lines. That is what
				// separates a data URI from a dropper, and it clears both PHP
				// survivors as well: WooCommerce PayPal Payments' Apple Pay
				// validation string and Smart Slider's stored style value are
				// pushed into arrays, never decoded in place.
				'id'       => 'long_base64_blob',
				'severity' => 'warning',
				'pattern'  => '/base64_decode\s*\(\s*[\'"][A-Za-z0-9+\/]{500,}={0,2}[\'"]|[\'"][A-Za-z0-9+\/]{500,}={0,2}[\'"][\s\S]{0,300}?base64_decode\s*\(/',
				'label'    => 'Very long base64 blob the file decodes in place',
			),
			array(
				// Three separate defects made this the loudest rule in the
				// table (83 files across 250 plugins, five in core, none of them
				// malware). `[01]` with an optional quote either side matched
				// the `1` of `width="100%"`; no word boundary meant
				// `marginwidth="0"` and `frameborder=…` neighbours matched; and
				// the hidden-iframe *technique* is not "an invisible iframe" —
				// jQuery blockUI and plupload both create one deliberately, and
				// core's oEmbed template is a `%1$s` placeholder. What makes an
				// invisible iframe malware is where it points, so the tag must
				// also carry an **external** `src` (absolute or protocol-
				// relative); `javascript:`, `about:blank`, a PHP variable and a
				// printf placeholder are all left alone. A same-origin path is
				// deliberately out of reach too — that is the price of the
				// lookahead, and it buys back a rule an agency will read.
				// **One host is carved out**, and only one: Google Tag Manager's
				// `ns.html` container is published by Google as a zero-by-zero
				// `display:none;visibility:hidden` iframe and pasted verbatim
				// into a large share of every fleet — the consent plugins alone
				// emit it twice. Nothing structural separates it from an
				// injected one, so the choice was between naming it and having
				// the rule fire on most managed sites. The hole it leaves is an
				// attacker pointing that same iframe at a container of their
				// own, which buys them nothing this rule was watching: the
				// noscript iframe runs only for visitors without JavaScript, and
				// the `<script>` half of the same snippet — the half that can
				// actually load a skimmer — is not an iframe at all.
				'id'       => 'hidden_iframe',
				'severity' => 'warning',
				'pattern'  => '/<iframe\b(?=[^>]{0,400}(?<![-\w])src\s*=\s*[\'"]?(?:https?:)?\/\/(?!(?:www\.)?googletagmanager\.com\/ns\.html))[^>]{0,400}?(?:\b(?:width|height)\s*=\s*[\'"]?[01](?![\d.%])|display\s*:\s*none|visibility\s*:\s*hidden)/i',
				'label'    => 'Hidden iframe loading an external URL',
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

		$findings = self::scan_stream( $handle, $relative, $in_uploads );

		fclose( $handle ); // phpcs:ignore WordPress.WP.AlternativeFunctions.file_system_operations_fclose
		return $findings;
	}

	/**
	 * Scan an already-open stream and return any findings.
	 *
	 * The whole of the scan: `scan_file()` is this plus opening the file, and
	 * every rule sees exactly the same bytes either way. Split out because a
	 * rule can only be trusted once it has been run against real payloads, and
	 * the corpora those come from (the wordpress.org SVN, a sample feed) must
	 * never be written to this machine's disk to be read — a webshell is
	 * quarantined within seconds of touching it, and a copy left behind is a
	 * live backdoor sitting in a checkout. A stream can be a socket, a
	 * `php://memory` buffer or a zip entry, so nothing has to land.
	 *
	 * The extension test behind `php_in_uploads` reads `$relative` rather than
	 * a filesystem path for the same reason; the two always name the same file
	 * and therefore carry the same extension.
	 *
	 * @param resource $handle     Open, readable stream positioned at the start.
	 * @param string   $relative   Site-relative path (what gets reported).
	 * @param bool     $in_uploads Whether the file lives under wp-content/uploads.
	 * @return array List of finding arrays.
	 */
	public static function scan_stream( $handle, $relative, $in_uploads = false ) {
		// `scan_file()` never passes a bad handle, but this is a public entry
		// point now: `feof()` on a non-resource is a TypeError on PHP 8, and a
		// scan that fatals mid-walk is worse than one that skips a file — the
		// `Plugin::safe_init` reasoning, applied to the one caller this class
		// does not own.
		if ( ! is_resource( $handle ) ) {
			return array();
		}

		$findings = array();
		$seen     = array();
		$patterns = self::applicable( self::patterns(), $relative );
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
						$matches[0][0],
						self::line_before( $text, (int) $matches[0][1] )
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
				&& self::is_non_php_extension( $relative )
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

		return $findings;
	}

	/**
	 * The rules that apply to one file.
	 *
	 * A hub rule may carry a scope (1.31.0) — some extensions, some folders —
	 * and is only run where it says. Filtered once per file rather than per
	 * chunk, and never for a rule without one, which is every built-in.
	 *
	 * @param array  $patterns Merged table.
	 * @param string $relative Site-relative path.
	 * @return array
	 */
	private static function applicable( array $patterns, $relative ) {
		// An older `Rule_Set` merges no scoped rules, so it has nothing to filter.
		if ( ! method_exists( __NAMESPACE__ . '\Rule_Set', 'in_scope' ) ) {
			return $patterns;
		}
		$out = array();
		foreach ( $patterns as $rule ) {
			if ( Rule_Set::in_scope( $rule, $relative ) ) {
				$out[] = $rule;
			}
		}
		return $out;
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
	 * @param string $before   The line up to the match.
	 * @return array
	 */
	private static function finding( array $rule, $relative, $line, $matched, $before = '' ) {
		// `wp-config.php` holds the site's database password and salts, and a
		// hub rule is a question anyone who can write one gets to ask of it.
		// The match is redacted before the excerpt is cut from it — see
		// `Redactor` — so what the hub stores says *what* matched and never the
		// secret next to it.
		// `$before` is the line up to the match, which is what says whether the
		// match starts inside a string (`Redactor::redact_in()`).
		if ( class_exists( __NAMESPACE__ . '\Redactor' ) && Redactor::is_sensitive_path( $relative ) ) {
			$matched = method_exists( __NAMESPACE__ . '\Redactor', 'redact_in' )
				? Redactor::redact_in( $before, $matched )
				: Redactor::redact( $matched );
		}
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
	 * The text from the start of the line holding `$offset` up to it.
	 *
	 * @param string $text   Haystack.
	 * @param int    $offset Byte offset.
	 * @return string
	 */
	private static function line_before( $text, $offset ) {
		$head  = substr( $text, 0, $offset );
		$break = strrpos( $head, "\n" );
		return false === $break ? $head : substr( $head, $break + 1 );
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
