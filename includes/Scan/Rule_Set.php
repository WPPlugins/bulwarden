<?php
/**
 * Merges the built-in signature table with the hub's published one.
 *
 * @package JGMaintenance
 */

namespace JGMaintenance\Scan;

defined( 'ABSPATH' ) || exit;

/**
 * Merges the built-in signature table with the hub's published one.
 *
 * The signature table the scanner actually runs: the hub's built-in table plus
 * the hub's own additions, minus what the hub has withdrawn.
 *
 * Layer B is a list of regular expressions, and holding all of them in the
 * plugin made every new signature a plugin release — build it, publish it, wait
 * for each site of each fleet to update itself, and only then start catching the
 * thing. A campaign that starts on a Monday is not something to answer on a
 * fortnight's cadence. The opposite case is worse: a signature that turns out to
 * fire on a popular premium plugin was *also* only fixable by a release, while
 * every agency in the product dismissed the same false positive by hand.
 *
 * So the hub publishes the table (`GET /api/scanner/rules`) and `Rule_Sync`
 * fetches it. This class is where the halves meet, and the merge rule is the
 * whole of it:
 *
 *   built-in table  −  the ids the hub withdrew  +  the hub's own rules
 *
 * **Since 1.42.0 the built-in table comes from the hub as well** (`builtin`,
 * `builtin_database`, `builtin_drops` in the stored payload). Until then it was
 * a method of `Signature_Scanner`, and a file holding several dozen remote-control script
 * fingerprints is exactly what a hosting provider's malware scanner looks for:
 * sites were suspended over this plugin's own detector. The plugin now ships
 * no signature at all. The cost is that a site which has never fetched the
 * table scans without one — so `status()` says so, the scan result carries it,
 * and the hub never calls such a scan clean. The stored copy is kept and used
 * until it is replaced, so a hub outage costs a scan nothing.
 *
 * **Nothing arriving from the hub is trusted to be a valid pattern.** A regex
 * runs against every file on this server; one that does not compile makes
 * `preg_match` emit a warning and return false on every file for the rest of the
 * scan, which is a silently useless scan rather than a loud failure. Every
 * remote rule is validated once here — shape, delimiters, modifiers, and a real
 * compile against the empty string — and anything that fails is dropped and
 * counted. The hub validates too; this is the second of two gates because the
 * one that matters is the one closest to the thing being protected.
 *
 * **Four more kinds of rule ride the same payload (1.31.0)**, each under a key
 * of its own so that a plugin predating it never sees one and cannot misread
 * it: `scoped_rules` (a content rule limited to some extensions or folders),
 * `filenames` (a name a campaign drops, `Exploit_Traces`' table), `executables`
 * (an extension `Executable_Scanner` should report) and `database` (a pattern
 * over options, posts, users or cron hooks, `Database_Scanner`). They exist for
 * the reason the table itself moved: each of them was a constant in this plugin,
 * so each new campaign was a release, and a release takes hours to reach a site
 * that a hub row reaches at its next scan. What a rule may *not* do is widen
 * where the scan reads — a scope only ever narrows, and no kind names a folder
 * outside the walk — because a hub that could point the scanner anywhere could
 * read anything, and the excerpt would carry it home.
 */
class Rule_Set {

	/** Longest accepted pattern, matching the hub's own cap. */
	const MAX_PATTERN_LENGTH = 500;

	/** Most remote rules accepted, matching the hub's own cap. */
	const MAX_RULES = 400;

	/** Most built-in content rules accepted. */
	const MAX_BUILTIN_RULES = 400;

	/** Finding id every built-in drop raises (`Exploit_Traces`). */
	const DROP_ID = 'exploit_dropped_file';

	/** Most filename, executable and database rules accepted, each. */
	const MAX_KIND_RULES = 200;

	/** Most entries in one list inside a rule (names, extensions, folders). */
	const MAX_LIST = 50;

	/** Tables a database rule may read, and nothing else. */
	const DATABASE_TARGETS = array( 'option', 'post', 'user', 'cron' );

	/** User columns a `user` rule may match. */
	const USER_FIELDS = array( 'login', 'email', 'display_name', 'url' );

	/**
	 * Extensions a hub may never add to `Executable_Scanner`'s list.
	 *
	 * PHP is Layer B's, and reporting every `.php` on the site as "a program
	 * file" would bury the scan; the rest are what a site is made of.
	 */
	const NEVER_EXECUTABLE = array( 'php', 'phtml', 'php3', 'php4', 'php5', 'php7', 'phar', 'inc', 'js', 'css', 'html', 'htm', 'json', 'txt', 'xml', 'svg', 'jpg', 'jpeg', 'png', 'gif', 'webp' );

	/** Longest accepted label. Bounded because it is rendered by the hub. */
	const MAX_LABEL_LENGTH = 200;

	/** Severities a finding may carry. Anything else is dropped, not coerced. */
	const SEVERITIES = array( 'critical', 'warning', 'info' );

	/**
	 * Delimiters accepted on a remote pattern.
	 *
	 * The same set the hub accepts, and deliberately not PHP's bracket pairs:
	 * `(...)`, `{...}` and `[...]` are legal delimiters and a trap to read, and
	 * a pattern nobody can read is one nobody can review.
	 */
	const DELIMITERS = '/#~%!@';

	/**
	 * Modifiers accepted on a remote pattern.
	 *
	 * `e` is absent on purpose: it made `preg_replace` execute its replacement
	 * as code. PHP 7 removed it, so a pattern carrying it would simply fail to
	 * compile — but refusing it by name says why, rather than leaving the next
	 * reader to work out that the compile error was the point.
	 */
	const MODIFIERS = 'imsxuUDA';

	/**
	 * Memoized merged table for this request.
	 *
	 * A scan walks tens of thousands of files and asks for this once per file;
	 * re-reading the option and re-validating every remote pattern each time
	 * would be the most expensive thing in the scan.
	 *
	 * @var array|null
	 */
	private static $merged = null;

	/**
	 * Memoized validated lists of the other kinds, keyed by payload key.
	 *
	 * @var array
	 */
	private static $kinds = array();

	/**
	 * The signature table to scan with.
	 *
	 * @return array
	 */
	public static function patterns() {
		if ( null !== self::$merged ) {
			return self::$merged;
		}

		$stored    = Rule_Sync::stored();
		$withdrawn = array();
		foreach ( isset( $stored['disabled'] ) && is_array( $stored['disabled'] ) ? $stored['disabled'] : array() as $id ) {
			if ( is_string( $id ) && '' !== $id ) {
				$withdrawn[ $id ] = true;
			}
		}

		// The hub already leaves out what it withdrew; filtering again costs
		// nothing and keeps the two lists from ever disagreeing on a site.
		$merged = array();
		$seen   = array();
		foreach ( self::builtin_rules( $stored ) as $rule ) {
			if ( isset( $withdrawn[ $rule['id'] ] ) || isset( $seen[ $rule['id'] ] ) ) {
				continue;
			}
			$seen[ $rule['id'] ] = true;
			$merged[]            = $rule;
		}

		$count = 0;
		// A scoped rule only goes to a scanner that can honour its scope. After an
		// interrupted swap a pre-1.31 Signature_Scanner can sit beside this file,
		// and it would run a rule written for one folder over every file.
		$scoped = method_exists( __NAMESPACE__ . '\Signature_Scanner', 'applicable' ) ? self::scoped_rules( $stored ) : array();
		foreach ( array_merge( self::remote_rules( $stored ), $scoped ) as $rule ) {
			if ( isset( $seen[ $rule['id'] ] ) ) {
				// A custom rule may not shadow a built-in id. The hub never
				// publishes one, but if it did, the finding shape both sides
				// group by would suddenly mean two different things — and the
				// one an agency has already written false-positive rules
				// against is the one that must survive.
				continue;
			}
			if ( ++$count > self::MAX_RULES ) {
				break;
			}
			$seen[ $rule['id'] ] = true;
			$merged[]            = $rule;
		}

		self::$merged = $merged;
		return $merged;
	}

	/**
	 * Whether a built-in id has been withdrawn by the hub.
	 *
	 * Its own method because `scan_file` raises `php_in_uploads` from its own
	 * logic rather than from the table, so there is no row for the merge above
	 * to drop — and a signature an operator switched off has to actually stop
	 * firing, whichever mechanism raises it.
	 *
	 * @param string $id Finding id.
	 * @return bool
	 */
	public static function is_withdrawn( $id ) {
		$stored = Rule_Sync::stored();
		$list   = isset( $stored['disabled'] ) && is_array( $stored['disabled'] ) ? $stored['disabled'] : array();
		return in_array( $id, $list, true );
	}

	/**
	 * Which signature table a scan runs with: `{state, version, count}`.
	 *
	 * `state` is `ok` when the hub's built-in table is stored and `missing`
	 * when it never arrived — a scan then still verifies checksums and runs
	 * every structural check, but cannot look for attack code, and the hub
	 * must not call what it found (nothing, usually) a clean site. Reported in
	 * the scan result, where the hub reads it (`MalwareScan.signatures`).
	 *
	 * @return array{state:string,version:string,count:int}
	 */
	public static function status() {
		$stored = Rule_Sync::stored();
		return array(
			'state'   => array_key_exists( 'builtin', $stored ) ? 'ok' : 'missing',
			'version' => (string) $stored['version'],
			'count'   => count( self::patterns() ),
		);
	}

	/**
	 * The validated built-in content rules from a stored payload.
	 *
	 * @param array $stored Stored payload.
	 * @return array
	 */
	private static function builtin_rules( array $stored ) {
		$out = array();
		foreach ( isset( $stored['builtin'] ) && is_array( $stored['builtin'] ) ? $stored['builtin'] : array() as $rule ) {
			$valid = self::validate( $rule );
			if ( null !== $valid ) {
				$out[] = $valid;
			}
			if ( count( $out ) >= self::MAX_BUILTIN_RULES ) {
				break;
			}
		}
		return $out;
	}

	/**
	 * The built-in database rules: `{id, severity, label, target, pattern, ...}`.
	 *
	 * @return array
	 */
	public static function builtin_database_rules() {
		return self::kind( 'builtin_database', array( __CLASS__, 'validate_database' ) );
	}

	/**
	 * The built-in names known campaigns drop: `{campaign, names, patterns}`.
	 *
	 * Empty once the hub withdraws `exploit_dropped_file`, the one id they all
	 * raise.
	 *
	 * @return array
	 */
	public static function known_drops() {
		if ( self::is_withdrawn( self::DROP_ID ) ) {
			return array();
		}
		return self::kind( 'builtin_drops', array( __CLASS__, 'validate_drop' ) );
	}

	/**
	 * The hub's pattern for one structural check (1.55.0), or '' when it has none.
	 *
	 * A check that grades what it found by a pattern — `Shadow_Dirs` asking
	 * whether a shadowing index branches on a crawler — reads it from here
	 * rather than carrying it, for the reason the signature table moved to the
	 * hub: a detection string in a plugin file is what a host's own malware
	 * scanner quarantines the plugin for. '' (an older hub, or no table yet)
	 * leaves the check to grade without it.
	 *
	 * @param string $id Check id, e.g. `shadow_index_cloaking`.
	 * @return string Delimited pattern, or ''.
	 */
	public static function check_pattern( $id ) {
		foreach ( self::kind( 'builtin_checks', array( __CLASS__, 'validate_check' ) ) as $check ) {
			if ( $check['id'] === $id ) {
				return $check['pattern'];
			}
		}
		return '';
	}

	/**
	 * A `builtin_checks` entry, normalized, or null: `{id, pattern}`.
	 *
	 * @param mixed $rule Decoded entry.
	 * @return array|null
	 */
	public static function validate_check( $rule ) {
		if ( ! is_array( $rule ) ) {
			return null;
		}
		$id      = isset( $rule['id'] ) ? (string) $rule['id'] : '';
		$pattern = isset( $rule['pattern'] ) ? (string) $rule['pattern'] : '';
		if ( 1 !== preg_match( '/\A[a-z0-9][a-z0-9_-]{0,63}\z/', $id ) || ! self::pattern_is_safe( $pattern ) ) {
			return null;
		}
		return array(
			'id'      => $id,
			'pattern' => $pattern,
		);
	}

	/**
	 * Forget the memoized table. For tests and for the sync that just replaced it.
	 *
	 * @return void
	 */
	public static function reset() {
		self::$merged = null;
		self::$kinds  = array();
	}

	/**
	 * The validated remote rules from a stored payload.
	 *
	 * @param array $stored Stored payload.
	 * @return array
	 */
	private static function remote_rules( array $stored ) {
		$rules = isset( $stored['rules'] ) && is_array( $stored['rules'] ) ? $stored['rules'] : array();
		$out   = array();
		foreach ( $rules as $rule ) {
			$valid = self::validate( $rule );
			if ( null !== $valid ) {
				$out[] = $valid;
			}
		}
		return $out;
	}

	/**
	 * The validated scoped content rules from a stored payload.
	 *
	 * @param array $stored Stored payload.
	 * @return array
	 */
	private static function scoped_rules( array $stored ) {
		$out = array();
		foreach ( isset( $stored['scoped_rules'] ) && is_array( $stored['scoped_rules'] ) ? $stored['scoped_rules'] : array() as $rule ) {
			$valid = self::validate_scoped( $rule );
			if ( null !== $valid ) {
				$out[] = $valid;
			}
		}
		return $out;
	}

	/**
	 * A scoped content rule, normalized, or null.
	 *
	 * **A scope that parses to nothing drops the rule rather than running it
	 * everywhere.** It was written for a narrow place; running it across the
	 * whole site is precisely the false positive the scope was there to avoid,
	 * and a rule that does not run is a loud, cheap failure next to that.
	 *
	 * @param mixed $rule Decoded rule.
	 * @return array|null
	 */
	public static function validate_scoped( $rule ) {
		$valid = self::validate( $rule );
		if ( null === $valid ) {
			return null;
		}
		$scope = self::validate_scope( isset( $rule['scope'] ) ? $rule['scope'] : null );
		if ( null === $scope ) {
			return null;
		}
		$valid['scope'] = $scope;
		return $valid;
	}

	/**
	 * A scope, normalized: `{extensions: [...], paths: [...]}`, or null.
	 *
	 * Paths are prefixes relative to ABSPATH, the form every finding is
	 * reported in. Anything that could climb out of that — an absolute path, a
	 * `..`, a backslash — refuses the whole scope. A scope is only ever a
	 * narrowing of the walk, so there is nothing legitimate it could mean.
	 *
	 * @param mixed $scope Decoded scope.
	 * @return array|null
	 */
	public static function validate_scope( $scope ) {
		if ( ! is_array( $scope ) ) {
			return null;
		}
		$extensions = array();
		foreach ( self::list_of( $scope, 'extensions' ) as $ext ) {
			$ext = strtolower( ltrim( (string) $ext, '.' ) );
			if ( 1 === preg_match( '/\A[a-z0-9]{1,10}\z/', $ext ) ) {
				$extensions[] = $ext;
			}
		}
		$paths = array();
		foreach ( self::list_of( $scope, 'paths' ) as $path ) {
			$path = (string) $path;
			if ( strlen( $path ) > 200 || 1 !== preg_match( '#\A[A-Za-z0-9._\-][A-Za-z0-9._\-/]*\z#', $path ) ) {
				return null;
			}
			if ( in_array( '..', explode( '/', $path ), true ) ) {
				return null;
			}
			$paths[] = $path;
		}
		if ( empty( $extensions ) && empty( $paths ) ) {
			return null;
		}
		return array(
			'extensions' => array_values( array_unique( $extensions ) ),
			'paths'      => array_values( array_unique( $paths ) ),
		);
	}

	/**
	 * Whether a rule applies to a file.
	 *
	 * A rule without a scope applies everywhere, which is every rule before
	 * 1.31.0. With one, the file must satisfy every list the scope has.
	 *
	 * @param array  $rule     Rule as `patterns()` returns it.
	 * @param string $relative Site-relative path.
	 * @return bool
	 */
	public static function in_scope( array $rule, $relative ) {
		if ( empty( $rule['scope'] ) ) {
			return true;
		}
		$relative = ltrim( str_replace( '\\', '/', (string) $relative ), '/' );
		$scope    = $rule['scope'];
		if ( ! empty( $scope['extensions'] ) ) {
			$ext = strtolower( (string) pathinfo( $relative, PATHINFO_EXTENSION ) );
			if ( '' === $ext ) {
				$ext = ltrim( strtolower( basename( $relative ) ), '.' );
			}
			if ( ! in_array( $ext, $scope['extensions'], true ) ) {
				return false;
			}
		}
		if ( empty( $scope['paths'] ) ) {
			return true;
		}
		foreach ( $scope['paths'] as $prefix ) {
			if ( 0 === strpos( $relative, $prefix ) ) {
				return true;
			}
		}
		return false;
	}

	/**
	 * Hub-published names a campaign drops: `{id, severity, label, names, patterns}`.
	 *
	 * @return array
	 */
	public static function filename_rules() {
		return self::kind( 'filenames', array( __CLASS__, 'validate_filename' ) );
	}

	/**
	 * Hub-published extensions to report as program files: `{ext, label, uploads_only}`.
	 *
	 * @return array
	 */
	public static function executable_rules() {
		return self::kind( 'executables', array( __CLASS__, 'validate_executable' ) );
	}

	/**
	 * Hub-published database rules: `{id, severity, label, target, pattern, ...}`.
	 *
	 * @return array
	 */
	public static function database_rules() {
		return self::kind( 'database', array( __CLASS__, 'validate_database' ) );
	}

	/**
	 * One validated, capped, de-duplicated, memoized list from the stored payload.
	 *
	 * @param string   $key       Payload key.
	 * @param callable $validator Returns a normalized rule or null.
	 * @return array
	 */
	private static function kind( $key, $validator ) {
		if ( isset( self::$kinds[ $key ] ) ) {
			return self::$kinds[ $key ];
		}
		$stored = Rule_Sync::stored();
		$out    = array();
		$seen   = array();
		foreach ( isset( $stored[ $key ] ) && is_array( $stored[ $key ] ) ? $stored[ $key ] : array() as $rule ) {
			$valid = call_user_func( $validator, $rule );
			if ( null === $valid ) {
				continue;
			}
			if ( isset( $valid['id'] ) ) {
				$identity = $valid['id'];
			} elseif ( isset( $valid['ext'] ) ) {
				$identity = $valid['ext'];
			} else {
				$identity = $valid['campaign'];
			}
			if ( isset( $seen[ $identity ] ) ) {
				continue;
			}
			$seen[ $identity ] = true;
			$out[]             = $valid;
			if ( count( $out ) >= self::MAX_KIND_RULES ) {
				break;
			}
		}
		self::$kinds[ $key ] = $out;
		return $out;
	}

	/**
	 * A filename rule, normalized, or null.
	 *
	 * **Every name pattern must be anchored at both ends.** It is matched
	 * against a basename, and an unanchored `/luci_/` would call
	 * `class-luci_helpers.php` a dropped shell. A pattern that fails is dropped
	 * on its own; a rule left with nothing to match is dropped whole.
	 *
	 * @param mixed $rule Decoded rule.
	 * @return array|null
	 */
	public static function validate_filename( $rule ) {
		$head = self::validate_head( $rule );
		if ( null === $head ) {
			return null;
		}
		$names = array();
		foreach ( self::list_of( $rule, 'names' ) as $name ) {
			$name = (string) $name;
			if ( '' !== $name && strlen( $name ) <= 128 && '.' !== $name && '..' !== $name
				&& 1 !== preg_match( '#[/\\\\\x00-\x1f]#', $name ) ) {
				$names[] = $name;
			}
		}
		$patterns = array();
		foreach ( self::list_of( $rule, 'patterns' ) as $pattern ) {
			$pattern = (string) $pattern;
			if ( self::pattern_is_safe( $pattern ) && self::is_anchored( $pattern ) ) {
				$patterns[] = $pattern;
			}
		}
		if ( empty( $names ) && empty( $patterns ) ) {
			return null;
		}
		$head['names']    = $names;
		$head['patterns'] = $patterns;
		return $head;
	}

	/**
	 * A built-in drop entry, normalized, or null: `{campaign, names, patterns}`.
	 *
	 * A filename rule without an id of its own — every entry raises
	 * `exploit_dropped_file` and names its campaign in the excerpt, so the next
	 * campaign is a row on the hub and never a new id. The names and patterns
	 * are held to `validate_filename()`'s rules, anchoring included.
	 *
	 * @param mixed $rule Decoded entry.
	 * @return array|null
	 */
	public static function validate_drop( $rule ) {
		if ( ! is_array( $rule ) ) {
			return null;
		}
		$campaign = isset( $rule['campaign'] ) ? trim( (string) $rule['campaign'] ) : '';
		if ( '' === $campaign || strlen( $campaign ) > 64 || 1 === preg_match( '/[\x00-\x1f]/', $campaign ) ) {
			return null;
		}
		$valid = self::validate_filename(
			array(
				'id'       => self::DROP_ID,
				'severity' => 'critical',
				'label'    => $campaign,
				'names'    => isset( $rule['names'] ) ? $rule['names'] : array(),
				'patterns' => isset( $rule['patterns'] ) ? $rule['patterns'] : array(),
			)
		);
		if ( null === $valid ) {
			return null;
		}
		return array(
			'campaign' => $campaign,
			'names'    => $valid['names'],
			'patterns' => $valid['patterns'],
		);
	}

	/**
	 * An executable-extension rule, normalized, or null.
	 *
	 * Additive only: the finding it produces is `Executable_Scanner`'s own
	 * (`executable_file`, or `executable_in_core` under core), graded by that
	 * class's logic. The hub supplies a name for the extension, not a verdict.
	 *
	 * @param mixed $rule Decoded rule.
	 * @return array|null
	 */
	public static function validate_executable( $rule ) {
		if ( ! is_array( $rule ) ) {
			return null;
		}
		$ext   = strtolower( ltrim( isset( $rule['ext'] ) ? (string) $rule['ext'] : '', '.' ) );
		$label = isset( $rule['label'] ) ? trim( (string) $rule['label'] ) : '';
		if ( 1 !== preg_match( '/\A[a-z0-9]{1,10}\z/', $ext ) || in_array( $ext, self::NEVER_EXECUTABLE, true ) || '' === $label ) {
			return null;
		}
		return array(
			'ext'          => $ext,
			'label'        => self::truncate( $label, 100 ),
			'uploads_only' => ! empty( $rule['uploads_only'] ),
		);
	}

	/**
	 * A database rule, normalized, or null.
	 *
	 * The target comes from a fixed list and the rule supplies only patterns:
	 * a hub that could send a query would be sending code, and this plugin runs
	 * no code from anywhere but its own files.
	 *
	 * @param mixed $rule Decoded rule.
	 * @return array|null
	 */
	public static function validate_database( $rule ) {
		$head = self::validate_head( $rule );
		if ( null === $head ) {
			return null;
		}
		$target  = isset( $rule['target'] ) ? (string) $rule['target'] : '';
		$pattern = isset( $rule['pattern'] ) ? (string) $rule['pattern'] : '';
		if ( ! in_array( $target, self::DATABASE_TARGETS, true ) || ! self::pattern_is_safe( $pattern ) ) {
			return null;
		}
		$head['target']  = $target;
		$head['pattern'] = $pattern;

		if ( 'option' === $target ) {
			$names = array();
			foreach ( self::list_of( $rule, 'names' ) as $name ) {
				$name = (string) $name;
				if ( 1 === preg_match( '/\A[A-Za-z0-9_\-.:]{1,191}\z/', $name ) ) {
					$names[] = $name;
				}
			}
			$name_pattern = isset( $rule['name_pattern'] ) ? (string) $rule['name_pattern'] : '';
			if ( '' !== $name_pattern && ! self::pattern_is_safe( $name_pattern ) ) {
				return null;
			}
			$head['names']        = $names;
			$head['name_pattern'] = $name_pattern;
		} elseif ( 'post' === $target ) {
			$types = array();
			foreach ( self::list_of( $rule, 'post_types' ) as $type ) {
				$type = (string) $type;
				if ( 1 === preg_match( '/\A[a-z0-9_\-]{1,20}\z/', $type ) ) {
					$types[] = $type;
				}
			}
			$head['post_types'] = $types;
		} elseif ( 'user' === $target ) {
			$field = isset( $rule['field'] ) && '' !== $rule['field'] ? (string) $rule['field'] : 'login';
			if ( ! in_array( $field, self::USER_FIELDS, true ) ) {
				return null;
			}
			$head['field'] = $field;
		}
		return $head;
	}

	/**
	 * The id, severity and label every finding-raising rule carries, or null.
	 *
	 * @param mixed $rule Decoded rule.
	 * @return array|null
	 */
	private static function validate_head( $rule ) {
		if ( ! is_array( $rule ) ) {
			return null;
		}
		$id       = isset( $rule['id'] ) ? (string) $rule['id'] : '';
		$severity = isset( $rule['severity'] ) ? strtolower( (string) $rule['severity'] ) : '';
		$label    = isset( $rule['label'] ) ? (string) $rule['label'] : '';
		if ( 1 !== preg_match( '/\A[a-z0-9][a-z0-9_-]{0,63}\z/', $id ) || ! in_array( $severity, self::SEVERITIES, true ) || '' === $label ) {
			return null;
		}
		return array(
			'id'       => $id,
			'severity' => $severity,
			'label'    => self::truncate( $label, self::MAX_LABEL_LENGTH ),
		);
	}

	/**
	 * A bounded list out of a decoded array, or an empty one.
	 *
	 * @param array  $from Decoded array.
	 * @param string $key  Key.
	 * @return array
	 */
	private static function list_of( array $from, $key ) {
		return isset( $from[ $key ] ) && is_array( $from[ $key ] ) ? array_slice( array_values( $from[ $key ] ), 0, self::MAX_LIST ) : array();
	}

	/**
	 * Whether a delimited pattern is anchored at both ends of the subject.
	 *
	 * @param string $pattern A pattern `pattern_is_safe()` accepted.
	 * @return bool
	 */
	public static function is_anchored( $pattern ) {
		$pattern   = (string) $pattern;
		$delimiter = $pattern[0];
		$body      = substr( $pattern, 1, strrpos( $pattern, $delimiter ) - 1 );
		$starts    = '^' === substr( $body, 0, 1 ) || '\A' === substr( $body, 0, 2 );
		$ends      = ( '$' === substr( $body, -1 ) && '\$' !== substr( $body, -2 ) ) || '\z' === substr( $body, -2 );
		// And the anchors must hold for the *whole* body: `/^luci_|\.php$/` is
		// anchored on its outer branches only, so it matches any name ending
		// in `.php` — every PHP file on the site (1.34.0). An alternation at
		// the top level, outside every group and class, is refused; one inside
		// a group (`/^(?:a|b)\.php$/`) is what it should be.
		return $starts && $ends && ! self::has_top_level_alternation( $body );
	}

	/**
	 * Whether a pattern body has a `|` outside every group and character class.
	 *
	 * @param string $body Pattern body, without delimiters.
	 * @return bool
	 */
	private static function has_top_level_alternation( $body ) {
		$depth  = 0;
		$class  = false;
		$length = strlen( $body );
		for ( $i = 0; $i < $length; $i++ ) {
			$char = $body[ $i ];
			if ( '\\' === $char ) {
				++$i;
				continue;
			}
			if ( $class ) {
				if ( ']' === $char ) {
					$class = false;
				}
				continue;
			}
			if ( '[' === $char ) {
				$class = true;
			} elseif ( '(' === $char ) {
				++$depth;
			} elseif ( ')' === $char && $depth > 0 ) {
				--$depth;
			} elseif ( '|' === $char && 0 === $depth ) {
				return true;
			}
		}
		return false;
	}

	/**
	 * One remote rule, normalized, or null if it must not be run.
	 *
	 * Public so `Rule_Sync` can count what it is about to store as unusable and
	 * say so, rather than silently keeping rules that will never match.
	 *
	 * @param mixed $rule Decoded rule.
	 * @return array|null
	 */
	public static function validate( $rule ) {
		if ( ! is_array( $rule ) ) {
			return null;
		}

		$id       = isset( $rule['id'] ) ? (string) $rule['id'] : '';
		$severity = isset( $rule['severity'] ) ? strtolower( (string) $rule['severity'] ) : '';
		$pattern  = isset( $rule['pattern'] ) ? (string) $rule['pattern'] : '';
		$label    = isset( $rule['label'] ) ? (string) $rule['label'] : '';

		// The id becomes a grouping key, an anchor and a false-positive rule on
		// the hub, so its shape is ours to insist on rather than to accept.
		if ( 1 !== preg_match( '/\A[a-z0-9][a-z0-9_-]{0,63}\z/', $id ) ) {
			return null;
		}
		if ( ! in_array( $severity, self::SEVERITIES, true ) ) {
			return null;
		}
		if ( '' === $label ) {
			return null;
		}
		if ( ! self::pattern_is_safe( $pattern ) ) {
			return null;
		}

		return array(
			'id'       => $id,
			'severity' => $severity,
			'pattern'  => $pattern,
			'label'    => self::truncate( $label, self::MAX_LABEL_LENGTH ),
		);
	}

	/**
	 * Whether a pattern is one this site is willing to run.
	 *
	 * The compile is the point. A malformed pattern does not throw: `preg_match`
	 * emits a warning and returns `false`, once per file, for the whole rest of
	 * the scan — a scan that finds nothing and says nothing about why. Compiling
	 * it here once, against the empty string, turns that into one dropped rule.
	 *
	 * @param string $pattern Delimited PHP pattern.
	 * @return bool
	 */
	public static function pattern_is_safe( $pattern ) {
		$pattern = (string) $pattern;
		$length  = strlen( $pattern );
		if ( $length < 3 || $length > self::MAX_PATTERN_LENGTH ) {
			return false;
		}

		$delimiter = $pattern[0];
		if ( false === strpos( self::DELIMITERS, $delimiter ) ) {
			return false;
		}
		$end = strrpos( $pattern, $delimiter );
		if ( false === $end || $end < 1 ) {
			return false;
		}
		$body      = substr( $pattern, 1, $end - 1 );
		$modifiers = substr( $pattern, $end + 1 );
		if ( '' === $body ) {
			return false;
		}
		$length = strlen( $modifiers );
		for ( $i = 0; $i < $length; $i++ ) {
			if ( false === strpos( self::MODIFIERS, $modifiers[ $i ] ) ) {
				return false;
			}
		}

		// Silenced deliberately: an invalid pattern is *data* here, not a
		// programming error, and the whole point is to find out without a
		// warning reaching a customer's error log on every file of every scan.
		$result = @preg_match( $pattern, '' ); // phpcs:ignore WordPress.PHP.NoSilencedErrors.Discouraged
		return false !== $result;
	}

	/**
	 * Bound a string without splitting a UTF-8 sequence.
	 *
	 * @param string $value  Value.
	 * @param int    $length Maximum length in bytes.
	 * @return string
	 */
	private static function truncate( $value, $length ) {
		if ( strlen( $value ) <= $length ) {
			return $value;
		}
		return function_exists( 'mb_substr' )
			? mb_substr( $value, 0, $length )
			: substr( $value, 0, $length );
	}
}
