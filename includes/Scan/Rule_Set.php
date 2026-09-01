<?php
/**
 * The signature table the scanner actually runs: what this plugin ships, plus
 * what the hub publishes, minus what the hub has withdrawn.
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
 * fetches it. This class is where the two halves meet, and the merge rule is the
 * whole of it:
 *
 *   built-in patterns  −  the ids the hub withdrew  +  the hub's own rules
 *
 * **A site that has never reached a hub keeps its own table, whole.** Absence
 * grants and never takes away — the direction every switch in this product
 * travels, and here it is load-bearing: the alternative is a fresh install, or
 * one whose hub is down, scanning for nothing at all. The stored copy is
 * likewise kept and used until it is replaced, so a hub outage costs a scan
 * nothing.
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
 * @package JGMaintenance
 */

namespace JGMaintenance\Scan;

defined( 'ABSPATH' ) || exit;

/**
 * Merges the built-in signature table with the hub's published one.
 */
class Rule_Set {

	/** Longest accepted pattern, matching the hub's own cap. */
	const MAX_PATTERN_LENGTH = 500;

	/** Most remote rules accepted, matching the hub's own cap. */
	const MAX_RULES = 400;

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
	 * The signature table to scan with.
	 *
	 * @param array $builtin The plugin's own table.
	 * @return array
	 */
	public static function patterns( array $builtin ) {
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

		$merged = array();
		foreach ( $builtin as $rule ) {
			if ( ! isset( $withdrawn[ $rule['id'] ] ) ) {
				$merged[] = $rule;
			}
		}

		$seen = array();
		foreach ( $merged as $rule ) {
			$seen[ $rule['id'] ] = true;
		}

		$count = 0;
		foreach ( self::remote_rules( $stored ) as $rule ) {
			if ( isset( $seen[ $rule['id'] ] ) ) {
				// A remote rule may not shadow a built-in id. The hub never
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
	 * Forget the memoized table. For tests and for the sync that just replaced it.
	 *
	 * @return void
	 */
	public static function reset() {
		self::$merged = null;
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
