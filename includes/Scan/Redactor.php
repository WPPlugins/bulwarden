<?php
/**
 * Takes the secrets out of an excerpt before it leaves the site.
 *
 * A finding carries up to 200 characters of what matched, and that is what
 * makes it readable: "eval(base64_decode(" on line 3 is evidence, "a pattern
 * matched" is not. But since 1.19.0 the patterns come from the hub, and a
 * pattern is a question anyone who can write one gets to ask of every file on
 * every site. `/DB_PASSWORD.{0,60}/` is a perfectly valid signature, and without
 * this it would copy the database password of every site in the product into
 * the hub's findings table. 1.31.0 adds database rules over the options table,
 * where API keys, licence keys and SMTP passwords live, which makes the same
 * question broader.
 *
 * **What goes is every quoted string that is not a constant's name, and every
 * long token-shaped run outside one.** Secrets in `wp-config.php` are quoted
 * `define()` arguments, and secrets in the options table are quoted serialized
 * strings — and the salts WordPress generates contain spaces and every kind of
 * punctuation, so no character class could find them unquoted. A long run of
 * base64/hex characters is caught too, since that is what an API key looks like
 * wherever it sits. The code around it stays, so
 * `define( 'AUTH_KEY', '[64 characters]' )` still says what was there.
 *
 * **A quoted URL keeps its address and loses its query string.** In an injected
 * `<script src="…">` the domain *is* the evidence — it is what an operator looks
 * up — while a token, when a URL carries one, is in the query. A base64 payload
 * disappears from the excerpt as well, which costs nothing: the finding's label
 * already says what the code does, and the file itself is where it is read.
 *
 * Applied where a secret is plausible rather than everywhere: `wp-config.php`
 * and the database. A webshell's excerpt elsewhere is left exactly as matched.
 *
 * @package JGMaintenance
 */

namespace JGMaintenance\Scan;

defined( 'ABSPATH' ) || exit;

/**
 * Redacts secret-shaped runs from finding excerpts.
 */
class Redactor {

	/** Shortest unquoted run treated as a secret. Long enough to leave identifiers alone. */
	const MIN_RUN = 24;

	/**
	 * Shortest quoted string treated as a secret: every one (1.31.1).
	 *
	 * It was six, on the reasoning that a shorter string was more likely a
	 * charset than a secret — and a five-character database password is still
	 * the database password, handed to whoever wrote the rule. What keeps the
	 * excerpt readable is the exemption in `quoted()` for a constant's *name*:
	 * `define( 'DB_PASSWORD', '[9 characters]' )` still says which one it was.
	 */
	const MIN_QUOTED = 1;

	/**
	 * Replace every secret-shaped string with its length.
	 *
	 * @param string $text Excerpt, or the raw match it will be cut from.
	 * @return string
	 */
	public static function redact( $text ) {
		$text = (string) $text;

		// Quoted strings, including one the excerpt cut off before it closed.
		$text = (string) preg_replace_callback(
			'/(["\'])((?:(?!\1).){' . self::MIN_QUOTED . ',}?)(\1|$)/s',
			function ( $m ) {
				return $m[1] . self::quoted( $m[2] ) . $m[3];
			},
			$text
		);

		// Long token-shaped runs anywhere else. The placeholder itself is short
		// words and spaces, so this never re-redacts what the step above wrote.
		return (string) preg_replace_callback(
			'/[A-Za-z0-9+\/=_\-]{' . self::MIN_RUN . ',}/',
			function ( $m ) {
				return self::placeholder( $m[0] );
			},
			$text
		);
	}

	/**
	 * Redact a match, knowing what came before it (1.31.1).
	 *
	 * A match rarely starts where a string starts: `/DB_PASSWORD.{0,60}/` begins
	 * *inside* `'DB_PASSWORD'`, so read on its own the closing quote of the name
	 * pairs with the opening quote of the value, the code between them is
	 * redacted, and the password is left outside every "string" — which is how
	 * the first lab pass of 1.31.0 found that a short password survived. The
	 * text before the match says whether it opens inside a string, and in which
	 * quote; the match is then redacted as if that quote were in front of it.
	 *
	 * @param string $before  Text from a point known to be outside any string
	 *                        (a line start, a value start) up to the match.
	 * @param string $matched The match.
	 * @return string
	 */
	public static function redact_in( $before, $matched ) {
		$open = self::open_quote( (string) $before );
		if ( '' === $open ) {
			return self::redact( $matched );
		}
		return (string) substr( self::redact( $open . $matched ), 1 );
	}

	/**
	 * The quote a string is left open in at its end, or ''.
	 *
	 * A backslash escapes the next character inside a string, as in PHP and JS.
	 *
	 * @param string $text Text.
	 * @return string
	 */
	public static function open_quote( $text ) {
		$open   = '';
		$length = strlen( $text );
		for ( $i = 0; $i < $length; $i++ ) {
			$char = $text[ $i ];
			if ( '' !== $open && '\\' === $char ) {
				++$i;
				continue;
			}
			if ( '"' === $char || "'" === $char ) {
				if ( '' === $open ) {
					$open = $char;
				} elseif ( $open === $char ) {
					$open = '';
				}
			}
		}
		return $open;
	}

	/**
	 * The redacted form of one quoted string's contents.
	 *
	 * @param string $inner Contents without the quotes.
	 * @return string
	 */
	private static function quoted( $inner ) {
		if ( preg_match( '/\A[A-Z][A-Z0-9_]*\z/', $inner ) ) {
			return $inner; // A constant's name, never its value.
		}
		if ( preg_match( '#\A(https?://[^\s?\#"\']*)([?\#].*)?\z#is', $inner, $m ) ) {
			return $m[1] . ( isset( $m[2] ) && '' !== $m[2] ? '?[redacted]' : '' );
		}
		return self::placeholder( $inner );
	}

	/**
	 * A placeholder that says how much was removed and nothing else.
	 *
	 * @param string $secret Removed text.
	 * @return string
	 */
	private static function placeholder( $secret ) {
		return '[' . strlen( $secret ) . ' characters]';
	}

	/**
	 * Whether a site-relative path is one whose excerpts must be redacted.
	 *
	 * @param string $relative Site-relative path.
	 * @return bool
	 */
	public static function is_sensitive_path( $relative ) {
		return 'wp-config.php' === strtolower( basename( str_replace( '\\', '/', (string) $relative ) ) );
	}
}
