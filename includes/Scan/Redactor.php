<?php
/**
 * Takes the secrets out of an excerpt before it leaves the site.
 *
 * A finding carries up to 200 characters of what matched, and that is what
 * makes it readable: the decoder chain on line 3 is evidence, "a pattern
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
 * and the database. An excerpt from anywhere else is left exactly as matched.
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
	 * The calls whose first argument is a constant's *name* (1.33.1).
	 *
	 * Only there is a capitals-only string kept. Anywhere else it may be the
	 * value: `define( 'DB_PASSWORD', 'HUNTER2XYZ' )` kept its password when
	 * every such string was exempt.
	 */
	const NAME_CALLS = '(?:define|defined|constant|getenv|getenv_docker)\s*\(\s*';

	/**
	 * Replace every secret-shaped string with its length.
	 *
	 * @param string $text Excerpt, or the raw match it will be cut from.
	 * @return string
	 */
	public static function redact( $text ) {
		$text = (string) $text;

		// Quoted strings, including one the excerpt cut off before it closed. A
		// backslash escapes the next character, as `open_quote()` reads it: an
		// escaped quote does not end the string (1.33.1).
		$text = (string) preg_replace_callback(
			'/((?:\b' . self::NAME_CALLS . ')?)(["\'])((?:\\\\.|(?!\2).){' . self::MIN_QUOTED . ',}?)(\2|$)/s',
			function ( $m ) {
				return $m[1] . $m[2] . self::quoted( $m[3], '' !== $m[1] ) . $m[4];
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
		// Opening inside `define( 'DB_PA…`: the string is a name, and is read as
		// one by putting the call back in front of it for the pass.
		$lead = preg_match( '/\b' . self::NAME_CALLS . '["\'][A-Z0-9_]*\z/', (string) $before ) ? 'define(' : '';
		return (string) substr( self::redact( $lead . $open . $matched ), strlen( $lead ) + 1 );
	}

	/**
	 * Redact a match cut from a database value (1.33.1).
	 *
	 * Quoting is what `redact()` keys on, and a setting stored as a plain
	 * string has none: core's `mailserver_pass` and many a plugin's API key are
	 * the bare value, and a hub rule `/.+/` over that option returned it
	 * verbatim. A plain value — not serialized, not JSON — is replaced whole
	 * unless it reads like code or markup with words in it, which is what a
	 * payload rule is there to show and what no password looks like.
	 *
	 * @param string $value   The whole value the match was found in.
	 * @param string $before  Value text up to the match.
	 * @param string $matched The match.
	 * @return string
	 */
	public static function redact_value( $value, $before, $matched ) {
		$value = trim( (string) $value );
		$plain = '' !== $value && ! preg_match( '/\A(?:[aOsibdN]:|[\[{])/', $value );
		if ( $plain && ( ! preg_match( '/[(<]/', $value ) || ! preg_match( '/\s/', $value ) ) ) {
			return self::placeholder( (string) $matched );
		}
		return self::redact_in( $before, $matched );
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
	 * @param string $inner   Contents without the quotes.
	 * @param bool   $is_name Whether the string is a name-taking call's first argument.
	 * @return string
	 */
	private static function quoted( $inner, $is_name = false ) {
		if ( $is_name && preg_match( '/\A[A-Z][A-Z0-9_]*\z/', $inner ) ) {
			return $inner; // A constant's name, never its value.
		}
		// The address stays; credentials in it (`smtp://user:pass@host`) and the
		// query do not.
		if ( preg_match( '#\A(https?://)([^/\s?\#"\'@]*@)?([^\s?\#"\']*)([?\#].*)?\z#is', $inner, $m ) ) {
			return $m[1] . ( '' !== $m[2] ? '[redacted]@' : '' ) . $m[3]
				. ( isset( $m[4] ) && '' !== $m[4] ? '?[redacted]' : '' );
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
	 * `wp-config.php` was the whole list until 1.34.0, and a hub rule
	 * `/DB_PASSWORD.{0,80}/` then returned the password verbatim from every
	 * *other* file that carries it: `wp-config-local.php`, a
	 * `wp-config.php.bak` in uploads, a hand-rolled `local-config.php`, an
	 * `.env`, a must-use plugin holding the site's API keys. Matched on the
	 * shape of the name, since each of those is named that way by people, not
	 * by WordPress. Data files are handled separately (`is_data_path()`).
	 *
	 * @param string $relative Site-relative path.
	 * @return bool
	 */
	public static function is_sensitive_path( $relative ) {
		$path = strtolower( str_replace( '\\', '/', (string) $relative ) );
		$base = basename( $path );
		if ( preg_match( '/^(?:wp-config|local-config|\.env|\.htpasswd)/', $base ) ) {
			return true;
		}
		if ( preg_match( '/\.sql(?:\.|$)/', $base ) ) {
			return true;
		}
		return false !== strpos( $path, 'mu-plugins/' ) && false !== strpos( $base, 'config' );
	}

	/**
	 * Extensions a signature is written to read as code. An excerpt from one
	 * of these is kept as matched (outside the sensitive paths above), because
	 * the code's shape is the evidence.
	 */
	const CODE_EXTENSIONS = array( 'php', 'phtml', 'php3', 'php4', 'php5', 'php7', 'phar', 'inc', 'js', 'mjs', 'html', 'htm', 'svg', 'htaccess' );

	/** Extensions that hold data, wherever they are. */
	const DATA_EXTENSIONS = array( 'sql', 'csv', 'tsv', 'json', 'xml', 'txt', 'log', 'ini', 'yml', 'yaml', 'conf', 'env', 'bak', 'old' );

	/** Longest excerpt kept from a data file. */
	const DATA_EXCERPT = 80;

	/** Shortest unquoted token run replaced in a data excerpt. */
	const DATA_RUN = 16;

	/**
	 * Whether a path holds *data* rather than code (1.34.0).
	 *
	 * Uploads is scanned whatever the extension — that is where PHP hides in a
	 * `.jpg` — so a hub rule also reaches every export, dump and log in the
	 * media library: an `INSERT INTO …users` rule harvested password hashes
	 * from `.sql` files there, and an email regex over CSV exports harvested
	 * customers. A signature needs the *shape* of what matched, never the data
	 * beside it, so an excerpt from a data file is redacted, short and carries
	 * no bare token or address (`redact_data()`).
	 *
	 * @param string $relative   Site-relative path.
	 * @param bool   $in_uploads Whether the file lives under the uploads folder.
	 * @return bool
	 */
	public static function is_data_path( $relative, $in_uploads = false ) {
		$base = strtolower( basename( str_replace( '\\', '/', (string) $relative ) ) );
		$dot  = strrpos( $base, '.' );
		$ext  = false === $dot ? '' : substr( $base, $dot + 1 );
		if ( in_array( $ext, self::DATA_EXTENSIONS, true ) ) {
			return true;
		}
		return (bool) $in_uploads && ! in_array( $ext, self::CODE_EXTENSIONS, true );
	}

	/**
	 * An excerpt from a data file: redacted, token runs and email addresses
	 * replaced, and cut to `DATA_EXCERPT` characters.
	 *
	 * @param string $text Excerpt (already flattened).
	 * @return string
	 */
	public static function redact_data( $text ) {
		$text = self::redact( $text );
		$text = (string) preg_replace_callback(
			'/[A-Za-z0-9._%+\-]+@[A-Za-z0-9.\-]+\.[A-Za-z]{2,}/',
			function ( $m ) {
				return self::placeholder( $m[0] );
			},
			$text
		);
		$text = (string) preg_replace_callback(
			'/(?<!\[)[A-Za-z0-9+\/=_\-$.]{' . self::DATA_RUN . ',}/',
			function ( $m ) {
				return self::placeholder( $m[0] );
			},
			$text
		);
		return function_exists( 'mb_substr' ) ? mb_substr( $text, 0, self::DATA_EXCERPT ) : substr( $text, 0, self::DATA_EXCERPT );
	}
}
