<?php
/**
 * The site's PHP configuration as `phpinfo()` reports it — `GET /jgm/v1/phpinfo`
 * (1.48.0, contract #17).
 *
 * The health snapshot carries the handful of PHP facts the hub grades (version,
 * memory limit, a few extensions). When something on a site misbehaves the
 * question is usually about one of the hundreds it does not carry — which
 * `upload_max_filesize` the pool really runs with, whether `opcache` is on,
 * which `php.ini` was loaded, whether `intl` is compiled in. `phpinfo()` is the
 * answer every host and every plugin author asks for, and reaching it meant an
 * FTP upload of a throwaway file. This hands it to the hub instead.
 *
 * **Structured, not HTML.** The page `phpinfo()` prints is parsed into sections
 * of rows (`{name, rows: [{cells, header, redacted}]}`) and the hub draws its
 * own table; nothing the site printed is ever rendered as markup on the hub.
 *
 * **Only the configuration leaves.** `phpinfo()` is called with
 * `INFO_GENERAL | INFO_CONFIGURATION | INFO_MODULES` — never `INFO_ENVIRONMENT`
 * or `INFO_VARIABLES`, which print the process environment and the request
 * (`$_SERVER`, cookies, the signature headers). Some SAPIs print the same
 * things again inside their own module section (the Apache handler's
 * environment and request-header tables), so any section whose name says
 * environment, headers, variables or cookies is dropped and named in
 * `omitted`. A row whose directive name looks like a credential, or whose
 * value carries one (a session save path with `auth=`, a URL with a password),
 * keeps its name and loses its values (`redacted: true`) — the hub can say a
 * value was withheld rather than show it empty.
 *
 * **"phpinfo is switched off" is not "nothing configured".** Hosts list
 * `phpinfo` in `disable_functions` often enough; the answer then says
 * `source: ini` and is built from `ini_get_all()` and the loaded extensions,
 * which every host allows.
 *
 * Read-only. Audited as `Audit_Log::PHPINFO_SENT`, since it sends part of the
 * site somewhere. Pinned by `tests/standalone/php_info_test.php`.
 *
 * @package JGMaintenance
 */

namespace JGMaintenance\Client;

defined( 'ABSPATH' ) || exit;

/**
 * Builds the PHP configuration payload.
 */
class Php_Info {

	/** Most sections sent; a build with more modules than this is truncated. */
	const MAX_SECTIONS = 150;

	/** Most rows per section. */
	const MAX_ROWS = 500;

	/** Most cells per row (phpinfo uses at most three). */
	const MAX_CELLS = 4;

	/** Longest cell, in bytes. */
	const MAX_CELL = 2000;

	/** Longest section name, in bytes. */
	const MAX_NAME = 100;

	/**
	 * Section names that hold the process environment or the request rather
	 * than configuration. Matched case-insensitively against the name.
	 */
	const DROPPED_SECTION = '/environment|header|variables|cookie/i';

	/** A directive name that looks like it holds a credential. */
	const SECRET_NAME = '/pass(word|wd)?\b|_pw\b|pwd|secret|token(?!izer)|api[_-]?key|private[_-]?key|salt|credential|^\$_|^HTTP_|authori[sz]ation/i';

	/** A value that carries a credential: `auth=…`, `password=…`, `user:pass@host`. */
	const SECRET_VALUE = '/(?:auth|pass(?:word)?|pwd|secret|token)\s*=|:\/\/[^\/\s:@]+:[^@\s\/]+@/i';

	/**
	 * The whole payload.
	 *
	 * @return array
	 */
	public static function collect() {
		$sections = null;
		$source   = 'ini';

		if ( self::phpinfo_available() ) {
			$html = self::capture();
			if ( '' !== $html ) {
				$parsed = self::parse_html( $html );
				if ( ! empty( $parsed ) ) {
					$sections = $parsed;
					$source   = 'phpinfo';
				}
			}
		}

		if ( null === $sections ) {
			$sections = self::from_ini(
				function_exists( 'ini_get_all' ) ? ini_get_all( null, true ) : array(),
				get_loaded_extensions()
			);
		}

		$filtered = self::filter( $sections );

		return array(
			'generated_at'  => time(),
			'agent_version' => BULW_VERSION,
			'php_version'   => PHP_VERSION,
			'sapi'          => PHP_SAPI,
			'source'        => $source,
			'sections'      => $filtered['sections'],
			'omitted'       => $filtered['omitted'],
			'redacted'      => $filtered['redacted'],
			'truncated'     => $filtered['truncated'],
		);
	}

	/**
	 * Whether `phpinfo()` may be called here.
	 *
	 * PHP 8 removes a disabled function altogether; PHP 7 keeps it defined and
	 * warns, so `disable_functions` is read as well.
	 *
	 * @return bool
	 */
	public static function phpinfo_available() {
		if ( ! function_exists( 'phpinfo' ) ) {
			return false;
		}
		$disabled = strtolower( (string) ini_get( 'disable_functions' ) );
		$names    = array_map( 'trim', explode( ',', $disabled ) );
		return ! in_array( 'phpinfo', $names, true );
	}

	/**
	 * The page `phpinfo()` prints for the configuration groups only.
	 *
	 * @return string '' when it could not be captured.
	 */
	private static function capture() {
		$level = ob_get_level();
		try {
			ob_start();
			// phpcs:ignore WordPress.PHP.DevelopmentFunctions.prevent_path_disclosure_phpinfo -- buffered and parsed, never echoed; only the signed hub reads it, redacted.
			phpinfo( INFO_GENERAL | INFO_CONFIGURATION | INFO_MODULES );
			$html = (string) ob_get_clean();
		} catch ( \Throwable $e ) {
			$html = '';
		}
		while ( ob_get_level() > $level ) {
			ob_end_clean();
		}
		return $html;
	}

	/**
	 * Parse the HTML page `phpinfo()` prints into sections of rows.
	 *
	 * The page is a run of `<h2>` headings, each followed by tables; whatever
	 * comes before the first heading is the general block (version, build,
	 * loaded ini files), returned with an empty name for the hub to word.
	 *
	 * @param string $html The captured page.
	 * @return array List of `{name, rows}`; empty when the page had no tables
	 *               (a text-mode SAPI, or nothing printed).
	 */
	public static function parse_html( $html ) {
		$body = stristr( $html, '<body' );
		$body = false === $body ? $html : $body;

		$parts    = preg_split( '#<h2[^>]*>(.*?)</h2>#is', $body, -1, PREG_SPLIT_DELIM_CAPTURE );
		$sections = array();
		if ( ! is_array( $parts ) ) {
			return $sections;
		}

		// The parts alternate: the general block first, then each section's
		// name followed by its body.
		$count = count( $parts );
		for ( $i = 0; $i < $count; $i += 2 ) {
			$name = 0 === $i ? '' : self::text( $parts[ $i - 1 ] );
			$rows = self::rows( $parts[ $i ] );
			if ( empty( $rows ) ) {
				continue;
			}
			$sections[] = array(
				'name' => $name,
				'rows' => $rows,
			);
		}
		return $sections;
	}

	/**
	 * The table rows in one chunk of the page.
	 *
	 * @param string $chunk HTML between two headings.
	 * @return array List of `{cells, header}`.
	 */
	private static function rows( $chunk ) {
		$rows = array();
		if ( ! preg_match_all( '#<tr[^>]*>(.*?)</tr>#is', $chunk, $trs ) ) {
			return $rows;
		}
		foreach ( $trs[1] as $tr ) {
			if ( ! preg_match_all( '#<(td|th)[^>]*>(.*?)</\1>#is', $tr, $cells ) ) {
				continue;
			}
			$texts = array();
			foreach ( $cells[2] as $cell ) {
				$texts[] = self::text( $cell );
			}
			$rows[] = array(
				'cells'  => $texts,
				'header' => in_array( 'th', array_map( 'strtolower', $cells[1] ), true ),
			);
		}
		return $rows;
	}

	/**
	 * One cell's text: tags gone, entities decoded, whitespace tidied.
	 *
	 * @param string $html Cell markup.
	 * @return string
	 */
	private static function text( $html ) {
		$text = preg_replace( '#<br\s*/?>#i', "\n", (string) $html );
		// phpcs:ignore WordPress.WP.AlternativeFunctions.strip_tags_strip_tags -- phpinfo()'s own markup, no script/style; keeps the parser free of WordPress for the standalone test.
		$text = html_entity_decode( strip_tags( (string) $text ), ENT_QUOTES, 'UTF-8' );
		return trim( (string) preg_replace( '/[ \t]+/', ' ', $text ) );
	}

	/**
	 * The same shape built without `phpinfo()`, for a host that disabled it.
	 *
	 * Directives are grouped by the part of their name before the first dot
	 * (`session.save_path` under `session`; undotted ones under `Core`), which
	 * is how `phpinfo()` itself groups most of them.
	 *
	 * @param array|false $ini        `ini_get_all( null, true )`.
	 * @param array|false $extensions `get_loaded_extensions()`.
	 * @return array List of `{name, rows}`.
	 */
	public static function from_ini( $ini, $extensions ) {
		$general  = array(
			array( 'PHP Version', PHP_VERSION ),
			array( 'Server API', PHP_SAPI ),
			array( 'System', PHP_OS ),
			array( 'Loaded Configuration File', (string) php_ini_loaded_file() ),
			array( 'Additional .ini files parsed', (string) php_ini_scanned_files() ),
		);
		$sections = array(
			array(
				'name' => '',
				'rows' => array_map( array( __CLASS__, 'plain_row' ), $general ),
			),
		);

		$groups = array();
		foreach ( is_array( $ini ) ? $ini : array() as $directive => $values ) {
			$dot   = strpos( (string) $directive, '.' );
			$group = false === $dot ? 'Core' : substr( (string) $directive, 0, $dot );
			if ( ! isset( $groups[ $group ] ) ) {
				$groups[ $group ] = array(
					array(
						'cells'  => array( 'Directive', 'Local Value', 'Master Value' ),
						'header' => true,
					),
				);
			}
			$groups[ $group ][] = self::plain_row(
				array(
					(string) $directive,
					self::ini_value( is_array( $values ) && isset( $values['local_value'] ) ? $values['local_value'] : null ),
					self::ini_value( is_array( $values ) && isset( $values['global_value'] ) ? $values['global_value'] : null ),
				)
			);
		}
		ksort( $groups, SORT_STRING | SORT_FLAG_CASE );
		foreach ( $groups as $group => $rows ) {
			$sections[] = array(
				'name' => (string) $group,
				'rows' => $rows,
			);
		}

		$names = is_array( $extensions ) ? array_map( 'strval', $extensions ) : array();
		sort( $names, SORT_STRING | SORT_FLAG_CASE );
		if ( ! empty( $names ) ) {
			$sections[] = array(
				'name' => 'Loaded extensions',
				'rows' => array( self::plain_row( array( implode( ', ', $names ) ) ) ),
			);
		}
		return $sections;
	}

	/**
	 * A data row from a list of strings.
	 *
	 * @param array $cells Cell texts.
	 * @return array
	 */
	private static function plain_row( array $cells ) {
		return array(
			'cells'  => array_map( 'strval', $cells ),
			'header' => false,
		);
	}

	/**
	 * An ini value as `phpinfo()` would print it.
	 *
	 * @param mixed $value Raw value.
	 * @return string
	 */
	private static function ini_value( $value ) {
		if ( null === $value || '' === $value ) {
			return 'no value';
		}
		return (string) $value;
	}

	/**
	 * Drop the sections that are not configuration, withhold credential-shaped
	 * values, and bound everything.
	 *
	 * @param array $sections List of `{name, rows}`.
	 * @return array `{sections, omitted, redacted, truncated}`.
	 */
	public static function filter( array $sections ) {
		$out       = array();
		$omitted   = array();
		$redacted  = 0;
		$truncated = false;

		foreach ( $sections as $section ) {
			$name = self::cap( isset( $section['name'] ) ? (string) $section['name'] : '', self::MAX_NAME );
			if ( '' !== $name && preg_match( self::DROPPED_SECTION, $name ) ) {
				$omitted[] = $name;
				continue;
			}
			if ( count( $out ) >= self::MAX_SECTIONS ) {
				$truncated = true;
				break;
			}

			$rows = array();
			foreach ( isset( $section['rows'] ) && is_array( $section['rows'] ) ? $section['rows'] : array() as $row ) {
				if ( count( $rows ) >= self::MAX_ROWS ) {
					$truncated = true;
					break;
				}
				$cells = array();
				foreach ( array_slice( isset( $row['cells'] ) ? (array) $row['cells'] : array(), 0, self::MAX_CELLS ) as $cell ) {
					$cells[] = self::cap( (string) $cell, self::MAX_CELL );
				}
				$header = ! empty( $row['header'] );
				$hidden = ! $header && self::is_secret( $cells );
				if ( $hidden ) {
					++$redacted;
					$count = count( $cells );
					for ( $c = 1; $c < $count; $c++ ) {
						$cells[ $c ] = '';
					}
					if ( 1 === $count ) {
						$cells[0] = '';
					}
				}
				$rows[] = array(
					'cells'    => $cells,
					'header'   => $header,
					'redacted' => $hidden,
				);
			}
			$out[] = array(
				'name' => $name,
				'rows' => $rows,
			);
		}

		return array(
			'sections'  => $out,
			'omitted'   => array_values( array_unique( $omitted ) ),
			'redacted'  => $redacted,
			'truncated' => $truncated,
		);
	}

	/**
	 * Whether a row's values must be withheld.
	 *
	 * @param array $cells Cell texts; the first names the directive.
	 * @return bool
	 */
	public static function is_secret( array $cells ) {
		if ( empty( $cells ) ) {
			return false;
		}
		if ( count( $cells ) > 1 && preg_match( self::SECRET_NAME, (string) $cells[0] ) ) {
			return true;
		}
		foreach ( $cells as $index => $cell ) {
			if ( 0 === $index && count( $cells ) > 1 ) {
				continue;
			}
			if ( preg_match( self::SECRET_VALUE, (string) $cell ) ) {
				return true;
			}
		}
		return false;
	}

	/**
	 * Cut a string to at most `$max` bytes without splitting a UTF-8 character.
	 *
	 * @param string $text Text.
	 * @param int    $max  Byte limit.
	 * @return string
	 */
	private static function cap( $text, $max ) {
		if ( strlen( $text ) <= $max ) {
			return $text;
		}
		return function_exists( 'mb_strcut' ) ? (string) mb_strcut( $text, 0, $max, 'UTF-8' ) : substr( $text, 0, $max );
	}
}
