<?php
/**
 * What the web server hands a stranger, asked by the site itself.
 *
 * The hub's "files open to strangers" check (contract #26) used to ask the
 * site's address for a list of files from the hub's own address. That burst is
 * what hosts' ban tools are written to catch, and the ban then lands on every
 * call the hub makes to the site. So the hub hands the addresses to this class
 * instead (`POST /jgm/v1/exposure {paths}`) and the site asks itself.
 *
 * **The list is the hub's.** This class holds no file names and no content
 * rules: it is told which paths to look at, and for each one it answers facts,
 * never a verdict and never a byte of content:
 *
 * - Is there anything at that path on disk (below the folder the site's home
 *   address serves)? **Nothing there = nothing to download**, so no request is
 *   made at all. On most sites that is most of the list.
 * - When there is, what does the server answer for it — asked twice, at
 *   `127.0.0.1` under the site's own host name (`CURLOPT_RESOLVE`; a host does
 *   not ban itself, and every ban tool ignores the loopback address) and at
 *   the public address, which goes through the CDN or proxy a visitor meets.
 *   Per answer: `status`, `bytes`, `markup` (an HTML page), and either
 *   `same_as_file` (the body *is* the file on disk, compared byte for byte —
 *   which is how a configuration file sent as text is recognised without a
 *   single password-shaped pattern in this code) or, for a folder, `lists_dir`
 *   (the body links to the folder's own entries).
 *
 * Bounded: `MAX_PATHS` paths, `READ_BYTES` of each answer and each file, a
 * `TIMEOUT` per request and a `TIME_BUDGET` per call (what is left is
 * `not_asked`, and `truncated` says so). A vantage that does not connect once
 * is not asked again in the same call. Paths are relative, never `..`, never a
 * query; redirects are not followed (a sign-in page is not the file). Read-only
 * on the site; audited, since it sends facts about the site somewhere.
 *
 * @package JGMaintenance
 */

namespace JGMaintenance\Support;

defined( 'ABSPATH' ) || exit;

/**
 * Answers the hub's "what does the server hand out" question about its paths.
 */
class Exposure_Check {

	/** Most paths in one call. */
	const MAX_PATHS = 30;

	/** Longest path accepted. */
	const MAX_PATH_LENGTH = 300;

	/** How much of each answer, and of each file, is read and compared. */
	const READ_BYTES = 16384;

	/** Shortest stretch that counts as "the body is the file" (smaller files: all of it). */
	const MIN_COMPARE = 64;

	/** Most entries of a folder looked for in its listing. */
	const MAX_ENTRIES = 50;

	/** Seconds per request. */
	const TIMEOUT = 5;

	/** Seconds for the whole call. */
	const TIME_BUDGET = 20;

	/** The two places the site asks from. */
	const VANTAGE_LOCAL  = 'local';
	const VANTAGE_PUBLIC = 'public';

	/**
	 * Overrides for the standalone test: `base_dir`, `base_url`.
	 *
	 * @var array
	 */
	public static $test = array();

	/**
	 * Set while a loopback request is under way, to `host:port:127.0.0.1`.
	 *
	 * @var string
	 */
	private static $resolve = '';

	/**
	 * Whether the curl hook saw the loopback request (no curl = no loopback).
	 *
	 * @var bool
	 */
	private static $resolved = false;

	/**
	 * Answer one call.
	 *
	 * @param mixed $paths The hub's list of paths.
	 * @return array `{ok, results, truncated, server, vantages}` or `{ok: false, refused}`.
	 */
	public static function handle( $paths ) {
		if ( ! is_array( $paths ) || ! $paths ) {
			return array(
				'ok'      => false,
				'refused' => 'no_paths',
			);
		}
		$paths = array_slice( array_values( $paths ), 0, self::MAX_PATHS );

		$base_dir  = self::base_dir();
		$base_url  = self::base_url();
		$began     = microtime( true );
		$down      = array();
		$server    = '';
		$asked     = 0;
		$results   = array();
		$truncated = false;

		foreach ( $paths as $raw ) {
			$path = self::clean_path( $raw );
			if ( null === $path ) {
				$results[] = array(
					'path'    => is_string( $raw ) ? substr( $raw, 0, self::MAX_PATH_LENGTH ) : '',
					'refused' => 'bad_path',
				);
				continue;
			}
			$entry = self::look( $base_dir, $path );
			if ( ! $entry['exists'] ) {
				$results[] = $entry;
				continue;
			}
			$disk = self::disk_facts( $base_dir, $path, $entry['kind'] );
			if ( isset( $disk['size'] ) ) {
				$entry['size'] = $disk['size'];
			}
			$url = $base_url . self::encode( $path );
			foreach ( array( self::VANTAGE_LOCAL, self::VANTAGE_PUBLIC ) as $vantage ) {
				if ( microtime( true ) - $began > self::TIME_BUDGET ) {
					$truncated         = true;
					$entry[ $vantage ] = array( 'error' => 'not_asked' );
					continue;
				}
				if ( isset( $down[ $vantage ] ) ) {
					$entry[ $vantage ] = array( 'error' => $down[ $vantage ] );
					continue;
				}
				++$asked;
				$answer = self::fetch( $url, self::VANTAGE_LOCAL === $vantage );
				if ( isset( $answer['error'] ) ) {
					// One failed connection stands for the rest of this call:
					// asking again only waits out the same timeout.
					$down[ $vantage ]  = $answer['error'];
					$entry[ $vantage ] = array( 'error' => $answer['error'] );
					continue;
				}
				if ( '' === $server && '' !== $answer['server'] ) {
					$server = $answer['server'];
				}
				$entry[ $vantage ] = self::facts( $answer, $entry['kind'], $disk );
			}
			$results[] = $entry;
		}

		Audit_Log::record(
			Audit_Log::EXPOSURE_CHECKED,
			array(
				'paths'    => count( $results ),
				'requests' => $asked,
			)
		);

		return array(
			'ok'        => true,
			'results'   => $results,
			'truncated' => $truncated,
			'server'    => $server,
			'vantages'  => array(
				self::VANTAGE_LOCAL  => isset( $down[ self::VANTAGE_LOCAL ] ) ? $down[ self::VANTAGE_LOCAL ] : 'ok',
				self::VANTAGE_PUBLIC => isset( $down[ self::VANTAGE_PUBLIC ] ) ? $down[ self::VANTAGE_PUBLIC ] : 'ok',
			),
		);
	}

	/**
	 * A path the hub may ask about, relative and normalised, or null.
	 *
	 * A trailing slash means a folder. Refused rather than repaired: `..`, a
	 * backslash, a query or fragment, a percent sign (already encoded), a
	 * scheme, control characters, an empty path.
	 *
	 * @param mixed $raw The hub's value.
	 * @return string|null
	 */
	public static function clean_path( $raw ) {
		if ( ! is_string( $raw ) || strlen( $raw ) > self::MAX_PATH_LENGTH ) {
			return null;
		}
		$path = ltrim( $raw, '/' );
		if ( '' === $path || preg_match( '/[\x00-\x1f\x7f\\\\?#%]/', $path ) || false !== strpos( $path, '://' ) ) {
			return null;
		}
		foreach ( explode( '/', rtrim( $path, '/' ) ) as $segment ) {
			if ( '' === $segment || '.' === $segment || '..' === $segment ) {
				return null;
			}
		}
		return $path;
	}

	/**
	 * What is on disk at the path: `{path, exists, kind}`.
	 *
	 * @param string $base_dir Folder the home address serves, with a slash.
	 * @param string $path     Clean relative path.
	 * @return array
	 */
	private static function look( $base_dir, $path ) {
		$absolute = $base_dir . rtrim( $path, '/' );
		$entry    = array(
			'path'   => $path,
			'exists' => false,
		);
		if ( is_dir( $absolute ) ) {
			$entry['exists'] = true;
			$entry['kind']   = 'dir';
		} elseif ( is_file( $absolute ) ) {
			$entry['exists'] = true;
			$entry['kind']   = 'file';
		} elseif ( file_exists( $absolute ) || is_link( $absolute ) ) {
			$entry['exists'] = true;
			$entry['kind']   = 'other';
		}
		return $entry;
	}

	/**
	 * What the answers are compared with: a file's first bytes, a folder's entries.
	 *
	 * Nothing is read through a link that leads out of the served folder.
	 *
	 * @param string $base_dir Folder the home address serves.
	 * @param string $path     Clean relative path.
	 * @param string $kind     `file`, `dir` or `other`.
	 * @return array `{size, head}` or `{entries}`; empty when unreadable.
	 */
	private static function disk_facts( $base_dir, $path, $kind ) {
		$absolute = $base_dir . rtrim( $path, '/' );
		$real     = realpath( $absolute );
		$root     = realpath( $base_dir );
		if ( false === $real || false === $root
			|| 0 !== strpos( str_replace( '\\', '/', $real ) . '/', rtrim( str_replace( '\\', '/', $root ), '/' ) . '/' ) ) {
			return array();
		}
		if ( 'file' === $kind && is_readable( $real ) ) {
			$size = filesize( $real );
			$head = file_get_contents( $real, false, null, 0, self::READ_BYTES ); // phpcs:ignore WordPress.WP.AlternativeFunctions.file_get_contents_file_get_contents -- a local file, read in part.
			return false === $head ? array() : array(
				'size' => false === $size ? null : (int) $size,
				'head' => $head,
			);
		}
		if ( 'dir' === $kind && is_readable( $real ) ) {
			$entries = array();
			$handle  = opendir( $real );
			if ( false === $handle ) {
				return array();
			}
			$name = readdir( $handle );
			while ( false !== $name && count( $entries ) < self::MAX_ENTRIES ) { // phpcs:ignore Squiz.PHP.DisallowSizeFunctionsInLoops.Found -- the count is what bounds the loop.
				if ( '.' !== $name[0] ) {
					$entries[] = $name;
				}
				$name = readdir( $handle );
			}
			closedir( $handle );
			return array( 'entries' => $entries );
		}
		return array();
	}

	/**
	 * One answer reduced to facts about it.
	 *
	 * @param array  $answer `{status, body, server}`.
	 * @param string $kind   `file`, `dir` or `other`.
	 * @param array  $disk   From `disk_facts()`.
	 * @return array
	 */
	public static function facts( array $answer, $kind, array $disk ) {
		$body  = (string) $answer['body'];
		$facts = array(
			'status' => (int) $answer['status'],
			'bytes'  => strlen( $body ),
			'markup' => (bool) preg_match( '/<\s*(!doctype|html|head|body)\b/i', substr( $body, 0, 4096 ) ),
		);
		if ( 'file' === $kind ) {
			$facts['same_as_file'] = isset( $disk['head'] ) ? self::same_as_file( $body, $disk['head'] ) : null;
		} elseif ( 'dir' === $kind ) {
			$facts['lists_dir'] = isset( $disk['entries'] ) ? self::lists_dir( $body, $disk['entries'] ) : null;
		}
		return $facts;
	}

	/**
	 * Whether a body is the file: the same bytes over the stretch both have.
	 *
	 * Null for an empty file (an empty answer would "match" it). The file may
	 * have grown since it was read (a log), so the body need only begin with
	 * what was read, or the other way round, over at least `MIN_COMPARE`
	 * bytes — all of a smaller file.
	 *
	 * @param string $body Answer body, at most `READ_BYTES`.
	 * @param string $head The file's first `READ_BYTES`.
	 * @return bool|null
	 */
	public static function same_as_file( $body, $head ) {
		if ( '' === $head ) {
			return null;
		}
		$length = min( strlen( $body ), strlen( $head ) );
		if ( $length < min( self::MIN_COMPARE, strlen( $head ) ) ) {
			return false;
		}
		return substr( $body, 0, $length ) === substr( $head, 0, $length );
	}

	/**
	 * Whether a body links to a folder's own entries, as a listing does.
	 *
	 * Null when the folder has no entries to look for. A listing links each
	 * entry by its bare name; at least two (or the only one) must appear.
	 *
	 * @param string $body    Answer body.
	 * @param array  $entries Names in the folder.
	 * @return bool|null
	 */
	public static function lists_dir( $body, array $entries ) {
		if ( ! $entries ) {
			return null;
		}
		$found = 0;
		foreach ( $entries as $name ) {
			foreach ( array( $name, rawurlencode( $name ) ) as $form ) {
				if ( preg_match( '/href\s*=\s*["\']' . preg_quote( $form, '/' ) . '\/?["\']/i', $body ) ) {
					++$found;
					break;
				}
			}
		}
		return $found >= min( 2, count( $entries ) );
	}

	/**
	 * One GET of the site's own address, from the loopback address or publicly.
	 *
	 * @param string $url   Full address.
	 * @param bool   $local Ask at 127.0.0.1 under the address's own host name.
	 * @return array `{status, body, server}` or `{error}`.
	 */
	private static function fetch( $url, $local ) {
		$args = array(
			'timeout'             => self::TIMEOUT,
			'redirection'         => 0,
			'limit_response_size' => self::READ_BYTES,
			'sslverify'           => false, // The question is what is sent, not whose certificate it is.
			'headers'             => array( 'Cache-Control' => 'no-cache' ),
			'user-agent'          => 'Bulwarden/' . ( defined( 'BULW_VERSION' ) ? BULW_VERSION : '0' ) . ' (self-check)',
		);
		if ( $local ) {
			$host = wp_parse_url( $url, PHP_URL_HOST );
			$port = wp_parse_url( $url, PHP_URL_PORT );
			if ( ! $port ) {
				$port = 'https' === wp_parse_url( $url, PHP_URL_SCHEME ) ? 443 : 80;
			}
			self::$resolve  = $host . ':' . $port . ':127.0.0.1';
			self::$resolved = false;
			add_action( 'http_api_curl', array( __CLASS__, 'pin_loopback' ), 10, 3 ); // phpcs:ignore WordPress.NamingConventions.PrefixAllGlobals.NonPrefixedHooknameFound -- core's.
		}
		$response = wp_remote_get( $url, $args );
		if ( $local ) {
			remove_action( 'http_api_curl', array( __CLASS__, 'pin_loopback' ), 10 ); // phpcs:ignore WordPress.NamingConventions.PrefixAllGlobals.NonPrefixedHooknameFound -- core's.
			self::$resolve = '';
			if ( ! self::$resolved ) {
				// The request went out without curl, so it went to the public
				// address: not a loopback answer, whatever came back.
				return array( 'error' => 'no_curl' );
			}
		}
		if ( is_wp_error( $response ) ) {
			return array( 'error' => 'no_answer' );
		}
		$status = (int) wp_remote_retrieve_response_code( $response );
		if ( $status <= 0 ) {
			return array( 'error' => 'no_answer' );
		}
		return array(
			'status' => $status,
			'body'   => substr( (string) wp_remote_retrieve_body( $response ), 0, self::READ_BYTES ),
			'server' => substr( (string) wp_remote_retrieve_header( $response, 'server' ), 0, 80 ),
		);
	}

	/**
	 * `http_api_curl`: send the loopback request to 127.0.0.1, keeping the host name.
	 *
	 * @param resource|\CurlHandle $handle Curl handle.
	 * @param array                $args   Request arguments.
	 * @param string               $url    Address.
	 */
	public static function pin_loopback( $handle, $args = array(), $url = '' ) { // phpcs:ignore Generic.CodeAnalysis.UnusedFunctionParameter.FoundAfterLastUsed -- core's hook signature.
		if ( '' === self::$resolve || ! defined( 'CURLOPT_RESOLVE' ) ) {
			return;
		}
		curl_setopt( $handle, CURLOPT_RESOLVE, array( self::$resolve ) ); // phpcs:ignore WordPress.WP.AlternativeFunctions.curl_curl_setopt -- inside core's own curl hook.
		self::$resolved = true;
	}

	/**
	 * The folder the home address serves, with a trailing slash.
	 *
	 * @return string
	 */
	private static function base_dir() {
		if ( isset( self::$test['base_dir'] ) ) {
			return self::$test['base_dir'];
		}
		if ( ! function_exists( 'get_home_path' ) && is_readable( ABSPATH . 'wp-admin/includes/file.php' ) ) {
			require_once ABSPATH . 'wp-admin/includes/file.php';
		}
		$dir = function_exists( 'get_home_path' ) ? get_home_path() : ABSPATH;
		return rtrim( '' !== (string) $dir ? $dir : ABSPATH, '/\\' ) . '/';
	}

	/**
	 * The home address, with a trailing slash.
	 *
	 * @return string
	 */
	private static function base_url() {
		if ( isset( self::$test['base_url'] ) ) {
			return self::$test['base_url'];
		}
		return rtrim( home_url( '/' ), '/' ) . '/';
	}

	/**
	 * A clean path percent-encoded segment by segment, slashes kept.
	 *
	 * @param string $path Clean relative path.
	 * @return string
	 */
	private static function encode( $path ) {
		return implode( '/', array_map( 'rawurlencode', explode( '/', $path ) ) );
	}
}
