<?php
/**
 * Runs one page trace end to end and assembles the answer the hub reads.
 *
 * The hub asks for a site-relative path; this mints a single-use token, fetches
 * that page from the site *over loopback* with the token in a header, and pairs
 * the HTML that comes back with the attribution `Tracer` recorded while it was
 * being rendered.
 *
 * **Why a loopback request rather than rendering in-process.** The page has to
 * be built the way a visitor's page is built — the same query, the same
 * template, the same hooks, in a request of its own. Simulating that from
 * inside a REST request would attribute this plugin's own stack, and any
 * difference between the simulation and the real thing would land silently in
 * the answer.
 *
 * **The trace is the anonymous-visitor view.** No cookies are sent, redirects
 * are reported and never followed, and only `home_url()` is ever resolved
 * against — so this route cannot be pointed at anything but one of this site's
 * own public pages. That is the same vantage point the hub's own font and SEO
 * crawls use, which is what makes the two answers comparable.
 *
 * All of the WordPress API this feature needs runs **here**, on the trigger
 * request: `get_plugins()`, `wp_get_theme()`, the theme roots. The traced
 * request stores raw paths and offsets and nothing else, because everything it
 * does happens inside an output-buffer callback on a customer's front end.
 *
 * @package JGMaintenance
 */

namespace JGMaintenance\Trace;

use WP_Error;

defined( 'ABSPATH' ) || exit;

/**
 * Triggers a trace and assembles its payload.
 */
class Trace_Manager {

	/**
	 * Largest HTML body returned, in bytes.
	 *
	 * The body is base64-encoded into a JSON response the hub holds in memory
	 * and renders line by line; past a couple of megabytes nobody is reading it
	 * anyway. Beyond the cap the body is cut, `html_truncated` says so, and
	 * every region past the cut is dropped rather than left pointing at bytes
	 * that are no longer there.
	 */
	const MAX_HTML_BYTES = 2097152;

	/**
	 * Seconds the loopback request may take.
	 *
	 * Generous on purpose: a cold cache on shared hosting can take twenty
	 * seconds to render a homepage, and a trace that times out on exactly the
	 * slow sites somebody is investigating would be worth nothing. The hub's own
	 * timeout for this route must be larger than this (`JGM_TRACE_TIMEOUT`).
	 */
	const LOOPBACK_TIMEOUT = 45;

	/**
	 * Trace one of this site's own pages.
	 *
	 * @param string $path Site-relative path, e.g. `/` or `/pricing/?x=1`.
	 * @return array|WP_Error
	 */
	public static function run( $path ) {
		$path = self::validate_path( $path );
		if ( null === $path ) {
			return new WP_Error(
				'bulw_bad_path',
				__( 'A trace path must be a path on this site, beginning with "/".', 'bulwarden' ),
				array( 'status' => 400 )
			);
		}

		$token = bin2hex( random_bytes( 16 ) );
		set_transient( Tracer::TOKEN_PREFIX . $token, 1, Tracer::TTL );

		// A cache buster, so a page cache that keys on the URL misses and the
		// request reaches WordPress. It is not a guarantee — a cache that
		// ignores query strings still answers first — which is the case
		// `tracer => never_ran` exists to report.
		$url = add_query_arg( 'bulw_nocache', bin2hex( random_bytes( 4 ) ), home_url( $path ) );

		$started  = microtime( true );
		$response = wp_remote_get(
			$url,
			array(
				'timeout'     => self::LOOPBACK_TIMEOUT,
				'redirection' => 0,
				'cookies'     => array(),
				'headers'     => array( 'X-JGM-Trace' => $token ),
				'user-agent'  => 'Bulwarden-Trace/' . BULW_VERSION,
			)
		);
		$duration = (int) round( ( microtime( true ) - $started ) * 1000 );

		if ( is_wp_error( $response ) ) {
			delete_transient( Tracer::TOKEN_PREFIX . $token );
			return new WP_Error(
				'bulw_trace_unreachable',
				sprintf(
					/* translators: %s: the transport error the site's own HTTP client reported. */
					__( 'This site could not fetch its own page: %s', 'bulwarden' ),
					$response->get_error_message()
				),
				array( 'status' => 502 )
			);
		}

		$status   = (int) wp_remote_retrieve_response_code( $response );
		$body     = (string) wp_remote_retrieve_body( $response );
		$location = (string) wp_remote_retrieve_header( $response, 'location' );

		$recorded = get_transient( Tracer::RESULT_PREFIX . $token );
		delete_transient( Tracer::RESULT_PREFIX . $token );
		delete_transient( Tracer::TOKEN_PREFIX . $token );

		return self::assemble( $url, $status, $location, $body, $duration, $recorded );
	}

	/**
	 * Whether a requested path is one this route may render, unchanged.
	 *
	 * Validate and refuse, never repair — the `/file` and `/residue` rule. A
	 * path that had to be altered to be acceptable was not the path the caller
	 * asked for, and quietly rendering a different page than the hub requested
	 * is exactly the kind of answer nobody catches.
	 *
	 * @param mixed $path Raw value from the request body.
	 * @return string|null The path, or null if it is not usable.
	 */
	public static function validate_path( $path ) {
		if ( ! is_string( $path ) || '' === $path ) {
			return null;
		}

		// Must be site-relative. `//host/x` is a protocol-relative URL, not a
		// path, and a backslash is a path separator on the wrong platform.
		if ( '/' !== substr( $path, 0, 1 ) || 0 === strpos( $path, '//' ) ) {
			return null;
		}
		if ( false !== strpos( $path, '\\' ) || false !== strpos( $path, '://' ) ) {
			return null;
		}

		// A control character in here would end up in a URL, and a newline in a
		// URL is a request-splitting primitive.
		if ( preg_match( '/[\x00-\x1f\x7f]/', $path ) ) {
			return null;
		}

		return $path;
	}

	/**
	 * Build the response payload from the loopback answer and what was recorded.
	 *
	 * @param string     $url      URL that was fetched.
	 * @param int        $status   HTTP status the site answered with.
	 * @param string     $location `Location` header, if any.
	 * @param string     $body     Response body.
	 * @param int        $duration Round-trip time in milliseconds.
	 * @param array|bool $recorded Stored trace result, or false if none.
	 * @return array
	 */
	private static function assemble( $url, $status, $location, $body, $duration, $recorded ) {
		$notes          = array();
		$html_bytes     = strlen( $body );
		$html_truncated = false;
		$regions        = array();
		$hook_spans     = array();
		$assets         = array();
		$paths          = array();
		$regions_cut    = false;
		$recorded_bytes = null;

		if ( is_array( $recorded ) ) {
			$paths          = isset( $recorded['files'] ) && is_array( $recorded['files'] ) ? $recorded['files'] : array();
			$regions        = isset( $recorded['regions'] ) && is_array( $recorded['regions'] ) ? $recorded['regions'] : array();
			$hook_spans     = isset( $recorded['hook_spans'] ) && is_array( $recorded['hook_spans'] ) ? $recorded['hook_spans'] : array();
			$assets         = isset( $recorded['assets'] ) && is_array( $recorded['assets'] ) ? $recorded['assets'] : array();
			$regions_cut    = ! empty( $recorded['regions_truncated'] );
			$recorded_bytes = isset( $recorded['bytes'] ) ? (int) $recorded['bytes'] : null;
		}

		$tracer_state = is_array( $recorded ) ? 'ok' : 'never_ran';

		if ( 'never_ran' === $tracer_state ) {
			$notes[] = __( 'Nothing on this site recorded the trace. The page was most likely served by a page cache before WordPress loaded its plugins, or something in front of the site removed the trace header.', 'bulwarden' );
		} elseif ( null !== $recorded_bytes && $recorded_bytes !== $html_bytes ) {
			// The offsets describe what the tracer saw leave PHP. If what
			// arrived is a different length, something above it rewrote the
			// stream (gzip re-encoding, a minifier at the web-server layer), and
			// the line labels below are approximate. Say so rather than let the
			// operator read a confidently mislabelled page.
			$notes[] = sprintf(
				/* translators: 1: bytes the tracer recorded, 2: bytes actually received. */
				__( 'The page changed after this plugin saw it: %1$d bytes were traced but %2$d arrived, so something between WordPress and the response rewrote it. The line labels may be shifted.', 'bulwarden' ),
				$recorded_bytes,
				$html_bytes
			);
		}

		if ( $html_bytes > self::MAX_HTML_BYTES ) {
			$body           = substr( $body, 0, self::MAX_HTML_BYTES );
			$html_truncated = true;
			$regions        = self::clip_regions( $regions, self::MAX_HTML_BYTES );
		}

		$tables = self::tables( $paths, $assets );

		return array(
			'url'               => $url,
			'status'            => $status,
			'location'          => '' === $location ? null : $location,
			// Base64 for the same reason `Scan\File_Reader` uses it: a JSON body
			// cannot carry arbitrary bytes, and a page is not guaranteed to be
			// valid UTF-8 — which matters most on exactly the broken site
			// somebody is tracing.
			'html'              => base64_encode( $body ), // phpcs:ignore WordPress.PHP.DiscouragedPHPFunctions.obfuscation_base64_encode -- transport encoding for a binary-safe JSON payload, not obfuscation.
			'html_bytes'        => $html_bytes,
			'html_truncated'    => $html_truncated,
			'duration_ms'       => $duration,
			'tracer'            => $tracer_state,
			'notes'             => $notes,
			'components'        => $tables['components'],
			'files'             => $tables['files'],
			'regions'           => array_values( $regions ),
			'regions_truncated' => $regions_cut,
			'hook_spans'        => self::public_spans( $hook_spans ),
			'assets'            => $tables['assets'],
			'generated_at'      => time(),
			'agent_version'     => BULW_VERSION,
		);
	}

	/**
	 * Drop and clamp regions that describe bytes the truncated body no longer
	 * has.
	 *
	 * @param array $regions Regions as recorded.
	 * @param int   $limit   Byte length of the truncated body.
	 * @return array
	 */
	private static function clip_regions( array $regions, $limit ) {
		$kept = array();
		foreach ( $regions as $region ) {
			if ( ! is_array( $region ) || count( $region ) < 4 ) {
				continue;
			}
			$offset = (int) $region[0];
			if ( $offset >= $limit ) {
				continue;
			}
			$region[1] = min( (int) $region[1], $limit - $offset );
			$kept[]    = $region;
		}
		return $kept;
	}

	/**
	 * Normalize the recorded spans for the wire.
	 *
	 * @param array $spans Spans as recorded.
	 * @return array
	 */
	private static function public_spans( array $spans ) {
		$out = array();
		foreach ( $spans as $span ) {
			if ( ! is_array( $span ) ) {
				continue;
			}
			$out[] = array(
				'hook'     => isset( $span['hook'] ) ? (string) $span['hook'] : '',
				'priority' => isset( $span['priority'] ) ? $span['priority'] : 0,
				'callback' => isset( $span['callback'] ) ? (string) $span['callback'] : '',
				'file'     => isset( $span['file'] ) && null !== $span['file'] ? (int) $span['file'] : null,
				'line'     => isset( $span['line'] ) ? (int) $span['line'] : 0,
				'start'    => isset( $span['start'] ) ? (int) $span['start'] : 0,
				'length'   => isset( $span['length'] ) ? (int) $span['length'] : 0,
			);
		}
		return $out;
	}

	/**
	 * Build the component, file and asset tables the payload carries.
	 *
	 * Components are deduplicated by type + slug, and named/versioned from the
	 * site's own view of what is installed. The file table is what every region
	 * and span points into, so its indexes must stay exactly the ones the traced
	 * request handed out — a file is only ever *appended*, never reordered.
	 *
	 * @param array $paths  Absolute file paths in index order.
	 * @param array $assets Recorded assets.
	 * @return array{components:array,files:array,assets:array}
	 */
	private static function tables( array $paths, array $assets ) {
		$attributor = Attributor::for_site();

		$files = array();
		foreach ( $paths as $absolute ) {
			$files[] = $attributor->file( (string) $absolute );
		}

		$out = array();
		foreach ( $assets as $asset ) {
			if ( ! is_array( $asset ) ) {
				continue;
			}

			$file = isset( $asset['file'] ) && null !== $asset['file'] ? (int) $asset['file'] : null;
			$line = isset( $asset['line'] ) ? (int) $asset['line'] : 0;
			$src  = isset( $asset['src'] ) ? (string) $asset['src'] : '';

			// A handle enqueued outside the four wrapped hooks has no owning
			// callback to name. When its src is a file on this site, the file
			// itself still answers "whose is this?", which is the question that
			// matters — so fall back to classifying that.
			if ( null === $file && '' !== $src ) {
				$local = self::local_path( $src );
				if ( '' !== $local ) {
					$files[] = $attributor->file( $local );
					$file    = count( $files ) - 1;
					$line    = 0;
				}
			}

			$out[] = array(
				'handle'   => isset( $asset['handle'] ) ? (string) $asset['handle'] : '',
				'kind'     => isset( $asset['kind'] ) ? (string) $asset['kind'] : '',
				// Only a `hint` carries one — the relation type of the
				// `<link rel="...">` core will render for it. Always present,
				// as `''` for a style or a script, so the hub reads one shape.
				'rel'      => isset( $asset['rel'] ) ? (string) $asset['rel'] : '',
				'src'      => $src,
				'hook'     => isset( $asset['hook'] ) ? (string) $asset['hook'] : '',
				'priority' => isset( $asset['priority'] ) ? $asset['priority'] : 0,
				'file'     => $file,
				'line'     => $line > 0 ? $line : null,
			);
		}

		return array(
			'components' => $attributor->components(),
			'files'      => $files,
			'assets'     => $out,
		);
	}

	/**
	 * The absolute file one asset `src` refers to, when it is on this site.
	 *
	 * Returns '' for anything hosted elsewhere — which is the interesting case
	 * for a privacy question, and precisely the one where there is no local file
	 * to classify.
	 *
	 * @param string $src Registered `src` of a style or script.
	 * @return string
	 */
	private static function local_path( $src ) {
		$src = (string) $src;
		$cut = strpos( $src, '?' );
		if ( false !== $cut ) {
			$src = substr( $src, 0, $cut );
		}
		if ( '' === $src ) {
			return '';
		}

		$candidates = array(
			content_url()  => defined( 'WP_CONTENT_DIR' ) ? WP_CONTENT_DIR : '',
			includes_url() => defined( 'WPINC' ) ? ABSPATH . WPINC : '',
			site_url()     => ABSPATH,
			home_url()     => ABSPATH,
		);

		foreach ( $candidates as $prefix => $root ) {
			$prefix = rtrim( (string) $prefix, '/' );
			if ( '' === $prefix || '' === $root ) {
				continue;
			}
			if ( 0 === strpos( $src, $prefix . '/' ) ) {
				return rtrim( $root, '/\\' ) . substr( $src, strlen( $prefix ) );
			}
		}

		// A root-relative src (`/wp-content/themes/x/style.css`) is this site's
		// too, and is what a theme that builds its own URLs usually emits.
		if ( '/' === substr( $src, 0, 1 ) && 0 !== strpos( $src, '//' ) ) {
			return rtrim( ABSPATH, '/\\' ) . $src;
		}

		return '';
	}
}
