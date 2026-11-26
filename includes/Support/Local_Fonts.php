<?php
/**
 * Downloads Google Fonts and serves them from this site.
 *
 * @package JGMaintenance
 */

namespace JGMaintenance\Support;

defined( 'ABSPATH' ) || exit;

/**
 * Downloads Google Fonts and serves them from this site.
 *
 * Serve this site's Google Fonts from the site itself (1.51.0; umbrella
 * contract #20).
 *
 * The hub's outside-in font check (`font_scan.py`) finds the commonest privacy
 * defect on a European small-business site: a theme or page builder that has
 * every visitor's browser fetch its typeface from `fonts.googleapis.com`, which
 * hands Google the visitor's IP address before the page paints. The hub offers
 * a button; this class is what the button does (`POST /jgm/v1/fonts {action,
 * urls}`).
 *
 * **What switching it on does.**
 *
 * 1. *Download, once, on the server.* For each Google stylesheet address the
 *    site fetches the CSS itself (with a current browser's user agent, so
 *    Google answers with woff2 and every `unicode-range` subset), downloads
 *    each font file it names into `uploads/bulw-fonts/<key>/`, and writes a
 *    copy of the CSS that points at those files by relative address. The
 *    request comes from the server: no visitor is involved.
 * 2. *Swap the addresses as pages are served, never in files.* A
 *    `style_loader_src` filter covers everything enqueued the WordPress way
 *    (most themes and page builders); a `wp_resource_hints` filter drops the
 *    preconnect/dns-prefetch hints to Google, which would otherwise still open
 *    a connection; and an output buffer swaps the addresses in hard-coded
 *    `<link>` tags and inline `<style>` blocks. Theme and plugin files are never
 *    edited — their next update would undo that anyway.
 * 3. *Learn as it goes.* The hub only reads the homepage. An address seen on
 *    another page that has no local copy yet is queued and fetched by wp-cron
 *    (`CRON_HOOK`); until then that page keeps loading it from Google, exactly
 *    as before. Nothing is ever broken to make the point.
 * 4. *Purge page caches* after switching on or off, or the old HTML would
 *    keep being served (and the hub's re-check would still see Google).
 *
 * **Only Google's two font hosts are ever fetched**: stylesheets from
 * `fonts.googleapis.com` (`/css`, `/css2`, `/icon`) and font files from
 * `fonts.gstatic.com`. The hub sends addresses its last scan found, but the
 * site checks every one of them — a signed request still cannot make this site
 * download anything else. Every downloaded file must start like a font
 * (woff2, woff, TrueType or OpenType) or it is not kept, so only fonts and the
 * CSS written here ever land in the public folder.
 *
 * **Undone by `revert`**: the hooks stop, the folder is deleted, caches are
 * purged again. Deactivating the plugin stops the hooks too; the folder stays
 * (cached pages may still name it) and goes on uninstall.
 *
 * Answers are ids: outcomes `applied`, `refreshed`, `reverted`, `not_applied`;
 * refusal `download_failed`; per address reasons `not_google`, `unreachable`,
 * `http_error`, `too_large`, `no_font_face`, `unexpected_host`,
 * `not_a_font`, `too_many_files`, `write_failed`, `budget`.
 */
class Local_Fonts {

	/** Own autoloaded option (the hooks need it on every request). */
	const OPTION = 'bulw_local_fonts';

	/** Folder under uploads. Public on purpose: browsers load the fonts from it. */
	const DIR = 'bulw-fonts';

	/** Fetches addresses discovered while serving pages. */
	const CRON_HOOK = 'bulw_local_fonts_fetch';

	/** The one host stylesheets are fetched from. */
	const CSS_HOST = 'fonts.googleapis.com';

	/** The one host font files are fetched from. */
	const FILE_HOST = 'fonts.gstatic.com';

	/** Most stylesheets kept. */
	const MAX_SHEETS = 60;

	/** Most single font files kept (named directly in a page, not via a stylesheet). */
	const MAX_DIRECT = 100;

	/** Most addresses waiting for wp-cron. */
	const MAX_PENDING = 20;

	/** Most failed addresses remembered. */
	const MAX_UNRESOLVED = 30;

	/** Most addresses one call from the hub may name. */
	const MAX_URLS = 30;

	/** Largest stylesheet accepted. */
	const MAX_CSS_BYTES = 524288;

	/** Largest single font file accepted. */
	const MAX_FONT_BYTES = 4194304;

	/** Most font files one stylesheet may name. */
	const MAX_FILES_PER_SHEET = 400;

	/** Seconds one call or one cron run may spend downloading. */
	const BUDGET = 25;

	/** Pages larger than this are passed through untouched. */
	const MAX_HTML_BYTES = 8388608;

	/**
	 * A current desktop browser. Google picks the font format by user agent;
	 * an unknown one gets TrueType without subsets, several times the size.
	 */
	const USER_AGENT = 'Mozilla/5.0 (Windows NT 10.0; Win64; x64) AppleWebKit/537.36 (KHTML, like Gecko) Chrome/130.0.0.0 Safari/537.36';

	/**
	 * Deadline (Unix time) for the running download pass, 0 = none.
	 *
	 * @var int
	 */
	private static $deadline = 0;

	/**
	 * State read once per request.
	 *
	 * @var array|null
	 */
	private static $state = null;

	/**
	 * Register the hooks. Called from `Plugin::boot()`; one autoloaded option
	 * read when switched off.
	 *
	 * @return void
	 */
	public static function init() {
		add_action( self::CRON_HOOK, array( __CLASS__, 'run_queue' ) );
		if ( ! self::is_on() ) {
			return;
		}
		// phpcs:ignore WordPress.NamingConventions.PrefixAllGlobals.NonPrefixedHooknameFound -- core's own filter.
		add_filter( 'style_loader_src', array( __CLASS__, 'filter_src' ), 9999 );
		// phpcs:ignore WordPress.NamingConventions.PrefixAllGlobals.NonPrefixedHooknameFound -- core's own filter.
		add_filter( 'wp_resource_hints', array( __CLASS__, 'filter_hints' ), 9999, 2 );
		add_action( 'template_redirect', array( __CLASS__, 'start_buffer' ), 1 );
	}

	/**
	 * Whether the fix is switched on.
	 *
	 * @return bool
	 */
	public static function is_on() {
		$state = self::stored();
		return ! empty( $state['on'] );
	}

	/**
	 * What the health snapshot reports: `{on, sheets, files, bytes, pending,
	 * unresolved: [{url, reason}]}`. Absent on an older agent, which the hub
	 * reads as "this site cannot do it" — never as "off".
	 *
	 * @return array
	 */
	public static function report() {
		$state = self::stored();
		$files = 0;
		$bytes = 0;
		foreach ( $state['sheets'] as $sheet ) {
			$files += (int) $sheet['files'];
			$bytes += (int) $sheet['bytes'];
		}
		foreach ( $state['direct'] as $file ) {
			++$files;
			$bytes += (int) $file['bytes'];
		}
		return array(
			'on'         => ! empty( $state['on'] ),
			'at'         => (int) $state['at'],
			'sheets'     => count( $state['sheets'] ),
			'files'      => $files,
			'bytes'      => $bytes,
			'pending'    => count( $state['pending'] ),
			'unresolved' => array_values( $state['unresolved'] ),
		);
	}

	// ------------------------------------------------------------------
	// The route
	// ------------------------------------------------------------------

	/**
	 * Answer `POST /jgm/v1/fonts`.
	 *
	 * @param string $action `apply` or `revert`.
	 * @param array  $urls   Addresses the hub's last font check found.
	 * @return array `{ok, outcome, ...report, failed: [{url, reason}], caches}` or `{ok: false, refused, ...}`.
	 */
	public static function handle( $action, $urls ) {
		return 'revert' === (string) $action ? self::revert() : self::apply( is_array( $urls ) ? $urls : array() );
	}

	/**
	 * Download what is missing and switch the rewriting on.
	 *
	 * @param array $urls Addresses from the hub.
	 * @return array
	 */
	public static function apply( array $urls ) {
		self::$state = null;
		$state       = self::stored();
		$was_on      = ! empty( $state['on'] );
		$failed      = array();
		$wanted      = array();

		foreach ( array_slice( $urls, 0, self::MAX_URLS ) as $raw ) {
			$url = self::normalize( is_string( $raw ) ? $raw : '' );
			if ( '' === $url ) {
				$failed[] = array(
					'url'    => self::clip( is_string( $raw ) ? $raw : '' ),
					'reason' => 'not_google',
				);
				continue;
			}
			$wanted[ $url ] = true;
		}
		// Everything this site found by itself, and everything that failed
		// before: pressing the button again is how a person retries.
		foreach ( $state['pending'] as $url ) {
			$wanted[ $url ] = true;
		}
		foreach ( $state['unresolved'] as $entry ) {
			$wanted[ $entry['url'] ] = true;
		}
		$state['pending']    = array();
		$state['unresolved'] = array();

		self::$deadline = time() + self::BUDGET;
		$state          = self::fetch_all( $state, array_keys( $wanted ), $failed );
		self::$deadline = 0;

		if ( ! $was_on && empty( $state['sheets'] ) && empty( $state['direct'] ) && ! empty( $failed ) ) {
			self::save( $state );
			return array_merge(
				array(
					'ok'      => false,
					'refused' => 'download_failed',
					'failed'  => $failed,
				),
				self::report()
			);
		}

		$state['on'] = true;
		$state['at'] = time();
		self::save( $state );
		self::schedule_queue();
		$caches = self::purge_caches();

		Audit_Log::record(
			Audit_Log::LOCAL_FONTS_APPLIED,
			array(
				'sheets' => count( $state['sheets'] ),
				'failed' => count( $failed ),
			)
		);
		return array_merge(
			array(
				'ok'      => true,
				'outcome' => $was_on ? 'refreshed' : 'applied',
				'failed'  => $failed,
				'caches'  => $caches,
			),
			self::report()
		);
	}

	/**
	 * Switch the rewriting off and delete the downloaded files.
	 *
	 * @return array
	 */
	public static function revert() {
		self::$state = null;
		$state       = self::stored();
		if ( empty( $state['on'] ) && empty( $state['sheets'] ) && empty( $state['direct'] ) ) {
			return array_merge(
				array(
					'ok'      => true,
					'outcome' => 'not_applied',
				),
				self::report()
			);
		}
		delete_option( self::OPTION );
		self::$state = null;
		if ( function_exists( 'wp_clear_scheduled_hook' ) ) {
			wp_clear_scheduled_hook( self::CRON_HOOK );
		}
		$base = self::base_dir();
		if ( '' !== $base ) {
			self::remove_tree( $base );
		}
		$caches = self::purge_caches();
		Audit_Log::record( Audit_Log::LOCAL_FONTS_REVERTED, array() );
		return array_merge(
			array(
				'ok'      => true,
				'outcome' => 'reverted',
				'caches'  => $caches,
			),
			self::report()
		);
	}

	/**
	 * Fetch the addresses discovered while serving pages (wp-cron).
	 *
	 * @return void
	 */
	public static function run_queue() {
		self::$state = null;
		$state       = self::stored();
		if ( empty( $state['on'] ) || empty( $state['pending'] ) ) {
			return;
		}
		$before           = count( $state['sheets'] ) + count( $state['direct'] );
		$todo             = $state['pending'];
		$state['pending'] = array();
		$failed           = array();
		self::$deadline   = time() + self::BUDGET;
		$state            = self::fetch_all( $state, $todo, $failed );
		self::$deadline   = 0;
		self::save( $state );
		self::schedule_queue();
		if ( count( $state['sheets'] ) + count( $state['direct'] ) > $before ) {
			self::purge_caches();
		}
	}

	// ------------------------------------------------------------------
	// Serving pages
	// ------------------------------------------------------------------

	/**
	 * `style_loader_src`: an enqueued Google stylesheet becomes the local copy.
	 *
	 * @param string $src Stylesheet address.
	 * @return string
	 */
	public static function filter_src( $src ) {
		if ( ! is_string( $src ) || false === stripos( $src, self::CSS_HOST ) ) {
			return $src;
		}
		$local = self::local_url_for( $src );
		return '' !== $local ? $local : $src;
	}

	/**
	 * `wp_resource_hints`: drop preconnect/dns-prefetch hints to Google.
	 *
	 * @param array  $urls     Hint entries (strings or `{href, ...}`).
	 * @param string $relation Relation type.
	 * @return array
	 */
	public static function filter_hints( $urls, $relation = '' ) {
		if ( ! is_array( $urls ) || ! in_array( $relation, array( 'preconnect', 'dns-prefetch' ), true ) ) {
			return $urls;
		}
		$out = array();
		foreach ( $urls as $entry ) {
			$href = is_array( $entry ) ? ( isset( $entry['href'] ) ? (string) $entry['href'] : '' ) : (string) $entry;
			if ( self::is_google_host( $href ) ) {
				continue;
			}
			$out[] = $entry;
		}
		return $out;
	}

	/**
	 * Start the output buffer for hard-coded references on a front-end page.
	 *
	 * Not while the page tracer is armed: it attributes output as it is
	 * produced, and a buffer of ours inside it would hand it the whole page at
	 * once.
	 *
	 * @return void
	 */
	public static function start_buffer() {
		if ( is_admin() || wp_doing_ajax() || wp_doing_cron() || ( defined( 'REST_REQUEST' ) && REST_REQUEST ) || is_feed() ) {
			return;
		}
		if ( class_exists( \JGMaintenance\Trace\Tracer::class, false ) && null !== \JGMaintenance\Trace\Tracer::instance() ) {
			return;
		}
		ob_start( array( __CLASS__, 'rewrite_html' ) );
	}

	/**
	 * Output buffer callback: swap Google addresses in `<link>` tags and
	 * `<style>` blocks for local copies. Text anywhere else is left alone — a
	 * search results page that echoes an address is not a font reference.
	 *
	 * Never throws; anything unexpected returns the page unchanged.
	 *
	 * @param string $html The page.
	 * @return string
	 */
	public static function rewrite_html( $html ) {
		if ( ! is_string( $html ) || '' === $html || strlen( $html ) > self::MAX_HTML_BYTES ) {
			return $html;
		}
		if ( false === stripos( $html, self::CSS_HOST ) && false === stripos( $html, self::FILE_HOST ) ) {
			return $html;
		}
		if ( ! self::response_is_html() ) {
			return $html;
		}
		try {
			$out = preg_replace_callback( '/<link\b[^>]*>/i', array( __CLASS__, 'rewrite_link_tag' ), $html );
			if ( ! is_string( $out ) ) {
				return $html;
			}
			$out = preg_replace_callback(
				'/(<style\b[^>]*>)(.*?)(<\/style>)/is',
				function ( $m ) {
					return $m[1] . self::rewrite_css_text( $m[2] ) . $m[3];
				},
				$out
			);
			return is_string( $out ) ? $out : $html;
		} catch ( \Throwable $e ) {
			return $html;
		}
	}

	/**
	 * One `<link>` tag: a Google stylesheet or preloaded font gets the local
	 * address; a preconnect/dns-prefetch to Google is removed.
	 *
	 * @param array $m Regex match; `$m[0]` is the tag.
	 * @return string
	 */
	public static function rewrite_link_tag( $m ) {
		$tag = $m[0];
		if ( false === stripos( $tag, 'fonts.g' ) ) {
			return $tag;
		}
		// Quoted or not: HTML minifiers drop the quotes (`href=https://…`).
		$href = self::attribute( $tag, 'href' );
		if ( null === $href ) {
			return $tag;
		}
		$rel = self::attribute( $tag, 'rel' );
		$rel = null === $rel ? '' : strtolower( $rel['value'] );
		if ( ( false !== strpos( $rel, 'preconnect' ) || false !== strpos( $rel, 'dns-prefetch' ) )
			&& self::is_google_host( $href['value'] ) ) {
			return '';
		}
		$local = self::local_url_for( $href['value'] );
		if ( '' === $local ) {
			return $tag;
		}
		$quote = '' === $href['quote'] ? '"' : $href['quote'];
		return str_replace( $href['raw'], sprintf( 'href=%1$s%2$s%1$s', $quote, esc_url( $local ) ), $tag );
	}

	/**
	 * One attribute of a tag, quoted or unquoted: `{raw, quote, value}`, or
	 * null when the tag has none.
	 *
	 * @param string $tag  The tag.
	 * @param string $name Attribute name.
	 * @return array|null
	 */
	private static function attribute( $tag, $name ) {
		$pattern = sprintf( '/(?<![\w-])%s\s*=\s*(?:([\'"])(.*?)\1|([^\s\'">]+))/is', preg_quote( $name, '/' ) );
		if ( ! preg_match( $pattern, $tag, $m ) ) {
			return null;
		}
		$quoted = isset( $m[1] ) && '' !== $m[1];
		return array(
			'raw'   => $m[0],
			'quote' => $quoted ? $m[1] : '',
			'value' => $quoted ? $m[2] : ( isset( $m[3] ) ? $m[3] : '' ),
		);
	}

	/**
	 * Swap Google addresses in CSS text (`@import` and `url()`).
	 *
	 * @param string $css CSS.
	 * @return string
	 */
	public static function rewrite_css_text( $css ) {
		if ( false === stripos( $css, 'fonts.g' ) ) {
			return $css;
		}
		$out = preg_replace_callback(
			'/(@import\s+(?:url\(\s*)?|url\(\s*)([\'"]?)((?:https?:)?\/\/fonts\.(?:googleapis|gstatic)\.com\/[^\'"\)\s;]+)\2/i',
			function ( $m ) {
				$local = self::local_url_for( $m[3] );
				return '' === $local ? $m[0] : $m[1] . $m[2] . $local . $m[2];
			},
			$css
		);
		return is_string( $out ) ? $out : $css;
	}

	/**
	 * The local address for a Google address, or '' (and the address is
	 * queued for wp-cron when it is new).
	 *
	 * @param string $raw Address as found.
	 * @return string
	 */
	public static function local_url_for( $raw ) {
		$url = self::normalize( $raw );
		if ( '' === $url ) {
			return '';
		}
		$state = self::stored();
		$key   = self::key( $url );
		$base  = self::base_url();
		if ( '' === $base ) {
			return '';
		}
		if ( 'css' === self::kind( $url ) && isset( $state['sheets'][ $key ] ) ) {
			return sprintf( '%s/%s/font.css?ver=%d', $base, $key, (int) $state['sheets'][ $key ]['at'] );
		}
		if ( 'file' === self::kind( $url ) && isset( $state['direct'][ $key ] ) ) {
			return sprintf( '%s/direct/%s', $base, $state['direct'][ $key ]['name'] );
		}
		self::discover( $url );
		return '';
	}

	// ------------------------------------------------------------------
	// Addresses
	// ------------------------------------------------------------------

	/**
	 * A Google font address in one canonical form, or '' for anything else.
	 *
	 * Entity-decoded (pages carry `&amp;`/`&#038;`), protocol-relative
	 * addresses made https, WordPress' own `ver=` dropped. Every other query
	 * pair is kept in order: `css2` repeats `family=`.
	 *
	 * @param string $raw Address.
	 * @return string
	 */
	public static function normalize( $raw ) {
		$url = html_entity_decode( trim( (string) $raw ), ENT_QUOTES | ENT_HTML5, 'UTF-8' );
		if ( '' === $url || strlen( $url ) > 2048 ) {
			return '';
		}
		if ( 0 === strpos( $url, '//' ) ) {
			$url = 'https:' . $url;
		}
		$parts = wp_parse_url( $url );
		if ( ! is_array( $parts ) || empty( $parts['host'] ) || empty( $parts['scheme'] ) ) {
			return '';
		}
		$scheme = strtolower( $parts['scheme'] );
		$host   = strtolower( $parts['host'] );
		$path   = isset( $parts['path'] ) ? $parts['path'] : '';
		$query  = isset( $parts['query'] ) ? $parts['query'] : '';
		if ( ! in_array( $scheme, array( 'http', 'https' ), true ) || isset( $parts['user'] ) || isset( $parts['pass'] ) || isset( $parts['port'] ) ) {
			return '';
		}
		$pairs = array();
		foreach ( explode( '&', $query ) as $pair ) {
			if ( '' === $pair || 0 === stripos( $pair, 'ver=' ) ) {
				continue;
			}
			$pairs[] = $pair;
		}
		$query = implode( '&', $pairs );

		if ( self::CSS_HOST === $host ) {
			if ( ! in_array( $path, array( '/css', '/css2', '/icon' ), true ) || '' === $query ) {
				return '';
			}
			return sprintf( 'https://%s%s?%s', self::CSS_HOST, $path, $query );
		}
		if ( self::FILE_HOST === $host ) {
			if ( preg_match( '#^/s/[A-Za-z0-9._/-]+$#', $path ) && false === strpos( $path, '..' ) ) {
				return sprintf( 'https://%s%s', self::FILE_HOST, $path );
			}
			if ( '/l/font' === $path && '' !== $query ) {
				return sprintf( 'https://%s%s?%s', self::FILE_HOST, $path, $query );
			}
		}
		return '';
	}

	/**
	 * `css`, `file` or '' for a normalized address.
	 *
	 * @param string $url Normalized address.
	 * @return string
	 */
	public static function kind( $url ) {
		$host = strtolower( (string) wp_parse_url( $url, PHP_URL_HOST ) );
		if ( self::CSS_HOST === $host ) {
			return 'css';
		}
		return self::FILE_HOST === $host ? 'file' : '';
	}

	/**
	 * Storage key for a normalized address.
	 *
	 * @param string $url Normalized address.
	 * @return string
	 */
	public static function key( $url ) {
		return substr( md5( $url ), 0, 16 );
	}

	/**
	 * Whether an address points at one of Google's font hosts.
	 *
	 * @param string $url Address.
	 * @return bool
	 */
	private static function is_google_host( $url ) {
		$url = trim( (string) $url );
		if ( 0 === strpos( $url, '//' ) ) {
			$url = 'https:' . $url;
		}
		$host = strtolower( (string) wp_parse_url( $url, PHP_URL_HOST ) );
		return self::CSS_HOST === $host || self::FILE_HOST === $host;
	}

	/**
	 * Queue an address seen while serving a page.
	 *
	 * @param string $url Normalized address.
	 * @return void
	 */
	private static function discover( $url ) {
		$state = self::stored();
		if ( in_array( $url, $state['pending'], true ) || count( $state['pending'] ) >= self::MAX_PENDING ) {
			return;
		}
		foreach ( $state['unresolved'] as $entry ) {
			if ( $entry['url'] === $url ) {
				return;
			}
		}
		$state['pending'][] = $url;
		self::save( $state );
		self::schedule_queue();
	}

	/**
	 * Make sure wp-cron will fetch the queue.
	 *
	 * @return void
	 */
	private static function schedule_queue() {
		$state = self::stored();
		if ( empty( $state['pending'] ) || ! function_exists( 'wp_next_scheduled' ) ) {
			return;
		}
		if ( ! wp_next_scheduled( self::CRON_HOOK ) ) {
			wp_schedule_single_event( time() + 30, self::CRON_HOOK );
		}
	}

	// ------------------------------------------------------------------
	// Downloading
	// ------------------------------------------------------------------

	/**
	 * Fetch every address in `$urls` that has no local copy.
	 *
	 * @param array $state  State.
	 * @param array $urls   Normalized addresses.
	 * @param array $failed Collects `{url, reason}`.
	 * @return array The updated state.
	 */
	private static function fetch_all( array $state, array $urls, array &$failed ) {
		foreach ( $urls as $url ) {
			$key  = self::key( $url );
			$kind = self::kind( $url );
			if ( ( 'css' === $kind && isset( $state['sheets'][ $key ] ) ) || ( 'file' === $kind && isset( $state['direct'][ $key ] ) ) ) {
				continue;
			}
			if ( self::out_of_time() ) {
				// Not a failure: it waits for the next cron run.
				if ( count( $state['pending'] ) < self::MAX_PENDING ) {
					$state['pending'][] = $url;
				}
				continue;
			}
			if ( 'css' === $kind && count( $state['sheets'] ) >= self::MAX_SHEETS ) {
				$result = array(
					'ok'     => false,
					'reason' => 'too_many_files',
				);
			} elseif ( 'file' === $kind && count( $state['direct'] ) >= self::MAX_DIRECT ) {
				$result = array(
					'ok'     => false,
					'reason' => 'too_many_files',
				);
			} else {
				$result = 'css' === $kind ? self::localize_sheet( $url, $key ) : self::localize_file( $url, $key );
			}
			if ( ! empty( $result['ok'] ) ) {
				$entry = array(
					'url'   => self::clip( $url ),
					'bytes' => (int) $result['bytes'],
					'at'    => time(),
				);
				if ( 'css' === $kind ) {
					$entry['files']          = (int) $result['files'];
					$state['sheets'][ $key ] = $entry;
				} else {
					$entry['name']           = $result['name'];
					$state['direct'][ $key ] = $entry;
				}
				continue;
			}
			if ( 'budget' === $result['reason'] ) {
				if ( count( $state['pending'] ) < self::MAX_PENDING ) {
					$state['pending'][] = $url;
				}
				continue;
			}
			$fail     = array(
				'url'    => self::clip( $url ),
				'reason' => $result['reason'],
			);
			$failed[] = $fail;
			if ( count( $state['unresolved'] ) < self::MAX_UNRESOLVED ) {
				$state['unresolved'][] = $fail;
			}
		}
		return $state;
	}

	/**
	 * Download one stylesheet and the font files it names.
	 *
	 * Written to a temporary folder and moved into place only once complete,
	 * so a half-downloaded family is never served.
	 *
	 * @param string $url Normalized stylesheet address.
	 * @param string $key Storage key.
	 * @return array `{ok, files, bytes}` or `{ok: false, reason}`.
	 */
	private static function localize_sheet( $url, $key ) {
		$css = self::download( $url, self::MAX_CSS_BYTES );
		if ( empty( $css['ok'] ) ) {
			return $css;
		}
		$text = $css['body'];
		if ( false === stripos( $text, '@font-face' ) ) {
			return self::fail( 'no_font_face' );
		}
		if ( ! preg_match_all( '/url\(\s*([\'"]?)([^\'")\s]+)\1\s*\)/i', $text, $matches, PREG_SET_ORDER ) ) {
			return self::fail( 'no_font_face' );
		}
		$files = array();
		foreach ( $matches as $m ) {
			$file = self::normalize( $m[2] );
			if ( 'file' !== self::kind( $file ) ) {
				return self::fail( 'unexpected_host' );
			}
			$files[ $m[2] ] = $file;
		}
		if ( count( array_unique( $files ) ) > self::MAX_FILES_PER_SHEET ) {
			return self::fail( 'too_many_files' );
		}

		$base = self::base_dir();
		if ( '' === $base ) {
			return self::fail( 'write_failed' );
		}
		$tmp = sprintf( '%s/%s.tmp-%s', $base, $key, wp_generate_password( 8, false, false ) );
		if ( ! wp_mkdir_p( $tmp ) ) {
			return self::fail( 'write_failed' );
		}

		$names = array();
		$bytes = 0;
		foreach ( array_unique( $files ) as $file ) {
			if ( self::out_of_time() ) {
				self::remove_tree( $tmp );
				return self::fail( 'budget' );
			}
			$got = self::download( $file, self::MAX_FONT_BYTES );
			if ( empty( $got['ok'] ) ) {
				self::remove_tree( $tmp );
				return $got;
			}
			$ext = self::font_extension( $got['body'] );
			if ( '' === $ext ) {
				self::remove_tree( $tmp );
				return self::fail( 'not_a_font' );
			}
			$name = sprintf( '%s.%s', self::key( $file ), $ext );
			if ( false === file_put_contents( sprintf( '%s/%s', $tmp, $name ), $got['body'] ) ) { // phpcs:ignore WordPress.WP.AlternativeFunctions.file_system_operations_file_put_contents
				self::remove_tree( $tmp );
				return self::fail( 'write_failed' );
			}
			$names[ $file ] = $name;
			$bytes         += strlen( $got['body'] );
		}

		$local  = preg_replace_callback(
			'/url\(\s*([\'"]?)([^\'")\s]+)\1\s*\)/i',
			function ( $m ) use ( $files, $names ) {
				return sprintf( 'url(%s)', $names[ $files[ $m[2] ] ] );
			},
			$text
		);
		$header = sprintf( "/* Served from this site by Bulwarden. Source: %s */\n", str_replace( '*/', '', $url ) );
		if ( ! is_string( $local ) || false === file_put_contents( sprintf( '%s/font.css', $tmp ), $header . $local ) ) { // phpcs:ignore WordPress.WP.AlternativeFunctions.file_system_operations_file_put_contents
			self::remove_tree( $tmp );
			return self::fail( 'write_failed' );
		}

		$final = sprintf( '%s/%s', $base, $key );
		if ( is_dir( $final ) ) {
			self::remove_tree( $final );
		}
		if ( ! @rename( $tmp, $final ) ) { // phpcs:ignore WordPress.PHP.NoSilencedErrors.Discouraged, WordPress.WP.AlternativeFunctions.rename_rename
			self::remove_tree( $tmp );
			return self::fail( 'write_failed' );
		}
		return array(
			'ok'    => true,
			'files' => count( $names ),
			'bytes' => $bytes,
		);
	}

	/**
	 * Download one font file a page names directly.
	 *
	 * @param string $url Normalized file address.
	 * @param string $key Storage key.
	 * @return array `{ok, name, bytes}` or `{ok: false, reason}`.
	 */
	private static function localize_file( $url, $key ) {
		$got = self::download( $url, self::MAX_FONT_BYTES );
		if ( empty( $got['ok'] ) ) {
			return $got;
		}
		$ext = self::font_extension( $got['body'] );
		if ( '' === $ext ) {
			return self::fail( 'not_a_font' );
		}
		$base = self::base_dir();
		if ( '' === $base || ! wp_mkdir_p( $base . '/direct' ) ) {
			return self::fail( 'write_failed' );
		}
		$name = sprintf( '%s.%s', $key, $ext );
		if ( false === file_put_contents( sprintf( '%s/direct/%s', $base, $name ), $got['body'] ) ) { // phpcs:ignore WordPress.WP.AlternativeFunctions.file_system_operations_file_put_contents
			return self::fail( 'write_failed' );
		}
		return array(
			'ok'    => true,
			'name'  => $name,
			'bytes' => strlen( $got['body'] ),
		);
	}

	/**
	 * GET one address on Google's font hosts. Never follows a redirect.
	 *
	 * @param string $url Normalized address (checked again here).
	 * @param int    $max Most bytes accepted.
	 * @return array `{ok, body}` or `{ok: false, reason}`.
	 */
	private static function download( $url, $max ) {
		if ( '' === self::kind( self::normalize( $url ) ) ) {
			return self::fail( 'not_google' );
		}
		$timeout = 15;
		if ( self::$deadline ) {
			$timeout = max( 3, min( 15, self::$deadline - time() ) );
		}
		$response = wp_safe_remote_get(
			$url,
			array(
				'timeout'             => $timeout,
				'redirection'         => 0,
				'user-agent'          => self::USER_AGENT,
				'limit_response_size' => $max + 1,
			)
		);
		if ( is_wp_error( $response ) ) {
			return self::fail( 'unreachable' );
		}
		if ( 200 !== (int) wp_remote_retrieve_response_code( $response ) ) {
			return self::fail( 'http_error' );
		}
		$body = (string) wp_remote_retrieve_body( $response );
		if ( strlen( $body ) > $max ) {
			return self::fail( 'too_large' );
		}
		return array(
			'ok'   => true,
			'body' => $body,
		);
	}

	/**
	 * The extension for font bytes, or '' when they are not a font.
	 *
	 * @param string $bytes File contents.
	 * @return string
	 */
	public static function font_extension( $bytes ) {
		$magic = substr( (string) $bytes, 0, 4 );
		if ( 'wOF2' === $magic ) {
			return 'woff2';
		}
		if ( 'wOFF' === $magic ) {
			return 'woff';
		}
		if ( "\x00\x01\x00\x00" === $magic || 'true' === $magic ) {
			return 'ttf';
		}
		return 'OTTO' === $magic ? 'otf' : '';
	}

	/**
	 * Whether the running download pass has used its time.
	 *
	 * @return bool
	 */
	private static function out_of_time() {
		return self::$deadline && time() >= self::$deadline;
	}

	// ------------------------------------------------------------------
	// Page caches
	// ------------------------------------------------------------------

	/**
	 * Ask every page cache we know of to empty itself, through its own public
	 * function or action. Returns the ids of those that were present.
	 *
	 * @return array
	 */
	public static function purge_caches() {
		$done  = array();
		$calls = array(
			'object_cache'   => function () {
				return function_exists( 'wp_cache_flush' ) ? ( wp_cache_flush() || true ) : false;
			},
			'wp_rocket'      => function () {
				return function_exists( 'rocket_clean_domain' ) ? ( rocket_clean_domain() || true ) : false;
			},
			'w3tc'           => function () {
				return function_exists( 'w3tc_flush_all' ) ? ( w3tc_flush_all() || true ) : false;
			},
			'wp_super_cache' => function () {
				return function_exists( 'wp_cache_clear_cache' ) ? ( wp_cache_clear_cache() || true ) : false;
			},
			'sg_optimizer'   => function () {
				return function_exists( 'sg_cachepress_purge_cache' ) ? ( sg_cachepress_purge_cache() || true ) : false;
			},
			'autoptimize'    => function () {
				return ( class_exists( 'autoptimizeCache' ) && method_exists( 'autoptimizeCache', 'clearall' ) )
					? ( \autoptimizeCache::clearall() || true ) : false;
			},
		);
		foreach ( $calls as $id => $call ) {
			try {
				if ( $call() ) {
					$done[] = $id;
				}
			} catch ( \Throwable $e ) {
				continue;
			}
		}
		// Caches that listen for an action of their own. Firing one nobody
		// listens to does nothing, so only those with a listener are reported.
		$actions = array(
			'litespeed'     => 'litespeed_purge_all',
			'wp_fastest'    => 'wpfc_clear_all_cache',
			'cache_enabler' => 'cache_enabler_clear_complete_cache',
			'breeze'        => 'breeze_clear_all_cache',
			'hummingbird'   => 'wphb_clear_page_cache',
			'nginx_helper'  => 'rt_nginx_helper_purge_all',
		);
		foreach ( $actions as $id => $hook ) {
			if ( ! function_exists( 'has_action' ) || ! has_action( $hook ) ) {
				continue;
			}
			try {
				do_action( $hook ); // phpcs:ignore WordPress.NamingConventions.PrefixAllGlobals.DynamicHooknameFound -- other plugins' own purge actions.
				$done[] = $id;
			} catch ( \Throwable $e ) {
				continue;
			}
		}
		return $done;
	}

	// ------------------------------------------------------------------
	// Storage
	// ------------------------------------------------------------------

	/**
	 * The stored state with every key present.
	 *
	 * @return array
	 */
	private static function stored() {
		if ( null !== self::$state ) {
			return self::$state;
		}
		$raw   = get_option( self::OPTION, array() );
		$raw   = is_array( $raw ) ? $raw : array();
		$state = array(
			'on'         => ! empty( $raw['on'] ),
			'at'         => isset( $raw['at'] ) ? (int) $raw['at'] : 0,
			'sheets'     => array(),
			'direct'     => array(),
			'pending'    => array(),
			'unresolved' => array(),
		);
		foreach ( array( 'sheets', 'direct' ) as $map ) {
			if ( ! empty( $raw[ $map ] ) && is_array( $raw[ $map ] ) ) {
				foreach ( $raw[ $map ] as $key => $entry ) {
					if ( is_array( $entry ) && preg_match( '/^[a-f0-9]{16}$/', (string) $key ) ) {
						$state[ $map ][ $key ] = array(
							'url'   => isset( $entry['url'] ) ? (string) $entry['url'] : '',
							'bytes' => isset( $entry['bytes'] ) ? (int) $entry['bytes'] : 0,
							'files' => isset( $entry['files'] ) ? (int) $entry['files'] : 0,
							'name'  => isset( $entry['name'] ) && preg_match( '/^[a-f0-9]{16}\.(woff2|woff|ttf|otf)$/', (string) $entry['name'] ) ? (string) $entry['name'] : sprintf( '%s.woff2', $key ),
							'at'    => isset( $entry['at'] ) ? (int) $entry['at'] : 0,
						);
					}
				}
			}
		}
		if ( ! empty( $raw['pending'] ) && is_array( $raw['pending'] ) ) {
			$state['pending'] = array_values( array_filter( array_map( 'strval', $raw['pending'] ) ) );
		}
		if ( ! empty( $raw['unresolved'] ) && is_array( $raw['unresolved'] ) ) {
			foreach ( $raw['unresolved'] as $entry ) {
				if ( is_array( $entry ) && isset( $entry['url'], $entry['reason'] ) ) {
					$state['unresolved'][] = array(
						'url'    => (string) $entry['url'],
						'reason' => (string) $entry['reason'],
					);
				}
			}
		}
		self::$state = $state;
		return $state;
	}

	/**
	 * Persist the state (autoloaded: `init()` reads it on every request).
	 *
	 * @param array $state State.
	 * @return void
	 */
	private static function save( array $state ) {
		self::$state = $state;
		update_option( self::OPTION, $state, true );
	}

	/**
	 * The public folder, created on demand; '' when uploads are unusable.
	 *
	 * @return string
	 */
	private static function base_dir() {
		$uploads = wp_upload_dir( null, false );
		if ( empty( $uploads['basedir'] ) ) {
			return '';
		}
		$base = sprintf( '%s/%s', rtrim( str_replace( '\\', '/', $uploads['basedir'] ), '/' ), self::DIR );
		if ( ! is_dir( $base ) && ! wp_mkdir_p( $base ) ) {
			return '';
		}
		if ( ! file_exists( $base . '/index.html' ) ) {
			file_put_contents( $base . '/index.html', '' ); // phpcs:ignore WordPress.WP.AlternativeFunctions.file_system_operations_file_put_contents
		}
		return $base;
	}

	/**
	 * The public folder's address, in the scheme of the current request.
	 *
	 * @return string
	 */
	private static function base_url() {
		$uploads = wp_upload_dir( null, false );
		if ( empty( $uploads['baseurl'] ) ) {
			return '';
		}
		return sprintf( '%s/%s', rtrim( set_url_scheme( $uploads['baseurl'] ), '/' ), self::DIR );
	}

	/**
	 * Delete a folder this class wrote, never following a symlink.
	 *
	 * @param string $path  Folder.
	 * @param int    $depth Recursion depth.
	 * @return void
	 */
	private static function remove_tree( $path, $depth = 0 ) {
		if ( is_link( $path ) ) {
			@unlink( $path ); // phpcs:ignore WordPress.PHP.NoSilencedErrors.Discouraged, WordPress.WP.AlternativeFunctions.unlink_unlink
			return;
		}
		if ( $depth > 4 || ! is_dir( $path ) ) {
			return;
		}
		foreach ( (array) scandir( $path ) as $entry ) {
			if ( '.' === $entry || '..' === $entry || '' === (string) $entry ) {
				continue;
			}
			$child = sprintf( '%s/%s', $path, $entry );
			if ( is_dir( $child ) && ! is_link( $child ) ) {
				self::remove_tree( $child, $depth + 1 );
			} else {
				@unlink( $child ); // phpcs:ignore WordPress.PHP.NoSilencedErrors.Discouraged, WordPress.WP.AlternativeFunctions.unlink_unlink
			}
		}
		@rmdir( $path ); // phpcs:ignore WordPress.PHP.NoSilencedErrors.Discouraged, WordPress.WP.AlternativeFunctions.file_system_operations_rmdir
	}

	/**
	 * Whether the response being sent is HTML (or has not said what it is).
	 *
	 * @return bool
	 */
	private static function response_is_html() {
		if ( ! function_exists( 'headers_list' ) ) {
			return true;
		}
		foreach ( headers_list() as $header ) {
			if ( 0 === stripos( $header, 'content-type:' ) ) {
				return false !== stripos( $header, 'html' );
			}
		}
		return true;
	}

	/**
	 * A failure answer.
	 *
	 * @param string $reason Reason id.
	 * @return array
	 */
	private static function fail( $reason ) {
		return array(
			'ok'     => false,
			'reason' => $reason,
		);
	}

	/**
	 * Bound an address before it is stored or sent.
	 *
	 * @param string $url Address.
	 * @return string
	 */
	private static function clip( $url ) {
		return substr( (string) $url, 0, 300 );
	}
}
