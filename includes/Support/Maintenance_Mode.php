<?php
/**
 * A "we are working on this site" page the hub switches on and off (1.59.0;
 * umbrella contract #23).
 *
 * Core's own `.maintenance` file cannot be used for this: while it exists
 * WordPress loads no plugin at all, so this agent — and with it every signed
 * call the hub makes — would be shut out of the site it is meant to manage
 * (see `Client\Maintenance_State`). This class is a switch of its own instead.
 *
 * **While it is on**, a front-end page request from anyone who is not signed
 * in with the `edit_posts` capability is answered with HTTP 503, a
 * `Retry-After` header, the header `X-Bulwarden-Maintenance: on` (the hub's
 * uptime check reads it to tell this apart from an outage and from core's own
 * splash), `Cache-Control: no-store`, and a small page: the agency's logo or
 * name and colour from the branding push, a title, a message, and the expected
 * return time when one was given. Signed-in editors see the site as usual plus
 * a line in the toolbar saying the mode is on.
 *
 * **What keeps working**: wp-admin, `wp-login.php` and its password-reset
 * steps, the REST API (the hub's own calls), `admin-ajax.php`, `admin-post.php`,
 * wp-cron, XML-RPC, `robots.txt` and the favicon. The page is served from
 * `template_redirect`, which none of those reach; the checks in `blocks()` say
 * so again explicitly, so a change in how one of them is loaded cannot quietly
 * put it behind the page.
 *
 * **It ends on the site's own clock.** With an end time, the first request
 * after it switches the mode off and records that once in the activity log.
 * Nothing waits for the hub to say so.
 *
 * Route `POST /jgm/v1/maintenance-mode {action: on|off|status, title, message,
 * until}`. Outcomes are ids (`enabled`, `updated`, `disabled`, `already_off`,
 * `status`), the one refusal is `bad_until`. Health reports
 * `maintenance_mode {on, since, until}` — a different block from
 * `maintenance`, which is about an unfinished update.
 *
 * State lives in its own autoloaded option (read on every request), is left
 * out of backups (`Database_Dumper::row_filter()`), and is carried across a
 * restore by `Restore\Identity`: whether visitors see this page is a decision
 * about the site as it is now, not part of what a backup brings back.
 *
 * @package JGMaintenance
 */

namespace JGMaintenance\Support;

use JGMaintenance\Client\Hub_Branding;

defined( 'ABSPATH' ) || exit;

/**
 * Serves the maintenance page while the hub has it switched on.
 */
class Maintenance_Mode {

	/** Own autoloaded option: `{on, since, until, title, message}`. Absent = off. */
	const OPTION = 'bulw_maintenance_mode';

	/** Longest title kept, in characters. */
	const MAX_TITLE = 120;

	/** Longest message kept, in characters. */
	const MAX_MESSAGE = 1000;

	/** Furthest ahead an end time may be: 30 days. */
	const MAX_AHEAD = 2592000;

	/** `Retry-After` when no end time was given: one hour. */
	const DEFAULT_RETRY = 3600;

	/** The admin-post action behind the toolbar's "switch off" link. */
	const OFF_ACTION = 'bulw_maintenance_mode_off';

	/** The page's stylesheet handle. */
	const STYLE = 'bulw-maintenance-mode';

	/**
	 * The option row as this request found it at boot (null = absent), or
	 * false when `init()` has not run. See `carry_across_restore()`.
	 *
	 * @var array|null|false
	 */
	private static $at_boot = false;

	/**
	 * Register the hooks. Called from `Plugin::boot()`; one autoloaded option
	 * read when the mode is off.
	 *
	 * @return void
	 */
	public static function init() {
		add_action( 'admin_post_' . self::OFF_ACTION, array( __CLASS__, 'switch_off_locally' ) );
		$on            = self::current()['on'];
		$row           = get_option( self::OPTION, null );
		self::$at_boot = is_array( $row ) ? $row : null;
		if ( ! $on ) {
			return;
		}
		// Priority 0: before anything else on the front end renders or exits.
		add_action( 'template_redirect', array( __CLASS__, 'maybe_serve' ), 0 );
		add_action( 'admin_bar_menu', array( __CLASS__, 'admin_bar' ), 100 );
	}

	// ------------------------------------------------------------------
	// State
	// ------------------------------------------------------------------

	/**
	 * The stored state, switched off first if its end time has passed.
	 *
	 * @param int|null $now Unix time (tests); null = now.
	 * @return array `{on, since, until, title, message}`; `until` 0 = no end time.
	 */
	public static function current( $now = null ) {
		$now   = null === $now ? time() : (int) $now;
		$state = self::stored();
		if ( $state['on'] && $state['until'] > 0 && $state['until'] <= $now ) {
			self::expire( $state );
			return self::off_state();
		}
		return $state;
	}

	/**
	 * The state as the hub reads it.
	 *
	 * @param int|null $now Unix time (tests); null = now.
	 * @return array `{on, since, until, title, message}`; `since`/`until` null when unset.
	 */
	public static function state( $now = null ) {
		$state = self::current( $now );
		return array(
			'on'      => $state['on'],
			'since'   => $state['on'] && $state['since'] > 0 ? $state['since'] : null,
			'until'   => $state['on'] && $state['until'] > 0 ? $state['until'] : null,
			'title'   => $state['title'],
			'message' => $state['message'],
		);
	}

	/**
	 * The health snapshot's `maintenance_mode` block: `{on, since, until}`.
	 *
	 * Absent on an older agent, which the hub reads as "this site cannot do
	 * it" — never as "off".
	 *
	 * @return array
	 */
	public static function health() {
		$state = self::state();
		return array(
			'on'    => $state['on'],
			'since' => $state['since'],
			'until' => $state['until'],
		);
	}

	// ------------------------------------------------------------------
	// The route
	// ------------------------------------------------------------------

	/**
	 * Answer `POST /jgm/v1/maintenance-mode`.
	 *
	 * `on` describes the whole page each time: an absent title or message is
	 * stored empty (the page then shows its own default wording), an absent or
	 * zero `until` means no end time.
	 *
	 * @param string   $action  `on`, `off` or `status`.
	 * @param mixed    $title   Title, or null.
	 * @param mixed    $message Message, or null.
	 * @param mixed    $until   Unix time the mode ends, 0/null for none.
	 * @param int|null $now     Unix time (tests); null = now.
	 * @return array `{ok: true, outcome, state}` or `{ok: false, refused: bad_until|unknown_action, state}`.
	 */
	public static function handle( $action, $title = null, $message = null, $until = null, $now = null ) {
		$now    = null === $now ? time() : (int) $now;
		$action = (string) $action;

		if ( 'on' === $action ) {
			return self::switch_on( $title, $message, $until, $now );
		}
		if ( 'off' === $action ) {
			$was_on = self::current( $now )['on'];
			if ( ! $was_on ) {
				return self::answer( 'already_off', $now );
			}
			self::switch_off( 'hub' );
			$answer           = self::answer( 'disabled', $now );
			$answer['caches'] = self::purge();
			return $answer;
		}
		if ( 'status' === $action ) {
			return self::answer( 'status', $now );
		}
		return array(
			'ok'      => false,
			'refused' => 'unknown_action',
			'state'   => self::state( $now ),
		);
	}

	/**
	 * Switch the mode on, or change the text/end time while it is on.
	 *
	 * @param mixed $title   Title, or null.
	 * @param mixed $message Message, or null.
	 * @param mixed $until   End time, or 0/null.
	 * @param int   $now     Unix time.
	 * @return array
	 */
	private static function switch_on( $title, $message, $until, $now ) {
		$until = null === $until || '' === $until ? 0 : (int) $until;
		if ( 0 !== $until && ( $until <= $now || $until > $now + self::MAX_AHEAD ) ) {
			return array(
				'ok'      => false,
				'refused' => 'bad_until',
				'state'   => self::state( $now ),
			);
		}
		$before = self::current( $now );
		$state  = array(
			'on'      => true,
			'since'   => $before['on'] && $before['since'] > 0 ? $before['since'] : $now,
			'until'   => $until,
			'title'   => self::clean_title( $title ),
			'message' => self::clean_message( $message ),
		);
		update_option( self::OPTION, $state, true );
		self::$at_boot = $state;

		$outcome = $before['on'] ? 'updated' : 'enabled';
		Audit_Log::record(
			$before['on'] ? Audit_Log::MAINTENANCE_MODE_UPDATED : Audit_Log::MAINTENANCE_MODE_ENABLED,
			array(
				'by'    => 'hub',
				'until' => $until,
			)
		);

		$answer = self::answer( $outcome, $now );
		if ( ! $before['on'] ) {
			// Pages a cache stored before now would otherwise still be served.
			$answer['caches'] = self::purge();
		}
		return $answer;
	}

	/**
	 * Switch the mode off and record who asked.
	 *
	 * @param string $by `hub`, `site` or `expiry`.
	 * @return void
	 */
	private static function switch_off( $by ) {
		delete_option( self::OPTION );
		if ( false !== self::$at_boot ) {
			self::$at_boot = null;
		}
		Audit_Log::record( 'expiry' === $by ? Audit_Log::MAINTENANCE_MODE_EXPIRED : Audit_Log::MAINTENANCE_MODE_DISABLED, array( 'by' => $by ) );
	}

	/**
	 * The end time has passed: switch off, and record it once even when
	 * several requests notice at the same moment.
	 *
	 * @param array $state The state that has run out.
	 * @return void
	 */
	private static function expire( array $state ) {
		$first = true;
		if ( class_exists( Once::class ) ) {
			$first = Once::claim( sprintf( 'maintenance_mode_expired_%d_%d', (int) $state['since'], (int) $state['until'] ), DAY_IN_SECONDS );
		}
		if ( ! $first ) {
			// Another request is recording it; the row goes either way.
			delete_option( self::OPTION );
			return;
		}
		self::switch_off( 'expiry' );
		self::purge();
	}

	/**
	 * The toolbar's "switch off" link (`admin-post.php`), for administrators.
	 *
	 * @return void
	 */
	public static function switch_off_locally() {
		if ( ! current_user_can( 'manage_options' ) ) {
			wp_die( esc_html__( 'You are not allowed to do that.', 'bulwarden' ), '', array( 'response' => 403 ) );
		}
		check_admin_referer( self::OFF_ACTION );
		if ( self::current()['on'] ) {
			self::switch_off( 'site' );
			self::purge();
		}
		$back = wp_get_referer();
		wp_safe_redirect( $back ? $back : admin_url() );
		exit;
	}

	/**
	 * Put the live row back after a restore swapped the options table in.
	 *
	 * Called by `Restore\Identity::reapply()` in the same request as the swap,
	 * so what this request read at boot is the site's state the moment before
	 * — fresher than anything captured at the restore's pre-flight, which may
	 * be many ticks (and a hub switch) earlier. Backups never carry the row
	 * (`Database_Dumper::row_filter()`), so without this a restore would
	 * quietly switch off a maintenance page the agency put up *for* the
	 * restore. Not audited: nothing changed from the site's point of view.
	 *
	 * @return string `kept_on`, `kept_off`, or `unknown` when `init()` never ran.
	 */
	public static function carry_across_restore() {
		if ( false === self::$at_boot ) {
			return 'unknown';
		}
		if ( is_array( self::$at_boot ) && ! empty( self::$at_boot['on'] ) ) {
			update_option( self::OPTION, self::$at_boot, true );
			return 'kept_on';
		}
		delete_option( self::OPTION );
		return 'kept_off';
	}

	// ------------------------------------------------------------------
	// Serving the page
	// ------------------------------------------------------------------

	/**
	 * `template_redirect`: serve the maintenance page if this request gets it.
	 *
	 * @return void
	 */
	public static function maybe_serve() {
		$state = self::current();
		if ( ! $state['on'] || ! self::blocks() ) {
			return;
		}
		if ( ! defined( 'DONOTCACHEPAGE' ) ) {
			// phpcs:ignore WordPress.NamingConventions.PrefixAllGlobals.NonPrefixedConstantFound -- the constant page-cache plugins read.
			define( 'DONOTCACHEPAGE', true );
		}
		status_header( 503 );
		foreach ( self::headers( $state ) as $name => $value ) {
			header( $name . ': ' . $value );
		}
		$method = isset( $_SERVER['REQUEST_METHOD'] ) ? strtoupper( sanitize_key( wp_unslash( $_SERVER['REQUEST_METHOD'] ) ) ) : 'GET';
		if ( 'HEAD' !== $method ) {
			echo self::render_page( $state ); // phpcs:ignore WordPress.Security.EscapeOutput.OutputNotEscaped -- every value is escaped inside render_page().
		}
		exit;
	}

	/**
	 * Whether this request gets the maintenance page rather than the site.
	 *
	 * @return bool
	 */
	public static function blocks() {
		if ( is_admin() || wp_doing_ajax() || wp_doing_cron() ) {
			return false;
		}
		if ( ( defined( 'REST_REQUEST' ) && REST_REQUEST ) || ( defined( 'XMLRPC_REQUEST' ) && XMLRPC_REQUEST ) ) {
			return false;
		}
		// phpcs:ignore WordPress.Security.NonceVerification.Recommended -- only its presence is read.
		if ( isset( $_GET['rest_route'] ) ) {
			return false;
		}
		if ( isset( $GLOBALS['pagenow'] ) && 'wp-login.php' === $GLOBALS['pagenow'] ) {
			return false;
		}
		if ( ( function_exists( 'is_robots' ) && is_robots() ) || ( function_exists( 'is_favicon' ) && is_favicon() ) ) {
			return false;
		}
		if ( self::is_admin_shortcut() ) {
			return false;
		}
		return ! ( is_user_logged_in() && current_user_can( 'edit_posts' ) );
	}

	/**
	 * `/login`, `/admin`, `/dashboard` and friends: core redirects these to
	 * the sign-in or admin screen from a later `template_redirect` callback
	 * (`wp_redirect_admin_locations()`), so they must get through this one.
	 *
	 * @return bool
	 */
	private static function is_admin_shortcut() {
		if ( ! function_exists( 'is_404' ) || ! is_404() || empty( $_SERVER['REQUEST_URI'] ) ) {
			return false;
		}
		$path  = untrailingslashit( (string) wp_parse_url( sanitize_text_field( wp_unslash( $_SERVER['REQUEST_URI'] ) ), PHP_URL_PATH ) );
		$names = array( 'wp-admin', 'admin', 'dashboard', 'login', 'wp-login.php' );
		foreach ( $names as $name ) {
			if ( in_array( $path, array( home_url( $name, 'relative' ), site_url( $name, 'relative' ) ), true ) ) {
				return true;
			}
		}
		return false;
	}

	/**
	 * The response headers besides the 503 status.
	 *
	 * @param array    $state State.
	 * @param int|null $now   Unix time (tests); null = now.
	 * @return array<string,string>
	 */
	public static function headers( array $state, $now = null ) {
		$now   = null === $now ? time() : (int) $now;
		$retry = $state['until'] > $now ? $state['until'] - $now : self::DEFAULT_RETRY;
		return array(
			'Retry-After'             => (string) max( 1, (int) $retry ),
			'X-Bulwarden-Maintenance' => 'on',
			'Cache-Control'           => 'no-store',
			'Content-Type'            => 'text/html; charset=UTF-8',
			'X-Robots-Tag'            => 'noindex',
		);
	}

	/**
	 * The page itself. Self-contained: no theme, no script; one stylesheet
	 * from `assets/`, with the agency's colour added through core's
	 * `wp_add_inline_style()`.
	 *
	 * @param array $state State.
	 * @return string
	 */
	public static function render_page( array $state ) {
		$branding = class_exists( Hub_Branding::class ) ? Hub_Branding::get() : array();
		$agency   = isset( $branding['agency_name'] ) ? (string) $branding['agency_name'] : '';
		$logo     = isset( $branding['logo_url'] ) ? (string) $branding['logo_url'] : '';
		$color    = isset( $branding['primary_color'] ) ? (string) $branding['primary_color'] : '';
		if ( ! preg_match( '/\A#(?:[0-9a-fA-F]{3}|[0-9a-fA-F]{6}|[0-9a-fA-F]{8})\z/', $color ) ) {
			$color = '#334155';
		}

		$title   = '' !== $state['title'] ? $state['title'] : __( 'We will be back soon', 'bulwarden' );
		$message = '' !== $state['message'] ? $state['message'] : __( 'This website is undergoing maintenance at the moment. Please check back later.', 'bulwarden' );

		$styles = '';
		if ( function_exists( 'wp_register_style' ) && defined( 'BULW_PLUGIN_URL' ) ) {
			wp_register_style( self::STYLE, BULW_PLUGIN_URL . 'assets/css/maintenance-mode.css', array(), defined( 'BULW_VERSION' ) ? BULW_VERSION : false );
			wp_add_inline_style( self::STYLE, sprintf( ':root{--bulw-mm-accent:%s;}', $color ) );
			ob_start();
			wp_print_styles( self::STYLE );
			$styles = (string) ob_get_clean();
		}

		$paragraphs = '';
		foreach ( preg_split( '/\n\s*\n/', str_replace( array( "\r\n", "\r" ), "\n", $message ) ) as $part ) {
			$part = trim( $part );
			if ( '' !== $part ) {
				$paragraphs .= '<p>' . nl2br( esc_html( $part ), false ) . "</p>\n";
			}
		}

		$back = '';
		if ( $state['until'] > 0 ) {
			$when = function_exists( 'wp_date' )
				? wp_date( get_option( 'date_format' ) . ' ' . get_option( 'time_format' ), $state['until'] )
				: gmdate( 'Y-m-d H:i', $state['until'] );
			/* translators: %s: date and time the site is expected to be available again. */
			$back = '<p class="bulw-mm-back">' . esc_html( sprintf( __( 'Expected back: %s', 'bulwarden' ), (string) $when ) ) . "</p>\n";
		}

		$brand = '';
		if ( '' !== $logo ) {
			$brand = sprintf( '<img class="bulw-mm-logo" src="%s" alt="%s">', esc_url( $logo ), esc_attr( $agency ) );
		} elseif ( '' !== $agency ) {
			$brand = sprintf( '<span class="bulw-mm-agency">%s</span>', esc_html( $agency ) );
		}

		$site = function_exists( 'get_bloginfo' ) ? (string) get_bloginfo( 'name' ) : '';
		$lang = function_exists( 'get_bloginfo' ) ? (string) get_bloginfo( 'language' ) : 'en';

		return sprintf(
			"<!DOCTYPE html>\n<html lang=\"%s\">\n<head>\n<meta charset=\"utf-8\">\n<meta name=\"viewport\" content=\"width=device-width, initial-scale=1\">\n<meta name=\"robots\" content=\"noindex\">\n<title>%s</title>\n%s</head>\n<body class=\"bulw-mm\">\n<main class=\"bulw-mm-card\">\n%s<h1>%s</h1>\n%s%s</main>\n</body>\n</html>\n",
			esc_attr( $lang ),
			esc_html( '' !== $site ? sprintf( '%s | %s', $title, $site ) : $title ),
			$styles,
			'' !== $brand ? '<div class="bulw-mm-brand">' . $brand . "</div>\n" : '',
			esc_html( $title ),
			$paragraphs,
			$back
		);
	}

	/**
	 * The toolbar line signed-in editors see while the mode is on.
	 *
	 * @param object $bar The `WP_Admin_Bar`.
	 * @return void
	 */
	public static function admin_bar( $bar ) {
		if ( ! is_object( $bar ) || ! method_exists( $bar, 'add_node' ) || ! current_user_can( 'edit_posts' ) ) {
			return;
		}
		$state = self::current();
		if ( ! $state['on'] ) {
			return;
		}
		$title = __( 'Maintenance mode is on', 'bulwarden' );
		if ( $state['until'] > 0 ) {
			$when = function_exists( 'wp_date' )
				? wp_date( get_option( 'date_format' ) . ' ' . get_option( 'time_format' ), $state['until'] )
				: gmdate( 'Y-m-d H:i', $state['until'] );
			/* translators: %s: date and time maintenance mode ends by itself. */
			$title = sprintf( __( 'Maintenance mode is on until %s', 'bulwarden' ), (string) $when );
		}
		$bar->add_node(
			array(
				'id'    => 'bulw-maintenance-mode',
				'title' => esc_html( $title ),
				'meta'  => array( 'title' => esc_attr__( 'Visitors who are not signed in see a maintenance page.', 'bulwarden' ) ),
			)
		);
		if ( current_user_can( 'manage_options' ) ) {
			$bar->add_node(
				array(
					'parent' => 'bulw-maintenance-mode',
					'id'     => 'bulw-maintenance-mode-off',
					'title'  => esc_html__( 'Switch maintenance mode off', 'bulwarden' ),
					'href'   => wp_nonce_url( admin_url( 'admin-post.php?action=' . self::OFF_ACTION ), self::OFF_ACTION ),
				)
			);
		}
	}

	// ------------------------------------------------------------------
	// Helpers
	// ------------------------------------------------------------------

	/**
	 * The stored state with every key present and typed.
	 *
	 * @return array
	 */
	private static function stored() {
		$raw = get_option( self::OPTION, array() );
		if ( ! is_array( $raw ) || empty( $raw['on'] ) ) {
			return self::off_state();
		}
		return array(
			'on'      => true,
			'since'   => isset( $raw['since'] ) ? max( 0, (int) $raw['since'] ) : 0,
			'until'   => isset( $raw['until'] ) ? max( 0, (int) $raw['until'] ) : 0,
			'title'   => isset( $raw['title'] ) ? (string) $raw['title'] : '',
			'message' => isset( $raw['message'] ) ? (string) $raw['message'] : '',
		);
	}

	/**
	 * The state when the mode is off.
	 *
	 * @return array
	 */
	private static function off_state() {
		return array(
			'on'      => false,
			'since'   => 0,
			'until'   => 0,
			'title'   => '',
			'message' => '',
		);
	}

	/**
	 * A plain-text title: one line, at most MAX_TITLE characters.
	 *
	 * @param mixed $raw As received.
	 * @return string
	 */
	private static function clean_title( $raw ) {
		if ( ! is_scalar( $raw ) ) {
			return '';
		}
		return self::clip( sanitize_text_field( (string) $raw ), self::MAX_TITLE );
	}

	/**
	 * A plain-text message: line breaks kept, at most MAX_MESSAGE characters.
	 *
	 * @param mixed $raw As received.
	 * @return string
	 */
	private static function clean_message( $raw ) {
		if ( ! is_scalar( $raw ) ) {
			return '';
		}
		$text = sanitize_textarea_field( str_replace( array( "\r\n", "\r" ), "\n", (string) $raw ) );
		return self::clip( $text, self::MAX_MESSAGE );
	}

	/**
	 * Cut a string to a number of characters, not bytes.
	 *
	 * @param string $text  Text.
	 * @param int    $limit Characters.
	 * @return string
	 */
	private static function clip( $text, $limit ) {
		$text = trim( (string) $text );
		if ( function_exists( 'mb_substr' ) ) {
			return trim( mb_substr( $text, 0, $limit, 'UTF-8' ) );
		}
		return trim( substr( $text, 0, $limit ) );
	}

	/**
	 * Empty page caches after a change, so visitors see it now.
	 *
	 * @return array Ids of the caches that were asked.
	 */
	private static function purge() {
		if ( class_exists( Local_Fonts::class ) && method_exists( Local_Fonts::class, 'purge_caches' ) ) {
			return Local_Fonts::purge_caches();
		}
		return array();
	}

	/**
	 * A successful answer.
	 *
	 * @param string $outcome Outcome id.
	 * @param int    $now     Unix time.
	 * @return array
	 */
	private static function answer( $outcome, $now ) {
		return array(
			'ok'      => true,
			'outcome' => $outcome,
			'state'   => self::state( $now ),
		);
	}
}
