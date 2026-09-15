<?php
/**
 * Adds a "support" widget to the WordPress admin dashboard so site owners can
 * see how to reach their maintenance provider for help.
 *
 * All values come from the provider details pushed by the hub
 * (Client\Hub_Branding); nothing is editable on the client. The widget makes no
 * network call -- it reads the cached branding only.
 *
 * @package JGMaintenance
 */

namespace JGMaintenance\Admin;

use JGMaintenance\Client\Hub_Branding;
use JGMaintenance\Support\Help_Request;

defined( 'ABSPATH' ) || exit;

/**
 * Adds the provider "support" dashboard widget from cached hub branding.
 */
class Support_Card {

	const WIDGET_ID = 'bulw_support_card';

	/** The admin-post action behind the "Request help" button. */
	const HELP_ACTION = 'bulw_request_help';

	/** Query argument carrying the outcome back to the dashboard. */
	const NOTICE_ARG = 'bulw_help';

	/**
	 * Hook the dashboard widget registration.
	 */
	public function init() {
		add_action( 'wp_dashboard_setup', array( $this, 'register' ) );
		add_action( 'admin_enqueue_scripts', array( $this, 'enqueue_assets' ) );
		add_action( 'admin_post_' . self::HELP_ACTION, array( $this, 'handle_help_request' ) );
		add_action( 'admin_notices', array( $this, 'render_notice' ) );
	}

	/**
	 * Load the widget's stylesheet on the dashboard, where the widget lives.
	 *
	 * The provider's accent colour is the one value that can't sit in a static
	 * file — it is pushed by the hub and differs per agency — so it goes in as
	 * a custom property alongside it.
	 *
	 * @param string $hook_suffix Screen the admin is on.
	 */
	public function enqueue_assets( $hook_suffix ) {
		if ( 'index.php' !== $hook_suffix || ! self::card_enabled() ) {
			return;
		}

		wp_enqueue_style(
			'bulw-dashboard-widget',
			BULW_PLUGIN_URL . 'assets/css/dashboard-widget.css',
			array(),
			BULW_VERSION
		);

		$branding = Hub_Branding::get();
		$accent   = isset( $branding['primary_color'] ) ? (string) $branding['primary_color'] : '';

		// Hub_Branding::store() already accepts only a hex colour, but this
		// value lands in a CSS declaration, where the usual HTML escapers do
		// nothing useful — so re-assert the shape here rather than trust the
		// transient it was read from.
		if ( ! preg_match( '/^#([0-9a-fA-F]{3}|[0-9a-fA-F]{6}|[0-9a-fA-F]{8})$/', $accent ) ) {
			$accent = '#0f172a';
		}

		wp_add_inline_style(
			'bulw-dashboard-widget',
			'.bulw-support-card { --bulw-accent: ' . $accent . '; }'
		);

		// The confirmation prompt for "Request help". It lives in a real script
		// file with its text handed over by wp_localize_script(), not in an
		// `onsubmit=` attribute: wordpress.org rejects inline handlers in plugin
		// output, and the string has to be translatable anyway.
		wp_enqueue_script(
			'bulw-support-card',
			BULW_PLUGIN_URL . 'assets/js/support-card.js',
			array(),
			BULW_VERSION,
			true
		);
		wp_localize_script(
			'bulw-support-card',
			'bulwSupportCard',
			array(
				'confirmHelp' => sprintf(
					/* translators: %s: the agency / provider name. */
					__( 'Send a help request to %s? Everyone on their team will be notified that this site needs attention.', 'bulwarden' ),
					self::provider_name()
				),
			)
		);
	}

	/**
	 * The name to call the maintenance provider, falling back to the product.
	 *
	 * @return string
	 */
	private static function provider_name() {
		$branding = Hub_Branding::get();
		$name     = isset( $branding['agency_name'] ) ? trim( (string) $branding['agency_name'] ) : '';
		return '' !== $name ? $name : Settings::PRODUCT_NAME;
	}

	/**
	 * Whether the agency wants the support card on this site's dashboard at all.
	 *
	 * Pushed by the hub with the rest of the branding, and `true` whenever it
	 * has said nothing — see `Hub_Branding::defaults()`.
	 *
	 * @return bool
	 */
	public static function card_enabled() {
		$branding = Hub_Branding::get();
		return ! empty( $branding['support_card_enabled'] );
	}

	/**
	 * Whether the agency wants the "Request help" button.
	 *
	 * Read by `Help_Request::is_available()` as well as by the view, so the
	 * button being off means the *route* is off, not merely that the markup is
	 * hidden — a form that is only removed from the page is still postable.
	 *
	 * @return bool
	 */
	public static function help_enabled() {
		$branding = Hub_Branding::get();
		return self::card_enabled() && ! empty( $branding['help_button_enabled'] );
	}

	/**
	 * Whether the agency wants the "Contact support" mailto: button.
	 *
	 * @return bool
	 */
	public static function contact_enabled() {
		$branding = Hub_Branding::get();
		return self::card_enabled() && ! empty( $branding['contact_button_enabled'] );
	}

	/**
	 * Handle the "Request help" submission.
	 *
	 * Guarded like every other admin action here (nonce + capability), but the
	 * capability is deliberately the *low* one: this is the button for the site
	 * owner, and requiring `manage_options` would hide it from exactly the
	 * editor or shop manager who has noticed something is wrong. Sending a
	 * notification to the agency that already manages the site is not a
	 * privileged operation.
	 */
	public function handle_help_request() {
		if ( ! current_user_can( 'read' ) ) {
			wp_die( esc_html__( 'You are not allowed to do that.', 'bulwarden' ), '', array( 'response' => 403 ) );
		}
		check_admin_referer( self::HELP_ACTION );

		$message = isset( $_POST['bulw_help_message'] )
			? sanitize_textarea_field( wp_unslash( $_POST['bulw_help_message'] ) )
			: '';

		$result = Help_Request::send( $message );
		$state  = is_wp_error( $result ) ? 'error' : 'sent';

		$redirect = add_query_arg( self::NOTICE_ARG, $state, admin_url( 'index.php' ) );
		if ( is_wp_error( $result ) ) {
			// The message is shown to a site owner who cannot see the plugin's
			// settings, so it has to say what happened rather than "failed".
			$redirect = add_query_arg( 'bulw_help_error', rawurlencode( $result->get_error_message() ), $redirect );
		}
		wp_safe_redirect( $redirect );
		exit;
	}

	/**
	 * Show the outcome of a help request on the dashboard.
	 */
	public function render_notice() {
		// phpcs:disable WordPress.Security.NonceVerification.Recommended -- read-only display of a redirect flag; nothing is changed here.
		if ( empty( $_GET[ self::NOTICE_ARG ] ) ) {
			return;
		}
		$state = sanitize_key( wp_unslash( $_GET[ self::NOTICE_ARG ] ) );

		if ( 'sent' === $state ) {
			printf(
				'<div class="notice notice-success is-dismissible"><p>%s</p></div>',
				esc_html(
					sprintf(
						/* translators: %s: the agency / provider name. */
						__( 'Your request has been sent to %s. Their team has been notified and will be in touch.', 'bulwarden' ),
						self::provider_name()
					)
				)
			);
			return;
		}

		$detail = isset( $_GET['bulw_help_error'] )
			? sanitize_text_field( wp_unslash( $_GET['bulw_help_error'] ) )
			: __( 'The request could not be sent.', 'bulwarden' );
		printf(
			'<div class="notice notice-error is-dismissible"><p>%s</p></div>',
			esc_html( $detail )
		);
		// phpcs:enable WordPress.Security.NonceVerification.Recommended
	}

	/**
	 * Register the dashboard widget. Visible to anyone who can read the
	 * dashboard; the support details are not sensitive.
	 *
	 * Not registered at all when the agency has switched the card off — the
	 * widget disappears from the dashboard *and* from Screen Options, rather
	 * than leaving an empty panel somebody has to close.
	 */
	public function register() {
		if ( ! self::card_enabled() ) {
			return;
		}

		$title = sprintf(
			/* translators: %s: the plugin name */
			__( '%s — Support', 'bulwarden' ),
			Settings::PRODUCT_NAME
		);

		wp_add_dashboard_widget(
			self::WIDGET_ID,
			$title,
			array( $this, 'render' )
		);
	}

	/**
	 * Render the support card from the cached hub branding.
	 */
	public function render() {
		$branding       = Hub_Branding::get();
		$help_available = Help_Request::is_available();
		$show_contact   = self::contact_enabled();
		$help_cooldown  = Help_Request::cooldown_remaining();
		$help_action    = self::HELP_ACTION;
		// An unpaired site has no provider, and the card's first sentence is a
		// claim about who maintains this site. With no branding pushed it fell
		// back to the product name and told the owner that Bulwarden maintains
		// their site, which nobody has agreed to — so the card says what is
		// actually true instead, and points whoever can act at the one screen
		// where they can.
		$unpaired    = ! Connect_Notice::is_connected();
		$can_connect = current_user_can( Settings::CAP );
		$connect_url = Settings::page_url() . '#bulw-connection';
		require BULW_PLUGIN_DIR . 'includes/Admin/views/support-card.php';
	}
}
