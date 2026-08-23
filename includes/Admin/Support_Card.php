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

defined( 'ABSPATH' ) || exit;

/**
 * Adds the provider "support" dashboard widget from cached hub branding.
 */
class Support_Card {

	const WIDGET_ID = 'bulw_support_card';

	/**
	 * Hook the dashboard widget registration.
	 */
	public function init() {
		add_action( 'wp_dashboard_setup', array( $this, 'register' ) );
		add_action( 'admin_enqueue_scripts', array( $this, 'enqueue_assets' ) );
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
		if ( 'index.php' !== $hook_suffix ) {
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
	}

	/**
	 * Register the dashboard widget. Visible to anyone who can read the
	 * dashboard; the support details are not sensitive.
	 */
	public function register() {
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
		$branding = Hub_Branding::get();
		require BULW_PLUGIN_DIR . 'includes/Admin/views/support-card.php';
	}
}
