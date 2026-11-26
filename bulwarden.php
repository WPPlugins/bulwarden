<?php
/**
 * Plugin Name:       Bulwarden
 * Plugin URI:        https://bulwarden.net
 * Description:        Site agent for remote health monitoring, malware and server-configuration scanning, email-delivery monitoring, zero-knowledge encrypted backups and remote core/plugin/theme updates, driven by a Bulwarden hub you connect it to.
 * Version:           1.69.0
 * Requires at least: 6.0
 * Requires PHP:      7.4
 * Author:            Justin Gloeckl
 * License:           GPL-2.0-or-later
 * License URI:       https://www.gnu.org/licenses/gpl-2.0.html
 * Text Domain:       bulwarden
 * Domain Path:       /languages
 *
 * @package JGMaintenance
 */

defined( 'ABSPATH' ) || exit;

define( 'BULW_VERSION', '1.69.0' );
define( 'BULW_PLUGIN_FILE', __FILE__ );
define( 'BULW_PLUGIN_DIR', plugin_dir_path( __FILE__ ) );
define( 'BULW_PLUGIN_URL', plugin_dir_url( __FILE__ ) );
define( 'BULW_PLUGIN_BASENAME', plugin_basename( __FILE__ ) );

// REST namespace shared by all client endpoints. The value is deliberately NOT
// renamed alongside the `bulw_` prefix: the full route is part of the HMAC the
// hub signs (see Client\Auth::sign()), so changing it would break every site
// already paired with a hub.
define( 'BULW_REST_NAMESPACE', 'jgm/v1' );

require_once BULW_PLUGIN_DIR . 'includes/Autoloader.php';
\JGMaintenance\Autoloader::register();

/*
 * Switches off a plugin that arrived in the last few days and fatals the whole
 * site (see Support\Crash_Guard). Armed at file load so the shutdown function
 * is in place before any later plugin's code runs.
 */
\JGMaintenance\Support\Crash_Guard::arm();

/*
 * A hub-triggered page trace. The site fetches one of its own front-end pages
 * over loopback with this header set, and the tracer attributes every byte of
 * the response to the file that echoed it (see Trace\Tracer).
 *
 * Armed here, at file-load time, because this is the earliest point any of this
 * plugin's code runs and everything after it is output worth attributing. It
 * arms only for a request carrying a valid, unconsumed, single-use token minted
 * moments earlier by POST /jgm/v1/trace, and consumes that token before the page
 * begins rendering. On every other request in the site's life this is one
 * isset() and nothing else.
 */
if ( isset( $_SERVER['HTTP_X_JGM_TRACE'] ) ) {
	\JGMaintenance\Trace\Tracer::maybe_arm(
		sanitize_text_field( wp_unslash( $_SERVER['HTTP_X_JGM_TRACE'] ) ) // phpcs:ignore WordPress.Security.NonceVerification.Recommended -- not a form submission: the value is a single-use token, validated by shape and against a transient before it is used for anything.
	);
}

register_activation_hook( __FILE__, array( '\JGMaintenance\Activator', 'activate' ) );
register_deactivation_hook( __FILE__, array( '\JGMaintenance\Deactivator', 'deactivate' ) );

/**
 * Boot the plugin once all plugins are loaded.
 */
function bulw() {
	return \JGMaintenance\Plugin::instance();
}

add_action( 'plugins_loaded', 'bulw', 5 );
