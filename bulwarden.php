<?php
/**
 * Plugin Name:       Bulwarden
 * Plugin URI:        https://bulwarden.net
 * Description:        Site agent for remote health monitoring, malware scanning, zero-knowledge encrypted backups, and remote core/plugin/theme updates, driven by a Bulwarden hub you connect it to.
 * Version:           1.13.7
 * Requires at least: 6.0
 * Requires PHP:      7.4
 * Author:            Justin Gloeckl
 * License:           GPL-2.0-or-later
 * License URI:       https://www.gnu.org/licenses/gpl-2.0.html
 * Text Domain:       bulwarden
 *
 * @package JGMaintenance
 */

defined( 'ABSPATH' ) || exit;

define( 'BULW_VERSION', '1.13.7' );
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

register_activation_hook( __FILE__, array( '\JGMaintenance\Activator', 'activate' ) );
register_deactivation_hook( __FILE__, array( '\JGMaintenance\Deactivator', 'deactivate' ) );

/**
 * Boot the plugin once all plugins are loaded.
 */
function bulw() {
	return \JGMaintenance\Plugin::instance();
}

add_action( 'plugins_loaded', 'bulw', 5 );
