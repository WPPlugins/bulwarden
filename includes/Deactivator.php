<?php
/**
 * Runs on plugin deactivation. Credentials are preserved so reactivation
 * reconnects without re-pairing; full teardown is in uninstall.php.
 *
 * @package JGMaintenance
 */

namespace JGMaintenance;

use JGMaintenance\Client\Hub_Branding;

defined( 'ABSPATH' ) || exit;

/**
 * Deactivation hook: drops the cached branding transient.
 */
class Deactivator {

	/**
	 * Drop the cached branding pushed by the hub.
	 */
	public static function deactivate() {
		delete_transient( Hub_Branding::TRANSIENT );

		flush_rewrite_rules();
	}
}
