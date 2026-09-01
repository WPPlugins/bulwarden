<?php
/**
 * Runs on plugin deactivation. Credentials are preserved so reactivation
 * reconnects without re-pairing; full teardown is in uninstall.php.
 *
 * @package JGMaintenance
 */

namespace JGMaintenance;

use JGMaintenance\Client\Hub_Branding;
use JGMaintenance\Scan\Rule_Sync;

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

		// The signature refresh is the one event this plugin schedules that is
		// not tied to a job in flight, so it is the one that would go on firing
		// against a deactivated plugin. The stored table itself is kept, like
		// the credentials: reactivating should not mean scanning with an empty
		// hand until the next fetch.
		wp_clear_scheduled_hook( Rule_Sync::CRON_HOOK );

		flush_rewrite_rules();
	}
}
