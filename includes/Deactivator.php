<?php
/**
 * Runs on plugin deactivation. Credentials are preserved so reactivation
 * reconnects without re-pairing; full teardown is in uninstall.php.
 *
 * @package JGMaintenance
 */

namespace JGMaintenance;

use JGMaintenance\Client\Hub_Branding;
use JGMaintenance\Scan\Install_Watch;
use JGMaintenance\Restore\Restore_Manager;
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

		// The install sweep is the other one, for the same reason. Its stored
		// baseline is kept, like the signature table: a plugin reactivated ten
		// minutes later should carry on from what it last saw, not treat every
		// plugin on the site as having just arrived.
		wp_clear_scheduled_hook( Install_Watch::CRON_HOOK );
		wp_clear_scheduled_hook( Install_Watch::NOW_HOOK );

		// A restore's watchdog is tied to a job in flight, so ordinarily there is
		// none. But it is the one event whose whole purpose is to fire after the
		// process that scheduled it has stopped existing, so a site deactivated
		// mid-restore would leave it queued against a plugin that is no longer
		// there. The run state is kept, so the hub can still be told what
		// happened; only the timer goes.
		wp_clear_scheduled_hook( Restore_Manager::CRON_HOOK_RESUME );
		wp_clear_scheduled_hook( 'bulw_resume_backup' ); // Backup_Manager::CRON_HOOK_RESUME, named so an older Backup_Manager cannot fatal here.

		// Fonts discovered while serving pages, waiting to be downloaded. The
		// downloaded files are kept: a page cache may still name them.
		wp_clear_scheduled_hook( 'bulw_local_fonts_fetch' );

		// The activity log's daily pruning (Support\Activity_Log::PRUNE_HOOK).
		// The rows are kept, like the audit log.
		wp_clear_scheduled_hook( 'bulw_activity_prune' );

		// The safe-boot must-use file goes with the plugin: it acts only on
		// behalf of this plugin, and a deactivated agent has no restore to run.
		if ( class_exists( \JGMaintenance\Support\Safe_Boot::class ) ) {
			\JGMaintenance\Support\Safe_Boot::remove();
		}

		flush_rewrite_rules();
	}
}
