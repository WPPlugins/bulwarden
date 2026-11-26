<?php
/**
 * Full teardown on plugin delete: removes all stored settings, including the
 * client credentials.
 *
 * @package JGMaintenance
 */

defined( 'WP_UNINSTALL_PLUGIN' ) || exit;

global $wpdb;

delete_option( 'bulw_settings' );
delete_option( 'bulw_db_version' );
delete_transient( 'bulw_branding' );

// Malware scan artifacts (mirrors Scan\Scan_Store's option names).
delete_option( 'bulw_scan_result' );
delete_option( 'bulw_scan_state' );
delete_option( 'bulw_scan_verified_paths' );

// The install watcher's baseline (mirrors Scan\Install_Watch::OPTION). Written
// as a network option on a multisite, since the plugins folder it describes is
// shared by every site on the network, so both names are swept.
delete_option( 'bulw_install_watch' );
delete_site_option( 'bulw_install_watch' );

// Backup artifacts (mirrors Backup\Backup_Status's option name, and the
// one-time exclusion-defaults migration marker from Plugin::maybe_seed_backup_excludes()).
delete_option( 'bulw_backup_status' );
delete_option( 'bulw_backup_pending' );
delete_option( 'bulw_backup_excludes_seeded' );

// Restore run state (mirrors Restore\Restore_Status's option name).
delete_option( 'bulw_restore_status' );

// The safe-boot must-use file and its arming record (mirrors Support\Safe_Boot,
// which is not loaded here). Only a file carrying this plugin's marker goes.
delete_option( 'bulw_safe_boot' );
if ( defined( 'WPMU_PLUGIN_DIR' ) ) {
	$bulw_safe_boot_file = rtrim( WPMU_PLUGIN_DIR, '/\\' ) . '/bulwarden-safe-boot.php';
	$bulw_safe_boot_head = is_file( $bulw_safe_boot_file ) ? @file_get_contents( $bulw_safe_boot_file, false, null, 0, 512 ) : false; // phpcs:ignore WordPress.PHP.NoSilencedErrors.Discouraged, WordPress.WP.AlternativeFunctions.file_get_contents_file_get_contents
	if ( is_string( $bulw_safe_boot_head ) && false !== strpos( $bulw_safe_boot_head, 'Plugin Name: Bulwarden safe boot' ) ) {
		@unlink( $bulw_safe_boot_file ); // phpcs:ignore WordPress.PHP.NoSilencedErrors.Discouraged, WordPress.WP.AlternativeFunctions.unlink_unlink
	}
}

// Cached plugin-release manifest, left by the self-update feature that older
// releases shipped. Nothing writes this any more; delete it so it doesn't
// outlive the plugin on a site that once ran one of those releases.
delete_option( 'bulw_update_release' );

// Anything left under the pre-rename `jgm_` prefix. Nothing migrates these —
// a site updated from such a release is re-paired by hand — so on those sites
// the old rows are still present and would otherwise outlive the plugin.
delete_option( 'jgm_settings' );
delete_option( 'jgm_db_version' );
delete_transient( 'jgm_branding' );
delete_option( 'jgm_scan_result' );
delete_option( 'jgm_scan_state' );
delete_option( 'jgm_scan_verified_paths' );
delete_option( 'jgm_backup_status' );
delete_option( 'jgm_backup_excludes_seeded' );
delete_option( 'jgm_update_release' );

// Page-trace tokens and results (mirrors Trace\Tracer's transient prefixes).
// These are short-lived — two minutes — so on almost every uninstall there is
// nothing here to find. They are swept anyway because a transient with no
// expiry sweeper of its own outlives the plugin whenever the site's cron is not
// running, which is a fair share of the sites this plugin is installed on.
foreach ( array( '_transient_bulw_trace_%', '_transient_timeout_bulw_trace_%', 'bulw\_once\_%' ) as $bulw_trace_pattern ) {
	$wpdb->query( // phpcs:ignore WordPress.DB.DirectDatabaseQuery, WordPress.DB.PreparedSQL.NotPrepared
		$wpdb->prepare( "DELETE FROM {$wpdb->options} WHERE option_name LIKE %s", $bulw_trace_pattern )
	);
}

// Drop the audit-log table, under both its current and pre-rename names
// (mirrors Support\Audit_Log::TABLE).
foreach ( array( 'bulw_audit_log', 'jgm_audit_log' ) as $bulw_audit_suffix ) {
	$bulw_audit_table = $wpdb->prefix . $bulw_audit_suffix;
	// phpcs:ignore WordPress.DB.PreparedSQL.InterpolatedNotPrepared, WordPress.DB.DirectDatabaseQuery, PluginCheck.Security.DirectDB.UnescapedDBParameter -- $bulw_audit_table is $wpdb->prefix + a hardcoded constant, not user input; a table identifier can't be bound via prepare().
	$wpdb->query( "DROP TABLE IF EXISTS {$bulw_audit_table}" );
}

// The site activity log (Support\Activity_Log, 1.60.0): its table, its epoch
// row and the failed sign-in counts.
$bulw_activity_table = $wpdb->prefix . 'bulw_activity';
// phpcs:ignore WordPress.DB.PreparedSQL.InterpolatedNotPrepared, WordPress.DB.DirectDatabaseQuery, PluginCheck.Security.DirectDB.UnescapedDBParameter -- $bulw_activity_table is $wpdb->prefix + a hardcoded constant, not user input; a table identifier can't be bound via prepare().
$wpdb->query( "DROP TABLE IF EXISTS {$bulw_activity_table}" );
delete_option( 'bulw_activity_epoch' );
delete_option( 'bulw_activity_failed_logins' );
wp_clear_scheduled_hook( 'bulw_activity_prune' );

// Options and user meta later releases added, which this file did not yet know
// about (1.34.0): the mail counters (Client\Mail_Monitor::OPTION), the last
// leftover-file scan (Support\Residue_Scanner::OPTION) and each administrator's
// snoozed connect notice (Admin\Connect_Notice::DISMISSED_META).
delete_option( 'bulw_mail' );
delete_option( 'bulw_residue' );
// Local Google Fonts (Support\Local_Fonts, 1.51.0).
delete_option( 'bulw_local_fonts' );
// Maintenance mode (Support\Maintenance_Mode, 1.59.0).
delete_option( 'bulw_maintenance_mode' );
delete_metadata( 'user', 0, 'bulw_connect_notice_snoozed', '', true );

// The working folders. An interrupted backup or restore leaves a `work-*`
// folder here holding a plaintext copy of the site's database, and the plugin
// being deleted is the last moment anything will ever remove it. Symlinks are
// removed as links and never followed: a link inside these folders pointing
// elsewhere must not take elsewhere with it.
$bulw_uploads = wp_upload_dir( null, false );
if ( ! empty( $bulw_uploads['basedir'] ) ) {
	foreach ( array( 'bulw-backups', 'bulw-restore', 'bulw-packages', 'bulw-fonts', 'jgm-backups', 'jgm-restore' ) as $bulw_dir ) {
		bulw_uninstall_remove_tree( trailingslashit( $bulw_uploads['basedir'] ) . $bulw_dir );
	}
}

/**
 * Delete a directory tree without following symlinks.
 *
 * @param string $path  Directory to remove.
 * @param int    $depth Recursion depth, bounded.
 */
function bulw_uninstall_remove_tree( $path, $depth = 0 ) {
	if ( $depth > 32 || ! is_dir( $path ) || is_link( $path ) ) {
		if ( is_link( $path ) ) {
			@unlink( $path ); // phpcs:ignore WordPress.PHP.NoSilencedErrors.Discouraged, WordPress.WP.AlternativeFunctions.unlink_unlink
		}
		return;
	}
	foreach ( (array) @scandir( $path ) as $entry ) { // phpcs:ignore WordPress.PHP.NoSilencedErrors.Discouraged
		if ( '.' === $entry || '..' === $entry || '' === (string) $entry ) {
			continue;
		}
		$child = $path . '/' . $entry;
		if ( is_dir( $child ) && ! is_link( $child ) ) {
			bulw_uninstall_remove_tree( $child, $depth + 1 );
		} else {
			@unlink( $child ); // phpcs:ignore WordPress.PHP.NoSilencedErrors.Discouraged, WordPress.WP.AlternativeFunctions.unlink_unlink
		}
	}
	@rmdir( $path ); // phpcs:ignore WordPress.PHP.NoSilencedErrors.Discouraged, WordPress.WP.AlternativeFunctions.file_system_operations_rmdir
}
