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
delete_option( 'bulw_backup_excludes_seeded' );

// Restore run state (mirrors Restore\Restore_Status's option name).
delete_option( 'bulw_restore_status' );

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
foreach ( array( '_transient_bulw_trace_%', '_transient_timeout_bulw_trace_%' ) as $bulw_trace_pattern ) {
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
