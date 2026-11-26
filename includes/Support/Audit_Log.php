<?php
/**
 * Local audit log: an append-only record of security-relevant changes made in
 * the plugin (credential rotation, encryption-passphrase changes, backup
 * triggers, …). Each row captures the time, the acting user, and the action.
 *
 * Stored in its own table ({$wpdb->prefix}bulw_audit_log) rather than the single
 * options row, because it grows unbounded and is queried as a list.
 *
 * @package JGMaintenance
 */

namespace JGMaintenance\Support;

defined( 'ABSPATH' ) || exit;

/**
 * Writes and reads the plugin's local audit log.
 */
class Audit_Log {

	/** Unprefixed table name. */
	const TABLE = 'bulw_audit_log';

	/** Action identifiers. */
	const CREDENTIALS_REGENERATED   = 'credentials.regenerated';
	const PASSPHRASE_CHANGED        = 'backup.passphrase_changed';
	const EXCLUDES_CHANGED          = 'backup.excludes_changed';
	const BACKUP_TRIGGERED          = 'backup.triggered';
	const BACKUP_FAILED             = 'backup.trigger_failed';
	const BACKUP_FILES_SKIPPED      = 'backup.files_skipped';
	const BACKUP_CANCELLED          = 'backup.cancelled';
	const BACKUP_REARMED            = 'backup.rearmed';
	const RESTORE_TRIGGERED         = 'restore.triggered';
	const RESTORE_SUCCEEDED         = 'restore.succeeded';
	const RESTORE_FAILED            = 'restore.failed';
	const SCAN_TRIGGERED            = 'scan.triggered';
	const SCAN_COMPLETED            = 'scan.completed';
	const SCAN_FAILED               = 'scan.failed';
	const SCAN_CANCELLED            = 'scan.cancelled';
	const SCAN_FILE_SENT            = 'scan.file_sent';
	const PLUGIN_CRASH_DISABLED     = 'plugin_guard.crash_disabled';
	const PLUGIN_HELD               = 'plugin_guard.held';
	const PLUGIN_RELEASED           = 'plugin_guard.released';
	const PLUGIN_QUARANTINED        = 'plugin_guard.quarantined';
	const PLUGIN_ACTIVATION_BLOCKED = 'plugin_guard.activation_blocked';
	const PLUGIN_REMOTE_ACTIVATED   = 'plugin.activated_by_hub';
	const PLUGIN_REMOTE_DEACTIVATED = 'plugin.deactivated_by_hub';
	const PLUGIN_REMOTE_DELETED     = 'plugin.deleted_by_hub';
	const PLUGIN_LOCK_OPENED        = 'plugin_guard.lock_opened';
	const PLUGIN_LOCK_CLOSED        = 'plugin_guard.lock_closed';
	const HARDENING_APPLIED         = 'hardening.applied';
	const HARDENING_REVERTED        = 'hardening.reverted';
	const PACKAGE_SENT              = 'plugin.package_sent';
	const LOCAL_FONTS_APPLIED       = 'fonts.local_applied';
	const LOCAL_FONTS_REVERTED      = 'fonts.local_reverted';
	const CRON_RAN                  = 'cron.ran';
	const UPDATE_APPLIED            = 'update.applied';
	const UPDATE_FAILED             = 'update.failed';
	const BRANDING_CHANGED          = 'branding.changed';
	const HUB_URL_CHANGED           = 'client.hub_url_changed';
	const REPAIR_SUCCEEDED          = 'repair.succeeded';
	const REPAIR_FAILED             = 'repair.failed';
	const RESIDUE_CLEANED           = 'residue.cleaned';
	const DB_ROWS_CLEANED           = 'scan.db_rows_cleaned';
	const DB_TIDIED                 = 'db.tidied';
	const MAINTENANCE_MODE_ENABLED  = 'maintenance_mode.enabled';
	const MAINTENANCE_MODE_UPDATED  = 'maintenance_mode.updated';
	const MAINTENANCE_MODE_DISABLED = 'maintenance_mode.disabled';
	const MAINTENANCE_MODE_EXPIRED  = 'maintenance_mode.expired';
	const TRACE_TRIGGERED           = 'trace.triggered';
	const PHPINFO_SENT              = 'phpinfo.sent';
	const DEBUG_PACKAGE_SENT        = 'debug.package_sent';
	const HELP_REQUESTED            = 'help.requested';
	const HELP_REQUEST_FAILED       = 'help.request_failed';
	const INTRO_REQUESTED           = 'intro.requested';
	const INTRO_REQUEST_FAILED      = 'intro.request_failed';
	const LOGIN_MINTED              = 'login.minted';
	const LOGIN_USED                = 'login.used';
	const LOGIN_REFUSED             = 'login.refused';
	const LOGIN_SETTING_CHANGED     = 'login.setting_changed';
	const CHECK_USER_CREATED        = 'check_user.created';
	const CHECK_SESSION_MINTED      = 'check_user.session';
	const CHECK_USER_REFUSED        = 'check_user.refused';
	const ACTIVITY_SETTING_CHANGED  = 'activity.setting_changed';
	const FORM_MAIL_PROBE           = 'forms.mail_probe';
	const FORM_CHECK_REFUSED        = 'forms.refused';
	const FORM_TEST_STARTED         = 'forms.test_started';
	const FORM_TEST_ENTRY           = 'forms.test_entry';
	const FORM_TEST_CLEANUP_FAILED  = 'forms.test_cleanup_failed';
	const FORM_TEST_COMPLETED       = 'forms.test_completed';
	const FORM_TEST_ABORTED         = 'forms.test_aborted';
	const FORM_SETTING_CHANGED      = 'forms.setting_changed';
	const EXPOSURE_CHECKED          = 'exposure.checked';

	/** Human-readable labels for the known actions. */
	const LABELS = array(
		self::CREDENTIALS_REGENERATED   => 'Regenerated API key & secret',
		self::PASSPHRASE_CHANGED        => 'Changed backup encryption passphrase',
		self::EXCLUDES_CHANGED          => 'Changed backup exclusions',
		self::BACKUP_TRIGGERED          => 'Triggered a backup',
		self::BACKUP_FAILED             => 'Backup could not be started',
		self::BACKUP_FILES_SKIPPED      => 'Skipped files that changed during backup',
		self::BACKUP_CANCELLED          => 'Cancelled a running backup',
		self::BACKUP_REARMED            => 'Queued a backup again whose start had been lost',
		self::RESTORE_TRIGGERED         => 'Restore requested by the hub',
		self::RESTORE_SUCCEEDED         => 'Restored a backup onto this site',
		self::RESTORE_FAILED            => 'Restore failed',
		self::SCAN_TRIGGERED            => 'Malware scan started',
		self::SCAN_COMPLETED            => 'Malware scan completed',
		self::SCAN_FAILED               => 'Malware scan failed',
		self::SCAN_CANCELLED            => 'Malware scan cancelled',
		self::SCAN_FILE_SENT            => 'Sent a flagged file to the maintenance provider',
		self::PLUGIN_CRASH_DISABLED     => 'Switched off a newly installed plugin that crashed the site',
		self::PLUGIN_HELD               => 'Held a newly installed plugin for review',
		self::PLUGIN_RELEASED           => 'Released a held plugin',
		self::PLUGIN_QUARANTINED        => 'Quarantined a held plugin',
		self::PLUGIN_ACTIVATION_BLOCKED => 'Blocked a plugin from being installed or activated (lock policy)',
		self::PLUGIN_REMOTE_ACTIVATED   => 'The maintenance provider activated a plugin',
		self::PLUGIN_REMOTE_DEACTIVATED => 'The maintenance provider deactivated a plugin',
		self::PLUGIN_REMOTE_DELETED     => 'The maintenance provider deleted a plugin',
		self::PLUGIN_LOCK_OPENED        => 'The maintenance provider allowed plugin installation for a few minutes',
		self::PLUGIN_LOCK_CLOSED        => 'The maintenance provider locked plugin installation again',
		self::HARDENING_APPLIED         => 'The maintenance provider switched on a security setting',
		self::HARDENING_REVERTED        => 'The maintenance provider switched off a security setting',
		self::PACKAGE_SENT              => 'The maintenance provider downloaded a copy of a plugin',
		self::LOCAL_FONTS_APPLIED       => 'The maintenance provider set Google Fonts to load from this site',
		self::LOCAL_FONTS_REVERTED      => 'The maintenance provider set Google Fonts to load from Google again',
		self::CRON_RAN                  => 'Ran scheduled tasks (cron)',
		self::UPDATE_APPLIED            => 'Installed updates',
		self::UPDATE_FAILED             => 'Some updates could not be installed',
		self::BRANDING_CHANGED          => 'Maintenance provider details changed',
		self::HUB_URL_CHANGED           => 'Changed the address this site reports to',
		self::REPAIR_SUCCEEDED          => 'Finished an interrupted update',
		self::REPAIR_FAILED             => 'Could not finish an interrupted update',
		self::RESIDUE_CLEANED           => 'Deleted leftover backup/restore files',
		self::DB_ROWS_CLEANED           => 'Removed database entries the malware scan flagged',
		self::DB_TIDIED                 => 'The maintenance provider tidied up the database (old revisions, trash, spam, expired temporary data)',
		self::MAINTENANCE_MODE_ENABLED  => 'The maintenance provider switched maintenance mode on (visitors see a maintenance page)',
		self::MAINTENANCE_MODE_UPDATED  => 'The maintenance provider changed the maintenance page or its end time',
		self::MAINTENANCE_MODE_DISABLED => 'Maintenance mode was switched off',
		self::MAINTENANCE_MODE_EXPIRED  => 'Maintenance mode ended by itself at the time that was set',
		self::TRACE_TRIGGERED           => 'Traced a page for the maintenance provider',
		self::PHPINFO_SENT              => 'Sent the PHP configuration to the maintenance provider',
		self::DEBUG_PACKAGE_SENT        => 'Sent a debug package (settings, plugins, logs) to the maintenance provider',
		self::HELP_REQUESTED            => 'Requested help from the maintenance provider',
		self::HELP_REQUEST_FAILED       => 'Could not send a help request',
		self::INTRO_REQUESTED           => 'Asked Bulwarden for a maintenance provider',
		self::INTRO_REQUEST_FAILED      => 'Could not reach Bulwarden to ask for a provider',
		self::LOGIN_MINTED              => 'Issued a one-click sign-in link to the maintenance provider',
		self::LOGIN_USED                => 'The maintenance provider signed in with a one-click link',
		self::LOGIN_REFUSED             => 'Refused a one-click sign-in',
		self::LOGIN_SETTING_CHANGED     => 'Changed whether the provider may sign in with one click',
		self::CHECK_USER_CREATED        => 'Created the read-only account the provider checks pages with',
		self::CHECK_SESSION_MINTED      => 'Signed the provider in as the read-only check account',
		self::CHECK_USER_REFUSED        => 'Refused to sign the provider in as the check account',
		self::ACTIVITY_SETTING_CHANGED  => 'Changed whether site activity is recorded for the provider',
		self::FORM_MAIL_PROBE           => 'Sent a delivery check email to the provider',
		self::FORM_CHECK_REFUSED        => 'Refused a form check or delivery check',
		self::FORM_TEST_STARTED         => 'Started a test submission of a form for the provider',
		self::FORM_TEST_ENTRY           => 'A form test created an entry (deleted next)',
		self::FORM_TEST_CLEANUP_FAILED  => 'Could not delete the entry a form test created',
		self::FORM_TEST_COMPLETED       => 'Finished a test submission of a form',
		self::FORM_TEST_ABORTED         => 'A form test ended before it finished',
		self::FORM_SETTING_CHANGED      => 'Changed whether the provider may test forms and email delivery',
		self::EXPOSURE_CHECKED          => 'Checked which files the server hands to strangers, for the maintenance provider',
	);

	/**
	 * Fully-qualified table name.
	 *
	 * @return string
	 */
	public static function table() {
		global $wpdb;
		return $wpdb->prefix . self::TABLE;
	}

	/**
	 * Create the audit-log table (idempotent; safe to call on every activation).
	 */
	public static function install() {
		global $wpdb;

		$table           = self::table();
		$charset_collate = $wpdb->get_charset_collate();

		require_once ABSPATH . 'wp-admin/includes/upgrade.php';
		dbDelta(
			"CREATE TABLE {$table} (
				id BIGINT UNSIGNED NOT NULL AUTO_INCREMENT,
				created_at DATETIME NOT NULL,
				user_id BIGINT UNSIGNED NOT NULL DEFAULT 0,
				user_login VARCHAR(191) NOT NULL DEFAULT '',
				action VARCHAR(64) NOT NULL DEFAULT '',
				details TEXT NULL,
				ip VARCHAR(45) NOT NULL DEFAULT '',
				PRIMARY KEY  (id),
				KEY created_at (created_at),
				KEY action (action)
			) {$charset_collate};"
		);
	}

	/**
	 * Record an action. Best-effort: never throws (auditing must not break the
	 * action it records).
	 *
	 * @param string $action  One of the action constants (or a custom slug).
	 * @param array  $details Optional structured context, JSON-encoded.
	 */
	public static function record( $action, array $details = array() ) {
		global $wpdb;

		try {
			$user  = function_exists( 'wp_get_current_user' ) ? wp_get_current_user() : null;
			$login = ( $user && $user->exists() ) ? $user->user_login : '';
			if ( '' === $login ) {
				// No logged-in user — e.g. a hub-triggered backup over REST.
				$login = ( defined( 'REST_REQUEST' ) && REST_REQUEST ) ? 'hub (remote)' : 'system';
			}

			$wpdb->insert( // phpcs:ignore WordPress.DB.DirectDatabaseQuery
				self::table(),
				array(
					'created_at' => gmdate( 'Y-m-d H:i:s' ),
					'user_id'    => $user ? (int) $user->ID : 0,
					'user_login' => substr( (string) $login, 0, 191 ),
					'action'     => substr( (string) $action, 0, 64 ),
					'details'    => $details ? wp_json_encode( $details ) : null,
					'ip'         => self::client_ip(),
				),
				array( '%s', '%d', '%s', '%s', '%s', '%s' )
			);
		} catch ( \Throwable $e ) {
			// Swallow — auditing failures must not surface to the user.
			return;
		}
	}

	/**
	 * Most recent entries, newest first.
	 *
	 * @param int $limit Max rows to return.
	 * @return array<int,object>
	 */
	public static function recent( $limit = 50 ) {
		global $wpdb;

		$table = self::table();
		// $table is built from $wpdb->prefix + a constant (no user input).
		return (array) $wpdb->get_results(
			// phpcs:ignore WordPress.DB.PreparedSQL.InterpolatedNotPrepared, WordPress.DB.DirectDatabaseQuery.DirectQuery, WordPress.DB.DirectDatabaseQuery.NoCaching, PluginCheck.Security.DirectDB.UnescapedDBParameter -- $table is $wpdb->prefix + the TABLE constant, not user input; a table identifier can't be bound via prepare(), and this list is never cacheable.
			$wpdb->prepare( "SELECT * FROM {$table} ORDER BY id DESC LIMIT %d", (int) $limit )
		);
	}

	/**
	 * Human-readable label for an action slug.
	 *
	 * @param string $action Action slug.
	 * @return string
	 */
	public static function label( $action ) {
		return isset( self::LABELS[ $action ] ) ? self::LABELS[ $action ] : $action;
	}

	/**
	 * Best-effort client IP for the current request.
	 *
	 * @return string
	 */
	private static function client_ip() {
		if ( empty( $_SERVER['REMOTE_ADDR'] ) ) {
			return '';
		}
		$ip = sanitize_text_field( wp_unslash( $_SERVER['REMOTE_ADDR'] ) );
		return substr( $ip, 0, 45 );
	}
}
