<?php
/**
 * Thin wrapper over a single options row holding all plugin settings.
 *
 * Everything lives under one option (`bulw_settings`) so reads are a single
 * autoloaded query and we avoid scattering dozens of option rows.
 *
 * @package JGMaintenance
 */

namespace JGMaintenance\Support;

defined( 'ABSPATH' ) || exit;

/**
 * Reads and writes all plugin settings through one autoloaded option row.
 */
class Settings_Store {

	const OPTION = 'bulw_settings';

	/**
	 * In-request cache of the merged settings.
	 *
	 * @var array|null
	 */
	private static $cache = null;

	/**
	 * Default settings shape. New keys must be added here.
	 *
	 * @return array
	 */
	public static function defaults() {
		return array(
			'client'  => array(
				'api_key'              => '',          // Public identifier.
				'secret'               => '',          // Shared HMAC secret (lives only here and in the hub).
				'connected'            => false,
				// Hub base URL, learned from the branding the hub pushes on connect.
				// Used only to start a site-initiated backup; empty until paired.
				'hub_url'              => '',
				// Whether the hub may mint a one-click administrator sign-in link
				// (Client\Hub_Login). On by default: a paired hub already updates
				// and restores this site, and absence must not kill the feature
				// for every site paired before the switch existed.
				'hub_login_enabled'    => true,
				// Whether the site activity log records and serves events
				// (Support\Activity_Log, 1.60.0). On by default; absent = on.
				'activity_log_enabled' => true,
				// Whether the hub may send a delivery check email and run test
				// submissions of forms (Support\Form_Check, 1.61.0). On by
				// default; absent = on.
				'form_tests_enabled'   => true,
			),
			'backup'  => array(
				// Passphrase used to encrypt backups. Lives ONLY here (the hub
				// never sees it); required to restore. Keep it safe.
				'passphrase'    => '',
				// Summary of the last successful backup: array{time:int,size:int,backup_id:int}.
				'last_success'  => null,
				// Site-relative directories to skip when archiving. Seeded with
				// self::default_backup_excludes() on first use, but from then on
				// this is a plain admin-editable list (Settings screen: add/remove a
				// row) — the plugin's own working folder is excluded separately,
				// unconditionally, and never appears here (see Backup_Manager::skip_dirs()).
				'exclude_paths' => self::default_backup_excludes(),
			),
			'restore' => array(
				// Summary of the last restore this site ran: array{time:int,restore_id:int,report:array}.
				'last_result' => null,
			),
			'scan'    => array(
				// The malware scanner's signature table as last fetched from the
				// hub (Scan\Rule_Sync). Empty until a paired site fetches one,
				// which is the state a site scans the plugin's own table in —
				// absence grants here, it never takes away.
				'rules' => array(
					'version'    => '',
					'fetched_at' => 0,
					'rules'      => array(),
					'disabled'   => array(),
				),
			),
		);
	}

	/**
	 * Directories excluded from a backup archive by default: the folders the
	 * most common alternative backup plugins use for their own local archives,
	 * which would otherwise get swept into — and bloat — every future backup.
	 * Site-relative to ABSPATH. (Version-control metadata is excluded
	 * separately and unconditionally, wherever a `.git` directory occurs in the
	 * tree — see `Archiver::SKIPPED_BASENAMES` — so it isn't listed here as an
	 * editable row that could misleadingly suggest deleting it lets `.git`
	 * back in.)
	 *
	 * This is a starting point only. It is seeded into `backup.exclude_paths`
	 * the first time a site has no explicit list of its own (see
	 * `defaults()` and `Plugin::maybe_seed_backup_excludes()` for the one-time
	 * migration that backfills it into already-configured sites); after that
	 * it is fully in the admin's hands, including deleting one of these rows.
	 *
	 * @return array<int,string>
	 */
	public static function default_backup_excludes() {
		return array(
			'wp-content/cache',
			'wp-content/upgrade',
			'wp-content/updraft',
			'wp-content/ai1wm-backups',
			'wp-content/backups-dup-lite',
			'wp-content/backups-dup-pro',
			'wp-content/uploads/backupbuddy_backups',
			'wp-content/boldgrid_backups',
			'wp-content/wp-clone',
		);
	}

	/**
	 * Return the full settings array, defaults merged with stored values.
	 *
	 * @return array Full merged settings.
	 */
	public static function all() {
		if ( null === self::$cache ) {
			$stored      = get_option( self::OPTION, array() );
			self::$cache = self::merge( self::defaults(), is_array( $stored ) ? $stored : array() );
		}
		return self::$cache;
	}

	/**
	 * Drop the in-request cache, so the next read goes back to the database.
	 *
	 * Exists for exactly one caller: a restore replaces the whole options table
	 * partway through the request that is performing it, so everything read
	 * before that instant — including this cache — describes a row that no
	 * longer exists. `save()` merges over `all()`, so writing without flushing
	 * first would quietly put the *pre-restore* settings back over the ones the
	 * restore just brought in. See `Restore\Identity`.
	 */
	public static function flush() {
		self::$cache = null;
	}

	/**
	 * Dot-path getter, e.g. get( 'client.api_key' ).
	 *
	 * @param string $path     Dot-delimited key path.
	 * @param mixed  $fallback Value returned when the path is not set.
	 * @return mixed
	 */
	public static function get( $path, $fallback = null ) {
		$value = self::all();
		foreach ( explode( '.', $path ) as $segment ) {
			if ( is_array( $value ) && array_key_exists( $segment, $value ) ) {
				$value = $value[ $segment ];
			} else {
				return $fallback;
			}
		}
		return $value;
	}

	/**
	 * Persist a full settings array (already validated by the caller).
	 *
	 * **Merges over the row as it is in the database now, never over this
	 * request's copy of it.** A backup reads the settings when it starts and
	 * saves its outcome when it finishes, which can be hours later; merging
	 * over the copy read at the start wrote *that* copy back, so credentials
	 * regenerated, a passphrase set or a hub address pushed while it ran were
	 * silently reverted — the old key working again, the new connect string
	 * dead. So the in-request cache is dropped first, and so is WordPress' own
	 * `alloptions` cache: this row is autoloaded, and `get_option()` would
	 * otherwise answer from the copy WordPress loaded when the request began,
	 * which is the same stale row one layer down (and, with a persistent
	 * object cache, possibly another server's).
	 *
	 * @param array $settings Settings to merge over current.
	 */
	public static function save( array $settings ) {
		self::$cache = null;
		self::forget_wp_cache();
		$merged = self::merge( self::all(), $settings );
		update_option( self::OPTION, $merged );
		self::$cache = $merged;
	}

	/**
	 * Make the next `get_option()` of this row go to the database.
	 */
	private static function forget_wp_cache() {
		if ( function_exists( 'wp_cache_delete' ) ) {
			wp_cache_delete( 'alloptions', 'options' );
			wp_cache_delete( self::OPTION, 'options' );
		}
	}

	/**
	 * Recursive merge that lets associative arrays override deeply while
	 * replacing (not appending) numerically-indexed lists.
	 *
	 * @param array $base Base array to merge into.
	 * @param array $over Values that override the base.
	 * @return array
	 */
	private static function merge( array $base, array $over ) {
		foreach ( $over as $key => $value ) {
			if ( is_array( $value ) && isset( $base[ $key ] ) && is_array( $base[ $key ] ) && self::is_assoc( $base[ $key ] ) ) {
				$base[ $key ] = self::merge( $base[ $key ], $value );
			} else {
				$base[ $key ] = $value;
			}
		}
		return $base;
	}

	/**
	 * Whether an array is associative (not a 0-indexed list).
	 *
	 * @param array $arr Array to test.
	 * @return bool
	 */
	private static function is_assoc( array $arr ) {
		return array_keys( $arr ) !== range( 0, count( $arr ) - 1 );
	}
}
