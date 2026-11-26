<?php
/**
 * Records and serves the site activity log.
 *
 * @package JGMaintenance
 */

namespace JGMaintenance\Support;

defined( 'ABSPATH' ) || exit;

use WP_User;

/**
 * Records and serves the site activity log.
 *
 * Site activity log: what happened *on* this site, for the hub to pull
 * (`POST /jgm/v1/activity`, umbrella contract #24, 1.60.0).
 *
 * `Audit_Log` records what this agent did. This records what people and
 * WordPress did: sign-ins, accounts created, deleted or given another role,
 * plugins and themes installed, switched, updated or deleted, core updates,
 * content published, trashed, restored or deleted, a handful of key settings,
 * and saves in core's theme/plugin file editor. The hub keeps the agency's
 * cross-site log and words every event; this stores **ids and values, never
 * sentences**.
 *
 * What is deliberately *not* stored:
 *
 * - **No password, ever, and no callback that receives one.** Every user hook
 *   below is registered with only as many arguments as it needs: the id or
 *   the user object. A password change is noticed by comparing the stored
 *   hash before and after an update, in memory, and only the fact travels.
 * - **No failed sign-in as an event.** A password-guessing run would flood the
 *   table and store every username somebody tried. They are counted in
 *   10-minute buckets (`FAILED_OPTION`) and the hub sees two numbers in
 *   `/health`. The hook is registered with no arguments at all, so the
 *   username tried is never seen here.
 * - **No full address.** `ip` is the request's own `REMOTE_ADDR` (never a
 *   forwarded header anyone can set), shortened to its network — the last
 *   IPv4 octet zeroed, IPv6 kept to its /48 — and stored only for events a
 *   person caused through the web (`via: user`).
 * - **Option values only from `WATCHED_OPTIONS`**: eight settings that are
 *   public facts about the site. No other option name ever produces a row.
 * - **No email address.** `user.email_changed` says that it changed; the
 *   hub's `users` block already carries the current address of every account
 *   that can edit content.
 * - **No name for an account that cannot edit content** (1.63.0). A login
 *   name is often an email address (shop customers, members, subscribers),
 *   so `actor_login` and a user object's `name` are stored only for an
 *   account with `edit_posts` (`NAMED_CAPABILITY`): the people the hub's
 *   `users` block already lists. Anyone else is the numeric id and the roles
 *   alone. A role change names the account when either side has the
 *   capability (a promotion to editor, a demotion from administrator).
 *   `install()` takes the names off rows stored before this rule
 *   (`forget_unnamed()`).
 * - Content events skip revisions, autosaves, auto-drafts, menu items, media
 *   and non-public post types, and anything the hub itself asked for (a
 *   database tidy-up or a flagged-row clean-up is this agent's own work and
 *   already in `Audit_Log`).
 *
 * **The log is left out of backups and survives a restore.** The table is
 * skipped by `Backup\Database_Dumper::list_tables()`, so `Database_Importer`
 * never touches it and its ids simply carry on; the epoch row is left out of
 * the options dump and carried across the swap (`carry_across_restore()`),
 * exactly as `bulw_maintenance_mode` is. A restore therefore neither brings
 * back old events nor reuses ids the hub has already read. `epoch` changes
 * only when the table itself starts again — created for the first time,
 * re-created after being dropped, or read under another table prefix — and
 * the hub resets its cursor when it does.
 *
 * Writes never throw and cost one `INSERT`. Kept for `RETENTION_DAYS` and at
 * most `MAX_ROWS` rows, pruned daily on `PRUNE_HOOK`; the newest row is always
 * kept, so a server that recomputes `AUTO_INCREMENT` from `MAX(id)` on restart
 * (MySQL before 8.0) can never hand out an id again.
 *
 * Owner switch `client.activity_log_enabled` (absent = on). Off: nothing is
 * recorded or counted, `/health` says `enabled: false`, and the route answers
 * `enabled: false` with no events — so the hub can tell "off" from "quiet".
 */
class Activity_Log {

	/** Unprefixed table name. */
	const TABLE = 'bulw_activity';

	/** `{epoch, table, since}` — autoloaded, left out of backups, carried across a restore. */
	const EPOCH_OPTION = 'bulw_activity_epoch';

	/** Failed sign-in counts: bucket start (Unix time) => count. Not autoloaded. */
	const FAILED_OPTION = 'bulw_activity_failed_logins';

	/** The owner switch (dotted `Settings_Store` path). */
	const SETTING = 'client.activity_log_enabled';

	/** Daily pruning event. */
	const PRUNE_HOOK = 'bulw_activity_prune';

	/** Days a row is kept. */
	const RETENTION_DAYS = 90;

	/** Most rows kept. */
	const MAX_ROWS = 20000;

	/** Route page size: default and ceiling. */
	const PAGE_DEFAULT = 200;
	const PAGE_MAX     = 500;

	/** Width of a failed sign-in bucket, in seconds. */
	const BUCKET = 600;

	/** Accounts with this capability are named; anyone else is an id. */
	const NAMED_CAPABILITY = 'edit_posts';

	/** Longest object name / option value kept, in characters. */
	const MAX_TEXT = 200;

	/** Every event id this class writes. */
	const EVENTS = array(
		'user.login',
		'user.created',
		'user.deleted',
		'user.role_changed',
		'user.password_changed',
		'user.email_changed',
		'plugin.installed',
		'plugin.activated',
		'plugin.deactivated',
		'plugin.updated',
		'plugin.deleted',
		'theme.installed',
		'theme.switched',
		'theme.updated',
		'theme.deleted',
		'core.updated',
		'post.published',
		'post.trashed',
		'post.restored',
		'post.deleted',
		'option.changed',
		'file.edited',
	);

	/** Who or what caused an event. */
	const VIA = array( 'user', 'cron', 'cli', 'hub', 'system' );

	/** The only options whose changes, and values, are recorded. */
	const WATCHED_OPTIONS = array(
		'siteurl',
		'home',
		'admin_email',
		'users_can_register',
		'default_role',
		'blogname',
		'permalink_structure',
		'blog_public',
	);

	/** Post types never recorded even when public. */
	const SKIPPED_POST_TYPES = array( 'attachment', 'revision', 'nav_menu_item', 'customize_changeset', 'oembed_cache', 'user_request', 'wp_navigation' );

	/**
	 * Whether this request is a signed hub request (`rest_dispatch_request`).
	 *
	 * @var bool
	 */
	private static $via_hub = false;

	/**
	 * The epoch row as this request read it at boot; false = `init()` has not run.
	 *
	 * @var array|null|false
	 */
	private static $epoch_at_boot = false;

	/**
	 * The WordPress version this request started under (for `core.updated`).
	 *
	 * @var string
	 */
	private static $boot_wp_version = '';

	/**
	 * Versions read before an upgrade replaced them: `plugin|theme` => name => version.
	 *
	 * @var array
	 */
	private static $before = array(
		'plugin' => array(),
		'theme'  => array(),
	);

	/**
	 * Names read before a delete removed them: `plugin|theme|user` => id => name.
	 *
	 * @var array
	 */
	private static $doomed = array(
		'plugin' => array(),
		'theme'  => array(),
	);

	/**
	 * Each account's roles as they were before this request first changed
	 * them: user id => roles. Compared with the roles at shutdown, so one
	 * request gives one `user.role_changed` per account however many of
	 * core's role hooks it fired (`set_role()` fires `add_user_role` and
	 * `remove_user_role` as well as `set_user_role` on current WordPress).
	 *
	 * @var array
	 */
	private static $roles_before = array();

	/**
	 * The file core's editor is about to save: `{abs, path, hash, object}`.
	 *
	 * @var array|null
	 */
	private static $editing = null;

	// ------------------------------------------------------------------
	// Boot
	// ------------------------------------------------------------------

	/**
	 * Register the hooks. Called from `Plugin::boot()`.
	 *
	 * @return void
	 */
	public static function init() {
		$row                   = get_option( self::EPOCH_OPTION, null );
		self::$epoch_at_boot   = is_array( $row ) ? $row : null;
		self::$boot_wp_version = isset( $GLOBALS['wp_version'] ) ? (string) $GLOBALS['wp_version'] : '';

		add_action( self::PRUNE_HOOK, array( __CLASS__, 'prune' ) );
		add_filter( 'rest_dispatch_request', array( __CLASS__, 'mark_hub_request' ), 10, 3 );

		if ( ! self::enabled() ) {
			return;
		}

		add_action( 'wp_login', array( __CLASS__, 'on_login' ), 10, 2 );
		// No arguments: the username tried is never handed to this class.
		add_action( 'wp_login_failed', array( __CLASS__, 'count_failed_login' ), 10, 0 );

		add_action( 'user_register', array( __CLASS__, 'on_user_created' ), 10, 1 );
		add_action( 'delete_user', array( __CLASS__, 'on_user_deleted' ), 10, 2 );
		add_action( 'set_user_role', array( __CLASS__, 'on_set_role' ), 10, 3 );
		add_action( 'add_user_role', array( __CLASS__, 'on_add_role' ), 10, 2 );
		add_action( 'remove_user_role', array( __CLASS__, 'on_remove_role' ), 10, 2 );
		add_action( 'profile_update', array( __CLASS__, 'on_profile_update' ), 10, 2 );
		add_action( 'after_password_reset', array( __CLASS__, 'on_password_reset' ), 10, 1 );

		add_action( 'activated_plugin', array( __CLASS__, 'on_plugin_activated' ), 10, 2 );
		add_action( 'deactivated_plugin', array( __CLASS__, 'on_plugin_deactivated' ), 10, 2 );
		add_action( 'delete_plugin', array( __CLASS__, 'before_plugin_delete' ), 10, 1 );
		add_action( 'deleted_plugin', array( __CLASS__, 'on_plugin_deleted' ), 10, 2 );
		add_action( 'switch_theme', array( __CLASS__, 'on_theme_switched' ), 10, 3 );
		add_action( 'delete_theme', array( __CLASS__, 'before_theme_delete' ), 10, 1 );
		add_action( 'deleted_theme', array( __CLASS__, 'on_theme_deleted' ), 10, 2 );
		add_filter( 'upgrader_pre_install', array( __CLASS__, 'before_upgrade' ), 10, 2 );
		add_action( 'upgrader_process_complete', array( __CLASS__, 'on_upgrade' ), 10, 2 );

		add_action( 'transition_post_status', array( __CLASS__, 'on_post_status' ), 10, 3 );
		add_action( 'trashed_post', array( __CLASS__, 'on_post_trashed' ), 10, 1 );
		add_action( 'untrashed_post', array( __CLASS__, 'on_post_restored' ), 10, 1 );
		add_action( 'before_delete_post', array( __CLASS__, 'on_post_deleted' ), 10, 1 );

		add_action( 'updated_option', array( __CLASS__, 'on_option_updated' ), 10, 3 );

		// Core's theme/plugin file editor saves over admin-ajax (and, without
		// JavaScript, by posting its own screen). Priority 1: before core's
		// handler, which ends the request.
		add_action( 'wp_ajax_edit-theme-plugin-file', array( __CLASS__, 'watch_editor' ), 1 );
		add_action( 'load-theme-editor.php', array( __CLASS__, 'watch_editor_screen' ) );
		add_action( 'load-plugin-editor.php', array( __CLASS__, 'watch_editor_screen' ) );

		add_action( 'shutdown', array( __CLASS__, 'on_shutdown' ), 0 );
	}

	/**
	 * Whether recording is switched on (absent = on).
	 *
	 * @return bool
	 */
	public static function enabled() {
		return (bool) Settings_Store::get( self::SETTING, true );
	}

	/**
	 * `rest_dispatch_request`: runs after the route's permission callback
	 * passed, so a `jgm/v1` route here is a validly signed hub request.
	 * Returns the value untouched.
	 *
	 * @param mixed  $result  Dispatch result (null = carry on).
	 * @param mixed  $request The request.
	 * @param string $route   Matched route.
	 * @return mixed
	 */
	public static function mark_hub_request( $result, $request, $route ) {
		$prefix = '/' . ( defined( 'BULW_REST_NAMESPACE' ) ? BULW_REST_NAMESPACE : 'jgm/v1' ) . '/';
		if ( is_string( $route ) && 0 === strpos( $route, $prefix ) ) {
			self::$via_hub = true;
		}
		return $result;
	}

	// ------------------------------------------------------------------
	// Table
	// ------------------------------------------------------------------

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
	 * Whether the table exists.
	 *
	 * @return bool
	 */
	public static function table_exists() {
		global $wpdb;
		$table = self::table();
		$found = $wpdb->get_var( $wpdb->prepare( 'SHOW TABLES LIKE %s', $wpdb->esc_like( $table ) ) ); // phpcs:ignore WordPress.DB.DirectDatabaseQuery.DirectQuery, WordPress.DB.DirectDatabaseQuery.NoCaching -- a schema check, not data.
		return is_string( $found ) && strtolower( $found ) === strtolower( $table );
	}

	/**
	 * Create the table (idempotent). A table that did not exist starts a new
	 * epoch: its ids start again, and the hub must know.
	 *
	 * @return void
	 */
	public static function install() {
		global $wpdb;

		try {
			$existed         = self::table_exists();
			$table           = self::table();
			$charset_collate = $wpdb->get_charset_collate();

			require_once ABSPATH . 'wp-admin/includes/upgrade.php';
			dbDelta(
				"CREATE TABLE {$table} (
					id BIGINT UNSIGNED NOT NULL AUTO_INCREMENT,
					occurred_at INT UNSIGNED NOT NULL DEFAULT 0,
					event VARCHAR(40) NOT NULL DEFAULT '',
					via VARCHAR(10) NOT NULL DEFAULT '',
					actor_id BIGINT UNSIGNED NULL,
					actor_login VARCHAR(60) NULL,
					object_type VARCHAR(20) NULL,
					object_id VARCHAR(191) NULL,
					object_name VARCHAR(200) NULL,
					detail TEXT NULL,
					ip VARCHAR(45) NULL,
					PRIMARY KEY  (id),
					KEY occurred_at (occurred_at)
				) {$charset_collate};"
			);

			if ( ! $existed && self::table_exists() ) {
				self::new_epoch();
			} elseif ( $existed ) {
				self::forget_unnamed();
			}
		} catch ( \Throwable $e ) {
			return;
		}
	}

	/**
	 * Take the login name off every stored row whose account is not named
	 * under the current rule (see the class docblock). Runs on every version
	 * change through `install()`; idempotent, and the table holds at most
	 * `MAX_ROWS` rows.
	 *
	 * @return int Rows changed.
	 */
	public static function forget_unnamed() {
		global $wpdb;

		try {
			$table = self::table();
			// phpcs:disable WordPress.DB.PreparedSQL.InterpolatedNotPrepared, WordPress.DB.PreparedSQL.NotPrepared, WordPress.DB.DirectDatabaseQuery.DirectQuery, WordPress.DB.DirectDatabaseQuery.NoCaching, PluginCheck.Security.DirectDB.UnescapedDBParameter -- $table is $wpdb->prefix + a constant; the SET list is fixed text.
			$rows = $wpdb->get_results(
				"SELECT id, event, actor_id, actor_login, object_type, object_id, object_name, detail FROM {$table} WHERE actor_login IS NOT NULL OR ( object_type = 'user' AND object_name IS NOT NULL )",
				ARRAY_A
			);
			if ( ! is_array( $rows ) ) {
				return 0;
			}
			$named   = array();
			$changed = 0;
			foreach ( $rows as $row ) {
				$detail = is_string( $row['detail'] ) ? json_decode( $row['detail'], true ) : null;
				$roles  = array();
				if ( is_array( $detail ) ) {
					foreach ( array( 'roles', 'from', 'to' ) as $key ) {
						if ( isset( $detail[ $key ] ) && is_array( $detail[ $key ] ) ) {
							$roles = array_merge( $roles, $detail[ $key ] );
						}
					}
				}
				$set = array();
				if ( null !== $row['actor_login'] ) {
					// A sign-in's roles are the actor's own; any other event's are its object's.
					$own = 'user.login' === $row['event'] ? $roles : array();
					if ( ! self::id_named( (int) $row['actor_id'], $named ) && ! self::roles_named( $own ) ) {
						$set[] = 'actor_login = NULL';
					}
				}
				if ( 'user' === $row['object_type'] && null !== $row['object_name'] ) {
					if ( ! self::id_named( (int) $row['object_id'], $named ) && ! self::roles_named( $roles ) ) {
						$set[] = 'object_name = NULL';
					}
				}
				if ( $set ) {
					$wpdb->query( $wpdb->prepare( "UPDATE {$table} SET " . implode( ', ', $set ) . ' WHERE id = %d', (int) $row['id'] ) );
					++$changed;
				}
			}
			// phpcs:enable
			return $changed;
		} catch ( \Throwable $e ) {
			return 0;
		}
	}

	/**
	 * Whether the account with this id is named now (memoised per call). An
	 * account that no longer exists is not.
	 *
	 * @param int   $id    Account id.
	 * @param array $named Memo: id => bool.
	 * @return bool
	 */
	private static function id_named( $id, array &$named ) {
		if ( $id <= 0 ) {
			return false;
		}
		if ( ! array_key_exists( $id, $named ) ) {
			$user         = get_userdata( $id );
			$named[ $id ] = $user ? self::is_named( $user ) : false;
		}
		return $named[ $id ];
	}

	/**
	 * Make sure the table is there before the hub reads it.
	 *
	 * @return void
	 */
	private static function ensure_table() {
		if ( ! self::table_exists() ) {
			self::install();
		}
	}

	/**
	 * This table's epoch: 16 hex characters, new whenever the table starts
	 * again (or the row describing it is missing or names another table).
	 *
	 * @return string
	 */
	public static function epoch() {
		$row = get_option( self::EPOCH_OPTION, null );
		if ( is_array( $row ) && isset( $row['epoch'], $row['table'] )
			&& is_string( $row['epoch'] ) && preg_match( '/\A[a-f0-9]{16}\z/', $row['epoch'] )
			&& self::table() === $row['table'] ) {
			return $row['epoch'];
		}
		return self::new_epoch();
	}

	/**
	 * Start a new epoch.
	 *
	 * @return string
	 */
	private static function new_epoch() {
		try {
			$epoch = bin2hex( random_bytes( 8 ) );
		} catch ( \Throwable $e ) {
			$epoch = substr( md5( uniqid( (string) wp_rand(), true ) ), 0, 16 );
		}
		update_option(
			self::EPOCH_OPTION,
			array(
				'epoch' => $epoch,
				'table' => self::table(),
				'since' => time(),
			),
			true
		);
		return $epoch;
	}

	/**
	 * Put the epoch row back as this request read it at boot. Called by
	 * `Restore\Identity` right after the options table swap, which removed it
	 * (backups leave it out). The table itself is never part of a backup, so
	 * the row read at boot still describes the table that is there.
	 *
	 * @return string `kept`, `none` (there was none) or `unknown` (not booted).
	 */
	public static function carry_across_restore() {
		if ( false === self::$epoch_at_boot ) {
			return 'unknown';
		}
		if ( is_array( self::$epoch_at_boot ) ) {
			update_option( self::EPOCH_OPTION, self::$epoch_at_boot, true );
			return 'kept';
		}
		delete_option( self::EPOCH_OPTION );
		return 'none';
	}

	// ------------------------------------------------------------------
	// Writing
	// ------------------------------------------------------------------

	/**
	 * Record one event. Never throws; one `INSERT`.
	 *
	 * @param string     $event  One of `EVENTS`.
	 * @param array|null $target `{type, id, name}` or null.
	 * @param array      $detail Ids and values (never sentences, never secrets).
	 * @param array|null $actor  `{id, login}`; null = the current user, if any.
	 * @param string     $via    One of `VIA`; '' = worked out from the request.
	 * @return bool Whether a row was written.
	 */
	public static function record( $event, $target = null, array $detail = array(), $actor = null, $via = '' ) {
		global $wpdb;

		try {
			if ( ! self::enabled() || ! in_array( $event, self::EVENTS, true ) ) {
				return false;
			}
			$via = in_array( $via, self::VIA, true ) ? $via : self::via();
			if ( null === $actor ) {
				$actor = self::current_actor();
			}
			$target = is_array( $target ) ? $target : array();
			$json   = $detail ? wp_json_encode( self::clean_detail( $detail ) ) : null;
			if ( is_string( $json ) && strlen( $json ) > 4000 ) {
				$json = null;
			}

			$suppress = $wpdb->suppress_errors( true );
			$written  = $wpdb->insert( // phpcs:ignore WordPress.DB.DirectDatabaseQuery
				self::table(),
				array(
					'occurred_at' => time(),
					'event'       => $event,
					'via'         => $via,
					'actor_id'    => ( is_array( $actor ) && ! empty( $actor['id'] ) ) ? (int) $actor['id'] : null,
					'actor_login' => ( is_array( $actor ) && isset( $actor['login'] ) && '' !== (string) $actor['login'] ) ? self::clip( $actor['login'], 60 ) : null,
					'object_type' => isset( $target['type'] ) ? self::clip( $target['type'], 20 ) : null,
					'object_id'   => ( isset( $target['id'] ) && '' !== (string) $target['id'] ) ? self::clip( $target['id'], 191 ) : null,
					'object_name' => ( isset( $target['name'] ) && '' !== (string) $target['name'] ) ? self::clip( $target['name'], self::MAX_TEXT ) : null,
					'detail'      => $json,
					'ip'          => 'user' === $via ? self::request_ip() : null,
				),
				// Explicit: core's `$wpdb->field_types` maps `object_id` to `%d`,
				// which would store a plugin file as 0.
				array( '%d', '%s', '%s', '%d', '%s', '%s', '%s', '%s', '%s', '%s' )
			);
			$wpdb->suppress_errors( $suppress );
			return false !== $written && $written > 0;
		} catch ( \Throwable $e ) {
			return false;
		}
	}

	/**
	 * Who caused what is happening now.
	 *
	 * @return string One of `VIA`.
	 */
	public static function via() {
		if ( defined( 'WP_CLI' ) && WP_CLI ) {
			return 'cli';
		}
		if ( self::$via_hub ) {
			return 'hub';
		}
		if ( function_exists( 'wp_doing_cron' ) && wp_doing_cron() ) {
			return 'cron';
		}
		if ( function_exists( 'get_current_user_id' ) && get_current_user_id() > 0 ) {
			return 'user';
		}
		return 'system';
	}

	/**
	 * The signed-in user as `{id, login}`, or false for nobody.
	 *
	 * @return array|false
	 */
	private static function current_actor() {
		if ( ! function_exists( 'wp_get_current_user' ) ) {
			return false;
		}
		$user = wp_get_current_user();
		if ( ! is_object( $user ) || empty( $user->ID ) ) {
			return false;
		}
		return self::actor_of( $user );
	}

	/**
	 * Keep a detail map to ids and short values: keys `[a-z0-9_]`, scalars
	 * clipped, lists of scalars up to 20 entries, nothing deeper.
	 *
	 * @param array $detail Raw detail.
	 * @return array
	 */
	private static function clean_detail( array $detail ) {
		$out = array();
		foreach ( $detail as $key => $value ) {
			$key = substr( preg_replace( '/[^a-z0-9_]/', '', strtolower( (string) $key ) ), 0, 40 );
			if ( '' === $key ) {
				continue;
			}
			if ( is_array( $value ) ) {
				$list = array();
				foreach ( array_slice( array_values( $value ), 0, 20 ) as $item ) {
					if ( is_scalar( $item ) ) {
						$list[] = self::clip( $item, 60 );
					}
				}
				$out[ $key ] = $list;
			} elseif ( is_bool( $value ) || is_int( $value ) || null === $value ) {
				$out[ $key ] = $value;
			} elseif ( is_scalar( $value ) ) {
				$out[ $key ] = self::clip( $value, self::MAX_TEXT );
			}
		}
		return $out;
	}

	/**
	 * A string cut to a number of characters.
	 *
	 * @param mixed $value Value.
	 * @param int   $max   Characters.
	 * @return string
	 */
	private static function clip( $value, $max ) {
		$value = (string) $value;
		if ( function_exists( 'mb_substr' ) ) {
			return mb_substr( $value, 0, $max, 'UTF-8' );
		}
		return substr( $value, 0, $max );
	}

	/**
	 * This request's address, shortened to its network.
	 *
	 * @return string|null
	 */
	private static function request_ip() {
		if ( empty( $_SERVER['REMOTE_ADDR'] ) ) {
			return null;
		}
		return self::anonymise_ip( sanitize_text_field( wp_unslash( $_SERVER['REMOTE_ADDR'] ) ) );
	}

	/**
	 * An address shortened to its network: IPv4 with the last octet zeroed,
	 * IPv6 kept to its first 48 bits (an IPv4-mapped IPv6 address is treated
	 * as the IPv4 address it carries). Anything else is null.
	 *
	 * @param string $ip Address.
	 * @return string|null
	 */
	public static function anonymise_ip( $ip ) {
		$ip = trim( (string) $ip );
		if ( false !== filter_var( $ip, FILTER_VALIDATE_IP, FILTER_FLAG_IPV4 ) ) {
			$parts    = explode( '.', $ip );
			$parts[3] = '0';
			return implode( '.', $parts );
		}
		if ( false === filter_var( $ip, FILTER_VALIDATE_IP, FILTER_FLAG_IPV6 ) || ! function_exists( 'inet_pton' ) ) {
			return null;
		}
		$packed = inet_pton( $ip );
		if ( ! is_string( $packed ) || 16 !== strlen( $packed ) ) {
			return null;
		}
		$mapped = str_repeat( "\0", 10 ) . "\xff\xff";
		if ( 0 === strpos( $packed, $mapped ) ) {
			return self::anonymise_ip( (string) inet_ntop( substr( $packed, 12 ) ) );
		}
		$short = inet_ntop( substr( $packed, 0, 6 ) . str_repeat( "\0", 10 ) );
		return is_string( $short ) ? $short : null;
	}

	// ------------------------------------------------------------------
	// Failed sign-ins: counted, never recorded
	// ------------------------------------------------------------------

	/**
	 * `wp_login_failed`, registered with no arguments: add one to this
	 * bucket. Nothing about the attempt is kept.
	 *
	 * @return void
	 */
	public static function count_failed_login() {
		try {
			if ( ! self::enabled() ) {
				return;
			}
			$now               = time();
			$bucket            = $now - ( $now % self::BUCKET );
			$counts            = self::failed_buckets( $now );
			$counts[ $bucket ] = min( 1000000000, ( isset( $counts[ $bucket ] ) ? $counts[ $bucket ] : 0 ) + 1 );
			update_option( self::FAILED_OPTION, $counts, false );
		} catch ( \Throwable $e ) {
			return;
		}
	}

	/**
	 * The stored buckets of the last 24 hours.
	 *
	 * @param int $now Unix time.
	 * @return array<int,int>
	 */
	private static function failed_buckets( $now ) {
		$stored = get_option( self::FAILED_OPTION, array() );
		$counts = array();
		foreach ( is_array( $stored ) ? $stored : array() as $start => $count ) {
			if ( (int) $start > $now - DAY_IN_SECONDS - self::BUCKET ) {
				$counts[ (int) $start ] = max( 0, (int) $count );
			}
		}
		return $counts;
	}

	/**
	 * Failed sign-ins in the last hour and the last 24 hours, to the bucket.
	 *
	 * @return array{last_hour:int,last_24h:int}
	 */
	public static function failed_logins() {
		$now  = time();
		$hour = 0;
		$day  = 0;
		foreach ( self::failed_buckets( $now ) as $start => $count ) {
			if ( $start > $now - HOUR_IN_SECONDS - self::BUCKET && $start + self::BUCKET > $now - HOUR_IN_SECONDS ) {
				$hour += $count;
			}
			if ( $start + self::BUCKET > $now - DAY_IN_SECONDS ) {
				$day += $count;
			}
		}
		return array(
			'last_hour' => $hour,
			'last_24h'  => $day,
		);
	}

	// ------------------------------------------------------------------
	// Users
	// ------------------------------------------------------------------

	/**
	 * A user as an event object; the login name only for a named account.
	 *
	 * @param object    $user  User.
	 * @param bool|null $named Override; null = `is_named()`.
	 * @return array
	 */
	private static function user_object( $user, $named = null ) {
		$object = array(
			'type' => 'user',
			'id'   => (int) $user->ID,
		);
		if ( null === $named ? self::is_named( $user ) : $named ) {
			$object['name'] = (string) $user->user_login;
		}
		return $object;
	}

	/**
	 * A user as an actor: `{id, login}`, the login only for a named account.
	 *
	 * @param object $user User.
	 * @return array
	 */
	private static function actor_of( $user ) {
		return array(
			'id'    => (int) $user->ID,
			'login' => self::is_named( $user ) ? (string) $user->user_login : '',
		);
	}

	/**
	 * Whether an account may be named: it can edit content (or is a network
	 * administrator). Anyone else (customers, members, subscribers) is stored
	 * as an id, because their login name is often an email address.
	 *
	 * @param object $user User.
	 * @return bool
	 */
	private static function is_named( $user ) {
		if ( ! is_object( $user ) || empty( $user->ID ) ) {
			return false;
		}
		if ( function_exists( 'is_multisite' ) && is_multisite() && function_exists( 'is_super_admin' ) && is_super_admin( (int) $user->ID ) ) {
			return true;
		}
		if ( $user instanceof WP_User && function_exists( 'user_can' ) ) {
			return user_can( $user, self::NAMED_CAPABILITY );
		}
		return self::roles_named( self::roles_of( $user ) );
	}

	/**
	 * Whether any of these roles carries `NAMED_CAPABILITY`. A role no longer
	 * registered does not.
	 *
	 * @param array $roles Role names.
	 * @return bool
	 */
	private static function roles_named( array $roles ) {
		if ( ! function_exists( 'get_role' ) ) {
			return false;
		}
		foreach ( $roles as $name ) {
			if ( ! is_scalar( $name ) ) {
				continue;
			}
			$role = get_role( (string) $name );
			if ( $role && ! empty( $role->capabilities[ self::NAMED_CAPABILITY ] ) ) {
				return true;
			}
		}
		return false;
	}

	/**
	 * A user's roles.
	 *
	 * @param object|null $user User.
	 * @return array
	 */
	private static function roles_of( $user ) {
		return ( is_object( $user ) && isset( $user->roles ) ) ? array_values( array_map( 'strval', (array) $user->roles ) ) : array();
	}

	/**
	 * `wp_login`.
	 *
	 * @param string $login Login name.
	 * @param object $user  The user signing in.
	 * @return void
	 */
	public static function on_login( $login, $user ) {
		if ( ! is_object( $user ) || empty( $user->ID ) ) {
			return;
		}
		$via = self::via();
		self::record(
			'user.login',
			null,
			array( 'roles' => self::roles_of( $user ) ),
			self::actor_of( $user ),
			'system' === $via ? 'user' : $via
		);
	}

	/**
	 * `user_register`, with the id only.
	 *
	 * @param int $user_id New account.
	 * @return void
	 */
	public static function on_user_created( $user_id ) {
		$user = get_userdata( (int) $user_id );
		if ( ! $user ) {
			return;
		}
		// The role core gave the account while creating it is in `roles`
		// below, not a role change; a change later in this request is
		// measured from it.
		self::$roles_before[ (int) $user_id ] = self::roles_of( $user );
		self::record( 'user.created', self::user_object( $user ), array( 'roles' => self::roles_of( $user ) ) );
	}

	/**
	 * `delete_user` (before the account goes).
	 *
	 * @param int      $user_id  Account.
	 * @param int|null $reassign Account the content goes to, if any.
	 * @return void
	 */
	public static function on_user_deleted( $user_id, $reassign = null ) {
		$user = get_userdata( (int) $user_id );
		if ( ! $user ) {
			return;
		}
		self::record(
			'user.deleted',
			self::user_object( $user ),
			array(
				'roles'    => self::roles_of( $user ),
				'reassign' => $reassign ? (int) $reassign : null,
			)
		);
	}

	/**
	 * Note an account's roles before this request's first change to them.
	 *
	 * @param int   $user_id Account.
	 * @param array $before  Roles before.
	 * @return void
	 */
	private static function note_roles_before( $user_id, array $before ) {
		if ( ! array_key_exists( (int) $user_id, self::$roles_before ) ) {
			self::$roles_before[ (int) $user_id ] = array_values( array_map( 'strval', $before ) );
		}
	}

	/**
	 * `set_user_role`.
	 *
	 * @param int    $user_id   Account.
	 * @param string $role      New role.
	 * @param array  $old_roles Roles before.
	 * @return void
	 */
	public static function on_set_role( $user_id, $role, $old_roles = array() ) {
		self::note_roles_before( $user_id, (array) $old_roles );
	}

	/**
	 * `add_user_role`.
	 *
	 * @param int    $user_id Account.
	 * @param string $role    Role added.
	 * @return void
	 */
	public static function on_add_role( $user_id, $role ) {
		$user = get_userdata( (int) $user_id );
		if ( $user ) {
			self::note_roles_before( $user_id, array_diff( self::roles_of( $user ), array( (string) $role ) ) );
		}
	}

	/**
	 * `remove_user_role`.
	 *
	 * @param int    $user_id Account.
	 * @param string $role    Role removed.
	 * @return void
	 */
	public static function on_remove_role( $user_id, $role ) {
		$user = get_userdata( (int) $user_id );
		if ( $user ) {
			self::note_roles_before( $user_id, array_unique( array_merge( self::roles_of( $user ), array( (string) $role ) ) ) );
		}
	}

	/**
	 * Record a role change, if the roles really changed.
	 *
	 * @param int   $user_id Account.
	 * @param array $from    Roles before.
	 * @param array $to      Roles after.
	 * @return void
	 */
	private static function role_changed( $user_id, array $from, array $to ) {
		$a = $from;
		$b = $to;
		sort( $a );
		sort( $b );
		if ( $a === $b ) {
			return;
		}
		$user = get_userdata( $user_id );
		// Named when either side can edit content: a promotion to editor and
		// a demotion from administrator both name the account.
		$object = $user ? self::user_object( $user, self::is_named( $user ) || self::roles_named( $from ) ) : array(
			'type' => 'user',
			'id'   => $user_id,
		);
		self::record(
			'user.role_changed',
			$object,
			array(
				'from' => $from,
				'to'   => $to,
			)
		);
	}

	/**
	 * `profile_update`, with the id and the row as it was (never the
	 * submitted data). Compares the stored password hash and the address
	 * before and after; neither value is kept.
	 *
	 * @param int    $user_id Account.
	 * @param object $old     The account before the update.
	 * @return void
	 */
	public static function on_profile_update( $user_id, $old = null ) {
		$user = get_userdata( (int) $user_id );
		if ( ! $user || ! is_object( $old ) ) {
			return;
		}
		if ( isset( $old->user_pass ) && ! hash_equals( (string) $old->user_pass, (string) $user->user_pass ) ) {
			self::record( 'user.password_changed', self::user_object( $user ) );
		}
		if ( isset( $old->user_email ) && strtolower( (string) $old->user_email ) !== strtolower( (string) $user->user_email ) ) {
			self::record( 'user.email_changed', self::user_object( $user ) );
		}
	}

	/**
	 * `after_password_reset`, with the user only: a reset through the
	 * lost-password link, by the person who received it.
	 *
	 * @param object $user Account.
	 * @return void
	 */
	public static function on_password_reset( $user ) {
		if ( ! is_object( $user ) || empty( $user->ID ) ) {
			return;
		}
		$via = self::via();
		self::record(
			'user.password_changed',
			self::user_object( $user ),
			array( 'reset' => true ),
			self::actor_of( $user ),
			'system' === $via ? 'user' : $via
		);
	}

	// ------------------------------------------------------------------
	// Plugins, themes, core
	// ------------------------------------------------------------------

	/**
	 * A plugin's header data, fresh from disk when asked.
	 *
	 * @param string $file  Plugin file.
	 * @param bool   $fresh Drop core's cached list first.
	 * @return array
	 */
	private static function plugin_data( $file, $fresh = false ) {
		if ( ! function_exists( 'get_plugins' ) ) {
			require_once ABSPATH . 'wp-admin/includes/plugin.php';
		}
		if ( $fresh ) {
			wp_cache_delete( 'plugins', 'plugins' );
		}
		$all = get_plugins();
		return ( isset( $all[ $file ] ) && is_array( $all[ $file ] ) ) ? $all[ $file ] : array();
	}

	/**
	 * A plugin as an event object.
	 *
	 * @param string      $file Plugin file.
	 * @param string|null $name Name, if known.
	 * @return array
	 */
	private static function plugin_object( $file, $name = null ) {
		if ( null === $name ) {
			$data = self::plugin_data( $file );
			$name = isset( $data['Name'] ) ? $data['Name'] : null;
		}
		return array(
			'type' => 'plugin',
			'id'   => (string) $file,
			'name' => $name,
		);
	}

	/**
	 * A theme as an event object.
	 *
	 * @param string      $stylesheet Theme folder.
	 * @param string|null $name       Name, if known.
	 * @return array
	 */
	private static function theme_object( $stylesheet, $name = null ) {
		if ( null === $name && function_exists( 'wp_get_theme' ) ) {
			$theme = wp_get_theme( $stylesheet );
			$name  = $theme->exists() ? (string) $theme->get( 'Name' ) : null;
		}
		return array(
			'type' => 'theme',
			'id'   => (string) $stylesheet,
			'name' => $name,
		);
	}

	/**
	 * A theme's version, fresh from disk.
	 *
	 * @param string $stylesheet Theme folder.
	 * @return string|null
	 */
	private static function theme_version( $stylesheet ) {
		$theme = wp_get_theme( $stylesheet );
		if ( method_exists( $theme, 'cache_delete' ) ) {
			$theme->cache_delete();
			$theme = wp_get_theme( $stylesheet );
		}
		return $theme->exists() ? (string) $theme->get( 'Version' ) : null;
	}

	/**
	 * `activated_plugin`.
	 *
	 * @param string $file    Plugin file.
	 * @param bool   $network Network-wide.
	 * @return void
	 */
	public static function on_plugin_activated( $file, $network = false ) {
		self::record( 'plugin.activated', self::plugin_object( $file ), array( 'network' => (bool) $network ) );
	}

	/**
	 * `deactivated_plugin`.
	 *
	 * @param string $file    Plugin file.
	 * @param bool   $network Network-wide.
	 * @return void
	 */
	public static function on_plugin_deactivated( $file, $network = false ) {
		self::record( 'plugin.deactivated', self::plugin_object( $file ), array( 'network' => (bool) $network ) );
	}

	/**
	 * `delete_plugin`: remember the name while the files are still there.
	 *
	 * @param string $file Plugin file.
	 * @return void
	 */
	public static function before_plugin_delete( $file ) {
		$data                                     = self::plugin_data( $file );
		self::$doomed['plugin'][ (string) $file ] = array(
			isset( $data['Name'] ) ? $data['Name'] : null,
			isset( $data['Version'] ) ? $data['Version'] : null,
		);
	}

	/**
	 * `deleted_plugin`.
	 *
	 * @param string $file    Plugin file.
	 * @param bool   $deleted Whether the files went.
	 * @return void
	 */
	public static function on_plugin_deleted( $file, $deleted = true ) {
		if ( ! $deleted ) {
			return;
		}
		$known = isset( self::$doomed['plugin'][ (string) $file ] ) ? self::$doomed['plugin'][ (string) $file ] : array( null, null );
		self::record( 'plugin.deleted', self::plugin_object( $file, $known[0] ), array( 'version' => $known[1] ) );
	}

	/**
	 * `switch_theme`.
	 *
	 * @param string $new_name  New theme's name.
	 * @param object $new_theme New theme.
	 * @param object $old_theme Previous theme.
	 * @return void
	 */
	public static function on_theme_switched( $new_name, $new_theme = null, $old_theme = null ) {
		$stylesheet = ( is_object( $new_theme ) && method_exists( $new_theme, 'get_stylesheet' ) ) ? $new_theme->get_stylesheet() : (string) get_option( 'stylesheet' );
		$from       = ( is_object( $old_theme ) && method_exists( $old_theme, 'get_stylesheet' ) ) ? $old_theme->get_stylesheet() : null;
		self::record( 'theme.switched', self::theme_object( $stylesheet, (string) $new_name ), array( 'from' => $from ) );
	}

	/**
	 * `delete_theme`: remember the name while the files are still there.
	 *
	 * @param string $stylesheet Theme folder.
	 * @return void
	 */
	public static function before_theme_delete( $stylesheet ) {
		$theme = wp_get_theme( $stylesheet );
		self::$doomed['theme'][ (string) $stylesheet ] = array(
			$theme->exists() ? (string) $theme->get( 'Name' ) : null,
			$theme->exists() ? (string) $theme->get( 'Version' ) : null,
		);
	}

	/**
	 * `deleted_theme`.
	 *
	 * @param string $stylesheet Theme folder.
	 * @param bool   $deleted    Whether the files went.
	 * @return void
	 */
	public static function on_theme_deleted( $stylesheet, $deleted = true ) {
		if ( ! $deleted ) {
			return;
		}
		$known = isset( self::$doomed['theme'][ (string) $stylesheet ] ) ? self::$doomed['theme'][ (string) $stylesheet ] : array( null, null );
		self::record( 'theme.deleted', self::theme_object( $stylesheet, $known[0] ), array( 'version' => $known[1] ) );
	}

	/**
	 * `upgrader_pre_install`: the version about to be replaced. Returns the
	 * value untouched.
	 *
	 * @param mixed $response Pass-through.
	 * @param array $extra    The upgrader's `hook_extra`.
	 * @return mixed
	 */
	public static function before_upgrade( $response, $extra = array() ) {
		try {
			if ( is_array( $extra ) && ! empty( $extra['plugin'] ) && is_string( $extra['plugin'] ) ) {
				$data                                       = self::plugin_data( $extra['plugin'] );
				self::$before['plugin'][ $extra['plugin'] ] = isset( $data['Version'] ) ? (string) $data['Version'] : null;
			}
			if ( is_array( $extra ) && ! empty( $extra['theme'] ) && is_string( $extra['theme'] ) ) {
				$theme                                    = wp_get_theme( $extra['theme'] );
				self::$before['theme'][ $extra['theme'] ] = $theme->exists() ? (string) $theme->get( 'Version' ) : null;
			}
		} catch ( \Throwable $e ) {
			return $response;
		}
		return $response;
	}

	/**
	 * `upgrader_process_complete`: installs and updates of plugins, themes
	 * and core. An update whose version did not change, or that never reached
	 * `upgrader_pre_install` (a failed download in a bulk run), is not recorded.
	 *
	 * @param object $upgrader The upgrader.
	 * @param array  $extra    `{type, action, plugins|themes|plugin|theme}`.
	 * @return void
	 */
	public static function on_upgrade( $upgrader, $extra = array() ) {
		try {
			$extra  = is_array( $extra ) ? $extra : array();
			$type   = isset( $extra['type'] ) ? (string) $extra['type'] : '';
			$action = isset( $extra['action'] ) ? (string) $extra['action'] : '';

			if ( 'core' === $type && 'update' === $action ) {
				$to = self::disk_wp_version();
				if ( '' !== $to && $to !== self::$boot_wp_version ) {
					self::record(
						'core.updated',
						array(
							'type' => 'core',
							'id'   => 'wordpress',
							'name' => 'WordPress',
						),
						array(
							'from' => '' === self::$boot_wp_version ? null : self::$boot_wp_version,
							'to'   => $to,
						)
					);
				}
				return;
			}

			if ( 'plugin' === $type && 'install' === $action ) {
				$file = ( is_object( $upgrader ) && method_exists( $upgrader, 'plugin_info' ) ) ? $upgrader->plugin_info() : '';
				if ( is_string( $file ) && '' !== $file ) {
					$data = self::plugin_data( $file, true );
					self::record( 'plugin.installed', self::plugin_object( $file, isset( $data['Name'] ) ? $data['Name'] : null ), array( 'version' => isset( $data['Version'] ) ? $data['Version'] : null ) );
				}
				return;
			}

			if ( 'plugin' === $type && 'update' === $action ) {
				$files = isset( $extra['plugins'] ) ? (array) $extra['plugins'] : ( isset( $extra['plugin'] ) ? array( $extra['plugin'] ) : array() );
				$fresh = true;
				foreach ( $files as $file ) {
					$file  = (string) $file;
					$data  = self::plugin_data( $file, $fresh );
					$fresh = false;
					$from  = isset( self::$before['plugin'][ $file ] ) ? self::$before['plugin'][ $file ] : null;
					unset( self::$before['plugin'][ $file ] );
					$to = isset( $data['Version'] ) ? (string) $data['Version'] : null;
					if ( null === $from || null === $to || $from === $to ) {
						continue;
					}
					self::record(
						'plugin.updated',
						self::plugin_object( $file, isset( $data['Name'] ) ? $data['Name'] : null ),
						array(
							'from_version' => $from,
							'to_version'   => $to,
						)
					);
				}
				return;
			}

			if ( 'theme' === $type && 'install' === $action ) {
				$theme = ( is_object( $upgrader ) && method_exists( $upgrader, 'theme_info' ) ) ? $upgrader->theme_info() : false;
				if ( is_object( $theme ) && method_exists( $theme, 'get_stylesheet' ) ) {
					self::record( 'theme.installed', self::theme_object( $theme->get_stylesheet(), (string) $theme->get( 'Name' ) ), array( 'version' => (string) $theme->get( 'Version' ) ) );
				}
				return;
			}

			if ( 'theme' === $type && 'update' === $action ) {
				$themes = isset( $extra['themes'] ) ? (array) $extra['themes'] : ( isset( $extra['theme'] ) ? array( $extra['theme'] ) : array() );
				foreach ( $themes as $stylesheet ) {
					$stylesheet = (string) $stylesheet;
					$from       = isset( self::$before['theme'][ $stylesheet ] ) ? self::$before['theme'][ $stylesheet ] : null;
					unset( self::$before['theme'][ $stylesheet ] );
					$to = self::theme_version( $stylesheet );
					if ( null === $from || null === $to || $from === $to ) {
						continue;
					}
					self::record(
						'theme.updated',
						self::theme_object( $stylesheet ),
						array(
							'from_version' => $from,
							'to_version'   => $to,
						)
					);
				}
			}
		} catch ( \Throwable $e ) {
			return;
		}
	}

	/**
	 * The WordPress version the files on disk now carry (core updates the
	 * files under a running request, whose globals still name the old one).
	 *
	 * @return string '' when unreadable.
	 */
	private static function disk_wp_version() {
		$path = ABSPATH . WPINC . '/version.php';
		if ( ! is_readable( $path ) ) {
			return '';
		}
		$source = file_get_contents( $path ); // phpcs:ignore WordPress.WP.AlternativeFunctions.file_get_contents_file_get_contents -- reading a core file off disk, as Client\Maintenance_State does.
		if ( is_string( $source ) && preg_match( '/\$wp_version\s*=\s*\'([^\']{1,40})\'\s*;/', $source, $m ) ) {
			return $m[1];
		}
		return '';
	}

	// ------------------------------------------------------------------
	// Content
	// ------------------------------------------------------------------

	/**
	 * Whether a post's changes belong in the log.
	 *
	 * @param object|null $post Post.
	 * @return bool
	 */
	private static function tracks_post( $post ) {
		if ( ! is_object( $post ) || empty( $post->ID ) || 'hub' === self::via() ) {
			return false;
		}
		$type = (string) $post->post_type;
		if ( in_array( $type, self::SKIPPED_POST_TYPES, true ) || 0 === strpos( $type, 'bulw_' ) || 'auto-draft' === $post->post_status ) {
			return false;
		}
		if ( ( function_exists( 'wp_is_post_revision' ) && wp_is_post_revision( $post ) ) || ( function_exists( 'wp_is_post_autosave' ) && wp_is_post_autosave( $post ) ) ) {
			return false;
		}
		$object = get_post_type_object( $type );
		return is_object( $object ) && ! empty( $object->public );
	}

	/**
	 * A post as an event object.
	 *
	 * @param object $post Post.
	 * @return array
	 */
	private static function post_object( $post ) {
		return array(
			'type' => 'post',
			'id'   => (int) $post->ID,
			'name' => (string) $post->post_title,
		);
	}

	/**
	 * `transition_post_status`: first publication (not a restore from the
	 * trash, which is `post.restored`).
	 *
	 * @param string $new_status New status.
	 * @param string $old_status Previous status.
	 * @param object $post       Post.
	 * @return void
	 */
	public static function on_post_status( $new_status, $old_status, $post ) {
		if ( 'publish' !== $new_status || 'publish' === $old_status || 'trash' === $old_status || ! self::tracks_post( $post ) ) {
			return;
		}
		self::record(
			'post.published',
			self::post_object( $post ),
			array(
				'post_type' => (string) $post->post_type,
				'from'      => (string) $old_status,
			)
		);
	}

	/**
	 * `trashed_post`.
	 *
	 * @param int $post_id Post.
	 * @return void
	 */
	public static function on_post_trashed( $post_id ) {
		$post = get_post( (int) $post_id );
		if ( self::tracks_post( $post ) ) {
			self::record( 'post.trashed', self::post_object( $post ), array( 'post_type' => (string) $post->post_type ) );
		}
	}

	/**
	 * `untrashed_post`.
	 *
	 * @param int $post_id Post.
	 * @return void
	 */
	public static function on_post_restored( $post_id ) {
		$post = get_post( (int) $post_id );
		if ( self::tracks_post( $post ) ) {
			self::record(
				'post.restored',
				self::post_object( $post ),
				array(
					'post_type' => (string) $post->post_type,
					'to'        => (string) $post->post_status,
				)
			);
		}
	}

	/**
	 * `before_delete_post` (permanent deletion).
	 *
	 * @param int $post_id Post.
	 * @return void
	 */
	public static function on_post_deleted( $post_id ) {
		$post = get_post( (int) $post_id );
		if ( self::tracks_post( $post ) ) {
			self::record(
				'post.deleted',
				self::post_object( $post ),
				array(
					'post_type' => (string) $post->post_type,
					'from'      => (string) $post->post_status,
				)
			);
		}
	}

	// ------------------------------------------------------------------
	// Settings and the file editor
	// ------------------------------------------------------------------

	/**
	 * `updated_option`: only the names in `WATCHED_OPTIONS`, with their
	 * values; every other option returns before anything is read.
	 *
	 * @param string $option Option name.
	 * @param mixed  $old    Value before.
	 * @param mixed  $value  Value after.
	 * @return void
	 */
	public static function on_option_updated( $option, $old, $value ) {
		if ( ! in_array( $option, self::WATCHED_OPTIONS, true ) ) {
			return;
		}
		$from = is_scalar( $old ) ? (string) $old : null;
		$to   = is_scalar( $value ) ? (string) $value : null;
		if ( $from === $to ) {
			return;
		}
		self::record(
			'option.changed',
			array(
				'type' => 'option',
				'id'   => $option,
			),
			array(
				'option' => $option,
				'from'   => $from,
				'to'     => $to,
			)
		);
	}

	/**
	 * `load-theme-editor.php` / `load-plugin-editor.php`: the editor's
	 * no-JavaScript save posts its own screen with `action=update`.
	 *
	 * @return void
	 */
	public static function watch_editor_screen() {
		// phpcs:ignore WordPress.Security.NonceVerification.Missing -- read only to know whether core's editor is saving; core checks the nonce and capability.
		if ( isset( $_POST['action'] ) && 'update' === sanitize_key( wp_unslash( $_POST['action'] ) ) ) {
			self::watch_editor();
		}
	}

	/**
	 * Before core's editor saves: note the file and its hash, and compare at
	 * shutdown. Only a file that changed is recorded, so a refused or failed
	 * save leaves nothing.
	 *
	 * @return void
	 */
	public static function watch_editor() {
		try {
			// phpcs:disable WordPress.Security.NonceVerification.Missing -- read only to know which file core's editor is about to save; core checks the nonce and capability, and nothing is recorded unless the file changed.
			$file   = isset( $_POST['file'] ) ? sanitize_text_field( wp_unslash( $_POST['file'] ) ) : '';
			$plugin = isset( $_POST['plugin'] ) ? sanitize_text_field( wp_unslash( $_POST['plugin'] ) ) : '';
			$theme  = isset( $_POST['theme'] ) ? sanitize_text_field( wp_unslash( $_POST['theme'] ) ) : '';
			// phpcs:enable WordPress.Security.NonceVerification.Missing
			if ( '' === $file || false !== strpos( $file, '..' ) ) {
				return;
			}
			if ( '' !== $plugin && defined( 'WP_PLUGIN_DIR' ) ) {
				$base   = WP_PLUGIN_DIR;
				$object = self::plugin_object( $plugin );
			} elseif ( '' !== $theme ) {
				$found = wp_get_theme( $theme );
				if ( ! $found->exists() ) {
					return;
				}
				$base   = $found->get_stylesheet_directory();
				$object = self::theme_object( $theme, (string) $found->get( 'Name' ) );
			} else {
				return;
			}
			$base_real = realpath( $base );
			$dir_real  = realpath( dirname( $base . '/' . ltrim( $file, '/' ) ) );
			if ( false === $base_real || false === $dir_real || 0 !== strpos( $dir_real . '/', rtrim( $base_real, '/' ) . '/' ) ) {
				return;
			}
			$abs  = $dir_real . '/' . basename( $file );
			$root = realpath( ABSPATH );
			$path = ( false !== $root && 0 === strpos( $abs, rtrim( $root, '/' ) . '/' ) ) ? substr( $abs, strlen( rtrim( $root, '/' ) ) + 1 ) : ltrim( $file, '/' );

			self::$editing = array(
				'abs'    => $abs,
				'path'   => $path,
				'hash'   => is_file( $abs ) ? md5_file( $abs ) : null,
				'object' => $object,
			);
		} catch ( \Throwable $e ) {
			return;
		}
	}

	/**
	 * `shutdown`: this request's role changes, and a file the editor changed.
	 *
	 * @return void
	 */
	public static function on_shutdown() {
		try {
			$before             = self::$roles_before;
			self::$roles_before = array();
			foreach ( $before as $user_id => $from ) {
				$user = get_userdata( (int) $user_id );
				if ( $user ) {
					self::role_changed( (int) $user_id, $from, self::roles_of( $user ) );
				}
			}

			if ( is_array( self::$editing ) ) {
				$edit          = self::$editing;
				self::$editing = null;
				clearstatcache( true, $edit['abs'] );
				$after = is_file( $edit['abs'] ) ? md5_file( $edit['abs'] ) : null;
				if ( null !== $after && $after !== $edit['hash'] ) {
					self::record( 'file.edited', $edit['object'], array( 'path' => $edit['path'] ) );
				}
			}
		} catch ( \Throwable $e ) {
			return;
		}
	}

	// ------------------------------------------------------------------
	// Reading: health block and the route
	// ------------------------------------------------------------------

	/**
	 * The newest id, 0 for an empty table.
	 *
	 * @return int
	 */
	public static function last_id() {
		global $wpdb;
		$table = self::table();
		return (int) $wpdb->get_var( "SELECT MAX(id) FROM {$table}" ); // phpcs:ignore WordPress.DB.PreparedSQL.InterpolatedNotPrepared, WordPress.DB.DirectDatabaseQuery.DirectQuery, WordPress.DB.DirectDatabaseQuery.NoCaching, PluginCheck.Security.DirectDB.UnescapedDBParameter -- $table is $wpdb->prefix + a constant.
	}

	/**
	 * The oldest id still kept, null for an empty table.
	 *
	 * @return int|null
	 */
	private static function oldest_id() {
		global $wpdb;
		$table = self::table();
		$min   = $wpdb->get_var( "SELECT MIN(id) FROM {$table}" ); // phpcs:ignore WordPress.DB.PreparedSQL.InterpolatedNotPrepared, WordPress.DB.DirectDatabaseQuery.DirectQuery, WordPress.DB.DirectDatabaseQuery.NoCaching, PluginCheck.Security.DirectDB.UnescapedDBParameter -- $table is $wpdb->prefix + a constant.
		return null === $min ? null : (int) $min;
	}

	/**
	 * The `activity` block of `/health`.
	 *
	 * @return array{enabled:bool,last_id:int,epoch:string,failed_logins:array}
	 */
	public static function health() {
		self::ensure_table();
		return array(
			'enabled'       => self::enabled(),
			'last_id'       => self::last_id(),
			'epoch'         => self::epoch(),
			'failed_logins' => self::failed_logins(),
		);
	}

	/**
	 * `POST /activity {after_id, limit}`: events with an id above `after_id`,
	 * oldest first.
	 *
	 * @param mixed $after_id Cursor (0 = from the oldest kept).
	 * @param mixed $limit    Page size (default 200, at most 500).
	 * @return array
	 */
	public static function page( $after_id = 0, $limit = null ) {
		global $wpdb;

		self::ensure_table();
		$after = max( 0, (int) $after_id );
		$limit = (int) $limit;
		$limit = $limit <= 0 ? self::PAGE_DEFAULT : min( self::PAGE_MAX, $limit );

		$answer = array(
			'ok'             => true,
			'enabled'        => self::enabled(),
			'epoch'          => self::epoch(),
			'events'         => array(),
			'next_after_id'  => $after,
			'more'           => false,
			'oldest_id'      => self::oldest_id(),
			'last_id'        => self::last_id(),
			'retention_days' => self::RETENTION_DAYS,
		);
		if ( ! $answer['enabled'] ) {
			return $answer;
		}

		$table = self::table();
		$rows  = $wpdb->get_results( // phpcs:ignore WordPress.DB.DirectDatabaseQuery.DirectQuery, WordPress.DB.DirectDatabaseQuery.NoCaching
			// phpcs:ignore WordPress.DB.PreparedSQL.InterpolatedNotPrepared, PluginCheck.Security.DirectDB.UnescapedDBParameter -- $table is $wpdb->prefix + a constant.
			$wpdb->prepare( "SELECT id, occurred_at, event, via, actor_id, actor_login, object_type, object_id, object_name, detail, ip FROM {$table} WHERE id > %d ORDER BY id ASC LIMIT %d", $after, $limit + 1 ),
			ARRAY_A
		);
		if ( ! is_array( $rows ) || '' !== (string) $wpdb->last_error ) {
			return array(
				'ok'    => false,
				'error' => 'query_failed',
				'epoch' => $answer['epoch'],
			);
		}

		if ( count( $rows ) > $limit ) {
			$answer['more'] = true;
			$rows           = array_slice( $rows, 0, $limit );
		}
		foreach ( $rows as $row ) {
			$answer['events'][] = self::shape( $row );
		}
		if ( $answer['events'] ) {
			$answer['next_after_id'] = (int) $answer['events'][ count( $answer['events'] ) - 1 ]['id'];
		}
		return $answer;
	}

	/**
	 * A stored row as it travels.
	 *
	 * @param array $row Row.
	 * @return array
	 */
	private static function shape( array $row ) {
		$detail = isset( $row['detail'] ) && is_string( $row['detail'] ) ? json_decode( $row['detail'], true ) : null;
		$actor  = null;
		if ( ! empty( $row['actor_id'] ) || ( isset( $row['actor_login'] ) && '' !== (string) $row['actor_login'] ) ) {
			$actor = array(
				'id'    => empty( $row['actor_id'] ) ? null : (int) $row['actor_id'],
				'login' => isset( $row['actor_login'] ) ? self::clip( $row['actor_login'], 60 ) : null,
			);
		}
		$object = null;
		if ( isset( $row['object_type'] ) && '' !== (string) $row['object_type'] ) {
			$object = array(
				'type' => self::clip( $row['object_type'], 20 ),
				'id'   => isset( $row['object_id'] ) ? self::clip( $row['object_id'], 191 ) : null,
				'name' => isset( $row['object_name'] ) ? self::clip( $row['object_name'], self::MAX_TEXT ) : null,
			);
		}
		return array(
			'id'     => (int) $row['id'],
			'at'     => (int) $row['occurred_at'],
			'event'  => self::clip( $row['event'], 40 ),
			'via'    => self::clip( $row['via'], 10 ),
			'actor'  => $actor,
			'object' => $object,
			'detail' => is_array( $detail ) && $detail ? self::clean_detail( $detail ) : new \stdClass(),
			'ip'     => isset( $row['ip'] ) && '' !== (string) $row['ip'] ? self::clip( $row['ip'], 45 ) : null,
		);
	}

	// ------------------------------------------------------------------
	// Retention
	// ------------------------------------------------------------------

	/**
	 * Daily: drop rows older than `RETENTION_DAYS` and beyond the newest
	 * `MAX_ROWS`, always keeping the newest row; drop stale failed sign-in
	 * buckets.
	 *
	 * @return int Rows deleted.
	 */
	public static function prune() {
		global $wpdb;

		try {
			$counts = self::failed_buckets( time() );
			if ( $counts ) {
				update_option( self::FAILED_OPTION, $counts, false );
			} else {
				delete_option( self::FAILED_OPTION );
			}

			$table = self::table();
			$max   = self::last_id();
			if ( $max <= 0 ) {
				return 0;
			}
			// phpcs:disable WordPress.DB.PreparedSQL.InterpolatedNotPrepared, WordPress.DB.DirectDatabaseQuery.DirectQuery, WordPress.DB.DirectDatabaseQuery.NoCaching, PluginCheck.Security.DirectDB.UnescapedDBParameter -- $table is $wpdb->prefix + a constant.
			$cap_id  = (int) $wpdb->get_var( $wpdb->prepare( "SELECT id FROM {$table} ORDER BY id DESC LIMIT 1 OFFSET %d", self::MAX_ROWS - 1 ) );
			$deleted = $wpdb->query(
				$wpdb->prepare(
					"DELETE FROM {$table} WHERE id < %d AND ( occurred_at < %d OR id < %d )",
					$max,
					time() - self::RETENTION_DAYS * DAY_IN_SECONDS,
					$cap_id
				)
			);
			// phpcs:enable
			return is_int( $deleted ) ? $deleted : 0;
		} catch ( \Throwable $e ) {
			return 0;
		}
	}
}
