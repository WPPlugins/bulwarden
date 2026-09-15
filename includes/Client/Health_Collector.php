<?php
/**
 * Gathers a site health snapshot: versions, available updates, a full
 * plugin/theme inventory, disk, and WordPress core Site Health test results.
 *
 * @package JGMaintenance
 */

namespace JGMaintenance\Client;

use JGMaintenance\Scan\Plugin_Census;
use JGMaintenance\Support\Settings_Store;

defined( 'ABSPATH' ) || exit;

/**
 * Builds the serializable site-health snapshot returned by GET /health.
 */
class Health_Collector {

	/**
	 * Assemble the full health snapshot.
	 *
	 * @return array Serializable health snapshot.
	 */
	public function collect() {
		global $wpdb;

		return array(
			'generated_at' => time(),
			'site'         => array(
				'name'          => get_bloginfo( 'name' ),
				'url'           => home_url(),
				'wp_version'    => get_bloginfo( 'version' ),
				'php_version'   => PHP_VERSION,
				'is_ssl'        => is_ssl(),
				'multisite'     => is_multisite(),
				// This agent's own version. GET /info already reports it, but
				// the hub polls /health and would otherwise have to make a
				// second signed call per site just to learn which sites can
				// accept a feature that only newer builds understand.
				'agent_version' => BULW_VERSION,
				// The prefix this install actually reads its tables under. It is
				// here so the hub can compare it against the prefix recorded in
				// a backup's manifest *before* offering a restore, rather than
				// after twenty minutes of downloading and decrypting — the same
				// "gate before the call" the agent-version gates exist for. Not
				// a secret: it is derivable from any page a logged-in editor can
				// reach, and the hub already stores the same string for every
				// backup this site has ever taken.
				'table_prefix'  => (string) $wpdb->prefix,
			),
			// What this site can do with a backup, which is one question and
			// not the passphrase itself: the passphrase lives only on the site
			// and the hub must never receive it. Reported because a site with
			// none aborts every backup before it starts, and an agency should
			// learn that from the setup they have not finished rather than from
			// a run that failed at 3am.
			'backup'       => $this->backup(),
			'updates'      => $this->updates(),
			// Whether an update that already changed this site's files never
			// finished: a pending core schema upgrade, a leftover .maintenance
			// lock, or a plugin waiting on its own migration. See
			// Maintenance_State for why the hub cannot see the second one live.
			'maintenance'  => Maintenance_State::collect(),
			'auto_updates' => $this->auto_updates(),
			'inventory'    => $this->inventory(),
			'users'        => $this->users(),
			'disk'         => $this->disk(),
			// How this site sends email, and whether it is arriving. Counted
			// as it happens by Mail_Monitor, because a failed send leaves no
			// trace anywhere in WordPress to go back and measure.
			'mail'         => Mail_Monitor::snapshot(),
			'site_health'  => $this->site_health(),
		);
	}

	/**
	 * What the hub may know about this site's backup configuration.
	 *
	 * Exactly one bit today, and deliberately a *bit*: whether a passphrase is
	 * set, never the passphrase, its length, or anything else that narrows it.
	 * The hub stores ciphertext it cannot read and that is the whole design —
	 * so what travels here is only what the hub needs in order to stop asking a
	 * site for backups it is not configured to make.
	 *
	 * Additive: a hub too old to read this ignores the key, and a hub that
	 * reads it must treat an *absent* key as "unknown" rather than as `false`.
	 * Saying "no passphrase is set" about a site nobody asked would invite the
	 * one fix that destroys data — setting a new one makes every existing
	 * backup of that site undecryptable.
	 *
	 * @return array { passphrase_set }
	 */
	private function backup() {
		return array(
			'passphrase_set' => '' !== trim( (string) Settings_Store::get( 'backup.passphrase', '' ) ),
		);
	}

	/**
	 * Whether WordPress core auto-updates are enabled, split by release channel.
	 *
	 * Per-plugin/theme auto-update opt-ins live on each inventory item
	 * (`auto_update`); this covers the site-wide core toggles the hub can't infer
	 * from the plugin/theme lists.
	 *
	 * @return array { core_major, core_minor, plugins, themes }
	 */
	private function auto_updates() {
		require_once ABSPATH . 'wp-admin/includes/update.php';

		// Minor core updates default on; major default off. The site options only
		// exist once an admin (or a constant/filter) has changed the default, so
		// fall back to WordPress' documented defaults when unset.
		$major = get_site_option( 'auto_update_core_major', 'unset' );
		$minor = get_site_option( 'auto_update_core_minor', 'unset' );

		$core_major = 'unset' === $major ? false : ( 'enabled' === $major );
		$core_minor = 'unset' === $minor ? true : ( 'enabled' === $minor );

		// A filter/constant (e.g. WP_AUTO_UPDATE_CORE, DISALLOW_FILE_MODS) can
		// override the stored option; honour the authoritative helper when present.
		if ( function_exists( 'wp_is_auto_update_enabled_for_type' ) ) {
			$core_enabled = wp_is_auto_update_enabled_for_type( 'core' );
			if ( ! $core_enabled ) {
				$core_major = false;
				$core_minor = false;
			}
			$plugins_enabled = wp_is_auto_update_enabled_for_type( 'plugin' );
			$themes_enabled  = wp_is_auto_update_enabled_for_type( 'theme' );
		} else {
			$plugins_enabled = true;
			$themes_enabled  = true;
		}

		return array(
			'core_major' => (bool) $core_major,
			'core_minor' => (bool) $core_minor,
			'plugins'    => (bool) $plugins_enabled,
			'themes'     => (bool) $themes_enabled,
		);
	}

	/**
	 * Inventory of every user account, flagging ones that look planted by an
	 * attacker (a local/localhost/test-domain email address is a classic
	 * backdoor-admin tell). The hub compares this list poll-to-poll to notice a
	 * newly created user.
	 *
	 * @return array { count, users[] }
	 */
	private function users() {
		// Full WP_User objects (default fields) so roles are available without a
		// per-user query. Capped so a huge membership site can't bloat the payload.
		$users = get_users(
			array(
				'number'  => 500,
				'orderby' => 'ID',
				'order'   => 'ASC',
			)
		);

		$list = array();
		foreach ( $users as $user ) {
			$list[] = array(
				'id'         => (int) $user->ID,
				'login'      => $user->user_login,
				'email'      => $user->user_email,
				'name'       => $user->display_name,
				'roles'      => array_values( (array) $user->roles ),
				'registered' => $user->user_registered,
				'suspicious' => self::is_suspicious_email( $user->user_email ),
			);
		}

		return array(
			'count' => count( $list ),
			'users' => $list,
		);
	}

	/**
	 * Whether an email address looks non-deliverable / locally-faked — the domain
	 * is `localhost`, has no dot at all, or ends in a reserved non-public TLD
	 * (`.local`, `.localhost`, `.test`, `.invalid`, `.example`). Real admins have
	 * real mailboxes; a `wpadmin@localhost` is a red flag worth surfacing.
	 *
	 * @param string $email Email address to inspect.
	 * @return bool
	 */
	public static function is_suspicious_email( $email ) {
		$email = strtolower( trim( (string) $email ) );
		$at    = strrpos( $email, '@' );
		if ( false === $at ) {
			return true; // Not even a valid-looking address.
		}
		$domain = substr( $email, $at + 1 );
		if ( '' === $domain || 'localhost' === $domain ) {
			return true;
		}
		if ( false === strpos( $domain, '.' ) ) {
			return true; // No TLD, e.g. someone@server.
		}
		foreach ( array( '.local', '.localhost', '.test', '.invalid', '.example', '.localdomain' ) as $suffix ) {
			if ( substr( $domain, -strlen( $suffix ) ) === $suffix ) {
				return true;
			}
		}
		return false;
	}

	/**
	 * Full inventory of every installed plugin and theme with its version,
	 * active status, and whether an update is available — plus the must-use
	 * plugins, which have none of those things.
	 *
	 * **`mu_plugins` is a list of files, not of plugins**, and the difference is
	 * the point. WordPress runs every `.php` directly in `wp-content/mu-plugins`
	 * on every request: nothing activates one, nothing can deactivate one, no
	 * update is ever offered for one, and wordpress.org knows none of them. So
	 * the entries carry `file`/`name`/`version`/`listed`/`size`/`modified` and
	 * none of the `active`/`update_available`/`auto_update`/`from_wporg` keys
	 * that would be a lie here. `Scan\Plugin_Census` owns the enumeration so the
	 * scan's findings and this list can never describe different files.
	 *
	 * Additive: a hub too old to read the key ignores it. Note the reverse
	 * matters more — a hub *must* distinguish an absent key (an agent too old to
	 * have looked) from an empty list (a site with no must-use plugins), because
	 * only the second means anything.
	 *
	 * @return array { plugins[], themes[], mu_plugins[] }
	 */
	private function inventory() {
		require_once ABSPATH . 'wp-admin/includes/plugin.php';
		require_once ABSPATH . 'wp-admin/includes/update.php';

		wp_update_plugins();
		wp_update_themes();

		// Plugins.
		$plugin_updates = get_plugin_updates();
		$active         = (array) get_option( 'active_plugins', array() );
		$network_active = is_multisite()
			? array_keys( (array) get_site_option( 'active_sitewide_plugins', array() ) )
			: array();
		// Reviewer note: read-only lookup of WP core's own auto-update option for
		// inventory reporting; this plugin never writes to it or otherwise alters
		// core's update routines.
		$auto_plugins  = (array) get_option( 'auto_update_plugins', array() );
		$wporg_plugins = self::wporg_known( 'update_plugins' );

		$plugins = array();
		foreach ( get_plugins() as $file => $data ) {
			$has_update        = isset( $plugin_updates[ $file ] );
			$is_network_active = in_array( $file, $network_active, true );
			$plugins[]         = array(
				'plugin'           => $file,
				'name'             => $data['Name'],
				'version'          => $data['Version'],
				'active'           => $is_network_active || in_array( $file, $active, true ),
				'network_active'   => $is_network_active,
				'update_available' => $has_update,
				'new_version'      => $has_update && isset( $plugin_updates[ $file ]->update->new_version )
					? $plugin_updates[ $file ]->update->new_version
					: null,
				'auto_update'      => in_array( $file, $auto_plugins, true ),
				// Known to wordpress.org (the marketplace) if it appears in the
				// update transient's response/no_update lists. Anything else is
				// bespoke/premium/side-loaded — worth flagging on the hub.
				'from_wporg'       => in_array( $file, $wporg_plugins, true ),
			);
		}

		// Themes.
		$theme_updates = get_theme_updates();
		$active_theme  = get_stylesheet();
		$auto_themes   = (array) get_option( 'auto_update_themes', array() );
		$wporg_themes  = self::wporg_known( 'update_themes' );

		$themes = array();
		foreach ( wp_get_themes() as $stylesheet => $theme ) {
			$has_update = isset( $theme_updates[ $stylesheet ] );
			$themes[]   = array(
				'theme'            => $stylesheet,
				'name'             => $theme->get( 'Name' ),
				'version'          => $theme->get( 'Version' ),
				'active'           => ( $stylesheet === $active_theme ),
				'update_available' => $has_update,
				'new_version'      => $has_update && isset( $theme_updates[ $stylesheet ]->update['new_version'] )
					? $theme_updates[ $stylesheet ]->update['new_version']
					: null,
				'auto_update'      => in_array( $stylesheet, $auto_themes, true ),
				'from_wporg'       => in_array( $stylesheet, $wporg_themes, true ),
			);
		}

		return array(
			'plugins'    => $plugins,
			'themes'     => $themes,
			'mu_plugins' => Plugin_Census::mu_plugins(),
		);
	}

	/**
	 * Files/stylesheets WordPress recognises from wordpress.org, read from the
	 * update transient (`update_plugins`/`update_themes`). Anything wordpress.org
	 * knows about appears in either its `response` (an update is available) or
	 * `no_update` (up to date) list; a component in neither is not distributed
	 * through the marketplace. `wp_update_plugins()`/`wp_update_themes()` are
	 * called just above, so the transient is fresh.
	 *
	 * Public because `Scan\Install_Watch` asks the same question of a plugin
	 * that has just appeared, and the two answers have to be the same one: the
	 * hub alerts on `from_wporg === false` from the inventory this builds, and
	 * a watcher that decided "unrecognised" by a different rule would start
	 * scans for plugins the hub goes on calling fine.
	 *
	 * @param string $transient Either `update_plugins` or `update_themes`.
	 * @return array List of plugin files / theme stylesheets known to wordpress.org.
	 */
	public static function wporg_known( $transient ) {
		$data = get_site_transient( $transient );
		if ( ! is_object( $data ) ) {
			return array();
		}
		$response  = isset( $data->response ) ? (array) $data->response : array();
		$no_update = isset( $data->no_update ) ? (array) $data->no_update : array();
		return array_merge( array_keys( $response ), array_keys( $no_update ) );
	}

	/**
	 * Counts of available core/plugin/theme updates plus the itemized lists.
	 *
	 * @return array
	 */
	private function updates() {
		require_once ABSPATH . 'wp-admin/includes/update.php';

		wp_version_check( array(), true );
		wp_update_plugins();
		wp_update_themes();

		$core_updates = get_core_updates();
		$core_pending = ! empty( $core_updates ) && isset( $core_updates[0]->response ) && 'upgrade' === $core_updates[0]->response;

		$plugins = array();
		foreach ( get_plugin_updates() as $file => $data ) {
			$plugins[] = array(
				'plugin'      => $file,
				'name'        => $data->Name,
				'current'     => $data->Version,
				'new_version' => isset( $data->update->new_version ) ? $data->update->new_version : null,
			);
		}

		$themes = array();
		foreach ( get_theme_updates() as $stylesheet => $theme ) {
			$themes[] = array(
				'theme'       => $stylesheet,
				'name'        => $theme->get( 'Name' ),
				'current'     => $theme->get( 'Version' ),
				'new_version' => isset( $theme->update['new_version'] ) ? $theme->update['new_version'] : null,
			);
		}

		return array(
			'core'    => array(
				'pending'     => $core_pending,
				'new_version' => $core_pending ? $core_updates[0]->current : null,
			),
			'plugins' => $plugins,
			'themes'  => $themes,
			'counts'  => array(
				'core'    => $core_pending ? 1 : 0,
				'plugins' => count( $plugins ),
				'themes'  => count( $themes ),
			),
		);
	}

	/**
	 * Free/total bytes for the WordPress root, when measurable.
	 *
	 * @return array Free/total bytes for the WordPress root, when measurable.
	 */
	private function disk() {
		// disk_*_space() can emit warnings under open_basedir/disabled-function
		// restrictions; we intentionally silence and fall back to null below.
		// phpcs:disable WordPress.PHP.NoSilencedErrors.Discouraged
		$free  = function_exists( 'disk_free_space' ) ? @disk_free_space( ABSPATH ) : false;
		$total = function_exists( 'disk_total_space' ) ? @disk_total_space( ABSPATH ) : false;
		// phpcs:enable WordPress.PHP.NoSilencedErrors.Discouraged

		return array(
			'free_bytes'  => false === $free ? null : (int) $free,
			'total_bytes' => false === $total ? null : (int) $total,
		);
	}

	/**
	 * Runs WordPress core's direct Site Health tests and returns their statuses.
	 *
	 * @return array
	 */
	private function site_health() {
		// Core's Site Health tests assume the full admin function set is loaded
		// (e.g. wp_check_php_version() from misc.php). REST requests don't load
		// wp-admin, so pull in the admin bootstrap before running them.
		if ( ! function_exists( 'wp_check_php_version' ) ) {
			require_once ABSPATH . 'wp-admin/includes/admin.php';
		}
		if ( ! class_exists( '\WP_Site_Health' ) ) {
			require_once ABSPATH . 'wp-admin/includes/class-wp-site-health.php';
		}

		$site_health = \WP_Site_Health::get_instance();
		$tests       = \WP_Site_Health::get_tests();
		$results     = array();

		foreach ( $tests['direct'] as $test ) {
			if ( empty( $test['test'] ) ) {
				continue;
			}

			$callback = $test['test'];
			if ( is_string( $callback ) && method_exists( $site_health, 'get_test_' . $callback ) ) {
				$callback = array( $site_health, 'get_test_' . $callback );
			}

			if ( ! is_callable( $callback ) ) {
				continue;
			}

			// A single core test throwing (often from missing optional deps in
			// a non-admin context) must not fail the whole health report.
			try {
				$result = call_user_func( $callback );
			} catch ( \Throwable $e ) {
				continue;
			}

			if ( ! empty( $result ) && isset( $result['label'], $result['status'] ) ) {
				$results[] = array(
					'label'  => $result['label'],
					'status' => $result['status'], // One of good, recommended, or critical.
				);
			}
		}

		return $results;
	}
}
