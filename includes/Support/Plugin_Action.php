<?php
/**
 * Deactivates or deletes a single installed plugin.
 *
 * @package JGMaintenance
 */

namespace JGMaintenance\Support;

use JGMaintenance\Restore\Restore_Manager;

defined( 'ABSPATH' ) || exit;

/**
 * Deactivates or deletes a single installed plugin.
 *
 * Activating, deactivating or deleting one plugin on the hub's request (1.46.0,
 * activation 1.47.0; umbrella contract #16).
 *
 * An agency looking at a site's plugin list in the hub could update a plugin
 * and nothing else: switching one on or off, or removing one nobody uses any
 * more, meant signing in to wp-admin. `POST /jgm/v1/plugin-action {plugin,
 * action}` is the same three buttons the Plugins screen offers, run the way
 * that screen runs them — `activate_plugin()`, `deactivate_plugins()` and
 * `delete_plugins()`, hooks and uninstall routine included — so the site ends
 * up exactly as it would after an administrator pressed them.
 *
 * **What is refused, by id, and never guessed at** (the hub words each):
 *
 *  - this plugin itself (`own_plugin`). Switching it off from the hub is the
 *    one request the hub could never take back, since every later request
 *    would go unanswered;
 *  - a file `get_plugins()` does not list (`not_installed`) — a must-use plugin,
 *    a drop-in, or a path that names no plugin. Delete treats it as
 *    `already_gone` instead, so a retried request succeeds;
 *  - a plugin another active plugin requires (`has_dependents`), which the
 *    Plugins screen refuses too, since WordPress 6.5;
 *  - delete or activate on multisite (`multisite`): the plugin may be active
 *    on another site of the network, and removing its files from under that
 *    site is not a decision one site can make; activation there is per site or
 *    network-wide, which is the network admin's choice to make;
 *  - activating while the agency's policy is `lock` (`locked`): the lock
 *    strips every addition to `active_plugins`, and saying so beats an
 *    activation that silently does not stick. The policy is changed in the hub;
 *  - activating a plugin held for review (`held`): the verdict is the hub's
 *    Approve button, which also clears the hold record;
 *  - activating a plugin whose required plugins are not active
 *    (`missing_dependencies`) or that this WordPress or PHP is too old for
 *    (`incompatible`), both of which core refuses too;
 *  - anything while a restore is writing files (`busy`).
 *
 * **Deactivation is verified, not assumed.** A plugin's own deactivation hook
 * runs inside `deactivate_plugins()`, and code that puts itself straight back
 * into `active_plugins` is exactly the plugin an agency wants gone. So the
 * outcome is read back afterwards and reported as `still_active` when it did
 * not hold, and a delete never proceeds past it. Activation is read back the
 * same way: core returns an error for a plugin that printed output while
 * activating *after* it has activated it, so the option, not the return
 * value, says what happened.
 *
 * **A plugin that fatals while activating takes this request with it** — core
 * includes the file inside `activate_plugin()`, as it does on the Plugins
 * screen. It writes `active_plugins` only after the include returns, so the
 * plugin is left inactive and the hub gets a 500 it words as such.
 *
 * The list is read with the object-cache entry dropped first: `get_plugins()`
 * answers from that cache before it reads the disk, and anything running
 * earlier in the request can seed it (`Scan\Plugin_Census` has the long
 * version). Core reading the disk is the arbiter, as it is there.
 *
 * Always one plugin per request: these buttons sit on one row each, and a
 * deletion is something to confirm one at a time.
 */
class Plugin_Action {

	/** The actions the route accepts. */
	const ACTIONS = array( 'activate', 'deactivate', 'delete' );

	/**
	 * Act on one plugin.
	 *
	 * @param string $plugin Plugin file relative to the plugins folder, e.g. `akismet/akismet.php`.
	 * @param string $action `activate`, `deactivate` or `delete`.
	 * @return array `{plugin, action, outcome}` or `{plugin, action, refused}`.
	 */
	public static function run( $plugin, $action ) {
		$plugin = (string) $plugin;
		$action = (string) $action;
		$result = self::decide( $plugin, $action );

		$answer = array_merge(
			array(
				'plugin' => $plugin,
				'action' => $action,
			),
			$result
		);

		$audited = array(
			'activated'   => Audit_Log::PLUGIN_REMOTE_ACTIVATED,
			'deactivated' => Audit_Log::PLUGIN_REMOTE_DEACTIVATED,
			'deleted'     => Audit_Log::PLUGIN_REMOTE_DELETED,
		);
		if ( isset( $result['outcome'], $audited[ $result['outcome'] ] ) ) {
			Audit_Log::record( $audited[ $result['outcome'] ], array( 'plugin' => $plugin ) );
		}

		return $answer;
	}

	/**
	 * Work out and perform the action.
	 *
	 * @param string $plugin Plugin file.
	 * @param string $action Action.
	 * @return array `{outcome}` or `{refused}`.
	 */
	private static function decide( $plugin, $action ) {
		if ( ! in_array( $action, self::ACTIONS, true ) ) {
			return array( 'refused' => 'unknown_action' );
		}
		if ( ! self::well_formed( $plugin ) ) {
			return array( 'refused' => 'bad_plugin' );
		}
		if ( self::is_own( $plugin ) ) {
			return array( 'refused' => 'own_plugin' );
		}
		if ( class_exists( Restore_Manager::class ) && Restore_Manager::is_running() ) {
			return array( 'refused' => 'busy' );
		}

		self::load_admin_api();

		if ( function_exists( 'wp_cache_delete' ) ) {
			wp_cache_delete( 'plugins', 'plugins' );
		}
		$installed = get_plugins();
		if ( ! isset( $installed[ $plugin ] ) ) {
			return 'delete' === $action ? array( 'outcome' => 'already_gone' ) : array( 'refused' => 'not_installed' );
		}
		if ( 'deactivate' !== $action && is_multisite() ) {
			return array( 'refused' => 'multisite' );
		}
		if ( 'activate' === $action ) {
			return self::activate( $plugin );
		}

		$switched_off = self::deactivate( $plugin );
		if ( isset( $switched_off['refused'] ) || 'deactivate' === $action ) {
			return $switched_off;
		}

		return self::delete( $plugin );
	}

	/**
	 * Switch a plugin off, site-wide and network-wide as it is active.
	 *
	 * @param string $plugin Plugin file.
	 * @return array `{outcome: deactivated|already_inactive}` or `{refused}`.
	 */
	private static function deactivate( $plugin ) {
		$network = is_multisite() && is_plugin_active_for_network( $plugin );
		if ( ! $network && ! is_plugin_active( $plugin ) ) {
			return array( 'outcome' => 'already_inactive' );
		}
		if ( self::has_dependents( $plugin ) ) {
			return array( 'refused' => 'has_dependents' );
		}

		deactivate_plugins( $plugin, false, $network );

		// Read back from the option, not a cached copy: the plugin's own
		// deactivation hook has just run and may have changed it.
		if ( function_exists( 'wp_cache_delete' ) ) {
			wp_cache_delete( 'alloptions', 'options' );
		}
		$still = $network ? is_plugin_active_for_network( $plugin ) : is_plugin_active( $plugin );
		return $still ? array( 'refused' => 'still_active' ) : array( 'outcome' => 'deactivated' );
	}

	/**
	 * Switch a plugin on for this site, the way the Plugins screen does.
	 *
	 * @param string $plugin Plugin file.
	 * @return array `{outcome: activated|already_active}` or `{refused}`.
	 */
	private static function activate( $plugin ) {
		if ( is_plugin_active( $plugin ) ) {
			return array( 'outcome' => 'already_active' );
		}
		if ( 'lock' === Plugin_Hold::mode() ) {
			return array( 'refused' => 'locked' );
		}
		if ( Plugin_Hold::is_held( strtok( $plugin, '/' ) ) ) {
			return array( 'refused' => 'held' );
		}
		if ( class_exists( '\WP_Plugin_Dependencies' ) && method_exists( '\WP_Plugin_Dependencies', 'has_unmet_dependencies' )
			&& \WP_Plugin_Dependencies::has_unmet_dependencies( $plugin ) ) {
			return array( 'refused' => 'missing_dependencies' );
		}

		$error = activate_plugin( $plugin );

		if ( function_exists( 'wp_cache_delete' ) ) {
			wp_cache_delete( 'alloptions', 'options' );
		}
		if ( is_plugin_active( $plugin ) ) {
			return array( 'outcome' => 'activated' );
		}
		return array( 'refused' => self::activation_refusal( $error ) );
	}

	/**
	 * The refusal id for a failed `activate_plugin()`.
	 *
	 * @param mixed $error What `activate_plugin()` returned.
	 * @return string
	 */
	private static function activation_refusal( $error ) {
		$code = ( is_object( $error ) && method_exists( $error, 'get_error_code' ) ) ? (string) $error->get_error_code() : '';
		$map  = array(
			'plugin_wp_php_incompatible'  => 'incompatible',
			'plugin_wp_incompatible'      => 'incompatible',
			'plugin_php_incompatible'     => 'incompatible',
			'plugin_missing_dependencies' => 'missing_dependencies',
			'plugin_invalid'              => 'not_installed',
			'plugin_not_found'            => 'not_installed',
			'no_plugin_header'            => 'not_installed',
		);
		return isset( $map[ $code ] ) ? $map[ $code ] : 'failed';
	}

	/**
	 * Remove an inactive plugin's files the way the Plugins screen does.
	 *
	 * @param string $plugin Plugin file.
	 * @return array `{outcome: deleted}` or `{refused}`.
	 */
	private static function delete( $plugin ) {
		if ( ! \WP_Filesystem() ) {
			return array( 'refused' => 'no_filesystem' );
		}

		$done = delete_plugins( array( $plugin ) );
		if ( true !== $done ) {
			return array( 'refused' => null === $done ? 'no_filesystem' : 'failed' );
		}
		if ( file_exists( rtrim( WP_PLUGIN_DIR, '/\\' ) . '/' . $plugin ) ) {
			return array( 'refused' => 'failed' );
		}

		// A held plugin's record would otherwise offer to switch back on a
		// plugin that is no longer there.
		Plugin_Hold::forget( strtok( $plugin, '/' ) );

		return array( 'outcome' => 'deleted' );
	}

	/**
	 * Whether another active plugin declares this one as required.
	 *
	 * @param string $plugin Plugin file.
	 * @return bool
	 */
	private static function has_dependents( $plugin ) {
		if ( ! class_exists( '\WP_Plugin_Dependencies' ) || ! method_exists( '\WP_Plugin_Dependencies', 'has_active_dependents' ) ) {
			return false;
		}
		return (bool) \WP_Plugin_Dependencies::has_active_dependents( $plugin );
	}

	/**
	 * A plugin file as `get_plugins()` keys it: `dir/file.php` or `file.php`,
	 * nothing that climbs out of the plugins folder.
	 *
	 * @param string $plugin Plugin file.
	 * @return bool
	 */
	public static function well_formed( $plugin ) {
		return '' !== $plugin
			&& strlen( $plugin ) <= 255
			&& 1 === preg_match( '#\A[^/\\\\.\x00-\x1f][^/\\\\\x00-\x1f]*(?:/[^/\\\\.\x00-\x1f][^/\\\\\x00-\x1f]*)?\.php\z#', $plugin )
			&& false === strpos( $plugin, '..' );
	}

	/**
	 * Whether this is the Bulwarden plugin itself, under any folder name. It is
	 * always active, so `activate` is refused on it too, for one rule rather
	 * than a special case.
	 *
	 * @param string $plugin Plugin file.
	 * @return bool
	 */
	private static function is_own( $plugin ) {
		$own = defined( 'BULW_PLUGIN_BASENAME' ) ? BULW_PLUGIN_BASENAME : 'bulwarden/bulwarden.php';
		return $plugin === $own || strtok( $plugin, '/' ) === strtok( $own, '/' );
	}

	/**
	 * The admin-side plugin API is not loaded on a REST request.
	 */
	private static function load_admin_api() {
		if ( ! function_exists( 'get_plugins' ) || ! function_exists( 'delete_plugins' ) ) {
			require_once ABSPATH . 'wp-admin/includes/plugin.php';
		}
		if ( ! function_exists( 'WP_Filesystem' ) ) {
			require_once ABSPATH . 'wp-admin/includes/file.php';
		}
	}
}
