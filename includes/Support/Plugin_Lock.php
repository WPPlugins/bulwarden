<?php
/**
 * Blocks new plugin installation and activation under the `lock` policy.
 *
 * @package JGMaintenance
 */

namespace JGMaintenance\Support;

defined( 'ABSPATH' ) || exit;

/**
 * Blocks new plugin installation and activation under the `lock` policy.
 *
 * Enforces the agency's `lock` plugin policy: no new plugins, full stop.
 *
 * `Support\Plugin_Hold` reacts to a plugin that has already arrived —
 * deactivates it, holds it for a verdict. This is the stricter sibling: when
 * the policy is `lock`, a new plugin is not allowed to become active at all,
 * and the installer is closed. It is the answer to a managed site that should
 * simply never gain a plugin except through the agency, which is exactly the
 * posture the October 2026 UpdraftCentral campaign defeats on an open site.
 *
 * **Two gates, because there are two ways a plugin becomes active.**
 *
 * 1. `pre_update_option_active_plugins` is the load-bearing one. Every path that
 *    activates a plugin ends in a write to the `active_plugins` option — the
 *    admin screen, WP-CLI, *and a remote channel writing the option directly*,
 *    which is how this campaign arrives. The filter lets removals and reordering
 *    through and strips any *addition* of a plugin that was not already active,
 *    so nothing new can switch itself on however it tries. This plugin itself is
 *    always allowed through (a restore re-adds it; see `Restore\Post_Restore`).
 * 2. Denying `install_plugins`/`upload_plugins` closes the *Add Plugins* screen,
 *    so an administrator sees "your maintenance provider has locked this" rather
 *    than a silent failure after uploading. It is only the courtesy half — gate
 *    1 is what actually holds, since it does not depend on going through wp-admin.
 *
 * **Must-use plugins are the exception, and they need the other mechanism.** A
 * file in `wp-content/mu-plugins` runs on every request with no `active_plugins`
 * entry — presence *is* activation — so neither gate above can stop one. The
 * only containment is to move the file out, which `quarantine_mu()` does: under
 * `lock`, a must-use plugin that was not there when the lock's baseline was
 * taken is moved into the quarantine folder. It cannot prevent that file's
 * first run (mu-plugins load before this one), only remove it immediately
 * after — the crash guard's "react fast" bargain, because an mu-plugin loader
 * of our own is the only thing that could pre-empt it and that is deliberately
 * not shipped.
 *
 * **The agency can open the lock for a few minutes** (1.49.0, `POST /plugin-unlock`,
 * umbrella contract #14). Installing a plugin the agency *wants* on a locked site
 * used to mean switching the whole agency's policy off and remembering to switch
 * it back. `open_window()` stores an expiry on this site; while it is in the
 * future `Plugin_Hold::mode()` answers `off`, so neither gate is registered, a
 * plugin activated through the Bulwarden route is not refused, and nothing that
 * arrives is held or quarantined. **The expiry is checked against this site's
 * own clock on every request**, so the lock comes back by itself when the time
 * is up, whether or not the hub ever calls again. Whatever arrived while it was
 * open is `admit()`ted, so the first look after it closes does not hold the
 * plugin the agency just installed; a plugin installed in the window but
 * activated after it is refused like any other.
 *
 * **What it deliberately does not touch.** Plugin *updates* replace files and do
 * not add to `active_plugins`, so auto-updates keep working. `activate_plugins`
 * (which WordPress also uses for *de*activation) is left alone, so an operator
 * can still switch existing plugins off. Themes are out of scope.
 */
class Plugin_Lock {

	/** Capabilities the lock denies (installation only — never deactivation). */
	const DENIED_CAPS = array( 'install_plugins', 'upload_plugins' );

	/** The open window, `{until, opened_at, admitted: {plugins, mu}}`. Autoloaded: a locked site reads it on every request. */
	const WINDOW_OPTION = 'bulw_plugin_unlock';

	/** Longest window the hub may ask for, in seconds, whatever it sends. */
	const MAX_WINDOW = 3600;

	/** How long an admitted arrival stays exempt from the hold after its window closed. */
	const ADMIT_GRACE = 86400;

	/**
	 * Register the gates, but only while the policy is `lock`.
	 *
	 * Called from `Plugin::boot()`. Reading the mode is a transient read, no
	 * network; registering two filters is cheap, and on any site not locked this
	 * returns after the mode check.
	 *
	 * @return void
	 */
	public static function init() {
		if ( 'lock' !== Plugin_Hold::mode() ) {
			return;
		}
		add_filter( 'pre_update_option_active_plugins', array( __CLASS__, 'guard_active_plugins' ), 10, 2 );
		add_filter( 'map_meta_cap', array( __CLASS__, 'deny_caps' ), 10, 2 );
	}

	/**
	 * The stored window, normalised.
	 *
	 * @return array
	 */
	private static function window() {
		$raw = get_option( self::WINDOW_OPTION, array() );
		$raw = is_array( $raw ) ? $raw : array();
		$adm = ( isset( $raw['admitted'] ) && is_array( $raw['admitted'] ) ) ? $raw['admitted'] : array();
		return array(
			'until'     => isset( $raw['until'] ) ? (int) $raw['until'] : 0,
			'opened_at' => isset( $raw['opened_at'] ) ? (int) $raw['opened_at'] : 0,
			'admitted'  => array(
				'plugins' => ( isset( $adm['plugins'] ) && is_array( $adm['plugins'] ) ) ? array_values( array_map( 'strval', $adm['plugins'] ) ) : array(),
				'mu'      => ( isset( $adm['mu'] ) && is_array( $adm['mu'] ) ) ? array_values( array_map( 'strval', $adm['mu'] ) ) : array(),
			),
		);
	}

	/**
	 * Unix time the open window ends, or 0 when the lock is closed.
	 *
	 * @return int
	 */
	public static function window_until() {
		$until = self::window()['until'];
		return $until > time() ? $until : 0;
	}

	/**
	 * Whether the agency has opened the lock and the time is not up yet.
	 *
	 * @return bool
	 */
	public static function window_open() {
		return self::window_until() > 0;
	}

	/**
	 * Open the lock for `$seconds` (clamped to 1 .. MAX_WINDOW).
	 *
	 * Refused with `not_locked` when the policy is not `lock`: there is nothing
	 * to open, and a window stored "just in case" would silently open a lock the
	 * agency switches on later. Re-opening an open window restarts the clock.
	 *
	 * @param int $seconds Requested length.
	 * @return array `{ok, until}` or `{ok: false, refused}`.
	 */
	public static function open_window( $seconds ) {
		if ( 'lock' !== Plugin_Hold::policy() ) {
			return array(
				'ok'      => false,
				'refused' => 'not_locked',
			);
		}
		$seconds = max( 1, min( (int) $seconds, self::MAX_WINDOW ) );
		$now     = time();
		// Arrivals admitted by an earlier window keep their grace; a new
		// window only ever adds to the list.
		$state              = self::window();
		$state['until']     = $now + $seconds;
		$state['opened_at'] = $now;
		update_option( self::WINDOW_OPTION, $state, true );
		Audit_Log::record( Audit_Log::PLUGIN_LOCK_OPENED, array( 'until' => $state['until'] ) );
		return array(
			'ok'    => true,
			'until' => $state['until'],
		);
	}

	/**
	 * Close the window now. Already closed is success (`was_open: false`).
	 *
	 * @return array `{ok, until: 0, was_open}`
	 */
	public static function close_window() {
		$was_open = self::window_open();
		if ( $was_open ) {
			$state          = self::window();
			$state['until'] = time() - 1;
			update_option( self::WINDOW_OPTION, $state, true );
			Audit_Log::record( Audit_Log::PLUGIN_LOCK_CLOSED, array() );
		}
		return array(
			'ok'       => true,
			'until'    => 0,
			'was_open' => $was_open,
		);
	}

	/**
	 * Remember arrivals seen while the window is open, so the hold does not
	 * take them once it closes. Called by `Scan\Install_Watch`; a no-op when
	 * the lock is closed.
	 *
	 * @param array $plugins New plugin directory entries.
	 * @param array $mu      New must-use plugin files.
	 * @return void
	 */
	public static function admit( array $plugins, array $mu ) {
		if ( ( ! $plugins && ! $mu ) || ! self::window_open() ) {
			return;
		}
		$state = self::window();
		// Bounded like every list this plugin keeps: the newest 50 of each.
		$state['admitted']['plugins'] = array_slice( array_values( array_unique( array_merge( $state['admitted']['plugins'], array_map( 'strval', $plugins ) ) ) ), -50 );
		$state['admitted']['mu']      = array_slice( array_values( array_unique( array_merge( $state['admitted']['mu'], array_map( 'strval', $mu ) ) ) ), -50 );
		update_option( self::WINDOW_OPTION, $state, true );
	}

	/**
	 * Whether a plugin entry or must-use file arrived inside a window that
	 * closed less than ADMIT_GRACE ago (or is still open).
	 *
	 * @param string $name Directory entry, or a must-use file.
	 * @param string $kind `plugins` or `mu`.
	 * @return bool
	 */
	public static function is_admitted( $name, $kind = 'plugins' ) {
		$state = self::window();
		if ( $state['until'] <= 0 || ( time() - $state['until'] ) > self::ADMIT_GRACE ) {
			return false;
		}
		$list = isset( $state['admitted'][ $kind ] ) ? $state['admitted'][ $kind ] : array();
		return in_array( (string) $name, $list, true );
	}

	/**
	 * Strip any newly-activated plugin from a write to `active_plugins`.
	 *
	 * Keeps the order of `$new` but drops anything that was not already in
	 * `$old` — so deactivations and reordering pass untouched and only
	 * *additions* are refused. This plugin is never stripped.
	 *
	 * @param mixed $incoming The value about to be stored.
	 * @param mixed $current  The value currently stored.
	 * @return mixed The value to actually store.
	 */
	public static function guard_active_plugins( $incoming, $current ) {
		if ( ! is_array( $incoming ) ) {
			return $incoming;
		}
		$current = is_array( $current ) ? $current : array();
		$own     = defined( 'BULW_PLUGIN_BASENAME' ) ? BULW_PLUGIN_BASENAME : 'bulwarden/bulwarden.php';

		$allowed = array();
		$blocked = array();
		foreach ( $incoming as $plugin ) {
			$plugin = (string) $plugin;
			if ( in_array( $plugin, $current, true ) || $plugin === $own ) {
				$allowed[] = $plugin;
			} else {
				$blocked[] = $plugin;
			}
		}

		if ( ! $blocked ) {
			return $incoming;
		}

		// Record what was refused — once per write that actually blocked
		// something, not on every option read.
		Audit_Log::record(
			Audit_Log::PLUGIN_ACTIVATION_BLOCKED,
			array( 'blocked' => array_values( $blocked ) )
		);

		return array_values( $allowed );
	}

	/**
	 * Deny the plugin-installation capabilities.
	 *
	 * A `map_meta_cap` filter: for a denied primitive capability it answers
	 * `do_not_allow`, which no role satisfies, so core refuses the *Add Plugins*
	 * screen and the upload endpoint. `activate_plugins` is **not** here — it is
	 * the same capability WordPress checks to *deactivate*, and the lock must not
	 * trap an operator with a plugin they can no longer switch off.
	 *
	 * @param array  $caps The primitive capabilities being required.
	 * @param string $cap  The meta capability being mapped.
	 * @return array
	 */
	public static function deny_caps( $caps, $cap ) {
		if ( in_array( $cap, self::DENIED_CAPS, true ) ) {
			return array( 'do_not_allow' );
		}
		return $caps;
	}

	/**
	 * Move newly-appeared must-use plugin files out of `wp-content/mu-plugins`.
	 *
	 * Called from `Scan\Install_Watch` under the `lock` policy with the
	 * mu-plugin files it found to be new since its baseline. Each is a single
	 * `.php` directly in the mu-plugins directory (core loads nothing deeper),
	 * so there is no activation to block — only the file to remove. Returns the
	 * files it moved.
	 *
	 * @param array $new_mu New mu-plugin files (relative to WPMU_PLUGIN_DIR).
	 * @return array
	 */
	public static function quarantine_mu( array $new_mu ) {
		if ( ! $new_mu || 'lock' !== Plugin_Hold::mode() || ! defined( 'WPMU_PLUGIN_DIR' ) ) {
			return array();
		}
		$dir = Plugin_Hold::quarantine_root();
		if ( '' === $dir ) {
			return array();
		}

		$moved = array();
		foreach ( $new_mu as $file ) {
			$file = (string) $file;
			// A single basename, never a path: core only loads `*.php` directly
			// in the directory, and a slash or `..` here would be an attempt to
			// walk out of it.
			if ( '' === $file || false !== strpos( $file, '/' ) || false !== strpos( $file, '\\' ) || '.' === $file[0] ) {
				continue;
			}
			// Put there by the agency while it had the lock open.
			if ( self::is_admitted( $file, 'mu' ) ) {
				continue;
			}
			$from = rtrim( WPMU_PLUGIN_DIR, '/\\' ) . '/' . $file;
			if ( ! is_file( $from ) ) {
				continue;
			}
			$to = $dir . '/mu-' . $file . '-' . time();
			if ( @rename( $from, $to ) ) { // phpcs:ignore WordPress.PHP.NoSilencedErrors.Discouraged, WordPress.WP.AlternativeFunctions.rename_rename -- a direct move: WP_Filesystem is not loaded this early and a failed move is reported, not fatal.
				$moved[] = $file;
			}
		}

		if ( $moved ) {
			Audit_Log::record(
				Audit_Log::PLUGIN_ACTIVATION_BLOCKED,
				array( 'mu_quarantined' => array_values( $moved ) )
			);
		}
		return $moved;
	}
}
