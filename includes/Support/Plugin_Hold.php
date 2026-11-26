<?php
/**
 * Holds a plugin that wordpress.org does not publish the moment it arrives,
 * when the agency has asked for that.
 *
 * **Why.** In October 2026 a fake "maintenance toolkit" was installed on
 * managed sites through a compromised remote-control channel and took each site
 * down for hours. The crash guard (`Support\Crash_Guard`) switches off one that
 * *fatals*; this switches off one that arrives *at all*, before it has run a
 * second request, when the agency's policy says to. The two overlap on purpose
 * — a hold is the deliberate version of what the crash guard does by reflex.
 *
 * **The policy is the agency's, pushed with the branding** (`Hub_Branding`'s
 * `hold_new_plugins`): `off` (do nothing — the default, because this
 * deactivates a plugin an administrator may have installed on purpose), `scan`
 * (switch it off, let the scan the install watch already triggers judge it, and
 * turn it back on if it comes back clean) or `approve` (switch it off and leave
 * it off until the agency approves it in the hub).
 *
 * **Deactivation is immediate and in-request**, like the crash guard's, because
 * a plugin that fatals on load fatals the cron tick a deferred step would wait
 * for. The decision to *reactivate* or to *quarantine* is the hub's — it holds
 * the scan verdict and the agency's trust list — and arrives on the signed
 * `POST /jgm/v1/plugin-hold` route (`release`/`quarantine` below). No plugin
 * code ever leaves the site: the scan reads the files where they are.
 *
 * @package JGMaintenance
 */

namespace JGMaintenance\Support;

defined( 'ABSPATH' ) || exit;

use JGMaintenance\Client\Hub_Branding;

/**
 * Deactivates, releases and quarantines unrecognised plugin arrivals under the
 * agency's hold policy.
 */
class Plugin_Hold {

	/** Its own non-autoloaded option (a list, like Install_Watch's). */
	const OPTION = 'bulw_plugin_hold';

	/** Folder held plugins are quarantined into, under wp-content. */
	const QUARANTINE_DIR = 'bulw-quarantine';

	/** Events kept, newest first. */
	const MAX_HELD = 50;

	/**
	 * The policy the agency pushed: off|scan|approve|lock.
	 *
	 * @return string
	 */
	public static function policy() {
		$branding = Hub_Branding::get();
		$mode     = isset( $branding['hold_new_plugins'] ) ? (string) $branding['hold_new_plugins'] : 'off';
		return in_array( $mode, array( 'scan', 'approve', 'lock' ), true ) ? $mode : 'off';
	}

	/**
	 * The policy in force right now: `policy()`, except `off` while the agency
	 * has the lock open (`Plugin_Lock::open_window()`, 1.49.0). Every gate reads
	 * this one, so the window opens them all together and they all close
	 * together when its time is up.
	 *
	 * @return string
	 */
	public static function mode() {
		$mode = self::policy();
		if ( 'lock' === $mode && method_exists( Plugin_Lock::class, 'window_open' ) && Plugin_Lock::window_open() ) {
			return 'off';
		}
		return $mode;
	}

	/**
	 * Hold a set of just-arrived plugins: deactivate each and record it.
	 *
	 * Called by `Scan\Install_Watch` for the arrivals it judged unrecognised,
	 * only when `mode()` is not `off`. Returns the entries actually held (those
	 * that were active and are now switched off), for the audit line.
	 *
	 * @param array $suspects List of { kind, file, name, version } from Install_Watch.
	 * @return array Entries held.
	 */
	public static function hold( array $suspects ) {
		$mode = self::mode();
		if ( 'off' === $mode || ! $suspects ) {
			return array();
		}

		$state = self::state();
		$now   = time();
		$held  = array();

		foreach ( $suspects as $suspect ) {
			// Must-use plugins cannot be deactivated (presence is activation), so
			// a hold would have to move the file — which the arrival path does not
			// do. They are reported, never held here.
			if ( isset( $suspect['kind'] ) && 'plugin' !== $suspect['kind'] ) {
				continue;
			}
			$file  = isset( $suspect['file'] ) ? (string) $suspect['file'] : '';
			$entry = self::entry_of( $file );
			if ( '' === $entry || isset( $state['held'][ $entry ] ) ) {
				continue;
			}
			// Installed by the agency while it had the lock open.
			if ( method_exists( Plugin_Lock::class, 'is_admitted' ) && Plugin_Lock::is_admitted( $entry ) ) {
				continue;
			}

			$removed = self::deactivate( $entry );
			if ( ! $removed ) {
				continue;
			}

			$state['held'][ $entry ] = array(
				'entry'   => $entry,
				'name'    => isset( $suspect['name'] ) ? (string) $suspect['name'] : '',
				'version' => isset( $suspect['version'] ) ? (string) $suspect['version'] : '',
				'plugins' => $removed,
				'mode'    => $mode,
				'status'  => 'held',
				'at'      => $now,
			);
			$held[]                  = $entry;
		}

		if ( $held ) {
			$state['held'] = self::trim( $state['held'] );
			self::save( $state );
			Audit_Log::record(
				Audit_Log::PLUGIN_HELD,
				array(
					'mode'    => $mode,
					'entries' => $held,
				)
			);
		}

		return $held;
	}

	/**
	 * Turn a held plugin back on. Called from the signed hub route when the scan
	 * came back clean, or an operator approved it.
	 *
	 * @param string $entry Directory entry.
	 * @return bool Whether a held plugin was released.
	 */
	public static function release( $entry ) {
		$entry = (string) $entry;
		$state = self::state();
		if ( '' === $entry || ! isset( $state['held'][ $entry ] ) ) {
			return false;
		}
		$record = $state['held'][ $entry ];
		if ( 'quarantined' === $record['status'] ) {
			// Its files were moved out of the plugins folder; putting them back
			// is a restore, not a reactivation, and not something to do from a
			// signed call. The operator reinstalls it.
			return false;
		}

		self::reactivate( $record['plugins'] );
		unset( $state['held'][ $entry ] );
		self::save( $state );
		Audit_Log::record( Audit_Log::PLUGIN_RELEASED, array( 'entry' => $entry ) );
		return true;
	}

	/**
	 * Move a held plugin's folder out of the plugins directory so its files are
	 * no longer web-reachable. Called from the signed hub route for an infected
	 * or operator-rejected plugin.
	 *
	 * A deactivated plugin is not loaded by WordPress, but its `.php` files are
	 * still served on a direct request — so an infected one has to leave the
	 * webroot, not merely be switched off.
	 *
	 * @param string $entry Directory entry.
	 * @return bool Whether the folder was moved.
	 */
	public static function quarantine( $entry ) {
		$entry = (string) $entry;
		$state = self::state();
		if ( '' === $entry || ! isset( $state['held'][ $entry ] ) || ! defined( 'WP_PLUGIN_DIR' ) ) {
			return false;
		}
		if ( false !== strpos( $entry, '/' ) || false !== strpos( $entry, '\\' ) || '.' === $entry[0] ) {
			return false; // A single entry name, never a path.
		}

		$from = rtrim( WP_PLUGIN_DIR, '/\\' ) . '/' . $entry;
		if ( ! is_dir( $from ) ) {
			// A single-file plugin, or already gone: nothing to move, but the
			// deactivation stands and the record is kept.
			$state['held'][ $entry ]['status'] = 'quarantined';
			self::save( $state );
			return false;
		}

		$dir = self::quarantine_root();
		if ( '' === $dir ) {
			return false;
		}
		$to = $dir . '/' . $entry . '-' . time();

		// Deactivate first, so WordPress is not loading a plugin whose files are
		// about to vanish from under it, then move.
		self::deactivate( $entry );
		if ( ! @rename( $from, $to ) ) { // phpcs:ignore WordPress.PHP.NoSilencedErrors.Discouraged, WordPress.WP.AlternativeFunctions.rename_rename -- a direct move: WP_Filesystem is not loaded this early and a failed move is reported, not fatal.
			return false;
		}

		$state['held'][ $entry ]['status']   = 'quarantined';
		$state['held'][ $entry ]['moved_to'] = self::QUARANTINE_DIR . '/' . basename( $to );
		self::save( $state );
		Audit_Log::record( Audit_Log::PLUGIN_QUARANTINED, array( 'entry' => $entry ) );
		return true;
	}

	/**
	 * Drop the record of a plugin that has been deleted (`Plugin_Action`), so
	 * a later release cannot try to switch on files that are gone.
	 *
	 * @param string $entry Directory entry.
	 * @return void
	 */
	public static function forget( $entry ) {
		$entry = (string) $entry;
		$state = self::state();
		if ( '' === $entry || ! isset( $state['held'][ $entry ] ) ) {
			return;
		}
		unset( $state['held'][ $entry ] );
		self::save( $state );
	}

	/**
	 * The held records, newest first, for the health snapshot.
	 *
	 * @return array
	 */
	public static function held() {
		$held = array_values( self::state()['held'] );
		usort(
			$held,
			static function ( $a, $b ) {
				return ( isset( $b['at'] ) ? $b['at'] : 0 ) <=> ( isset( $a['at'] ) ? $a['at'] : 0 );
			}
		);
		return $held;
	}

	/**
	 * Whether a given entry is currently held (and not quarantined).
	 *
	 * @param string $entry Directory entry.
	 * @return bool
	 */
	public static function is_held( $entry ) {
		$state = self::state();
		return isset( $state['held'][ (string) $entry ] )
			&& 'quarantined' !== $state['held'][ (string) $entry ]['status'];
	}

	/**
	 * The plugin directory entry a plugin file belongs to.
	 *
	 * @param string $file Plugin file, e.g. `akismet/akismet.php` or `hello.php`.
	 * @return string
	 */
	private static function entry_of( $file ) {
		$file  = (string) $file;
		$slash = strpos( $file, '/' );
		return ( false === $slash ) ? $file : substr( $file, 0, $slash );
	}

	/**
	 * Take every active plugin file of one entry out of the active lists.
	 * Returns the files removed. Shares no code with `Crash_Guard` on purpose —
	 * that one runs at shutdown and must touch as little as possible.
	 *
	 * @param string $entry Directory entry.
	 * @return array
	 */
	private static function deactivate( $entry ) {
		$removed = array();
		$matches = static function ( $plugin ) use ( $entry ) {
			$plugin = (string) $plugin;
			return $plugin === $entry || 0 === strpos( $plugin, $entry . '/' );
		};

		$active = get_option( 'active_plugins', array() );
		if ( is_array( $active ) ) {
			$keep = array();
			foreach ( $active as $plugin ) {
				if ( $matches( $plugin ) ) {
					$removed[] = (string) $plugin;
				} else {
					$keep[] = $plugin;
				}
			}
			if ( count( $keep ) !== count( $active ) ) {
				update_option( 'active_plugins', array_values( $keep ), false );
			}
		}

		if ( function_exists( 'is_multisite' ) && is_multisite() ) {
			$network = get_site_option( 'active_sitewide_plugins', array() );
			if ( is_array( $network ) ) {
				$changed = false;
				foreach ( array_keys( $network ) as $plugin ) {
					if ( $matches( $plugin ) ) {
						unset( $network[ $plugin ] );
						$removed[] = (string) $plugin;
						$changed   = true;
					}
				}
				if ( $changed ) {
					update_site_option( 'active_sitewide_plugins', $network );
				}
			}
		}

		return array_values( array_unique( $removed ) );
	}

	/**
	 * Put a plugin's files back into the active list.
	 *
	 * @param array $plugins Plugin files to reactivate.
	 * @return void
	 */
	private static function reactivate( array $plugins ) {
		if ( ! $plugins ) {
			return;
		}
		$active = get_option( 'active_plugins', array() );
		$active = is_array( $active ) ? $active : array();
		foreach ( $plugins as $plugin ) {
			if ( ! in_array( $plugin, $active, true ) ) {
				$active[] = (string) $plugin;
			}
		}
		sort( $active );
		update_option( 'active_plugins', array_values( $active ), false );
	}

	/**
	 * The quarantine directory, created on first use with access denied.
	 *
	 * Public so `Plugin_Lock` moves a blocked must-use plugin into the same
	 * place — one quarantine folder, one access-denied rule.
	 *
	 * @return string Absolute path, or '' if it could not be made.
	 */
	public static function quarantine_root() {
		if ( ! defined( 'WP_CONTENT_DIR' ) ) {
			return '';
		}
		$dir = rtrim( WP_CONTENT_DIR, '/\\' ) . '/' . self::QUARANTINE_DIR;
		if ( ! is_dir( $dir ) && ! wp_mkdir_p( $dir ) ) {
			return '';
		}
		// Belt and braces: deny web access, and stop any PHP in a moved folder
		// being reachable even where .htaccess is ignored.
		if ( ! file_exists( $dir . '/.htaccess' ) ) {
			@file_put_contents( $dir . '/.htaccess', "Deny from all\n" ); // phpcs:ignore WordPress.WP.AlternativeFunctions, WordPress.PHP.NoSilencedErrors.Discouraged, PluginCheck.CodeAnalysis.WriteFile.PluginDirectoryWrite -- wp-content/bulw-quarantine, not a plugin folder: it must survive this plugin being updated or removed.
		}
		if ( ! file_exists( $dir . '/index.php' ) ) {
			@file_put_contents( $dir . '/index.php', "<?php\n// Silence is golden.\n" ); // phpcs:ignore WordPress.WP.AlternativeFunctions, WordPress.PHP.NoSilencedErrors.Discouraged, PluginCheck.CodeAnalysis.WriteFile.PluginDirectoryWrite -- as above.
		}
		return $dir;
	}

	/**
	 * Keep the newest MAX_HELD records, but never drop one still `held` (its
	 * plugin is switched off and waiting on a verdict — losing the record would
	 * strand it off with nothing to release it).
	 *
	 * @param array $held Keyed by entry.
	 * @return array
	 */
	private static function trim( array $held ) {
		if ( count( $held ) <= self::MAX_HELD ) {
			return $held;
		}
		$active = array();
		$done   = array();
		foreach ( $held as $entry => $record ) {
			if ( 'held' === $record['status'] ) {
				$active[ $entry ] = $record;
			} else {
				$done[ $entry ] = $record;
			}
		}
		uasort(
			$done,
			static function ( $a, $b ) {
				return ( isset( $b['at'] ) ? $b['at'] : 0 ) <=> ( isset( $a['at'] ) ? $a['at'] : 0 );
			}
		);
		$done = array_slice( $done, 0, max( 0, self::MAX_HELD - count( $active ) ), true );
		return $active + $done;
	}

	/**
	 * Stored state, normalised.
	 *
	 * @return array { held: entry => record }
	 */
	private static function state() {
		$raw  = is_multisite() ? get_site_option( self::OPTION ) : get_option( self::OPTION );
		$raw  = is_array( $raw ) ? $raw : array();
		$held = isset( $raw['held'] ) && is_array( $raw['held'] ) ? $raw['held'] : array();

		$clean = array();
		foreach ( $held as $entry => $record ) {
			if ( ! is_array( $record ) ) {
				continue;
			}
			$record['entry']          = isset( $record['entry'] ) ? (string) $record['entry'] : (string) $entry;
			$record['status']         = isset( $record['status'] ) ? (string) $record['status'] : 'held';
			$record['plugins']        = isset( $record['plugins'] ) && is_array( $record['plugins'] ) ? $record['plugins'] : array();
			$clean[ (string) $entry ] = $record;
		}
		return array( 'held' => $clean );
	}

	/**
	 * Write the state.
	 *
	 * @param array $state State.
	 * @return void
	 */
	private static function save( array $state ) {
		if ( is_multisite() ) {
			update_site_option( self::OPTION, $state );
			return;
		}
		update_option( self::OPTION, $state, false );
	}
}
