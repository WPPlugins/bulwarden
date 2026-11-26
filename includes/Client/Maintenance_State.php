<?php
/**
 * Reads whether this install is mid-way through an update it never finished.
 *
 * @package JGMaintenance
 */

namespace JGMaintenance\Client;

defined( 'ABSPATH' ) || exit;

/**
 * Reads whether this install is mid-way through an update it never finished.
 *
 * Detects the two states a WordPress install can be left in *after* an update
 * has already changed its files, where the site is not finished and no amount
 * of waiting fixes it:
 *
 * 1. **A pending database upgrade.** Core (and, on multisite, the network)
 *    stores the schema version it last ran against in the `db_version` option.
 *    When new files ship a higher `$wp_db_version`, WordPress serves
 *    `wp-admin/upgrade.php` — "Database Update Required" — to the next admin who
 *    logs in, and keeps doing it until someone clicks the button. Nothing else
 *    on the site will finish that step: it is not a cron job, and the front end
 *    happily serves pages against the old schema in the meantime, so a site can
 *    sit like this for weeks with only its admins seeing it.
 *
 * 2. **A leftover `.maintenance` lock.** The updater writes `ABSPATH/.maintenance`
 *    before it starts and deletes it when it finishes. If the process dies in
 *    between — a PHP fatal, a host timeout mid-copy — the file stays, and while
 *    its embedded timestamp is inside core's 10-minute window
 *    (`wp-includes/load.php:wp_is_maintenance_mode()`) *every visitor* gets the
 *    "Briefly unavailable for scheduled maintenance" splash instead of the site.
 *    Past that window core ignores the file, so the site comes back on its own —
 *    but the file remaining is still the evidence that an update died half-way,
 *    and it is what makes the splash return the moment anything re-touches it.
 *
 * 3. **A plugin waiting on its own migration.** WordPress has no generic API for
 *    this — each plugin invents its own option and its own admin notice — so
 *    there is nothing to enumerate, only a list of the ones worth knowing about
 *    by name. `pending_plugin_migrations()` is that list, deliberately short,
 *    and these are reported only: running another author's migration routine
 *    blind is how a stuck site becomes a broken one.
 *
 * **Why `lock_active` is almost always false here.** `wp_maintenance()` runs at
 * `wp-settings.php` line ~79; plugins are not loaded until line ~581. So while a
 * lock is genuinely active *this file never executes* — the hub's request is
 * answered by core's own 503 splash long before the plugin exists. The hub
 * detects that state from the outside instead (`sites/uptime.py` recognises the
 * 503 + `Retry-After: 600`), and what is reported here is the aftermath. The
 * flag is still computed, and still checked before the lock is deleted, because
 * the narrow cases where it *is* true — a lock written mid-request, an
 * `enable_maintenance_mode` filter overriding core — are exactly the cases
 * where deleting the file would be wrong.
 *
 * States 1 and 2 are reported in the health snapshot (`maintenance`) and can be
 * repaired from here — see `Repair_Manager`, which does exactly what WordPress
 * itself would do, and nothing else.
 */
class Maintenance_State {

	/**
	 * How long core honours a `.maintenance` file before ignoring it.
	 * Mirrors the 600s constant in `wp_maintenance()`.
	 */
	const LOCK_WINDOW = 600;

	/**
	 * Collect the current state.
	 *
	 * @return array {
	 *     @type bool   $db_upgrade         Core's schema is older than the files on disk.
	 *     @type int    $db_version         Schema version the database was last upgraded to.
	 *     @type int    $target_db_version  Schema version the installed files expect.
	 *     @type bool   $network_db_upgrade Multisite: some site in the network needs upgrading.
	 *     @type bool   $lock_file          `.maintenance` exists.
	 *     @type int    $lock_age           Seconds since the lock's own timestamp (0 without one).
	 *     @type bool   $lock_active        Visitors are being shown the maintenance splash right now.
	 *     @type array  $plugins            Plugins waiting on their own database migration.
	 *     @type string $state              '', 'db_upgrade', 'maintenance_mode', 'stale_lock'
	 *                                      or 'plugin_db_upgrade'.
	 * }
	 */
	public static function collect() {
		$db_version        = (int) get_option( 'db_version', 0 );
		$target_db_version = self::target_db_version();
		// A zero target means we could not read wp-includes/version.php at all;
		// reporting "upgrade needed" off a failed read would be a guess, and the
		// hub turns this into an alert, so treat unknown as nothing to report.
		$db_upgrade = $target_db_version > 0 && $db_version > 0 && $db_version < $target_db_version;

		$lock        = self::lock();
		$lock_file   = null !== $lock;
		$lock_age    = $lock_file ? max( 0, time() - $lock ) : 0;
		$lock_active = $lock_file && $lock_age < self::LOCK_WINDOW;

		$plugins = self::pending_plugin_migrations();

		// Ordered by what the site's people experience, worst first: a live lock
		// is a site nobody can read, a pending core upgrade is a site its admins
		// cannot administer, a plugin migration is a feature quietly not working,
		// and a stale lock is only evidence.
		if ( $lock_active ) {
			$state = 'maintenance_mode';
		} elseif ( $db_upgrade ) {
			$state = 'db_upgrade';
		} elseif ( $plugins ) {
			$state = 'plugin_db_upgrade';
		} elseif ( $lock_file ) {
			$state = 'stale_lock';
		} else {
			$state = '';
		}

		return array(
			'db_upgrade'         => $db_upgrade,
			'db_version'         => $db_version,
			'target_db_version'  => $target_db_version,
			'network_db_upgrade' => self::network_db_upgrade(),
			'lock_file'          => $lock_file,
			'lock_age'           => $lock_age,
			'lock_active'        => $lock_active,
			'plugins'            => $plugins,
			'state'              => $state,
		);
	}

	/**
	 * The schema version the *installed files* expect.
	 *
	 * `$wp_db_version` is a global set by `wp-includes/version.php`, which core
	 * only includes in the admin upgrade path — so it is normally undefined in a
	 * REST request and the file has to be read directly. It is read off disk
	 * rather than trusted from an opcode cache for the same reason
	 * `Checksum_Verifier` re-reads `version.php`: right after a core update the
	 * two can briefly disagree, and disagreeing here would invent an upgrade
	 * that isn't pending (or hide one that is).
	 *
	 * @return int 0 when it cannot be determined.
	 */
	public static function target_db_version() {
		$path = ABSPATH . WPINC . '/version.php';
		if ( ! is_readable( $path ) ) {
			return 0;
		}
		// phpcs:ignore WordPress.WP.AlternativeFunctions.file_get_contents_file_get_contents -- reading a core file off disk, deliberately bypassing any cached copy; WP_Filesystem is not initialised in a REST request.
		$source = file_get_contents( $path );
		if ( false === $source ) {
			return 0;
		}
		if ( preg_match( '/\$wp_db_version\s*=\s*(\d+)\s*;/', $source, $m ) ) {
			return (int) $m[1];
		}
		return 0;
	}

	/**
	 * Whether a multisite network has sites still on an older schema.
	 *
	 * Network upgrades run per-site and are driven from `network/upgrade.php`;
	 * this plugin does not perform them (looping every site in a network is a
	 * long job with its own UI in core), so it reports the condition and stops
	 * there.
	 *
	 * @return bool
	 */
	private static function network_db_upgrade() {
		if ( ! is_multisite() ) {
			return false;
		}
		$target = self::target_db_version();
		return $target > 0 && (int) get_site_option( 'wpmu_upgrade_site', 0 ) < $target;
	}

	/**
	 * The timestamp embedded in `.maintenance`, or null when there is no lock.
	 *
	 * The file is PHP source setting `$upgrading`; core includes it. Including
	 * arbitrary PHP to read one integer is not something to do from a REST
	 * request, so the value is parsed out of the text instead. A lock whose
	 * contents don't parse is treated as timestamp 0 — present, but long
	 * expired, which is the state that makes core ignore it too.
	 *
	 * @return int|null
	 */
	private static function lock() {
		$path = ABSPATH . '.maintenance';
		if ( ! file_exists( $path ) ) {
			return null;
		}
		// phpcs:ignore WordPress.WP.AlternativeFunctions.file_get_contents_file_get_contents -- a 40-byte core-owned file; WP_Filesystem is not initialised in a REST request.
		$source = (string) file_get_contents( $path );
		if ( preg_match( '/\$upgrading\s*=\s*(\d+)\s*;/', $source, $m ) ) {
			return (int) $m[1];
		}
		return 0;
	}

	/**
	 * Plugins that ship their own schema and are currently waiting to migrate it.
	 *
	 * WordPress offers nothing generic to ask here: there is no registry, no
	 * hook and no convention — each plugin keeps its own option and prints its
	 * own admin notice. So this is a hand-maintained list of the ones whose
	 * migrations actually strand real sites, and it asks each one the way that
	 * plugin itself asks. Anything not on the list is simply not reported, which
	 * is the honest answer rather than a guess.
	 *
	 * Reported only, never repaired. These routines belong to their authors, run
	 * from their own screens, and several of them (WooCommerce's included) are
	 * long background jobs with their own progress UI.
	 *
	 * —return array Each: { slug, name, installed, db_version, admin_url }.
	 */
	private static function pending_plugin_migrations() {
		$pending = array();

		// WooCommerce, by far the most common. WC_Install::needs_db_update()
		// compares the stored woocommerce_db_version against the highest version
		// in its own update-callback map — the same question its admin notice
		// asks — so use it rather than reimplementing the comparison.
		if ( is_callable( array( 'WC_Install', 'needs_db_update' ) ) ) {
			try {
				if ( \WC_Install::needs_db_update() ) {
					$pending[] = array(
						'slug'       => 'woocommerce',
						'name'       => 'WooCommerce',
						'installed'  => defined( 'WC_VERSION' ) ? WC_VERSION : '',
						'db_version' => (string) get_option( 'woocommerce_db_version', '' ),
						'admin_url'  => admin_url( 'admin.php?page=wc-status' ),
					);
				}
			} catch ( \Throwable $e ) {
				// A health snapshot must not fail because one third-party class
				// misbehaved; report nothing for it and carry on.
				unset( $e );
			}
		}

		/**
		 * Filters the list of plugins reported as awaiting a database migration.
		 *
		 * Lets a site name a plugin this build does not know about without
		 * waiting for a release.
		 *
		 * —since 1.13.0
		 *
		 * —param array $pending Each: { slug, name, installed, db_version, admin_url }.
		 */
		return (array) apply_filters( 'bulw_pending_plugin_migrations', $pending );
	}
}
