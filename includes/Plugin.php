<?php
/**
 * Main orchestrator. Loads the client agent components.
 *
 * @package JGMaintenance
 */

namespace JGMaintenance;

use JGMaintenance\Admin\Connect_Notice;
use JGMaintenance\Admin\Settings;
use JGMaintenance\Admin\Support_Card;
use JGMaintenance\Backup\Backup_Manager;
use JGMaintenance\Client\Check_User;
use JGMaintenance\Client\Hub_Login;
use JGMaintenance\Client\Mail_Monitor;
use JGMaintenance\Client\RestController;
use JGMaintenance\Restore\Restore_Manager;
use JGMaintenance\Scan\Install_Watch;
use JGMaintenance\Scan\Rule_Sync;
use JGMaintenance\Scan\Scan_Manager;
use JGMaintenance\Support\Audit_Log;
use JGMaintenance\Support\Settings_Store;

defined( 'ABSPATH' ) || exit;

/**
 * The plugin is the managed "client" agent only. The managing hub is a
 * separate webapp that calls the signed `jgm/v1` REST API exposed here.
 */
final class Plugin {

	/**
	 * Singleton instance.
	 *
	 * @var Plugin|null
	 */
	private static $instance = null;

	/**
	 * Return the shared instance, booting it on first access.
	 *
	 * @return Plugin
	 */
	public static function instance() {
		if ( null === self::$instance ) {
			self::$instance = new self();
			self::$instance->boot();
		}
		return self::$instance;
	}

	/**
	 * Private to enforce the singleton.
	 */
	private function __construct() {}

	/**
	 * Wire up the client agent components and background tasks.
	 */
	private function boot() {
		$this->maybe_upgrade();
		$this->maybe_seed_backup_excludes();

		// The German catalogue that ships in `languages/`. Loaded on `init`
		// rather than here, because since WordPress 6.7 a textdomain loaded
		// before `init` is a `_doing_it_wrong()` notice on every request — the
		// user's locale is not settled until then, so an earlier load can
		// cache the wrong language for the rest of the request.
		//
		// Registered even though wordpress.org would serve translations by
		// itself: that only covers a plugin the directory has approved and
		// translated, and this catalogue has to work on a site running a build
		// downloaded from the hub.
		add_action( 'init', array( $this, 'load_textdomain' ) );

		// Counting what this site sends. Three read-only hooks, registered
		// unconditionally: the most common invisible failure on a managed
		// WordPress site is mail that quietly stops arriving, and it is only
		// countable at the moment it is attempted — there is nothing to go back
		// and measure afterwards.
		Mail_Monitor::init();

		$this->safe_init( Settings::class );
		$this->safe_init( Support_Card::class );
		// The banner an unpaired install shows. Registered unconditionally —
		// it decides for itself whether there is anything to say, and the
		// install it exists for is precisely the one nobody visits the
		// plugin's own screen on.
		$this->safe_init( Connect_Notice::class );
		$this->safe_init( RestController::class );

		// One-click sign-in from the hub (1.29.0): the consumer of a minted link
		// runs on `init` at priority 1. Hook-only and static, like Install_Watch.
		Hub_Login::init();

		// The hub's read-only check account (1.36.0): keeps it from signing in
		// with a password and from seeing an admin bar the pages it checks
		// would not show a visitor. Hook-only and static, like Hub_Login.
		Check_User::init();

		// Background backup runner (scheduled from the /backup REST trigger).
		add_action( Backup_Manager::CRON_HOOK, array( Backup_Manager::class, 'run' ), 10, 3 );
		// Since 1.53.0 a backup works to a per-tick budget too, and picks itself
		// back up here, which is also its watchdog (see Backup_Manager::run()).
		// Guarded: an interrupted update can pair this file with an older
		// Backup_Manager that has neither (the mixed-tree rule in CLAUDE.md).
		if ( defined( Backup_Manager::class . '::CRON_HOOK_RESUME' ) ) {
			add_action( Backup_Manager::CRON_HOOK_RESUME, array( Backup_Manager::class, 'resume' ) );
		}
		// Since 1.66.0 every wp-cron request first re-queues a backup whose
		// start event another request's cron rewrite erased (rearm_pending()).
		// `init` runs before wp-cron.php reads the due events.
		if ( method_exists( Backup_Manager::class, 'rearm_pending' ) ) {
			add_action(
				'init',
				static function () {
					if ( wp_doing_cron() ) {
						Backup_Manager::rearm_pending();
					}
				}
			);
		}

		// Background restore runner (scheduled from the /restore REST trigger).
		// Like the scanner below, a restore works to a per-tick budget and picks
		// itself back up on CRON_HOOK_RESUME — which is also the watchdog that
		// recovers a tick the host killed outright.
		// The argument count must equal `Restore_Manager::run()`'s, and is the
		// one place a new restore parameter is silently lost: `do_action_ref_array`
		// slices the scheduled args to `accepted_args`, so a parameter added to
		// `schedule()` and forgotten here arrives as its default on every run —
		// no error, no log line, and a feature that simply never happens.
		// Pinned by tests/standalone/restore_scope_test.php.
		add_action( Restore_Manager::CRON_HOOK, array( Restore_Manager::class, 'run' ), 10, 10 );
		add_action( Restore_Manager::CRON_HOOK_RESUME, array( Restore_Manager::class, 'resume' ) );

		// Background malware scanner. Unlike backup/restore this hook can fire
		// many times per scan — each tick works to a time budget, then
		// reschedules itself until the walk is complete (see Scan_Manager).
		add_action( Scan_Manager::CRON_HOOK, array( Scan_Manager::class, 'run' ), 10, 3 );

		// Keeping this site's copy of the hub's signature table fresh (1.19.0).
		// Only the hook is registered here — the fetch happens on its own
		// schedule and before a scan, never during page load, because a
		// scanner that made an HTTP call on every request would be paying for
		// the network on the front end of somebody's customer's site.
		Rule_Sync::init();
		$this->schedule_rule_sync();

		// Watching for a plugin arriving that wordpress.org does not publish,
		// and starting a scan when one does (1.20.0). Registered here rather
		// than through `safe_init` because it is static and hook-only; the work
		// itself is wrapped in its own catch for the same reason `safe_init`
		// exists — this runs on `admin_init`, and nothing it does may cost a
		// site its dashboard.
		Install_Watch::init();
		$this->schedule_install_watch();

		// Enforce the agency's `lock` plugin policy, if set: block new plugin
		// installation and activation (1.39.0). Hook-only and static like
		// Install_Watch; it returns immediately unless the policy is `lock`.
		\JGMaintenance\Support\Plugin_Lock::init();

		// The one-click security fixes the hub can switch on (1.49.0). Static
		// and hook-only; one autoloaded option read when nothing is on.
		if ( class_exists( \JGMaintenance\Support\Hardening::class ) ) {
			\JGMaintenance\Support\Hardening::init();
		}

		// Google Fonts served from the site itself, once the hub switched it
		// on (1.51.0, contract #20). Static and hook-only; one autoloaded
		// option read when it is off.
		if ( class_exists( \JGMaintenance\Support\Local_Fonts::class ) ) {
			\JGMaintenance\Support\Local_Fonts::init();
		}

		// The maintenance page the hub switches on (1.59.0, contract #23).
		// Static and hook-only; one autoloaded option read when it is off, and
		// an end time that has passed switches it off here, on this request.
		if ( class_exists( \JGMaintenance\Support\Maintenance_Mode::class ) ) {
			\JGMaintenance\Support\Maintenance_Mode::init();
		}

		// The site activity log the hub pulls (1.60.0, contract #24): sign-ins,
		// role changes, plugin/theme/core changes, content, key settings.
		// Static and hook-only; each event is one INSERT that never throws.
		if ( class_exists( \JGMaintenance\Support\Activity_Log::class ) ) {
			\JGMaintenance\Support\Activity_Log::init();
			$this->schedule_activity_prune();
		}
	}

	/**
	 * Make sure the activity log's daily pruning is on the schedule.
	 *
	 * Re-checked on every boot for `schedule_rule_sync()`'s reason.
	 *
	 * @return void
	 */
	private function schedule_activity_prune() {
		try {
			if ( ! wp_next_scheduled( Support\Activity_Log::PRUNE_HOOK ) ) {
				wp_schedule_event( time() + HOUR_IN_SECONDS, 'daily', Support\Activity_Log::PRUNE_HOOK );
			}
		} catch ( \Throwable $e ) {
			return;
		}
	}

	/**
	 * Load the plugin's own translations.
	 *
	 * Public because it is a hook callback; not part of the plugin's API.
	 *
	 * @return void
	 */
	public function load_textdomain() {
		load_plugin_textdomain( 'bulwarden', false, dirname( BULW_PLUGIN_BASENAME ) . '/languages' );
	}

	/**
	 * Make sure the signature refresh is on the schedule.
	 *
	 * Checked on every boot rather than only on activation: cron events are
	 * lost by a database restore, by a migration plugin, and by anyone who
	 * clears the option table — and a site quietly running a two-year-old
	 * signature table is exactly the failure this feature exists to remove, so
	 * it must not depend on a single write at activation time.
	 *
	 * @return void
	 */
	private function schedule_rule_sync() {
		try {
			if ( ! wp_next_scheduled( Rule_Sync::CRON_HOOK ) ) {
				wp_schedule_event( time() + MINUTE_IN_SECONDS, 'twicedaily', Rule_Sync::CRON_HOOK );
			}
		} catch ( \Throwable $e ) {
			return;
		}
	}

	/**
	 * Make sure the install sweep is on the schedule.
	 *
	 * Re-checked on every boot for `schedule_rule_sync()`'s reason: cron rows
	 * are lost by database restores and migration plugins, and this one is the
	 * backstop for a site nobody is logged in to — exactly the site an arrival
	 * is most likely to go unnoticed on.
	 *
	 * @return void
	 */
	private function schedule_install_watch() {
		try {
			if ( ! wp_next_scheduled( Install_Watch::CRON_HOOK ) ) {
				wp_schedule_event( time() + MINUTE_IN_SECONDS, Install_Watch::SCHEDULE, Install_Watch::CRON_HOOK );
			}
		} catch ( \Throwable $e ) {
			return;
		}
	}

	/**
	 * Instantiate and init a single boot component in isolation. A class
	 * missing or broken mid-deploy (e.g. an interrupted manual file swap that
	 * leaves some old files alongside some new ones) must not fatal every
	 * page on the site — same reasoning as Health_Collector's per-test guard.
	 *
	 * @param string $class_name Fully-qualified component class name.
	 */
	private function safe_init( $class_name ) {
		try {
			( new $class_name() )->init();
		} catch ( \Throwable $e ) {
			error_log( sprintf( '[Bulwarden] Failed to initialize %s: %s', $class_name, $e->getMessage() ) ); // phpcs:ignore WordPress.PHP.DevelopmentFunctions.error_log_error_log -- deliberate: a broken boot component must still surface somewhere even though the site itself stays up.
		}
	}

	/**
	 * Run idempotent schema/setup steps once per plugin version, so an update
	 * applied without re-activation (e.g. a deploy that copies files) still picks
	 * up new tables like the audit log.
	 */
	private function maybe_upgrade() {
		$installed = get_option( 'bulw_db_version' );
		if ( BULW_VERSION === $installed ) {
			return;
		}
		Audit_Log::install();
		if ( class_exists( Support\Activity_Log::class ) ) {
			Support\Activity_Log::install();
		}
		// The safe-boot file carries this version, so every release rewrites it
		// (an update does not run the activation hook).
		if ( class_exists( Support\Safe_Boot::class ) && method_exists( Support\Safe_Boot::class, 'install' ) ) {
			Support\Safe_Boot::install();
		}
		update_option( 'bulw_db_version', BULW_VERSION, false );
	}

	/**
	 * Backfill the new default backup exclusions (cache, upgrade, .git, common
	 * backup-plugin folders — see Settings_Store::default_backup_excludes())
	 * into any site that already has a stored exclude list, so upgrading the
	 * plugin can't silently drop protection that used to be unconditional and
	 * hardcoded. Runs exactly once, guarded by its own marker rather than
	 * `bulw_db_version` — that version bumps on every future release, and
	 * re-running this would resurrect a row an admin deliberately deleted.
	 */
	private function maybe_seed_backup_excludes() {
		if ( get_option( 'bulw_backup_excludes_seeded' ) ) {
			return;
		}

		$current = array_values( (array) Settings_Store::get( 'backup.exclude_paths', array() ) );
		$merged  = array_values( array_unique( array_merge( $current, Settings_Store::default_backup_excludes() ) ) );

		if ( $merged !== $current ) {
			Settings_Store::save( array( 'backup' => array( 'exclude_paths' => $merged ) ) );
		}
		update_option( 'bulw_backup_excludes_seeded', '1', false );
	}
}
