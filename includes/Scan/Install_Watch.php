<?php
/**
 * Notices a plugin that appeared on this site without wordpress.org having
 * published it, and starts a malware scan the moment one does.
 *
 * **Why this is on the site and not on the hub.** The hub already spots the
 * same thing — the health snapshot carries `from_wporg` per plugin and the hub
 * alerts on a new one — but it only learns of it when it next polls, which is
 * hourly by default. That is the right cadence for telling somebody; it is the
 * wrong one for looking. A fake plugin is at its most findable in the
 * minutes after it lands, before it has had a cron tick to write itself
 * somewhere else, and the site is the only party present at that moment. So the
 * *judgement* stays the hub's — it holds the agency's acknowledgements, and it
 * is what an operator reads — and only the *reflex* lives here.
 *
 * **What "unrecognised" means is the hub's definition, not a new one.**
 * `Client\Health_Collector::wporg_known()` answers "does wordpress.org publish
 * this?" for the inventory the hub's own foreign-plugin alert reads, and this
 * asks that same function the same question. Two rules would mean a site
 * scanning itself over a plugin the hub goes on describing as fine, with
 * nothing on either page to explain the disagreement.
 *
 * **A premium plugin an agency installed on purpose lands here too**, and that
 * is deliberate rather than tolerated: nothing on the site can tell an
 * administrator side-loading ACF Pro from malware writing the same bytes, and
 * the difference between the two is a fact only the hub holds. What this
 * feature does about it is a *scan*, which is read-only, costs a few minutes of
 * the site's own cron, and accuses nobody — so being wrong about it is cheap in
 * exactly the way that blocking or quarantining would not be.
 *
 * **Two rules keep it quiet.** The first check on a site records what is there
 * and reports none of it — a fresh install would otherwise report the whole
 * plugins folder as an arrival — and the baseline only moves forward once the
 * hub has actually accepted the scan, so a hub outage postpones a scan instead
 * of losing it.
 *
 * @package JGMaintenance
 */

namespace JGMaintenance\Scan;

use JGMaintenance\Client\Health_Collector;
use JGMaintenance\Support\Audit_Log;
use JGMaintenance\Support\Crash_Guard;
use JGMaintenance\Support\Plugin_Hold;
use JGMaintenance\Support\Plugin_Lock;
use JGMaintenance\Support\Settings_Store;

defined( 'ABSPATH' ) || exit;

/**
 * Watches the plugin directories and triggers a scan when something
 * wordpress.org does not publish appears in one.
 */
class Install_Watch {

	/**
	 * Option holding the last-seen directory entries.
	 *
	 * Its own option rather than a key in `bulw_settings`, for `Scan_Store`'s
	 * reason: that store is deep-merged configuration, and this is a list whose
	 * *shorter* version has to replace the longer one — a merged baseline would
	 * remember a plugin that has been deleted and never see it arrive again.
	 */
	const OPTION = 'bulw_install_watch';

	/** Recurring sweep — the backstop for a site nobody is logged in to. */
	const CRON_HOOK = 'bulw_install_watch';

	/**
	 * One-shot hook used to move a hub call off a page load.
	 *
	 * Its own hook rather than a single event on `CRON_HOOK`, because
	 * `wp_schedule_single_event()` refuses an event within ten minutes of an
	 * existing one for the same hook and arguments — against a five-minute
	 * sweep that refusal would be the normal answer, and "instantly" would
	 * quietly become "within five minutes".
	 */
	const NOW_HOOK = 'bulw_install_watch_now';

	/** Name of the interval registered for the sweep. */
	const SCHEDULE = 'bulw_five_minutes';

	/** Its length. */
	const INTERVAL = 300;

	/** The reason reported to the hub with the scan request. */
	const REASON = 'foreign_plugin';

	/**
	 * Most arrivals reported with one request. A restore or a migration can
	 * bring a hundred plugins in at once; the hub is being told *why* a scan is
	 * running, and the first twenty names say that as well as all of them would.
	 */
	const MAX_ITEMS = 20;

	/** How long to leave the hub alone after a failed request. */
	const RETRY_INTERVAL = 900;

	/**
	 * Register the sweep, and the three moments a site learns of an install
	 * without waiting for it.
	 *
	 * `upgrader_process_complete` and `activated_plugin` are the two an
	 * administrator produces; neither fires for a plugin dropped in over FTP or
	 * written by something already running on the site, which is the case the
	 * sweep and `admin_init` exist for.
	 *
	 * @return void
	 */
	public static function init() {
		add_filter( 'cron_schedules', array( __CLASS__, 'add_schedule' ) ); // phpcs:ignore WordPress.WP.CronInterval.ChangeDetected -- the sweep is a directory listing of wp-content/plugins, not a job.
		add_action( self::CRON_HOOK, array( __CLASS__, 'check' ) );
		add_action( self::NOW_HOOK, array( __CLASS__, 'check' ) );

		add_action( 'admin_init', array( __CLASS__, 'observe' ) );
		add_action( 'upgrader_process_complete', array( __CLASS__, 'observe' ) );
		add_action( 'activated_plugin', array( __CLASS__, 'observe' ) );
	}

	/**
	 * Register the sweep's interval.
	 *
	 * @param array $schedules Schedules registered so far.
	 * @return array
	 */
	public static function add_schedule( $schedules ) {
		if ( ! is_array( $schedules ) ) {
			$schedules = array();
		}
		$schedules[ self::SCHEDULE ] = array(
			'interval' => self::INTERVAL,
			'display'  => __( 'Every five minutes', 'bulwarden' ),
		);
		return $schedules;
	}

	/**
	 * The full check, hub call included. Registered on the two cron hooks.
	 *
	 * @param mixed $context Unused; the hooks pass their own arguments.
	 * @return array Outcome, for the tests and for a caller that wants to log it.
	 */
	public static function check( $context = null ) { // phpcs:ignore Generic.CodeAnalysis.UnusedFunctionParameter
		unset( $context );
		return self::run( true );
	}

	/**
	 * The page-load path: look, and hand any hub call to cron.
	 *
	 * A signed request to the hub is a network round trip with a 20-second
	 * timeout, and somebody's admin screen is not the place to spend it — least
	 * of all the screen of the administrator who just pressed *Install now*.
	 * Detection is a directory listing, so it stays here; the call that follows
	 * it is scheduled for immediately and spawned, which on a site with working
	 * cron is a second or two later.
	 *
	 * @param mixed $context Unused; the hooks pass their own arguments.
	 * @return array Outcome.
	 */
	public static function observe( $context = null ) { // phpcs:ignore Generic.CodeAnalysis.UnusedFunctionParameter
		unset( $context );

		// Every admin heartbeat is an `admin_init`, and there is nothing to see
		// in one. The installer's own AJAX route is not missed by skipping
		// them: it ends in `upgrader_process_complete`, which is hooked above.
		if ( function_exists( 'wp_doing_ajax' ) && wp_doing_ajax() ) {
			return array( 'skipped' => 'ajax' );
		}
		return self::run( false );
	}

	/**
	 * Record what is installed now without reporting any of it.
	 *
	 * @return void
	 */
	public static function baseline() {
		self::store( self::plugin_entries(), self::mu_entries(), 0 );
	}

	/**
	 * Compare the plugin directories against the last look, and act on what is
	 * new.
	 *
	 * Never throws: this runs on `admin_init`, and a watcher that could fatal
	 * would take the dashboard of every site it is installed on with it — the
	 * same reasoning as `Plugin::safe_init()`.
	 *
	 * @param bool $may_call_hub Whether this context may make the hub request.
	 * @return array Outcome.
	 */
	private static function run( $may_call_hub ) {
		try {
			return self::examine( $may_call_hub );
		} catch ( \Throwable $e ) {
			return array( 'error' => $e->getMessage() );
		}
	}

	/**
	 * The body of `run()`.
	 *
	 * @param bool $may_call_hub Whether this context may make the hub request.
	 * @return array Outcome.
	 */
	private static function examine( $may_call_hub ) {
		$plugins = self::plugin_entries();
		$mu      = self::mu_entries();
		$known   = self::stored();

		// First look on this site — at activation, or after somebody cleared the
		// options table. Everything installed is "new" here and none of it
		// arrived while we were watching, so record it and report nothing. The
		// hub covers this moment from its own side: a site connecting for the
		// first time is scanned as part of its first run.
		if ( null === $known ) {
			self::store( $plugins, $mu, 0 );
			return array( 'baselined' => count( $plugins ) + count( $mu ) );
		}

		$new_plugins = array_values( array_diff( $plugins, $known['plugins'] ) );
		$new_mu      = array_values( array_diff( $mu, $known['mu'] ) );

		// Recorded before any of the early returns below, and in this request:
		// a plugin that fatals every request also fatals the cron run a
		// deferred step would have waited for.
		if ( $new_plugins && class_exists( Crash_Guard::class ) ) {
			Crash_Guard::note_arrivals( $new_plugins );
		}

		// Arrivals while the agency has the lock open are theirs: remembered
		// now, in the request that installed them, so the hold does not take
		// them on the first look after the window closes (the baseline may not
		// move until the hub has accepted the scan request).
		if ( ( $new_plugins || $new_mu ) && method_exists( Plugin_Lock::class, 'admit' ) ) {
			Plugin_Lock::admit( $new_plugins, $new_mu );
		}

		if ( ! $new_plugins && ! $new_mu ) {
			// Nothing arrived, but something may have *gone*. Record that, so a
			// plugin deleted today and re-installed next week is seen as the
			// arrival it is rather than as a name we still remember. A failed
			// attempt is cleared here too: whatever it was about is no longer on
			// the site, so there is nothing left to retry and the next real
			// arrival must not inherit its back-off.
			if ( $plugins !== $known['plugins'] || $mu !== $known['mu'] || $known['attempted_at'] > 0 ) {
				self::store( $plugins, $mu, 0 );
			}
			return array( 'new' => 0 );
		}

		// A previous look found something and could not report it. Back off
		// before judging anything: `suspects()` is the one path here that talks
		// to wordpress.org, and a hub that is down for a day must not turn into
		// a request to api.wordpress.org every five minutes. `attempted_at` is
		// zeroed by every successful store, so this is only ever reachable
		// after a failure.
		if ( $known['attempted_at'] > 0 && ( time() - $known['attempted_at'] ) < self::RETRY_INTERVAL ) {
			return array( 'deferred' => 'backoff' );
		}

		$suspects = self::suspects( $new_plugins, $new_mu );

		// Everything that arrived is published by wordpress.org: an ordinary
		// install from the directory, or an update that replaced a folder.
		// Nothing to say.
		if ( ! $suspects ) {
			self::store( $plugins, $mu, 0 );
			return array( 'new' => count( $new_plugins ) + count( $new_mu ) );
		}

		// Hold the arrivals the instant they are found, if the agency's policy
		// says to — deactivate them before they run a second request, which is
		// what prevents the downtime a crashing one causes and stops a malicious
		// one executing again. Done here, before every early return below and in
		// whichever request first saw the arrival (a page load included), because
		// a plugin that fatals on load fatals the cron tick a deferred hold would
		// wait for. The scan still runs and judges the files where they sit; the
		// hub decides, from its verdict, whether to release or quarantine.
		if ( class_exists( Plugin_Hold::class ) ) {
			Plugin_Hold::hold( $suspects );
		}

		// Under the `lock` policy, a new *must-use* plugin cannot be held — it
		// has no active_plugins entry to switch off — so it is moved out of the
		// mu-plugins directory instead. `quarantine_mu()` is a no-op unless the
		// policy is `lock`. `$new_mu` is every mu file that appeared since the
		// baseline, which is exactly the set lock forbids.
		if ( $new_mu && class_exists( Plugin_Lock::class ) ) {
			Plugin_Lock::quarantine_mu( $new_mu );
		}

		// No hub to report to. Record the arrival anyway rather than holding on
		// to it: a site paired later is scanned as part of its first run, and a
		// baseline kept deliberately stale would turn that pairing into a
		// stampede of "unrecognised plugin" scans for folders that have been
		// there for months.
		if ( ! self::is_paired() ) {
			self::store( $plugins, $mu, 0 );
			return array( 'unpaired' => count( $suspects ) );
		}

		// A scan is already walking this site. Triggering another would
		// supersede it — `Scan_Manager::schedule()` clears the cursor — and
		// leave the hub with a row that never reports. The baseline stays where
		// it is, so the next sweep finds the same arrivals again.
		if ( is_array( Scan_Store::get_state() ) ) {
			return array( 'deferred' => 'scan_running' );
		}

		if ( ! $may_call_hub ) {
			self::schedule_now();
			return array( 'deferred' => 'cron' );
		}

		$started = Scan_Reporter::start_via_hub( self::REASON, $suspects );

		if ( is_wp_error( $started ) ) {
			// The baseline deliberately does *not* move: the arrival is still
			// unreported, and the next sweep has to find it again. Only the
			// attempt is recorded, which is what keeps a hub outage from
			// meaning one request per sweep for as long as it lasts.
			self::store( $known['plugins'], $known['mu'], time() );
			Audit_Log::record(
				Audit_Log::SCAN_FAILED,
				array(
					'source' => 'install_watch',
					'error'  => $started->get_error_message(),
				)
			);
			return array( 'failed' => $started->get_error_message() );
		}

		self::store( $plugins, $mu, 0 );
		Audit_Log::record(
			Audit_Log::SCAN_TRIGGERED,
			array(
				'source'  => 'install_watch',
				'reason'  => self::REASON,
				'plugins' => array_column( $suspects, 'file' ),
			)
		);

		return array( 'triggered' => $suspects );
	}

	/**
	 * Which of the arrivals wordpress.org does not publish.
	 *
	 * The wordpress.org question is asked of a *fresh* transient: a plugin
	 * installed a second ago appears in no answer wordpress.org has given yet,
	 * and reading the stale list would report every ordinary install from the
	 * directory as unrecognised. `wp_update_plugins()` refreshes unconditionally
	 * when the installed list has changed, which is exactly the case here, and
	 * this is the only path that reaches it — the sweep's usual answer is
	 * "nothing arrived", which costs a directory listing and no network at all.
	 *
	 * The installed list is read from disk rather than out of the object cache,
	 * for `Plugin_Census`' reason: the cache is the first thing a plugin that
	 * wants to hide itself writes to, and this is a question about the disk.
	 *
	 * A directory entry that turns out to hold no plugin at all is not reported.
	 * WordPress does not run it, so nothing was installed — junk left by an
	 * unzip belongs to `Support\Residue_Scanner`, and a plugin whose header was
	 * deleted to keep it off the Plugins screen is already `Plugin_Census`'
	 * `plugin_hidden`.
	 *
	 * @param array $new_plugins New entries in the plugins directory.
	 * @param array $new_mu      New files in the must-use directory.
	 * @return array List of { kind, file, name, version }.
	 */
	private static function suspects( array $new_plugins, array $new_mu ) {
		$out = array();

		if ( $new_plugins ) {
			require_once ABSPATH . 'wp-admin/includes/plugin.php';
			require_once ABSPATH . 'wp-admin/includes/update.php';

			wp_update_plugins();
			$published = Health_Collector::wporg_known( 'update_plugins' );

			wp_cache_delete( 'plugins', 'plugins' );
			foreach ( get_plugins() as $file => $data ) {
				$file  = (string) $file;
				$slash = strpos( $file, '/' );
				// `akismet/akismet.php` belongs to the entry `akismet`; a
				// single-file plugin `hello.php` is its own entry.
				$entry = ( false === $slash ) ? $file : substr( $file, 0, $slash );

				if ( ! in_array( $entry, $new_plugins, true ) ) {
					continue;
				}
				if ( in_array( $file, $published, true ) ) {
					continue;
				}

				$out[] = array(
					'kind'    => 'plugin',
					'file'    => $file,
					'name'    => isset( $data['Name'] ) ? (string) $data['Name'] : '',
					'version' => isset( $data['Version'] ) ? (string) $data['Version'] : '',
				);
			}
		}

		// Must-use plugins are never published by wordpress.org and nothing
		// activates them: the file being there is the whole of their
		// installation, and that is what makes the directory the favourite place
		// to leave planted code. So every arrival in it counts, with no
		// marketplace question to ask about it.
		if ( $new_mu ) {
			foreach ( Plugin_Census::mu_plugins() as $entry ) {
				if ( ! in_array( $entry['file'], $new_mu, true ) ) {
					continue;
				}
				$out[] = array(
					'kind'    => 'mu-plugin',
					'file'    => (string) $entry['file'],
					'name'    => (string) $entry['name'],
					'version' => (string) $entry['version'],
				);
			}
		}

		return array_slice( $out, 0, self::MAX_ITEMS );
	}

	/**
	 * Queue an immediate run of the full check.
	 *
	 * @return void
	 */
	private static function schedule_now() {
		if ( ! wp_next_scheduled( self::NOW_HOOK ) ) {
			wp_schedule_single_event( time(), self::NOW_HOOK );
		}
		spawn_cron();
	}

	/**
	 * The entries of the plugins directory, sorted.
	 *
	 * Directory entries rather than `get_plugins()` keys, because the question
	 * this half asks is "did something appear", which a folder answers before
	 * anything has parsed a header — and because reading it costs one directory
	 * listing, which is what makes running this on `admin_init` reasonable.
	 *
	 * @return array
	 */
	private static function plugin_entries() {
		return defined( 'WP_PLUGIN_DIR' ) ? self::entries( WP_PLUGIN_DIR ) : array();
	}

	/**
	 * The must-use plugin files WordPress would include, sorted.
	 *
	 * `Plugin_Census::mu_loaded()` rather than a listing of our own: what counts
	 * as a must-use plugin is "what core `include_once`s", and two answers to
	 * that would eventually disagree — this one about an arrival, the census
	 * about whether the same file is hidden.
	 *
	 * @return array
	 */
	private static function mu_entries() {
		if ( ! defined( 'WPMU_PLUGIN_DIR' ) || ! is_dir( WPMU_PLUGIN_DIR ) ) {
			return array();
		}
		$root    = wp_normalize_path( untrailingslashit( WPMU_PLUGIN_DIR ) );
		$entries = Plugin_Census::mu_loaded( $root );
		// The safe-boot file this build wrote is not an arrival — but only a
		// byte-identical one: anything else of that name is watched like any
		// other must-use plugin (Support\Safe_Boot::is_ours()).
		if ( class_exists( \JGMaintenance\Support\Safe_Boot::class ) ) {
			$own = \JGMaintenance\Support\Safe_Boot::FILE;
			if ( in_array( $own, $entries, true ) && \JGMaintenance\Support\Safe_Boot::is_ours( $root . '/' . $own ) ) {
				$entries = array_values( array_diff( $entries, array( $own ) ) );
			}
		}
		return $entries;
	}

	/**
	 * Sorted names of everything directly inside a directory.
	 *
	 * @param string $dir Absolute path.
	 * @return array
	 */
	private static function entries( $dir ) {
		$out    = array();
		$handle = @opendir( $dir ); // phpcs:ignore WordPress.PHP.NoSilencedErrors.Discouraged, WordPress.WP.AlternativeFunctions.directory_opendir
		if ( ! $handle ) {
			return $out;
		}
		while ( false !== ( $entry = readdir( $handle ) ) ) { // phpcs:ignore WordPress.CodeAnalysis.AssignmentInCondition.FoundInWhileCondition, Generic.CodeAnalysis.AssignmentInCondition.FoundInWhileCondition, WordPress.WP.AlternativeFunctions.directory_readdir
			if ( '.' !== $entry && '..' !== $entry ) {
				$out[] = $entry;
			}
		}
		closedir( $handle ); // phpcs:ignore WordPress.WP.AlternativeFunctions.directory_closedir

		sort( $out );
		return $out;
	}

	/**
	 * The stored baseline, or null when this site has never been looked at.
	 *
	 * @return array|null { plugins[], mu[], checked_at, attempted_at }
	 */
	private static function stored() {
		$stored = is_multisite() ? get_site_option( self::OPTION ) : get_option( self::OPTION );
		if ( ! is_array( $stored ) || ! isset( $stored['plugins'] ) || ! is_array( $stored['plugins'] ) ) {
			return null;
		}
		return array(
			'plugins'      => array_values( $stored['plugins'] ),
			'mu'           => isset( $stored['mu'] ) && is_array( $stored['mu'] ) ? array_values( $stored['mu'] ) : array(),
			'checked_at'   => isset( $stored['checked_at'] ) ? (int) $stored['checked_at'] : 0,
			'attempted_at' => isset( $stored['attempted_at'] ) ? (int) $stored['attempted_at'] : 0,
		);
	}

	/**
	 * Write the baseline.
	 *
	 * Network-wide on a multisite, because the two directories it describes are
	 * network-wide: one plugins folder is shared by every site on the network,
	 * and a per-site baseline would have each of them discover the same arrival
	 * separately and ask for its own scan of the same files.
	 *
	 * @param array $plugins      Plugin directory entries.
	 * @param array $mu           Must-use files.
	 * @param int   $attempted_at Timestamp of a failed hub request, or 0.
	 * @return void
	 */
	private static function store( array $plugins, array $mu, $attempted_at ) {
		$value = array(
			'plugins'      => array_values( $plugins ),
			'mu'           => array_values( $mu ),
			'checked_at'   => time(),
			'attempted_at' => (int) $attempted_at,
		);

		if ( is_multisite() ) {
			update_site_option( self::OPTION, $value );
			return;
		}
		update_option( self::OPTION, $value, false );
	}

	/**
	 * Whether this site has a hub to ask for a scan slot.
	 *
	 * @return bool
	 */
	private static function is_paired() {
		return '' !== (string) Settings_Store::get( 'client.hub_url', '' )
			&& '' !== (string) Settings_Store::get( 'client.api_key', '' )
			&& '' !== (string) Settings_Store::get( 'client.secret', '' );
	}
}
