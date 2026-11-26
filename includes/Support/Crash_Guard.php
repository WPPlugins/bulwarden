<?php
/**
 * Switches off a newly arrived plugin that takes the whole site down.
 *
 * **Why this exists.** In October 2026 two managed sites received a fake
 * "maintenance toolkit" plugin through UpdraftPlus' remote-control channel. Its
 * code fataled on `init`, so every request — the front end, wp-admin, wp-cron
 * and this plugin's own REST routes — answered HTTP 500 for seven and ten
 * hours, until somebody renamed the folder by hand. Nothing on the site could
 * recover: WordPress' own fatal-error handler only pauses the extension for an
 * administrator in recovery mode, never for visitors.
 *
 * **What it does.** A shutdown function, registered when this plugin's main
 * file loads, reads `error_get_last()`. When the request died of a fatal error
 * raised in a file under `WP_PLUGIN_DIR`, and the plugin that file belongs to
 * arrived on this site recently (see `note_arrivals()`), its entries are taken
 * out of `active_plugins` — silently, without running the plugin's own
 * deactivation hook, which is more of the code that just crashed. The next
 * request loads without it.
 *
 * **Only recent arrivals, and that restraint is the design.** A plugin that has
 * run cleanly on a site for weeks and fatals once has met a real problem — an
 * exhausted memory limit, a broken update of something it depends on — and
 * switching it off would turn one failed request into a missing shop. A plugin
 * that arrived an hour ago and fatals has no history to weigh against, and the
 * site was working without it an hour ago. `PROBATION` is that hour, generously.
 *
 * Never throws, and does nothing in a request that did not fatal: it runs at the
 * end of *every* request, so its normal cost is one `error_get_last()`.
 *
 * @package JGMaintenance
 */

namespace JGMaintenance\Support;

defined( 'ABSPATH' ) || exit;

/**
 * Shutdown-time guard against a newly installed plugin that fatals every request.
 */
class Crash_Guard {

	/**
	 * Its own non-autoloaded option, for `Install_Watch`'s reason: a list whose
	 * shorter version must replace the longer, which a deep-merged settings row
	 * cannot hold.
	 */
	const OPTION = 'bulw_crash_guard';

	/** How long after it arrives a plugin can be switched off for crashing. */
	const PROBATION = 7 * DAY_IN_SECONDS;

	/** Events kept, newest first. */
	const MAX_EVENTS = 20;

	/** Characters of the PHP error message kept with an event. */
	const MAX_MESSAGE = 300;

	/** Error types that end the request. */
	const FATAL_TYPES = array( E_ERROR, E_PARSE, E_CORE_ERROR, E_COMPILE_ERROR, E_USER_ERROR, E_RECOVERABLE_ERROR );

	/**
	 * Whether the shutdown function is registered.
	 *
	 * @var bool
	 */
	private static $armed = false;

	/**
	 * Register the shutdown function. Called from the main plugin file, at load.
	 *
	 * @return void
	 */
	public static function arm() {
		if ( self::$armed ) {
			return;
		}
		self::$armed = true;
		register_shutdown_function( array( __CLASS__, 'on_shutdown' ) );
	}

	/**
	 * Remember that these plugin directory entries just arrived.
	 *
	 * Called by `Scan\Install_Watch` for every new entry, whether or not
	 * wordpress.org publishes it: a broken release of a directory plugin takes a
	 * site down as thoroughly as a fake one does.
	 *
	 * @param array $entries Directory entries under WP_PLUGIN_DIR.
	 * @return void
	 */
	public static function note_arrivals( array $entries ) {
		if ( ! $entries ) {
			return;
		}
		$state = self::state();
		$now   = time();
		foreach ( $entries as $entry ) {
			$entry = (string) $entry;
			if ( '' !== $entry && ! isset( $state['probation'][ $entry ] ) ) {
				$state['probation'][ $entry ] = $now;
			}
		}
		self::save( $state );
	}

	/**
	 * The shutdown function.
	 *
	 * @return void
	 */
	public static function on_shutdown() {
		try {
			$error = error_get_last();
			if ( ! is_array( $error ) || ! in_array( (int) $error['type'], self::FATAL_TYPES, true ) ) {
				return;
			}
			self::handle( (string) $error['file'], (int) $error['line'], (string) $error['message'] );
		} catch ( \Throwable $e ) {
			// Nothing to do: the request is already over, and a guard that
			// raised here would only add a second fatal to the log.
			return;
		}
	}

	/**
	 * Decide about one fatal error. Public for the tests.
	 *
	 * @param string $file    File the error was raised in.
	 * @param int    $line    Line.
	 * @param string $message PHP's message.
	 * @param int    $now     Current time (for the tests).
	 * @return array|null The event recorded, or null when nothing was done.
	 */
	public static function handle( $file, $line, $message, $now = null ) {
		$now   = null === $now ? time() : (int) $now;
		$entry = self::entry_for( $file );
		if ( null === $entry ) {
			return null;
		}

		$state   = self::state();
		$arrived = isset( $state['probation'][ $entry ] ) ? (int) $state['probation'][ $entry ] : 0;
		if ( $arrived <= 0 || ( $now - $arrived ) > self::PROBATION ) {
			return null;
		}

		$plugins = self::deactivate_entry( $entry );
		if ( ! $plugins ) {
			// Not active: a fatal during activation itself, which WordPress
			// already answers by not activating it.
			return null;
		}

		$event = array(
			'entry'   => $entry,
			'plugins' => $plugins,
			'at'      => $now,
			'file'    => self::relative( $file ),
			'line'    => $line,
			'message' => self::bounded_message( $message ),
		);

		// Off probation once switched off: if somebody turns it back on, that
		// is a decision, and the guard must not overrule it on the next crash.
		unset( $state['probation'][ $entry ] );
		array_unshift( $state['events'], $event );
		$state['events'] = array_slice( $state['events'], 0, self::MAX_EVENTS );
		self::save( $state );

		Audit_Log::record( Audit_Log::PLUGIN_CRASH_DISABLED, $event );

		return $event;
	}

	/**
	 * Recorded events, newest first, for the health snapshot and the
	 * settings screen.
	 *
	 * @return array
	 */
	public static function events() {
		return self::state()['events'];
	}

	/**
	 * The plugin directory entry a file belongs to, or null when it is not in
	 * one (core, a theme, a must-use plugin) or is this plugin's own.
	 *
	 * Must-use plugins are deliberately out: presence is activation for them,
	 * so switching one off means moving a file, which is a step further than a
	 * shutdown function on somebody else's site should take unasked.
	 *
	 * @param string $file Absolute path.
	 * @return string|null
	 */
	public static function entry_for( $file ) {
		if ( ! defined( 'WP_PLUGIN_DIR' ) || '' === $file ) {
			return null;
		}
		$root = rtrim( str_replace( '\\', '/', WP_PLUGIN_DIR ), '/' ) . '/';
		$file = str_replace( '\\', '/', $file );
		if ( 0 !== strpos( $file, $root ) ) {
			return null;
		}
		$rest  = substr( $file, strlen( $root ) );
		$slash = strpos( $rest, '/' );
		$entry = ( false === $slash ) ? $rest : substr( $rest, 0, $slash );

		$own = defined( 'BULW_PLUGIN_BASENAME' ) ? strtok( BULW_PLUGIN_BASENAME, '/' ) : 'bulwarden';
		if ( '' === $entry || $entry === $own ) {
			return null;
		}
		return $entry;
	}

	/**
	 * Take every active plugin file of one entry out of the active lists.
	 *
	 * Written straight to the options rather than through
	 * `deactivate_plugins()`: that needs wp-admin's includes loaded at shutdown,
	 * and with `$silent` false it would run the crashed plugin's own
	 * deactivation hook.
	 *
	 * @param string $entry Directory entry.
	 * @return array Plugin files removed.
	 */
	private static function deactivate_entry( $entry ) {
		$removed = array();
		$matches = function ( $plugin ) use ( $entry ) {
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
				update_option( 'active_plugins', array_values( $keep ) );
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
	 * A path relative to ABSPATH, the scan findings' privacy posture.
	 *
	 * @param string $file Absolute path.
	 * @return string
	 */
	private static function relative( $file ) {
		$file = str_replace( '\\', '/', (string) $file );
		$base = defined( 'ABSPATH' ) ? rtrim( str_replace( '\\', '/', ABSPATH ), '/' ) . '/' : '';
		if ( '' !== $base && 0 === strpos( $file, $base ) ) {
			return substr( $file, strlen( $base ) );
		}
		return basename( $file );
	}

	/**
	 * The first line of PHP's message, without the absolute paths in it.
	 *
	 * @param string $message PHP's message.
	 * @return string
	 */
	private static function bounded_message( $message ) {
		$first = strtok( (string) $message, "\n" );
		$first = false === $first ? '' : $first;
		if ( defined( 'ABSPATH' ) ) {
			$first = str_replace( array( ABSPATH, str_replace( '\\', '/', ABSPATH ) ), '', $first );
		}
		return function_exists( 'mb_substr' ) ? mb_substr( $first, 0, self::MAX_MESSAGE ) : substr( $first, 0, self::MAX_MESSAGE );
	}

	/**
	 * Stored state, normalised.
	 *
	 * @return array { probation: entry => arrived_at, events: [] }
	 */
	private static function state() {
		$raw = get_option( self::OPTION, array() );
		$raw = is_array( $raw ) ? $raw : array();

		$probation = isset( $raw['probation'] ) && is_array( $raw['probation'] ) ? $raw['probation'] : array();
		$cutoff    = time() - self::PROBATION;
		foreach ( $probation as $entry => $at ) {
			if ( (int) $at < $cutoff ) {
				unset( $probation[ $entry ] );
			}
		}

		return array(
			'probation' => $probation,
			'events'    => isset( $raw['events'] ) && is_array( $raw['events'] ) ? array_values( $raw['events'] ) : array(),
		);
	}

	/**
	 * Write the state.
	 *
	 * @param array $state State.
	 * @return void
	 */
	private static function save( array $state ) {
		update_option( self::OPTION, $state, false );
	}
}
