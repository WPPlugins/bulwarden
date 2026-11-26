<?php
/**
 * Writes, recognises and removes the safe-boot must-use plugin.
 *
 * @package JGMaintenance
 */

namespace JGMaintenance\Support;

defined( 'ABSPATH' ) || exit;

/**
 * Writes, recognises and removes the safe-boot must-use plugin.
 *
 * Lets the hub restore a site whose other plugins fatal on every request.
 *
 * **Why this exists.** The hub's automatic rollback restores the backup taken
 * before an update when the update broke the site. The common broken update is
 * a plugin that fatals while it loads, and then *every* request dies before
 * `rest_api_init`: the signed `POST /jgm/v1/restore` that starts the restore,
 * the progress poll, and each wp-cron tick the restore runs in. `Crash_Guard`
 * deliberately leaves such a plugin alone (it is not a recent arrival), so the
 * rollback could not even start — the end-to-end suite showed it on the stage
 * (`scripts/e2e/tests/test_550_rollback.py`).
 *
 * **What it does.** It writes one small must-use plugin,
 * `wp-content/mu-plugins/bulwarden-safe-boot.php` (`render()`). Must-use plugins
 * load before regular ones, so that file can decide, per request, that
 * WordPress loads no regular plugin except this one — by filtering
 * `active_plugins` for the length of plugin loading only, and taking the filter
 * off again on the first `plugins_loaded` callback. The stored option never
 * changes. It does that for exactly three kinds of request, and only for a
 * restore the hub asked to run this way (`safe_boot: true` in the signed body):
 *
 * 1. the signed `POST /jgm/v1/restore` that carries `safe_boot: true`;
 * 2. the signed `GET /jgm/v1/restore` progress poll while that restore runs;
 * 3. a wp-cron request while it runs — and then wp-cron is also handed only the
 *    restore's own events (`pre_get_ready_cron_jobs`), so another plugin's
 *    one-off event is not consumed by a request in which its handler never
 *    loaded.
 *
 * The REST cases are checked against the request's own HMAC, re-computed in the
 * file from `bulw_settings` exactly as `Client\Auth::verify()` does (contract
 * #1), without spending the nonce: `Auth::authorize()` still runs in full on
 * the route. Without the signature check anyone could switch a site's firewall
 * plugin off for a request of their choosing. Anything unexpected — a missing
 * option, a malformed header, an exception — means the file does nothing and the
 * request loads as it always would.
 *
 * "While the restore runs" is `bulw_safe_boot` (written by `arm()` before the
 * trigger schedules the first tick, valid for `ARM_TTL`) or, from the first
 * tick on, the restore status row's `job.safe_boot` on a non-terminal step
 * touched within the hour. The status row is the one that survives the options
 * table swap (`Restore_Status::after_options_swap()`); the arming option need
 * not.
 *
 * **Never a drop-in, never another plugin's file**, and only this one name.
 * The file carries this plugin's basename and version, so `is_ours()` can tell
 * the file this plugin wrote from anything else of that name: only a
 * byte-identical file is exempt from `Install_Watch` and the census; an older
 * or edited copy is reported like any other must-use plugin until the next
 * `install()` rewrites it. Installed on activation and on every version change,
 * removed on deactivation and uninstall, never written or pruned by a restore
 * (`File_Restorer::protected_paths()`), reported in `/health` as `safe_boot`.
 *
 * **What it does not cover**: the active theme still loads in these requests,
 * so a theme update that fatals on load is not rescued; nor is a broken release
 * of this plugin itself.
 */
class Safe_Boot {

	/** The must-use file's name, directly in `WPMU_PLUGIN_DIR`. */
	const FILE = 'bulwarden-safe-boot.php';

	/** Arming record for a restore about to start: `{at, restore_id}`. Not autoloaded. */
	const OPTION = 'bulw_safe_boot';

	/** Seconds an arming stays valid before the first tick takes over. */
	const ARM_TTL = 900;

	/** Seconds a running restore's status row may go untouched and still count. */
	const LIVE_TTL = 3600;

	/** Line that identifies a file this plugin wrote, whatever its version. */
	const MARKER = 'Plugin Name: Bulwarden safe boot';

	/** Answer ids for the trigger's `safe_boot` field. */
	const ACTIVE        = 'active';
	const NOT_INSTALLED = 'not_installed';
	const NOT_APPLIED   = 'not_applied';
	const OFF           = 'off';

	/**
	 * Absolute path of the must-use file, or '' when there is no must-use folder setting.
	 *
	 * @return string
	 */
	public static function path() {
		if ( ! defined( 'WPMU_PLUGIN_DIR' ) ) {
			return '';
		}
		return rtrim( wp_normalize_path( WPMU_PLUGIN_DIR ), '/' ) . '/' . self::FILE;
	}

	/**
	 * Whether this request was booted with the other plugins left out.
	 *
	 * @return bool
	 */
	public static function active() {
		return defined( 'BULW_SAFE_BOOT' ) && BULW_SAFE_BOOT;
	}

	/**
	 * The trigger's answer: what this request did about a `safe_boot` ask.
	 *
	 * @param bool $requested Whether the hub asked for it.
	 * @return string One of the answer ids.
	 */
	public static function answer( $requested ) {
		if ( ! $requested ) {
			return self::OFF;
		}
		if ( self::active() ) {
			return self::ACTIVE;
		}
		return self::is_ours( self::path() ) ? self::NOT_APPLIED : self::NOT_INSTALLED;
	}

	/**
	 * Write (or rewrite) the must-use file. Never throws.
	 *
	 * @return bool Whether the file on disk is now the current one.
	 */
	public static function install() {
		try {
			$path = self::path();
			if ( '' === $path ) {
				return false;
			}
			if ( self::is_ours( $path ) ) {
				return true;
			}
			if ( file_exists( $path ) && ! self::wrote( $path ) ) {
				return false; // Somebody else's file of that name: left alone.
			}
			$dir = dirname( $path );
			if ( ! is_dir( $dir ) && ! wp_mkdir_p( $dir ) ) {
				return false;
			}
			// Written beside and renamed over, so no request ever includes half a file.
			$tmp = $dir . '/.' . self::FILE . '.' . wp_generate_password( 8, false, false );
			if ( false === @file_put_contents( $tmp, self::render() ) ) { // phpcs:ignore WordPress.PHP.NoSilencedErrors.Discouraged, WordPress.WP.AlternativeFunctions.file_system_operations_file_put_contents -- written before WP_Filesystem is available on activation, and a failure is reported in /health rather than raised.
				return false;
			}
			if ( ! @rename( $tmp, $path ) ) { // phpcs:ignore WordPress.PHP.NoSilencedErrors.Discouraged, WordPress.WP.AlternativeFunctions.rename_rename
				@unlink( $tmp ); // phpcs:ignore WordPress.PHP.NoSilencedErrors.Discouraged, WordPress.WP.AlternativeFunctions.unlink_unlink
				return false;
			}
			return self::is_ours( $path );
		} catch ( \Throwable $e ) {
			return false;
		}
	}

	/**
	 * Remove the must-use file — only one this plugin wrote. Never throws.
	 *
	 * @return void
	 */
	public static function remove() {
		try {
			$path = self::path();
			if ( '' !== $path && is_file( $path ) && self::wrote( $path ) ) {
				@unlink( $path ); // phpcs:ignore WordPress.PHP.NoSilencedErrors.Discouraged, WordPress.WP.AlternativeFunctions.unlink_unlink
			}
			delete_option( self::OPTION );
		} catch ( \Throwable $e ) {
			return;
		}
	}

	/**
	 * Whether a file is exactly the one this build would write.
	 *
	 * @param string $path Absolute path.
	 * @return bool
	 */
	public static function is_ours( $path ) {
		if ( '' === (string) $path || ! is_file( $path ) || ! is_readable( $path ) ) {
			return false;
		}
		$contents = @file_get_contents( $path ); // phpcs:ignore WordPress.PHP.NoSilencedErrors.Discouraged, WordPress.WP.AlternativeFunctions.file_get_contents_file_get_contents
		return is_string( $contents ) && hash_equals( self::render(), $contents );
	}

	/**
	 * Whether a file carries this plugin's marker (any version of it).
	 *
	 * @param string $path Absolute path.
	 * @return bool
	 */
	private static function wrote( $path ) {
		$head = @file_get_contents( $path, false, null, 0, 512 ); // phpcs:ignore WordPress.PHP.NoSilencedErrors.Discouraged, WordPress.WP.AlternativeFunctions.file_get_contents_file_get_contents
		return is_string( $head ) && false !== strpos( $head, self::MARKER );
	}

	/**
	 * The `/health` block: `{installed, current}`. Absent on older agents.
	 *
	 * @return array
	 */
	public static function health() {
		$path = self::path();
		return array(
			'installed' => '' !== $path && is_file( $path ) && self::wrote( $path ),
			'current'   => self::is_ours( $path ),
		);
	}

	/**
	 * Mark a restore as one to run with the other plugins left out, before its
	 * first tick is scheduled.
	 *
	 * @param int $restore_id The hub's restore id.
	 * @return void
	 */
	public static function arm( $restore_id ) {
		update_option(
			self::OPTION,
			array(
				'at'         => time(),
				'restore_id' => (int) $restore_id,
			),
			false
		);
	}

	/**
	 * Whether a restore was armed and the arming is still fresh.
	 *
	 * @return bool
	 */
	public static function armed() {
		$armed = get_option( self::OPTION );
		return is_array( $armed ) && isset( $armed['at'] ) && ( time() - (int) $armed['at'] ) < self::ARM_TTL;
	}

	/**
	 * Drop the arming record (the first tick has copied it into the job).
	 *
	 * @return void
	 */
	public static function disarm() {
		delete_option( self::OPTION );
	}

	/**
	 * The must-use file's source.
	 *
	 * Self-contained on purpose: it runs before this plugin is loaded (and in the
	 * very requests where it may not be), so it may use WordPress core and
	 * nothing of ours. Every value it needs is written into it here.
	 *
	 * @return string
	 */
	public static function render() {
		$values = array(
			'{{VERSION}}'  => defined( 'BULW_VERSION' ) ? BULW_VERSION : '0',
			'{{BASENAME}}' => var_export( defined( 'BULW_PLUGIN_BASENAME' ) ? BULW_PLUGIN_BASENAME : 'bulwarden/bulwarden.php', true ), // phpcs:ignore WordPress.PHP.DevelopmentFunctions.error_log_var_export -- writes a PHP literal into generated code, never output.
			'{{ROUTE}}'    => var_export( '/' . ( defined( 'BULW_REST_NAMESPACE' ) ? BULW_REST_NAMESPACE : 'jgm/v1' ) . '/restore', true ), // phpcs:ignore WordPress.PHP.DevelopmentFunctions.error_log_var_export -- as above.
			'{{OPTION}}'   => var_export( self::OPTION, true ), // phpcs:ignore WordPress.PHP.DevelopmentFunctions.error_log_var_export -- as above.
			'{{ARM_TTL}}'  => (string) (int) self::ARM_TTL,
			'{{LIVE_TTL}}' => (string) (int) self::LIVE_TTL,
		);
		return strtr( self::TEMPLATE, $values );
	}

	/**
	 * The file `render()` fills in. Kept as one literal so what reaches the
	 * site is reviewable in one place.
	 */
	const TEMPLATE = <<<'PHP'
<?php
/**
 * Plugin Name: Bulwarden safe boot
 * Description: Written by the Bulwarden plugin, removed when it is deactivated. While the Bulwarden hub restores this site, its signed restore requests and the restore's own scheduled steps load no plugin but Bulwarden, so a plugin that fails on every request cannot stop the restore. Every other request is untouched.
 * Version: {{VERSION}}
 *
 * @package JGMaintenance
 */

defined( 'ABSPATH' ) || exit;

if ( ! function_exists( 'bulw_safe_boot_applies' ) ) {

	/**
	 * Whether this request is one of the restore's own.
	 *
	 * @return bool
	 */
	function bulw_safe_boot_applies() {
		try {
			if ( defined( 'WP_CLI' ) && WP_CLI ) {
				return false;
			}
			if ( defined( 'DOING_CRON' ) && DOING_CRON ) {
				return bulw_safe_boot_live();
			}
			if ( ! empty( $_SERVER['HTTP_X_HTTP_METHOD_OVERRIDE'] ) ) {
				return false;
			}
			$query = isset( $_GET ) ? (array) wp_unslash( $_GET ) : array(); // phpcs:ignore WordPress.Security.NonceVerification.Recommended -- authenticated by its HMAC below.
			$route = bulw_safe_boot_route( $query );
			unset( $query['rest_route'] );
			if ( {{ROUTE}} !== $route || ! empty( $query ) ) {
				return false;
			}
			$method = isset( $_SERVER['REQUEST_METHOD'] ) ? strtoupper( (string) wp_unslash( $_SERVER['REQUEST_METHOD'] ) ) : 'GET'; // phpcs:ignore WordPress.Security.ValidatedSanitizedInput.InputNotSanitized -- compared with two literals.
			$body   = '';
			if ( 'POST' === $method ) {
				$body = class_exists( 'WP_REST_Server' ) ? (string) WP_REST_Server::get_raw_data() : '';
				$data = json_decode( $body, true );
				if ( ! is_array( $data ) || empty( $data['safe_boot'] ) ) {
					return false;
				}
			} elseif ( 'GET' !== $method || ! bulw_safe_boot_live() ) {
				return false;
			}
			return bulw_safe_boot_signed( $method, $route, $body );
		} catch ( \Throwable $e ) {
			return false;
		}
	}

	/**
	 * The REST route this request addresses, as the REST server will see it.
	 *
	 * @param array $query Query parameters.
	 * @return string
	 */
	function bulw_safe_boot_route( array $query ) {
		if ( isset( $query['rest_route'] ) ) {
			$route = (string) $query['rest_route'];
		} else {
			$path = isset( $_SERVER['REQUEST_URI'] ) ? (string) wp_parse_url( (string) wp_unslash( $_SERVER['REQUEST_URI'] ), PHP_URL_PATH ) : ''; // phpcs:ignore WordPress.Security.ValidatedSanitizedInput.InputNotSanitized -- compared with one literal.
			$at   = strpos( $path, '/wp-json/' );
			if ( false === $at ) {
				return '';
			}
			$route = rawurldecode( substr( $path, $at + strlen( '/wp-json' ) ) );
		}
		return '/' . trim( $route, '/' );
	}

	/**
	 * Whether a restore the hub asked to run this way is in progress.
	 *
	 * @return bool
	 */
	function bulw_safe_boot_live() {
		$armed = get_option( {{OPTION}} );
		if ( is_array( $armed ) && isset( $armed['at'] ) && ( time() - (int) $armed['at'] ) < {{ARM_TTL}} ) {
			return true;
		}
		$status = get_option( 'bulw_restore_status' );
		if ( ! is_array( $status ) || empty( $status['job']['safe_boot'] ) ) {
			return false;
		}
		$step = isset( $status['step'] ) ? (string) $status['step'] : '';
		if ( 'done' === $step || 'failed' === $step ) {
			return false;
		}
		return ( time() - ( isset( $status['updated_at'] ) ? (int) $status['updated_at'] : 0 ) ) < {{LIVE_TTL}};
	}

	/**
	 * The hub's signature check (contract #1), without spending the nonce.
	 *
	 * @param string $method HTTP method.
	 * @param string $route  Full route.
	 * @param string $body   Raw body.
	 * @return bool
	 */
	function bulw_safe_boot_signed( $method, $route, $body ) {
		$settings = get_option( 'bulw_settings' );
		$client   = ( is_array( $settings ) && isset( $settings['client'] ) && is_array( $settings['client'] ) ) ? $settings['client'] : array();
		$key      = isset( $client['api_key'] ) ? (string) $client['api_key'] : '';
		$secret   = isset( $client['secret'] ) ? (string) $client['secret'] : '';
		if ( '' === $key || '' === $secret ) {
			return false;
		}
		$given = array();
		foreach ( array( 'KEY', 'TIMESTAMP', 'NONCE', 'SIGNATURE' ) as $name ) {
			$given[ $name ] = isset( $_SERVER[ 'HTTP_X_JGM_' . $name ] ) ? (string) wp_unslash( $_SERVER[ 'HTTP_X_JGM_' . $name ] ) : ''; // phpcs:ignore WordPress.Security.ValidatedSanitizedInput.InputNotSanitized -- compared against an HMAC, never stored or echoed.
		}
		$timestamp = (int) $given['TIMESTAMP'];
		if ( ! $timestamp || '' === $given['SIGNATURE'] || 1 !== preg_match( '/\A[a-f0-9]{32}\z/', $given['NONCE'] ) ) {
			return false;
		}
		if ( ! hash_equals( $key, $given['KEY'] ) || abs( time() - $timestamp ) > 300 ) {
			return false;
		}
		$canonical = sprintf( "%s\n%s\n%d\n%s\n%s", strtoupper( $method ), $route, $timestamp, $given['NONCE'], $body );
		return hash_equals( hash_hmac( 'sha256', $canonical, $secret ), $given['SIGNATURE'] );
	}

	/**
	 * Only the restore's own events, for a wp-cron request in safe boot.
	 *
	 * @param mixed $pre Null, or what an earlier filter decided.
	 * @return array
	 */
	function bulw_safe_boot_ready_jobs( $pre ) {
		$crons = function_exists( '_get_cron_array' ) ? _get_cron_array() : array();
		$out   = array();
		$now   = microtime( true );
		foreach ( (array) $crons as $timestamp => $hooks ) {
			if ( $timestamp > $now || ! is_array( $hooks ) ) {
				continue;
			}
			foreach ( array( 'bulw_run_restore', 'bulw_resume_restore' ) as $hook ) {
				if ( isset( $hooks[ $hook ] ) ) {
					$out[ $timestamp ][ $hook ] = $hooks[ $hook ];
				}
			}
		}
		return $out;
	}

	if ( bulw_safe_boot_applies() ) {
		define( 'BULW_SAFE_BOOT', true );

		$bulw_safe_boot_only = function ( $plugins ) {
			return is_array( $plugins ) ? array_values( array_intersect( $plugins, array( {{BASENAME}} ) ) ) : $plugins;
		};
		$bulw_safe_boot_only_network = function ( $plugins ) {
			return is_array( $plugins ) ? array_intersect_key( $plugins, array( {{BASENAME}} => true ) ) : $plugins;
		};
		add_filter( 'option_active_plugins', $bulw_safe_boot_only, PHP_INT_MAX );
		add_filter( 'site_option_active_sitewide_plugins', $bulw_safe_boot_only_network, PHP_INT_MAX );

		// Only while plugins load: from here on every read is the stored list, so
		// nothing that writes `active_plugins` later in the request writes the
		// shortened one back.
		add_action(
			'plugins_loaded',
			function () use ( $bulw_safe_boot_only, $bulw_safe_boot_only_network ) {
				remove_filter( 'option_active_plugins', $bulw_safe_boot_only, PHP_INT_MAX );
				remove_filter( 'site_option_active_sitewide_plugins', $bulw_safe_boot_only_network, PHP_INT_MAX );
			},
			PHP_INT_MIN
		);

		if ( defined( 'DOING_CRON' ) && DOING_CRON ) {
			add_filter( 'pre_get_ready_cron_jobs', 'bulw_safe_boot_ready_jobs', PHP_INT_MAX );
		}
	}
}

PHP;
}
