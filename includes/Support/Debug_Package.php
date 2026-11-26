<?php
/**
 * Builds the debug package payload.
 *
 * @package JGMaintenance
 */

namespace JGMaintenance\Support;

use JGMaintenance\Backup\Backup_Status;
use JGMaintenance\Client\Agent_Status;
use JGMaintenance\Client\Maintenance_State;
use JGMaintenance\Client\Php_Info;
use JGMaintenance\Restore\Restore_Status;
use JGMaintenance\Scan\Plugin_Census;
use JGMaintenance\Scan\Scan_Store;

defined( 'ABSPATH' ) || exit;

/**
 * Builds the debug package payload.
 *
 * Everything an operator asks for first when a backup, restore or update keeps
 * failing on a site — `POST /jgm/v1/debug {sections}` (1.52.0, contract #21).
 *
 * The hub sees a failed job as one line ("the site stopped answering during the
 * upload", "the restore failed at step import_db"). Working out *why* means the
 * same handful of questions every time: which PHP, which limits, which plugins,
 * is wp-cron running, can the site reach itself and the hub, what does
 * `debug.log` say, what did the last backup's own log say. Each answer exists
 * on the site and nowhere else, and collecting them meant an FTP session and a
 * day of back-and-forth. An agency member presses one button in the hub
 * instead; the hub asks for this, adds its own side of the story, and files
 * both with the people who run the hub.
 *
 * **Sections, each on its own.** `environment`, `plugins`, `phpinfo`, `jobs`,
 * `logs`, `audit`, `connectivity`. The hub names which it wants; an absent or
 * empty list means all of them, an unknown id is ignored. A section that throws
 * becomes `{error}` and the others still arrive — a debug package of a broken
 * site is the one that has to come back.
 *
 * **Nothing that is a credential leaves.** No `wp-config.php` contents and no
 * `DB_*` connection constant other than the charset; only the constants on an
 * explicit list (`CONSTANTS`). Settings go through `safe_settings()`: the key,
 * the secret and the backup passphrase never (the passphrase only as
 * `passphrase_set`). Job state goes through the existing `get_public()`
 * readers that already strip bearer tokens and work paths. Log lines are
 * passed through `redact_line()` (credentials in URLs, `password=`-shaped
 * pairs, bearer tokens, long token runs, email addresses). phpinfo is
 * `Client\Php_Info`, which already drops the environment and the request.
 *
 * **"No file" is not "could not read it".** A log entry says `exists: false`
 * when there is nothing there and `refused` (an id) when there is something it
 * would not or could not read.
 *
 * Read-only apart from two outbound requests (`connectivity`: the site's own
 * REST index, and the hub's address it learned from the branding push), each
 * bounded by `HTTP_TIMEOUT`. Audited as `Audit_Log::DEBUG_PACKAGE_SENT`.
 * Pinned by `tests/standalone/debug_package_test.php`.
 */
class Debug_Package {

	/** Wire format version, bumped only if a key changes meaning. */
	const FORMAT = 1;

	/** Every section id, in the order they are collected. */
	const SECTIONS = array( 'environment', 'plugins', 'phpinfo', 'jobs', 'logs', 'audit', 'connectivity' );

	/** Most bytes read from the end of one log file. */
	const LOG_FILE_BYTES = 196608;

	/** Most bytes of log text in one package, across every file. */
	const LOG_TOTAL_BYTES = 524288;

	/** Most lines kept per log file. */
	const LOG_LINES = 1500;

	/** Longest log line kept, in bytes. */
	const LOG_LINE_BYTES = 2000;

	/** Most log files looked at. */
	const LOG_FILES = 6;

	/** Audit rows sent, newest first. */
	const AUDIT_ROWS = 150;

	/** Largest single job value (JSON bytes) before it is replaced by its size. */
	const JOB_BYTES = 262144;

	/** Seconds each connectivity probe may take. */
	const HTTP_TIMEOUT = 10;

	/** Tables listed by size. */
	const TABLES = 20;

	/**
	 * Constants reported by name. Configuration only: nothing on this list
	 * holds a credential, and `DB_NAME`/`DB_USER`/`DB_PASSWORD`/`DB_HOST`, the
	 * salts and the proxy credentials are deliberately absent.
	 */
	const CONSTANTS = array(
		'WP_DEBUG',
		'WP_DEBUG_LOG',
		'WP_DEBUG_DISPLAY',
		'SCRIPT_DEBUG',
		'SAVEQUERIES',
		'WP_CACHE',
		'WP_ENVIRONMENT_TYPE',
		'DISABLE_WP_CRON',
		'ALTERNATE_WP_CRON',
		'WP_CRON_LOCK_TIMEOUT',
		'WP_MEMORY_LIMIT',
		'WP_MAX_MEMORY_LIMIT',
		'FS_METHOD',
		'FS_CHMOD_DIR',
		'FS_CHMOD_FILE',
		'WP_TEMP_DIR',
		'WP_CONTENT_DIR',
		'WP_PLUGIN_DIR',
		'UPLOADS',
		'WP_AUTO_UPDATE_CORE',
		'AUTOMATIC_UPDATER_DISABLED',
		'DISALLOW_FILE_MODS',
		'DISALLOW_FILE_EDIT',
		'WP_HTTP_BLOCK_EXTERNAL',
		'WP_ACCESSIBLE_HOSTS',
		'WP_HOME',
		'WP_SITEURL',
		'FORCE_SSL_ADMIN',
		'COOKIE_DOMAIN',
		'MULTISITE',
		'SUBDOMAIN_INSTALL',
		'DB_CHARSET',
		'DB_COLLATE',
		'WP_POST_REVISIONS',
		'EMPTY_TRASH_DAYS',
		'CONCATENATE_SCRIPTS',
		'COMPRESS_SCRIPTS',
		'BULW_RESTORE_TICK_BUDGET',
		'BULW_HUB_URL',
	);

	/** PHP extensions whose presence decides whether a feature can work. */
	const EXTENSIONS = array( 'zip', 'zlib', 'sodium', 'openssl', 'curl', 'mbstring', 'intl', 'json', 'mysqli', 'pdo_mysql', 'gd', 'imagick', 'fileinfo', 'dom', 'xml', 'iconv', 'exif', 'opcache' );

	/** The PHP directives worth reading next to each other. */
	const INI = array( 'memory_limit', 'max_execution_time', 'max_input_time', 'max_input_vars', 'upload_max_filesize', 'post_max_size', 'default_socket_timeout', 'allow_url_fopen', 'display_errors', 'log_errors', 'error_reporting', 'output_buffering', 'zlib.output_compression', 'opcache.enable', 'session.save_handler' );

	/** Database variables that decide whether a dump or an import can work. */
	const DB_VARIABLES = array( 'max_allowed_packet', 'wait_timeout', 'interactive_timeout', 'innodb_lock_wait_timeout', 'net_read_timeout', 'net_write_timeout', 'sql_mode', 'lower_case_table_names', 'innodb_file_per_table', 'character_set_server', 'collation_server' );

	/**
	 * The whole package.
	 *
	 * @param mixed $requested Section ids the hub asked for; empty for all.
	 * @return array
	 */
	public static function collect( $requested = array() ) {
		$sections = self::sections( $requested );
		$started  = microtime( true );
		$out      = array(
			'ok'            => true,
			'format'        => self::FORMAT,
			'generated_at'  => time(),
			'agent_version' => defined( 'BULW_VERSION' ) ? BULW_VERSION : '',
			'sections'      => $sections,
		);

		foreach ( $sections as $section ) {
			$began = microtime( true );
			try {
				$value = call_user_func( array( __CLASS__, 'section_' . $section ) );
			} catch ( \Throwable $e ) {
				$value = array( 'error' => self::error_text( $e ) );
			}
			$out[ $section ]            = $value;
			$out['timings'][ $section ] = round( microtime( true ) - $began, 3 );
		}
		$out['elapsed'] = round( microtime( true ) - $started, 3 );

		Audit_Log::record( Audit_Log::DEBUG_PACKAGE_SENT, array( 'sections' => $sections ) );
		return $out;
	}

	/**
	 * The section ids to collect: the known ones the hub named, in our order,
	 * or every one when it named none.
	 *
	 * @param mixed $requested List of ids, a comma-separated string, or nothing.
	 * @return array
	 */
	public static function sections( $requested ) {
		if ( is_string( $requested ) ) {
			$requested = explode( ',', $requested );
		}
		$asked = array();
		foreach ( is_array( $requested ) ? $requested : array() as $id ) {
			if ( is_string( $id ) ) {
				$asked[] = strtolower( trim( $id ) );
			}
		}
		$known = array_values( array_intersect( self::SECTIONS, $asked ) );
		return empty( $known ) ? self::SECTIONS : $known;
	}

	// ------------------------------------------------------------------
	// environment
	// ------------------------------------------------------------------

	/**
	 * Versions, limits, paths, constants, the database server.
	 *
	 * @return array
	 */
	private static function section_environment() {
		global $wpdb;

		$uploads = function_exists( 'wp_upload_dir' ) ? wp_upload_dir( null, false ) : array();
		$basedir = isset( $uploads['basedir'] ) ? (string) $uploads['basedir'] : '';
		$temp    = function_exists( 'get_temp_dir' ) ? get_temp_dir() : sys_get_temp_dir();

		if ( ! function_exists( 'get_filesystem_method' ) && file_exists( ABSPATH . 'wp-admin/includes/file.php' ) ) {
			require_once ABSPATH . 'wp-admin/includes/file.php';
		}

		$ini = array();
		foreach ( self::INI as $name ) {
			$value        = ini_get( $name );
			$ini[ $name ] = false === $value ? null : (string) $value;
		}

		$extensions = array();
		foreach ( self::EXTENSIONS as $name ) {
			$extensions[ $name ] = extension_loaded( $name );
		}

		$constants = array();
		foreach ( self::CONSTANTS as $name ) {
			$constants[ $name ] = defined( $name ) ? self::scalar( constant( $name ) ) : null;
		}
		$defined = array();
		foreach ( self::CONSTANTS as $name ) {
			if ( defined( $name ) ) {
				$defined[] = $name;
			}
		}

		// phpcs:disable WordPress.PHP.NoSilencedErrors.Discouraged -- under open_basedir these warn; null is the answer.
		$free  = function_exists( 'disk_free_space' ) ? @disk_free_space( ABSPATH ) : false;
		$total = function_exists( 'disk_total_space' ) ? @disk_total_space( ABSPATH ) : false;
		// phpcs:enable WordPress.PHP.NoSilencedErrors.Discouraged

		$core = function_exists( 'get_site_transient' ) ? get_site_transient( 'update_core' ) : null;
		$next = ( is_object( $core ) && ! empty( $core->updates ) && is_object( $core->updates[0] ) ) ? $core->updates[0] : null;

		return array(
			'wp_version'        => function_exists( 'get_bloginfo' ) ? get_bloginfo( 'version' ) : '',
			'core_update'       => null === $next ? null : array(
				'response' => isset( $next->response ) ? (string) $next->response : '',
				'version'  => isset( $next->current ) ? (string) $next->current : '',
			),
			'core_checked_at'   => is_object( $core ) && isset( $core->last_checked ) ? (int) $core->last_checked : null,
			'php_version'       => PHP_VERSION,
			'php_sapi'          => PHP_SAPI,
			'php_bits'          => PHP_INT_SIZE * 8,
			'os'                => PHP_OS,
			'server_software'   => isset( $_SERVER['SERVER_SOFTWARE'] ) ? substr( sanitize_text_field( wp_unslash( $_SERVER['SERVER_SOFTWARE'] ) ), 0, 200 ) : '',
			'multisite'         => function_exists( 'is_multisite' ) ? is_multisite() : false,
			'locale'            => function_exists( 'get_locale' ) ? get_locale() : '',
			'timezone'          => function_exists( 'wp_timezone_string' ) ? wp_timezone_string() : '',
			'home_url'          => function_exists( 'home_url' ) ? home_url() : '',
			'site_url'          => function_exists( 'site_url' ) ? site_url() : '',
			'is_ssl'            => function_exists( 'is_ssl' ) ? is_ssl() : false,
			'object_cache'      => function_exists( 'wp_using_ext_object_cache' ) ? (bool) wp_using_ext_object_cache() : false,
			'filesystem_method' => function_exists( 'get_filesystem_method' ) ? (string) get_filesystem_method() : '',
			'paths'             => array(
				'abspath'    => ABSPATH,
				'wp_content' => defined( 'WP_CONTENT_DIR' ) ? WP_CONTENT_DIR : '',
				'plugins'    => defined( 'WP_PLUGIN_DIR' ) ? WP_PLUGIN_DIR : '',
				'uploads'    => $basedir,
				'temp'       => (string) $temp,
			),
			'writable'          => array(
				'abspath'    => self::writable( ABSPATH ),
				'wp_content' => defined( 'WP_CONTENT_DIR' ) ? self::writable( WP_CONTENT_DIR ) : null,
				'plugins'    => defined( 'WP_PLUGIN_DIR' ) ? self::writable( WP_PLUGIN_DIR ) : null,
				'uploads'    => '' === $basedir ? null : self::writable( $basedir ),
				'temp'       => self::writable( (string) $temp ),
			),
			'disk'              => array(
				'free_bytes'  => false === $free ? null : (int) $free,
				'total_bytes' => false === $total ? null : (int) $total,
			),
			'ini'               => $ini,
			'disable_functions' => substr( (string) ini_get( 'disable_functions' ), 0, 2000 ),
			'open_basedir'      => substr( (string) ini_get( 'open_basedir' ), 0, 2000 ),
			'memory_peak_bytes' => memory_get_peak_usage( true ),
			'extensions'        => $extensions,
			'curl'              => self::curl_versions(),
			'constants'         => $constants,
			'constants_defined' => $defined,
			'database'          => isset( $wpdb ) ? self::database( $wpdb ) : null,
		);
	}

	/**
	 * Whether a directory can be written to; null when it does not exist.
	 *
	 * @param string $dir Directory.
	 * @return bool|null
	 */
	private static function writable( $dir ) {
		if ( '' === (string) $dir || ! is_dir( $dir ) ) {
			return null;
		}
		return function_exists( 'wp_is_writable' ) ? wp_is_writable( $dir ) : is_writable( $dir ); // phpcs:ignore WordPress.WP.AlternativeFunctions.file_system_operations_is_writable
	}

	/**
	 * The cURL and TLS library versions PHP was built with.
	 *
	 * @return array|null
	 */
	private static function curl_versions() {
		if ( ! function_exists( 'curl_version' ) ) {
			return null;
		}
		$v = curl_version(); // phpcs:ignore WordPress.WP.AlternativeFunctions.curl_curl_version
		return array(
			'version' => isset( $v['version'] ) ? (string) $v['version'] : '',
			'ssl'     => isset( $v['ssl_version'] ) ? (string) $v['ssl_version'] : '',
		);
	}

	/**
	 * The database server, its few variables that matter, and the largest
	 * tables of this install.
	 *
	 * @param object $wpdb The database handle.
	 * @return array
	 */
	private static function database( $wpdb ) {
		$out = array(
			'server'    => (string) $wpdb->get_var( 'SELECT VERSION()' ),
			'charset'   => isset( $wpdb->charset ) ? (string) $wpdb->charset : '',
			'collate'   => isset( $wpdb->collate ) ? (string) $wpdb->collate : '',
			'prefix'    => isset( $wpdb->prefix ) ? (string) $wpdb->prefix : '',
			'variables' => array(),
			'tables'    => null,
		);

		$rows = $wpdb->get_results(
			$wpdb->prepare(
				'SHOW VARIABLES WHERE Variable_name IN (' . implode( ', ', array_fill( 0, count( self::DB_VARIABLES ), '%s' ) ) . ')',
				self::DB_VARIABLES
			),
			ARRAY_A
		);
		foreach ( is_array( $rows ) ? $rows : array() as $row ) {
			if ( isset( $row['Variable_name'], $row['Value'] ) ) {
				$out['variables'][ (string) $row['Variable_name'] ] = substr( (string) $row['Value'], 0, 500 );
			}
		}

		if ( defined( 'DB_NAME' ) ) {
			$like          = $wpdb->esc_like( (string) $wpdb->prefix ) . '%';
			$stats         = $wpdb->get_row(
				$wpdb->prepare(
					'SELECT COUNT(*) AS tables_count, SUM(DATA_LENGTH + INDEX_LENGTH) AS total_bytes FROM information_schema.TABLES WHERE TABLE_SCHEMA = %s AND TABLE_NAME LIKE %s',
					DB_NAME,
					$like
				),
				ARRAY_A
			);
			$top           = $wpdb->get_results(
				$wpdb->prepare(
					'SELECT TABLE_NAME AS name, ENGINE AS engine, TABLE_ROWS AS row_estimate, DATA_LENGTH + INDEX_LENGTH AS bytes, TABLE_COLLATION AS collation FROM information_schema.TABLES WHERE TABLE_SCHEMA = %s AND TABLE_NAME LIKE %s ORDER BY (DATA_LENGTH + INDEX_LENGTH) DESC LIMIT %d',
					DB_NAME,
					$like,
					self::TABLES
				),
				ARRAY_A
			);
			$out['tables'] = array(
				'count'       => is_array( $stats ) && isset( $stats['tables_count'] ) ? (int) $stats['tables_count'] : null,
				'total_bytes' => is_array( $stats ) && isset( $stats['total_bytes'] ) ? (int) $stats['total_bytes'] : null,
				'largest'     => is_array( $top ) ? $top : array(),
			);
		}
		return $out;
	}

	// ------------------------------------------------------------------
	// plugins
	// ------------------------------------------------------------------

	/**
	 * Plugins, must-use plugins, drop-ins, themes, and the plugin guard.
	 *
	 * @return array
	 */
	private static function section_plugins() {
		if ( ! function_exists( 'get_plugins' ) ) {
			require_once ABSPATH . 'wp-admin/includes/plugin.php';
		}

		$active  = (array) get_option( 'active_plugins', array() );
		$network = is_multisite() ? array_keys( (array) get_site_option( 'active_sitewide_plugins', array() ) ) : array();
		$auto    = (array) get_site_option( 'auto_update_plugins', array() );
		$updates = get_site_transient( 'update_plugins' );
		$pending = is_object( $updates ) && isset( $updates->response ) && is_array( $updates->response ) ? $updates->response : array();

		$plugins = array();
		foreach ( get_plugins() as $file => $data ) {
			$update    = isset( $pending[ $file ] ) && is_object( $pending[ $file ] ) && isset( $pending[ $file ]->new_version ) ? (string) $pending[ $file ]->new_version : '';
			$plugins[] = array(
				'file'           => (string) $file,
				'name'           => isset( $data['Name'] ) ? (string) $data['Name'] : '',
				'version'        => isset( $data['Version'] ) ? (string) $data['Version'] : '',
				'active'         => in_array( $file, $active, true ),
				'network_active' => in_array( $file, $network, true ),
				'auto_update'    => in_array( $file, $auto, true ),
				'update'         => $update,
				'requires_wp'    => isset( $data['RequiresWP'] ) ? (string) $data['RequiresWP'] : '',
				'requires_php'   => isset( $data['RequiresPHP'] ) ? (string) $data['RequiresPHP'] : '',
			);
		}

		$theme_updates = get_site_transient( 'update_themes' );
		$theme_pending = is_object( $theme_updates ) && isset( $theme_updates->response ) && is_array( $theme_updates->response ) ? $theme_updates->response : array();
		$stylesheet    = get_stylesheet();
		$template      = get_template();
		$themes        = array();
		foreach ( wp_get_themes() as $slug => $theme ) {
			$themes[] = array(
				'stylesheet' => (string) $slug,
				'name'       => (string) $theme->get( 'Name' ),
				'version'    => (string) $theme->get( 'Version' ),
				'parent'     => (string) $theme->get_template() === (string) $slug ? '' : (string) $theme->get_template(),
				'active'     => $stylesheet === $slug,
				'is_parent'  => $template === $slug && $stylesheet !== $slug,
				'update'     => isset( $theme_pending[ $slug ]['new_version'] ) ? (string) $theme_pending[ $slug ]['new_version'] : '',
			);
		}

		return array(
			'plugins'      => $plugins,
			'mu_plugins'   => method_exists( Plugin_Census::class, 'mu_plugins' ) ? Plugin_Census::mu_plugins() : null,
			'dropins'      => function_exists( 'get_dropins' ) ? array_keys( get_dropins() ) : null,
			'themes'       => $themes,
			'plugin_guard' => array(
				'events' => class_exists( Crash_Guard::class ) ? Crash_Guard::events() : null,
				'held'   => class_exists( Plugin_Hold::class ) ? Plugin_Hold::held() : null,
				'mode'   => class_exists( Plugin_Hold::class ) ? Plugin_Hold::mode() : null,
				'policy' => class_exists( Plugin_Hold::class ) && method_exists( Plugin_Hold::class, 'policy' ) ? Plugin_Hold::policy() : null,
			),
		);
	}

	// ------------------------------------------------------------------
	// phpinfo
	// ------------------------------------------------------------------

	/**
	 * The PHP configuration as `GET /phpinfo` sends it.
	 *
	 * @return array|null
	 */
	private static function section_phpinfo() {
		return class_exists( Php_Info::class ) ? Php_Info::collect() : null;
	}

	// ------------------------------------------------------------------
	// jobs
	// ------------------------------------------------------------------

	/**
	 * What the agent is doing, the last backup, restore and scan with their
	 * own logs, an unfinished update, and the settings that are not secrets.
	 *
	 * @return array
	 */
	private static function section_jobs() {
		$scan = class_exists( Scan_Store::class ) ? Scan_Store::get_result() : null;
		return array(
			'agent'       => self::bound( class_exists( Agent_Status::class ) ? Agent_Status::collect() : null ),
			'backup'      => self::bound( class_exists( Backup_Status::class ) ? Backup_Status::get_public() : null ),
			'restore'     => self::bound( class_exists( Restore_Status::class ) ? Restore_Status::get_public() : null ),
			'scan'        => self::bound( self::scan_summary( $scan ) ),
			'maintenance' => self::bound( class_exists( Maintenance_State::class ) ? Maintenance_State::collect() : null ),
			'settings'    => self::safe_settings( Settings_Store::all() ),
		);
	}

	/**
	 * The last scan result without its findings, which the hub already holds;
	 * how many there were, by id and severity, stays.
	 *
	 * @param mixed $result A stored scan result.
	 * @return array|null
	 */
	public static function scan_summary( $result ) {
		if ( ! is_array( $result ) ) {
			return null;
		}
		$out = array();
		foreach ( $result as $key => $value ) {
			if ( 'findings' === $key && is_array( $value ) ) {
				$by_id       = array();
				$by_severity = array();
				foreach ( $value as $finding ) {
					$id                       = is_array( $finding ) && isset( $finding['id'] ) ? (string) $finding['id'] : '';
					$severity                 = is_array( $finding ) && isset( $finding['severity'] ) ? (string) $finding['severity'] : '';
					$by_id[ $id ]             = isset( $by_id[ $id ] ) ? $by_id[ $id ] + 1 : 1;
					$by_severity[ $severity ] = isset( $by_severity[ $severity ] ) ? $by_severity[ $severity ] + 1 : 1;
				}
				$out['findings'] = array(
					'count'       => count( $value ),
					'by_id'       => $by_id,
					'by_severity' => $by_severity,
				);
				continue;
			}
			$out[ $key ] = $value;
		}
		return $out;
	}

	/**
	 * The plugin's settings with every credential taken out.
	 *
	 * An allow-list, not a deny-list: a key added to the settings later stays
	 * on the site until somebody decides it may travel.
	 *
	 * @param mixed $settings The `bulw_settings` row.
	 * @return array
	 */
	public static function safe_settings( $settings ) {
		$settings = is_array( $settings ) ? $settings : array();
		$get      = static function ( array $path ) use ( $settings ) {
			$node = $settings;
			foreach ( $path as $key ) {
				if ( ! is_array( $node ) || ! array_key_exists( $key, $node ) ) {
					return null;
				}
				$node = $node[ $key ];
			}
			return $node;
		};

		$rules = $get( array( 'scan', 'rules' ) );
		return array(
			'client'  => array(
				'connected'         => (bool) $get( array( 'client', 'connected' ) ),
				'key_set'           => '' !== (string) $get( array( 'client', 'api_key' ) ),
				'hub_url'           => (string) $get( array( 'client', 'hub_url' ) ),
				'hub_login_enabled' => $get( array( 'client', 'hub_login_enabled' ) ),
			),
			'backup'  => array(
				'passphrase_set' => '' !== trim( (string) $get( array( 'backup', 'passphrase' ) ) ),
				'last_success'   => $get( array( 'backup', 'last_success' ) ),
				'exclude_paths'  => $get( array( 'backup', 'exclude_paths' ) ),
			),
			'restore' => array(
				'last_result' => self::bound( $get( array( 'restore', 'last_result' ) ) ),
			),
			'scan'    => array(
				'rules_version'    => is_array( $rules ) && isset( $rules['version'] ) ? (string) $rules['version'] : '',
				'rules_fetched_at' => is_array( $rules ) && isset( $rules['fetched_at'] ) ? (int) $rules['fetched_at'] : 0,
			),
		);
	}

	// ------------------------------------------------------------------
	// logs
	// ------------------------------------------------------------------

	/**
	 * The tails of the PHP and WordPress error logs this site writes.
	 *
	 * @return array
	 */
	private static function section_logs() {
		$budget = self::LOG_TOTAL_BYTES;
		$files  = array();
		foreach ( self::log_candidates() as $candidate ) {
			$entry   = self::read_log( $candidate['path'], min( self::LOG_FILE_BYTES, $budget ) );
			$budget -= isset( $entry['bytes_read'] ) ? (int) $entry['bytes_read'] : 0;
			$files[] = array_merge(
				array(
					'kind' => $candidate['kind'],
					'path' => self::relative( $candidate['path'] ),
				),
				$entry
			);
		}
		return array(
			'files'        => $files,
			'wp_debug'     => defined( 'WP_DEBUG' ) ? (bool) WP_DEBUG : false,
			'wp_debug_log' => defined( 'WP_DEBUG_LOG' ) ? self::scalar( WP_DEBUG_LOG ) : null,
			'log_errors'   => (string) ini_get( 'log_errors' ),
			'error_log'    => (string) ini_get( 'error_log' ),
		);
	}

	/**
	 * Where this site's errors are written: WordPress' debug log (wherever
	 * `WP_DEBUG_LOG` points), PHP's `error_log`, and the `error_log` files
	 * cPanel-style hosts drop beside the script that failed.
	 *
	 * @return array List of `{kind, path}`, de-duplicated, at most LOG_FILES.
	 */
	public static function log_candidates() {
		$content = defined( 'WP_CONTENT_DIR' ) ? WP_CONTENT_DIR : ABSPATH . 'wp-content';
		$list    = array();

		$debug = $content . '/debug.log';
		if ( defined( 'WP_DEBUG_LOG' ) && is_string( WP_DEBUG_LOG ) && ! in_array( strtolower( WP_DEBUG_LOG ), array( '', '1', 'true', '0', 'false' ), true ) ) {
			$debug = WP_DEBUG_LOG;
		}
		$list[] = array(
			'kind' => 'debug_log',
			'path' => $debug,
		);
		if ( $debug !== $content . '/debug.log' ) {
			// The default location too: a log left there from before
			// WP_DEBUG_LOG was moved still says what used to fail.
			$list[] = array(
				'kind' => 'debug_log',
				'path' => $content . '/debug.log',
			);
		}

		$php = (string) ini_get( 'error_log' );
		if ( '' !== $php && 'syslog' !== strtolower( $php ) ) {
			$list[] = array(
				'kind' => 'php_error_log',
				'path' => $php,
			);
		}
		$list[] = array(
			'kind' => 'error_log',
			'path' => ABSPATH . 'error_log',
		);
		$list[] = array(
			'kind' => 'error_log',
			'path' => ABSPATH . 'wp-admin/error_log',
		);

		$seen = array();
		$out  = array();
		foreach ( $list as $item ) {
			$key = self::normalize( $item['path'] );
			if ( isset( $seen[ $key ] ) ) {
				continue;
			}
			$seen[ $key ] = true;
			$out[]        = $item;
			if ( count( $out ) >= self::LOG_FILES ) {
				break;
			}
		}
		return $out;
	}

	/**
	 * Read the end of one log file, redacted.
	 *
	 * @param string $path      File.
	 * @param int    $max_bytes Most bytes to read from its end.
	 * @return array `{exists, size, modified, lines, truncated, redacted,
	 *               bytes_read}`, or `{exists, refused}`.
	 */
	public static function read_log( $path, $max_bytes ) {
		$path = (string) $path;
		if ( is_link( $path ) ) {
			return array(
				'exists'  => true,
				'refused' => 'symlink',
			);
		}
		if ( ! file_exists( $path ) ) {
			return array( 'exists' => false );
		}
		if ( ! is_file( $path ) ) {
			return array(
				'exists'  => true,
				'refused' => 'not_a_file',
			);
		}
		if ( ! self::looks_like_log( $path ) ) {
			return array(
				'exists'  => true,
				'refused' => 'not_a_log',
			);
		}
		if ( ! is_readable( $path ) ) {
			return array(
				'exists'  => true,
				'refused' => 'unreadable',
			);
		}

		$size     = (int) filesize( $path );
		$modified = (int) filemtime( $path );
		$base     = array(
			'exists'   => true,
			'size'     => $size,
			'modified' => $modified,
		);
		if ( $max_bytes <= 0 ) {
			return array_merge(
				$base,
				array(
					'refused'    => 'budget',
					'bytes_read' => 0,
				)
			);
		}

		$handle = fopen( $path, 'rb' ); // phpcs:ignore WordPress.WP.AlternativeFunctions.file_system_operations_fopen
		if ( false === $handle ) {
			return array_merge( $base, array( 'refused' => 'unreadable' ) );
		}
		$offset = max( 0, $size - (int) $max_bytes );
		if ( $offset > 0 ) {
			fseek( $handle, $offset );
		}
		$data = '';
		$have = 0;
		while ( ! feof( $handle ) && $have < $max_bytes ) {
			$piece = fread( $handle, (int) min( 65536, $max_bytes - $have ) ); // phpcs:ignore WordPress.WP.AlternativeFunctions.file_system_operations_fread
			if ( false === $piece || '' === $piece ) {
				break;
			}
			$data .= $piece;
			$have += strlen( $piece );
		}
		fclose( $handle ); // phpcs:ignore WordPress.WP.AlternativeFunctions.file_system_operations_fclose

		$parsed = self::tail_lines( $data, $offset > 0 );
		return array_merge(
			$base,
			array(
				'lines'      => $parsed['lines'],
				'redacted'   => $parsed['redacted'],
				'truncated'  => $offset > 0 || $parsed['dropped'] > 0,
				'bytes_read' => strlen( $data ),
			)
		);
	}

	/**
	 * Split read bytes into kept, redacted lines.
	 *
	 * @param string $data      Bytes read from the end of a file.
	 * @param bool   $mid_file  Whether reading started part-way through, so the
	 *                          first line is a fragment.
	 * @return array `{lines, redacted, dropped}`.
	 */
	public static function tail_lines( $data, $mid_file ) {
		$lines = preg_split( '/\r\n|\r|\n/', (string) $data );
		$lines = is_array( $lines ) ? $lines : array();
		if ( $mid_file && count( $lines ) > 1 ) {
			array_shift( $lines );
		}
		while ( ! empty( $lines ) && '' === end( $lines ) ) {
			array_pop( $lines );
		}
		$dropped = 0;
		if ( count( $lines ) > self::LOG_LINES ) {
			$dropped = count( $lines ) - self::LOG_LINES;
			$lines   = array_slice( $lines, -self::LOG_LINES );
		}
		$redacted = 0;
		$out      = array();
		foreach ( $lines as $line ) {
			$clean = self::redact_line( self::valid_utf8( (string) $line ) );
			if ( $clean !== $line ) {
				++$redacted;
			}
			if ( strlen( $clean ) > self::LOG_LINE_BYTES ) {
				$clean = substr( $clean, 0, self::LOG_LINE_BYTES ) . ' [...]';
			}
			$out[] = $clean;
		}
		return array(
			'lines'    => $out,
			'redacted' => $redacted,
			'dropped'  => $dropped,
		);
	}

	/**
	 * Take the credentials out of one log line, keeping what it says.
	 *
	 * A PHP warning is diagnosable without the database password a plugin
	 * printed into it, so: the password in `scheme://user:password@host`, the
	 * value of a `password=`/`token:`/`api_key=`-shaped pair, a bearer token,
	 * an email address, and any long run that mixes letters and digits (a key,
	 * a hash, a session id). File paths, class names and messages stay.
	 *
	 * @param string $line One line.
	 * @return string
	 */
	public static function redact_line( $line ) {
		$line = (string) preg_replace( '#(://)[^/\s:@]+:[^@\s/]+@#', '$1[redacted]@', (string) $line );
		$line = (string) preg_replace( '/\bBearer\s+[A-Za-z0-9._~+\/=\-]+/i', 'Bearer [redacted]', $line );
		$line = (string) preg_replace(
			'/\b((?:db_)?pass(?:word|wd|phrase)?|pwd|secret|token|api[_-]?key|auth(?:orization)?|access[_-]?key|private[_-]?key|nonce|session(?:id)?|cookie)\b(["\']?\s*(?:=>|[=:])\s*["\']?)([^\s"\'&,;)]+)/i',
			'$1$2[redacted]',
			$line
		);
		$line = (string) preg_replace( '/[A-Za-z0-9._%+\-]+@[A-Za-z0-9.\-]+\.[A-Za-z]{2,}/', '[email]', $line );
		return (string) preg_replace( '/(?=[A-Za-z0-9+=_\-]*[0-9])(?=[A-Za-z0-9+=_\-]*[A-Za-z])[A-Za-z0-9+=_\-]{32,}/', '[token]', $line );
	}

	/**
	 * Whether a file is plausibly a log rather than something a misconfigured
	 * constant points at: never `wp-config.php`, never a PHP file.
	 *
	 * @param string $path File.
	 * @return bool
	 */
	public static function looks_like_log( $path ) {
		$name = strtolower( basename( (string) $path ) );
		if ( 0 === strpos( $name, 'wp-config' ) || '.htaccess' === $name || '.htpasswd' === $name || '.env' === $name ) {
			return false;
		}
		return ! preg_match( '/\.(php\d?|phtml|phar|inc|sql|ini|env|key|pem)$/', $name );
	}

	// ------------------------------------------------------------------
	// audit
	// ------------------------------------------------------------------

	/**
	 * The plugin's own audit log, newest first, without the IP addresses.
	 *
	 * @return array
	 */
	private static function section_audit() {
		$rows = array();
		foreach ( Audit_Log::recent( self::AUDIT_ROWS ) as $row ) {
			$details = isset( $row->details ) && '' !== (string) $row->details ? json_decode( (string) $row->details, true ) : null;
			$rows[]  = array(
				'at'      => isset( $row->created_at ) ? (string) $row->created_at : '',
				'user'    => isset( $row->user_login ) ? (string) $row->user_login : '',
				'action'  => isset( $row->action ) ? (string) $row->action : '',
				'details' => self::bound( $details, 4096 ),
			);
		}
		return array( 'entries' => $rows );
	}

	// ------------------------------------------------------------------
	// connectivity
	// ------------------------------------------------------------------

	/**
	 * Can the site reach itself (every cron tick and every resumed restore
	 * depends on it), and can it reach the hub (every upload and every result
	 * callback depends on that)?
	 *
	 * @return array
	 */
	private static function section_connectivity() {
		$self = function_exists( 'rest_url' ) ? rest_url() : '';
		$hub  = rtrim( (string) Settings_Store::get( 'client.hub_url', '' ), '/' );
		return array(
			'loopback'       => '' === $self ? null : self::probe(
				$self,
				array(
					'sslverify' => apply_filters( 'https_local_ssl_verify', false, $self ), // phpcs:ignore WordPress.NamingConventions.PrefixAllGlobals.NonPrefixedHooknameFound -- core's.
				)
			),
			'hub'            => '' === $hub ? null : self::probe( $hub . '/', array() ),
			'ssl_support'    => function_exists( 'wp_http_supports' ) ? (bool) wp_http_supports( array( 'ssl' ) ) : null,
			'block_external' => defined( 'WP_HTTP_BLOCK_EXTERNAL' ) ? (bool) WP_HTTP_BLOCK_EXTERNAL : false,
		);
	}

	/**
	 * One bounded GET, reported as a status rather than a body.
	 *
	 * @param string $url  Address.
	 * @param array  $args Extra `wp_remote_get()` arguments.
	 * @return array `{url, ok, status, ms, error_code, error}`.
	 */
	private static function probe( $url, array $args ) {
		$began    = microtime( true );
		$response = wp_remote_get(
			$url,
			array_merge(
				array(
					'timeout'             => self::HTTP_TIMEOUT,
					'redirection'         => 0,
					'limit_response_size' => 4096,
					'headers'             => array( 'Cache-Control' => 'no-cache' ),
				),
				$args
			)
		);
		$ms       = (int) round( ( microtime( true ) - $began ) * 1000 );
		$out      = array(
			'url'        => (string) $url,
			'ok'         => false,
			'status'     => 0,
			'ms'         => $ms,
			'error_code' => '',
			'error'      => '',
		);
		if ( is_wp_error( $response ) ) {
			$out['error_code'] = (string) $response->get_error_code();
			$out['error']      = substr( self::redact_line( (string) $response->get_error_message() ), 0, 500 );
			return $out;
		}
		$out['status'] = (int) wp_remote_retrieve_response_code( $response );
		$out['ok']     = $out['status'] > 0;
		return $out;
	}

	// ------------------------------------------------------------------
	// helpers
	// ------------------------------------------------------------------

	/**
	 * A value as it can travel: scalars as they are, anything else by type.
	 *
	 * @param mixed $value Value.
	 * @return mixed
	 */
	public static function scalar( $value ) {
		if ( is_bool( $value ) || is_int( $value ) || is_float( $value ) || null === $value ) {
			return $value;
		}
		if ( is_string( $value ) ) {
			return substr( $value, 0, 500 );
		}
		return '(' . gettype( $value ) . ')';
	}

	/**
	 * A value, or its size when it is too large to send.
	 *
	 * @param mixed $value Value.
	 * @param int   $max   Most JSON bytes.
	 * @return mixed
	 */
	public static function bound( $value, $max = self::JOB_BYTES ) {
		if ( null === $value || is_scalar( $value ) ) {
			return $value;
		}
		$json = function_exists( 'wp_json_encode' ) ? wp_json_encode( $value ) : json_encode( $value ); // phpcs:ignore WordPress.WP.AlternativeFunctions.json_encode_json_encode
		if ( false === $json ) {
			return array( 'omitted' => 'not_encodable' );
		}
		if ( strlen( $json ) > $max ) {
			return array(
				'omitted' => 'too_large',
				'bytes'   => strlen( $json ),
			);
		}
		return $value;
	}

	/**
	 * A path relative to ABSPATH when it is inside it.
	 *
	 * @param string $path Path.
	 * @return string
	 */
	private static function relative( $path ) {
		$path = self::normalize( $path );
		$root = rtrim( self::normalize( ABSPATH ), '/' ) . '/';
		return 0 === strpos( $path, $root ) ? substr( $path, strlen( $root ) ) : $path;
	}

	/**
	 * Forward slashes, no doubled ones.
	 *
	 * @param string $path Path.
	 * @return string
	 */
	private static function normalize( $path ) {
		if ( function_exists( 'wp_normalize_path' ) ) {
			return wp_normalize_path( (string) $path );
		}
		return (string) preg_replace( '#/+#', '/', str_replace( '\\', '/', (string) $path ) );
	}

	/**
	 * A string with invalid UTF-8 replaced, so the answer always encodes.
	 *
	 * @param string $text Text.
	 * @return string
	 */
	private static function valid_utf8( $text ) {
		if ( function_exists( 'mb_check_encoding' ) && mb_check_encoding( $text, 'UTF-8' ) ) {
			return $text;
		}
		if ( function_exists( 'mb_convert_encoding' ) ) {
			return (string) mb_convert_encoding( $text, 'UTF-8', 'UTF-8' );
		}
		return (string) preg_replace( '/[\x80-\xFF]/', '?', $text );
	}

	/**
	 * What went wrong in a section, short and without credentials.
	 *
	 * @param \Throwable $e The exception.
	 * @return string
	 */
	private static function error_text( \Throwable $e ) {
		return substr( self::redact_line( get_class( $e ) . ': ' . $e->getMessage() ), 0, 500 );
	}
}
