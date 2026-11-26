<?php
/**
 * Can this site send mail at all, and what does its mail plugin say?
 *
 * Layer 2 of the form check (contract #25): read-only facts about the
 * delivery path, because the most common reason a contact form "stopped
 * working" is an SMTP password that expired while the form kept showing its
 * success message.
 *
 * * `wp_mail`: whether WordPress' own `wp_mail()` is still in place or a
 *   plugin replaced it (it is a pluggable function), and from which plugin
 *   folder. `guarded` says whether the replacement is one this plugin has
 *   read and knows still passes every message through the `wp_mail` filter —
 *   the recipient guard of a form test depends on that.
 * * `smtp`: each recognised mail plugin that is active, with whether its
 *   configuration looks complete — host, port and credential **present**, as
 *   booleans. No value of any setting is ever sent: not the host name, not
 *   the user, not the password or key.
 * * the plugin's own record of its most recent send (`log {at, ok}`), when it
 *   keeps one this can read, and its most recent recorded error
 *   (`last_error_at`). Null means "cannot see", never "nothing happened".
 * * `forced_recipients`: Post SMTP can add fixed To/Cc/Bcc addresses to every
 *   message inside its own mailer, after the `wp_mail` filter, and WPO365's
 *   "send as BCC" sends every message To one fixed address, so a form test
 *   on such a site would mail a person. True refuses the test; `forced_by`
 *   names the plugin (1.65.0; '' when none).
 * * `monitor`: this plugin's own counters (`Client\Mail_Monitor`, also in
 *   the health snapshot's `mail` block).
 *
 * @package JGMaintenance
 */

namespace JGMaintenance\Support\Forms;

use JGMaintenance\Client\Mail_Monitor;
use ReflectionFunction;

defined( 'ABSPATH' ) || exit;

/**
 * The mail half of the form check report.
 */
class Mail_Audit {

	/**
	 * Plugins known to replace `wp_mail()` with a function that still applies
	 * the `wp_mail` filter and fires `wp_mail_succeeded`/`wp_mail_failed`
	 * (read in their source: FluentSMTP's `fluentMailSend()`, Post SMTP's
	 * `PostmanWpMail::send()`). Keyed by plugin folder.
	 */
	const GUARDED_REPLACERS = array( 'fluent-smtp', 'post-smtp' );

	/** Mail plugins recognised by name only (configuration not read). */
	const NAMED = array(
		'wp-ses/wp-ses.php'             => 'wp-ses',
		'mailgun/mailgun.php'           => 'mailgun',
		'sendgrid-email-delivery-simplified/wpsendgrid.php' => 'sendgrid-email-delivery-simplified',
		'wp-smtp/wp-smtp.php'           => 'wp-smtp',
		'smtp-mailer/main.php'          => 'smtp-mailer',
		'gmail-smtp/main.php'           => 'gmail-smtp',
		'wp-mail-bank/wp-mail-bank.php' => 'wp-mail-bank',
	);

	/**
	 * WPO365's Microsoft 365 (Graph) mailer: its own plugin, or bundled in
	 * WPO365 | LOGIN with the same settings. Keyed by plugin file. It leaves
	 * `wp_mail()` alone and swaps PHPMailer for its own sender in
	 * `phpmailer_init`, so `wp_mail` still reads as core.
	 */
	const WPO365 = array(
		'wpo365-msgraphmailer/wpo365-msgraphmailer.php' => 'wpo365-msgraphmailer',
		'wpo365-login/wpo365-login.php'                 => 'wpo365-login',
	);

	/** Setting names that hold a credential (checked for presence only). */
	const CREDENTIAL_KEY = '/(api_?key|secret|token|pass(word)?|client_id|access_key)/i';

	/**
	 * The mail block.
	 *
	 * @return array
	 */
	public static function report() {
		$smtp = array();
		foreach ( array( 'wp_mail_smtp', 'fluent_smtp', 'post_smtp', 'easy_wp_smtp', 'wpo365' ) as $reader ) {
			try {
				$row = call_user_func( array( __CLASS__, $reader ) );
				if ( null !== $row ) {
					$smtp[] = $row;
				}
			} catch ( \Throwable $e ) {
				continue;
			}
		}
		foreach ( self::NAMED as $file => $slug ) {
			if ( self::active( $file ) ) {
				$smtp[] = self::row( $slug, '', null, null, null, null, null, null );
			}
		}

		$monitor = null;
		try {
			$snap    = Mail_Monitor::snapshot();
			$monitor = array(
				'transport'      => (string) $snap['transport'],
				'sent'           => (int) $snap['sent'],
				'failed'         => (int) $snap['failed'],
				'last_sent_at'   => (int) $snap['last_sent_at'],
				'last_failed_at' => (int) $snap['last_failed_at'],
				'window_days'    => (int) $snap['window_days'],
			);
		} catch ( \Throwable $e ) {
			$monitor = null;
		}

		$forced_by = '';
		try {
			$forced_by = self::forced_by();
		} catch ( \Throwable $e ) {
			$forced_by = '';
		}

		return array(
			'wp_mail'           => self::wp_mail(),
			'smtp'              => $smtp,
			'forced_recipients' => self::forced_recipients(),
			'forced_by'         => $forced_by,
			'monitor'           => $monitor,
		);
	}

	/**
	 * Who defines `wp_mail()`.
	 *
	 * @return array `{replaced, location, plugin, guarded}`; nulls when it cannot be told.
	 */
	public static function wp_mail() {
		$unknown = array(
			'replaced' => null,
			'location' => null,
			'plugin'   => null,
			'guarded'  => null,
		);
		if ( ! function_exists( 'wp_mail' ) || ! class_exists( ReflectionFunction::class ) ) {
			return $unknown;
		}
		try {
			$file = (string) ( new ReflectionFunction( 'wp_mail' ) )->getFileName();
		} catch ( \Throwable $e ) {
			return $unknown;
		}
		if ( '' === $file ) {
			return $unknown;
		}
		$file = wp_normalize_path( $file );
		$core = wp_normalize_path( ABSPATH . WPINC . '/pluggable.php' );
		if ( $file === $core ) {
			return array(
				'replaced' => false,
				'location' => 'core',
				'plugin'   => '',
				'guarded'  => true,
			);
		}

		$location = 'other';
		$slug     = '';
		$roots    = array(
			'plugin'    => defined( 'WP_PLUGIN_DIR' ) ? WP_PLUGIN_DIR : '',
			'mu_plugin' => defined( 'WPMU_PLUGIN_DIR' ) ? WPMU_PLUGIN_DIR : '',
			'theme'     => function_exists( 'get_theme_root' ) ? get_theme_root() : '',
		);
		foreach ( $roots as $kind => $root ) {
			$root = '' !== $root ? trailingslashit( wp_normalize_path( $root ) ) : '';
			if ( '' !== $root && 0 === strpos( $file, $root ) ) {
				$location = $kind;
				$parts    = explode( '/', substr( $file, strlen( $root ) ) );
				$slug     = sanitize_file_name( (string) $parts[0] );
				break;
			}
		}
		return array(
			'replaced' => true,
			'location' => $location,
			'plugin'   => substr( $slug, 0, 100 ),
			'guarded'  => 'plugin' === $location && in_array( $slug, self::GUARDED_REPLACERS, true ),
		);
	}

	/**
	 * Whether a mail plugin adds fixed recipients to every message inside its
	 * own sender, after the `wp_mail` filter: Post SMTP's forced To/Cc/Bcc, or
	 * WPO365's "send as BCC" (every message goes To one default address, the
	 * real recipients in Bcc).
	 *
	 * @return bool|null Null when neither plugin is active.
	 */
	public static function forced_recipients() {
		$seen = false;
		foreach ( self::forcing_plugins() as $state ) {
			if ( true === $state ) {
				return true;
			}
			$seen = true;
		}
		return $seen ? false : null;
	}

	/**
	 * The plugin id that adds fixed recipients, or ''.
	 *
	 * @return string
	 */
	public static function forced_by() {
		foreach ( self::forcing_plugins() as $slug => $state ) {
			if ( true === $state ) {
				return $slug;
			}
		}
		return '';
	}

	/**
	 * Each active plugin able to add fixed recipients => whether it does.
	 *
	 * @return array<string, bool>
	 */
	private static function forcing_plugins() {
		$out = array();
		if ( self::active( 'post-smtp/postman-smtp.php' ) ) {
			$options = get_option( 'postman_options' );
			$forced  = false;
			if ( is_array( $options ) ) {
				foreach ( array( 'forced_to', 'forced_cc', 'forced_bcc' ) as $key ) {
					if ( isset( $options[ $key ] ) && '' !== trim( (string) $options[ $key ] ) ) {
						$forced = true;
						break;
					}
				}
			}
			$out['post-smtp'] = $forced;
		}
		$slug = self::wpo365_slug();
		if ( '' !== $slug ) {
			$opt = self::wpo365_options();
			// It applies the default recipient only when it is a valid address.
			$out[ $slug ] = is_array( $opt ) && self::wpo365_flag( $opt, 'use_graph_mailer' )
				&& self::wpo365_flag( $opt, 'mail_send_to_bcc' )
				&& isset( $opt['mail_default_recipient'] ) && is_string( $opt['mail_default_recipient'] )
				&& false !== filter_var( trim( $opt['mail_default_recipient'] ), FILTER_VALIDATE_EMAIL );
		}
		return $out;
	}

	/**
	 * WPO365's Graph mailer.
	 *
	 * `use_graph_mailer` off = installed (often for sign-in only) and mail goes
	 * out through PHP's own `mail()`. Staging mode keeps every message in its
	 * log and sends none, so the configuration is reported incomplete. The
	 * credential is either a delegated authorisation (its own option) or an
	 * application id + secret; WPO365 can move those to wp-config.php, and then
	 * this cannot see them (null). It keeps a send log only in a premium
	 * add-on, so `log` is null.
	 *
	 * @return array|null
	 */
	private static function wpo365() {
		$slug = self::wpo365_slug();
		if ( '' === $slug ) {
			return null;
		}
		$opt = self::wpo365_options();
		if ( ! is_array( $opt ) ) {
			return self::row( $slug, '', null, null, null, null, null, null );
		}
		if ( ! self::wpo365_flag( $opt, 'use_graph_mailer' ) ) {
			return self::row( $slug, 'mail', null, null, null, true, null, null );
		}
		$cred = self::wpo365_credential( $opt );
		if ( self::wpo365_flag( $opt, 'mail_staging_mode' ) ) {
			return self::row( $slug, 'staging', null, null, $cred, false, null, null );
		}
		return self::row( $slug, 'graph', null, null, $cred, $cred, null, null );
	}

	/**
	 * The active WPO365 plugin carrying the mailer, or ''.
	 *
	 * @return string
	 */
	private static function wpo365_slug() {
		foreach ( self::WPO365 as $file => $slug ) {
			if ( self::active( $file ) ) {
				return $slug;
			}
		}
		return '';
	}

	/**
	 * WPO365's settings row (a network option on a multisite network unless
	 * the site keeps its own).
	 *
	 * @return array|null
	 */
	private static function wpo365_options() {
		$opt = self::wpo365_option( 'wpo365_options' );
		return is_array( $opt ) && ! empty( $opt ) ? $opt : null;
	}

	/**
	 * One WPO365 option, the site's own first.
	 *
	 * @param string $name Option name.
	 * @return mixed
	 */
	private static function wpo365_option( $name ) {
		$value = get_option( $name );
		if ( ( false === $value || '' === $value ) && function_exists( 'is_multisite' ) && is_multisite() && function_exists( 'get_site_option' ) ) {
			$value = get_site_option( $name );
		}
		return $value;
	}

	/**
	 * WPO365's notion of a true setting.
	 *
	 * @param array  $opt Settings.
	 * @param string $key Key.
	 * @return bool
	 */
	private static function wpo365_flag( array $opt, $key ) {
		$value = isset( $opt[ $key ] ) ? $opt[ $key ] : null;
		return true === $value || 1 === $value || '1' === $value || ( is_string( $value ) && 'true' === strtolower( $value ) );
	}

	/**
	 * Whether WPO365 holds a credential for sending.
	 *
	 * @param array $opt Settings.
	 * @return bool|null Null when the values were moved to wp-config.php.
	 */
	private static function wpo365_credential( array $opt ) {
		$auth = self::wpo365_option( 'wpo365_mail_authorization' );
		if ( is_string( $auth ) && '' !== $auth ) {
			$decoded = json_decode( $auth, true );
			if ( is_array( $decoded ) && ( self::filled( $decoded, 'access_token' ) || self::filled( $decoded, 'refresh_token' ) ) ) {
				return true;
			}
		}
		$elsewhere = false;
		$sets      = array(
			array( 'mail_tenant_id', 'mail_application_id', 'mail_application_secret' ),
			array( 'tenant_id', 'app_only_application_id', 'app_only_application_secret' ),
		);
		foreach ( $sets as $keys ) {
			$all = true;
			foreach ( $keys as $key ) {
				$value = isset( $opt[ $key ] ) && is_scalar( $opt[ $key ] ) ? trim( (string) $opt[ $key ] ) : '';
				if ( false !== stripos( $value, 'wp-config.php' ) || '00000000-0000-0000-0000-000000000000' === $value ) {
					// The placeholder WPO365 leaves when it moved the value out.
					$elsewhere = true;
					$all       = false;
				} elseif ( '' === $value ) {
					$all = false;
				}
			}
			if ( $all ) {
				return true;
			}
		}
		if ( $elsewhere || self::has_constant_prefix( array( 'WPO_AAD_', 'WPO_IDPS_' ) ) ) {
			return null;
		}
		return false;
	}

	/**
	 * Whether any defined constant starts with one of `$prefixes` (its value
	 * is never read).
	 *
	 * @param string[] $prefixes Prefixes.
	 * @return bool
	 */
	private static function has_constant_prefix( array $prefixes ) {
		$all = get_defined_constants( true );
		foreach ( array_keys( isset( $all['user'] ) ? $all['user'] : array() ) as $name ) {
			foreach ( $prefixes as $prefix ) {
				if ( 0 === strpos( (string) $name, $prefix ) ) {
					return true;
				}
			}
		}
		return false;
	}

	/**
	 * WP Mail SMTP.
	 *
	 * @return array|null
	 */
	private static function wp_mail_smtp() {
		if ( ! self::active( 'wp-mail-smtp/wp_mail_smtp.php' ) && ! self::active( 'wp-mail-smtp-pro/wp_mail_smtp.php' ) ) {
			return null;
		}
		return self::wpms_style( 'wp-mail-smtp', 'wp_mail_smtp', defined( 'WPMS_ON' ) && WPMS_ON ? 'WPMS_' : '', 'wpmailsmtp_debug_events' );
	}

	/**
	 * Easy WP SMTP (2.x shares WP Mail SMTP's settings shape; 1.x had its own).
	 *
	 * @return array|null
	 */
	private static function easy_wp_smtp() {
		if ( ! self::active( 'easy-wp-smtp/easy-wp-smtp.php' ) ) {
			return null;
		}
		if ( is_array( get_option( 'easy_wp_smtp' ) ) ) {
			return self::wpms_style( 'easy-wp-smtp', 'easy_wp_smtp', '', 'easywpsmtp_debug_events' );
		}
		$old  = get_option( 'swpsmtp_options' );
		$smtp = is_array( $old ) && isset( $old['smtp_settings'] ) && is_array( $old['smtp_settings'] ) ? $old['smtp_settings'] : null;
		if ( null === $smtp ) {
			return self::row( 'easy-wp-smtp', '', null, null, null, null, null, null );
		}
		$auth = isset( $smtp['autentication'] ) ? 'yes' === $smtp['autentication'] : true;
		$cred = $auth ? ( self::filled( $smtp, 'username' ) && self::filled( $smtp, 'password' ) ) : null;
		return self::row( 'easy-wp-smtp', 'smtp', self::filled( $smtp, 'host' ), self::filled( $smtp, 'port' ), $cred, $auth, null, null );
	}

	/**
	 * A plugin with WP Mail SMTP's settings shape.
	 *
	 * @param string $slug          Plugin id.
	 * @param string $option        Option name.
	 * @param string $const_prefix  Constant prefix when constants override (`WPMS_`), or ''.
	 * @param string $events_table  Debug events table (unprefixed).
	 * @return array
	 */
	private static function wpms_style( $slug, $option, $const_prefix, $events_table ) {
		$opt    = get_option( $option );
		$opt    = is_array( $opt ) ? $opt : array();
		$mailer = isset( $opt['mail']['mailer'] ) ? sanitize_key( (string) $opt['mail']['mailer'] ) : '';
		if ( '' !== $const_prefix && defined( $const_prefix . 'MAILER' ) ) {
			$mailer = sanitize_key( (string) constant( $const_prefix . 'MAILER' ) );
		}

		$section = isset( $opt[ $mailer ] ) && is_array( $opt[ $mailer ] ) ? $opt[ $mailer ] : array();
		$const   = function ( $name ) use ( $const_prefix ) {
			return '' !== $const_prefix && defined( $const_prefix . $name ) && '' !== (string) constant( $const_prefix . $name );
		};

		$errors = self::last_error_gmt( $events_table, 'event_type = 0', 'created_at' );

		if ( '' === $mailer || in_array( $mailer, array( 'mail', 'php' ), true ) ) {
			return self::row( $slug, '' === $mailer ? '' : 'mail', null, null, null, true, null, $errors );
		}
		if ( 'smtp' === $mailer ) {
			$auth = $const( 'SMTP_AUTH' ) ? (bool) constant( $const_prefix . 'SMTP_AUTH' ) : ! empty( $section['auth'] );
			$host = $const( 'SMTP_HOST' ) || self::filled( $section, 'host' );
			$port = $const( 'SMTP_PORT' ) || self::filled( $section, 'port' );
			$cred = $auth ? ( ( $const( 'SMTP_USER' ) || self::filled( $section, 'user' ) ) && ( $const( 'SMTP_PASS' ) || self::filled( $section, 'pass' ) ) ) : null;
			return self::row( $slug, 'smtp', $host, $port, $cred, $host && $port && ( ! $auth || $cred ), null, $errors );
		}

		$cred = self::any_credential( $section );
		if ( ! $cred && '' !== $const_prefix ) {
			$cred = self::any_constant( $const_prefix . strtoupper( $mailer ) . '_' );
		}
		return self::row( $slug, $mailer, null, null, $cred, $cred, null, $errors );
	}

	/**
	 * FluentSMTP.
	 *
	 * @return array|null
	 */
	private static function fluent_smtp() {
		if ( ! self::active( 'fluent-smtp/fluent-smtp.php' ) ) {
			return null;
		}
		$settings    = get_option( 'fluentmail-settings' );
		$settings    = is_array( $settings ) ? $settings : array();
		$connections = isset( $settings['connections'] ) && is_array( $settings['connections'] ) ? $settings['connections'] : array();
		$default     = isset( $settings['misc']['default_connection'] ) ? (string) $settings['misc']['default_connection'] : '';
		if ( '' === $default || ! isset( $connections[ $default ] ) ) {
			$default = (string) key( $connections );
		}
		$conn = isset( $connections[ $default ]['provider_settings'] ) && is_array( $connections[ $default ]['provider_settings'] )
			? $connections[ $default ]['provider_settings'] : array();

		$log    = null;
		$errors = null;
		global $wpdb;
		$table = $wpdb->prefix . 'fsmpt_email_logs';
		if ( Form_Adapter::table_exists( $table ) ) {
			$row = $wpdb->get_row( "SELECT status, created_at FROM {$table} ORDER BY id DESC LIMIT 1", ARRAY_A ); // phpcs:ignore WordPress.DB.PreparedSQL.InterpolatedNotPrepared -- $table is the prefix plus a constant.
			if ( is_array( $row ) ) {
				$log = array(
					'at' => Form_Adapter::to_timestamp( (string) $row['created_at'], false ),
					'ok' => 'sent' === (string) $row['status'],
				);
			}
			$last   = $wpdb->get_var( "SELECT MAX(created_at) FROM {$table} WHERE status = 'failed'" ); // phpcs:ignore WordPress.DB.PreparedSQL.InterpolatedNotPrepared -- $table is the prefix plus a constant.
			$errors = is_string( $last ) ? Form_Adapter::to_timestamp( $last, false ) : null;
		}

		if ( empty( $conn ) ) {
			return self::row( 'fluent-smtp', '', false, false, false, false, $log, $errors );
		}
		$provider = isset( $conn['provider'] ) ? sanitize_key( (string) $conn['provider'] ) : '';
		// Credentials kept in wp-config.php rather than the settings: present
		// or not, this cannot see them.
		$in_config = isset( $conn['key_store'] ) && 'wp_config' === $conn['key_store'];
		if ( 'smtp' === $provider ) {
			$auth = ! isset( $conn['auth'] ) || 'yes' === $conn['auth'];
			$host = self::filled( $conn, 'host' );
			$port = self::filled( $conn, 'port' );
			$cred = $auth ? ( $in_config ? null : ( self::filled( $conn, 'username' ) && self::filled( $conn, 'password' ) ) ) : null;
			$done = ( $host && $port ) ? ( $auth ? $cred : true ) : false;
			return self::row( 'fluent-smtp', 'smtp', $host, $port, $cred, $done, $log, $errors );
		}
		if ( in_array( $provider, array( 'default', 'mail', 'php' ), true ) ) {
			return self::row( 'fluent-smtp', 'mail', null, null, null, true, $log, $errors );
		}
		$cred = $in_config ? null : self::any_credential( $conn );
		return self::row( 'fluent-smtp', $provider, null, null, $cred, $cred, $log, $errors );
	}

	/**
	 * Post SMTP.
	 *
	 * @return array|null
	 */
	private static function post_smtp() {
		if ( ! self::active( 'post-smtp/postman-smtp.php' ) ) {
			return null;
		}
		$opt       = get_option( 'postman_options' );
		$opt       = is_array( $opt ) ? $opt : array();
		$transport = isset( $opt['transport_type'] ) ? sanitize_key( (string) $opt['transport_type'] ) : '';

		$log    = null;
		$errors = null;
		global $wpdb;
		$table = $wpdb->prefix . 'post_smtp_logs';
		if ( Form_Adapter::table_exists( $table ) ) {
			// `time` is `current_time( 'timestamp' )`: the site's wall clock
			// as if it were UTC, so the offset comes back off.
			$offset = (int) round( (float) get_option( 'gmt_offset' ) * HOUR_IN_SECONDS );
			$row    = $wpdb->get_row( "SELECT success, time FROM {$table} ORDER BY id DESC LIMIT 1", ARRAY_A ); // phpcs:ignore WordPress.DB.PreparedSQL.InterpolatedNotPrepared -- $table is the prefix plus a constant.
			if ( is_array( $row ) && is_numeric( $row['time'] ) ) {
				$log = array(
					'at' => (int) $row['time'] - $offset,
					'ok' => '1' === (string) $row['success'],
				);
			}
			$last   = $wpdb->get_var( "SELECT MAX(CAST(time AS UNSIGNED)) FROM {$table} WHERE success <> '1'" ); // phpcs:ignore WordPress.DB.PreparedSQL.InterpolatedNotPrepared -- $table is the prefix plus a constant.
			$errors = is_numeric( $last ) && (int) $last > 0 ? (int) $last - $offset : null;
		}

		if ( '' === $transport || 'default' === $transport ) {
			return self::row( 'post-smtp', '' === $transport ? '' : 'mail', null, null, null, true, $log, $errors );
		}
		if ( 'smtp' === $transport ) {
			$auth = isset( $opt['auth_type'] ) && 'none' !== $opt['auth_type'];
			$host = self::filled( $opt, 'hostname' );
			$port = self::filled( $opt, 'port' );
			$cred = $auth ? ( self::filled( $opt, 'basic_auth_username' ) && self::filled( $opt, 'basic_auth_password' ) ) : null;
			return self::row( 'post-smtp', 'smtp', $host, $port, $cred, $host && $port && ( ! $auth || $cred ), $log, $errors );
		}
		if ( 0 === strpos( $transport, 'gmail' ) ) {
			$cred = self::filled( $opt, 'oauth_client_id' ) && self::filled( $opt, 'oauth_client_secret' );
			return self::row( 'post-smtp', $transport, null, null, $cred, $cred, $log, $errors );
		}
		$prefix = (string) strtok( $transport, '_' );
		$cred   = false;
		foreach ( $opt as $key => $value ) {
			if ( 0 === strpos( (string) $key, $prefix . '_' ) && preg_match( self::CREDENTIAL_KEY, (string) $key ) && is_scalar( $value ) && '' !== trim( (string) $value ) ) {
				$cred = true;
				break;
			}
		}
		return self::row( 'post-smtp', $transport, null, null, $cred, $cred, $log, $errors );
	}

	/**
	 * One `smtp` row.
	 *
	 * @param string     $plugin        Plugin id.
	 * @param string     $mailer        Mailer id the plugin is set to ('' = not set).
	 * @param bool|null  $host          Host present (null = not applicable / cannot see).
	 * @param bool|null  $port          Port present.
	 * @param bool|null  $credential    Credential present.
	 * @param bool|null  $complete      Configuration looks complete.
	 * @param array|null $log           `{at, ok}` of its last logged send, or null.
	 * @param int|null   $last_error_at Its last recorded error, or null.
	 * @return array
	 */
	private static function row( $plugin, $mailer, $host, $port, $credential, $complete, $log, $last_error_at ) {
		return array(
			'plugin'        => (string) $plugin,
			'mailer'        => substr( (string) $mailer, 0, 40 ),
			'host'          => null === $host ? null : (bool) $host,
			'port'          => null === $port ? null : (bool) $port,
			'credential'    => null === $credential ? null : (bool) $credential,
			'complete'      => null === $complete ? null : (bool) $complete,
			'log'           => $log,
			'last_error_at' => null === $last_error_at ? null : (int) $last_error_at,
		);
	}

	/**
	 * The newest row matching `$where` in a plugin's own UTC-dated error table.
	 *
	 * @param string $table    Unprefixed table.
	 * @param string $where    Fixed condition.
	 * @param string $date_col Date column.
	 * @return int|null
	 */
	private static function last_error_gmt( $table, $where, $date_col ) {
		global $wpdb;
		$table = $wpdb->prefix . $table;
		if ( ! Form_Adapter::table_exists( $table ) ) {
			return null;
		}
		$last = $wpdb->get_var( sprintf( 'SELECT MAX(%s) FROM %s WHERE %s', $date_col, $table, $where ) ); // phpcs:ignore WordPress.DB.PreparedSQL.NotPrepared -- fixed identifiers and condition written here.
		return is_string( $last ) ? Form_Adapter::to_timestamp( $last, true ) : null;
	}

	/**
	 * Whether a settings array holds any non-empty credential-named value.
	 *
	 * @param array $section Settings.
	 * @return bool
	 */
	private static function any_credential( array $section ) {
		foreach ( $section as $key => $value ) {
			if ( preg_match( self::CREDENTIAL_KEY, (string) $key ) && is_scalar( $value ) && '' !== trim( (string) $value ) ) {
				return true;
			}
		}
		return false;
	}

	/**
	 * Whether any non-empty credential-named constant starts with `$prefix`.
	 *
	 * @param string $prefix Constant prefix.
	 * @return bool
	 */
	private static function any_constant( $prefix ) {
		$all = get_defined_constants( true );
		foreach ( isset( $all['user'] ) ? $all['user'] : array() as $name => $value ) {
			if ( 0 === strpos( $name, $prefix ) && preg_match( self::CREDENTIAL_KEY, $name ) && is_scalar( $value ) && '' !== (string) $value ) {
				return true;
			}
		}
		return false;
	}

	/**
	 * Whether `$key` holds a non-empty value.
	 *
	 * @param array  $data Settings.
	 * @param string $key  Key.
	 * @return bool
	 */
	private static function filled( array $data, $key ) {
		return isset( $data[ $key ] ) && is_scalar( $data[ $key ] ) && '' !== trim( (string) $data[ $key ] );
	}

	/**
	 * Whether a plugin file is active.
	 *
	 * @param string $file Plugin file.
	 * @return bool
	 */
	private static function active( $file ) {
		if ( ! function_exists( 'is_plugin_active' ) && is_readable( ABSPATH . 'wp-admin/includes/plugin.php' ) ) {
			require_once ABSPATH . 'wp-admin/includes/plugin.php';
		}
		return function_exists( 'is_plugin_active' ) && is_plugin_active( $file );
	}
}
