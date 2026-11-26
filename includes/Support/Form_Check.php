<?php
/**
 * The `/forms` route.
 *
 * @package JGMaintenance
 */

namespace JGMaintenance\Support;

use JGMaintenance\Client\Mail_Monitor;
use JGMaintenance\Support\Forms\Cf7_Adapter;
use JGMaintenance\Support\Forms\Fluent_Adapter;
use JGMaintenance\Support\Forms\Form_Adapter;
use JGMaintenance\Support\Forms\Gravity_Adapter;
use JGMaintenance\Support\Forms\Mail_Audit;
use JGMaintenance\Support\Forms\Ninja_Adapter;
use JGMaintenance\Support\Forms\Woo_Adapter;
use JGMaintenance\Support\Forms\Wpforms_Adapter;

defined( 'ABSPATH' ) || exit;

/**
 * The `/forms` route.
 *
 * Form checks for the hub: does this site's contact form still reach a person?
 *
 * Contract #25 (1.61.0), `POST /jgm/v1/forms {action, ...}`. Three actions,
 * from harmless to careful:
 *
 * * `report` (read-only): the mail delivery path (`Forms\Mail_Audit`) and
 *   every form of Contact Form 7, Gravity Forms, WPForms, Fluent Forms and
 *   Ninja Forms, plus WooCommerce's checkout as a proxy, each with what the
 *   form plugin itself recorded about real use (`entries`), whether it takes
 *   payments (`transactional`) and whether a test could be run (`testable`,
 *   `untestable_reason`). Counts only, never what anybody submitted.
 * * `mail_probe`: one `wp_mail()` to the hub's own probe address, so the hub
 *   can see whether mail from this site arrives at all.
 * * `test`: one synthetic submission of one form, through the form plugin's
 *   own submission API, with every message the submission sends redirected to
 *   the hub's probe address; the entry it created is written to the audit
 *   log by its id and then deleted.
 *
 * **The recipient rule is the whole of what keeps this from being a way to
 * send mail.** Both active actions take the address to write to from the hub,
 * and a request that is validly signed is still only trusted to name an
 * address *on the hub's own domain*: the host of `client.hub_url` (learned
 * from the branding push) or the hub's parent domain (that host minus its
 * first label, only for a host of three labels or more that is not an IP
 * address or `localhost`), or a subdomain of either. Anything else is
 * `bad_recipient`; a site that has not learned its hub's address yet is
 * `no_hub`. One probe per `PROBE_INTERVAL`, one test at a time and one per
 * form per `TEST_INTERVAL` keep even a correct address from being used to
 * send much.
 *
 * **While a test runs, nobody but the hub is mailed.** The recipient guard
 * (`arm()`) sits on three hooks: the `wp_mail` filter, last, rewrites `to` to
 * the probe address and drops every `To:`/`Cc:`/`Bcc:` header; `pre_wp_mail`
 * refuses a message whose recipients changed again after that; and
 * `phpmailer_init`, last, replaces whatever recipients PHPMailer was given
 * (and those of the copy WPO365's Graph mailer sends from). A
 * site whose `wp_mail()` was replaced by code this plugin has not read
 * (`mail_replaced`), or whose mail plugin adds fixed recipients inside its own
 * mailer (Post SMTP, WPO365 "send as BCC": `forced_recipients`), is not
 * tested at all. What the guard cannot
 * reach is a form plugin's own side effects that are not mail — a webhook, a
 * CRM contact — which is why the hub offers the test per form, off by
 * default, and the site owner can veto it here (`client.form_tests_enabled`,
 * absent = on, the settings screen).
 *
 * Every probe, test and refusal of either is audited. Answers are ids.
 */
class Form_Check {

	/** The site owner's switch (absent = on). */
	const SETTING = 'client.form_tests_enabled';

	/** Per-form test times. Own option, not autoloaded. */
	const OPTION = 'bulw_form_check';

	/** Most forms in a report. */
	const MAX_FORMS = 100;

	/** Seconds between two mail probes. */
	const PROBE_INTERVAL = 600;

	/** Seconds between two tests of the same form. */
	const TEST_INTERVAL = 21600;

	/** Seconds a test holds the one-at-a-time lock. */
	const BUSY_TTL = 60;

	/** Most messages recorded for one test. */
	const MAX_MAILS = 10;

	/** What a hub probe token looks like. */
	const TOKEN_PATTERN = '/^[A-Za-z0-9_-]{8,64}$/';

	/** The header naming the probe a message belongs to. */
	const PROBE_HEADER = 'X-Bulwarden-Probe';

	/**
	 * Form plugin adapters (built on first use).
	 *
	 * @var Form_Adapter[]|null
	 */
	private static $adapters = null;

	/**
	 * The armed recipient guard, or null.
	 *
	 * @var array|null
	 */
	private static $guard = null;

	/**
	 * What the running test knows so far, for the shutdown trail.
	 *
	 * @var array|null
	 */
	private static $running = null;

	/**
	 * Whether the site owner allows mail probes and form tests.
	 *
	 * @return bool
	 */
	public static function enabled() {
		return (bool) Settings_Store::get( self::SETTING, true );
	}

	/**
	 * Health block: `{available, site_switch}`.
	 *
	 * @return array
	 */
	public static function health() {
		return array(
			'available'   => true,
			'site_switch' => self::enabled(),
		);
	}

	/**
	 * Whether a form test is running in this request.
	 *
	 * @return bool
	 */
	public static function is_running() {
		return null !== self::$running;
	}

	/**
	 * Route entry point.
	 *
	 * @param string $action `report`, `mail_probe` or `test`.
	 * @param array  $params `to`, `token`, `plugin`, `form_id`.
	 * @return array
	 */
	public static function handle( $action, array $params ) {
		$get = function ( $key ) use ( $params ) {
			return isset( $params[ $key ] ) && is_scalar( $params[ $key ] ) ? trim( (string) $params[ $key ] ) : '';
		};
		switch ( (string) $action ) {
			case 'report':
				return self::report();
			case 'mail_probe':
				return self::mail_probe( $get( 'to' ), $get( 'token' ) );
			case 'test':
				return self::test( $get( 'plugin' ), $get( 'form_id' ), $get( 'to' ), $get( 'token' ) );
			default:
				return array(
					'ok'      => false,
					'action'  => (string) $action,
					'refused' => 'unknown_action',
				);
		}
	}

	/**
	 * The report.
	 *
	 * @return array
	 */
	public static function report() {
		$mail    = Mail_Audit::report();
		$forms   = array();
		$plugins = array();
		$more    = false;

		foreach ( self::adapters() as $adapter ) {
			try {
				if ( ! $adapter->available() ) {
					continue;
				}
				$row  = array(
					'plugin'  => $adapter->id(),
					'version' => substr( (string) $adapter->version(), 0, 40 ),
					'entries' => $adapter->keeps_entries(),
					'test'    => $adapter->supports_test(),
					'error'   => null,
				);
				$room = self::MAX_FORMS - count( $forms );
				if ( $room <= 0 ) {
					$more      = true;
					$plugins[] = $row;
					continue;
				}
				$items = (array) $adapter->forms( $room + 1 );
				if ( count( $items ) > $room ) {
					$more  = true;
					$items = array_slice( $items, 0, $room );
				}
				$forms     = array_merge( $forms, $items );
				$plugins[] = $row;
			} catch ( \Throwable $e ) {
				$plugins[] = array(
					'plugin'  => $adapter->id(),
					'version' => '',
					'entries' => false,
					'test'    => false,
					'error'   => 'exception',
				);
			}
		}

		$site_reason = self::site_reason( $mail );
		if ( '' !== $site_reason ) {
			foreach ( $forms as $i => $item ) {
				if ( ! empty( $item['testable'] ) ) {
					$forms[ $i ]['testable']          = false;
					$forms[ $i ]['untestable_reason'] = $site_reason;
				}
			}
		}

		return array(
			'ok'              => true,
			'action'          => 'report',
			'site_switch'     => self::enabled(),
			'mail'            => $mail,
			'plugins'         => $plugins,
			'forms'           => $forms,
			'forms_truncated' => $more,
			'generated_at'    => time(),
		);
	}

	/**
	 * Send one probe mail to the hub.
	 *
	 * @param string $to    Probe address.
	 * @param string $token Probe token.
	 * @return array
	 */
	public static function mail_probe( $to, $token ) {
		$refused = self::refusal_common( $to, $token );
		if ( '' === $refused && ! Once::claim( 'form_mail_probe', self::PROBE_INTERVAL ) ) {
			$refused = 'throttled';
		}
		if ( '' !== $refused ) {
			return self::refuse( 'mail_probe', $refused );
		}

		$subject = sprintf( 'Bulwarden mail check %s', $token );
		$body    = sprintf(
			"This is an automated delivery check sent by the Bulwarden plugin on %1\$s at %2\$s UTC.\nYour maintenance provider uses it to confirm that this site can send email. It needs no reply.\n\nReference: %3\$s\n",
			home_url( '/' ),
			gmdate( 'Y-m-d H:i' ),
			$token
		);

		self::arm( $to, $token, false );
		$sent = false;
		try {
			$sent = (bool) wp_mail( $to, $subject, $body, array( sprintf( '%s: %s', self::PROBE_HEADER, $token ) ) );
		} catch ( \Throwable $e ) {
			$sent = false;
		}
		$mails = self::disarm();

		$error = null;
		if ( ! $sent ) {
			$error = 'not_sent';
			foreach ( $mails as $mail ) {
				if ( ! empty( $mail['blocked'] ) ) {
					$error = 'blocked';
				} elseif ( false === $mail['sent'] && 'blocked' !== $error ) {
					$error = 'wp_mail_failed';
				}
			}
		}
		$transport = self::transport();

		Audit_Log::record(
			Audit_Log::FORM_MAIL_PROBE,
			array(
				'sent'      => $sent,
				'error'     => $error,
				'transport' => $transport,
				'token'     => $token,
			)
		);

		return array(
			'ok'        => true,
			'action'    => 'mail_probe',
			'sent'      => $sent,
			'transport' => $transport,
			'error'     => $error,
		);
	}

	/**
	 * Run one synthetic submission of one form.
	 *
	 * @param string $plugin  Plugin id.
	 * @param string $form_id Form id.
	 * @param string $to      Probe address.
	 * @param string $token   Probe token.
	 * @return array
	 */
	public static function test( $plugin, $form_id, $to, $token ) {
		$plugin  = sanitize_key( (string) $plugin );
		$form_id = (string) $form_id;

		$refused = self::refusal_common( $to, $token );
		$adapter = null;
		$form    = null;
		if ( '' === $refused ) {
			$adapter = self::adapter( $plugin );
			if ( 'woocommerce' === $plugin ) {
				$refused = 'transactional';
			} elseif ( null === $adapter ) {
				$refused = 'unsupported_plugin';
			} elseif ( ! $adapter->available() ) {
				$refused = 'not_found';
			} elseif ( ! $adapter->supports_test() ) {
				$refused = 'unsupported_plugin';
			} elseif ( ! preg_match( '/^[0-9]{1,20}$/', $form_id ) ) {
				$refused = 'not_found';
			}
		}
		if ( '' === $refused ) {
			try {
				$form = $adapter->find( $form_id );
				if ( null === $form ) {
					$refused = 'not_found';
				} else {
					$item = $adapter->describe( $form );
					if ( empty( $item['testable'] ) ) {
						$refused = ! empty( $item['untestable_reason'] ) ? (string) $item['untestable_reason'] : 'unsupported_field';
					}
				}
			} catch ( \Throwable $e ) {
				$refused = 'not_found';
			}
		}
		if ( '' === $refused ) {
			$refused = self::site_reason( null );
		}
		$key = substr( md5( $plugin . ':' . $form_id ), 0, 16 );
		if ( '' === $refused && self::tested_recently( $key ) ) {
			$refused = 'throttled';
		}
		if ( '' === $refused && ! Once::claim( 'form_test_busy', self::BUSY_TTL ) ) {
			$refused = 'busy';
		}
		if ( '' === $refused && self::tested_recently( $key ) ) {
			$refused = 'throttled';
		}
		if ( '' !== $refused ) {
			return self::refuse(
				'test',
				$refused,
				array(
					'plugin'  => $plugin,
					'form_id' => $form_id,
				)
			);
		}

		self::mark_tested( $key );
		return self::run_test( $adapter, $form, $plugin, $form_id, $to, $token );
	}

	/**
	 * The test itself, once every refusal has been passed.
	 *
	 * @param Form_Adapter $adapter Adapter.
	 * @param mixed        $form    Form handle.
	 * @param string       $plugin  Plugin id.
	 * @param string       $form_id Form id.
	 * @param string       $to      Probe address.
	 * @param string       $token   Probe token.
	 * @return array
	 */
	private static function run_test( $adapter, $form, $plugin, $form_id, $to, $token ) {
		$started = microtime( true );
		$ctx     = array(
			'to'      => $to,
			'token'   => $token,
			'name'    => 'Bulwarden form check',
			'message' => sprintf(
				'Bulwarden form check: an automated test of this form by the Bulwarden plugin on %1$s at %2$s UTC. The entry is deleted straight after the test. Reference: %3$s',
				home_url( '/' ),
				gmdate( 'Y-m-d H:i' ),
				$token
			),
		);

		Audit_Log::record(
			Audit_Log::FORM_TEST_STARTED,
			array(
				'plugin'  => $plugin,
				'form_id' => $form_id,
				'token'   => $token,
			)
		);
		self::$running = array(
			'plugin'   => $plugin,
			'form_id'  => $form_id,
			'entry_id' => null,
		);
		register_shutdown_function( array( __CLASS__, 'on_shutdown' ) );

		self::arm( $to, $token, true );
		$level = ob_get_level();
		ob_start();
		try {
			$result = $adapter->submit( $form, $ctx );
		} catch ( \Throwable $e ) {
			$result = array(
				'outcome'       => 'exception',
				'plugin_status' => 'exception',
				'entry_id'      => null,
				'entry_known'   => $adapter->keeps_entries(),
				'validation'    => array(),
				'cleanup'       => array(),
			);
		} finally {
			while ( ob_get_level() > $level ) {
				ob_end_clean();
			}
			$mails = self::disarm();
		}

		$entry_id = isset( $result['entry_id'] ) ? $result['entry_id'] : null;
		$deleted  = null;
		if ( null !== $entry_id ) {
			self::$running['entry_id'] = $entry_id;
			// Written before the delete is tried, so a delete that fails —
			// or a request that ends inside it — leaves the id in the log.
			Audit_Log::record(
				Audit_Log::FORM_TEST_ENTRY,
				array(
					'plugin'   => $plugin,
					'form_id'  => $form_id,
					'entry_id' => $entry_id,
				)
			);
			try {
				$deleted = (bool) $adapter->delete_entry( $form, $entry_id, $result, $ctx );
			} catch ( \Throwable $e ) {
				$deleted = false;
			}
			if ( ! $deleted ) {
				Audit_Log::record(
					Audit_Log::FORM_TEST_CLEANUP_FAILED,
					array(
						'plugin'   => $plugin,
						'form_id'  => $form_id,
						'entry_id' => $entry_id,
					)
				);
			}
		}

		$outcome = (string) $result['outcome'];
		if ( 'passed' === $outcome || 'mail_failed' === $outcome ) {
			foreach ( $mails as $mail ) {
				if ( ! empty( $mail['blocked'] ) ) {
					$outcome = 'mail_blocked';
					break;
				}
				if ( false === $mail['sent'] ) {
					$outcome = 'mail_failed';
				}
			}
		}

		$answer = array(
			'ok'            => true,
			'action'        => 'test',
			'plugin'        => $plugin,
			'form_id'       => $form_id,
			'outcome'       => $outcome,
			'plugin_status' => (string) $result['plugin_status'],
			'entry_created' => ! empty( $result['entry_known'] ) ? null !== $entry_id : ( null !== $entry_id ? true : null ),
			'entry_id'      => $entry_id,
			'entry_deleted' => $deleted,
			'mails'         => $mails,
			'validation'    => isset( $result['validation'] ) ? array_values( (array) $result['validation'] ) : array(),
			'duration_ms'   => (int) round( ( microtime( true ) - $started ) * 1000 ),
		);

		Audit_Log::record(
			Audit_Log::FORM_TEST_COMPLETED,
			array(
				'plugin'        => $plugin,
				'form_id'       => $form_id,
				'outcome'       => $outcome,
				'entry_id'      => $entry_id,
				'entry_deleted' => $deleted,
				'mails'         => count( $mails ),
			)
		);
		self::$running = null;
		return $answer;
	}

	/**
	 * Shutdown: a test whose request ended before it finished leaves a line.
	 *
	 * @return void
	 */
	public static function on_shutdown() {
		if ( null === self::$running ) {
			return;
		}
		$running       = self::$running;
		self::$running = null;
		Audit_Log::record( Audit_Log::FORM_TEST_ABORTED, $running );
	}

	/**
	 * The refusals both active actions share: switch, token, recipient.
	 *
	 * @param string $to    Probe address.
	 * @param string $token Probe token.
	 * @return string Refusal id, or ''.
	 */
	private static function refusal_common( $to, $token ) {
		if ( ! self::enabled() ) {
			return 'site_switch_off';
		}
		if ( ! preg_match( self::TOKEN_PATTERN, (string) $token ) ) {
			return 'bad_token';
		}
		return self::check_recipient( $to );
	}

	/**
	 * The recipient rule: one address, on the paired hub's host, the hub's
	 * parent domain, or a subdomain of either.
	 *
	 * @param string $to Address.
	 * @return string Refusal id (`bad_recipient`, `no_hub`), or '' when allowed.
	 */
	public static function check_recipient( $to ) {
		$to = (string) $to;
		if ( '' === $to || strlen( $to ) > 254 || preg_match( '/[\s,;<>"\'\\\\]/', $to ) || 1 !== substr_count( $to, '@' ) || ! is_email( $to ) ) {
			return 'bad_recipient';
		}
		$host = self::hub_host();
		if ( '' === $host ) {
			return 'no_hub';
		}
		return self::domain_allowed( substr( $to, strpos( $to, '@' ) + 1 ), $host ) ? '' : 'bad_recipient';
	}

	/**
	 * Whether a recipient domain may receive a probe from a hub at `$host`:
	 * it equals, or ends with `.` + , the hub host or the hub's parent domain
	 * (lowercased, one trailing dot dropped). The hub pins the same cases
	 * (`sites.forms_delivery.probe_domain_allowed`).
	 *
	 * @param string $domain Recipient domain.
	 * @param string $host   Hub host, lowercased.
	 * @return bool
	 */
	public static function domain_allowed( $domain, $host ) {
		$domain = strtolower( (string) $domain );
		if ( '.' === substr( $domain, -1 ) ) {
			$domain = substr( $domain, 0, -1 );
		}
		$host = (string) $host;
		if ( '' === $domain || '' === $host ) {
			return false;
		}
		$bases  = array( $host );
		$parent = self::hub_parent_domain( $host );
		if ( '' !== $parent ) {
			$bases[] = $parent;
		}
		foreach ( $bases as $base ) {
			if ( $domain === $base ) {
				return true;
			}
			$suffix = '.' . $base;
			if ( strlen( $domain ) > strlen( $suffix ) && substr( $domain, -strlen( $suffix ) ) === $suffix ) {
				return true;
			}
		}
		return false;
	}

	/**
	 * The hub's parent domain: its host minus the first label, or '' when the
	 * host has fewer than three labels or is an IP address or `localhost`
	 * (so a hub at `bulwarden.net` never widens to `net`).
	 *
	 * @param string $host Hub host, lowercased.
	 * @return string
	 */
	public static function hub_parent_domain( $host ) {
		$host = trim( (string) $host, '[]' );
		if ( '' === $host || 'localhost' === $host || false !== filter_var( $host, FILTER_VALIDATE_IP ) ) {
			return '';
		}
		$labels = explode( '.', $host );
		if ( count( $labels ) < 3 || in_array( '', $labels, true ) ) {
			return '';
		}
		return implode( '.', array_slice( $labels, 1 ) );
	}

	/**
	 * The paired hub's host, lowercased, or ''.
	 *
	 * @return string
	 */
	public static function hub_host() {
		$hub = (string) Settings_Store::get( 'client.hub_url' );
		if ( '' === $hub ) {
			return '';
		}
		$host = wp_parse_url( $hub, PHP_URL_HOST );
		return is_string( $host ) ? rtrim( strtolower( $host ), '.' ) : '';
	}

	/**
	 * Site-wide reasons a test cannot run: an unread `wp_mail()`
	 * replacement, a mail plugin's fixed recipients, the owner's switch.
	 *
	 * @param array|null $mail The report's mail block, if already built.
	 * @return string Reason id, or ''.
	 */
	private static function site_reason( $mail ) {
		$wp_mail = is_array( $mail ) ? $mail['wp_mail'] : Mail_Audit::wp_mail();
		$forced  = is_array( $mail ) ? $mail['forced_recipients'] : Mail_Audit::forced_recipients();
		if ( true === $wp_mail['replaced'] && true !== $wp_mail['guarded'] ) {
			return 'mail_replaced';
		}
		if ( null === $wp_mail['replaced'] ) {
			// Cannot tell who sends mail, so cannot promise who receives it.
			return 'mail_replaced';
		}
		if ( true === $forced ) {
			return 'forced_recipients';
		}
		if ( ! self::enabled() ) {
			return 'site_switch_off';
		}
		return '';
	}

	/**
	 * A refusal answer, audited.
	 *
	 * @param string $action  Action.
	 * @param string $refused Refusal id.
	 * @param array  $extra   Extra audit context.
	 * @return array
	 */
	private static function refuse( $action, $refused, array $extra = array() ) {
		Audit_Log::record(
			Audit_Log::FORM_CHECK_REFUSED,
			array_merge(
				array(
					'action'  => $action,
					'refused' => $refused,
				),
				$extra
			)
		);
		return array(
			'ok'      => false,
			'action'  => $action,
			'refused' => $refused,
		);
	}

	/**
	 * Whether a form was tested within `TEST_INTERVAL`.
	 *
	 * @param string $key Form key.
	 * @return bool
	 */
	private static function tested_recently( $key ) {
		$data = get_option( self::OPTION, array() );
		$at   = is_array( $data ) && isset( $data['tests'][ $key ] ) ? (int) $data['tests'][ $key ] : 0;
		return $at > time() - self::TEST_INTERVAL;
	}

	/**
	 * Note a form as tested now (keeping only entries inside the interval).
	 *
	 * @param string $key Form key.
	 * @return void
	 */
	private static function mark_tested( $key ) {
		$data  = get_option( self::OPTION, array() );
		$tests = is_array( $data ) && isset( $data['tests'] ) && is_array( $data['tests'] ) ? $data['tests'] : array();
		$cut   = time() - self::TEST_INTERVAL;
		foreach ( $tests as $k => $at ) {
			if ( (int) $at <= $cut ) {
				unset( $tests[ $k ] );
			}
		}
		$tests[ $key ] = time();
		update_option( self::OPTION, array( 'tests' => $tests ), false );
	}

	/**
	 * The transport Mail_Monitor saw last.
	 *
	 * @return string
	 */
	private static function transport() {
		try {
			$snap = Mail_Monitor::snapshot();
			return (string) $snap['transport'];
		} catch ( \Throwable $e ) {
			return '';
		}
	}

	/**
	 * The adapters, in report order.
	 *
	 * @return Form_Adapter[]
	 */
	private static function adapters() {
		if ( null === self::$adapters ) {
			self::$adapters = array();
			foreach ( array( Cf7_Adapter::class, Gravity_Adapter::class, Wpforms_Adapter::class, Fluent_Adapter::class, Ninja_Adapter::class, Woo_Adapter::class ) as $class_name ) {
				if ( class_exists( $class_name ) ) {
					self::$adapters[] = new $class_name();
				}
			}
		}
		return self::$adapters;
	}

	/**
	 * One adapter by plugin id.
	 *
	 * @param string $plugin Plugin id.
	 * @return Form_Adapter|null
	 */
	private static function adapter( $plugin ) {
		foreach ( self::adapters() as $adapter ) {
			if ( $adapter->id() === $plugin ) {
				return $adapter;
			}
		}
		return null;
	}

	/*
	 * The recipient guard.
	 */

	/**
	 * Arm the guard: every message until `disarm()` goes to `$to` only.
	 *
	 * @param string $to          Probe address (already checked).
	 * @param string $token       Probe token.
	 * @param bool   $tag_subject Prefix each subject with the token.
	 * @return void
	 */
	public static function arm( $to, $token, $tag_subject ) {
		self::$guard = array(
			'to'          => (string) $to,
			'token'       => (string) $token,
			'tag_subject' => (bool) $tag_subject,
			'mails'       => array(),
			'open'        => -1,
			'checked'     => true,
		);
		add_filter( 'wp_mail', array( __CLASS__, 'guard_wp_mail' ), PHP_INT_MAX );
		add_filter( 'pre_wp_mail', array( __CLASS__, 'guard_pre_wp_mail' ), PHP_INT_MAX, 2 );
		add_action( 'phpmailer_init', array( __CLASS__, 'guard_phpmailer' ), PHP_INT_MAX );
		add_action( 'wp_mail_succeeded', array( __CLASS__, 'note_sent' ) );
		add_action( 'wp_mail_failed', array( __CLASS__, 'note_failed' ) );
	}

	/**
	 * Disarm the guard and return what it saw: `[{sent, blocked}]`.
	 *
	 * @return array
	 */
	public static function disarm() {
		remove_filter( 'wp_mail', array( __CLASS__, 'guard_wp_mail' ), PHP_INT_MAX );
		remove_filter( 'pre_wp_mail', array( __CLASS__, 'guard_pre_wp_mail' ), PHP_INT_MAX );
		remove_action( 'phpmailer_init', array( __CLASS__, 'guard_phpmailer' ), PHP_INT_MAX );
		remove_action( 'wp_mail_succeeded', array( __CLASS__, 'note_sent' ) );
		remove_action( 'wp_mail_failed', array( __CLASS__, 'note_failed' ) );
		$mails       = null !== self::$guard ? self::$guard['mails'] : array();
		self::$guard = null;
		return array_values( $mails );
	}

	/**
	 * `wp_mail` filter, last: the probe address is the only recipient.
	 *
	 * @param array $atts `wp_mail()` arguments.
	 * @return array
	 */
	public static function guard_wp_mail( $atts ) {
		if ( null === self::$guard || ! is_array( $atts ) ) {
			return $atts;
		}
		$headers   = self::strip_recipient_headers( isset( $atts['headers'] ) ? $atts['headers'] : array() );
		$headers[] = sprintf( '%s: %s', self::PROBE_HEADER, self::$guard['token'] );

		$atts['to']      = self::$guard['to'];
		$atts['headers'] = $headers;
		if ( self::$guard['tag_subject'] ) {
			$atts['subject'] = sprintf( '[Bulwarden form check %s] %s', self::$guard['token'], isset( $atts['subject'] ) ? (string) $atts['subject'] : '' );
		}

		if ( count( self::$guard['mails'] ) < self::MAX_MAILS ) {
			self::$guard['mails'][] = array(
				'sent'    => null,
				'blocked' => false,
			);
			self::$guard['open']    = count( self::$guard['mails'] ) - 1;
		} else {
			self::$guard['open'] = -1;
		}
		self::$guard['checked'] = false;
		return $atts;
	}

	/**
	 * `pre_wp_mail`, last: refuse a message whose recipients changed again
	 * after the guard rewrote them.
	 *
	 * Only checked for a message the `wp_mail` filter has just rewritten:
	 * Post SMTP's replacement runs `pre_wp_mail` *before* that filter, on the
	 * original arguments, and the guard must not refuse those.
	 *
	 * @param mixed $result Short-circuit value so far.
	 * @param array $atts   `wp_mail()` arguments.
	 * @return mixed
	 */
	public static function guard_pre_wp_mail( $result, $atts ) {
		if ( null === self::$guard || null !== $result || self::$guard['checked'] ) {
			return $result;
		}
		self::$guard['checked'] = true;
		foreach ( self::recipients( is_array( $atts ) ? $atts : array() ) as $address ) {
			if ( strtolower( $address ) !== strtolower( self::$guard['to'] ) ) {
				self::mark( false, true );
				return false;
			}
		}
		return $result;
	}

	/**
	 * `phpmailer_init`, last: whatever PHPMailer was handed, the probe
	 * address is the only recipient.
	 *
	 * @param object $phpmailer PHPMailer.
	 * @return void
	 */
	public static function guard_phpmailer( $phpmailer ) {
		if ( null === self::$guard || ! is_object( $phpmailer ) ) {
			return;
		}
		// WPO365's Graph mailer swaps PHPMailer, in this same hook, for a
		// sender of its own that sends from a copy of the original
		// (`phpmailer_data`): the copy is what must hold only the probe.
		if ( isset( $phpmailer->phpmailer_data ) && is_object( $phpmailer->phpmailer_data ) && $phpmailer->phpmailer_data !== $phpmailer ) {
			self::guard_phpmailer( $phpmailer->phpmailer_data );
		}
		$found = array();
		foreach ( array( 'getToAddresses', 'getCcAddresses', 'getBccAddresses' ) as $method ) {
			if ( method_exists( $phpmailer, $method ) ) {
				foreach ( (array) $phpmailer->$method() as $pair ) {
					$found[] = is_array( $pair ) && isset( $pair[0] ) ? strtolower( (string) $pair[0] ) : '';
				}
			}
		}
		if ( array( strtolower( self::$guard['to'] ) ) === array_values( array_unique( $found ) ) ) {
			return;
		}
		if ( method_exists( $phpmailer, 'clearAllRecipients' ) && method_exists( $phpmailer, 'addAddress' ) ) {
			$phpmailer->clearAllRecipients();
			$phpmailer->addAddress( self::$guard['to'] );
		}
	}

	/**
	 * `wp_mail_succeeded`.
	 *
	 * @param mixed $data Mail data.
	 * @return void
	 */
	public static function note_sent( $data ) {
		unset( $data );
		self::mark( true, false );
	}

	/**
	 * `wp_mail_failed`.
	 *
	 * @param mixed $error WP_Error.
	 * @return void
	 */
	public static function note_failed( $error ) {
		unset( $error );
		self::mark( false, false );
	}

	/**
	 * Record the open message's outcome.
	 *
	 * @param bool $sent    Sent.
	 * @param bool $blocked Refused by the guard.
	 * @return void
	 */
	private static function mark( $sent, $blocked ) {
		if ( null === self::$guard ) {
			return;
		}
		$open = (int) self::$guard['open'];
		if ( $open >= 0 && isset( self::$guard['mails'][ $open ] ) && null === self::$guard['mails'][ $open ]['sent'] ) {
			self::$guard['mails'][ $open ]['sent']    = (bool) $sent;
			self::$guard['mails'][ $open ]['blocked'] = (bool) $blocked;
		}
	}

	/**
	 * Headers without any `To:`, `Cc:` or `Bcc:` line, as a list.
	 *
	 * @param string|array $headers Headers.
	 * @return array
	 */
	public static function strip_recipient_headers( $headers ) {
		$lines = is_array( $headers ) ? $headers : preg_split( "/\r\n|\r|\n/", (string) $headers );
		$out   = array();
		foreach ( (array) $lines as $line ) {
			$line = (string) $line;
			if ( '' === trim( $line ) || preg_match( '/^\s*(to|cc|bcc)\s*:/i', $line ) ) {
				continue;
			}
			$out[] = $line;
		}
		return $out;
	}

	/**
	 * Every address a set of `wp_mail()` arguments would send to.
	 *
	 * @param array $atts Arguments.
	 * @return string[]
	 */
	public static function recipients( array $atts ) {
		$raw = array();
		$to  = isset( $atts['to'] ) ? $atts['to'] : array();
		foreach ( is_array( $to ) ? $to : explode( ',', (string) $to ) as $item ) {
			$raw[] = (string) $item;
		}
		$headers = isset( $atts['headers'] ) ? $atts['headers'] : array();
		foreach ( is_array( $headers ) ? $headers : preg_split( "/\r\n|\r|\n/", (string) $headers ) as $line ) {
			if ( preg_match( '/^\s*(to|cc|bcc)\s*:(.*)$/i', (string) $line, $m ) ) {
				foreach ( explode( ',', $m[2] ) as $item ) {
					$raw[] = $item;
				}
			}
		}
		$out = array();
		foreach ( $raw as $item ) {
			$item = trim( $item );
			if ( preg_match( '/<([^>]*)>/', $item, $m ) ) {
				$item = trim( $m[1] );
			}
			if ( '' !== $item ) {
				$out[] = $item;
			}
		}
		return $out;
	}
}
