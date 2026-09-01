<?php
/**
 * How this site sends email, and whether it is arriving.
 *
 * **The most common invisible failure on a managed WordPress site.** A contact
 * form that stops delivering, a WooCommerce order confirmation that never
 * arrives, a password reset nobody receives — none of them shows up anywhere.
 * WordPress raises `wp_mail_failed` and then throws the error away; nothing in
 * wp-admin keeps a count, and the site looks perfectly healthy from outside
 * while it quietly stops talking to its customers. The first anybody hears is a
 * phone call weeks later.
 *
 * So this counts. Two hooks and a rolling window:
 *
 * * `wp_mail` (filter) — every attempt, counted and passed through untouched.
 * * `wp_mail_failed` (action) — every failure, with the error WordPress was
 *   about to discard.
 * * `phpmailer_init` — what is actually sending: PHP's `mail()`, an SMTP host,
 *   or `sendmail`. Read from PHPMailer *after* every plugin has configured it,
 *   which is the only moment the answer is true.
 *
 * **Nothing about a message is stored.** Not the recipient, not the subject,
 * not the body — a maintenance product has no business keeping a log of
 * somebody's customers' email addresses, and a hub that held one would be a
 * far more interesting thing to break into. What is kept is a count, a
 * timestamp, and the transport's own error text.
 *
 * **The counters are a rolling seven days, bucketed by day.** A lifetime total
 * answers nothing: "4,812 sent" is the same number on a site that stopped
 * sending a month ago. Per-day buckets make "this site sent nothing yesterday"
 * — which is the actual signal — a question the hub can ask.
 *
 * **Its own option, not `bulw_settings`.** This is written on requests that send
 * mail, which on a busy site is many of them, and `Settings_Store` is a single
 * autoloaded row holding credentials and backup configuration. Writing that row
 * from a `wp_mail` hook is asking for a lost update on the one row that must not
 * lose one.
 *
 * @package JGMaintenance
 */

namespace JGMaintenance\Client;

defined( 'ABSPATH' ) || exit;

/**
 * Counts what this site sends, and works out what is sending it.
 */
class Mail_Monitor {

	/** Its own option row — see the class docstring. Not autoloaded. */
	const OPTION = 'bulw_mail';

	/** Days of history kept. */
	const WINDOW_DAYS = 7;

	/** Longest error text stored. */
	const MAX_ERROR = 500;

	/**
	 * Most recent failures kept, with their reason.
	 *
	 * A count says something is wrong; the error says what. Five is enough to
	 * tell "the SMTP password is wrong" from "one recipient's domain bounced",
	 * which is the distinction that decides who fixes it.
	 */
	const MAX_RECENT = 5;

	/**
	 * SMTP-handling plugins, by the file that identifies each.
	 *
	 * Used only to *name* what is configuring mail. The transport itself is read
	 * from PHPMailer, which is the truth; this answers the operator's next
	 * question, which is always "so where do I go to change it?".
	 *
	 * @var array<string,string>
	 */
	private static $known_plugins = array(
		'wp-mail-smtp/wp_mail_smtp.php' => 'WP Mail SMTP',
		'post-smtp/postman-smtp.php'    => 'Post SMTP',
		'easy-wp-smtp/easy-wp-smtp.php' => 'Easy WP SMTP',
		'fluent-smtp/fluent-smtp.php'   => 'FluentSMTP',
		'wp-ses/wp-ses.php'             => 'WP Offload SES',
		'mailgun/mailgun.php'           => 'Mailgun',
		'sendgrid-email-delivery-simplified/wpsendgrid.php' => 'SendGrid',
		'wp-smtp/wp-smtp.php'           => 'WP SMTP',
		'smtp-mailer/main.php'          => 'SMTP Mailer',
		'gmail-smtp/main.php'           => 'Gmail SMTP',
		'wp-mail-bank/wp-mail-bank.php' => 'Mail Bank',
		'sendinblue-subscribe-form-and-newsletter/sendinblue.php' => 'Brevo (Sendinblue)',
	);

	/**
	 * Register the hooks.
	 *
	 * All three are cheap and none of them changes anything: `wp_mail` returns
	 * its argument untouched, `wp_mail_failed` is an action, and
	 * `phpmailer_init` takes the object by reference and only reads it.
	 *
	 * @return void
	 */
	public static function init() {
		// Priority `PHP_INT_MAX` so the count reflects what is actually about to
		// be sent: a plugin filtering `wp_mail` to `false` (a "disable all
		// email" switch, a staging guard) has already run, and counting before
		// it would report mail this site never attempted.
		add_filter( 'wp_mail', array( __CLASS__, 'count_attempt' ), PHP_INT_MAX );
		add_action( 'wp_mail_failed', array( __CLASS__, 'record_failure' ) );
		// Last, for the same reason in reverse: every SMTP plugin configures
		// PHPMailer on this hook, and the transport is only true once they all
		// have.
		add_action( 'phpmailer_init', array( __CLASS__, 'record_transport' ), PHP_INT_MAX );
	}

	/**
	 * Count one attempt. Returns its argument unchanged.
	 *
	 * @param array $args `wp_mail` arguments.
	 * @return array
	 */
	public static function count_attempt( $args ) {
		try {
			self::bump( 'sent' );
		} catch ( \Throwable $e ) {
			// Bookkeeping is never worth a failed send.
			return $args;
		}
		return $args;
	}

	/**
	 * Record a failure, with the reason WordPress was about to discard.
	 *
	 * @param mixed $error WP_Error from `wp_mail_failed`.
	 * @return void
	 */
	public static function record_failure( $error ) {
		try {
			$message = '';
			if ( is_object( $error ) && method_exists( $error, 'get_error_message' ) ) {
				$message = (string) $error->get_error_message();
			}
			$data = self::read();
			$day  = self::today();

			$data['days'][ $day ]['failed'] = self::day_value( $data, $day, 'failed' ) + 1;
			$data['last_failed_at']         = time();
			$data['last_error']             = self::bound( $message, self::MAX_ERROR );

			// The most recent few, with their reasons. A count says something is
			// wrong; the errors say whether it is the mail server or one bad
			// recipient, which is the distinction that decides who fixes it.
			array_unshift(
				$data['recent'],
				array(
					'at'    => time(),
					'error' => self::bound( $message, self::MAX_ERROR ),
				)
			);
			$data['recent'] = array_slice( $data['recent'], 0, self::MAX_RECENT );

			self::write( $data );
		} catch ( \Throwable $e ) {
			return;
		}
	}

	/**
	 * Note what is actually sending, once PHPMailer is fully configured.
	 *
	 * @param mixed $phpmailer PHPMailer instance, by reference.
	 * @return void
	 */
	public static function record_transport( $phpmailer ) {
		try {
			if ( ! is_object( $phpmailer ) ) {
				return;
			}

			$mailer = isset( $phpmailer->Mailer ) ? strtolower( (string) $phpmailer->Mailer ) : ''; // phpcs:ignore WordPress.NamingConventions.ValidVariableName.UsedPropertyNotSnakeCase -- PHPMailer's own property names.
			$host   = isset( $phpmailer->Host ) ? (string) $phpmailer->Host : ''; // phpcs:ignore WordPress.NamingConventions.ValidVariableName.UsedPropertyNotSnakeCase
			$port   = isset( $phpmailer->Port ) ? (int) $phpmailer->Port : 0; // phpcs:ignore WordPress.NamingConventions.ValidVariableName.UsedPropertyNotSnakeCase
			$secure = isset( $phpmailer->SMTPSecure ) ? (string) $phpmailer->SMTPSecure : ''; // phpcs:ignore WordPress.NamingConventions.ValidVariableName.UsedPropertyNotSnakeCase
			$auth   = ! empty( $phpmailer->SMTPAuth ); // phpcs:ignore WordPress.NamingConventions.ValidVariableName.UsedPropertyNotSnakeCase
			$from   = isset( $phpmailer->From ) ? (string) $phpmailer->From : ''; // phpcs:ignore WordPress.NamingConventions.ValidVariableName.UsedPropertyNotSnakeCase

			$data = self::read();
			$next = array(
				'transport'  => '' !== $mailer ? $mailer : 'mail',
				'host'       => 'smtp' === $mailer ? $host : '',
				'port'       => 'smtp' === $mailer ? $port : 0,
				'encryption' => 'smtp' === $mailer ? strtolower( $secure ) : '',
				'auth'       => 'smtp' === $mailer ? $auth : false,
				// The address mail claims to come from. Not personal data — it
				// is the site's own sender, and it is half of every "why is our
				// mail going to spam" conversation, since a From on a domain
				// with no SPF for the sending server is the usual answer.
				'from'       => self::bound( $from, 191 ),
			);

			// Written only when it *changed*: this fires on every send, and a
			// site that sends a hundred a day would otherwise make a hundred
			// identical option writes for a value that changes twice a year.
			foreach ( $next as $key => $value ) {
				if ( ! array_key_exists( $key, $data ) || $data[ $key ] !== $value ) {
					self::write( array_merge( $data, $next, array( 'transport_seen_at' => time() ) ) );
					return;
				}
			}
		} catch ( \Throwable $e ) {
			return;
		}
	}

	/**
	 * The mail block for the health snapshot.
	 *
	 * Shape: `{transport, transport_label, host, port, encryption, auth, from,
	 * plugin, sent_7d, failed_7d, days, last_sent_at, last_failed_at,
	 * last_error, recent, window_days}`.
	 *
	 * @return array
	 */
	public static function snapshot() {
		$data = self::prune( self::read() );
		$sent = 0;
		$fail = 0;
		$days = array();
		foreach ( $data['days'] as $day => $counts ) {
			$day_sent = isset( $counts['sent'] ) ? (int) $counts['sent'] : 0;
			$day_fail = isset( $counts['failed'] ) ? (int) $counts['failed'] : 0;
			$sent    += $day_sent;
			$fail    += $day_fail;
			$days[]   = array(
				'day'    => (string) $day,
				'sent'   => $day_sent,
				'failed' => $day_fail,
			);
		}
		usort(
			$days,
			function ( $a, $b ) {
				return strcmp( $a['day'], $b['day'] );
			}
		);

		$transport = isset( $data['transport'] ) ? (string) $data['transport'] : '';

		return array(
			'window_days'       => self::WINDOW_DAYS,
			// `''` is "we have not seen this site send anything yet", which is
			// not the same as "it uses PHP's mail()". The hub renders the two
			// differently, and getting that backwards would report an unproven
			// guess as a measurement.
			'transport'         => $transport,
			'transport_label'   => self::transport_label( $transport ),
			'host'              => isset( $data['host'] ) ? (string) $data['host'] : '',
			'port'              => isset( $data['port'] ) ? (int) $data['port'] : 0,
			'encryption'        => isset( $data['encryption'] ) ? (string) $data['encryption'] : '',
			'auth'              => ! empty( $data['auth'] ),
			'from'              => isset( $data['from'] ) ? (string) $data['from'] : '',
			'transport_seen_at' => isset( $data['transport_seen_at'] ) ? (int) $data['transport_seen_at'] : 0,
			'plugin'            => self::mail_plugin(),
			'sent'              => $sent,
			'failed'            => $fail,
			'days'              => $days,
			'last_sent_at'      => isset( $data['last_sent_at'] ) ? (int) $data['last_sent_at'] : 0,
			'last_failed_at'    => isset( $data['last_failed_at'] ) ? (int) $data['last_failed_at'] : 0,
			'last_error'        => isset( $data['last_error'] ) ? (string) $data['last_error'] : '',
			'recent'            => isset( $data['recent'] ) && is_array( $data['recent'] ) ? $data['recent'] : array(),
		);
	}

	/**
	 * A human name for a PHPMailer transport.
	 *
	 * @param string $transport PHPMailer's `Mailer`.
	 * @return string
	 */
	private static function transport_label( $transport ) {
		switch ( $transport ) {
			case 'smtp':
				return __( 'SMTP', 'bulwarden' );
			case 'sendmail':
				return __( 'sendmail', 'bulwarden' );
			case 'mail':
				return __( "PHP's mail() function", 'bulwarden' );
			case '':
				return '';
			default:
				return $transport;
		}
	}

	/**
	 * Which active plugin is configuring mail, if this recognises one.
	 *
	 * A name rather than a verdict: the transport read off PHPMailer is the
	 * truth, and this answers the operator's next question, which is always
	 * "so where do I go to change it?".
	 *
	 * @return string
	 */
	private static function mail_plugin() {
		if ( ! function_exists( 'is_plugin_active' ) ) {
			require_once ABSPATH . 'wp-admin/includes/plugin.php';
		}
		foreach ( self::$known_plugins as $file => $name ) {
			if ( is_plugin_active( $file ) ) {
				return $name;
			}
		}
		return '';
	}

	/**
	 * Increment one of today's counters.
	 *
	 * @param string $key 'sent' or 'failed'.
	 * @return void
	 */
	private static function bump( $key ) {
		$data = self::read();
		$day  = self::today();

		$data['days'][ $day ][ $key ] = self::day_value( $data, $day, $key ) + 1;
		if ( 'sent' === $key ) {
			$data['last_sent_at'] = time();
		}
		self::write( $data );
	}

	/**
	 * One day's counter, defaulting to zero.
	 *
	 * @param array  $data Stored data.
	 * @param string $day  Day key.
	 * @param string $key  Counter.
	 * @return int
	 */
	private static function day_value( array $data, $day, $key ) {
		return isset( $data['days'][ $day ][ $key ] ) ? (int) $data['days'][ $day ][ $key ] : 0;
	}

	/**
	 * Today, in the site's own timezone.
	 *
	 * The site's rather than UTC: the person reading "nothing sent yesterday" is
	 * thinking in the site's own days, and a shop whose orders stop at 23:00 UTC
	 * has not stopped sending — it has stopped for the night.
	 *
	 * @return string
	 */
	private static function today() {
		return function_exists( 'wp_date' ) ? (string) wp_date( 'Y-m-d' ) : gmdate( 'Y-m-d' );
	}

	/**
	 * Drop day buckets outside the window.
	 *
	 * @param array $data Stored data.
	 * @return array
	 */
	private static function prune( array $data ) {
		$cutoff = self::WINDOW_DAYS - 1;
		$keep   = array();
		for ( $i = 0; $i <= $cutoff; $i++ ) {
			$keep[ gmdate( 'Y-m-d', time() - ( $i * DAY_IN_SECONDS ) ) ] = true;
			// Both calendars, because `today()` uses the site's timezone and
			// this arithmetic is in UTC: on a site far enough east or west the
			// two disagree for part of the day, and pruning by the wrong one
			// would throw away the bucket currently being written.
			if ( function_exists( 'wp_date' ) ) {
				$keep[ (string) wp_date( 'Y-m-d', time() - ( $i * DAY_IN_SECONDS ) ) ] = true;
			}
		}
		$data['days'] = array_intersect_key( $data['days'], $keep );
		return $data;
	}

	/**
	 * The stored row, always in the expected shape.
	 *
	 * @return array
	 */
	private static function read() {
		$data = get_option( self::OPTION, array() );
		if ( ! is_array( $data ) ) {
			$data = array();
		}
		if ( ! isset( $data['days'] ) || ! is_array( $data['days'] ) ) {
			$data['days'] = array();
		}
		if ( ! isset( $data['recent'] ) || ! is_array( $data['recent'] ) ) {
			$data['recent'] = array();
		}
		return $data;
	}

	/**
	 * Persist, pruning on the way out.
	 *
	 * `autoload` is off: this row is read on the health poll and written on
	 * sends, and neither wants it on every page load of the site.
	 *
	 * @param array $data Data to store.
	 * @return void
	 */
	private static function write( array $data ) {
		update_option( self::OPTION, self::prune( $data ), false );
	}

	/**
	 * Bound a string.
	 *
	 * @param string $value  Value.
	 * @param int    $length Maximum length.
	 * @return string
	 */
	private static function bound( $value, $length ) {
		$value = (string) $value;
		return strlen( $value ) > $length ? substr( $value, 0, $length ) : $value;
	}
}
