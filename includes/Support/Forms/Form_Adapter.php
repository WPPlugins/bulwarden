<?php
/**
 * What the form check needs to know about one form plugin.
 *
 * One subclass per form plugin (Contact Form 7, Gravity Forms, WPForms, Fluent
 * Forms, Ninja Forms, WooCommerce's checkout). Each answers the same four
 * questions, always through the form plugin's own classes and tables, and
 * always behind a check that the plugin is there:
 *
 * * which forms exist (`forms()`, `find()`), and what each one is
 *   (`describe()`): its title, whether it takes payments, whether a test
 *   submission could be made through the plugin's own entry point;
 * * what the plugin itself recorded about real use of the form
 *   (`entries`): the most recent entry and how many arrived in the last 7
 *   and 30 days, read from the plugin's own entry store — or null when the
 *   plugin keeps no entries this can read, which is "cannot see", never
 *   "nobody used it";
 * * for the plugins that support a test (`supports_test()`): one synthetic
 *   submission made through the plugin's own submission API (`submit()`),
 *   and the removal of the entry it created, by its id (`delete_entry()`).
 *
 * Every answer is ids and numbers. No entry content is ever read: the counts
 * come from the entry tables' id and date columns only.
 *
 * @package JGMaintenance
 */

namespace JGMaintenance\Support\Forms;

use DateTime;
use DateTimeZone;

defined( 'ABSPATH' ) || exit;

/**
 * Base class for one form plugin.
 */
abstract class Form_Adapter {

	/** Longest form title sent. */
	const MAX_TITLE = 190;

	/** Most field ids named in a validation answer. */
	const MAX_VALIDATION = 20;

	/**
	 * The plugin id on the wire (its wordpress.org slug).
	 *
	 * @return string
	 */
	abstract public function id();

	/**
	 * Whether the plugin is active and its API is loaded.
	 *
	 * @return bool
	 */
	abstract public function available();

	/**
	 * The plugin's version, or '' when it does not say.
	 *
	 * @return string
	 */
	public function version() {
		return '';
	}

	/**
	 * Whether this plugin keeps entries this class can count.
	 *
	 * @return bool
	 */
	public function keeps_entries() {
		return false;
	}

	/**
	 * Whether a test submission is supported for this plugin at all.
	 *
	 * @return bool
	 */
	public function supports_test() {
		return false;
	}

	/**
	 * Up to `$limit` forms, each as a report item (see `item()`).
	 *
	 * @param int $limit Most forms to list.
	 * @return array<int,array>
	 */
	abstract public function forms( $limit );

	/**
	 * The plugin's own handle for one form, or null when there is none.
	 *
	 * @param string $form_id Form id as the hub sent it (digits).
	 * @return mixed|null
	 */
	public function find( $form_id ) {
		unset( $form_id );
		return null;
	}

	/**
	 * The report item for a form handle from `find()`.
	 *
	 * @param mixed $form Form handle.
	 * @return array
	 */
	public function describe( $form ) {
		unset( $form );
		return array();
	}

	/**
	 * Submit one synthetic entry through the plugin's own API.
	 *
	 * Returns `{outcome, plugin_status, entry_id, entry_known, validation,
	 * cleanup}`: `outcome` one of `passed|validation_failed|spam|captcha|
	 * plugin_rejected`, `entry_id` the id the plugin reported (null = none or
	 * unknown), `entry_known` whether this plugin would have told us one,
	 * `validation` the ids of the fields the plugin refused, `cleanup` what
	 * `delete_entry()` needs besides the id.
	 *
	 * @param mixed $form Form handle.
	 * @param array $ctx  Synthetic values: `to`, `name`, `message`, `token`.
	 * @return array
	 */
	public function submit( $form, array $ctx ) {
		unset( $form, $ctx );
		return self::result( 'plugin_rejected', 'unsupported' );
	}

	/**
	 * Delete the entry a test created, by its id. True when it is gone.
	 *
	 * @param mixed $form     Form handle.
	 * @param int   $entry_id Entry id from `submit()`.
	 * @param array $result   The whole `submit()` result.
	 * @param array $ctx      Synthetic values.
	 * @return bool
	 */
	public function delete_entry( $form, $entry_id, array $result, array $ctx ) {
		unset( $form, $entry_id, $result, $ctx );
		return false;
	}

	/**
	 * One report item.
	 *
	 * `testable` is true only when the plugin supports a test and nothing
	 * about the form rules it out. The reasons, most fundamental first:
	 * `transactional` (never offered), `unsupported_plugin`, then whatever the
	 * plugin adapter found (`captcha`, `unsupported_field`, …), and finally
	 * `never_used` — a plugin that keeps entries recorded none for this form,
	 * and a form nobody uses is not one worth writing to.
	 *
	 * @param string     $id            Form id.
	 * @param string     $title         Form title.
	 * @param array|null $entries       `{total, last_at, d7, d30}` or null.
	 * @param bool       $transactional Takes a payment.
	 * @param string     $reason        Adapter's own reason it cannot be tested, or ''.
	 * @return array
	 */
	protected function item( $id, $title, $entries, $transactional, $reason = '' ) {
		$reason = (string) $reason;
		if ( $transactional ) {
			$reason = 'transactional';
		} elseif ( ! $this->supports_test() ) {
			$reason = 'unsupported_plugin';
		} elseif ( '' === $reason && is_array( $entries ) && 0 === $entries['total'] ) {
			$reason = 'never_used';
		}

		return array(
			'plugin'            => $this->id(),
			'id'                => (string) $id,
			'title'             => self::bound( wp_strip_all_tags( (string) $title ), self::MAX_TITLE ),
			'entries'           => $entries,
			'transactional'     => (bool) $transactional,
			'testable'          => '' === $reason,
			'untestable_reason' => '' === $reason ? null : $reason,
		);
	}

	/**
	 * A `submit()` result.
	 *
	 * @param string   $outcome       Outcome id.
	 * @param string   $plugin_status The plugin's own status word, as an id.
	 * @param int|null $entry_id      Entry created, if the plugin said.
	 * @param bool     $entry_known   Whether the plugin would have said.
	 * @param array    $validation    Field ids the plugin refused.
	 * @param array    $cleanup       Extra data for `delete_entry()`.
	 * @return array
	 */
	protected static function result( $outcome, $plugin_status, $entry_id = null, $entry_known = false, array $validation = array(), array $cleanup = array() ) {
		$ids = array();
		foreach ( $validation as $field ) {
			$field = substr( sanitize_key( (string) $field ), 0, 64 );
			if ( '' !== $field && ! in_array( $field, $ids, true ) ) {
				$ids[] = $field;
			}
			if ( count( $ids ) >= self::MAX_VALIDATION ) {
				break;
			}
		}
		return array(
			'outcome'       => (string) $outcome,
			'plugin_status' => substr( sanitize_key( (string) $plugin_status ), 0, 64 ),
			'entry_id'      => ( null !== $entry_id && (int) $entry_id > 0 ) ? (int) $entry_id : null,
			'entry_known'   => (bool) $entry_known,
			'validation'    => $ids,
			'cleanup'       => $cleanup,
		);
	}

	/**
	 * Entry counts from one of the plugin's own tables.
	 *
	 * Reads only an id-bearing row count and the date column — never what
	 * was submitted. `$from_where` is a fixed SQL fragment written in the
	 * adapter (table names from `$wpdb->prefix`, nothing from the request);
	 * `$args` are bound into it.
	 *
	 * @param string $from_where `FROM … WHERE …` fragment.
	 * @param array  $args       Values for its placeholders.
	 * @param string $date_col   Date column (`Y-m-d H:i:s`).
	 * @param bool   $is_gmt     Whether that column holds UTC.
	 * @return array|null `{total, last_at, d7, d30}`, or null when the query failed.
	 */
	protected static function stats( $from_where, array $args, $date_col, $is_gmt ) {
		global $wpdb;
		if ( ! is_object( $wpdb ) || ! method_exists( $wpdb, 'get_row' ) ) {
			return null;
		}

		$now = time();
		$d7  = self::db_time( $now - 7 * DAY_IN_SECONDS, $is_gmt );
		$d30 = self::db_time( $now - 30 * DAY_IN_SECONDS, $is_gmt );

		$sql = sprintf(
			'SELECT COUNT(*) AS total, MAX(%1$s) AS last_at, SUM(CASE WHEN %1$s >= %%s THEN 1 ELSE 0 END) AS d30, SUM(CASE WHEN %1$s >= %%s THEN 1 ELSE 0 END) AS d7 %2$s',
			$date_col,
			$from_where
		);

		$suppress = $wpdb->suppress_errors( true );
		// phpcs:ignore WordPress.DB.PreparedSQL.NotPrepared, WordPress.DB.PreparedSQLPlaceholders -- the fragment is fixed adapter SQL; values are bound here.
		$row = $wpdb->get_row( $wpdb->prepare( $sql, array_merge( array( $d30, $d7 ), $args ) ), ARRAY_A );
		$wpdb->suppress_errors( $suppress );

		if ( ! is_array( $row ) || '' !== (string) $wpdb->last_error ) {
			return null;
		}

		$total = (int) $row['total'];
		return array(
			'total'   => $total,
			'last_at' => $total > 0 ? self::to_timestamp( (string) $row['last_at'], $is_gmt ) : null,
			'd7'      => (int) $row['d7'],
			'd30'     => (int) $row['d30'],
		);
	}

	/**
	 * Whether a table exists (the plugin may be active with its tables gone).
	 *
	 * @param string $table Full table name.
	 * @return bool
	 */
	public static function table_exists( $table ) {
		global $wpdb;
		if ( ! is_object( $wpdb ) || ! method_exists( $wpdb, 'get_var' ) ) {
			return false;
		}
		$found = $wpdb->get_var( $wpdb->prepare( 'SHOW TABLES LIKE %s', $wpdb->esc_like( $table ) ) );
		return is_string( $found ) && strtolower( $found ) === strtolower( $table );
	}

	/**
	 * A Unix time as a MySQL datetime, in UTC or the site's own timezone.
	 *
	 * @param int  $ts     Unix time.
	 * @param bool $is_gmt UTC.
	 * @return string
	 */
	protected static function db_time( $ts, $is_gmt ) {
		if ( $is_gmt || ! function_exists( 'wp_date' ) ) {
			return gmdate( 'Y-m-d H:i:s', $ts );
		}
		return (string) wp_date( 'Y-m-d H:i:s', $ts );
	}

	/**
	 * A MySQL datetime back to a Unix time.
	 *
	 * @param string $value  Datetime.
	 * @param bool   $is_gmt Whether it is UTC.
	 * @return int|null
	 */
	public static function to_timestamp( $value, $is_gmt ) {
		if ( '' === $value || 0 === strpos( $value, '0000' ) ) {
			return null;
		}
		try {
			$zone = ( $is_gmt || ! function_exists( 'wp_timezone' ) ) ? new DateTimeZone( 'UTC' ) : wp_timezone();
			$date = new DateTime( $value, $zone );
			return $date->getTimestamp();
		} catch ( \Throwable $e ) {
			return null;
		}
	}

	/**
	 * Run `$work` with `$_POST` (and the User-Agent) set for one synthetic
	 * submission, putting both back afterwards whatever happens.
	 *
	 * Form plugins read their input from `$_POST` — it is what their own
	 * front-end submission handlers do — and this request's real `$_POST`
	 * (the hub's signed JSON call has none) must not leak into or out of it.
	 * The User-Agent names the check, so the entry, while it exists, says
	 * what it is.
	 *
	 * @param array    $post Fields to submit.
	 * @param callable $work Callback.
	 * @return mixed What `$work` returned.
	 */
	protected static function with_post( array $post, $work ) {
		// phpcs:disable WordPress.Security.NonceVerification.Missing -- the test builds this request itself; nothing is read from it.
		$saved_post                 = $_POST;
		$saved_ua                   = isset( $_SERVER['HTTP_USER_AGENT'] ) ? $_SERVER['HTTP_USER_AGENT'] : null; // phpcs:ignore WordPress.Security.ValidatedSanitizedInput -- saved verbatim and put back.
		$_POST                      = $post; // phpcs:ignore WordPress.Security.NonceVerification.Missing
		$_SERVER['HTTP_USER_AGENT'] = 'Bulwarden form check';
		try {
			return call_user_func( $work );
		} finally {
			$_POST = $saved_post;
			if ( null === $saved_ua ) {
				unset( $_SERVER['HTTP_USER_AGENT'] );
			} else {
				$_SERVER['HTTP_USER_AGENT'] = $saved_ua;
			}
		}
		// phpcs:enable WordPress.Security.NonceVerification.Missing
	}

	/**
	 * The synthetic text value, clipped to a field's maximum length.
	 *
	 * @param string $value Value.
	 * @param int    $max   Maximum length (0 = none).
	 * @return string
	 */
	protected static function clip( $value, $max ) {
		$max = (int) $max;
		return $max > 0 ? substr( (string) $value, 0, $max ) : (string) $value;
	}

	/**
	 * Bound a string.
	 *
	 * @param string $value  Value.
	 * @param int    $length Maximum length.
	 * @return string
	 */
	protected static function bound( $value, $length ) {
		$value = (string) $value;
		if ( function_exists( 'mb_substr' ) ) {
			return mb_substr( $value, 0, $length );
		}
		return substr( $value, 0, $length );
	}

	/**
	 * Whether a plugin file is active (loads core's helper when needed).
	 *
	 * @param string $file Plugin file relative to the plugins folder.
	 * @return bool
	 */
	protected static function plugin_active( $file ) {
		if ( ! function_exists( 'is_plugin_active' ) && defined( 'ABSPATH' ) && is_readable( ABSPATH . 'wp-admin/includes/plugin.php' ) ) {
			require_once ABSPATH . 'wp-admin/includes/plugin.php';
		}
		return function_exists( 'is_plugin_active' ) && is_plugin_active( $file );
	}
}
