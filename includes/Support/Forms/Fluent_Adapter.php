<?php
/**
 * Fluent Forms.
 *
 * Entries are rows in `fluentform_submissions` (local time; spam and trashed
 * do not count as use). A test goes through Fluent Forms' own
 * `SubmissionHandlerService::handleSubmission()`, the method its AJAX and
 * REST submit endpoints call for a visitor: validation, restrictions, the
 * form's nonce (minted here with the same action the form page uses, when
 * the site has nonce checks on), Akismet/CleanTalk, the entry, then the
 * notifications. Email notifications are kept in this request for the test
 * (`fluentform/notifying_async_*`) so they pass through the recipient guard.
 *
 * Two of its spam checks answer a failed submission by ending the request
 * outright (`wp_send_json()`), so they must be satisfied before submitting,
 * exactly as the plugin satisfies them itself: its honeypot is sent present
 * and empty, and its time-limited token is the one its own
 * `getConversationalTokenInput()` mints. A version without those methods,
 * with either check switched on, is `spam_protection`, never submitted. A
 * form with reCAPTCHA, hCaptcha or Turnstile is `captcha`; one with a payment
 * is `transactional`.
 *
 * @package JGMaintenance
 */

namespace JGMaintenance\Support\Forms;

defined( 'ABSPATH' ) || exit;

/**
 * Fluent Forms.
 */
class Fluent_Adapter extends Form_Adapter {

	/** Elements this can fill. Any other *required* element rules a test out. */
	const FILLABLE = array( 'input_text', 'input_email', 'textarea', 'input_url', 'input_number', 'phone', 'select', 'input_radio', 'input_checkbox', 'gdpr_agreement', 'terms_and_condition', 'input_name', 'input_date' );

	/** Elements that take no input. */
	const INERT = array( 'custom_html', 'section_break', 'input_hidden', 'form_step', 'shortcode', 'action_hook', 'container', 'custom_submit_button' );

	/** Elements that exist to stop a program. */
	const CHALLENGES = array( 'recaptcha', 'hcaptcha', 'turnstile' );

	/**
	 * Plugin id.
	 *
	 * @return string
	 */
	public function id() {
		return 'fluentform';
	}

	/**
	 * Whether Fluent Forms is loaded.
	 *
	 * @return bool
	 */
	public function available() {
		return defined( 'FLUENTFORM' ) || defined( 'FLUENTFORM_VERSION' );
	}

	/**
	 * Version.
	 *
	 * @return string
	 */
	public function version() {
		return defined( 'FLUENTFORM_VERSION' ) ? (string) FLUENTFORM_VERSION : '';
	}

	/**
	 * Entries are always kept.
	 *
	 * @return bool
	 */
	public function keeps_entries() {
		return true;
	}

	/**
	 * Tests need the submission service and the scoped delete.
	 *
	 * @return bool
	 */
	public function supports_test() {
		return class_exists( '\FluentForm\App\Services\Form\SubmissionHandlerService' )
			&& class_exists( '\FluentForm\App\Models\Submission' )
			&& method_exists( '\FluentForm\App\Models\Submission', 'remove' );
	}

	/**
	 * The published forms.
	 *
	 * @param int $limit Most forms.
	 * @return array
	 */
	public function forms( $limit ) {
		global $wpdb;
		$table = $wpdb->prefix . 'fluentform_forms';
		if ( ! self::table_exists( $table ) ) {
			return array();
		}
		$rows = $wpdb->get_results( $wpdb->prepare( "SELECT id, title, status, has_payment, form_fields FROM {$table} WHERE status = 'published' ORDER BY id ASC LIMIT %d", (int) $limit ) ); // phpcs:ignore WordPress.DB.PreparedSQL.InterpolatedNotPrepared -- $table is the prefix plus a constant.
		$out  = array();
		foreach ( (array) $rows as $row ) {
			$out[] = $this->describe( $row );
		}
		return $out;
	}

	/**
	 * One published form.
	 *
	 * @param string $form_id Form id.
	 * @return object|null
	 */
	public function find( $form_id ) {
		global $wpdb;
		$table = $wpdb->prefix . 'fluentform_forms';
		$row   = $wpdb->get_row( $wpdb->prepare( "SELECT id, title, status, has_payment, form_fields FROM {$table} WHERE id = %d", (int) $form_id ) ); // phpcs:ignore WordPress.DB.PreparedSQL.InterpolatedNotPrepared -- $table is the prefix plus a constant.
		return ( $row && 'published' === $row->status ) ? $row : null;
	}

	/**
	 * The report item.
	 *
	 * @param object $form Form row.
	 * @return array
	 */
	public function describe( $form ) {
		$transactional = ! empty( $form->has_payment );
		$reason        = '';
		foreach ( self::elements( $form ) as $element ) {
			$name = isset( $element['element'] ) ? (string) $element['element'] : '';
			if ( false !== strpos( $name, 'payment' ) || false !== strpos( $name, 'subscription' ) || false !== strpos( $name, 'quantity' ) ) {
				$transactional = true;
			} elseif ( in_array( $name, self::CHALLENGES, true ) ) {
				$reason = 'captcha';
			} elseif ( '' === $reason && self::required( $element ) && ! in_array( $name, self::FILLABLE, true ) && ! in_array( $name, self::INERT, true ) ) {
				$reason = 'unsupported_field';
			}
		}
		if ( '' === $reason && $this->supports_test() && ! self::protection_satisfiable( (int) $form->id ) ) {
			$reason = 'spam_protection';
		}
		return $this->item( (int) $form->id, (string) $form->title, $this->entries( (int) $form->id ), $transactional, $reason );
	}

	/**
	 * Entry counts for one form.
	 *
	 * @param int $form_id Form id.
	 * @return array|null
	 */
	private function entries( $form_id ) {
		global $wpdb;
		$table = $wpdb->prefix . 'fluentform_submissions';
		if ( ! self::table_exists( $table ) ) {
			return null;
		}
		return self::stats( "FROM {$table} WHERE form_id = %d AND status NOT IN ('spam', 'trashed')", array( $form_id ), 'created_at', false );
	}

	/**
	 * Submit through Fluent Forms' own submission service.
	 *
	 * @param object $form Form row.
	 * @param array  $ctx  Synthetic values.
	 * @return array
	 * @throws \Throwable Anything the plugin throws that is not its validation answer.
	 */
	public function submit( $form, array $ctx ) {
		$form_id = (int) $form->id;
		$data    = array( '_wp_http_referer' => '/' );
		foreach ( self::elements( $form ) as $element ) {
			$data = array_merge( $data, self::values_for( $element, $ctx ) );
		}
		$data = array_merge( $data, self::protection_inputs( $form_id ) );

		add_filter( 'fluentform/notifying_async_email_notifications', '__return_false', PHP_INT_MAX );
		add_filter( 'fluentform/notifying_async_notifications', '__return_false', PHP_INT_MAX );
		try {
			$response = self::with_post(
				$data,
				function () use ( $data, $form_id ) {
					$service = new \FluentForm\App\Services\Form\SubmissionHandlerService();
					return $service->handleSubmission( $data, $form_id );
				}
			);
		} catch ( \Throwable $e ) {
			if ( method_exists( $e, 'errors' ) ) {
				$errors = (array) $e->errors();
				$errors = isset( $errors['errors'] ) && is_array( $errors['errors'] ) ? $errors['errors'] : $errors;
				if ( isset( $errors['restricted'] ) || 429 === (int) $e->getCode() ) {
					return self::result( 'plugin_rejected', 'restricted', null, true );
				}
				return self::result( 'validation_failed', 'invalid', null, true, array_keys( $errors ) );
			}
			throw $e;
		} finally {
			remove_filter( 'fluentform/notifying_async_email_notifications', '__return_false', PHP_INT_MAX );
			remove_filter( 'fluentform/notifying_async_notifications', '__return_false', PHP_INT_MAX );
		}

		$entry_id = is_array( $response ) && isset( $response['insert_id'] ) ? (int) $response['insert_id'] : 0;
		if ( $entry_id <= 0 ) {
			return self::result( 'plugin_rejected', 'not_inserted', null, true );
		}
		global $wpdb;
		$status = (string) $wpdb->get_var( $wpdb->prepare( "SELECT status FROM {$wpdb->prefix}fluentform_submissions WHERE id = %d", $entry_id ) );
		if ( 'spam' === $status ) {
			return self::result( 'spam', 'spam', $entry_id, true );
		}
		return self::result( 'passed', '' !== $status ? $status : 'inserted', $entry_id, true );
	}

	/**
	 * Delete the entry (and its details, meta and logs) with Fluent Forms'
	 * own form-scoped delete.
	 *
	 * @param object $form     Form row.
	 * @param int    $entry_id Submission id.
	 * @param array  $result   `submit()` result.
	 * @param array  $ctx      Synthetic values.
	 * @return bool
	 */
	public function delete_entry( $form, $entry_id, array $result, array $ctx ) {
		unset( $result, $ctx );
		global $wpdb;
		$table = $wpdb->prefix . 'fluentform_submissions';
		\FluentForm\App\Models\Submission::remove( array( (int) $entry_id ), (int) $form->id );
		$left = $wpdb->get_var( $wpdb->prepare( "SELECT COUNT(*) FROM {$table} WHERE id = %d", (int) $entry_id ) ); // phpcs:ignore WordPress.DB.PreparedSQL.InterpolatedNotPrepared -- $table is the prefix plus a constant.
		return '0' === (string) $left;
	}

	/**
	 * Whether the honeypot and token checks, if on, can be satisfied the way
	 * the plugin satisfies them itself.
	 *
	 * @param int $form_id Form id.
	 * @return bool
	 */
	private static function protection_satisfiable( $form_id ) {
		$settings = get_option( '_fluentform_global_form_settings' );
		$misc     = is_array( $settings ) && isset( $settings['misc'] ) && is_array( $settings['misc'] ) ? $settings['misc'] : array();
		$honeypot = (bool) apply_filters( 'fluentform/honeypot_status', isset( $misc['honeypotStatus'] ) && 'yes' === $misc['honeypotStatus'], $form_id ); // phpcs:ignore WordPress.NamingConventions.PrefixAllGlobals.NonPrefixedHooknameFound, WordPress.NamingConventions.ValidHookName.UseUnderscores -- Fluent Forms' own filter, read the way the plugin reads it.
		$token    = isset( $misc['tokenBasedProtectionStatus'] ) && 'yes' === $misc['tokenBasedProtectionStatus'];
		if ( $honeypot && ! method_exists( '\FluentForm\App\Modules\Form\HoneyPot', 'getConversationalHoneypotInput' ) ) {
			return false;
		}
		if ( $token && ! method_exists( '\FluentForm\App\Modules\Form\TokenBasedSpamProtection', 'getConversationalTokenInput' ) ) {
			return false;
		}
		return true;
	}

	/**
	 * The honeypot (present, empty), token and nonce inputs, from the
	 * plugin's own methods.
	 *
	 * @param int $form_id Form id.
	 * @return array
	 */
	private static function protection_inputs( $form_id ) {
		$out = array();
		if ( method_exists( '\FluentForm\App\Modules\Form\HoneyPot', 'getConversationalHoneypotInput' ) && class_exists( '\FluentForm\Framework\Foundation\App' ) ) {
			$honeypot = new \FluentForm\App\Modules\Form\HoneyPot( \FluentForm\Framework\Foundation\App::getInstance() );
			$out      = array_merge( $out, (array) $honeypot->getConversationalHoneypotInput( $form_id ) );
		}
		if ( method_exists( '\FluentForm\App\Modules\Form\TokenBasedSpamProtection', 'getConversationalTokenInput' ) ) {
			$out = array_merge( $out, (array) \FluentForm\App\Modules\Form\TokenBasedSpamProtection::getConversationalTokenInput( $form_id ) );
		}
		if ( apply_filters( 'fluentform/nonce_verify', false, $form_id ) ) { // phpcs:ignore WordPress.NamingConventions.PrefixAllGlobals.NonPrefixedHooknameFound, WordPress.NamingConventions.ValidHookName.UseUnderscores -- Fluent Forms' own filter.
			$out[ '_fluentform_' . $form_id . '_fluentformnonce' ] = wp_create_nonce( 'fluentform-submit-form' );
		}
		return $out;
	}

	/**
	 * Every input element of a form, containers flattened.
	 *
	 * @param object $form Form row.
	 * @return array<int,array>
	 */
	private static function elements( $form ) {
		$decoded = json_decode( isset( $form->form_fields ) ? (string) $form->form_fields : '', true );
		$fields  = is_array( $decoded ) && isset( $decoded['fields'] ) && is_array( $decoded['fields'] ) ? $decoded['fields'] : array();
		$out     = array();
		$stack   = array_reverse( $fields );
		$found   = 0;
		while ( $stack && $found < 500 ) {
			$element = array_pop( $stack );
			if ( ! is_array( $element ) ) {
				continue;
			}
			if ( isset( $element['element'] ) && 'container' === $element['element'] && isset( $element['columns'] ) && is_array( $element['columns'] ) ) {
				foreach ( array_reverse( $element['columns'] ) as $column ) {
					if ( is_array( $column ) && isset( $column['fields'] ) && is_array( $column['fields'] ) ) {
						foreach ( array_reverse( $column['fields'] ) as $inner ) {
							$stack[] = $inner;
						}
					}
				}
				continue;
			}
			$out[] = $element;
			++$found;
		}
		return $out;
	}

	/**
	 * Whether an element is required.
	 *
	 * @param array $element Element.
	 * @return bool
	 */
	private static function required( array $element ) {
		if ( ! empty( $element['settings']['validation_rules']['required']['value'] ) ) {
			return true;
		}
		if ( isset( $element['fields'] ) && is_array( $element['fields'] ) ) {
			foreach ( $element['fields'] as $sub ) {
				if ( is_array( $sub ) && ! empty( $sub['settings']['visible'] ) && ! empty( $sub['settings']['validation_rules']['required']['value'] ) ) {
					return true;
				}
			}
		}
		return false;
	}

	/**
	 * The submitted values for one element.
	 *
	 * @param array $element Element.
	 * @param array $ctx     Synthetic values.
	 * @return array
	 */
	private static function values_for( array $element, array $ctx ) {
		$type = isset( $element['element'] ) ? (string) $element['element'] : '';
		$name = isset( $element['attributes']['name'] ) ? (string) $element['attributes']['name'] : '';
		if ( '' === $name ) {
			return array();
		}
		$rules = isset( $element['settings']['validation_rules'] ) && is_array( $element['settings']['validation_rules'] ) ? $element['settings']['validation_rules'] : array();
		$max   = isset( $element['attributes']['maxlength'] ) ? (int) $element['attributes']['maxlength'] : 0;
		switch ( $type ) {
			case 'input_text':
				return array( $name => self::clip( $ctx['name'], $max ) );
			case 'textarea':
				return array( $name => self::clip( $ctx['message'], $max ) );
			case 'input_email':
				return array( $name => $ctx['to'] );
			case 'input_url':
				return array( $name => home_url( '/' ) );
			case 'phone':
				return array( $name => '0000000000' );
			case 'input_number':
				$min = isset( $rules['min']['value'] ) && is_numeric( $rules['min']['value'] ) ? (string) $rules['min']['value'] : '1';
				return array( $name => $min );
			case 'input_date':
				$format = isset( $element['settings']['date_format'] ) ? (string) $element['settings']['date_format'] : 'd/m/Y';
				return array( $name => gmdate( preg_match( '/^[dmYyHiG\/\.\-: ]+$/', $format ) ? $format : 'd/m/Y' ) );
			case 'select':
			case 'input_radio':
				$choice = self::first_choice( $element );
				return null === $choice ? array() : array( $name => $choice );
			case 'input_checkbox':
				$choice = self::first_choice( $element );
				return null === $choice ? array() : array( $name => array( $choice ) );
			case 'gdpr_agreement':
			case 'terms_and_condition':
				return array( $name => 'on' );
			case 'input_name':
				$parts = array();
				foreach ( isset( $element['fields'] ) && is_array( $element['fields'] ) ? $element['fields'] : array() as $key => $sub ) {
					if ( ! is_array( $sub ) || empty( $sub['settings']['visible'] ) ) {
						continue;
					}
					$sub_name           = isset( $sub['attributes']['name'] ) ? (string) $sub['attributes']['name'] : (string) $key;
					$parts[ $sub_name ] = 'last_name' === $key ? 'form check' : 'Bulwarden';
				}
				return array( $name => $parts );
			default:
				return array();
		}
	}

	/**
	 * The first option's value.
	 *
	 * @param array $element Element.
	 * @return string|null
	 */
	private static function first_choice( array $element ) {
		$options = isset( $element['settings']['advanced_options'] ) && is_array( $element['settings']['advanced_options'] ) ? $element['settings']['advanced_options'] : array();
		foreach ( $options as $option ) {
			$value = is_array( $option ) && isset( $option['value'] ) ? (string) $option['value'] : '';
			if ( '' !== $value ) {
				return $value;
			}
		}
		return null;
	}
}
