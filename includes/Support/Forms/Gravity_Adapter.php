<?php
/**
 * Gravity Forms.
 *
 * Entries are rows in Gravity Forms' own entry table (`gf_entry`, status
 * `active`; spam and trash do not count as use). A test goes through
 * `GFAPI::submit_form()`, the plugin's documented API for submitting a form
 * from code: it runs the form's validation, its honeypot (which Gravity
 * Forms itself passes for an API submission), creates the entry, sends the
 * notifications and returns the entry id. Notifications are kept in this
 * request for the test (`gform_is_asynchronous_notifications_enabled`), so
 * they pass through the recipient guard rather than leaving later from a
 * background task. A form with a CAPTCHA field is never submitted
 * (`captcha`); one with any product, price or card field is `transactional`.
 *
 * @package JGMaintenance
 */

namespace JGMaintenance\Support\Forms;

defined( 'ABSPATH' ) || exit;

/**
 * Gravity Forms.
 */
class Gravity_Adapter extends Form_Adapter {

	/** Field types this can fill. Any other *required* field rules a test out. */
	const FILLABLE = array( 'text', 'textarea', 'email', 'name', 'phone', 'number', 'website', 'select', 'radio', 'checkbox', 'multiselect', 'consent', 'date' );

	/** Field types that take no input. */
	const INERT = array( 'html', 'section', 'page', 'hidden' );

	/**
	 * Plugin id.
	 *
	 * @return string
	 */
	public function id() {
		return 'gravityforms';
	}

	/**
	 * Whether Gravity Forms' API is loaded.
	 *
	 * @return bool
	 */
	public function available() {
		return class_exists( '\GFAPI' ) && class_exists( '\GFCommon' ) && method_exists( '\GFAPI', 'get_forms' );
	}

	/**
	 * Version.
	 *
	 * @return string
	 */
	public function version() {
		return ( class_exists( '\GFCommon' ) && isset( \GFCommon::$version ) ) ? (string) \GFCommon::$version : '';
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
	 * Tests need `GFAPI::submit_form()` and `delete_entry()`.
	 *
	 * @return bool
	 */
	public function supports_test() {
		return method_exists( '\GFAPI', 'submit_form' ) && method_exists( '\GFAPI', 'delete_entry' );
	}

	/**
	 * The active forms.
	 *
	 * @param int $limit Most forms.
	 * @return array
	 */
	public function forms( $limit ) {
		$out = array();
		foreach ( array_slice( (array) \GFAPI::get_forms( true, false ), 0, (int) $limit ) as $form ) {
			if ( is_array( $form ) ) {
				$out[] = $this->describe( $form );
			}
		}
		return $out;
	}

	/**
	 * One active form.
	 *
	 * @param string $form_id Form id.
	 * @return array|null
	 */
	public function find( $form_id ) {
		$form = \GFAPI::get_form( (int) $form_id );
		if ( ! is_array( $form ) || empty( $form['id'] ) || empty( $form['is_active'] ) || ! empty( $form['is_trash'] ) ) {
			return null;
		}
		return $form;
	}

	/**
	 * The report item.
	 *
	 * @param array $form Form.
	 * @return array
	 */
	public function describe( $form ) {
		$transactional = false;
		$reason        = '';
		foreach ( (array) ( isset( $form['fields'] ) ? $form['fields'] : array() ) as $field ) {
			$type  = self::type_of( $field );
			$input = is_object( $field ) && isset( $field->inputType ) ? strtolower( (string) $field->inputType ) : ''; // phpcs:ignore WordPress.NamingConventions.ValidVariableName.UsedPropertyNotSnakeCase -- Gravity Forms' property.
			if ( \GFCommon::is_pricing_field( $type ) || ( '' !== $input && \GFCommon::is_pricing_field( $input ) ) || false !== strpos( $type, 'creditcard' ) || false !== strpos( $type, 'stripe' ) || false !== strpos( $type, 'paypal' ) || false !== strpos( $type, 'square' ) ) {
				$transactional = true;
			} elseif ( false !== strpos( $type, 'captcha' ) || false !== strpos( $type, 'turnstile' ) ) {
				$reason = 'captcha';
			} elseif ( '' === $reason && self::required( $field ) && ! self::fillable( $field ) ) {
				$reason = 'unsupported_field';
			}
		}
		if ( '' === $reason && ! empty( $form['requireLogin'] ) ) {
			$reason = 'login_required';
		}
		$title = isset( $form['title'] ) ? $form['title'] : '';
		return $this->item( (int) $form['id'], $title, $this->entries( (int) $form['id'] ), $transactional, $reason );
	}

	/**
	 * Entry counts for one form.
	 *
	 * @param int $form_id Form id.
	 * @return array|null
	 */
	private function entries( $form_id ) {
		global $wpdb;
		$table = ( class_exists( '\GFFormsModel' ) && method_exists( '\GFFormsModel', 'get_entry_table_name' ) )
			? (string) \GFFormsModel::get_entry_table_name()
			: $wpdb->prefix . 'gf_entry';
		if ( ! preg_match( '/^[A-Za-z0-9_]+$/', $table ) || ! self::table_exists( $table ) ) {
			return null;
		}
		return self::stats( "FROM {$table} WHERE form_id = %d AND status = 'active'", array( $form_id ), 'date_created', true );
	}

	/**
	 * Submit the synthetic entry through `GFAPI::submit_form()`.
	 *
	 * @param array $form Form.
	 * @param array $ctx  Synthetic values.
	 * @return array
	 */
	public function submit( $form, array $ctx ) {
		$input = array();
		foreach ( (array) $form['fields'] as $field ) {
			if ( self::hidden( $field ) ) {
				continue;
			}
			$input = array_merge( $input, self::values_for( $field, $ctx ) );
		}

		add_filter( 'gform_is_asynchronous_notifications_enabled', '__return_false', PHP_INT_MAX );
		try {
			$result = self::with_post(
				array(),
				function () use ( $form, $input ) {
					return \GFAPI::submit_form( (int) $form['id'], $input );
				}
			);
		} finally {
			remove_filter( 'gform_is_asynchronous_notifications_enabled', '__return_false', PHP_INT_MAX );
		}

		if ( is_wp_error( $result ) ) {
			return self::result( 'plugin_rejected', $result->get_error_code(), null, true );
		}
		if ( ! is_array( $result ) ) {
			return self::result( 'plugin_rejected', 'unknown', null, true );
		}

		$entry_id = isset( $result['entry_id'] ) ? (int) $result['entry_id'] : null;
		if ( empty( $result['is_valid'] ) ) {
			$fields = array();
			foreach ( array_keys( isset( $result['validation_messages'] ) ? (array) $result['validation_messages'] : array() ) as $id ) {
				$fields[] = 'field_' . $id;
			}
			return self::result( 'validation_failed', 'invalid', $entry_id, true, $fields );
		}
		if ( ! empty( $result['is_spam'] ) ) {
			return self::result( 'spam', 'spam', $entry_id, true );
		}
		return self::result( 'passed', 'valid', $entry_id, true );
	}

	/**
	 * Delete the entry with Gravity Forms' own API.
	 *
	 * @param array $form     Form.
	 * @param int   $entry_id Entry id.
	 * @param array $result   `submit()` result.
	 * @param array $ctx      Synthetic values.
	 * @return bool
	 */
	public function delete_entry( $form, $entry_id, array $result, array $ctx ) {
		unset( $result, $ctx );
		$entry = \GFAPI::get_entry( (int) $entry_id );
		if ( ! is_array( $entry ) || (int) $entry['form_id'] !== (int) $form['id'] ) {
			return false;
		}
		return true === \GFAPI::delete_entry( (int) $entry_id );
	}

	/**
	 * The `input_*` values for one field.
	 *
	 * @param object $field GF_Field.
	 * @param array  $ctx   Synthetic values.
	 * @return array
	 */
	private static function values_for( $field, array $ctx ) {
		// phpcs:disable WordPress.NamingConventions.ValidVariableName.UsedPropertyNotSnakeCase -- Gravity Forms' own property names.
		$type = self::type_of( $field );
		$key  = 'input_' . (int) $field->id;
		$out  = array();
		switch ( $type ) {
			case 'text':
				$out[ $key ] = self::clip( $ctx['name'], isset( $field->maxLength ) ? (int) $field->maxLength : 0 );
				break;
			case 'textarea':
				$out[ $key ] = self::clip( $ctx['message'], isset( $field->maxLength ) ? (int) $field->maxLength : 0 );
				break;
			case 'email':
				$out[ $key ] = $ctx['to'];
				if ( ! empty( $field->emailConfirmEnabled ) ) {
					$out[ $key . '_2' ] = $ctx['to'];
				}
				break;
			case 'phone':
				$out[ $key ] = '(000) 000-0000';
				break;
			case 'number':
				$out[ $key ] = ( isset( $field->rangeMin ) && is_numeric( $field->rangeMin ) ) ? (string) $field->rangeMin : '1';
				break;
			case 'website':
				$out[ $key ] = home_url( '/' );
				break;
			case 'select':
			case 'radio':
				$choice = self::first_choice( $field );
				if ( null !== $choice ) {
					$out[ $key ] = $choice;
				}
				break;
			case 'multiselect':
				$choice = self::first_choice( $field );
				if ( null !== $choice ) {
					$out[ $key ] = array( $choice );
				}
				break;
			case 'checkbox':
				$choice = self::first_choice( $field );
				if ( null !== $choice ) {
					$out[ $key . '_1' ] = $choice;
				}
				break;
			case 'consent':
				$out[ $key . '_1' ] = '1';
				break;
			case 'name':
				if ( empty( $field->inputs ) ) {
					$out[ $key ] = $ctx['name'];
				} else {
					$out[ $key . '_3' ] = 'Bulwarden';
					$out[ $key . '_6' ] = 'form check';
				}
				break;
			case 'date':
				$out[ $key ] = self::date_value( isset( $field->dateFormat ) ? (string) $field->dateFormat : 'mdy' );
				break;
		}
		return $out;
		// phpcs:enable WordPress.NamingConventions.ValidVariableName.UsedPropertyNotSnakeCase
	}

	/**
	 * Today in a Gravity Forms date format.
	 *
	 * @param string $format `mdy`, `dmy`, `dmy_dash`, `dmy_dot`, `ymd_slash`, `ymd_dash`, `ymd_dot`.
	 * @return string
	 */
	private static function date_value( $format ) {
		$map = array(
			'mdy'       => 'm/d/Y',
			'dmy'       => 'd/m/Y',
			'dmy_dash'  => 'd-m-Y',
			'dmy_dot'   => 'd.m.Y',
			'ymd_slash' => 'Y/m/d',
			'ymd_dash'  => 'Y-m-d',
			'ymd_dot'   => 'Y.m.d',
		);
		return gmdate( isset( $map[ $format ] ) ? $map[ $format ] : 'm/d/Y' );
	}

	/**
	 * The first choice's value.
	 *
	 * @param object $field GF_Field.
	 * @return string|null
	 */
	private static function first_choice( $field ) {
		foreach ( (array) ( isset( $field->choices ) ? $field->choices : array() ) as $choice ) {
			$value = is_array( $choice ) && isset( $choice['value'] ) ? (string) $choice['value'] : '';
			if ( '' !== $value ) {
				return $value;
			}
		}
		return null;
	}

	/**
	 * A field's type, lowercased.
	 *
	 * @param object $field GF_Field.
	 * @return string
	 */
	private static function type_of( $field ) {
		return is_object( $field ) && isset( $field->type ) ? strtolower( (string) $field->type ) : '';
	}

	/**
	 * Whether a field is required.
	 *
	 * @param object $field GF_Field.
	 * @return bool
	 */
	private static function required( $field ) {
		return is_object( $field ) && ! empty( $field->isRequired ) && ! self::hidden( $field ); // phpcs:ignore WordPress.NamingConventions.ValidVariableName.UsedPropertyNotSnakeCase
	}

	/**
	 * Whether a field is hidden from visitors (never validated for them).
	 *
	 * @param object $field GF_Field.
	 * @return bool
	 */
	private static function hidden( $field ) {
		$visibility = is_object( $field ) && isset( $field->visibility ) ? (string) $field->visibility : 'visible';
		return in_array( $visibility, array( 'hidden', 'administrative' ), true ) || 'hidden' === self::type_of( $field );
	}

	/**
	 * Whether this can fill a field as Gravity Forms would accept it.
	 *
	 * @param object $field GF_Field.
	 * @return bool
	 */
	private static function fillable( $field ) {
		// phpcs:disable WordPress.NamingConventions.ValidVariableName.UsedPropertyNotSnakeCase -- Gravity Forms' own property names.
		$type = self::type_of( $field );
		if ( in_array( $type, self::INERT, true ) ) {
			return true;
		}
		if ( ! in_array( $type, self::FILLABLE, true ) ) {
			return false;
		}
		if ( 'phone' === $type && isset( $field->phoneFormat ) && 'formatted' === $field->phoneFormat ) {
			return false;
		}
		if ( 'date' === $type && isset( $field->dateType ) && '' !== (string) $field->dateType && 'datepicker' !== $field->dateType ) {
			return false;
		}
		if ( in_array( $type, array( 'select', 'radio', 'checkbox', 'multiselect' ), true ) && null === self::first_choice( $field ) ) {
			return false;
		}
		return true;
		// phpcs:enable WordPress.NamingConventions.ValidVariableName.UsedPropertyNotSnakeCase
	}
}
