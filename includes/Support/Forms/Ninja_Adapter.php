<?php
/**
 * Ninja Forms (report only).
 *
 * Submissions are `nf_sub` posts with the form's id in `_form_id` meta.
 * No test is offered (`unsupported_plugin`): Ninja Forms has no documented
 * API for submitting a form from code, and its AJAX handler ends the request.
 *
 * @package JGMaintenance
 */

namespace JGMaintenance\Support\Forms;

defined( 'ABSPATH' ) || exit;

/**
 * Ninja Forms.
 */
class Ninja_Adapter extends Form_Adapter {

	/** Field types that take a payment. */
	const PAYMENT = array( 'product', 'total', 'shipping', 'quantity', 'creditcard', 'creditcardnumber', 'stripe', 'paypal_express' );

	/**
	 * Plugin id.
	 *
	 * @return string
	 */
	public function id() {
		return 'ninja-forms';
	}

	/**
	 * Whether Ninja Forms is loaded.
	 *
	 * @return bool
	 */
	public function available() {
		return function_exists( 'Ninja_Forms' ) && class_exists( '\Ninja_Forms' );
	}

	/**
	 * Version.
	 *
	 * @return string
	 */
	public function version() {
		return defined( 'Ninja_Forms::VERSION' ) ? (string) constant( 'Ninja_Forms::VERSION' ) : '';
	}

	/**
	 * Submissions are kept.
	 *
	 * @return bool
	 */
	public function keeps_entries() {
		return true;
	}

	/**
	 * The forms.
	 *
	 * @param int $limit Most forms.
	 * @return array
	 */
	public function forms( $limit ) {
		$out   = array();
		$forms = Ninja_Forms()->form()->get_forms();
		foreach ( array_slice( is_array( $forms ) ? $forms : array(), 0, (int) $limit ) as $form ) {
			if ( ! is_object( $form ) || ! method_exists( $form, 'get_id' ) ) {
				continue;
			}
			$id            = (int) $form->get_id();
			$transactional = false;
			$fields        = Ninja_Forms()->form( $id )->get_fields();
			foreach ( is_array( $fields ) ? $fields : array() as $field ) {
				$type = is_object( $field ) && method_exists( $field, 'get_setting' ) ? strtolower( (string) $field->get_setting( 'type' ) ) : '';
				if ( in_array( $type, self::PAYMENT, true ) ) {
					$transactional = true;
				}
			}
			$out[] = $this->item( $id, (string) $form->get_setting( 'title' ), $this->entries( $id ), $transactional );
		}
		return $out;
	}

	/**
	 * Submission counts for one form.
	 *
	 * @param int $form_id Form id.
	 * @return array|null
	 */
	private function entries( $form_id ) {
		global $wpdb;
		return self::stats(
			"FROM {$wpdb->posts} p INNER JOIN {$wpdb->postmeta} m ON m.post_id = p.ID AND m.meta_key = '_form_id' WHERE p.post_type = 'nf_sub' AND p.post_status = 'publish' AND m.meta_value = %s",
			array( (string) $form_id ),
			'p.post_date_gmt',
			true
		);
	}
}
