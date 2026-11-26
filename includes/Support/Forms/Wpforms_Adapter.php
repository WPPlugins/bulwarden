<?php
/**
 * WPForms (report only).
 *
 * WPForms Lite keeps no entries, only a lifetime count in each form's
 * `wpforms_entries_count` post meta (since 1.5.0), so `entries` carries
 * `total` and leaves the dates null — "cannot see", not "none".
 *
 * No test is offered (`unsupported_plugin`): WPForms' processor
 * (`WPForms_Process::process()`) answers some outcomes by sending JSON or a
 * redirect and ending the request, which would end the hub's call halfway
 * through with an entry created and nothing cleaned up.
 *
 * @package JGMaintenance
 */

namespace JGMaintenance\Support\Forms;

defined( 'ABSPATH' ) || exit;

/**
 * WPForms.
 */
class Wpforms_Adapter extends Form_Adapter {

	/** Field types that take a payment. */
	const PAYMENT = array( 'credit-card', 'stripe-credit-card', 'authorize_net', 'square', 'paypal-commerce' );

	/**
	 * Plugin id.
	 *
	 * @return string
	 */
	public function id() {
		return 'wpforms';
	}

	/**
	 * Whether WPForms is loaded.
	 *
	 * @return bool
	 */
	public function available() {
		return function_exists( 'wpforms' ) && defined( 'WPFORMS_VERSION' );
	}

	/**
	 * Version.
	 *
	 * @return string
	 */
	public function version() {
		return defined( 'WPFORMS_VERSION' ) ? (string) WPFORMS_VERSION : '';
	}

	/**
	 * The published forms.
	 *
	 * @param int $limit Most forms.
	 * @return array
	 */
	public function forms( $limit ) {
		$out   = array();
		$posts = get_posts(
			array(
				'post_type'      => 'wpforms',
				'post_status'    => 'publish',
				'posts_per_page' => (int) $limit,
				'orderby'        => 'ID',
				'order'          => 'ASC',
			)
		);
		foreach ( (array) $posts as $post ) {
			$data          = json_decode( (string) $post->post_content, true );
			$transactional = false;
			foreach ( is_array( $data ) && isset( $data['fields'] ) && is_array( $data['fields'] ) ? $data['fields'] : array() as $field ) {
				$type = is_array( $field ) && isset( $field['type'] ) ? (string) $field['type'] : '';
				if ( 0 === strpos( $type, 'payment' ) || in_array( $type, self::PAYMENT, true ) ) {
					$transactional = true;
				}
			}
			$count   = get_post_meta( $post->ID, 'wpforms_entries_count', true );
			$entries = array(
				'total'   => is_numeric( $count ) ? (int) $count : null,
				'last_at' => null,
				'd7'      => null,
				'd30'     => null,
			);
			$out[]   = $this->item( $post->ID, $post->post_title, $entries, $transactional );
		}
		return $out;
	}
}
