<?php
/**
 * WooCommerce checkout, as a proxy (report only, never tested).
 *
 * A checkout is a payment, so it is always `transactional` and never offered
 * for a test — a checkout probe belongs in a payment sandbox, not on a live
 * store. What it reports is the shop's own record that the checkout is
 * used: orders (any real status, drafts excluded) in the last 7 and 30 days,
 * all time, and the newest order's time, through `wc_get_orders()` so it
 * works with either order storage.
 *
 * @package JGMaintenance
 */

namespace JGMaintenance\Support\Forms;

defined( 'ABSPATH' ) || exit;

/**
 * WooCommerce checkout.
 */
class Woo_Adapter extends Form_Adapter {

	/**
	 * Plugin id.
	 *
	 * @return string
	 */
	public function id() {
		return 'woocommerce';
	}

	/**
	 * Whether WooCommerce's order API is loaded.
	 *
	 * @return bool
	 */
	public function available() {
		return class_exists( '\WooCommerce' ) && function_exists( 'wc_get_orders' ) && function_exists( 'wc_get_order_statuses' );
	}

	/**
	 * Version.
	 *
	 * @return string
	 */
	public function version() {
		return defined( 'WC_VERSION' ) ? (string) WC_VERSION : '';
	}

	/**
	 * Orders are kept.
	 *
	 * @return bool
	 */
	public function keeps_entries() {
		return true;
	}

	/**
	 * The one checkout item.
	 *
	 * @param int $limit Unused.
	 * @return array
	 */
	public function forms( $limit ) {
		unset( $limit );
		return array( $this->item( 'checkout', 'Checkout', $this->orders(), true ) );
	}

	/**
	 * Order counts.
	 *
	 * @return array|null
	 */
	private function orders() {
		try {
			$statuses = array_values(
				array_diff( array_keys( (array) wc_get_order_statuses() ), array( 'wc-checkout-draft' ) )
			);
			$count    = function ( $since ) use ( $statuses ) {
				$args = array(
					'status'   => $statuses,
					'type'     => 'shop_order',
					'limit'    => 1,
					'paginate' => true,
					'return'   => 'ids',
				);
				if ( $since > 0 ) {
					$args['date_created'] = '>=' . $since;
				}
				$result = wc_get_orders( $args );
				return is_object( $result ) && isset( $result->total ) ? (int) $result->total : null;
			};
			$total    = $count( 0 );
			if ( null === $total ) {
				return null;
			}
			$last_at = null;
			if ( $total > 0 ) {
				$latest = wc_get_orders(
					array(
						'status'  => $statuses,
						'type'    => 'shop_order',
						'limit'   => 1,
						'orderby' => 'date',
						'order'   => 'DESC',
					)
				);
				$order  = is_array( $latest ) && isset( $latest[0] ) ? $latest[0] : null;
				$date   = ( is_object( $order ) && method_exists( $order, 'get_date_created' ) ) ? $order->get_date_created() : null;
				if ( is_object( $date ) && method_exists( $date, 'getTimestamp' ) ) {
					$last_at = (int) $date->getTimestamp();
				}
			}
			return array(
				'total'   => $total,
				'last_at' => $last_at,
				'd7'      => $count( time() - 7 * DAY_IN_SECONDS ),
				'd30'     => $count( time() - 30 * DAY_IN_SECONDS ),
			);
		} catch ( \Throwable $e ) {
			return null;
		}
	}
}
