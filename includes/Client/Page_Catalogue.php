<?php
/**
 * The pages an agency can choose from when it tells the hub which of this
 * site's pages matter after an update.
 *
 * The hub checks the homepage after every automatic update, and on a shop the
 * homepage is the page least likely to break: the checkout, the cart and the
 * product pages run the code an update actually changes. The hub cannot list a
 * site's pages from outside — a sitemap is optional, frequently rewritten by an
 * SEO plugin and never names the cart — so it asks: `GET /jgm/v1/pages`.
 *
 * Published pages come first, then the shop's own pages (WooCommerce names
 * them, so they are marked with their role rather than left for somebody to
 * recognise by title), then the most recent products. Everything is bounded,
 * and a list that stopped at its bound says so (`truncated`) — the agency can
 * still type any path by hand on the hub.
 *
 * Nothing here is a permission: the list is what is *offered*. The hub fetches
 * whatever path the agency keeps as an anonymous visitor, or as the check
 * account (`Check_User`), exactly as anyone on the internet could.
 *
 * @package JGMaintenance
 */

namespace JGMaintenance\Client;

defined( 'ABSPATH' ) || exit;

/**
 * Lists this site's pages for the hub's page picker.
 */
class Page_Catalogue {

	/**
	 * At most this many published pages.
	 */
	const MAX_PAGES = 300;

	/**
	 * At most this many products.
	 */
	const MAX_PRODUCTS = 25;

	/**
	 * The catalogue: `{pages, truncated, woocommerce, check_user}`.
	 *
	 * @return array
	 */
	public static function collect() {
		$out       = array();
		$seen      = array();
		$truncated = false;

		$roles = self::special_pages();

		$pages = get_posts(
			array(
				'post_type'    => 'page',
				'post_status'  => 'publish',
				'numberposts'  => self::MAX_PAGES + 1,
				'orderby'      => array(
					'menu_order' => 'ASC',
					'title'      => 'ASC',
				),
				'has_password' => false,
			)
		);
		if ( count( $pages ) > self::MAX_PAGES ) {
			$truncated = true;
			$pages     = array_slice( $pages, 0, self::MAX_PAGES );
		}

		// The shop's own pages lead the list, whatever their menu order: they
		// are the reason this feature exists.
		$ordered = array();
		foreach ( $roles as $role => $id ) {
			foreach ( $pages as $i => $page ) {
				if ( (int) $page->ID === $id ) {
					$ordered[] = $page;
					unset( $pages[ $i ] );
				}
			}
		}
		$pages = array_merge( $ordered, array_values( $pages ) );

		$by_id = array_flip( $roles );
		foreach ( $pages as $page ) {
			$row = self::row( $page, 'page', isset( $by_id[ (int) $page->ID ] ) ? $by_id[ (int) $page->ID ] : '' );
			if ( null !== $row && ! isset( $seen[ $row['path'] ] ) ) {
				$seen[ $row['path'] ] = true;
				$out[]                = $row;
			}
		}

		$woocommerce = post_type_exists( 'product' ) && function_exists( 'wc_get_page_id' );
		if ( post_type_exists( 'product' ) ) {
			$products = get_posts(
				array(
					'post_type'    => 'product',
					'post_status'  => 'publish',
					'numberposts'  => self::MAX_PRODUCTS,
					'orderby'      => 'date',
					'order'        => 'DESC',
					'has_password' => false,
				)
			);
			foreach ( $products as $product ) {
				$row = self::row( $product, 'product', '' );
				if ( null !== $row && ! isset( $seen[ $row['path'] ] ) ) {
					$seen[ $row['path'] ] = true;
					$out[]                = $row;
				}
			}
		}

		return array(
			'pages'       => $out,
			'truncated'   => $truncated,
			'woocommerce' => $woocommerce,
			'check_user'  => Check_User::status(),
		);
	}

	/**
	 * `{role: page_id}` for the pages WordPress and WooCommerce give a job.
	 *
	 * @return array
	 */
	private static function special_pages() {
		$roles = array();
		if ( 'page' === get_option( 'show_on_front' ) ) {
			$front = (int) get_option( 'page_on_front' );
			if ( $front > 0 ) {
				$roles['front'] = $front;
			}
			$posts = (int) get_option( 'page_for_posts' );
			if ( $posts > 0 ) {
				$roles['posts'] = $posts;
			}
		}
		if ( function_exists( 'wc_get_page_id' ) ) {
			foreach ( array( 'shop', 'cart', 'checkout', 'myaccount' ) as $role ) {
				$id = (int) wc_get_page_id( $role );
				if ( $id > 0 ) {
					$roles[ $role ] = $id;
				}
			}
		}
		return $roles;
	}

	/**
	 * One catalogue row, or null for a post with no usable address.
	 *
	 * @param \WP_Post $post Post.
	 * @param string   $type `page` or `product`.
	 * @param string   $role Job this page does, or ''.
	 * @return array|null
	 */
	private static function row( $post, $type, $role ) {
		$url = get_permalink( $post );
		if ( ! is_string( $url ) || '' === $url ) {
			return null;
		}
		$path = self::path_of( $url );
		if ( null === $path ) {
			return null;
		}
		$title = wp_strip_all_tags( get_the_title( $post ) );
		return array(
			'id'             => (int) $post->ID,
			'type'           => $type,
			'role'           => $role,
			'title'          => function_exists( 'mb_substr' ) ? mb_substr( $title, 0, 200 ) : substr( $title, 0, 200 ),
			'path'           => $path,
			'login_required' => 'myaccount' === $role,
		);
	}

	/**
	 * The origin-relative part of one of this site's own URLs, or null when the
	 * URL is not on this site's host (a page redirected elsewhere by a plugin).
	 *
	 * @param string $url Absolute URL.
	 * @return string|null
	 */
	public static function path_of( $url ) {
		$home = wp_parse_url( home_url( '/' ) );
		$got  = wp_parse_url( $url );
		if ( ! is_array( $home ) || ! is_array( $got ) || empty( $got['host'] ) || empty( $home['host'] ) ) {
			return null;
		}
		if ( strtolower( $got['host'] ) !== strtolower( $home['host'] ) ) {
			return null;
		}
		$path = isset( $got['path'] ) && '' !== $got['path'] ? $got['path'] : '/';
		if ( isset( $got['query'] ) && '' !== $got['query'] ) {
			$path .= '?' . $got['query'];
		}
		if ( '/' !== $path[0] || strlen( $path ) > 500 ) {
			return null;
		}
		return $path;
	}
}
