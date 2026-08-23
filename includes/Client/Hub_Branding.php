<?php
/**
 * Stores the maintenance provider's support details pushed by the hub, and
 * caches them.
 *
 * Branding is owned by the agency (the hub tenant) that manages this site. The
 * hub PUSHES it to the signed `POST /jgm/v1/branding` route (see
 * RestController), so the plugin never needs to know the hub's URL or make an
 * outbound call. The last pushed value is cached in a transient and read on
 * every admin render via get().
 *
 * @package JGMaintenance
 */

namespace JGMaintenance\Client;

defined( 'ABSPATH' ) || exit;

/**
 * Stores and serves the provider support details pushed by the hub.
 */
class Hub_Branding {

	/** Transient holding the last branding pushed by the hub. */
	const TRANSIENT = 'bulw_branding';

	/**
	 * Support details shown before the hub has pushed anything: none, beyond
	 * the accent colour. The provider's own name, logo and support address
	 * arrive once the site is paired and the hub pushes them.
	 *
	 * @return array
	 */
	public static function defaults() {
		return array(
			'agency_name'   => '',
			'logo_url'      => '',
			'support_email' => '',
			'primary_color' => '#0f172a',
		);
	}

	/**
	 * Current branding: last pushed value if present, otherwise defaults. Never
	 * makes a network call (safe to use on every admin page render).
	 *
	 * @return array
	 */
	public static function get() {
		$cached = get_transient( self::TRANSIENT );
		return is_array( $cached ) ? wp_parse_args( $cached, self::defaults() ) : self::defaults();
	}

	/**
	 * Store branding pushed by the hub. Only known keys are kept, each
	 * sanitized; unknown input is dropped. Returns the stored branding array.
	 *
	 * @param array $input Raw branding payload from the hub.
	 * @return array The sanitized branding that was stored.
	 */
	public static function store( array $input ) {
		$defaults = self::defaults();

		// `product_name` and `hide_from_non_admin` are deliberately NOT read.
		// The hub still sends them — they drove the removed white-label feature —
		// but this plugin always presents itself as Bulwarden and always shows
		// its own row in the plugins list. Unknown input is dropped, so an
		// older or newer hub payload is harmless either way.
		$branding = array(
			'agency_name'   => isset( $input['agency_name'] ) ? sanitize_text_field( $input['agency_name'] ) : $defaults['agency_name'],
			'logo_url'      => isset( $input['logo_url'] ) ? esc_url_raw( $input['logo_url'] ) : $defaults['logo_url'],
			'support_email' => isset( $input['support_email'] ) ? sanitize_email( $input['support_email'] ) : $defaults['support_email'],
			'primary_color' => isset( $input['primary_color'] ) ? self::sanitize_color( $input['primary_color'] ) : $defaults['primary_color'],
		);

		// No expiry: branding persists until the hub pushes a new value.
		set_transient( self::TRANSIENT, $branding, 0 );

		return $branding;
	}

	/**
	 * Validate a hex color (#rgb, #rrggbb, or #rrggbbaa); fall back to default.
	 *
	 * @param string $value Candidate color.
	 * @return string
	 */
	private static function sanitize_color( $value ) {
		$value = trim( (string) $value );
		if ( preg_match( '/^#([0-9a-fA-F]{3}|[0-9a-fA-F]{6}|[0-9a-fA-F]{8})$/', $value ) ) {
			return $value;
		}
		return self::defaults()['primary_color'];
	}
}
