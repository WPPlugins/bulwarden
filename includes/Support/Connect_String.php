<?php
/**
 * Builds the one-paste "connect string" an admin copies from this site's
 * Settings screen into the hub's "Connect a site" form, which decodes it to fill
 * the name, URL, API key and secret at once.
 *
 * Format (MUST stay byte-for-byte compatible with the hub's
 * `sites/connect_string.py`):
 *
 *     JGM1.<base64(JSON)>
 *
 * where JSON is {"name","url","key","secret"} encoded UTF-8 then standard base64
 * (with padding). The `JGM1.` prefix versions the format.
 *
 * @package JGMaintenance
 */

namespace JGMaintenance\Support;

defined( 'ABSPATH' ) || exit;

/**
 * Encodes this site's connection values into a single shareable string.
 */
class Connect_String {

	/** Format prefix / version marker. */
	const PREFIX = 'JGM1.';

	/**
	 * Build the connect string from the four connection values.
	 *
	 * @param string $name   Site name (becomes the hub-side label).
	 * @param string $url     Site URL.
	 * @param string $key     API key.
	 * @param string $secret  Shared secret.
	 * @return string The connect string, or '' if key/secret are missing.
	 */
	public static function build( $name, $url, $key, $secret ) {
		if ( '' === (string) $key || '' === (string) $secret ) {
			return '';
		}
		$json = wp_json_encode(
			array(
				'name'   => (string) $name,
				'url'    => (string) $url,
				'key'    => (string) $key,
				'secret' => (string) $secret,
			)
		);
		return self::PREFIX . base64_encode( $json ); // phpcs:ignore WordPress.PHP.DiscouragedPHPFunctions.obfuscation_base64_encode -- transport encoding, not obfuscation.
	}

	/**
	 * Build the connect string for THIS site from current settings.
	 *
	 * @return string
	 */
	public static function for_this_site() {
		return self::build(
			get_bloginfo( 'name' ),
			home_url(),
			(string) Settings_Store::get( 'client.api_key' ),
			(string) Settings_Store::get( 'client.secret' )
		);
	}
}
