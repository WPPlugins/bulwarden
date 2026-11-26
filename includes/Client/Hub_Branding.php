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
	 * `support_phone` is the one field whose empty default is not a fallback
	 * but an answer: there is no sensible telephone number to invent, so an
	 * absent one means the card simply does not show a phone line. That is the
	 * opposite direction from the three switches below, and correctly so — a
	 * missing *setting* must not hide something, while a missing *value* has
	 * nothing to show.
	 *
	 * **The three switches default to `true`, and that direction is
	 * load-bearing.** They arrive from a hub new enough to send them; a site
	 * paired to an older hub, or one whose branding push has not landed yet,
	 * gets no answer at all — and a missing answer must mean "carry on showing
	 * what you show today", never "hide the support card". Defaulting the other
	 * way would silently remove a working card from every site whose hub had
	 * not been updated, and nothing on the site would say why.
	 *
	 * @return array
	 */
	public static function defaults() {
		return array(
			'agency_name'            => '',
			'logo_url'               => '',
			'support_email'          => '',
			'support_phone'          => '',
			'primary_color'          => '#0f172a',
			'support_card_enabled'   => true,
			'contact_button_enabled' => true,
			'help_button_enabled'    => true,
			// What a site does about new plugins: `off`, `scan` (switch an
			// unrecognised arrival off, let the scan judge it, turn it back on if
			// clean), `approve` (switch it off until the agency approves it) or
			// `lock` (no new plugins at all — block installation and activation
			// outright; see Support\Plugin_Lock). **Unlike the support switches,
			// an absent value means `off`, not on**: this one *acts* — it
			// deactivates or blocks a plugin an administrator may have installed
			// on purpose — so it does nothing until an agency has chosen it.
			'hold_new_plugins'       => 'off',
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
			'agency_name'            => isset( $input['agency_name'] ) ? sanitize_text_field( $input['agency_name'] ) : $defaults['agency_name'],
			'logo_url'               => isset( $input['logo_url'] ) ? esc_url_raw( $input['logo_url'] ) : $defaults['logo_url'],
			'support_email'          => isset( $input['support_email'] ) ? sanitize_email( $input['support_email'] ) : $defaults['support_email'],
			// Free text rather than a validated phone number: the value is read
			// and dialled by a human, and international prefixes, extensions and
			// "(Mon-Fri 9-17)" suffixes are all things agencies really put here.
			// A hub that never sends it leaves the line off the card entirely.
			'support_phone'          => isset( $input['support_phone'] ) ? self::sanitize_phone( $input['support_phone'] ) : $defaults['support_phone'],
			'primary_color'          => isset( $input['primary_color'] ) ? self::sanitize_color( $input['primary_color'] ) : $defaults['primary_color'],
			// Absent means "the hub has no opinion", which is the default: show
			// it. See defaults() for why that direction is not arbitrary.
			'support_card_enabled'   => self::sanitize_bool( $input, 'support_card_enabled' ),
			'contact_button_enabled' => self::sanitize_bool( $input, 'contact_button_enabled' ),
			'help_button_enabled'    => self::sanitize_bool( $input, 'help_button_enabled' ),
			// Whitelisted, and anything unrecognised (or absent) becomes `off` —
			// the safe direction for a setting that deactivates a plugin.
			'hold_new_plugins'       => self::sanitize_hold_mode( $input ),
		);

		// No expiry: branding persists until the hub pushes a new value.
		set_transient( self::TRANSIENT, $branding, 0 );

		return $branding;
	}

	/**
	 * Which branding keys differ between two stored payloads.
	 *
	 * Lives here rather than at the call site because it is a fact about
	 * branding, and because the route that uses it cannot be tested without a
	 * WordPress REST stack. Compared as strings: a switch is a bool and a colour
	 * is a string, and `false` and `''` are the same *absence* to a reader of
	 * the log — what matters is which line of the support card moved.
	 *
	 * @param array $before Branding as it was.
	 * @param array $after  Branding as it now is.
	 * @return array<int,string> Changed keys, in the order `store()` writes them.
	 */
	public static function changed_keys( $before, $after ) {
		$before = is_array( $before ) ? $before : array();
		$after  = is_array( $after ) ? $after : array();

		$changed = array();
		foreach ( $after as $key => $value ) {
			$was = array_key_exists( $key, $before ) ? $before[ $key ] : null;
			// A key the old payload never had counts as changed only if the new
			// one actually says something — otherwise a defaults array grown by
			// a plugin update would report every site's branding as edited.
			if ( null === $was ) {
				if ( '' !== (string) $value ) {
					$changed[] = $key;
				}
				continue;
			}
			if ( (string) $was !== (string) $value ) {
				$changed[] = $key;
			}
		}

		return $changed;
	}

	/**
	 * One of the support-card switches, defaulting to on when the key is absent.
	 *
	 * A key the hub did not send is *not* the same as one it sent as false: the
	 * first means "this hub is too old to have an opinion" and the second is a
	 * decision somebody made. Only the second may hide anything, which is why
	 * this checks `isset()` before interpreting the value at all.
	 *
	 * The value itself is read leniently (`rest_sanitize_boolean` handles the
	 * JSON `true`, the string `"1"`, and everything in between) because the wire
	 * format is JSON and the hub's own booleans have survived a round trip
	 * through it.
	 *
	 * @param array  $input Raw branding payload.
	 * @param string $key   Which switch.
	 * @return bool
	 */
	private static function sanitize_bool( array $input, $key ) {
		if ( ! isset( $input[ $key ] ) ) {
			return true;
		}
		return (bool) rest_sanitize_boolean( $input[ $key ] );
	}

	/**
	 * The new-plugin hold mode, whitelisted. Absent or unrecognised is `off`.
	 *
	 * @param array $input Raw branding payload.
	 * @return string One of off|scan|approve.
	 */
	private static function sanitize_hold_mode( array $input ) {
		$value = isset( $input['hold_new_plugins'] ) ? (string) $input['hold_new_plugins'] : 'off';
		return in_array( $value, array( 'scan', 'approve', 'lock' ), true ) ? $value : 'off';
	}

	/**
	 * Clean a provider telephone number for display.
	 *
	 * Bounded and stripped of markup, and nothing else. There is no format to
	 * validate against that would not reject a real number somebody uses: this
	 * string is dialled by a person reading it, not parsed.
	 *
	 * @param string $value Raw phone number from the hub.
	 * @return string
	 */
	private static function sanitize_phone( $value ) {
		$value = sanitize_text_field( (string) $value );
		if ( '' === $value ) {
			return '';
		}
		// mbstring is not guaranteed on every host, and `substr` alone would cut
		// a multi-byte character in half — the same guard Signature_Scanner uses.
		return function_exists( 'mb_substr' ) ? mb_substr( $value, 0, 64 ) : substr( $value, 0, 64 );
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
