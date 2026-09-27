<?php
/**
 * Fetching the malware scanner's signature table from the hub.
 *
 * `GET /api/scanner/rules`, signed with this site's own secret in the same
 * reverse-HMAC direction as `POST /api/backup/request` — the plugin signs, the
 * hub verifies against the secret stored for that API key. A small GET, so
 * there is no bearer token to mint or consume: the whole exchange is one
 * request and one JSON body.
 *
 * **The stored copy is the answer, and the fetch only replaces it.** Everything
 * that scans reads `Rule_Set`, which reads what is stored; nothing waits on the
 * network. So a hub that is down, a site that has never been paired, and a site
 * whose credentials have been revoked all behave identically and correctly:
 * they keep scanning with what they have. A scanner that stopped working
 * because a *hub* was unreachable would be the worst possible reading of this
 * feature.
 *
 * **Fetched on a schedule and before a scan, never during one.** A scan walks
 * every file on the site across several cron ticks; an HTTP call inside that
 * loop would be a network round trip per tick and a signature table that could
 * change halfway through a single scan's findings. `before_scan()` is called
 * once, when a scan is scheduled.
 *
 * **`version` is how nothing happens most of the time.** The hub derives it
 * from the content of the published set, so the common answer to "has this
 * changed?" is "no" and the stored copy is left exactly as it was — including
 * its `fetched_at`, so the schedule keeps its own rhythm rather than resetting
 * on every no-op.
 *
 * @package JGMaintenance
 */

namespace JGMaintenance\Scan;

use JGMaintenance\Client\Auth;
use JGMaintenance\Support\Settings_Store;
use WP_Error;

defined( 'ABSPATH' ) || exit;

/**
 * Keeps this site's copy of the hub's signature table up to date.
 */
class Rule_Sync {

	/** The hub route, and what is signed over. */
	const ROUTE = '/api/scanner/rules';

	/**
	 * Where the fetched payload lives in the settings row.
	 *
	 * `Settings_Store` addresses reads by dotted path and writes by nested
	 * array, so the two forms are both spelled out here rather than assembled
	 * at each call site — a `save()` keyed on the dotted string would write a
	 * literal `"scan.rules"` key that `get()` would never find, and the failure
	 * would look exactly like a hub that never answered.
	 */
	const OPTION = 'scan.rules';

	/** Cron hook for the scheduled refresh. */
	const CRON_HOOK = 'bulw_sync_scanner_rules';

	/** Seconds between scheduled fetches. */
	const INTERVAL = 21600; // 6 hours.

	/**
	 * How long after a failure to try again.
	 *
	 * Shorter than `INTERVAL` on purpose. A failed fetch usually means a hub
	 * restart or a blip, and the cost of asking again soon is one small request;
	 * the cost of not asking is running yesterday's signatures for six hours.
	 */
	const RETRY_INTERVAL = 900; // 15 minutes.

	/** Largest response body accepted, in bytes. */
	const MAX_BODY = 524288; // 512 KB.

	/**
	 * Payload keys holding the other kinds of rule (1.31.0), each a list.
	 *
	 * Lists only, on purpose: `Settings_Store::save()` replaces a list and
	 * deep-merges a map, so a map keyed by rule id would keep a rule the hub
	 * had removed for as long as the site existed.
	 */
	const KIND_KEYS = array( 'scoped_rules', 'filenames', 'executables', 'database' );

	/**
	 * Register the scheduled refresh.
	 *
	 * @return void
	 */
	public static function init() {
		add_action( self::CRON_HOOK, array( __CLASS__, 'sync' ) );
	}

	/**
	 * The stored payload: `{version, fetched_at, rules, disabled}` plus one list
	 * per `KIND_KEYS` entry.
	 *
	 * Always an array with every key, so each reader can index it without a
	 * shape check of its own.
	 *
	 * @return array
	 */
	public static function stored() {
		$stored = Settings_Store::get( self::OPTION );
		if ( ! is_array( $stored ) ) {
			$stored = array();
		}
		$out = array(
			'version'    => isset( $stored['version'] ) ? (string) $stored['version'] : '',
			'fetched_at' => isset( $stored['fetched_at'] ) ? (int) $stored['fetched_at'] : 0,
			'rules'      => isset( $stored['rules'] ) && is_array( $stored['rules'] ) ? $stored['rules'] : array(),
			'disabled'   => isset( $stored['disabled'] ) && is_array( $stored['disabled'] ) ? $stored['disabled'] : array(),
		);
		foreach ( self::KIND_KEYS as $key ) {
			$out[ $key ] = isset( $stored[ $key ] ) && is_array( $stored[ $key ] ) ? $stored[ $key ] : array();
		}
		return $out;
	}

	/**
	 * Fetch now if the stored copy is old enough to be worth replacing.
	 *
	 * @return bool Whether a fetch was attempted.
	 */
	public static function maybe_sync() {
		$stored = self::stored();
		$age    = time() - $stored['fetched_at'];
		$due    = '' === $stored['version'] ? 0 : self::INTERVAL;
		if ( $age < $due ) {
			return false;
		}
		self::sync();
		return true;
	}

	/**
	 * Refresh the table before a scan runs.
	 *
	 * Called when a scan is *scheduled*, never from inside one: a scan spans
	 * several cron ticks, and a table that changed between two of them would
	 * produce one scan's findings from two different signature sets.
	 *
	 * **The trigger names the version the hub is publishing (1.31.0)**, and a
	 * site holding any other one fetches now rather than when its six hours are
	 * up. Without it, a rule saved during an incident reached a site only at
	 * its next scheduled fetch — so the hub's "scan every site for this rule"
	 * ran up to six hours of scans with the old table, each of them reported as
	 * clean. An older hub sends no version and the schedule decides, as before.
	 *
	 * @param string $hub_version The version the hub says it publishes, or ''.
	 * @return void
	 */
	public static function before_scan( $hub_version = '' ) {
		$hub_version = (string) $hub_version;
		if ( '' !== $hub_version && self::stored()['version'] !== $hub_version ) {
			self::sync();
			return;
		}
		self::maybe_sync();
	}

	/**
	 * Fetch the table and store it.
	 *
	 * Never throws and never leaves the site worse off: every failure path
	 * returns without touching what is stored, so the previous table keeps
	 * being the one that scans.
	 *
	 * @return true|WP_Error
	 */
	public static function sync() {
		$hub_url = rtrim( (string) Settings_Store::get( 'client.hub_url' ), '/' );
		$api_key = (string) Settings_Store::get( 'client.api_key' );
		$secret  = (string) Settings_Store::get( 'client.secret' );

		if ( '' === $hub_url || '' === $api_key || '' === $secret ) {
			// Not paired. Not an error, and not something to retry into: the
			// built-in table is exactly what an unpaired site should scan with.
			return new WP_Error( 'bulw_no_hub', __( 'This site is not connected to a hub.', 'bulwarden' ) );
		}

		$timestamp = time();
		$nonce     = Auth::new_nonce();
		$signature = Auth::sign( $secret, 'GET', self::ROUTE, $timestamp, $nonce, '' );

		$response = wp_remote_get(
			$hub_url . self::ROUTE,
			array(
				'timeout' => 20,
				'headers' => array(
					'X-JGM-Key'       => $api_key,
					'X-JGM-Timestamp' => (string) $timestamp,
					'X-JGM-Nonce'     => $nonce,
					'X-JGM-Signature' => $signature,
				),
			)
		);

		if ( is_wp_error( $response ) ) {
			self::schedule_retry();
			return $response;
		}

		$code = (int) wp_remote_retrieve_response_code( $response );
		$body = (string) wp_remote_retrieve_body( $response );

		if ( $code < 200 || $code >= 300 ) {
			// A 404 is a hub too old to publish signatures, which is not a
			// failure to retry into every fifteen minutes — it is a hub that
			// will not have them until it is updated.
			if ( 404 !== $code ) {
				self::schedule_retry();
			}
			return new WP_Error( 'bulw_rules_http', sprintf( /* translators: %d: HTTP status code. */ __( 'The hub answered %d.', 'bulwarden' ), $code ) );
		}
		if ( strlen( $body ) > self::MAX_BODY ) {
			return new WP_Error( 'bulw_rules_too_large', __( 'The signature table was larger than this site will store.', 'bulwarden' ) );
		}

		$data = json_decode( $body, true );
		if ( ! is_array( $data ) || ! isset( $data['version'] ) || ! is_string( $data['version'] ) ) {
			return new WP_Error( 'bulw_rules_malformed', __( 'The hub sent a signature table this site could not read.', 'bulwarden' ) );
		}

		self::store( $data );
		return true;
	}

	/**
	 * Persist a fetched payload.
	 *
	 * Rules are validated *here* rather than at scan time, so a rule that can
	 * never match is dropped once instead of re-examined per file — and so what
	 * is stored is exactly what will run.
	 *
	 * @param array $data Decoded response body.
	 * @return void
	 */
	private static function store( array $data ) {
		$rules = array();
		foreach ( isset( $data['rules'] ) && is_array( $data['rules'] ) ? $data['rules'] : array() as $rule ) {
			$valid = Rule_Set::validate( $rule );
			if ( null !== $valid ) {
				$rules[] = $valid;
			}
			if ( count( $rules ) >= Rule_Set::MAX_RULES ) {
				break;
			}
		}

		$disabled = array();
		foreach ( isset( $data['disabled'] ) && is_array( $data['disabled'] ) ? $data['disabled'] : array() as $id ) {
			if ( is_string( $id ) && 1 === preg_match( '/\A[a-z0-9][a-z0-9_-]{0,63}\z/', $id ) ) {
				$disabled[] = $id;
			}
		}

		$stored = array(
			'version'    => (string) $data['version'],
			'fetched_at' => time(),
			'rules'      => $rules,
			'disabled'   => $disabled,
		);

		$validators = array(
			'scoped_rules' => array( Rule_Set::class, 'validate_scoped' ),
			'filenames'    => array( Rule_Set::class, 'validate_filename' ),
			'executables'  => array( Rule_Set::class, 'validate_executable' ),
			'database'     => array( Rule_Set::class, 'validate_database' ),
		);
		// A `Rule_Set` older than 1.31.0 beside this file (an interrupted swap)
		// has none of these validators, and a kind nothing can validate is not
		// stored at all rather than stored unchecked.
		$cap = defined( Rule_Set::class . '::MAX_KIND_RULES' ) ? Rule_Set::MAX_KIND_RULES : 0;
		foreach ( $validators as $key => $validator ) {
			$kept = array();
			if ( ! is_callable( $validator ) ) {
				$stored[ $key ] = $kept;
				continue;
			}
			foreach ( isset( $data[ $key ] ) && is_array( $data[ $key ] ) ? $data[ $key ] : array() as $rule ) {
				$valid = call_user_func( $validator, $rule );
				if ( null !== $valid ) {
					$kept[] = $valid;
				}
				if ( count( $kept ) >= $cap ) {
					break;
				}
			}
			$stored[ $key ] = $kept;
		}

		Settings_Store::save( array( 'scan' => array( 'rules' => $stored ) ) );
		Rule_Set::reset();
	}

	/**
	 * Ask again sooner than the normal cadence after a failure.
	 *
	 * @return void
	 */
	private static function schedule_retry() {
		if ( function_exists( 'wp_next_scheduled' ) && ! wp_next_scheduled( self::CRON_HOOK ) ) {
			wp_schedule_single_event( time() + self::RETRY_INTERVAL, self::CRON_HOOK );
		}
	}

	/**
	 * A short description of the stored table, for the settings screen.
	 *
	 * @return array{version:string,fetched_at:int,added:int,withdrawn:int}
	 */
	public static function summary() {
		$stored = self::stored();
		return array(
			'version'    => $stored['version'],
			'fetched_at' => $stored['fetched_at'],
			'added'      => count( $stored['rules'] ) + array_sum( array_map( 'count', array_intersect_key( $stored, array_flip( self::KIND_KEYS ) ) ) ),
			'withdrawn'  => count( $stored['disabled'] ),
		);
	}
}
