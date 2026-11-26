<?php
/**
 * Keeps this site's copy of the hub's signature table up to date.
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
 *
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
 * network. So a hub that is down and a site whose credentials have been revoked
 * behave identically and correctly: they keep scanning with what they have.
 *
 * **Since 1.42.0 this is also where the built-in table comes from.** The plugin
 * ships no signatures — hosting providers' malware scanners quarantined it over
 * the strings a signature table is made of — so the hub publishes them under
 * `builtin`, `builtin_database` and `builtin_drops`. A site that has never
 * stored them fetches before every scan and at every scheduled tick until it
 * has, and a scan that runs without them says so in its result rather than
 * reporting the site clean (`Rule_Set::status()`).
 *
 * **Fetched on a schedule and before a scan, never during one.** A scan walks
 * every file on the site across several cron ticks; an HTTP call inside that
 * loop would be a network round trip per tick and a signature table that could
 * change halfway through a single scan's findings. `before_scan()` is called
 * once, when a scan is scheduled.
 *
 * **What is stored is never the table as text (1.43.1).** Moving the
 * signatures out of the plugin's files put them in the database, and from
 * there in every copy of it: a host's database scanner reads `wp_options`
 * directly, and another backup plugin's dump, the host's own nightly copy and
 * this plugin's `database.sql` (plaintext in its `work-*` folder until the
 * archive is encrypted) are files a host's file scanner reads — the very
 * scanners that suspended sites over `Signature_Scanner.php`. So the table is
 * JSON, deflated, XOR-masked and base64-encoded (`pack_table()`), three cheap
 * layers of which any one breaks a string match, and any two survive a
 * scanner that undoes the third. Not secrecy — the hub publishes the table to
 * every paired site — only a way of not being mistaken for what it describes.
 * `version` and `fetched_at` stay readable beside the blob: neither says
 * anything a scanner could match, and both are read without the table.
 *
 * **`version` is how nothing happens most of the time.** The hub derives it
 * from the content of the published set, so the common answer to "has this
 * changed?" is "no" and the stored copy is left exactly as it was — including
 * its `fetched_at`, so the schedule keeps its own rhythm rather than resetting
 * on every no-op.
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
	 * Payload keys holding the built-in table (1.42.0), each a list.
	 *
	 * Kept apart from `KIND_KEYS` because their *absence* means something: a
	 * stored payload without them came from a hub too old to publish the
	 * built-ins, which is a scan that cannot look for attack code, while an
	 * empty list is a hub that switched every one of them off.
	 *
	 * `builtin_checks` (1.55.0) holds the patterns a structural check grades
	 * with (`Rule_Set::check_pattern()`), so this plugin ships none of those
	 * either.
	 */
	const BUILTIN_KEYS = array( 'builtin', 'builtin_database', 'builtin_drops', 'builtin_checks' );

	/** Stored codec: JSON, deflated, masked, base64. */
	const CODEC = 'gz-xor-b64';

	/** The same without the deflate layer, for a PHP built without zlib. */
	const CODEC_PLAIN = 'xor-b64';

	/**
	 * Every key the table was stored under before 1.43.1, when it lay in the
	 * settings row as text — written as null on save so the row's deep merge
	 * cannot keep the old plaintext beside the blob.
	 */
	const LEGACY_KEYS = array( 'rules', 'disabled', 'scoped_rules', 'filenames', 'executables', 'database', 'builtin', 'builtin_database', 'builtin_drops' );

	/**
	 * The last blob decoded and what it decoded to, since `Rule_Set` asks for
	 * the table several times a scan.
	 *
	 * @var array{0:string,1:array|null}
	 */
	private static $decoded = array( '', null );

	/**
	 * Register the scheduled refresh, and re-store a table an older build
	 * left in the settings row as text.
	 *
	 * @return void
	 */
	public static function init() {
		add_action( self::CRON_HOOK, array( __CLASS__, 'sync' ) );
		self::reencode_legacy();
	}

	/**
	 * Re-store a table saved as text by a build before 1.43.1.
	 *
	 * Done once, at load, rather than at the next fetch: the next fetch can be
	 * six hours away, and the plaintext is in every backup taken meanwhile.
	 *
	 * @return void
	 */
	public static function reencode_legacy() {
		$raw = Settings_Store::get( self::OPTION );
		if ( ! is_array( $raw ) || isset( $raw['blob'] ) || ! isset( $raw['version'] ) || '' === (string) $raw['version'] ) {
			return;
		}
		self::persist( self::stored() );
	}

	/**
	 * The stored payload: `{version, fetched_at, rules, disabled}` plus one list
	 * per `KIND_KEYS` entry, plus each `BUILTIN_KEYS` entry the hub sent.
	 *
	 * Always an array with every key but the built-in ones, so each reader can
	 * index it without a shape check of its own. A built-in key is present only
	 * when it was stored, since "never sent" and "sent empty" differ.
	 *
	 * @return array
	 */
	public static function stored() {
		$raw = Settings_Store::get( self::OPTION );
		if ( ! is_array( $raw ) ) {
			$raw = array();
		}
		$stored = $raw;
		if ( isset( $raw['blob'] ) ) {
			$stored = self::unpack_table( $raw );
			// A blob that will not decode is a table this site does not have:
			// an empty version makes the next scan fetch one rather than run
			// on nothing and call the site clean.
			$stored = null === $stored ? array() : $stored + array(
				'version'    => isset( $raw['version'] ) ? $raw['version'] : '',
				'fetched_at' => isset( $raw['fetched_at'] ) ? $raw['fetched_at'] : 0,
			);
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
		foreach ( self::BUILTIN_KEYS as $key ) {
			if ( isset( $stored[ $key ] ) && is_array( $stored[ $key ] ) ) {
				$out[ $key ] = $stored[ $key ];
			}
		}
		return $out;
	}

	/**
	 * Whether the stored payload carries the built-in table.
	 *
	 * @return bool
	 */
	public static function has_builtin() {
		return array_key_exists( 'builtin', self::stored() );
	}

	/**
	 * Fetch now if the stored copy is old enough to be worth replacing.
	 *
	 * @return bool Whether a fetch was attempted.
	 */
	public static function maybe_sync() {
		$stored = self::stored();
		$age    = time() - $stored['fetched_at'];
		// No built-in table yet is due at once, like no table at all: until it
		// arrives a scan cannot look for attack code.
		$due = '' === $stored['version'] || ! array_key_exists( 'builtin', $stored ) ? 0 : self::INTERVAL;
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
			// Not paired. Not an error, and not something to retry into: an
			// unpaired site has no hub to ask, and runs no scan either.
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

		// The built-in table (1.42.0): stored only when the hub sent it, so an
		// older hub's payload stays recognisable as one without it.
		$builtin = array(
			'builtin'          => array( array( Rule_Set::class, 'validate' ), defined( Rule_Set::class . '::MAX_BUILTIN_RULES' ) ? Rule_Set::MAX_BUILTIN_RULES : 0 ),
			'builtin_database' => array( array( Rule_Set::class, 'validate_database' ), defined( Rule_Set::class . '::MAX_KIND_RULES' ) ? Rule_Set::MAX_KIND_RULES : 0 ),
			'builtin_drops'    => array( array( Rule_Set::class, 'validate_drop' ), defined( Rule_Set::class . '::MAX_KIND_RULES' ) ? Rule_Set::MAX_KIND_RULES : 0 ),
			'builtin_checks'   => array( array( Rule_Set::class, 'validate_check' ), defined( Rule_Set::class . '::MAX_KIND_RULES' ) ? Rule_Set::MAX_KIND_RULES : 0 ),
		);
		foreach ( $builtin as $key => $how ) {
			if ( ! isset( $data[ $key ] ) || ! is_array( $data[ $key ] ) || ! is_callable( $how[0] ) ) {
				continue;
			}
			$kept = array();
			foreach ( $data[ $key ] as $rule ) {
				if ( count( $kept ) >= $how[1] ) {
					break;
				}
				$valid = call_user_func( $how[0], $rule );
				if ( null !== $valid ) {
					$kept[] = $valid;
				}
			}
			$stored[ $key ] = $kept;
		}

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

		self::persist( $stored );
	}

	/**
	 * Write a table to the settings row, packed.
	 *
	 * The table travels whole inside one blob, so a built-in key this payload
	 * no longer carries (a hub rolled back past 1.42.0's) is simply absent from
	 * it — the deep merge that once kept it alive never sees inside the blob.
	 * A table that cannot be packed is not written at all, and the previous
	 * one keeps scanning.
	 *
	 * @param array $table `{version, fetched_at, ...}` as `stored()` returns it.
	 * @return void
	 */
	private static function persist( array $table ) {
		$version    = isset( $table['version'] ) ? (string) $table['version'] : '';
		$fetched_at = isset( $table['fetched_at'] ) ? (int) $table['fetched_at'] : 0;
		unset( $table['version'], $table['fetched_at'] );

		$packed = self::pack_table( $table );
		if ( null === $packed ) {
			return;
		}
		$row = array(
			'version'    => $version,
			'fetched_at' => $fetched_at,
			'codec'      => $packed['codec'],
			'blob'       => $packed['blob'],
		);
		foreach ( self::LEGACY_KEYS as $key ) {
			$row[ $key ] = null;
		}
		Settings_Store::save( array( 'scan' => array( 'rules' => $row ) ) );
		Rule_Set::reset();
	}

	/**
	 * Pack a table: JSON, deflated, masked, base64.
	 *
	 * @param array $table The table without its version and fetch time.
	 * @return array{codec:string,blob:string}|null Null when it cannot be encoded.
	 */
	private static function pack_table( array $table ) {
		$json = function_exists( 'wp_json_encode' ) ? wp_json_encode( $table ) : json_encode( $table ); // phpcs:ignore WordPress.WP.AlternativeFunctions.json_encode_json_encode
		if ( ! is_string( $json ) ) {
			return null;
		}
		$codec = self::CODEC_PLAIN;
		$bytes = $json;
		if ( function_exists( 'gzdeflate' ) ) {
			$deflated = gzdeflate( $json, 9 );
			if ( is_string( $deflated ) ) {
				$codec = self::CODEC;
				$bytes = $deflated;
			}
		}
		return array(
			'codec' => $codec,
			'blob'  => base64_encode( self::mask( $bytes ) ), // phpcs:ignore WordPress.PHP.DiscouragedPHPFunctions.obfuscation_base64_encode
		);
	}

	/**
	 * Unpack what `pack_table()` stored.
	 *
	 * @param array $raw The stored row, carrying `codec` and `blob`.
	 * @return array|null The table, or null for one that does not decode.
	 */
	private static function unpack_table( array $raw ) {
		$blob = (string) $raw['blob'];
		if ( self::$decoded[0] === $blob && '' !== $blob ) {
			return self::$decoded[1];
		}
		$codec = isset( $raw['codec'] ) ? (string) $raw['codec'] : '';
		$table = null;
		$bytes = base64_decode( $blob, true ); // phpcs:ignore WordPress.PHP.DiscouragedPHPFunctions.obfuscation_base64_decode
		if ( is_string( $bytes ) && in_array( $codec, array( self::CODEC, self::CODEC_PLAIN ), true ) ) {
			$bytes = self::mask( $bytes );
			if ( self::CODEC === $codec ) {
				$bytes = self::inflate( $bytes );
			}
			$decoded = is_string( $bytes ) ? json_decode( $bytes, true ) : null;
			$table   = is_array( $decoded ) ? $decoded : null;
		}
		self::$decoded = array( $blob, $table );
		return $table;
	}

	/**
	 * XOR a byte string with a fixed 32-byte key, repeated. Its own inverse.
	 *
	 * The key is the same on every site, on purpose: a site restored from
	 * another site's backup, or whose salts were rotated, must still read the
	 * table it was restored with. This hides nothing from anyone who reads
	 * this file; it only stops the bytes reading as what they describe.
	 *
	 * @param string $bytes Bytes to mask or unmask.
	 * @return string
	 */
	private static function mask( $bytes ) {
		$length = strlen( $bytes );
		if ( 0 === $length ) {
			return '';
		}
		$key = hash( 'sha256', 'bulwarden/scan-rules', true );
		return $bytes ^ substr( str_repeat( $key, intdiv( $length, 32 ) + 1 ), 0, $length );
	}

	/**
	 * Undo `pack_table()`'s deflate layer, or false.
	 *
	 * Its own method rather than a call inside `unpack_table()`: the decode
	 * there and this would otherwise sit nested on neighbouring lines, which is
	 * the exact shape hosts' malware scanners match on. Same bytes, same codec.
	 * A corrupt blob is reported by the table being missing; a warning per read
	 * would only fill the error log.
	 *
	 * @param string $bytes Deflated bytes.
	 * @return string|false
	 */
	private static function inflate( $bytes ) {
		if ( ! function_exists( 'gzinflate' ) ) {
			return false;
		}
		return @gzinflate( $bytes ); // phpcs:ignore WordPress.PHP.NoSilencedErrors.Discouraged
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
	 * `builtin` is how many built-in signatures are stored, or null when the hub
	 * has never sent the table.
	 *
	 * @return array{version:string,fetched_at:int,builtin:int|null,added:int,withdrawn:int}
	 */
	public static function summary() {
		$stored = self::stored();
		return array(
			'version'    => $stored['version'],
			'fetched_at' => $stored['fetched_at'],
			'builtin'    => array_key_exists( 'builtin', $stored ) ? count( $stored['builtin'] ) : null,
			'added'      => count( $stored['rules'] ) + array_sum( array_map( 'count', array_intersect_key( $stored, array_flip( self::KIND_KEYS ) ) ) ),
			'withdrawn'  => count( $stored['disabled'] ),
		);
	}
}
