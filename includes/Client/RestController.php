<?php
/**
 * Registers and serves the signed `jgm/v1` REST routes.
 *
 * @package JGMaintenance
 */

namespace JGMaintenance\Client;

use JGMaintenance\Backup\Backup_Manager;
use JGMaintenance\Backup\Backup_Status;
use JGMaintenance\Restore\Restore_Manager;
use JGMaintenance\Restore\Restore_Status;
use JGMaintenance\Scan\Config_Scanner;
use JGMaintenance\Scan\Database_Cleaner;
use JGMaintenance\Scan\File_Reader;
use JGMaintenance\Scan\Scan_Manager;
use JGMaintenance\Scan\Scan_Store;
use JGMaintenance\Support\Exposure_Check;
use JGMaintenance\Support\Activity_Log;
use JGMaintenance\Support\Database_Tidy;
use JGMaintenance\Support\Debug_Package;
use JGMaintenance\Support\Form_Check;
use JGMaintenance\Support\Hardening;
use JGMaintenance\Support\Local_Fonts;
use JGMaintenance\Support\Maintenance_Mode;
use JGMaintenance\Support\Plugin_Action;
use JGMaintenance\Support\Plugin_Lock;
use JGMaintenance\Support\Plugin_Package;
use JGMaintenance\Support\Residue_Scanner;
use JGMaintenance\Support\Settings_Store;
use JGMaintenance\Trace\Trace_Manager;
use WP_Error;
use WP_REST_Request;
use WP_REST_Response;
use WP_REST_Server;

defined( 'ABSPATH' ) || exit;

/**
 * Registers and serves the signed `jgm/v1` REST routes.
 *
 * Registers the client REST surface under `jgm/v1`. Every route is guarded by
 * Auth::authorize (HMAC-signed hub requests only).
 *
 *   GET  /info      lightweight identity + version, used for pairing checks
 *   GET  /health    full health snapshot
 *   GET  /status    what the agent itself is doing: every job's progress, its cron queue
 *   GET  /phpinfo   the site's PHP configuration, without environment or request data
 *   POST /debug     a debug package for the hub's operators: environment, plugins, logs
 *   GET  /security  security findings
 *   POST /update    run core/plugin/theme updates
 *   POST /branding  receive the provider's support details pushed by the hub
 *   POST /backup    schedule a backup and upload it to the hub
 *   GET  /backup    the current (or last) backup's status/progress
 *   POST /restore   schedule restoring a hub-hosted backup onto this site
 *   GET  /restore   the running (or last) restore, step by step, with its log
 *   POST /scan      schedule a malware scan and report the result to the hub
 *   GET  /scan      the last completed malware scan result
 *   POST /file      the current contents of one file the last scan flagged
 *   POST /residue   list, or delete, the leftovers of old backups and restores
 *   POST /db-clean  remove database rows the last malware scan flagged
 *   POST /db-tidy   count, or remove, old revisions, trash, spam, expired transients, orphans
 *   POST /plugin-action activate, deactivate or delete one installed plugin
 *   POST /plugin-unlock open the agency's plugin lock for a few minutes, or close it
 *   POST /hardening switch one reversible security setting on or off
 *   POST /package   one installed plugin, must-use plugin or theme as a zip, in chunks
 *   POST /fonts     serve the site's Google Fonts from the site itself, or stop
 *   POST /exposure  what the server hands a stranger for the hub's paths, asked by the site itself
 *   POST /maintenance-mode show visitors a maintenance page, change it, or stop
 *   POST /activity  the site activity log: sign-ins, role changes, plugin/theme/core and content changes
 *   POST /forms     the form check: forms and mail path report, a delivery check mail, one test submission
 *   POST /trace     render one of this site's own pages and attribute every byte
 *   POST /login     mint a single-use administrator sign-in link for the hub
 *   GET  /pages     the pages an agency may pick for post-update checks
 *   POST /check-user create the read-only check account, or sign the hub in as it
 */
class RestController {

	/**
	 * Request authenticator shared by every route.
	 *
	 * @var Auth
	 */
	private $auth;

	/**
	 * Constructor.
	 */
	public function __construct() {
		$this->auth = new Auth();
	}

	/**
	 * Hook route registration onto rest_api_init.
	 */
	public function init() {
		add_action( 'rest_api_init', array( $this, 'register_routes' ) );

		// A plugin restricting the REST API to logged-in users refuses the hub
		// before any route's permission callback runs. Last, so the restriction
		// has been imposed by the time it is looked at; see Auth::lift_lockdown().
		add_filter( 'rest_authentication_errors', array( $this->auth, 'lift_lockdown' ), PHP_INT_MAX );
		add_filter( 'rest_pre_dispatch', array( $this->auth, 'lift_lockdown_on_dispatch' ), PHP_INT_MAX, 3 );
	}

	/**
	 * Register all client routes under the jgm/v1 namespace.
	 */
	public function register_routes() {
		$guard = array( $this->auth, 'authorize' );

		register_rest_route(
			BULW_REST_NAMESPACE,
			'/info',
			array(
				'methods'             => WP_REST_Server::READABLE,
				'callback'            => array( $this, 'info' ),
				'permission_callback' => $guard,
			)
		);

		register_rest_route(
			BULW_REST_NAMESPACE,
			'/health',
			array(
				'methods'             => WP_REST_Server::READABLE,
				'callback'            => array( $this, 'health' ),
				'permission_callback' => $guard,
			)
		);

		// The agent's own state rather than the site's (Agent_Status): which job
		// is running, how far it got, and whether the cron tick it waits for is
		// overdue. GET: no parameters, so nothing travels outside the HMAC — the
		// `/config` reasoning.
		register_rest_route(
			BULW_REST_NAMESPACE,
			'/status',
			array(
				'methods'             => WP_REST_Server::READABLE,
				'callback'            => array( $this, 'agent_status' ),
				'permission_callback' => $guard,
			)
		);

		// The PHP configuration as phpinfo() reports it (Php_Info), parsed into
		// rows, with the environment and the request left out. GET: no
		// parameters, the `/status` reasoning.
		register_rest_route(
			BULW_REST_NAMESPACE,
			'/phpinfo',
			array(
				'methods'             => WP_REST_Server::READABLE,
				'callback'            => array( $this, 'php_info' ),
				'permission_callback' => $guard,
			)
		);

		// POST /debug — what an operator asks for first when a job keeps
		// failing: environment, plugins, phpinfo, job state and logs, redacted
		// (Support\Debug_Package, 1.52.0, contract #21). POST for `/file`'s
		// reason: which sections to send must be inside the HMAC.
		register_rest_route(
			BULW_REST_NAMESPACE,
			'/debug',
			array(
				'methods'             => WP_REST_Server::CREATABLE,
				'callback'            => array( $this, 'debug_package' ),
				'permission_callback' => $guard,
				'args'                => array(
					// Not sanitized here: Debug_Package::sections() keeps only
					// the ids it knows, and an empty list means all of them.
					'sections' => array(
						'type'    => 'array',
						'default' => array(),
					),
				),
			)
		);

		register_rest_route(
			BULW_REST_NAMESPACE,
			'/security',
			array(
				'methods'             => WP_REST_Server::READABLE,
				'callback'            => array( $this, 'security' ),
				'permission_callback' => $guard,
			)
		);

		register_rest_route(
			BULW_REST_NAMESPACE,
			'/update',
			array(
				'methods'             => WP_REST_Server::CREATABLE,
				'callback'            => array( $this, 'update' ),
				'permission_callback' => $guard,
				'args'                => array(
					'type'  => array(
						'required'          => true,
						'type'              => 'string',
						'enum'              => array( 'core', 'plugin', 'theme' ),
						'sanitize_callback' => 'sanitize_key',
					),
					'items' => array(
						'required'    => false,
						'type'        => 'array',
						'description' => __( 'Plugin files or theme stylesheets to update. Ignored for core.', 'bulwarden' ),
					),
				),
			)
		);

		// POST /plugin-hold — release or quarantine a plugin this site is
		// holding (Support\Plugin_Hold). The decision is the hub's: it holds the
		// scan verdict and the agency's trust list. Nothing travels but the
		// entry name and the action, both inside the HMAC.
		register_rest_route(
			BULW_REST_NAMESPACE,
			'/plugin-hold',
			array(
				'methods'             => WP_REST_Server::CREATABLE,
				'callback'            => array( $this, 'plugin_hold' ),
				'permission_callback' => $guard,
				'args'                => array(
					'entry'  => array(
						'required'          => true,
						'type'              => 'string',
						'sanitize_callback' => 'sanitize_text_field',
					),
					'action' => array(
						'required'          => true,
						'type'              => 'string',
						'enum'              => array( 'release', 'quarantine' ),
						'sanitize_callback' => 'sanitize_key',
					),
				),
			)
		);

		register_rest_route(
			BULW_REST_NAMESPACE,
			'/branding',
			array(
				'methods'             => WP_REST_Server::CREATABLE,
				'callback'            => array( $this, 'branding' ),
				'permission_callback' => $guard,
			)
		);

		register_rest_route(
			BULW_REST_NAMESPACE,
			'/backup',
			array(
				array(
					'methods'             => WP_REST_Server::CREATABLE,
					'callback'            => array( $this, 'backup' ),
					'permission_callback' => $guard,
					'args'                => array(
						'upload_url'   => array(
							'required'          => true,
							'type'              => 'string',
							'sanitize_callback' => 'esc_url_raw',
						),
						'upload_token' => array(
							'required'          => true,
							'type'              => 'string',
							'sanitize_callback' => 'sanitize_text_field',
						),
						'backup_id'    => array(
							'required'          => false,
							'type'              => 'integer',
							'sanitize_callback' => 'absint',
						),
					),
				),
				array(
					'methods'             => WP_REST_Server::READABLE,
					'callback'            => array( $this, 'backup_status' ),
					'permission_callback' => $guard,
				),
			)
		);

		register_rest_route(
			BULW_REST_NAMESPACE,
			'/scan',
			array(
				array(
					'methods'             => WP_REST_Server::CREATABLE,
					'callback'            => array( $this, 'scan' ),
					'permission_callback' => $guard,
					'args'                => array(
						'result_url'    => array(
							'required'          => true,
							'type'              => 'string',
							'sanitize_callback' => 'esc_url_raw',
						),
						'result_token'  => array(
							'required'          => true,
							'type'              => 'string',
							'sanitize_callback' => 'sanitize_text_field',
						),
						'scan_id'       => array(
							'required'          => false,
							'type'              => 'integer',
							'sanitize_callback' => 'absint',
						),
						// The signature-table version the hub is publishing (1.31.0).
						// A site holding a different one fetches before it scans.
						'rules_version' => array(
							'required'          => false,
							'type'              => 'string',
							'sanitize_callback' => 'sanitize_key',
						),
					),
				),
				array(
					'methods'             => WP_REST_Server::READABLE,
					'callback'            => array( $this, 'scan_result' ),
					'permission_callback' => $guard,
				),
			)
		);

		// Its own route rather than an `action` parameter on POST /scan, which
		// is where `/residue` puts the equivalent choice. The difference is what
		// an *older* plugin does with it: `/residue`'s two actions shipped
		// together, but a cancel sent to a plugin that predates this would be
		// read as a trigger with no result_url — a 400 at best, and a fresh scan
		// at worst. A separate route 404s instead, which the hub reports as
		// "update the plugin on this site".
		register_rest_route(
			BULW_REST_NAMESPACE,
			'/scan/cancel',
			array(
				'methods'             => WP_REST_Server::CREATABLE,
				'callback'            => array( $this, 'scan_cancel' ),
				'permission_callback' => $guard,
			)
		);

		// POST, not GET, for one reason: the signature covers
		// `METHOD\nROUTE\nTIMESTAMP\nNONCE\nBODY` and *not* the query string, so a
		// `?path=` would be the only parameter in this API that travels outside
		// the HMAC. Putting it in the body keeps every parameter signed.
		register_rest_route(
			BULW_REST_NAMESPACE,
			'/file',
			array(
				'methods'             => WP_REST_Server::CREATABLE,
				'callback'            => array( $this, 'scan_file' ),
				'permission_callback' => $guard,
				'args'                => array(
					'path' => array(
						'required' => true,
						'type'     => 'string',
						// Deliberately not sanitize_text_field(): that strips
						// characters a real filename may contain, and quietly
						// altering the path would turn "give me this file" into
						// "give me some other file". File_Reader::normalize()
						// validates it instead, and refuses anything it would
						// have had to change.
					),
				),
			)
		);

		register_rest_route(
			BULW_REST_NAMESPACE,
			'/cron',
			array(
				'methods'             => WP_REST_Server::CREATABLE,
				'callback'            => array( $this, 'cron' ),
				'permission_callback' => $guard,
			)
		);

		// POST for both actions, for the same reason `/file` is a POST: the
		// signature covers the body and not the query string, and a `paths[]`
		// list that travels outside the HMAC on a route that *deletes things* is
		// not a trade worth making. A bare `scan` has no parameters at all, so
		// it could have been a GET — but splitting one small contract across two
		// methods only invites the delete half to be called with the read half's
		// assumptions.
		register_rest_route(
			BULW_REST_NAMESPACE,
			'/residue',
			array(
				'methods'             => WP_REST_Server::CREATABLE,
				'callback'            => array( $this, 'residue' ),
				'permission_callback' => $guard,
				'args'                => array(
					'action' => array(
						'required'          => false,
						'type'              => 'string',
						'enum'              => array( 'scan', 'clean' ),
						'default'           => 'scan',
						'sanitize_callback' => 'sanitize_key',
					),
					'paths'  => array(
						'required'    => false,
						'type'        => 'array',
						'description' => __( 'For action=clean: the paths to delete. Only paths the last scan reported are accepted.', 'bulwarden' ),
						// Deliberately not sanitized here, exactly as on /file:
						// quietly altering a path would turn "delete this" into
						// "delete something else". Residue_Scanner refuses
						// anything it would have had to change.
					),
				),
			)
		);

		// POST /plugin-action — activate, deactivate or delete one installed
		// plugin (Support\Plugin_Action, 1.46.0; activate 1.47.0). POST for `/residue`'s reason: it
		// deletes things, and which plugin must be inside the HMAC.
		register_rest_route(
			BULW_REST_NAMESPACE,
			'/plugin-action',
			array(
				'methods'             => WP_REST_Server::CREATABLE,
				'callback'            => array( $this, 'plugin_action' ),
				'permission_callback' => $guard,
				'args'                => array(
					'plugin' => array(
						'required'    => true,
						'type'        => 'string',
						'description' => __( 'Plugin file relative to the plugins folder, as the health inventory reports it.', 'bulwarden' ),
						// Not sanitized, for `/residue`'s reason: an altered name
						// would be an instruction to act on a different plugin.
					),
					'action' => array(
						'required'          => true,
						'type'              => 'string',
						'enum'              => Plugin_Action::ACTIONS,
						'sanitize_callback' => 'sanitize_key',
					),
				),
			)
		);

		// POST /plugin-unlock — open the `lock` plugin policy for a few minutes
		// so the agency can install a plugin, or close it again early
		// (Support\Plugin_Lock, 1.49.0, contract #14). The expiry is kept and
		// checked on this site, so the lock returns without another call.
		register_rest_route(
			BULW_REST_NAMESPACE,
			'/plugin-unlock',
			array(
				'methods'             => WP_REST_Server::CREATABLE,
				'callback'            => array( $this, 'plugin_unlock' ),
				'permission_callback' => $guard,
				'args'                => array(
					'action'  => array(
						'required'          => true,
						'type'              => 'string',
						'enum'              => array( 'open', 'close' ),
						'sanitize_callback' => 'sanitize_key',
					),
					'seconds' => array(
						'required' => false,
						'type'     => 'integer',
						'default'  => 300,
					),
				),
			)
		);

		// POST /hardening — switch one of the reversible posture fixes on or
		// off (Support\Hardening, 1.49.0, contract #18).
		register_rest_route(
			BULW_REST_NAMESPACE,
			'/hardening',
			array(
				'methods'             => WP_REST_Server::CREATABLE,
				'callback'            => array( $this, 'hardening' ),
				'permission_callback' => $guard,
				'args'                => array(
					// Not an enum: an unknown fix is answered with the
					// `unknown_fix` refusal id, which the hub can word, rather
					// than a 400 it would read as "could not ask".
					'fix'    => array(
						'required'          => true,
						'type'              => 'string',
						'sanitize_callback' => 'sanitize_key',
					),
					'action' => array(
						'required'          => true,
						'type'              => 'string',
						'enum'              => array( 'apply', 'revert' ),
						'sanitize_callback' => 'sanitize_key',
					),
				),
			)
		);

		// POST /fonts — download the site's Google Fonts and serve them from
		// the site, or stop (Support\Local_Fonts, 1.51.0, contract #20).
		register_rest_route(
			BULW_REST_NAMESPACE,
			'/fonts',
			array(
				'methods'             => WP_REST_Server::CREATABLE,
				'callback'            => array( $this, 'local_fonts' ),
				'permission_callback' => $guard,
				'args'                => array(
					'action' => array(
						'required'          => true,
						'type'              => 'string',
						'enum'              => array( 'apply', 'revert' ),
						'sanitize_callback' => 'sanitize_key',
					),
					// Not sanitized here: every address is checked against
					// Google's two font hosts by Local_Fonts::normalize(), and
					// anything else is answered as `not_google`.
					'urls'   => array(
						'type'    => 'array',
						'default' => array(),
					),
				),
			)
		);

		// POST /exposure — what the web server hands a stranger for each path
		// the hub names, asked by the site itself at 127.0.0.1 and at its public
		// address (Support\Exposure_Check, 1.67.0, contract #26). POST for
		// `/residue`'s reason: the paths are parameters. Read-only.
		register_rest_route(
			BULW_REST_NAMESPACE,
			'/exposure',
			array(
				'methods'             => WP_REST_Server::CREATABLE,
				'callback'            => array( $this, 'exposure' ),
				'permission_callback' => $guard,
				'args'                => array(
					// Not sanitized here: Exposure_Check::clean_path() refuses
					// (never repairs) anything but a plain relative path.
					'paths' => array(
						'type'    => 'array',
						'default' => array(),
					),
				),
			)
		);

		// POST /maintenance-mode — show visitors a maintenance page, change its
		// text or end time, or stop (Support\Maintenance_Mode, 1.59.0,
		// contract #23). Not core's `.maintenance`, which would lock this
		// agent out of the site too.
		register_rest_route(
			BULW_REST_NAMESPACE,
			'/maintenance-mode',
			array(
				'methods'             => WP_REST_Server::CREATABLE,
				'callback'            => array( $this, 'maintenance_mode' ),
				'permission_callback' => $guard,
				'args'                => array(
					'action'  => array(
						'required'          => true,
						'type'              => 'string',
						'enum'              => array( 'on', 'off', 'status' ),
						// Explicit: with a sanitize callback of its own, core
						// would not check the enum, and an unknown action must
						// be a 400, never read as `status`.
						'validate_callback' => 'rest_validate_request_arg',
						'sanitize_callback' => 'sanitize_key',
					),
					// Sanitized and clipped by Maintenance_Mode (plain text,
					// 120 and 1000 characters); absent = the page's own wording.
					'title'   => array(
						'type' => 'string',
					),
					'message' => array(
						'type' => 'string',
					),
					// Unix time the mode ends by itself; absent or 0 = no end.
					// In the past or more than 30 days ahead: `bad_until`.
					'until'   => array(
						'type' => 'integer',
					),
				),
			)
		);

		// POST /activity — the site activity log, oldest first after a cursor
		// (Support\Activity_Log, 1.60.0, contract #24). POST although it
		// reads: the cursor and page size must be inside the HMAC.
		register_rest_route(
			BULW_REST_NAMESPACE,
			'/activity',
			array(
				'methods'             => WP_REST_Server::CREATABLE,
				'callback'            => array( $this, 'activity' ),
				'permission_callback' => $guard,
				'args'                => array(
					// Clamped by Activity_Log::page(), never refused.
					'after_id' => array(
						'type'    => 'integer',
						'default' => 0,
					),
					'limit'    => array(
						'type'    => 'integer',
						'default' => 200,
					),
				),
			)
		);

		// POST /forms — the form check (Support\Form_Check, 1.61.0, contract
		// #25): `report` (read-only), `mail_probe` (one mail to the hub's own
		// probe address), `test` (one synthetic submission of one form). POST
		// for every action: the address and form must be inside the HMAC.
		register_rest_route(
			BULW_REST_NAMESPACE,
			'/forms',
			array(
				'methods'             => WP_REST_Server::CREATABLE,
				'callback'            => array( $this, 'forms' ),
				'permission_callback' => $guard,
				'args'                => array(
					'action'  => array(
						'required'          => true,
						'type'              => 'string',
						'enum'              => array( 'report', 'mail_probe', 'test' ),
						// Explicit, as on /maintenance-mode: an unknown action
						// is a 400, never read as `report`.
						'validate_callback' => 'rest_validate_request_arg',
						'sanitize_callback' => 'sanitize_key',
					),
					// Checked by Form_Check (the recipient rule, the token
					// shape, the plugin and form ids); refused by id.
					'to'      => array(
						'type'    => 'string',
						'default' => '',
					),
					'token'   => array(
						'type'    => 'string',
						'default' => '',
					),
					'plugin'  => array(
						'type'    => 'string',
						'default' => '',
					),
					'form_id' => array(
						'type'    => array( 'string', 'integer' ),
						'default' => '',
					),
				),
			)
		);

		// POST /package — one installed plugin, must-use plugin or theme as a zip,
		// read in chunks (Support\Plugin_Package, 1.50.0, contract #19). POST
		// for `/file`'s reason: which plugin to pack must be inside the HMAC.
		register_rest_route(
			BULW_REST_NAMESPACE,
			'/package',
			array(
				'methods'             => WP_REST_Server::CREATABLE,
				'callback'            => array( $this, 'package' ),
				'permission_callback' => $guard,
				'args'                => array(
					// Not an enum and not sanitized, as on /plugin-action: an
					// unknown kind or a name that is not listed is answered with
					// a refusal id the hub can word, and the name is matched
					// exactly against the site's own lists.
					'kind'   => array(
						'required' => true,
						'type'     => 'string',
					),
					'name'   => array(
						'required' => true,
						'type'     => 'string',
					),
					'offset' => array(
						'type'    => 'integer',
						'default' => 0,
						'minimum' => 0,
					),
					'build'  => array(
						'type'    => 'string',
						'default' => '',
					),
				),
			)
		);

		// POST /db-clean — remove database rows the last malware scan flagged
		// (Scan\Database_Cleaner, 1.45.0). POST for `/residue`'s reason: it
		// deletes things, and the list of what to delete must be inside the HMAC.
		register_rest_route(
			BULW_REST_NAMESPACE,
			'/db-clean',
			array(
				'methods'             => WP_REST_Server::CREATABLE,
				'callback'            => array( $this, 'db_clean' ),
				'permission_callback' => $guard,
				'args'                => array(
					'paths' => array(
						'required'    => true,
						'type'        => 'array',
						'description' => __( 'Database finding paths (db:options/…, db:posts/…, db:users/…, db:cron/…). Only paths the last scan reported are accepted.', 'bulwarden' ),
						// Not sanitized, for `/residue`'s reason: an altered path
						// would be an instruction to delete a different row.
					),
				),
			)
		);

		// POST /db-tidy — count, or remove, database clutter: old revisions,
		// auto-drafts, trash, spam, expired transients, orphaned meta and term
		// links, cached oEmbed answers (Support\Database_Tidy, 1.58.0, contract
		// #22). POST for `/residue`'s reason: it deletes things, and which kinds
		// must be inside the HMAC.
		register_rest_route(
			BULW_REST_NAMESPACE,
			'/db-tidy',
			array(
				'methods'             => WP_REST_Server::CREATABLE,
				'callback'            => array( $this, 'db_tidy' ),
				'permission_callback' => $guard,
				'args'                => array(
					'action'         => array(
						'required'          => true,
						'type'              => 'string',
						'enum'              => array( 'scan', 'clean' ),
						'sanitize_callback' => 'sanitize_key',
					),
					// Not sanitized: each id is compared with Database_Tidy::KINDS
					// and anything else is answered under `unknown`, never acted on.
					'kinds'          => array(
						'type'        => 'array',
						'default'     => array(),
						'description' => __( 'Kinds of database clutter to count or remove. A scan without kinds counts every kind; a clean without kinds removes nothing.', 'bulwarden' ),
					),
					// Clamped to 0..100 by Database_Tidy::keep(), never refused.
					// A literal, not the class constant: registering the routes
					// must not need a class an interrupted update may lack.
					'keep_revisions' => array(
						'type'    => 'integer',
						'default' => 5,
					),
				),
			)
		);

		// GET, unlike its neighbours: this takes no parameters at all. There is
		// nothing to put in a body and nothing to travel outside the HMAC, so
		// the reason `/file`, `/residue` and `/trace` are POSTs does not apply.
		register_rest_route(
			BULW_REST_NAMESPACE,
			'/config',
			array(
				'methods'             => WP_REST_Server::READABLE,
				'callback'            => array( $this, 'server_config' ),
				'permission_callback' => $guard,
			)
		);

		// POST for the same reason `/file` is: the signature covers the body and
		// not the query string, so a `?path=` would be the one parameter of this
		// route travelling outside the HMAC — on a route that makes the site
		// render a page and hand back its source.
		register_rest_route(
			BULW_REST_NAMESPACE,
			'/trace',
			array(
				'methods'             => WP_REST_Server::CREATABLE,
				'callback'            => array( $this, 'trace' ),
				'permission_callback' => $guard,
				'args'                => array(
					'path' => array(
						'required'    => true,
						'type'        => 'string',
						'description' => __( 'Site-relative path to render, e.g. "/".', 'bulwarden' ),
						// No sanitize_callback, exactly as on /file and
						// /residue: altering a path changes which page is
						// rendered. Trace_Manager::validate_path() refuses
						// anything it would have had to change.
					),
				),
			)
		);

		// A single-use sign-in link for an administrator, minted on request
		// (Hub_Login). POST because minting is a side effect — a token is
		// written — and so the optional user name travels inside the HMAC.
		register_rest_route(
			BULW_REST_NAMESPACE,
			'/login',
			array(
				'methods'             => WP_REST_Server::CREATABLE,
				'callback'            => array( $this, 'login' ),
				'permission_callback' => $guard,
				'args'                => array(
					'user_login' => array(
						'required'          => false,
						'type'              => 'string',
						'default'           => '',
						'sanitize_callback' => 'sanitize_user',
					),
				),
			)
		);

		// The page picker's list (Page_Catalogue). GET: no parameters, so
		// nothing travels outside the HMAC — the `/config` reasoning.
		register_rest_route(
			BULW_REST_NAMESPACE,
			'/pages',
			array(
				'methods'             => WP_REST_Server::READABLE,
				'callback'            => array( $this, 'pages' ),
				'permission_callback' => $guard,
			)
		);

		// The read-only account post-update checks see member pages as
		// (Check_User). POST: both actions write something.
		register_rest_route(
			BULW_REST_NAMESPACE,
			'/check-user',
			array(
				'methods'             => WP_REST_Server::CREATABLE,
				'callback'            => array( $this, 'check_user' ),
				'permission_callback' => $guard,
				'args'                => array(
					'action' => array(
						'required'          => true,
						'type'              => 'string',
						'enum'              => array( 'status', 'create', 'session' ),
						'sanitize_callback' => 'sanitize_key',
					),
				),
			)
		);

		// The hub asks for one specific, named repair rather than "fix yourself":
		// each action here is something WordPress itself would have done, and
		// naming it keeps the decision of *what* to do on the hub, where the
		// operator and the audit trail are. See Repair_Manager.
		register_rest_route(
			BULW_REST_NAMESPACE,
			'/repair',
			array(
				'methods'             => WP_REST_Server::CREATABLE,
				'callback'            => array( $this, 'repair' ),
				'permission_callback' => $guard,
				'args'                => array(
					'action' => array(
						'required'          => true,
						'type'              => 'string',
						'enum'              => array( 'db_upgrade', 'clear_maintenance' ),
						'sanitize_callback' => 'sanitize_key',
					),
				),
			)
		);

		register_rest_route(
			BULW_REST_NAMESPACE,
			'/restore',
			array(
				array(
					'methods'             => WP_REST_Server::CREATABLE,
					'callback'            => array( $this, 'restore' ),
					'permission_callback' => $guard,
					'args'                => array(
						'download_url'      => array(
							'required'          => true,
							'type'              => 'string',
							'sanitize_callback' => 'esc_url_raw',
						),
						'download_token'    => array(
							'required'          => true,
							'type'              => 'string',
							'sanitize_callback' => 'sanitize_text_field',
						),
						'result_url'        => array(
							'required'          => true,
							'type'              => 'string',
							'sanitize_callback' => 'esc_url_raw',
						),
						'restore_id'        => array(
							'required'          => false,
							'type'              => 'integer',
							'sanitize_callback' => 'absint',
						),
						'rewrite_urls'      => array(
							'required'          => false,
							'type'              => 'boolean',
							'default'           => true,
							'sanitize_callback' => 'rest_sanitize_boolean',
						),
						// Absent means 'full', which is what every build before
						// 1.13.0 did unconditionally.
						'scope'             => array(
							'required'          => false,
							'type'              => 'string',
							'enum'              => array( 'full', 'database' ),
							'default'           => 'full',
							'sanitize_callback' => 'sanitize_key',
						),
						// Absent means 'merge', which is what every build before
						// 1.22.0 did unconditionally — and unlike `scope`, the
						// unrecognised value here has to be the one that does *less*:
						// `replace` deletes files the backup does not contain, and
						// deleting a client's uploads on the strength of a parameter
						// we failed to parse is the one outcome this must never have.
						'files_mode'        => array(
							'required'          => false,
							'type'              => 'string',
							'enum'              => array( 'merge', 'replace' ),
							'default'           => 'merge',
							'sanitize_callback' => 'sanitize_key',
						),
						// What the hub recorded for the stored blob. Both optional:
						// an older hub sends neither, which means "no opinion" and
						// not "failed" — the plugin reports that it could not check
						// rather than pretending it did.
						'ciphertext_sha256' => array(
							'required'          => false,
							'type'              => 'string',
							'default'           => '',
							'sanitize_callback' => 'sanitize_text_field',
						),
						'size_bytes'        => array(
							'required'          => false,
							'type'              => 'integer',
							'default'           => 0,
							'sanitize_callback' => 'absint',
						),
						// Absent means 'keep' — refuse a backup whose tables are
						// not named the way this install reads them, which is what
						// every build before 1.25.0 did. `adopt` renames them on
						// the way in instead. It falls the same way as `files_mode`
						// and for the same kind of reason: renaming is the more
						// invasive of the two answers, and a parameter that did not
						// parse must not be what decides to write a backup over a
						// database under names nobody asked for.
						'prefix_mode'       => array(
							'required'          => false,
							'type'              => 'string',
							'enum'              => array( 'keep', 'adopt' ),
							'default'           => 'keep',
							'sanitize_callback' => 'sanitize_key',
						),
						// The hub's rollback asks for it (1.56.0): this restore's
						// requests and ticks load no plugin but this one, so a
						// plugin that fatals on every request cannot stop it
						// (Support\Safe_Boot). Absent means off — the request
						// that does less.
						'safe_boot'         => array(
							'required'          => false,
							'type'              => 'boolean',
							'default'           => false,
							'sanitize_callback' => 'rest_sanitize_boolean',
						),
					),
				),
				// The counterpart of `GET /backup`, and the reason a restore is
				// watchable at all: the work outlives the trigger by minutes or
				// hours, spans several of this site's own cron ticks, and reports
				// to the hub exactly once, at the end. Everything in between —
				// which step, how far through it, what the run log says — exists
				// only in `Restore_Status` until somebody asks for it.
				//
				// GET, unlike the trigger beside it: it takes no parameters, so
				// there is nothing to travel outside the HMAC and the reason
				// `/file`, `/residue` and `/trace` are POSTs does not apply.
				array(
					'methods'             => WP_REST_Server::READABLE,
					'callback'            => array( $this, 'restore_status' ),
					'permission_callback' => $guard,
				),
			)
		);
	}

	/**
	 * GET /info — lightweight identity and version payload.
	 *
	 * @return WP_REST_Response
	 */
	public function info() {
		return new WP_REST_Response(
			array(
				'name'        => get_bloginfo( 'name' ),
				'url'         => home_url(),
				'jgm_version' => BULW_VERSION,
				'wp_version'  => get_bloginfo( 'version' ),
				'php_version' => PHP_VERSION,
			)
		);
	}

	/**
	 * GET /health — full health snapshot.
	 *
	 * @return WP_REST_Response
	 */
	public function health() {
		return new WP_REST_Response( ( new Health_Collector() )->collect() );
	}

	/**
	 * GET /status — the agent's own state and every job's progress.
	 *
	 * Read-only: asking starts, reaps and fetches nothing, so the answer is
	 * never changed by the question. See `Agent_Status`.
	 *
	 * @return WP_REST_Response
	 */
	public function agent_status() {
		return new WP_REST_Response( Agent_Status::collect() );
	}

	/**
	 * GET /phpinfo — the site's PHP configuration, parsed into sections.
	 *
	 * Read-only. Audited, because it sends part of the site somewhere. See
	 * `Php_Info` for what is left out and withheld.
	 *
	 * @return WP_REST_Response
	 */
	public function php_info() {
		$payload = Php_Info::collect();
		\JGMaintenance\Support\Audit_Log::record(
			\JGMaintenance\Support\Audit_Log::PHPINFO_SENT,
			array(
				'source'   => $payload['source'],
				'redacted' => $payload['redacted'],
			)
		);
		return new WP_REST_Response( $payload );
	}

	/**
	 * POST /debug — a debug package for the hub's operators.
	 *
	 * Always 200 with `{ok, format, sections, <section>: {...}}`; a section
	 * that failed carries `{error}` and the others still arrive. Audited.
	 *
	 * @param WP_REST_Request $request Incoming request.
	 * @return WP_REST_Response|WP_Error
	 */
	public function debug_package( WP_REST_Request $request ) {
		if ( ! class_exists( Debug_Package::class ) ) {
			return new WP_Error( 'rest_no_route', 'No route was found matching the URL and request method.', array( 'status' => 404 ) );
		}
		// The work outlives a short PHP limit on a slow host; the answer is
		// worth more than the default 30 seconds.
		if ( function_exists( 'set_time_limit' ) ) {
			@set_time_limit( 120 ); // phpcs:ignore WordPress.PHP.NoSilencedErrors.Discouraged -- disabled on some hosts; then the default applies.
		}
		return new WP_REST_Response( Debug_Package::collect( $request->get_param( 'sections' ) ) );
	}

	/**
	 * GET /security — security posture findings.
	 *
	 * @return WP_REST_Response
	 */
	public function security() {
		$report = ( new Security_Scanner() )->scan();
		// Which checks this site has a one-click fix switched on for (1.49.0).
		// Absent on an older agent: the hub then offers no button.
		if ( class_exists( Hardening::class ) ) {
			$report['hardening'] = Hardening::state();
		}
		return new WP_REST_Response( $report );
	}

	/**
	 * POST /plugin-unlock — open or close the plugin lock window.
	 *
	 * Always 200: `{ok, until}` (Unix time the lock comes back; 0 when closed)
	 * or `{ok: false, refused: not_locked}` when the policy is not `lock`.
	 *
	 * @param WP_REST_Request $request Incoming request.
	 * @return WP_REST_Response|WP_Error
	 */
	public function plugin_unlock( WP_REST_Request $request ) {
		// An interrupted file swap can pair this controller with an older
		// Plugin_Lock; answer as an older agent would rather than fatal.
		if ( ! method_exists( Plugin_Lock::class, 'open_window' ) ) {
			return new WP_Error( 'rest_no_route', 'No route was found matching the URL and request method.', array( 'status' => 404 ) );
		}
		if ( 'close' === (string) $request->get_param( 'action' ) ) {
			return new WP_REST_Response( Plugin_Lock::close_window() );
		}
		return new WP_REST_Response( Plugin_Lock::open_window( (int) $request->get_param( 'seconds' ) ) );
	}

	/**
	 * POST /hardening — apply or revert one fix.
	 *
	 * Always 200 with `{ok, fix, outcome}` or `{ok: false, fix, refused}`, the
	 * shape `/plugin-action` uses: a refusal is an answer about that fix.
	 *
	 * @param WP_REST_Request $request Incoming request.
	 * @return WP_REST_Response|WP_Error
	 */
	public function hardening( WP_REST_Request $request ) {
		if ( ! class_exists( Hardening::class ) ) {
			return new WP_Error( 'rest_no_route', 'No route was found matching the URL and request method.', array( 'status' => 404 ) );
		}
		$fix = (string) $request->get_param( 'fix' );
		return new WP_REST_Response(
			'revert' === (string) $request->get_param( 'action' ) ? Hardening::revert( $fix ) : Hardening::apply( $fix )
		);
	}

	/**
	 * POST /fonts — switch local Google Fonts on (downloading what is missing)
	 * or off.
	 *
	 * Always 200 with `{ok, outcome, ...}` or `{ok: false, refused, ...}`.
	 *
	 * @param WP_REST_Request $request Incoming request.
	 * @return WP_REST_Response|WP_Error
	 */
	public function local_fonts( WP_REST_Request $request ) {
		if ( ! class_exists( Local_Fonts::class ) ) {
			return new WP_Error( 'rest_no_route', 'No route was found matching the URL and request method.', array( 'status' => 404 ) );
		}
		$urls = $request->get_param( 'urls' );
		return new WP_REST_Response(
			Local_Fonts::handle( (string) $request->get_param( 'action' ), is_array( $urls ) ? $urls : array() )
		);
	}

	/**
	 * POST /exposure — for each path the hub names: is anything there on disk,
	 * and what does the server send for it, asked from 127.0.0.1 and publicly.
	 *
	 * Always 200 with `{ok: true, results, truncated, server, vantages}` or
	 * `{ok: false, refused: no_paths}`. Facts only, never a body. Audited.
	 *
	 * @param WP_REST_Request $request Incoming request.
	 * @return WP_REST_Response|WP_Error
	 */
	public function exposure( WP_REST_Request $request ) {
		if ( ! class_exists( Exposure_Check::class ) ) {
			return new WP_Error( 'rest_no_route', 'No route was found matching the URL and request method.', array( 'status' => 404 ) );
		}
		return new WP_REST_Response( Exposure_Check::handle( $request->get_param( 'paths' ) ) );
	}

	/**
	 * POST /maintenance-mode — switch the maintenance page on, change it, switch
	 * it off, or report it.
	 *
	 * Always 200 with `{ok: true, outcome, state}` or `{ok: false, refused,
	 * state}`.
	 *
	 * @param WP_REST_Request $request Incoming request.
	 * @return WP_REST_Response|WP_Error
	 */
	public function maintenance_mode( WP_REST_Request $request ) {
		if ( ! class_exists( Maintenance_Mode::class ) ) {
			return new WP_Error( 'rest_no_route', 'No route was found matching the URL and request method.', array( 'status' => 404 ) );
		}
		return new WP_REST_Response(
			Maintenance_Mode::handle(
				(string) $request->get_param( 'action' ),
				$request->get_param( 'title' ),
				$request->get_param( 'message' ),
				$request->get_param( 'until' )
			)
		);
	}

	/**
	 * POST /activity — one page of the site activity log.
	 *
	 * Always 200 with `{ok: true, enabled, epoch, events, next_after_id, more,
	 * oldest_id, last_id, retention_days}`, or `{ok: false, error:
	 * query_failed, epoch}` when the table could not be read. Read-only.
	 *
	 * @param WP_REST_Request $request Incoming request.
	 * @return WP_REST_Response|WP_Error
	 */
	public function activity( WP_REST_Request $request ) {
		if ( ! class_exists( Activity_Log::class ) ) {
			return new WP_Error( 'rest_no_route', 'No route was found matching the URL and request method.', array( 'status' => 404 ) );
		}
		return new WP_REST_Response(
			Activity_Log::page( $request->get_param( 'after_id' ), $request->get_param( 'limit' ) )
		);
	}

	/**
	 * POST /forms — the form check.
	 *
	 * Always 200: `{ok: true, action, ...}` or `{ok: false, action, refused}`.
	 *
	 * @param WP_REST_Request $request Incoming request.
	 * @return WP_REST_Response|WP_Error
	 */
	public function forms( WP_REST_Request $request ) {
		if ( ! class_exists( Form_Check::class ) ) {
			return new WP_Error( 'rest_no_route', 'No route was found matching the URL and request method.', array( 'status' => 404 ) );
		}
		return new WP_REST_Response(
			Form_Check::handle(
				(string) $request->get_param( 'action' ),
				array(
					'to'      => $request->get_param( 'to' ),
					'token'   => $request->get_param( 'token' ),
					'plugin'  => $request->get_param( 'plugin' ),
					'form_id' => $request->get_param( 'form_id' ),
				)
			)
		);
	}

	/**
	 * POST /package — one chunk of a plugin, must-use plugin or theme zip.
	 *
	 * Always 200 with `{ok: true, build, size, sha256, offset, length, data,
	 * done, ...}` or `{ok: false, refused}`.
	 *
	 * @param WP_REST_Request $request Incoming request.
	 * @return WP_REST_Response|WP_Error
	 */
	public function package( WP_REST_Request $request ) {
		if ( ! class_exists( Plugin_Package::class ) ) {
			return new WP_Error( 'rest_no_route', 'No route was found matching the URL and request method.', array( 'status' => 404 ) );
		}
		return new WP_REST_Response(
			Plugin_Package::serve(
				(string) $request->get_param( 'kind' ),
				(string) $request->get_param( 'name' ),
				(int) $request->get_param( 'offset' ),
				(string) $request->get_param( 'build' )
			)
		);
	}

	/**
	 * POST /update — run core/plugin/theme updates.
	 *
	 * @param WP_REST_Request $request Incoming request.
	 * @return WP_REST_Response
	 */
	public function update( WP_REST_Request $request ) {
		$type   = (string) $request->get_param( 'type' );
		$result = ( new Update_Manager() )->run(
			$type,
			(array) $request->get_param( 'items' )
		);

		// The most consequential thing the hub asks this site to do short of a
		// restore, and until now the only local trace of it was WordPress' own
		// update history — which records what changed and never who asked for
		// it. A partial failure gets its own action rather than a flag, because
		// "which of these six plugins did not update, and why" is the question
		// somebody comes to this log with.
		$errors = isset( $result['errors'] ) ? (array) $result['errors'] : array();
		\JGMaintenance\Support\Audit_Log::record(
			empty( $errors ) ? \JGMaintenance\Support\Audit_Log::UPDATE_APPLIED : \JGMaintenance\Support\Audit_Log::UPDATE_FAILED,
			array(
				'source'  => 'hub',
				'type'    => $type,
				// The outcome map rather than a list of names: core answers
				// `up_to_date` when there was nothing to do, and "the hub asked
				// and there was nothing to install" is a different fact from
				// "the hub asked and core moved a version".
				'results' => isset( $result['results'] ) ? (array) $result['results'] : array(),
				'errors'  => $errors,
			)
		);

		return new WP_REST_Response( $result );
	}

	/**
	 * A refusal for a callback address that is not on the paired hub, or null.
	 *
	 * The hub hands the site the addresses it sends a backup to, fetches a
	 * restore from and reports a scan to, and they were used as given
	 * (1.34.0). The hub is the trusted peer, but a site should still only
	 * ever send its own backup to the hub it is paired with — the host of
	 * `client.hub_url`, learned from the branding push. A site that has not
	 * learned one yet (paired to a hub too old to push it) is not refused:
	 * absence grants, as everywhere here.
	 *
	 * @param array $urls Callback URLs from the request.
	 * @return WP_Error|null
	 */
	private static function foreign_callback( array $urls ) {
		$hub  = (string) Settings_Store::get( 'client.hub_url' );
		$host = '' !== $hub ? strtolower( (string) wp_parse_url( $hub, PHP_URL_HOST ) ) : '';
		if ( '' === $host ) {
			return null;
		}
		foreach ( $urls as $url ) {
			$parts  = wp_parse_url( (string) $url );
			$scheme = isset( $parts['scheme'] ) ? strtolower( $parts['scheme'] ) : '';
			$target = isset( $parts['host'] ) ? strtolower( $parts['host'] ) : '';
			if ( ! in_array( $scheme, array( 'http', 'https' ), true ) || $target !== $host || isset( $parts['user'] ) ) {
				return new WP_Error(
					'bulw_bad_callback',
					__( 'That callback address is not on the hub this site is paired with.', 'bulwarden' ),
					array( 'status' => 400 )
				);
			}
		}
		return null;
	}

	/**
	 * POST /branding — store the provider support details pushed by the hub.
	 *
	 * The body is the branding object itself; the plugin reads agency_name,
	 * logo_url, support_email and primary_color from it (the hub also sends
	 * product_name and hide_from_non_admin, which this plugin ignores). It is
	 * sanitized and cached locally; nothing is fetched from the hub.
	 *
	 * @param WP_REST_Request $request Incoming request.
	 * @return WP_REST_Response|WP_Error
	 */
	public function branding( WP_REST_Request $request ) {
		// JSON only. The hub always sends JSON; falling back to `get_params()`
		// for anything else read form fields and query parameters, neither of
		// which the signature covers — and `hub_url` below decides where this
		// site sends its backups.
		$params = $request->get_json_params();
		if ( ! is_array( $params ) ) {
			return new WP_Error( 'bulw_bad_body', __( 'The branding push must be a JSON object.', 'bulwarden' ), array( 'status' => 400 ) );
		}
		// The hub includes its own base URL alongside the branding so the plugin
		// can start its own backups later. Persist it (not part of branding).
		if ( ! empty( $params['hub_url'] ) ) {
			$hub_url = esc_url_raw( $params['hub_url'] );
			$was     = (string) Settings_Store::get( 'client.hub_url' );
			if ( '' !== $hub_url && $was !== $hub_url ) {
				Settings_Store::save( array( 'client' => array( 'hub_url' => $hub_url ) ) );
				// The one field on this route that is not cosmetic: it decides
				// where this site sends its own backups, scan results and help
				// requests. A change here is worth a line in the site's own log
				// whatever it turns out to have been.
				\JGMaintenance\Support\Audit_Log::record(
					\JGMaintenance\Support\Audit_Log::HUB_URL_CHANGED,
					array(
						'source' => 'hub',
						'from'   => $was,
						'to'     => $hub_url,
					)
				);
			}
		}
		$before = Hub_Branding::get();
		$stored = Hub_Branding::store( $params );

		// Recorded on change only. The hub re-pushes the same branding on every
		// connect and every agency edit, and a row per push would bury the one
		// that matters — somebody's support card, the site owner's only route to
		// whoever maintains their site, being switched off.
		$changed = Hub_Branding::changed_keys( $before, $stored );
		if ( $changed ) {
			\JGMaintenance\Support\Audit_Log::record(
				\JGMaintenance\Support\Audit_Log::BRANDING_CHANGED,
				array(
					'source'  => 'hub',
					'changed' => $changed,
					'agency'  => isset( $stored['agency_name'] ) ? $stored['agency_name'] : '',
				)
			);
		}

		return new WP_REST_Response(
			array(
				'stored'   => true,
				'branding' => $stored,
			)
		);
	}

	/**
	 * POST /backup — schedule a background backup and acknowledge immediately.
	 *
	 * The actual work (dump + archive + encrypt + upload) runs in a wp-cron
	 * single event because it can take far longer than this request. The hub is
	 * notified later via the upload endpoint (success) or the failed endpoint.
	 *
	 * @param WP_REST_Request $request Incoming request.
	 * @return WP_REST_Response|WP_Error
	 */
	public function backup( WP_REST_Request $request ) {
		$refused = self::foreign_callback( array( $request->get_param( 'upload_url' ) ) );
		if ( $refused ) {
			return $refused;
		}
		$scheduled = Backup_Manager::schedule(
			$request->get_param( 'upload_url' ),
			$request->get_param( 'upload_token' ),
			(int) $request->get_param( 'backup_id' )
		);
		if ( ! $scheduled ) {
			// `reason` is the id (1.66.0); `error` stays for hubs that quote it.
			$not_queued = method_exists( Backup_Manager::class, 'refusal' )
				&& Backup_Manager::REFUSED_NOT_SCHEDULED === Backup_Manager::refusal();
			return new WP_REST_Response(
				array(
					'accepted' => false,
					'reason'   => $not_queued ? 'not_scheduled' : 'busy',
					'error'    => $not_queued
						? 'WordPress did not queue the backup, so it was not started.'
						: 'A backup is already running on this site.',
				),
				$not_queued ? 500 : 409
			);
		}
		\JGMaintenance\Support\Audit_Log::record(
			\JGMaintenance\Support\Audit_Log::BACKUP_TRIGGERED,
			array( 'source' => 'hub' )
		);
		return new WP_REST_Response( array( 'accepted' => true ), 202 );
	}

	/**
	 * GET /backup — the current (or most recently finished) backup's status.
	 *
	 * Lets the hub show live progress (step, size, transfer speed) and
	 * reconcile a run whose final callback (upload success/failure report)
	 * never arrived, instead of a row sitting in "running" forever.
	 *
	 * @return WP_REST_Response
	 */
	public function backup_status() {
		$status = Backup_Status::get_public();
		if ( null === $status ) {
			return new WP_REST_Response( array( 'active' => false ), 200 );
		}
		return new WP_REST_Response( array_merge( array( 'active' => Backup_Status::is_running() ), $status ) );
	}

	/**
	 * POST /scan — schedule a background malware scan and acknowledge at once.
	 *
	 * Like /backup and /restore the work far outlasts this request, so it runs on
	 * wp-cron. Unlike them it also spans *several* cron ticks (a full-site file
	 * walk), so the site reports back to `result_url` only once the whole scan
	 * has finished — a partial scan is never reported as a clean one.
	 *
	 * @param WP_REST_Request $request Incoming request.
	 * @return WP_REST_Response|WP_Error
	 */
	public function scan( WP_REST_Request $request ) {
		$refused = self::foreign_callback( array( $request->get_param( 'result_url' ) ) );
		if ( $refused ) {
			return $refused;
		}
		Scan_Manager::schedule(
			$request->get_param( 'result_url' ),
			$request->get_param( 'result_token' ),
			(int) $request->get_param( 'scan_id' ),
			(string) $request->get_param( 'rules_version' )
		);
		\JGMaintenance\Support\Audit_Log::record(
			\JGMaintenance\Support\Audit_Log::SCAN_TRIGGERED,
			array( 'source' => 'hub' )
		);
		return new WP_REST_Response( array( 'accepted' => true ), 202 );
	}

	/**
	 * GET /scan — the last completed scan result.
	 *
	 * Lets the hub reconcile a result whose callback was lost (the site posts to
	 * `result_url` when a scan finishes, and that POST can fail), so a scan row
	 * doesn't sit in "running" forever just because one request didn't land.
	 *
	 * @return WP_REST_Response
	 */
	public function scan_result() {
		$result = Scan_Store::get_result();
		if ( null === $result ) {
			return new WP_REST_Response( array( 'scanned' => false ), 200 );
		}
		return new WP_REST_Response( array_merge( array( 'scanned' => true ), $result ) );
	}

	/**
	 * POST /file — the current contents of one file the last scan flagged.
	 *
	 * The hub pairs this with the published original named by the finding's
	 * `reference` to render a diff, so an operator looking at "this file no
	 * longer matches its release" can see *what* changed rather than only that
	 * something did. Readable paths are limited to the last scan's findings —
	 * see `File_Reader`.
	 *
	 * @param WP_REST_Request $request Incoming request.
	 * @return WP_REST_Response|\WP_Error
	 */
	public function scan_file( WP_REST_Request $request ) {
		$result = File_Reader::read( (string) $request->get_param( 'path' ) );
		if ( is_wp_error( $result ) ) {
			return $result;
		}

		// The contents of a file on this server left it. The hub audits the
		// operator who asked (`audit.SCAN_FILE_VIEW`), but that row lives on the
		// hub — and the site owner reading their own log is the person entitled
		// to know a file was read off their server, whoever pressed the button.
		\JGMaintenance\Support\Audit_Log::record(
			\JGMaintenance\Support\Audit_Log::SCAN_FILE_SENT,
			array(
				'source' => 'hub',
				'path'   => isset( $result['path'] ) ? $result['path'] : '',
				'size'   => isset( $result['size'] ) ? (int) $result['size'] : 0,
			)
		);

		return new WP_REST_Response( $result );
	}

	/**
	 * POST /cron — run WordPress' due cron events now and report the outcome.
	 *
	 * Unlike /backup or /scan this runs synchronously (bounded by a time budget)
	 * and returns the result in the response, so the hub gets the outcome without
	 * a callback. It lets the hub own scheduling on sites that disable WP's own
	 * visitor-traffic pseudo-cron (`DISABLE_WP_CRON`).
	 *
	 * @return WP_REST_Response
	 */
	public function cron() {
		// A backup whose start event was erased from the cron array is queued
		// again before the due events are read (Backup_Manager::rearm_pending()).
		if ( method_exists( Backup_Manager::class, 'rearm_pending' ) ) {
			Backup_Manager::rearm_pending();
		}
		$result = ( new Cron_Runner() )->run( 20 );
		\JGMaintenance\Support\Audit_Log::record(
			\JGMaintenance\Support\Audit_Log::CRON_RAN,
			array(
				'ran'    => $result['ran'],
				'failed' => $result['failed'],
				'source' => 'hub',
			)
		);
		return new WP_REST_Response( $result );
	}

	/**
	 * POST /residue — list, or delete, the leftovers of old backups and restores.
	 *
	 * Synchronous like `/repair` and for the same reason: both actions are a
	 * handful of directory reads, and the hub wants the answer in the response
	 * rather than through a callback — the operator is looking at the page.
	 *
	 * `clean` deletes only what the site's own last scan reported, so a hub that
	 * asks for a path this site never offered gets it back in `refused` with no
	 * filesystem access attempted. See `Residue_Scanner`.
	 *
	 * @param WP_REST_Request $request Incoming request.
	 * @return WP_REST_Response
	 */
	public function residue( WP_REST_Request $request ) {
		if ( 'clean' === $request->get_param( 'action' ) ) {
			$paths = $request->get_param( 'paths' );
			return new WP_REST_Response( Residue_Scanner::clean( is_array( $paths ) ? $paths : array() ) );
		}
		return new WP_REST_Response( Residue_Scanner::scan() );
	}

	/**
	 * POST /db-clean — remove database rows the last malware scan flagged.
	 *
	 * Synchronous like `/residue`: a handful of row deletions, and the operator
	 * is looking at the page. Always 200 with `{removed, refused}` — a path
	 * refused is an answer about that path, not a failed request, and a non-2xx
	 * would be indistinguishable from the site being unreachable.
	 *
	 * @param WP_REST_Request $request Incoming request.
	 * @return WP_REST_Response
	 */
	public function db_clean( WP_REST_Request $request ) {
		$paths = $request->get_param( 'paths' );
		return new WP_REST_Response( Database_Cleaner::clean( is_array( $paths ) ? $paths : array() ) );
	}

	/**
	 * POST /db-tidy — count, or remove, database clutter.
	 *
	 * Synchronous like `/db-clean`, bounded by Database_Tidy's own budget. 200
	 * with `{ok, action, kinds, unknown, ...}`, or `{ok: false, refused: busy}`
	 * while a restore runs; a clean that names no kinds is `400 bulw_no_kinds`.
	 *
	 * @param WP_REST_Request $request Incoming request.
	 * @return WP_REST_Response|WP_Error
	 */
	public function db_tidy( WP_REST_Request $request ) {
		if ( ! class_exists( Database_Tidy::class ) ) {
			return new WP_Error( 'rest_no_route', 'No route was found matching the URL and request method.', array( 'status' => 404 ) );
		}
		if ( function_exists( 'set_time_limit' ) ) {
			@set_time_limit( 60 ); // phpcs:ignore WordPress.PHP.NoSilencedErrors.Discouraged -- disabled on some hosts; then the default applies.
		}
		$answer = Database_Tidy::handle(
			(string) $request->get_param( 'action' ),
			$request->get_param( 'kinds' ),
			$request->get_param( 'keep_revisions' )
		);
		return is_wp_error( $answer ) ? $answer : new WP_REST_Response( $answer );
	}

	/**
	 * POST /plugin-action — activate, deactivate or delete one installed plugin.
	 *
	 * Synchronous like `/db-clean`. Always 200 with `{plugin, action, outcome}`
	 * or `{plugin, action, refused}`: a refusal is an answer about that plugin,
	 * not a failed request, and a non-2xx would be indistinguishable from the
	 * site being unreachable.
	 *
	 * @param WP_REST_Request $request Incoming request.
	 * @return WP_REST_Response
	 */
	public function plugin_action( WP_REST_Request $request ) {
		return new WP_REST_Response(
			Plugin_Action::run( (string) $request->get_param( 'plugin' ), (string) $request->get_param( 'action' ) )
		);
	}

	/**
	 * POST /scan/cancel — stop a scan that is part-way through.
	 *
	 * A full-site scan spans many cron ticks, and on a large or slow site one
	 * can sit half-finished long enough that an agency wants it gone. Until this
	 * existed the hub could mark its own row failed while the *site* went on
	 * walking — and the next trigger would find a live run and be refused, so
	 * "cancel and try again" was not something anybody could actually do.
	 *
	 * Always answers `200`, including when there was nothing running: two hub
	 * workers racing on one button, and a scan that finished in the second
	 * between the click and the request, are both ordinary, and a non-2xx would
	 * be indistinguishable from the site being unreachable.
	 *
	 * @param WP_REST_Request $request Incoming request.
	 * @return WP_REST_Response
	 */
	public function scan_cancel( WP_REST_Request $request ) {
		unset( $request );
		return new WP_REST_Response( Scan_Manager::cancel() );
	}

	/**
	 * GET /config — the server-configuration files inside this WordPress tree.
	 *
	 * `.htaccess`, `php.ini` and `.user.ini` are the one part of an install that
	 * changes what the *server* does rather than what WordPress does, which is
	 * what makes them the quietest place on a compromised site to leave
	 * something behind: nothing in wp-admin shows them, and the lines that
	 * matter are not PHP, so the malware scanner walks past them.
	 *
	 * Returns the files *with their contents* as well as the findings. That is
	 * the point rather than an excess: the hub keeps the history, and a history
	 * of hashes answers "did it change" and never "what changed" — which is the
	 * only half anybody can act on. These are small text files, bounded here at
	 * 64 KB each and forty files.
	 *
	 * **Reported, never repaired.** Every directive this flags is also
	 * something a host, a WAF plugin or a developer legitimately writes, and a
	 * maintenance product that silently rewrote a customer's server
	 * configuration would break sites in a way nobody could diagnose.
	 *
	 * @param WP_REST_Request $request Incoming request.
	 * @return WP_REST_Response
	 */
	public function server_config( WP_REST_Request $request ) {
		unset( $request );
		return new WP_REST_Response( Config_Scanner::scan() );
	}

	/**
	 * POST /trace — render one of this site's own pages and say what produced it.
	 *
	 * Synchronous like `/repair` and `/residue`, and for the same reason: the
	 * operator is looking at the page waiting for the answer, and a task id
	 * would deliver it somewhere other than where the question was asked. It
	 * takes a few seconds rather than a few milliseconds because the site
	 * genuinely renders the page — see `Trace_Manager`.
	 *
	 * Nothing here reads file *contents*: the answer is the page's own HTML plus
	 * the paths and line numbers that produced it.
	 *
	 * @param WP_REST_Request $request Incoming request.
	 * @return WP_REST_Response|\WP_Error
	 */
	public function trace( WP_REST_Request $request ) {
		$path   = (string) $request->get_param( 'path' );
		$result = Trace_Manager::run( $path );
		if ( is_wp_error( $result ) ) {
			return $result;
		}
		\JGMaintenance\Support\Audit_Log::record(
			\JGMaintenance\Support\Audit_Log::TRACE_TRIGGERED,
			array(
				'source' => 'hub',
				'path'   => $path,
			)
		);
		return new WP_REST_Response( $result );
	}

	/**
	 * POST /login — a single-use administrator sign-in link.
	 *
	 * The link works once, for sixty seconds, for the named (or the oldest)
	 * administrator, and only while the site owner's switch is on. Refused with
	 * 403 when it is off — a status the hub reads as "switched off on the site",
	 * distinct from the 404 an older plugin answers.
	 *
	 * @param WP_REST_Request $request Incoming request.
	 * @return WP_REST_Response|\WP_Error
	 */
	public function login( WP_REST_Request $request ) {
		$result = Hub_Login::mint( (string) $request->get_param( 'user_login' ) );
		if ( is_wp_error( $result ) ) {
			return $result;
		}
		return new WP_REST_Response( $result );
	}

	/**
	 * GET /pages — the pages the hub's post-update page picker offers.
	 *
	 * @param WP_REST_Request $request Incoming request.
	 * @return WP_REST_Response
	 */
	public function pages( WP_REST_Request $request ) { // phpcs:ignore Generic.CodeAnalysis.UnusedFunctionParameter.Found
		return new WP_REST_Response( Page_Catalogue::collect() );
	}

	/**
	 * POST /check-user — the read-only account post-update checks sign in as.
	 *
	 * `status` reports it, `create` makes it (once; a second call reports the
	 * existing one), `session` mints a fifteen-minute `logged_in` cookie for it.
	 * A missing account answers 404 `bulw_check_user_missing` and one whose role
	 * was widened 403 `bulw_check_user_widened` — both distinct from the 404 an
	 * older plugin answers, which carries `rest_no_route`.
	 *
	 * @param WP_REST_Request $request Incoming request.
	 * @return WP_REST_Response|\WP_Error
	 */
	public function check_user( WP_REST_Request $request ) {
		$action = (string) $request->get_param( 'action' );
		if ( 'create' === $action ) {
			$result = Check_User::create();
		} elseif ( 'session' === $action ) {
			$result = Check_User::session();
		} else {
			$result = Check_User::status();
		}
		if ( is_wp_error( $result ) ) {
			return $result;
		}
		return new WP_REST_Response( $result );
	}

	/**
	 * POST /repair — finish an update that changed this site but never completed.
	 *
	 * Synchronous, unlike /backup and /restore: both supported repairs are short
	 * (a schema upgrade and a file deletion), and the hub wants the outcome in
	 * the response rather than a callback, because the whole point is to answer
	 * "is it fixed?" for the operator who pressed the button.
	 *
	 * @param WP_REST_Request $request Incoming request.
	 * @return WP_REST_Response
	 */
	public function repair( WP_REST_Request $request ) {
		$result = ( new Repair_Manager() )->run( (string) $request->get_param( 'action' ) );
		// Always 200: the body carries `ok`, and a non-2xx here would be
		// indistinguishable to the hub from the site being unreachable.
		return new WP_REST_Response( $result );
	}

	/**
	 * POST /plugin-hold — act on a plugin this site is holding.
	 *
	 * `release` turns it back on (the scan came back clean, or the agency
	 * approved it); `quarantine` moves its folder out of the webroot (the scan
	 * found malware, or the agency rejected it). Always 200 with `{ok, done}`:
	 * acting on a plugin the site is not holding is `done: false`, not an error,
	 * since two hub workers may race on the same button.
	 *
	 * @param WP_REST_Request $request Incoming request.
	 * @return WP_REST_Response
	 */
	public function plugin_hold( WP_REST_Request $request ) {
		$entry  = (string) $request->get_param( 'entry' );
		$action = (string) $request->get_param( 'action' );

		if ( 'release' === $action ) {
			$done = \JGMaintenance\Support\Plugin_Hold::release( $entry );
		} else {
			$done = \JGMaintenance\Support\Plugin_Hold::quarantine( $entry );
		}

		return new WP_REST_Response(
			array(
				'ok'   => true,
				'done' => (bool) $done,
			)
		);
	}

	/**
	 * POST /restore — schedule restoring a hub-hosted backup onto this site.
	 *
	 * The actual work (download + decrypt + import) runs in a wp-cron single
	 * event, same as /backup. Decryption uses the passphrase already configured
	 * locally in this plugin's settings — it never travels in this request, so
	 * this only succeeds for a backup whose passphrase matches the one
	 * currently configured here (normally the site's own, but the hub also
	 * lets an agency attach a backup made elsewhere to this site). `rewrite_urls`
	 * is the hub's per-restore choice of whether to search/replace the
	 * backup's embedded URL for this site's current one.
	 *
	 * @param WP_REST_Request $request Incoming request.
	 * @return WP_REST_Response
	 */
	public function restore( WP_REST_Request $request ) {
		// Refused synchronously, so the hub can mark its row failed with a real
		// reason instead of waiting out a restore that was never going to start.
		// Two hub containers polling the same site independently is the normal
		// case, not the exotic one — it is what made X-JGM-Nonce necessary.
		if ( Restore_Manager::is_running() || \JGMaintenance\Backup\Backup_Status::is_running() ) {
			return new WP_Error(
				'bulw_busy',
				__( 'This site is already busy with a backup or restore; nothing was changed.', 'bulwarden' ),
				array( 'status' => 409 )
			);
		}

		$refused = self::foreign_callback( array( $request->get_param( 'download_url' ), $request->get_param( 'result_url' ) ) );
		if ( $refused ) {
			return $refused;
		}

		// Armed before the first tick is scheduled, so the wp-cron request that
		// runs it already loads without the other plugins (Support\Safe_Boot).
		// An older hub never sends the key; `false` is today's behaviour.
		$safe_boot = (bool) $request->get_param( 'safe_boot' );
		if ( $safe_boot && class_exists( \JGMaintenance\Support\Safe_Boot::class ) ) {
			\JGMaintenance\Support\Safe_Boot::arm( (int) $request->get_param( 'restore_id' ) );
		}

		Restore_Manager::schedule(
			$request->get_param( 'download_url' ),
			$request->get_param( 'download_token' ),
			$request->get_param( 'result_url' ),
			(int) $request->get_param( 'restore_id' ),
			(bool) $request->get_param( 'rewrite_urls' ),
			(string) $request->get_param( 'scope' ),
			(string) $request->get_param( 'files_mode' ),
			(string) $request->get_param( 'ciphertext_sha256' ),
			(int) $request->get_param( 'size_bytes' ),
			(string) $request->get_param( 'prefix_mode' )
		);
		\JGMaintenance\Support\Audit_Log::record(
			\JGMaintenance\Support\Audit_Log::RESTORE_TRIGGERED,
			array(
				'source'     => 'hub',
				'scope'      => Restore_Manager::normalize_scope( $request->get_param( 'scope' ) ),
				'files_mode' => Restore_Manager::normalize_files_mode( $request->get_param( 'files_mode' ) ),
				'prefix'     => Restore_Manager::normalize_prefix_mode( $request->get_param( 'prefix_mode' ) ),
				// The hub's own row id, so the two halves of one restore can be
				// put side by side without matching on a timestamp.
				'restore_id' => (int) $request->get_param( 'restore_id' ),
				'safe_boot'  => $safe_boot,
			)
		);
		// What this request did about the ask, as an id: `active` (it loaded
		// without the other plugins), `not_installed` (no current safe-boot
		// file), `not_applied` (the file is there and did not act), `off`.
		$answer = class_exists( \JGMaintenance\Support\Safe_Boot::class )
			? \JGMaintenance\Support\Safe_Boot::answer( $safe_boot )
			: ( $safe_boot ? 'not_installed' : 'off' );
		return new WP_REST_Response(
			array(
				'accepted'  => true,
				'safe_boot' => $answer,
			),
			202
		);
	}

	/**
	 * GET /restore — how far the running (or last) restore got.
	 *
	 * Answers with `Restore_Status::get_public()`: the ordered step list with
	 * each step's state and figures, the report so far, the error if there is
	 * one, and the run log. Never the job — it carries the hub's own download
	 * bearer token — and never the absolute working path.
	 *
	 * `active` is the same distinction `GET /backup` draws, and it is the one
	 * the hub reconciles on: a non-terminal step that has stopped being touched
	 * is a run that died without reporting, which is otherwise indistinguishable
	 * from a slow one. A site that has never restored anything answers
	 * `{active: false}` with no status at all — "nothing has run here" rather
	 * than an empty run.
	 *
	 * @return WP_REST_Response
	 */
	public function restore_status() {
		$status = Restore_Status::get_public();
		if ( null === $status ) {
			return new WP_REST_Response( array( 'active' => false ), 200 );
		}
		return new WP_REST_Response( array_merge( array( 'active' => Restore_Status::is_running() ), $status ) );
	}
}
