<?php
/**
 * Settings screen. Shows this site's client credentials (for pairing with the
 * hub) and lets an admin regenerate them. Branding is owned by the agency in
 * the hub and PUSHED to this site, so there is nothing to fetch and no hub URL
 * to configure here.
 *
 * @package JGMaintenance
 */

namespace JGMaintenance\Admin;

use JGMaintenance\Backup\Archiver;
use JGMaintenance\Backup\Backup_Manager;
use JGMaintenance\Backup\Backup_Status;
use JGMaintenance\Backup\Cipher;
use JGMaintenance\Backup\Uploader;
use JGMaintenance\Backup\Zip_Stream_Writer;
use JGMaintenance\Client\Hub_Branding;
use JGMaintenance\Scan\Rule_Sync;
use JGMaintenance\Scan\Scan_Reporter;
use JGMaintenance\Scan\Scan_Store;
use JGMaintenance\Support\Audit_Log;
use JGMaintenance\Support\Settings_Store;

defined( 'ABSPATH' ) || exit;

/**
 * Options screen for viewing/regenerating the client credentials.
 */
class Settings {

	const CAP  = 'manage_options';
	const SLUG = 'bulw-settings';

	/**
	 * The plugin's name in the admin. A fixed brand, deliberately not
	 * overridable: presenting the plugin under someone else's name is the kind
	 * of thing the wordpress.org guidelines exist to prevent, and an admin has
	 * to be able to find what is actually installed on their site.
	 */
	const PRODUCT_NAME = 'Bulwarden';

	/**
	 * Accent colour used when the hub has pushed none (or pushed something that
	 * isn't a colour). Matches Client\Hub_Branding::defaults().
	 */
	const DEFAULT_ACCENT = '#0f172a';

	/**
	 * Hook suffix add_menu_page() returned, so the assets below load on this
	 * screen and nowhere else.
	 *
	 * @var string
	 */
	private $hook_suffix = '';

	/**
	 * Register the menu and admin-post handlers.
	 */
	public function init() {
		add_action( 'admin_menu', array( $this, 'menu' ) );
		add_action( 'admin_post_bulw_regen_keys', array( $this, 'regenerate_keys' ) );
		add_action( 'admin_post_bulw_save_backup', array( $this, 'save_backup' ) );
		add_action( 'admin_post_bulw_backup_now', array( $this, 'backup_now' ) );
		add_action( 'admin_post_bulw_cancel_backup', array( $this, 'cancel_backup' ) );
		add_action( 'admin_post_bulw_scan_now', array( $this, 'scan_now' ) );
		add_action( 'admin_post_bulw_save_login', array( $this, 'save_login' ) );
		add_action( 'admin_post_bulw_save_activity', array( $this, 'save_activity' ) );
		add_action( 'admin_post_bulw_save_forms', array( $this, 'save_forms' ) );
		add_action( 'wp_ajax_bulw_backup_status', array( $this, 'ajax_backup_status' ) );
		add_action( 'admin_enqueue_scripts', array( $this, 'enqueue_assets' ) );
		add_filter( 'plugin_action_links_' . BULW_PLUGIN_BASENAME, array( $this, 'action_links' ) );
	}

	/**
	 * Register the top-level menu entry.
	 *
	 * Top level rather than a Settings submenu: this screen is where an admin
	 * pairs the site, sets the backup passphrase, runs a backup and reads the
	 * activity log — things done repeatedly, not configured once. No explicit
	 * position, so WordPress appends it below Settings instead of overwriting
	 * whatever another plugin claimed at the same index.
	 */
	public function menu() {
		$this->hook_suffix = (string) add_menu_page(
			self::PRODUCT_NAME,
			self::PRODUCT_NAME,
			self::CAP,
			self::SLUG,
			array( $this, 'render' ),
			'dashicons-shield'
		);
	}

	/**
	 * URL of this screen. Its own top-level entry, so `admin.php` — not the
	 * `options-general.php` a Settings submenu would hang off.
	 *
	 * @param array<string,string> $args Extra query args.
	 * @return string
	 */
	public static function page_url( $args = array() ) {
		return add_query_arg(
			array_merge( array( 'page' => self::SLUG ), $args ),
			admin_url( 'admin.php' )
		);
	}

	/**
	 * Link this screen from the plugin's row on the Plugins screen, where an
	 * admin looks first after activating it.
	 *
	 * @param array<int|string,string> $links Existing action links.
	 * @return array<int|string,string>
	 */
	public function action_links( $links ) {
		if ( ! current_user_can( self::CAP ) ) {
			return $links;
		}

		array_unshift(
			$links,
			sprintf(
				'<a href="%s">%s</a>',
				esc_url( self::page_url() ),
				esc_html__( 'Settings', 'bulwarden' )
			)
		);

		return $links;
	}

	/**
	 * Load the screen's stylesheet and script, and hand the script the values
	 * it can't know on its own (the AJAX nonce, the translated step labels,
	 * whether a backup is running right now).
	 *
	 * @param string $hook_suffix Screen the admin is on.
	 */
	public function enqueue_assets( $hook_suffix ) {
		if ( '' === $this->hook_suffix || $hook_suffix !== $this->hook_suffix ) {
			return;
		}

		wp_enqueue_style(
			'bulw-settings',
			BULW_PLUGIN_URL . 'assets/css/settings.css',
			array( 'dashicons' ),
			BULW_VERSION
		);

		// The agency's accent colour is the one style that can't live in the
		// stylesheet — it is pushed by the hub and differs per agency. Its
		// contrasting ink is computed alongside it, because an agency can push
		// any hex at all and white-on-pastel is unreadable.
		$accent = self::accent_colors();
		wp_add_inline_style(
			'bulw-settings',
			'.bulw-wrap { --bulw-accent: ' . $accent['accent'] . '; --bulw-accent-ink: ' . $accent['ink'] . '; }'
		);

		wp_enqueue_script(
			'bulw-settings',
			BULW_PLUGIN_URL . 'assets/js/settings.js',
			array(),
			BULW_VERSION,
			true
		);

		wp_localize_script(
			'bulw-settings',
			'bulwSettings',
			array(
				'ajaxUrl'       => admin_url( 'admin-ajax.php' ),
				'statusNonce'   => wp_create_nonce( 'bulw_backup_status' ),
				'backupRunning' => Backup_Status::is_running(),
				'stepLabels'    => self::step_labels(),
				'i18n'          => array(
					'removeRow'            => __( 'Remove this folder', 'bulwarden' ),
					'excludeLabel'         => __( 'Excluded folder, relative to the site root', 'bulwarden' ),
					'finishedReload'       => __( 'The run has finished — reload this page to bring the summary above up to date.', 'bulwarden' ),
					'confirmCancelBackup'  => __( 'Cancel the running backup? Progress so far will be discarded and its temporary files removed.', 'bulwarden' ),
					'confirmRegenerate'    => __( 'Regenerating will disconnect the hub using the current credentials. Continue?', 'bulwarden' ),
					// The passphrase meter. Advisory only — see the markup and
					// `passphraseStrength()` in settings.js for why nothing here
					// is enforced, and why length outranks punctuation.
					'strengthPrefix'       => __( 'Passphrase strength', 'bulwarden' ),
					'strengthVeryWeak'     => __( 'Very weak', 'bulwarden' ),
					'strengthWeak'         => __( 'Weak', 'bulwarden' ),
					'strengthFair'         => __( 'Fair', 'bulwarden' ),
					'strengthGood'         => __( 'Good', 'bulwarden' ),
					'strengthStrong'       => __( 'Strong', 'bulwarden' ),
					'strengthAdviceLength' => __( 'Longer is what helps most — try four or five unrelated words.', 'bulwarden' ),
					'strengthAdviceSets'   => __( 'Mixing in a capital, a digit or a symbol adds a little more.', 'bulwarden' ),
				),
			)
		);
	}

	/**
	 * The agency accent colour to render this screen with, plus the ink colour
	 * that stays legible on top of it.
	 *
	 * The hub pushes an arbitrary hex, so a pale brand colour would otherwise
	 * put white text on near-white; the perceived-brightness split below is the
	 * cheap version of a contrast check and is enough to keep the badge and the
	 * step markers readable either way.
	 *
	 * @return array{accent:string,ink:string}
	 */
	private static function accent_colors() {
		$branding = Hub_Branding::get();
		$accent   = isset( $branding['primary_color'] ) ? (string) $branding['primary_color'] : '';

		// Hub_Branding::store() already accepts only a hex colour, but this
		// value lands in a CSS declaration, where the usual HTML escapers do
		// nothing useful — so re-assert the shape here rather than trust the
		// transient it was read from.
		if ( ! preg_match( '/^#([0-9a-fA-F]{3}|[0-9a-fA-F]{6}|[0-9a-fA-F]{8})$/', $accent ) ) {
			$accent = self::DEFAULT_ACCENT;
		}

		$hex = ltrim( $accent, '#' );
		if ( 3 === strlen( $hex ) ) {
			// `#abc` is shorthand for `#aabbcc`: double every digit.
			$hex = preg_replace( '/./', '$0$0', $hex );
		}
		$hex = substr( $hex, 0, 6 ); // Drop any alpha channel: it says nothing about legibility.

		$red   = hexdec( substr( $hex, 0, 2 ) );
		$green = hexdec( substr( $hex, 2, 2 ) );
		$blue  = hexdec( substr( $hex, 4, 2 ) );

		// Perceived brightness (ITU-R BT.601), the same weighting WP core uses
		// in its own colour-scheme helpers.
		$brightness = ( ( $red * 299 ) + ( $green * 587 ) + ( $blue * 114 ) ) / 1000;

		return array(
			'accent' => '#' . $hex,
			'ink'    => $brightness > 150 ? '#1d2327' : '#ffffff',
		);
	}

	/**
	 * Message and severity for a post-redirect notice slug.
	 *
	 * The slugs are ours, so they can say something an admin can act on rather
	 * than being humanized back into machine text ("Backup start failed").
	 * An unknown slug still renders, so a future action that forgets to add its
	 * message here degrades to the old behaviour instead of going silent.
	 *
	 * @param string $slug Notice slug from the redirect.
	 * @return array{type:string,message:string}|null
	 */
	public static function notice( $slug ) {
		$notices = array(
			'backup_saved'        => array( 'success', __( 'Backup settings saved.', 'bulwarden' ) ),
			'backup_started'      => array( 'success', __( 'Backup started. It runs in the background — progress is shown below.', 'bulwarden' ) ),
			'backup_start_failed' => array( 'error', __( 'The backup could not be started. Check that this site is still connected to your provider, then try again.', 'bulwarden' ) ),
			'backup_cancelled'    => array( 'warning', __( 'Backup cancelled. Its temporary files have been removed and your provider has been told.', 'bulwarden' ) ),
			'backup_not_running'  => array( 'info', __( 'There was no backup running to cancel.', 'bulwarden' ) ),
			'scan_started'        => array( 'success', __( 'Malware scan started. It runs across several scheduled ticks and can take a while on a large site.', 'bulwarden' ) ),
			'scan_start_failed'   => array( 'error', __( 'The scan could not be started. Check that this site is still connected to your provider, then try again.', 'bulwarden' ) ),
			'regenerated'         => array( 'success', __( 'New credentials generated. Hand the new connect string to your provider — the old one no longer works.', 'bulwarden' ) ),
			'login_saved'         => array( 'success', __( 'Sign-in setting saved.', 'bulwarden' ) ),
			'activity_saved'      => array( 'success', __( 'Site activity setting saved.', 'bulwarden' ) ),
			'forms_saved'         => array( 'success', __( 'Form check setting saved.', 'bulwarden' ) ),
		);

		if ( isset( $notices[ $slug ] ) ) {
			return array(
				'type'    => $notices[ $slug ][0],
				'message' => $notices[ $slug ][1],
			);
		}

		if ( '' === $slug ) {
			return null;
		}

		return array(
			'type'    => ( false !== strpos( $slug, 'failed' ) ) ? 'error' : 'info',
			'message' => ucfirst( str_replace( '_', ' ', $slug ) ) . '.',
		);
	}

	/**
	 * What backups and scans have to work with on this server, as label/value
	 * rows for the settings screen.
	 *
	 * This is the answer to "why did the backup fail on this one site" without
	 * anyone needing shell access: a missing sodium extension or a disabled
	 * WP-Cron are silent everywhere else in the admin.
	 *
	 * @return array<int,array{label:string,value:string,note:string,state:string}>
	 */
	public static function environment() {
		$php_ok = version_compare( PHP_VERSION, '7.4', '>=' );

		if ( Zip_Stream_Writer::is_supported() ) {
			$archive_value = __( 'Streaming (zlib)', 'bulwarden' );
			$archive_note  = '';
			$archive_state = 'ok';
		} elseif ( Archiver::is_supported() ) {
			$archive_value = __( 'ZipArchive', 'bulwarden' );
			$archive_note  = __( 'Works, but rewrites the archive as it grows — slower on large sites than the zlib path.', 'bulwarden' );
			$archive_state = 'warn';
		} else {
			$archive_value = __( 'Unavailable', 'bulwarden' );
			$archive_note  = __( 'Neither zlib nor the zip extension is installed, so no archive can be built.', 'bulwarden' );
			$archive_state = 'bad';
		}

		$cron_off = ( defined( 'DISABLE_WP_CRON' ) && DISABLE_WP_CRON );

		return array(
			array(
				'label' => __( 'Plugin version', 'bulwarden' ),
				'value' => BULW_VERSION,
				'note'  => '',
				'state' => 'neutral',
			),
			array(
				'label' => __( 'WordPress', 'bulwarden' ),
				'value' => get_bloginfo( 'version' ),
				'note'  => '',
				'state' => 'neutral',
			),
			array(
				'label' => __( 'PHP', 'bulwarden' ),
				'value' => PHP_VERSION,
				'note'  => $php_ok ? '' : __( 'This plugin needs PHP 7.4 or newer.', 'bulwarden' ),
				'state' => $php_ok ? 'ok' : 'bad',
			),
			array(
				'label' => __( 'Backup encryption', 'bulwarden' ),
				'value' => Cipher::is_supported() ? __( 'Available', 'bulwarden' ) : __( 'Unavailable', 'bulwarden' ),
				'note'  => Cipher::is_supported() ? '' : __( 'The sodium extension is missing, so backups cannot be encrypted — and are therefore not taken.', 'bulwarden' ),
				'state' => Cipher::is_supported() ? 'ok' : 'bad',
			),
			array(
				'label' => __( 'Archiving', 'bulwarden' ),
				'value' => $archive_value,
				'note'  => $archive_note,
				'state' => $archive_state,
			),
			array(
				'label' => __( 'WP-Cron', 'bulwarden' ),
				'value' => $cron_off ? __( 'Disabled', 'bulwarden' ) : __( 'Enabled', 'bulwarden' ),
				'note'  => $cron_off ? __( 'Backups and scans run as background tasks, so a real cron job must be calling wp-cron.php — otherwise they never start.', 'bulwarden' ) : '',
				'state' => $cron_off ? 'warn' : 'ok',
			),
		);
	}

	/**
	 * Translated label for every backup step, keyed by the step slug the AJAX
	 * status endpoint reports.
	 *
	 * @return array<string,string>
	 */
	private static function step_labels() {
		$steps = array(
			Backup_Status::STEP_STARTING,
			Backup_Status::STEP_DUMPING_DB,
			Backup_Status::STEP_ARCHIVING,
			Backup_Status::STEP_ENCRYPTING,
			Backup_Status::STEP_UPLOADING,
			Backup_Status::STEP_DONE,
			Backup_Status::STEP_FAILED,
			Backup_Status::STEP_CANCELLED,
		);

		$labels = array();
		foreach ( $steps as $step ) {
			$labels[ $step ] = Backup_Status::label( $step );
		}

		return $labels;
	}

	/**
	 * Render the settings screen.
	 */
	public function render() {
		if ( ! current_user_can( self::CAP ) ) {
			wp_die( esc_html__( 'Insufficient permissions.', 'bulwarden' ) );
		}
		$settings     = Settings_Store::all();
		$branding     = Hub_Branding::get();
		$last_scan    = Scan_Store::get_result();
		$scan_state   = Scan_Store::get_state();
		$scan_running = null !== $scan_state;
		// Whether this site has the provider's signature table. The plugin
		// ships none (1.42.0), so "is this site getting signatures?" is the
		// first question of every support conversation about a scan that found
		// nothing, and this is the one place a site owner can see the answer.
		$rule_summary = Rule_Sync::summary();
		require BULW_PLUGIN_DIR . 'includes/Admin/views/settings.php';
	}

	/**
	 * Save backup settings: the encryption passphrase and the extra archive
	 * exclusions. The passphrase is stored only here (the hub never sees it)
	 * and is required to restore a backup, so changing it makes existing
	 * backups undecryptable unless the old passphrase is kept.
	 */
	public function save_backup() {
		$this->guard( 'bulw_save_backup' );

		$to_save = array();

		// Nonce and capability are verified in guard() above. The passphrase is a
		// crypto secret and is stored verbatim (only unslashed + trimmed) — running
		// it through a sanitizer would silently alter it and break decryption.
		// phpcs:ignore WordPress.Security.NonceVerification.Missing, WordPress.Security.ValidatedSanitizedInput.InputNotSanitized
		$passphrase = isset( $_POST['backup_passphrase'] ) ? trim( (string) wp_unslash( $_POST['backup_passphrase'] ) ) : '';
		if ( '' !== $passphrase ) {
			$to_save['passphrase'] = $passphrase;
			Audit_Log::record( Audit_Log::PASSPHRASE_CHANGED );
		}

		// phpcs:ignore WordPress.Security.NonceVerification.Missing, WordPress.Security.ValidatedSanitizedInput.InputNotSanitized
		$raw_excludes = isset( $_POST['backup_exclude_paths'] ) && is_array( $_POST['backup_exclude_paths'] ) ? (array) wp_unslash( $_POST['backup_exclude_paths'] ) : array();
		$excludes     = self::parse_exclude_paths( $raw_excludes );
		if ( Settings_Store::get( 'backup.exclude_paths', array() ) !== $excludes ) {
			$to_save['exclude_paths'] = $excludes;
			Audit_Log::record( Audit_Log::EXCLUDES_CHANGED, array( 'count' => count( $excludes ) ) );
		}

		if ( ! empty( $to_save ) ) {
			Settings_Store::save( array( 'backup' => $to_save ) );
		}

		$this->redirect( 'backup_saved' );
	}

	/**
	 * Sanitize the submitted exclude-path rows into a clean, deduped list of
	 * site-relative paths (no empty rows, no `.`/`..` traversal segments).
	 *
	 * @param array<int,string> $raw One raw path string per submitted row.
	 * @return array<int,string>
	 */
	private static function parse_exclude_paths( array $raw ) {
		$paths = array();

		foreach ( $raw as $line ) {
			$line     = trim( wp_normalize_path( (string) $line ) );
			$segments = array_filter(
				explode( '/', $line ),
				static function ( $segment ) {
					return '' !== $segment && '.' !== $segment && '..' !== $segment;
				}
			);
			$clean    = implode( '/', $segments );
			if ( '' !== $clean ) {
				$paths[ $clean ] = $clean; // Dedupe, first occurrence wins the position.
			}
		}

		return array_values( $paths );
	}

	/**
	 * Start a backup on demand: ask the hub for an upload slot, then run it in
	 * the background. Requires the site to be connected to a hub.
	 */
	public function backup_now() {
		$this->guard( 'bulw_backup_now' );

		$result = Backup_Manager::start_via_hub();
		if ( is_wp_error( $result ) ) {
			Audit_Log::record( Audit_Log::BACKUP_FAILED, array( 'error' => $result->get_error_message() ) );
			$this->redirect( 'backup_start_failed' );
		}

		Audit_Log::record( Audit_Log::BACKUP_TRIGGERED, array( 'source' => 'admin' ) );
		$this->redirect( 'backup_started' );
	}

	/**
	 * Cancel a running backup. Requests cooperative cancellation (Backup_Manager
	 * notices within a few seconds via Backup_Status::is_cancel_requested()),
	 * but doesn't wait on it: the background process could be genuinely wedged
	 * (stuck in a blocking syscall, or already killed by the host without ever
	 * reaching its own cleanup), so this does the working-directory cleanup and
	 * hub notification itself, immediately. Both this and the process's own
	 * eventual unwind are safe to run redundantly — see Backup_Status::update()'s
	 * terminal-step guard and the hub's single-use token invalidation.
	 */
	public function cancel_backup() {
		$this->guard( 'bulw_cancel_backup' );

		$status = Backup_Status::get();
		if ( ! $status || ! Backup_Status::is_running() ) {
			$this->redirect( 'backup_not_running' );
		}

		Backup_Status::request_cancel();

		if ( ! empty( $status['work_dir'] ) ) {
			Backup_Manager::remove_work_dir( $status['work_dir'] );
		}
		if ( ! empty( $status['upload_url'] ) && ! empty( $status['token'] ) ) {
			Uploader::report_failure( $status['upload_url'], $status['token'], 'Cancelled by admin.' );
		}

		Backup_Status::cancel();
		Audit_Log::record( Audit_Log::BACKUP_CANCELLED, array( 'step' => $status['step'] ) );

		$this->redirect( 'backup_cancelled' );
	}

	/**
	 * AJAX: the current backup status, polled by the Settings screen's live
	 * progress display while a backup is running.
	 */
	public function ajax_backup_status() {
		check_ajax_referer( 'bulw_backup_status' );
		if ( ! current_user_can( self::CAP ) ) {
			wp_send_json_error( null, 403 );
		}
		wp_send_json_success( Backup_Status::get_public() );
	}

	/**
	 * Start a malware scan on demand: ask the hub for a scan slot, then run it
	 * in the background. Requires the site to be connected to a hub.
	 */
	public function scan_now() {
		$this->guard( 'bulw_scan_now' );

		$result = Scan_Reporter::start_via_hub();
		if ( is_wp_error( $result ) ) {
			Audit_Log::record( Audit_Log::SCAN_FAILED, array( 'error' => $result->get_error_message() ) );
			$this->redirect( 'scan_start_failed' );
		}

		Audit_Log::record( Audit_Log::SCAN_TRIGGERED, array( 'source' => 'admin' ) );
		$this->redirect( 'scan_started' );
	}

	/**
	 * Rotate this site's client credentials. Any hub managing it must be
	 * updated with the new key/secret afterwards.
	 */
	public function regenerate_keys() {
		$this->guard( 'bulw_regen_keys' );

		Settings_Store::save(
			array(
				'client' => array(
					'api_key' => 'jgm_' . wp_generate_password( 24, false, false ),
					'secret'  => wp_generate_password( 48, true, true ),
				),
			)
		);
		Audit_Log::record( Audit_Log::CREDENTIALS_REGENERATED );

		$this->redirect( 'regenerated' );
	}

	/**
	 * Save whether the provider may sign in with one click (Client\Hub_Login).
	 */
	public function save_login() {
		$this->guard( 'bulw_save_login' );

		// Nonce and capability verified in guard() above.
		// phpcs:ignore WordPress.Security.NonceVerification.Missing
		$enabled = ! empty( $_POST['hub_login_enabled'] );
		$was     = \JGMaintenance\Client\Hub_Login::is_enabled();
		if ( $enabled !== $was ) {
			Settings_Store::save( array( 'client' => array( 'hub_login_enabled' => $enabled ) ) );
			Audit_Log::record( Audit_Log::LOGIN_SETTING_CHANGED, array( 'enabled' => $enabled ) );
		}

		$this->redirect( 'login_saved' );
	}

	/**
	 * Save whether site activity is recorded for the provider
	 * (Support\Activity_Log). Audited on change.
	 */
	public function save_activity() {
		$this->guard( 'bulw_save_activity' );

		// Nonce and capability verified in guard() above.
		// phpcs:ignore WordPress.Security.NonceVerification.Missing
		$enabled = ! empty( $_POST['activity_log_enabled'] );
		$was     = (bool) Settings_Store::get( 'client.activity_log_enabled', true );
		if ( $enabled !== $was ) {
			Settings_Store::save( array( 'client' => array( 'activity_log_enabled' => $enabled ) ) );
			Audit_Log::record( Audit_Log::ACTIVITY_SETTING_CHANGED, array( 'enabled' => $enabled ) );
		}

		$this->redirect( 'activity_saved' );
	}

	/**
	 * Save whether the provider may send delivery check emails and test
	 * submissions of forms (Support\Form_Check). Audited on change.
	 */
	public function save_forms() {
		$this->guard( 'bulw_save_forms' );

		// Nonce and capability verified in guard() above.
		// phpcs:ignore WordPress.Security.NonceVerification.Missing
		$enabled = ! empty( $_POST['form_tests_enabled'] );
		$was     = (bool) Settings_Store::get( 'client.form_tests_enabled', true );
		if ( $enabled !== $was ) {
			Settings_Store::save( array( 'client' => array( 'form_tests_enabled' => $enabled ) ) );
			Audit_Log::record( Audit_Log::FORM_SETTING_CHANGED, array( 'enabled' => $enabled ) );
		}

		$this->redirect( 'forms_saved' );
	}

	/**
	 * Verify capability and nonce for an admin-post action.
	 *
	 * @param string $action Nonce action name.
	 */
	private function guard( $action ) {
		if ( ! current_user_can( self::CAP ) ) {
			wp_die( esc_html__( 'Insufficient permissions.', 'bulwarden' ) );
		}
		check_admin_referer( $action );
	}

	/**
	 * Redirect back to the settings screen with a notice flag.
	 *
	 * @param string $notice Notice slug to surface on the settings screen.
	 */
	private function redirect( $notice ) {
		wp_safe_redirect( self::page_url( array( 'bulw_notice' => $notice ) ) );
		exit;
	}
}
