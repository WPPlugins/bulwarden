<?php
/**
 * Runs on plugin activation: provisions the client credentials used to pair
 * this site with the hub webapp.
 *
 * @package JGMaintenance
 */

namespace JGMaintenance;

use JGMaintenance\Support\Audit_Log;
use JGMaintenance\Support\Safe_Boot;
use JGMaintenance\Support\Settings_Store;

defined( 'ABSPATH' ) || exit;

/**
 * Activation hook: provisions the client credentials used to pair with the hub.
 */
class Activator {

	/**
	 * Provision credentials (first run) and flush rewrite rules.
	 */
	public static function activate() {
		$settings = Settings_Store::all();

		// Provision client credentials on first activation so the site can be
		// paired with the hub immediately.
		if ( empty( $settings['client']['api_key'] ) ) {
			Settings_Store::save(
				array(
					'client' => array(
						'api_key' => 'jgm_' . wp_generate_password( 24, false, false ),
						'secret'  => wp_generate_password( 48, true, true ),
					),
				)
			);
		}

		// Create (or migrate) the local audit-log table. dbDelta is idempotent.
		Audit_Log::install();

		// The site activity log's table (contract #24); a new table starts a
		// new epoch for the hub.
		if ( class_exists( Support\Activity_Log::class ) ) {
			Support\Activity_Log::install();
		}

		// The must-use file that lets a rollback reach a site whose other
		// plugins fatal on every request (see Support\Safe_Boot). A failure is
		// reported in /health, never raised on activation.
		if ( class_exists( Safe_Boot::class ) ) {
			Safe_Boot::install();
		}

		flush_rewrite_rules();
	}
}
