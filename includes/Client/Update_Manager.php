<?php
/**
 * Runs core, plugin, and theme updates on demand via the WordPress Upgrader
 * API, wrapping the work in maintenance mode so visitors never see a half-
 * updated site.
 *
 * **The work always finishes, even if nobody is left listening.** This is the
 * one route where the hub's request budget and the actual work are routinely
 * different lengths — a core update on shared hosting takes minutes — so the
 * request is taken off PHP's execution clock and detached from the client
 * connection before anything is touched. The hub, for its part, treats a lost
 * answer as a question ("is it still pending?") rather than as a failure; the
 * two halves are what stop a slow-but-successful update being reported as a
 * broken one and, for an automatic update, suspending every further update on
 * the site.
 *
 * @package JGMaintenance
 */

namespace JGMaintenance\Client;

use Automatic_Upgrader_Skin;
use Core_Upgrader;
use Plugin_Upgrader;
use Theme_Upgrader;
use WP_Error;

defined( 'ABSPATH' ) || exit;

/**
 * Runs core/plugin/theme updates via the WP Upgrader API under maintenance mode.
 */
class Update_Manager {

	/**
	 * Run updates of the requested type.
	 *
	 * Runs to completion whatever happens to the caller's connection — see the
	 * two lines that open the method body.
	 *
	 * @param string $type  One of core, plugin, or theme.
	 * @param array  $items Plugin files or theme stylesheets (ignored for core).
	 * @return array { type, results[], errors[] }
	 */
	public function run( $type, array $items = array() ) {
		// An update is the longest synchronous thing this plugin does: WordPress
		// downloads a package, unpacks it, copies it into place and runs the
		// upgrade routines, all inside this one request. Shared hosting ships a
		// 30-second `max_execution_time` as often as not, so without this the
		// update is killed part-way — leaving the site in exactly the
		// half-updated state `maintenance_mode()` above exists to hide, and
		// leaving the hub with no answer at all.
		// phpcs:ignore WordPress.PHP.NoSilencedErrors.Discouraged, WordPress.PHP.DiscouragedPHPFunctions.runtime_configuration_set_time_limit, Squiz.PHP.DiscouragedFunctions.Discouraged -- a core or bulk plugin update routinely outlasts the host's default max_execution_time.
		@set_time_limit( 0 );

		// **And this is what makes the hub's retry safe.** The hub gives the
		// call a long budget but a finite one; when it expires it closes the
		// connection and asks the site afterwards whether the work landed.
		// Without `ignore_user_abort`, PHP would take that closed connection as
		// permission to stop — mid-copy, with `.maintenance` still on disk. The
		// update finishes either way now, so "the hub stopped listening" and
		// "the update stopped" are finally two different things.
		ignore_user_abort( true );

		$this->load_upgrader_api();

		$this->maintenance_mode( true );

		try {
			switch ( $type ) {
				case 'core':
					$result = $this->update_core();
					break;
				case 'plugin':
					$result = $this->update_plugins( $items );
					break;
				case 'theme':
					$result = $this->update_themes( $items );
					break;
				default:
					$result = array(
						'results' => array(),
						'errors'  => array( 'invalid_type' ),
					);
			}
		} finally {
			$this->maintenance_mode( false );
		}

		return array_merge( array( 'type' => $type ), $result );
	}

	/**
	 * Load the WordPress Upgrader API and ensure direct filesystem access.
	 */
	private function load_upgrader_api() {
		require_once ABSPATH . 'wp-admin/includes/file.php';
		require_once ABSPATH . 'wp-admin/includes/misc.php';
		require_once ABSPATH . 'wp-admin/includes/class-wp-upgrader.php';
		require_once ABSPATH . 'wp-admin/includes/update.php';
		require_once ABSPATH . 'wp-admin/includes/plugin.php';

		if ( ! \WP_Filesystem() ) {
			// Remote updates require direct filesystem access; surface clearly.
			wp_die( esc_html__( 'Bulwarden: direct filesystem access is required for remote updates.', 'bulwarden' ) );
		}
	}

	/**
	 * Update WordPress core if an upgrade is available.
	 *
	 * @return array
	 */
	private function update_core() {
		wp_version_check( array(), true );
		$updates = get_core_updates();

		if ( empty( $updates ) || 'upgrade' !== ( $updates[0]->response ?? '' ) ) {
			return array(
				'results' => array( 'core' => 'up_to_date' ),
				'errors'  => array(),
			);
		}

		$skin     = new Automatic_Upgrader_Skin();
		$upgrader = new Core_Upgrader( $skin );
		$result   = $upgrader->upgrade( $updates[0] );

		return $this->normalize( array( 'core' => $result ) );
	}

	/**
	 * Update the given plugins (or all with pending updates).
	 *
	 * @param array $plugins Plugin files to update.
	 * @return array
	 */
	private function update_plugins( array $plugins ) {
		wp_update_plugins();

		$skin     = new Automatic_Upgrader_Skin();
		$upgrader = new Plugin_Upgrader( $skin );
		$result   = $upgrader->bulk_upgrade( $this->resolve_plugins( $plugins ) );

		return $this->normalize( (array) $result );
	}

	/**
	 * Update the given themes (or all with pending updates).
	 *
	 * @param array $themes Theme stylesheets to update.
	 * @return array
	 */
	private function update_themes( array $themes ) {
		wp_update_themes();

		$skin     = new Automatic_Upgrader_Skin();
		$upgrader = new Theme_Upgrader( $skin );
		$result   = $upgrader->bulk_upgrade( $this->resolve_themes( $themes ) );

		return $this->normalize( (array) $result );
	}

	/**
	 * Resolve the plugin list, defaulting to everything with a pending update.
	 *
	 * @param array $plugins Requested plugin files (empty means all pending).
	 * @return array
	 */
	private function resolve_plugins( array $plugins ) {
		if ( ! empty( $plugins ) ) {
			return array_map( 'sanitize_text_field', $plugins );
		}
		return array_keys( get_plugin_updates() );
	}

	/**
	 * Resolve the theme list, defaulting to everything with a pending update.
	 *
	 * @param array $themes Requested theme stylesheets (empty means all pending).
	 * @return array
	 */
	private function resolve_themes( array $themes ) {
		if ( ! empty( $themes ) ) {
			return array_map( 'sanitize_text_field', $themes );
		}
		return array_keys( get_theme_updates() );
	}

	/**
	 * Flatten Upgrader results into JSON-safe success/error maps.
	 *
	 * @param array $raw Raw Upgrader result map (key => result|WP_Error).
	 * @return array
	 */
	private function normalize( array $raw ) {
		$results = array();
		$errors  = array();

		foreach ( $raw as $key => $value ) {
			if ( is_wp_error( $value ) ) {
				$errors[ $key ] = $value->get_error_message();
			} elseif ( false === $value || null === $value ) {
				$errors[ $key ] = __( 'Update failed.', 'bulwarden' );
			} else {
				$results[ $key ] = 'updated';
			}
		}

		return array(
			'results' => $results,
			'errors'  => $errors,
		);
	}

	/**
	 * Toggle WordPress maintenance mode by writing/removing the .maintenance
	 * sentinel, exactly as core does during updates.
	 *
	 * @param bool $enable Whether to enter (true) or leave (false) maintenance mode.
	 */
	private function maintenance_mode( $enable ) {
		$file = ABSPATH . '.maintenance';

		// Written/removed exactly as core's wp_maintenance() does: raw file ops
		// before WP_Filesystem is usable, silenced so a read-only root can't
		// fatal the request.
		// phpcs:disable WordPress.PHP.NoSilencedErrors.Discouraged, WordPress.WP.AlternativeFunctions, PluginCheck.CodeAnalysis.WriteFile.ABSPATHDetected -- the .maintenance sentinel must live at ABSPATH root exactly as core's wp_maintenance() writes it; wp_upload_dir() is not where WordPress looks for it.
		if ( $enable ) {
			$contents = '<?php $upgrading = ' . time() . '; ?>';
			@file_put_contents( $file, $contents );
		} elseif ( file_exists( $file ) ) {
			@unlink( $file );
		}
		// phpcs:enable WordPress.PHP.NoSilencedErrors.Discouraged, WordPress.WP.AlternativeFunctions, PluginCheck.CodeAnalysis.WriteFile.ABSPATHDetected
	}
}
