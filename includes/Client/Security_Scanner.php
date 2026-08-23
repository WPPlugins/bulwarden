<?php
/**
 * Lightweight, dependency-free security posture checks. Each check returns a
 * status (good|warning|critical) so the hub can surface a prioritized list.
 *
 * These are configuration/heuristic checks, not a malware scanner.
 *
 * @package JGMaintenance
 */

namespace JGMaintenance\Client;

defined( 'ABSPATH' ) || exit;

/**
 * Runs configuration-level security posture checks and scores them.
 */
class Security_Scanner {

	/**
	 * Run every check and return the scored posture report.
	 *
	 * @return array { generated_at, score, findings[] }
	 */
	public function scan() {
		$findings = array_filter(
			array(
				$this->check_ssl(),
				$this->check_debug_display(),
				$this->check_file_editor(),
				$this->check_admin_username(),
				$this->check_directory_listing(),
				$this->check_php_version(),
				$this->check_wp_version_current(),
				$this->check_xmlrpc(),
				$this->check_table_prefix(),
				$this->check_force_ssl_admin(),
				$this->check_security_keys(),
				$this->check_user_registration(),
				$this->check_user_enumeration(),
			)
		);

		return array(
			'generated_at' => time(),
			'score'        => $this->score( $findings ),
			'findings'     => array_values( $findings ),
		);
	}

	/**
	 * Build a single finding row.
	 *
	 * @param string $id     Stable finding identifier.
	 * @param string $status One of good, warning, or critical.
	 * @param string $label  Human-readable summary.
	 * @param string $detail Optional extra detail.
	 * @return array
	 */
	private function finding( $id, $status, $label, $detail = '' ) {
		return array(
			'id'     => $id,
			'status' => $status,
			'label'  => $label,
			'detail' => $detail,
		);
	}

	/**
	 * Check that the site is served over HTTPS.
	 *
	 * @return array
	 */
	private function check_ssl() {
		return is_ssl()
			? $this->finding( 'ssl', 'good', __( 'Site is served over HTTPS.', 'bulwarden' ) )
			: $this->finding( 'ssl', 'critical', __( 'Site is not served over HTTPS.', 'bulwarden' ) );
	}

	/**
	 * Check that debug output is not displayed publicly.
	 *
	 * @return array
	 */
	private function check_debug_display() {
		$exposed = ( defined( 'WP_DEBUG' ) && WP_DEBUG ) && ( ! defined( 'WP_DEBUG_DISPLAY' ) || WP_DEBUG_DISPLAY );
		return $exposed
			? $this->finding( 'debug_display', 'warning', __( 'Debug output may be displayed publicly (WP_DEBUG_DISPLAY).', 'bulwarden' ) )
			: $this->finding( 'debug_display', 'good', __( 'Debug output is not displayed publicly.', 'bulwarden' ) );
	}

	/**
	 * Check that the in-dashboard file editor is disabled.
	 *
	 * @return array
	 */
	private function check_file_editor() {
		$disabled = defined( 'DISALLOW_FILE_EDIT' ) && DISALLOW_FILE_EDIT;
		return $disabled
			? $this->finding( 'file_editor', 'good', __( 'In-dashboard file editor is disabled.', 'bulwarden' ) )
			: $this->finding( 'file_editor', 'warning', __( 'In-dashboard file editor is enabled (DISALLOW_FILE_EDIT not set).', 'bulwarden' ) );
	}

	/**
	 * Check that no default "admin" username exists.
	 *
	 * @return array
	 */
	private function check_admin_username() {
		$exists = get_user_by( 'login', 'admin' );
		return $exists
			? $this->finding( 'admin_user', 'warning', __( 'A user named "admin" exists.', 'bulwarden' ) )
			: $this->finding( 'admin_user', 'good', __( 'No default "admin" username.', 'bulwarden' ) );
	}

	/**
	 * Check whether directory listing is exposed for wp-includes.
	 *
	 * @return array|null Null when the probe is inconclusive.
	 */
	private function check_directory_listing() {
		$response = wp_remote_get(
			includes_url(),
			array(
				'timeout'     => 5,
				'redirection' => 0,
			)
		);
		if ( is_wp_error( $response ) ) {
			return null; // Inconclusive; don't penalize.
		}
		$body = (string) wp_remote_retrieve_body( $response );
		$open = false !== stripos( $body, 'Index of' );
		return $open
			? $this->finding( 'dir_listing', 'warning', __( 'Directory listing appears enabled for wp-includes.', 'bulwarden' ) )
			: $this->finding( 'dir_listing', 'good', __( 'Directory listing is not exposed.', 'bulwarden' ) );
	}

	/**
	 * Check that the PHP version is still supported.
	 *
	 * @return array
	 */
	private function check_php_version() {
		$supported = version_compare( PHP_VERSION, '8.0', '>=' );
		return $supported
			? $this->finding( 'php_version', 'good', sprintf( /* translators: PHP version */ __( 'PHP %s is current.', 'bulwarden' ), PHP_VERSION ) )
			: $this->finding( 'php_version', 'critical', sprintf( /* translators: PHP version */ __( 'PHP %s is outdated and may be unsupported.', 'bulwarden' ), PHP_VERSION ) );
	}

	/**
	 * Check whether a WordPress core update is pending.
	 *
	 * @return array
	 */
	private function check_wp_version_current() {
		require_once ABSPATH . 'wp-admin/includes/update.php';
		$core  = get_core_updates();
		$stale = ! empty( $core ) && isset( $core[0]->response ) && 'upgrade' === $core[0]->response;
		return $stale
			? $this->finding( 'wp_core', 'warning', __( 'WordPress core update is available.', 'bulwarden' ) )
			: $this->finding( 'wp_core', 'good', __( 'WordPress core is up to date.', 'bulwarden' ) );
	}

	/**
	 * Check whether XML-RPC is enabled.
	 *
	 * @return array
	 */
	private function check_xmlrpc() {
		// xmlrpc.php is a common brute-force/DDoS amplification vector. The
		// xmlrpc_enabled filter reflects whether it has been turned off.
		// phpcs:ignore WordPress.NamingConventions.PrefixAllGlobals.NonPrefixedHooknameFound -- querying WordPress core's own `xmlrpc_enabled` filter, not defining a new hook.
		$enabled = (bool) apply_filters( 'xmlrpc_enabled', true );
		return $enabled
			? $this->finding( 'xmlrpc', 'warning', __( 'XML-RPC is enabled (a common brute-force and DDoS vector).', 'bulwarden' ) )
			: $this->finding( 'xmlrpc', 'good', __( 'XML-RPC is disabled.', 'bulwarden' ) );
	}

	/**
	 * Check whether the database uses the default "wp_" table prefix.
	 *
	 * @return array
	 */
	private function check_table_prefix() {
		$prefix = isset( $GLOBALS['wpdb'] ) ? $GLOBALS['wpdb']->prefix : 'wp_';
		return 'wp_' === $prefix
			? $this->finding( 'table_prefix', 'warning', __( 'Database uses the default "wp_" table prefix.', 'bulwarden' ) )
			: $this->finding( 'table_prefix', 'good', __( 'Database uses a custom table prefix.', 'bulwarden' ) );
	}

	/**
	 * Check whether admin/login is forced over HTTPS.
	 *
	 * @return array
	 */
	private function check_force_ssl_admin() {
		$forced = defined( 'FORCE_SSL_ADMIN' ) && FORCE_SSL_ADMIN;
		return $forced
			? $this->finding( 'force_ssl_admin', 'good', __( 'Admin and login pages are forced over HTTPS.', 'bulwarden' ) )
			: $this->finding( 'force_ssl_admin', 'warning', __( 'Admin/login is not forced over HTTPS (FORCE_SSL_ADMIN not set).', 'bulwarden' ) );
	}

	/**
	 * Check that security keys/salts are defined and not placeholders.
	 *
	 * @return array
	 */
	private function check_security_keys() {
		$placeholder = 'put your unique phrase here';
		$keys        = array( 'AUTH_KEY', 'SECURE_AUTH_KEY', 'LOGGED_IN_KEY', 'NONCE_KEY' );
		foreach ( $keys as $key ) {
			if ( ! defined( $key ) || '' === (string) constant( $key ) || constant( $key ) === $placeholder ) {
				return $this->finding( 'security_keys', 'critical', __( 'WordPress security keys/salts are missing or use placeholder values.', 'bulwarden' ) );
			}
		}
		return $this->finding( 'security_keys', 'good', __( 'WordPress security keys/salts are configured.', 'bulwarden' ) );
	}

	/**
	 * Check whether open registration is enabled (and its default role).
	 *
	 * @return array
	 */
	private function check_user_registration() {
		if ( ! get_option( 'users_can_register' ) ) {
			return $this->finding( 'registration', 'good', __( 'Open user registration is disabled.', 'bulwarden' ) );
		}
		$role = get_option( 'default_role' );
		return 'administrator' === $role
			? $this->finding( 'registration', 'critical', __( 'Open registration is enabled and new users default to Administrator.', 'bulwarden' ) )
			: $this->finding( 'registration', 'warning', __( 'Open user registration is enabled.', 'bulwarden' ) );
	}

	/**
	 * Check whether usernames are enumerable via the public REST API.
	 *
	 * @return array|null Null when the probe is inconclusive.
	 */
	private function check_user_enumeration() {
		$response = wp_remote_get(
			rest_url( 'wp/v2/users' ),
			array(
				'timeout'     => 5,
				'redirection' => 0,
			)
		);
		if ( is_wp_error( $response ) ) {
			return null; // Inconclusive; don't penalize.
		}
		if ( 200 !== (int) wp_remote_retrieve_response_code( $response ) ) {
			return $this->finding( 'user_enumeration', 'good', __( 'Public user listing via the REST API is restricted.', 'bulwarden' ) );
		}
		$users   = json_decode( (string) wp_remote_retrieve_body( $response ), true );
		$exposed = is_array( $users ) && ! empty( $users );
		return $exposed
			? $this->finding( 'user_enumeration', 'warning', __( 'Usernames are enumerable via the public REST API (wp/v2/users).', 'bulwarden' ) )
			: $this->finding( 'user_enumeration', 'good', __( 'Public user listing via the REST API is restricted.', 'bulwarden' ) );
	}

	/**
	 * Simple 0-100 posture score weighted by severity.
	 *
	 * @param array $findings Findings produced by scan().
	 * @return int
	 */
	private function score( array $findings ) {
		if ( empty( $findings ) ) {
			return 100;
		}
		$penalty = array(
			'critical' => 25,
			'warning'  => 10,
			'good'     => 0,
		);
		$total   = 0;
		foreach ( $findings as $finding ) {
			$total += isset( $penalty[ $finding['status'] ] ) ? $penalty[ $finding['status'] ] : 0;
		}
		return (int) max( 0, 100 - $total );
	}
}
