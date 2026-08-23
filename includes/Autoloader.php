<?php
/**
 * PSR-4-style autoloader so the plugin runs without `composer install`.
 *
 * Maps the `JGMaintenance\` namespace to the `includes/` directory:
 *   JGMaintenance\Client\RestController  ->  includes/Client/RestController.php
 *
 * @package JGMaintenance
 */

namespace JGMaintenance;

defined( 'ABSPATH' ) || exit;

/**
 * Maps the `JGMaintenance\` namespace onto the `includes/` directory.
 */
class Autoloader {

	const PREFIX = __NAMESPACE__ . '\\';

	/**
	 * Register the SPL autoloader.
	 */
	public static function register() {
		spl_autoload_register( array( __CLASS__, 'load' ) );
	}

	/**
	 * Resolve a fully-qualified class name to a file inside includes/.
	 *
	 * @param string $class_name Fully-qualified class name.
	 */
	public static function load( $class_name ) {
		if ( 0 !== strpos( $class_name, self::PREFIX ) ) {
			return;
		}

		$relative = substr( $class_name, strlen( self::PREFIX ) );
		$path     = BULW_PLUGIN_DIR . 'includes/' . str_replace( '\\', '/', $relative ) . '.php';

		if ( is_readable( $path ) ) {
			require_once $path;
		}
	}
}
