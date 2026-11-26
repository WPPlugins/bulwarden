<?php
/**
 * Persists the last completed malware-scan result, and the in-progress state of
 * a run that spans several wp-cron ticks.
 *
 * Deliberately NOT in `bulw_settings` (`Support\Settings_Store`): that option is
 * deep-merged configuration, and a findings blob is neither configuration nor
 * safe to merge — a shorter list of findings must replace the previous one, not
 * be unioned with it.
 *
 * @package JGMaintenance
 */

namespace JGMaintenance\Scan;

defined( 'ABSPATH' ) || exit;

/**
 * Reads and writes the scan result + resumable run state.
 */
class Scan_Store {

	/** Option holding the last completed scan result. */
	const RESULT_OPTION = 'bulw_scan_result';

	/** Option holding the state of an in-progress (multi-tick) scan. */
	const STATE_OPTION = 'bulw_scan_state';

	/**
	 * Option holding the checksum-verified relative paths (path => true) for the
	 * in-progress run. Kept out of `STATE_OPTION` deliberately: that option is
	 * rewritten every tick and its size is meant to stay proportional to the
	 * directory-stack cursor, not to file count — this can hold thousands of
	 * entries on a large site, so it's written once (after the checksum phase)
	 * and merely read back each tick instead.
	 */
	const VERIFIED_PATHS_OPTION = 'bulw_scan_verified_paths';

	/**
	 * Cap on findings kept in the stored result. A badly infected site can have
	 * thousands; the first few hundred are enough to act on, and the total is
	 * reported separately so nothing is silently understated.
	 */
	const MAX_FINDINGS = 500;

	/**
	 * Store a completed scan result.
	 *
	 * @param array $result Result payload (see Scan_Manager::compile()).
	 */
	public static function save_result( array $result ) {
		if ( isset( $result['findings'] ) && is_array( $result['findings'] ) && count( $result['findings'] ) > self::MAX_FINDINGS ) {
			$result['findings']  = array_slice( $result['findings'], 0, self::MAX_FINDINGS );
			$result['truncated'] = true;
		}
		update_option( self::RESULT_OPTION, $result, false );
	}

	/**
	 * The last completed scan result, or null if the site has never scanned.
	 *
	 * @return array|null
	 */
	public static function get_result() {
		$result = get_option( self::RESULT_OPTION );
		return is_array( $result ) ? $result : null;
	}

	/**
	 * Read the in-progress run state.
	 *
	 * @return array|null
	 */
	public static function get_state() {
		$state = get_option( self::STATE_OPTION );
		return is_array( $state ) ? $state : null;
	}

	/**
	 * Write the in-progress run state.
	 *
	 * @param array $state Run state.
	 * @throws \RuntimeException When the database refused the write.
	 */
	public static function save_state( array $state ) {
		// `update_option()` answers false both for "nothing changed" and for
		// "the write failed" — a packet too large, a table that is read-only
		// — so a false is only believed once the stored copy disagrees. A
		// state that silently did not save made the next tick resume from an
		// older one, or start over, with nothing saying so (1.34.0).
		if ( ! update_option( self::STATE_OPTION, $state, false ) && get_option( self::STATE_OPTION ) !== $state ) {
			throw new \RuntimeException( 'The scan could not save its progress on the site, so it was stopped.' );
		}
	}

	/**
	 * Drop the in-progress run state (run finished or abandoned).
	 */
	public static function clear_state() {
		delete_option( self::STATE_OPTION );
	}

	/**
	 * Write the set of relative paths (core + plugins) that verified clean
	 * against published checksums this run — the signature walk skips these,
	 * since a checksum match already proves the file is byte-identical to the
	 * published release.
	 *
	 * @param array $paths Relative path => true.
	 */
	public static function save_verified_paths( array $paths ) {
		update_option( self::VERIFIED_PATHS_OPTION, $paths, false );
	}

	/**
	 * Read the checksum-verified path set for the in-progress run.
	 *
	 * @return array Relative path => true.
	 */
	public static function get_verified_paths() {
		$paths = get_option( self::VERIFIED_PATHS_OPTION );
		return is_array( $paths ) ? $paths : array();
	}

	/**
	 * Drop the checksum-verified path set (run finished or abandoned).
	 */
	public static function clear_verified_paths() {
		delete_option( self::VERIFIED_PATHS_OPTION );
	}

	/**
	 * Remove every stored scan artifact (used on uninstall).
	 */
	public static function purge() {
		delete_option( self::RESULT_OPTION );
		delete_option( self::STATE_OPTION );
		delete_option( self::VERIFIED_PATHS_OPTION );
	}
}
