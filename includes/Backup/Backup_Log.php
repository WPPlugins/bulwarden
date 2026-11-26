<?php
/**
 * Per-run backup log: a bounded, in-memory list of timestamped lines recording
 * what each backup run did — phase transitions and timings, per-table row
 * counts, files/directories skipped and why, verification results, and the
 * exact failing operation when something goes wrong.
 *
 * Every backup carries its log with it: `Backup_Manager` snapshots it into
 * `Backup_Status` at each phase boundary (so the Settings screen and the hub's
 * `GET /jgm/v1/backup` can show it live), sends it alongside the finished
 * upload (`manifest.log`), and attaches its tail to failure reports — a failed
 * backup on a customer site is diagnosable from the hub without shell access.
 *
 * A static accumulator is safe here because `Backup_Status::try_start()`
 * guarantees only one backup runs at a time, and the whole run lives in a
 * single PHP process.
 *
 * @package JGMaintenance
 */

namespace JGMaintenance\Backup;

defined( 'ABSPATH' ) || exit;

/**
 * Collects the current backup run's log lines.
 */
class Backup_Log {

	/** Most lines kept; older lines are dropped (a marker records how many). */
	const MAX_LINES = 300;

	/** Rough cap on the log's total size, so it stays option- and upload-friendly. */
	const MAX_BYTES = 49152;

	/**
	 * Log lines for the current run.
	 *
	 * @var array
	 */
	private static $lines = array();

	/**
	 * Cumulative size of the kept lines, in bytes.
	 *
	 * @var int
	 */
	private static $bytes = 0;

	/**
	 * Lines dropped to stay within the caps.
	 *
	 * @var int
	 */
	private static $dropped = 0;

	/**
	 * Epoch microtime the run started, for the per-line elapsed prefix.
	 *
	 * @var float
	 */
	private static $started_at = 0.0;

	/**
	 * Begin a fresh log for a new run.
	 */
	public static function start() {
		self::$lines      = array();
		self::$bytes      = 0;
		self::$dropped    = 0;
		self::$started_at = microtime( true );
		self::add( 'Backup run started (' . gmdate( 'Y-m-d H:i:s' ) . ' UTC, plugin ' . ( defined( 'BULW_VERSION' ) ? BULW_VERSION : '?' ) . ', PHP ' . PHP_VERSION . ')' );
	}

	/**
	 * Carry on a run's log in a later request (1.53.0): adopt the lines the
	 * earlier ticks stored, and keep measuring elapsed time from the run's
	 * start rather than this request's.
	 *
	 * @param array $lines      Lines from the stored status.
	 * @param int   $started_at Unix time the run started.
	 */
	public static function resume( array $lines, $started_at ) {
		self::$lines      = array();
		self::$bytes      = 0;
		self::$dropped    = 0;
		self::$started_at = $started_at > 0 ? (float) $started_at : microtime( true );
		foreach ( $lines as $line ) {
			self::$lines[] = (string) $line;
			self::$bytes  += strlen( (string) $line );
		}
	}

	/**
	 * Append a line, prefixed with seconds elapsed since start().
	 *
	 * Never throws — logging must not be able to break the backup it describes.
	 *
	 * @param string $message One line of plain text.
	 */
	public static function add( $message ) {
		try {
			$elapsed = self::$started_at > 0 ? microtime( true ) - self::$started_at : 0;
			$line    = sprintf( '[%8.2fs] %s', $elapsed, (string) $message );

			self::$lines[] = $line;
			self::$bytes  += strlen( $line );

			$line_count = count( self::$lines );
			while ( $line_count > self::MAX_LINES || self::$bytes > self::MAX_BYTES ) {
				$removed = array_shift( self::$lines );
				if ( null === $removed ) {
					break;
				}
				--$line_count;
				self::$bytes -= strlen( $removed );
				++self::$dropped;
			}
		} catch ( \Throwable $e ) {
			return;
		}
	}

	/**
	 * The kept lines, oldest first, with a marker when earlier ones were dropped.
	 *
	 * @return array
	 */
	public static function lines() {
		if ( self::$dropped > 0 ) {
			return array_merge(
				array( sprintf( '… %d earlier lines dropped to bound the log …', self::$dropped ) ),
				self::$lines
			);
		}
		return self::$lines;
	}

	/**
	 * The log as one plain-text blob (for failure reports).
	 *
	 * @return string
	 */
	public static function text() {
		return implode( "\n", self::lines() );
	}
}
