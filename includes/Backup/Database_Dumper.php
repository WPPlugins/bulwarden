<?php
/**
 * Dumps the WordPress database to a .sql file using $wpdb (no shell / mysqldump
 * dependency, so it works on locked-down hosts). Streams row batches to disk to
 * keep memory bounded.
 *
 * Correctness properties this dumper guarantees (each was a way a dump could
 * silently go wrong before):
 *
 * - **No silent errors.** Every query is followed by a `$wpdb->last_error`
 *   check that throws. A dropped connection or failed SHOW used to be
 *   indistinguishable from "no more rows" and produced a truncated dump that
 *   reported success. As a final sanity gate, the options table must have been
 *   dumped with at least one row.
 * - **Point-in-time consistency.** The whole dump runs inside a single
 *   REPEATABLE READ transaction with a consistent snapshot (all queries share
 *   the one $wpdb connection), so InnoDB tables are captured as of one moment
 *   even while the live site writes. MyISAM tables ignore transactions —
 *   best-effort there, same as mysqldump --single-transaction.
 * - **Keyset pagination.** Tables with a single integer primary key are paged
 *   `WHERE pk > last ORDER BY pk`, which is O(n) and cannot skip or duplicate
 *   rows. Tables without one fall back to LIMIT/OFFSET, which the snapshot
 *   makes stable for InnoDB.
 * - **Binary safety.** BLOB/BINARY/BIT columns are written as hex literals
 *   (`0x…`) — quoted-string escapes survive the wire, but on *replay* the
 *   server parses string literals under the connection charset, and bytes that
 *   aren't valid in it error out or truncate. Hex literals are charset-proof.
 * - **Views are views.** `SHOW FULL TABLES` separates them; a view contributes
 *   its definition (after all base tables), never INSERTs of its rows.
 * - **No phantom run-state.** This plugin's own live-backup status row is
 *   excluded, so a restored site doesn't believe the backup that produced the
 *   dump is still running; update-check transients are excluded as pure bloat.
 *
 * The statement framing contract with Restore\Database_Importer holds: one
 * statement per `;\n`, with value newlines escaped (or hex-encoded), so `;\n`
 * only ever appears at statement boundaries.
 *
 * @package JGMaintenance
 */

namespace JGMaintenance\Backup;

defined( 'ABSPATH' ) || exit;

// phpcs:disable WordPress.WP.AlternativeFunctions -- streams the dump to disk in row batches to keep memory bounded; WP_Filesystem has no streaming/handle API. Mirrors the directory-level exclusion in phpcs.xml.dist, which the standalone Plugin Check tool does not read.
// phpcs:disable WordPress.DB.DirectDatabaseQuery -- a full-table SQL dump is inherently a set of direct, uncacheable queries (SHOW TABLES / SHOW CREATE TABLE / SELECT *); this rule is already excluded project-wide in phpcs.xml.dist.
// phpcs:disable PluginCheck.Security.DirectDB.UnescapedDBParameter -- table identifiers can't be bound via $wpdb->prepare(); every one here is backtick-escaped (see quote_ident()) and sourced from this site's own SHOW FULL TABLES, never from user input.

/**
 * Produces a portable SQL dump of all tables for the current database.
 */
class Database_Dumper {

	/** Most rows per SELECT batch. */
	const MAX_BATCH = 500;

	/** Fewest rows per SELECT batch (tables with huge average row sizes). */
	const MIN_BATCH = 25;

	/**
	 * Rough bytes of row data to aim for per batch. Divided by the table's
	 * reported average row length to size the batch: 500 rows of oversized
	 * page-builder/postmeta blobs can otherwise exceed the PHP memory limit
	 * inside a single get_results() call, with nothing useful in the error.
	 */
	const TARGET_BATCH_BYTES = 4194304;

	/**
	 * Most bytes of row tuples packed into one `INSERT` (1.27.0).
	 *
	 * One row per statement was the shape before this, and it is what made a
	 * large restore slow: every statement is a round trip and, with InnoDB's
	 * default autocommit, a transaction with its own log flush, which caps a
	 * replay at about a thousand rows a second whatever the hardware. Packing
	 * rows into one statement is how every other dumper does it.
	 *
	 * Half a megabyte, because the statement has to fit the *restoring*
	 * server's `max_allowed_packet`, which is unknowable at dump time — it is
	 * a different server whenever a backup is restored anywhere but where it
	 * was made — and no MySQL or MariaDB in the field is configured below one
	 * megabyte. `Restore\Database_Importer` splits a statement that still does
	 * not fit, so this is a convenience for older importers rather than the
	 * only line of defence. A single row larger than this becomes a statement
	 * of its own, exactly as before.
	 */
	const MAX_INSERT_BYTES = 524288;

	/**
	 * Write a full dump of every table to $dest.
	 *
	 * @param string        $dest        Path to write the .sql file.
	 * @param callable|null $on_progress Optional callback invoked after each
	 *                                   row batch with bytes written so far.
	 * @throws \RuntimeException On I/O failure or any database error.
	 */
	public static function dump( $dest, ?callable $on_progress = null ) {
		global $wpdb;

		$out = fopen( $dest, 'wb' );
		if ( ! $out ) {
			throw new \RuntimeException( 'Cannot open SQL dump file for writing.' );
		}

		// Best-effort consistent snapshot. Every query below runs on this same
		// $wpdb connection, so InnoDB reads all see one point in time. If the
		// server refuses either statement, the dump still proceeds — just
		// without the snapshot guarantee, as before.
		$wpdb->query( 'SET SESSION TRANSACTION ISOLATION LEVEL REPEATABLE READ' );
		$wpdb->query( 'START TRANSACTION WITH CONSISTENT SNAPSHOT' );

		try {
			$charset = self::connection_charset();

			fwrite( $out, "-- Bulwarden backup\n" );
			fwrite( $out, '-- Database: ' . DB_NAME . "\n" );
			fwrite( $out, '-- Charset: ' . $charset . "\n" );
			fwrite( $out, 'SET NAMES ' . $charset . ";\n" );
			// NO_AUTO_VALUE_ON_ZERO: without it, a legitimate row whose
			// auto-increment primary key is 0 would be renumbered on restore.
			// The /*!40101 ... */ form is the standard MySQL versioned-comment
			// directive (as emitted by mysqldump); the server executes it,
			// other tools treat it as a comment.
			fwrite( $out, "/*!40101 SET @BULW_OLD_SQL_MODE=@@SQL_MODE, SQL_MODE='NO_AUTO_VALUE_ON_ZERO' */;\n" );
			fwrite( $out, "SET FOREIGN_KEY_CHECKS=0;\n\n" );

			$tables       = array();
			$views        = array();
			$total_rows   = 0;
			$options_rows = null;

			foreach ( self::list_tables() as $entry ) {
				if ( $entry['is_view'] ) {
					$views[] = $entry['name'];
				} else {
					$tables[] = $entry['name'];
				}
			}
			Backup_Log::add( sprintf( 'Database dump: %d tables, %d views (charset %s).', count( $tables ), count( $views ), $charset ) );

			foreach ( $tables as $table ) {
				$rows        = self::dump_table( $out, $table, $on_progress );
				$total_rows += $rows;
				if ( $table === $wpdb->options ) {
					$options_rows = $rows;
				}
				Backup_Log::add( sprintf( 'Table %s: %d rows.', $table, $rows ) );
				if ( null !== $on_progress ) {
					$on_progress( ftell( $out ) );
				}
			}

			// Views last: they can only reference base tables that now exist.
			// Views referencing other views may still land out of order; the
			// importer records those statement errors rather than aborting.
			foreach ( $views as $view ) {
				self::dump_view( $out, $view );
			}

			// Triggers and stored routines last of all: a trigger names the table
			// it hangs off, and the importer builds each table under a temporary
			// name and only swaps it in once its rows are there. Emitting these
			// before that point would attach them to a table about to be replaced.
			$routines = self::dump_routines( $out );
			if ( $routines ) {
				Backup_Log::add( sprintf( 'Dumped %d trigger(s) and stored routine(s).', $routines ) );
			}

			// A dump of a WordPress site without its options table is not a
			// backup — it is the exact shape a silently failed run produces.
			if ( null === $options_rows || 0 === $options_rows ) {
				throw new \RuntimeException( sprintf( 'Dump sanity check failed: the options table (%s) was missing or empty.', $wpdb->options ) );
			}

			fwrite( $out, "SET FOREIGN_KEY_CHECKS=1;\n" );
			fwrite( $out, "/*!40101 SET SQL_MODE=@BULW_OLD_SQL_MODE */;\n" );

			Backup_Log::add( sprintf( 'Database dump finished: %d rows total, %s.', $total_rows, size_format( (int) ftell( $out ) ) ) );
		} finally {
			// Read-only transaction: releasing the snapshot is safe on every
			// path, and holding it open would stall InnoDB purge.
			$wpdb->query( 'COMMIT' );
			fclose( $out );
		}
	}

	/**
	 * Every table and view in the database, in definition order.
	 *
	 * @return array<int,array{name:string,is_view:bool}>
	 * @throws \RuntimeException On query failure or an empty database.
	 */
	private static function list_tables() {
		global $wpdb;

		// phpcs:ignore WordPress.DB.PreparedSQL.NotPrepared
		$rows = $wpdb->get_results( 'SHOW FULL TABLES', ARRAY_N );
		self::guard( 'listing tables' );
		if ( empty( $rows ) ) {
			throw new \RuntimeException( 'The database reported no tables at all — refusing to write an empty dump.' );
		}

		// A restore's temporary tables (`bw??????_…`, see Database_Importer)
		// are never part of a backup: they are a half-built second copy of the
		// site that an interrupted restore left behind (1.34.0). Skipped only
		// when the site's own prefix has a different shape, so a site whose
		// tables really are named like that still backs them up.
		$own_is_temp = (bool) preg_match( '/\Abw[a-z0-9]{6}_/', strtolower( (string) $wpdb->prefix ) );

		// The site activity log (1.60.0, `Support\Activity_Log`) is never part
		// of a backup either: it is a record of what happened, not state to
		// restore. Left out whole, the importer never touches it, so a restore
		// neither brings back old events nor makes the table hand out ids the
		// hub has already read. Named as a literal so this file never needs a
		// class an interrupted update may lack.
		$activity = '/\A' . preg_quote( strtolower( (string) ( isset( $wpdb->base_prefix ) ? $wpdb->base_prefix : $wpdb->prefix ) ), '/' ) . '([0-9]+_)?bulw_activity\z/';

		$entries = array();
		foreach ( $rows as $row ) {
			if ( ! $own_is_temp && preg_match( '/\Abw[a-z0-9]{6}_/', strtolower( (string) $row[0] ) ) ) {
				continue;
			}
			if ( preg_match( $activity, strtolower( (string) $row[0] ) ) ) {
				continue;
			}
			$entries[] = array(
				'name'    => (string) $row[0],
				'is_view' => isset( $row[1] ) && 'VIEW' === strtoupper( (string) $row[1] ),
			);
		}
		return $entries;
	}

	/**
	 * Dump one base table's schema and rows.
	 *
	 * @param resource      $out         Open write handle.
	 * @param string        $table       Table name.
	 * @param callable|null $on_progress Bytes-written callback, invoked per batch.
	 * @return int Rows written.
	 * @throws \RuntimeException On any database error.
	 */
	private static function dump_table( $out, $table, ?callable $on_progress = null ) {
		global $wpdb;

		$ident = self::quote_ident( $table );

		// phpcs:ignore WordPress.DB.PreparedSQL.NotPrepared
		$create = $wpdb->get_row( 'SHOW CREATE TABLE ' . $ident, ARRAY_N );
		self::guard( "reading the definition of {$table}" );
		if ( ! $create || ! isset( $create[1] ) ) {
			throw new \RuntimeException( "SHOW CREATE TABLE returned nothing for {$table}." ); // phpcs:ignore WordPress.Security.EscapeOutput.ExceptionNotEscaped -- the message reaches the admin screen through Backup_Status, which escapes at render time; $table comes from this database's own SHOW FULL TABLES.
		}

		fwrite( $out, "\n-- Table: $table\n" );
		fwrite( $out, 'DROP TABLE IF EXISTS ' . $ident . ";\n" );
		fwrite( $out, $create[1] . ";\n\n" );

		// phpcs:ignore WordPress.DB.PreparedSQL.NotPrepared
		$columns = $wpdb->get_results( 'DESCRIBE ' . $ident );
		self::guard( "describing {$table}" );
		if ( empty( $columns ) ) {
			throw new \RuntimeException( "DESCRIBE returned no columns for {$table}." ); // phpcs:ignore WordPress.Security.EscapeOutput.ExceptionNotEscaped -- see above: escaped at render time by the status/audit surfaces.
		}

		// Columns whose values must be written as hex literals: string escaping
		// survives, but replaying a quoted literal under the connection charset
		// mangles bytes that aren't valid in it. BIT comes back from mysqli as
		// a binary string too, and a hex literal restores it as the number.
		$hex_columns = array();
		$pk_fields   = array();
		$pk_type     = '';
		foreach ( $columns as $column ) {
			$type = strtolower( (string) $column->Type ); // phpcs:ignore WordPress.NamingConventions.ValidVariableName.UsedPropertyNotSnakeCase
			if ( preg_match( '/^(tiny|medium|long)?blob|^(var)?binary|^bit\b/', $type ) ) {
				$hex_columns[ strtolower( (string) $column->Field ) ] = true; // phpcs:ignore WordPress.NamingConventions.ValidVariableName.UsedPropertyNotSnakeCase
			}
			if ( isset( $column->Key ) && 'PRI' === $column->Key ) { // phpcs:ignore WordPress.NamingConventions.ValidVariableName.UsedPropertyNotSnakeCase
				$pk_fields[] = (string) $column->Field; // phpcs:ignore WordPress.NamingConventions.ValidVariableName.UsedPropertyNotSnakeCase
				$pk_type     = $type;
			}
		}

		// Keyset pagination needs a single integer primary key — which every
		// core WP table except term_relationships has.
		$keyset_pk = ( 1 === count( $pk_fields ) && preg_match( '/^(tiny|small|medium|big)?int/', $pk_type ) )
			? $pk_fields[0]
			: null;

		$batch  = self::batch_size_for( $table );
		$filter = self::row_filter( $table );
		$rows   = 0;

		if ( null !== $keyset_pk ) {
			$rows = self::copy_rows_keyset( $out, $table, $keyset_pk, $batch, $filter, $hex_columns, $on_progress );
		} else {
			$rows = self::copy_rows_offset( $out, $table, $batch, $filter, $hex_columns, $on_progress );
		}

		return $rows;
	}

	/**
	 * Copy rows paged on an integer primary key: `WHERE pk > last ORDER BY pk`.
	 * O(rows) regardless of table size, and immune to concurrent inserts and
	 * deletes shifting page boundaries.
	 *
	 * @param resource      $out         Open write handle.
	 * @param string        $table       Table name.
	 * @param string        $pk          Primary-key column name.
	 * @param int           $batch       Rows per SELECT.
	 * @param string        $filter      Extra WHERE condition ('' for none).
	 * @param array         $hex_columns Lowercased column names needing hex literals.
	 * @param callable|null $on_progress Bytes-written callback.
	 * @return int Rows written.
	 * @throws \RuntimeException On any database error.
	 */
	private static function copy_rows_keyset( $out, $table, $pk, $batch, $filter, array $hex_columns, ?callable $on_progress = null ) {
		global $wpdb;

		$ident    = self::quote_ident( $table );
		$pk_ident = self::quote_ident( $pk );
		$last     = null;
		$rows     = 0;

		while ( true ) {
			$conditions = array();
			if ( '' !== $filter ) {
				$conditions[] = $filter;
			}
			if ( null !== $last ) {
				$conditions[] = $pk_ident . ' > ' . $last;
			}
			$where = $conditions ? ' WHERE ' . implode( ' AND ', $conditions ) : '';

			// Identifiers can't be bound via prepare(); both are backtick-escaped
			// and come from this site's own SHOW/DESCRIBE output. $last is
			// validated as an integer literal below before being interpolated.
			$query = 'SELECT * FROM ' . $ident . $where . ' ORDER BY ' . $pk_ident . ' ASC LIMIT ' . (int) $batch;
			// phpcs:ignore WordPress.DB.PreparedSQL.NotPrepared
			$page = $wpdb->get_results( $query, ARRAY_A );
			self::guard( "reading rows from {$table}" );
			if ( empty( $page ) ) {
				break;
			}

			self::write_rows( $out, $table, $page, $hex_columns );
			$rows += count( $page );

			// The cursor stays a validated decimal string, not a PHP int: a
			// BIGINT UNSIGNED key can exceed PHP_INT_MAX, where a cast would
			// wrap and corrupt the pagination.
			$last_row = end( $page );
			$last     = isset( $last_row[ $pk ] ) ? (string) $last_row[ $pk ] : null;
			if ( null === $last || ! preg_match( '/^-?\d+$/', $last ) ) {
				throw new \RuntimeException( "Unexpected non-integer primary key value in {$table}." ); // phpcs:ignore WordPress.Security.EscapeOutput.ExceptionNotEscaped -- see above: escaped at render time by the status/audit surfaces.
			}

			if ( null !== $on_progress ) {
				$on_progress( ftell( $out ) );
			}
			if ( count( $page ) < $batch ) {
				break;
			}
		}

		return $rows;
	}

	/**
	 * Copy rows with LIMIT/OFFSET — only for tables without a usable integer
	 * primary key (composite or string keys, or none). Inside the dump's
	 * consistent snapshot this is stable for InnoDB; for MyISAM it is
	 * best-effort, as it always was.
	 *
	 * @param resource      $out         Open write handle.
	 * @param string        $table       Table name.
	 * @param int           $batch       Rows per SELECT.
	 * @param string        $filter      Extra WHERE condition ('' for none).
	 * @param array         $hex_columns Lowercased column names needing hex literals.
	 * @param callable|null $on_progress Bytes-written callback.
	 * @return int Rows written.
	 * @throws \RuntimeException On any database error.
	 */
	private static function copy_rows_offset( $out, $table, $batch, $filter, array $hex_columns, ?callable $on_progress = null ) {
		global $wpdb;

		$ident  = self::quote_ident( $table );
		$where  = '' !== $filter ? ' WHERE ' . $filter : '';
		$offset = 0;
		$rows   = 0;

		while ( true ) {
			// Identifiers backtick-escaped and host-derived; LIMIT/OFFSET are
			// integer casts — no user input reaches this.
			$query = 'SELECT * FROM ' . $ident . $where . ' LIMIT ' . (int) $batch . ' OFFSET ' . (int) $offset;
			// phpcs:ignore WordPress.DB.PreparedSQL.NotPrepared
			$page = $wpdb->get_results( $query, ARRAY_A );
			self::guard( "reading rows from {$table}" );
			if ( empty( $page ) ) {
				break;
			}

			self::write_rows( $out, $table, $page, $hex_columns );
			$rows   += count( $page );
			$offset += $batch;

			if ( null !== $on_progress ) {
				$on_progress( ftell( $out ) );
			}
			if ( count( $page ) < $batch ) {
				break;
			}
		}

		return $rows;
	}

	/**
	 * Dump a view's definition. Never its "rows": a view's data lives in its
	 * base tables — INSERTs against a view either fail on restore or write the
	 * underlying rows twice.
	 *
	 * A broken or privilege-restricted view degrades to a warning comment in
	 * the dump rather than failing the backup: unlike a table, it holds no
	 * data of its own.
	 *
	 * @param resource $out  Open write handle.
	 * @param string   $view View name.
	 */
	private static function dump_view( $out, $view ) {
		global $wpdb;

		$ident = self::quote_ident( $view );

		// phpcs:ignore WordPress.DB.PreparedSQL.NotPrepared
		$create = $wpdb->get_row( 'SHOW CREATE TABLE ' . $ident, ARRAY_N );
		if ( '' !== (string) $wpdb->last_error || ! $create || ! isset( $create[1] ) ) {
			$reason = '' !== (string) $wpdb->last_error ? $wpdb->last_error : 'no definition returned';
			fwrite( $out, "\n-- WARNING: view $view could not be dumped: " . str_replace( "\n", ' ', (string) $reason ) . "\n" );
			Backup_Log::add( sprintf( 'View %s: could not be dumped (%s) — continuing, views hold no data.', $view, $reason ) );
			return;
		}

		fwrite( $out, "\n-- View: $view\n" );
		// The name may linger as either kind of object from an earlier restore;
		// clear both. The importer tolerates the error the inapplicable DROP
		// produces on some server versions.
		fwrite( $out, 'DROP TABLE IF EXISTS ' . $ident . ";\n" );
		fwrite( $out, 'DROP VIEW IF EXISTS ' . $ident . ";\n" );
		// SHOW CREATE TABLE output for a view is a single line, so the
		// importer's ";\n" statement framing is safe.
		fwrite( $out, self::strip_definer( str_replace( "\n", ' ', $create[1] ) ) . ";\n\n" );
	}

	/**
	 * Remove the `DEFINER` clause from a view or routine definition and make it
	 * run as whoever invokes it.
	 *
	 * `SHOW CREATE` reports the account that created the object
	 * (`DEFINER=\`someone\`@\`localhost\``) and, for a view, whether it runs with
	 * that account's privileges. Neither survives a change of database user —
	 * a host rebuild, a panel that re-provisions the grant, a move to a managed
	 * database — and the object then refuses to be created at all, with an error
	 * that (before the importer counted them) went nowhere.
	 *
	 * Stripped at *dump* time rather than on replay because both ends are ours:
	 * there is no reader that wants the definer, so there is no reason to carry
	 * it. `SQL SECURITY INVOKER` is the safe half of the pair as well as the
	 * portable one — the object gets the caller's privileges, not a stored
	 * account's.
	 *
	 * @param string $definition A single-line CREATE statement.
	 * @return string
	 */
	private static function strip_definer( $definition ) {
		$definition = preg_replace(
			'/\sDEFINER\s*=\s*(?:`(?:[^`]|``)+`|\'(?:[^\']|\'\')+\'|"(?:[^"]|"")+"|\S+)@(?:`(?:[^`]|``)+`|\'(?:[^\']|\'\')+\'|"(?:[^"]|"")+"|\S+)/i',
			' ',
			(string) $definition
		);
		return preg_replace( '/\sSQL\s+SECURITY\s+DEFINER\b/i', ' SQL SECURITY INVOKER', (string) $definition );
	}

	/**
	 * Write every trigger and stored routine as a base64 payload inside a
	 * comment line.
	 *
	 * **Why base64, and why a comment.** A routine body carries a `;` on nearly
	 * every line, so it cannot travel through the importer's ";\n" statement
	 * framing at all — which is the reason routines went undumped for so long.
	 * Encoding the whole definition into one line solves that without a
	 * `DELIMITER` dance, and putting it behind `--` buys something better: an
	 * *older* importer strips every `--` line, so it skips these entirely and
	 * behaves exactly as it did before they existed, instead of choking on
	 * fragments of a routine it cannot frame.
	 *
	 * Failures here never fail the backup. A site whose user cannot read
	 * `SHOW TRIGGERS` still has every table and row, and saying so in the log is
	 * more use than refusing to back the site up.
	 *
	 * @param resource $out Open write handle.
	 * @return int How many definitions were written.
	 */
	private static function dump_routines( $out ) {
		global $wpdb;

		$written = 0;

		foreach ( self::routine_definitions() as $label => $definition ) {
			$definition = trim( self::strip_definer( $definition ) );
			if ( '' === $definition ) {
				continue;
			}
			fwrite( $out, "\n-- Routine: " . str_replace( array( "\r", "\n" ), ' ', (string) $label ) . "\n" );
			// The marker constant lives on the importer: the two classes already
			// share the dump's statement-framing contract, and one spelling of
			// the marker is better than two that can drift.
			// Terminated with ";\n" like every other statement, so the payload
			// forms one chunk of its own instead of being swept up with whatever
			// follows it. base64 contains no ";", so the framing holds.
			fwrite( $out, \JGMaintenance\Restore\Database_Importer::ROUTINE_MARK . base64_encode( $definition ) . ";\n" );
			++$written;
		}

		if ( '' !== (string) $wpdb->last_error ) {
			Backup_Log::add( 'Triggers/routines: ' . $wpdb->last_error . ' — continuing without them.' );
		}

		return $written;
	}

	/**
	 * Every trigger and stored routine in this database, as label => definition.
	 *
	 * @return array
	 */
	private static function routine_definitions() {
		global $wpdb;

		$out      = array();
		$suppress = $wpdb->suppress_errors( true );

		$triggers = $wpdb->get_col( 'SHOW TRIGGERS' );
		if ( is_array( $triggers ) ) {
			foreach ( $triggers as $trigger ) {
				$row = $wpdb->get_row( 'SHOW CREATE TRIGGER ' . self::quote_ident( $trigger ), ARRAY_N ); // phpcs:ignore WordPress.DB.PreparedSQL.NotPrepared
				// SHOW CREATE TRIGGER puts the statement in the third column.
				if ( is_array( $row ) && isset( $row[2] ) && '' !== trim( (string) $row[2] ) ) {
					$out[ 'trigger ' . $trigger ] = (string) $row[2];
				}
			}
		}

		foreach ( array( 'PROCEDURE', 'FUNCTION' ) as $kind ) {
			$routines = $wpdb->get_results( $wpdb->prepare( 'SHOW ' . $kind . ' STATUS WHERE Db = %s', DB_NAME ), ARRAY_A ); // phpcs:ignore WordPress.DB.PreparedSQL.NotPrepared
			if ( ! is_array( $routines ) ) {
				continue;
			}
			foreach ( $routines as $routine ) {
				if ( empty( $routine['Name'] ) ) {
					continue;
				}
				$row = $wpdb->get_row( 'SHOW CREATE ' . $kind . ' ' . self::quote_ident( $routine['Name'] ), ARRAY_A ); // phpcs:ignore WordPress.DB.PreparedSQL.NotPrepared
				$key = 'Create ' . ucfirst( strtolower( $kind ) );
				if ( is_array( $row ) && ! empty( $row[ $key ] ) ) {
					$out[ strtolower( $kind ) . ' ' . $routine['Name'] ] = (string) $row[ $key ];
				}
			}
		}

		$wpdb->suppress_errors( $suppress );
		return $out;
	}

	/**
	 * Batch size for a table, from its reported average row length, so a batch
	 * targets roughly TARGET_BATCH_BYTES of data whether rows are 100 bytes or
	 * 2 MB.
	 *
	 * @param string $table Table name.
	 * @return int Rows per SELECT, between MIN_BATCH and MAX_BATCH.
	 */
	private static function batch_size_for( $table ) {
		global $wpdb;

		$status = $wpdb->get_row( $wpdb->prepare( 'SHOW TABLE STATUS WHERE Name = %s', $table ) );
		// Advisory only — on any failure just use the default.
		$avg = ( $status && isset( $status->Avg_row_length ) ) ? (int) $status->Avg_row_length : 0; // phpcs:ignore WordPress.NamingConventions.ValidVariableName.UsedPropertyNotSnakeCase
		if ( $avg <= 0 ) {
			return self::MAX_BATCH;
		}

		$batch = (int) floor( self::TARGET_BATCH_BYTES / $avg );
		$batch = min( self::MAX_BATCH, max( self::MIN_BATCH, $batch ) );
		if ( self::MAX_BATCH !== $batch ) {
			Backup_Log::add( sprintf( 'Table %s: batch size %d (avg row ~%s).', $table, $batch, size_format( $avg ) ) );
		}
		return $batch;
	}

	/**
	 * Rows deliberately left out of a table's dump, as a WHERE condition.
	 *
	 * The options table drops this plugin's two live-run rows and core's
	 * update-check transients, which are regenerated on the next check and only
	 * bloat the dump.
	 *
	 * **Both run rows describe work in progress, and work in progress is never
	 * a thing to restore.** `bulw_backup_status` would make the restored site
	 * believe the very backup being restored is still running, blocking new
	 * backups until the stale-lock TTL passes. `bulw_restore_status` is the same
	 * mistake one operation over, and a nastier one: a site is *restoring* when
	 * that row lands, and what lands is a different run's job — another site's
	 * download token, another step, another cursor. The swap destroys the live
	 * row either way (the new table simply does not have it, and the running
	 * tick recreates it the moment the swap happens — see
	 * `Restore_Status::after_options_swap()`, which exists because
	 * `update_option()` on its own does *not* recreate a row the cache still
	 * remembers), so what this exclusion buys is that a **stale** row cannot
	 * take its place in the window between the two.
	 *
	 * `bulw_backup_pending` (1.66.0) is the third run row: a trigger not yet
	 * started, with its single-use upload token. A restored site must not
	 * queue a backup the hub gave up on long ago (`Backup_Manager::rearm_pending()`).
	 *
	 * `bulw_maintenance_mode` (1.59.0) is the same kind of fact about *now*:
	 * whether visitors are being shown the maintenance page. A backup taken
	 * while it was on must not bring it back on a site restored or copied
	 * from it weeks later. A restore carries the live row across the swap
	 * instead (`Restore\Identity`). Named as a literal so this file never
	 * needs a class an interrupted update may lack.
	 *
	 * `bulw_activity_epoch` and `bulw_activity_failed_logins` (1.60.0) belong
	 * to the activity log, which backups leave out whole (`list_tables()`):
	 * the epoch describes the live table and is carried across a restore by
	 * `Restore\Identity`; the failed sign-in counts simply start again.
	 *
	 * Note what is deliberately *not* excluded: `bulw_settings`. It has to exist
	 * after a restore or the site is left unpaired with no credentials at all,
	 * which is worse than the problem. The five keys inside it that must not
	 * travel are carried across the import instead — see `Restore\Identity`.
	 *
	 * @param string $table Table name.
	 * @return string SQL condition, or '' for "dump everything".
	 */
	private static function row_filter( $table ) {
		global $wpdb;

		if ( $table === $wpdb->options ) {
			// Backslash-escaped underscores: literal matches, not LIKE wildcards.
			return "`option_name` NOT IN ('" . Backup_Status::OPTION . "', '" . \JGMaintenance\Restore\Restore_Status::OPTION . "', 'bulw_backup_pending', 'bulw_maintenance_mode', 'bulw_activity_epoch', 'bulw_activity_failed_logins')"
				. " AND `option_name` NOT LIKE '\\_site\\_transient\\_update\\_%'";
		}
		return '';
	}

	/**
	 * Write a page of rows as multi-row INSERT statements, each no larger than
	 * `MAX_INSERT_BYTES`.
	 *
	 * Tuples are separated by ",\n" so a statement stays readable in a text
	 * editor and diffable; no value can contain a raw newline (`escape_value()`
	 * writes one as `\n`, and binary columns are hex), so the importer's ";\n"
	 * framing is untouched. Every row of one SELECT has the same columns in the
	 * same order, which is what lets one column list head the whole statement.
	 *
	 * @param resource $out         Open write handle.
	 * @param string   $table       Table name.
	 * @param array    $rows        Rows, each a column => value map.
	 * @param array    $hex_columns Lowercased column names to write as hex literals.
	 * @return int Statements written.
	 */
	private static function write_rows( $out, $table, array $rows, array $hex_columns = array() ) {
		if ( empty( $rows ) ) {
			return 0;
		}

		$head       = self::insert_head( $table, array_keys( reset( $rows ) ) );
		$buffer     = '';
		$statements = 0;

		foreach ( $rows as $row ) {
			$tuple = self::row_tuple( $row, $hex_columns );
			if ( '' !== $buffer && strlen( $buffer ) + 2 + strlen( $tuple ) > self::MAX_INSERT_BYTES ) {
				fwrite( $out, $head . $buffer . ";\n" );
				++$statements;
				$buffer = '';
			}
			$buffer .= ( '' === $buffer ? '' : ",\n" ) . $tuple;
		}

		if ( '' !== $buffer ) {
			fwrite( $out, $head . $buffer . ";\n" );
			++$statements;
		}

		return $statements;
	}

	/**
	 * `INSERT INTO `table` (`col`, …) VALUES ` — the part of a statement every
	 * row shares.
	 *
	 * @param string $table   Table name.
	 * @param array  $columns Column names, in row order.
	 * @return string
	 */
	private static function insert_head( $table, array $columns ) {
		$quoted = array();
		foreach ( $columns as $col ) {
			$quoted[] = self::quote_ident( $col );
		}
		return 'INSERT INTO ' . self::quote_ident( $table ) . ' (' . implode( ',', $quoted ) . ') VALUES ';
	}

	/**
	 * One row as a parenthesised tuple of safely-encoded values.
	 *
	 * @param array $row         Column => value map.
	 * @param array $hex_columns Lowercased column names to write as hex literals.
	 * @return string
	 */
	private static function row_tuple( array $row, array $hex_columns = array() ) {
		global $wpdb;

		$values = array();
		foreach ( $row as $col => $value ) {
			if ( null === $value ) {
				$values[] = 'NULL';
			} elseif ( isset( $hex_columns[ strtolower( $col ) ] ) ) {
				// Hex literals are charset-proof; '' has no hex form, so keep
				// the (safe, byte-free) empty quoted string.
				$values[] = '' === $value ? "''" : '0x' . bin2hex( $value );
			} else {
				$values[] = "'" . self::escape_value( $value ) . "'";
			}
		}
		return '(' . implode( ',', $values ) . ')';
	}

	/**
	 * One value, escaped for a SQL literal that is written to a *file*.
	 *
	 * **`_real_escape()` alone is wrong here, and silently so.** It escapes via
	 * the live connection and then ends with `add_placeholder_escape()`, which
	 * replaces every literal `%` with a per-request token `{<64 hex>}`. That
	 * token exists so `$wpdb->prepare()`'s output can survive `vsprintf()`, and
	 * `wpdb::query()` strips it again with `remove_placeholder_escape()` in the
	 * instant before the query is executed. A dump is never executed by
	 * `wpdb::query()` — it is written to `database.sql`, encrypted, uploaded,
	 * and replayed weeks later by `Restore\Database_Importer` — so nothing ever
	 * strips it, and the token travels into the site as data.
	 *
	 * What that costs, before this was fixed: `50% off` came back as
	 * `50{66 characters} off`, and any **serialized** value containing a `%`
	 * came back structurally invalid, because the length prefix still described
	 * the original string (`s:7:` in front of 74 bytes). `is_serialized()` goes
	 * on saying yes, `unserialize()` fails, and `get_option()` answers `false`
	 * — so a widget's configuration, a theme mod or a plugin's settings row is
	 * simply gone, on a restore that reports success with nothing failed. The
	 * corruption is written by the *producer*, so it is inside the blob and no
	 * older backup of the same site is any cleaner.
	 *
	 * Removing the escape here is exactly what `wpdb::query()` does and puts the
	 * byte back the way the database holds it. The token is an HMAC over a
	 * per-request random salt, so real data cannot collide with it.
	 *
	 * @param string $value Raw column value.
	 * @return string Escaped, with no placeholder token left in it.
	 */
	private static function escape_value( $value ) {
		global $wpdb;

		return $wpdb->remove_placeholder_escape( $wpdb->_real_escape( $value ) );
	}

	/**
	 * Build a single-row INSERT statement with safely-encoded values — the
	 * shape every dump before 1.27.0 was made of, kept for the one-row case and
	 * as the pinned reference for the framing.
	 *
	 * @param string $table       Table name.
	 * @param array  $row         Column => value map.
	 * @param array  $hex_columns Lowercased column names to write as hex literals.
	 * @return string
	 */
	private static function insert_statement( $table, array $row, array $hex_columns = array() ) {
		return self::insert_head( $table, array_keys( $row ) ) . self::row_tuple( $row, $hex_columns ) . ";\n";
	}

	/**
	 * Backtick-quote an identifier (table/column name). Identifiers cannot be
	 * bound via $wpdb->prepare(); every one this class uses comes from the
	 * database's own SHOW/DESCRIBE output, never from user input.
	 *
	 * @param string $name Identifier.
	 * @return string
	 */
	private static function quote_ident( $name ) {
		return '`' . str_replace( '`', '``', (string) $name ) . '`';
	}

	/**
	 * The charset the dump's data actually travelled through, for its
	 * SET NAMES line. Hardcoding utf8mb4 mislabels dumps from legacy-charset
	 * sites and mangles them on replay.
	 *
	 * @return string
	 */
	private static function connection_charset() {
		global $wpdb;

		$charset = (string) $wpdb->charset;
		return preg_match( '/^[A-Za-z0-9_]+$/', $charset ) ? $charset : 'utf8mb4';
	}

	/**
	 * Throw if the last query failed. $wpdb resets last_error at the start of
	 * every query, so calling this immediately after one is exact — and the
	 * alternative is what this replaces: query failures (dropped connection,
	 * exceeded packet, killed query) coming back as empty results and dumping
	 * as "table finished", silently.
	 *
	 * @param string $context What the query was doing, for the error message.
	 * @throws \RuntimeException When the last query errored.
	 */
	private static function guard( $context ) {
		global $wpdb;

		if ( '' !== (string) $wpdb->last_error ) {
			throw new \RuntimeException( 'Database error while ' . $context . ': ' . $wpdb->last_error ); // phpcs:ignore WordPress.Security.EscapeOutput.ExceptionNotEscaped -- the message reaches the admin screen through Backup_Status, which escapes at render time.
		}
	}
}
