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

		$entries = array();
		foreach ( $rows as $row ) {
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

			foreach ( $page as $row ) {
				fwrite( $out, self::insert_statement( $table, $row, $hex_columns ) );
			}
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

			foreach ( $page as $row ) {
				fwrite( $out, self::insert_statement( $table, $row, $hex_columns ) );
			}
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
		fwrite( $out, str_replace( "\n", ' ', $create[1] ) . ";\n\n" );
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
	 * The options table drops this plugin's live-backup status row — restoring
	 * it would make the restored site believe the very backup being restored is
	 * still running, blocking new backups until the stale-lock TTL passes —
	 * and core's update-check transients, which are regenerated on the next
	 * check and only bloat the dump.
	 *
	 * @param string $table Table name.
	 * @return string SQL condition, or '' for "dump everything".
	 */
	private static function row_filter( $table ) {
		global $wpdb;

		if ( $table === $wpdb->options ) {
			// Backslash-escaped underscores: literal matches, not LIKE wildcards.
			return "`option_name` <> '" . Backup_Status::OPTION . "' AND `option_name` NOT LIKE '\\_site\\_transient\\_update\\_%'";
		}
		return '';
	}

	/**
	 * Build a single-row INSERT statement with safely-encoded values.
	 *
	 * @param string $table       Table name.
	 * @param array  $row         Column => value map.
	 * @param array  $hex_columns Lowercased column names to write as hex literals.
	 * @return string
	 */
	private static function insert_statement( $table, array $row, array $hex_columns = array() ) {
		global $wpdb;

		$columns = array();
		$values  = array();
		foreach ( $row as $col => $value ) {
			$columns[] = self::quote_ident( $col );
			if ( null === $value ) {
				$values[] = 'NULL';
			} elseif ( isset( $hex_columns[ strtolower( $col ) ] ) ) {
				// Hex literals are charset-proof; '' has no hex form, so keep
				// the (safe, byte-free) empty quoted string.
				$values[] = '' === $value ? "''" : '0x' . bin2hex( $value );
			} else {
				// $wpdb->_real_escape escapes via the live DB connection.
				$values[] = "'" . $wpdb->_real_escape( $value ) . "'";
			}
		}

		return 'INSERT INTO ' . self::quote_ident( $table ) . ' ('
			. implode( ',', $columns ) . ') VALUES (' . implode( ',', $values ) . ");\n";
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
