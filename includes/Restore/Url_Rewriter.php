<?php
/**
 * Serialization-safe search-and-replace across the whole database.
 *
 * Used to rewrite the old site URL to the new one after a restore, without
 * corrupting PHP-serialized data (widgets, options, meta). Each cell is walked
 * recursively: serialized strings are unserialized, replaced, and re-serialized
 * so their length prefixes stay correct.
 *
 * @package JGMaintenance
 */

namespace JGMaintenance\Restore;

defined( 'ABSPATH' ) || exit;

// phpcs:disable WordPress.DB.DirectDatabaseQuery -- a whole-database serialization-safe rewrite is inherently a set of direct, uncacheable queries (SHOW TABLES / SHOW COLUMNS / SELECT * / UPDATE); this rule is already excluded project-wide in phpcs.xml.dist.
// phpcs:disable PluginCheck.Security.DirectDB.UnescapedDBParameter -- table identifiers can't be bound via $wpdb->prepare(); $quoted is backtick-escaped (str_replace('`','``', $table)) and $table is sourced from this site's own SHOW TABLES, never from user input.

/**
 * Recursive, serialization-aware search/replace over all tables.
 */
class Url_Rewriter {

	/** Rows per batch. */
	const BATCH = 500;

	/**
	 * Replace every occurrence of $from with $to across all tables.
	 *
	 * @param string $from Search string (e.g. old home URL).
	 * @param string $to   Replacement string (e.g. new home URL).
	 * @return array{tables:int,cells:int} Counts of tables scanned and cells changed.
	 */
	public static function replace( $from, $to ) {
		global $wpdb;

		$tables_scanned = 0;
		$cells_changed  = 0;

		if ( '' === $from || $from === $to ) {
			return array(
				'tables' => 0,
				'cells'  => 0,
			);
		}

		foreach ( $wpdb->get_col( 'SHOW TABLES' ) as $table ) {
			++$tables_scanned;
			$cells_changed += self::replace_in_table( $table, $from, $to );
		}

		return array(
			'tables' => $tables_scanned,
			'cells'  => $cells_changed,
		);
	}

	/**
	 * Replace within a single table, row by row, keyed by its primary key.
	 *
	 * @param string $table Table name.
	 * @param string $from  Search string.
	 * @param string $to    Replacement.
	 * @return int Cells changed.
	 */
	private static function replace_in_table( $table, $from, $to ) {
		global $wpdb;

		$quoted  = '`' . str_replace( '`', '``', $table ) . '`';
		$columns = $wpdb->get_results( "SHOW COLUMNS FROM $quoted", ARRAY_A ); // phpcs:ignore WordPress.DB
		if ( ! $columns ) {
			return 0;
		}

		$pk = array();
		foreach ( $columns as $col ) {
			if ( 'PRI' === $col['Key'] ) {
				$pk[] = $col['Field'];
			}
		}
		// Without a primary key we can't safely target a row for UPDATE.
		if ( empty( $pk ) ) {
			return 0;
		}

		$changed = 0;
		$offset  = 0;
		while ( true ) {
			// phpcs:ignore WordPress.DB.PreparedSQL.NotPrepared, WordPress.DB.PreparedSQL.InterpolatedNotPrepared, WordPress.DB.DirectDatabaseQuery
			$rows = $wpdb->get_results( "SELECT * FROM $quoted LIMIT " . self::BATCH . ' OFFSET ' . (int) $offset, ARRAY_A );
			if ( empty( $rows ) ) {
				break;
			}

			foreach ( $rows as $row ) {
				$updates = array();
				foreach ( $row as $column => $value ) {
					if ( null === $value || in_array( $column, $pk, true ) ) {
						continue;
					}
					$new = self::recursive_replace( $value, $from, $to );
					if ( $new !== $value ) {
						$updates[ $column ] = $new;
					}
				}

				if ( $updates ) {
					$where = array();
					foreach ( $pk as $key ) {
						$where[ $key ] = $row[ $key ];
					}
					$wpdb->update( $table, $updates, $where ); // phpcs:ignore WordPress.DB.DirectDatabaseQuery
					$changed += count( $updates );
				}
			}

			$offset += self::BATCH;
			if ( count( $rows ) < self::BATCH ) {
				break;
			}
		}

		return $changed;
	}

	/**
	 * Replace inside a value, descending into serialized data and arrays.
	 *
	 * @param mixed  $data Value to process.
	 * @param string $from Search string.
	 * @param string $to   Replacement.
	 * @return mixed
	 */
	public static function recursive_replace( $data, $from, $to ) {
		if ( is_string( $data ) && is_serialized( $data ) ) {
			$unserialized = @unserialize( $data ); // phpcs:ignore WordPress.PHP.NoSilencedErrors.Discouraged, WordPress.PHP.DiscouragedPHPFunctions.serialize_unserialize
			if ( false !== $unserialized || 'b:0;' === $data ) {
				return serialize( self::recursive_replace( $unserialized, $from, $to ) ); // phpcs:ignore WordPress.PHP.DiscouragedPHPFunctions.serialize_serialize
			}
		}

		if ( is_array( $data ) ) {
			$out = array();
			foreach ( $data as $key => $value ) {
				$out[ $key ] = self::recursive_replace( $value, $from, $to );
			}
			return $out;
		}

		if ( is_object( $data ) ) {
			$clone = clone $data;
			foreach ( get_object_vars( $clone ) as $key => $value ) {
				$clone->$key = self::recursive_replace( $value, $from, $to );
			}
			return $clone;
		}

		if ( is_string( $data ) ) {
			list( $search, $replace ) = self::needles( $from, $to );
			return str_replace( $search, $replace, $data );
		}

		return $data;
	}

	/**
	 * The needle/replacement pair for one rewrite: the URL as written, plus its
	 * JSON-escaped form.
	 *
	 * A page builder (Elementor, Divi, anything that keeps a layout as JSON)
	 * stores that layout as a JSON *string* in post meta, and `wp_json_encode()`
	 * escapes every forward slash — so the URL sitting in there reads
	 * `https:\/\/old.example`, and a search for `https://old.example` walks
	 * straight past it. Rewriting one form and not the other is worse than not
	 * rewriting at all: the pages a visitor sees still point at the domain the
	 * site was copied from, while every number in the restore report says the
	 * rewrite succeeded.
	 *
	 * Both forms go into one `str_replace()` call, which applies the needles in
	 * order. They cannot collide: an escaped occurrence contains no unescaped
	 * `//` for the first pass to match, and the first pass writes unescaped
	 * slashes the second cannot match. A URL with no slash in it has only one
	 * form, and *not* appending a second identical needle is what stops a
	 * replacement containing its own search string (`old.example` →
	 * `old.example.test`) from being rewritten twice.
	 *
	 * The two lists are built together and returned together because
	 * `str_replace()` treats a needle with no matching replacement as a
	 * replacement with the empty string — so a search list that can outgrow
	 * its replacement list is a way to silently delete a site's content.
	 *
	 * @param string $from Search string.
	 * @param string $to   Replacement.
	 * @return array{0:array<int,string>,1:array<int,string>} Needles and their replacements.
	 */
	private static function needles( $from, $to ) {
		$search  = array( $from );
		$replace = array( $to );

		$escaped = str_replace( '/', '\\/', $from );
		if ( $escaped !== $from ) {
			$search[]  = $escaped;
			$replace[] = str_replace( '/', '\\/', $to );
		}

		return array( $search, $replace );
	}
}
