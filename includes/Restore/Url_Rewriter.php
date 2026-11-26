<?php
/**
 * Serialization-safe search-and-replace across the whole database.
 *
 * Used after a restore to rewrite the backup's site URL, admin URL and
 * filesystem path to this install's current ones, without corrupting
 * PHP-serialized data (widgets, options, meta). Each cell is walked recursively:
 * serialized strings are unserialized, replaced, and re-serialized so their
 * length prefixes stay correct.
 *
 * Four properties worth stating, because each replaced something that was wrong:
 *
 * - **Rows cannot be skipped.** Paging with `LIMIT … OFFSET …` and no `ORDER BY`
 *   gives no ordering guarantee, so rows could be missed between batches — and a
 *   missed row is a URL still pointing at the old domain while the restore report
 *   says the rewrite succeeded. Tables with a single integer primary key are now
 *   paged `WHERE pk > last ORDER BY pk`, the same keyset cursor
 *   `Backup\Database_Dumper` uses and for the same reason; everything else at
 *   least gets a deterministic `ORDER BY`.
 *
 * - **Nothing can recurse for ever.** Serialized data can contain circular
 *   references, and a naive walk of one exhausts the stack and takes the restore
 *   down with it. Depth is capped, and a cell that hits the cap is left exactly
 *   as it was and counted.
 *
 * - **A cell that cannot be transformed is left alone, not half-written.** Values
 *   that unserialize to an incomplete class (whose class file is not loaded on
 *   this site), to an object that refuses to be cloned or re-serialized, or that
 *   trip PHP's empty-`DateTime` bug are returned untouched and counted, rather
 *   than written back mangled.
 *
 * - **`wp_posts.guid` is never rewritten.** It looks like a URL and is not one:
 *   it is a permanent post identifier that feed readers use to decide whether
 *   they have already seen an item. Rewriting it re-publishes every post on the
 *   site to every subscriber.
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
	 * How deep the walk may descend before it gives up on a cell.
	 *
	 * A circular reference in serialized data is otherwise unbounded. Ordinary
	 * WordPress data — widget trees, theme mods, WooCommerce settings — is an
	 * order of magnitude shallower than this, so the cap is only ever reached by
	 * data that is pathological.
	 */
	const MAX_DEPTH = 30;

	/**
	 * Most LIKE conditions in the row prefilter before it is abandoned as its own
	 * kind of slow.
	 */
	const MAX_PREFILTER = 24;

	/**
	 * Columns never rewritten, keyed by unprefixed table name.
	 *
	 * Unprefixed because the prefix is whatever this install uses.
	 *
	 * @return array
	 */
	public static function skipped_columns() {
		return array(
			'posts' => array( 'guid' ),
		);
	}

	/**
	 * Replace every occurrence of $from with $to across all tables.
	 *
	 * Kept for the single-pair callers (and the standalone tests); the restore
	 * itself uses replace_pairs().
	 *
	 * @param string $from Search string (e.g. old home URL).
	 * @param string $to   Replacement string (e.g. new home URL).
	 * @return array{tables:int,cells:int} Counts of tables scanned and cells changed.
	 */
	public static function replace( $from, $to ) {
		$report = self::replace_pairs( array( array( $from, $to ) ) );
		return array(
			'tables' => $report['tables'],
			'cells'  => $report['cells'],
		);
	}

	/**
	 * Apply several search/replace pairs in one pass over the database.
	 *
	 * One pass rather than one per pair, because each pass is a full table walk.
	 * Pairs are applied longest-needle-first so that a more specific URL wins
	 * over a less specific one that is its prefix: rewriting `https://old.test`
	 * before `https://old.test/wp` would leave the second unmatched, and the
	 * site's admin URL pointing at a domain it no longer owns.
	 *
	 * @param array $pairs Array of array( $from, $to ).
	 * @param array $opts  {
	 *     Rewrite options.
	 *
	 *     @type array    $cursor       Resumption state from a previous return.
	 *     @type callable $should_pause Returns true when this tick is out of time.
	 *     @type callable $on_progress  Called with ( array $cursor, array $stats ).
	 *     @type callable $log          Called with one line of plain text.
	 * }
	 * @return array The report, including `done` and `cursor`.
	 */
	public static function replace_pairs( array $pairs, array $opts = array() ) {
		global $wpdb;

		$should_pause = isset( $opts['should_pause'] ) && is_callable( $opts['should_pause'] ) ? $opts['should_pause'] : null;
		$on_progress  = isset( $opts['on_progress'] ) && is_callable( $opts['on_progress'] ) ? $opts['on_progress'] : null;
		$log          = isset( $opts['log'] ) && is_callable( $opts['log'] ) ? $opts['log'] : null;

		$pairs = self::prepare_pairs( $pairs );
		$state = self::restore_state( isset( $opts['cursor'] ) && is_array( $opts['cursor'] ) ? $opts['cursor'] : array(), $pairs );

		if ( empty( $pairs ) ) {
			$state['done'] = true;
			return self::report( $state, true );
		}

		// Snapshotted on the first tick so a table created midway through cannot
		// shift the cursor's meaning.
		if ( empty( $state['tables'] ) ) {
			$state['tables'] = array_values( (array) $wpdb->get_col( 'SHOW TABLES' ) );
		}

		$total = count( $state['tables'] );

		for ( ; $state['table_index'] < $total; $state['table_index']++ ) {
			$table = (string) $state['tables'][ $state['table_index'] ];

			$finished = self::replace_in_table( $table, $pairs, $state, $should_pause, $on_progress, $log );
			if ( ! $finished ) {
				return self::report( $state, false );
			}

			// Fresh row cursor for the next table.
			$state['row_cursor'] = null;
			$state['row_offset'] = 0;
			++$state['tables_scanned'];
		}

		if ( $log ) {
			call_user_func(
				$log,
				sprintf(
					'URL rewrite finished: %d tables, %d cells changed, %d cells left untouched.',
					$state['tables_scanned'],
					$state['cells'],
					$state['cells_failed']
				)
			);
		}

		return self::report( $state, true );
	}

	/**
	 * Normalise, filter and order the pairs.
	 *
	 * @param array $pairs Raw pairs.
	 * @return array
	 */
	private static function prepare_pairs( array $pairs ) {
		$out = array();
		foreach ( $pairs as $pair ) {
			if ( ! is_array( $pair ) || count( $pair ) < 2 ) {
				continue;
			}
			$from = (string) $pair[0];
			$to   = (string) $pair[1];
			$key  = isset( $pair[2] ) ? (string) $pair[2] : $from;
			if ( '' === $from || $from === $to ) {
				continue;
			}
			$out[] = array(
				'from' => $from,
				'to'   => $to,
				'key'  => $key,
			);
		}

		// Longest needle first: see replace_pairs()'s docblock.
		usort(
			$out,
			static function ( $a, $b ) {
				return strlen( $b['from'] ) - strlen( $a['from'] );
			}
		);

		return $out;
	}

	/**
	 * Replace within a single table, keyed by its primary key.
	 *
	 * @param string        $table        Table name.
	 * @param array         $pairs        Prepared pairs.
	 * @param array         $state        State, by reference.
	 * @param callable|null $should_pause Pause predicate.
	 * @param callable|null $on_progress  Progress callback.
	 * @param callable|null $log          Logger.
	 * @return bool True when the table was finished; false when the tick paused.
	 */
	private static function replace_in_table( $table, array $pairs, array &$state, $should_pause, $on_progress, $log ) {
		global $wpdb;

		$quoted  = self::quote( $table );
		$columns = $wpdb->get_results( "SHOW COLUMNS FROM $quoted", ARRAY_A ); // phpcs:ignore WordPress.DB
		if ( ! $columns ) {
			return true;
		}

		$pk      = array();
		$types   = array();
		$textish = array();
		foreach ( $columns as $col ) {
			$field           = (string) $col['Field'];
			$types[ $field ] = strtolower( (string) $col['Type'] );
			if ( 'PRI' === $col['Key'] ) {
				$pk[] = $field;
			}
			if ( preg_match( '/char|text|blob|json|enum|set/', $types[ $field ] ) ) {
				$textish[] = $field;
			}
		}

		// Without a primary key we can't safely target a row for UPDATE.
		if ( empty( $pk ) ) {
			return true;
		}

		$skip = self::skip_list_for( $table );

		// Keyset pagination needs a single integer primary key. Anything else
		// keeps offset paging, but with a deterministic ORDER BY so the pages at
		// least partition the table.
		$keyset_pk = ( 1 === count( $pk ) && preg_match( '/^(tiny|small|medium|big)?int/', $types[ $pk[0] ] ) )
			? $pk[0]
			: null;

		$order = array();
		foreach ( $pk as $key ) {
			$order[] = self::quote( $key );
		}
		$order_by = ' ORDER BY ' . implode( ', ', $order );

		// The prefilter rides the keyset path only. On the offset path it would
		// be a way to skip rows: a row we have just fixed drops out of the
		// filtered set, so the next page's OFFSET lands that much further into
		// what is left. Paging the whole table by primary key instead is slower
		// and cannot miss anything.
		$prefilter = ( null !== $keyset_pk ) ? self::prefilter( $pairs, $textish ) : '';

		while ( true ) {
			if ( null !== $keyset_pk ) {
				$where = $prefilter;
				if ( null !== $state['row_cursor'] ) {
					// Interpolated, not bound: `%s` would compare an integer
					// column against a string literal, and the resulting
					// conversion costs exactly the index scan this cursor exists
					// to get. Validated as a decimal integer instead — the value
					// is a primary key this class read back itself, and is kept
					// as a string because BIGINT UNSIGNED exceeds PHP_INT_MAX.
					$cursor = preg_match( '/^-?\d+$/', (string) $state['row_cursor'] ) ? (string) $state['row_cursor'] : '0';
					$clause = self::quote( $keyset_pk ) . ' > ' . $cursor;
					$where  = '' === $where ? ' WHERE ' . $clause : $where . ' AND ' . $clause;
				}
				$sql = "SELECT * FROM $quoted" . $where . ' ORDER BY ' . self::quote( $keyset_pk ) . ' LIMIT ' . self::BATCH;
			} else {
				$sql = "SELECT * FROM $quoted" . $order_by . ' LIMIT ' . self::BATCH . ' OFFSET ' . (int) $state['row_offset'];
			}

			// phpcs:ignore WordPress.DB.PreparedSQL.NotPrepared, WordPress.DB.PreparedSQL.InterpolatedNotPrepared
			$rows = $wpdb->get_results( $sql, ARRAY_A );
			if ( empty( $rows ) ) {
				return true;
			}

			foreach ( $rows as $row ) {
				if ( null !== $keyset_pk ) {
					$state['row_cursor'] = (string) $row[ $keyset_pk ];
				}

				$updates = array();
				foreach ( $row as $column => $value ) {
					if ( null === $value || in_array( $column, $pk, true ) || in_array( $column, $skip, true ) ) {
						continue;
					}
					$new = self::transform( $value, $pairs, $state );
					if ( $new !== $value ) {
						$updates[ $column ] = $new;
					}
				}

				if ( $updates ) {
					$where_pk = array();
					foreach ( $pk as $key ) {
						$where_pk[ $key ] = $row[ $key ];
					}
					// `false` is a refused write (a column too narrow for the new
					// address, a strict-mode error); those cells still hold the
					// old domain and are counted as such, not as rewritten.
					if ( false === $wpdb->update( $table, $updates, $where_pk ) ) { // phpcs:ignore WordPress.DB.DirectDatabaseQuery
						$state['cells_failed'] += count( $updates );
					} else {
						$state['cells'] += count( $updates );
					}
				}
			}

			if ( null === $keyset_pk ) {
				$state['row_offset'] += self::BATCH;
			}

			if ( $on_progress ) {
				call_user_func( $on_progress, $state, self::stats( $state ) );
			}
			if ( $should_pause && call_user_func( $should_pause ) ) {
				if ( $log ) {
					call_user_func( $log, sprintf( 'URL rewrite: pausing inside %s after %d cells; will resume.', $table, $state['cells'] ) );
				}
				return false;
			}

			if ( count( $rows ) < self::BATCH ) {
				return true;
			}
		}
	}

	/**
	 * A `WHERE` clause that skips rows no needle can appear in.
	 *
	 * Purely an optimisation, and a large one: on a 400,000-row postmeta table
	 * the difference is minutes against seconds, which matters because the
	 * rewrite shares its tick budget with everything else. It can only ever
	 * *widen* the candidate set relative to what the walk would match — LIKE on a
	 * non-binary collation is case-insensitive, and every needle form the walk
	 * looks for has a condition here.
	 *
	 * @param array $pairs   Prepared pairs.
	 * @param array $columns Candidate (text-ish) column names.
	 * @return string Empty string when no useful prefilter can be built.
	 */
	private static function prefilter( array $pairs, array $columns ) {
		global $wpdb;

		if ( empty( $columns ) ) {
			return '';
		}

		$needles = array();
		foreach ( $pairs as $pair ) {
			foreach ( self::needle_forms( $pair['from'] ) as $form ) {
				$needles[ $form ] = true;
			}
		}
		$needles = array_keys( $needles );

		if ( count( $needles ) * count( $columns ) > self::MAX_PREFILTER ) {
			return '';
		}

		$conditions = array();
		foreach ( $columns as $column ) {
			foreach ( $needles as $needle ) {
				// phpcs:ignore WordPress.DB.PreparedSQL.InterpolatedNotPrepared, WordPress.DB.PreparedSQL.NotPrepared -- the only interpolated part is a column identifier, which prepare() cannot bind; it is backtick-escaped by quote() and sourced from this table's own SHOW COLUMNS. The needle itself is bound.
				$conditions[] = $wpdb->prepare( self::quote( $column ) . ' LIKE %s', '%' . $wpdb->esc_like( $needle ) . '%' );
			}
		}

		return empty( $conditions ) ? '' : ' WHERE (' . implode( ' OR ', $conditions ) . ')';
	}

	/**
	 * Columns not to touch in this table.
	 *
	 * @param string $table Full (prefixed) table name.
	 * @return array
	 */
	private static function skip_list_for( $table ) {
		global $wpdb;

		$prefix     = (string) $wpdb->prefix;
		$unprefixed = ( '' !== $prefix && 0 === strpos( $table, $prefix ) ) ? substr( $table, strlen( $prefix ) ) : $table;

		// Multisite's per-site tables are `wp_2_posts`; the column rule is the
		// same for every one of them.
		$unprefixed = preg_replace( '/^\d+_/', '', $unprefixed );

		$map = self::skipped_columns();
		return isset( $map[ $unprefixed ] ) ? $map[ $unprefixed ] : array();
	}

	/**
	 * Apply every pair to one cell, guarding against the values that cannot
	 * survive the round trip.
	 *
	 * @param mixed $value Cell value.
	 * @param array $pairs Prepared pairs.
	 * @param array $state State, by reference (counters).
	 * @return mixed The new value, or the original when it must be left alone.
	 */
	private static function transform( $value, array $pairs, array &$state ) {
		try {
			$new = self::recursive_replace( $value, $pairs, 0 );
			if ( null === $new ) {
				// The walk refused this cell (see recursive_replace).
				++$state['cells_failed'];
				return $value;
			}
			return $new;
		} catch ( \Throwable $e ) {
			// An object that will not clone, will not re-serialize, or throws
			// from a magic method. Leaving the cell exactly as it was is always
			// safe; writing a partially transformed value is not.
			++$state['cells_failed'];
			return $value;
		}
	}

	/**
	 * Replace inside a value, descending into serialized data and arrays.
	 *
	 * Returns `null` to mean "refuse this cell" — distinguishable from a legitimate
	 * null cell value, which never reaches here (the caller skips nulls).
	 *
	 * @param mixed $data  Value to process.
	 * @param array $pairs Prepared pairs.
	 * @param int   $depth Current depth.
	 * @return mixed
	 */
	public static function recursive_replace( $data, array $pairs, $depth = 0 ) {
		if ( $depth > self::MAX_DEPTH ) {
			// Circular reference, or data pathological enough to be
			// indistinguishable from one.
			return null;
		}

		if ( is_string( $data ) && is_serialized( $data ) ) {
			// PHP bug 62852: an empty DateTime unserializes into an object whose
			// internal state is uninitialised, and re-serializing it throws or
			// produces a value nothing can read back.
			if ( false !== strpos( $data, 'O:8:"DateTime":0:{}' ) ) {
				return $data;
			}

			$unserialized = @unserialize( $data ); // phpcs:ignore WordPress.PHP.NoSilencedErrors.Discouraged, WordPress.PHP.DiscouragedPHPFunctions.serialize_unserialize
			if ( false !== $unserialized || 'b:0;' === $data ) {
				// A class this site does not have loaded comes back as
				// __PHP_Incomplete_Class. Re-serializing that writes a broken
				// object back into the database, permanently.
				if ( self::holds_incomplete_class( $unserialized ) ) {
					return $data;
				}

				$replaced = self::recursive_replace( $unserialized, $pairs, $depth + 1 );
				if ( null === $replaced && null !== $unserialized ) {
					return null;
				}
				return serialize( $replaced ); // phpcs:ignore WordPress.PHP.DiscouragedPHPFunctions.serialize_serialize
			}
		}

		if ( is_array( $data ) ) {
			$out = array();
			foreach ( $data as $key => $value ) {
				$replaced = self::recursive_replace( $value, $pairs, $depth + 1 );
				if ( null === $replaced && null !== $value ) {
					return null;
				}
				$out[ $key ] = $replaced;
			}
			return $out;
		}

		if ( is_object( $data ) ) {
			return self::replace_in_object( $data, $pairs, $depth );
		}

		if ( is_string( $data ) ) {
			return self::replace_in_string( $data, $pairs );
		}

		return $data;
	}

	/**
	 * Rewrite an object's properties, including non-public ones.
	 *
	 * `get_object_vars()` called from out here only sees public properties, so a
	 * plain loop over it silently leaves every protected and private property
	 * unrewritten — a widget or settings object would keep the old domain with
	 * nothing to show it had been missed. Reflection sees all of them.
	 *
	 * @param object $data  Object to process.
	 * @param array  $pairs Prepared pairs.
	 * @param int    $depth Current depth.
	 * @return object|null
	 */
	private static function replace_in_object( $data, array $pairs, $depth ) {
		if ( $data instanceof \__PHP_Incomplete_Class ) {
			return null;
		}

		$clone      = clone $data;
		$reflection = new \ReflectionObject( $clone );

		foreach ( $reflection->getProperties() as $property ) {
			if ( $property->isStatic() ) {
				continue;
			}
			// Needed only below PHP 8.1, where it is the only way to read a
			// private property; from 8.5 it is deprecated, and a restore
			// would log one notice per property of every object it rewrites.
			if ( PHP_VERSION_ID < 80100 ) {
				$property->setAccessible( true );
			}
			if ( method_exists( $property, 'isInitialized' ) && ! $property->isInitialized( $clone ) ) {
				continue;
			}

			$value    = $property->getValue( $clone );
			$replaced = self::recursive_replace( $value, $pairs, $depth + 1 );
			if ( null === $replaced && null !== $value ) {
				return null;
			}
			if ( $replaced === $value ) {
				continue;
			}

			// A readonly property (PHP 8.1+) cannot be written even through
			// reflection once it is initialised; that is the object's own rule
			// and the cell is left alone rather than forced.
			$property->setValue( $clone, $replaced );
		}

		return $clone;
	}

	/**
	 * Whether a value is, or contains, an incomplete class.
	 *
	 * Shallow on purpose: the expensive deep case is caught by the per-property
	 * check inside replace_in_object().
	 *
	 * @param mixed $value Value to inspect.
	 * @return bool
	 */
	private static function holds_incomplete_class( $value ) {
		if ( $value instanceof \__PHP_Incomplete_Class ) {
			return true;
		}
		if ( is_array( $value ) ) {
			foreach ( $value as $item ) {
				if ( $item instanceof \__PHP_Incomplete_Class ) {
					return true;
				}
			}
		}
		return false;
	}

	/**
	 * Apply every pair's needles to a plain string.
	 *
	 * @param string $data  Subject.
	 * @param array  $pairs Prepared pairs.
	 * @return string
	 */
	private static function replace_in_string( $data, array $pairs ) {
		foreach ( $pairs as $pair ) {
			list( $search, $replace ) = self::needles( $pair['from'], $pair['to'] );
			$data                     = str_replace( $search, $replace, $data );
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
	 * This is deliberately narrower than decoding the JSON, replacing inside it
	 * and re-encoding: that rewrites the whole value's byte representation even
	 * where nothing matched, and a restore should change as little as it can.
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

	/**
	 * Just the needle forms for one search string (used by the SQL prefilter).
	 *
	 * @param string $from Search string.
	 * @return array
	 */
	private static function needle_forms( $from ) {
		list( $search ) = self::needles( $from, $from . 'x' );
		return $search;
	}

	/**
	 * Backtick-quote an identifier.
	 *
	 * @param string $name Identifier.
	 * @return string
	 */
	private static function quote( $name ) {
		return '`' . str_replace( '`', '``', (string) $name ) . '`';
	}

	/**
	 * Fresh or resumed internal state.
	 *
	 * @param array $cursor Cursor from a previous return.
	 * @param array $pairs  Prepared pairs.
	 * @return array
	 */
	private static function restore_state( array $cursor, array $pairs ) {
		$state = array(
			'tables'         => array(),
			'table_index'    => 0,
			'tables_scanned' => 0,
			'row_cursor'     => null,
			'row_offset'     => 0,
			'cells'          => 0,
			'cells_failed'   => 0,
			'pairs'          => count( $pairs ),
		);

		foreach ( array( 'table_index', 'tables_scanned', 'row_offset', 'cells', 'cells_failed' ) as $key ) {
			if ( isset( $cursor[ $key ] ) ) {
				$state[ $key ] = (int) $cursor[ $key ];
			}
		}
		if ( isset( $cursor['tables'] ) && is_array( $cursor['tables'] ) ) {
			$state['tables'] = $cursor['tables'];
		}
		if ( isset( $cursor['row_cursor'] ) && null !== $cursor['row_cursor'] ) {
			$state['row_cursor'] = (string) $cursor['row_cursor'];
		}

		return $state;
	}

	/**
	 * Progress figures for the caller's log/UI.
	 *
	 * @param array $state State.
	 * @return array
	 */
	private static function stats( array $state ) {
		return array(
			'tables' => $state['tables_scanned'],
			'cells'  => $state['cells'],
			'of'     => count( $state['tables'] ),
		);
	}

	/**
	 * The report handed back to Restore_Manager.
	 *
	 * @param array $state State.
	 * @param bool  $done  Whether every table was walked.
	 * @return array
	 */
	private static function report( array $state, $done ) {
		return array(
			'done'         => (bool) $done,
			'cursor'       => $state,
			'tables'       => $state['tables_scanned'],
			'cells'        => $state['cells'],
			'cells_failed' => $state['cells_failed'],
			'pairs'        => $state['pairs'],
		);
	}
}
