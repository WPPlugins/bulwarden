<?php
/**
 * Replays a `database.sql` produced by the JG Maintenance backup dumper.
 *
 * The dump writes exactly one statement terminated by ";\n", and escapes all
 * value newlines, so a real ";\n" byte sequence only ever marks a statement
 * boundary. We stream the file and execute statements one at a time via $wpdb
 * (no shell / mysql client needed), keeping memory bounded.
 *
 * Four properties this importer guarantees, each of which was a way a restore
 * could destroy a site and report success:
 *
 * - **Atomicity, per table.** The dump opens every table with
 *   `DROP TABLE IF EXISTS`, so replaying it verbatim means that a failure
 *   halfway through leaves the site with some tables new, some old and some
 *   simply gone — and nothing to go back to. Instead every table is built under
 *   a temporary name and swapped into place with one atomic `RENAME TABLE` once
 *   its rows are all in (see `finalize_table()`). Until that instant the live
 *   table is untouched, so an interrupted restore is a no-op rather than a
 *   half-restored database. Four cases cannot work that way and are detected and
 *   *reported* rather than silently skipped — see `$atomic_skipped`.
 *
 * - **No silent failure.** Every statement's error is counted, the first N are
 *   kept, and three classes of failure abort the run immediately instead of
 *   being collected into an array nobody reads: a first `CREATE TABLE` that
 *   fails (nothing that follows can work), any failure against the options table
 *   (a WordPress site without its options is not a site), and an error count past
 *   `MAX_ERRORS`. Before this, a restore in which every single `CREATE` was
 *   refused for lack of privileges reported `success`.
 *
 * - **Resumability.** `@set_time_limit( 0 )` does not survive php-fpm's
 *   `request_terminate_timeout`, and wp-cron is a loopback HTTP request with the
 *   web server's own timeout on top of it. So the importer is a coroutine: it
 *   reports its byte offset as it goes, stops when the caller says the tick is
 *   over, and can be handed the same cursor to carry on. Because the work in
 *   flight lives in temporary tables, "carry on" is safe at any point.
 *
 * - **Oversized statements are named.** A single row whose hex-encoded blob
 *   exceeds `max_allowed_packet` is rejected by the server. That row used to
 *   vanish with one line in an error array; now it is counted, named, and fatal
 *   when it belongs to the options table.
 *
 * **Triggers and stored routines** ride in `-- BULW-ROUTINE <base64>` comment
 * lines (see `Backup\Database_Dumper::dump_routines()`). A routine body contains
 * a `;` on nearly every line and so cannot travel through the ";\n" framing at
 * all; base64 inside a comment can, and has the additional property that an
 * *older* importer — whose `strip_comments()` drops every `--` line — skips them
 * entirely and behaves exactly as it did before they existed.
 *
 * @package JGMaintenance
 */

namespace JGMaintenance\Restore;

defined( 'ABSPATH' ) || exit;

// phpcs:disable WordPress.DB.DirectDatabaseQuery -- replaying a SQL dump is inherently a set of direct, uncacheable statements; this rule is already excluded project-wide in phpcs.xml.dist.
// phpcs:disable WordPress.DB.PreparedSQL.NotPrepared, WordPress.DB.PreparedSQL.InterpolatedNotPrepared, PluginCheck.Security.DirectDB.UnescapedDBParameter -- restoring a SQL dump means replaying its statements verbatim; table identifiers cannot be bound via $wpdb->prepare(). Everything here is parsed from this site's own encrypted backup, decryptable only with the passphrase configured locally, never from a request.
// phpcs:disable WordPress.Security.EscapeOutput.ExceptionNotEscaped -- same reasoning as `Restore_Manager`: these messages are reported to the hub, never rendered here, and they quote `$wpdb->last_error` verbatim — HTML-escaping a MySQL error turns every table name it names into `&#039;wp_posts&#039;` on the page that is meant to explain the failure.

/**
 * Streams and executes a .sql dump through $wpdb.
 */
class Database_Importer {

	/** Errors after which the run is abandoned rather than pressed on with. */
	const MAX_ERRORS = 50;

	/** How many error strings travel back in the report. */
	const MAX_KEPT_ERRORS = 25;

	/** Read size while scanning for statement boundaries. */
	const READ_CHUNK = 1048576;

	/**
	 * Statements between cursor saves. Each one is an option write, so this is
	 * deliberately coarse — but the *pause* check is not tied to it (see below):
	 * a tick that only noticed its budget every 200 statements would overshoot it
	 * by however long 200 slow inserts take.
	 */
	const PROGRESS_EVERY = 200;

	/** Prefix marking a base64-encoded trigger/routine definition. */
	const ROUTINE_MARK = '-- BULW-ROUTINE ';

	/**
	 * MySQL's identifier limit. A temporary name longer than this cannot exist,
	 * so such a table is restored non-atomically rather than not at all.
	 */
	const MAX_IDENTIFIER = 64;

	const KIND_OTHER        = 0;
	const KIND_DROP_TABLE   = 1;
	const KIND_CREATE_TABLE = 2;
	const KIND_INSERT       = 3;
	const KIND_DROP_VIEW    = 4;
	const KIND_CREATE_VIEW  = 5;
	const KIND_ROUTINE      = 6;

	/**
	 * Execute the dump, or as much of it as this tick has time for.
	 *
	 * @param string $sql_path Path to database.sql.
	 * @param array  $opts     {
	 *     Import options.
	 *
	 *     @type bool     $atomic        Build each table under a temporary name and
	 *                                   swap it in (requires the RENAME privilege).
	 *     @type string   $options_table Name of this install's options table;
	 *                                   failures against it are fatal.
	 *     @type array    $prefix        A `Prefix_Remap` plan. When its `remap` is
	 *                                   set, every table the dump names under the
	 *                                   backup's prefix is replayed under this
	 *                                   install's instead — so `$options_table`
	 *                                   and the temporary names below are the
	 *                                   post-rename names throughout.
	 *     @type array    $cursor        Resumption state from a previous return.
	 *     @type callable $should_pause  Returns true when this tick is out of time.
	 *     @type callable $on_progress   Called with ( array $cursor, array $stats ).
	 *     @type callable $log           Called with one line of plain text.
	 * }
	 * @return array The report, including `done` and `cursor`.
	 * @throws \RuntimeException On an unsurvivable failure, or if the file can't be read.
	 */
	public static function import( $sql_path, array $opts = array() ) {
		global $wpdb;

		$atomic        = ! empty( $opts['atomic'] );
		$options_table = isset( $opts['options_table'] ) ? (string) $opts['options_table'] : '';
		$remap         = isset( $opts['prefix'] ) && is_array( $opts['prefix'] ) ? $opts['prefix'] : array();
		$should_pause  = isset( $opts['should_pause'] ) && is_callable( $opts['should_pause'] ) ? $opts['should_pause'] : null;
		$on_progress   = isset( $opts['on_progress'] ) && is_callable( $opts['on_progress'] ) ? $opts['on_progress'] : null;
		$log           = isset( $opts['log'] ) && is_callable( $opts['log'] ) ? $opts['log'] : null;

		$state = self::restore_state( isset( $opts['cursor'] ) && is_array( $opts['cursor'] ) ? $opts['cursor'] : array(), $atomic );

		$handle = fopen( $sql_path, 'rb' ); // phpcs:ignore WordPress.WP.AlternativeFunctions.file_system_operations_fopen
		if ( ! $handle ) {
			throw new \RuntimeException( 'Cannot open database.sql.' );
		}
		if ( $state['offset'] > 0 && 0 !== fseek( $handle, $state['offset'] ) ) {
			fclose( $handle ); // phpcs:ignore WordPress.WP.AlternativeFunctions.file_system_operations_fclose
			throw new \RuntimeException( 'Cannot resume the database import: the working copy of the dump has changed.' );
		}

		// A restore runs in a background cron request; a printed database error
		// would land in whatever output that request produces, and we read
		// last_error ourselves after every statement.
		$suppress   = $wpdb->suppress_errors( true );
		$max_packet = self::max_allowed_packet();
		if ( $log && $state['offset'] <= 0 ) {
			call_user_func( $log, sprintf( 'Database import: atomic %s, max_allowed_packet %s.', $atomic ? 'on' : 'off', size_format( $max_packet ) ) );
			if ( ! empty( $remap['remap'] ) ) {
				call_user_func( $log, sprintf( 'Renaming the backup\'s tables from "%s" to "%s" as they are replayed; wp-config.php is not touched.', $remap['from'], $remap['to'] ) );
			}
		} elseif ( $log ) {
			call_user_func( $log, sprintf( 'Database import: resuming at byte %d (%d tables already swapped in).', $state['offset'], count( $state['completed'] ) ) );
		}

		// A resumption may have been killed between dropping the live table and
		// renaming its replacement over it. Redo that swap before anything else:
		// it is the one step that is not simply "continue from the offset".
		if ( '' !== (string) $state['pending_finalize'] ) {
			self::finalize_table( $state['pending_finalize'], $state['tmp_prefix'] . $state['pending_finalize'], $state );
		}

		$buffer = '';
		$eof    = false;

		try {
			while ( true ) {
				$pos = strpos( $buffer, ";\n" );

				if ( false === $pos ) {
					if ( $eof ) {
						// Trailing statement with no final newline.
						$tail = rtrim( $buffer, ";\n" );
						if ( '' !== trim( $tail ) ) {
							self::run_statement( $tail, $state, $atomic, $options_table, $max_packet, $log, $remap );
							$state['offset'] += strlen( $buffer );
						}
						break;
					}
					$read = fread( $handle, self::READ_CHUNK ); // phpcs:ignore WordPress.WP.AlternativeFunctions.file_system_operations_fread
					if ( '' === $read || false === $read ) {
						$eof = true;
						continue;
					}
					$buffer .= $read;
					continue;
				}

				$statement = substr( $buffer, 0, $pos );
				$consumed  = $pos + 2;
				$buffer    = substr( $buffer, $consumed );

				self::run_statement( $statement, $state, $atomic, $options_table, $max_packet, $log, $remap );
				$state['offset'] += $consumed;

				if ( $on_progress && 0 === $state['attempted'] % self::PROGRESS_EVERY ) {
					call_user_func( $on_progress, self::export_state( $state ), self::stats( $state ) );
				}

				// Asked after every statement, not every PROGRESS_EVERY: the
				// predicate is a subtraction against microtime(), which costs
				// nothing next to the query just executed, and the granularity
				// is the difference between honouring the tick budget and
				// overrunning it by 200 slow inserts.
				if ( $should_pause && call_user_func( $should_pause ) ) {
					// Paused, not finished. The tables in flight are temporary,
					// so there is nothing half-written that a visitor could see.
					if ( $on_progress ) {
						call_user_func( $on_progress, self::export_state( $state ), self::stats( $state ) );
					}
					if ( $log ) {
						call_user_func( $log, sprintf( 'Database import: pausing at byte %d after %d statements; will resume.', $state['offset'], $state['attempted'] ) );
					}
					return self::report( $state, false );
				}
			}

			// The last table in the dump has no successor to trigger its swap.
			self::switch_table( '', $state, $atomic, $log );
		} finally {
			fclose( $handle ); // phpcs:ignore WordPress.WP.AlternativeFunctions.file_system_operations_fclose
			$wpdb->suppress_errors( $suppress );
		}

		if ( $log ) {
			call_user_func(
				$log,
				sprintf(
					'Database import finished: %d statements, %d tables, %d views, %d routines, %d failed.',
					$state['statements'],
					$state['tables_created'],
					$state['views'],
					$state['routines'],
					$state['failed']
				)
			);
		}

		return self::report( $state, true );
	}

	/**
	 * Fresh or resumed internal state.
	 *
	 * @param array $cursor Cursor from a previous return (possibly empty).
	 * @param bool  $atomic Whether atomic mode was requested.
	 * @return array
	 */
	private static function restore_state( array $cursor, $atomic ) {
		$state = array(
			'offset'           => 0,
			'attempted'        => 0,
			'statements'       => 0,
			'failed'           => 0,
			'tables_created'   => 0,
			'views'            => 0,
			'routines'         => 0,
			'routines_failed'  => 0,
			'oversized'        => 0,
			'errors'           => array(),
			'errors_dropped'   => 0,
			'tmp_prefix'       => '',
			'current_table'    => '',
			'current_atomic'   => false,
			'pending_finalize' => '',
			'completed'        => array(),
			'atomic_skipped'   => array(),
			'atomic'           => (bool) $atomic,
			'remapped'         => 0,
			'remap_from'       => array(),
		);

		foreach ( array( 'offset', 'attempted', 'statements', 'failed', 'tables_created', 'views', 'routines', 'routines_failed', 'oversized', 'errors_dropped', 'remapped' ) as $key ) {
			if ( isset( $cursor[ $key ] ) ) {
				$state[ $key ] = (int) $cursor[ $key ];
			}
		}
		foreach ( array( 'tmp_prefix', 'current_table', 'pending_finalize' ) as $key ) {
			if ( isset( $cursor[ $key ] ) ) {
				$state[ $key ] = (string) $cursor[ $key ];
			}
		}
		foreach ( array( 'errors', 'completed', 'atomic_skipped', 'remap_from' ) as $key ) {
			if ( isset( $cursor[ $key ] ) && is_array( $cursor[ $key ] ) ) {
				$state[ $key ] = $cursor[ $key ];
			}
		}
		if ( isset( $cursor['current_atomic'] ) ) {
			$state['current_atomic'] = (bool) $cursor['current_atomic'];
		}

		if ( $atomic && '' === $state['tmp_prefix'] ) {
			// Short on purpose: the temporary name has to fit inside MySQL's
			// 64-character identifier limit alongside the original table name.
			$state['tmp_prefix'] = 'bw' . strtolower( wp_generate_password( 6, false, false ) ) . '_';
		}

		return $state;
	}

	/**
	 * The resumption cursor, small enough to live in an option.
	 *
	 * @param array $state Internal state.
	 * @return array
	 */
	private static function export_state( array $state ) {
		return $state;
	}

	/**
	 * Progress figures for the caller's log/UI.
	 *
	 * @param array $state Internal state.
	 * @return array
	 */
	private static function stats( array $state ) {
		return array(
			'offset'     => $state['offset'],
			'statements' => $state['statements'],
			'tables'     => $state['tables_created'],
			'failed'     => $state['failed'],
		);
	}

	/**
	 * The report handed back to Restore_Manager.
	 *
	 * @param array $state Internal state.
	 * @param bool  $done  Whether the dump was replayed to the end.
	 * @return array
	 */
	private static function report( array $state, $done ) {
		return array(
			'done'             => (bool) $done,
			'cursor'           => self::export_state( $state ),
			'offset'           => $state['offset'],
			'statements'       => $state['statements'],
			'attempted'        => $state['attempted'],
			'failed'           => $state['failed'],
			'tables'           => $state['tables_created'],
			'views'            => $state['views'],
			'routines'         => $state['routines'],
			'routines_failed'  => $state['routines_failed'],
			'oversized'        => $state['oversized'],
			'errors'           => array_values( $state['errors'] ),
			'errors_truncated' => $state['errors_dropped'] > 0,
			'atomic'           => (bool) $state['atomic'],
			'atomic_skipped'   => $state['atomic_skipped'],
			'remapped'         => $state['remapped'],
		);
	}

	/**
	 * Classify, rewrite and execute one statement.
	 *
	 * @param string   $raw           Statement as read from the dump.
	 * @param array    $state         Internal state, by reference.
	 * @param bool     $atomic        Whether atomic mode is on.
	 * @param string   $options_table This install's options table.
	 * @param int      $max_packet    Server's max_allowed_packet.
	 * @param callable $log           Logger, or null.
	 * @param array    $remap         Prefix plan (see Prefix_Remap), or empty.
	 * @throws \RuntimeException On an unsurvivable failure.
	 */
	private static function run_statement( $raw, array &$state, $atomic, $options_table, $max_packet, $log, array $remap = array() ) {
		$routine = self::routine_from_comment( $raw );
		if ( null !== $routine ) {
			// Routines and triggers reference the real table names, so they can
			// only be created after every table has been swapped into place —
			// which the dump guarantees by emitting them last.
			self::switch_table( '', $state, $atomic, $log );
			// A trigger names the table it hangs off and a procedure body names
			// whatever it touches, so a renamed table has to be renamed here too.
			// Only the backquoted spellings can be: a body referring to a table
			// unquoted is beyond reach, which is why `routines_failed` exists.
			if ( ! empty( $remap['remap'] ) ) {
				$routine = Prefix_Remap::map_all( $remap, $routine );
			}
			self::execute( $routine, self::KIND_ROUTINE, '', $state, $options_table, $max_packet, $log );
			return;
		}

		$statement = self::strip_comments( $raw );
		if ( '' === trim( $statement ) ) {
			return;
		}

		$kind  = self::classify( $statement );
		$table = self::target_identifier( $statement, $kind );

		if ( ! empty( $remap['remap'] ) ) {
			// Done first, so everything below — the atomic temporary name, the
			// options-table guard, the report — sees the name this site will
			// actually carry, and nothing downstream has to know a rename
			// happened at all.
			$mapped = Prefix_Remap::map( $remap, $table );
			if ( self::KIND_CREATE_TABLE === $kind ) {
				self::note_remap( $table, $mapped, $state, $remap );
			}
			$statement = self::remap_statement( $statement, $kind, $table, $mapped, $remap );
			$table     = $mapped;
		}

		// A view is never built under a temporary name: it holds no rows, it is
		// cheap to recreate, and its definition names the real tables.
		if ( self::KIND_CREATE_VIEW === $kind || self::KIND_DROP_VIEW === $kind ) {
			self::switch_table( '', $state, $atomic, $log );
			self::execute( $statement, $kind, $table, $state, $options_table, $max_packet, $log );
			return;
		}

		if ( self::KIND_DROP_TABLE === $kind || self::KIND_CREATE_TABLE === $kind || self::KIND_INSERT === $kind ) {
			if ( '' === $table ) {
				// Shape we do not recognise: replay it untouched rather than
				// guess at a rewrite.
				self::execute( $statement, $kind, '', $state, $options_table, $max_packet, $log );
				return;
			}

			if ( $table !== $state['current_table'] ) {
				self::switch_table( $table, $state, $atomic, $log );
			}

			if ( self::KIND_CREATE_TABLE === $kind && $state['current_atomic'] && self::has_constraint( $statement ) ) {
				// InnoDB foreign-key constraint names are unique per database,
				// so a temporary copy carrying the same named constraint as the
				// live table cannot be created at all. Fall back for this table:
				// drop the live one now and build in place.
				self::demote_table( $table, 'foreign key constraints', $state, $log );
			}

			if ( $state['current_atomic'] ) {
				$statement = self::rewrite_identifier( $statement, $table, $state['tmp_prefix'] . $table );
			}

			self::execute( $statement, $kind, $table, $state, $options_table, $max_packet, $log );
			return;
		}

		self::execute( $statement, $kind, '', $state, $options_table, $max_packet, $log );
	}

	/**
	 * One statement, with the backup's prefix swapped for this install's.
	 *
	 * Three shapes, deliberately handled differently. A view's statement is
	 * mapped token by token, because its definition names the tables it reads
	 * as well as the view itself. A table statement has exactly one identifier
	 * worth touching and it is the first token, so it is rewritten by position —
	 * never token by token, because an `INSERT`'s values are arbitrary site data
	 * and a backquote inside a post could otherwise be read as an identifier.
	 * A `CREATE TABLE` additionally names the tables its foreign keys point at,
	 * which have been renamed along with everything else.
	 *
	 * @param string $statement SQL.
	 * @param int    $kind      One of the KIND_* constants.
	 * @param string $from      Table name as the dump carries it.
	 * @param string $to        Table name this install will carry.
	 * @param array  $remap     Prefix plan.
	 * @return string
	 * @throws \RuntimeException When the renamed table cannot exist.
	 */
	private static function remap_statement( $statement, $kind, $from, $to, array $remap ) {
		if ( self::KIND_CREATE_VIEW === $kind || self::KIND_DROP_VIEW === $kind ) {
			return Prefix_Remap::map_all( $remap, $statement );
		}

		if ( '' !== $from && $from !== $to ) {
			if ( strlen( $to ) > self::MAX_IDENTIFIER ) {
				// Only reachable when this site's prefix is the longer one. The
				// table cannot be created under the new name at all, so say which
				// one and stop rather than fail every statement that follows.
				throw new \RuntimeException(
					sprintf(
						'Renaming "%1$s" onto this site would produce "%2$s", which is longer than the %3$d characters MySQL allows for a table name, so the restore was stopped. Restore this backup onto an install whose $table_prefix is no longer than "%4$s".',
						$from,
						$to,
						self::MAX_IDENTIFIER,
						isset( $remap['from'] ) ? $remap['from'] : ''
					)
				);
			}
			$statement = self::rewrite_identifier( $statement, $from, $to );
		}

		if ( self::KIND_CREATE_TABLE === $kind && self::has_constraint( $statement ) ) {
			$statement = self::remap_references( $statement, $remap );
		}

		return $statement;
	}

	/**
	 * The tables a `CREATE TABLE`'s foreign keys point at, mapped.
	 *
	 * @param string $statement SQL.
	 * @param array  $remap     Prefix plan.
	 * @return string
	 */
	private static function remap_references( $statement, array $remap ) {
		return (string) preg_replace_callback(
			'/\bREFERENCES\s+`((?:[^`]|``)+)`/i',
			static function ( $m ) use ( $remap ) {
				$name = str_replace( '``', '`', $m[1] );
				return 'REFERENCES `' . str_replace( '`', '``', Prefix_Remap::map( $remap, $name ) ) . '`';
			},
			(string) $statement
		);
	}

	/**
	 * Record which of the dump's tables became which, and refuse a collision.
	 *
	 * A dump carries every table in the database it was made from, which on
	 * cheap shared hosting is routinely two WordPress installs. If the second
	 * one's prefix happens to be the prefix this site uses, renaming the first
	 * onto it would make two different tables claim one name and the later
	 * `CREATE` would silently replace the earlier table's data. Nothing about
	 * that is recoverable afterwards, so it is fatal at the moment it is
	 * noticed — before the second table's own rows have been written.
	 *
	 * @param string $from  Table name as the dump carries it.
	 * @param string $to    Table name this install will carry.
	 * @param array  $state Internal state, by reference.
	 * @param array  $remap Prefix plan.
	 * @throws \RuntimeException When two of the dump's tables map onto one name.
	 */
	private static function note_remap( $from, $to, array &$state, array $remap ) {
		if ( '' === $to ) {
			return;
		}

		if ( isset( $state['remap_from'][ $to ] ) && $state['remap_from'][ $to ] !== $from ) {
			throw new \RuntimeException(
				sprintf(
					'Renaming this backup would give two of its tables the same name: "%1$s" and "%2$s" would both become "%3$s". The backup was made from a database holding more than one WordPress install, so the restore was stopped. Restore it onto an install whose $table_prefix is already "%4$s".',
					$state['remap_from'][ $to ],
					$from,
					$to,
					isset( $remap['from'] ) ? $remap['from'] : ''
				)
			);
		}

		$state['remap_from'][ $to ] = $from;
		if ( $from !== $to ) {
			++$state['remapped'];
		}
	}

	/**
	 * Move on to a different table (or to none), swapping the previous table's
	 * temporary copy into place first.
	 *
	 * @param string   $table  Table now being restored ('' when leaving the table section).
	 * @param array    $state  Internal state, by reference.
	 * @param bool     $atomic Whether atomic mode is on.
	 * @param callable $log    Logger, or null.
	 * @throws \RuntimeException When a swap fails.
	 */
	private static function switch_table( $table, array &$state, $atomic, $log ) {
		$previous = (string) $state['current_table'];

		if ( '' !== $previous && ! empty( $state['current_atomic'] ) ) {
			self::finalize_table( $previous, $state['tmp_prefix'] . $previous, $state );
		}

		$state['current_table'] = (string) $table;
		if ( '' === $table ) {
			$state['current_atomic'] = false;
			return;
		}

		$state['current_atomic'] = false;
		if ( ! $atomic ) {
			return;
		}

		if ( strlen( $state['tmp_prefix'] . $table ) > self::MAX_IDENTIFIER ) {
			$state['atomic_skipped'][ $table ] = 'table name too long for a temporary copy';
			if ( $log ) {
				call_user_func( $log, sprintf( 'Table %s: restored in place (name too long for a temporary copy).', $table ) );
			}
			return;
		}

		$state['current_atomic'] = true;
	}

	/**
	 * Give up atomicity for one table: drop the live table now, so the CREATE
	 * that follows builds in place under the real name.
	 *
	 * @param string   $table  Table name.
	 * @param string   $reason Why (goes into the report).
	 * @param array    $state  Internal state, by reference.
	 * @param callable $log    Logger, or null.
	 */
	private static function demote_table( $table, $reason, array &$state, $log ) {
		global $wpdb;

		$state['current_atomic']           = false;
		$state['atomic_skipped'][ $table ] = $reason;

		$wpdb->query( 'DROP TABLE IF EXISTS ' . self::quote( $table ) );
		if ( $log ) {
			call_user_func( $log, sprintf( 'Table %s: restored in place (%s).', $table, $reason ) );
		}
	}

	/**
	 * Swap a finished temporary table over the live one.
	 *
	 * The two renames travel in a single `RENAME TABLE`, which MySQL applies
	 * atomically: there is no instant at which the site's table is missing. Doing
	 * it as `DROP` then `RENAME` — the obvious way — has a window in which a
	 * failure leaves no table at all, which is the failure this whole mechanism
	 * exists to prevent.
	 *
	 * Idempotent: if the temporary table is already gone the swap has happened,
	 * which is what makes it safe to redo after a kill.
	 *
	 * @param string $table Real table name.
	 * @param string $tmp   Temporary table name.
	 * @param array  $state Internal state, by reference.
	 * @throws \RuntimeException When the swap fails.
	 */
	private static function finalize_table( $table, $tmp, array &$state ) {
		global $wpdb;

		$state['pending_finalize'] = $table;

		if ( ! self::table_exists( $tmp ) ) {
			// Already swapped in (a redo after a kill), or never created because
			// its CREATE failed — either way there is nothing to move.
			$state['pending_finalize'] = '';
			return;
		}

		$retired = $tmp . '_old';
		$wpdb->query( 'DROP TABLE IF EXISTS ' . self::quote( $retired ) );

		if ( self::table_exists( $table ) ) {
			$wpdb->query(
				'RENAME TABLE ' . self::quote( $table ) . ' TO ' . self::quote( $retired )
				. ', ' . self::quote( $tmp ) . ' TO ' . self::quote( $table )
			);
		} else {
			$wpdb->query( 'RENAME TABLE ' . self::quote( $tmp ) . ' TO ' . self::quote( $table ) );
		}

		if ( '' !== (string) $wpdb->last_error ) {
			throw new \RuntimeException(
				sprintf(
					'Could not put the restored copy of %s in place (%s). The site\'s own table has been left untouched.',
					$table,
					$wpdb->last_error
				)
			);
		}

		$wpdb->query( 'DROP TABLE IF EXISTS ' . self::quote( $retired ) );

		$state['completed'][]      = $table;
		$state['pending_finalize'] = '';
	}

	/**
	 * Execute one statement and account for the outcome.
	 *
	 * @param string   $statement     SQL to run.
	 * @param int      $kind          One of the KIND_* constants.
	 * @param string   $table         Table the statement targets, if known.
	 * @param array    $state         Internal state, by reference.
	 * @param string   $options_table This install's options table.
	 * @param int      $max_packet    Server's max_allowed_packet.
	 * @param callable $log           Logger, or null.
	 * @throws \RuntimeException On an unsurvivable failure.
	 */
	private static function execute( $statement, $kind, $table, array &$state, $options_table, $max_packet, $log ) {
		global $wpdb;

		++$state['attempted'];

		$is_options = '' !== $options_table && $table === $options_table;

		if ( $max_packet > 0 && strlen( $statement ) > $max_packet ) {
			++$state['oversized'];
			$message = sprintf(
				'A single statement for %s is %s, larger than this server\'s max_allowed_packet of %s, so that row could not be restored.',
				'' !== $table ? $table : 'the database',
				size_format( strlen( $statement ) ),
				size_format( $max_packet )
			);
			self::record_error( $message, $state );
			if ( $log ) {
				call_user_func( $log, $message );
			}
			if ( $is_options ) {
				throw new \RuntimeException( $message );
			}
			self::check_budget( $state );
			return;
		}

		$wpdb->query( $statement );
		$error = (string) $wpdb->last_error;

		if ( '' === $error ) {
			++$state['statements'];
			if ( self::KIND_CREATE_TABLE === $kind ) {
				++$state['tables_created'];
			} elseif ( self::KIND_CREATE_VIEW === $kind ) {
				++$state['views'];
			} elseif ( self::KIND_ROUTINE === $kind ) {
				++$state['routines'];
			}
			return;
		}

		// A trigger or routine that will not create is a real loss, but it is
		// not a reason to abandon a database that is otherwise back: they are
		// reported and stepped over.
		if ( self::KIND_ROUTINE === $kind ) {
			++$state['routines_failed'];
			self::record_error( 'Trigger or routine could not be created: ' . $error, $state );
			if ( $log ) {
				call_user_func( $log, 'Trigger or routine could not be created: ' . $error );
			}
			return;
		}

		++$state['failed'];
		self::record_error( $error . ' — while running: ' . self::excerpt( $statement ), $state );
		if ( $log ) {
			call_user_func( $log, sprintf( 'SQL error (%s): %s', '' !== $table ? $table : 'session', $error ) );
		}

		// The three unsurvivable cases. Everything after a failed first CREATE
		// is a consequence of it, and a site without its options table is not a
		// site — pressing on would report a success nobody can use.
		if ( self::KIND_CREATE_TABLE === $kind && 0 === $state['tables_created'] ) {
			throw new \RuntimeException(
				'The first table could not be created, so the restore was stopped before it could do any damage: ' . $error
			);
		}
		if ( $is_options ) {
			throw new \RuntimeException(
				'The options table could not be restored, which would leave the site unusable, so the restore was stopped: ' . $error
			);
		}

		self::check_budget( $state );
	}

	/**
	 * Abort once the error budget is spent.
	 *
	 * @param array $state Internal state.
	 * @throws \RuntimeException When too many statements have failed.
	 */
	private static function check_budget( array $state ) {
		$total = $state['failed'] + $state['oversized'];
		if ( $total >= self::MAX_ERRORS ) {
			throw new \RuntimeException(
				sprintf( 'The restore was stopped after %d database errors — the backup and this server do not agree enough for the restore to be trusted.', $total )
			);
		}
	}

	/**
	 * Keep an error string, bounded.
	 *
	 * @param string $message Error text.
	 * @param array  $state   Internal state, by reference.
	 */
	private static function record_error( $message, array &$state ) {
		if ( count( $state['errors'] ) < self::MAX_KEPT_ERRORS ) {
			$state['errors'][] = (string) $message;
			return;
		}
		++$state['errors_dropped'];
	}

	/**
	 * A short, log-safe excerpt of a statement.
	 *
	 * @param string $statement SQL.
	 * @return string
	 */
	private static function excerpt( $statement ) {
		$flat = preg_replace( '/\s+/', ' ', trim( $statement ) );
		return strlen( $flat ) > 160 ? substr( $flat, 0, 160 ) . ' …' : $flat;
	}

	/**
	 * The server's `max_allowed_packet`, or 0 when it cannot be read (in which
	 * case no statement is pre-judged — a guessed limit that is too low would
	 * drop rows the server would have accepted).
	 *
	 * @return int
	 */
	private static function max_allowed_packet() {
		global $wpdb;

		$value = $wpdb->get_var( 'SELECT @@max_allowed_packet' );
		return ( is_numeric( $value ) && (int) $value > 0 ) ? (int) $value : 0;
	}

	/**
	 * Whether a table (or view) exists.
	 *
	 * @param string $table Table name.
	 * @return bool
	 */
	private static function table_exists( $table ) {
		global $wpdb;

		$found = $wpdb->get_var( $wpdb->prepare( 'SHOW TABLES LIKE %s', self::esc_like( $table ) ) );
		return (string) $found === (string) $table;
	}

	/**
	 * Escape a table name for use as a LIKE pattern.
	 *
	 * @param string $value Table name.
	 * @return string
	 */
	private static function esc_like( $value ) {
		global $wpdb;

		return method_exists( $wpdb, 'esc_like' ) ? $wpdb->esc_like( $value ) : addcslashes( $value, '_%\\' );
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
	 * What kind of statement this is.
	 *
	 * Only the shapes our own dumper emits are recognised; anything else is
	 * replayed untouched, which is what the importer did with everything before
	 * atomic restores needed it to know the difference.
	 *
	 * @param string $statement SQL.
	 * @return int One of the KIND_* constants.
	 */
	public static function classify( $statement ) {
		$head = ltrim( $statement );

		if ( preg_match( '/^DROP\s+TABLE\b/i', $head ) ) {
			return self::KIND_DROP_TABLE;
		}
		if ( preg_match( '/^CREATE\s+(TEMPORARY\s+)?TABLE\b/i', $head ) ) {
			return self::KIND_CREATE_TABLE;
		}
		if ( preg_match( '/^INSERT\s+(IGNORE\s+)?INTO\b/i', $head ) ) {
			return self::KIND_INSERT;
		}
		if ( preg_match( '/^DROP\s+VIEW\b/i', $head ) ) {
			return self::KIND_DROP_VIEW;
		}
		if ( preg_match( '/^CREATE\b.{0,200}?\bVIEW\b/is', $head ) ) {
			return self::KIND_CREATE_VIEW;
		}
		return self::KIND_OTHER;
	}

	/**
	 * The backquoted identifier a table statement targets.
	 *
	 * Safe to do by pattern because the input is our own dumper's output, where
	 * the target is always the first backquoted token: `DROP TABLE IF EXISTS
	 * \`x\``, `CREATE TABLE \`x\` (`, `INSERT INTO \`x\` (`.
	 *
	 * @param string $statement SQL.
	 * @param int    $kind      One of the KIND_* constants.
	 * @return string Empty string when the shape is not recognised.
	 */
	public static function target_identifier( $statement, $kind ) {
		if ( ! in_array( $kind, array( self::KIND_DROP_TABLE, self::KIND_CREATE_TABLE, self::KIND_INSERT, self::KIND_DROP_VIEW, self::KIND_CREATE_VIEW ), true ) ) {
			return '';
		}
		if ( ! preg_match( '/`((?:[^`]|``)+)`/', $statement, $m ) ) {
			return '';
		}
		return str_replace( '``', '`', $m[1] );
	}

	/**
	 * Replace the first occurrence of one backquoted identifier with another.
	 *
	 * @param string $statement SQL.
	 * @param string $from      Identifier as it appears.
	 * @param string $to        Replacement identifier.
	 * @return string
	 */
	public static function rewrite_identifier( $statement, $from, $to ) {
		$needle = self::quote( $from );
		$pos    = strpos( $statement, $needle );
		if ( false === $pos ) {
			return $statement;
		}
		return substr_replace( $statement, self::quote( $to ), $pos, strlen( $needle ) );
	}

	/**
	 * Whether a `CREATE TABLE` declares a foreign key.
	 *
	 * @param string $statement SQL.
	 * @return bool
	 */
	public static function has_constraint( $statement ) {
		return 1 === preg_match( '/\bFOREIGN\s+KEY\b/i', $statement );
	}

	/**
	 * Decode a `-- BULW-ROUTINE <base64>` line, or null if this is not one.
	 *
	 * @param string $raw Statement as read (comments not yet stripped).
	 * @return string|null The routine's DDL.
	 */
	public static function routine_from_comment( $raw ) {
		// Scanned line by line rather than only at the head of the chunk: the
		// dumper writes a human-readable `-- Routine: <name>` label above the
		// payload, and neither line is `;`-terminated, so both can arrive in one
		// chunk.
		$encoded = null;
		foreach ( explode( "\n", (string) $raw ) as $candidate ) {
			$candidate = ltrim( $candidate );
			if ( 0 === strpos( $candidate, self::ROUTINE_MARK ) ) {
				$encoded = substr( $candidate, strlen( self::ROUTINE_MARK ) );
				break;
			}
		}
		if ( null === $encoded ) {
			return null;
		}

		$encoded = trim( $encoded );
		// phpcs:ignore WordPress.PHP.DiscouragedPHPFunctions.obfuscation_base64_decode -- this is the dump's own routine payload, base64 precisely so a body full of semicolons survives the ";\n" statement framing; the strict flag rejects anything that is not base64 and the result is executed as SQL, never as PHP.
		$decoded = base64_decode( $encoded, true );
		if ( false === $decoded || '' === trim( (string) $decoded ) ) {
			return null;
		}
		return (string) $decoded;
	}

	/**
	 * Drop full-line `-- ` comments from a statement.
	 *
	 * @param string $statement Raw statement (may carry leading comment lines).
	 * @return string
	 */
	private static function strip_comments( $statement ) {
		$lines = explode( "\n", $statement );
		$kept  = array();
		foreach ( $lines as $line ) {
			if ( 0 === strpos( ltrim( $line ), '--' ) ) {
				continue;
			}
			$kept[] = $line;
		}
		return implode( "\n", $kept );
	}
}
