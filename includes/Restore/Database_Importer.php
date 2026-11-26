<?php
/**
 * Streams and executes a .sql dump through $wpdb.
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
 *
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
 * - **Resumability, exactly once.** `@set_time_limit( 0 )` does not survive
 *   php-fpm's `request_terminate_timeout`, and wp-cron is a loopback HTTP
 *   request with the web server's own timeout on top of it. So the importer is a
 *   coroutine: it reports its byte offset as it goes, stops when the caller says
 *   the tick is over, and can be handed the same cursor to carry on. **The rows
 *   and the cursor are committed together** (1.27.0): every batch of statements
 *   runs inside one transaction whose last act is the cursor save, so a process
 *   killed mid-batch loses the batch *and* the cursor that would have claimed
 *   it, and the next tick replays exactly what the database does not hold. Before
 *   this each INSERT auto-committed on its own while the cursor was saved every
 *   200 of them, so a kill between two saves meant up to 200 rows replayed onto
 *   a table that already held them — duplicate-key errors, fifty of which abort
 *   the run. Anything DDL commits implicitly in MySQL, so a checkpoint is forced
 *   before every `DROP`/`CREATE` and before every table switch, which keeps the
 *   cursor ahead of anything that cannot be rolled back; the DDL itself is
 *   replay-safe (`DROP … IF EXISTS`, an idempotent swap). A table that does not
 *   support transactions (MyISAM) can still keep rows a kill left behind, which
 *   is what `replaying` is for: a resume from a cursor that was not a clean pause
 *   skips duplicate-key errors on the one table that was in flight, and counts
 *   them as `replayed` rather than as failures. Everything after that table's
 *   swap is unaffected.
 *
 * - **Oversized statements are named, and split first when they can be.** A
 *   single row whose hex-encoded blob exceeds `max_allowed_packet` is rejected by
 *   the server. That row used to vanish with one line in an error array; now it
 *   is counted, named, and fatal when it belongs to the options table. A
 *   multi-row INSERT (1.27.0, see `Backup\Database_Dumper::write_rows()`) over
 *   the limit is first split into pieces that fit, so a target server with a
 *   smaller packet than the dump was written for loses nothing.
 *
 * **Multi-row INSERTs are also retried one row at a time when they fail**, so
 * the loss stays one row and the error budget keeps counting rows, exactly as
 * it did when the dump carried one row per statement. `split_insert()` is safe
 * on our own dumper's output — every value is `NULL`, a `0x…` literal or a
 * single-quoted string with backslash escapes — and refuses (returns null) on
 * anything it cannot parse, in which case the whole statement is handled as one.
 *
 * **Session settings survive a resumption.** `SET NAMES`, `NO_AUTO_VALUE_ON_ZERO`
 * and `FOREIGN_KEY_CHECKS=0` sit in the first bytes of the dump, and a resumed
 * tick starts from a byte offset well past them — on a fresh connection, in a
 * fresh process. They are remembered in the cursor (`session`) and replayed at
 * the top of every resumed tick, or a row whose primary key is 0 would be
 * renumbered on tick two and a foreign key would refuse a table restored in
 * place before the table it points at.
 *
 * **The options table is special, and the caller is told the moment it is
 * swapped in** (`on_options_table`). Every option row this site had — the
 * restore's own status row, the cron array carrying its resumption events, the
 * transient wp-cron uses as its lock, the pairing credentials — is gone at that
 * instant, replaced by the backup's. `Restore_Manager` uses the callback to put
 * back what the restore needs to *continue* (`Restore_Status::after_options_swap()`)
 * and what the hub needs to *reach the site* (`Identity::reapply()`), while it
 * is still the same tick.
 *
 * **Triggers and stored routines** ride in `-- BULW-ROUTINE <base64>` comment
 * lines (see `Backup\Database_Dumper::dump_routines()`). A routine body contains
 * a `;` on nearly every line and so cannot travel through the ";\n" framing at
 * all; base64 inside a comment can, and has the additional property that an
 * *older* importer — whose `strip_comments()` drops every `--` line — skips them
 * entirely and behaves exactly as it did before they existed.
 */
class Database_Importer {

	/** Errors after which the run is abandoned rather than pressed on with. */
	const MAX_ERRORS = 50;

	/** How many error strings travel back in the report. */
	const MAX_KEPT_ERRORS = 25;

	/** Read size while scanning for statement boundaries. */
	const READ_CHUNK = 1048576;

	/**
	 * Statements between checkpoints (a cursor save followed by a COMMIT). Each
	 * one is an option write, so this is deliberately coarse — but the *pause*
	 * check is not tied to it (see below): a tick that only noticed its budget
	 * every 200 statements would overshoot it by however long 200 slow inserts
	 * take.
	 */
	const PROGRESS_EVERY = 200;

	/**
	 * Bytes of dump replayed between checkpoints, whichever of the two limits
	 * comes first. A statement can carry hundreds of rows since 1.27.0, so 200
	 * of them could be a hundred megabytes in one transaction; this keeps a
	 * transaction to a size InnoDB's redo and undo logs take in their stride.
	 */
	const PROGRESS_BYTES = 8388608;

	/** Most session statements remembered for replay on a resumed tick. */
	const MAX_SESSION_STATEMENTS = 16;

	/** Prefix marking a base64-encoded trigger/routine definition. */
	const ROUTINE_MARK = '-- BULW-ROUTINE ';

	/**
	 * MySQL's identifier limit. A temporary name longer than this cannot exist,
	 * so such a table is restored non-atomically rather than not at all.
	 */
	const MAX_IDENTIFIER = 64;

	/**
	 * What the live table is renamed to while the swap happens.
	 *
	 * Named rather than written twice, because an atomic swap needs **two**
	 * derived names to fit inside `MAX_IDENTIFIER` and the guard only knew about
	 * one of them: `switch_table()` checked `<tmp><table>` while
	 * `finalize_table()` also builds `<tmp><table>_old`, four characters longer.
	 * A table whose name was 52–55 characters therefore passed the guard, was
	 * built under its temporary name, and then failed `RENAME TABLE` with
	 * "Incorrect table name" — which throws, so the whole restore aborted with
	 * some tables already swapped in and the rest not. That is precisely the
	 * "some tables new, some old" state this atomicity exists to prevent,
	 * reached through the guard's blind spot.
	 *
	 * On a site with WordPress' default `wp_` that needs a 49-character table
	 * name, which is rare; on one whose `$table_prefix` is eight to eleven
	 * characters — `wp_shop1_` is nine — WooCommerce's own
	 * `woocommerce_downloadable_product_permissions` lands in the band, and
	 * every restore of that site failed partway through.
	 */
	const RETIRED_SUFFIX = '_old';

	const KIND_OTHER        = 0;
	const KIND_DROP_TABLE   = 1;
	const KIND_CREATE_TABLE = 2;
	const KIND_INSERT       = 3;
	const KIND_DROP_VIEW    = 4;
	const KIND_CREATE_VIEW  = 5;
	const KIND_ROUTINE      = 6;

	/**
	 * Transaction bookkeeping for the tick in progress. Runtime state, never
	 * part of the cursor: a transaction does not outlive the process.
	 *
	 * @var array
	 */
	private static $txn = array();

	/**
	 * The state as of the last durable checkpoint — what the database can be
	 * relied on to hold. A lost connection rewinds to it.
	 *
	 * @var array|null
	 */
	private static $committed = null;

	/**
	 * Execute the dump, or as much of it as this tick has time for.
	 *
	 * @param string $sql_path Path to database.sql.
	 * @param array  $opts     {
	 *     Import options.
	 *
	 *     @type bool     $atomic           Build each table under a temporary name
	 *                                      and swap it in (requires the RENAME privilege).
	 *     @type string   $options_table    Name of this install's options table;
	 *                                      failures against it are fatal.
	 *     @type array    $prefix           A `Prefix_Remap` plan. When its `remap` is
	 *                                      set, every table the dump names under the
	 *                                      backup's prefix is replayed under this
	 *                                      install's instead — so `$options_table`
	 *                                      and the temporary names below are the
	 *                                      post-rename names throughout.
	 *     @type array    $cursor           Resumption state from a previous return.
	 *     @type callable $should_pause     Returns true when this tick is out of time.
	 *     @type callable $on_progress      Called with ( array $cursor, array $stats )
	 *                                      at every checkpoint, *inside* the batch's
	 *                                      transaction, so the cursor commits with
	 *                                      the rows it describes.
	 *     @type callable $on_options_table Called once the restored options table
	 *                                      is the live one — every option row this
	 *                                      site had is gone at that moment.
	 *     @type callable $log              Called with one line of plain text.
	 * }
	 * @return array The report, including `done` and `cursor`.
	 * @throws \RuntimeException On an unsurvivable failure, or if the file can't be read.
	 */
	public static function import( $sql_path, array $opts = array() ) {
		global $wpdb;

		$cursor = isset( $opts['cursor'] ) && is_array( $opts['cursor'] ) ? $opts['cursor'] : array();
		$ctx    = array(
			'atomic'        => ! empty( $opts['atomic'] ),
			'options_table' => isset( $opts['options_table'] ) ? (string) $opts['options_table'] : '',
			'remap'         => isset( $opts['prefix'] ) && is_array( $opts['prefix'] ) ? $opts['prefix'] : array(),
			'on_progress'   => isset( $opts['on_progress'] ) && is_callable( $opts['on_progress'] ) ? $opts['on_progress'] : null,
			'on_options'    => isset( $opts['on_options_table'] ) && is_callable( $opts['on_options_table'] ) ? $opts['on_options_table'] : null,
			'log'           => isset( $opts['log'] ) && is_callable( $opts['log'] ) ? $opts['log'] : null,
			'max_packet'    => 0,
		);

		$should_pause = isset( $opts['should_pause'] ) && is_callable( $opts['should_pause'] ) ? $opts['should_pause'] : null;
		$log          = $ctx['log'];

		$state = self::restore_state( $cursor, $ctx['atomic'] );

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
		$suppress          = $wpdb->suppress_errors( true );
		$ctx['max_packet'] = self::max_allowed_packet();

		self::$txn       = array(
			'open'       => false,
			'supported'  => true,
			'lost'       => false,
			'dbh'        => isset( $wpdb->dbh ) ? $wpdb->dbh : null,
			'statements' => 0,
			'bytes'      => 0,
		);
		self::$committed = $state;

		if ( $log && $state['offset'] <= 0 ) {
			call_user_func( $log, sprintf( 'Database import: atomic %s, max_allowed_packet %s.', $ctx['atomic'] ? 'on' : 'off', size_format( $ctx['max_packet'] ) ) );
			if ( ! empty( $ctx['remap']['remap'] ) ) {
				call_user_func( $log, sprintf( 'Renaming the backup\'s tables from "%s" to "%s" as they are replayed; wp-config.php is not touched.', $ctx['remap']['from'], $ctx['remap']['to'] ) );
			}
		} elseif ( $log ) {
			call_user_func( $log, sprintf( 'Database import: resuming at byte %d (%d tables already swapped in).', $state['offset'], count( $state['completed'] ) ) );
			if ( ! empty( $state['replaying'] ) && '' !== $state['current_table'] ) {
				call_user_func( $log, sprintf( 'The previous tick did not pause cleanly; rows %s already holds are skipped rather than counted as errors.', $state['current_table'] ) );
			}
		}

		if ( $state['offset'] > 0 ) {
			self::replay_session( $state, $ctx );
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
							self::run_statement( $tail, $state, $ctx );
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

				self::run_statement( $statement, $state, $ctx );
				$state['offset'] += $consumed;
				++self::$txn['statements'];
				self::$txn['bytes'] += $consumed;

				if ( self::$txn['lost'] ) {
					return self::rewind( $state, $ctx );
				}

				if ( self::$txn['statements'] >= self::PROGRESS_EVERY || self::$txn['bytes'] >= self::PROGRESS_BYTES ) {
					self::checkpoint( $state, $ctx );
					if ( self::$txn['lost'] ) {
						return self::rewind( $state, $ctx );
					}
				}

				// Asked after every statement, not every PROGRESS_EVERY: the
				// predicate is a subtraction against microtime(), which costs
				// nothing next to the query just executed, and the granularity
				// is the difference between honouring the tick budget and
				// overrunning it by 200 slow inserts.
				if ( $should_pause && call_user_func( $should_pause ) ) {
					// Paused, not finished. The tables in flight are temporary,
					// so there is nothing half-written that a visitor could see.
					// `paused` travels in the cursor: it is how the next tick
					// knows this one stopped on purpose, with everything it had
					// done committed, rather than being killed.
					$state['paused'] = true;
					self::checkpoint( $state, $ctx );
					if ( self::$txn['lost'] ) {
						return self::rewind( $state, $ctx );
					}
					if ( $log ) {
						call_user_func( $log, sprintf( 'Database import: pausing at byte %d after %d statements; will resume.', $state['offset'], $state['attempted'] ) );
					}
					return self::report( $state, false );
				}
			}

			// The last table in the dump has no successor to trigger its swap.
			// The swap is DDL, so what came before it is committed first.
			self::checkpoint( $state, $ctx );
			if ( self::$txn['lost'] ) {
				return self::rewind( $state, $ctx );
			}
			self::switch_table( '', $state, $ctx );
			self::commit( $ctx );
		} finally {
			// Reached with a transaction open only on the exception path: the
			// batch in flight is discarded, and the cursor never claimed it.
			self::rollback();
			fclose( $handle ); // phpcs:ignore WordPress.WP.AlternativeFunctions.file_system_operations_fclose
			$wpdb->suppress_errors( $suppress );
		}

		if ( $log ) {
			call_user_func(
				$log,
				sprintf(
					'Database import finished: %d statements, %d tables, %d views, %d routines, %d failed%s.',
					$state['statements'],
					$state['tables_created'],
					$state['views'],
					$state['routines'],
					$state['failed'],
					$state['replayed'] > 0 ? sprintf( ', %d already-present rows skipped after an interruption', $state['replayed'] ) : ''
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
			'replayed'         => 0,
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
			'session'          => array(),
			// Whether the cursor was written by a tick that stopped on purpose.
			// False in every cursor a progress checkpoint writes, true only in
			// the one written at a pause — so a resume can tell a kill from a
			// pause without anybody having been alive to say which it was.
			'paused'           => false,
			// True on a resume after a kill, until the in-flight table is behind
			// us: duplicate-key errors on it are rows the killed tick left in a
			// table that could not roll them back, not failures.
			'replaying'        => false,
		);

		foreach ( array( 'offset', 'attempted', 'statements', 'failed', 'tables_created', 'views', 'routines', 'routines_failed', 'oversized', 'errors_dropped', 'remapped', 'replayed' ) as $key ) {
			if ( isset( $cursor[ $key ] ) ) {
				$state[ $key ] = (int) $cursor[ $key ];
			}
		}
		foreach ( array( 'tmp_prefix', 'current_table', 'pending_finalize' ) as $key ) {
			if ( isset( $cursor[ $key ] ) ) {
				$state[ $key ] = (string) $cursor[ $key ];
			}
		}
		foreach ( array( 'errors', 'completed', 'atomic_skipped', 'remap_from', 'session' ) as $key ) {
			if ( isset( $cursor[ $key ] ) && is_array( $cursor[ $key ] ) ) {
				$state[ $key ] = $cursor[ $key ];
			}
		}
		if ( isset( $cursor['current_atomic'] ) ) {
			$state['current_atomic'] = (bool) $cursor['current_atomic'];
		}

		// A cursor that exists but was not written at a pause came from a
		// checkpoint mid-tick, and the tick that wrote it never got to say
		// goodbye. Everything past it is either rolled back (InnoDB) or still
		// there (MyISAM); `replaying` covers the second case.
		$state['replaying'] = ! empty( $cursor ) && empty( $cursor['paused'] );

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
			'replayed'         => $state['replayed'],
			'errors'           => array_values( $state['errors'] ),
			'errors_truncated' => $state['errors_dropped'] > 0,
			'atomic'           => (bool) $state['atomic'],
			'atomic_skipped'   => $state['atomic_skipped'],
			'remapped'         => $state['remapped'],
			'transactions'     => ! empty( self::$txn['supported'] ),
		);
	}

	// ---- Transactions and checkpoints --------------------------------------

	/**
	 * Save the cursor and make everything since the last checkpoint durable,
	 * in that order: the save rides inside the transaction, so the two commit
	 * together or not at all.
	 *
	 * @param array $state Internal state, by reference.
	 * @param array $ctx   Import context.
	 */
	private static function checkpoint( array &$state, array $ctx ) {
		if ( $ctx['on_progress'] ) {
			call_user_func( $ctx['on_progress'], self::export_state( $state ), self::stats( $state ) );
		}
		self::commit( $ctx );
		self::$txn['statements'] = 0;
		self::$txn['bytes']      = 0;
		if ( empty( self::$txn['lost'] ) ) {
			self::$committed = $state;
		}
	}

	/**
	 * Open a transaction for the rows about to be written, unless one is open
	 * or the connection has refused them once already.
	 *
	 * @param array $ctx Import context.
	 */
	private static function begin( array $ctx ) {
		global $wpdb;

		if ( ! empty( self::$txn['open'] ) || empty( self::$txn['supported'] ) ) {
			return;
		}
		$wpdb->query( 'START TRANSACTION' );
		if ( '' !== (string) $wpdb->last_error ) {
			// Without transactions the import still works, exactly as it did
			// before 1.27.0; what it loses is the exactly-once resumption, and
			// that is worth a line in the log.
			self::$txn['supported'] = false;
			if ( $ctx['log'] ) {
				call_user_func( $ctx['log'], 'Transactions are not available on this connection (' . $wpdb->last_error . '); each statement will commit on its own.' );
			}
			return;
		}
		self::$txn['open'] = true;
	}

	/**
	 * Commit the open transaction, if there is one.
	 *
	 * @param array $ctx Import context.
	 */
	private static function commit( array $ctx ) {
		global $wpdb;

		if ( empty( self::$txn['open'] ) ) {
			return;
		}
		self::$txn['open'] = false;
		$wpdb->query( 'COMMIT' );
		$error = (string) $wpdb->last_error;
		self::note_connection( true );
		if ( '' !== $error && $ctx['log'] ) {
			call_user_func( $ctx['log'], 'COMMIT failed: ' . $error );
		}
	}

	/**
	 * Discard the open transaction, if there is one.
	 */
	private static function rollback() {
		global $wpdb;

		if ( empty( self::$txn['open'] ) ) {
			return;
		}
		self::$txn['open'] = false;
		$wpdb->query( 'ROLLBACK' );
	}

	/**
	 * Notice a connection `wpdb` re-established behind our back.
	 *
	 * `wpdb::query()` answers "MySQL server has gone away" by reconnecting and
	 * running the statement again, silently. On a fresh connection there is no
	 * open transaction: everything since the last COMMIT is gone from the
	 * server while this process still believes it was written — and the next
	 * checkpoint would then save a cursor claiming rows the database does not
	 * hold. So the handle is compared after every statement, and a change
	 * while a transaction was open marks the batch lost; the main loop rewinds.
	 *
	 * @param bool $was_open Whether a transaction was open when the last
	 *                       statement ran (COMMIT checks before it cleared the flag).
	 */
	private static function note_connection( $was_open = null ) {
		global $wpdb;

		if ( null === self::$txn['dbh'] || ! isset( $wpdb->dbh ) || $wpdb->dbh === self::$txn['dbh'] ) {
			return;
		}
		$open              = null === $was_open ? ! empty( self::$txn['open'] ) : (bool) $was_open;
		self::$txn['dbh']  = $wpdb->dbh;
		self::$txn['open'] = false;
		if ( $open ) {
			self::$txn['lost'] = true;
		}
	}

	/**
	 * Go back to the last durable checkpoint after a lost connection, and hand
	 * that cursor to the caller as a pause.
	 *
	 * Pausing rather than pressing on in the same tick keeps this simple: the
	 * next tick re-opens the file at the committed offset, and the statement
	 * `wpdb` re-ran on the new connection is met by `replaying`, since it was
	 * committed on its own.
	 *
	 * @param array $state Internal state as it was when the loss was noticed.
	 * @param array $ctx   Import context.
	 * @return array Report for a paused tick.
	 */
	private static function rewind( array $state, array $ctx ) {
		$back              = is_array( self::$committed ) ? self::$committed : $state;
		$back['paused']    = false;
		self::$txn['lost'] = false;

		if ( $ctx['log'] ) {
			call_user_func(
				$ctx['log'],
				sprintf(
					'The database connection was lost and re-established at byte %d; the work since the last checkpoint (byte %d) was not committed and is redone from there on the next tick.',
					$state['offset'],
					$back['offset']
				)
			);
		}
		if ( $ctx['on_progress'] ) {
			call_user_func( $ctx['on_progress'], self::export_state( $back ), self::stats( $back ) );
		}
		return self::report( $back, false );
	}

	/**
	 * Re-run the dump's session statements on a resumed tick's connection.
	 *
	 * @param array $state Internal state.
	 * @param array $ctx   Import context.
	 */
	private static function replay_session( array $state, array $ctx ) {
		global $wpdb;

		foreach ( (array) $state['session'] as $statement ) {
			$wpdb->query( (string) $statement );
			if ( '' !== (string) $wpdb->last_error && $ctx['log'] ) {
				call_user_func( $ctx['log'], sprintf( 'Session setting could not be re-applied on this tick (%s): %s', self::excerpt( $statement ), $wpdb->last_error ) );
			}
		}
	}

	/**
	 * Whether a statement is a session setting — `SET …`, possibly inside a
	 * versioned comment — which neither commits a transaction nor belongs to
	 * any table, and which a resumed tick has to run again.
	 *
	 * @param string $statement SQL.
	 * @return bool
	 */
	public static function is_session_statement( $statement ) {
		return 1 === preg_match( '/^\s*(?:\/\*!\d+\s*)?SET\b/i', (string) $statement );
	}

	// ---- Statements ---------------------------------------------------------

	/**
	 * Classify, rewrite and execute one statement.
	 *
	 * Anything that commits implicitly — DDL, or a switch to another table,
	 * whose swap is DDL — is preceded by a checkpoint while a transaction is
	 * open, so the cursor never falls behind something that cannot be rolled
	 * back. The DDL a resume then replays is idempotent: `DROP … IF EXISTS`
	 * onto the temporary name, a `CREATE` that follows its own `DROP`, and a
	 * swap that notices it already happened.
	 *
	 * @param string $raw   Statement as read from the dump.
	 * @param array  $state Internal state, by reference.
	 * @param array  $ctx   Import context.
	 * @throws \RuntimeException On an unsurvivable failure.
	 */
	private static function run_statement( $raw, array &$state, array $ctx ) {
		$routine = self::routine_from_comment( $raw );
		if ( null !== $routine ) {
			// Routines and triggers reference the real table names, so they can
			// only be created after every table has been swapped into place —
			// which the dump guarantees by emitting them last.
			if ( ! empty( self::$txn['open'] ) ) {
				self::checkpoint( $state, $ctx );
			}
			self::switch_table( '', $state, $ctx );
			// A trigger names the table it hangs off and a procedure body names
			// whatever it touches, so a renamed table has to be renamed here too.
			// Only the backquoted spellings can be: a body referring to a table
			// unquoted is beyond reach, which is why `routines_failed` exists.
			if ( ! empty( $ctx['remap']['remap'] ) ) {
				$routine = Prefix_Remap::map_all( $ctx['remap'], $routine );
			}
			self::execute( $routine, self::KIND_ROUTINE, '', $state, $ctx );
			return;
		}

		$statement = self::strip_comments( $raw );
		if ( '' === trim( $statement ) ) {
			return;
		}

		$kind  = self::classify( $statement );
		$table = self::target_identifier( $statement, $kind );

		if ( ! empty( $ctx['remap']['remap'] ) ) {
			// Done first, so everything below — the atomic temporary name, the
			// options-table guard, the report — sees the name this site will
			// actually carry, and nothing downstream has to know a rename
			// happened at all.
			$mapped = Prefix_Remap::map( $ctx['remap'], $table );
			if ( self::KIND_CREATE_TABLE === $kind ) {
				self::note_remap( $table, $mapped, $state, $ctx['remap'] );
			}
			$statement = self::remap_statement( $statement, $kind, $table, $mapped, $ctx['remap'] );
			$table     = $mapped;
		}

		// A view is never built under a temporary name: it holds no rows, it is
		// cheap to recreate, and its definition names the real tables.
		if ( self::KIND_CREATE_VIEW === $kind || self::KIND_DROP_VIEW === $kind ) {
			if ( ! empty( self::$txn['open'] ) ) {
				self::checkpoint( $state, $ctx );
			}
			self::switch_table( '', $state, $ctx );
			self::execute( $statement, $kind, $table, $state, $ctx );
			return;
		}

		if ( self::KIND_DROP_TABLE === $kind || self::KIND_CREATE_TABLE === $kind || self::KIND_INSERT === $kind ) {
			$ddl = self::KIND_INSERT !== $kind;
			if ( ! empty( self::$txn['open'] ) && ( $ddl || $table !== $state['current_table'] ) ) {
				self::checkpoint( $state, $ctx );
			}

			if ( '' === $table ) {
				// Shape we do not recognise: replay it untouched rather than
				// guess at a rewrite.
				self::execute( $statement, $kind, '', $state, $ctx );
				return;
			}

			if ( $table !== $state['current_table'] ) {
				self::switch_table( $table, $state, $ctx );
			}

			if ( self::KIND_CREATE_TABLE === $kind && $state['current_atomic'] && self::has_constraint( $statement ) ) {
				// InnoDB foreign-key constraint names are unique per database,
				// so a temporary copy carrying the same named constraint as the
				// live table cannot be created at all. Fall back for this table:
				// drop the live one now and build in place.
				self::demote_table( $table, 'foreign key constraints', $state, $ctx );
			}

			if ( $state['current_atomic'] ) {
				$statement = self::rewrite_identifier( $statement, $table, $state['tmp_prefix'] . $table );
			}

			self::execute( $statement, $kind, $table, $state, $ctx );
			return;
		}

		// Anything else. A session setting is harmless inside a transaction;
		// an unrecognised statement might be DDL, and is kept out of one.
		if ( ! empty( self::$txn['open'] ) && ! self::is_session_statement( $statement ) ) {
			self::checkpoint( $state, $ctx );
		}
		self::execute( $statement, $kind, '', $state, $ctx );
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
	 * Leaving the options table is the one exit the caller is told about: from
	 * that instant every option row this site had is the backup's, including
	 * the ones the restore itself depends on to continue.
	 *
	 * @param string $table Table now being restored ('' when leaving the table section).
	 * @param array  $state Internal state, by reference.
	 * @param array  $ctx   Import context.
	 * @throws \RuntimeException When a swap fails.
	 */
	private static function switch_table( $table, array &$state, array $ctx ) {
		$previous = (string) $state['current_table'];

		if ( '' !== $previous && ! empty( $state['current_atomic'] ) ) {
			self::finalize_table( $previous, $state['tmp_prefix'] . $previous, $state );
		}

		if ( '' !== $previous ) {
			// The one table a kill could have left rows in is behind us now.
			$state['replaying'] = false;

			if ( '' !== $ctx['options_table'] && $previous === $ctx['options_table'] && $ctx['on_options'] ) {
				call_user_func( $ctx['on_options'] );
			}
		}

		$state['current_table'] = (string) $table;
		if ( '' === $table ) {
			$state['current_atomic'] = false;
			return;
		}

		$state['current_atomic'] = false;
		if ( ! $ctx['atomic'] ) {
			return;
		}

		// Both derived names, not just the temporary one: the swap renames the
		// live table to `<tmp><table>_old` as well, and a name that fits without
		// the suffix but not with it fails the RENAME rather than falling into
		// this reported, survivable branch. See RETIRED_SUFFIX.
		if ( strlen( $state['tmp_prefix'] . $table . self::RETIRED_SUFFIX ) > self::MAX_IDENTIFIER ) {
			$state['atomic_skipped'][ $table ] = 'table name too long for a temporary copy';
			if ( $ctx['log'] ) {
				call_user_func( $ctx['log'], sprintf( 'Table %s: restored in place (name too long for a temporary copy).', $table ) );
			}
			return;
		}

		$state['current_atomic'] = true;
	}

	/**
	 * Give up atomicity for one table: drop the live table now, so the CREATE
	 * that follows builds in place under the real name.
	 *
	 * @param string $table  Table name.
	 * @param string $reason Why (goes into the report).
	 * @param array  $state  Internal state, by reference.
	 * @param array  $ctx    Import context.
	 */
	private static function demote_table( $table, $reason, array &$state, array $ctx ) {
		global $wpdb;

		$state['current_atomic']           = false;
		$state['atomic_skipped'][ $table ] = $reason;

		$wpdb->query( 'DROP TABLE IF EXISTS ' . self::quote( $table ) );
		if ( $ctx['log'] ) {
			call_user_func( $ctx['log'], sprintf( 'Table %s: restored in place (%s).', $table, $reason ) );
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

		$retired = $tmp . self::RETIRED_SUFFIX;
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
	 * @param string $statement SQL to run.
	 * @param int    $kind      One of the KIND_* constants.
	 * @param string $table     Table the statement targets, if known.
	 * @param array  $state     Internal state, by reference.
	 * @param array  $ctx       Import context.
	 * @throws \RuntimeException On an unsurvivable failure.
	 */
	private static function execute( $statement, $kind, $table, array &$state, array $ctx ) {
		global $wpdb;

		$max_packet = (int) $ctx['max_packet'];
		$log        = $ctx['log'];
		$is_options = '' !== $ctx['options_table'] && $table === $ctx['options_table'];

		if ( $max_packet > 0 && strlen( $statement ) > $max_packet ) {
			if ( self::KIND_INSERT === $kind ) {
				// Several rows in one statement can be sent as several
				// statements; only a single row too big for the server is lost.
				$rows = self::split_insert( $statement );
				if ( null !== $rows && count( $rows[1] ) > 1 ) {
					foreach ( self::pack_rows( $rows[0], $rows[1], $max_packet ) as $piece ) {
						self::execute( $piece, $kind, $table, $state, $ctx );
					}
					return;
				}
			}

			++$state['attempted'];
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

		if ( self::KIND_INSERT === $kind ) {
			self::begin( $ctx );
		}

		$wpdb->query( $statement );
		$error = (string) $wpdb->last_error;
		self::note_connection();

		if ( '' !== $error && self::KIND_INSERT === $kind ) {
			// Retried row by row, so the loss is one row rather than a batch —
			// and, on a resume after a kill, so that only the rows already
			// present are skipped while the rest still go in.
			$rows = self::split_insert( $statement );
			if ( null !== $rows && count( $rows[1] ) > 1 ) {
				if ( $log && ! ( ! empty( $state['replaying'] ) && self::is_duplicate_error( $error ) ) ) {
					call_user_func( $log, sprintf( 'A %d-row INSERT into %s was refused (%s); retrying it one row at a time.', count( $rows[1] ), '' !== $table ? $table : 'the database', $error ) );
				}
				foreach ( $rows[1] as $tuple ) {
					self::execute( $rows[0] . $tuple, $kind, $table, $state, $ctx );
				}
				return;
			}
		}

		++$state['attempted'];

		if ( '' === $error ) {
			++$state['statements'];
			if ( self::KIND_CREATE_TABLE === $kind ) {
				++$state['tables_created'];
			} elseif ( self::KIND_CREATE_VIEW === $kind ) {
				++$state['views'];
			} elseif ( self::KIND_ROUTINE === $kind ) {
				++$state['routines'];
			} elseif ( self::KIND_OTHER === $kind && self::is_session_statement( $statement ) ) {
				self::remember_session( $statement, $state );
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

		// A row the killed tick already wrote into a table that could not roll
		// it back. Not a failure: the database holds exactly what the dump says.
		if ( self::KIND_INSERT === $kind && ! empty( $state['replaying'] ) && self::is_duplicate_error( $error ) ) {
			++$state['replayed'];
			return;
		}

		++$state['failed'];
		// Both halves leave the site in the restore report, so neither may carry
		// row data: the statement is cut to its head (verb and table, never a
		// VALUES list) and a value MySQL quotes back in its message — a
		// duplicate key is the commonest, and it is somebody's email address —
		// loses its contents.
		$error = self::redact_error( $error );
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
	 * Keep a session statement for replay on the next tick, bounded and
	 * without duplicates.
	 *
	 * @param string $statement SQL.
	 * @param array  $state     Internal state, by reference.
	 */
	private static function remember_session( $statement, array &$state ) {
		$statement = trim( (string) $statement );
		if ( in_array( $statement, $state['session'], true ) ) {
			return;
		}
		if ( count( $state['session'] ) >= self::MAX_SESSION_STATEMENTS ) {
			return;
		}
		$state['session'][] = $statement;
	}

	/**
	 * Whether a database error is MySQL's duplicate-key refusal (1062).
	 *
	 * @param string $error `$wpdb->last_error`.
	 * @return bool
	 */
	public static function is_duplicate_error( $error ) {
		return 0 === stripos( (string) $error, 'Duplicate entry' );
	}

	/**
	 * Take a multi-row INSERT apart: the statement up to and including
	 * `VALUES`, and each row's parenthesised tuple as written.
	 *
	 * Written for our own dumper's output, where every value is `NULL`, a
	 * `0x…` literal or a single-quoted string with backslash escapes, and
	 * refuses anything else rather than guessing — a null return means "treat
	 * the statement as one". A doubled quote inside a string is honoured too,
	 * since MySQL accepts it and a foreign dump may use it.
	 *
	 * @param string $statement SQL.
	 * @return array|null array( string $head, string[] $tuples ), or null when
	 *                    the statement is not an INSERT … VALUES this can parse.
	 */
	public static function split_insert( $statement ) {
		$statement = (string) $statement;
		if ( ! preg_match( '/^\s*INSERT\s+(?:IGNORE\s+)?INTO\s+`(?:[^`]|``)+`\s*(?:\((?:[^()`]|`(?:[^`]|``)*`)*\)\s*)?VALUES\s*/i', $statement, $m ) ) {
			return null;
		}

		$head   = $m[0];
		$pos    = strlen( $head );
		$len    = strlen( $statement );
		$tuples = array();

		while ( $pos < $len ) {
			$pos += strspn( $statement, " \t\r\n,", $pos );
			if ( $pos >= $len || ';' === $statement[ $pos ] ) {
				break;
			}
			if ( '(' !== $statement[ $pos ] ) {
				return null;
			}

			$start = $pos;
			$depth = 0;
			while ( $pos < $len ) {
				$pos += strcspn( $statement, "'()", $pos );
				if ( $pos >= $len ) {
					return null;
				}
				$c = $statement[ $pos ];
				if ( "'" === $c ) {
					++$pos;
					while ( true ) {
						$pos += strcspn( $statement, "\\'", $pos );
						if ( $pos >= $len ) {
							return null;
						}
						if ( '\\' === $statement[ $pos ] ) {
							$pos += 2;
							continue;
						}
						if ( $pos + 1 < $len && "'" === $statement[ $pos + 1 ] ) {
							$pos += 2;
							continue;
						}
						++$pos;
						break;
					}
					continue;
				}
				if ( '(' === $c ) {
					++$depth;
					++$pos;
					continue;
				}
				--$depth;
				++$pos;
				if ( 0 === $depth ) {
					break;
				}
			}
			if ( 0 !== $depth ) {
				return null;
			}
			$tuples[] = substr( $statement, $start, $pos - $start );
		}

		return $tuples ? array( $head, $tuples ) : null;
	}

	/**
	 * Regroup rows into INSERT statements no larger than a limit. A single row
	 * past the limit becomes a statement of its own, which the caller then
	 * reports as oversized.
	 *
	 * @param string   $head   The statement up to and including `VALUES `.
	 * @param string[] $tuples Row tuples.
	 * @param int      $max    Byte limit per statement.
	 * @return string[]
	 */
	public static function pack_rows( $head, array $tuples, $max ) {
		$pieces = array();
		$buffer = '';
		foreach ( $tuples as $tuple ) {
			if ( '' !== $buffer && strlen( $head ) + strlen( $buffer ) + 2 + strlen( $tuple ) > $max ) {
				$pieces[] = $head . $buffer;
				$buffer   = '';
			}
			$buffer .= ( '' === $buffer ? '' : ",\n" ) . $tuple;
		}
		if ( '' !== $buffer ) {
			$pieces[] = $head . $buffer;
		}
		return $pieces;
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
		$flat = (string) preg_replace( '/\s+/', ' ', trim( (string) $statement ) );

		// A row statement is named by its verb and its table, and nothing after.
		if ( preg_match( '/^((?:INSERT|REPLACE)(?:\s+(?:LOW_PRIORITY|DELAYED|HIGH_PRIORITY|IGNORE))*\s+INTO\s+`?[^`\s(]+`?|UPDATE\s+`?[^`\s]+`?|DELETE\s+FROM\s+`?[^`\s]+`?)/i', $flat, $m ) ) {
			return $m[1] . ' ...';
		}

		// Anything else stops before its first literal or parenthesis: a
		// column list, a DEFAULT, a hex blob or a quoted value is where data
		// would start.
		$parts = preg_split( '/[\'"(]|\b0x[0-9a-f]/i', $flat, 2 );
		$head  = rtrim( (string) $parts[0] );
		if ( strlen( $head ) > 120 ) {
			$head = substr( $head, 0, 120 );
		}
		return strlen( $head ) < strlen( $flat ) ? $head . ' ...' : $head;
	}

	/**
	 * A MySQL error message with quoted *values* replaced by their length.
	 *
	 * MySQL quotes identifiers and values alike, and the identifiers are what
	 * make the message useful (`Table 'wp_posts' doesn't exist`), so a quoted
	 * string is kept only when it has an identifier's shape. A value follows
	 * `entry`/`value` (`Duplicate entry 'jane@shop.test' for key …`) and is
	 * always replaced; anything else not shaped like a name is too.
	 *
	 * @param string $error Error text from `$wpdb->last_error`.
	 * @return string
	 */
	public static function redact_error( $error ) {
		return (string) preg_replace_callback(
			"/(\\b(?:entry|value:?|values?)\\s+)?'((?:\\\\.|[^'\\\\])*)'/i",
			static function ( $m ) {
				$is_value = '' !== $m[1];
				if ( ! $is_value && preg_match( '/\A[A-Za-z0-9_$.\-]{1,64}\z/', $m[2] ) ) {
					return $m[0];
				}
				return $m[1] . "'[" . strlen( $m[2] ) . " characters]'";
			},
			(string) $error
		);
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
	 * The shape of this importer's temporary-table prefix (`bw` + six + `_`).
	 */
	const TEMP_PREFIX_PATTERN = '/\Abw[a-z0-9]{6}_/';

	/**
	 * Drop the temporary tables a restore left behind (1.34.0).
	 *
	 * An aborted import leaves every table it had built under its temporary
	 * prefix — a whole second copy of the site's data, in the site's own
	 * database, that nothing ever removed and that the next backup dumped. With
	 * a prefix, only that run's tables go; with none, every table of this
	 * shape does — unless the site's own table prefix has the same shape, in
	 * which case nothing is guessed at and nothing is dropped.
	 *
	 * @param string $prefix One run's temporary prefix, or '' for any.
	 * @return int Tables dropped.
	 */
	public static function drop_temp_tables( $prefix = '' ) {
		global $wpdb;

		$prefix = (string) $prefix;
		if ( '' !== $prefix && ! preg_match( '/\Abw[a-z0-9]{6}_\z/', $prefix ) ) {
			return 0;
		}
		if ( '' === $prefix && self::is_temp_name( (string) $wpdb->prefix ) ) {
			return 0;
		}
		$like  = '' !== $prefix ? self::esc_like( $prefix ) . '%' : 'bw%';
		$names = (array) $wpdb->get_col( $wpdb->prepare( 'SHOW TABLES LIKE %s', $like ) );
		$gone  = 0;
		foreach ( $names as $name ) {
			$name = (string) $name;
			if ( ! self::is_temp_name( $name ) || ( '' !== $prefix && 0 !== stripos( $name, $prefix ) ) ) {
				continue;
			}
			$wpdb->query( 'DROP TABLE IF EXISTS ' . self::quote( $name ) );
			++$gone;
		}
		return $gone;
	}

	/**
	 * Whether a table name carries a temporary prefix of this importer's shape.
	 *
	 * @param string $name Table name.
	 * @return bool
	 */
	public static function is_temp_name( $name ) {
		return (bool) preg_match( self::TEMP_PREFIX_PATTERN, strtolower( (string) $name ) );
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

		// Case-insensitively: on a server with `lower_case_table_names=1`
		// (every Windows host, and some others) MySQL stores and reports the
		// name folded, so `bwx_wp_wfBlocks7` comes back as `bwx_wp_wfblocks7`.
		// An exact comparison read that as "no such table", `finalize_table()`
		// took it for "nothing to move", and the live table silently kept its
		// old rows while the restore reported success. `SHOW TABLES LIKE` is
		// already case-insensitive on exactly those servers and exact on the
		// others, so this cannot match a different table on either.
		return null !== $found && 0 === strcasecmp( (string) $found, (string) $table );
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
