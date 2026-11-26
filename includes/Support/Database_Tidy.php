<?php
/**
 * Counts and removes database clutter.
 *
 * @package JGMaintenance
 */

namespace JGMaintenance\Support;

use JGMaintenance\Restore\Restore_Manager;
use WP_Error;

defined( 'ABSPATH' ) || exit;

/**
 * Counts and removes database clutter.
 *
 * Database tidy-up on the hub's request (1.58.0, umbrella contract #22).
 *
 * `POST /jgm/v1/db-tidy {action: scan|clean, kinds, keep_revisions}`. Where
 * `/db-clean` (contract #15) removes only rows a malware scan flagged, this is
 * ordinary housekeeping: old post revisions, abandoned auto-drafts, trash,
 * spam, expired transients, cached oEmbed answers and meta or term links whose
 * owner no longer exists.
 *
 * **`scan` reads and `clean` deletes**, and the two differ in what an absent
 * list means. A scan with no `kinds` counts every kind; a clean with no
 * `kinds` does nothing and is answered `400 bulw_no_kinds`, because a request
 * that names nothing must never turn into "everything". A kind this agent does
 * not know is listed under `unknown` and never acted on.
 *
 * **Core's own functions wherever core has one**, so hooks run and caches are
 * dropped as they would be in wp-admin: `wp_delete_post_revision()`,
 * `wp_delete_post( $id, true )`, `wp_delete_comment( $id, true )`, and
 * `delete_option()` for each half of an expired transient. Core's
 * `delete_expired_transients()` is not used: it has no row cap and would take
 * this plugin's own transients with it. Orphaned meta and term links have no
 * core function (their owner is gone), so they go by primary key in bounded,
 * prepared `DELETE`s that re-check the orphan condition in the statement
 * itself, and their cache entries are dropped afterwards.
 *
 * **Never touched**: attachments (deleting one deletes its file from uploads —
 * excluded in the query and re-checked on the row), anything of this plugin's
 * (`bulw_` post types, comment types, meta keys and transients), auto-drafts
 * younger than core's own seven days (somebody may be writing it now), and
 * anything outside the current site of a network: every table is the current
 * blog's, and network-wide site transients are left alone on multisite. Term
 * links are only judged for taxonomies registered for post types alone — a
 * link to a user or a link-manager entry is not an orphan just because no post
 * has that ID.
 *
 * **Bounded.** A clean works for at most `TIME_BUDGET` seconds and `MAX_ROWS`
 * rows in one call, in keyset-paged batches, and says `truncated: true` when
 * that stopped it with work left, so the hub can offer to run it again.
 * `remaining` is always a fresh count after the work. A kind that fails is
 * answered with an `error` id and the others still run.
 *
 * Every answer is ids and numbers; the hub holds the words.
 */
class Database_Tidy {

	/** The kinds this agent knows, in the order they are worked through. */
	const KINDS = array(
		'revisions',
		'auto_drafts',
		'trashed_posts',
		'spam_comments',
		'trashed_comments',
		'expired_transients',
		'orphaned_postmeta',
		'orphaned_commentmeta',
		'orphaned_termmeta',
		'orphaned_relationships',
		'oembed_cache',
	);

	/** Revisions kept per post when the hub sends no number. */
	const DEFAULT_KEEP_REVISIONS = 5;

	/** Largest `keep_revisions` honoured. */
	const MAX_KEEP_REVISIONS = 100;

	/** Seconds one clean may work (`BULW_DB_TIDY_BUDGET` overrides). */
	const TIME_BUDGET = 20;

	/** Rows one clean may delete (`BULW_DB_TIDY_MAX_ROWS` overrides). */
	const MAX_ROWS = 5000;

	/** Rows read per batch. */
	const BATCH = 200;

	/** Most kind ids read from one request. */
	const MAX_KINDS_SENT = 32;

	/** Auto-drafts younger than this are left alone, as core does. */
	const AUTO_DRAFT_AGE = 604800;

	/**
	 * Deadline of the running clean (microtime).
	 *
	 * @var float
	 */
	private static $deadline = 0.0;

	/**
	 * Rows the running clean may still delete.
	 *
	 * @var int
	 */
	private static $left = 0;

	/**
	 * Answer one request.
	 *
	 * @param string $action         `scan` or `clean`.
	 * @param mixed  $kinds          Kind ids from the hub.
	 * @param mixed  $keep_revisions Revisions to keep per post.
	 * @return array|WP_Error
	 */
	public static function handle( $action, $kinds, $keep_revisions = self::DEFAULT_KEEP_REVISIONS ) {
		$keep  = self::keep( $keep_revisions );
		$split = self::split_kinds( $kinds );

		if ( 'clean' === $action ) {
			if ( ! $split['sent'] ) {
				return new WP_Error( 'bulw_no_kinds', 'A clean must name the kinds to remove.', array( 'status' => 400 ) );
			}
			if ( class_exists( Restore_Manager::class ) && Restore_Manager::is_running() ) {
				return array(
					'ok'      => false,
					'action'  => 'clean',
					'refused' => 'busy',
				);
			}
			return self::clean( $split['known'], $split['unknown'], $keep );
		}

		// A scan that names nothing counts everything; one that names only
		// unknown kinds counts nothing.
		$known = $split['sent'] ? $split['known'] : self::KINDS;
		return self::scan( $known, $split['unknown'], $keep );
	}

	/**
	 * Clamp `keep_revisions`.
	 *
	 * @param mixed $value From the request.
	 * @return int
	 */
	public static function keep( $value ) {
		if ( null === $value || '' === $value || ! is_numeric( $value ) ) {
			return self::DEFAULT_KEEP_REVISIONS;
		}
		return max( 0, min( self::MAX_KEEP_REVISIONS, (int) $value ) );
	}

	/**
	 * Sort the sent ids into known and unknown, in this class' order.
	 *
	 * @param mixed $kinds From the request.
	 * @return array{sent:bool,known:array,unknown:array}
	 */
	public static function split_kinds( $kinds ) {
		$sent = array();
		foreach ( is_array( $kinds ) ? array_slice( $kinds, 0, self::MAX_KINDS_SENT ) : array() as $kind ) {
			if ( is_string( $kind ) && '' !== $kind ) {
				$sent[] = substr( $kind, 0, 64 );
			}
		}
		$sent = array_values( array_unique( $sent ) );
		return array(
			'sent'    => (bool) $sent,
			'known'   => array_values( array_intersect( self::KINDS, $sent ) ),
			'unknown' => array_values( array_diff( $sent, self::KINDS ) ),
		);
	}

	/**
	 * Count each kind.
	 *
	 * @param array $kinds   Known kinds.
	 * @param array $unknown Unknown ids sent.
	 * @param int   $keep    Revisions to keep.
	 * @return array
	 */
	public static function scan( array $kinds, array $unknown, $keep ) {
		$out = array();
		foreach ( $kinds as $kind ) {
			$out[ $kind ] = self::measure( $kind, $keep );
		}
		return array(
			'ok'             => true,
			'action'         => 'scan',
			'kinds'          => (object) $out,
			'unknown'        => $unknown,
			'keep_revisions' => $keep,
			'tables'         => self::tables(),
		);
	}

	/**
	 * Remove each kind, within the budget, and count again.
	 *
	 * @param array $kinds   Known kinds.
	 * @param array $unknown Unknown ids sent.
	 * @param int   $keep    Revisions to keep.
	 * @return array
	 */
	public static function clean( array $kinds, array $unknown, $keep ) {
		$budget         = defined( 'BULW_DB_TIDY_BUDGET' ) ? (float) BULW_DB_TIDY_BUDGET : (float) self::TIME_BUDGET;
		self::$deadline = microtime( true ) + $budget;
		self::$left     = defined( 'BULW_DB_TIDY_MAX_ROWS' ) ? (int) BULW_DB_TIDY_MAX_ROWS : self::MAX_ROWS;

		$out       = array();
		$truncated = false;
		$total     = 0;
		foreach ( $kinds as $kind ) {
			$entry = array( 'deleted' => 0 );
			$cut   = false;
			if ( self::out_of_budget() ) {
				$cut = true;
			} else {
				try {
					$done             = self::remove( $kind, $keep );
					$entry['deleted'] = $done['deleted'];
					$cut              = $done['cut'];
					if ( $done['failed'] ) {
						$entry['error'] = 'delete_failed';
					}
				} catch ( \Throwable $e ) {
					$entry['error'] = self::error_id( $e );
				}
			}
			$total += $entry['deleted'];

			$after              = self::measure( $kind, $keep );
			$entry['remaining'] = $after['count'];
			if ( isset( $after['error'] ) && ! isset( $entry['error'] ) ) {
				$entry['error'] = $after['error'];
			}
			// Stopped by the budget with rows still there (or no way to tell).
			if ( $cut && 0 !== $entry['remaining'] ) {
				$truncated = true;
			}
			$out[ $kind ] = array(
				'deleted'   => $entry['deleted'],
				'remaining' => $entry['remaining'],
			) + ( isset( $entry['error'] ) ? array( 'error' => $entry['error'] ) : array() );
		}

		if ( $total > 0 && class_exists( Audit_Log::class ) && defined( Audit_Log::class . '::DB_TIDIED' ) ) {
			Audit_Log::record(
				Audit_Log::DB_TIDIED,
				array(
					'deleted'        => array_map(
						function ( $entry ) {
							return $entry['deleted'];
						},
						$out
					),
					'keep_revisions' => $keep,
					'truncated'      => $truncated,
				)
			);
		}

		return array(
			'ok'             => true,
			'action'         => 'clean',
			'kinds'          => (object) $out,
			'unknown'        => $unknown,
			'truncated'      => $truncated,
			'keep_revisions' => $keep,
		);
	}

	/**
	 * Count one kind: `{count, bytes}`, or `{count: null, bytes: null, error}`.
	 *
	 * @param string $kind Kind id.
	 * @param int    $keep Revisions to keep.
	 * @return array
	 */
	public static function measure( $kind, $keep ) {
		try {
			$found = self::count_kind( $kind, $keep );
		} catch ( \Throwable $e ) {
			return array(
				'count' => null,
				'bytes' => null,
				'error' => self::error_id( $e ),
			);
		}
		$count = (int) $found[0];
		$bytes = $found[1];
		if ( 0 === $count ) {
			$bytes = 0;
		} elseif ( null !== $bytes ) {
			$bytes = (int) $bytes;
		}
		return array(
			'count' => $count,
			'bytes' => $bytes,
		);
	}

	/**
	 * The error id for a failure.
	 *
	 * @param \Throwable $e Failure.
	 * @return string
	 */
	private static function error_id( $e ) {
		return ( $e instanceof \RuntimeException && 'query_failed' === $e->getMessage() ) ? 'query_failed' : 'exception';
	}

	/**
	 * Whether the running clean must stop.
	 *
	 * @return bool
	 */
	private static function out_of_budget() {
		return self::$left <= 0 || microtime( true ) >= self::$deadline;
	}

	// ------------------------------------------------------------------
	// Counting.
	// ------------------------------------------------------------------

	/**
	 * `[count, bytes|null]` for one kind.
	 *
	 * @param string $kind Kind id.
	 * @param int    $keep Revisions to keep.
	 * @return array
	 * @throws \RuntimeException When a query fails.
	 */
	private static function count_kind( $kind, $keep ) {
		global $wpdb;
		$p_text = 'LENGTH(post_content) + LENGTH(post_title) + LENGTH(post_excerpt)';
		switch ( $kind ) {
			case 'revisions':
				return self::count_revisions( $keep );
			case 'auto_drafts':
				return self::pair( "SELECT COUNT(*), SUM({$p_text}) FROM {$wpdb->posts} WHERE " . self::posts_where( 'auto-draft' ) );
			case 'trashed_posts':
				return self::pair( "SELECT COUNT(*), SUM({$p_text}) FROM {$wpdb->posts} WHERE " . self::posts_where( 'trash' ) );
			case 'spam_comments':
				return self::pair( "SELECT COUNT(*), SUM(LENGTH(comment_content) + LENGTH(comment_author)) FROM {$wpdb->comments} WHERE " . self::comments_where( 'spam' ) );
			case 'trashed_comments':
				return self::pair( "SELECT COUNT(*), SUM(LENGTH(comment_content) + LENGTH(comment_author)) FROM {$wpdb->comments} WHERE " . self::comments_where( 'trash' ) );
			case 'expired_transients':
				return self::count_transients();
			case 'orphaned_postmeta':
			case 'orphaned_commentmeta':
			case 'orphaned_termmeta':
				$m = self::meta_table( $kind );
				return self::pair( "SELECT COUNT(*), SUM(LENGTH(m.meta_key) + COALESCE(LENGTH(m.meta_value), 0)) FROM {$m['meta']} m LEFT JOIN {$m['owner']} o ON o.{$m['owner_id']} = m.{$m['ref']} WHERE o.{$m['owner_id']} IS NULL AND " . self::own_meta_excluded( 'm.meta_key' ) );
			case 'orphaned_relationships':
				$tax = self::post_taxonomies();
				if ( ! $tax ) {
					return array( 0, 0 );
				}
				// A link row holds three numbers and no text to measure.
				return array( self::value( self::relationships_sql( 'COUNT(*)', $tax ) ), null );
			case 'oembed_cache':
				$posts   = self::pair( "SELECT COUNT(*), SUM({$p_text}) FROM {$wpdb->posts} WHERE post_type = 'oembed_cache'" );
				$meta    = self::pair( $wpdb->prepare( "SELECT COUNT(*), SUM(LENGTH(meta_key) + COALESCE(LENGTH(meta_value), 0)) FROM {$wpdb->postmeta} WHERE meta_key LIKE %s", $wpdb->esc_like( '_oembed_' ) . '%' ) ); // phpcs:ignore WordPress.DB.PreparedSQL.InterpolatedNotPrepared -- core table name.
				$unsized = ( null === $posts[1] && $posts[0] > 0 ) || ( null === $meta[1] && $meta[0] > 0 );
				return array( $posts[0] + $meta[0], $unsized ? null : (int) $posts[1] + (int) $meta[1] );
		}
		throw new \RuntimeException( 'unknown_kind' );
	}

	/**
	 * Revisions beyond the newest `$keep` of each post, and their estimated size.
	 *
	 * The size is the share of all revision text those revisions make up by
	 * number — an estimate, which is all `bytes` claims to be.
	 *
	 * @param int $keep Revisions to keep.
	 * @return array
	 */
	private static function count_revisions( $keep ) {
		global $wpdb;
		$per_post = self::column( $wpdb->prepare( "SELECT COUNT(*) FROM {$wpdb->posts} WHERE post_type = 'revision' GROUP BY post_parent HAVING COUNT(*) > %d", $keep ) ); // phpcs:ignore WordPress.DB.PreparedSQL.InterpolatedNotPrepared -- core table name.
		$excess   = 0;
		foreach ( $per_post as $n ) {
			$excess += (int) $n - $keep;
		}
		if ( 0 === $excess ) {
			return array( 0, 0 );
		}
		$all = self::pair( "SELECT COUNT(*), SUM(LENGTH(post_content) + LENGTH(post_title) + LENGTH(post_excerpt)) FROM {$wpdb->posts} WHERE post_type = 'revision'" );
		if ( null === $all[1] || (int) $all[0] <= 0 ) {
			return array( $excess, null );
		}
		return array( $excess, (int) round( (float) $all[1] * $excess / (int) $all[0] ) );
	}

	/**
	 * Expired transients of this site: `[count, bytes]` over both halves.
	 *
	 * @return array
	 */
	private static function count_transients() {
		global $wpdb;
		$count = 0;
		$bytes = 0;
		foreach ( self::transient_prefixes() as $prefix ) {
			$timeout = $prefix . 'timeout_';
			$found   = self::pair(
				$wpdb->prepare(
					// phpcs:ignore WordPress.DB.PreparedSQL.InterpolatedNotPrepared -- core table name.
					"SELECT COUNT(*), SUM(LENGTH(t.option_name) + LENGTH(t.option_value) + COALESCE(LENGTH(v.option_name) + LENGTH(v.option_value), 0)) FROM {$wpdb->options} t LEFT JOIN {$wpdb->options} v ON v.option_name = CONCAT(%s, SUBSTRING(t.option_name, %d)) WHERE t.option_name LIKE %s AND t.option_name NOT LIKE %s AND t.option_value < %d",
					$prefix,
					strlen( $timeout ) + 1,
					$wpdb->esc_like( $timeout ) . '%',
					$wpdb->esc_like( $timeout . 'bulw_' ) . '%',
					time()
				)
			);
			$count += (int) $found[0];
			$bytes += (int) $found[1];
		}
		return array( $count, $bytes );
	}

	/**
	 * Size and reclaimable space of this site's own WordPress tables.
	 *
	 * @return array{total_bytes:int|null,overhead_bytes:int|null}
	 */
	public static function tables() {
		global $wpdb;
		$unknown = array(
			'total_bytes'    => null,
			'overhead_bytes' => null,
		);
		try {
			$names = array_values( (array) $wpdb->tables( 'blog' ) );
			if ( ! $names ) {
				return $unknown;
			}
			$sql = $wpdb->prepare(
				// phpcs:ignore WordPress.DB.PreparedSQLPlaceholders.UnfinishedPrepare -- the placeholder list is built from a count.
				'SELECT SUM(DATA_LENGTH + INDEX_LENGTH), SUM(DATA_FREE) FROM information_schema.TABLES WHERE TABLE_SCHEMA = DATABASE() AND TABLE_NAME IN (' . implode( ', ', array_fill( 0, count( $names ), '%s' ) ) . ')',
				$names
			);
			$row = $wpdb->get_row( $sql, ARRAY_N ); // phpcs:ignore WordPress.DB.PreparedSQL.NotPrepared -- prepared above.
			if ( '' !== (string) $wpdb->last_error || ! is_array( $row ) || null === $row[0] ) {
				return $unknown;
			}
			return array(
				'total_bytes'    => (int) $row[0],
				'overhead_bytes' => null === $row[1] ? null : (int) $row[1],
			);
		} catch ( \Throwable $e ) {
			return $unknown;
		}
	}

	// ------------------------------------------------------------------
	// Removing.
	// ------------------------------------------------------------------

	/**
	 * Remove one kind: `{deleted, failed, cut}`.
	 *
	 * @param string $kind Kind id.
	 * @param int    $keep Revisions to keep.
	 * @return array
	 * @throws \RuntimeException When a query fails.
	 */
	private static function remove( $kind, $keep ) {
		global $wpdb;
		switch ( $kind ) {
			case 'revisions':
				return self::remove_revisions( $keep );
			case 'auto_drafts':
				return self::remove_posts( 'auto-draft' );
			case 'trashed_posts':
				return self::remove_posts( 'trash' );
			case 'spam_comments':
				return self::remove_comments( 'spam' );
			case 'trashed_comments':
				return self::remove_comments( 'trash' );
			case 'expired_transients':
				return self::remove_transients();
			case 'orphaned_postmeta':
			case 'orphaned_commentmeta':
			case 'orphaned_termmeta':
				$m = self::meta_table( $kind );
				return self::remove_meta(
					$m,
					"SELECT m.meta_id, m.{$m['ref']} FROM {$m['meta']} m LEFT JOIN {$m['owner']} o ON o.{$m['owner_id']} = m.{$m['ref']} WHERE o.{$m['owner_id']} IS NULL AND " . self::own_meta_excluded( 'm.meta_key' ),
					"{$m['ref']} NOT IN (SELECT {$m['owner_id']} FROM {$m['owner']})"
				);
			case 'orphaned_relationships':
				return self::remove_relationships();
			case 'oembed_cache':
				$posts = self::remove_posts( '', 'oembed_cache' );
				if ( $posts['cut'] ) {
					return $posts;
				}
				$m    = self::meta_table( 'orphaned_postmeta' );
				$like = $wpdb->prepare( '%s', $wpdb->esc_like( '_oembed_' ) . '%' );
				$meta = self::remove_meta( $m, "SELECT m.meta_id, m.post_id FROM {$wpdb->postmeta} m WHERE m.meta_key LIKE {$like}", "meta_key LIKE {$like}" );
				return array(
					'deleted' => $posts['deleted'] + $meta['deleted'],
					'failed'  => $posts['failed'] || $meta['failed'],
					'cut'     => $meta['cut'],
				);
		}
		throw new \RuntimeException( 'unknown_kind' );
	}

	/**
	 * Delete revisions beyond the newest `$keep` of each post.
	 *
	 * @param int $keep Revisions to keep.
	 * @return array
	 */
	private static function remove_revisions( $keep ) {
		global $wpdb;
		$deleted = 0;
		$failed  = false;
		$after   = -1;
		while ( true ) {
			$parents = self::column( $wpdb->prepare( "SELECT post_parent FROM {$wpdb->posts} WHERE post_type = 'revision' AND post_parent > %d GROUP BY post_parent HAVING COUNT(*) > %d ORDER BY post_parent LIMIT %d", $after, $keep, self::BATCH ) ); // phpcs:ignore WordPress.DB.PreparedSQL.InterpolatedNotPrepared -- core table name.
			if ( ! $parents ) {
				return self::done( $deleted, $failed, false );
			}
			foreach ( $parents as $parent ) {
				$after = (int) $parent;
				if ( self::out_of_budget() ) {
					return self::done( $deleted, $failed, true );
				}
				// Newest first: everything past the first `$keep` goes.
				$ids = self::column( $wpdb->prepare( "SELECT ID FROM {$wpdb->posts} WHERE post_type = 'revision' AND post_parent = %d ORDER BY post_date DESC, ID DESC LIMIT %d OFFSET %d", $after, self::$left, $keep ) ); // phpcs:ignore WordPress.DB.PreparedSQL.InterpolatedNotPrepared -- core table name.
				foreach ( $ids as $id ) {
					if ( self::out_of_budget() ) {
						return self::done( $deleted, $failed, true );
					}
					--self::$left;
					$gone = wp_delete_post_revision( (int) $id );
					if ( $gone && ! is_wp_error( $gone ) ) {
						++$deleted;
					} else {
						$failed = true;
					}
				}
			}
			if ( count( $parents ) < self::BATCH ) {
				return self::done( $deleted, $failed, false );
			}
		}
	}

	/**
	 * Delete posts in one status (or of one type), permanently.
	 *
	 * @param string $status Post status, or '' with `$type`.
	 * @param string $type   Post type, or '' with `$status`.
	 * @return array
	 */
	private static function remove_posts( $status, $type = '' ) {
		global $wpdb;
		$where   = '' !== $type ? $wpdb->prepare( 'post_type = %s', $type ) : self::posts_where( $status );
		$deleted = 0;
		$failed  = false;
		$after   = 0;
		while ( true ) {
			$ids = self::column( $wpdb->prepare( "SELECT ID FROM {$wpdb->posts} WHERE {$where} AND ID > %d ORDER BY ID LIMIT %d", $after, self::BATCH ) ); // phpcs:ignore WordPress.DB.PreparedSQL.InterpolatedNotPrepared -- core table name and a clause built from constants.
			foreach ( $ids as $id ) {
				$after = (int) $id;
				if ( self::out_of_budget() ) {
					return self::done( $deleted, $failed, true );
				}
				$post = get_post( $after );
				if ( ! $post ) {
					continue;
				}
				// The row as it is now: never an attachment, never one of ours,
				// never a post that left the status since it was listed.
				if ( 'attachment' === $post->post_type || 0 === strpos( (string) $post->post_type, 'bulw_' )
					|| ( '' !== $type ? $type !== $post->post_type : $status !== $post->post_status ) ) {
					continue;
				}
				--self::$left;
				$gone = wp_delete_post( $after, true );
				if ( $gone ) {
					++$deleted;
				} else {
					$failed = true;
				}
			}
			if ( count( $ids ) < self::BATCH ) {
				return self::done( $deleted, $failed, false );
			}
		}
	}

	/**
	 * Delete comments in one status, permanently.
	 *
	 * @param string $status `spam` or `trash`.
	 * @return array
	 */
	private static function remove_comments( $status ) {
		global $wpdb;
		$where   = self::comments_where( $status );
		$deleted = 0;
		$failed  = false;
		$after   = 0;
		while ( true ) {
			$ids = self::column( $wpdb->prepare( "SELECT comment_ID FROM {$wpdb->comments} WHERE {$where} AND comment_ID > %d ORDER BY comment_ID LIMIT %d", $after, self::BATCH ) ); // phpcs:ignore WordPress.DB.PreparedSQL.InterpolatedNotPrepared -- core table name and a clause built from constants.
			foreach ( $ids as $id ) {
				$after = (int) $id;
				if ( self::out_of_budget() ) {
					return self::done( $deleted, $failed, true );
				}
				--self::$left;
				if ( wp_delete_comment( $after, true ) ) {
					++$deleted;
				} else {
					$failed = true;
				}
			}
			if ( count( $ids ) < self::BATCH ) {
				return self::done( $deleted, $failed, false );
			}
		}
	}

	/**
	 * Delete expired transients, both halves, through `delete_option()`.
	 *
	 * @return array
	 */
	private static function remove_transients() {
		global $wpdb;
		$deleted = 0;
		$failed  = false;
		foreach ( self::transient_prefixes() as $prefix ) {
			$timeout = $prefix . 'timeout_';
			$after   = 0;
			while ( true ) {
				$rows = self::rows(
					$wpdb->prepare(
						// phpcs:ignore WordPress.DB.PreparedSQL.InterpolatedNotPrepared -- core table name.
						"SELECT option_id, option_name FROM {$wpdb->options} WHERE option_name LIKE %s AND option_name NOT LIKE %s AND option_value < %d AND option_id > %d ORDER BY option_id LIMIT %d",
						$wpdb->esc_like( $timeout ) . '%',
						$wpdb->esc_like( $timeout . 'bulw_' ) . '%',
						time(),
						$after,
						self::BATCH
					)
				);
				foreach ( $rows as $row ) {
					$after = (int) $row[0];
					if ( self::out_of_budget() ) {
						return self::done( $deleted, $failed, true );
					}
					$name = substr( (string) $row[1], strlen( $timeout ) );
					--self::$left;
					delete_option( $prefix . $name );
					if ( delete_option( $timeout . $name ) ) {
						++$deleted;
					} else {
						$failed = true;
					}
				}
				if ( count( $rows ) < self::BATCH ) {
					break;
				}
			}
		}
		return self::done( $deleted, $failed, false );
	}

	/**
	 * Delete meta rows by primary key, re-checking `$still` in the statement.
	 *
	 * @param array  $m      Table description from `meta_table()`.
	 * @param string $select Query listing `meta_id, owner id` (no ORDER/LIMIT).
	 * @param string $still  Condition the row must still meet when deleted.
	 * @return array
	 * @throws \RuntimeException When a query fails.
	 */
	private static function remove_meta( array $m, $select, $still ) {
		global $wpdb;
		$deleted = 0;
		$after   = 0;
		while ( true ) {
			if ( self::out_of_budget() ) {
				return self::done( $deleted, false, true );
			}
			$rows = self::rows( $wpdb->prepare( "{$select} AND m.meta_id > %d ORDER BY m.meta_id LIMIT %d", $after, min( self::BATCH, self::$left ) ) ); // phpcs:ignore WordPress.DB.PreparedSQL.InterpolatedNotPrepared -- built from core table names and constants.
			if ( ! $rows ) {
				return self::done( $deleted, false, false );
			}
			$ids    = array();
			$owners = array();
			foreach ( $rows as $row ) {
				$ids[]                   = (int) $row[0];
				$owners[ (int) $row[1] ] = true;
				$after                   = (int) $row[0];
			}
			$sql = $wpdb->prepare(
				// phpcs:ignore WordPress.DB.PreparedSQL.InterpolatedNotPrepared, WordPress.DB.PreparedSQLPlaceholders.UnfinishedPrepare -- core table name; the placeholder list is built from a count.
				"DELETE FROM {$m['meta']} WHERE meta_id IN (" . implode( ', ', array_fill( 0, count( $ids ), '%d' ) ) . ") AND {$still}",
				$ids
			);
			$n = $wpdb->query( $sql ); // phpcs:ignore WordPress.DB.PreparedSQL.NotPrepared -- prepared above.
			if ( false === $n || '' !== (string) $wpdb->last_error ) {
				throw new \RuntimeException( 'query_failed' );
			}
			$deleted    += (int) $n;
			self::$left -= count( $ids );
			foreach ( array_keys( $owners ) as $owner ) {
				wp_cache_delete( $owner, $m['cache'] );
			}
			if ( count( $rows ) < self::BATCH && self::$left > 0 ) {
				return self::done( $deleted, false, false );
			}
		}
	}

	/**
	 * Delete term links to posts that no longer exist, and recount the terms.
	 *
	 * @return array
	 * @throws \RuntimeException When a query fails.
	 */
	private static function remove_relationships() {
		global $wpdb;
		$tax = self::post_taxonomies();
		if ( ! $tax ) {
			return self::done( 0, false, false );
		}
		$deleted = 0;
		$touched = array();
		$cut     = false;
		while ( ! $cut ) {
			if ( self::out_of_budget() ) {
				$cut = true;
				break;
			}
			// Deleted rows drop out of the query, so each batch reads from the top.
			$rows = self::rows( self::relationships_sql( 'r.object_id, r.term_taxonomy_id, t.taxonomy', $tax ) . $wpdb->prepare( ' ORDER BY r.object_id, r.term_taxonomy_id LIMIT %d', min( self::BATCH, self::$left ) ) );
			if ( ! $rows ) {
				break;
			}
			$progress = 0;
			foreach ( $rows as $row ) {
				$n = $wpdb->query( // phpcs:ignore WordPress.DB.PreparedSQL.NotPrepared -- prepared here.
					$wpdb->prepare(
						// phpcs:ignore WordPress.DB.PreparedSQL.InterpolatedNotPrepared -- core table names.
						"DELETE FROM {$wpdb->term_relationships} WHERE object_id = %d AND term_taxonomy_id = %d AND object_id NOT IN (SELECT ID FROM {$wpdb->posts})",
						(int) $row[0],
						(int) $row[1]
					)
				);
				if ( false === $n || '' !== (string) $wpdb->last_error ) {
					self::recount( $touched );
					throw new \RuntimeException( 'query_failed' );
				}
				--self::$left;
				$deleted                                     += (int) $n;
				$progress                                    += (int) $n;
				$touched[ (string) $row[2] ][ (int) $row[1] ] = true;
				wp_cache_delete( (int) $row[0], $row[2] . '_relationships' );
			}
			if ( 0 === $progress || count( $rows ) < self::BATCH ) {
				break;
			}
		}
		self::recount( $touched );
		return self::done( $deleted, false, $cut );
	}

	/**
	 * Recount the terms whose links were removed.
	 *
	 * @param array $touched `taxonomy => [term_taxonomy_id => true]`.
	 */
	private static function recount( array $touched ) {
		foreach ( $touched as $taxonomy => $ids ) {
			if ( function_exists( 'wp_update_term_count_now' ) ) {
				wp_update_term_count_now( array_keys( $ids ), $taxonomy );
			}
		}
	}

	// ------------------------------------------------------------------
	// Helpers.
	// ------------------------------------------------------------------

	/**
	 * A remover's answer.
	 *
	 * @param int  $deleted Rows deleted.
	 * @param bool $failed  Whether core refused a row.
	 * @param bool $cut     Whether the budget stopped it.
	 * @return array
	 */
	private static function done( $deleted, $failed, $cut ) {
		return array(
			'deleted' => (int) $deleted,
			'failed'  => (bool) $failed,
			'cut'     => (bool) $cut,
		);
	}

	/**
	 * Posts of one status that may be deleted: never attachments, never ours;
	 * auto-drafts only once core would have dropped them itself.
	 *
	 * @param string $status Post status.
	 * @return string SQL condition.
	 */
	private static function posts_where( $status ) {
		global $wpdb;
		$where = $wpdb->prepare( "post_status = %s AND post_type <> 'attachment' AND post_type NOT LIKE %s", $status, $wpdb->esc_like( 'bulw_' ) . '%' );
		if ( 'auto-draft' === $status ) {
			$offset = function_exists( 'get_option' ) ? (float) get_option( 'gmt_offset', 0 ) : 0.0;
			$where .= $wpdb->prepare( ' AND post_date < %s', gmdate( 'Y-m-d H:i:s', (int) ( time() + $offset * 3600 - self::AUTO_DRAFT_AGE ) ) );
		}
		return $where;
	}

	/**
	 * Comments of one status that may be deleted.
	 *
	 * @param string $status `spam` or `trash`.
	 * @return string SQL condition.
	 */
	private static function comments_where( $status ) {
		global $wpdb;
		return $wpdb->prepare( 'comment_approved = %s AND comment_type NOT LIKE %s', $status, $wpdb->esc_like( 'bulw_' ) . '%' );
	}

	/**
	 * Meta keys of this plugin, which are never judged orphaned.
	 *
	 * @param string $column Column.
	 * @return string SQL condition.
	 */
	private static function own_meta_excluded( $column ) {
		global $wpdb;
		return $wpdb->prepare( "{$column} NOT LIKE %s AND {$column} NOT LIKE %s", $wpdb->esc_like( 'bulw_' ) . '%', $wpdb->esc_like( '_bulw_' ) . '%' ); // phpcs:ignore WordPress.DB.PreparedSQL.InterpolatedNotPrepared -- a fixed column name.
	}

	/**
	 * Which tables an orphaned-meta kind spans.
	 *
	 * @param string $kind Kind id.
	 * @return array{meta:string,ref:string,owner:string,owner_id:string,cache:string}
	 */
	private static function meta_table( $kind ) {
		global $wpdb;
		if ( 'orphaned_commentmeta' === $kind ) {
			return array(
				'meta'     => $wpdb->commentmeta,
				'ref'      => 'comment_id',
				'owner'    => $wpdb->comments,
				'owner_id' => 'comment_ID',
				'cache'    => 'comment_meta',
			);
		}
		if ( 'orphaned_termmeta' === $kind ) {
			return array(
				'meta'     => $wpdb->termmeta,
				'ref'      => 'term_id',
				'owner'    => $wpdb->terms,
				'owner_id' => 'term_id',
				'cache'    => 'term_meta',
			);
		}
		return array(
			'meta'     => $wpdb->postmeta,
			'ref'      => 'post_id',
			'owner'    => $wpdb->posts,
			'owner_id' => 'ID',
			'cache'    => 'post_meta',
		);
	}

	/**
	 * Taxonomies registered for post types and nothing else — the only ones
	 * where "no post has this ID" means the link is dead.
	 *
	 * @return array
	 */
	private static function post_taxonomies() {
		$out = array();
		foreach ( (array) get_taxonomies( array(), 'objects' ) as $name => $taxonomy ) {
			$types = isset( $taxonomy->object_type ) ? (array) $taxonomy->object_type : array();
			if ( ! $types || 'link_category' === $name || 0 === strpos( (string) $name, 'bulw_' ) ) {
				continue;
			}
			foreach ( $types as $type ) {
				if ( ! post_type_exists( $type ) ) {
					continue 2;
				}
			}
			$out[] = (string) $name;
		}
		return $out;
	}

	/**
	 * Term links of post taxonomies whose post is gone.
	 *
	 * @param string $columns Columns to select.
	 * @param array  $tax     Taxonomy names.
	 * @return string SQL.
	 */
	private static function relationships_sql( $columns, array $tax ) {
		global $wpdb;
		return $wpdb->prepare(
			// phpcs:ignore WordPress.DB.PreparedSQL.InterpolatedNotPrepared, WordPress.DB.PreparedSQLPlaceholders.UnfinishedPrepare -- core table names; the placeholder list is built from a count.
			"SELECT {$columns} FROM {$wpdb->term_relationships} r INNER JOIN {$wpdb->term_taxonomy} t ON t.term_taxonomy_id = r.term_taxonomy_id LEFT JOIN {$wpdb->posts} p ON p.ID = r.object_id WHERE p.ID IS NULL AND t.taxonomy IN (" . implode( ', ', array_fill( 0, count( $tax ), '%s' ) ) . ')',
			$tax
		);
	}

	/**
	 * Option-name prefixes of this site's transients. Network-wide ones live
	 * in the network's table on multisite and are not this site's to remove.
	 *
	 * @return array
	 */
	private static function transient_prefixes() {
		return ( function_exists( 'is_multisite' ) && is_multisite() ) ? array( '_transient_' ) : array( '_transient_', '_site_transient_' );
	}

	/**
	 * One value, or a failure.
	 *
	 * @param string $sql Prepared SQL.
	 * @return string|null
	 */
	private static function value( $sql ) {
		global $wpdb;
		$v = $wpdb->get_var( $sql ); // phpcs:ignore WordPress.DB.PreparedSQL.NotPrepared -- prepared by the caller.
		self::check();
		return $v;
	}

	/**
	 * `[count, sum|null]` from a two-column aggregate.
	 *
	 * @param string $sql Prepared SQL.
	 * @return array
	 * @throws \RuntimeException When a query fails.
	 */
	private static function pair( $sql ) {
		global $wpdb;
		$row = $wpdb->get_row( $sql, ARRAY_N ); // phpcs:ignore WordPress.DB.PreparedSQL.NotPrepared -- prepared by the caller.
		self::check();
		if ( ! is_array( $row ) ) {
			throw new \RuntimeException( 'query_failed' );
		}
		return array( (int) $row[0], null === $row[1] ? null : (int) $row[1] );
	}

	/**
	 * One column of a result.
	 *
	 * @param string $sql Prepared SQL.
	 * @return array
	 */
	private static function column( $sql ) {
		global $wpdb;
		$col = $wpdb->get_col( $sql ); // phpcs:ignore WordPress.DB.PreparedSQL.NotPrepared -- prepared by the caller.
		self::check();
		return is_array( $col ) ? $col : array();
	}

	/**
	 * Rows as numeric arrays.
	 *
	 * @param string $sql Prepared SQL.
	 * @return array
	 */
	private static function rows( $sql ) {
		global $wpdb;
		$rows = $wpdb->get_results( $sql, ARRAY_N ); // phpcs:ignore WordPress.DB.PreparedSQL.NotPrepared -- prepared by the caller.
		self::check();
		return is_array( $rows ) ? $rows : array();
	}

	/**
	 * Turn a database error into a failure of the kind being worked on.
	 *
	 * @throws \RuntimeException When the last query failed.
	 */
	private static function check() {
		global $wpdb;
		if ( '' !== (string) $wpdb->last_error ) {
			throw new \RuntimeException( 'query_failed' );
		}
	}
}
