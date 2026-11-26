<?php
/**
 * What a compromise leaves in the database rather than on the disk (scan Layer
 * B, beside the signatures; 1.31.0).
 *
 * Every other part of the scan reads files, and a large share of what the
 * advisories for WordPress plugin vulnerabilities describe never touches one.
 * A stored-XSS bug is exploited by writing a `<script>` into a post or an
 * option; a privilege-escalation bug by creating an administrator; an
 * unauthenticated option update by pointing `siteurl` somewhere else or
 * dropping a payload into a widget. The site then serves the attack from its
 * own database, every file on it verifies clean against wordpress.org, and the
 * scan reports a clean site.
 *
 * **The hub supplies patterns, never queries.** A rule names a target from a
 * fixed list — `option`, `post`, `user`, `cron` — and a regex over one of its
 * values; this class owns every SQL statement that runs. A hub that could send
 * SQL would be sending code, and this plugin runs no code from anywhere but its
 * own files: that is both the wordpress.org rule and the only defensible
 * position for something installed on somebody else's server.
 *
 * **What leaves the site is redacted.** Options hold API keys, licence keys and
 * SMTP passwords, and a rule is a question anyone who can write one on the hub
 * gets to ask of every site. So an excerpt from an option, a cron entry or an
 * unpublished post goes through `Redactor` first. A *published* post's excerpt
 * does not: that content is on the public web already, and the injected domain
 * in it is the evidence an operator needs.
 *
 * **Bounded like the file walk.** It runs as the scan's last phase, across as
 * many cron ticks as it needs, with a keyset cursor per table (`WHERE ID > n`,
 * so a row written mid-scan can neither be skipped nor seen twice), a cap on
 * rows per table, on value size and on findings per rule — a campaign that
 * injected the same script into ten thousand posts is one finding group with
 * twenty-five examples, not a result too large to post back.
 *
 * Findings use the scan's own shape with `type: 'database'` and a pseudo-path
 * (`db:options/<name>`, `db:posts/<id>`, `db:users/<id>`, `db:cron/<hook>`). The
 * hub renders any path, and offers a diff only for integrity ids, so nothing
 * there needed to learn about them; `File_Reader` resolves the path under
 * ABSPATH, finds nothing and refuses, which is right.
 *
 * @package JGMaintenance
 */

namespace JGMaintenance\Scan;

defined( 'ABSPATH' ) || exit;

/**
 * Scans options, posts, users and cron entries.
 */
class Database_Scanner {

	/**
	 * Rows fetched per query.
	 *
	 * Each row can carry up to `MAX_VALUE_BYTES`, so this is also the memory
	 * one query may cost: 200 was up to 200 MB in one `get_results()`, past
	 * any shared host's memory limit — and a memory fatal is not a
	 * `Throwable`, so the scan died with nothing saved and nothing reported
	 * (1.34.0). 25 keeps the worst case at 25 MB.
	 */
	const BATCH = 25;

	/** Values larger than this are skipped: a cache blob, not an injection. */
	const MAX_VALUE_BYTES = 1048576; // 1 MB.

	/** Most rows read from one table in one scan. */
	const MAX_ROWS = 250000;

	/** Most findings one rule raises in one scan. */
	const MAX_PER_RULE = 25;

	/** Tables, in the order they are read. */
	const TARGETS = array( 'option', 'post', 'user', 'cron' );

	/** Structural id: an administrator WordPress' own user list does not show. */
	const ADMIN_HIDDEN = 'db_admin_hidden';

	/**
	 * The built-in rules, as the hub publishes them (1.42.0).
	 *
	 * Deliberately few and narrow, for the reason the signature table is: a
	 * false positive here is an agency told a customer's content is malware.
	 * They lived in this file until hosting providers' malware scanners started
	 * quarantining the plugin over the decoder chains a database rule has to
	 * spell out; the hub's `sites/scanner_builtins.json` holds them now, and a
	 * site that has not fetched it runs only the structural `db_admin_hidden`.
	 *
	 * @return array
	 */
	public static function builtin_rules() {
		// `method_exists`, for `rules()`' reason below: an interrupted swap can
		// leave a `Rule_Set` from before 1.42.0 beside this file.
		if ( ! method_exists( __NAMESPACE__ . '\Rule_Set', 'builtin_database_rules' ) ) {
			return array();
		}
		return Rule_Set::builtin_database_rules();
	}

	/**
	 * The rules this scan runs: the hub's built-ins minus what it withdrew, plus its own.
	 *
	 * @return array
	 */
	public static function rules() {
		$withdrawn = class_exists( __NAMESPACE__ . '\Rule_Set' ) ? array( Rule_Set::class, 'is_withdrawn' ) : null;
		$rules     = array();
		$seen      = array( self::ADMIN_HIDDEN => true );
		foreach ( self::builtin_rules() as $rule ) {
			$seen[ $rule['id'] ] = true;
			if ( null === $withdrawn || ! call_user_func( $withdrawn, $rule['id'] ) ) {
				$rules[] = $rule;
			}
		}
		// `method_exists`, not `class_exists`: an interrupted file swap can leave
		// this file beside a `Rule_Set` from before 1.31.0, which has the class
		// and not the method. That tree scans with the built-ins, never fatals.
		if ( method_exists( __NAMESPACE__ . '\Rule_Set', 'database_rules' ) ) {
			foreach ( Rule_Set::database_rules() as $rule ) {
				// A hub rule may not take over a built-in id, for `Rule_Set`'s reason.
				if ( ! isset( $seen[ $rule['id'] ] ) ) {
					$seen[ $rule['id'] ] = true;
					$rules[]             = $rule;
				}
			}
		}
		return $rules;
	}

	/**
	 * A fresh cursor.
	 *
	 * @return array
	 */
	public static function start() {
		return array(
			'target' => 0,
			'after'  => 0,
			'rows'   => 0,
			'hits'   => array(),
			'done'   => false,
		);
	}

	/**
	 * Advance until finished or out of time.
	 *
	 * @param array $cursor   Cursor from `start()` or a previous call.
	 * @param float $deadline microtime(true) at which to stop.
	 * @return array{cursor:array,findings:array}
	 */
	public static function step( array $cursor, $deadline ) {
		$findings = array();
		$rules    = self::by_target( self::rules() );

		while ( empty( $cursor['done'] ) ) {
			if ( ! isset( self::TARGETS[ $cursor['target'] ] ) ) {
				$cursor['done'] = true;
				break;
			}
			$target = self::TARGETS[ $cursor['target'] ];

			if ( 'user' === $target && 0 === (int) $cursor['after'] ) {
				$findings = array_merge( $findings, self::hidden_admins() );
			}

			$finished = true;
			if ( ! empty( $rules[ $target ] ) && $cursor['rows'] < self::MAX_ROWS ) {
				$finished = self::batch( $target, $rules[ $target ], $cursor, $findings );
			}
			if ( $finished ) {
				++$cursor['target'];
				$cursor['after'] = 0;
				$cursor['rows']  = 0;
			}

			if ( microtime( true ) >= $deadline ) {
				break;
			}
		}

		return array(
			'cursor'   => $cursor,
			'findings' => $findings,
		);
	}

	/**
	 * Group rules by target.
	 *
	 * @param array $rules Rules.
	 * @return array
	 */
	private static function by_target( array $rules ) {
		$out = array();
		foreach ( $rules as $rule ) {
			$out[ $rule['target'] ][] = $rule;
		}
		return $out;
	}

	/**
	 * Read one batch of one table. Returns whether the table is finished.
	 *
	 * @param string $target   Target.
	 * @param array  $rules    Rules for it.
	 * @param array  $cursor   Cursor, advanced in place.
	 * @param array  $findings Findings, appended in place.
	 * @return bool
	 */
	private static function batch( $target, array $rules, array &$cursor, array &$findings ) {
		switch ( $target ) {
			case 'option':
				$page = self::option_rows( $rules, (int) $cursor['after'] );
				break;
			case 'post':
				$page = self::post_rows( (int) $cursor['after'] );
				break;
			case 'user':
				$page = self::user_rows( (int) $cursor['after'] );
				break;
			default:
				// Cron is one option holding every event: read in one go.
				$page = self::cron_rows();
		}

		$cursor['after'] = max( (int) $cursor['after'], (int) $page['last'] );
		$cursor['rows'] += (int) $page['read'];

		foreach ( $page['rows'] as $row ) {
			foreach ( $rules as $rule ) {
				$hits = isset( $cursor['hits'][ $rule['id'] ] ) ? (int) $cursor['hits'][ $rule['id'] ] : 0;
				if ( $hits >= self::MAX_PER_RULE || ! self::applies( $rule, $row ) ) {
					continue;
				}
				$subject = self::subject( $rule, $row );
				if ( '' === $subject || ! preg_match( $rule['pattern'], $subject, $m, PREG_OFFSET_CAPTURE ) ) {
					continue;
				}
				$cursor['hits'][ $rule['id'] ] = $hits + 1;
				// A value starts outside any string, so everything before the
				// match is what says whether the match opens inside one.
				$findings[] = self::finding( $rule, $row['path'], $m[0][0], ! empty( $row['public'] ), substr( $subject, 0, (int) $m[0][1] ), $subject );
			}
		}

		return ! $page['more'] || $cursor['rows'] >= self::MAX_ROWS;
	}

	/**
	 * One page of rows: `{rows, last, read, more}`.
	 *
	 * `last` and `read` describe what the query returned and `rows` what
	 * survived filtering — kept apart so a page this class filtered down still
	 * moves the cursor past every row it read.
	 *
	 * @param array  $rows   Rows in the scanner's shape.
	 * @param array  $result Raw rows.
	 * @param string $key    Raw key column.
	 * @param bool   $paged  Whether the query was a keyset page.
	 * @return array
	 */
	private static function page( array $rows, array $result, $key, $paged ) {
		return array(
			'rows' => $rows,
			'last' => empty( $result ) ? 0 : (int) $result[ count( $result ) - 1 ][ $key ],
			'read' => count( $result ),
			'more' => $paged && count( $result ) >= self::BATCH,
		);
	}

	/**
	 * Whether a rule's own narrowing lets it look at a row.
	 *
	 * @param array $rule Rule.
	 * @param array $row  Row.
	 * @return bool
	 */
	public static function applies( array $rule, array $row ) {
		if ( 'option' === $rule['target'] ) {
			$names        = isset( $rule['names'] ) ? $rule['names'] : array();
			$name_pattern = isset( $rule['name_pattern'] ) ? $rule['name_pattern'] : '';
			if ( empty( $names ) && '' === $name_pattern ) {
				return true;
			}
			return in_array( $row['name'], $names, true ) || ( '' !== $name_pattern && preg_match( $name_pattern, $row['name'] ) );
		}
		if ( 'post' === $rule['target'] && ! empty( $rule['post_types'] ) ) {
			return in_array( $row['type'], $rule['post_types'], true );
		}
		return true;
	}

	/**
	 * Whether a rule fires on a row, exactly as `batch()` asks it.
	 *
	 * Public for `Database_Cleaner` (1.45.0), which asks it once more of a row
	 * the last scan flagged before deleting anything: a value repaired by hand
	 * since the scan must not be deleted on the strength of what it used to say.
	 *
	 * @param array $rule Rule.
	 * @param array $row  Row in the scanner's shape.
	 * @return bool
	 */
	public static function matches( array $rule, array $row ) {
		if ( ! isset( $rule['target'], $rule['pattern'] ) || ! self::applies( $rule, $row ) ) {
			return false;
		}
		$subject = self::subject( $rule, $row );
		return '' !== $subject && 1 === preg_match( $rule['pattern'], $subject );
	}

	/**
	 * One row, in the shape `batch()` hands to the rules, from its pseudo-path.
	 *
	 * `null` when the path names nothing this scanner reads, or a row that no
	 * longer exists — the cleaner tells those two apart itself, by the path.
	 *
	 * @param string $path `db:options/<name>`, `db:posts/<id>`, `db:users/<id>` or `db:cron/<hook>`.
	 * @return array|null `{target, key, row}`, the row null when it is gone.
	 */
	public static function row_for_path( $path ) {
		global $wpdb;
		if ( ! preg_match( '#\Adb:(options|posts|users|cron)/(.+)\z#s', (string) $path, $m ) ) {
			return null;
		}
		$kind = $m[1];
		$key  = $m[2];

		if ( 'options' === $kind ) {
			// phpcs:ignore WordPress.DB.DirectDatabaseQuery.DirectQuery, WordPress.DB.DirectDatabaseQuery.NoCaching -- the row as stored, below every option filter.
			$raw  = $wpdb->get_results( $wpdb->prepare( "SELECT option_id, option_name, option_value FROM {$wpdb->options} WHERE option_name = %s LIMIT 1", $key ), ARRAY_A );
			$rows = self::option_shape( is_array( $raw ) ? $raw : array() );
			return array(
				'target' => 'option',
				'key'    => $key,
				'row'    => $rows ? $rows[0] : null,
			);
		}
		if ( 'cron' === $kind ) {
			$found = null;
			foreach ( self::cron_rows()['rows'] as $row ) {
				if ( $row['value'] === $key ) {
					$found = $row;
					break;
				}
			}
			return array(
				'target' => 'cron',
				'key'    => $key,
				'row'    => $found,
			);
		}
		if ( ! ctype_digit( $key ) || (int) $key < 1 ) {
			return null;
		}
		$id   = (int) $key;
		$page = 'posts' === $kind ? self::post_rows( $id - 1 ) : self::user_rows( $id - 1 );
		$row  = null;
		foreach ( $page['rows'] as $candidate ) {
			if ( 'db:' . $kind . '/' . $id === $candidate['path'] ) {
				$row = $candidate;
				break;
			}
		}
		return array(
			'target' => 'posts' === $kind ? 'post' : 'user',
			'key'    => $id,
			'row'    => $row,
		);
	}

	/**
	 * The text a rule matches against in a row.
	 *
	 * @param array $rule Rule.
	 * @param array $row  Row.
	 * @return string
	 */
	private static function subject( array $rule, array $row ) {
		if ( 'user' === $rule['target'] ) {
			$field = isset( $rule['field'] ) ? $rule['field'] : 'login';
			return isset( $row[ $field ] ) ? (string) $row[ $field ] : '';
		}
		return (string) $row['value'];
	}

	/**
	 * Options to read: every row by keyset, or only the named ones.
	 *
	 * When every option rule names its options and none uses a name pattern,
	 * the whole table is not read at all — `siteurl` is one indexed lookup,
	 * and most hub rules about options are about one or two of them.
	 *
	 * @param array $rules Option rules.
	 * @param int   $after Last option_id read.
	 * @return array
	 */
	private static function option_rows( array $rules, $after ) {
		global $wpdb;

		$named = array();
		foreach ( $rules as $rule ) {
			if ( empty( $rule['names'] ) || ! empty( $rule['name_pattern'] ) ) {
				$named = null;
				break;
			}
			$named = array_merge( $named, $rule['names'] );
		}

		if ( null !== $named ) {
			$named        = array_values( array_unique( $named ) );
			$placeholders = implode( ', ', array_fill( 0, count( $named ), '%s' ) );
			// phpcs:ignore WordPress.DB.DirectDatabaseQuery.DirectQuery, WordPress.DB.DirectDatabaseQuery.NoCaching, WordPress.DB.PreparedSQL.InterpolatedNotPrepared, WordPress.DB.PreparedSQLPlaceholders.UnfinishedPrepare -- a read-only scan of the options table; the placeholder list is built from a count.
			$result = $wpdb->get_results( $wpdb->prepare( "SELECT option_id, option_name, option_value FROM {$wpdb->options} WHERE option_name IN ($placeholders) ORDER BY option_id ASC", $named ), ARRAY_A );
			$result = is_array( $result ) ? $result : array();
			return self::page( self::option_shape( $result ), $result, 'option_id', false );
		}

		// An oversized value is read as '' rather than filtered out in SQL, so
		// the keyset cursor still sees its row and moves past it.
		// phpcs:ignore WordPress.DB.DirectDatabaseQuery.DirectQuery, WordPress.DB.DirectDatabaseQuery.NoCaching -- a read-only scan of the options table.
		$result = $wpdb->get_results( $wpdb->prepare( "SELECT option_id, option_name, IF(LENGTH(option_value) <= %d, option_value, '') AS option_value FROM {$wpdb->options} WHERE option_id > %d ORDER BY option_id ASC LIMIT %d", self::MAX_VALUE_BYTES, $after, self::BATCH ), ARRAY_A );
		$result = is_array( $result ) ? $result : array();
		return self::page( self::option_shape( $result ), $result, 'option_id', true );
	}

	/**
	 * Option rows in the scanner's shape, minus this plugin's own.
	 *
	 * `bulw_settings` holds the hub's published rules — the text of every
	 * pattern this scan runs — and a scanner reading its own signature table is
	 * the oldest false positive there is.
	 *
	 * @param array $result Raw rows.
	 * @return array
	 */
	private static function option_shape( array $result ) {
		$rows = array();
		foreach ( $result as $raw ) {
			$name = (string) $raw['option_name'];
			if ( preg_match( '/\A(?:_site)?(?:_transient_(?:timeout_)?)?bulw_/', $name ) ) {
				continue;
			}
			$rows[] = array(
				'name'  => $name,
				'value' => (string) $raw['option_value'],
				'path'  => 'db:options/' . $name,
			);
		}
		return $rows;
	}

	/**
	 * Posts to read.
	 *
	 * Revisions are skipped — each repeats a post the scan already reads, and a
	 * campaign that injected a thousand posts would be reported ten times over —
	 * as are auto-drafts and the trash.
	 *
	 * @param int $after Last ID read.
	 * @return array
	 */
	private static function post_rows( $after ) {
		global $wpdb;
		// phpcs:ignore WordPress.DB.DirectDatabaseQuery.DirectQuery, WordPress.DB.DirectDatabaseQuery.NoCaching -- a read-only scan of post content.
		$result = $wpdb->get_results( $wpdb->prepare( "SELECT ID, post_type, post_status, post_password, IF(LENGTH(post_content) <= %d, post_content, '') AS post_content FROM {$wpdb->posts} WHERE ID > %d ORDER BY ID ASC LIMIT %d", self::MAX_VALUE_BYTES, $after, self::BATCH ), ARRAY_A );
		$result = is_array( $result ) ? $result : array();
		$rows   = array();
		foreach ( $result as $raw ) {
			if ( 'revision' === $raw['post_type'] || in_array( $raw['post_status'], array( 'auto-draft', 'trash' ), true ) ) {
				continue;
			}
			$rows[] = array(
				'type'   => (string) $raw['post_type'],
				'value'  => (string) $raw['post_content'],
				// Public means anyone can read it: published, not behind a post
				// password, and of a type the front end shows. Form-submission
				// stores (Flamingo) publish rows nobody is meant to see.
				'public' => 'publish' === $raw['post_status'] && empty( $raw['post_password'] )
					&& ( function_exists( 'is_post_type_viewable' )
						? is_post_type_viewable( (string) $raw['post_type'] )
						: in_array( $raw['post_type'], array( 'post', 'page' ), true ) ),
				'path'   => 'db:posts/' . (int) $raw['ID'],
			);
		}
		return self::page( $rows, $result, 'ID', true );
	}

	/**
	 * Users to read.
	 *
	 * @param int $after Last ID read.
	 * @return array
	 */
	private static function user_rows( $after ) {
		global $wpdb;
		// phpcs:ignore WordPress.DB.DirectDatabaseQuery.DirectQuery, WordPress.DB.DirectDatabaseQuery.NoCaching -- a read-only scan, deliberately below get_users() and every filter on it.
		$result = $wpdb->get_results( $wpdb->prepare( "SELECT ID, user_login, user_email, display_name, user_url FROM {$wpdb->users} WHERE ID > %d ORDER BY ID ASC LIMIT %d", $after, self::BATCH ), ARRAY_A );
		$result = is_array( $result ) ? $result : array();
		$rows   = array();
		foreach ( $result as $raw ) {
			$rows[] = array(
				'login'        => (string) $raw['user_login'],
				'email'        => (string) $raw['user_email'],
				'display_name' => (string) $raw['display_name'],
				'url'          => (string) $raw['user_url'],
				// Every user field is already in the hub's own inventory.
				'public'       => true,
				'path'         => 'db:users/' . (int) $raw['ID'],
			);
		}
		return self::page( $rows, $result, 'ID', true );
	}

	/**
	 * Every scheduled event, one row per hook.
	 *
	 * The hook name is what a rule matches: a cron hook is how a database
	 * implant gets itself run again, and the name is the stable part.
	 *
	 * @return array
	 */
	private static function cron_rows() {
		$crons = function_exists( '_get_cron_array' ) ? _get_cron_array() : array();
		$hooks = array();
		foreach ( is_array( $crons ) ? $crons : array() as $events ) {
			foreach ( is_array( $events ) ? array_keys( $events ) : array() as $hook ) {
				$hooks[ (string) $hook ] = true;
			}
		}
		$rows = array();
		foreach ( array_keys( $hooks ) as $hook ) {
			$rows[] = array(
				'value' => $hook,
				'path'  => 'db:cron/' . $hook,
			);
		}
		return array(
			'rows' => $rows,
			'last' => 0,
			'read' => count( $rows ),
			'more' => false,
		);
	}

	/**
	 * Administrators the database holds that `get_users()` does not return.
	 *
	 * The database-side twin of `Plugin_Census`. Planted code that creates an
	 * administrator also hides it — a `pre_user_query` filter that excludes its
	 * ID, which is what `hidden_user_query` looks for in the file — because an
	 * owner who sees an account called `wpadmin2` deletes it. Reading usermeta
	 * directly and asking WordPress the same question through its own API puts
	 * the two answers side by side; they only disagree when something is
	 * filtering the second.
	 *
	 * **`warning`, not critical**, and that is measured against the product's
	 * own customers: agencies install "hide the support account" plugins on
	 * purpose, which is this exact shape done honestly. The agency can say so
	 * once on the hub; a critical would have announced malware over it first.
	 *
	 * @return array
	 */
	public static function hidden_admins() {
		global $wpdb;
		if ( ( class_exists( __NAMESPACE__ . '\Rule_Set' ) && Rule_Set::is_withdrawn( self::ADMIN_HIDDEN ) )
			|| ! function_exists( 'get_users' ) || ! isset( $wpdb ) ) {
			return array();
		}

		$key = $wpdb->get_blog_prefix() . 'capabilities';
		// phpcs:ignore WordPress.DB.DirectDatabaseQuery.DirectQuery, WordPress.DB.DirectDatabaseQuery.NoCaching -- deliberately below get_users() and every filter on it.
		$raw = $wpdb->get_results( $wpdb->prepare( "SELECT u.ID, u.user_login FROM {$wpdb->usermeta} m INNER JOIN {$wpdb->users} u ON u.ID = m.user_id WHERE m.meta_key = %s AND m.meta_value LIKE %s", $key, '%' . $wpdb->esc_like( '"administrator";b:1' ) . '%' ), ARRAY_A );
		if ( ! is_array( $raw ) || empty( $raw ) ) {
			return array();
		}

		$listed = array_map(
			'intval',
			(array) get_users(
				array(
					'role'   => 'administrator',
					'fields' => 'ID',
					'number' => -1,
				)
			)
		);

		$findings = array();
		foreach ( $raw as $row ) {
			if ( in_array( (int) $row['ID'], $listed, true ) ) {
				continue;
			}
			$findings[] = self::finding(
				array(
					'id'       => self::ADMIN_HIDDEN,
					'severity' => 'warning',
					'label'    => 'An administrator account is hidden from WordPress\' own user list',
				),
				'db:users/' . (int) $row['ID'],
				sprintf( 'Administrator "%s" (ID %d) exists in the database but get_users() does not return it', $row['user_login'], (int) $row['ID'] ),
				true
			);
			if ( count( $findings ) >= self::MAX_PER_RULE ) {
				break;
			}
		}
		return $findings;
	}

	/**
	 * One finding in the scan's shape.
	 *
	 * @param array  $rule    Rule (id, severity, label).
	 * @param string $path    Pseudo-path.
	 * @param string $matched What matched.
	 * @param bool   $is_public Whether the value is already public.
	 * @param string $before  The value up to the match.
	 * @param string $value   The whole value, so a bare setting can be redacted whole.
	 * @return array
	 */
	private static function finding( array $rule, $path, $matched, $is_public, $before = '', $value = null ) {
		$matched = (string) $matched;
		if ( ! $is_public && class_exists( __NAMESPACE__ . '\Redactor' ) ) {
			if ( null !== $value && method_exists( __NAMESPACE__ . '\Redactor', 'redact_value' ) ) {
				$matched = Redactor::redact_value( $value, $before, $matched );
			} elseif ( method_exists( __NAMESPACE__ . '\Redactor', 'redact_in' ) ) {
				$matched = Redactor::redact_in( $before, $matched );
			} else {
				$matched = Redactor::redact( $matched );
			}
		}
		$flat = preg_replace( '/\s+/', ' ', $matched );
		return array(
			'type'     => 'database',
			'id'       => $rule['id'],
			'severity' => $rule['severity'],
			'label'    => $rule['label'],
			'path'     => function_exists( 'mb_substr' ) ? mb_substr( $path, 0, 300 ) : substr( $path, 0, 300 ),
			'line'     => 0,
			'excerpt'  => function_exists( 'mb_substr' ) ? mb_substr( $flat, 0, 200 ) : substr( $flat, 0, 200 ),
		);
	}
}
