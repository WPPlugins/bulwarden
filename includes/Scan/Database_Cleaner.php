<?php
/**
 * Deletes database rows the last scan flagged.
 *
 * @package JGMaintenance
 */

namespace JGMaintenance\Scan;

use JGMaintenance\Support\Audit_Log;

defined( 'ABSPATH' ) || exit;

/**
 * Deletes database rows the last scan flagged.
 *
 * Removing what the database scan found (1.45.0, umbrella contract #15).
 *
 * `Database_Scanner` reports a payload in an option, a script in a post, a
 * hidden administrator or a cron hook that keeps re-scheduling itself — and
 * until this the only way to act on one was a person in wp-admin, or in
 * phpMyAdmin for the two kinds wp-admin cannot show at all. The hub now asks
 * for the row to go, and this class decides whether it may.
 *
 * **The gate is the whole security model, and it lives here, not on the hub**
 * — `Residue_Scanner`'s rule one feature over. A path is acted on only when:
 *
 *  1. the site's *own* last stored scan named it in a `type: database` finding
 *     (so the hub cannot delete a row the site never offered, whatever it
 *     sends), and
 *  2. the rule behind that finding **still fires on the row as it is now**. A
 *     value somebody repaired by hand since the scan is today's legitimate
 *     content, and deleting it on the strength of what it said last Tuesday
 *     would be this feature's worst bug. A rule withdrawn since then cannot
 *     vouch for anything either, so its findings are refused.
 *
 * **What "remove" means differs per kind, and each is the least destructive
 * form that actually stops the row doing harm:**
 *
 *  - an option is **deleted** — there is no trash for options, and a payload
 *    stored in one runs for as long as the row exists;
 *  - a post is **moved to the trash**, never deleted outright (unless the site
 *    switched its trash off, which is WordPress' own decision): the scan skips
 *    the trash, so the finding is gone, and a page somebody wanted back is one
 *    click away in wp-admin;
 *  - a user is **deleted with their content handed to another administrator**,
 *    because `wp_delete_user()` without a reassignment deletes every post the
 *    account ever wrote — on a compromised site that may be the client's own pages,
 *    attributed to an account the attacker took over;
 *  - a cron hook is **unscheduled**, every event of it. The code that would
 *    re-arm it lives in a file, which the file scan is for.
 *
 * **Refused rather than guessed at**: WordPress' own options and cron hooks
 * (an injected `siteurl` is repaired, never deleted — a site without it is not
 * a site), this plugin's own rows, attachments (deleting one deletes the file
 * from uploads), the last administrator, and users on multisite (deleting a
 * user there means something else per site). Every refusal is an **id**; the
 * hub holds the sentence, in the agency's language.
 *
 * After acting, the cleaned findings leave the stored scan result, so the gate
 * cannot be replayed against a row that has since been recreated legitimately
 * and `GET /scan` describes the site as it now is.
 */
class Database_Cleaner {

	/** Most paths one request may name. */
	const MAX_PATHS = 100;

	/**
	 * Options a site cannot run without. A finding in one is repaired by hand.
	 *
	 * `{prefix}user_roles` is added at runtime, since its name carries the prefix.
	 */
	const PROTECTED_OPTIONS = array(
		'siteurl',
		'home',
		'active_plugins',
		'template',
		'stylesheet',
		'cron',
		'db_version',
		'initial_db_version',
		'permalink_structure',
		'rewrite_rules',
		'sidebars_widgets',
		'blog_charset',
		'admin_email',
		'default_role',
		'users_can_register',
		'upload_path',
		'upload_url_path',
		'WPLANG',
		'blogname',
		'show_on_front',
		'page_on_front',
		'page_for_posts',
	);

	/** WordPress' own scheduled events. */
	const PROTECTED_HOOKS = array(
		'wp_version_check',
		'wp_update_plugins',
		'wp_update_themes',
		'wp_scheduled_delete',
		'wp_scheduled_auto_draft_delete',
		'delete_expired_transients',
		'wp_privacy_delete_old_export_files',
		'wp_site_health_scheduled_check',
		'recovery_mode_clean_expired_keys',
		'wp_https_detection',
		'wp_update_user_counts',
		'wp_delete_temp_updater_backups',
		'wp_maybe_auto_update',
	);

	/**
	 * Act on the named paths.
	 *
	 * @param array $paths Pseudo-paths from the hub.
	 * @return array{removed:array,refused:array}
	 */
	public static function clean( array $paths ) {
		$paths   = array_slice( array_values( array_unique( array_filter( array_map( 'strval', $paths ), 'strlen' ) ) ), 0, self::MAX_PATHS );
		$offered = self::offered();
		$removed = array();
		$refused = array();

		foreach ( $paths as $path ) {
			if ( empty( $offered[ $path ] ) ) {
				$refused[ $path ] = 'not_in_last_scan';
				continue;
			}
			$outcome = self::clean_one( $path, $offered[ $path ] );
			if ( isset( $outcome['refused'] ) ) {
				$refused[ $path ] = $outcome['refused'];
			} else {
				$removed[] = array(
					'path'   => $path,
					'action' => $outcome['action'],
				);
			}
		}

		if ( $removed ) {
			self::forget( wp_list_pluck( $removed, 'path' ) );
			if ( class_exists( Audit_Log::class ) && defined( Audit_Log::class . '::DB_ROWS_CLEANED' ) ) {
				Audit_Log::record(
					Audit_Log::DB_ROWS_CLEANED,
					array(
						'removed' => $removed,
						'refused' => $refused,
					)
				);
			}
		}

		return array(
			'removed' => $removed,
			'refused' => (object) $refused,
		);
	}

	/**
	 * Database findings in the last stored result, by path: `path => [ids]`.
	 *
	 * @return array
	 */
	public static function offered() {
		$result = Scan_Store::get_result();
		$out    = array();
		foreach ( ( is_array( $result ) && isset( $result['findings'] ) && is_array( $result['findings'] ) ) ? $result['findings'] : array() as $finding ) {
			if ( ! is_array( $finding ) || ( $finding['type'] ?? '' ) !== 'database' || empty( $finding['path'] ) || empty( $finding['id'] ) ) {
				continue;
			}
			$out[ (string) $finding['path'] ][] = (string) $finding['id'];
		}
		return $out;
	}

	/**
	 * Re-check and act on one path.
	 *
	 * @param string $path Pseudo-path.
	 * @param array  $ids  Finding ids the last scan raised on it.
	 * @return array `{action}` or `{refused}`.
	 */
	private static function clean_one( $path, array $ids ) {
		$found = Database_Scanner::row_for_path( $path );
		if ( null === $found ) {
			return array( 'refused' => 'unknown_path' );
		}
		$target = $found['target'];
		$key    = $found['key'];

		$protected = self::protected_reason( $target, $key );
		if ( $protected ) {
			return array( 'refused' => $protected );
		}
		if ( null === $found['row'] ) {
			// Somebody got there first. Nothing to do is the outcome asked for.
			return array( 'action' => 'already_gone' );
		}
		if ( ! self::still_flagged( $path, $found['row'], $ids ) ) {
			return array( 'refused' => 'no_longer_matches' );
		}

		switch ( $target ) {
			case 'option':
				return delete_option( $key ) ? array( 'action' => 'deleted' ) : array( 'refused' => 'failed' );
			case 'cron':
				$cleared = wp_clear_scheduled_hook( $key );
				return false === $cleared ? array( 'refused' => 'failed' ) : array( 'action' => 'unscheduled' );
			case 'post':
				return self::trash_post( $key );
			default:
				return self::delete_user( $key );
		}
	}

	/**
	 * Why a row may not be acted on whatever a finding says, or ''.
	 *
	 * @param string     $target Target.
	 * @param string|int $key    Option name, hook, or ID.
	 * @return string
	 */
	public static function protected_reason( $target, $key ) {
		global $wpdb;
		if ( 'option' === $target ) {
			$roles = isset( $wpdb ) ? $wpdb->get_blog_prefix() . 'user_roles' : 'wp_user_roles';
			if ( in_array( $key, self::PROTECTED_OPTIONS, true ) || $key === $roles ) {
				return 'core_option';
			}
			if ( preg_match( '/\A(?:_site)?(?:_transient_(?:timeout_)?)?bulw_/', (string) $key ) ) {
				return 'own_row';
			}
		}
		if ( 'cron' === $target ) {
			if ( in_array( $key, self::PROTECTED_HOOKS, true ) ) {
				return 'core_hook';
			}
			if ( 0 === strpos( (string) $key, 'bulw_' ) ) {
				return 'own_row';
			}
		}
		if ( 'user' === $target && function_exists( 'is_multisite' ) && is_multisite() ) {
			return 'multisite';
		}
		return '';
	}

	/**
	 * Whether any rule behind the path's findings still fires on the row now.
	 *
	 * @param string $path Pseudo-path.
	 * @param array  $row  Row in the scanner's shape.
	 * @param array  $ids  Finding ids.
	 * @return bool
	 */
	private static function still_flagged( $path, array $row, array $ids ) {
		$rules = array();
		foreach ( Database_Scanner::rules() as $rule ) {
			$rules[ $rule['id'] ] = $rule;
		}
		foreach ( $ids as $id ) {
			if ( Database_Scanner::ADMIN_HIDDEN === $id ) {
				foreach ( Database_Scanner::hidden_admins() as $finding ) {
					if ( $finding['path'] === $path ) {
						return true;
					}
				}
				continue;
			}
			if ( isset( $rules[ $id ] ) && Database_Scanner::matches( $rules[ $id ], $row ) ) {
				return true;
			}
		}
		return false;
	}

	/**
	 * Move a post to the trash.
	 *
	 * @param int $id Post ID.
	 * @return array
	 */
	private static function trash_post( $id ) {
		$post = get_post( $id );
		if ( ! $post ) {
			return array( 'action' => 'already_gone' );
		}
		if ( 'attachment' === $post->post_type ) {
			return array( 'refused' => 'attachment' );
		}
		// `wp_trash_post()` deletes outright when the site has no trash
		// (EMPTY_TRASH_DAYS 0): WordPress' decision, reported as what it was.
		$permanent = defined( 'EMPTY_TRASH_DAYS' ) && ! EMPTY_TRASH_DAYS;
		$done      = wp_trash_post( $id );
		if ( ! $done ) {
			return array( 'refused' => 'failed' );
		}
		return array( 'action' => $permanent ? 'deleted' : 'trashed' );
	}

	/**
	 * Delete a user, handing their content to another administrator.
	 *
	 * @param int $id User ID.
	 * @return array
	 */
	private static function delete_user( $id ) {
		$heir = self::heir( $id );
		if ( ! $heir ) {
			return array( 'refused' => 'no_other_admin' );
		}
		if ( ! function_exists( 'wp_delete_user' ) ) {
			require_once ABSPATH . 'wp-admin/includes/user.php';
		}
		return wp_delete_user( $id, $heir ) ? array( 'action' => 'deleted' ) : array( 'refused' => 'failed' );
	}

	/**
	 * The lowest-ID administrator WordPress lists that is not this user.
	 *
	 * Asked through `get_users()` on purpose: an heir that is itself hidden from
	 * the user list would hand the deleted account's posts to another account
	 * the scan is about to report.
	 *
	 * @param int $id The user being deleted.
	 * @return int 0 when there is none.
	 */
	private static function heir( $id ) {
		$admins = array_map(
			'intval',
			(array) get_users(
				array(
					'role'    => 'administrator',
					'fields'  => 'ID',
					'number'  => 2,
					'orderby' => 'ID',
					'order'   => 'ASC',
					'exclude' => array( (int) $id ),
				)
			)
		);
		return $admins ? $admins[0] : 0;
	}

	/**
	 * Drop the cleaned paths' database findings from the stored result.
	 *
	 * @param array $paths Paths acted on.
	 */
	private static function forget( array $paths ) {
		$result = Scan_Store::get_result();
		if ( ! is_array( $result ) || ! isset( $result['findings'] ) || ! is_array( $result['findings'] ) ) {
			return;
		}
		$gone               = array_flip( $paths );
		$result['findings'] = array_values(
			array_filter(
				$result['findings'],
				function ( $finding ) use ( $gone ) {
					return ! ( is_array( $finding ) && ( $finding['type'] ?? '' ) === 'database' && isset( $gone[ (string) ( $finding['path'] ?? '' ) ] ) );
				}
			)
		);
		Scan_Store::save_result( $result );
	}
}
