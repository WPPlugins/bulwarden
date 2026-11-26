<?php
/**
 * Decides, performs and reports a table-prefix change during a restore.
 *
 * @package JGMaintenance
 */

namespace JGMaintenance\Restore;

defined( 'ABSPATH' ) || exit;

// phpcs:disable WordPress.DB.DirectDatabaseQuery -- repairing prefix-namespaced keys is a pair of direct, uncacheable UPDATEs against tables the restore has just replaced; this rule is already excluded project-wide in phpcs.xml.dist.
// phpcs:disable WordPress.DB.PreparedSQL.NotPrepared, WordPress.DB.PreparedSQL.InterpolatedNotPrepared, PluginCheck.Security.DirectDB.UnescapedDBParameter -- the only interpolated values are $wpdb->options and $wpdb->usermeta, which WordPress itself composes; every value is bound.
// phpcs:disable WordPress.Security.EscapeOutput.ExceptionNotEscaped -- same reasoning as Restore_Manager's: these messages are reported to the hub as JSON and escaped by whatever renders them, and escaping at the throw is what once put `&quot;wp_&quot;` in front of an agency.

/**
 * Decides, performs and reports a table-prefix change during a restore.
 *
 * Renames a backup's tables, on the way in, to the prefix this install actually
 * reads.
 *
 * A dump carries literal table names. Replaying one whose prefix is not this
 * site's builds a complete second copy of the database that nothing reads,
 * while `wp-config.php` goes on pointing at the untouched original — a restore
 * that changes nothing a visitor can see and reports success. Refusing that is
 * right, and every release from 1.13.0 to 1.24.1 did refuse it.
 *
 * **What those releases got wrong was the way out they offered.** The refusal
 * told the operator to set `$table_prefix` in `wp-config.php` back to the
 * backup's value, which on a site that is currently up does this:
 * `wp_not_installed()` runs in `wp-settings.php` well before plugins load (the
 * same reason `wp_maintenance()` is invisible to this plugin), finds no options
 * table under the new prefix, and sends every request to the install screen.
 * WordPress is down, this plugin never executes, `jgm/v1` stops answering, and
 * wp-cron — which is what actually carries a restore across its ticks — never
 * fires again. The instruction removed the only thing
 * capable of performing the restore it was instructing. It is sound advice for
 * a *fresh* target whose prefix is set before WordPress is installed (which is
 * what the hub's own manual-restore article documents), and ruinous for the
 * live site the message was actually shown on.
 *
 * So the prefix is now something a restore can be asked to *adapt* to:
 * `adopt` renames every table in the dump from the backup's prefix to this
 * install's as each statement is replayed, and `wp-config.php` is never
 * touched. That direction is also the one that respects the file: a site whose
 * prefix was changed for hardening keeps the hardening, where the old advice
 * asked an operator to undo it by hand.
 *
 * **Polarity: an unrecognised mode is `keep`** — the refusal. Renaming tables
 * is the more invasive of the two answers, and a parameter that failed to parse
 * must not be what decides to write a backup over a database under names
 * nobody asked for; refusing changes nothing and says so. The hub therefore
 * refuses to *ask* an agent too old to understand the parameter rather than
 * letting the request fall back (`restores.MIN_PREFIX_MODE_VERSION`), exactly
 * as it does for `scope` — and here the older agent's fallback is itself the
 * safe one, which is why this is the first of the three parameters that is
 * harmless in both directions.
 *
 * **Renaming the tables is only half of it, and the other half is what makes
 * this delicate.** WordPress stores its own prefix inside rows as well as in
 * table names, and the rows are where a missed rename is catastrophic rather
 * than merely untidy:
 *
 * - `{prefix}usermeta.meta_key` — `wp_capabilities`, `wp_user_level`,
 *   `wp_user-settings`, and every other key `update_user_option()` writes. Miss
 *   these and the restore reports success with **every user stripped of their
 *   role**: no administrator exists, nobody can get into wp-admin, and the site
 *   otherwise looks perfect. It is the `Post_Restore` family of failure — a
 *   technically complete restore that presents as a broken site — and by some
 *   distance the worst of them.
 * - `{prefix}options.option_name` — `wp_user_roles`, the definition of what
 *   those capabilities *mean*.
 *
 * The two are repaired by deliberately different rules. In `usermeta` the
 * prefix **is** a namespace: `update_user_option()` is a documented core API
 * and every key it writes carries the prefix, so rewriting the whole
 * `{prefix}…` space is correct by construction (multisite's `{prefix}{id}_…`
 * included, since it starts with the prefix too). In `options` it is nothing of
 * the sort — `wp_mail_smtp` and `wp_rocket_settings` are ordinary option names
 * that merely begin with the commonest prefix in WordPress — so the same sweep
 * there would rename third-party settings into oblivion. Options gets the one
 * key core actually namespaces, by exact match, and nothing else.
 *
 * What is deliberately **not** attempted: a prefix baked into a serialized
 * value (a plugin that cached its own full table name), an unquoted table name
 * inside a stored routine's body, and multisite, which is refused outright —
 * per-blog tables, per-blog `user_roles` rows and `{prefix}blogs` addressing
 * make a network a different problem, and restore has never claimed to handle
 * one. Each is reported rather than guessed at.
 */
class Prefix_Remap {

	/**
	 * Restore the backup under the names it carries, and refuse if this install
	 * does not read them. The behaviour of every release before 1.25.0.
	 */
	const MODE_KEEP = 'keep';

	/** Rename the backup's tables to this install's prefix as they are replayed. */
	const MODE_ADOPT = 'adopt';

	/** How many distinct renamed meta keys are named in the log. */
	const MAX_LOGGED_KEYS = 20;

	/**
	 * Coerce a prefix mode to one this build understands.
	 *
	 * Anything unrecognised is `keep`, which is a refusal: see the class
	 * docblock for why this one falls opposite to `scope`'s and alongside
	 * `files_mode`'s.
	 *
	 * @param string $mode Requested mode.
	 * @return string
	 */
	public static function normalize_mode( $mode ) {
		return self::MODE_ADOPT === $mode ? self::MODE_ADOPT : self::MODE_KEEP;
	}

	/**
	 * Work out what this restore must do about the prefix, before anything is
	 * dropped or written.
	 *
	 * Returns the plan every other method here takes, and which travels back to
	 * the hub as `report.prefix`. `remap` false means there is nothing to do —
	 * either the prefixes already agree, or the backup predates the manifest
	 * field and there is nothing to compare (absent is not evidence of a
	 * mismatch, and refusing on it would make every pre-1.0 backup
	 * unrestorable).
	 *
	 * @param array  $manifest Backup manifest.
	 * @param string $mode     Requested prefix mode.
	 * @return array Plan: { mode, from, to, remap, tables, options, usermeta, errors }.
	 * @throws \RuntimeException When the prefixes differ and the restore must not proceed.
	 */
	public static function plan( array $manifest, $mode ) {
		global $wpdb;

		$mode = self::normalize_mode( $mode );
		$from = isset( $manifest['table_prefix'] ) ? (string) $manifest['table_prefix'] : '';
		$to   = (string) $wpdb->prefix;

		$plan = array(
			'mode'     => $mode,
			'from'     => $from,
			'to'       => $to,
			'remap'    => false,
			'tables'   => 0,
			'options'  => 0,
			'usermeta' => 0,
			'errors'   => array(),
		);

		if ( '' === $from || $from === $to ) {
			return $plan;
		}

		if ( self::MODE_ADOPT !== $mode ) {
			throw new \RuntimeException(
				sprintf(
					'This backup\'s tables are named "%1$s…" but this site reads "%2$s…", so restoring it as it stands would build a second copy of the database that WordPress never looks at. Nothing was changed. Restore it again with "rename the tables to this site\'s prefix" turned on, or restore it onto an install whose $table_prefix is already "%1$s". Do not change $table_prefix on this site to match: WordPress would stop finding its own tables, and this plugin — which is what performs the restore — would stop running with it.',
					$from,
					$to
				)
			);
		}

		if ( is_multisite() ) {
			throw new \RuntimeException(
				sprintf(
					'This is a multisite network, where the prefix also addresses each site\'s own tables and each site\'s own roles, so renaming "%1$s…" to "%2$s…" cannot be done safely from here. Nothing was changed. Restore this backup onto an install whose $table_prefix is already "%1$s".',
					$from,
					$to
				)
			);
		}

		$plan['remap'] = true;
		return $plan;
	}

	/**
	 * One table name under the plan's prefix.
	 *
	 * A name that does not start with the backup's prefix is returned untouched
	 * — a dump made from a database holding a second WordPress install, or an
	 * unrelated application's tables, carries those too, and they are not this
	 * site's to rename.
	 *
	 * @param array  $plan  Plan from plan().
	 * @param string $table Table name as the dump carries it.
	 * @return string
	 */
	public static function map( array $plan, $table ) {
		$table = (string) $table;

		if ( empty( $plan['remap'] ) ) {
			return $table;
		}

		$from = isset( $plan['from'] ) ? (string) $plan['from'] : '';
		if ( '' === $from || 0 !== strpos( $table, $from ) ) {
			return $table;
		}

		return (string) $plan['to'] . substr( $table, strlen( $from ) );
	}

	/**
	 * Every backquoted identifier in a statement, mapped.
	 *
	 * For the shapes where the table is not simply the first token: a view's
	 * definition names the tables it selects from, and a trigger's names the
	 * table it hangs off. Deliberately *not* used on `INSERT`, whose values are
	 * arbitrary site data that may contain anything at all — there only the
	 * target identifier is rewritten, by position.
	 *
	 * @param array  $plan      Plan from plan().
	 * @param string $statement SQL.
	 * @return string
	 */
	public static function map_all( array $plan, $statement ) {
		$statement = (string) $statement;

		if ( empty( $plan['remap'] ) ) {
			return $statement;
		}

		return (string) preg_replace_callback(
			'/`((?:[^`]|``)+)`/',
			static function ( $m ) use ( $plan ) {
				$name = str_replace( '``', '`', $m[1] );
				return '`' . str_replace( '`', '``', self::map( $plan, $name ) ) . '`';
			},
			$statement
		);
	}

	/**
	 * Move WordPress' prefix-namespaced rows onto the new prefix.
	 *
	 * Run at the end of the database phase, while maintenance mode is still
	 * held — between the import finishing and this running, every user on the
	 * site has no role at all, and that window must not be one a visitor or an
	 * administrator can see.
	 *
	 * See the class docblock for why `usermeta` is swept wholesale and
	 * `options` is not. Failures are recorded rather than thrown: the database
	 * is already back, and a restore that has replaced every row should not be
	 * abandoned over an `UPDATE` — but it must not claim to have done this
	 * either, so the count and the error both travel to the hub.
	 *
	 * @param array         $plan Plan from plan().
	 * @param callable|null $log  Called with one line of plain text.
	 * @return array The plan, with `options`, `usermeta` and `errors` filled in.
	 */
	public static function repair_keys( array $plan, $log = null ) {
		global $wpdb;

		if ( empty( $plan['remap'] ) ) {
			return $plan;
		}

		$from = (string) $plan['from'];
		$to   = (string) $plan['to'];
		$log  = is_callable( $log ) ? $log : null;

		// `{prefix}user_roles`, by exact name. The only option core namespaces
		// with the prefix, and a LIKE sweep here would rename third-party
		// settings that merely begin with `wp_`.
		$renamed = $wpdb->query(
			$wpdb->prepare(
				'UPDATE `' . $wpdb->options . '` SET option_name = %s WHERE option_name = %s',
				$to . 'user_roles',
				$from . 'user_roles'
			)
		);
		if ( '' !== (string) $wpdb->last_error ) {
			$plan['errors'][] = 'Could not move the role definitions onto the new prefix: ' . $wpdb->last_error;
		} else {
			$plan['options'] = max( 0, (int) $renamed );
		}

		// The whole `{prefix}…` space in usermeta, which is exactly what
		// update_user_option() writes into — capabilities first among them.
		$like = $wpdb->esc_like( $from ) . '%';

		if ( $log ) {
			$keys = $wpdb->get_col(
				$wpdb->prepare(
					'SELECT DISTINCT meta_key FROM `' . $wpdb->usermeta . '` WHERE meta_key LIKE %s LIMIT %d',
					$like,
					self::MAX_LOGGED_KEYS
				)
			);
			if ( is_array( $keys ) && $keys ) {
				call_user_func( $log, 'Per-user keys carrying the old prefix: ' . implode( ', ', array_map( 'strval', $keys ) ) . '.' );
			}
		}

		$renamed = $wpdb->query(
			$wpdb->prepare(
				'UPDATE `' . $wpdb->usermeta . '` SET meta_key = CONCAT(%s, SUBSTRING(meta_key, %d)) WHERE meta_key LIKE %s',
				$to,
				strlen( $from ) + 1,
				$like
			)
		);
		if ( '' !== (string) $wpdb->last_error ) {
			$plan['errors'][] = 'Could not move the per-user capabilities onto the new prefix, so users may have lost their roles: ' . $wpdb->last_error;
		} else {
			$plan['usermeta'] = max( 0, (int) $renamed );
		}

		// The roles this process already read are the pre-rename ones, and
		// anything the restore does next that asks "can this user…" would get
		// the wrong answer from a persistent object cache.
		wp_cache_flush();

		if ( $log ) {
			call_user_func(
				$log,
				sprintf(
					'Prefix %s → %s: %d table(s) renamed, %d role definition(s) and %d per-user key(s) moved with them.',
					$from,
					$to,
					(int) $plan['tables'],
					(int) $plan['options'],
					(int) $plan['usermeta']
				)
			);
			foreach ( $plan['errors'] as $error ) {
				call_user_func( $log, $error );
			}
		}

		return $plan;
	}
}
