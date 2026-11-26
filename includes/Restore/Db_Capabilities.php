<?php
/**
 * What this site's database user is actually allowed to do — measured, before a
 * restore drops its first table.
 *
 * The dump opens every table with `DROP TABLE IF EXISTS` immediately followed by
 * `CREATE TABLE`. Discovering that `CREATE` is refused *after* the `DROP` has
 * succeeded is the worst possible ordering, and it is the ordering we had: a DB
 * user that lost `CREATE` (a host that re-provisioned the grant, a migration to
 * a managed database, a `GRANT` narrowed by a panel) produced a site with every
 * table dropped and nothing put back.
 *
 * So: probe on a throwaway table first, and refuse the whole restore if the two
 * privileges it cannot work without are missing.
 *
 * **Refuse, not degrade.** UpdraftPlus, faced with the same problem, falls back
 * to emptying the existing tables and replaying the data into them, on the
 * argument that it may be restoring a foreign backup onto an unknown host. We
 * are not: the passphrase that decrypts this backup exists only on the site that
 * made it, so a restore is always this site's own data returning to this site. If
 * its database user has lost `CREATE`, something is wrong that a restore must
 * report rather than paper over — quietly replaying into a schema that may not
 * match is how you get a site that half-works for a week.
 *
 * `RENAME` is different, and is the reason this class returns a struct rather
 * than a boolean: its absence is not fatal, it only costs the restore its
 * atomicity (see `Database_Importer`). That has to be *reported*, because a
 * restore that silently gave up its safety net is the thing to avoid.
 *
 * `LOCK` is deliberately not probed. UpdraftPlus probes it, but its own
 * `lock_table()` has been a `return true;` stub for years -- a fair signal about
 * how much the answer was worth.
 *
 * @package JGMaintenance
 */

namespace JGMaintenance\Restore;

defined( 'ABSPATH' ) || exit;

// phpcs:disable WordPress.DB.DirectDatabaseQuery -- probing DDL privileges is inherently a set of direct, uncacheable schema statements; this rule is already excluded project-wide in phpcs.xml.dist.
// phpcs:disable WordPress.DB.PreparedSQL.NotPrepared, WordPress.DB.PreparedSQL.InterpolatedNotPrepared, PluginCheck.Security.DirectDB.UnescapedDBParameter -- table identifiers cannot be bound via $wpdb->prepare(); the only identifier here is a name this class generated itself from wp_generate_password( 8, false, false ), so it is [A-Za-z0-9] by construction.

/**
 * Probes CREATE / DROP / RENAME on a temporary table.
 */
class Db_Capabilities {

	/**
	 * Measure what the current database user can do.
	 *
	 * Leaves nothing behind: the probe table is dropped on every exit path that
	 * can drop it, and its name is randomised so a leftover from a killed probe
	 * can never collide with a real table.
	 *
	 * @return array{create:bool,drop:bool,rename:bool,error:string}
	 */
	public static function probe() {
		global $wpdb;

		$caps = array(
			'create' => false,
			'drop'   => false,
			'rename' => false,
			'error'  => '',
		);

		$suffix = strtolower( wp_generate_password( 8, false, false ) );
		$probe  = 'bulw_probe_' . $suffix;
		$probe2 = 'bulw_probe_' . $suffix . '_r';

		// Deliberately not $wpdb->prefix: the probe is about the *grant*, and a
		// grant is scoped to the database, not to a table-name prefix.
		$suppress = $wpdb->suppress_errors( true );

		$wpdb->query( 'CREATE TABLE `' . $probe . '` (id INT)' );
		if ( '' !== (string) $wpdb->last_error ) {
			$caps['error'] = 'CREATE TABLE: ' . $wpdb->last_error;
			$wpdb->suppress_errors( $suppress );
			return $caps;
		}
		$caps['create'] = true;

		// RENAME next, while there is something to rename. Its failure is
		// recorded and then stepped over — the restore can proceed without it.
		$wpdb->query( 'ALTER TABLE `' . $probe . '` RENAME TO `' . $probe2 . '`' );
		if ( '' === (string) $wpdb->last_error ) {
			$caps['rename'] = true;
			$probe          = $probe2;
		}

		$wpdb->query( 'DROP TABLE `' . $probe . '`' );
		if ( '' === (string) $wpdb->last_error ) {
			$caps['drop'] = true;
		} else {
			$caps['error'] = 'DROP TABLE: ' . $wpdb->last_error;
		}

		$wpdb->suppress_errors( $suppress );
		return $caps;
	}

	/**
	 * Why a restore cannot proceed with these capabilities, or '' if it can.
	 *
	 * The message names the privilege and what to do about it, because the person
	 * reading it on the hub cannot see the server.
	 *
	 * @param array $caps A struct from probe().
	 * @return string Empty string when the restore may proceed.
	 */
	public static function refusal( array $caps ) {
		$detail = empty( $caps['error'] ) ? '' : ' (' . $caps['error'] . ')';

		if ( empty( $caps['create'] ) ) {
			return 'This site\'s database user cannot create tables, so a restore would drop this site\'s data without being able to put it back. Grant CREATE on the database and try again.' . $detail;
		}
		if ( empty( $caps['drop'] ) ) {
			return 'This site\'s database user cannot drop tables, which a restore has to do to replace them. Grant DROP on the database and try again.' . $detail;
		}
		return '';
	}
}
