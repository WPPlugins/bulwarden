<?php
/**
 * Finishes an update that changed this site's files but never completed.
 *
 * Both repairs here are **restorative, not discretionary**: each one performs
 * exactly what WordPress itself performs, at the moment WordPress would have
 * performed it, had the update not been interrupted or had an administrator
 * logged in. Nothing here decides anything on the site's behalf.
 *
 * - `db_upgrade` calls core's own `wp_upgrade()` — the same function
 *   `wp-admin/upgrade.php` calls when an admin clicks "Update WordPress
 *   Database". Until someone does, the schema stays behind the files.
 * - `clear_maintenance` deletes `ABSPATH/.maintenance`, which the updater
 *   deletes itself on a successful run. Only a lock older than core's own
 *   10-minute window is removed: inside that window the file may well belong to
 *   an update running *right now*, and deleting it would drop the guard that is
 *   keeping visitors off a half-copied site.
 *
 * Anything wider than that — repairing a plugin's own pending migration, for
 * instance — is deliberately out of scope: those are the plugin author's
 * routines, invoked from their own admin screens, and running them blind is how
 * a stuck site becomes a broken one.
 *
 * @package JGMaintenance
 */

namespace JGMaintenance\Client;

use JGMaintenance\Support\Audit_Log;

defined( 'ABSPATH' ) || exit;

/**
 * Performs the supported post-update repairs.
 */
class Repair_Manager {

	/** Repair actions this class understands. */
	const ACTION_DB_UPGRADE        = 'db_upgrade';
	const ACTION_CLEAR_MAINTENANCE = 'clear_maintenance';

	/**
	 * Every action this build supports, so the hub can tell a plugin that
	 * cannot do a repair from one that tried and failed.
	 *
	 * @return array
	 */
	public static function actions() {
		return array( self::ACTION_DB_UPGRADE, self::ACTION_CLEAR_MAINTENANCE );
	}

	/**
	 * Run one repair.
	 *
	 * @param string $action One of self::actions().
	 * @return array { ok, action, message, before[], after[] }
	 */
	public function run( $action ) {
		$before = Maintenance_State::collect();

		switch ( $action ) {
			case self::ACTION_DB_UPGRADE:
				$result = $this->db_upgrade( $before );
				break;
			case self::ACTION_CLEAR_MAINTENANCE:
				$result = $this->clear_maintenance( $before );
				break;
			default:
				$result = array(
					'ok'      => false,
					'message' => sprintf( 'Unknown repair action "%s".', $action ),
				);
		}

		$after = Maintenance_State::collect();

		Audit_Log::record(
			$result['ok'] ? Audit_Log::REPAIR_SUCCEEDED : Audit_Log::REPAIR_FAILED,
			array(
				'action'  => $action,
				'message' => $result['message'],
				'before'  => $before['state'],
				'after'   => $after['state'],
			)
		);

		return array(
			'ok'      => (bool) $result['ok'],
			'action'  => $action,
			'message' => $result['message'],
			'before'  => $before,
			'after'   => $after,
		);
	}

	/**
	 * Run core's database upgrade, exactly as wp-admin/upgrade.php does.
	 *
	 * @param array $before State captured before the run.
	 * @return array { ok, message }
	 */
	private function db_upgrade( array $before ) {
		if ( ! $before['db_upgrade'] ) {
			// Not an error: two hub workers racing, or an admin who logged in
			// first and finished it. Reporting success for an already-correct
			// state is what makes this safe to retry.
			return array(
				'ok'      => true,
				'message' => 'The database schema was already up to date; nothing to do.',
			);
		}

		if ( is_multisite() ) {
			// A network upgrade walks every site in the network and has its own
			// long-running UI in core. Refuse rather than half-do it.
			return array(
				'ok'      => false,
				'message' => 'This is a multisite network — run the network database upgrade from wp-admin/network/upgrade.php.',
			);
		}

		require_once ABSPATH . 'wp-admin/includes/upgrade.php';
		if ( ! function_exists( 'wp_upgrade' ) ) {
			return array(
				'ok'      => false,
				'message' => 'Could not load WordPress\' upgrade routines.',
			);
		}

		// phpcs:ignore WordPress.PHP.NoSilencedErrors.Discouraged, WordPress.PHP.DiscouragedPHPFunctions.runtime_configuration_set_time_limit, Squiz.PHP.DiscouragedFunctions.Discouraged -- a schema upgrade on a large site routinely outlasts the host's default max_execution_time.
		@set_time_limit( 300 );
		ignore_user_abort( true );

		wp_upgrade();

		// wp_upgrade() writes the new db_version itself; read it back off the
		// database rather than assuming, so a partial upgrade reports as one.
		wp_cache_delete( 'alloptions', 'options' );
		$now = Maintenance_State::collect();
		if ( $now['db_upgrade'] ) {
			return array(
				'ok'      => false,
				'message' => sprintf(
					'The database upgrade ran but the schema is still at %d (expected %d).',
					$now['db_version'],
					$now['target_db_version']
				),
			);
		}

		return array(
			'ok'      => true,
			'message' => sprintf(
				'Database upgraded from schema %d to %d.',
				$before['db_version'],
				$now['db_version']
			),
		);
	}

	/**
	 * Remove an expired `.maintenance` lock left by a failed update.
	 *
	 * @param array $before State captured before the run.
	 * @return array { ok, message }
	 */
	private function clear_maintenance( array $before ) {
		if ( ! $before['lock_file'] ) {
			return array(
				'ok'      => true,
				'message' => 'There is no maintenance lock on this site.',
			);
		}

		if ( $before['lock_active'] ) {
			// Inside core's window the lock may belong to an update running right
			// now — WordPress is using it to keep visitors off a half-copied site.
			return array(
				'ok'      => false,
				'message' => sprintf(
					'The maintenance lock is only %d seconds old, so an update may still be running. Try again in a few minutes.',
					$before['lock_age']
				),
			);
		}

		$path = ABSPATH . '.maintenance';
		// phpcs:ignore WordPress.PHP.NoSilencedErrors.Discouraged, WordPress.WP.AlternativeFunctions.unlink_unlink -- WP_Filesystem is not initialised in a REST request; the failure is reported below, not silenced.
		$removed = @unlink( $path );
		if ( ! $removed && file_exists( $path ) ) {
			return array(
				'ok'      => false,
				'message' => 'Could not delete .maintenance — check the file permissions in the WordPress root.',
			);
		}

		return array(
			'ok'      => true,
			'message' => sprintf(
				'Removed a stale maintenance lock left behind %d seconds ago by an interrupted update.',
				$before['lock_age']
			),
		);
	}
}
