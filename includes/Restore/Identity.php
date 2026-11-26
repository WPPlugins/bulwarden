<?php
/**
 * Captures and re-applies the settings a restore must not carry away.
 *
 * @package JGMaintenance
 */

namespace JGMaintenance\Restore;

use JGMaintenance\Support\Activity_Log;
use JGMaintenance\Support\Maintenance_Mode;
use JGMaintenance\Support\Settings_Store;

defined( 'ABSPATH' ) || exit;

/**
 * Captures and re-applies the settings a restore must not carry away.
 *
 * Carries this installation's own identity across a restore.
 *
 * A restore replaces the options table, and `bulw_settings` is a row in it like
 * any other — so the moment `Database_Importer` swaps the new table into place,
 * this site starts reading the *backup's* `client.api_key`, `client.secret`,
 * `client.hub_url` and `backup.passphrase`. On a restore of the site's own
 * backup that is usually harmless, because the values are the same. On a backup
 * from anywhere else — a staging copy, a blob an agency attached by hand, a site
 * rebuilt after a compromise — it hands this site **another site's pairing**,
 * and the effects are these:
 *
 * - **The hub can no longer talk to it at all.** It signs with the key it holds
 *   for this site, `Client\Auth` looks up the key the site now presents, and
 *   every signed route answers `403 bulw_bad_key`: the health poll, cron, scans,
 *   backups, the branding push. Recovery is a person in wp-admin regenerating
 *   credentials and re-pairing by hand, which is the outcome the whole product
 *   exists to avoid. The restore itself finishes regardless — `/api/restore/
 *   download` and `/api/restore/result` are bearer-authenticated by the restore
 *   token, not signed — so it reports success over a site it has just cut off.
 * - **The next backup is encrypted under a passphrase nobody recorded for this
 *   site.** Quieter, and worse for it: nothing surfaces until somebody needs the
 *   passphrase the agency has written down and finds it does not work.
 *
 * This is the third instance of one rule, and the first two are already written
 * down: `File_Restorer` refuses to overwrite this plugin's own directory, and
 * `Post_Restore` re-adds the plugin to `active_plugins` when the restored row
 * omits it, because a database predating its installation would otherwise
 * deactivate the only thing that can restore, repair or report on the site. The
 * credentials are the same argument one layer down — the plugin is running and
 * installed, and simply no longer recognised.
 *
 * **The values live in a file, not in an option, and that is forced.** Every
 * option row is destroyed by the swap, including any this class invented for
 * itself, so there is no row that could hold them across it. The restore's
 * working directory already carries the blob, the archive and the dump across
 * ticks and is not in the database at all, so that is where they go — written
 * at pre-flight, before the first byte is downloaded, and read back the instant
 * the import finishes, while maintenance mode is still held.
 *
 * **What is deliberately not preserved**: everything else in the settings row.
 * Excluded paths, scan rules, the stored scan and residue results are
 * configuration and findings, and a restore is entitled to bring its own. The
 * line is drawn at what makes this site *reachable* and its backups
 * *readable* — nothing else.
 */
class Identity {

	/** Where the captured values wait, inside the restore's working directory. */
	const FILE = 'identity.json';

	/**
	 * The dotted setting paths a restore must not change.
	 *
	 * `client.*` is the pairing: without it the hub's signed calls are refused
	 * and nothing on this site can be reached remotely again. `backup.passphrase`
	 * is what this site's own future backups are encrypted under, and the agency
	 * holds the only other copy.
	 *
	 * `client.connected` rides along because it is a fact about *this* pairing:
	 * a backup taken before the site was connected would otherwise switch the
	 * flag off under a key that works perfectly well.
	 *
	 * @return array
	 */
	public static function paths() {
		return array(
			'client.api_key',
			'client.secret',
			'client.connected',
			'client.hub_url',
			'backup.passphrase',
		);
	}

	/**
	 * Record what this site is, before anything is downloaded or replaced.
	 *
	 * Never throws: a restore must not be refused because this could not be
	 * written. A capture that did not happen is reported at the other end
	 * instead — as "we could not do this", never as "there was nothing to do".
	 *
	 * @param string $work_dir The restore's working directory.
	 * @param string $file     File name within it (random per run since 1.34.0).
	 * @return bool Whether the values were written.
	 */
	public static function capture( $work_dir, $file = self::FILE ) {
		$values = array();
		foreach ( self::paths() as $path ) {
			$values[ $path ] = Settings_Store::get( $path );
		}

		$json = wp_json_encode( $values );
		if ( ! is_string( $json ) || '' === $json ) {
			return false;
		}

		$path    = rtrim( (string) $work_dir, '/\\' ) . '/' . self::name( $file );
		$written = false !== @file_put_contents( $path, $json ); // phpcs:ignore WordPress.PHP.NoSilencedErrors.Discouraged, WordPress.WP.AlternativeFunctions.file_system_operations_file_put_contents -- the restore's own working directory, written and read by the same process across its ticks; WP_Filesystem asks for credentials this wp-cron run does not have, and the whole package (Downloader, File_Restorer, Database_Importer) works the same way. Silenced because an unwritable work dir is reported at the other end, not thrown here.
		if ( $written ) {
			// Two of the five values are secrets; nobody but this process has
			// any business reading them while the file exists.
			@chmod( $path, 0600 ); // phpcs:ignore WordPress.PHP.NoSilencedErrors.Discouraged, WordPress.WP.AlternativeFunctions.file_system_operations_chmod
		}
		return $written;
	}

	/**
	 * A safe basename for the capture file.
	 *
	 * @param string $file Requested name.
	 * @return string
	 */
	private static function name( $file ) {
		$file = basename( (string) $file );
		return preg_match( '/\A[A-Za-z0-9._-]{1,80}\z/', $file ) ? $file : self::FILE;
	}

	/**
	 * Put this site's own identity back over whatever the restore brought in.
	 *
	 * Run at the end of the database phase, inside maintenance mode: between the
	 * options table being swapped and this, the site is answering the hub under
	 * another site's key, and that window must be as short as the restore can
	 * make it.
	 *
	 * The cache flush is load-bearing. `Settings_Store` merges a save over its
	 * in-request copy, which was read *before* the swap — so without it this
	 * would write the entire pre-restore settings row back over the restored
	 * one, undoing the restore's own settings under the guise of protecting
	 * five keys.
	 *
	 * The capture is deleted the moment it has been put back (1.34.0): it holds
	 * this site's secret and passphrase in plain text, and nothing needs it
	 * after this — the importer announces the swap once, and the report saved
	 * right after says it was done.
	 *
	 * @param string        $work_dir The restore's working directory.
	 * @param callable|null $log      Called with one line of plain text.
	 * @param string        $file     File name within it.
	 * @return array { captured, restored, changed, error }
	 */
	public static function reapply( $work_dir, $log = null, $file = self::FILE ) {
		$report = array(
			'captured' => false,
			'restored' => false,
			'changed'  => array(),
			'error'    => '',
		);
		$log    = is_callable( $log ) ? $log : null;

		$path = rtrim( (string) $work_dir, '/\\' ) . '/' . self::name( $file );
		if ( ! is_file( $path ) ) {
			// A restore that began before this existed, or a capture that could
			// not be written. Say so: the site may now be answering under the
			// backup's key, and silence would read as "nothing needed doing".
			$report['error'] = 'This site\'s own credentials were not recorded before the restore, so they could not be put back.';
			if ( $log ) {
				call_user_func( $log, $report['error'] );
			}
			self::carry_live_rows( $log );
			return $report;
		}

		$raw    = @file_get_contents( $path ); // phpcs:ignore WordPress.PHP.NoSilencedErrors.Discouraged, WordPress.WP.AlternativeFunctions.file_get_contents_file_get_contents -- a local path in this restore's own working directory, never a URL; see capture() above.
		$values = is_string( $raw ) ? json_decode( $raw, true ) : null;
		if ( ! is_array( $values ) ) {
			$report['error'] = 'This site\'s recorded credentials could not be read back, so they could not be put back.';
			if ( $log ) {
				call_user_func( $log, $report['error'] );
			}
			self::carry_live_rows( $log );
			return $report;
		}

		$report['captured'] = true;

		// Two caches sit between this and the table that was just swapped in,
		// and both answer with the row that no longer exists. WordPress' own
		// comes first — on a site with a persistent object-cache drop-in
		// `get_option()` still returns the pre-restore value, which would make
		// the comparison below meaningless and `update_option()` skip the write
		// as a no-op. Then this plugin's in-request copy, without which the save
		// would merge over pre-restore settings and put the whole row back.
		wp_cache_flush();
		Settings_Store::flush();

		$write = array();
		foreach ( $values as $path_key => $value ) {
			if ( ! in_array( $path_key, self::paths(), true ) ) {
				continue;
			}
			if ( Settings_Store::get( $path_key ) !== $value ) {
				// Named, never valued: this list travels to the hub in the
				// report and two of these five are secrets.
				$report['changed'][] = (string) $path_key;
			}
			$write = self::nest( $write, (string) $path_key, $value );
		}

		if ( $write ) {
			Settings_Store::save( $write );
			$report['restored'] = true;
		}

		@unlink( $path ); // phpcs:ignore WordPress.PHP.NoSilencedErrors.Discouraged, WordPress.WP.AlternativeFunctions.unlink_unlink

		self::carry_live_rows( $log );

		if ( $log ) {
			call_user_func(
				$log,
				$report['changed']
					? sprintf(
						'The backup carried a different %s; this site\'s own %s kept, so the hub can still reach it.',
						implode( ' and ', $report['changed'] ),
						count( $report['changed'] ) > 1 ? 'values were' : 'value was'
					)
					: 'This site\'s credentials and backup passphrase are unchanged by the restore.'
			);
		}

		return $report;
	}

	/**
	 * Put back the option rows that describe the site as it is now and that
	 * backups leave out: the activity log's epoch (1.60.0), and whether visitors see the maintenance page
	 * (1.59.0, `Support\Maintenance_Mode`) — a page the agency may have put up
	 * for this very restore must not vanish at the swap. Runs whether or not
	 * the credentials could be put back. Guarded: an interrupted update may
	 * lack the class.
	 *
	 * @param callable|null $log Called with one line of plain text.
	 * @return void
	 */
	private static function carry_live_rows( $log ) {
		// The activity log's epoch (1.60.0): the log table is never in a
		// backup and survives the restore, so the row describing it must too,
		// or the hub would be told to read the whole log again.
		if ( class_exists( Activity_Log::class ) && method_exists( Activity_Log::class, 'carry_across_restore' ) ) {
			try {
				wp_cache_flush();
				Activity_Log::carry_across_restore();
			} catch ( \Throwable $e ) {
				unset( $e );
			}
		}
		if ( ! class_exists( Maintenance_Mode::class ) || ! method_exists( Maintenance_Mode::class, 'carry_across_restore' ) ) {
			return;
		}
		try {
			// The pre-swap row may still be cached, which would make the write
			// below a no-op against a table that no longer has it.
			wp_cache_flush();
			if ( 'kept_on' === Maintenance_Mode::carry_across_restore() && $log ) {
				call_user_func( $log, 'Maintenance mode was on before the restore and stays on.' );
			}
		} catch ( \Throwable $e ) {
			return;
		}
	}

	/**
	 * Turn a dotted path and a value into the nested array `save()` expects.
	 *
	 * @param array  $into  Array to add to.
	 * @param string $path  Dotted setting path.
	 * @param mixed  $value Value to set.
	 * @return array
	 */
	private static function nest( array $into, $path, $value ) {
		$segments = explode( '.', $path );
		$cursor   = &$into;
		foreach ( $segments as $i => $segment ) {
			if ( count( $segments ) - 1 === $i ) {
				$cursor[ $segment ] = $value;
				break;
			}
			if ( ! isset( $cursor[ $segment ] ) || ! is_array( $cursor[ $segment ] ) ) {
				$cursor[ $segment ] = array();
			}
			$cursor = &$cursor[ $segment ];
		}
		unset( $cursor );
		return $into;
	}
}
