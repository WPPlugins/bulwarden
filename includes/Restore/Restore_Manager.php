<?php
/**
 * Orchestrates a hub-triggered restore: download the encrypted backup this
 * site itself produced, decrypt it with the locally-configured passphrase,
 * import the database, write the files back, and report the outcome to the
 * hub. No passphrase ever travels over the wire — this only works because the
 * backup being restored was encrypted with the same `backup.passphrase` still
 * configured on this site.
 *
 * **Scope.** A restore is either `full` (database + files, the default and the
 * only behaviour before 1.13.0) or `database`. Database-only exists because the
 * two halves fail for different reasons and are usually wanted back
 * separately: a bad content edit, a plugin that mangled its own tables, or a
 * botched migration are all database problems, and rolling the *files* back
 * with them would also undo every plugin, theme and core update made since the
 * backup — re-opening whatever those updates fixed, including security fixes.
 * The URL rewrite is a database operation and still applies at either scope.
 *
 * The scope actually performed is reported back in `report.scope`, so the hub
 * records what happened rather than what it asked for.
 *
 * @package JGMaintenance
 */

namespace JGMaintenance\Restore;

use JGMaintenance\Backup\Cipher;
use JGMaintenance\Support\Audit_Log;
use JGMaintenance\Support\Settings_Store;
use ZipArchive;

defined( 'ABSPATH' ) || exit;

/**
 * Runs a full restore from a hub-hosted encrypted backup.
 */
class Restore_Manager {

	/** WP-cron hook that runs a restore in the background. */
	const CRON_HOOK = 'bulw_run_restore';

	/** Restore the database and the files (the historical behaviour). */
	const SCOPE_FULL = 'full';

	/** Restore only the database, leaving every file on disk untouched. */
	const SCOPE_DATABASE = 'database';

	/**
	 * Coerce a scope to one this build understands.
	 *
	 * Anything unrecognised becomes `full`, which is what every release before
	 * 1.13.0 did with any value at all — so an unknown scope can never
	 * silently skip work the caller expected to happen.
	 *
	 * @param string $scope Requested scope.
	 * @return string
	 */
	public static function normalize_scope( $scope ) {
		return self::SCOPE_DATABASE === $scope ? self::SCOPE_DATABASE : self::SCOPE_FULL;
	}

	/**
	 * Schedule a background restore. Called from the REST trigger so the
	 * request can return immediately.
	 *
	 * @param string $download_url Absolute hub download URL for the backup blob.
	 * @param string $token        Single-use restore token.
	 * @param string $result_url   Absolute hub URL to report the outcome to.
	 * @param int    $restore_id   Hub-side restore id (for logging only).
	 * @param bool   $rewrite_urls Whether to search/replace the backup's embedded URL for this site's own.
	 * @param string $scope        'full' (database + files) or 'database'.
	 */
	public static function schedule( $download_url, $token, $result_url, $restore_id, $rewrite_urls = true, $scope = self::SCOPE_FULL ) {
		wp_schedule_single_event( time(), self::CRON_HOOK, array( $download_url, $token, $result_url, (int) $restore_id, (bool) $rewrite_urls, self::normalize_scope( $scope ) ) );
		// Nudge wp-cron so it runs promptly rather than on next visitor traffic.
		spawn_cron();
	}

	/**
	 * Run a restore end to end. Errors are reported to the hub, never thrown.
	 *
	 * @param string $download_url Absolute hub download URL for the backup blob.
	 * @param string $token        Single-use restore token.
	 * @param string $result_url   Absolute hub URL to report the outcome to.
	 * @param int    $restore_id   Hub-side restore id.
	 * @param bool   $rewrite_urls Whether to search/replace the backup's embedded URL for this site's own current one.
	 * @param string $scope        'full' (database + files) or 'database'.
	 * @throws \RuntimeException When a step fails; always caught internally below and reported to the hub, never propagated.
	 */
	public static function run( $download_url, $token, $result_url, $restore_id = 0, $rewrite_urls = true, $scope = self::SCOPE_FULL ) {
		$scope = self::normalize_scope( $scope );
		@set_time_limit( 0 ); // phpcs:ignore WordPress.PHP.NoSilencedErrors.Discouraged, WordPress.PHP.DiscouragedPHPFunctions.runtime_configuration_set_time_limit, Squiz.PHP.DiscouragedFunctions.Discouraged -- a full-site restore routinely outlasts the host's default max_execution_time; this runs in a background wp-cron event, not a user-facing request.
		ignore_user_abort( true );

		$passphrase = (string) Settings_Store::get( 'backup.passphrase' );
		if ( '' === $passphrase ) {
			self::fail( $result_url, $token, $restore_id, 'No backup passphrase is set on the site.' );
			return;
		}
		if ( ! Cipher::is_supported() || ! class_exists( 'ZipArchive' ) ) {
			self::fail( $result_url, $token, $restore_id, 'Server is missing ZipArchive or libsodium.' );
			return;
		}

		$work = self::work_dir();
		$enc  = $work . '/backup.enc';
		$zip  = $work . '/archive.zip';
		$sql  = $work . '/database.sql';

		try {
			$error = null;
			if ( ! Downloader::download( $download_url, $token, $enc, $error ) ) {
				throw new \RuntimeException( $error ? $error : 'Could not download the backup from the hub.' );
			}

			Cipher::decrypt_file( $enc, $zip, $passphrase );
			$manifest = self::manifest_from_zip( $zip );

			$old_url = isset( $manifest['home_url'] ) ? $manifest['home_url'] : '';
			$new_url = untrailingslashit( home_url() );

			// Database.
			self::extract_member( $zip, 'database.sql', $sql );
			$db = Database_Importer::import( $sql );

			// Files. Skipped entirely for a database-only restore: the point of
			// that scope is to leave every plugin, theme and core update made
			// since the backup exactly where it is.
			$files = self::SCOPE_DATABASE === $scope
				? array(
					'restored' => 0,
					'skipped'  => 0,
					'scope'    => self::SCOPE_DATABASE,
				)
				: File_Restorer::restore( $zip, ABSPATH );

			// URL rewrite (serialization-safe), only if the hub asked for it AND
			// the backup's site URL actually differs from this one -- same-site
			// restores are normally a no-op here even when rewrite is requested.
			$urls = array(
				'tables' => 0,
				'cells'  => 0,
			);
			if ( $rewrite_urls && $old_url && untrailingslashit( $old_url ) !== $new_url ) {
				$urls = Url_Rewriter::replace( untrailingslashit( $old_url ), $new_url );
			}

			$report = array(
				'old_url'      => $old_url,
				'new_url'      => $new_url,
				// What was actually restored, not what was asked for: an older
				// build ignores the parameter entirely, so the hub has to be
				// told rather than assume.
				'scope'        => $scope,
				'db'           => $db,
				'files'        => $files,
				'urls'         => $urls,
				'rewrite_urls' => (bool) $rewrite_urls,
				'prefix_warn'  => self::prefix_warning( $manifest ),
			);

			Settings_Store::save(
				array(
					'restore' => array(
						'last_result' => array(
							'time'       => time(),
							'restore_id' => (int) $restore_id,
							'report'     => $report,
						),
					),
				)
			);
			Audit_Log::record( Audit_Log::RESTORE_SUCCEEDED, array( 'restore_id' => (int) $restore_id ) );
			Downloader::report_result(
				$result_url,
				$token,
				array(
					'status' => 'success',
					'report' => $report,
				)
			);
		} catch ( \Throwable $e ) {
			self::fail( $result_url, $token, $restore_id, $e->getMessage() );
		} finally {
			self::cleanup( array( $enc, $zip, $sql ), $work );
		}
	}

	/**
	 * Record and report a restore failure.
	 *
	 * @param string $result_url Hub result URL.
	 * @param string $token      Restore token.
	 * @param int    $restore_id Hub-side restore id.
	 * @param string $reason     Human-readable error.
	 */
	private static function fail( $result_url, $token, $restore_id, $reason ) {
		Audit_Log::record(
			Audit_Log::RESTORE_FAILED,
			array(
				'restore_id' => (int) $restore_id,
				'error'      => $reason,
			)
		);
		Downloader::report_result(
			$result_url,
			$token,
			array(
				'status' => 'failed',
				'error'  => $reason,
			)
		);
	}

	/**
	 * Read manifest.json out of the decrypted archive.
	 *
	 * @param string $zip_path Path to the .zip.
	 * @return array
	 * @throws \RuntimeException When the manifest is missing/invalid.
	 */
	private static function manifest_from_zip( $zip_path ) {
		$zip = new ZipArchive();
		if ( true !== $zip->open( $zip_path ) ) {
			throw new \RuntimeException( 'Decrypted file is not a valid backup archive (wrong passphrase?).' );
		}
		$raw = $zip->getFromName( 'manifest.json' );
		$zip->close();

		$manifest = json_decode( (string) $raw, true );
		if ( ! is_array( $manifest ) ) {
			throw new \RuntimeException( 'Backup manifest is missing or unreadable.' );
		}
		return $manifest;
	}

	/**
	 * Stream one archive member to a destination file.
	 *
	 * @param string $zip_path Archive path.
	 * @param string $member   Member name inside the zip.
	 * @param string $dest     Destination path.
	 * @throws \RuntimeException When the member is missing.
	 */
	private static function extract_member( $zip_path, $member, $dest ) {
		$zip = new ZipArchive();
		if ( true !== $zip->open( $zip_path ) ) {
			throw new \RuntimeException( 'Cannot open backup archive.' );
		}
		$stream = $zip->getStream( $member );
		if ( ! $stream ) {
			$zip->close();
			throw new \RuntimeException( esc_html( "Backup is missing $member." ) );
		}
		$out = fopen( $dest, 'wb' ); // phpcs:ignore WordPress.WP.AlternativeFunctions.file_system_operations_fopen
		stream_copy_to_stream( $stream, $out );
		fclose( $stream ); // phpcs:ignore WordPress.WP.AlternativeFunctions.file_system_operations_fclose
		fclose( $out ); // phpcs:ignore WordPress.WP.AlternativeFunctions.file_system_operations_fclose
		$zip->close();
	}

	/**
	 * Warn when the backup's table prefix differs from this install's.
	 *
	 * @param array $manifest Backup manifest.
	 * @return string Empty string if no issue.
	 */
	private static function prefix_warning( array $manifest ) {
		global $wpdb;
		$backup_prefix = isset( $manifest['table_prefix'] ) ? $manifest['table_prefix'] : '';
		if ( $backup_prefix && $backup_prefix !== $wpdb->prefix ) {
			return sprintf(
				'Backup table prefix "%s" differs from this install\'s "%s". Set $table_prefix in wp-config.php to "%s" so WordPress sees the restored tables.',
				$backup_prefix,
				$wpdb->prefix,
				$backup_prefix
			);
		}
		return '';
	}

	/**
	 * Ensure and return a protected working directory for restore artifacts.
	 *
	 * @return string
	 */
	private static function work_dir() {
		$uploads = wp_upload_dir();
		$base    = trailingslashit( $uploads['basedir'] ) . 'bulw-restore';

		if ( ! is_dir( $base ) ) {
			wp_mkdir_p( $base );
			file_put_contents( $base . '/.htaccess', "Require all denied\nDeny from all\n" ); // phpcs:ignore WordPress.WP.AlternativeFunctions.file_system_operations_file_put_contents
			file_put_contents( $base . '/index.html', '' ); // phpcs:ignore WordPress.WP.AlternativeFunctions.file_system_operations_file_put_contents
		}

		$work = $base . '/work-' . wp_generate_password( 8, false, false );
		wp_mkdir_p( $work );
		return $work;
	}

	/**
	 * Delete working files and the work directory itself.
	 *
	 * @param array  $files Absolute file paths.
	 * @param string $work  Work directory to remove.
	 */
	private static function cleanup( array $files, $work ) {
		foreach ( $files as $file ) {
			if ( $file && is_file( $file ) ) {
				@unlink( $file ); // phpcs:ignore WordPress.PHP.NoSilencedErrors.Discouraged, WordPress.WP.AlternativeFunctions.unlink_unlink
			}
		}
		@rmdir( $work ); // phpcs:ignore WordPress.PHP.NoSilencedErrors.Discouraged, WordPress.WP.AlternativeFunctions.file_system_operations_rmdir
	}
}
