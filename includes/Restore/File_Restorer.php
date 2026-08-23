<?php
/**
 * Extracts the `files/` tree from a backup archive onto this install.
 *
 * Protects the running site from breaking mid-restore: `wp-config.php` is never
 * overwritten (it carries THIS install's DB credentials), and this plugin's own
 * directory plus its working directories are skipped so the code executing the
 * restore isn't pulled out from under itself.
 *
 * @package JGMaintenance
 */

namespace JGMaintenance\Restore;

use ZipArchive;

defined( 'ABSPATH' ) || exit;

/**
 * Writes archived files back into ABSPATH with safety exclusions.
 */
class File_Restorer {

	/**
	 * Filenames (relative to the site root) never restored.
	 *
	 * @return array
	 */
	private static function protected_paths() {
		return array(
			'wp-config.php',
			'wp-content/plugins/bulwarden', // don't overwrite ourselves mid-run.
			'wp-content/uploads/bulw-backups',
			'wp-content/uploads/bulw-restore',
		);
	}

	/**
	 * Extract every `files/...` entry from the archive into $dest_root.
	 *
	 * @param string $zip_path  Path to the decrypted .zip archive.
	 * @param string $dest_root Destination root (defaults to ABSPATH).
	 * @return array{written:int,skipped:int}
	 * @throws \RuntimeException On failure.
	 */
	public static function restore( $zip_path, $dest_root ) {
		if ( ! class_exists( 'ZipArchive' ) ) {
			throw new \RuntimeException( 'The ZipArchive PHP extension is required to restore files.' );
		}

		$zip = new ZipArchive();
		if ( true !== $zip->open( $zip_path ) ) {
			throw new \RuntimeException( 'Cannot open backup archive.' );
		}

		$dest_root = rtrim( wp_normalize_path( $dest_root ), '/' );
		$protected = self::protected_paths();
		$written   = 0;
		$skipped   = 0;

		for ( $i = 0; $i < $zip->numFiles; $i++ ) {
			$name = $zip->getNameIndex( $i );
			if ( 0 !== strpos( $name, 'files/' ) ) {
				continue; // manifest.json + database.sql handled elsewhere.
			}

			$relative = substr( $name, strlen( 'files/' ) );
			if ( '' === $relative || '/' === substr( $relative, -1 ) ) {
				continue; // directory entry.
			}
			// Block path traversal.
			if ( false !== strpos( $relative, '..' ) ) {
				++$skipped;
				continue;
			}
			if ( self::is_protected( $relative, $protected ) ) {
				++$skipped;
				continue;
			}

			$target = $dest_root . '/' . $relative;
			wp_mkdir_p( dirname( $target ) );

			$stream = $zip->getStream( $name );
			if ( ! $stream ) {
				++$skipped;
				continue;
			}
			$out = fopen( $target, 'wb' ); // phpcs:ignore WordPress.WP.AlternativeFunctions.file_system_operations_fopen
			if ( ! $out ) {
				fclose( $stream ); // phpcs:ignore WordPress.WP.AlternativeFunctions.file_system_operations_fclose
				++$skipped;
				continue;
			}
			stream_copy_to_stream( $stream, $out );
			fclose( $stream ); // phpcs:ignore WordPress.WP.AlternativeFunctions.file_system_operations_fclose
			fclose( $out ); // phpcs:ignore WordPress.WP.AlternativeFunctions.file_system_operations_fclose
			++$written;
		}

		$zip->close();
		return array(
			'written' => $written,
			'skipped' => $skipped,
		);
	}

	/**
	 * Whether a relative path is protected from being overwritten.
	 *
	 * @param string $relative       Relative path.
	 * @param array  $protected_list Protected prefixes.
	 * @return bool
	 */
	private static function is_protected( $relative, array $protected_list ) {
		foreach ( $protected_list as $p ) {
			if ( $relative === $p || 0 === strpos( $relative, $p . '/' ) ) {
				return true;
			}
		}
		return false;
	}
}
