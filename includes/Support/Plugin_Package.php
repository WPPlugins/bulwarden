<?php
/**
 * Hand one installed plugin, must-use plugin or theme to the hub as a zip
 * (1.50.0, themes 1.69.0; umbrella contract #19).
 *
 * An agency that wanted a copy of what a site actually runs — a premium plugin
 * nobody can download again, a must-use file that appeared on its own, the
 * exact build a bug report is about — had to sign in over SFTP. The hub now
 * asks: `POST /jgm/v1/package {kind, name, offset, build}`.
 *
 * **The hub pulls; the site never pushes.** The first call (`offset` 0, no
 * `build`) zips the package into a protected folder under uploads and answers
 * with its first chunk; each further call names that `build` and the offset it
 * wants next. The archive is deleted once its last chunk has been read, and any
 * build left behind by a hub that gave up is swept an hour later. No token, no
 * upload route, nothing on the hub to authenticate a site against: every chunk
 * is an ordinary signed request.
 *
 * **Only what the site lists can be asked for.** `kind: plugin` takes a plugin
 * file as `get_plugins()` keys it (`akismet/akismet.php`) and zips its folder,
 * or the one file for a plugin that sits in the plugins folder itself.
 * `kind: mu` takes a file `Scan\Plugin_Census::mu_loaded()` lists — every PHP
 * file WordPress runs from `mu-plugins`, the hidden ones included — plus the
 * folder of the same name next to it when there is one, which is how most
 * must-use plugins carry their code. `kind: theme` (1.69.0) takes a stylesheet
 * as `wp_get_themes()` keys it (`twentytwentyfive`) and zips that theme's
 * folder under its own name, so the zip installs again as a theme; a child
 * theme is only itself, never its parent. Nothing else on the disk is
 * reachable, and symbolic links are never followed or packed.
 *
 * Refusals are ids the hub words: `unknown_kind`, `bad_name`, `not_installed`,
 * `too_large`, `no_zip`, `build_failed`, `expired`, `busy`.
 *
 * @package JGMaintenance
 */

namespace JGMaintenance\Support;

use JGMaintenance\Backup\Zip_Stream_Writer;
use JGMaintenance\Restore\Restore_Manager;
use JGMaintenance\Scan\Plugin_Census;

defined( 'ABSPATH' ) || exit;

/**
 * Builds and serves package zips.
 */
class Plugin_Package {

	/** The kinds the route accepts. */
	const KINDS = array( 'plugin', 'mu', 'theme' );

	/** Bytes per answer, before base64. Keeps one answer well under the hub's 4 MB read cap. */
	const CHUNK = 2097152;

	/** Most source bytes one package may hold. */
	const MAX_BYTES = 268435456;

	/** Most files one package may hold. */
	const MAX_FILES = 30000;

	/** Seconds a build is kept for the hub to finish reading it. */
	const KEEP = 3600;

	/**
	 * Answer one request.
	 *
	 * @param string $kind   `plugin`, `mu` or `theme`.
	 * @param string $name   Plugin file, must-use file or stylesheet.
	 * @param int    $offset Byte offset wanted.
	 * @param string $build  Build id from the first answer; empty to build.
	 * @return array
	 */
	public static function serve( $kind, $name, $offset = 0, $build = '' ) {
		$kind   = (string) $kind;
		$name   = (string) $name;
		$offset = max( 0, (int) $offset );
		$build  = strtolower( (string) $build );

		if ( ! in_array( $kind, self::KINDS, true ) ) {
			return self::refuse( $kind, $name, 'unknown_kind' );
		}
		if ( '' === $build ) {
			$built = self::build( $kind, $name );
			if ( isset( $built['refused'] ) ) {
				return self::refuse( $kind, $name, $built['refused'] );
			}
			$build = $built['build'];
			Audit_Log::record(
				Audit_Log::PACKAGE_SENT,
				array(
					'kind'  => $kind,
					'name'  => $name,
					'files' => $built['files'],
					'size'  => $built['size'],
				)
			);
		}
		if ( 1 !== preg_match( '/\A[0-9a-f]{32}\z/', $build ) ) {
			return self::refuse( $kind, $name, 'expired' );
		}

		$path = self::work_dir() . '/' . $build . '.zip';
		$meta = self::read_meta( $build );
		if ( null === $meta || ! is_file( $path ) || $meta['kind'] !== $kind || $meta['name'] !== $name ) {
			return self::refuse( $kind, $name, 'expired' );
		}
		$size = (int) $meta['size'];
		if ( $offset > $size ) {
			return self::refuse( $kind, $name, 'expired' );
		}

		$data   = '';
		$handle = fopen( $path, 'rb' ); // phpcs:ignore WordPress.WP.AlternativeFunctions.file_system_operations_fopen
		if ( ! $handle ) {
			return self::refuse( $kind, $name, 'expired' );
		}
		if ( $offset > 0 ) {
			fseek( $handle, $offset );
		}
		$want = min( self::CHUNK, $size - $offset );
		$have = 0;
		while ( $have < $want && ! feof( $handle ) ) {
			$piece = fread( $handle, $want - $have ); // phpcs:ignore WordPress.WP.AlternativeFunctions.file_system_operations_fread
			if ( false === $piece || '' === $piece ) {
				break;
			}
			$data .= $piece;
			$have += strlen( $piece );
		}
		fclose( $handle ); // phpcs:ignore WordPress.WP.AlternativeFunctions.file_system_operations_fclose

		$next = $offset + strlen( $data );
		$done = $next >= $size;
		if ( $done ) {
			self::discard( $build );
		}

		return array(
			'ok'        => true,
			'kind'      => $kind,
			'name'      => $name,
			'build'     => $build,
			'file_name' => $meta['file_name'],
			'version'   => $meta['version'],
			'files'     => (int) $meta['files'],
			'size'      => $size,
			'sha256'    => $meta['sha256'],
			'offset'    => $offset,
			'length'    => strlen( $data ),
			// phpcs:ignore WordPress.PHP.DiscouragedPHPFunctions.obfuscation_base64_encode -- binary zip bytes inside a JSON answer.
			'data'      => base64_encode( $data ),
			'done'      => $done,
		);
	}

	/**
	 * The files a package holds, as `entry name => absolute path`.
	 *
	 * @param string $kind `plugin`, `mu` or `theme`.
	 * @param string $name Plugin file, must-use file or stylesheet.
	 * @return array `{files, version, label}` or `{refused}`.
	 */
	public static function contents( $kind, $name ) {
		if ( ! self::well_formed( $kind, $name ) ) {
			return array( 'refused' => 'bad_name' );
		}

		if ( 'theme' === $kind ) {
			return self::theme_contents( $name );
		}

		if ( 'mu' === $kind ) {
			if ( ! defined( 'WPMU_PLUGIN_DIR' ) || ! class_exists( Plugin_Census::class ) ) {
				return array( 'refused' => 'not_installed' );
			}
			$root = self::normalize( WPMU_PLUGIN_DIR );
			if ( ! in_array( $name, Plugin_Census::mu_loaded( $root ), true ) ) {
				return array( 'refused' => 'not_installed' );
			}
			$files = array();
			$main  = $root . '/' . $name;
			if ( ! is_link( $main ) ) {
				$files[ $name ] = $main;
			}
			$stem = substr( $name, 0, -4 );
			if ( is_dir( $root . '/' . $stem ) && ! is_link( $root . '/' . $stem ) ) {
				$files = $files + self::walk( $root . '/' . $stem, $stem );
			}
			$version = '';
			if ( function_exists( 'get_mu_plugins' ) ) {
				$listed  = get_mu_plugins();
				$version = isset( $listed[ $name ]['Version'] ) ? (string) $listed[ $name ]['Version'] : '';
			}
			return array(
				'files'   => $files,
				'version' => $version,
				'label'   => $stem,
			);
		}

		if ( ! function_exists( 'get_plugins' ) ) {
			require_once ABSPATH . 'wp-admin/includes/plugin.php';
		}
		if ( function_exists( 'wp_cache_delete' ) ) {
			wp_cache_delete( 'plugins', 'plugins' );
		}
		$installed = get_plugins();
		if ( ! isset( $installed[ $name ] ) ) {
			return array( 'refused' => 'not_installed' );
		}
		$root    = self::normalize( WP_PLUGIN_DIR );
		$version = isset( $installed[ $name ]['Version'] ) ? (string) $installed[ $name ]['Version'] : '';
		$slash   = strpos( $name, '/' );
		if ( false === $slash ) {
			$path = $root . '/' . $name;
			return array(
				'files'   => is_link( $path ) ? array() : array( $name => $path ),
				'version' => $version,
				'label'   => substr( $name, 0, -4 ),
			);
		}
		$folder = substr( $name, 0, $slash );
		if ( is_link( $root . '/' . $folder ) ) {
			return array(
				'files'   => array(),
				'version' => $version,
				'label'   => $folder,
			);
		}
		return array(
			'files'   => self::walk( $root . '/' . $folder, $folder ),
			'version' => $version,
			'label'   => $folder,
		);
	}

	/**
	 * The files of one installed theme.
	 *
	 * Only a stylesheet `wp_get_themes()` lists — the same read the health
	 * snapshot's inventory comes from — and only that theme's own folder. A
	 * theme kept one folder deep (`collection/theme`) is zipped under its own
	 * folder name, the shape WordPress installs a theme zip from.
	 *
	 * @param string $name Stylesheet.
	 * @return array `{files, version, label}` or `{refused}`.
	 */
	private static function theme_contents( $name ) {
		if ( ! function_exists( 'wp_get_themes' ) ) {
			return array( 'refused' => 'not_installed' );
		}
		if ( function_exists( 'wp_clean_themes_cache' ) ) {
			wp_clean_themes_cache( false );
		}
		$installed = wp_get_themes();
		if ( ! isset( $installed[ $name ] ) ) {
			return array( 'refused' => 'not_installed' );
		}
		$theme   = $installed[ $name ];
		$version = (string) $theme->get( 'Version' );
		$dir     = self::normalize( $theme->get_stylesheet_directory() );
		$root    = self::normalize( $theme->get_theme_root() );
		$label   = basename( $name );
		if ( '' === $root || $dir !== $root . '/' . $name || is_link( $dir ) || ! is_dir( $dir ) ) {
			return array(
				'files'   => array(),
				'version' => $version,
				'label'   => $label,
			);
		}
		return array(
			'files'   => self::walk( $dir, $label ),
			'version' => $version,
			'label'   => $label,
		);
	}

	/**
	 * Whether a name has the shape its kind's list keys it by.
	 *
	 * @param string $kind `plugin`, `mu` or `theme`.
	 * @param string $name Name.
	 * @return bool
	 */
	public static function well_formed( $kind, $name ) {
		if ( '' === $name || strlen( $name ) > 255 || false !== strpos( $name, '..' ) ) {
			return false;
		}
		if ( 'mu' === $kind ) {
			return 1 === preg_match( '#\A[^/\\\\.\x00-\x1f][^/\\\\\x00-\x1f]*\.php\z#i', $name );
		}
		if ( 'theme' === $kind ) {
			return 1 === preg_match( '#\A[^/\\\\.\x00-\x1f][^/\\\\\x00-\x1f]*(?:/[^/\\\\.\x00-\x1f][^/\\\\\x00-\x1f]*)?\z#', $name );
		}
		return 1 === preg_match( '#\A[^/\\\\.\x00-\x1f][^/\\\\\x00-\x1f]*(?:/[^/\\\\.\x00-\x1f][^/\\\\\x00-\x1f]*)?\.php\z#', $name );
	}

	/**
	 * Zip a package into the work folder.
	 *
	 * @param string $kind `plugin`, `mu` or `theme`.
	 * @param string $name Name.
	 * @return array `{build, size, files}` or `{refused}`.
	 */
	private static function build( $kind, $name ) {
		if ( class_exists( Restore_Manager::class ) && Restore_Manager::is_running() ) {
			return array( 'refused' => 'busy' );
		}
		$contents = self::contents( $kind, $name );
		if ( isset( $contents['refused'] ) ) {
			return $contents;
		}
		$files = $contents['files'];
		if ( empty( $files ) ) {
			return array( 'refused' => 'not_installed' );
		}
		if ( count( $files ) > self::MAX_FILES ) {
			return array( 'refused' => 'too_large' );
		}
		$bytes = 0;
		foreach ( $files as $path ) {
			$bytes += (int) @filesize( $path ); // phpcs:ignore WordPress.PHP.NoSilencedErrors.Discouraged
			if ( $bytes > self::MAX_BYTES ) {
				return array( 'refused' => 'too_large' );
			}
		}
		$streamed = class_exists( Zip_Stream_Writer::class ) && Zip_Stream_Writer::is_supported();
		if ( ! $streamed && ! class_exists( 'ZipArchive' ) ) {
			return array( 'refused' => 'no_zip' );
		}

		$dir = self::work_dir();
		self::sweep( $dir );
		if ( function_exists( 'set_time_limit' ) ) {
			@set_time_limit( 300 ); // phpcs:ignore WordPress.PHP.NoSilencedErrors.Discouraged
		}

		$build = bin2hex( random_bytes( 16 ) );
		$path  = $dir . '/' . $build . '.zip';
		$ok    = $streamed ? self::zip_streamed( $path, $files ) : self::zip_archive( $path, $files );
		if ( ! $ok || ! is_file( $path ) ) {
			@unlink( $path ); // phpcs:ignore WordPress.PHP.NoSilencedErrors.Discouraged, WordPress.WP.AlternativeFunctions.unlink_unlink
			return array( 'refused' => 'build_failed' );
		}
		clearstatcache( true, $path );
		$size    = (int) filesize( $path );
		$version = preg_replace( '/[^0-9A-Za-z.\-_]/', '', $contents['version'] );
		$label   = preg_replace( '/[^0-9A-Za-z.\-_]/', '-', $contents['label'] );
		$meta    = array(
			'kind'      => $kind,
			'name'      => $name,
			'size'      => $size,
			'sha256'    => hash_file( 'sha256', $path ),
			'files'     => count( $files ),
			'version'   => (string) $contents['version'],
			'file_name' => $label . ( '' !== $version ? '-' . $version : '' ) . ( 'mu' === $kind ? '-mu' : '' ) . '.zip',
		);
		file_put_contents( $dir . '/' . $build . '.json', wp_json_encode( $meta ) ); // phpcs:ignore WordPress.WP.AlternativeFunctions.file_system_operations_file_put_contents

		return array(
			'build' => $build,
			'size'  => $size,
			'files' => count( $files ),
		);
	}

	/**
	 * Write the zip with the streaming writer.
	 *
	 * @param string $path  Output.
	 * @param array  $files Entry => path.
	 * @return bool
	 */
	private static function zip_streamed( $path, array $files ) {
		try {
			$zip = new Zip_Stream_Writer( $path );
			foreach ( $files as $entry => $source ) {
				$zip->add_file( $entry, $source );
			}
			$zip->finish();
			return true;
		} catch ( \Throwable $e ) {
			if ( isset( $zip ) ) {
				try {
					$zip->abort();
				} catch ( \Throwable $ignored ) {
					unset( $ignored );
				}
			}
			return false;
		}
	}

	/**
	 * Write the zip with ZipArchive, for a runtime without zlib's deflate.
	 *
	 * @param string $path  Output.
	 * @param array  $files Entry => path.
	 * @return bool
	 */
	private static function zip_archive( $path, array $files ) {
		$zip = new \ZipArchive();
		if ( true !== $zip->open( $path, \ZipArchive::CREATE | \ZipArchive::OVERWRITE ) ) {
			return false;
		}
		foreach ( $files as $entry => $source ) {
			$zip->addFile( $source, $entry );
		}
		return $zip->close();
	}

	/**
	 * Every regular file under a folder, keyed by its entry name.
	 *
	 * Symbolic links are skipped, files and folders alike, so a link cannot
	 * pull anything from outside the package into it.
	 *
	 * @param string $dir    Absolute folder.
	 * @param string $prefix Entry name of the folder itself.
	 * @return array
	 */
	private static function walk( $dir, $prefix ) {
		$files = array();
		$queue = array( array( $dir, $prefix ) );
		while ( $queue ) {
			list( $current, $entry_prefix ) = array_shift( $queue );
			$handle                         = @opendir( $current ); // phpcs:ignore WordPress.PHP.NoSilencedErrors.Discouraged, WordPress.WP.AlternativeFunctions.directory_opendir
			if ( ! $handle ) {
				continue;
			}
			$entries = array();
			while ( false !== ( $entry = readdir( $handle ) ) ) { // phpcs:ignore WordPress.CodeAnalysis.AssignmentInCondition.FoundInWhileCondition, Generic.CodeAnalysis.AssignmentInCondition.FoundInWhileCondition, WordPress.WP.AlternativeFunctions.directory_readdir
				if ( '.' !== $entry && '..' !== $entry ) {
					$entries[] = $entry;
				}
			}
			closedir( $handle ); // phpcs:ignore WordPress.WP.AlternativeFunctions.directory_closedir
			sort( $entries );
			foreach ( $entries as $entry ) {
				$path = $current . '/' . $entry;
				if ( is_link( $path ) ) {
					continue;
				}
				if ( is_dir( $path ) ) {
					$queue[] = array( $path, $entry_prefix . '/' . $entry );
				} elseif ( is_file( $path ) ) {
					$files[ $entry_prefix . '/' . $entry ] = $path;
					if ( count( $files ) > self::MAX_FILES ) {
						return $files;
					}
				}
			}
		}
		return $files;
	}

	/**
	 * Delete builds older than KEEP seconds.
	 *
	 * @param string $dir Work folder.
	 * @return void
	 */
	private static function sweep( $dir ) {
		foreach ( (array) glob( $dir . '/*.zip' ) as $zip ) {
			if ( is_string( $zip ) && @filemtime( $zip ) < time() - self::KEEP ) { // phpcs:ignore WordPress.PHP.NoSilencedErrors.Discouraged
				self::discard( basename( $zip, '.zip' ) );
			}
		}
	}

	/**
	 * Delete one build and its sidecar.
	 *
	 * @param string $build Build id.
	 * @return void
	 */
	private static function discard( $build ) {
		$dir = self::work_dir();
		@unlink( $dir . '/' . $build . '.zip' ); // phpcs:ignore WordPress.PHP.NoSilencedErrors.Discouraged, WordPress.WP.AlternativeFunctions.unlink_unlink
		@unlink( $dir . '/' . $build . '.json' ); // phpcs:ignore WordPress.PHP.NoSilencedErrors.Discouraged, WordPress.WP.AlternativeFunctions.unlink_unlink
	}

	/**
	 * A build's sidecar, or null.
	 *
	 * @param string $build Build id.
	 * @return array|null
	 */
	private static function read_meta( $build ) {
		$raw = @file_get_contents( self::work_dir() . '/' . $build . '.json' ); // phpcs:ignore WordPress.PHP.NoSilencedErrors.Discouraged, WordPress.WP.AlternativeFunctions.file_get_contents_file_get_contents
		if ( ! is_string( $raw ) ) {
			return null;
		}
		$meta = json_decode( $raw, true );
		if ( ! is_array( $meta ) ) {
			return null;
		}
		foreach ( array( 'kind', 'name', 'size', 'sha256', 'files', 'version', 'file_name' ) as $key ) {
			if ( ! isset( $meta[ $key ] ) ) {
				return null;
			}
		}
		return $meta;
	}

	/**
	 * A refusal answer.
	 *
	 * @param string $kind    Kind asked for.
	 * @param string $name    Name asked for.
	 * @param string $refused Refusal id.
	 * @return array
	 */
	private static function refuse( $kind, $name, $refused ) {
		return array(
			'ok'      => false,
			'kind'    => $kind,
			'name'    => $name,
			'refused' => $refused,
		);
	}

	/**
	 * Forward slashes, no trailing slash.
	 *
	 * @param string $path Path.
	 * @return string
	 */
	private static function normalize( $path ) {
		return rtrim( str_replace( '\\', '/', (string) $path ), '/' );
	}

	/**
	 * The protected folder builds are written to, created on demand.
	 *
	 * Under uploads like the backup work folder, denied to the web the same
	 * way; build names are random besides.
	 *
	 * @return string
	 */
	private static function work_dir() {
		$uploads = wp_upload_dir();
		$base    = self::normalize( $uploads['basedir'] ) . '/bulw-packages';
		if ( ! is_dir( $base ) ) {
			wp_mkdir_p( $base );
		}
		if ( ! file_exists( $base . '/.htaccess' ) ) {
			file_put_contents( $base . '/.htaccess', "Require all denied\nDeny from all\n" ); // phpcs:ignore WordPress.WP.AlternativeFunctions.file_system_operations_file_put_contents
		}
		if ( ! file_exists( $base . '/index.html' ) ) {
			file_put_contents( $base . '/index.html', '' ); // phpcs:ignore WordPress.WP.AlternativeFunctions.file_system_operations_file_put_contents
		}
		if ( ! file_exists( $base . '/web.config' ) ) {
			file_put_contents( // phpcs:ignore WordPress.WP.AlternativeFunctions.file_system_operations_file_put_contents
				$base . '/web.config',
				"<?xml version=\"1.0\" encoding=\"UTF-8\"?>\n<configuration>\n\t<system.webServer>\n\t\t<authorization>\n\t\t\t<deny users=\"*\" />\n\t\t</authorization>\n\t</system.webServer>\n</configuration>\n"
			);
		}
		return $base;
	}
}
