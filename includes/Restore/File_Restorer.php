<?php
/**
 * Writes archived files back into ABSPATH with safety exclusions.
 *
 * @package JGMaintenance
 */

namespace JGMaintenance\Restore;

use ZipArchive;

defined( 'ABSPATH' ) || exit;

/**
 * Writes archived files back into ABSPATH with safety exclusions.
 *
 * Extracts the `files/` tree from a backup archive onto this install.
 *
 * Protects the running site from breaking mid-restore: `wp-config.php` is never
 * overwritten (it carries THIS install's DB credentials), and this plugin's own
 * directory plus its working directories are skipped so the code executing the
 * restore isn't pulled out from under itself.
 *
 * **WordPress' drop-ins are never written either, and the reason is where they
 * load.** `advanced-cache.php`, `db.php` and `object-cache.php` are loaded by
 * `wp-settings.php` before `wp_not_installed()`, before must-use plugins and
 * long before this plugin — and each one binds the site to its host: a Redis
 * or Memcached address, a `db-config.php` naming database servers, absolute
 * paths into the cache plugin that generated it. Restored onto any other
 * machine (a staging twin, a site rebuilt after a compromise, a blob attached
 * by hand) the backup's copy fatals *every* request before any plugin code
 * runs, wp-admin and `jgm/v1` included, so nothing on the site can notice or
 * repair it and the agency's next move is FTP. The whole list WordPress
 * recognises (`dropins()`, the same set as core's `_get_dropins()`) is
 * skipped rather than just those three, because every entry loads ahead of
 * this plugin and the failure is the same shape for each. On a same-site
 * restore the copy already on disk is the one the currently installed cache
 * plugin wrote, which is the right one to keep; and the skip is *counted*
 * (`skipped_reasons.dropin`) and logged per file, never silent.
 *
 * **Two modes, and the difference matters more than it looks.**
 *
 * `merge` (the default, and the only behaviour before 1.22.0) writes the
 * archive's files over the live tree and leaves everything else alone. That is
 * the right default: a restore is usually undoing a bad edit or a broken update,
 * and deleting this month's uploads or a plugin installed last week to achieve
 * it would be a far worse outcome than leaving a stale file behind.
 *
 * `replace` additionally deletes files the backup does not contain, under the
 * directories where third-party code lives. It exists because the *other* reason
 * to restore is undoing a compromise, and a merge restore does not undo one: the
 * attacker's files are all still on disk afterwards, the site is reinfected the
 * moment one of them is requested, and the restore reports success. An agency
 * reasonably reads "restored from a clean backup" as "the attacker's files are
 * gone".
 *
 * Three deliberate limits on `replace`:
 *
 * - It applies to `wp-content/{plugins,themes,mu-plugins}` only. Uploads are
 *   always merged — "delete everything added since the backup" is at its most
 *   expensive in a client's media library, and malware that lives only in
 *   `uploads` cannot execute on a correctly configured server anyway.
 * - It never prunes a directory the archive has no entries for. A backup taken
 *   with `wp-content/plugins` excluded would otherwise delete every plugin on
 *   the site, which is the single most destructive bug this feature could have.
 * - It prunes file by file rather than moving whole directories aside, because
 *   `wp-content/plugins` contains *this plugin* — the code currently executing
 *   the restore. UpdraftPlus can move the directory wholesale because its own
 *   restore runs from an already-loaded process it is willing to lose; ours has
 *   to survive to report the outcome.
 */
class File_Restorer {

	/** Write the archive's files over the live tree; leave everything else. */
	const MODE_MERGE = 'merge';

	/** Also delete files the backup does not contain, under the managed roots. */
	const MODE_REPLACE = 'replace';

	/** Entries written between progress reports (and therefore cursor saves). */
	const PROGRESS_EVERY = 500;

	/**
	 * Coerce a files mode to one this build understands.
	 *
	 * **The polarity here is the opposite of `Restore_Manager::normalize_scope()`,
	 * and that is on purpose.** An unrecognised *scope* becomes `full`, because a
	 * build that cannot recognise a scope must do the most work — skipping work
	 * the caller expected loses a restore. An unrecognised *files mode* becomes
	 * `merge`, because here the extra work is *deletion*: doing it on the strength
	 * of a parameter we failed to parse would delete a client's files. The hub
	 * therefore refuses to ask an agent that predates this rather than letting it
	 * fall back (`restores.MIN_FILES_MODE_VERSION`).
	 *
	 * @param string $mode Requested mode.
	 * @return string
	 */
	public static function normalize_mode( $mode ) {
		return self::MODE_REPLACE === $mode ? self::MODE_REPLACE : self::MODE_MERGE;
	}

	/** Consecutive failed writes after which the phase stops. */
	const MAX_WRITE_FAILURES = 3;

	/**
	 * Paths (relative to the site root) never written and never pruned.
	 *
	 * @return array
	 */
	public static function protected_paths() {
		// Derived from where this install actually keeps them (1.34.0): a site
		// that moved wp-content, renamed the plugin folder or points uploads
		// elsewhere had its own plugin directory and working folders written
		// over, because the paths were spelled out for the default layout. The
		// defaults stay as the fallback for a path outside the site root.
		$plugin  = self::relative_to_root( defined( 'BULW_PLUGIN_DIR' ) ? BULW_PLUGIN_DIR : '' );
		$uploads = function_exists( 'wp_upload_dir' ) ? wp_upload_dir() : array();
		$base    = self::relative_to_root( isset( $uploads['basedir'] ) ? $uploads['basedir'] : '' );
		$base    = '' !== $base ? $base : 'wp-content/uploads';

		return array_values(
			array_unique(
				array(
					'wp-config.php',
					'' !== $plugin ? $plugin : 'wp-content/plugins/bulwarden', // don't overwrite ourselves mid-run.
					'wp-content/plugins/bulwarden',
					$base . '/bulw-backups',
					$base . '/bulw-restore',
					$base . '/bulw-packages',
					// The safe-boot file this build wrote: never replaced by the
					// backup's older copy, never pruned (Support\Safe_Boot).
					self::safe_boot_path(),
				)
			)
		);
	}

	/**
	 * The safe-boot must-use file relative to the site root.
	 *
	 * @return string
	 */
	private static function safe_boot_path() {
		$mu = self::relative_to_root( defined( 'WPMU_PLUGIN_DIR' ) ? WPMU_PLUGIN_DIR : '' );
		return ( '' !== $mu ? $mu : 'wp-content/mu-plugins' ) . '/bulwarden-safe-boot.php';
	}

	/**
	 * An absolute path relative to the site root, or '' when it is outside it.
	 *
	 * @param string $absolute Absolute path.
	 * @return string
	 */
	private static function relative_to_root( $absolute ) {
		if ( '' === (string) $absolute || ! defined( 'ABSPATH' ) ) {
			return '';
		}
		$root = rtrim( str_replace( '\\', '/', ABSPATH ), '/' ) . '/';
		$path = rtrim( str_replace( '\\', '/', (string) $absolute ), '/' );
		return 0 === strpos( $path, $root ) ? substr( $path, strlen( $root ) ) : '';
	}

	/**
	 * The files WordPress loads *instead of* a plugin, relative to the site root.
	 *
	 * Core's own list (`_get_dropins()` in `wp-admin/includes/plugin.php`),
	 * including the multisite ones — a file that is only consulted on multisite
	 * is still a file that would be consulted before this plugin loads.
	 *
	 * @return array
	 */
	public static function dropins() {
		return array(
			'wp-content/advanced-cache.php',
			'wp-content/db.php',
			'wp-content/db-error.php',
			'wp-content/install.php',
			'wp-content/maintenance.php',
			'wp-content/object-cache.php',
			'wp-content/php-error.php',
			'wp-content/fatal-error-handler.php',
			'wp-content/sunrise.php',
			'wp-content/blog-deleted.php',
			'wp-content/blog-inactive.php',
			'wp-content/blog-suspended.php',
		);
	}

	/**
	 * Whether a site-relative path is one of WordPress' drop-ins.
	 *
	 * Exact matches only: `wp-content/plugins/x/object-cache.php` is a plugin's
	 * template for one, and `object-cache.php` at the root is nothing at all.
	 *
	 * @param string $relative Normalised site-relative path.
	 * @return bool
	 */
	public static function is_dropin( $relative ) {
		return in_array( (string) $relative, self::dropins(), true );
	}

	/**
	 * Directories `replace` mode may prune. Everything else is merged even in
	 * replace mode.
	 *
	 * @return array
	 */
	public static function managed_roots() {
		return array(
			'wp-content/plugins',
			'wp-content/mu-plugins',
			'wp-content/themes',
		);
	}

	/**
	 * Extract every `files/...` entry from the archive into $dest_root, and in
	 * replace mode prune what the archive does not contain.
	 *
	 * @param string $zip_path  Path to the decrypted .zip archive.
	 * @param string $dest_root Destination root (normally ABSPATH).
	 * @param array  $opts      {
	 *     Restore options.
	 *
	 *     @type string   $mode         self::MODE_MERGE or self::MODE_REPLACE.
	 *     @type array    $cursor       Resumption state from a previous return.
	 *     @type callable $should_pause Returns true when this tick is out of time.
	 *     @type callable $on_progress  Called with ( array $cursor, array $stats ).
	 *     @type callable $log          Called with one line of plain text.
	 * }
	 * @return array The report, including `done` and `cursor`.
	 * @throws \RuntimeException On failure.
	 */
	public static function restore( $zip_path, $dest_root, array $opts = array() ) {
		if ( ! class_exists( 'ZipArchive' ) ) {
			throw new \RuntimeException( 'The ZipArchive PHP extension is required to restore files.' );
		}

		$mode         = self::normalize_mode( isset( $opts['mode'] ) ? $opts['mode'] : self::MODE_MERGE );
		$should_pause = isset( $opts['should_pause'] ) && is_callable( $opts['should_pause'] ) ? $opts['should_pause'] : null;
		$on_progress  = isset( $opts['on_progress'] ) && is_callable( $opts['on_progress'] ) ? $opts['on_progress'] : null;
		$log          = isset( $opts['log'] ) && is_callable( $opts['log'] ) ? $opts['log'] : null;

		$state = self::restore_state( isset( $opts['cursor'] ) && is_array( $opts['cursor'] ) ? $opts['cursor'] : array(), $mode );

		$zip = new ZipArchive();
		if ( true !== $zip->open( $zip_path ) ) {
			throw new \RuntimeException( 'Cannot open backup archive.' );
		}

		$dest_root = rtrim( wp_normalize_path( $dest_root ), '/' );
		$keep      = self::protected_paths();

		try {
			$total = $zip->numFiles;
			if ( ! $state['entries'] ) {
				$state['entries'] = self::count_entries( $zip, $total );
			}

			for ( $i = $state['index']; $i < $total; $i++ ) {
				$state['index'] = $i;

				$name = $zip->getNameIndex( $i );
				if ( false === $name || 0 !== strpos( $name, 'files/' ) ) {
					continue; // manifest.json + database.sql handled elsewhere.
				}

				$raw = substr( $name, strlen( 'files/' ) );
				if ( '' === $raw || '/' === substr( $raw, -1 ) ) {
					continue; // directory entry.
				}

				// Counted here rather than at the writes below, so that every
				// entry this pass considered lands in exactly one of `written`
				// and `skipped` and the three figures add up on the page. A
				// numerator that counted only what was written would sit
				// permanently short of its own denominator, with the difference
				// — this plugin's own directory, wp-config.php, the drop-ins —
				// explained nowhere.
				++$state['seen'];

				$relative = self::safe_relative_path( $raw );
				if ( false === $relative ) {
					self::skip( $state, 'bad_path' );
					continue;
				}
				if ( self::is_protected( $relative, $keep ) ) {
					self::skip( $state, 'protected' );
					continue;
				}
				if ( self::is_dropin( $relative ) ) {
					// Bounded: there are a dozen of these at most, so one
					// line each is affordable and names the file.
					self::skip( $state, 'dropin' );
					if ( $log ) {
						call_user_func( $log, sprintf( 'File restore: not writing %s. A drop-in binds a site to its host and loads before this plugin, so a wrong one could not be repaired from here; the copy on disk is kept.', $relative ) );
					}
					continue;
				}

				$state['present'][ self::root_of( $relative ) ] = true;

				$target = $dest_root . '/' . $relative;
				$dir    = dirname( $target );
				if ( ! is_dir( $dir ) && ! wp_mkdir_p( $dir ) ) {
					self::skip( $state, 'unwritable' );
					continue;
				}

				// A path component on disk may be a symlink to somewhere outside
				// ABSPATH — often deliberately (uploads on a mounted volume).
				// Writing through it is right; not knowing is not, so it is
				// counted and reported.
				$real_dir = realpath( $dir );
				if ( false !== $real_dir && 0 !== strpos( wp_normalize_path( $real_dir ), $dest_root ) ) {
					++$state['outside_root'];
				}

				$stream = $zip->getStream( $name );
				if ( ! $stream ) {
					self::skip( $state, 'unreadable' );
					continue;
				}
				$out = fopen( $target, 'wb' ); // phpcs:ignore WordPress.WP.AlternativeFunctions.file_system_operations_fopen
				if ( ! $out ) {
					fclose( $stream ); // phpcs:ignore WordPress.WP.AlternativeFunctions.file_system_operations_fclose
					self::skip( $state, 'unwritable' );
					continue;
				}
				$copied = stream_copy_to_stream( $stream, $out );
				fclose( $stream ); // phpcs:ignore WordPress.WP.AlternativeFunctions.file_system_operations_fclose
				$closed = fclose( $out ); // phpcs:ignore WordPress.WP.AlternativeFunctions.file_system_operations_fclose

				// A short or failed write is not a written file (1.34.0). It was
				// counted as one: a full disk truncated every file after it and
				// the restore reported them all written. The partial file is
				// removed — a truncated PHP file is a fatal error on every
				// request that loads it, where a missing one is at worst the
				// old version — and three in a row stop the phase, because
				// that is a disk that is full, not one unlucky file.
				$stat     = $zip->statIndex( $i );
				$expected = is_array( $stat ) && isset( $stat['size'] ) ? (int) $stat['size'] : -1;
				if ( false === $copied || ! $closed || ( $expected >= 0 && (int) $copied !== $expected ) ) {
					@unlink( $target ); // phpcs:ignore WordPress.PHP.NoSilencedErrors.Discouraged, WordPress.WP.AlternativeFunctions.unlink_unlink
					self::skip( $state, 'unwritable' );
					$state['write_streak'] = isset( $state['write_streak'] ) ? $state['write_streak'] + 1 : 1;
					if ( $log ) {
						call_user_func( $log, sprintf( 'File restore: %s could not be written in full (%s of %d bytes); removed.', $relative, false === $copied ? 'none' : (int) $copied, $expected ) );
					}
					if ( $state['write_streak'] >= self::MAX_WRITE_FAILURES ) {
						throw new \RuntimeException(
							sprintf( 'The disk is full or refusing writes: %d files in a row could not be written, the last at %s.', $state['write_streak'], $relative ) // phpcs:ignore WordPress.Security.EscapeOutput.ExceptionNotEscaped -- reported to the hub, not rendered here.
						);
					}
					continue;
				}
				$state['write_streak'] = 0;
				++$state['written'];

				if ( 0 === $state['written'] % self::PROGRESS_EVERY ) {
					if ( $on_progress ) {
						call_user_func( $on_progress, $state, self::stats( $state ) );
					}
					if ( $should_pause && call_user_func( $should_pause ) ) {
						++$state['index']; // this entry is done; resume at the next.
						if ( $log ) {
							call_user_func( $log, sprintf( 'File restore: pausing after %d files; will resume.', $state['written'] ) );
						}
						return self::report( $state, false );
					}
				}
			}

			$state['index']        = $total;
			$state['written_done'] = true;

			if ( self::MODE_REPLACE === $mode ) {
				$done = self::prune( $zip, $dest_root, $keep, $state, $should_pause, $on_progress, $log );
				if ( ! $done ) {
					return self::report( $state, false );
				}
			}
		} finally {
			$zip->close();
		}

		if ( $log ) {
			call_user_func(
				$log,
				sprintf(
					'File restore finished (%s): %d written, %d skipped, %d deleted, %s freed.',
					$mode,
					$state['written'],
					array_sum( $state['skipped_reasons'] ),
					$state['deleted'],
					size_format( $state['freed'] )
				)
			);
		}

		return self::report( $state, true );
	}

	/**
	 * Delete files under the managed roots that the archive does not contain.
	 *
	 * Membership is tested against the archive itself (`locateName`, a hash
	 * lookup in libzip) rather than against a set built in PHP: a site with
	 * 100,000 files under `wp-content` would otherwise need that whole list in
	 * memory at the exact moment the restore is already holding an archive open.
	 *
	 * @param ZipArchive    $zip          Open archive.
	 * @param string        $dest_root    Normalised destination root.
	 * @param array         $keep         Protected relative paths.
	 * @param array         $state        State, by reference.
	 * @param callable|null $should_pause Pause predicate.
	 * @param callable|null $on_progress  Progress callback.
	 * @param callable|null $log          Logger.
	 * @return bool True when the prune finished; false when it paused.
	 */
	private static function prune( ZipArchive $zip, $dest_root, array $keep, array &$state, $should_pause, $on_progress, $log ) {
		$roots = self::managed_roots();

		foreach ( $roots as $root ) {
			if ( in_array( $root, $state['pruned_roots'], true ) ) {
				continue;
			}

			// Never prune a directory the backup has nothing for: a backup taken
			// with this directory excluded would otherwise delete all of it.
			//
			// **Reported as well as logged** (`unpruned_roots` → the report's
			// `files.roots_not_pruned`). `replace` exists to undo a compromise,
			// and `wp-content/mu-plugins` is where planted code goes to survive —
			// present *is* activation there, with no `active_plugins` row and no
			// way to switch one off from the admin. A site that had no mu-plugin
			// when the backup was taken and has an attacker's one now is
			// therefore exactly the case this branch declines to clean, and
			// leaving that in the log alone means the result card says
			// "2 deleted" and nothing else. The decision is still the right one
			// — see the class docblock — but an agency reading "restored from a
			// clean backup" has to be able to see which corner of the tree that
			// did not cover.
			if ( empty( $state['present'][ $root ] ) ) {
				$state['pruned_roots'][]   = $root;
				$state['unpruned_roots'][] = $root;
				if ( $log ) {
					call_user_func( $log, sprintf( 'Not pruning %s: the backup contains no files for it.', $root ) );
				}
				continue;
			}

			$base = $dest_root . '/' . $root;
			if ( ! is_dir( $base ) ) {
				$state['pruned_roots'][] = $root;
				continue;
			}

			$iterator = new \RecursiveIteratorIterator(
				new \RecursiveDirectoryIterator( $base, \FilesystemIterator::SKIP_DOTS | \FilesystemIterator::UNIX_PATHS ),
				\RecursiveIteratorIterator::CHILD_FIRST,
				\RecursiveIteratorIterator::CATCH_GET_CHILD
			);

			foreach ( $iterator as $item ) {
				$path     = wp_normalize_path( (string) $item->getPathname() );
				$relative = ltrim( substr( $path, strlen( $dest_root ) ), '/' );

				if ( '' === $relative || self::is_protected( $relative, $keep ) ) {
					continue;
				}

				if ( $item->isDir() ) {
					// CHILD_FIRST, so an emptied directory is reached after its
					// contents. rmdir() refuses a non-empty one, which is the
					// guard we want rather than one we have to write.
					@rmdir( $path ); // phpcs:ignore WordPress.PHP.NoSilencedErrors.Discouraged, WordPress.WP.AlternativeFunctions.file_system_operations_rmdir
					continue;
				}

				if ( false !== $zip->locateName( 'files/' . $relative ) ) {
					continue; // the backup has this file; the write pass handled it.
				}

				$size = (int) @filesize( $path ); // phpcs:ignore WordPress.PHP.NoSilencedErrors.Discouraged
				if ( @unlink( $path ) ) { // phpcs:ignore WordPress.PHP.NoSilencedErrors.Discouraged, WordPress.WP.AlternativeFunctions.unlink_unlink
					++$state['deleted'];
					$state['freed'] += $size;
				} else {
					self::skip( $state, 'undeletable' );
				}

				if ( 0 === $state['deleted'] % self::PROGRESS_EVERY && $state['deleted'] > 0 ) {
					if ( $on_progress ) {
						call_user_func( $on_progress, $state, self::stats( $state ) );
					}
					if ( $should_pause && call_user_func( $should_pause ) ) {
						// Resumes by re-walking this root: deletion is
						// idempotent, so repeating the walk costs time, never
						// correctness.
						return false;
					}
				}
			}

			$state['pruned_roots'][] = $root;
			if ( $log ) {
				call_user_func( $log, sprintf( 'Pruned %s against the backup.', $root ) );
			}
		}

		return true;
	}

	/**
	 * Normalise an archive-relative path, or false if it must not be written.
	 *
	 * Replaces the old substring test for `..`, which rejected perfectly ordinary
	 * filenames (`photo..2019.jpg`, `jquery..min.js`) and counted them as
	 * silently skipped. The check that matters is structural: no absolute paths,
	 * no `..` *segment*, nothing that escapes the root.
	 *
	 * @param string $raw Path as stored in the archive, relative to `files/`.
	 * @return string|false
	 */
	public static function safe_relative_path( $raw ) {
		$path = str_replace( '\\', '/', (string) $raw );

		// Absolute, or Windows drive-qualified.
		if ( '' === $path || '/' === $path[0] || preg_match( '#^[A-Za-z]:#', $path ) ) {
			return false;
		}
		// Control characters have no business in a path we are about to open.
		if ( preg_match( '/[\x00-\x1f]/', $path ) ) {
			return false;
		}

		$out = array();
		foreach ( explode( '/', $path ) as $segment ) {
			if ( '' === $segment || '.' === $segment ) {
				continue;
			}
			if ( '..' === $segment ) {
				return false;
			}
			$out[] = $segment;
		}

		return empty( $out ) ? false : implode( '/', $out );
	}

	/**
	 * The managed root a relative path falls under, or '' for anything else.
	 *
	 * @param string $relative Relative path.
	 * @return string
	 */
	private static function root_of( $relative ) {
		foreach ( self::managed_roots() as $root ) {
			if ( 0 === strpos( $relative, $root . '/' ) ) {
				return $root;
			}
		}
		return '';
	}

	/**
	 * Whether a relative path is protected from being written or pruned.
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

	/**
	 * Count a skipped entry against its reason.
	 *
	 * "12 files skipped" is not an answer to anything; which twelve and why is.
	 *
	 * @param array  $state  State, by reference.
	 * @param string $reason One of protected|dropin|bad_path|unwritable|unreadable|undeletable.
	 */
	private static function skip( array &$state, $reason ) {
		if ( ! isset( $state['skipped_reasons'][ $reason ] ) ) {
			$state['skipped_reasons'][ $reason ] = 0;
		}
		++$state['skipped_reasons'][ $reason ];
	}

	/**
	 * Fresh or resumed internal state.
	 *
	 * @param array  $cursor Cursor from a previous return.
	 * @param string $mode   Normalised mode.
	 * @return array
	 */
	private static function restore_state( array $cursor, $mode ) {
		$state = array(
			'index'           => 0,
			'entries'         => 0,
			'seen'            => 0,
			'written'         => 0,
			'deleted'         => 0,
			'freed'           => 0,
			'outside_root'    => 0,
			'written_done'    => false,
			'skipped_reasons' => array(),
			'present'         => array(),
			'pruned_roots'    => array(),
			'unpruned_roots'  => array(),
			'mode'            => $mode,
		);

		foreach ( array( 'index', 'entries', 'seen', 'written', 'deleted', 'freed', 'outside_root' ) as $key ) {
			if ( isset( $cursor[ $key ] ) ) {
				$state[ $key ] = (int) $cursor[ $key ];
			}
		}
		foreach ( array( 'skipped_reasons', 'present', 'pruned_roots', 'unpruned_roots' ) as $key ) {
			if ( isset( $cursor[ $key ] ) && is_array( $cursor[ $key ] ) ) {
				$state[ $key ] = $cursor[ $key ];
			}
		}
		if ( ! empty( $cursor['written_done'] ) ) {
			$state['written_done'] = true;
		}

		return $state;
	}

	/**
	 * How many files the archive actually holds.
	 *
	 * The denominator of the progress bar, and deliberately not `numFiles`:
	 * that counts `manifest.json` and `database.sql` alongside the files, so a
	 * finished restore ended at "93,680 of 93,680 files" having written a number
	 * that could not reach it. Walked once and then carried in the cursor, so a
	 * restore spanning twenty ticks counts the names once.
	 *
	 * @param ZipArchive $zip   Open archive.
	 * @param int        $total Entry count (`numFiles`).
	 * @return int
	 */
	private static function count_entries( ZipArchive $zip, $total ) {
		$entries = 0;
		for ( $i = 0; $i < $total; $i++ ) {
			$name = $zip->getNameIndex( $i );
			if ( false === $name || 0 !== strpos( $name, 'files/' ) ) {
				continue;
			}
			if ( strlen( $name ) <= strlen( 'files/' ) || '/' === substr( $name, -1 ) ) {
				continue;
			}
			++$entries;
		}
		return $entries;
	}

	/**
	 * Progress figures for the caller's log/UI.
	 *
	 * `seen` is the position and `entries` the denominator, and `written` plus
	 * `skipped` is `seen` exactly, at every moment of the pass — every entry
	 * behind the position was one or the other. `deleted` is the odd one out and
	 * belongs to the prune, which walks the live tree rather than the archive
	 * and so moves alone, with `seen` already at `entries`.
	 *
	 * @param array $state State.
	 * @return array
	 */
	private static function stats( array $state ) {
		return array(
			'written' => $state['written'],
			'skipped' => array_sum( $state['skipped_reasons'] ),
			'deleted' => $state['deleted'],
			'seen'    => $state['seen'],
			'entries' => $state['entries'],
		);
	}

	/**
	 * The report handed back to Restore_Manager.
	 *
	 * `written` is the key the hub reads and the key `Restore.report` has always
	 * documented; the old database-only branch reported `restored`, which no
	 * template ever managed to display.
	 *
	 * **It carries `stats()` as well, and that is the half that was missing.**
	 * A pass reports its position through `on_progress` while it runs, but it
	 * pauses and finishes by *returning*, and this array carried no position at
	 * all — so `Restore_Manager` read one of 0 from it and the step's last word
	 * on itself, the one the hub renders for ever afterwards, was "0 of 93,680
	 * files · 0%" over a step that had just written all of them.
	 *
	 * @param array $state State.
	 * @param bool  $done  Whether the whole pass completed.
	 * @return array
	 */
	private static function report( array $state, $done ) {
		return array_merge(
			self::stats( $state ),
			array(
				'done'             => (bool) $done,
				'cursor'           => $state,
				'mode'             => $state['mode'],
				'skipped_reasons'  => $state['skipped_reasons'],
				// Managed roots `replace` declined to prune because the backup
				// holds nothing for them. Empty in merge mode, where nothing is
				// pruned in the first place and "not pruned" says nothing.
				'roots_not_pruned' => self::MODE_REPLACE === $state['mode']
					? array_values( $state['unpruned_roots'] )
					: array(),
				'freed'            => $state['freed'],
				'outside_root'     => $state['outside_root'],
			)
		);
	}
}
