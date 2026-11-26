<?php
/**
 * Finds the files an interrupted backup, a finished restore or a migration
 * plugin left behind, and — when the hub asks — deletes them.
 *
 * **Why this is a feature and not housekeeping.** Every one of these artifacts
 * is produced by something that was *supposed* to clean up after itself and
 * didn't: a backup process the host killed mid-run, a migration plugin whose
 * "delete when finished" checkbox nobody ticked, a developer who saved
 * `wp-config.php.bak` before an edit in 2019. They then sit in the web root
 * indefinitely, and several of them are far worse than clutter — a
 * `database.sql` next to `index.php` is the whole site's contents, including
 * every password hash and every API key, served to anyone who guesses the
 * filename, and `installer.php` from a Duplicator migration is remote code
 * execution with a friendly form on it.
 *
 * **The scan is deliberately shallow.** It reads the site root, `wp-content`,
 * the uploads directory and a short list of known working folders — never a
 * recursive walk of the whole tree. A full walk is what the malware scanner
 * does, and it needs several cron ticks to do it; this has to answer inside one
 * request. Everything worth finding here is left at a *fixed, predictable*
 * location by definition — that is what makes it residue rather than content.
 *
 * **Deleting is gated exactly like `Scan\File_Reader`'s reads**: the hub may
 * delete only a path the last stored scan named. The hub does not get to send
 * arbitrary paths to a signed delete route, because a signed delete route that
 * accepts arbitrary paths is a site-destruction primitive, and holding the
 * shared secret is not a reason to ship one.
 *
 * @package JGMaintenance
 */

namespace JGMaintenance\Support;

use WP_Error;

defined( 'ABSPATH' ) || exit;

/**
 * Locates and removes leftover backup/restore/migration artifacts.
 */
class Residue_Scanner {

	/** Option holding the last scan result (its own row, not `bulw_settings`). */
	const OPTION = 'bulw_residue';

	/** Most items reported in one scan. */
	const MAX_ITEMS = 400;

	/**
	 * Directories never descended into when measuring a folder's size, and
	 * never deleted whatever a finding claims.
	 *
	 * @var array
	 */
	private static $never_delete = array(
		'',
		'.',
		'..',
		'wp-admin',
		'wp-includes',
		'wp-content',
		'wp-content/plugins',
		'wp-content/themes',
		'wp-content/uploads',
		'wp-content/mu-plugins',
		'wp-content/languages',
		'wp-config.php',
		'wp-config-sample.php',
		'index.php',
		'.htaccess',
		'web.config',
		'wp-load.php',
		'wp-settings.php',
	);

	/**
	 * File names that guard a folder rather than belong to its contents.
	 *
	 * Never reported as update scratch: they are what keeps the folder's
	 * listing closed between updates.
	 *
	 * @var string[]
	 */
	private static $guard_files = array(
		'index.php',
		'index.html',
		'index.htm',
		'.htaccess',
		'web.config',
	);

	/** Severity levels, loudest first. */
	const CRITICAL = 'critical';
	const WARNING  = 'warning';
	const INFO     = 'info';

	/**
	 * Run a scan and store the result.
	 *
	 * @return array {
	 *     @type array  $items      Findings, worst first.
	 *     @type int    $total      Number of findings.
	 *     @type int    $bytes      Sum of the findings' sizes.
	 *     @type bool   $truncated  Whether MAX_ITEMS cut the list short.
	 *     @type string $scanned_at ISO-8601 UTC timestamp.
	 * }
	 */
	public static function scan() {
		$items = array();

		foreach ( self::collectors() as $collector ) {
			foreach ( call_user_func( array( __CLASS__, $collector ) ) as $item ) {
				$items[ $item['path'] ] = $item;
			}
		}

		$items = array_values( $items );
		usort( $items, array( __CLASS__, 'compare' ) );

		$truncated = count( $items ) > self::MAX_ITEMS;
		if ( $truncated ) {
			$items = array_slice( $items, 0, self::MAX_ITEMS );
		}

		$bytes = 0;
		foreach ( $items as $item ) {
			$bytes += (int) $item['size'];
		}

		$result = array(
			'items'      => $items,
			'total'      => count( $items ),
			'bytes'      => $bytes,
			'truncated'  => $truncated,
			'scanned_at' => gmdate( 'c' ),
		);

		update_option( self::OPTION, $result, false );
		return $result;
	}

	/**
	 * The last stored scan result, or null if this site has never been scanned.
	 *
	 * @return array|null
	 */
	public static function stored() {
		$stored = get_option( self::OPTION );
		return is_array( $stored ) && isset( $stored['items'] ) ? $stored : null;
	}

	/**
	 * Delete the named leftovers.
	 *
	 * Only paths the **last stored scan** reported are eligible; anything else
	 * is refused without touching the filesystem. After deleting, the scan is
	 * re-run so the stored result — and therefore the set of deletable paths —
	 * describes the site as it is now rather than as it was before the button.
	 *
	 * @param array $paths Site-relative paths, as reported by `scan()`.
	 * @return array {
	 *     @type array $deleted   Paths removed.
	 *     @type array $refused   path => reason, for anything not removed.
	 *     @type int   $freed     Bytes reclaimed, as measured at scan time.
	 *     @type array $remaining The re-scan, same shape as `scan()`.
	 * }
	 */
	public static function clean( array $paths ) {
		$stored = self::stored();
		$known  = array();
		if ( $stored ) {
			foreach ( $stored['items'] as $item ) {
				$known[ $item['path'] ] = $item;
			}
		}

		$deleted = array();
		$refused = array();
		$freed   = 0;

		foreach ( $paths as $raw ) {
			$relative = self::normalize( $raw );

			if ( '' === $relative || ! isset( $known[ $relative ] ) ) {
				// The same rule as File_Reader: an unknown path is refused, not
				// repaired. A path this scan never reported is, by definition,
				// not something the hub was told it could delete.
				$refused[ (string) $raw ] = __( 'Not among the leftovers found by the last scan.', 'bulwarden' );
				continue;
			}

			$error = self::delete( $relative );
			if ( is_wp_error( $error ) ) {
				$refused[ $relative ] = $error->get_error_message();
				continue;
			}

			$deleted[] = $relative;
			$freed    += (int) $known[ $relative ]['size'];
		}

		if ( $deleted ) {
			Audit_Log::record(
				Audit_Log::RESIDUE_CLEANED,
				array(
					'deleted' => $deleted,
					'freed'   => $freed,
				)
			);
		}

		return array(
			'deleted'   => $deleted,
			'refused'   => $refused,
			'freed'     => $freed,
			'remaining' => self::scan(),
		);
	}

	/**
	 * Names of the per-category collector methods, in reporting order.
	 *
	 * @return array
	 */
	private static function collectors() {
		return array(
			'find_config_backups',
			'find_database_dumps',
			'find_installers',
			'find_archives',
			'find_other_plugin_stores',
			'find_own_working_dirs',
			'find_core_upgrade_leftovers',
			'find_editor_leftovers',
		);
	}

	// -----------------------------------------------------------------------
	// Collectors
	// -----------------------------------------------------------------------

	/**
	 * Copies of `wp-config.php` under a name the web server serves as text.
	 *
	 * The single worst thing on this list. `wp-config.php` is only safe because
	 * PHP executes it instead of printing it; rename it to `wp-config.php.bak`
	 * and the database credentials, the salts and the table prefix are a plain
	 * GET request away.
	 *
	 * @return array
	 */
	private static function find_config_backups() {
		$found = array();
		foreach ( self::entries( '' ) as $name => $path ) {
			if ( is_dir( $path ) ) {
				continue;
			}
			$lower = strtolower( $name );
			if ( 'wp-config.php' === $lower || 'wp-config-sample.php' === $lower ) {
				continue;
			}
			if ( 0 !== strpos( $lower, 'wp-config' ) && false === strpos( $lower, 'wp-config.php' ) ) {
				continue;
			}
			$found[] = self::describe(
				$name,
				$path,
				'config_backup',
				self::CRITICAL,
				__( 'A copy of wp-config.php', 'bulwarden' ),
				__( 'The web server serves this as plain text, so the database password, the salts and the table prefix in it are readable by anyone who requests the URL. Delete it.', 'bulwarden' )
			);
		}
		return $found;
	}

	/**
	 * Loose SQL dumps in the site root, wp-content or the uploads folder.
	 *
	 * @return array
	 */
	private static function find_database_dumps() {
		$found      = array();
		$extensions = array( 'sql', 'sql.gz', 'sql.zip', 'sql.bz2', 'mysql' );

		// The site root always; `wp-content` and the uploads folder because
		// that is where a plugin writes one. Deduped because a site that moved
		// its uploads folder can name the same directory twice.
		$directories = array_values( array_unique( array( '', 'wp-content', self::uploads_relative() ) ) );

		foreach ( $directories as $dir ) {
			foreach ( self::entries( $dir ) as $name => $path ) {
				if ( is_dir( $path ) || ! self::has_extension( $name, $extensions ) ) {
					continue;
				}
				$found[] = self::describe(
					self::join( $dir, $name ),
					$path,
					'database_dump',
					self::CRITICAL,
					__( 'A database dump left in a public folder', 'bulwarden' ),
					__( 'This is the whole database as a downloadable file: every user record, every password hash and every stored key. Move it off the server or delete it.', 'bulwarden' )
				);
			}
		}
		return $found;
	}

	/**
	 * Migration-installer files (Duplicator and friends).
	 *
	 * These run *before* WordPress and are designed to rewrite the database and
	 * the config from an uploaded archive. One left behind is an unauthenticated
	 * "replace this site" form.
	 *
	 * @return array
	 */
	private static function find_installers() {
		$names = array(
			'installer.php',
			'installer-backup.php',
			'installer-log.txt',
			'installer-data.sql',
			'dup-installer',
			'dup-installer-bootlog__*.txt',
			'wp-snapshots',
		);

		$found = array();
		foreach ( self::entries( '' ) as $name => $path ) {
			foreach ( $names as $pattern ) {
				if ( ! self::matches( $name, $pattern ) ) {
					continue;
				}
				$found[] = self::describe(
					$name,
					$path,
					'installer',
					self::CRITICAL,
					__( 'A migration installer left in the site root', 'bulwarden' ),
					__( 'Migration installers run before WordPress loads and can overwrite this site from an uploaded archive without logging in. Delete it as soon as the migration is finished.', 'bulwarden' )
				);
				break;
			}
		}
		return $found;
	}

	/**
	 * Site archives sitting in the web root.
	 *
	 * @return array
	 */
	private static function find_archives() {
		$extensions = array( 'zip', 'tar', 'tar.gz', 'tgz', 'wpress', 'rar', '7z' );
		$found      = array();

		foreach ( self::entries( '' ) as $name => $path ) {
			if ( is_dir( $path ) || ! self::has_extension( $name, $extensions ) ) {
				continue;
			}
			$found[] = self::describe(
				$name,
				$path,
				'archive',
				self::WARNING,
				__( 'A site archive in the web root', 'bulwarden' ),
				__( 'Anyone who guesses the filename can download it, and it usually contains the whole site including its configuration. Move it off the server or delete it.', 'bulwarden' )
			);
		}
		return $found;
	}

	/**
	 * Local archive folders belonging to other backup/migration plugins.
	 *
	 * Reported even when the plugin that made them is still installed: these
	 * are *copies of the site stored on the site*, which protect against
	 * nothing a real off-site backup does not, and are usually the single
	 * largest thing on the disk.
	 *
	 * @return array
	 */
	private static function find_other_plugin_stores() {
		$candidates = array(
			'wp-content/updraft'                     => 'UpdraftPlus',
			'wp-content/ai1wm-backups'               => 'All-in-One WP Migration',
			'wp-content/backups-dup-pro'             => 'Duplicator Pro',
			'wp-content/backups-dup-lite'            => 'Duplicator',
			'wp-content/backup-migration'            => 'Backup Migration',
			'wp-content/wpvivid_staging'             => 'WPvivid',
			'wp-content/wpvividbackups'              => 'WPvivid',
			'wp-content/backupwordpress'             => 'BackUpWordPress',
			'wp-content/uploads/backwpup-logs'       => 'BackWPup',
			'wp-content/uploads/wp-migrate-db'       => 'WP Migrate DB',
			'wp-content/uploads/backupbuddy_backups' => 'BackupBuddy',
			'wp-content/uploads/backup-guard'        => 'Backup Guard',
			'wp-content/ithemes-security'            => 'iThemes Security backups',
		);

		$found = array();
		foreach ( $candidates as $relative => $vendor ) {
			$path = self::absolute( $relative );
			if ( ! is_dir( $path ) || is_link( $path ) ) {
				continue;
			}
			$found[] = self::describe(
				$relative,
				$path,
				'other_plugin_store',
				self::WARNING,
				sprintf(
					/* translators: %s: the name of another backup plugin. */
					__( 'Local backup archive folder (%s)', 'bulwarden' ),
					$vendor
				),
				__( 'Backups stored on the same server they back up survive nothing that would destroy the site. They are usually the largest thing on the disk, and if the folder is web-readable they are downloadable too.', 'bulwarden' )
			);
		}
		return $found;
	}

	/**
	 * This plugin's own leftovers: a working directory from a run that died.
	 *
	 * `Backup_Manager::run()` reaps these itself at the start of the next run,
	 * so one showing up here means no backup has run since the crash — and it
	 * holds a plaintext copy of the site until one does.
	 *
	 * @return array
	 */
	private static function find_own_working_dirs() {
		$roots = array(
			self::join( self::uploads_relative(), 'bulw-backups' ),
			self::join( self::uploads_relative(), 'bulw-restore' ),
			// The pre-rename folders. `uninstall.php` still deletes these and the
			// archiver still skips them, but nothing removes one on an upgraded
			// site — see the "no migration off the old jgm_ prefix" note.
			self::join( self::uploads_relative(), 'jgm-backups' ),
			self::join( self::uploads_relative(), 'jgm-restore' ),
		);

		$running = ( class_exists( '\JGMaintenance\Backup\Backup_Status' )
				&& \JGMaintenance\Backup\Backup_Status::is_running() )
			|| ( class_exists( '\JGMaintenance\Restore\Restore_Status' )
				&& \JGMaintenance\Restore\Restore_Status::is_running() );

		// The folder an unfinished restore is working in, even when its status
		// is too old to count as running: a restore paused between two ticks
		// is still a restore, and its folder carries the downloaded blob, the
		// archive and this site's captured identity across them. Deleting it
		// would fail the restore at its next tick with nothing to say why.
		$restore_dir = self::restore_work_dir();

		$found = array();
		foreach ( $roots as $root ) {
			foreach ( self::entries( $root ) as $name => $path ) {
				if ( ! is_dir( $path ) || 0 !== strpos( $name, 'work-' ) ) {
					continue;
				}
				if ( '' !== $restore_dir && self::same_path( $path, $restore_dir ) ) {
					continue;
				}
				if ( $running ) {
					// A live run owns exactly one of these and is writing into
					// it. Reporting it would invite someone to delete the backup
					// they are waiting for.
					continue;
				}
				$found[] = self::describe(
					self::join( $root, $name ),
					$path,
					'working_dir',
					self::WARNING,
					__( 'An unfinished backup working folder', 'bulwarden' ),
					__( 'A backup run stopped before it could clean up. The folder holds an unencrypted copy of the site — the database dump and the archive — and nothing will remove it until the next backup runs.', 'bulwarden' )
				);
			}
		}
		return $found;
	}

	/**
	 * The working directory of a restore that has not reached a terminal step.
	 *
	 * @return string Absolute path, or '' when there is none.
	 */
	private static function restore_work_dir() {
		if ( ! class_exists( '\JGMaintenance\Restore\Restore_Status' ) ) {
			return '';
		}
		$status = \JGMaintenance\Restore\Restore_Status::get();
		if ( ! is_array( $status ) || empty( $status['work_dir'] ) ) {
			return '';
		}
		$step = isset( $status['step'] ) ? (string) $status['step'] : '';
		if ( in_array( $step, \JGMaintenance\Restore\Restore_Status::TERMINAL_STEPS, true ) ) {
			return '';
		}
		return (string) $status['work_dir'];
	}

	/**
	 * Whether two paths name the same directory, whatever their separators.
	 *
	 * @param string $a One path.
	 * @param string $b The other.
	 * @return bool
	 */
	private static function same_path( $a, $b ) {
		$norm = static function ( $p ) {
			$real = realpath( $p );
			return rtrim( str_replace( '\\', '/', false !== $real ? $real : $p ), '/' );
		};
		return $norm( $a ) === $norm( $b );
	}

	/**
	 * WordPress' own update scratch space, left behind by an interrupted update.
	 *
	 * @return array
	 */
	private static function find_core_upgrade_leftovers() {
		$found = array();
		foreach ( array( 'wp-content/upgrade', 'wp-content/upgrade-temp-backup' ) as $root ) {
			foreach ( self::entries( $root ) as $name => $path ) {
				// A directory-listing guard (`index.php` "Silence is golden",
				// `.htaccess` deny) is put there on purpose by hosts and hardening
				// plugins, not by an update, and deleting it re-opens the listing.
				if ( ! is_dir( $path ) && in_array( strtolower( $name ), self::$guard_files, true ) ) {
					continue;
				}
				$found[] = self::describe(
					self::join( $root, $name ),
					$path,
					'core_upgrade',
					self::INFO,
					__( 'Left-over WordPress update scratch files', 'bulwarden' ),
					__( 'WordPress unpacks updates here and empties the folder when one finishes. Anything still in it is from an update that was interrupted; deleting it is safe and frees the space.', 'bulwarden' )
				);
			}
		}
		return $found;
	}

	/**
	 * Editor and patch leftovers in the site root (`.bak`, `.orig`, `.rej`, `~`).
	 *
	 * @return array
	 */
	private static function find_editor_leftovers() {
		$extensions = array( 'bak', 'orig', 'rej', 'save', 'old', 'tmp' );
		$found      = array();

		foreach ( self::entries( '' ) as $name => $path ) {
			if ( is_dir( $path ) ) {
				continue;
			}
			$leftover = self::has_extension( $name, $extensions ) || '~' === substr( $name, -1 );
			if ( ! $leftover ) {
				continue;
			}
			// wp-config copies are the same shape but a far worse problem, and
			// have already been reported at `critical` by their own collector.
			if ( 0 === strpos( strtolower( $name ), 'wp-config' ) ) {
				continue;
			}
			$found[] = self::describe(
				$name,
				$path,
				'editor_leftover',
				self::INFO,
				__( 'An editor or patch leftover', 'bulwarden' ),
				__( 'A saved-before-editing copy of a file. Harmless in itself, but a `.php.bak` is served as source code rather than executed, so whatever the original hid is readable in the copy.', 'bulwarden' )
			);
		}
		return $found;
	}

	// -----------------------------------------------------------------------
	// Filesystem helpers
	// -----------------------------------------------------------------------

	/**
	 * One directory's entries as `name => absolute path`, `.`/`..` removed.
	 *
	 * Never recurses, and returns an empty array for anything that isn't a
	 * readable directory — a missing folder is the normal case here, not an
	 * error worth reporting.
	 *
	 * @param string $relative Site-relative directory ('' for the site root).
	 * @return array
	 */
	private static function entries( $relative ) {
		$dir = self::absolute( $relative );
		if ( '' === $dir || ! is_dir( $dir ) || is_link( $dir ) || ! is_readable( $dir ) ) {
			return array();
		}

		$names = @scandir( $dir ); // phpcs:ignore WordPress.PHP.NoSilencedErrors.Discouraged -- an unreadable directory is a normal, uninteresting outcome here.
		if ( false === $names ) {
			return array();
		}

		$entries = array();
		foreach ( $names as $name ) {
			if ( '.' === $name || '..' === $name ) {
				continue;
			}
			$entries[ $name ] = trailingslashit( $dir ) . $name;
		}
		return $entries;
	}

	/**
	 * Build one finding.
	 *
	 * @param string $relative Site-relative path.
	 * @param string $path     Absolute path.
	 * @param string $group    Category slug.
	 * @param string $severity One of CRITICAL/WARNING/INFO.
	 * @param string $label    Category label (never instance-specific — the hub
	 *                         groups by `group` and titles each group with one
	 *                         item's label, exactly like a scan finding).
	 * @param string $detail   Why it matters and what to do.
	 * @return array
	 */
	private static function describe( $relative, $path, $group, $severity, $label, $detail ) {
		$is_dir = is_dir( $path );
		return array(
			'path'     => $relative,
			'group'    => $group,
			'severity' => $severity,
			'label'    => $label,
			'detail'   => $detail,
			'type'     => $is_dir ? 'directory' : 'file',
			'size'     => $is_dir ? self::directory_size( $path ) : (int) @filesize( $path ), // phpcs:ignore WordPress.PHP.NoSilencedErrors.Discouraged -- a file that vanished mid-scan measures as 0, which is the right answer.
			'modified' => (int) @filemtime( $path ), // phpcs:ignore WordPress.PHP.NoSilencedErrors.Discouraged -- ditto.
			'entries'  => $is_dir ? count( self::entries( $relative ) ) : 0,
		);
	}

	/**
	 * Total size of a directory tree, bounded so a pathological folder can't
	 * turn a scan into a full-disk walk.
	 *
	 * @param string $path  Absolute directory path.
	 * @param int    $depth Current recursion depth.
	 * @return int Bytes.
	 */
	private static function directory_size( $path, $depth = 0 ) {
		if ( $depth > 6 || is_link( $path ) ) {
			return 0;
		}

		$total = 0;
		$names = @scandir( $path ); // phpcs:ignore WordPress.PHP.NoSilencedErrors.Discouraged -- see entries().
		if ( false === $names ) {
			return 0;
		}

		foreach ( $names as $name ) {
			if ( '.' === $name || '..' === $name ) {
				continue;
			}
			$child = trailingslashit( $path ) . $name;
			if ( is_link( $child ) ) {
				continue;
			}
			if ( is_dir( $child ) ) {
				$total += self::directory_size( $child, $depth + 1 );
			} else {
				$total += (int) @filesize( $child ); // phpcs:ignore WordPress.PHP.NoSilencedErrors.Discouraged -- see above.
			}
		}
		return $total;
	}

	/**
	 * Remove one already-authorised leftover.
	 *
	 * The path has been matched against the last scan by the caller; everything
	 * here is the second half of the guard — that the thing on disk right now is
	 * still what we think it is, and is not something WordPress needs.
	 *
	 * @param string $relative Normalized site-relative path.
	 * @return true|WP_Error
	 */
	private static function delete( $relative ) {
		if ( in_array( strtolower( $relative ), self::$never_delete, true ) ) {
			return new WP_Error( 'bulw_protected', __( 'That path is part of WordPress and is never deleted.', 'bulwarden' ) );
		}

		$root = trailingslashit( wp_normalize_path( ABSPATH ) );
		$path = $root . $relative;

		if ( ! file_exists( $path ) ) {
			// Already gone — the hub's list was taken before somebody else
			// cleaned up. That is the outcome it asked for, so it is a success.
			return true;
		}

		if ( is_link( $path ) ) {
			return new WP_Error( 'bulw_symlink', __( 'That path is a symlink; deleting it could remove something outside this site.', 'bulwarden' ) );
		}

		$real = realpath( $path );
		if ( false === $real || 0 !== strpos( trailingslashit( wp_normalize_path( $real ) ), $root ) ) {
			return new WP_Error( 'bulw_outside', __( 'That path resolves outside this site.', 'bulwarden' ) );
		}

		$ok = is_dir( $path ) ? self::remove_tree( $path ) : @unlink( $path ); // phpcs:ignore WordPress.PHP.NoSilencedErrors.Discouraged, WordPress.WP.AlternativeFunctions.unlink_unlink -- WP_Filesystem is unavailable in a REST context without credentials; the failure is reported to the hub verbatim.
		if ( ! $ok ) {
			return new WP_Error( 'bulw_delete_failed', __( 'The file could not be deleted. Check its permissions.', 'bulwarden' ) );
		}
		return true;
	}

	/**
	 * Recursively delete a directory. Refuses to follow symlinks.
	 *
	 * @param string $path  Absolute directory path.
	 * @param int    $depth Current recursion depth.
	 * @return bool
	 */
	private static function remove_tree( $path, $depth = 0 ) {
		if ( $depth > 12 ) {
			return false;
		}

		$names = @scandir( $path ); // phpcs:ignore WordPress.PHP.NoSilencedErrors.Discouraged -- see entries().
		if ( false === $names ) {
			return false;
		}

		$ok = true;
		foreach ( $names as $name ) {
			if ( '.' === $name || '..' === $name ) {
				continue;
			}
			$child = trailingslashit( $path ) . $name;
			if ( is_dir( $child ) && ! is_link( $child ) ) {
				$ok = self::remove_tree( $child, $depth + 1 ) && $ok;
			} else {
				$ok = @unlink( $child ) && $ok; // phpcs:ignore WordPress.PHP.NoSilencedErrors.Discouraged, WordPress.WP.AlternativeFunctions.unlink_unlink -- see delete().
			}
		}
		return @rmdir( $path ) && $ok; // phpcs:ignore WordPress.PHP.NoSilencedErrors.Discouraged, WordPress.WP.AlternativeFunctions.file_system_operations_rmdir -- see delete().
	}

	// -----------------------------------------------------------------------
	// Small utilities
	// -----------------------------------------------------------------------

	/**
	 * Absolute path for a site-relative one, or '' if it would leave the site.
	 *
	 * @param string $relative Site-relative path.
	 * @return string
	 */
	private static function absolute( $relative ) {
		$relative = self::normalize( $relative );
		if ( '' === $relative ) {
			return untrailingslashit( wp_normalize_path( ABSPATH ) );
		}
		return trailingslashit( wp_normalize_path( ABSPATH ) ) . $relative;
	}

	/**
	 * Site-relative, forward-slashed, and provably inside the site.
	 *
	 * Same contract as `Scan\File_Reader::normalize()`: anything that would have
	 * to be *repaired* to be safe returns '' instead, because a path that needed
	 * repairing was not one this scanner produced. '' is also the legitimate
	 * value for "the site root", which is why callers of `absolute()` treat it
	 * as such and callers of `clean()` refuse it (the root is in
	 * `$never_delete`).
	 *
	 * @param string $relative Raw path.
	 * @return string
	 */
	private static function normalize( $relative ) {
		$relative = wp_normalize_path( (string) $relative );
		$relative = trim( $relative, '/' );

		if ( '' === $relative || preg_match( '#^[a-zA-Z]:#', $relative ) ) {
			return '';
		}

		foreach ( explode( '/', $relative ) as $segment ) {
			if ( '..' === $segment || '' === $segment ) {
				return '';
			}
		}

		return $relative;
	}

	/**
	 * Join two site-relative path fragments, tolerating empty ones.
	 *
	 * @param string $base Directory.
	 * @param string $leaf Entry name.
	 * @return string
	 */
	private static function join( $base, $leaf ) {
		$base = trim( (string) $base, '/' );
		$leaf = trim( (string) $leaf, '/' );
		if ( '' === $base ) {
			return $leaf;
		}
		return $leaf ? $base . '/' . $leaf : $base;
	}

	/**
	 * The uploads directory as a site-relative path (usually
	 * `wp-content/uploads`, but a site can move it).
	 *
	 * @return string
	 */
	private static function uploads_relative() {
		$uploads = wp_upload_dir( null, false );
		if ( empty( $uploads['basedir'] ) ) {
			return 'wp-content/uploads';
		}
		$base = wp_normalize_path( $uploads['basedir'] );
		$root = trailingslashit( wp_normalize_path( ABSPATH ) );
		if ( 0 !== strpos( trailingslashit( $base ), $root ) ) {
			// An uploads directory outside ABSPATH is a deliberate hosting
			// choice, and nothing here may reach outside the site.
			return '';
		}
		return trim( substr( $base, strlen( $root ) ), '/' );
	}

	/**
	 * Whether a filename ends in one of the given extensions (case-insensitive,
	 * multi-part extensions like `sql.gz` supported).
	 *
	 * @param string $name       Filename.
	 * @param array  $extensions Extensions without a leading dot.
	 * @return bool
	 */
	private static function has_extension( $name, array $extensions ) {
		$lower = strtolower( $name );
		foreach ( $extensions as $extension ) {
			$suffix = '.' . strtolower( $extension );
			if ( strlen( $lower ) > strlen( $suffix ) && substr( $lower, -strlen( $suffix ) ) === $suffix ) {
				return true;
			}
		}
		return false;
	}

	/**
	 * Case-insensitive name match, with `*` supported.
	 *
	 * @param string $name    Entry name.
	 * @param string $pattern Literal name or a glob with `*`.
	 * @return bool
	 */
	private static function matches( $name, $pattern ) {
		if ( false === strpos( $pattern, '*' ) ) {
			return strtolower( $name ) === strtolower( $pattern );
		}
		return (bool) fnmatch( strtolower( $pattern ), strtolower( $name ) );
	}

	/**
	 * Sort comparator: severity first, then size, then path.
	 *
	 * @param array $a First finding.
	 * @param array $b Second finding.
	 * @return int
	 */
	private static function compare( $a, $b ) {
		$rank  = array(
			self::CRITICAL => 0,
			self::WARNING  => 1,
			self::INFO     => 2,
		);
		$left  = isset( $rank[ $a['severity'] ] ) ? $rank[ $a['severity'] ] : 3;
		$right = isset( $rank[ $b['severity'] ] ) ? $rank[ $b['severity'] ] : 3;

		if ( $left !== $right ) {
			return $left < $right ? -1 : 1;
		}
		if ( $a['size'] !== $b['size'] ) {
			return $a['size'] > $b['size'] ? -1 : 1;
		}
		return strcmp( $a['path'], $b['path'] );
	}
}
