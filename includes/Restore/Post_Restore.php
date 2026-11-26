<?php
/**
 * Everything that has to happen *after* the data is back for the site to
 * actually work.
 *
 * A restore that replaces every row and every file and then stops is not
 * finished, and each of the four things this class does was a way a technically
 * successful restore looked like a failed one:
 *
 * 1. **Caches.** On a site with a persistent object-cache drop-in — Redis,
 *    Memcached, most managed hosts — every option read after the import still
 *    returns the value from *before* it. The site shows the pre-restore title,
 *    the pre-restore front page, the pre-restore everything, and the only
 *    diagnosis available to the agency is "it didn't work". Page caches bake
 *    absolute URLs into generated CSS and HTML and have the same effect one layer
 *    out.
 *
 * 2. **Plugins and themes that are no longer there.** After a database-only
 *    restore the rows are old and the disk is current, so `active_plugins` and
 *    `template` can name things that do not exist. A missing plugin file modern
 *    WordPress tolerates; a missing *parent* theme is a fatal, and a theme
 *    directory whose case no longer matches is a blank white site.
 *
 * 3. **The schema version.** Restoring an older database under newer core files
 *    leaves `db_version` behind what core expects, which is exactly the
 *    "Database Update Required" screen every admin gets sent to and that the
 *    public site hides completely. The plugin already detects and repairs that
 *    state for the hub (`Client\Maintenance_State`, `Client\Repair_Manager`);
 *    this is the one caller that can know it is about to cause it.
 *
 * 4. **`auto_prepend_file` pointing at a path that no longer exists.** A restore
 *    writes `.htaccess` and `.user.ini` back verbatim, and if the document root
 *    has changed since the backup — a host migration, a panel rebuild — a stale
 *    `auto_prepend_file` makes *every* request fatal, wp-admin and `jgm/v1`
 *    included. The plugin cannot fix that afterwards, because the plugin cannot
 *    run; recovery is FTP only. This is the last moment at which it is fixable.
 *
 * Every step is independently guarded. A third-party cache plugin that throws
 * must not take down a restore that has already succeeded, so each step's failure
 * is caught, recorded and stepped over.
 *
 * @package JGMaintenance
 */

namespace JGMaintenance\Restore;

use JGMaintenance\Client\Maintenance_State;
use JGMaintenance\Client\Repair_Manager;

defined( 'ABSPATH' ) || exit;

/**
 * Repairs and flushes what a finished restore leaves behind.
 */
class Post_Restore {

	/**
	 * Cache directories emptied after a restore, relative to `wp-content`.
	 *
	 * Deliberately short, and deliberately files rather than plugin APIs: a
	 * generated-CSS cache is a directory, and deleting a directory needs no
	 * third-party code to be loaded, in a working state, or even installed. Every
	 * entry here is a cache that bakes an absolute URL or filesystem path into
	 * what it stores, which is what makes it wrong after a restore rather than
	 * merely cold.
	 *
	 * @return array
	 */
	public static function cache_dirs() {
		return array(
			'cache',                        // WP Super Cache, W3TC, WP Fastest Cache, and others.
			'uploads/cache',                // Autoptimize and friends.
			'uploads/elementor/css',        // Elementor's generated CSS, full of absolute URLs.
			'et-cache',                     // Divi.
			'uploads/fusion-styles',        // Avada/Fusion.
			'uploads/oxygen/css',
			'uploads/bb-plugin/cache',      // Beaver Builder.
			'uploads/wpgmza-cache',
		);
	}

	/**
	 * Run every post-restore step and report what each one did.
	 *
	 * @param array $opts {
	 *     Post-restore options.
	 *
	 *     @type bool     $database    Whether the database was restored (most steps
	 *                                 are only meaningful if it was).
	 *     @type bool     $files       Whether files were restored.
	 *     @type bool     $db_upgrade  Whether to run a pending schema upgrade.
	 *     @type bool     $reactivated_self Whether this plugin was already put back
	 *                                 into `active_plugins` earlier in the run (at
	 *                                 the options-table swap), so the report says
	 *                                 so even though this pass finds nothing to do.
	 *     @type callable $log         Called with one line of plain text.
	 * }
	 * @return array
	 */
	public static function run( array $opts = array() ) {
		$database   = ! empty( $opts['database'] );
		$files      = ! empty( $opts['files'] );
		$do_upgrade = ! array_key_exists( 'db_upgrade', $opts ) || ! empty( $opts['db_upgrade'] );
		$log        = isset( $opts['log'] ) && is_callable( $opts['log'] ) ? $opts['log'] : null;

		$report = array(
			'caches_flushed'    => false,
			'cache_dirs'        => 0,
			'rewrite_flushed'   => false,
			'deactivated'       => array(),
			'reactivated_self'  => ! empty( $opts['reactivated_self'] ),
			'theme_reset'       => '',
			'upload_path_reset' => false,
			'db_upgrade'        => '',
			'prepend_fixed'     => array(),
			'errors'            => array(),
		);

		if ( $database ) {
			self::step(
				'flushing the object cache',
				$report,
				$log,
				static function () use ( &$report ) {
					wp_cache_flush();
					$report['caches_flushed'] = true;
				}
			);

			self::step(
				'checking active plugins',
				$report,
				$log,
				static function () use ( &$report, $log ) {
					self::fix_active_plugins( $report, $log );
				}
			);

			self::step(
				'checking the active theme',
				$report,
				$log,
				static function () use ( &$report, $log ) {
					self::fix_theme( $report, $log );
				}
			);

			self::step(
				'checking the uploads path',
				$report,
				$log,
				static function () use ( &$report, $log ) {
					self::fix_upload_path( $report, $log );
				}
			);
		}

		if ( $files ) {
			self::step(
				'checking auto_prepend_file',
				$report,
				$log,
				static function () use ( &$report, $log ) {
					self::fix_auto_prepend( $report, $log );
				}
			);
		}

		self::step(
			'clearing page caches',
			$report,
			$log,
			static function () use ( &$report, $log ) {
				$report['cache_dirs'] = self::clear_cache_dirs( $log );
			}
		);

		if ( $database && $do_upgrade ) {
			self::step(
				'checking the database schema version',
				$report,
				$log,
				static function () use ( &$report, $log ) {
					self::finish_db_upgrade( $report, $log );
				}
			);
		}

		if ( $database ) {
			// Last, and after everything else: permalinks depend on the options,
			// the theme and the plugin list all being right first.
			self::step(
				'flushing rewrite rules',
				$report,
				$log,
				static function () use ( &$report ) {
					flush_rewrite_rules( false );
					$report['rewrite_flushed'] = true;
				}
			);
		}

		return $report;
	}

	/**
	 * Run one step, absorbing whatever it throws.
	 *
	 * @param string   $label  What the step was doing, for the error text.
	 * @param array    $report Report, by reference.
	 * @param callable $log    Logger, or null.
	 * @param callable $body   The step.
	 */
	private static function step( $label, array &$report, $log, callable $body ) {
		try {
			$body();
		} catch ( \Throwable $e ) {
			$message            = sprintf( 'Post-restore step failed while %s: %s', $label, $e->getMessage() );
			$report['errors'][] = $message;
			if ( $log ) {
				call_user_func( $log, $message );
			}
		}
	}

	/**
	 * Drop plugins whose files are gone from `active_plugins`, and make sure this
	 * plugin is still in it.
	 *
	 * Re-adding ourselves is not self-interest. If the backup predates this
	 * plugin's installation, a database restore deactivates the only thing that
	 * can restore, repair or report on the site — and the agency's next move would
	 * have to be an FTP login. `File_Restorer` already refuses to overwrite our
	 * own directory for exactly this reason; this is the database half of that
	 * decision. The re-add itself lives in `reactivate_self()`, because by the
	 * time this runs it has normally already happened — see there for why the
	 * end of the restore is too late.
	 *
	 * @param array    $report Report, by reference.
	 * @param callable $log    Logger, or null.
	 */
	private static function fix_active_plugins( array &$report, $log ) {
		if ( ! function_exists( 'get_plugins' ) ) {
			require_once ABSPATH . 'wp-admin/includes/plugin.php';
		}

		$installed = array_keys( get_plugins() );
		$active    = get_option( 'active_plugins' );
		if ( ! is_array( $active ) ) {
			$active = array();
		}

		$kept = array();
		foreach ( $active as $plugin ) {
			$plugin = (string) $plugin;
			if ( in_array( $plugin, $installed, true ) || file_exists( WP_PLUGIN_DIR . '/' . $plugin ) ) {
				$kept[] = $plugin;
				continue;
			}
			$report['deactivated'][] = $plugin;
		}

		if ( $kept !== $active ) {
			update_option( 'active_plugins', array_values( $kept ) );
			if ( $log && $report['deactivated'] ) {
				call_user_func( $log, sprintf( 'Deactivated %d plugin(s) the restored database names but this site no longer has: %s.', count( $report['deactivated'] ), implode( ', ', array_slice( $report['deactivated'], 0, 10 ) ) ) );
			}
		}

		// The backstop. Normally a no-op, because the swap callback already
		// did this in the tick that replaced the options table.
		if ( self::reactivate_self( $log ) ) {
			$report['reactivated_self'] = true;
		}
	}

	/**
	 * Make sure this plugin is in `active_plugins`, and say whether it had to be
	 * put back.
	 *
	 * **This runs the instant the restored options table is swapped in, not at
	 * the end of the restore, and the difference is whether the restore finishes
	 * at all.** A restore is a job spread across wp-cron ticks, and every tick is
	 * a fresh request that loads its plugins from `active_plugins`. From the swap
	 * onward that row is the backup's, and a backup taken before this plugin was
	 * installed (or on a site that never had it) does not name it — so the next
	 * tick loads WordPress without the plugin, the resumption event fires with no
	 * callback behind it, and the run stalls with the live tables half old and
	 * half new until the hub gives up on it. `Post_Restore::run()` would have
	 * fixed the row, but it runs at the end of the job, and the job never gets
	 * there. `Restore_Manager` therefore calls this from the importer's
	 * `on_options_table` callback, right after `Restore_Status::after_options_swap()`
	 * has dropped every cache (the row read here must be the restored one) and
	 * next to `Identity::reapply()`, which is the same decision one row over.
	 * `fix_active_plugins()` calls it again at the end as a backstop; it is
	 * idempotent and cheap.
	 *
	 * Only a plugin whose files exist is put back: activating a path that is not
	 * on disk would make WordPress deactivate it again on the next admin load,
	 * and would be a lie about what this site runs.
	 *
	 * @param callable|null $log Called with one line of plain text.
	 * @return bool Whether the row had to be changed.
	 */
	public static function reactivate_self( $log = null ) {
		$self = defined( 'BULW_PLUGIN_BASENAME' ) ? BULW_PLUGIN_BASENAME : plugin_basename( BULW_PLUGIN_FILE );
		if ( ! $self || ! file_exists( WP_PLUGIN_DIR . '/' . $self ) ) {
			return false;
		}

		$active = get_option( 'active_plugins' );
		if ( ! is_array( $active ) ) {
			$active = array();
		}
		if ( in_array( $self, $active, true ) ) {
			return false;
		}

		$active[] = $self;
		update_option( 'active_plugins', array_values( $active ) );
		if ( $log ) {
			call_user_func( $log, 'Re-activated the maintenance plugin: the restored database predates it, and without it this site could not be managed.' );
		}
		return true;
	}

	/**
	 * Make sure the active theme exists, and fall back to the default if not.
	 *
	 * Includes the case-only mismatch: a theme directory recorded on a
	 * case-insensitive filesystem and restored onto a case-sensitive one is
	 * present but unfindable, which is a blank site rather than an error message.
	 *
	 * @param array    $report Report, by reference.
	 * @param callable $log    Logger, or null.
	 */
	private static function fix_theme( array &$report, $log ) {
		$stylesheet = (string) get_option( 'stylesheet' );
		$template   = (string) get_option( 'template' );

		foreach ( array( 'template', 'stylesheet' ) as $option ) {
			$value = 'template' === $option ? $template : $stylesheet;
			if ( '' === $value ) {
				continue;
			}
			$root = get_theme_root( $value );
			if ( file_exists( $root . '/' . $value . '/style.css' ) || is_dir( $root . '/' . $value ) ) {
				continue;
			}
			$lower = strtolower( $value );
			if ( $lower !== $value && is_dir( $root . '/' . $lower ) ) {
				update_option( $option, $lower );
				$report['theme_reset'] = $lower;
				if ( $log ) {
					call_user_func( $log, sprintf( 'Theme directory %s not found but %s exists; updated the %s option.', $value, $lower, $option ) );
				}
			}
		}

		// validate_current_theme() switches to the default theme when the active
		// one (or a child theme's parent) is missing. Running it here means the
		// fallback happens now, with a line in the log saying so, instead of
		// silently on somebody's first page load.
		if ( ! function_exists( 'validate_current_theme' ) ) {
			require_once ABSPATH . WPINC . '/theme.php';
		}
		$before = get_option( 'stylesheet' );
		if ( ! validate_current_theme() ) {
			$after = get_option( 'stylesheet' );
			if ( $after !== $before ) {
				$report['theme_reset'] = (string) $after;
			}
			if ( $log ) {
				call_user_func( $log, sprintf( 'The restored theme could not be loaded; the site was switched to %s so it keeps working.', (string) get_option( 'stylesheet' ) ) );
			}
		}
	}

	/**
	 * Reset an absolute `upload_path` that points nowhere.
	 *
	 * A legacy option (WordPress stopped writing it in 3.5) but one that is still
	 * set on plenty of old sites, and after a host move it names a directory that
	 * does not exist — which breaks every upload with an error that blames the
	 * media library.
	 *
	 * @param array    $report Report, by reference.
	 * @param callable $log    Logger, or null.
	 */
	private static function fix_upload_path( array &$report, $log ) {
		$path = (string) get_option( 'upload_path' );
		if ( '' === trim( $path ) ) {
			return;
		}

		$absolute = ( 0 === strpos( $path, '/' ) ) || preg_match( '#^[A-Za-z]:[/\\\\]#', $path );
		if ( ! $absolute || is_dir( $path ) ) {
			return;
		}

		update_option( 'upload_path', '' );
		$report['upload_path_reset'] = true;
		if ( $log ) {
			call_user_func( $log, sprintf( 'The restored uploads path (%s) does not exist on this server; reset it to the WordPress default.', $path ) );
		}
	}

	/**
	 * Empty the cache directories listed in cache_dirs().
	 *
	 * @param callable $log Logger, or null.
	 * @return int How many directories had something removed.
	 */
	private static function clear_cache_dirs( $log ) {
		$cleared = 0;

		foreach ( self::cache_dirs() as $relative ) {
			$path = trailingslashit( WP_CONTENT_DIR ) . $relative;
			if ( ! is_dir( $path ) ) {
				continue;
			}
			if ( self::empty_dir( $path ) ) {
				++$cleared;
				if ( $log ) {
					call_user_func( $log, 'Cleared cache directory wp-content/' . $relative . '.' );
				}
			}
		}

		return $cleared;
	}

	/**
	 * Delete everything inside a directory, leaving the directory itself.
	 *
	 * @param string $path Absolute directory path.
	 * @return bool Whether anything was removed.
	 */
	private static function empty_dir( $path ) {
		$removed = false;

		try {
			$iterator = new \RecursiveIteratorIterator(
				new \RecursiveDirectoryIterator( $path, \FilesystemIterator::SKIP_DOTS | \FilesystemIterator::UNIX_PATHS ),
				\RecursiveIteratorIterator::CHILD_FIRST,
				\RecursiveIteratorIterator::CATCH_GET_CHILD
			);
			foreach ( $iterator as $item ) {
				$target = (string) $item->getPathname();
				if ( $item->isDir() ) {
					$removed = @rmdir( $target ) || $removed; // phpcs:ignore WordPress.PHP.NoSilencedErrors.Discouraged, WordPress.WP.AlternativeFunctions.file_system_operations_rmdir
				} else {
					$removed = @unlink( $target ) || $removed; // phpcs:ignore WordPress.PHP.NoSilencedErrors.Discouraged, WordPress.WP.AlternativeFunctions.unlink_unlink
				}
			}
		} catch ( \Throwable $e ) {
			return $removed;
		}

		return $removed;
	}

	/**
	 * Finish a pending core schema upgrade.
	 *
	 * Runs what WordPress itself would have run on the next admin visit, and
	 * nothing else — `Repair_Manager` is the same code path the hub's
	 * `auto_repair` uses, so a restore is not inventing a new way to upgrade a
	 * database. Doing it here rather than leaving it to the hub's next poll closes
	 * a window of up to an hour in which the site serves a database core thinks
	 * is unmigrated.
	 *
	 * @param array    $report Report, by reference.
	 * @param callable $log    Logger, or null.
	 */
	private static function finish_db_upgrade( array &$report, $log ) {
		$state = Maintenance_State::collect();
		if ( empty( $state['db_upgrade'] ) ) {
			return;
		}

		if ( $log ) {
			call_user_func( $log, 'The restored database is older than this site\'s WordPress files; running the schema upgrade core would have asked for.' );
		}

		$manager = new Repair_Manager();
		$result  = $manager->run( Repair_Manager::ACTION_DB_UPGRADE );

		$report['db_upgrade'] = ! empty( $result['ok'] ) ? 'done' : 'failed';
		if ( empty( $result['ok'] ) ) {
			$report['errors'][] = 'Database schema upgrade: ' . ( isset( $result['message'] ) ? $result['message'] : 'failed' );
		}
		if ( $log && isset( $result['message'] ) ) {
			call_user_func( $log, 'Schema upgrade: ' . $result['message'] );
		}
	}

	/**
	 * Repoint or remove an `auto_prepend_file` directive that names a path this
	 * server does not have.
	 *
	 * Conservative on purpose. If the same filename exists under the current
	 * ABSPATH the directive is repointed; if it does not exist at all the
	 * directive is commented out, because a prepend file that is missing fatals
	 * every request — including the one that would let anybody fix it. What this
	 * deliberately does *not* do is rewrite the absolute paths embedded inside
	 * such a file (Wordfence's `wordfence-waf.php` holds two of its own): that is
	 * byte-offset surgery on third-party code, and commenting the directive out
	 * leaves a site that boots and an operator who can re-run the plugin's own
	 * setup.
	 *
	 * @param array    $report Report, by reference.
	 * @param callable $log    Logger, or null.
	 */
	private static function fix_auto_prepend( array &$report, $log ) {
		$root = trailingslashit( ABSPATH );

		foreach ( array( '.user.ini', '.htaccess', 'php.ini' ) as $name ) {
			$path = $root . $name;
			if ( ! is_file( $path ) || ! is_readable( $path ) ) {
				continue;
			}

			$contents = file_get_contents( $path ); // phpcs:ignore WordPress.WP.AlternativeFunctions.file_get_contents_file_get_contents
			if ( false === $contents || false === stripos( $contents, 'auto_prepend_file' ) ) {
				continue;
			}

			$updated = preg_replace_callback(
				'/^([^\r\n]*\bauto_prepend_file\b[^\r\n]*)$/mi',
				static function ( $m ) use ( $root, &$report ) {
					$line = $m[1];

					// Already disabled — leave it exactly as found.
					if ( preg_match( '/^\s*(?:#|;|\/\/)/', $line ) ) {
						return $line;
					}
					if ( ! preg_match( '/auto_prepend_file\s*(?:=|\s)\s*["\']?([^"\'\r\n]+?)["\']?\s*$/i', $line, $value ) ) {
						return $line;
					}

					$target = trim( $value[1] );
					if ( '' === $target || file_exists( $target ) ) {
						return $line;
					}
					// A relative path is resolved the way PHP resolves it —
					// through the include path, whose `.` is the web root the
					// request runs from — not against this cron process's
					// working directory. `file_exists()` alone called a working
					// relative prepend missing and commented it out (1.34.0).
					if ( ! preg_match( '#^(?:/|[A-Za-z]:[\\\\/])#', $target )
						&& ( file_exists( $root . $target ) || false !== stream_resolve_include_path( $target ) ) ) {
						return $line;
					}

					$candidate = $root . basename( $target );
					if ( file_exists( $candidate ) ) {
						$report['prepend_fixed'][] = $target . ' → ' . $candidate;
						return str_replace( $target, $candidate, $line );
					}

					$report['prepend_fixed'][] = $target . ' → disabled (file missing)';
					return '# disabled by Bulwarden restore: the prepended file does not exist on this server' . "\n" . '# ' . $line;
				},
				$contents
			);

			if ( null !== $updated && $updated !== $contents ) {
				// phpcs:ignore WordPress.WP.AlternativeFunctions.file_system_operations_file_put_contents, PluginCheck.CodeAnalysis.WriteFile.ABSPATHDetected -- these directives are only read from the web root, which is where the file has to stay.
				file_put_contents( $path, $updated );
				if ( $log ) {
					call_user_func( $log, sprintf( 'Repaired auto_prepend_file in %s (%s).', $name, implode( '; ', $report['prepend_fixed'] ) ) );
				}
			}
		}
	}
}
