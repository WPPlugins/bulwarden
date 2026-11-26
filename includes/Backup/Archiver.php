<?php
/**
 * Builds the (unencrypted) backup archive: a Zip containing the manifest, the
 * SQL dump, and the full site file tree under `files/`. The archive is written
 * to a temp file and then encrypted by Cipher before leaving the server.
 *
 * Zip is used (not tar) because it is long-path safe, seekable for restore, and
 * writable from stock PHP. The restore plugin reads the same layout.
 *
 * Two backends produce that layout. `Zip_Stream_Writer` is the one that runs:
 * it appends to a single handle, so building the archive costs one pass over the
 * site. `ZipArchive` is kept as a fallback for a runtime without zlib's
 * streaming deflate, but it can only *rewrite* an archive, never append — see
 * build_buffered() for what that costs and how the batching bounds it.
 *
 * @package JGMaintenance
 */

namespace JGMaintenance\Backup;

use RecursiveCallbackFilterIterator;
use RecursiveDirectoryIterator;
use RecursiveIteratorIterator;
use ZipArchive;

defined( 'ABSPATH' ) || exit;

/**
 * Assembles the backup Zip (manifest + database.sql + full file tree).
 */
class Archiver {

	/**
	 * Fewest files queued before the ZipArchive fallback considers flushing.
	 *
	 * Only meaningful together with the two thresholds below — see
	 * should_flush(). Not used by the streaming backend, which never batches.
	 */
	const BATCH_MIN_FILES = 200;

	/**
	 * Most files the ZipArchive fallback will hold before flushing regardless of
	 * size. Caps how many files a single failed close() has to reason about, and
	 * bounds the window in which a queued file can vanish unnoticed.
	 */
	const BATCH_MAX_FILES = 5000;

	/** Bytes queued below which a flush is never worth its rewrite cost. */
	const BATCH_MIN_BYTES = 8388608;

	/**
	 * Queued bytes a flush must add, as a fraction of the archive already on
	 * disk. Since every close() rewrites the whole archive, requiring each
	 * rewrite to grow it by at least this much makes the sizes climb
	 * geometrically, so total I/O stays a small multiple of the final archive
	 * instead of scaling with the file count.
	 */
	const BATCH_SIZE_RATIO = 0.10;

	/**
	 * Directory basenames excluded wherever they occur in the tree, not just at
	 * one configured path — a nested `.git` (a theme or plugin deployed as its
	 * own checkout, not just the site root) holds its whole object store, which
	 * is expensive to even walk, let alone worth backing up.
	 */
	const SKIPPED_BASENAMES = array( '.git' );

	/**
	 * Whether the runtime can build archives.
	 *
	 * @return bool
	 */
	public static function is_supported() {
		return Zip_Stream_Writer::is_supported() || class_exists( 'ZipArchive' );
	}

	/**
	 * Build the archive.
	 *
	 * @param string        $zip_path    Output zip path.
	 * @param string        $sql_path    Path to database.sql to embed.
	 * @param array         $manifest    Manifest data (stored as manifest.json).
	 * @param string        $root        Site root to archive (defaults to ABSPATH).
	 * @param array         $skip_dirs   Absolute directory paths to exclude.
	 * @param callable|null $on_progress Optional callback invoked with cumulative
	 *                                   source bytes archived so far (per chunk on
	 *                                   the streaming backend, per file on the
	 *                                   fallback).
	 * @return array Report of everything left out or altered, keyed:
	 *               'files' (unreadable/vanished when written), 'truncated'
	 *               (shrank mid-read; a valid prefix was kept), 'symlinked_dirs',
	 *               'symlinked_files' and 'unreadable_dirs' (left out of the
	 *               walk). All lists of absolute paths; empty lists mean a
	 *               complete archive.
	 * @throws \RuntimeException On failure.
	 */
	public static function build( $zip_path, $sql_path, array $manifest, $root, array $skip_dirs, ?callable $on_progress = null ) {
		if ( Zip_Stream_Writer::is_supported() ) {
			return self::build_streaming( $zip_path, $sql_path, $manifest, $root, $skip_dirs, $on_progress );
		}
		if ( class_exists( 'ZipArchive' ) ) {
			return self::build_buffered( $zip_path, $sql_path, $manifest, $root, $skip_dirs, $on_progress );
		}

		throw new \RuntimeException( 'Backups need zlib (preferred) or the ZipArchive PHP extension.' );
	}

	/**
	 * Build by appending every entry to one open handle: one sequential pass
	 * over the site, constant memory, and no rewrites.
	 *
	 * Resilience to a file vanishing mid-backup falls out of the design rather
	 * than being bolted on: Zip_Stream_Writer opens each source at the moment it
	 * writes it, so an unreadable one is reported immediately and precisely,
	 * with nothing yet committed for it.
	 *
	 * @param string        $zip_path    Output zip path.
	 * @param string        $sql_path    Path to database.sql to embed.
	 * @param array         $manifest    Manifest data.
	 * @param string        $root        Site root to archive.
	 * @param array         $skip_dirs   Absolute directory paths to exclude.
	 * @param callable|null $on_progress Cumulative-bytes progress callback.
	 * @return array Structured skip report -- see build().
	 * @throws \RuntimeException If the dump cannot be read back into the archive,
	 *                           or the finished archive fails verification.
	 * @throws \Throwable Re-thrown after releasing the handle (notably
	 *                    Backup_Cancelled_Exception, raised from $on_progress).
	 */
	private static function build_streaming( $zip_path, $sql_path, array $manifest, $root, array $skip_dirs, ?callable $on_progress = null ) {
		$writer     = new Zip_Stream_Writer( $zip_path );
		$skipped    = array();
		$truncated  = array();
		$pruned     = array(
			'symlinked'       => array(),
			'symlinked_files' => array(),
			'unreadable'      => array(),
		);
		$bytes_done = 0;

		// Progress ticks *inside* each file, per chunk written, so a single
		// multi-GB file can't freeze the status display or delay a cancel
		// request (the caller's closure checks cancellation on every call).
		$tick = null === $on_progress ? null : static function ( $chunk_bytes ) use ( &$bytes_done, $on_progress ) {
			$bytes_done += $chunk_bytes;
			$on_progress( $bytes_done );
		};

		try {
			$writer->add_string( 'manifest.json', wp_json_encode( $manifest ) );
			if ( ! $writer->add_file( 'database.sql', $sql_path ) ) {
				throw new \RuntimeException( 'The database dump could not be read back for archiving.' );
			}

			foreach ( self::files( $root, $skip_dirs, $pruned ) as $file ) {
				$file_truncated = false;
				if ( ! $writer->add_file( $file['entry'], $file['path'], $tick, $file_truncated ) ) {
					$skipped[] = $file['path'];
					continue;
				}
				if ( $file_truncated ) {
					$truncated[] = $file['path'];
				}
				if ( null === $tick ) {
					$bytes_done += $file['size'];
				}
			}

			$writer->finish();
			self::verify( $zip_path, $writer->entry_count(), $writer->bytes_written() );
		} catch ( \Throwable $e ) {
			// Includes Backup_Cancelled_Exception raised from $on_progress: the
			// handle must be released either way, and the caller deletes the
			// half-written archive with the rest of the work dir.
			$writer->abort();
			throw $e;
		}

		Backup_Log::add( sprintf( 'Archive finished: %d entries, %s written (source bytes read: %s)', $writer->entry_count(), size_format( $writer->bytes_written() ), size_format( $bytes_done ) ) );

		return array(
			'files'           => $skipped,
			'truncated'       => $truncated,
			'symlinked_dirs'  => $pruned['symlinked'],
			'symlinked_files' => $pruned['symlinked_files'],
			'unreadable_dirs' => $pruned['unreadable'],
		);
	}

	/**
	 * Seconds between checkpoints while a resumable build is adding files.
	 * Bounds the work a request killed between two of them loses.
	 */
	const CHECKPOINT_SECONDS = 2;

	/**
	 * Whether the archive can be built across several requests (1.53.0).
	 * Only the streaming writer can be reopened; ZipArchive rewrites the whole
	 * archive and is built in one go, as before.
	 *
	 * @return bool
	 */
	public static function is_resumable() {
		return Zip_Stream_Writer::is_supported();
	}

	/**
	 * Walk the site once and write every file to archive into a list on disk,
	 * so a build that spans several requests works through a fixed list
	 * instead of a directory iterator that cannot be resumed.
	 *
	 * One line per file: `<size>\t<base64 of the absolute path>`. Base64,
	 * because a file name is any bytes the filesystem allows, and JSON refuses
	 * the ones that are not UTF-8.
	 *
	 * @param string $root      Site root to archive.
	 * @param array  $skip_dirs Absolute directory paths to exclude.
	 * @param string $list_path Where to write the list.
	 * @return array{files:int,bytes:int,symlinked_dirs:array,symlinked_files:array,unreadable_dirs:array}
	 * @throws \RuntimeException If the list cannot be written.
	 */
	public static function list_files( $root, array $skip_dirs, $list_path ) {
		$pruned = array(
			'symlinked'       => array(),
			'symlinked_files' => array(),
			'unreadable'      => array(),
		);
		$out    = fopen( $list_path, 'wb' ); // phpcs:ignore WordPress.WP.AlternativeFunctions -- streams the backup's file list line by line; WP_Filesystem has no handle API (see phpcs.xml.dist on includes/Backup).
		if ( ! $out ) {
			throw new \RuntimeException( 'Cannot write the list of files to back up.' );
		}
		$files = 0;
		$bytes = 0;
		try {
			foreach ( self::files( $root, $skip_dirs, $pruned ) as $file ) {
				$line = $file['size'] . "\t" . base64_encode( $file['path'] ) . "\n";
				if ( fwrite( $out, $line ) !== strlen( $line ) ) { // phpcs:ignore WordPress.WP.AlternativeFunctions -- streams the backup's file list line by line; WP_Filesystem has no handle API (see phpcs.xml.dist on includes/Backup).
					throw new \RuntimeException( 'Write error while listing the files to back up (out of disk space?).' );
				}
				++$files;
				$bytes += $file['size'];
			}
		} finally {
			fclose( $out ); // phpcs:ignore WordPress.WP.AlternativeFunctions -- see the fopen() above.
		}

		return array(
			'files'           => $files,
			'bytes'           => $bytes,
			'symlinked_dirs'  => $pruned['symlinked'],
			'symlinked_files' => $pruned['symlinked_files'],
			'unreadable_dirs' => $pruned['unreadable'],
		);
	}

	/**
	 * Add files from the list to the archive until it is finished or
	 * `$should_pause` says to stop (1.53.0).
	 *
	 * The first call writes `manifest.json` and `database.sql`; every call
	 * after that reopens the archive at the last checkpoint in `$cursor` and
	 * goes on from the list position stored with it. `$checkpoint` is called
	 * with the cursor every CHECKPOINT_SECONDS and before pausing; the caller
	 * stores it, and a request killed in between redoes only the files since
	 * the last one (the writer cuts the archive back to it).
	 *
	 * A single file is never split: one larger than a request can compress is
	 * the caller's to detect (it never checkpoints past it).
	 *
	 * @param array         $paths        Keys `zip`, `central`, `list`, `sql`.
	 * @param array         $manifest     Manifest data (written on the first call).
	 * @param string        $root         Site root the list's paths are under.
	 * @param array         $cursor       By reference: `zip` (writer checkpoint),
	 *                                    `list_pos`, `bytes_done`, `skipped`,
	 *                                    `truncated`. Empty on the first call.
	 * @param callable      $should_pause Returns true when the request must stop.
	 * @param callable|null $checkpoint   Receives the cursor to store.
	 * @param callable|null $on_progress  Cumulative source bytes archived.
	 * @return bool True once the archive is finished and verified.
	 * @throws \RuntimeException On failure.
	 * @throws \Throwable Re-thrown after releasing the handles.
	 */
	public static function build_step( array $paths, array $manifest, $root, array &$cursor, callable $should_pause, ?callable $checkpoint = null, ?callable $on_progress = null ) {
		$root    = rtrim( wp_normalize_path( $root ), '/' );
		$cursor += array(
			'zip'        => array(),
			'list_pos'   => 0,
			'bytes_done' => 0,
			'skipped'    => array(),
			'truncated'  => array(),
		);

		$save = static function ( Zip_Stream_Writer $writer, $list_handle ) use ( &$cursor, $checkpoint ) {
			$cursor['zip']      = $writer->checkpoint();
			$cursor['list_pos'] = (int) ftell( $list_handle );
			if ( null !== $checkpoint ) {
				$checkpoint( $cursor );
			}
		};

		if ( empty( $cursor['zip'] ) ) {
			$writer = new Zip_Stream_Writer( $paths['zip'], $paths['central'] );
			try {
				$writer->add_string( 'manifest.json', wp_json_encode( $manifest ) );
				if ( ! $writer->add_file( 'database.sql', $paths['sql'] ) ) {
					throw new \RuntimeException( 'The database dump could not be read back for archiving.' );
				}
			} catch ( \Throwable $e ) {
				$writer->abort();
				throw $e;
			}
		} else {
			$writer = Zip_Stream_Writer::resume( $paths['zip'], $paths['central'], $cursor['zip'] );
		}

		$list = fopen( $paths['list'], 'rb' ); // phpcs:ignore WordPress.WP.AlternativeFunctions -- reads the backup's file list line by line; WP_Filesystem has no handle API (see phpcs.xml.dist on includes/Backup).
		if ( ! $list || -1 === fseek( $list, (int) $cursor['list_pos'] ) ) {
			$writer->abort();
			throw new \RuntimeException( 'Cannot read the list of files to back up.' );
		}

		$tick = null === $on_progress ? null : static function ( $chunk_bytes ) use ( &$cursor, $on_progress ) {
			$cursor['bytes_done'] += $chunk_bytes;
			$on_progress( $cursor['bytes_done'] );
		};

		try {
			$save( $writer, $list );
			$saved_at = microtime( true );

			while ( true ) {
				if ( $should_pause() ) {
					$save( $writer, $list );
					$writer->abort();
					return false;
				}

				$line = fgets( $list );
				if ( false === $line ) {
					break;
				}
				$parts = explode( "\t", rtrim( $line, "\n" ), 2 );
				$path  = 2 === count( $parts ) ? base64_decode( $parts[1], true ) : false;
				if ( false === $path || '' === $path ) {
					throw new \RuntimeException( 'The list of files to back up is damaged.' );
				}
				$size  = (int) $parts[0];
				$entry = 'files/' . ltrim( substr( $path, strlen( $root ) ), '/' );

				$file_truncated = false;
				if ( ! $writer->add_file( $entry, $path, $tick, $file_truncated ) ) {
					$cursor['skipped'][] = $path;
				} elseif ( $file_truncated ) {
					$cursor['truncated'][] = $path;
				}
				if ( null === $tick ) {
					$cursor['bytes_done'] += $size;
				}

				if ( microtime( true ) - $saved_at >= self::CHECKPOINT_SECONDS ) {
					$save( $writer, $list );
					$saved_at = microtime( true );
				}
			}

			$writer->finish();
			self::verify( $paths['zip'], $writer->entry_count(), $writer->bytes_written() );
		} catch ( \Throwable $e ) {
			$writer->abort();
			throw $e;
		} finally {
			fclose( $list ); // phpcs:ignore WordPress.WP.AlternativeFunctions -- see the fopen() above.
		}

		Backup_Log::add( sprintf( 'Archive finished: %d entries, %s written (source bytes read: %s)', $writer->entry_count(), size_format( $writer->bytes_written() ), size_format( $cursor['bytes_done'] ) ) );
		return true;
	}

	/**
	 * Sanity-check the freshly finished archive before it costs an encryption
	 * pass and an upload: a corrupt backup discovered now is a failed run; one
	 * discovered at restore time, months later, is lost data.
	 *
	 * Two independent checks: the file's on-disk size must equal what the writer
	 * says it wrote (catches filesystem-level truncation), and — when the zip
	 * extension is present — libzip must be able to parse the central directory
	 * and see every entry (an entirely independent reader vouching for our own
	 * writer's output).
	 *
	 * @param string $zip_path         Finished archive path.
	 * @param int    $expected_entries Entries the writer emitted.
	 * @param int    $expected_bytes   Exact final size the writer tracked.
	 * @throws \RuntimeException When the archive fails either check.
	 */
	private static function verify( $zip_path, $expected_entries, $expected_bytes ) {
		clearstatcache( true, $zip_path );
		$on_disk = (int) @filesize( $zip_path ); // phpcs:ignore WordPress.PHP.NoSilencedErrors.Discouraged
		if ( $on_disk !== (int) $expected_bytes ) {
			throw new \RuntimeException( sprintf( 'Archive verification failed: wrote %d bytes but %d are on disk.', $expected_bytes, $on_disk ) ); // phpcs:ignore WordPress.Security.EscapeOutput.ExceptionNotEscaped -- integer byte counts; the message reaches the admin screen through Backup_Status, which escapes at render time.
		}

		if ( ! class_exists( 'ZipArchive' ) ) {
			Backup_Log::add( 'Archive verified by size only (zip extension not available for a read-back check).' );
			return;
		}

		$zip    = new ZipArchive();
		$opened = $zip->open( $zip_path );
		if ( true !== $opened ) {
			// Size and entry count go in the message because the archive is
			// deleted with the work dir moments later: whatever this line says
			// is the entire evidence a failure leaves behind, and the shape of
			// the archive (past 4 GB? past 65,535 entries?) is what separates a
			// writer bug from a damaged disk.
			throw new \RuntimeException( sprintf( 'Archive verification failed: the finished zip could not be re-opened (code %s; %d entries, %s).', is_int( $opened ) ? $opened : '?', $expected_entries, size_format( $expected_bytes ) ) ); // phpcs:ignore WordPress.Security.EscapeOutput.ExceptionNotEscaped -- a libzip error code and integer counts; escaped at render time by the status/audit surfaces.
		}
		$found = (int) $zip->numFiles;
		$zip->close();

		if ( $found !== (int) $expected_entries ) {
			throw new \RuntimeException( sprintf( 'Archive verification failed: wrote %d entries but a read-back finds %d.', $expected_entries, $found ) ); // phpcs:ignore WordPress.Security.EscapeOutput.ExceptionNotEscaped -- integer entry counts; escaped at render time by the status/audit surfaces.
		}

		Backup_Log::add( sprintf( 'Archive verified: %d entries readable, size matches (%s).', $found, size_format( $expected_bytes ) ) );
	}

	/**
	 * Fallback build for a runtime without streaming zlib.
	 *
	 * ZipArchive::close() defers reading every added file until it runs, and
	 * libzip then rewrites the entire archive into a sibling temp file. So this
	 * backend has two problems the streaming one does not: a file can be deleted
	 * or replaced between being queued and being read (close() then fails with
	 * no indication of which one), and closing too often makes the build
	 * quadratic — on a 1 GB archive each close costs a full 1 GB read + write
	 * while the archive's visible size barely moves.
	 *
	 * Flushing on a fixed file count trades one problem for the other. Flushing
	 * on the thresholds in should_flush() instead keeps both bounded: each
	 * rewrite must grow the archive by a real fraction of itself, so the total
	 * stays a small multiple of the final size however many files there are.
	 *
	 * @param string        $zip_path    Output zip path.
	 * @param string        $sql_path    Path to database.sql to embed.
	 * @param array         $manifest    Manifest data.
	 * @param string        $root        Site root to archive.
	 * @param array         $skip_dirs   Absolute directory paths to exclude.
	 * @param callable|null $on_progress Cumulative-bytes progress callback.
	 * @return array Structured skip report -- see build(). 'truncated' is always
	 *               empty here: ZipArchive reads sources itself at close().
	 * @throws \RuntimeException On failure.
	 */
	private static function build_buffered( $zip_path, $sql_path, array $manifest, $root, array $skip_dirs, ?callable $on_progress = null ) {
		$zip = new ZipArchive();
		if ( true !== $zip->open( $zip_path, ZipArchive::CREATE | ZipArchive::OVERWRITE ) ) {
			throw new \RuntimeException( 'Cannot create backup archive.' );
		}

		$zip->addFromString( 'manifest.json', wp_json_encode( $manifest ) );
		$zip->addFile( $sql_path, 'database.sql' );

		$skipped       = array();
		$pruned        = array(
			'symlinked'       => array(),
			'symlinked_files' => array(),
			'unreadable'      => array(),
		);
		$batch         = array();
		$batch_bytes   = 0;
		$bytes_done    = 0;
		$archive_bytes = 0;

		foreach ( self::files( $root, $skip_dirs, $pruned ) as $file ) {
			$zip->addFile( $file['path'], $file['entry'] );
			$batch[ $file['entry'] ] = $file['path'];
			$batch_bytes            += $file['size'];

			$bytes_done += $file['size'];
			if ( null !== $on_progress ) {
				$on_progress( $bytes_done );
			}

			if ( self::should_flush( count( $batch ), $batch_bytes, $archive_bytes ) ) {
				$zip         = self::flush( $zip, $zip_path, $batch, $skipped );
				$batch       = array();
				$batch_bytes = 0;

				// The archive only changes size at a flush, so this is the one
				// place the reference size needs re-reading.
				clearstatcache( true, $zip_path );
				$archive_bytes = (int) @filesize( $zip_path ); // phpcs:ignore WordPress.PHP.NoSilencedErrors.Discouraged
			}
		}

		self::flush( $zip, $zip_path, $batch, $skipped, true );

		Backup_Log::add( sprintf( 'Archive finished (ZipArchive fallback): %s of source bytes queued.', size_format( $bytes_done ) ) );

		return array(
			'files'           => $skipped,
			'truncated'       => array(),
			'symlinked_dirs'  => $pruned['symlinked'],
			'symlinked_files' => $pruned['symlinked_files'],
			'unreadable_dirs' => $pruned['unreadable'],
		);
	}

	/**
	 * Whether the queued batch is now worth the full-archive rewrite a flush
	 * costs. See BATCH_SIZE_RATIO for why the archive's own size is the yardstick.
	 *
	 * @param int $files         Files queued since the last flush.
	 * @param int $bytes         Source bytes queued since the last flush.
	 * @param int $archive_bytes Size of the archive on disk after the last flush.
	 * @return bool
	 */
	private static function should_flush( $files, $bytes, $archive_bytes ) {
		if ( $files >= self::BATCH_MAX_FILES ) {
			return true;
		}
		if ( $files < self::BATCH_MIN_FILES || $bytes < self::BATCH_MIN_BYTES ) {
			return false;
		}

		return $bytes >= (int) ( $archive_bytes * self::BATCH_SIZE_RATIO );
	}

	/**
	 * Yield every file that belongs in the archive, as
	 * `array( 'path', 'entry', 'size' )`.
	 *
	 * @param string $root      Site root to archive.
	 * @param array  $skip_dirs Absolute directory paths to exclude.
	 * @param array  $pruned    Accumulator (by reference) with 'symlinked',
	 *                          'symlinked_files' and
	 *                          'unreadable' lists: directories the walk left out
	 *                          for reasons the site owner should get to see,
	 *                          unlike configured exclusions. Filled as the
	 *                          generator is consumed.
	 * @return \Generator
	 */
	private static function files( $root, array $skip_dirs, array &$pruned = array() ) {
		$root      = rtrim( wp_normalize_path( $root ), '/' );
		$skip_dirs = array_map(
			static function ( $d ) {
				return rtrim( wp_normalize_path( $d ), '/' );
			},
			$skip_dirs
		);

		// A RecursiveDirectoryIterator alone would still walk into an excluded
		// directory's every entry just to discard them one by one afterwards —
		// fine for a handful of files, expensive for a `.git` object store or a
		// gigabyte cache. Filtering at this level instead means a rejected
		// directory is never descended into at all. A symlinked directory is
		// pruned unconditionally, same as an excluded one: RecursiveDirectoryIterator
		// happily follows it, and a symlink into an ancestor (or another site
		// sharing storage, or a loop of two directories symlinked into each
		// other) turns the walk into unbounded recursion — no error, no
		// exception, just a process that never finishes and an archive that
		// stops growing. Backup tools generically don't follow symlinks for
		// this reason (neither does `tar` or `rsync` without an explicit flag);
		// a symlinked *file* is still excluded individually below, unchanged.
		// Pruned symlinks are *recorded*, not silent: on a site whose plugins
		// or themes are deployed as symlinks (Composer/Bedrock layouts, some
		// managed hosts), "safely skipped" means "not backed up", and the owner
		// must be able to see that.
		//
		// An unreadable directory is pruned and recorded too. Left in the walk,
		// it doesn't get skipped — descending into it makes the iterator throw
		// (root-owned lost+found on a mounted webroot, panel-created stats
		// dirs), which would abort the entire backup for one directory, on
		// every run.
		$walk = new RecursiveCallbackFilterIterator(
			new RecursiveDirectoryIterator( $root, RecursiveDirectoryIterator::SKIP_DOTS ),
			static function ( $current ) use ( $skip_dirs, &$pruned ) {
				if ( ! $current->isDir() ) {
					return true;
				}
				$path = wp_normalize_path( $current->getPathname() );
				if ( $current->isLink() ) {
					$pruned['symlinked'][] = $path;
					return false;
				}
				if ( self::is_skipped( $path, $skip_dirs ) ) {
					return false;
				}
				if ( ! $current->isReadable() ) {
					$pruned['unreadable'][] = $path;
					return false;
				}
				return true;
			}
		);
		// CATCH_GET_CHILD: if a directory becomes unreadable between the filter
		// check above and the descent (or the filter's stat was cached), skip
		// its subtree instead of letting the exception kill the whole walk.
		$iterator = new RecursiveIteratorIterator( $walk, RecursiveIteratorIterator::SELF_FIRST, RecursiveIteratorIterator::CATCH_GET_CHILD );

		foreach ( $iterator as $file ) {
			$path = wp_normalize_path( $file->getPathname() );

			// Still checked per-file: an admin-configured entry could name an
			// exact file rather than a directory, and the filter above only ever
			// prunes directories.
			if ( self::is_skipped( $path, $skip_dirs ) ) {
				continue;
			}
			// A symlinked *file* is excluded for the directory rule's reason —
			// a backup follows no link — and, since 1.29.3, is **recorded** for
			// the directory rule's other reason: "safely skipped" means "not
			// backed up", and the owner has to be able to see which files that
			// covers. Composer and Bedrock layouts symlink individual files,
			// Query Monitor installs `wp-content/db.php` as one, and a host that
			// keeps media on another volume symlinks into it. Listed before the
			// other two tests so a link is reported as a link rather than as
			// whatever its target happens to be — a dangling one is not a file
			// and would otherwise fall through unnamed.
			if ( $file->isLink() ) {
				$pruned['symlinked_files'][] = $path;
				continue;
			}
			// isFile() (rather than !isDir()) also excludes sockets/FIFOs/device
			// nodes — rare inside a webroot, but not unheard of (a queue or
			// cache backend's Unix socket file living under wp-content). Reading
			// one would block forever: opening a FIFO for reading waits for a
			// writer that, for a stray socket file, never connects.
			if ( ! $file->isFile() || ! $file->isReadable() ) {
				continue;
			}

			yield array(
				'path'  => $path,
				'entry' => 'files/' . ltrim( substr( $path, strlen( $root ) ), '/' ),
				'size'  => (int) $file->getSize(),
			);
		}
	}

	/**
	 * Close the archive to persist the current batch, then reopen it for
	 * further appends (unless this is the final flush). If close() fails,
	 * assume a queued file vanished or changed since being added: drop any
	 * batch entries that are no longer readable, record them in $skipped, and
	 * retry once before giving up for good.
	 *
	 * @param ZipArchive $zip      Open archive.
	 * @param string     $zip_path Archive path (to reopen).
	 * @param array      $batch    Map of archive-entry-name => source path added since the last flush.
	 * @param array      $skipped  Accumulator for skipped source paths (by reference).
	 * @param bool       $is_last  Whether this is the last flush (no reopen after).
	 * @return ZipArchive|null The reopened archive, or null when $is_last.
	 * @throws \RuntimeException If closing still fails after dropping vanished files.
	 */
	private static function flush( ZipArchive $zip, $zip_path, array $batch, array &$skipped, $is_last = false ) {
		if ( ! $zip->close() ) {
			$survivors = self::drop_vanished( $batch, $skipped );

			$zip = new ZipArchive();
			if ( true !== $zip->open( $zip_path ) ) {
				throw new \RuntimeException( 'Cannot reopen backup archive.' );
			}
			foreach ( $survivors as $entry => $path ) {
				$zip->addFile( $path, $entry );
			}
			if ( ! $zip->close() ) {
				throw new \RuntimeException( 'Failed to finalize backup archive.' );
			}
		}

		if ( $is_last ) {
			return null;
		}

		$zip = new ZipArchive();
		if ( true !== $zip->open( $zip_path ) ) {
			throw new \RuntimeException( 'Cannot reopen backup archive.' );
		}
		return $zip;
	}

	/**
	 * Identify batch entries whose source file is no longer readable — the
	 * likely cause of a close() failure — remove them from the batch, and
	 * record them as skipped.
	 *
	 * @param array $batch   Map of archive-entry-name => source path.
	 * @param array $skipped Accumulator for skipped source paths (by reference).
	 * @return array The batch with vanished entries removed.
	 * @throws \RuntimeException If nothing in the batch looks vanished, meaning
	 *                           close() failed for some other reason and
	 *                           retrying without them won't help.
	 */
	private static function drop_vanished( array $batch, array &$skipped ) {
		$survivors = array();
		foreach ( $batch as $entry => $path ) {
			if ( is_readable( $path ) ) {
				$survivors[ $entry ] = $path;
			} else {
				$skipped[] = $path;
			}
		}

		if ( count( $survivors ) === count( $batch ) ) {
			throw new \RuntimeException( 'Failed to finalize backup archive.' );
		}

		return $survivors;
	}

	/**
	 * Whether a path lies inside any excluded directory, or is itself a
	 * directory named after one of the always-excluded basenames (see
	 * SKIPPED_BASENAMES) regardless of where it sits in the tree.
	 *
	 * @param string $path      Normalized absolute path.
	 * @param array  $skip_dirs Normalized excluded directory paths.
	 * @return bool
	 */
	private static function is_skipped( $path, array $skip_dirs ) {
		if ( in_array( wp_basename( $path ), self::SKIPPED_BASENAMES, true ) ) {
			return true;
		}
		foreach ( $skip_dirs as $dir ) {
			if ( '' !== $dir && ( $path === $dir || 0 === strpos( $path, $dir . '/' ) ) ) {
				return true;
			}
		}
		return false;
	}
}
