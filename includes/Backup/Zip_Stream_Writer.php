<?php
/**
 * Append-only streaming Zip writer with Zip64 support.
 *
 * Exists because `ZipArchive` cannot append. libzip rewrites the *entire*
 * archive on every `close()` — it streams a fresh copy into a sibling temp file
 * and renames it — so a build that closes periodically costs
 * O(files / batch x archive size) of disk I/O. On a 1 GB archive that is ~2 s per
 * close on NVMe (far worse on shared hosting), during which the archive's size
 * on disk does not change at all: a backup that has stalled and a backup grinding
 * through a directory of small files look identical from the outside.
 *
 * This writer instead appends each entry to one open handle and writes the
 * central directory exactly once, at the end — O(archive size) total, constant
 * memory, and the source file is opened at the moment it is written, so a file
 * that vanishes mid-backup is identified precisely instead of being inferred
 * from a failed close(). It also needs no `zip` extension, only zlib.
 *
 * Layout written (APPNOTE.TXT 6.3.x), per entry:
 *
 *   local file header (sizes/CRC back-patched once the data is written)
 *   raw deflate stream
 *   ...
 *   central directory file header x N
 *   [zip64 end of central directory record + locator]   (only when needed)
 *   end of central directory record
 *
 * Zip64 is emitted per field, only where a 32-bit field would overflow: an entry
 * at or over 4 GB, a local-header offset past 4 GB, or more than 65,534 entries
 * (reachable on a real WordPress site — a mid-size one already carries ~25,000
 * files). Everything else stays plain Zip for maximum reader compatibility.
 *
 * @package JGMaintenance
 */

namespace JGMaintenance\Backup;

defined( 'ABSPATH' ) || exit;

// phpcs:disable WordPress.WP.AlternativeFunctions -- streams multi-gigabyte archives chunk-by-chunk; WP_Filesystem has no streaming/handle API. Mirrors the directory-level exclusion in phpcs.xml.dist, which the standalone Plugin Check tool does not read.

/**
 * Writes a Zip archive sequentially to a single file handle.
 */
class Zip_Stream_Writer {

	/** Bytes read from a source file per deflate step. */
	const READ_CHUNK = 1048576;

	/** Deflate level. 6 is zlib's own default: the usual size/CPU balance. */
	const COMPRESSION_LEVEL = 6;

	const MAX_UINT16 = 0xFFFF;
	const MAX_UINT32 = 0xFFFFFFFF;

	/**
	 * Stat'ed source size at or above which an entry gets 8-byte size fields.
	 *
	 * The local header's extra field has to be sized *before* any data is
	 * written, so the decision is made from the stat'ed size rather than the
	 * final compressed one. The ~16 MB margin below 4 GB covers deflate's
	 * worst-case expansion on incompressible input (5 bytes per 64 KB stored
	 * block, so ~330 KB across 4 GB).
	 */
	const ZIP64_SIZE_THRESHOLD = 0xFF000000;

	/**
	 * Local-header offset at or above which a central directory record has to
	 * carry its offset as a Zip64 field — i.e. the point at which the archive
	 * itself has passed 4 GB. Unlike the size threshold there is no margin to
	 * leave: the offset is already known exactly when the record is built.
	 *
	 * Named (rather than comparing against MAX_UINT32 inline) to keep the
	 * *decision* separate from the 0xFFFFFFFF written into the file as the mask,
	 * and read through `static::` so a test can lower it and exercise the
	 * past-4 GB path without building a 4 GB archive.
	 */
	const ZIP64_OFFSET_THRESHOLD = self::MAX_UINT32;

	const SIG_LOCAL          = 0x04034b50;
	const SIG_CENTRAL        = 0x02014b50;
	const SIG_EOCD           = 0x06054b50;
	const SIG_ZIP64_EOCD     = 0x06064b50;
	const SIG_ZIP64_LOCATOR  = 0x07064b50;
	const ZIP64_EXTRA_HEADER = 0x0001;

	const METHOD_DEFLATE = 8;
	const METHOD_STORE   = 0;

	/**
	 * Extensions stored raw instead of deflated. These formats are already
	 * compressed, so deflate burns CPU for ~0% size gain — and on a typical
	 * WordPress site the uploads library is most of the bytes. Every zip
	 * reader supports method 0, so restore is unaffected.
	 */
	const STORED_EXTENSIONS = array(
		'jpg',
		'jpeg',
		'png',
		'gif',
		'webp',
		'avif',
		'heic',
		'zip',
		'gz',
		'bz2',
		'xz',
		'7z',
		'rar',
		'mp3',
		'mp4',
		'm4a',
		'm4v',
		'mov',
		'avi',
		'mkv',
		'webm',
		'ogg',
		'ogv',
		'flac',
		'woff',
		'woff2',
	);

	/** General purpose bit 11: entry names are UTF-8. */
	const FLAG_UTF8 = 0x0800;

	const VERSION_BASE  = 20;
	const VERSION_ZIP64 = 45;

	/** High byte 3 = Unix (so external attributes carry a Unix mode). */
	const VERSION_MADE_BY = 0x032D;

	/** Unix 0100644 (regular file, rw-r--r--) in the high 16 bits. */
	const EXTERNAL_ATTR_FILE = 33188 << 16;

	/** Byte offset of the CRC-32 field within a local file header. */
	const LFH_CRC_OFFSET = 14;

	/** Size of a local file header before the variable-length name/extra. */
	const LFH_FIXED_SIZE = 30;

	/**
	 * Open output handle.
	 *
	 * @var resource|null
	 */
	private $handle;

	/**
	 * Pre-built central directory records, one binary string per entry.
	 *
	 * @var array
	 */
	private $central = array();

	/**
	 * Number of entries written.
	 *
	 * @var int
	 */
	private $count = 0;

	/**
	 * Current append position, tracked rather than re-read: back-patching a
	 * header seeks away from the end and must be able to return to it.
	 *
	 * @var int
	 */
	private $offset = 0;

	/**
	 * Whether the handle has been closed (by finish() or abort()).
	 *
	 * @var bool
	 */
	private $closed = false;

	/**
	 * Handle the central directory records are appended to instead of memory,
	 * when the archive is built across several requests (see resume()).
	 *
	 * @var resource|null
	 */
	private $central_handle = null;

	/**
	 * Bytes of central directory records written to $central_handle.
	 *
	 * @var int
	 */
	private $central_bytes = 0;

	/**
	 * Whether the runtime can write archives this way.
	 *
	 * Deliberately lighter than ZipArchive's requirement: zlib's streaming
	 * deflate plus an incremental CRC-32, both of which are core PHP.
	 *
	 * Also requires 64-bit integers: offsets, sizes, and the Zip64 fields are
	 * tracked as plain ints, which silently overflow past 2 GB on 32-bit PHP —
	 * producing a corrupt archive with no error. A 32-bit runtime falls back to
	 * ZipArchive, where libzip does its own large-file arithmetic.
	 *
	 * @return bool
	 */
	public static function is_supported() {
		return PHP_INT_SIZE >= 8
			&& function_exists( 'deflate_init' )
			&& function_exists( 'deflate_add' )
			&& function_exists( 'gzdeflate' )
			&& in_array( 'crc32b', hash_algos(), true );
	}

	/**
	 * Open the archive for writing, truncating anything already there.
	 *
	 * @param string|null $path         Output path (null only from resume()).
	 * @param string|null $central_path Where to append the central directory
	 *                                  records instead of keeping them in
	 *                                  memory; required for an archive that
	 *                                  is built across several requests.
	 * @throws \RuntimeException If the path cannot be opened.
	 */
	public function __construct( $path, $central_path = null ) {
		if ( null === $path ) {
			return; // resume() opens the files itself.
		}
		// 'w+b' rather than 'wb': back-patching each local header needs the
		// handle to seek backwards and write.
		$handle = fopen( $path, 'w+b' );
		if ( ! $handle ) {
			throw new \RuntimeException( 'Cannot create backup archive.' );
		}
		$this->handle = $handle;

		if ( null !== $central_path ) {
			$this->open_central( $central_path, 0 );
		}
	}

	/**
	 * Reopen an archive a previous request was building, at its last checkpoint.
	 *
	 * Everything past the checkpoint is cut off: an entry the dying request
	 * was half-way through, or one it finished after its last checkpoint, is
	 * written again by the caller, which resumes its file list at the same
	 * point. Both files are truncated, so the archive and its central
	 * directory always describe the same entries.
	 *
	 * @param string $path         Archive path.
	 * @param string $central_path Central directory sink path.
	 * @param array  $checkpoint   What checkpoint() returned: offset, count, central.
	 * @return self
	 * @throws \RuntimeException If either file is missing or shorter than the checkpoint.
	 */
	public static function resume( $path, $central_path, array $checkpoint ) {
		$offset  = (int) ( $checkpoint['offset'] ?? 0 );
		$central = (int) ( $checkpoint['central'] ?? 0 );

		clearstatcache( true, $path );
		clearstatcache( true, $central_path );
		if ( ! is_file( $path ) || filesize( $path ) < $offset || ! is_file( $central_path ) || filesize( $central_path ) < $central ) {
			throw new \RuntimeException( 'The partly built backup archive is missing or shorter than its last checkpoint.' );
		}

		$writer = new self( null );
		$handle = fopen( $path, 'c+b' );
		if ( ! $handle || ! ftruncate( $handle, $offset ) || -1 === fseek( $handle, $offset ) ) {
			throw new \RuntimeException( 'Cannot reopen the partly built backup archive.' );
		}
		$writer->handle = $handle;
		$writer->offset = $offset;
		$writer->count  = (int) ( $checkpoint['count'] ?? 0 );
		$writer->open_central( $central_path, $central );

		return $writer;
	}

	/**
	 * Flush both files and describe the archive as it now stands on disk, for
	 * resume().
	 *
	 * @return array{offset:int,count:int,central:int}
	 */
	public function checkpoint() {
		if ( is_resource( $this->handle ) ) {
			fflush( $this->handle );
		}
		if ( is_resource( $this->central_handle ) ) {
			fflush( $this->central_handle );
		}
		return array(
			'offset'  => $this->offset,
			'count'   => $this->count,
			'central' => $this->central_bytes,
		);
	}

	/**
	 * Open the central directory sink, truncated to $length.
	 *
	 * @param string $central_path Sink path.
	 * @param int    $length       Bytes to keep.
	 * @throws \RuntimeException If it cannot be opened.
	 */
	private function open_central( $central_path, $length ) {
		$handle = fopen( $central_path, 'c+b' );
		if ( ! $handle || ! ftruncate( $handle, $length ) || -1 === fseek( $handle, $length ) ) {
			throw new \RuntimeException( 'Cannot open the archive\'s central directory file.' );
		}
		$this->central_handle = $handle;
		$this->central_bytes  = (int) $length;
	}

	/**
	 * Add an entry whose contents are already in memory (the manifest).
	 *
	 * @param string $name     Entry name inside the archive.
	 * @param string $contents Raw bytes.
	 * @throws \RuntimeException On compression or write failure.
	 */
	public function add_string( $name, $contents ) {
		$deflated = gzdeflate( $contents, self::COMPRESSION_LEVEL );
		if ( false === $deflated ) {
			// phpcs:ignore WordPress.Security.EscapeOutput.ExceptionNotEscaped -- this class is deliberately free of WordPress dependencies (it is exercised standalone in the Zip64 tests); the message reaches the admin screen through Backup_Status, which escapes at render time.
			throw new \RuntimeException( 'Cannot compress archive entry ' . $name . '.' );
		}

		$mtime         = time();
		$header_offset = $this->offset;

		$this->write_local_header( $name, $mtime, false );
		$this->write( $deflated );
		$this->patch_local_header( $header_offset, strlen( $name ), false, crc32( $contents ), strlen( $deflated ), strlen( $contents ) );
		$this->add_central_record( $name, $mtime, crc32( $contents ), strlen( $deflated ), strlen( $contents ), $header_offset );
	}

	/**
	 * Add an entry streamed from a file on disk.
	 *
	 * The source is opened here, at the moment its bytes are written, so a file
	 * deleted or replaced since the directory walk queued it is detected right
	 * now and reported to the caller — nothing has been written for it yet.
	 *
	 * @param string        $name          Entry name inside the archive (forward slashes).
	 * @param string        $source        Absolute path to read.
	 * @param callable|null $on_bytes      Optional callback invoked after each chunk is
	 *                                     durably written, with that chunk's source byte
	 *                                     count. Gives the caller progress (and a chance
	 *                                     to cancel by throwing) *within* a large file,
	 *                                     not just between files.
	 * @param bool          $was_truncated Out param: set true when the source shrank
	 *                                     while being read, so the entry holds a valid
	 *                                     prefix of it rather than the full stat'ed size.
	 * @return bool False if the source could not be opened; true once written.
	 * @throws \RuntimeException On write failure (e.g. the disk filling up).
	 */
	public function add_file( $name, $source, ?callable $on_bytes = null, &$was_truncated = false ) {
		$was_truncated = false;

		$in = @fopen( $source, 'rb' ); // phpcs:ignore WordPress.PHP.NoSilencedErrors.Discouraged -- a vanished/unreadable source is an expected outcome on a live site, reported via the return value.
		if ( ! $in ) {
			return false;
		}

		$stat   = fstat( $in );
		$size   = isset( $stat['size'] ) ? (int) $stat['size'] : 0;
		$mtime  = isset( $stat['mtime'] ) ? (int) $stat['mtime'] : time();
		$zip64  = $size >= static::ZIP64_SIZE_THRESHOLD;
		$method = self::store_method_for( $name );

		$header_offset = $this->offset;
		$usize         = 0;
		$csize         = 0;

		try {
			$this->write_local_header( $name, $mtime, $zip64, $method );

			$stream = self::METHOD_DEFLATE === $method
				? deflate_init( ZLIB_ENCODING_RAW, array( 'level' => self::COMPRESSION_LEVEL ) )
				: null;
			$hash   = hash_init( 'crc32b' );

			// Never read past the size the header was sized for: a log or cache
			// file being appended to while the backup runs must not turn a
			// non-Zip64 entry into one that needs 8-byte fields after the fact.
			while ( $usize < $size ) {
				$chunk = fread( $in, (int) min( self::READ_CHUNK, $size - $usize ) );
				if ( false === $chunk || '' === $chunk ) {
					// Truncated since it was stat'ed. Keep what was read — the
					// real sizes are patched in below either way.
					$was_truncated = true;
					break;
				}
				$usize += strlen( $chunk );
				hash_update( $hash, $chunk );
				$csize += $this->write( null !== $stream ? deflate_add( $stream, $chunk, ZLIB_NO_FLUSH ) : $chunk );
				if ( null !== $on_bytes ) {
					$on_bytes( strlen( $chunk ) );
				}
			}
			if ( null !== $stream ) {
				$csize += $this->write( deflate_add( $stream, '', ZLIB_FINISH ) );
			}
			$crc = hexdec( hash_final( $hash ) );
		} finally {
			fclose( $in );
		}

		$this->patch_local_header( $header_offset, strlen( $name ), $zip64, $crc, $csize, $usize );
		$this->add_central_record( $name, $mtime, $crc, $csize, $usize, $header_offset, $zip64, $method );

		return true;
	}

	/**
	 * Compression method for an entry, chosen by its extension.
	 *
	 * @param string $name Entry name.
	 * @return int METHOD_STORE for already-compressed formats, else METHOD_DEFLATE.
	 */
	private static function store_method_for( $name ) {
		$dot = strrpos( $name, '.' );
		if ( false === $dot ) {
			return self::METHOD_DEFLATE;
		}
		$extension = strtolower( substr( $name, $dot + 1 ) );

		return in_array( $extension, self::STORED_EXTENSIONS, true ) ? self::METHOD_STORE : self::METHOD_DEFLATE;
	}

	/**
	 * Number of entries written so far (used to verify the finished archive).
	 *
	 * @return int
	 */
	public function entry_count() {
		return $this->count;
	}

	/**
	 * Total bytes written; after finish(), the archive's exact final size
	 * (used to verify nothing truncated it on disk).
	 *
	 * @return int
	 */
	public function bytes_written() {
		return $this->offset;
	}

	/**
	 * Write the central directory and end-of-archive records, then close.
	 *
	 * @throws \RuntimeException On write failure.
	 */
	public function finish() {
		if ( $this->closed ) {
			return;
		}

		$cd_offset = $this->offset;
		if ( is_resource( $this->central_handle ) ) {
			$this->copy_central();
		}
		foreach ( $this->central as $record ) {
			$this->write( $record );
		}
		$cd_size = $this->offset - $cd_offset;

		// 0xFFFF entries is the count the 16-bit field cannot express, so the
		// Zip64 records kick in at exactly that many.
		$zip64 = $this->count >= self::MAX_UINT16
			|| $cd_size >= self::MAX_UINT32
			|| $cd_offset >= self::MAX_UINT32;

		if ( $zip64 ) {
			$eocd64_offset = $this->offset;
			$this->write(
				pack(
					'VPvvVVPPPP',
					self::SIG_ZIP64_EOCD,
					44, // Record size counted from after this field (56 total - 12).
					self::VERSION_MADE_BY,
					self::VERSION_ZIP64,
					0, // Number of this disk.
					0, // Disk holding the start of the central directory.
					$this->count,
					$this->count,
					$cd_size,
					$cd_offset
				)
			);
			$this->write( pack( 'VVPV', self::SIG_ZIP64_LOCATOR, 0, $eocd64_offset, 1 ) );
		}

		$this->write(
			pack(
				'VvvvvVVv',
				self::SIG_EOCD,
				0, // Number of this disk.
				0, // Disk holding the start of the central directory.
				$zip64 ? self::MAX_UINT16 : $this->count,
				$zip64 ? self::MAX_UINT16 : $this->count,
				$cd_size >= self::MAX_UINT32 ? self::MAX_UINT32 : $cd_size,
				$cd_offset >= self::MAX_UINT32 ? self::MAX_UINT32 : $cd_offset,
				0 // Archive comment length.
			)
		);

		$this->close_handle();
	}

	/**
	 * Abandon the archive, releasing the handle without writing a central
	 * directory (the partial file is the caller's to delete). Safe to call
	 * after finish().
	 */
	public function abort() {
		$this->close_handle();
	}

	/**
	 * Release the handle and the accumulated central directory.
	 */
	private function close_handle() {
		if ( ! $this->closed && is_resource( $this->handle ) ) {
			fclose( $this->handle );
		}
		if ( is_resource( $this->central_handle ) ) {
			fclose( $this->central_handle );
		}
		$this->closed         = true;
		$this->handle         = null;
		$this->central_handle = null;
		$this->central        = array();
	}

	/**
	 * Append the central directory records kept on disk to the archive.
	 *
	 * @throws \RuntimeException On read or write failure.
	 */
	private function copy_central() {
		if ( -1 === fseek( $this->central_handle, 0 ) ) {
			throw new \RuntimeException( 'Cannot read the archive\'s central directory file.' );
		}
		$left = $this->central_bytes;
		while ( $left > 0 ) {
			$block = fread( $this->central_handle, (int) min( self::READ_CHUNK, $left ) );
			if ( false === $block || '' === $block ) {
				throw new \RuntimeException( 'The archive\'s central directory file ended early.' );
			}
			$left -= strlen( $block );
			$this->write( $block );
		}
	}

	/**
	 * Append bytes at the current position.
	 *
	 * @param string $bytes Bytes to write.
	 * @return int Number of bytes written.
	 * @throws \RuntimeException If the write is short (typically a full disk).
	 */
	private function write( $bytes ) {
		if ( false === $bytes || '' === $bytes ) {
			return 0;
		}

		$length = strlen( $bytes );
		if ( fwrite( $this->handle, $bytes ) !== $length ) {
			throw new \RuntimeException( 'Write error while building the backup archive (out of disk space?).' );
		}
		$this->offset += $length;

		return $length;
	}

	/**
	 * Write a local file header with placeholder CRC/sizes.
	 *
	 * @param string $name   Entry name.
	 * @param int    $mtime  Source modification time.
	 * @param bool   $zip64  Whether to reserve a Zip64 extra field for the sizes.
	 * @param int    $method Compression method (METHOD_DEFLATE or METHOD_STORE).
	 * @throws \RuntimeException On write failure.
	 */
	private function write_local_header( $name, $mtime, $zip64, $method = self::METHOD_DEFLATE ) {
		// When Zip64 applies, the 32-bit fields are permanently 0xFFFFFFFF and
		// the real values live in the extra field, which is reserved here at its
		// final length so it can be patched in place afterwards.
		$extra       = $zip64 ? pack( 'vvPP', self::ZIP64_EXTRA_HEADER, 16, 0, 0 ) : '';
		$placeholder = $zip64 ? self::MAX_UINT32 : 0;

		$this->write(
			pack(
				'VvvvvvVVVvv',
				self::SIG_LOCAL,
				$zip64 ? self::VERSION_ZIP64 : self::VERSION_BASE,
				self::FLAG_UTF8,
				$method,
				self::dos_time( $mtime ),
				self::dos_date( $mtime ),
				0,            // CRC-32, patched once the data is written.
				$placeholder, // Compressed size, likewise.
				$placeholder, // Uncompressed size, likewise.
				strlen( $name ),
				strlen( $extra )
			) . $name . $extra
		);
	}

	/**
	 * Back-patch a local file header now that the entry's CRC and sizes are
	 * known, then return to the append position.
	 *
	 * @param int  $header_offset Offset the header was written at.
	 * @param int  $name_length   Length of the entry name.
	 * @param bool $zip64         Whether a Zip64 extra field was reserved.
	 * @param int  $crc           CRC-32 of the uncompressed data.
	 * @param int  $csize         Compressed size.
	 * @param int  $usize         Uncompressed size.
	 * @throws \RuntimeException On seek or write failure.
	 */
	private function patch_local_header( $header_offset, $name_length, $zip64, $crc, $csize, $usize ) {
		$this->patch_at(
			$header_offset + self::LFH_CRC_OFFSET,
			pack(
				'VVV',
				$crc,
				$zip64 ? self::MAX_UINT32 : $csize,
				$zip64 ? self::MAX_UINT32 : $usize
			)
		);

		if ( $zip64 ) {
			// Past the extra field's own 4-byte id + length header.
			$this->patch_at(
				$header_offset + self::LFH_FIXED_SIZE + $name_length + 4,
				pack( 'PP', $usize, $csize )
			);
		}

		if ( -1 === fseek( $this->handle, $this->offset ) ) {
			throw new \RuntimeException( 'Seek error while building the backup archive.' );
		}
	}

	/**
	 * Overwrite bytes at an absolute position.
	 *
	 * @param int    $position Absolute offset.
	 * @param string $bytes    Bytes to write.
	 * @throws \RuntimeException On seek or write failure.
	 */
	private function patch_at( $position, $bytes ) {
		if ( -1 === fseek( $this->handle, $position ) || strlen( $bytes ) !== fwrite( $this->handle, $bytes ) ) {
			throw new \RuntimeException( 'Write error while building the backup archive.' );
		}
	}

	/**
	 * Build and buffer this entry's central directory record.
	 *
	 * @param string $name          Entry name.
	 * @param int    $mtime         Source modification time.
	 * @param int    $crc           CRC-32 of the uncompressed data.
	 * @param int    $csize         Compressed size.
	 * @param int    $usize         Uncompressed size.
	 * @param int    $header_offset Offset of the entry's local header.
	 * @param bool   $local_zip64   Whether the local header put its sizes in a
	 *                              Zip64 extra field. The two records must agree:
	 *                              the local header commits to Zip64 from the
	 *                              stat'ed size (before the compressed size is
	 *                              known, with a safety margin), so an entry just
	 *                              under 4 GB can end up Zip64 locally while its
	 *                              real sizes would still fit 32 bits here.
	 *                              Readers that cross-check the two — libzip's
	 *                              consistency check among them — reject the
	 *                              archive outright if they disagree.
	 * @param int    $method        Compression method; must match the local header.
	 * @throws \RuntimeException When the record cannot be written to the central
	 *                           directory file (a full disk).
	 */
	private function add_central_record( $name, $mtime, $crc, $csize, $usize, $header_offset, $local_zip64 = false, $method = self::METHOD_DEFLATE ) {
		$need_sizes  = $local_zip64 || $usize >= self::MAX_UINT32 || $csize >= self::MAX_UINT32;
		$need_offset = $header_offset >= static::ZIP64_OFFSET_THRESHOLD;

		// Zip64 extra fields are positional *and* conditional (APPNOTE 4.5.3):
		// the order is fixed — uncompressed size, compressed size, local header
		// offset, disk number — but a value may appear *only* when the base
		// field it stands in for is masked to 0xFFFFFFFF. Readers walk the
		// payload in that order, taking the next eight bytes for each masked
		// field and skipping nothing for the others, so padding the record out
		// to a fixed shape is not the safe choice it looks like: an offset
		// written behind two sizes whose base fields still hold real values is
		// read *as* the uncompressed size. That is the >4 GB failure — every
		// entry past the 4 GB mark pointed at a local header that isn't there,
		// and libzip refused the finished archive with ZIP_ER_INCONS (21),
		// which `Archiver::verify()` reports as "the finished zip could not be
		// re-opened (code 21)". Emit exactly the masked fields, nothing more.
		$values  = $need_sizes ? pack( 'PP', $usize, $csize ) : '';
		$values .= $need_offset ? pack( 'P', $header_offset ) : '';
		$extra   = '' === $values ? '' : pack( 'vv', self::ZIP64_EXTRA_HEADER, strlen( $values ) ) . $values;

		$record = pack(
			'VvvvvvvVVVvvvvvVV',
			self::SIG_CENTRAL,
			self::VERSION_MADE_BY,
			'' !== $extra ? self::VERSION_ZIP64 : self::VERSION_BASE,
			self::FLAG_UTF8,
			$method,
			self::dos_time( $mtime ),
			self::dos_date( $mtime ),
			$crc,
			$need_sizes ? self::MAX_UINT32 : $csize,
			$need_sizes ? self::MAX_UINT32 : $usize,
			strlen( $name ),
			strlen( $extra ),
			0, // File comment length.
			0, // Disk number the entry starts on.
			0, // Internal file attributes.
			self::EXTERNAL_ATTR_FILE,
			$need_offset ? self::MAX_UINT32 : $header_offset
		) . $name . $extra;

		if ( is_resource( $this->central_handle ) ) {
			if ( fwrite( $this->central_handle, $record ) !== strlen( $record ) ) {
				throw new \RuntimeException( 'Write error while building the backup archive (out of disk space?).' );
			}
			$this->central_bytes += strlen( $record );
		} else {
			$this->central[] = $record;
		}

		++$this->count;
	}

	/**
	 * Modification time as a DOS time word (2-second resolution).
	 *
	 * @param int $timestamp Unix timestamp.
	 * @return int
	 */
	private static function dos_time( $timestamp ) {
		$parts = getdate( 0 < $timestamp ? $timestamp : time() );

		return ( $parts['hours'] << 11 ) | ( $parts['minutes'] << 5 ) | (int) ( $parts['seconds'] / 2 );
	}

	/**
	 * Modification date as a DOS date word (epoch 1980, 7-bit year).
	 *
	 * @param int $timestamp Unix timestamp.
	 * @return int
	 */
	private static function dos_date( $timestamp ) {
		$parts = getdate( 0 < $timestamp ? $timestamp : time() );
		$year  = min( 2107, max( 1980, (int) $parts['year'] ) );

		return ( ( $year - 1980 ) << 9 ) | ( $parts['mon'] << 5 ) | $parts['mday'];
	}
}
