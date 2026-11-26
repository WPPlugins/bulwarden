<?php
/**
 * Finds native executables and disguised binaries during the file walk.
 *
 * @package JGMaintenance
 */

namespace JGMaintenance\Scan;

defined( 'ABSPATH' ) || exit;

/**
 * Finds native executables and disguised binaries during the file walk.
 *
 * Native executables sitting on the site's disk (scan Layer B, beside the
 * signatures).
 *
 * Layer B asks whether a file *contains* attack code, and every question it
 * knows how to ask is about source: PHP, JavaScript, HTML, an `.htaccess`. Its
 * extension list (`Signature_Scanner::SCAN_EXTENSIONS`) says so outright. That
 * leaves out the whole category of file carrying no source at all — a Windows
 * PE, a Linux ELF, a macOS package, an Android APK — and those arrive on a
 * WordPress site for two quite different reasons, neither of which any other
 * part of the scan can see.
 *
 * **The site as a drop.** The commonest outcome of a compromised WordPress site
 * is not that the site is vandalised but that it becomes *hosting*: the attacker
 * writes `invoice_2024.exe` into the uploads folder and sends the URL out in
 * mail, because a real domain with a real certificate gets past filters that a
 * fresh one does not. Nothing on the site misbehaves, so nothing else in this
 * scanner notices — and the first the agency hears of it is Google Safe Browsing
 * flagging the domain or the host suspending the account, both of which take
 * days to undo.
 *
 * **A native implant.** Rarer and much worse: an ELF binary dropped somewhere
 * writable, kept alive by a cron entry or a `proc_open` from a remote-control script. The
 * remote-control script that started it is often small enough and novel enough to miss; the
 * binary it left behind is not, because it cannot pretend to be text.
 *
 * WordPress core blocks both from the media library — `wp_check_filetype_and_ext()`
 * refuses a MIME type outside `get_allowed_mime_types()` — which is exactly why
 * one on the disk is worth a sentence. It did not arrive the ordinary way. It
 * came over FTP, through a plugin that widened `upload_mimes` (many do, on
 * purpose), from a wp-config switch that lifts the filter, or through the upload endpoint
 * somebody was exploiting.
 *
 * **Almost all of this is graded `info`, and that is the design rather than
 * timidity.** A site that distributes software legitimately — a vendor shipping
 * its own installer, an image-optimisation plugin that downloads platform
 * binaries at runtime into a folder its release does not contain — has these on
 * disk permanently and correctly. On the hub, `alert_kind()` weighs only
 * `critical` and `warning`, and `_denormalize()` badges off those two counts, so
 * an `info` finding reaches the security tab without badging the site or firing
 * an alert. That is the grade that lets the scanner report *a fact an operator
 * should see* — this site is hosting programs — without announcing malware over
 * a download page. Grading it `warning` would put "Malware found" on every
 * software vendor in a fleet: the failure `INTEGRITY_IDS` exists to prevent, one
 * category across.
 *
 * Two cases are graded `critical`, and only two, because in both there is no
 * legitimate reading left:
 *
 * - **`executable_in_core`** — a program file under `wp-admin/` or
 *   `wp-includes/`. No build of any locale has ever shipped one there.
 *   `Checksum_Verifier::find_unexpected_core_files()` already makes exactly this
 *   argument for a stray `.php` or `.js` and then filters everything else out,
 *   so this is that check's blind spot rather than a new claim.
 * - **`executable_disguised`** — the bytes are unmistakably native code while
 *   the name says image, video or document, in the uploads folder. No
 *   misconfigured plugin does that. It is the shape a dropper wants: a payload
 *   the web server hands out as `image/jpeg` and never executes itself, fetched
 *   and renamed on the victim's machine.
 *
 * **Uploads-only for the disguise check**, for `php_in_uploads`' reason: uploads
 * is where content nobody vetted lands, and an attacker who can already write
 * into a plugin directory has no reason to disguise anything. Restricting it
 * there is also what keeps the cost honest — see `inspect()`.
 *
 * None of these ids belongs in the hub's `malware.INTEGRITY_IDS`. They are not
 * claims that a file differs from a published release; they are claims about
 * what a file *is*.
 */
class Executable_Scanner {

	/**
	 * Leading bytes read to identify a format.
	 *
	 * 1 KB rather than the 64 the magic numbers themselves need, because a PE is
	 * only confirmed by following `e_lfanew` at offset 0x3C to a `PE\0\0`
	 * signature, and while that offset is typically 0x80, nothing in the format
	 * requires it to be small. One read either way.
	 */
	const SNIFF_BYTES = 1024;

	/**
	 * Largest file a SHA-256 is computed for (bytes).
	 *
	 * See `digest_of()` for why there is a cap at all and why it sits here.
	 */
	const MAX_HASH_BYTES = 268435456; // 256 MB.

	/**
	 * Extensions reported wherever they appear.
	 *
	 * Deliberately the things that either run on a server or are *delivered to a
	 * person to run*, and deliberately not the ambiguous ones: `.bin` is a font
	 * subset as often as it is a binary, and neither it nor `.dat` says anything
	 * on its own.
	 *
	 * The macOS and Android entries are here even though nothing on a Linux web
	 * server can execute them — the drop case does not care what the *server*
	 * runs, only what the download target does.
	 *
	 * @var array
	 */
	const EXTENSIONS = array(
		// Windows, native.
		'exe'      => 'Windows executable',
		'dll'      => 'Windows library',
		'scr'      => 'Windows screensaver executable',
		'com'      => 'DOS/Windows executable',
		'cpl'      => 'Windows control-panel executable',
		'ocx'      => 'Windows ActiveX control',
		'msi'      => 'Windows installer package',
		'msp'      => 'Windows installer patch',
		'pif'      => 'Windows program-information file',
		// Windows, scripted. Plain text, so no magic number confirms these --
		// the name is the whole of the signal, which is also all it needs to be:
		// the shell runs them by extension. `bat`/`cmd`/`ps1`/`psm1` are NOT
		// here; see `UPLOAD_ONLY_EXTENSIONS`.
		'vbs'      => 'VBScript',
		'vbe'      => 'Encoded VBScript',
		'wsf'      => 'Windows Script Host file',
		'hta'      => 'HTML application',
		'lnk'      => 'Windows shortcut',
		// macOS.
		'dmg'      => 'macOS disk image',
		'pkg'      => 'macOS installer package',
		'mpkg'     => 'macOS installer metapackage',
		// Linux.
		'deb'      => 'Debian package',
		'rpm'      => 'RPM package',
		'appimage' => 'Linux AppImage',
		// Mobile and cross-platform.
		'apk'      => 'Android package',
		'jar'      => 'Java archive',
	);

	/**
	 * Extensions reported only under `wp-content/uploads`.
	 *
	 * Every one of these is ordinary somewhere else on a real site — a build
	 * script in a theme, a vendored shared object, an installer a developer left
	 * in a plugin's tooling directory — and reporting them fleet-wide would be
	 * the noise that stops agencies reading this section at all. In the folder
	 * holding what the public uploaded, none of them has a reason to exist.
	 *
	 * @var array
	 */
	const UPLOAD_ONLY_EXTENSIONS = array(
		'sh'   => 'Shell script',
		'bash' => 'Shell script',
		'so'   => 'Linux shared object',
		'run'  => 'Linux self-extracting installer',
		'bin'  => 'Binary file',
		// Measured, not guessed: a corpus run over one real install's 79,151
		// plugin files raised seven findings, and two of them were
		// `vendor/bin/wp.bat` (WooCommerce) and `libraries/Carbon/bin/carbon.bat`
		// (Easy Digital Downloads) -- Composer console shims, a couple of hundred
		// bytes of text each, which cannot execute on a Linux web server and say
		// nothing about anything. A `.bat` is only ever interesting as something
		// *mailed to a person*, and that lands in uploads. `vbs`/`wsf`/`hta` stay
		// in the list above: no Composer package ships one and they are droppers
		// by trade.
		'bat'  => 'Windows batch script',
		'cmd'  => 'Windows command script',
		'ps1'  => 'PowerShell script',
		'psm1' => 'PowerShell module',
	);

	/**
	 * Extensions a disguised binary hides behind.
	 *
	 * Only names the web server serves as inert data and a person reads as
	 * harmless. A binary renamed to `.zip` is left out on purpose: an archive
	 * containing an executable is an ordinary thing to upload, and the extension
	 * is not a lie.
	 *
	 * @var array
	 */
	const INERT_EXTENSIONS = array(
		'jpg',
		'jpeg',
		'png',
		'gif',
		'webp',
		'bmp',
		'ico',
		'svg',
		'avif',
		'tiff',
		'tif',
		'mp3',
		'mp4',
		'm4a',
		'mov',
		'avi',
		'wav',
		'ogg',
		'webm',
		'pdf',
		'doc',
		'docx',
		'xls',
		'xlsx',
		'ppt',
		'pptx',
		'csv',
		'txt',
		'rtf',
		'woff',
		'woff2',
		'ttf',
		'eot',
		'otf',
	);

	/** Site-relative roots where a program file can never be part of WordPress. */
	const CORE_DIRS = array( 'wp-admin/', 'wp-includes/' );

	/**
	 * Formats whose magic numbers mean executable machine code and nothing else.
	 *
	 * The set `executable_disguised` may fire on. `java`, `ole`, `xar`, `deb` and
	 * `zip` are recognised by `sniff()` but deliberately absent: a `.class` file
	 * and a Mach-O fat binary share a magic number, an OLE compound file is a
	 * `.doc` as readily as an `.msi`, and a zip is a zip. Those confirm a name;
	 * they may not contradict one.
	 *
	 * @var array
	 */
	const NATIVE_FORMATS = array( 'pe', 'elf', 'macho' );

	/**
	 * Inspect one file during the walk.
	 *
	 * Called for every file `Scan_Manager::walk()` reaches, *before*
	 * `Signature_Scanner::should_scan()` — which is the point of it being a
	 * separate pass. That gate skips anything over 3 MB and anything outside its
	 * own extension list, and a 60 MB installer is exactly the file this check
	 * exists for.
	 *
	 * **The cost is bounded by opening almost nothing.** A file whose extension
	 * is in neither list is dismissed on a `pathinfo()` call and never opened, so
	 * the PHP, CSS, JSON and translation files that make up the bulk of a site
	 * cost one array lookup each. Only a named program file, or an inert name
	 * under uploads, is opened — and for the second the walk is already reading
	 * every file in that folder in full, so 1 KB more is nothing measurable.
	 *
	 * Callers pass the same `$relative` the finding will report, for
	 * `Signature_Scanner::scan_stream()`'s reason: the two always name one file,
	 * and the relative form is what the path rules below are written against.
	 *
	 * @param string $path       Absolute, normalized path.
	 * @param string $relative   Site-relative path (what gets reported).
	 * @param bool   $in_uploads Whether the file lives under the uploads dir.
	 * @return array List of finding arrays (empty, or exactly one).
	 */
	public static function inspect( $path, $relative, $in_uploads = false ) {
		$ext = self::extension( $path );
		if ( '' === $ext ) {
			return array();
		}

		$named = self::named_type( $ext, $in_uploads );
		$inert = $in_uploads && in_array( $ext, self::INERT_EXTENSIONS, true );

		if ( '' === $named && ! $inert ) {
			return array();
		}

		$size   = @filesize( $path ); // phpcs:ignore WordPress.PHP.NoSilencedErrors.Discouraged
		$size   = false === $size ? 0 : (int) $size;
		$format = 0 === $size ? '' : self::sniff( self::header_of( $path ) );

		// A name that lies about machine code. Checked first: an `invoice.pdf`
		// that is a PE is the same file whether or not `pdf` is in any list, and
		// this is the reading of it that matters.
		if ( $inert && in_array( $format, self::NATIVE_FORMATS, true ) ) {
			return self::finding(
				'executable_disguised',
				'critical',
				'A file in the uploads folder is a program under a name that says otherwise',
				$relative,
				sprintf(
					'%1$s stored as .%2$s (%3$s)',
					self::format_label( $format ),
					$ext,
					self::human_size( $size )
				),
				$path,
				$size
			);
		}

		if ( '' === $named ) {
			return array();
		}

		// `$format` only ever refines the description here, and is allowed to
		// disagree: a `.bat` is plain text with no magic number at all, a `.dmg`
		// is identified by a trailer this never reads, and an `.exe` that is not
		// a PE is not thereby innocent. The extension is the finding; the bytes
		// are what the operator is told about it.
		$detail  = '' === $format ? $named : self::format_label( $format );
		$excerpt = sprintf( '%1$s (%2$s)', $detail, self::human_size( $size ) );

		if ( self::in_core( $relative ) ) {
			return self::finding(
				'executable_in_core',
				'critical',
				'A program file was found in a WordPress core directory',
				$relative,
				$excerpt,
				$path,
				$size
			);
		}

		return self::finding(
			'executable_file',
			'info',
			'A program file is stored on this site',
			$relative,
			$excerpt,
			$path,
			$size
		);
	}

	/**
	 * The description for an extension, or '' if it is not one reported here.
	 *
	 * @param string $ext        Lowercased extension.
	 * @param bool   $in_uploads Whether the file is under the uploads dir.
	 * @return string
	 */
	private static function named_type( $ext, $in_uploads ) {
		if ( isset( self::EXTENSIONS[ $ext ] ) ) {
			return self::EXTENSIONS[ $ext ];
		}
		if ( $in_uploads && isset( self::UPLOAD_ONLY_EXTENSIONS[ $ext ] ) ) {
			return self::UPLOAD_ONLY_EXTENSIONS[ $ext ];
		}
		// Extensions the hub publishes (1.31.0), asked after both lists above so
		// a built-in keeps its own description and its own reach. Additive
		// only: the grading stays this class's, whatever the hub calls the type.
		// Never for an inert extension: every PDF in a media library reported as a
		// program file would bury the scan, and a native file wearing one of those
		// names is already `executable_disguised`.
		// `method_exists` rather than `class_exists`, for a `Rule_Set` older than
		// 1.31.0 left beside this file by an interrupted swap.
		if ( method_exists( __NAMESPACE__ . '\Rule_Set', 'executable_rules' ) && ! in_array( $ext, self::INERT_EXTENSIONS, true ) ) {
			foreach ( Rule_Set::executable_rules() as $rule ) {
				if ( $ext === $rule['ext'] && ( $in_uploads || ! $rule['uploads_only'] ) ) {
					return $rule['label'];
				}
			}
		}
		return '';
	}

	/**
	 * Identify a binary format from a file's leading bytes.
	 *
	 * Returns one of `pe`, `elf`, `macho`, `java`, `ole`, `xar`, `deb`, `zip`, or
	 * '' for anything unrecognised. Public so a test can drive it without writing
	 * an executable to disk — `scan_stream()`'s reasoning: the payloads worth
	 * testing against are ones no checkout should be carrying.
	 *
	 * @param string $header Leading bytes of the file.
	 * @return string
	 */
	public static function sniff( $header ) {
		$header = (string) $header;
		$length = strlen( $header );

		if ( $length >= 4 && "\x7F" . 'ELF' === substr( $header, 0, 4 ) ) {
			return 'elf';
		}

		if ( $length >= 4 ) {
			$magic = substr( $header, 0, 4 );

			// Mach-O, both endiannesses and both word sizes.
			if ( in_array( $magic, array( "\xFE\xED\xFA\xCE", "\xCE\xFA\xED\xFE", "\xFE\xED\xFA\xCF", "\xCF\xFA\xED\xFE" ), true ) ) {
				return 'macho';
			}

			// `CAFEBABE` is a Mach-O universal binary *and* a Java class file.
			// The word after it tells them apart and is worth the four lines:
			// Mach-O stores an architecture count there, always a handful, while
			// a class file stores its bytecode version, whose major has been at
			// least 45 since Java 1.0. The ranges cannot overlap.
			if ( "\xCA\xFE\xBA\xBE" === $magic || "\xBE\xBA\xFE\xCA" === $magic ) {
				if ( $length >= 8 ) {
					$parts = unpack( 'Nvalue', substr( $header, 4, 4 ) );
					return ( isset( $parts['value'] ) && $parts['value'] >= 45 ) ? 'java' : 'macho';
				}
				return 'macho';
			}
		}

		// PE: an `MZ` DOS stub whose `e_lfanew` points at a `PE\0\0` signature.
		// `MZ` alone is two printable characters and would match a text file that
		// happens to open with them, so the offset is followed rather than
		// trusted -- and where it points past what was read, nothing is claimed.
		if ( $length >= 0x40 && 'MZ' === substr( $header, 0, 2 ) ) {
			$parts  = unpack( 'Voffset', substr( $header, 0x3C, 4 ) );
			$offset = isset( $parts['offset'] ) ? (int) $parts['offset'] : 0;
			if ( $offset > 0 && $offset + 4 <= $length && "PE\0\0" === substr( $header, $offset, 4 ) ) {
				return 'pe';
			}
		}

		if ( $length >= 8 && "\xD0\xCF\x11\xE0\xA1\xB1\x1A\xE1" === substr( $header, 0, 8 ) ) {
			return 'ole';
		}
		if ( $length >= 4 && 'xar!' === substr( $header, 0, 4 ) ) {
			return 'xar';
		}
		if ( $length >= 8 && "!<arch>\n" === substr( $header, 0, 8 ) ) {
			return 'deb';
		}
		if ( $length >= 4 && 'PK' === substr( $header, 0, 2 )
			&& in_array( substr( $header, 2, 2 ), array( "\x03\x04", "\x05\x06", "\x07\x08" ), true ) ) {
			return 'zip';
		}

		return '';
	}

	/**
	 * Human wording for a `sniff()` result.
	 *
	 * @param string $format Format key.
	 * @return string
	 */
	public static function format_label( $format ) {
		$labels = array(
			'pe'    => 'Windows program',
			'elf'   => 'Linux program',
			'macho' => 'macOS program',
			'java'  => 'Java class file',
			'ole'   => 'Windows installer package',
			'xar'   => 'macOS installer package',
			'deb'   => 'Debian package',
			'zip'   => 'Archive',
		);
		return isset( $labels[ $format ] ) ? $labels[ $format ] : 'Program file';
	}

	/**
	 * Read the leading bytes of a file.
	 *
	 * @param string $path Absolute path.
	 * @return string Bytes read, or '' on any failure.
	 */
	private static function header_of( $path ) {
		$handle = @fopen( $path, 'rb' ); // phpcs:ignore WordPress.PHP.NoSilencedErrors.Discouraged, WordPress.WP.AlternativeFunctions.file_system_operations_fopen
		if ( ! $handle ) {
			return '';
		}
		$header = fread( $handle, self::SNIFF_BYTES ); // phpcs:ignore WordPress.WP.AlternativeFunctions.file_system_operations_fread
		fclose( $handle ); // phpcs:ignore WordPress.WP.AlternativeFunctions.file_system_operations_fclose
		return false === $header ? '' : $header;
	}

	/**
	 * Lowercased extension of a path, or '' if it has none.
	 *
	 * @param string $path Path.
	 * @return string
	 */
	private static function extension( $path ) {
		return strtolower( (string) pathinfo( $path, PATHINFO_EXTENSION ) );
	}

	/**
	 * Whether a site-relative path is inside a WordPress core directory.
	 *
	 * @param string $relative Site-relative, forward-slashed path.
	 * @return bool
	 */
	private static function in_core( $relative ) {
		$relative = ltrim( (string) $relative, '/' );
		foreach ( self::CORE_DIRS as $dir ) {
			if ( 0 === strpos( $relative, $dir ) ) {
				return true;
			}
		}
		return false;
	}

	/**
	 * Build a finding, unless the hub has withdrawn its id fleet-wide.
	 *
	 * These three are raised from this class's own logic rather than from
	 * `Signature_Scanner`'s pattern table, so the `Rule_Set` merge has no row to
	 * drop for them — exactly as for `php_in_uploads`, and with the same
	 * consequence: a detection an operator switched off has to actually stop
	 * firing, whichever mechanism raises it. The hub carries the three ids in
	 * `sync_scanner_builtins.STRUCTURAL` so that there is a row to switch.
	 *
	 * **The SHA-256 is computed here and nowhere else**, which is what keeps it
	 * affordable: hashing means reading the whole file, and this is reached only
	 * for a file that is *already* a finding — five of 79,151 on the measured
	 * corpus. A withdrawn id returns before it, so switching a rule off drops its
	 * cost with it.
	 *
	 * @param string $id       Finding id.
	 * @param string $severity One of critical/warning/info.
	 * @param string $label    Category label (never instance-specific).
	 * @param string $relative Site-relative path.
	 * @param string $excerpt  Short description of what was found.
	 * @param string $path     Absolute path, for the digest.
	 * @param int    $size     Size in bytes, already stat'ed.
	 * @return array
	 */
	private static function finding( $id, $severity, $label, $relative, $excerpt, $path, $size ) {
		if ( self::withdrawn( $id ) ) {
			return array();
		}

		$digest = self::digest_of( $path, $size );

		$finding = array(
			'type'     => 'executable',
			'id'       => $id,
			'severity' => $severity,
			'label'    => $label,
			'path'     => $relative,
			'line'     => 0,
			'excerpt'  => $excerpt,
			'sha256'   => $digest['sha256'],
		);

		// Carried only when there is no digest, so three states stay apart on the
		// hub: a hash, a stated reason there is none, and an agent too old to have
		// an opinion (neither key). An operator told nothing would reasonably read
		// a blank as "this plugin cannot do that".
		if ( '' !== $digest['note'] ) {
			$finding['sha256_note'] = $digest['note'];
		}

		return array( $finding );
	}

	/**
	 * SHA-256 of a file, and why there isn't one.
	 *
	 * **SHA-256 rather than the MD5 the checksum verifier uses**, and the reason
	 * is what the two hashes are *for*. `Checksum_Verifier` compares against
	 * wordpress.org, which publishes MD5, so the algorithm is chosen for it. This
	 * one is an identifier for a file nobody published: it is what an operator
	 * pastes into a threat-intelligence service, and what lets two sites in one
	 * fleet be recognised as carrying the same dropper. Every such service keys
	 * on SHA-256, and MD5 collisions are constructible, which for an identifier
	 * that may end up saying "this is the known-bad file" is the wrong property
	 * to have.
	 *
	 * Bounded because hashing is the one part of this check that reads the whole
	 * file. `MAX_HASH_BYTES` is 256 MB, which covers every real installer and
	 * still costs only a few seconds of a 20-second tick on slow shared storage —
	 * and the walk checks its deadline after each file, so overshooting by one is
	 * recoverable. Large *inert* files never reach here at all: the disguise check
	 * only raises a finding once the bytes say native code, and a 700 MB video
	 * does not.
	 *
	 * @param string $path Absolute path.
	 * @param int    $size Size in bytes.
	 * @return array{sha256:string,note:string}
	 */
	private static function digest_of( $path, $size ) {
		if ( (int) $size > self::MAX_HASH_BYTES ) {
			return array(
				'sha256' => '',
				'note'   => 'too_large',
			);
		}

		$digest = @hash_file( 'sha256', $path ); // phpcs:ignore WordPress.PHP.NoSilencedErrors.Discouraged
		if ( ! is_string( $digest ) || 64 !== strlen( $digest ) ) {
			// A file deleted or locked between the stat and here. Not an error
			// worth failing a scan over -- the finding still names the path.
			return array(
				'sha256' => '',
				'note'   => 'unreadable',
			);
		}

		return array(
			'sha256' => strtolower( $digest ),
			'note'   => '',
		);
	}

	/**
	 * Whether the hub has withdrawn this id.
	 *
	 * @param string $id Finding id.
	 * @return bool
	 */
	private static function withdrawn( $id ) {
		if ( ! class_exists( __NAMESPACE__ . '\Rule_Set' ) ) {
			return false;
		}
		return Rule_Set::is_withdrawn( $id );
	}

	/**
	 * Round a byte count for display.
	 *
	 * @param int $bytes Size in bytes.
	 * @return string
	 */
	private static function human_size( $bytes ) {
		$bytes = (int) $bytes;
		if ( $bytes >= 1048576 ) {
			return sprintf( '%.1f MB', $bytes / 1048576 );
		}
		if ( $bytes >= 1024 ) {
			return sprintf( '%d KB', (int) round( $bytes / 1024 ) );
		}
		return sprintf( '%d B', $bytes );
	}
}
