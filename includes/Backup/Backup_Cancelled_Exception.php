<?php
/**
 * Thrown from a Backup_Manager progress callback when Backup_Status reports a
 * cancellation request, so it unwinds cleanly out of whichever phase
 * (Database_Dumper, Archiver, Cipher, or the curl upload) is currently
 * running without any of those needing awareness of cancellation themselves.
 *
 * @package JGMaintenance
 */

namespace JGMaintenance\Backup;

defined( 'ABSPATH' ) || exit;

/**
 * Signals that the running backup was cancelled by the admin.
 */
class Backup_Cancelled_Exception extends \RuntimeException {}
