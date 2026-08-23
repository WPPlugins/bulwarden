<?php
/**
 * Imports a database.sql produced by the JG Maintenance backup dumper.
 *
 * The dump writes exactly one statement terminated by ";\n", and escapes all
 * value newlines, so a real ";\n" byte sequence only ever marks a statement
 * boundary. We stream the file and execute statements one at a time via $wpdb
 * (no shell / mysql client needed), keeping memory bounded.
 *
 * @package JGMaintenance
 */

namespace JGMaintenance\Restore;

defined( 'ABSPATH' ) || exit;

/**
 * Streams and executes a .sql dump through $wpdb.
 */
class Database_Importer {

	/**
	 * Execute every statement in the dump.
	 *
	 * @param string $sql_path Path to database.sql.
	 * @return array{statements:int,errors:array<string>}
	 * @throws \RuntimeException If the file can't be read.
	 */
	public static function import( $sql_path ) {
		global $wpdb;

		$handle = fopen( $sql_path, 'rb' ); // phpcs:ignore WordPress.WP.AlternativeFunctions.file_system_operations_fopen
		if ( ! $handle ) {
			throw new \RuntimeException( 'Cannot open database.sql.' );
		}

		$count  = 0;
		$errors = array();
		$buffer = '';

		$run = function ( $statement ) use ( &$count, &$errors, $wpdb ) {
			$statement = self::strip_comments( $statement );
			if ( '' === trim( $statement ) ) {
				return;
			}
			// phpcs:ignore WordPress.DB.PreparedSQL.NotPrepared, WordPress.DB.DirectDatabaseQuery, PluginCheck.Security.DirectDB.UnescapedDBParameter -- restoring a SQL dump means replaying its statements verbatim; $statement is parsed from this site's own encrypted backup, decryptable only with the passphrase configured locally (see class docblock), never from a request.
			$wpdb->query( $statement );
			++$count;
			if ( $wpdb->last_error && count( $errors ) < 25 ) {
				$errors[] = $wpdb->last_error;
			}
		};

		try {
			while ( ! feof( $handle ) ) {
				$buffer .= fread( $handle, 1048576 ); // phpcs:ignore WordPress.WP.AlternativeFunctions.file_system_operations_fread
				$pos     = strpos( $buffer, ";\n" );
				while ( false !== $pos ) {
					$run( substr( $buffer, 0, $pos ) );
					$buffer = substr( $buffer, $pos + 2 );
					$pos    = strpos( $buffer, ";\n" );
				}
			}
			// Trailing statement without a final newline.
			$run( rtrim( $buffer, ";\n" ) );
		} finally {
			fclose( $handle ); // phpcs:ignore WordPress.WP.AlternativeFunctions.file_system_operations_fclose
		}

		return array(
			'statements' => $count,
			'errors'     => $errors,
		);
	}

	/**
	 * Drop full-line `-- ` comments from a statement.
	 *
	 * @param string $statement Raw statement (may carry leading comment lines).
	 * @return string
	 */
	private static function strip_comments( $statement ) {
		$lines = explode( "\n", $statement );
		$kept  = array();
		foreach ( $lines as $line ) {
			if ( 0 === strpos( ltrim( $line ), '--' ) ) {
				continue;
			}
			$kept[] = $line;
		}
		return implode( "\n", $kept );
	}
}
