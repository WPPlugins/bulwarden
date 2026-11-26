<?php
/**
 * Settings screen.
 *
 * The screen answers three questions, in this order: is this site protected
 * right now (the masthead + status tiles), what still needs doing (the setup
 * checklist, which disappears once nothing does), and then the work itself —
 * backups, scanning, pairing, history. Everything an admin comes back for is
 * on one page; nothing that only matters once is above what matters daily.
 *
 * @package JGMaintenance
 * @var array      $settings     Full Settings_Store array.
 * @var array      $branding     Hub_Branding::get() shape.
 * @var array|null $last_scan    Last completed scan result, or null.
 * @var array|null $scan_state   In-progress scan run state, or null.
 * @var bool       $scan_running Whether a scan is running right now.
 * @var array      $rule_summary Signature table state: version, fetched_at, added, withdrawn.
 */

defined( 'ABSPATH' ) || exit;

// phpcs:disable WordPress.NamingConventions.PrefixAllGlobals.NonPrefixedVariableFound -- this is a view template `require`d from Settings::render(); every variable below is local to that call, not a real global, but the sniff can't see the call site.

use JGMaintenance\Admin\Settings;
use JGMaintenance\Backup\Backup_Status;
use JGMaintenance\Support\Audit_Log;
use JGMaintenance\Support\Connect_String;

$action_url     = admin_url( 'admin-post.php' );
$client         = $settings['client'];
$backup         = isset( $settings['backup'] ) ? $settings['backup'] : array();
$has_pass       = ! empty( $backup['passphrase'] );
$exclude_paths  = isset( $backup['exclude_paths'] ) && is_array( $backup['exclude_paths'] ) ? $backup['exclude_paths'] : array();
$last_success   = isset( $backup['last_success'] ) && is_array( $backup['last_success'] ) && ! empty( $backup['last_success']['time'] ) ? $backup['last_success'] : null;
$connect_string = Connect_String::for_this_site();
$hub_url        = isset( $client['hub_url'] ) ? (string) $client['hub_url'] : '';
$is_connected   = ( '' !== $hub_url );
$backup_status  = Backup_Status::get();
$backup_running = Backup_Status::is_running();
$provider       = trim( (string) $branding['agency_name'] );
$support_email  = trim( (string) $branding['support_email'] );
$logo_url       = trim( (string) $branding['logo_url'] );
$site_host      = (string) wp_parse_url( home_url(), PHP_URL_HOST );
$signup_url     = \JGMaintenance\Support\Intro_Request::signup_url();
$now            = time();

/*
 * The three things that have to be true before this site is actually being
 * protected. They drive both the checklist and the status tiles, so the page
 * can never tell an admin two different stories about the same fact.
 */
$steps_done = array(
	'connect'    => $is_connected,
	'passphrase' => $has_pass,
	'backup'     => ( null !== $last_success ),
);
$setup_done = ! in_array( false, $steps_done, true );

$scan_counts   = ( $last_scan && isset( $last_scan['counts'] ) ) ? $last_scan['counts'] : array();
$scan_critical = isset( $scan_counts['critical'] ) ? (int) $scan_counts['critical'] : 0;
$scan_warning  = isset( $scan_counts['warning'] ) ? (int) $scan_counts['warning'] : 0;
$scan_scanned  = ( $last_scan && ! empty( $last_scan['generated_at'] ) );

$severity_labels = array(
	'critical' => __( 'Critical', 'bulwarden' ),
	'warning'  => __( 'Warning', 'bulwarden' ),
	'info'     => __( 'Notice', 'bulwarden' ),
);
?>
<div class="wrap bulw-wrap">

	<div class="bulw-masthead">
		<div class="bulw-masthead__brand">
			<span class="bulw-masthead__mark" aria-hidden="true">
				<span class="dashicons dashicons-shield"></span>
			</span>
			<div class="bulw-masthead__names">
				<h1 class="bulw-masthead__title"><?php echo esc_html( Settings::PRODUCT_NAME ); ?></h1>
				<p class="bulw-masthead__sub">
					<?php
					echo esc_html(
						sprintf(
							/* translators: 1: site host name, 2: plugin version */
							__( 'Protecting %1$s · version %2$s', 'bulwarden' ),
							$site_host,
							BULW_VERSION
						)
					);
					?>
				</p>
			</div>
		</div>
		<p class="bulw-pill <?php echo $is_connected ? 'bulw-pill--ok' : 'bulw-pill--idle'; ?>">
			<span class="bulw-pill__dot" aria-hidden="true"></span>
			<?php
			if ( $is_connected && '' !== $provider ) {
				echo esc_html(
					sprintf(
						/* translators: %s: the maintenance provider's name */
						__( 'Connected to %s', 'bulwarden' ),
						$provider
					)
				);
			} elseif ( $is_connected ) {
				esc_html_e( 'Connected to your provider', 'bulwarden' );
			} else {
				esc_html_e( 'Not connected yet', 'bulwarden' );
			}
			?>
		</p>
	</div>

	<hr class="wp-header-end" />

	<?php
	// phpcs:ignore WordPress.Security.NonceVerification.Recommended -- read-only display flag set by our own post-redirect-get; nothing is acted on.
	$notice_slug = isset( $_GET['bulw_notice'] ) ? sanitize_key( wp_unslash( $_GET['bulw_notice'] ) ) : '';
	$notice      = ( '' !== $notice_slug ) ? Settings::notice( $notice_slug ) : null;
	if ( $notice ) :
		?>
		<div class="notice notice-<?php echo esc_attr( $notice['type'] ); ?> is-dismissible">
			<p><?php echo esc_html( $notice['message'] ); ?></p>
		</div>
	<?php endif; ?>

	<?php if ( ! $setup_done ) : ?>
		<?php
		$step_copy = array(
			'connect'    => array(
				'title'  => __( 'Connect this site to your provider', 'bulwarden' ),
				'todo'   => __( 'Copy the connect string and paste it into your provider’s “Connect a site” form. Nothing leaves this site until you do.', 'bulwarden' ),
				'done'   => __( 'Paired. Your provider can now monitor this site and start backups and scans.', 'bulwarden' ),
				'anchor' => '#bulw-connection',
				'action' => __( 'Get the connect string', 'bulwarden' ),
			),
			'passphrase' => array(
				'title'  => __( 'Set an encryption passphrase', 'bulwarden' ),
				'todo'   => __( 'Backups are encrypted on this server before they are uploaded. Your provider never sees the passphrase — and cannot restore without it.', 'bulwarden' ),
				'done'   => __( 'Set. Backups are encrypted here before they leave the server.', 'bulwarden' ),
				'anchor' => '#backup_passphrase',
				'action' => __( 'Set the passphrase', 'bulwarden' ),
			),
			'backup'     => array(
				'title'  => __( 'Take the first backup', 'bulwarden' ),
				'todo'   => __( 'Run one now to confirm the whole chain works end to end, rather than finding out when you need it.', 'bulwarden' ),
				'done'   => __( 'Done. This site has a backup stored with your provider.', 'bulwarden' ),
				'anchor' => '#bulw-backups',
				'action' => __( 'Go to backups', 'bulwarden' ),
			),
		);

		$current_step = '';
		foreach ( $steps_done as $step_key => $step_is_done ) {
			if ( ! $step_is_done ) {
				$current_step = $step_key;
				break;
			}
		}
		?>
		<section class="bulw-setup" aria-labelledby="bulw-setup-title">
			<h2 class="bulw-setup__title" id="bulw-setup-title"><?php esc_html_e( 'Finish setting up', 'bulwarden' ); ?></h2>
			<p class="bulw-setup__lead"><?php esc_html_e( 'Three steps, once. This panel disappears when they are done.', 'bulwarden' ); ?></p>
			<ol class="bulw-steps">
				<?php
				$step_number = 0;
				foreach ( $step_copy as $step_key => $copy ) :
					++$step_number;
					$step_is_done = $steps_done[ $step_key ];
					$is_current   = ( $current_step === $step_key );
					$step_class   = $step_is_done ? 'is-done' : ( $is_current ? 'is-current' : 'is-waiting' );
					?>
					<li class="bulw-step <?php echo esc_attr( $step_class ); ?>">
						<span class="bulw-step__marker" aria-hidden="true">
							<?php if ( $step_is_done ) : ?>
								<span class="dashicons dashicons-yes"></span>
							<?php else : ?>
								<?php echo esc_html( number_format_i18n( $step_number ) ); ?>
							<?php endif; ?>
						</span>
						<div class="bulw-step__body">
							<h3 class="bulw-step__title"><?php echo esc_html( $copy['title'] ); ?></h3>
							<p class="bulw-step__text"><?php echo esc_html( $step_is_done ? $copy['done'] : $copy['todo'] ); ?></p>
							<?php if ( $is_current && 'connect' === $step_key && '' !== $signup_url ) : ?>
								<p class="bulw-step__text"><?php esc_html_e( 'No provider and no hub account yet? Start a free trial on the Bulwarden hub — you will get an email to set your password — then choose “Connect a site” there and paste the connect string.', 'bulwarden' ); ?></p>
								<a class="button button-primary" href="<?php echo esc_url( $signup_url ); ?>" target="_blank" rel="noopener noreferrer">
									<?php esc_html_e( 'Start a free trial', 'bulwarden' ); ?>
									<span class="screen-reader-text"><?php esc_html_e( '(opens in a new tab)', 'bulwarden' ); ?></span>
								</a>
								<a class="button" href="<?php echo esc_attr( $copy['anchor'] ); ?>"><?php echo esc_html( $copy['action'] ); ?></a>
							<?php elseif ( $is_current ) : ?>
								<a class="button button-primary" href="<?php echo esc_attr( $copy['anchor'] ); ?>"><?php echo esc_html( $copy['action'] ); ?></a>
							<?php endif; ?>
						</div>
					</li>
				<?php endforeach; ?>
			</ol>
		</section>
	<?php endif; ?>

	<section class="bulw-tiles" aria-label="<?php esc_attr_e( 'Status at a glance', 'bulwarden' ); ?>">
		<?php
		// Connection.
		$tiles = array();

		$tiles[] = array(
			'icon'  => 'dashicons-admin-links',
			'state' => $is_connected ? 'ok' : 'idle',
			'label' => __( 'Connection', 'bulwarden' ),
			'value' => $is_connected ? __( 'Connected', 'bulwarden' ) : __( 'Not paired', 'bulwarden' ),
			'meta'  => $is_connected
				? ( '' !== $provider ? $provider : __( 'Managed remotely', 'bulwarden' ) )
				: __( 'Waiting for a hub', 'bulwarden' ),
		);

		$tiles[] = array(
			'icon'  => 'dashicons-lock',
			'state' => $has_pass ? 'ok' : 'warn',
			'label' => __( 'Encryption', 'bulwarden' ),
			'value' => $has_pass ? __( 'Passphrase set', 'bulwarden' ) : __( 'No passphrase', 'bulwarden' ),
			'meta'  => $has_pass
				? __( 'Held on this server only', 'bulwarden' )
				: __( 'Required before a backup', 'bulwarden' ),
		);

		if ( $backup_running ) {
			$backup_tile = array(
				'state' => 'busy',
				'value' => __( 'Running now', 'bulwarden' ),
				'meta'  => Backup_Status::label( $backup_status['step'] ),
			);
		} elseif ( $last_success ) {
			$backup_age  = $now - (int) $last_success['time'];
			$backup_tile = array(
				'state' => ( $backup_age > 30 * DAY_IN_SECONDS ) ? 'warn' : 'ok',
				'value' => sprintf(
					/* translators: %s: human time difference, e.g. "2 days" */
					__( '%s ago', 'bulwarden' ),
					human_time_diff( (int) $last_success['time'], $now )
				),
				'meta'  => size_format( (int) $last_success['size'] ),
			);
		} else {
			$backup_tile = array(
				'state' => 'idle',
				'value' => __( 'None yet', 'bulwarden' ),
				'meta'  => __( 'Nothing stored to restore from', 'bulwarden' ),
			);
		}
		$tiles[] = array_merge(
			array(
				'icon'  => 'dashicons-backup',
				'label' => __( 'Last backup', 'bulwarden' ),
			),
			$backup_tile
		);

		if ( $scan_running ) {
			$scan_tile = array(
				'state' => 'busy',
				'value' => __( 'Scanning now', 'bulwarden' ),
				'meta'  => __( 'Running in the background', 'bulwarden' ),
			);
		} elseif ( $scan_scanned ) {
			if ( $scan_critical > 0 ) {
				$scan_state_key = 'bad';
				$scan_meta      = sprintf(
					/* translators: %s: number of critical findings */
					_n( '%s critical finding', '%s critical findings', $scan_critical, 'bulwarden' ),
					number_format_i18n( $scan_critical )
				);
			} elseif ( $scan_warning > 0 ) {
				$scan_state_key = 'warn';
				$scan_meta      = sprintf(
					/* translators: %s: number of warnings */
					_n( '%s warning', '%s warnings', $scan_warning, 'bulwarden' ),
					number_format_i18n( $scan_warning )
				);
			} else {
				$scan_state_key = 'ok';
				$scan_meta      = __( 'Nothing found', 'bulwarden' );
			}
			$scan_tile = array(
				'state' => $scan_state_key,
				'value' => sprintf(
					/* translators: %s: human time difference, e.g. "2 days" */
					__( '%s ago', 'bulwarden' ),
					human_time_diff( (int) $last_scan['generated_at'], $now )
				),
				'meta'  => $scan_meta,
			);
		} else {
			$scan_tile = array(
				'state' => 'idle',
				'value' => __( 'Never', 'bulwarden' ),
				'meta'  => __( 'This site has not been scanned', 'bulwarden' ),
			);
		}
		$tiles[] = array_merge(
			array(
				'icon'  => 'dashicons-search',
				'label' => __( 'Malware scan', 'bulwarden' ),
			),
			$scan_tile
		);

		// What the scan is looking *for*, as distinct from when it last ran.
		// Since 1.42.0 the plugin ships no signatures and every one of them
		// comes from the provider, so a site that has not received them scans
		// without — which is a gap to show, and only a warning once there is a
		// provider that should have sent them.
		$rule_version = isset( $rule_summary['version'] ) ? (string) $rule_summary['version'] : '';
		$rule_fetched = isset( $rule_summary['fetched_at'] ) ? (int) $rule_summary['fetched_at'] : 0;
		$rule_builtin = isset( $rule_summary['builtin'] ) ? (int) $rule_summary['builtin'] : null;
		if ( '' === $rule_version || $rule_fetched <= 0 || null === $rule_builtin ) {
			$rule_tile = array(
				'state' => $is_connected ? 'warn' : 'idle',
				'value' => __( 'Not received yet', 'bulwarden' ),
				'meta'  => $is_connected
					? __( 'Fetched from your provider before the next scan', 'bulwarden' )
					: __( 'Sent by your provider once the site is connected', 'bulwarden' ),
			);
		} else {
			$rule_added     = isset( $rule_summary['added'] ) ? (int) $rule_summary['added'] : 0;
			$rule_withdrawn = isset( $rule_summary['withdrawn'] ) ? (int) $rule_summary['withdrawn'] : 0;
			$rule_extra     = array();
			if ( $rule_added > 0 ) {
				$rule_extra[] = sprintf(
					/* translators: %s: number of extra signatures */
					_n( '%s added', '%s added', $rule_added, 'bulwarden' ),
					number_format_i18n( $rule_added )
				);
			}
			if ( $rule_withdrawn > 0 ) {
				$rule_extra[] = sprintf(
					/* translators: %s: number of withdrawn signatures */
					_n( '%s withdrawn', '%s withdrawn', $rule_withdrawn, 'bulwarden' ),
					number_format_i18n( $rule_withdrawn )
				);
			}
			$rule_tile = array(
				'state' => 'ok',
				'value' => sprintf(
					/* translators: %s: human time difference, e.g. "2 hours" */
					__( 'Updated %s ago', 'bulwarden' ),
					human_time_diff( $rule_fetched, $now )
				),
				'meta'  => $rule_extra
					? implode( ', ', $rule_extra )
					: __( 'Matching your provider\'s current list', 'bulwarden' ),
			);
		}
		$tiles[] = array_merge(
			array(
				'icon'  => 'dashicons-shield-alt',
				'label' => __( 'Scan signatures', 'bulwarden' ),
			),
			$rule_tile
		);

		foreach ( $tiles as $tile ) :
			?>
			<div class="bulw-tile bulw-tile--<?php echo esc_attr( $tile['state'] ); ?>">
				<span class="bulw-tile__icon dashicons <?php echo esc_attr( $tile['icon'] ); ?>" aria-hidden="true"></span>
				<span class="bulw-tile__label"><?php echo esc_html( $tile['label'] ); ?></span>
				<strong class="bulw-tile__value"><?php echo esc_html( $tile['value'] ); ?></strong>
				<span class="bulw-tile__meta"><?php echo esc_html( $tile['meta'] ); ?></span>
			</div>
		<?php endforeach; ?>
	</section>

	<div class="bulw-layout">
		<div class="bulw-column bulw-column--main">

			<section class="bulw-card" id="bulw-backups" aria-labelledby="bulw-backups-title">
				<header class="bulw-card__head">
					<div class="bulw-card__heading">
						<h2 class="bulw-card__title" id="bulw-backups-title"><?php esc_html_e( 'Backups', 'bulwarden' ); ?></h2>
						<p class="bulw-card__sub"><?php esc_html_e( 'A full copy of the database and every file, encrypted here before it is uploaded.', 'bulwarden' ); ?></p>
					</div>
					<?php if ( $is_connected && $has_pass ) : ?>
						<form class="bulw-card__action" method="post" action="<?php echo esc_url( $action_url ); ?>">
							<input type="hidden" name="action" value="bulw_backup_now" />
							<?php wp_nonce_field( 'bulw_backup_now' ); ?>
							<button type="submit" class="button button-primary" id="bulw-backup-now-submit" <?php disabled( $backup_running ); ?>>
								<?php esc_html_e( 'Back up now', 'bulwarden' ); ?>
							</button>
						</form>
					<?php endif; ?>
				</header>

				<div class="bulw-card__body">

					<?php if ( ! $is_connected ) : ?>
						<p class="bulw-inline-note bulw-inline-note--idle">
							<span class="dashicons dashicons-info-outline" aria-hidden="true"></span>
							<span>
								<?php esc_html_e( 'Backups are uploaded to your provider, so this site has to be paired first.', 'bulwarden' ); ?>
								<a href="#bulw-connection"><?php esc_html_e( 'Connect this site', 'bulwarden' ); ?></a>
							</span>
						</p>
					<?php elseif ( ! $has_pass ) : ?>
						<p class="bulw-inline-note bulw-inline-note--warn">
							<span class="dashicons dashicons-warning" aria-hidden="true"></span>
							<span><?php esc_html_e( 'Set an encryption passphrase below before running a backup — it is what makes the uploaded copy readable only by you.', 'bulwarden' ); ?></span>
						</p>
					<?php endif; ?>

					<?php
					$phase_labels = array(
						Backup_Status::STEP_DUMPING_DB => __( 'Database', 'bulwarden' ),
						Backup_Status::STEP_ARCHIVING  => __( 'Files', 'bulwarden' ),
						Backup_Status::STEP_ENCRYPTING => __( 'Encryption', 'bulwarden' ),
						Backup_Status::STEP_UPLOADING  => __( 'Upload', 'bulwarden' ),
					);
					$phase_order  = array_keys( $phase_labels );

					$run_step   = $backup_status ? (string) $backup_status['step'] : '';
					$run_index  = array_search( $run_step, $phase_order, true );
					$run_done   = ( Backup_Status::STEP_DONE === $run_step );
					$run_failed = ( Backup_Status::STEP_FAILED === $run_step );
					$run_cancel = ( Backup_Status::STEP_CANCELLED === $run_step );

					/*
					 * A finished run is worth a panel for as long as it is news.
					 * A success stops being that once the summary above says the
					 * same thing in one line; a failure or a cancellation does
					 * not, because it is still the latest thing that happened to
					 * this site's backups and nothing else on the screen says so.
					 */
					$run_age  = $backup_status ? ( $now - (int) $backup_status['updated_at'] ) : 0;
					$show_run = $backup_status
						&& ( $backup_running || $run_failed || $run_cancel || ( $run_done && $run_age < DAY_IN_SECONDS ) );

					if ( $show_run ) :
						if ( $run_failed ) {
							$run_tone = 'bad';
						} elseif ( $run_cancel ) {
							$run_tone = 'warn';
						} elseif ( $run_done ) {
							$run_tone = 'ok';
						} else {
							$run_tone = 'busy';
						}

						$run_log = ( isset( $backup_status['log'] ) && is_array( $backup_status['log'] ) ) ? $backup_status['log'] : array();
						?>
						<div id="bulw-backup-status" class="bulw-run bulw-run--<?php echo esc_attr( $run_tone ); ?>">
							<p class="bulw-run__head">
								<span class="bulw-run__spinner" aria-hidden="true"></span>
								<strong id="bulw-backup-status-step" aria-live="polite"><?php echo esc_html( Backup_Status::label( $run_step ) ); ?></strong>
								<span class="bulw-run__detail" id="bulw-backup-status-detail"><?php echo esc_html( $run_failed || $run_cancel ? (string) $backup_status['error'] : '' ); ?></span>
							</p>

							<ol class="bulw-phases" id="bulw-backup-phases">
								<?php foreach ( $phase_order as $phase_index => $phase_step ) : ?>
									<?php
									$phase_class = '';
									if ( $run_done || ( false !== $run_index && $phase_index < $run_index ) ) {
										$phase_class = 'is-done';
									} elseif ( false !== $run_index && $phase_index === $run_index ) {
										$phase_class = 'is-current';
									}
									?>
									<li class="bulw-phase <?php echo esc_attr( $phase_class ); ?>" data-step="<?php echo esc_attr( $phase_step ); ?>">
										<span class="bulw-phase__dot" aria-hidden="true"></span>
										<?php echo esc_html( $phase_labels[ $phase_step ] ); ?>
									</li>
								<?php endforeach; ?>
							</ol>

							<?php
							/*
							 * Revealed by the poller, never here. A bar means
							 * something only where there is a total to measure
							 * against — the database dump and the file walk don't
							 * know their own final size until they finish — and
							 * the width is set by the same script that reveals it,
							 * so rendering the track server-side only buys three
							 * seconds of a bar sitting empty at 0%.
							 */
							?>
							<div class="bulw-progress" id="bulw-backup-status-bar-wrap" aria-hidden="true">
								<div class="bulw-progress__bar" id="bulw-backup-status-bar"></div>
							</div>

							<div class="bulw-run__foot">
								<form id="bulw-backup-cancel-form" class="bulw-run__cancel <?php echo $backup_running ? '' : 'is-hidden'; ?>" method="post" action="<?php echo esc_url( $action_url ); ?>">
									<input type="hidden" name="action" value="bulw_cancel_backup" />
									<?php wp_nonce_field( 'bulw_cancel_backup' ); ?>
									<button type="submit" class="button button-link-delete"><?php esc_html_e( 'Cancel backup', 'bulwarden' ); ?></button>
								</form>
								<details class="bulw-log" id="bulw-backup-log">
									<summary><?php esc_html_e( 'Run log', 'bulwarden' ); ?></summary>
									<pre class="bulw-log__lines" id="bulw-backup-log-lines" data-empty="<?php esc_attr_e( 'Nothing logged for this run.', 'bulwarden' ); ?>"><?php echo esc_html( implode( "\n", $run_log ) ); ?></pre>
								</details>
							</div>
						</div>
					<?php endif; ?>

					<dl class="bulw-facts">
						<div class="bulw-fact">
							<dt><?php esc_html_e( 'Last successful backup', 'bulwarden' ); ?></dt>
							<dd>
								<?php if ( $last_success ) : ?>
									<?php
									echo esc_html(
										sprintf(
											/* translators: 1: human time diff, 2: size */
											__( '%1$s ago · %2$s', 'bulwarden' ),
											human_time_diff( (int) $last_success['time'], $now ),
											size_format( (int) $last_success['size'] )
										)
									);
									?>
									<span class="bulw-fact__aside"><?php echo esc_html( wp_date( get_option( 'date_format' ) . ' ' . get_option( 'time_format' ), (int) $last_success['time'] ) ); ?></span>
								<?php else : ?>
									<em><?php esc_html_e( 'None yet', 'bulwarden' ); ?></em>
								<?php endif; ?>
							</dd>
						</div>
						<div class="bulw-fact">
							<dt><?php esc_html_e( 'Where it goes', 'bulwarden' ); ?></dt>
							<dd>
								<?php if ( $is_connected ) : ?>
									<?php echo esc_html( '' !== $provider ? $provider : __( 'Your provider', 'bulwarden' ) ); ?>
									<span class="bulw-fact__aside"><?php echo esc_html( (string) wp_parse_url( $hub_url, PHP_URL_HOST ) ); ?></span>
								<?php else : ?>
									<em><?php esc_html_e( 'Nowhere yet — this site is not paired', 'bulwarden' ); ?></em>
								<?php endif; ?>
							</dd>
						</div>
					</dl>

					<form method="post" action="<?php echo esc_url( $action_url ); ?>" class="bulw-form">
						<input type="hidden" name="action" value="bulw_save_backup" />
						<?php wp_nonce_field( 'bulw_save_backup' ); ?>

						<div class="bulw-field">
							<label class="bulw-field__label" for="backup_passphrase"><?php esc_html_e( 'Encryption passphrase', 'bulwarden' ); ?></label>
							<div class="bulw-field__control">
								<div class="bulw-inputgroup">
									<input type="password" id="backup_passphrase" name="backup_passphrase" class="regular-text" autocomplete="new-password"
										placeholder="<?php echo $has_pass ? esc_attr__( '•••••••• — set, leave blank to keep', 'bulwarden' ) : esc_attr__( 'Enter a strong passphrase', 'bulwarden' ); ?>" />
									<button type="button" class="button bulw-toggle" data-bulw-toggle="backup_passphrase"
										data-label-show="<?php esc_attr_e( 'Show', 'bulwarden' ); ?>"
										data-label-hide="<?php esc_attr_e( 'Hide', 'bulwarden' ); ?>"><?php esc_html_e( 'Show', 'bulwarden' ); ?></button>
								</div>
								<?php
								// Rendered hidden and filled in by JavaScript. Without JS it
								// stays hidden and the field behaves exactly as it did — the
								// right way round for a control whose only job is to *advise*.
								// Nothing here is enforced: a backup passphrase is not a
								// login, and a site owner locked out of their own backups by a
								// policy they did not understand is a worse outcome than a
								// weak one.
								?>
								<div class="bulw-strength" id="bulw-passphrase-strength" role="status" aria-live="polite" hidden>
									<div class="bulw-strength__track"><span class="bulw-strength__fill"></span></div>
									<p class="bulw-strength__text">
										<span class="bulw-strength__label"></span>
										<span class="bulw-strength__advice"></span>
									</p>
								</div>
								<p class="bulw-help">
									<?php esc_html_e( 'Stored only on this site and never sent anywhere — which is also why nobody, including your provider, can recover a backup without it.', 'bulwarden' ); ?>
									<?php esc_html_e( 'Length beats punctuation: four unrelated words are far harder to break than a short password with symbols in it, and much easier to write down and keep somewhere safe.', 'bulwarden' ); ?>
									<?php if ( $has_pass ) : ?>
										<strong><?php esc_html_e( 'Changing it makes existing backups unreadable unless you keep the old one.', 'bulwarden' ); ?></strong>
									<?php endif; ?>
								</p>
							</div>
						</div>

						<div class="bulw-field">
							<span class="bulw-field__label" id="bulw-excludes-label"><?php esc_html_e( 'Excluded folders', 'bulwarden' ); ?></span>
							<div class="bulw-field__control">
								<div id="bulw-exclude-rows" class="bulw-excludes" role="group" aria-labelledby="bulw-excludes-label">
									<?php foreach ( $exclude_paths as $exclude_path ) : ?>
										<div class="bulw-exclude-row">
											<input type="text" name="backup_exclude_paths[]" class="code" value="<?php echo esc_attr( $exclude_path ); ?>"
												placeholder="wp-content/updraft" aria-label="<?php esc_attr_e( 'Excluded folder, relative to the site root', 'bulwarden' ); ?>" />
											<button type="button" class="bulw-exclude-remove" aria-label="<?php esc_attr_e( 'Remove this folder', 'bulwarden' ); ?>">
												<span class="dashicons dashicons-no-alt" aria-hidden="true"></span>
											</button>
										</div>
									<?php endforeach; ?>
								</div>
								<p class="bulw-excludes__add">
									<button type="button" class="button" id="bulw-exclude-add"><?php esc_html_e( 'Add a folder', 'bulwarden' ); ?></button>
								</p>
								<p class="bulw-help"><?php esc_html_e( 'Paths relative to the site root, usually caches and other backup plugins’ archives. Everything here — including the pre-filled defaults — can be edited or removed.', 'bulwarden' ); ?></p>
								<p class="bulw-help">
									<?php esc_html_e( 'Always excluded:', 'bulwarden' ); ?>
									<code>wp-content/uploads/bulw-backups</code>
									<code>.git</code>
								</p>
							</div>
						</div>

						<p class="bulw-form__submit">
							<button type="submit" class="button"><?php esc_html_e( 'Save backup settings', 'bulwarden' ); ?></button>
						</p>
					</form>
				</div>
			</section>

			<section class="bulw-card" id="bulw-scan" aria-labelledby="bulw-scan-title">
				<header class="bulw-card__head">
					<div class="bulw-card__heading">
						<h2 class="bulw-card__title" id="bulw-scan-title"><?php esc_html_e( 'Malware scan', 'bulwarden' ); ?></h2>
						<p class="bulw-card__sub"><?php esc_html_e( 'Checks WordPress and WordPress.org plugins against their published files, then reads the rest of the site for known malware patterns.', 'bulwarden' ); ?></p>
					</div>
					<?php if ( $is_connected ) : ?>
						<form class="bulw-card__action" method="post" action="<?php echo esc_url( $action_url ); ?>">
							<input type="hidden" name="action" value="bulw_scan_now" />
							<?php wp_nonce_field( 'bulw_scan_now' ); ?>
							<button type="submit" class="button" <?php disabled( $scan_running ); ?>>
								<?php esc_html_e( 'Scan now', 'bulwarden' ); ?>
							</button>
						</form>
					<?php endif; ?>
				</header>

				<div class="bulw-card__body">
					<?php if ( ! $is_connected ) : ?>
						<p class="bulw-inline-note bulw-inline-note--idle">
							<span class="dashicons dashicons-info-outline" aria-hidden="true"></span>
							<span>
								<?php esc_html_e( 'Scan results are reported to your provider, so this site has to be paired first.', 'bulwarden' ); ?>
								<a href="#bulw-connection"><?php esc_html_e( 'Connect this site', 'bulwarden' ); ?></a>
							</span>
						</p>
					<?php endif; ?>

					<?php if ( $scan_running ) : ?>
						<div class="bulw-run bulw-run--busy">
							<p class="bulw-run__head">
								<span class="bulw-run__spinner" aria-hidden="true"></span>
								<strong><?php esc_html_e( 'Scanning…', 'bulwarden' ); ?></strong>
								<span class="bulw-run__detail">
									<?php
									$scan_files = isset( $scan_state['files_scanned'] ) ? (int) $scan_state['files_scanned'] : 0;
									echo esc_html(
										'checksums' === ( isset( $scan_state['phase'] ) ? $scan_state['phase'] : '' )
											? __( 'Verifying core and plugin files', 'bulwarden' )
											: sprintf(
												/* translators: %s: number of files read so far */
												__( '%s files read so far', 'bulwarden' ),
												number_format_i18n( $scan_files )
											)
									);
									?>
								</span>
							</p>
							<p class="bulw-help"><?php esc_html_e( 'A full-site walk outlives a single page request, so the scan runs across several scheduled ticks. Reload this page for progress.', 'bulwarden' ); ?></p>
						</div>
					<?php endif; ?>

					<?php if ( $scan_scanned ) : ?>
						<div class="bulw-verdict bulw-verdict--<?php echo esc_attr( $scan_critical > 0 ? 'bad' : ( $scan_warning > 0 ? 'warn' : 'ok' ) ); ?>">
							<span class="bulw-verdict__icon dashicons <?php echo esc_attr( $scan_critical > 0 ? 'dashicons-dismiss' : ( $scan_warning > 0 ? 'dashicons-warning' : 'dashicons-yes-alt' ) ); ?>" aria-hidden="true"></span>
							<div>
								<strong class="bulw-verdict__title">
									<?php
									if ( $scan_critical > 0 ) {
										echo esc_html(
											sprintf(
												/* translators: %s: number of critical findings */
												_n( '%s critical finding', '%s critical findings', $scan_critical, 'bulwarden' ),
												number_format_i18n( $scan_critical )
											)
										);
									} elseif ( $scan_warning > 0 ) {
										echo esc_html(
											sprintf(
												/* translators: %s: number of warnings */
												_n( '%s warning', '%s warnings', $scan_warning, 'bulwarden' ),
												number_format_i18n( $scan_warning )
											)
										);
									} else {
										esc_html_e( 'Nothing suspicious found', 'bulwarden' );
									}
									?>
								</strong>
								<span class="bulw-verdict__meta">
									<?php
									echo esc_html(
										sprintf(
											/* translators: 1: human time difference, 2: number of files read, 3: number of files verified against published checksums */
											__( 'Scanned %1$s ago · %2$s files read · %3$s verified against WordPress.org', 'bulwarden' ),
											human_time_diff( (int) $last_scan['generated_at'], $now ),
											number_format_i18n( (int) $last_scan['files_scanned'] ),
											number_format_i18n( isset( $last_scan['files_verified'] ) ? (int) $last_scan['files_verified'] : 0 )
										)
									);
									?>
								</span>
							</div>
						</div>

						<?php
						$unverifiable = ( isset( $last_scan['unverifiable'] ) && is_array( $last_scan['unverifiable'] ) ) ? $last_scan['unverifiable'] : array();
						if ( ! empty( $unverifiable ) ) :
							?>
							<p class="bulw-help">
								<?php
								echo esc_html(
									sprintf(
										/* translators: %s: number of plugins or themes */
										_n(
											'%s plugin or theme publishes no checksums, so its files could not be compared against an original. That is normal for premium and bespoke code — it is reported so coverage is stated honestly, not because anything is wrong.',
											'%s plugins or themes publish no checksums, so their files could not be compared against an original. That is normal for premium and bespoke code — it is reported so coverage is stated honestly, not because anything is wrong.',
											count( $unverifiable ),
											'bulwarden'
										),
										number_format_i18n( count( $unverifiable ) )
									)
								);
								?>
							</p>
						<?php endif; ?>

						<?php
						$findings = ( isset( $last_scan['findings'] ) && is_array( $last_scan['findings'] ) ) ? $last_scan['findings'] : array();
						if ( ! empty( $findings ) ) :
							$groups = array();
							foreach ( $findings as $finding ) {
								$group_id = isset( $finding['id'] ) ? (string) $finding['id'] : 'other';
								if ( ! isset( $groups[ $group_id ] ) ) {
									$groups[ $group_id ] = array(
										'label'    => isset( $finding['label'] ) ? (string) $finding['label'] : $group_id,
										'severity' => isset( $finding['severity'] ) ? (string) $finding['severity'] : 'info',
										'count'    => 0,
										'paths'    => array(),
									);
								}
								++$groups[ $group_id ]['count'];
								if ( count( $groups[ $group_id ]['paths'] ) < 5 && ! empty( $finding['path'] ) ) {
									$groups[ $group_id ]['paths'][] = (string) $finding['path'];
								}
							}
							?>
							<details class="bulw-findings">
								<summary>
									<?php
									echo esc_html(
										sprintf(
											/* translators: %s: number of finding categories */
											_n( 'What was found (%s category)', 'What was found (%s categories)', count( $groups ), 'bulwarden' ),
											number_format_i18n( count( $groups ) )
										)
									);
									?>
								</summary>
								<ul class="bulw-findings__list">
									<?php foreach ( $groups as $group ) : ?>
										<li class="bulw-finding">
											<p class="bulw-finding__head">
												<span class="bulw-sev bulw-sev--<?php echo esc_attr( $group['severity'] ); ?>">
													<?php echo esc_html( isset( $severity_labels[ $group['severity'] ] ) ? $severity_labels[ $group['severity'] ] : $group['severity'] ); ?>
												</span>
												<span class="bulw-finding__label"><?php echo esc_html( $group['label'] ); ?></span>
												<span class="bulw-finding__count"><?php echo esc_html( sprintf( '×%s', number_format_i18n( $group['count'] ) ) ); ?></span>
											</p>
											<ul class="bulw-finding__paths">
												<?php foreach ( $group['paths'] as $finding_path ) : ?>
													<li><code><?php echo esc_html( $finding_path ); ?></code></li>
												<?php endforeach; ?>
												<?php if ( $group['count'] > count( $group['paths'] ) ) : ?>
													<li class="bulw-finding__more">
														<?php
														echo esc_html(
															sprintf(
																/* translators: %s: number of further affected files */
																_n( '…and %s more file', '…and %s more files', $group['count'] - count( $group['paths'] ), 'bulwarden' ),
																number_format_i18n( $group['count'] - count( $group['paths'] ) )
															)
														);
														?>
													</li>
												<?php endif; ?>
											</ul>
										</li>
									<?php endforeach; ?>
								</ul>
								<p class="bulw-help"><?php esc_html_e( 'A file that no longer matches its published release is a fact, not a verdict — a caching plugin rewriting a stylesheet looks the same here as code someone added. Your provider’s dashboard shows the actual differences.', 'bulwarden' ); ?></p>
							</details>
						<?php endif; ?>
					<?php elseif ( ! $scan_running ) : ?>
						<p class="bulw-empty"><?php esc_html_e( 'This site has not been scanned yet.', 'bulwarden' ); ?></p>
					<?php endif; ?>
				</div>
			</section>

			<section class="bulw-card" id="bulw-activity" aria-labelledby="bulw-activity-title">
				<header class="bulw-card__head">
					<div class="bulw-card__heading">
						<h2 class="bulw-card__title" id="bulw-activity-title"><?php esc_html_e( 'Activity log', 'bulwarden' ); ?></h2>
						<p class="bulw-card__sub"><?php esc_html_e( 'Everything this plugin did or was asked to do on this site, kept locally.', 'bulwarden' ); ?></p>
					</div>
				</header>
				<div class="bulw-card__body bulw-card__body--flush">
					<?php $entries = Audit_Log::recent( 50 ); ?>
					<?php if ( empty( $entries ) ) : ?>
						<p class="bulw-empty bulw-empty--padded"><?php esc_html_e( 'Nothing recorded yet.', 'bulwarden' ); ?></p>
					<?php else : ?>
						<table class="bulw-activity">
							<thead>
								<tr>
									<th scope="col"><?php esc_html_e( 'When', 'bulwarden' ); ?></th>
									<th scope="col"><?php esc_html_e( 'Action', 'bulwarden' ); ?></th>
									<th scope="col"><?php esc_html_e( 'By', 'bulwarden' ); ?></th>
									<th scope="col"><?php esc_html_e( 'Details', 'bulwarden' ); ?></th>
								</tr>
							</thead>
							<tbody>
								<?php
								$action_icons = array(
									'backup'      => 'dashicons-backup',
									'restore'     => 'dashicons-image-rotate',
									'scan'        => 'dashicons-search',
									'credentials' => 'dashicons-admin-network',
									'repair'      => 'dashicons-admin-tools',
									'cron'        => 'dashicons-clock',
								);
								foreach ( $entries as $entry ) :
									$stamp  = strtotime( $entry->created_at . ' UTC' );
									$family = strtok( (string) $entry->action, '.' );
									$icon   = isset( $action_icons[ $family ] ) ? $action_icons[ $family ] : 'dashicons-marker';
									$failed = ( false !== strpos( (string) $entry->action, 'fail' ) );
									$detail = json_decode( (string) $entry->details, true );
									?>
									<tr>
										<td class="bulw-activity__when">
											<span title="<?php echo esc_attr( wp_date( get_option( 'date_format' ) . ' ' . get_option( 'time_format' ), $stamp ) ); ?>">
												<?php
												echo esc_html(
													sprintf(
														/* translators: %s: human time difference */
														__( '%s ago', 'bulwarden' ),
														human_time_diff( $stamp, $now )
													)
												);
												?>
											</span>
										</td>
										<td class="bulw-activity__action">
											<span class="dashicons <?php echo esc_attr( $icon ); ?> <?php echo $failed ? 'bulw-activity__icon--bad' : ''; ?>" aria-hidden="true"></span>
											<?php echo esc_html( Audit_Log::label( $entry->action ) ); ?>
										</td>
										<td class="bulw-activity__who"><?php echo esc_html( $entry->user_login ); ?></td>
										<td class="bulw-activity__detail">
											<?php if ( is_array( $detail ) && ! empty( $detail ) ) : ?>
												<?php foreach ( $detail as $detail_key => $detail_value ) : ?>
													<?php
													$rendered = is_scalar( $detail_value ) ? (string) $detail_value : (string) wp_json_encode( $detail_value );
													if ( strlen( $rendered ) > 120 ) {
														$rendered = substr( $rendered, 0, 117 ) . '…';
													}
													?>
													<span class="bulw-kv" title="<?php echo esc_attr( $rendered ); ?>">
														<span class="bulw-kv__key"><?php echo esc_html( str_replace( '_', ' ', (string) $detail_key ) ); ?></span>
														<span class="bulw-kv__value"><?php echo esc_html( $rendered ); ?></span>
													</span>
												<?php endforeach; ?>
											<?php else : ?>
												<span class="bulw-activity__none">—</span>
											<?php endif; ?>
										</td>
									</tr>
								<?php endforeach; ?>
							</tbody>
						</table>
					<?php endif; ?>
				</div>
			</section>
		</div>

		<div class="bulw-column bulw-column--side">

			<section class="bulw-card" id="bulw-connection" aria-labelledby="bulw-connection-title">
				<header class="bulw-card__head">
					<div class="bulw-card__heading">
						<h2 class="bulw-card__title" id="bulw-connection-title"><?php esc_html_e( 'Connection', 'bulwarden' ); ?></h2>
						<p class="bulw-card__sub"><?php esc_html_e( 'How your provider proves it is allowed to manage this site.', 'bulwarden' ); ?></p>
					</div>
				</header>
				<div class="bulw-card__body">
					<?php if ( '' !== $connect_string ) : ?>
						<div class="bulw-field bulw-field--stacked">
							<label class="bulw-field__label" for="bulw-connect-string"><?php esc_html_e( 'Connect string', 'bulwarden' ); ?></label>
							<div class="bulw-field__control">
								<div class="bulw-inputgroup">
									<input type="text" id="bulw-connect-string" class="code" readonly value="<?php echo esc_attr( $connect_string ); ?>" />
									<button type="button" class="button button-primary bulw-copy" data-bulw-copy="bulw-connect-string"
										data-label-copied="<?php esc_attr_e( 'Copied', 'bulwarden' ); ?>"><?php esc_html_e( 'Copy', 'bulwarden' ); ?></button>
								</div>
								<p class="bulw-help"><?php esc_html_e( 'Paste this one value into your provider’s “Connect a site” form and every field fills itself in.', 'bulwarden' ); ?></p>
							</div>
						</div>
					<?php endif; ?>

					<details class="bulw-disclosure">
						<summary><?php esc_html_e( 'Enter the credentials by hand instead', 'bulwarden' ); ?></summary>
						<div class="bulw-field bulw-field--stacked">
							<label class="bulw-field__label" for="bulw-api-key"><?php esc_html_e( 'API key', 'bulwarden' ); ?></label>
							<div class="bulw-field__control">
								<div class="bulw-inputgroup">
									<input type="text" id="bulw-api-key" class="code" readonly value="<?php echo esc_attr( $client['api_key'] ); ?>" />
									<button type="button" class="button bulw-copy" data-bulw-copy="bulw-api-key"
										data-label-copied="<?php esc_attr_e( 'Copied', 'bulwarden' ); ?>"><?php esc_html_e( 'Copy', 'bulwarden' ); ?></button>
								</div>
							</div>
						</div>
						<div class="bulw-field bulw-field--stacked">
							<label class="bulw-field__label" for="bulw-secret"><?php esc_html_e( 'Secret', 'bulwarden' ); ?></label>
							<div class="bulw-field__control">
								<div class="bulw-inputgroup">
									<input type="password" id="bulw-secret" class="code" readonly value="<?php echo esc_attr( $client['secret'] ); ?>" />
									<button type="button" class="button bulw-toggle" data-bulw-toggle="bulw-secret"
										data-label-show="<?php esc_attr_e( 'Show', 'bulwarden' ); ?>"
										data-label-hide="<?php esc_attr_e( 'Hide', 'bulwarden' ); ?>"><?php esc_html_e( 'Show', 'bulwarden' ); ?></button>
									<button type="button" class="button bulw-copy" data-bulw-copy="bulw-secret"
										data-label-copied="<?php esc_attr_e( 'Copied', 'bulwarden' ); ?>"><?php esc_html_e( 'Copy', 'bulwarden' ); ?></button>
								</div>
								<p class="bulw-help"><?php esc_html_e( 'Treat the secret like a password: it is what signs every request between this site and your provider.', 'bulwarden' ); ?></p>
							</div>
						</div>
					</details>

					<?php
					/*
					 * One-click sign-in. Beside the credentials because it is the same
					 * trust: the provider that holds the secret may already update and
					 * restore this site, and this decides whether it may also open
					 * wp-admin as an administrator without a password.
					 */
					?>
					<form method="post" action="<?php echo esc_url( $action_url ); ?>" class="bulw-field bulw-field--stacked" id="bulw-login-form">
						<input type="hidden" name="action" value="bulw_save_login" />
						<?php wp_nonce_field( 'bulw_save_login' ); ?>
						<label class="bulw-field__label" for="bulw-login-enabled"><?php esc_html_e( 'One-click sign-in', 'bulwarden' ); ?></label>
						<div class="bulw-field__control">
							<label>
								<input type="checkbox" id="bulw-login-enabled" name="hub_login_enabled" value="1" <?php checked( \JGMaintenance\Client\Hub_Login::is_enabled() ); ?> />
								<?php esc_html_e( 'Let your provider open this site’s admin as an administrator with one click', 'bulwarden' ); ?>
							</label>
							<p class="bulw-help"><?php esc_html_e( 'Each sign-in uses a link that works once, for one minute, and is written to the activity log below with the account it used. Untick to require a password like anyone else.', 'bulwarden' ); ?></p>
							<button type="submit" class="button"><?php esc_html_e( 'Save', 'bulwarden' ); ?></button>
						</div>
					</form>

					<?php
					/*
					 * Site activity (Support\Activity_Log): what this site records
					 * about what happens on it and hands to the provider. The owner
					 * may turn it off; the provider then sees that it is off.
					 */
					?>
					<form method="post" action="<?php echo esc_url( $action_url ); ?>" class="bulw-field bulw-field--stacked" id="bulw-activity-form">
						<input type="hidden" name="action" value="bulw_save_activity" />
						<?php wp_nonce_field( 'bulw_save_activity' ); ?>
						<label class="bulw-field__label" for="bulw-activity-enabled"><?php esc_html_e( 'Site activity', 'bulwarden' ); ?></label>
						<div class="bulw-field__control">
							<label>
								<input type="checkbox" id="bulw-activity-enabled" name="activity_log_enabled" value="1" <?php checked( (bool) \JGMaintenance\Support\Settings_Store::get( 'client.activity_log_enabled', true ) ); ?> />
								<?php esc_html_e( 'Record what happens on this site and share it with your provider', 'bulwarden' ); ?>
							</label>
							<p class="bulw-help"><?php esc_html_e( 'Sign-ins, new and deleted accounts, role and password changes, plugin, theme and WordPress updates, published and deleted content, changes to key settings and file editor saves, with the account and a shortened IP address. Passwords are never recorded, failed sign-ins are only counted, and entries are kept for 90 days. Untick to stop recording.', 'bulwarden' ); ?></p>
							<button type="submit" class="button"><?php esc_html_e( 'Save', 'bulwarden' ); ?></button>
						</div>
					</form>

					<?php
					/*
					 * Form checks (Support\Form_Check): the owner's veto over the
					 * two things the provider's form check writes — a delivery
					 * check email and test submissions. The read-only report
					 * (forms, entry counts, mail settings present) is not
					 * affected.
					 */
					?>
					<form method="post" action="<?php echo esc_url( $action_url ); ?>" class="bulw-field bulw-field--stacked" id="bulw-forms-form">
						<input type="hidden" name="action" value="bulw_save_forms" />
						<?php wp_nonce_field( 'bulw_save_forms' ); ?>
						<label class="bulw-field__label" for="bulw-forms-enabled"><?php esc_html_e( 'Form checks', 'bulwarden' ); ?></label>
						<div class="bulw-field__control">
							<label>
								<input type="checkbox" id="bulw-forms-enabled" name="form_tests_enabled" value="1" <?php checked( (bool) \JGMaintenance\Support\Settings_Store::get( 'client.form_tests_enabled', true ) ); ?> />
								<?php esc_html_e( 'Let your provider check that this site’s email and forms still work', 'bulwarden' ); ?>
							</label>
							<p class="bulw-help"><?php esc_html_e( 'Your provider can send a short check email from this site to its own address, and, for forms they have switched on, submit a test entry named “Bulwarden form check”. During a test every email the form sends goes to your provider’s check address instead of its usual recipients, and the test entry is deleted straight afterwards. Forms that take payments are never tested. Other things a form does when submitted, such as adding a contact to a mailing list, do happen. Untick to stop both; your provider still sees which forms exist and when they were last used.', 'bulwarden' ); ?></p>
							<button type="submit" class="button"><?php esc_html_e( 'Save', 'bulwarden' ); ?></button>
						</div>
					</form>

					<div class="bulw-danger">
						<p class="bulw-danger__text"><?php esc_html_e( 'Regenerating issues a new key and secret. Anyone holding the old pair — including your provider — is disconnected until you hand over the new connect string.', 'bulwarden' ); ?></p>
						<form id="bulw-regen-keys-form" method="post" action="<?php echo esc_url( $action_url ); ?>">
							<input type="hidden" name="action" value="bulw_regen_keys" />
							<?php wp_nonce_field( 'bulw_regen_keys' ); ?>
							<button type="submit" class="button button-link-delete"><?php esc_html_e( 'Regenerate credentials', 'bulwarden' ); ?></button>
						</form>
					</div>
				</div>
			</section>

			<?php
			/*
			 * The other half of "not connected yet". The connect string above is
			 * the answer for an admin whose agency asked them to install this; for
			 * one who found the plugin on their own it is a dead end — there is
			 * nobody to paste it to. This card is that person's way out, and it
			 * disappears the moment a hub has paired the site, because from then on
			 * the request belongs to their provider and the dashboard's Request help
			 * button is the route to them.
			 */
			$intro_available = \JGMaintenance\Support\Intro_Request::is_available();
			$intro_cooldown  = $intro_available ? \JGMaintenance\Support\Intro_Request::cooldown_remaining() : 0;
			if ( $intro_available ) :
				?>
				<section class="bulw-card" id="bulw-no-provider" aria-labelledby="bulw-no-provider-title">
					<header class="bulw-card__head">
						<div class="bulw-card__heading">
							<h2 class="bulw-card__title" id="bulw-no-provider-title"><?php esc_html_e( 'Rather not do it yourself?', 'bulwarden' ); ?></h2>
							<p class="bulw-card__sub"><?php esc_html_e( 'Tell Bulwarden about this site and somebody will get back to you.', 'bulwarden' ); ?></p>
						</div>
					</header>
					<div class="bulw-card__body">
						<p class="bulw-help">
							<?php esc_html_e( 'This plugin is the site half of a managed service: on its own it waits to be told what to do. If you would like somebody to look after this site for you, send us a note and we will reply by email.', 'bulwarden' ); ?>
						</p>
						<?php if ( $intro_cooldown > 0 ) : ?>
							<p class="bulw-help">
								<?php
								printf(
									/* translators: %s: human-readable time, e.g. "12 minutes". */
									esc_html__( 'Your last request is on its way. You can send another in %s.', 'bulwarden' ),
									esc_html( human_time_diff( time(), time() + $intro_cooldown ) )
								);
								?>
							</p>
						<?php else : ?>
							<form method="post" action="<?php echo esc_url( $action_url ); ?>">
								<input type="hidden" name="action" value="<?php echo esc_attr( \JGMaintenance\Admin\Connect_Notice::INTRO_ACTION ); ?>" />
								<?php wp_nonce_field( \JGMaintenance\Admin\Connect_Notice::INTRO_ACTION ); ?>
								<div class="bulw-field bulw-field--stacked">
									<label class="bulw-field__label" for="bulw-intro-email"><?php esc_html_e( 'Reply to', 'bulwarden' ); ?></label>
									<div class="bulw-field__control">
										<input type="email" id="bulw-intro-email" name="bulw_intro_email" class="regular-text"
											value="<?php echo esc_attr( wp_get_current_user()->user_email ); ?>" />
									</div>
								</div>
								<div class="bulw-field bulw-field--stacked">
									<label class="bulw-field__label" for="bulw-intro-message"><?php esc_html_e( 'Anything we should know', 'bulwarden' ); ?></label>
									<div class="bulw-field__control">
										<textarea id="bulw-intro-message" name="bulw_intro_message" rows="4" class="large-text"></textarea>
										<p class="bulw-help">
											<?php
											printf(
												/* translators: %s: this site's address. */
												esc_html__( 'We will be told this site is %s, which WordPress and PHP version it runs, and the address above. Nothing else is sent, and no key is shared.', 'bulwarden' ),
												esc_html( $site_host )
											);
											?>
										</p>
									</div>
								</div>
								<button type="submit" class="button button-primary"><?php esc_html_e( 'Ask Bulwarden', 'bulwarden' ); ?></button>
							</form>
						<?php endif; ?>
					</div>
				</section>
			<?php endif; ?>

			<?php if ( '' !== $provider || '' !== $support_email || '' !== $logo_url ) : ?>
				<section class="bulw-card" aria-labelledby="bulw-provider-title">
					<header class="bulw-card__head">
						<div class="bulw-card__heading">
							<h2 class="bulw-card__title" id="bulw-provider-title"><?php esc_html_e( 'Your provider', 'bulwarden' ); ?></h2>
							<p class="bulw-card__sub"><?php esc_html_e( 'Sent by the hub that manages this site. Read-only here.', 'bulwarden' ); ?></p>
						</div>
					</header>
					<div class="bulw-card__body bulw-provider">
						<?php if ( '' !== $logo_url ) : ?>
							<p class="bulw-provider__logo">
								<img src="<?php echo esc_url( $logo_url ); ?>" alt="<?php echo esc_attr( '' !== $provider ? $provider : __( 'Provider logo', 'bulwarden' ) ); ?>" />
							</p>
						<?php endif; ?>
						<?php if ( '' !== $provider ) : ?>
							<p class="bulw-provider__name"><?php echo esc_html( $provider ); ?></p>
						<?php endif; ?>
						<?php if ( '' !== $support_email ) : ?>
							<p class="bulw-provider__contact">
								<a href="<?php echo esc_attr( 'mailto:' . sanitize_email( $support_email ) ); ?>"><?php echo esc_html( $support_email ); ?></a>
							</p>
						<?php endif; ?>
						<?php
						/*
						 * Said here because it is otherwise unexplainable from the
						 * site: an administrator whose dashboard support card has
						 * vanished has nowhere else to learn that their provider
						 * switched it off, and would reasonably report it as a bug.
						 */
						if ( ! \JGMaintenance\Admin\Support_Card::card_enabled() ) :
							?>
							<p class="bulw-provider__contact">
								<?php esc_html_e( 'Your provider has turned off the Support widget on this site’s dashboard.', 'bulwarden' ); ?>
							</p>
						<?php endif; ?>
					</div>
				</section>
			<?php endif; ?>

			<section class="bulw-card" aria-labelledby="bulw-env-title">
				<header class="bulw-card__head">
					<div class="bulw-card__heading">
						<h2 class="bulw-card__title" id="bulw-env-title"><?php esc_html_e( 'This server', 'bulwarden' ); ?></h2>
						<p class="bulw-card__sub"><?php esc_html_e( 'What backups and scans have to work with here.', 'bulwarden' ); ?></p>
					</div>
				</header>
				<div class="bulw-card__body bulw-card__body--flush">
					<ul class="bulw-env">
						<?php foreach ( Settings::environment() as $row ) : ?>
							<li class="bulw-env__row bulw-env__row--<?php echo esc_attr( $row['state'] ); ?>">
								<span class="bulw-env__label"><?php echo esc_html( $row['label'] ); ?></span>
								<span class="bulw-env__value"><?php echo esc_html( $row['value'] ); ?></span>
								<?php if ( '' !== $row['note'] ) : ?>
									<span class="bulw-env__note"><?php echo esc_html( $row['note'] ); ?></span>
								<?php endif; ?>
							</li>
						<?php endforeach; ?>
					</ul>
				</div>
			</section>
		</div>
	</div>
</div>
