<?php
/**
 * The banner an unpaired install shows, and the form behind its second button.
 *
 * A freshly activated Bulwarden does **nothing**. It exposes the `jgm/v1` API,
 * and every route on it is refused until a hub holds this site's key; no backup
 * runs, no scan runs, nothing is watched. That is the correct behaviour — the
 * plugin is the client half of a managed service and has no opinions of its own
 * — but it is indistinguishable, from the dashboard, from a plugin that is
 * quietly working. The one screen that says otherwise is the plugin's own, and
 * an admin who installed it and moved on never opens that screen again.
 *
 * So: one notice, on every admin page, while the site is unpaired.
 *
 * **Two buttons, because there are two situations and only one of them has an
 * answer inside this plugin.** An admin whose agency asked them to install this
 * needs the connect string, which is on the settings screen. An admin who found
 * the plugin themselves has nobody to paste it to, and for them the connect
 * string is a dead end — the second button is the whole reason this class is
 * not three lines in `Settings`. See `Support\Intro_Request`.
 *
 * **And that second person is usually a customer, not a lead.** Somebody who
 * found Bulwarden in the plugin directory most often wants to run it
 * themselves, and the hub's pricing page is where they do that — but nothing
 * here ever said a hub account was something they could simply open, so the
 * only way forward looked like writing to a stranger and waiting. The trial
 * button comes first for that reason; the doorbell stays, renamed for the
 * owner who wants the work done rather than the tool.
 *
 * **Dismissal snoozes rather than silences.** Per user, in user meta, for
 * `SNOOZE_DAYS`. A permanent dismissal is the honest option for a nag about an
 * optional feature; this is not one — a site that stays unpaired is a site
 * running a plugin that does nothing, and the person who dismissed it in week
 * one is exactly the person who will not remember in month six. The snooze is
 * long enough not to be a nag and short enough to be a reminder.
 *
 * @package JGMaintenance
 */

namespace JGMaintenance\Admin;

use JGMaintenance\Support\Intro_Request;
use JGMaintenance\Support\Settings_Store;

defined( 'ABSPATH' ) || exit;

/**
 * Shows the "this site is not connected yet" banner and handles the ask form.
 */
class Connect_Notice {

	/** The admin-post action behind "Ask Bulwarden to look after this site". */
	const INTRO_ACTION = 'bulw_intro_request';

	/** Query argument carrying the outcome back to the settings screen. */
	const NOTICE_ARG = 'bulw_intro';

	/** User meta holding when this user last dismissed the banner. */
	const DISMISSED_META = 'bulw_connect_notice_snoozed';

	/** The admin-post action behind the banner's dismiss link. */
	const DISMISS_ACTION = 'bulw_dismiss_connect_notice';

	/** How long a dismissal lasts. */
	const SNOOZE_DAYS = 30;

	/**
	 * Hook the notice and its two form handlers.
	 */
	public function init() {
		add_action( 'admin_notices', array( $this, 'render' ) );
		add_action( 'admin_post_' . self::INTRO_ACTION, array( $this, 'handle_intro_request' ) );
		add_action( 'admin_post_' . self::DISMISS_ACTION, array( $this, 'handle_dismiss' ) );
		add_action( 'admin_notices', array( $this, 'render_intro_notice' ) );
	}

	/**
	 * Whether this site has been paired with a hub.
	 *
	 * Keyed on `client.hub_url`, which is the same question the settings screen
	 * asks: the hub URL is learned from the branding pushed on connect, so it
	 * is non-empty exactly when a hub has successfully talked to this site. The
	 * key and secret exist from activation and prove nothing.
	 *
	 * @return bool
	 */
	public static function is_connected() {
		return '' !== rtrim( (string) Settings_Store::get( 'client.hub_url' ), '/' );
	}

	/**
	 * Whether the banner should appear on this request.
	 *
	 * @return bool
	 */
	private function should_show() {
		if ( self::is_connected() || ! current_user_can( Settings::CAP ) ) {
			return false;
		}

		// Not on the plugin's own screen: the connect string is already the
		// first thing on it, and a banner pointing at the page you are reading
		// is noise.
		$screen = function_exists( 'get_current_screen' ) ? get_current_screen() : null;
		if ( $screen && false !== strpos( (string) $screen->id, Settings::SLUG ) ) {
			return false;
		}

		$snoozed = (int) get_user_meta( get_current_user_id(), self::DISMISSED_META, true );
		return ! $snoozed || ( time() - $snoozed ) > ( self::SNOOZE_DAYS * DAY_IN_SECONDS );
	}

	/**
	 * Print the banner.
	 */
	public function render() {
		if ( ! $this->should_show() ) {
			return;
		}

		$settings_url = Settings::page_url() . '#bulw-connection';
		$signup_url   = Intro_Request::signup_url();
		$dismiss_url  = wp_nonce_url(
			add_query_arg( 'action', self::DISMISS_ACTION, admin_url( 'admin-post.php' ) ),
			self::DISMISS_ACTION
		);
		?>
		<div class="notice notice-warning">
			<p>
				<strong><?php echo esc_html( sprintf( /* translators: %s: the plugin name. */ __( '%s is installed but not connected yet.', 'bulwarden' ), Settings::PRODUCT_NAME ) ); ?></strong>
				<?php esc_html_e( 'Until this site is paired with a maintenance hub it is not being backed up, scanned or watched — the plugin is waiting, not working.', 'bulwarden' ); ?>
			</p>
			<?php if ( '' !== $signup_url ) : ?>
				<p><?php esc_html_e( 'Installed it yourself? Start a free trial on the Bulwarden hub, then connect this site to your new account with its connect string. If a provider asked you to install it, connect it to them instead.', 'bulwarden' ); ?></p>
			<?php endif; ?>
			<p>
				<?php if ( '' !== $signup_url ) : ?>
					<a class="button button-primary" href="<?php echo esc_url( $signup_url ); ?>" target="_blank" rel="noopener noreferrer">
						<?php esc_html_e( 'Start a free trial', 'bulwarden' ); ?>
						<span class="screen-reader-text"><?php esc_html_e( '(opens in a new tab)', 'bulwarden' ); ?></span>
					</a>
				<?php endif; ?>
				<a class="button<?php echo '' === $signup_url ? ' button-primary' : ''; ?>" href="<?php echo esc_url( $settings_url ); ?>"><?php esc_html_e( 'Connect this site', 'bulwarden' ); ?></a>
				<?php if ( Intro_Request::is_available() ) : ?>
					<a class="button" href="<?php echo esc_url( Settings::page_url() . '#bulw-no-provider' ); ?>"><?php esc_html_e( 'Have someone look after it for me', 'bulwarden' ); ?></a>
				<?php endif; ?>
				<a class="bulw-notice__dismiss" href="<?php echo esc_url( $dismiss_url ); ?>">
				<?php
					printf(
						/* translators: %d: number of days the reminder is hidden for. */
						esc_html( _n( 'Remind me in %d day', 'Remind me in %d days', self::SNOOZE_DAYS, 'bulwarden' ) ),
						(int) self::SNOOZE_DAYS
					);
				?>
				</a>
			</p>
		</div>
		<?php
	}

	/**
	 * Snooze the banner for the user who clicked.
	 *
	 * Per user rather than per site: two administrators of the same site are two
	 * people who each have to decide to ignore this.
	 */
	public function handle_dismiss() {
		if ( ! current_user_can( Settings::CAP ) ) {
			wp_die( esc_html__( 'You are not allowed to do that.', 'bulwarden' ), '', array( 'response' => 403 ) );
		}
		check_admin_referer( self::DISMISS_ACTION );

		update_user_meta( get_current_user_id(), self::DISMISSED_META, time() );
		wp_safe_redirect( wp_get_referer() ? wp_get_referer() : admin_url() );
		exit;
	}

	/**
	 * Handle the "ask Bulwarden" form on the settings screen.
	 */
	public function handle_intro_request() {
		if ( ! current_user_can( Settings::CAP ) ) {
			wp_die( esc_html__( 'You are not allowed to do that.', 'bulwarden' ), '', array( 'response' => 403 ) );
		}
		check_admin_referer( self::INTRO_ACTION );

		$message = isset( $_POST['bulw_intro_message'] )
			? sanitize_textarea_field( wp_unslash( $_POST['bulw_intro_message'] ) )
			: '';
		$email   = isset( $_POST['bulw_intro_email'] )
			? sanitize_email( wp_unslash( $_POST['bulw_intro_email'] ) )
			: '';

		$result = Intro_Request::send( $message, $email );

		$redirect = add_query_arg(
			self::NOTICE_ARG,
			is_wp_error( $result ) ? 'error' : 'sent',
			Settings::page_url()
		);
		if ( is_wp_error( $result ) ) {
			$redirect = add_query_arg( 'bulw_intro_error', rawurlencode( $result->get_error_message() ), $redirect );
		}
		wp_safe_redirect( $redirect );
		exit;
	}

	/**
	 * Show the outcome of an "ask Bulwarden" submission.
	 */
	public function render_intro_notice() {
		// phpcs:disable WordPress.Security.NonceVerification.Recommended -- read-only display of a redirect flag; nothing is changed here.
		if ( empty( $_GET[ self::NOTICE_ARG ] ) ) {
			return;
		}
		$state = sanitize_key( wp_unslash( $_GET[ self::NOTICE_ARG ] ) );

		if ( 'sent' === $state ) {
			printf(
				'<div class="notice notice-success is-dismissible"><p>%s</p></div>',
				esc_html__( 'Thank you — your request has reached Bulwarden. Somebody will email you back. Nothing about this site has been shared beyond what the form showed you.', 'bulwarden' )
			);
			return;
		}

		$detail = isset( $_GET['bulw_intro_error'] )
			? sanitize_text_field( wp_unslash( $_GET['bulw_intro_error'] ) )
			: __( 'The request could not be sent.', 'bulwarden' );
		printf(
			'<div class="notice notice-error is-dismissible"><p>%s</p></div>',
			esc_html( $detail )
		);
		// phpcs:enable WordPress.Security.NonceVerification.Recommended
	}
}
