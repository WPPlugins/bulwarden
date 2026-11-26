<?php
/**
 * Dashboard support card. Expects $branding (Hub_Branding::get() shape) plus
 * the "Request help" button's state from Support_Card::render().
 *
 * @package JGMaintenance
 * @var array  $branding
 * @var bool   $help_available Whether the "Request help" button should show at
 *                            all: the site is connected to a hub AND the agency
 *                            has not switched the button off.
 * @var bool   $show_contact   Whether the agency wants the mailto: button.
 *                            The phone number, where one is set, is always shown
 *                            as text: it is a fact about who maintains the site,
 *                            not a button the agency chose to offer.
 * @var int    $help_cooldown  Seconds until another request may be sent.
 * @var string $help_action    admin-post action name for the request form.
 * @var bool   $unpaired       Whether this site has no hub at all, in which case
 *                            it has no provider and the card must not name one.
 * @var bool   $can_connect    Whether the reader may open the plugin's settings.
 * @var string $connect_url    Where the connect string lives.
 */

defined( 'ABSPATH' ) || exit;

// phpcs:disable WordPress.NamingConventions.PrefixAllGlobals.NonPrefixedVariableFound -- this is a view template `require`d from Support_Card::render(); every variable below is local to that call, not a real global, but the sniff can't see the call site.

$agency_name   = isset( $branding['agency_name'] ) ? trim( (string) $branding['agency_name'] ) : '';
$support_email = isset( $branding['support_email'] ) ? trim( (string) $branding['support_email'] ) : '';
$support_phone = isset( $branding['support_phone'] ) ? trim( (string) $branding['support_phone'] ) : '';
$logo_url      = isset( $branding['logo_url'] ) ? $branding['logo_url'] : '';
$provider      = $agency_name ? $agency_name : \JGMaintenance\Admin\Settings::PRODUCT_NAME;

// The mailto: button needs an address to point at *and* the agency's blessing.
// The address itself is still shown as text below either way — the card's first
// job is saying who maintains the site, which is true regardless of which
// buttons the agency wants on it.
$contact_button = $support_email && ! empty( $show_contact );
?>
<div class="bulw-support-card">
	<?php if ( $logo_url ) : ?>
		<p class="bulw-support-logo">
			<img src="<?php echo esc_url( $logo_url ); ?>" alt="<?php echo esc_attr( $provider ); ?>" />
		</p>
	<?php endif; ?>

	<p class="bulw-support-intro">
		<?php
		if ( ! empty( $unpaired ) ) {
			// Nobody has agreed to maintain this site, so the card must not say
			// anyone has. The product name is the fallback for a *paired* site
			// whose agency set no name, and printing it here told every fresh
			// install that Bulwarden was already looking after it.
			esc_html_e( 'This site is not connected to a maintenance provider yet, so nothing is being backed up, scanned or watched.', 'bulwarden' );
		} else {
			echo esc_html(
				sprintf(
					/* translators: %s: the agency / provider name */
					__( 'This site is maintained by %s.', 'bulwarden' ),
					$provider
				)
			);
		}
		?>
	</p>

	<?php if ( ! empty( $unpaired ) ) : ?>
		<p class="bulw-support-detail">
			<?php if ( ! empty( $can_connect ) ) : ?>
				<?php $signup_url = \JGMaintenance\Support\Intro_Request::signup_url(); ?>
				<?php if ( '' !== $signup_url ) : ?>
					<a class="button button-primary" href="<?php echo esc_url( $signup_url ); ?>" target="_blank" rel="noopener noreferrer">
						<?php esc_html_e( 'Start a free trial', 'bulwarden' ); ?>
						<span class="screen-reader-text"><?php esc_html_e( '(opens in a new tab)', 'bulwarden' ); ?></span>
					</a>
				<?php endif; ?>
				<a class="button<?php echo '' === $signup_url ? ' button-primary' : ''; ?>" href="<?php echo esc_url( $connect_url ); ?>"><?php esc_html_e( 'Connect this site', 'bulwarden' ); ?></a>
			<?php else : ?>
				<?php esc_html_e( 'Ask whoever administers this site to finish connecting it.', 'bulwarden' ); ?>
			<?php endif; ?>
		</p>
	<?php endif; ?>

	<?php if ( $contact_button || $help_available ) : ?>
		<p class="bulw-support-actions">
			<?php if ( $contact_button ) : ?>
				<a class="button button-primary" href="<?php echo esc_attr( 'mailto:' . sanitize_email( $support_email ) ); ?>">
					<?php esc_html_e( 'Contact support', 'bulwarden' ); ?>
				</a>
			<?php endif; ?>

			<?php
			/*
			 * "Request help" next to "Contact support", not instead of it. The
			 * mailto: link opens the site owner's own mail client and reaches
			 * one person; this button reaches the agency's whole team through
			 * the hub, already attached to this site. Which one is right
			 * depends on whether they have something to write, so both are here.
			 *
			 * Hidden entirely when the site has no hub — a button whose only
			 * possible outcome is an error teaches people the plugin is broken —
			 * and when the agency has switched it off in their own settings.
			 */
			?>
			<?php if ( $help_available ) : ?>
				<form class="bulw-help-form" method="post" action="<?php echo esc_url( admin_url( 'admin-post.php' ) ); ?>">
					<?php wp_nonce_field( $help_action ); ?>
					<input type="hidden" name="action" value="<?php echo esc_attr( $help_action ); ?>" />
					<label class="screen-reader-text" for="bulw-help-message">
						<?php esc_html_e( 'What do you need help with? (optional)', 'bulwarden' ); ?>
					</label>
					<textarea
						id="bulw-help-message"
						name="bulw_help_message"
						class="bulw-help-message"
						rows="2"
						maxlength="2000"
						placeholder="<?php esc_attr_e( 'Optional: what is going wrong?', 'bulwarden' ); ?>"></textarea>
					<button type="submit" class="button bulw-request-help"<?php echo $help_cooldown ? ' disabled="disabled"' : ''; ?>>
						<?php esc_html_e( 'Request help', 'bulwarden' ); ?>
					</button>
					<?php if ( $help_cooldown ) : ?>
						<span class="bulw-support-detail">
							<?php
							echo esc_html(
								sprintf(
									/* translators: %d: number of minutes. */
									_n(
										'A request was just sent — you can send another in %d minute.',
										'A request was just sent — you can send another in %d minutes.',
										(int) ceil( $help_cooldown / 60 ),
										'bulwarden'
									),
									(int) ceil( $help_cooldown / 60 )
								)
							);
							?>
						</span>
					<?php endif; ?>
				</form>
			<?php endif; ?>
		</p>
	<?php endif; ?>

	<?php if ( $support_email ) : ?>
		<p class="bulw-support-detail">
			<?php esc_html_e( 'Email:', 'bulwarden' ); ?>
			<a href="<?php echo esc_attr( 'mailto:' . sanitize_email( $support_email ) ); ?>"><?php echo esc_html( $support_email ); ?></a>
		</p>
	<?php endif; ?>

	<?php
	/*
	 * Shown only when the provider set one. A telephone line is the fastest
	 * route to a person for the site owner who has just found something
	 * broken, and it is the one contact detail that works when their mail
	 * client does not. `tel:` because half the people reading a WordPress
	 * dashboard are doing it on a phone.
	 */
	?>
	<?php if ( $support_phone ) : ?>
		<p class="bulw-support-detail">
			<?php esc_html_e( 'Phone:', 'bulwarden' ); ?>
			<a href="<?php echo esc_attr( 'tel:' . preg_replace( '/[^0-9+]/', '', $support_phone ) ); ?>"><?php echo esc_html( $support_phone ); ?></a>
		</p>
	<?php endif; ?>

	<?php
	/*
	 * Only for a site that *has* a provider. "Check back soon" on an unpaired
	 * install promises somebody is coming who has not been asked yet — the two
	 * sentences above already say what is true there.
	 */
	?>
	<?php if ( empty( $unpaired ) && ! $support_email && ! $support_phone && ! $help_available ) : ?>
		<p class="bulw-support-detail">
			<?php esc_html_e( 'Support contact details have not been set up yet. Check back soon.', 'bulwarden' ); ?>
		</p>
	<?php endif; ?>
</div>

