<?php
/**
 * Dashboard support card. Expects $branding (Hub_Branding::get() shape).
 *
 * @package JGMaintenance
 * @var array $branding
 */

defined( 'ABSPATH' ) || exit;

// phpcs:disable WordPress.NamingConventions.PrefixAllGlobals.NonPrefixedVariableFound -- this is a view template `require`d from Support_Card::render(); every variable below is local to that call, not a real global, but the sniff can't see the call site.

$agency_name   = isset( $branding['agency_name'] ) ? trim( (string) $branding['agency_name'] ) : '';
$support_email = isset( $branding['support_email'] ) ? trim( (string) $branding['support_email'] ) : '';
$logo_url      = isset( $branding['logo_url'] ) ? $branding['logo_url'] : '';
$provider      = $agency_name ? $agency_name : \JGMaintenance\Admin\Settings::PRODUCT_NAME;
?>
<div class="bulw-support-card">
	<?php if ( $logo_url ) : ?>
		<p class="bulw-support-logo">
			<img src="<?php echo esc_url( $logo_url ); ?>" alt="<?php echo esc_attr( $provider ); ?>" />
		</p>
	<?php endif; ?>

	<p class="bulw-support-intro">
		<?php
		echo esc_html(
			sprintf(
				/* translators: %s: the agency / provider name */
				__( 'This site is maintained by %s.', 'bulwarden' ),
				$provider
			)
		);
		?>
	</p>

	<?php if ( $support_email ) : ?>
		<p class="bulw-support-actions">
			<a class="button button-primary" href="<?php echo esc_attr( 'mailto:' . sanitize_email( $support_email ) ); ?>">
				<?php esc_html_e( 'Contact support', 'bulwarden' ); ?>
			</a>
		</p>
		<p class="bulw-support-detail">
			<?php esc_html_e( 'Email:', 'bulwarden' ); ?>
			<a href="<?php echo esc_attr( 'mailto:' . sanitize_email( $support_email ) ); ?>"><?php echo esc_html( $support_email ); ?></a>
		</p>
	<?php else : ?>
		<p class="bulw-support-detail">
			<?php esc_html_e( 'Support contact details have not been set up yet. Check back soon.', 'bulwarden' ); ?>
		</p>
	<?php endif; ?>
</div>

