/**
 * Dashboard support card: confirm before a help request goes out.
 *
 * The button notifies every member of the agency that maintains this site, so
 * it asks first — an accidental click costs somebody else's attention, not the
 * clicker's. The prompt text comes from PHP (`bulwSupportCard.confirmHelp`) so
 * it carries the provider's name and is translatable; this file holds no user-
 * facing strings of its own.
 *
 * Kept as a file rather than an inline handler because wordpress.org rejects
 * `on*=` attributes and inline <script> in plugin output. Without JavaScript the
 * form still posts and the request is still sent — the confirmation is the only
 * thing lost, which is the right way round.
 *
 * @package JGMaintenance
 */
(function () {
	'use strict';

	document.addEventListener( 'submit', function ( event ) {
		var form = event.target;
		if ( ! form || ! form.classList || ! form.classList.contains( 'bulw-help-form' ) ) {
			return;
		}

		var prompt = ( window.bulwSupportCard && window.bulwSupportCard.confirmHelp ) || '';
		if ( prompt && ! window.confirm( prompt ) ) {
			event.preventDefault();
			return;
		}

		// Disable on the way out: the request takes a round trip to the hub, and
		// a second click during it is how one problem becomes three tickets.
		var button = form.querySelector( 'button[type=submit]' );
		if ( button ) {
			button.disabled = true;
		}
	} );
})();
