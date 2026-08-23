/**
 * Bulwarden settings screen.
 *
 * Enqueued by JGMaintenance\Admin\Settings::enqueue_assets(), which passes the
 * PHP-side values in through wp_localize_script() as `bulwSettings`. Vanilla
 * JS on purpose: the plugin has no build step.
 */
( function () {
	'use strict';

	var config = window.bulwSettings || {};
	var i18n = config.i18n || {};

	/**
	 * Whether the visitor has typed into anything on this screen. A backup that
	 * finishes while the page is open leaves the summary above it stale, and the
	 * honest fix is a reload — but not one that throws away a half-typed
	 * passphrase or a list of exclusions being edited.
	 *
	 * @type {boolean}
	 */
	var formTouched = false;

	document.addEventListener( 'input', function () {
		formTouched = true;
	} );

	/**
	 * Ask before submitting a form that throws work away.
	 *
	 * @param {string} id      Form element id.
	 * @param {string} message Confirmation prompt.
	 */
	function confirmBeforeSubmit( id, message ) {
		var form = document.getElementById( id );
		if ( ! form || ! message ) {
			return;
		}
		form.addEventListener( 'submit', function ( event ) {
			if ( ! window.confirm( message ) ) {
				event.preventDefault();
			}
		} );
	}

	/* --- Backup exclusion rows -------------------------------------------- */

	function initExcludeRows() {
		var rows = document.getElementById( 'bulw-exclude-rows' );
		var addBtn = document.getElementById( 'bulw-exclude-add' );
		if ( ! rows || ! addBtn ) {
			return;
		}

		addBtn.addEventListener( 'click', function () {
			var row = document.createElement( 'div' );
			row.className = 'bulw-exclude-row';

			var input = document.createElement( 'input' );
			input.type = 'text';
			input.name = 'backup_exclude_paths[]';
			input.className = 'code';
			input.placeholder = 'wp-content/updraft';
			input.setAttribute( 'aria-label', i18n.excludeLabel || '' );
			row.appendChild( input );

			var remove = document.createElement( 'button' );
			remove.type = 'button';
			remove.className = 'bulw-exclude-remove';
			remove.setAttribute( 'aria-label', i18n.removeRow || '' );

			var icon = document.createElement( 'span' );
			icon.className = 'dashicons dashicons-no-alt';
			icon.setAttribute( 'aria-hidden', 'true' );
			remove.appendChild( icon );
			row.appendChild( remove );

			rows.appendChild( row );
			input.focus();
		} );

		rows.addEventListener( 'click', function ( event ) {
			// The click usually lands on the dashicon inside the button, not the
			// button itself.
			var button = event.target.closest ? event.target.closest( '.bulw-exclude-remove' ) : null;
			if ( ! button ) {
				return;
			}
			var row = button.closest( '.bulw-exclude-row' );
			if ( row ) {
				row.remove();
				formTouched = true;
			}
		} );
	}

	/* --- Copy to clipboard -------------------------------------------------- */

	function initCopyButtons() {
		var buttons = document.querySelectorAll( '[data-bulw-copy]' );

		Array.prototype.forEach.call( buttons, function ( btn ) {
			var target = document.getElementById( btn.getAttribute( 'data-bulw-copy' ) );
			if ( ! target ) {
				return;
			}

			target.addEventListener( 'focus', function () {
				target.select();
			} );

			btn.addEventListener( 'click', function () {
				var wasHidden = 'password' === target.type;

				// execCommand( 'copy' ) can only copy a visible selection, and the
				// secret field is a password input until someone reveals it.
				if ( wasHidden ) {
					target.type = 'text';
				}
				target.select();

				var done = function () {
					if ( wasHidden ) {
						target.type = 'password';
					}
					var label = btn.textContent;
					btn.textContent = btn.getAttribute( 'data-label-copied' ) || label;
					window.setTimeout( function () {
						btn.textContent = label;
					}, 1500 );
				};

				if ( navigator.clipboard && navigator.clipboard.writeText ) {
					navigator.clipboard.writeText( target.value ).then( done, function () {
						document.execCommand( 'copy' );
						done();
					} );
				} else {
					document.execCommand( 'copy' );
					done();
				}
			} );
		} );
	}

	/* --- Show / hide a password field --------------------------------------- */

	function initToggleButtons() {
		var buttons = document.querySelectorAll( '[data-bulw-toggle]' );

		Array.prototype.forEach.call( buttons, function ( btn ) {
			var target = document.getElementById( btn.getAttribute( 'data-bulw-toggle' ) );
			if ( ! target ) {
				return;
			}

			btn.addEventListener( 'click', function () {
				var reveal = 'password' === target.type;
				target.type = reveal ? 'text' : 'password';
				btn.textContent = reveal
					? ( btn.getAttribute( 'data-label-hide' ) || btn.textContent )
					: ( btn.getAttribute( 'data-label-show' ) || btn.textContent );
				btn.setAttribute( 'aria-pressed', reveal ? 'true' : 'false' );
			} );
		} );
	}

	/* --- Live backup status ------------------------------------------------ */

	var PHASE_ORDER = [ 'dumping_database', 'archiving_files', 'encrypting', 'uploading' ];
	var TERMINAL_STEPS = [ 'done', 'failed', 'cancelled' ];

	function humanSize( bytes ) {
		bytes = Number( bytes ) || 0;
		if ( bytes <= 0 ) {
			return '0 B';
		}
		var units = [ 'B', 'KB', 'MB', 'GB', 'TB' ];
		var i = Math.min( units.length - 1, Math.floor( Math.log( bytes ) / Math.log( 1024 ) ) );
		return ( bytes / Math.pow( 1024, i ) ).toFixed( 0 === i ? 0 : 1 ) + ' ' + units[ i ];
	}

	function initBackupStatus() {
		var root = document.getElementById( 'bulw-backup-status' );
		if ( ! root ) {
			return;
		}

		var stepLabels = config.stepLabels || {};
		var stepEl = document.getElementById( 'bulw-backup-status-step' );
		var detailEl = document.getElementById( 'bulw-backup-status-detail' );
		var barWrap = document.getElementById( 'bulw-backup-status-bar-wrap' );
		var bar = document.getElementById( 'bulw-backup-status-bar' );
		var phaseEls = document.querySelectorAll( '#bulw-backup-phases .bulw-phase' );
		var logLines = document.getElementById( 'bulw-backup-log-lines' );
		var backupBtn = document.getElementById( 'bulw-backup-now-submit' );
		var cancelForm = document.getElementById( 'bulw-backup-cancel-form' );

		/**
		 * Which tone the panel should carry for a step.
		 *
		 * @param {string} step Step slug.
		 * @return {string} Tone modifier.
		 */
		function toneFor( step ) {
			if ( 'failed' === step ) {
				return 'bad';
			}
			if ( 'cancelled' === step ) {
				return 'warn';
			}
			if ( 'done' === step ) {
				return 'ok';
			}
			return 'busy';
		}

		/**
		 * The line beside the step name: what the run is chewing through right
		 * now, or why it stopped.
		 *
		 * @param {Object} status Status payload.
		 * @return {string} Detail text.
		 */
		function detailFor( status ) {
			if ( 'failed' === status.step || 'cancelled' === status.step ) {
				return status.error || '';
			}
			if ( 'dumping_database' === status.step || 'archiving_files' === status.step ) {
				return humanSize( status.bytes_done );
			}
			if ( 'encrypting' === status.step || 'uploading' === status.step || 'done' === status.step ) {
				var text = humanSize( status.bytes_done ) +
					( status.bytes_total ? ' / ' + humanSize( status.bytes_total ) : '' );
				if ( 'uploading' === status.step && status.speed_bps ) {
					text += '  ·  ' + humanSize( status.speed_bps ) + '/s';
				}
				return text;
			}
			return '';
		}

		function renderPhases( step ) {
			var index = PHASE_ORDER.indexOf( step );
			var finished = 'done' === step;

			Array.prototype.forEach.call( phaseEls, function ( el, i ) {
				el.classList.remove( 'is-done', 'is-current' );
				if ( finished || ( -1 !== index && i < index ) ) {
					el.classList.add( 'is-done' );
				} else if ( -1 !== index && i === index ) {
					el.classList.add( 'is-current' );
				}
			} );
		}

		// Returns whether the backup is still active, so the caller knows
		// whether to keep polling.
		function render( status ) {
			if ( ! status ) {
				root.classList.add( 'is-hidden' );
				return false;
			}
			root.classList.remove( 'is-hidden' );
			root.classList.remove( 'bulw-run--busy', 'bulw-run--ok', 'bulw-run--warn', 'bulw-run--bad' );
			root.classList.add( 'bulw-run--' + toneFor( status.step ) );

			stepEl.textContent = stepLabels[ status.step ] || status.step;
			detailEl.textContent = detailFor( status );
			renderPhases( status.step );

			var showBar = ( 'encrypting' === status.step || 'uploading' === status.step ) && status.bytes_total > 0;
			barWrap.classList.toggle( 'is-visible', showBar );
			if ( showBar ) {
				bar.style.width = Math.min( 100, Math.round( ( status.bytes_done / status.bytes_total ) * 100 ) ) + '%';
			}

			if ( logLines && status.log && status.log.join ) {
				logLines.textContent = status.log.join( '\n' );
			}

			var active = -1 === TERMINAL_STEPS.indexOf( status.step );
			if ( backupBtn ) {
				backupBtn.disabled = active;
			}
			if ( cancelForm ) {
				cancelForm.classList.toggle( 'is-hidden', ! active );
			}
			return active;
		}

		var timer = null;

		function stopPolling() {
			if ( timer ) {
				window.clearInterval( timer );
				timer = null;
			}
		}

		/**
		 * A run that ends while this page is open leaves everything above the
		 * panel — the tiles, the "last successful backup" line — describing the
		 * previous state. Reload to make the whole screen agree again, unless
		 * that would discard something being typed.
		 */
		function settleAfterRun() {
			if ( ! formTouched ) {
				// Drop the notice that started this run on the way back, so
				// "Backup started" isn't still on screen after it finished.
				try {
					var url = new window.URL( window.location.href );
					url.searchParams.delete( 'bulw_notice' );
					window.location.replace( url.toString() );
				} catch ( e ) {
					window.location.reload();
				}
				return;
			}
			if ( ! i18n.finishedReload || document.getElementById( 'bulw-backup-settled' ) ) {
				return;
			}
			var note = document.createElement( 'p' );
			note.id = 'bulw-backup-settled';
			note.className = 'bulw-help';
			note.textContent = i18n.finishedReload;
			root.appendChild( note );
		}

		function poll() {
			var url = config.ajaxUrl + '?action=bulw_backup_status&_wpnonce=' + encodeURIComponent( config.statusNonce );
			window.fetch( url, { credentials: 'same-origin' } )
				.then( function ( r ) {
					return r.json();
				} )
				.then( function ( json ) {
					var active = render( json && json.success ? json.data : null );
					if ( ! active ) {
						stopPolling();
						settleAfterRun();
					}
				} )
				.catch( function () {} );
		}

		if ( config.backupRunning ) {
			poll();
			timer = window.setInterval( poll, 3000 );
		}
	}

	/* --- Boot -------------------------------------------------------------- */

	initExcludeRows();
	initCopyButtons();
	initToggleButtons();
	initBackupStatus();
	confirmBeforeSubmit( 'bulw-backup-cancel-form', i18n.confirmCancelBackup );
	confirmBeforeSubmit( 'bulw-regen-keys-form', i18n.confirmRegenerate );
} )();
