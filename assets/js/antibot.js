/**
 * Oli Security anti-bot: renders the provider widget in each protected form and keeps
 * the hidden fields up to date. No dependency; configuration in window.olisecAntibot.
 */
( function () {
	'use strict';

	var config = window.olisecAntibot || {};
	var mode = config.mode || 'basic';
	var V3_REFRESH_MS = 90000;
	var RESET_AFTER_SUBMIT_MS = 2500;
	var TTL_CHECK_MS = 300000;
	var providerReady = false;

	function each( list, fn ) {
		Array.prototype.forEach.call( list || [], fn );
	}

	function field( box, name ) {
		return box.querySelector( 'input[name="' + name + '"]' );
	}

	function setToken( box, token ) {
		var input = field( box, config.tokenField );
		if ( input ) {
			input.value = token || '';
		}
	}

	function hasToken( box ) {
		var input = field( box, config.tokenField );
		return !! ( input && input.value );
	}

	function tokenAge( box ) {
		var input = field( box, config.tsField );
		if ( ! input || ! input.value ) {
			return Infinity;
		}
		var issued = parseInt( input.value.split( '.' )[ 0 ], 10 );
		return issued ? Date.now() / 1000 - issued : Infinity;
	}

	/*
	 * Time token (single-use): a cached page carries an old one, and a used one must be replaced
	 * after each submission. Ask the site for a fresh one. With force, replace it whatever its age.
	 */
	function refreshBasicToken( box, force ) {
		if ( ! config.refreshUrl || ! window.fetch || ! field( box, config.tsField ) ) {
			return;
		}
		if ( ! force && tokenAge( box ) < ( config.refreshAfter || 600 ) ) {
			return;
		}
		var url = config.refreshUrl + ( config.refreshUrl.indexOf( '?' ) === -1 ? '?' : '&' ) + 'form=' + encodeURIComponent( box.getAttribute( 'data-olisec-ab-form' ) );
		window.fetch( url, { credentials: 'same-origin', cache: 'no-store' } )
			.then( function ( response ) {
				return response.ok ? response.json() : null;
			} )
			.then( function ( data ) {
				var input = field( box, config.tsField );
				if ( data && data.token && input ) {
					input.value = data.token;
				}
			} )
			.catch( function () {} );
	}

	function renderWidget( box ) {
		if ( box.getAttribute( 'data-olisec-ab-rendered' ) ) {
			return;
		}
		var form = box.getAttribute( 'data-olisec-ab-form' ) || 'form';
		var target = box.querySelector( '.olisec-ab-widget' );

		if ( mode === 'turnstile' ) {
			if ( ! window.turnstile || ! target ) {
				return;
			}
			box.setAttribute( 'data-olisec-ab-rendered', '1' );
			box.olisecWidget = window.turnstile.render( target, {
				sitekey: config.siteKey,
				action: form,
				theme: config.theme || 'auto',
				language: config.language || 'auto',
				'response-field': false,
				callback: function ( token ) {
					setToken( box, token );
				},
				'expired-callback': function () {
					setToken( box, '' );
				},
				'error-callback': function () {
					setToken( box, '' );
				},
			} );
			return;
		}

		if ( mode === 'recaptcha_v2' ) {
			if ( ! window.grecaptcha || ! window.grecaptcha.render || ! target ) {
				return;
			}
			box.setAttribute( 'data-olisec-ab-rendered', '1' );
			box.olisecWidget = window.grecaptcha.render( target, {
				sitekey: config.siteKey,
				theme: config.theme === 'dark' ? 'dark' : 'light',
				callback: function ( token ) {
					setToken( box, token );
				},
				'expired-callback': function () {
					setToken( box, '' );
				},
			} );
			return;
		}

		if ( mode === 'recaptcha_v3' ) {
			if ( ! window.grecaptcha || ! window.grecaptcha.execute ) {
				return;
			}
			box.setAttribute( 'data-olisec-ab-rendered', '1' );
			var run = function () {
				window.grecaptcha.ready( function () {
					window.grecaptcha.execute( config.siteKey, { action: form } ).then( function ( token ) {
						setToken( box, token );
					} );
				} );
			};
			run();
			box.olisecTimer = window.setInterval( run, V3_REFRESH_MS );
		}
	}

	/* Tokens are single-use: after a submission, get new ones for a possible retry. */
	function resetWidget( box ) {
		setToken( box, '' );
		refreshBasicToken( box, true );
		if ( mode === 'turnstile' && window.turnstile && box.olisecWidget !== undefined ) {
			try {
				window.turnstile.reset( box.olisecWidget );
			} catch ( e ) {}
		} else if ( mode === 'recaptcha_v2' && window.grecaptcha && box.olisecWidget !== undefined ) {
			try {
				window.grecaptcha.reset( box.olisecWidget );
			} catch ( e ) {}
		} else if ( mode === 'recaptcha_v3' && window.grecaptcha ) {
			window.grecaptcha.execute( config.siteKey, { action: box.getAttribute( 'data-olisec-ab-form' ) || 'form' } ).then( function ( token ) {
				setToken( box, token );
			} );
		}
	}

	function bindForm( box ) {
		var formEl = box.closest ? box.closest( 'form' ) : null;
		if ( ! formEl || formEl.olisecBound ) {
			return;
		}
		formEl.olisecBound = true;
		// Capture phase: runs before the form plugin's own submit handler.
		formEl.addEventListener(
			'submit',
			function ( event ) {
				var current = formEl.querySelector( '.olisec-ab' );
				if ( ! current ) {
					return;
				}
				if ( mode !== 'basic' && ! hasToken( current ) ) {
					event.preventDefault();
					event.stopImmediatePropagation();
					showNotice( current, config.messages && config.messages.pending );
					return;
				}
				window.setTimeout( function () {
					resetWidget( current );
				}, RESET_AFTER_SUBMIT_MS );
			},
			true
		);
	}

	function showNotice( box, text ) {
		if ( ! text ) {
			return;
		}
		var note = box.querySelector( '.olisec-ab-notice' );
		if ( ! note ) {
			note = document.createElement( 'p' );
			note.className = 'olisec-ab-notice';
			note.setAttribute( 'role', 'alert' );
			box.appendChild( note );
		}
		note.textContent = text;
	}

	function setup( box ) {
		bindForm( box );
		if ( ! box.getAttribute( 'data-olisec-ab-refreshed' ) ) {
			box.setAttribute( 'data-olisec-ab-refreshed', '1' );
			refreshBasicToken( box, false );
		}
		if ( mode === 'basic' ) {
			return;
		}
		if ( providerReady ) {
			renderWidget( box );
		}
	}

	function scan() {
		insertBlockCheckout();
		each( document.querySelectorAll( '.olisec-ab' ), setup );
	}

	/* ---- WooCommerce block checkout: no PHP hook renders the fields there. ---- */

	function buildBox( spec ) {
		var box = document.createElement( 'div' );
		box.className = 'olisec-ab';
		box.setAttribute( 'data-olisec-ab-form', spec.form );
		box.setAttribute( 'data-olisec-ab-store', '1' );
		var hp = document.createElement( 'input' );
		hp.type = 'text';
		hp.name = config.hpField;
		hp.tabIndex = -1;
		hp.autocomplete = 'off';
		var hpWrap = document.createElement( 'div' );
		hpWrap.className = 'olisec-ab-hp';
		hpWrap.setAttribute( 'aria-hidden', 'true' );
		hpWrap.appendChild( hp );
		box.appendChild( hpWrap );
		var ts = document.createElement( 'input' );
		ts.type = 'hidden';
		ts.name = config.tsField;
		ts.value = spec.ts || '';
		box.appendChild( ts );
		if ( mode !== 'basic' ) {
			var token = document.createElement( 'input' );
			token.type = 'hidden';
			token.name = config.tokenField;
			box.appendChild( token );
			if ( mode !== 'recaptcha_v3' ) {
				var widget = document.createElement( 'div' );
				widget.className = 'olisec-ab-widget';
				box.appendChild( widget );
			}
		}
		return box;
	}

	function insertBlockCheckout() {
		each( config.blockForms, function ( spec ) {
			if ( document.querySelector( '.olisec-ab[data-olisec-ab-store="1"]' ) ) {
				return;
			}
			var anchor = document.querySelector( spec.anchor );
			if ( ! anchor || ! anchor.parentNode ) {
				return;
			}
			anchor.parentNode.insertBefore( buildBox( spec ), anchor );
		} );
	}

	function storeBox() {
		return document.querySelector( '.olisec-ab[data-olisec-ab-store="1"]' );
	}

	function isCheckoutPost( options ) {
		var method = ( options.method || 'GET' ).toUpperCase();
		var target = String( options.path || options.url || '' );
		return method === 'POST' && /\/wc\/store(\/v\d+)?\/checkout(\?|$)/.test( target );
	}

	function bindStoreApi() {
		if ( ! config.blockForms || ! config.blockForms.length || ! window.wp || ! window.wp.apiFetch || ! window.wp.apiFetch.use ) {
			return;
		}
		window.wp.apiFetch.use( function ( options, next ) {
			var box = storeBox();
			if ( ! box || ! isCheckoutPost( options ) ) {
				return next( options );
			}
			var data = options.data && typeof options.data === 'object' ? options.data : {};
			var extensions = data.extensions && typeof data.extensions === 'object' ? data.extensions : {};
			var hp = field( box, config.hpField );
			var ts = field( box, config.tsField );
			extensions[ config.namespace ] = {
				token: ( field( box, config.tokenField ) || {} ).value || '',
				ts: ts ? ts.value : '',
				hp: hp ? hp.value : '',
			};
			data.extensions = extensions;
			options.data = data;
			var result = next( options );
			if ( result && typeof result.then === 'function' ) {
				result.then(
					function () {},
					function () {
						resetWidget( box );
					}
				);
			}
			return result;
		} );
	}

	/* ---- WooCommerce classic checkout and Contact Form 7 events. ---- */

	function bindPluginEvents() {
		if ( window.jQuery ) {
			window.jQuery( document.body ).on( 'updated_checkout', scan );
			window.jQuery( document.body ).on( 'checkout_error', function () {
				each( document.querySelectorAll( 'form.checkout .olisec-ab' ), resetWidget );
			} );
		}
		document.addEventListener( 'wpcf7submit', function ( event ) {
			var box = event.target && event.target.querySelector ? event.target.querySelector( '.olisec-ab' ) : null;
			if ( box ) {
				resetWidget( box );
			}
		} );
	}

	window.olisecAbOnload = function () {
		providerReady = true;
		scan();
	};

	function start() {
		if ( mode === 'basic' ) {
			providerReady = true;
		} else if ( ( mode === 'turnstile' && window.turnstile ) || ( mode !== 'turnstile' && window.grecaptcha && ( window.grecaptcha.render || window.grecaptcha.execute ) ) ) {
			providerReady = true;
		}
		scan();
		bindPluginEvents();
		bindStoreApi();
		// A page left open for a long time: renew the time token before it expires.
		window.setInterval( function () {
			each( document.querySelectorAll( '.olisec-ab' ), function ( box ) {
				if ( tokenAge( box ) >= ( config.tokenTtl || 7200 ) / 2 ) {
					refreshBasicToken( box, true );
				}
			} );
		}, TTL_CHECK_MS );
		if ( window.MutationObserver ) {
			var pending = false;
			new window.MutationObserver( function () {
				if ( pending ) {
					return;
				}
				pending = true;
				window.setTimeout( function () {
					pending = false;
					scan();
				}, 200 );
			} ).observe( document.body, { childList: true, subtree: true } );
		}
	}

	if ( document.readyState === 'loading' ) {
		document.addEventListener( 'DOMContentLoaded', start );
	} else {
		start();
	}
}() );
