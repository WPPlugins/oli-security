/**
 * Oli Security anti-bot: "Test the keys" button on the Connection tab.
 */
( function () {
	'use strict';

	var cfg = window.olisecAntibotAdmin || {};
	var button = document.getElementById( 'olisec-ab-test-button' );
	var out = document.getElementById( 'olisec-ab-test-result' );
	var holder = document.getElementById( 'olisec-ab-test-widget' );
	var providerLoaded = false;
	var widgetId;

	if ( ! button || ! out ) {
		return;
	}

	window.olisecAbAdminOnload = function () {
		providerLoaded = true;
	};

	function say( text, ok ) {
		var p = document.createElement( 'p' );
		p.className = ok ? 'olisec-ab-ok' : 'olisec-ab-fail';
		p.textContent = ( ok ? '✔ ' : '✖ ' ) + text;
		out.appendChild( p );
	}

	function post( data ) {
		var body = new window.URLSearchParams();
		body.append( 'action', cfg.action );
		body.append( 'nonce', cfg.nonce );
		Object.keys( data ).forEach( function ( k ) {
			body.append( k, data[ k ] );
		} );
		return window.fetch( cfg.ajaxUrl, { method: 'POST', credentials: 'same-origin', body: body } ).then( function ( r ) {
			return r.json();
		} );
	}

	function verifyToken( token ) {
		post( { step: 'token', token: token } )
			.then( function ( json ) {
				say( json.data && json.data.message ? json.data.message : cfg.i18n.error, !! json.success );
				button.disabled = false;
			} )
			.catch( function () {
				say( cfg.i18n.error, false );
				button.disabled = false;
			} );
	}

	function showWidget() {
		if ( ! providerLoaded || ! holder ) {
			say( cfg.i18n.widget, false );
			button.disabled = false;
			return;
		}
		if ( cfg.provider === 'recaptcha_v3' ) {
			window.grecaptcha.ready( function () {
				window.grecaptcha.execute( cfg.siteKey, { action: 'key_test' } ).then( verifyToken, function () {
					say( cfg.i18n.widget, false );
					button.disabled = false;
				} );
			} );
			return;
		}
		say( cfg.i18n.solve, true );
		holder.textContent = '';
		var box = document.createElement( 'div' );
		holder.appendChild( box );
		if ( cfg.provider === 'turnstile' ) {
			widgetId = window.turnstile.render( box, {
				sitekey: cfg.siteKey,
				'response-field': false,
				callback: verifyToken,
				'error-callback': function () {
					say( cfg.i18n.widget, false );
					button.disabled = false;
				},
			} );
		} else {
			widgetId = window.grecaptcha.render( box, { sitekey: cfg.siteKey, callback: verifyToken } );
		}
	}

	button.addEventListener( 'click', function () {
		button.disabled = true;
		out.textContent = '';
		say( cfg.i18n.running, true );
		post( { step: 'secret' } )
			.then( function ( json ) {
				say( json.data && json.data.message ? json.data.message : cfg.i18n.error, !! json.success );
				if ( json.success && json.data && json.data.next === 'widget' ) {
					showWidget();
				} else {
					button.disabled = false;
				}
			} )
			.catch( function () {
				say( cfg.i18n.error, false );
				button.disabled = false;
			} );
	} );
}() );
