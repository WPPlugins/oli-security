/**
 * Profile screen helpers for Oli Security & 2FA.
 *
 * Catches unhandled REST rejections so they do not surface as opaque page errors.
 */
( function () {
	'use strict';

	function isSetupRequiredRejection( reason ) {
		if ( ! reason || 'object' !== typeof reason ) {
			return false;
		}
		if ( reason.code === 'olisec_2fa_setup_required' ) {
			return true;
		}
		if ( reason.error && reason.error === 'olisec_2fa_setup_required' ) {
			return true;
		}
		return false;
	}

	function isWpRestError( reason ) {
		if ( ! reason || 'object' !== typeof reason ) {
			return false;
		}
		if ( typeof reason.code === 'string' && reason.code && typeof reason.message === 'string' ) {
			return true;
		}
		if ( reason.data && typeof reason.data.status === 'number' && reason.message ) {
			return true;
		}
		return false;
	}

	function describeRejection( reason ) {
		if ( ! reason || 'object' !== typeof reason ) {
			return '';
		}
		if ( reason.message ) {
			return String( reason.message );
		}
		if ( reason.code ) {
			return String( reason.code );
		}
		return '';
	}

	window.addEventListener( 'unhandledrejection', function ( event ) {
		if ( isSetupRequiredRejection( event.reason ) ) {
			if ( typeof console !== 'undefined' && console.warn ) {
				console.warn( 'Oli Security: REST call deferred until two-factor is set up.' );
			}
			event.preventDefault();
			return;
		}
		if ( ! isWpRestError( event.reason ) ) {
			return;
		}
		var msg = describeRejection( event.reason );
		if ( typeof console !== 'undefined' && console.warn ) {
			console.warn( msg ? 'Oli Security: ' + msg : 'Oli Security: a REST request failed.', event.reason );
		}
		// Avoid an opaque pageerror "Object" while still surfacing a readable message.
		event.preventDefault();
	} );
}() );
