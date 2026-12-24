<?php
/**
 * Basic protection without provider keys: honeypot, minimum delay and a signed token.
 *
 * @package OliSecurity
 */

if ( ! defined( 'ABSPATH' ) ) {
	exit;
}

/**
 * Issues and checks the signed time token of the basic protection.
 *
 * The token is "<timestamp>.<random>.<signature>": the signature is wp_hash() of the form
 * identifier, the timestamp and the random part (nonce scheme). It proves that the form was
 * rendered by this site, at least the minimum delay before it was sent, and not too long
 * ago. It is single-use: claim() records it when a check passes, so a second submission
 * with the same token is refused (the script asks for a fresh one after each submission).
 * The token is not a session secret: it works for visitors without a session and on
 * cached pages (the script asks for a fresh one when the page is old).
 */
class Olisec_Antibot_Basic {

	/**
	 * Honeypot field name. Real visitors never see or fill it.
	 */
	const HONEYPOT = 'olisec_ab_url';

	/**
	 * Time token field name.
	 */
	const TOKEN = 'olisec_ab_ts';

	/**
	 * Issues a token for a form.
	 *
	 * @param string   $form Form identifier.
	 * @param int|null $now  Timestamp (tests).
	 * @return string
	 */
	public static function issue( $form, $now = null ) {
		$now  = null === $now ? time() : (int) $now;
		$rand = bin2hex( random_bytes( 8 ) );
		return $now . '.' . $rand . '.' . self::sign( $form, $now, $rand );
	}

	/**
	 * Signature of a form, timestamp and random part.
	 *
	 * @param string $form Form identifier.
	 * @param int    $time Timestamp.
	 * @param string $rand Random part (16 hex characters).
	 * @return string
	 */
	private static function sign( $form, $time, $rand ) {
		return substr( wp_hash( 'olisec-antibot|' . $form . '|' . (int) $time . '|' . $rand, 'nonce' ), 0, 32 );
	}

	/**
	 * Maximum token age in seconds.
	 *
	 * @param string $form Form identifier.
	 * @return int
	 */
	public static function max_age( $form ) {
		/**
		 * Filters how long a basic-protection token stays valid.
		 *
		 * @param int    $seconds Default two hours (minimum 300). The script asks for a
		 *                        fresh token before it expires and after each submission.
		 * @param string $form    Form identifier.
		 */
		return max( 300, (int) apply_filters( 'olisec_antibot_token_max_age', 2 * HOUR_IN_SECONDS, $form ) );
	}

	/**
	 * Minimum delay between rendering and sending the form.
	 *
	 * @param string $form Form identifier.
	 * @return int Seconds.
	 */
	public static function min_delay( $form ) {
		/**
		 * Filters the minimum delay, in seconds, of a form (basic protection).
		 *
		 * @param int    $seconds Setting value (default 2).
		 * @param string $form    Form identifier.
		 */
		return max( 0, (int) apply_filters( 'olisec_antibot_min_delay', (int) Olisec_Antibot_Settings::get( 'min_delay' ), $form ) );
	}

	/**
	 * Checks a token.
	 *
	 * @param string   $form  Form identifier.
	 * @param string   $token Submitted token.
	 * @param int|null $now   Timestamp (tests).
	 * @return string "passed", or the reason of the failure: missing_token, invalid_token,
	 *                too_fast or expired. Use claim() to make a passed token single-use.
	 */
	public static function check( $form, $token, $now = null ) {
		$now   = null === $now ? time() : (int) $now;
		$token = is_string( $token ) ? trim( $token ) : '';
		if ( '' === $token ) {
			return 'missing_token';
		}
		if ( ! preg_match( '/^(\d{9,11})\.([a-f0-9]{16})\.([a-f0-9]{32})$/', $token, $match ) ) {
			return 'invalid_token';
		}
		$time = (int) $match[1];
		if ( ! hash_equals( self::sign( $form, $time, $match[2] ), $match[3] ) ) {
			return 'invalid_token';
		}
		$age = $now - $time;
		if ( $age < -60 ) {
			return 'invalid_token';
		}
		if ( $age < self::min_delay( $form ) ) {
			return 'too_fast';
		}
		if ( $age > self::max_age( $form ) ) {
			return 'expired';
		}
		return 'passed';
	}

	/**
	 * Marks a token as used. Call it once a check has passed.
	 *
	 * The marker is kept a little longer than the token stays valid (two minutes of clock
	 * margin), then it expires by itself. With a persistent object cache the marker is
	 * added atomically; otherwise a short-lived transient is used (two truly simultaneous
	 * requests with the same token could, in theory, both pass; the signed token, the
	 * minimum delay and the short lifetime still apply).
	 *
	 * @param string $form  Form identifier.
	 * @param string $token Token that passed check().
	 * @return bool True the first time, false when the token was already used.
	 */
	public static function claim( $form, $token ) {
		$key = 'olisec_ab_u_' . substr( hash( 'sha256', $form . '|' . $token ), 0, 40 );
		$ttl = self::max_age( $form ) + 120;
		if ( wp_using_ext_object_cache() ) {
			return (bool) wp_cache_add( $key, 1, 'olisec_antibot', $ttl );
		}
		if ( false !== get_transient( $key ) ) {
			return false;
		}
		set_transient( $key, 1, $ttl );
		return true;
	}

	/**
	 * Whether the honeypot was filled.
	 *
	 * @param mixed $value Submitted honeypot value.
	 * @return bool
	 */
	public static function honeypot_filled( $value ) {
		if ( null === $value ) {
			return false;
		}
		return ! is_string( $value ) || '' !== trim( $value );
	}
}
