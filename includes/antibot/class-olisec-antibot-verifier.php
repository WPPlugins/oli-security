<?php
/**
 * Server-side verification of Turnstile and reCAPTCHA tokens.
 *
 * @package OliSecurity
 */

if ( ! defined( 'ABSPATH' ) ) {
	exit;
}

/**
 * Calls the siteverify endpoint of the selected provider.
 *
 * Results are arrays: ok (bool), reason (machine code), unreachable (bool, the provider
 * could not be reached or answered with something unusable), score (reCAPTCHA v3 or null)
 * and codes (error codes returned by the provider).
 */
class Olisec_Antibot_Verifier {

	/**
	 * Cloudflare Turnstile siteverify endpoint.
	 */
	const TURNSTILE_URL = 'https://challenges.cloudflare.com/turnstile/v0/siteverify'; // phpcs:ignore PluginCheck.CodeAnalysis.Offloading.OffloadedContent -- Server-side verification API endpoint (no asset is loaded). Listed in readme.txt, External services.

	/**
	 * Google reCAPTCHA siteverify endpoint.
	 */
	const RECAPTCHA_URL = 'https://www.google.com/recaptcha/api/siteverify';

	/**
	 * Verifies a token.
	 *
	 * @param string               $provider Provider identifier.
	 * @param string               $secret   Secret key (never logged or returned).
	 * @param string               $token    Response token from the browser.
	 * @param array<string, mixed> $args {
	 *     Optional checks.
	 *
	 *     @type string $remote_ip Visitor IP address sent to the provider.
	 *     @type string $action    Expected action (Turnstile and reCAPTCHA v3).
	 *     @type float  $threshold Minimum reCAPTCHA v3 score.
	 *     @type bool   $hostname  Whether to compare the returned hostname with the site.
	 * }
	 * @return array{ok: bool, reason: string, unreachable: bool, score: float|null, codes: string[]}
	 */
	public static function verify( $provider, $secret, $token, array $args = array() ) {
		$token = is_string( $token ) ? trim( $token ) : '';
		if ( '' === $token ) {
			return self::result( false, 'missing_token' );
		}
		if ( strlen( $token ) > 4096 ) {
			return self::result( false, 'invalid_token' );
		}
		if ( '' === (string) $secret ) {
			return self::result( false, 'not_configured' );
		}

		$body = array(
			'secret'   => (string) $secret,
			'response' => $token,
		);
		if ( ! empty( $args['remote_ip'] ) && is_string( $args['remote_ip'] ) ) {
			$body['remoteip'] = $args['remote_ip'];
		}

		/**
		 * Filters the timeout, in seconds, of the siteverify request. The form is
		 * accepted (fail-open) when the provider does not answer in time.
		 *
		 * @param int    $timeout  Seconds. Default 3.
		 * @param string $provider Provider.
		 */
		$timeout = (int) apply_filters( 'olisec_antibot_timeout', 3, $provider );

		$response = wp_remote_post(
			Olisec_Antibot_Settings::TURNSTILE === $provider ? self::TURNSTILE_URL : self::RECAPTCHA_URL,
			array(
				'timeout'     => max( 1, min( 10, $timeout ) ),
				'redirection' => 0,
				'body'        => $body,
			)
		);

		if ( is_wp_error( $response ) ) {
			return self::result( false, 'unreachable', true );
		}
		$code = (int) wp_remote_retrieve_response_code( $response );
		if ( $code < 200 || $code >= 300 ) {
			return self::result( false, 'http_' . $code, true );
		}
		$payload = json_decode( (string) wp_remote_retrieve_body( $response ), true );
		if ( ! is_array( $payload ) ) {
			return self::result( false, 'bad_response', true );
		}

		$codes = array();
		if ( isset( $payload['error-codes'] ) && is_array( $payload['error-codes'] ) ) {
			foreach ( $payload['error-codes'] as $error ) {
				if ( is_string( $error ) ) {
					$codes[] = sanitize_key( $error );
				}
			}
		}

		if ( empty( $payload['success'] ) ) {
			// A provider-side failure is not the visitor's fault: fail open.
			if ( in_array( 'internal-error', $codes, true ) || in_array( 'internal_error', $codes, true ) ) {
				return self::result( false, 'provider_error', true, null, $codes );
			}
			return self::result( false, 'rejected', false, null, $codes );
		}

		if ( ! empty( $args['hostname'] ) && ! self::hostname_matches( $payload, $secret ) ) {
			return self::result( false, 'hostname', false, null, $codes );
		}

		$expected = isset( $args['action'] ) ? (string) $args['action'] : '';
		$action   = isset( $payload['action'] ) && is_string( $payload['action'] ) ? $payload['action'] : '';

		if ( Olisec_Antibot_Settings::RECAPTCHA_V3 === $provider ) {
			$score     = isset( $payload['score'] ) ? (float) $payload['score'] : 0.0;
			$threshold = isset( $args['threshold'] ) ? (float) $args['threshold'] : 0.5;
			if ( '' !== $expected && $action !== $expected ) {
				return self::result( false, 'action', false, $score, $codes );
			}
			if ( $score < $threshold ) {
				return self::result( false, 'low_score', false, $score, $codes );
			}
			return self::result( true, 'passed', false, $score, $codes );
		}

		if ( Olisec_Antibot_Settings::TURNSTILE === $provider && '' !== $expected && '' !== $action && $action !== $expected ) {
			return self::result( false, 'action', false, null, $codes );
		}

		return self::result( true, 'passed', false, null, $codes );
	}

	/**
	 * Token that no provider accepts, used to test a secret key without a visitor.
	 */
	const PROBE_TOKEN = 'XXXX.DUMMY.TOKEN.XXXX';

	/**
	 * Tests a secret key: the provider answers "invalid-input-secret" for a wrong key and
	 * "invalid-input-response" for a right key with an unusable token.
	 *
	 * @param string $provider Provider.
	 * @param string $secret   Secret key.
	 * @return string valid, test_key, invalid_secret, unreachable or unknown.
	 */
	public static function probe_secret( $provider, $secret ) {
		if ( '' === (string) $secret ) {
			return 'missing';
		}
		$result = self::verify( $provider, $secret, self::PROBE_TOKEN );
		if ( $result['unreachable'] ) {
			return 'unreachable';
		}
		if ( $result['ok'] ) {
			// Only the Cloudflare test secrets accept any token.
			return 'test_key';
		}
		$codes = str_replace( '_', '-', $result['codes'] );
		if ( in_array( 'invalid-input-secret', $codes, true ) || in_array( 'missing-input-secret', $codes, true ) ) {
			return 'invalid_secret';
		}
		if ( in_array( 'invalid-input-response', $codes, true ) || in_array( 'timeout-or-duplicate', $codes, true ) ) {
			return 'valid';
		}
		return 'unknown';
	}

	/**
	 * Whether the hostname returned by the provider belongs to this site.
	 *
	 * Cloudflare test secrets (1x…, 2x…, 3x…) return a placeholder hostname, so the check
	 * is skipped for them.
	 *
	 * @param array<string, mixed> $payload Decoded response.
	 * @param string               $secret  Secret key.
	 * @return bool
	 */
	private static function hostname_matches( array $payload, $secret ) {
		if ( preg_match( '/^[123]x0{5,}/', (string) $secret ) ) {
			return true;
		}
		$hostname = isset( $payload['hostname'] ) && is_string( $payload['hostname'] ) ? strtolower( $payload['hostname'] ) : '';
		if ( '' === $hostname ) {
			return true;
		}
		$allowed = array();
		foreach ( array( home_url(), site_url() ) as $url ) {
			$host = wp_parse_url( $url, PHP_URL_HOST );
			if ( is_string( $host ) && '' !== $host ) {
				$allowed[] = strtolower( $host );
			}
		}
		/**
		 * Filters the hostnames accepted in siteverify responses.
		 *
		 * @param string[] $allowed Hostnames (home and site URL hosts by default).
		 */
		$allowed = (array) apply_filters( 'olisec_antibot_allowed_hostnames', array_values( array_unique( $allowed ) ) );
		return in_array( $hostname, array_map( 'strtolower', array_filter( $allowed, 'is_string' ) ), true );
	}

	/**
	 * Builds a result.
	 *
	 * @param bool       $ok          Passed.
	 * @param string     $reason      Machine code.
	 * @param bool       $unreachable Provider outage.
	 * @param float|null $score       reCAPTCHA v3 score.
	 * @param string[]   $codes       Provider error codes.
	 * @return array{ok: bool, reason: string, unreachable: bool, score: float|null, codes: string[]}
	 */
	private static function result( $ok, $reason, $unreachable = false, $score = null, array $codes = array() ) {
		return array(
			'ok'          => (bool) $ok,
			'reason'      => (string) $reason,
			'unreachable' => (bool) $unreachable,
			'score'       => $score,
			'codes'       => $codes,
		);
	}
}
