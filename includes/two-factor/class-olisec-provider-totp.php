<?php
/**
 * Time-based one-time password provider (RFC 6238).
 *
 * The TOTP, base32 and key handling routines are adapted from Two_Factor_Totp in the
 * "Two-Factor" plugin (https://github.com/WordPress/two-factor), Copyright its
 * contributors, GPL-2.0-or-later. Secrets are encrypted at rest (see Olisec_Crypto).
 *
 * @package OliSecurity
 */

if ( ! defined( 'ABSPATH' ) ) {
	exit;
}

/**
 * Authenticator app provider.
 */
class Olisec_Provider_Totp extends Olisec_Provider {

	const SECRET_META  = '_olisec_totp_secret';
	const PENDING_META = '_olisec_totp_pending';
	const LAST_META    = '_olisec_totp_last_step';

	const DIGITS    = 6;
	const TIME_STEP = 30;
	const KEY_BYTES = 20;

	/**
	 * Base32 alphabet.
	 *
	 * @var string
	 */
	private static $base32_chars = 'ABCDEFGHIJKLMNOPQRSTUVWXYZ234567';

	/**
	 * Fixed time for tests.
	 *
	 * @var int|null
	 */
	private static $now = null;

	/**
	 * Overrides the current time (tests).
	 *
	 * @param int|null $now Timestamp or null to reset.
	 * @return void
	 */
	public static function set_time( $now ) {
		self::$now = null === $now ? null : (int) $now;
	}

	/**
	 * Current time.
	 *
	 * @return int
	 */
	private static function time() {
		return null === self::$now ? time() : self::$now;
	}

	/**
	 * {@inheritDoc}
	 */
	public function get_key() {
		return 'totp';
	}

	/**
	 * {@inheritDoc}
	 */
	public function get_label() {
		return __( 'Authenticator app', 'oli-security' );
	}

	/**
	 * {@inheritDoc}
	 */
	public function get_alternative_label() {
		return __( 'Use your authenticator app', 'oli-security' );
	}

	/**
	 * {@inheritDoc}
	 *
	 * @param WP_User $user User.
	 */
	public function is_configured( WP_User $user ) {
		return '' !== (string) get_user_meta( $user->ID, self::SECRET_META, true );
	}

	/**
	 * Decrypted active secret.
	 *
	 * @param int $user_id User ID.
	 * @return string|false
	 */
	public function get_secret( $user_id ) {
		$stored = (string) get_user_meta( $user_id, self::SECRET_META, true );
		if ( '' === $stored ) {
			return false;
		}

		$secret = Olisec_Crypto::decrypt( $stored, 'totp', $needs_rekey );
		if ( false === $secret ) {
			if ( Olisec_Crypto::flag_unreadable( $user_id, true ) ) {
				Olisec_Activity_Log::log(
					'crypto_unreadable',
					__( 'An authenticator secret cannot be decrypted with the configured keys.', 'oli-security' ),
					array( 'user' => (int) $user_id )
				);
			}
			return false;
		}

		if ( $needs_rekey ) {
			update_user_meta( $user_id, self::SECRET_META, Olisec_Crypto::encrypt( $secret, 'totp' ) );
		}
		Olisec_Crypto::flag_unreadable( $user_id, false );
		return $secret;
	}

	/**
	 * Re-encrypts every stored secret with the current key and records unreadable ones.
	 *
	 * @param bool $dry_run Only count, do not write.
	 * @return array{total: int, current: int, rekeyed: int, unreadable: int[]}
	 */
	public static function rekey_all( $dry_run = false ) {
		global $wpdb;

		$result = array(
			'total'      => 0,
			'current'    => 0,
			'rekeyed'    => 0,
			'unreadable' => array(),
		);

		$last_id = 0;
		do {
			$rows = $wpdb->get_results( // phpcs:ignore WordPress.DB.DirectDatabaseQuery.DirectQuery, WordPress.DB.DirectDatabaseQuery.NoCaching -- Batch maintenance over user meta.
				$wpdb->prepare(
					'SELECT umeta_id, user_id, meta_key, meta_value FROM %i WHERE meta_key IN ( %s, %s ) AND umeta_id > %d ORDER BY umeta_id ASC LIMIT 500',
					$wpdb->usermeta,
					self::SECRET_META,
					self::PENDING_META,
					$last_id
				)
			);

			foreach ( $rows as $row ) {
				$last_id = (int) $row->umeta_id;
				$pending = self::PENDING_META === $row->meta_key;
				$updated = Olisec_Crypto::reencrypt( (string) $row->meta_value, $pending ? 'totp-pending' : 'totp' );

				if ( $pending ) {
					// Pending enrolment secrets are disposable: a new one is generated when needed.
					if ( false === $updated && ! $dry_run ) {
						delete_user_meta( (int) $row->user_id, self::PENDING_META );
					} elseif ( is_string( $updated ) && ! $dry_run ) {
						update_user_meta( (int) $row->user_id, self::PENDING_META, $updated );
					}
					continue;
				}

				++$result['total'];
				if ( false === $updated ) {
					$result['unreadable'][] = (int) $row->user_id;
				} elseif ( null === $updated ) {
					++$result['current'];
				} else {
					++$result['rekeyed'];
					if ( ! $dry_run ) {
						update_user_meta( (int) $row->user_id, self::SECRET_META, $updated );
					}
				}
			}
			$fetched = count( $rows );
		} while ( 500 === $fetched );

		if ( ! $dry_run ) {
			Olisec_Crypto::set_unreadable( $result['unreadable'] );
		}

		return $result;
	}

	/**
	 * Stores (encrypts) the active secret.
	 *
	 * @param int    $user_id User ID.
	 * @param string $secret  Base32 secret.
	 * @return bool
	 */
	public function set_secret( $user_id, $secret ) {
		if ( ! self::is_valid_secret( $secret ) ) {
			return false;
		}
		delete_user_meta( $user_id, self::LAST_META );
		Olisec_Crypto::flag_unreadable( $user_id, false );
		return (bool) update_user_meta( $user_id, self::SECRET_META, Olisec_Crypto::encrypt( $secret, 'totp' ) );
	}

	/**
	 * Returns the pending enrolment secret, creating one if needed.
	 *
	 * @param int $user_id User ID.
	 * @return string
	 */
	public function get_pending_secret( $user_id ) {
		$stored = (string) get_user_meta( $user_id, self::PENDING_META, true );
		$secret = '' === $stored ? false : Olisec_Crypto::decrypt( $stored, 'totp-pending' );
		if ( ! is_string( $secret ) || ! self::is_valid_secret( $secret ) ) {
			$secret = self::generate_secret();
			update_user_meta( $user_id, self::PENDING_META, Olisec_Crypto::encrypt( $secret, 'totp-pending' ) );
		}
		return $secret;
	}

	/**
	 * Activates the pending secret when the code matches.
	 *
	 * @param int    $user_id User ID.
	 * @param string $code    Code from the app.
	 * @return bool
	 */
	public function complete_enrolment( $user_id, $code ) {
		$secret = $this->get_pending_secret( $user_id );
		$step   = self::get_valid_step( $secret, self::normalize_code( $code ) );
		if ( false === $step ) {
			return false;
		}
		$this->set_secret( $user_id, $secret );
		update_user_meta( $user_id, self::LAST_META, $step );
		delete_user_meta( $user_id, self::PENDING_META );
		return true;
	}

	/**
	 * {@inheritDoc}
	 *
	 * @param WP_User $user User.
	 */
	public function reset( WP_User $user ) {
		delete_user_meta( $user->ID, self::SECRET_META );
		delete_user_meta( $user->ID, self::PENDING_META );
		delete_user_meta( $user->ID, self::LAST_META );
		Olisec_Crypto::flag_unreadable( $user->ID, false );
	}

	/**
	 * {@inheritDoc}
	 *
	 * @param WP_User $user User.
	 */
	public function render_login_fields( WP_User $user ) {
		if ( false === $this->get_secret( $user->ID ) ) {
			echo '<p class="olisec-notice">' . esc_html__( 'Your authenticator app cannot be verified on this site at the moment. Please use another method below.', 'oli-security' ) . '</p>';
		}
		echo '<p class="olisec-prompt">' . esc_html__( 'Enter the 6-digit code from your authenticator app.', 'oli-security' ) . '</p>';
		$this->render_code_input( __( 'Authentication code', 'oli-security' ) );
	}

	/**
	 * Validates a code and prevents replay of the same or an older time step.
	 *
	 * @param WP_User $user User.
	 * @param string  $code Code.
	 * @return bool
	 */
	public function validate( WP_User $user, $code ) {
		$secret = $this->get_secret( $user->ID );
		if ( false === $secret ) {
			return false;
		}

		$step = self::get_valid_step( $secret, self::normalize_code( $code ) );
		if ( false === $step ) {
			return false;
		}

		$last = (int) get_user_meta( $user->ID, self::LAST_META, true );
		if ( $last && $last >= $step ) {
			return false;
		}

		update_user_meta( $user->ID, self::LAST_META, $step );
		return true;
	}

	/**
	 * Returns the matching time step for a code within the allowed window.
	 *
	 * @param string $secret Base32 secret.
	 * @param string $code   Code.
	 * @param string $hash   sha1, sha256 or sha512.
	 * @return int|false Matching time step counter, or false.
	 */
	public static function get_valid_step( $secret, $code, $hash = 'sha1' ) {
		if ( ! preg_match( '/^\d{6,8}$/', (string) $code ) || ! self::is_valid_secret( $secret ) ) {
			return false;
		}

		/**
		 * Number of 30 second steps accepted before and after the current one.
		 *
		 * @param int $window Steps. Default 1.
		 */
		$window = max( 0, min( 10, (int) apply_filters( 'olisec_totp_window', 1 ) ) );
		$now    = (int) floor( self::time() / self::TIME_STEP );
		$digits = strlen( $code );

		$ticks = range( -$window, $window );
		usort(
			$ticks,
			static function ( $a, $b ) {
				return abs( $a ) <=> abs( $b );
			}
		);

		$match = false;
		foreach ( $ticks as $offset ) {
			// Compare every candidate so timing does not depend on which step matches.
			if ( hash_equals( self::calc_totp( $secret, $now + $offset, $digits, $hash ), $code ) && false === $match ) {
				$match = $now + $offset;
			}
		}

		return $match;
	}

	/**
	 * Computes a TOTP/HOTP value.
	 *
	 * @param string   $secret Base32 secret.
	 * @param int|null $step   Time step counter (null = now).
	 * @param int      $digits Digits.
	 * @param string   $hash   sha1, sha256 or sha512.
	 * @return string
	 * @throws InvalidArgumentException On invalid hash.
	 */
	public static function calc_totp( $secret, $step = null, $digits = self::DIGITS, $hash = 'sha1' ) {
		if ( ! in_array( $hash, array( 'sha1', 'sha256', 'sha512' ), true ) ) {
			throw new InvalidArgumentException( 'Invalid hash type.' );
		}

		if ( null === $step ) {
			$step = (int) floor( self::time() / self::TIME_STEP );
		}

		$key  = self::base32_decode( $secret );
		$hmac = hash_hmac( $hash, self::pack64( (int) $step ), $key, true );

		$offset = ord( $hmac[ strlen( $hmac ) - 1 ] ) & 0xf;
		$code   = (
			( ( ord( $hmac[ $offset ] ) & 0x7f ) << 24 ) |
			( ( ord( $hmac[ $offset + 1 ] ) & 0xff ) << 16 ) |
			( ( ord( $hmac[ $offset + 2 ] ) & 0xff ) << 8 ) |
			( ord( $hmac[ $offset + 3 ] ) & 0xff )
		) % ( 10 ** $digits );

		return str_pad( (string) $code, $digits, '0', STR_PAD_LEFT );
	}

	/**
	 * Packs a 64-bit big-endian integer.
	 *
	 * @param int $value Value.
	 * @return string
	 */
	public static function pack64( $value ) {
		if ( 8 === PHP_INT_SIZE ) {
			return pack( 'J', $value );
		}
		return pack( 'NN', ( $value >> 32 ) & 0xFFFFFFFF, $value & 0xFFFFFFFF );
	}

	/**
	 * Generates a new 160-bit secret.
	 *
	 * @return string Base32 secret.
	 */
	public static function generate_secret() {
		return self::base32_encode( random_bytes( self::KEY_BYTES ) );
	}

	/**
	 * Whether a string is a usable base32 secret (at least 80 bits).
	 *
	 * @param mixed $secret Secret.
	 * @return bool
	 */
	public static function is_valid_secret( $secret ) {
		return is_string( $secret ) && strlen( $secret ) >= 16 && (bool) preg_match( '/^[' . self::$base32_chars . ']+$/', $secret );
	}

	/**
	 * Base32 encoding without padding (RFC 4648).
	 *
	 * @param string $input Binary.
	 * @return string
	 */
	public static function base32_encode( $input ) {
		if ( '' === $input ) {
			return '';
		}
		$binary = '';
		foreach ( str_split( $input ) as $char ) {
			$binary .= str_pad( decbin( ord( $char ) ), 8, '0', STR_PAD_LEFT );
		}
		$output = '';
		foreach ( str_split( $binary, 5 ) as $chunk ) {
			$output .= self::$base32_chars[ bindec( str_pad( $chunk, 5, '0' ) ) ];
		}
		return $output;
	}

	/**
	 * Base32 decoding.
	 *
	 * @param string $input Base32 string (case-insensitive, padding ignored).
	 * @return string Binary.
	 * @throws InvalidArgumentException On invalid characters.
	 */
	public static function base32_decode( $input ) {
		$input = rtrim( strtoupper( (string) $input ), '=' );
		if ( '' === $input ) {
			return '';
		}
		if ( ! preg_match( '/^[' . self::$base32_chars . ']+$/', $input ) ) {
			throw new InvalidArgumentException( 'Invalid base32 string.' );
		}

		$buffer = 0;
		$bits   = 0;
		$output = '';
		$length = strlen( $input );
		for ( $i = 0; $i < $length; $i++ ) {
			$buffer = ( ( $buffer << 5 ) | strpos( self::$base32_chars, $input[ $i ] ) ) & 0xFFFFFF;
			$bits  += 5;
			if ( $bits >= 8 ) {
				$bits   -= 8;
				$output .= chr( ( $buffer >> $bits ) & 0xFF );
			}
		}
		return $output;
	}

	/**
	 * Builds the otpauth:// URI used by authenticator apps.
	 *
	 * @param WP_User $user   User.
	 * @param string  $secret Base32 secret.
	 * @return string
	 */
	public static function get_uri( WP_User $user, $secret ) {
		$issuer = wp_specialchars_decode( get_bloginfo( 'name' ), ENT_QUOTES );
		if ( '' === trim( $issuer ) ) {
			$issuer = (string) wp_parse_url( home_url(), PHP_URL_HOST );
		}

		/**
		 * Filters the issuer shown in authenticator apps.
		 *
		 * @param string  $issuer Issuer.
		 * @param WP_User $user   User.
		 */
		$issuer = (string) apply_filters( 'olisec_totp_issuer', $issuer, $user );
		$issuer = str_replace( ':', '', $issuer );

		return 'otpauth://totp/' . rawurlencode( $issuer ) . ':' . rawurlencode( $user->user_login )
			. '?secret=' . $secret
			. '&issuer=' . rawurlencode( $issuer )
			. '&digits=' . self::DIGITS
			. '&period=' . self::TIME_STEP;
	}

	/**
	 * User meta keys removed on uninstall.
	 *
	 * @return string[]
	 */
	public static function meta_keys() {
		return array( self::SECRET_META, self::PENDING_META, self::LAST_META );
	}
}
