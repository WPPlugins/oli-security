<?php
/**
 * Single-use backup codes.
 *
 * Adapted from Two_Factor_Backup_Codes in the "Two-Factor" plugin
 * (https://github.com/WordPress/two-factor), Copyright its contributors, GPL-2.0-or-later.
 *
 * @package OliSecurity
 */

if ( ! defined( 'ABSPATH' ) ) {
	exit;
}

/**
 * Backup codes provider. Codes are stored as slow password hashes and consumed on use.
 */
class Olisec_Provider_Backup_Codes extends Olisec_Provider {

	const META = '_olisec_backup_codes';

	const COUNT = 10;

	/**
	 * Unambiguous characters used in codes.
	 *
	 * @var string
	 */
	const ALPHABET = 'abcdefghjkmnpqrstuvwxyz23456789';

	/**
	 * {@inheritDoc}
	 */
	public function get_key() {
		return 'backup_codes';
	}

	/**
	 * {@inheritDoc}
	 */
	public function get_label() {
		return __( 'Backup codes', 'oli-security' );
	}

	/**
	 * {@inheritDoc}
	 */
	public function get_alternative_label() {
		return __( 'Use a backup code', 'oli-security' );
	}

	/**
	 * {@inheritDoc}
	 *
	 * @param WP_User $user User.
	 */
	public function is_configured( WP_User $user ) {
		return $this->remaining( $user ) > 0;
	}

	/**
	 * Number of unused codes.
	 *
	 * @param WP_User $user User.
	 * @return int
	 */
	public function remaining( WP_User $user ) {
		$codes = get_user_meta( $user->ID, self::META, true );
		return is_array( $codes ) ? count( $codes ) : 0;
	}

	/**
	 * Generates a new set of codes, invalidating previous ones.
	 *
	 * @param WP_User $user  User.
	 * @param int     $count Number of codes.
	 * @return string[] Plain codes (only returned once, never stored).
	 */
	public function generate( WP_User $user, $count = self::COUNT ) {
		$plain  = array();
		$hashed = array();
		$max    = strlen( self::ALPHABET ) - 1;

		for ( $i = 0; $i < $count; $i++ ) {
			$code = '';
			for ( $j = 0; $j < 10; $j++ ) {
				$code .= self::ALPHABET[ random_int( 0, $max ) ];
			}
			$plain[]  = substr( $code, 0, 5 ) . '-' . substr( $code, 5 );
			$hashed[] = wp_hash_password( $code );
		}

		update_user_meta( $user->ID, self::META, $hashed );

		return $plain;
	}

	/**
	 * {@inheritDoc}
	 *
	 * @param WP_User $user User.
	 */
	public function render_login_fields( WP_User $user ) {
		echo '<p class="olisec-prompt">' . esc_html__( 'Enter one of your unused backup codes.', 'oli-security' ) . '</p>';
		$this->render_code_input( __( 'Backup code', 'oli-security' ), 'text', 'off' );
	}

	/**
	 * Validates and consumes a code.
	 *
	 * @param WP_User $user User.
	 * @param string  $code Code.
	 * @return bool
	 */
	public function validate( WP_User $user, $code ) {
		$code = strtolower( self::normalize_code( $code ) );
		if ( ! preg_match( '/^[a-z0-9]{10}$/', $code ) ) {
			return false;
		}

		$codes = get_user_meta( $user->ID, self::META, true );
		if ( ! is_array( $codes ) ) {
			return false;
		}

		foreach ( $codes as $index => $hash ) {
			// No user ID: never let the password API rehash or "upgrade" this value.
			if ( wp_check_password( $code, (string) $hash ) ) {
				unset( $codes[ $index ] );
				update_user_meta( $user->ID, self::META, array_values( $codes ) );
				return true;
			}
		}

		return false;
	}

	/**
	 * {@inheritDoc}
	 *
	 * @param WP_User $user User.
	 */
	public function reset( WP_User $user ) {
		delete_user_meta( $user->ID, self::META );
	}

	/**
	 * User meta keys removed on uninstall.
	 *
	 * @return string[]
	 */
	public static function meta_keys() {
		return array( self::META );
	}
}
