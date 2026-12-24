<?php
/**
 * "Remember this device" cookie.
 *
 * @package OliSecurity
 */

if ( ! defined( 'ABSPATH' ) ) {
	exit;
}

/**
 * Signed cookie allowing a browser to skip the second step for a limited time.
 *
 * Cookie value: "<user_id>|<expiration>|<token>|<hmac>". The HMAC key depends on the
 * WordPress auth salt, a per-user random device key and a per-user token version.
 * Resetting 2FA ("forget devices") replaces the device key; any password change or
 * reset increments the version. Either revokes every cookie of the user.
 */
class Olisec_Remember_Device {

	const KEY_META     = '_olisec_device_key';
	const VERSION_META = '_olisec_device_version';

	/**
	 * Registers hooks.
	 *
	 * @return void
	 */
	public static function init() {
		add_action( 'wp_set_password', array( __CLASS__, 'on_set_password' ), 10, 2 );
		add_action( 'profile_update', array( __CLASS__, 'on_profile_update' ), 10, 2 );
	}

	/**
	 * Token version of a user's trusted devices.
	 *
	 * @param int $user_id User ID.
	 * @return int
	 */
	public static function version( $user_id ) {
		return (int) get_user_meta( $user_id, self::VERSION_META, true );
	}

	/**
	 * Invalidates every trusted-device cookie of a user (new token version).
	 *
	 * @param int $user_id User ID.
	 * @return void
	 */
	public static function revoke_all( $user_id ) {
		update_user_meta( $user_id, self::VERSION_META, self::version( $user_id ) + 1 );
	}

	/**
	 * Password set through wp_set_password() (lost-password resets, WP-CLI, plugins).
	 *
	 * @param string $password Plain password (unused).
	 * @param int    $user_id  User ID.
	 * @return void
	 */
	public static function on_set_password( $password, $user_id ) {
		self::revoke_all( (int) $user_id );
	}

	/**
	 * Password changed on the profile screen or with wp_update_user().
	 *
	 * @param int     $user_id       User ID.
	 * @param WP_User $old_user_data User before the update.
	 * @return void
	 */
	public static function on_profile_update( $user_id, $old_user_data = null ) {
		if ( ! $old_user_data instanceof WP_User ) {
			return;
		}
		$user = get_userdata( $user_id );
		if ( $user && ! hash_equals( (string) $old_user_data->user_pass, (string) $user->user_pass ) ) {
			self::revoke_all( (int) $user_id );
		}
	}

	/**
	 * Cookie name for a user.
	 *
	 * @param int $user_id User ID.
	 * @return string
	 */
	public static function cookie_name( $user_id ) {
		return 'olisec_rd_' . substr( hash_hmac( 'sha256', 'cookie|' . (int) $user_id, wp_salt( 'auth' ) ), 0, 20 );
	}

	/**
	 * Whether the feature is enabled.
	 *
	 * @return bool
	 */
	public static function enabled() {
		return (bool) Olisec_Settings::get( 'tfa_remember_enabled' );
	}

	/**
	 * Per-user device key (created lazily).
	 *
	 * @param int $user_id User ID.
	 * @return string
	 */
	private static function device_key( $user_id ) {
		$key = (string) get_user_meta( $user_id, self::KEY_META, true );
		if ( '' === $key ) {
			$key = bin2hex( random_bytes( 32 ) );
			update_user_meta( $user_id, self::KEY_META, $key );
		}
		return $key;
	}

	/**
	 * Revokes all remembered devices of a user.
	 *
	 * @param int $user_id User ID.
	 * @return void
	 */
	public static function forget_all( $user_id ) {
		delete_user_meta( $user_id, self::KEY_META );
	}

	/**
	 * Signature for a cookie payload. The key also covers a hash of the stored password
	 * hash, so a password changed without any WordPress hook (directly in the database)
	 * still revokes remembered devices.
	 *
	 * @param WP_User $user       User.
	 * @param int     $expiration Expiration.
	 * @param string  $token      Random token.
	 * @return string
	 */
	public static function sign( WP_User $user, $expiration, $token ) {
		$key = hash_hmac( 'sha256', $user->ID . '|v' . self::version( $user->ID ) . '|' . self::device_key( $user->ID ) . '|' . wp_hash( $user->user_pass ), wp_salt( 'auth' ) );
		return hash_hmac( 'sha256', $user->ID . '|' . $expiration . '|' . $token, $key );
	}

	/**
	 * Builds a cookie value.
	 *
	 * @param WP_User $user       User.
	 * @param int     $expiration Expiration timestamp.
	 * @return string
	 */
	public static function build_value( WP_User $user, $expiration ) {
		$token = bin2hex( random_bytes( 16 ) );
		return $user->ID . '|' . (int) $expiration . '|' . $token . '|' . self::sign( $user, (int) $expiration, $token );
	}

	/**
	 * Validates a cookie value for a user.
	 *
	 * @param WP_User $user  User.
	 * @param string  $value Cookie value.
	 * @return bool
	 */
	public static function validate_value( WP_User $user, $value ) {
		$parts = explode( '|', (string) $value );
		if ( 4 !== count( $parts ) ) {
			return false;
		}
		list( $user_id, $expiration, $token, $mac ) = $parts;

		if ( (int) $user_id !== (int) $user->ID || ! ctype_digit( $expiration ) || (int) $expiration < time() ) {
			return false;
		}
		if ( ! ctype_xdigit( $token ) || ! ctype_xdigit( $mac ) ) {
			return false;
		}

		return hash_equals( self::sign( $user, (int) $expiration, $token ), $mac );
	}

	/**
	 * Whether the current browser is remembered for the user.
	 *
	 * @param WP_User $user User.
	 * @return bool
	 */
	public static function is_remembered( WP_User $user ) {
		if ( ! self::enabled() ) {
			return false;
		}
		$name = self::cookie_name( $user->ID );
		if ( empty( $_COOKIE[ $name ] ) || ! is_string( $_COOKIE[ $name ] ) ) {
			return false;
		}
		return self::validate_value( $user, sanitize_text_field( wp_unslash( $_COOKIE[ $name ] ) ) );
	}

	/**
	 * Sets the cookie for the configured number of days.
	 *
	 * @param WP_User $user User.
	 * @return void
	 */
	public static function remember( WP_User $user ) {
		if ( ! self::enabled() || headers_sent() ) {
			return;
		}
		$expiration = time() + (int) Olisec_Settings::get( 'tfa_remember_days' ) * DAY_IN_SECONDS;
		setcookie(
			self::cookie_name( $user->ID ),
			self::build_value( $user, $expiration ),
			array(
				'expires'  => $expiration,
				'path'     => COOKIEPATH ? COOKIEPATH : '/',
				'domain'   => (string) COOKIE_DOMAIN,
				'secure'   => is_ssl(),
				'httponly' => true,
				'samesite' => 'Lax',
			)
		);
	}

	/**
	 * User meta keys removed on uninstall.
	 *
	 * @return string[]
	 */
	public static function meta_keys() {
		return array( self::KEY_META, self::VERSION_META );
	}
}
