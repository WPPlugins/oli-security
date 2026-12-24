<?php
/**
 * Privileged user audit: 2FA status and last login.
 *
 * @package OliSecurity
 */

if ( ! defined( 'ABSPATH' ) ) {
	exit;
}

/**
 * Lists administrators and editors for security review.
 */
class Olisec_User_Audit {

	/**
	 * User meta key for the last completed login timestamp.
	 */
	const LAST_LOGIN_META = '_olisec_last_login';

	/**
	 * Roles included in the audit by default.
	 *
	 * @return string[]
	 */
	public static function roles() {
		/**
		 * Filters which roles appear on the user audit screen.
		 *
		 * @param string[] $roles Role slugs.
		 */
		return array_values( array_filter( array_map( 'sanitize_key', (array) apply_filters( 'olisec_user_audit_roles', array( 'administrator', 'editor' ) ) ) ) );
	}

	/**
	 * Registers last-login tracking.
	 *
	 * @return void
	 */
	public static function init() {
		add_action( 'wp_login', array( __CLASS__, 'on_login' ), 20, 2 );
		add_action( 'olisec_2fa_authenticated', array( __CLASS__, 'on_2fa' ) );
	}

	/**
	 * Records last login for users who do not use 2FA (2FA users wait for the second step).
	 *
	 * @param string  $user_login Login.
	 * @param WP_User $user       User.
	 * @return void
	 */
	public static function on_login( $user_login, $user = null ) {
		if ( ! $user instanceof WP_User ) {
			$user = get_user_by( 'login', $user_login );
		}
		if ( ! $user instanceof WP_User ) {
			return;
		}
		if ( class_exists( 'Olisec_Two_Factor', false ) && Olisec_Two_Factor::uses_2fa( $user ) ) {
			return;
		}
		self::record( $user->ID );
	}

	/**
	 * Records last login after a successful second factor.
	 *
	 * @param WP_User $user User.
	 * @return void
	 */
	public static function on_2fa( $user ) {
		if ( $user instanceof WP_User ) {
			self::record( $user->ID );
		}
	}

	/**
	 * Stores the current time as last login.
	 *
	 * @param int $user_id User ID.
	 * @return void
	 */
	public static function record( $user_id ) {
		update_user_meta( (int) $user_id, self::LAST_LOGIN_META, time() );
	}

	/**
	 * Last login timestamp for a user, or 0.
	 *
	 * @param int $user_id User ID.
	 * @return int
	 */
	public static function last_login( $user_id ) {
		return absint( get_user_meta( (int) $user_id, self::LAST_LOGIN_META, true ) );
	}

	/**
	 * Rows for the audit table.
	 *
	 * @return array<int, array<string, mixed>>
	 */
	public static function rows() {
		$roles = self::roles();
		if ( ! $roles ) {
			return array();
		}

		$users = get_users(
			array(
				'role__in' => $roles,
				'orderby'  => 'login',
				'order'    => 'ASC',
				'number'   => 500,
			)
		);

		$rows = array();
		foreach ( $users as $user ) {
			if ( ! $user instanceof WP_User ) {
				continue;
			}
			$methods = array();
			$has_2fa = false;
			if ( class_exists( 'Olisec_Two_Factor', false ) && 'on' === Olisec_Plugin::two_factor_state() ) {
				$has_2fa = Olisec_Two_Factor::has_method( $user );
				foreach ( Olisec_Two_Factor::providers() as $key => $provider ) {
					if ( $provider->is_configured( $user ) ) {
						$methods[] = $key;
					}
				}
			}
			$enforced = class_exists( 'Olisec_Two_Factor', false ) && Olisec_Two_Factor::is_enforced( $user );
			$grace    = '';
			if ( $enforced && ! $has_2fa && class_exists( 'Olisec_Two_Factor', false ) ) {
				$deadline = Olisec_Two_Factor::grace_deadline( $user );
				if ( $deadline ) {
					$grace = Olisec_Two_Factor::grace_expired( $user )
						? 'expired'
						: wp_date( 'Y-m-d H:i', $deadline );
				} else {
					$grace = 'not_started';
				}
			}
			$last   = self::last_login( $user->ID );
			$rows[] = array(
				'ID'            => (int) $user->ID,
				'user_login'    => $user->user_login,
				'user_email'    => $user->user_email,
				'roles'         => implode( ', ', $user->roles ),
				'tfa'           => $has_2fa ? 'yes' : 'no',
				'tfa_methods'   => implode( ',', $methods ),
				'enforced'      => $enforced ? 'yes' : 'no',
				'grace'         => $grace,
				'last_login'    => $last ? wp_date( 'Y-m-d H:i:s', $last ) : '',
				'last_login_ts' => $last,
			);
		}

		return $rows;
	}
}
