<?php
/**
 * Anti-bot integration: wp-login.php login, registration and lost password forms.
 *
 * @package OliSecurity
 */

if ( ! defined( 'ABSPATH' ) ) {
	exit;
}

/**
 * Protects the forms of wp-login.php (also when it is served at the private login address).
 *
 * The request is recognised with the login_form_{action} hooks, which only run on
 * wp-login.php. Logins from XML-RPC, the REST API, application passwords, WP-CLI or the
 * WooCommerce account page are not affected.
 */
class Olisec_Antibot_WP_Login {

	/**
	 * Current wp-login.php action ("login", "register", "lostpassword"), or "".
	 *
	 * @var string
	 */
	private static $screen = '';

	/**
	 * Registers hooks.
	 *
	 * @return void
	 */
	public static function init() {
		foreach ( array( 'login', 'register', 'lostpassword', 'retrievepassword' ) as $action ) {
			add_action( 'login_form_' . $action, array( __CLASS__, 'mark_screen' ), 1 );
		}
		add_action( 'login_form', array( __CLASS__, 'render_login' ) );
		add_action( 'register_form', array( __CLASS__, 'render_register' ) );
		add_action( 'lostpassword_form', array( __CLASS__, 'render_lostpassword' ) );

		// After the password check (20) and before the two-factor step (31) and the
		// lockout counter (99), which then counts a refused attempt as a failure.
		add_filter( 'authenticate', array( __CLASS__, 'check_login' ), 30, 1 );
		add_filter( 'registration_errors', array( __CLASS__, 'check_register' ), 10, 1 );
		add_action( 'lostpassword_post', array( __CLASS__, 'check_lostpassword' ), 5, 1 );
	}

	/**
	 * Records which wp-login.php screen is running.
	 *
	 * @return void
	 */
	public static function mark_screen() {
		$action       = str_replace( 'login_form_', '', current_action() );
		self::$screen = 'retrievepassword' === $action ? 'lostpassword' : $action;
	}

	/**
	 * Current wp-login.php screen (tests and other integrations).
	 *
	 * @return string
	 */
	public static function screen() {
		return self::$screen;
	}

	/**
	 * Login form fields.
	 *
	 * @return void
	 */
	public static function render_login() {
		Olisec_Antibot::render_fields( 'wp_login' );
	}

	/**
	 * Registration form fields.
	 *
	 * @return void
	 */
	public static function render_register() {
		Olisec_Antibot::render_fields( 'wp_register' );
	}

	/**
	 * Lost password form fields.
	 *
	 * @return void
	 */
	public static function render_lostpassword() {
		Olisec_Antibot::render_fields( 'wp_lostpassword' );
	}

	/**
	 * Whether this is a form POST.
	 *
	 * @return bool
	 */
	private static function is_post() {
		return isset( $_SERVER['REQUEST_METHOD'] ) && 'POST' === strtoupper( sanitize_text_field( wp_unslash( $_SERVER['REQUEST_METHOD'] ) ) );
	}

	/**
	 * Refuses a wp-login.php login that fails the check.
	 *
	 * The check runs whatever the password result is, so the answer never tells a bot
	 * whether the password was right. An empty form (no username) is left to WordPress.
	 *
	 * @param WP_User|WP_Error|null $user Result so far.
	 * @return WP_User|WP_Error|null
	 */
	public static function check_login( $user ) {
		// phpcs:ignore WordPress.Security.NonceVerification.Missing -- Presence check only; wp-login.php has no nonce.
		if ( 'login' !== self::$screen || ! self::is_post() || empty( $_POST['log'] ) || null === $user ) {
			return $user;
		}
		$result = Olisec_Antibot::verify( 'wp_login', Olisec_Antibot::input_from_post() );
		if ( $result['ok'] ) {
			return $user;
		}
		return new WP_Error( 'olisec_antibot', $result['message'] );
	}

	/**
	 * Refuses a wp-login.php registration that fails the check.
	 *
	 * @param WP_Error $errors Errors.
	 * @return WP_Error
	 */
	public static function check_register( $errors ) {
		if ( 'register' !== self::$screen || ! $errors instanceof WP_Error ) {
			return $errors;
		}
		$result = Olisec_Antibot::verify( 'wp_register', Olisec_Antibot::input_from_post() );
		if ( ! $result['ok'] ) {
			$errors->add( 'olisec_antibot', $result['message'] );
		}
		return $errors;
	}

	/**
	 * Stops a lost password request that fails the check (no email is sent).
	 *
	 * The WooCommerce form fires the same hook; it is handled by the WooCommerce
	 * integration with its own switch.
	 *
	 * @param WP_Error $errors Errors.
	 * @return void
	 */
	public static function check_lostpassword( $errors ) {
		if ( 'lostpassword' !== self::$screen || ! $errors instanceof WP_Error ) {
			return;
		}
		$result = Olisec_Antibot::verify( 'wp_lostpassword', Olisec_Antibot::input_from_post() );
		if ( ! $result['ok'] ) {
			$errors->add( 'olisec_antibot', $result['message'] );
		}
	}

	/**
	 * Forgets the current screen (tests).
	 *
	 * @return void
	 */
	public static function reset() {
		self::$screen = '';
	}
}
