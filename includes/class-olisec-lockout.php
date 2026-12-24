<?php
/**
 * Brute-force protection: failed attempt tracking and lockouts.
 *
 * @package OliSecurity
 */

if ( ! defined( 'ABSPATH' ) ) {
	exit;
}

/**
 * Per-IP and per-username lockouts with progressive durations.
 */
class Olisec_Lockout {

	/**
	 * Error codes replaced by a generic message.
	 *
	 * @var string[]
	 */
	const GENERIC_CODES = array( 'invalid_username', 'invalid_email', 'incorrect_password' );

	/**
	 * Registers hooks.
	 *
	 * @return void
	 */
	public static function init() {
		add_filter( 'authenticate', array( __CLASS__, 'pre_authenticate' ), 1, 2 );
		add_filter( 'authenticate', array( __CLASS__, 'filter_authenticate' ), 99, 2 );
		add_filter( 'application_password_is_api_request', array( __CLASS__, 'filter_app_password_request' ), PHP_INT_MAX );
		add_filter( 'rest_authentication_errors', array( __CLASS__, 'rest_authentication_errors' ), 100 );
		add_action( 'wp_login_failed', array( __CLASS__, 'on_login_failed' ), 10, 2 );
		add_action( 'wp_login', array( __CLASS__, 'on_login_success' ), 10, 2 );
		add_action( 'olisec_2fa_authenticated', array( __CLASS__, 'on_second_factor_success' ) );
		add_action( 'application_password_failed_authentication', array( __CLASS__, 'on_app_password_failed' ) );
		add_action( 'shutdown', array( __CLASS__, 'forget_counted_app_failures' ) );
		add_action( 'wp_authenticate_application_password_errors', array( __CLASS__, 'app_password_errors' ), 10, 2 );
		add_action( 'lostpassword_post', array( __CLASS__, 'lostpassword_post' ), PHP_INT_MAX, 2 );
		add_action( 'login_init', array( __CLASS__, 'gate_wp_login' ), 0 );
		// When already on/after init, call gate directly (same-priority mid-init never
		// fires). From plugins_loaded, schedule on init:0.
		if ( self::is_xmlrpc_request() ) {
			if ( doing_action( 'init' ) || did_action( 'init' ) ) {
				self::gate_xmlrpc();
			} else {
				add_action( 'init', array( __CLASS__, 'gate_xmlrpc' ), 0 );
			}
		}
	}

	/**
	 * Test-only override for XMLRPC_REQUEST. Null = use the constant. Never set in production.
	 *
	 * @var bool|null
	 */
	public static $xmlrpc_request = null;

	/**
	 * Whether this request is XML-RPC (or a test override says so).
	 *
	 * @return bool
	 */
	public static function is_xmlrpc_request() {
		if ( null !== self::$xmlrpc_request ) {
			return (bool) self::$xmlrpc_request;
		}
		return defined( 'XMLRPC_REQUEST' ) && XMLRPC_REQUEST;
	}

	/**
	 * Refuses wp-login.php credential POSTs from a locked IP before authentication runs.
	 *
	 * @return void
	 */
	public static function gate_wp_login() {
		$method = isset( $_SERVER['REQUEST_METHOD'] ) ? strtoupper( sanitize_text_field( wp_unslash( $_SERVER['REQUEST_METHOD'] ) ) ) : '';
		if ( ! self::enabled() || 'POST' !== $method ) {
			return;
		}
		// phpcs:ignore WordPress.Security.NonceVerification.Missing -- Gate before auth; no state change of our own.
		if ( empty( $_POST['log'] ) && empty( $_POST['pwd'] ) ) {
			return;
		}
		$ip = Olisec_IP::get_client_ip();
		if ( ! self::ip_lockouts_apply( $ip ) ) {
			return;
		}
		$lockout = self::find_active( 'ip', $ip );
		if ( ! $lockout ) {
			return;
		}
		login_header(
			__( 'Locked out', 'oli-security' ),
			'',
			self::lockout_error( $lockout )
		);
		login_footer();
		exit;
	}

	/**
	 * Refuses xmlrpc.php from a locked IP before methods are dispatched.
	 *
	 * @return void
	 * @throws WPDieException When the WordPress test suite is loaded (instead of exit).
	 */
	public static function gate_xmlrpc() {
		if ( ! self::enabled() ) {
			return;
		}
		$ip = Olisec_IP::get_client_ip();
		if ( ! self::ip_lockouts_apply( $ip ) ) {
			return;
		}
		$lockout = self::find_active( 'ip', $ip );
		if ( ! $lockout ) {
			return;
		}
		if ( ! headers_sent() ) {
			status_header( 403 );
			header( 'Content-Type: text/xml; charset=' . get_option( 'blog_charset' ) );
		}
		$msg = wp_strip_all_tags( self::lockout_error( $lockout )->get_error_message() );
		echo '<?xml version="1.0"?><methodResponse><fault><value><struct>'
			. '<member><name>faultCode</name><value><int>403</int></value></member>'
			. '<member><name>faultString</name><value><string>' . esc_html( $msg ) . '</string></value></member>'
			. '</struct></value></fault></methodResponse>';
		if ( class_exists( 'WPDieException', false ) ) {
			throw new WPDieException( esc_html( $msg ), 403 );
		}
		exit;
	}

	/**
	 * Whether a lost-password request should get the same answer as a valid one, so the
	 * form does not reveal which usernames and email addresses exist.
	 *
	 * @param WP_Error            $errors    Errors so far.
	 * @param WP_User|false|null  $user_data Account found, if any.
	 * @return bool
	 */
	public static function mask_lostpassword( $errors, $user_data ) {
		if ( ! Olisec_Settings::get( 'generic_login_errors' ) || $user_data instanceof WP_User ) {
			return false;
		}
		if ( ! $errors instanceof WP_Error ) {
			return true;
		}
		// An empty field is a typing error, not an enumeration signal.
		return ! $errors->get_error_code() || ! array_diff( $errors->get_error_codes(), array( 'invalid_email', 'invalidcombo' ) );
	}

	/**
	 * On wp-login.php, answers a lost-password request for an unknown account like a
	 * successful one ("check your email"). Other forms that fire this hook (WooCommerce
	 * My Account) keep their own behaviour.
	 *
	 * @param WP_Error           $errors    Errors.
	 * @param WP_User|false|null $user_data Account found, if any.
	 * @return void
	 */
	public static function lostpassword_post( $errors, $user_data = null ) {
		global $pagenow;
		if ( 'wp-login.php' !== $pagenow || ! self::mask_lostpassword( $errors, $user_data ) ) {
			return;
		}
		// phpcs:ignore WordPress.Security.NonceVerification.Recommended -- Same redirect target as core's lost-password handler.
		$redirect_to = ! empty( $_REQUEST['redirect_to'] ) && is_string( $_REQUEST['redirect_to'] ) ? esc_url_raw( wp_unslash( $_REQUEST['redirect_to'] ) ) : 'wp-login.php?checkemail=confirm';
		wp_safe_redirect( $redirect_to );
		exit;
	}

	/**
	 * Current time (overridable in tests).
	 *
	 * @return int
	 */
	public static function now() {
		/**
		 * Filters the timestamp used by the lockout logic.
		 *
		 * @param int $now Unix timestamp.
		 */
		return (int) apply_filters( 'olisec_lockout_now', time() );
	}

	/**
	 * Whether lockouts are enabled.
	 *
	 * @return bool
	 */
	public static function enabled() {
		return (bool) Olisec_Settings::get( 'lockout_enabled' );
	}

	/**
	 * Whether an IP is on the allowlist.
	 *
	 * @param string $ip IP.
	 * @return bool
	 */
	public static function is_allowlisted( $ip ) {
		return '' !== $ip && Olisec_IP::in_ranges( $ip, (array) Olisec_Settings::get( 'lockout_allowlist' ) );
	}

	/**
	 * Whether IP lockouts apply to an address.
	 *
	 * Addresses that look shared by many visitors (proxy, CDN node, load balancer) are not
	 * locked: one attacker would otherwise lock out everyone behind it. Username lockouts
	 * still apply. See Olisec_IP::is_shared().
	 *
	 * @param string $ip Client IP.
	 * @return bool
	 */
	public static function ip_lockouts_apply( $ip ) {
		return '' !== $ip && ! self::is_allowlisted( $ip ) && ! Olisec_IP::is_shared( $ip );
	}

	/**
	 * Normalises a login name (login or email) to the canonical user_login when it exists.
	 *
	 * @param string $username Submitted username or email.
	 * @return string
	 */
	public static function normalize_username( $username ) {
		$username = trim( (string) $username );
		if ( '' === $username ) {
			return '';
		}

		$user = get_user_by( 'login', $username );
		if ( ! $user && is_email( $username ) ) {
			$user = get_user_by( 'email', $username );
		}

		$value = $user ? $user->user_login : $username;
		return substr( strtolower( $value ), 0, 191 );
	}

	/**
	 * Core authentication callbacks that verify credentials, unhooked for locked requests.
	 *
	 * @var array<string, int>
	 */
	const CREDENTIAL_CALLBACKS = array(
		'wp_authenticate_username_password'    => 20,
		'wp_authenticate_email_password'       => 20,
		'wp_authenticate_application_password' => 20,
		'wp_authenticate_cookie'               => 30,
	);

	/**
	 * Lockout blocking the current authentication, if any.
	 *
	 * @var object|null
	 */
	private static $blocked = null;

	/**
	 * Callbacks unhooked by pre_authenticate(), restored by filter_authenticate().
	 *
	 * @var array<string, int>
	 */
	private static $unhooked = array();

	/**
	 * Lockout that applies to a login attempt, if any.
	 *
	 * Order: allowlisted IPs are never blocked; IP lockouts (unless the address is shared,
	 * see ip_lockouts_apply()); username lockouts, which do not apply to browsers holding a
	 * valid "trust this device" cookie of that account. A distributed attack can therefore
	 * lock a username, but not the account owner on a device they trusted, nor anyone on
	 * an allowlisted network.
	 *
	 * @param string $ip       Client IP.
	 * @param string $username Submitted username or email.
	 * @return object|null Lockout row.
	 */
	public static function get_active_lockout( $ip, $username = '' ) {
		if ( ! self::enabled() || self::is_allowlisted( $ip ) ) {
			return null;
		}

		if ( self::ip_lockouts_apply( $ip ) ) {
			$lockout = self::find_active( 'ip', $ip );
			if ( $lockout ) {
				return $lockout;
			}
		}

		$username = self::normalize_username( $username );
		if ( '' === $username ) {
			return null;
		}
		$lockout = self::find_active( 'user', $username );
		if ( $lockout && self::bypasses_user_lockout( $username, $ip ) ) {
			return null;
		}
		return $lockout;
	}

	/**
	 * Whether the current browser may ignore a username lockout of an account.
	 *
	 * @param string $username Canonical username.
	 * @param string $ip       Client IP.
	 * @return bool
	 */
	public static function bypasses_user_lockout( $username, $ip ) {
		$user   = get_user_by( 'login', $username );
		$bypass = $user instanceof WP_User && Olisec_Remember_Device::is_remembered( $user );

		/**
		 * Filters whether a request may ignore a username lockout.
		 *
		 * @param bool         $bypass   True when the browser is a trusted device of the account.
		 * @param WP_User|false $user    Account.
		 * @param string       $ip       Client IP.
		 */
		return (bool) apply_filters( 'olisec_user_lockout_bypass', $bypass, $user, $ip );
	}

	/**
	 * Early authentication filter (priority 1): refuses locked requests before any
	 * credential is checked, so a locked attacker learns nothing and costs no hashing.
	 *
	 * @param WP_User|WP_Error|null $user     Result so far.
	 * @param string                $username Submitted username.
	 * @return WP_User|WP_Error|null
	 */
	public static function pre_authenticate( $user, $username = '' ) {
		self::$blocked = null;
		$username      = is_string( $username ) ? trim( $username ) : '';
		if ( '' === $username || ! self::enabled() ) {
			return $user;
		}

		$ip = Olisec_IP::get_client_ip();
		if ( self::ip_lockouts_apply( $ip ) && Olisec_Settings::get( 'lockout_block_admin' ) && 'admin' === strtolower( $username ) && ! username_exists( 'admin' ) ) {
			self::lock( 'ip', $ip, 'admin_username' );
		}

		$lockout = self::get_active_lockout( $ip, $username );
		if ( ! $lockout ) {
			return $user;
		}

		self::$blocked = $lockout;
		foreach ( self::CREDENTIAL_CALLBACKS as $callback => $priority ) {
			if ( remove_filter( 'authenticate', $callback, $priority ) ) {
				self::$unhooked[ $callback ] = $priority;
			}
		}
		return self::lockout_error( $lockout );
	}

	/**
	 * Puts back the core credential callbacks unhooked for a locked request.
	 *
	 * @return void
	 */
	private static function restore_core_callbacks() {
		foreach ( self::$unhooked as $callback => $priority ) {
			add_filter( 'authenticate', $callback, $priority, 3 );
		}
		self::$unhooked = array();
	}

	/**
	 * Forgets the state of the current authentication (see Olisec_Two_Factor::reset_request_state()).
	 *
	 * @return void
	 */
	public static function reset_request_state() {
		self::restore_core_callbacks();
		self::$blocked              = null;
		self::$api_blocked          = null;
		self::$app_failures_counted = array();
	}

	/**
	 * Late authentication filter (priority 99): keeps locked requests refused whatever
	 * other plugins returned, restores the core callbacks and applies generic errors.
	 *
	 * @param WP_User|WP_Error|null $user     Result so far.
	 * @param string                $username Submitted username.
	 * @return WP_User|WP_Error|null
	 */
	public static function filter_authenticate( $user, $username = '' ) {
		self::restore_core_callbacks();

		if ( self::$blocked ) {
			$lockout       = self::$blocked;
			self::$blocked = null;
			return self::lockout_error( $lockout );
		}

		$username = is_string( $username ) ? $username : '';
		if ( '' !== $username && self::enabled() ) {
			$lockout = self::get_active_lockout( Olisec_IP::get_client_ip(), $username );
			if ( $lockout ) {
				return self::lockout_error( $lockout );
			}
		}

		if ( is_wp_error( $user ) && Olisec_Settings::get( 'generic_login_errors' ) ) {
			$code = $user->get_error_code();
			if ( in_array( $code, self::GENERIC_CODES, true ) ) {
				return new WP_Error( $code, self::generic_message() );
			}
		}

		return $user;
	}

	/**
	 * Generic credentials error.
	 *
	 * @return string
	 */
	public static function generic_message() {
		return sprintf(
			'<strong>%1$s</strong> %2$s',
			esc_html__( 'Error:', 'oli-security' ),
			esc_html__( 'The username, email address or password is incorrect.', 'oli-security' )
		);
	}

	/**
	 * Builds the lockout error.
	 *
	 * @param object $lockout Lockout row.
	 * @return WP_Error
	 */
	public static function lockout_error( $lockout ) {
		$remaining = max( 60, (int) $lockout->expires_at - self::now() );
		return new WP_Error(
			'olisec_locked_out',
			sprintf(
				'<strong>%1$s</strong> %2$s',
				esc_html__( 'Error:', 'oli-security' ),
				esc_html(
					sprintf(
						/* translators: %s: human readable duration, e.g. "15 mins". */
						__( 'Too many failed login attempts. Please try again in %s.', 'oli-security' ),
						human_time_diff( 0, $remaining )
					)
				)
			)
		);
	}

	/**
	 * Records a failed login.
	 *
	 * @param string        $username Username.
	 * @param WP_Error|null $error    Error (WP 5.4+).
	 * @return void
	 */
	public static function on_login_failed( $username, $error = null ) {
		if ( $error instanceof WP_Error && 'olisec_locked_out' === $error->get_error_code() ) {
			return;
		}
		$type = ( defined( 'XMLRPC_REQUEST' ) && XMLRPC_REQUEST ) ? 'xmlrpc' : 'login';
		self::record_failure( Olisec_IP::get_client_ip(), (string) $username, $type );
	}

	/**
	 * Application password error codes that count toward the IP lockout: a wrong password
	 * for an account that exists. Everything else (unknown username or email, feature
	 * unavailable, banned or locked-out requests) says nothing about password guessing.
	 *
	 * @var string[]
	 */
	const APP_PASSWORD_COUNTED_CODES = array( 'incorrect_password' );

	/**
	 * Application password failures already counted by this request ("ip\0username").
	 *
	 * One HTTP request carries one Authorization header, so it is at most one failure,
	 * however many times WordPress resolves the current user during that request.
	 *
	 * @var array<string, true>
	 */
	private static $app_failures_counted = array();

	/**
	 * Records a failed application password (REST basic auth) attempt.
	 *
	 * - Only a wrong password for an existing account counts (`incorrect_password`). A Basic
	 *   header with an unknown login (a staging htpasswd, a scanner) is not a login attempt.
	 * - It counts toward the IP lockout only. The username is not recorded, so these failures
	 *   never add up toward a username lockout: anyone who knows an administrator's login could
	 *   otherwise lock that account from any number of IP addresses with fake Basic headers.
	 *   An application password is 24 random characters, so the IP lockout is enough against
	 *   guessing.
	 * - XML-RPC is skipped: the failed login of the same request is already counted through
	 *   `wp_login_failed` (type xmlrpc), which would count it twice.
	 * - One failure per request, whatever the number of times the user is resolved.
	 *
	 * @param WP_Error $error Error.
	 * @return void
	 */
	public static function on_app_password_failed( $error ) {
		$code = $error instanceof WP_Error ? (string) $error->get_error_code() : '';
		if ( ! in_array( $code, self::APP_PASSWORD_COUNTED_CODES, true ) || self::is_xmlrpc_request() ) {
			return;
		}
		$ip  = Olisec_IP::get_client_ip();
		$raw = isset( $_SERVER['PHP_AUTH_USER'] ) && is_string( $_SERVER['PHP_AUTH_USER'] ) ? sanitize_user( sanitize_text_field( wp_unslash( $_SERVER['PHP_AUTH_USER'] ) ) ) : ''; // phpcs:ignore WordPressVIPMinimum.Variables.ServerVariables.BasicAuthentication -- Username only, used to count a request once.
		// The request time is part of the key, so a worker that serves many requests (FrankenPHP,
		// RoadRunner, Swoole, a WP-CLI loop) does not carry the guard from one request to the next.
		// Falls back to microtime() when PHP did not fill the variable (CLI).
		$request_time = isset( $_SERVER['REQUEST_TIME_FLOAT'] ) ? (float) wp_unslash( $_SERVER['REQUEST_TIME_FLOAT'] ) : microtime( true ); // phpcs:ignore WordPress.Security.ValidatedSanitizedInput.InputNotSanitized -- Cast to float.
		$time         = sprintf( '%.6F', $request_time );
		$key          = $time . "\0" . $ip . "\0" . $raw;
		if ( isset( self::$app_failures_counted[ $key ] ) ) {
			return;
		}
		self::$app_failures_counted[ $key ] = true;
		self::record_failure( $ip, '', 'app_password' );
	}

	/**
	 * Forgets the failures counted by this request (shutdown, for persistent runtimes).
	 *
	 * @return void
	 */
	public static function forget_counted_app_failures() {
		self::$app_failures_counted = array();
	}

	/**
	 * Rejects otherwise valid application passwords while locked out.
	 *
	 * @param WP_Error $errors Errors object.
	 * @param WP_User  $user   User.
	 * @return void
	 */
	public static function app_password_errors( $errors, $user ) {
		if ( ! self::enabled() || ! ( $errors instanceof WP_Error ) || ! ( $user instanceof WP_User ) ) {
			return;
		}
		// IP lockout only: a username lockout (set by failed logins from anywhere, XML-RPC for
		// one) must not stop a client that holds a valid application password.
		$lockout = self::get_active_lockout( Olisec_IP::get_client_ip(), '' );
		if ( $lockout ) {
			$errors->add( 'olisec_locked_out', wp_strip_all_tags( self::lockout_error( $lockout )->get_error_message() ) );
		}
	}

	/**
	 * Lockout of the current application password request, if any.
	 *
	 * @var object|null
	 */
	private static $api_blocked = null;

	/**
	 * Whether a Basic login names an existing account, looked up the way core does it
	 * (login, then email address).
	 *
	 * @param string $login Login or email from the Authorization header.
	 * @return bool
	 */
	private static function basic_login_exists( $login ) {
		if ( ! is_string( $login ) ) {
			return false;
		}
		// WordPress stores a login as sanitize_user() returns it and an email address as
		// sanitize_email() returns it. Every value handed to get_user_by() is sanitized first,
		// because get_user_by() is pluggable and a replacement may not sanitize its argument.
		$login = sanitize_text_field( $login );
		if ( '' === $login ) {
			return false;
		}
		$user_login = sanitize_user( $login, true );
		if ( '' !== $user_login && get_user_by( 'login', $user_login ) ) {
			return true;
		}
		$email = sanitize_email( $login );
		if ( '' === $email || ! is_email( $email ) ) {
			return false;
		}
		return false !== get_user_by( 'email', $email );
	}

	/**
	 * Stops locked application password requests before the password hash is checked.
	 *
	 * @param bool $is_api_request Whether the request may use an application password.
	 * @return bool
	 */
	public static function filter_app_password_request( $is_api_request ) {
		self::$api_blocked = null;
		if ( ! $is_api_request || ! isset( $_SERVER['PHP_AUTH_USER'] ) ) { // phpcs:ignore WordPressVIPMinimum.Variables.ServerVariables.BasicAuthentication -- Presence check only.
			return $is_api_request;
		}
		// A Basic login that is not a WordPress account (a staging htpasswd, a scanner) is not an
		// application password attempt: core would answer 401 invalid_username, even on public
		// routes such as the consent log or the CSP report. Treat the request as anonymous.
		// This runs before the enabled() test on purpose: the 401 on public routes is core's
		// behaviour, not a lockout feature, so the fix holds whether lockouts are on or off.
		// Nothing is weakened: an application password can only belong to an existing account, the
		// answer for existing accounts (incorrect_password) is unchanged, and protected routes
		// still refuse an anonymous visitor. A WooCommerce key (ck_...) sent as the Basic login is
		// not an account either: WooCommerce keeps its own error, and it is no longer counted here.
		// The Basic login is sanitized before it is looked up, because get_user_by() is pluggable
		// and a replacement may not sanitize its argument. A value that is not a string (an array)
		// cannot be an account either.
		// Read, type checked and sanitized here, before anything looks the value up.
		$basic_login = is_string( $_SERVER['PHP_AUTH_USER'] ) ? sanitize_text_field( wp_unslash( $_SERVER['PHP_AUTH_USER'] ) ) : ''; // phpcs:ignore WordPressVIPMinimum.Variables.ServerVariables.BasicAuthentication -- Username only.
		if ( '' === $basic_login || ! self::basic_login_exists( $basic_login ) ) {
			return false;
		}
		if ( ! self::enabled() ) {
			return $is_api_request;
		}
		// IP lockout only (see app_password_errors()).
		$lockout = self::get_active_lockout( Olisec_IP::get_client_ip(), '' );
		if ( $lockout ) {
			self::$api_blocked = $lockout;
			return false;
		}
		return $is_api_request;
	}

	/**
	 * Returns the lockout error to REST clients refused by filter_app_password_request().
	 *
	 * @param WP_Error|null|true $result Current result.
	 * @return WP_Error|null|true
	 */
	public static function rest_authentication_errors( $result ) {
		if ( ! self::$api_blocked || true === $result ) {
			return $result;
		}
		$error = self::lockout_error( self::$api_blocked );
		return new WP_Error( 'olisec_locked_out', wp_strip_all_tags( $error->get_error_message() ), array( 'status' => 429 ) );
	}

	/**
	 * Clears the username counter after a successful login.
	 *
	 * While the second step is still pending, only password failures are cleared: failed
	 * second-factor codes keep counting toward the username lockout for the whole window,
	 * however often the password is entered again.
	 *
	 * @param string       $user_login Login.
	 * @param WP_User|null $user       User.
	 * @return void
	 */
	public static function on_login_success( $user_login, $user = null ) {
		/** This filter is documented in includes/class-olisec-activity-log.php */
		$pending = $user instanceof WP_User && apply_filters( 'olisec_login_pending_2fa', false, $user );
		self::clear_user_attempts( $user_login, $pending ? array( 'login' ) : array() );
	}

	/**
	 * Clears every attempt of a user once the second factor is verified.
	 *
	 * @param WP_User $user User.
	 * @return void
	 */
	public static function on_second_factor_success( $user ) {
		if ( $user instanceof WP_User ) {
			self::clear_user_attempts( $user->user_login );
		}
	}

	/**
	 * Deletes recorded attempts of a username.
	 *
	 * @param string   $user_login Login.
	 * @param string[] $types      Attempt types to delete, all when empty.
	 * @return void
	 */
	private static function clear_user_attempts( $user_login, array $types = array() ) {
		global $wpdb;
		$username = self::normalize_username( $user_login );
		if ( '' === $username ) {
			return;
		}
		$table = Olisec_Installer::table( 'olisec_attempts' );
		if ( ! $types ) {
			$wpdb->delete( $table, array( 'username' => $username ), array( '%s' ) ); // phpcs:ignore WordPress.DB.DirectDatabaseQuery.DirectQuery, WordPress.DB.DirectDatabaseQuery.NoCaching -- Custom table.
			return;
		}
		foreach ( $types as $type ) {
			$wpdb->delete( // phpcs:ignore WordPress.DB.DirectDatabaseQuery.DirectQuery, WordPress.DB.DirectDatabaseQuery.NoCaching -- Custom table.
				$table,
				array(
					'username' => $username,
					'type'     => $type,
				),
				array( '%s', '%s' )
			);
		}
	}

	/**
	 * Records a failure and creates lockouts when thresholds are reached.
	 *
	 * @param string $ip       Client IP.
	 * @param string $username Submitted username (may be empty).
	 * @param string $type     Attempt type: login, 2fa, app_password.
	 * @return object|null Lockout created, if any.
	 */
	public static function record_failure( $ip, $username, $type = 'login' ) {
		global $wpdb;

		if ( ! self::enabled() || self::is_allowlisted( $ip ) ) {
			return null;
		}

		$table    = Olisec_Installer::table( 'olisec_attempts' );
		$username = self::normalize_username( $username );
		$now      = self::now();

		$wpdb->insert( // phpcs:ignore WordPress.DB.DirectDatabaseQuery.DirectQuery, WordPress.DB.DirectDatabaseQuery.NoCaching -- Custom table.
			$table,
			array(
				'ip'         => substr( (string) $ip, 0, 45 ),
				'username'   => $username,
				'type'       => sanitize_key( $type ),
				'created_at' => $now,
			),
			array( '%s', '%s', '%s', '%d' )
		);

		$since   = $now - (int) Olisec_Settings::get( 'lockout_window' ) * MINUTE_IN_SECONDS;
		$lockout = null;

		if ( self::ip_lockouts_apply( $ip ) ) {
			$ip_count = (int) $wpdb->get_var( // phpcs:ignore WordPress.DB.DirectDatabaseQuery.DirectQuery, WordPress.DB.DirectDatabaseQuery.NoCaching -- Real-time counter.
				$wpdb->prepare( 'SELECT COUNT(*) FROM %i WHERE ip = %s AND created_at >= %d', $table, $ip, $since )
			);
			if ( $ip_count >= (int) Olisec_Settings::get( 'lockout_ip_threshold' ) ) {
				$lockout = self::lock( 'ip', $ip, 'too_many_attempts' );
			}
		}

		if ( '' !== $username ) {
			$user_count = (int) $wpdb->get_var( // phpcs:ignore WordPress.DB.DirectDatabaseQuery.DirectQuery, WordPress.DB.DirectDatabaseQuery.NoCaching -- Real-time counter.
				$wpdb->prepare( 'SELECT COUNT(*) FROM %i WHERE username = %s AND created_at >= %d', $table, $username, $since )
			);
			if ( $user_count >= (int) Olisec_Settings::get( 'lockout_user_threshold' ) ) {
				$user_lockout = self::lock( 'user', $username, 'too_many_attempts' );
				$lockout      = $lockout ? $lockout : $user_lockout;
			}
		}

		return $lockout;
	}

	/**
	 * Computes the lockout duration in seconds for a value, applying progressive escalation.
	 *
	 * @param string $type  ip|user.
	 * @param string $value IP or username.
	 * @return int
	 */
	public static function compute_duration( $type, $value ) {
		global $wpdb;

		$base = (int) Olisec_Settings::get( 'lockout_duration' ) * MINUTE_IN_SECONDS;
		$max  = (int) Olisec_Settings::get( 'lockout_max_duration' ) * MINUTE_IN_SECONDS;

		if ( ! Olisec_Settings::get( 'lockout_progressive' ) ) {
			return (int) min( $base, max( $base, $max ), self::type_cap( $type ) );
		}

		$previous = (int) $wpdb->get_var( // phpcs:ignore WordPress.DB.DirectDatabaseQuery.DirectQuery, WordPress.DB.DirectDatabaseQuery.NoCaching -- Real-time counter.
			$wpdb->prepare(
				'SELECT COUNT(*) FROM %i WHERE type = %s AND value = %s AND created_at >= %d',
				Olisec_Installer::table( 'olisec_lockouts' ),
				$type,
				$value,
				self::now() - DAY_IN_SECONDS
			)
		);

		$duration = $base * ( 2 ** min( $previous, 16 ) );
		return (int) min( $duration, max( $base, $max ), self::type_cap( $type ) );
	}

	/**
	 * Upper bound of a lockout duration by type. Username lockouts can be triggered by
	 * anyone who knows the username, so they are capped lower (60 minutes by default)
	 * than IP lockouts.
	 *
	 * @param string $type ip|user.
	 * @return int Seconds.
	 */
	private static function type_cap( $type ) {
		if ( 'user' !== $type ) {
			return PHP_INT_MAX;
		}
		return max( MINUTE_IN_SECONDS, (int) Olisec_Settings::get( 'lockout_user_max_duration' ) * MINUTE_IN_SECONDS );
	}

	/**
	 * Creates a lockout unless one is already active.
	 *
	 * @param string $type   ip|user.
	 * @param string $value  IP or username.
	 * @param string $reason Reason code.
	 * @return object|null Lockout row.
	 */
	public static function lock( $type, $value, $reason ) {
		global $wpdb;

		$value = 'user' === $type ? self::normalize_username( $value ) : (string) $value;
		if ( '' === $value ) {
			return null;
		}

		$existing = self::find_active( $type, $value );
		if ( $existing ) {
			return $existing;
		}

		$now      = self::now();
		$duration = self::compute_duration( $type, $value );
		$table    = Olisec_Installer::table( 'olisec_lockouts' );

		$wpdb->insert( // phpcs:ignore WordPress.DB.DirectDatabaseQuery.DirectQuery, WordPress.DB.DirectDatabaseQuery.NoCaching -- Custom table.
			$table,
			array(
				'type'       => $type,
				'value'      => $value,
				'reason'     => sanitize_key( $reason ),
				'created_at' => $now,
				'expires_at' => $now + $duration,
			),
			array( '%s', '%s', '%s', '%d', '%d' )
		);

		// Each lockout requires a fresh run of failures once it expires.
		$wpdb->delete( Olisec_Installer::table( 'olisec_attempts' ), array( 'ip' === $type ? 'ip' : 'username' => $value ), array( '%s' ) ); // phpcs:ignore WordPress.DB.DirectDatabaseQuery.DirectQuery, WordPress.DB.DirectDatabaseQuery.NoCaching -- Custom table.

		$lockout = self::find_active( $type, $value );

		/**
		 * Fires when a lockout is created.
		 *
		 * @param string $type     ip|user.
		 * @param string $value    IP or username.
		 * @param int    $duration Duration in seconds.
		 * @param string $reason   Reason code.
		 */
		do_action( 'olisec_lockout', $type, $value, $duration, $reason );

		self::maybe_notify( $type, $value, $duration, $reason );

		return $lockout;
	}

	/**
	 * Active lockout for a type/value.
	 *
	 * @param string $type  ip|user.
	 * @param string $value Value.
	 * @return object|null
	 */
	public static function find_active( $type, $value ) {
		global $wpdb;
		return $wpdb->get_row( // phpcs:ignore WordPress.DB.DirectDatabaseQuery.DirectQuery, WordPress.DB.DirectDatabaseQuery.NoCaching -- Real-time state.
			$wpdb->prepare(
				'SELECT * FROM %i WHERE type = %s AND value = %s AND expires_at > %d ORDER BY expires_at DESC LIMIT 1',
				Olisec_Installer::table( 'olisec_lockouts' ),
				$type,
				$value,
				self::now()
			)
		);
	}

	/**
	 * Lists active lockouts.
	 *
	 * @return object[]
	 */
	public static function list_active() {
		global $wpdb;
		return (array) $wpdb->get_results( // phpcs:ignore WordPress.DB.DirectDatabaseQuery.DirectQuery, WordPress.DB.DirectDatabaseQuery.NoCaching -- Real-time state.
			$wpdb->prepare(
				'SELECT * FROM %i WHERE expires_at > %d ORDER BY expires_at DESC',
				Olisec_Installer::table( 'olisec_lockouts' ),
				self::now()
			)
		);
	}

	/**
	 * Releases lockouts. Without arguments every active lockout is released.
	 *
	 * @param int|null $id Lockout ID.
	 * @return int Number of released lockouts.
	 */
	public static function release( $id = null ) {
		global $wpdb;

		$table = Olisec_Installer::table( 'olisec_lockouts' );
		$now   = self::now();

		if ( null === $id ) {
			$released = $wpdb->query( $wpdb->prepare( 'UPDATE %i SET expires_at = %d WHERE expires_at > %d', $table, $now, $now ) ); // phpcs:ignore WordPress.DB.DirectDatabaseQuery.DirectQuery, WordPress.DB.DirectDatabaseQuery.NoCaching -- Custom table.
			$wpdb->query( $wpdb->prepare( 'DELETE FROM %i', Olisec_Installer::table( 'olisec_attempts' ) ) ); // phpcs:ignore WordPress.DB.DirectDatabaseQuery.DirectQuery, WordPress.DB.DirectDatabaseQuery.NoCaching -- Custom table.
		} else {
			$released = $wpdb->query( $wpdb->prepare( 'UPDATE %i SET expires_at = %d WHERE id = %d AND expires_at > %d', $table, $now, (int) $id, $now ) ); // phpcs:ignore WordPress.DB.DirectDatabaseQuery.DirectQuery, WordPress.DB.DirectDatabaseQuery.NoCaching -- Custom table.
		}

		$released = (int) $released;
		if ( $released > 0 ) {
			/**
			 * Fires after lockouts are released manually.
			 *
			 * @param int      $released Number released.
			 * @param int|null $id       Lockout ID or null for all.
			 */
			do_action( 'olisec_lockouts_released', $released, $id );
		}

		return $released;
	}

	/**
	 * Deletes stale attempts and old lockouts (daily cron).
	 *
	 * @return void
	 */
	public static function cleanup() {
		global $wpdb;
		$now    = self::now();
		$window = max( DAY_IN_SECONDS, (int) Olisec_Settings::get( 'lockout_window' ) * MINUTE_IN_SECONDS );

		$wpdb->query( $wpdb->prepare( 'DELETE FROM %i WHERE created_at < %d', Olisec_Installer::table( 'olisec_attempts' ), $now - $window ) ); // phpcs:ignore WordPress.DB.DirectDatabaseQuery.DirectQuery, WordPress.DB.DirectDatabaseQuery.NoCaching -- Custom table.
		$wpdb->query( $wpdb->prepare( 'DELETE FROM %i WHERE expires_at < %d', Olisec_Installer::table( 'olisec_lockouts' ), $now - 7 * DAY_IN_SECONDS ) ); // phpcs:ignore WordPress.DB.DirectDatabaseQuery.DirectQuery, WordPress.DB.DirectDatabaseQuery.NoCaching -- Custom table.
	}

	/**
	 * Sends a lockout notification when enabled (max 10 per hour).
	 *
	 * @param string $type     ip|user.
	 * @param string $value    Value.
	 * @param int    $duration Seconds.
	 * @param string $reason   Reason.
	 * @return void
	 */
	private static function maybe_notify( $type, $value, $duration, $reason ) {
		if ( ! Olisec_Settings::get( 'lockout_notify' ) ) {
			return;
		}

		$to = Olisec_File_Scanner::alert_recipients();
		if ( ! $to ) {
			return;
		}

		$sent = (int) get_transient( 'olisec_lockout_notices' );
		if ( $sent >= 10 ) {
			return;
		}
		set_transient( 'olisec_lockout_notices', $sent + 1, HOUR_IN_SECONDS );

		$subject = sprintf(
			/* translators: %s: site name. */
			__( '[%s] Login lockout', 'oli-security' ),
			wp_specialchars_decode( get_bloginfo( 'name' ), ENT_QUOTES )
		);

		$body = sprintf(
			/* translators: 1: "IP address" or "username", 2: the locked value, 3: duration, 4: reason code. */
			__( "A lockout was triggered on your site.\n\nLocked %1\$s: %2\$s\nDuration: %3\$s\nReason: %4\$s\n\nYou can release lockouts under Settings > Oli Security > Login security.", 'oli-security' ),
			'ip' === $type ? __( 'IP address', 'oli-security' ) : __( 'username', 'oli-security' ),
			$value,
			human_time_diff( 0, $duration ),
			$reason
		);

		wp_mail( $to, $subject, $body );
	}
}
