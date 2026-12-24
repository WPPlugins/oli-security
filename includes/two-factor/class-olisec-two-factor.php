<?php
/**
 * Two-factor authentication core: login flow, enforcement and API policy.
 *
 * The login interception, login nonce and rate limiting logic is adapted from
 * Two_Factor_Core in the "Two-Factor" plugin (https://github.com/WordPress/two-factor),
 * Copyright its contributors, GPL-2.0-or-later. Names, hooks and storage keys are
 * prefixed so both plugins can be installed side by side.
 *
 * @package OliSecurity
 */

if ( ! defined( 'ABSPATH' ) ) {
	exit;
}

/**
 * Two-factor core.
 */
class Olisec_Two_Factor {

	const NONCE_META       = '_olisec_login_nonce';
	const FAILED_META      = '_olisec_failed_count';
	const LAST_FAILED_META = '_olisec_last_failed';
	const GRACE_META       = '_olisec_grace_start';
	const SESSION_KEY      = 'olisec-2fa';
	const ACTION           = 'olisec_2fa';
	const NONCE_LIFETIME   = 10 * MINUTE_IN_SECONDS;
	const REAUTH_WINDOW    = 5 * MINUTE_IN_SECONDS;

	/**
	 * Provider instances.
	 *
	 * @var Olisec_Provider[]|null
	 */
	private static $providers = null;

	/**
	 * Session tokens created during password authentication in this request.
	 *
	 * @var string[]
	 */
	private static $password_auth_tokens = array();

	/**
	 * Users authenticated with an application password in this request.
	 *
	 * @var int[]
	 */
	private static $app_password_user_ids = array();

	/**
	 * Remembered-device cache per user for this request.
	 *
	 * @var array<int, bool>
	 */
	private static $remembered = array();

	/**
	 * Re-entrancy guard for enforce_session().
	 *
	 * @var bool
	 */
	private static $enforcing = false;

	/**
	 * Users whose refused request was already logged in this request.
	 *
	 * @var array<int, bool>
	 */
	private static $setup_logged = array();

	/**
	 * Whether rest_api_init has armed the grace-user restore bridge for this request.
	 * Set only from rest_api_init — never from URL inspection (M7).
	 *
	 * @var bool
	 */
	private static $rest_bridge_active = false;

	/**
	 * User id entering the WooCommerce REST authenticator (determine_current_user priority 14).
	 *
	 * Null until that callback has run for this request.
	 *
	 * @var int|false|null
	 */
	private static $user_id_before_wc_auth = null;

	/**
	 * User id established by a WooCommerce REST key that WC_REST_Authentication validated.
	 *
	 * Zero unless the id appeared between priority 14 and 16 and the WooCommerce auth
	 * object shows a validated key for that same id. Cookie, nonce and application
	 * password authentication never set it.
	 *
	 * @var int
	 */
	private static $wc_key_user_id = 0;

	/**
	 * Forgets what was learned about the current request. Long-running processes (WP-CLI
	 * loops, test suites) call it between requests; user IDs can be reused.
	 *
	 * @return void
	 */
	public static function reset_request_state() {
		self::$password_auth_tokens   = array();
		self::$app_password_user_ids  = array();
		self::$remembered             = array();
		self::$enforcing              = false;
		self::$setup_logged           = array();
		self::$rest_bridge_active     = false;
		self::$user_id_before_wc_auth = null;
		self::$wc_key_user_id         = 0;
		remove_filter( 'determine_current_user', array( __CLASS__, 'rest_restore_grace_user' ), 101 );
	}

	/**
	 * Registers hooks.
	 *
	 * @return void
	 */
	public static function init() {
		add_filter( 'authenticate', array( __CLASS__, 'filter_authenticate' ), 31 );
		add_action( 'application_password_did_authenticate', array( __CLASS__, 'app_password_did_authenticate' ) );
		add_filter( 'wp_is_application_passwords_available', array( __CLASS__, 'filter_app_passwords_available' ) );
		add_action( 'set_auth_cookie', array( __CLASS__, 'collect_auth_cookie_tokens' ) );
		add_action( 'set_logged_in_cookie', array( __CLASS__, 'collect_auth_cookie_tokens' ) );
		add_action( 'wp_login', array( __CLASS__, 'wp_login' ), PHP_INT_MAX, 2 );
		// Snapshot the user id immediately before WooCommerce (priority 15) and record a
		// validated key immediately after it, before cookies' logged-in check and
		// application passwords (both priority 20).
		add_filter( 'determine_current_user', array( __CLASS__, 'note_user_before_woocommerce' ), 14 );
		add_filter( 'determine_current_user', array( __CLASS__, 'note_woocommerce_key_user' ), 16 );
		add_filter( 'determine_current_user', array( __CLASS__, 'enforce_session' ), 100 );
		// WooCommerce calls authenticate() again from authentication_fallback (priority 8)
		// when the user was resolved before the request was known to be REST. Record the
		// same proof there, still only from the auth object's validated key.
		add_filter( 'rest_authentication_errors', array( __CLASS__, 'note_woocommerce_key_fallback' ), 9 );
		add_action( 'update_option_' . Olisec_Settings::OPTION, array( __CLASS__, 'clear_untargeted_grace' ) );
		add_filter( 'attach_session_information', array( __CLASS__, 'attach_session_information' ), 10, 2 );
		// Real REST only (REST_REQUEST / rest_api_init) — never from ?rest_route= on admin (M7).
		add_action( 'rest_api_init', array( __CLASS__, 'register_rest_session_bridge' ), 0 );
		// serve_request() only. rest_do_request() never calls this filter, so a webhook
		// or a cron job that dispatches internally is not turned into a 403.
		add_filter( 'rest_authentication_errors', array( __CLASS__, 'rest_setup_required' ), 101 );
		add_action( 'login_form_' . self::ACTION, array( __CLASS__, 'login_form_handler' ) );
		add_filter( 'olisec_login_pending_2fa', array( __CLASS__, 'filter_login_pending' ), 10, 2 );
		add_filter( 'wp_login_errors', array( __CLASS__, 'login_errors' ) );
		add_action( 'login_enqueue_scripts', array( __CLASS__, 'login_styles' ) );
		add_action( 'admin_notices', array( __CLASS__, 'enforcement_notice' ) );
		add_action( 'admin_init', array( __CLASS__, 'enforce_setup' ) );
		add_filter( 'login_redirect', array( __CLASS__, 'setup_redirect' ), PHP_INT_MAX, 3 );
		add_filter( 'woocommerce_login_redirect', array( __CLASS__, 'setup_redirect' ), PHP_INT_MAX, 2 );
		add_filter( 'manage_users_columns', array( __CLASS__, 'users_column' ) );
		add_filter( 'manage_users_custom_column', array( __CLASS__, 'users_column_value' ), 10, 3 );

		Olisec_Two_Factor_Profile::init();
		Olisec_Remember_Device::init();
	}

	/*
	 * ------------------------------------------------------------------
	 * Providers and user state.
	 * ------------------------------------------------------------------
	 */

	/**
	 * Provider instances keyed by provider key.
	 *
	 * @return Olisec_Provider[]
	 */
	public static function providers() {
		if ( null === self::$providers ) {
			$providers = array(
				'totp'         => new Olisec_Provider_Totp(),
				'email'        => new Olisec_Provider_Email(),
				'backup_codes' => new Olisec_Provider_Backup_Codes(),
			);

			/**
			 * Filters the available two-factor providers.
			 *
			 * @param Olisec_Provider[] $providers Providers keyed by key.
			 */
			$providers = apply_filters( 'olisec_2fa_providers', $providers );

			self::$providers = array_filter(
				(array) $providers,
				static function ( $provider ) {
					return $provider instanceof Olisec_Provider;
				}
			);
		}
		return self::$providers;
	}

	/**
	 * One provider.
	 *
	 * @param string $key Key.
	 * @return Olisec_Provider|null
	 */
	public static function provider( $key ) {
		$providers = self::providers();
		return isset( $providers[ $key ] ) ? $providers[ $key ] : null;
	}

	/**
	 * Whether the user configured a primary method (authenticator app or email).
	 *
	 * @param WP_User $user User.
	 * @return bool
	 */
	public static function has_method( WP_User $user ) {
		foreach ( self::providers() as $key => $provider ) {
			if ( 'backup_codes' !== $key && $provider->is_configured( $user ) ) {
				return true;
			}
		}
		return false;
	}

	/**
	 * Whether the user's role requires two-factor authentication.
	 *
	 * @param WP_User $user User.
	 * @return bool
	 */
	public static function is_enforced( WP_User $user ) {
		$required = array_map( 'strval', (array) Olisec_Settings::get( 'tfa_enforced_roles' ) );
		$roles    = array_map( 'strval', (array) $user->roles );
		// Checked role slugs only. Capabilities, a missing role object, and a capability
		// granted directly on the user do not add a requirement. The stored list is kept
		// as it was saved.
		$enforced = array() !== array_intersect( $roles, $required );

		/**
		 * Filters whether two-factor is mandatory for a user.
		 *
		 * @param bool    $enforced Enforced.
		 * @param WP_User $user     User.
		 */
		return (bool) apply_filters( 'olisec_2fa_enforced_for_user', $enforced, $user );
	}

	/**
	 * End of the grace period, or null when it has not started.
	 *
	 * @param WP_User $user User.
	 * @return int|null
	 */
	public static function grace_deadline( WP_User $user ) {
		$start = (int) get_user_meta( $user->ID, self::GRACE_META, true );
		if ( ! $start ) {
			return null;
		}
		return $start + (int) Olisec_Settings::get( 'tfa_grace_days' ) * DAY_IN_SECONDS;
	}

	/**
	 * Whether an enforced user without a method is past the grace period.
	 *
	 * @param WP_User $user User.
	 * @return bool
	 */
	public static function grace_expired( WP_User $user ) {
		if ( ! self::is_enforced( $user ) || self::has_method( $user ) ) {
			return false;
		}
		$deadline = self::grace_deadline( $user );
		return null !== $deadline && time() >= $deadline;
	}

	/**
	 * Starts the grace period of an enforced user without a method.
	 *
	 * @param WP_User $user User.
	 * @return void
	 */
	public static function maybe_start_grace( WP_User $user ) {
		if ( ! self::is_enforced( $user ) ) {
			self::clear_grace_if_unenforced( $user );
			return;
		}
		if ( ! self::has_method( $user ) && ! get_user_meta( $user->ID, self::GRACE_META, true ) ) {
			update_user_meta( $user->ID, self::GRACE_META, time() );
		}
	}

	/**
	 * Deletes leftover grace periods once when this version is first loaded.
	 *
	 * The option is not autoloaded. Settings saves call clear_untargeted_grace()
	 * directly. An account that is not in a required role also loses its grace
	 * on its next authenticated request.
	 *
	 * @return void
	 */
	public static function maybe_clear_legacy_grace() {
		if ( get_option( 'olisec_grace_cleanup_version' ) === OLISEC_VERSION ) {
			return;
		}
		self::clear_untargeted_grace();
		update_option( 'olisec_grace_cleanup_version', OLISEC_VERSION, false );
	}

	/**
	 * Deletes a grace period that was started for an account whose role is not checked.
	 *
	 * Called when settings are saved, and once from the version upgrade. Nothing is emailed.
	 *
	 * @return void
	 */
	public static function clear_untargeted_grace() {
		$ids = get_users(
			array(
				'meta_key' => self::GRACE_META, // phpcs:ignore WordPress.DB.SlowDBQuery.slow_db_query_meta_key -- Only accounts that already have a grace period.
				'fields'   => 'ID',
				'number'   => -1,
			)
		);
		foreach ( $ids as $id ) {
			$account = get_userdata( (int) $id );
			if ( $account instanceof WP_User ) {
				self::clear_grace_if_unenforced( $account );
			}
		}
	}

	/**
	 * Removes one account's grace period when two-factor is not required for it.
	 *
	 * @param WP_User $user User.
	 * @return void
	 */
	private static function clear_grace_if_unenforced( WP_User $user ) {
		if ( self::is_enforced( $user ) || ! get_user_meta( $user->ID, self::GRACE_META, true ) ) {
			return;
		}
		delete_user_meta( $user->ID, self::GRACE_META );
		Olisec_Activity_Log::log(
			'tfa_grace_cleared',
			__( 'Two-factor grace period removed because this account is not in a required role.', 'oli-security' ),
			array(
				'user'        => $user,
				'object_type' => 'user',
				'object_id'   => (string) $user->ID,
			)
		);
	}

	/**
	 * Whether a second step is required for the user.
	 *
	 * @param WP_User $user User.
	 * @return bool
	 */
	public static function uses_2fa( WP_User $user ) {
		$uses = self::has_method( $user );

		/**
		 * Filters whether the user must pass a second factor.
		 *
		 * @param bool    $uses Uses two-factor.
		 * @param WP_User $user User.
		 */
		return (bool) apply_filters( 'olisec_2fa_user_uses_2fa', $uses, $user );
	}

	/**
	 * Providers usable on the login screen, primary first.
	 *
	 * Only methods the user configured are offered. Email codes are never added as an
	 * automatic fallback: whoever controls the mailbox can also reset the password, so
	 * offering them to every user would reduce two-factor to "password + mailbox".
	 * Backup codes are the fallback for a lost authenticator.
	 *
	 * @param WP_User $user User.
	 * @return Olisec_Provider[]
	 */
	public static function available_providers( WP_User $user ) {
		$available = array();
		foreach ( self::providers() as $key => $provider ) {
			if ( $provider->is_configured( $user ) ) {
				$available[ $key ] = $provider;
			}
		}
		return $available;
	}

	/**
	 * Provider to use on the login screen.
	 *
	 * @param WP_User $user      User.
	 * @param string  $requested Requested key.
	 * @return Olisec_Provider|null
	 */
	public static function get_login_provider( WP_User $user, $requested = '' ) {
		$available = self::available_providers( $user );
		if ( '' !== $requested && isset( $available[ $requested ] ) ) {
			return $available[ $requested ];
		}
		return $available ? reset( $available ) : null;
	}

	/**
	 * Whether the browser is a remembered device for the user (cached per request).
	 *
	 * @param WP_User $user User.
	 * @return bool
	 */
	public static function is_remembered( WP_User $user ) {
		if ( ! isset( self::$remembered[ $user->ID ] ) ) {
			self::$remembered[ $user->ID ] = Olisec_Remember_Device::is_remembered( $user );
		}
		return self::$remembered[ $user->ID ];
	}

	/**
	 * Whether the current request is XML-RPC or REST.
	 *
	 * @return bool
	 */
	public static function is_api_request() {
		return ( defined( 'XMLRPC_REQUEST' ) && XMLRPC_REQUEST ) || ( defined( 'REST_REQUEST' ) && REST_REQUEST );
	}

	/**
	 * Enables email two-factor for a user without interactive enrolment (WP-CLI / migration).
	 *
	 * Idempotent: already-enabled users are left alone and no duplicate log is written.
	 *
	 * @param WP_User $user User.
	 * @return bool True when email 2FA was newly enabled.
	 */
	public static function admin_enable_email( WP_User $user ) {
		if ( ! Olisec_Settings::get( 'tfa_email_enabled' ) ) {
			Olisec_Settings::update( array( 'tfa_email_enabled' => true ) );
		}
		$email = self::provider( 'email' );
		if ( ! $email instanceof Olisec_Provider_Email ) {
			return false;
		}
		$had = (bool) get_user_meta( $user->ID, Olisec_Provider_Email::ENABLED_META, true );
		$email->set_enabled( $user, true );
		// Keep SUSPENDED_META: a pending email-change confirmation must still block codes
		// to the unverified address (account-takeover window).
		if ( $had ) {
			return false;
		}
		Olisec_Activity_Log::log(
			'2fa_admin_enabled',
			sprintf(
				/* translators: %s: user login. */
				__( 'Email two-factor authentication enabled for %s by an administrator.', 'oli-security' ),
				$user->user_login
			),
			array(
				'user'    => $user,
				'context' => array(
					'method' => 'email',
					'target' => (int) $user->ID,
				),
			)
		);
		return true;
	}

	/**
	 * Masks an email address for CLI / logs (j***@d***.com).
	 *
	 * @param string $email Email.
	 * @return string
	 */
	public static function mask_email( $email ) {
		$email = (string) $email;
		$parts = explode( '@', $email, 2 );
		if ( 2 !== count( $parts ) || '' === $parts[0] || '' === $parts[1] ) {
			return '***';
		}
		$local    = $parts[0];
		$domain   = $parts[1];
		$dot      = strrpos( $domain, '.' );
		$left     = false === $dot ? $domain : substr( $domain, 0, $dot );
		$tld      = false === $dot ? '' : substr( $domain, $dot );
		$local_m  = substr( $local, 0, 1 ) . '***';
		$domain_m = substr( $left, 0, 1 ) . '***' . $tld;
		return $local_m . '@' . $domain_m;
	}

	/**
	 * Enables email 2FA for many users (migration / WP-CLI).
	 *
	 * @param WP_User[] $users   Users.
	 * @param bool      $dry_run When true, report only — no meta or log writes.
	 * @return array{enabled:WP_User[],skipped:WP_User[],would_enable:WP_User[]}
	 */
	public static function admin_enable_email_users( array $users, $dry_run = false ) {
		$result = array(
			'enabled'      => array(),
			'skipped'      => array(),
			'would_enable' => array(),
		);
		foreach ( $users as $user ) {
			if ( ! $user instanceof WP_User ) {
				continue;
			}
			$had = (bool) get_user_meta( $user->ID, Olisec_Provider_Email::ENABLED_META, true );
			if ( $had ) {
				$result['skipped'][] = $user;
				continue;
			}
			if ( $dry_run ) {
				$result['would_enable'][] = $user;
				continue;
			}
			if ( self::admin_enable_email( $user ) ) {
				$result['enabled'][] = $user;
			} else {
				$result['skipped'][] = $user;
			}
		}
		return $result;
	}

	/**
	 * Builds two-factor status rows for WP-CLI (emails masked).
	 *
	 * @return array<int, array<string, string>>
	 */
	public static function status_rows() {
		$items = array();
		foreach ( get_users( array( 'fields' => 'all' ) ) as $user ) {
			$methods = array();
			foreach ( self::providers() as $key => $provider ) {
				if ( $provider->is_configured( $user ) ) {
					$methods[] = $key;
				}
			}
			$enrolled = self::has_method( $user );
			$required = self::is_enforced( $user );
			$grace    = '';
			if ( $required && ! $enrolled ) {
				$deadline = self::grace_deadline( $user );
				$grace    = null === $deadline ? '' : gmdate( 'Y-m-d H:i:s', $deadline ) . ' UTC';
			}
			$items[] = array(
				'user_login'  => $user->user_login,
				'email'       => self::mask_email( $user->user_email ),
				'roles'       => implode( ',', (array) $user->roles ),
				'methods'     => $methods ? implode( ',', $methods ) : '',
				'enrolled'    => $enrolled ? 'yes' : 'no',
				'required'    => $required ? 'yes' : 'no',
				'grace_until' => $grace,
			);
		}
		return $items;
	}

	/**
	 * Removes every method of a user (admin reset, WP-CLI).
	 *
	 * @param WP_User $user User.
	 * @return void
	 */
	public static function reset_user( WP_User $user ) {
		foreach ( self::providers() as $provider ) {
			$provider->reset( $user );
		}
		Olisec_Remember_Device::forget_all( $user->ID );
		self::delete_login_nonce( $user->ID );
		delete_user_meta( $user->ID, self::FAILED_META );
		delete_user_meta( $user->ID, self::LAST_FAILED_META );
		// A fresh grace period starts at the user's next request.
		delete_user_meta( $user->ID, self::GRACE_META );

		Olisec_Activity_Log::log(
			'tfa_reset',
			/* translators: %s: username. */
			sprintf( __( 'Two-factor authentication reset for %s.', 'oli-security' ), $user->user_login ),
			array(
				'object_type' => 'user',
				'object_id'   => (string) $user->ID,
			)
		);

		/**
		 * Fires after a user's two-factor configuration is reset.
		 *
		 * @param WP_User $user User.
		 */
		do_action( 'olisec_2fa_reset', $user );
	}

	/*
	 * ------------------------------------------------------------------
	 * Authentication hooks.
	 * ------------------------------------------------------------------
	 */

	/**
	 * Suppresses auth cookies for 2FA users and applies the API policy.
	 *
	 * @param WP_User|WP_Error|null $user User.
	 * @return WP_User|WP_Error|null
	 */
	public static function filter_authenticate( $user ) {
		if ( ! $user instanceof WP_User ) {
			return $user;
		}

		self::maybe_start_grace( $user );
		if ( self::is_api_request() && self::grace_expired( $user ) ) {
			self::log_setup_required( $user );
			return new WP_Error( 'olisec_2fa_setup_required', __( 'Two-factor authentication is required for your account. Set it up on your profile first.', 'oli-security' ) );
		}

		if ( ! self::uses_2fa( $user ) ) {
			return $user;
		}

		if ( self::is_api_request() ) {
			$is_xmlrpc = defined( 'XMLRPC_REQUEST' ) && XMLRPC_REQUEST;
			$allowed   = in_array( (int) $user->ID, self::$app_password_user_ids, true );
			if ( $is_xmlrpc && 'block_xmlrpc' === Olisec_Settings::get( 'tfa_api_policy' ) ) {
				$allowed = false;
			}

			/**
			 * Filters whether a two-factor user may authenticate this API request.
			 *
			 * @param bool    $allowed Allowed (application passwords only by default).
			 * @param WP_User $user    User.
			 */
			if ( ! apply_filters( 'olisec_2fa_api_login_allowed', $allowed, $user ) ) {
				Olisec_Activity_Log::log(
					'tfa_api_blocked',
					$is_xmlrpc ? __( 'XML-RPC login refused for a two-factor user.', 'oli-security' ) : __( 'REST API password login refused for a two-factor user.', 'oli-security' ),
					array( 'user' => $user )
				);
				return new WP_Error(
					'olisec_2fa_api_blocked',
					$is_xmlrpc && 'block_xmlrpc' === Olisec_Settings::get( 'tfa_api_policy' )
						? __( 'XML-RPC login is disabled for accounts using two-factor authentication.', 'oli-security' )
						: __( 'Accounts using two-factor authentication must use an application password for API access.', 'oli-security' )
				);
			}
			return $user;
		}

		if ( ! self::is_remembered( $user ) ) {
			add_filter( 'send_auth_cookies', '__return_false', PHP_INT_MAX );
		}

		return $user;
	}

	/**
	 * Turns application passwords off when the setting is cleared.
	 *
	 * @param bool $available Whether WordPress would offer them.
	 * @return bool
	 */
	public static function filter_app_passwords_available( $available ) {
		if ( ! Olisec_Settings::get( 'app_passwords_enabled' ) ) {
			return false;
		}
		return (bool) $available;
	}

	/**
	 * Tracks users authenticated with an application password.
	 *
	 * @param WP_User $user User.
	 * @return void
	 */
	public static function app_password_did_authenticate( $user ) {
		if ( $user instanceof WP_User ) {
			self::$app_password_user_ids[] = (int) $user->ID;
		}
	}

	/**
	 * Collects session tokens created by the password step.
	 *
	 * @param string $cookie Cookie value.
	 * @return void
	 */
	public static function collect_auth_cookie_tokens( $cookie ) {
		$parsed = wp_parse_auth_cookie( $cookie );
		if ( ! empty( $parsed['token'] ) ) {
			self::$password_auth_tokens[] = $parsed['token'];
		}
	}

	/**
	 * Whether the activity log should wait for the second step.
	 *
	 * @param bool    $pending Pending.
	 * @param WP_User $user    User.
	 * @return bool
	 */
	public static function filter_login_pending( $pending, $user ) {
		if ( $user instanceof WP_User && self::uses_2fa( $user ) && ! self::is_remembered( $user ) ) {
			return true;
		}
		return $pending;
	}

	/**
	 * After a valid password: interrupts the login and starts the second step.
	 *
	 * @param string  $user_login Login.
	 * @param WP_User $user       User.
	 * @return void
	 */
	public static function wp_login( $user_login, $user ) {
		if ( $user instanceof WP_User ) {
			self::interrupt_login( $user );
		}
	}

	/**
	 * After a first factor: starts the second step, or lets the login through when the
	 * account needs none (no method, or a remembered device).
	 *
	 * Ends the request when the second step starts.
	 *
	 * @param WP_User     $user        User who passed the first factor.
	 * @param string|null $redirect_to Where to go after the second step. Null reads the login form.
	 * @return void
	 */
	public static function interrupt_login( WP_User $user, $redirect_to = null ) {
		self::maybe_start_grace( $user );

		if ( ! self::uses_2fa( $user ) ) {
			return;
		}

		if ( self::is_remembered( $user ) ) {
			self::flag_sessions( $user->ID, self::$password_auth_tokens, 'remembered' );
			Olisec_Activity_Log::log( 'tfa_remembered_device', __( 'Second step skipped on a remembered device.', 'oli-security' ), array( 'user' => $user ) );
			return;
		}

		$session_manager = WP_Session_Tokens::get_instance( $user->ID );
		foreach ( self::$password_auth_tokens as $token ) {
			$session_manager->destroy( $token );
		}
		wp_clear_auth_cookie();

		// phpcs:disable WordPress.Security.NonceVerification -- Login form fields; the password was just verified and only a redirect target is read.
		if ( null === $redirect_to ) {
			$redirect_to = '';
			if ( ! empty( $_REQUEST['redirect_to'] ) && is_string( $_REQUEST['redirect_to'] ) ) {
				$redirect_to = esc_url_raw( wp_unslash( $_REQUEST['redirect_to'] ) );
			} elseif ( ! empty( $_POST['redirect'] ) && is_string( $_POST['redirect'] ) ) {
				// WooCommerce My Account login form.
				$redirect_to = esc_url_raw( wp_unslash( $_POST['redirect'] ) );
			} elseif ( ! did_action( 'login_init' ) && function_exists( 'wc_get_page_permalink' ) ) {
				$redirect_to = (string) wc_get_page_permalink( 'myaccount' );
			}
		}
		$rememberme = ! empty( $_POST['rememberme'] );
		// phpcs:enable

		self::start_second_step( $user, $redirect_to, $rememberme );
		exit;
	}

	/**
	 * Shows the second step on wp-login.php, or redirects there from other login forms.
	 *
	 * @param WP_User $user        User.
	 * @param string  $redirect_to Redirect target.
	 * @param bool    $rememberme  "Remember me" from the password form.
	 * @return void
	 */
	public static function start_second_step( WP_User $user, $redirect_to, $rememberme ) {
		if ( function_exists( 'login_header' ) && did_action( 'login_init' ) ) {
			$provider = self::get_login_provider( $user );
			if ( $provider ) {
				$provider->pre_process( $user );
			}
			self::render_form( $user, $provider, $redirect_to, $rememberme );
			return;
		}

		$nonce = self::create_login_nonce( $user->ID );
		if ( ! $nonce ) {
			wp_die( esc_html__( 'Failed to start the verification step.', 'oli-security' ) );
		}

		$args = array(
			'wp-auth-id'    => $user->ID,
			'wp-auth-nonce' => $nonce,
		);
		if ( '' !== $redirect_to ) {
			$args['redirect_to'] = $redirect_to;
		}
		if ( $rememberme ) {
			$args['rememberme'] = 1;
		}

		wp_safe_redirect( self::login_url( $args ) );
	}

	/**
	 * Handles wp-login.php?action=olisec_2fa.
	 *
	 * @return void
	 */
	public static function login_form_handler() {
		// phpcs:disable WordPress.Security.NonceVerification -- The login nonce below is the CSRF token of this form.
		$user_id     = isset( $_REQUEST['wp-auth-id'] ) ? absint( $_REQUEST['wp-auth-id'] ) : 0;
		$nonce       = isset( $_REQUEST['wp-auth-nonce'] ) && is_string( $_REQUEST['wp-auth-nonce'] ) ? sanitize_text_field( wp_unslash( $_REQUEST['wp-auth-nonce'] ) ) : '';
		$provider    = isset( $_REQUEST['provider'] ) && is_string( $_REQUEST['provider'] ) ? sanitize_key( $_REQUEST['provider'] ) : '';
		$redirect_to = isset( $_REQUEST['redirect_to'] ) && is_string( $_REQUEST['redirect_to'] ) ? esc_url_raw( wp_unslash( $_REQUEST['redirect_to'] ) ) : '';
		$rememberme  = ! empty( $_REQUEST['rememberme'] );
		// phpcs:enable
		$is_post = isset( $_SERVER['REQUEST_METHOD'] ) && 'POST' === strtoupper( sanitize_text_field( wp_unslash( $_SERVER['REQUEST_METHOD'] ) ) );

		$user = $user_id ? get_user_by( 'id', $user_id ) : false;
		if ( ! $user || '' === $nonce || ! self::verify_login_nonce( $user->ID, $nonce ) ) {
			wp_safe_redirect( add_query_arg( 'olisec_error', 'expired', wp_login_url( $redirect_to ) ) );
			exit;
		}

		self::process( $user, $provider, $redirect_to, $rememberme, $is_post );
		exit;
	}

	/**
	 * Processes a verified second-step request.
	 *
	 * @param WP_User $user         User.
	 * @param string  $provider_key Requested provider.
	 * @param string  $redirect_to  Redirect target.
	 * @param bool    $rememberme   Remember me.
	 * @param bool    $is_post      POST request.
	 * @return void
	 */
	public static function process( WP_User $user, $provider_key, $redirect_to, $rememberme, $is_post ) {
		$provider = self::get_login_provider( $user, $provider_key );
		if ( ! $provider ) {
			self::delete_login_nonce( $user->ID );
			wp_die( esc_html__( 'No two-factor method is available for this account. Contact the site administrator.', 'oli-security' ) );
		}

		if ( self::is_locked_out( $user ) ) {
			self::delete_login_nonce( $user->ID );
			wp_safe_redirect( add_query_arg( 'olisec_error', 'locked', wp_login_url( $redirect_to ) ) );
			exit;
		}

		if ( ! $is_post ) {
			$provider->pre_process( $user );
			self::render_form( $user, $provider, $redirect_to, $rememberme );
			return;
		}

		// phpcs:disable WordPress.Security.NonceVerification.Missing -- Login nonce verified by the caller.
		if ( ! empty( $_POST[ Olisec_Provider_Email::RESEND_FIELD ] ) && $provider instanceof Olisec_Provider_Email ) {
			$sent = $provider->resend( $user );
			self::render_form( $user, $provider, $redirect_to, $rememberme, $sent ? '' : __( 'Please wait a minute before requesting a new code.', 'oli-security' ), $sent ? __( 'A new code has been sent.', 'oli-security' ) : '' );
			return;
		}

		$code = isset( $_POST['olisec_code'] ) && is_string( $_POST['olisec_code'] ) ? sanitize_text_field( wp_unslash( $_POST['olisec_code'] ) ) : '';
		// phpcs:enable

		$result = self::verify_code( $user, $provider, $code );
		if ( is_wp_error( $result ) ) {
			if ( self::is_locked_out( $user ) ) {
				self::delete_login_nonce( $user->ID );
				wp_safe_redirect( add_query_arg( 'olisec_error', 'locked', wp_login_url( $redirect_to ) ) );
				exit;
			}
			self::render_form( $user, $provider, $redirect_to, $rememberme, $result->get_error_message() );
			return;
		}

		self::complete_login( $user, $provider, $redirect_to, $rememberme );
	}

	/**
	 * Whether the client IP or the username is locked out.
	 *
	 * @param WP_User $user User.
	 * @return bool
	 */
	private static function is_locked_out( WP_User $user ) {
		return null !== Olisec_Lockout::get_active_lockout( Olisec_IP::get_client_ip(), $user->user_login );
	}

	/**
	 * Checks a code with rate limiting; records failures.
	 *
	 * @param WP_User         $user     User.
	 * @param Olisec_Provider $provider Provider.
	 * @param string          $code     Code.
	 * @param string          $purpose  What an email code must have been sent for (login, confirm, enrol).
	 * @return true|WP_Error
	 */
	public static function verify_code( WP_User $user, Olisec_Provider $provider, $code, $purpose = 'login' ) {
		if ( self::is_rate_limited( $user ) ) {
			$wait = (int) get_user_meta( $user->ID, self::LAST_FAILED_META, true ) + self::get_user_time_delay( $user ) - time();
			return new WP_Error(
				'olisec_2fa_rate_limited',
				sprintf(
					/* translators: %s: human readable duration. */
					__( 'Too many invalid codes. Please wait %s before trying again.', 'oli-security' ),
					human_time_diff( 0, max( 1, $wait ) )
				)
			);
		}

		if ( '' !== $code && $provider->validate( $user, $code, $purpose ) ) {
			delete_user_meta( $user->ID, self::FAILED_META );
			delete_user_meta( $user->ID, self::LAST_FAILED_META );
			return true;
		}

		$failed = (int) get_user_meta( $user->ID, self::FAILED_META, true ) + 1;
		update_user_meta( $user->ID, self::FAILED_META, $failed );
		update_user_meta( $user->ID, self::LAST_FAILED_META, time() );

		Olisec_Lockout::record_failure( Olisec_IP::get_client_ip(), $user->user_login, '2fa' );

		Olisec_Activity_Log::log(
			'tfa_failed',
			/* translators: 1: username, 2: method name. */
			sprintf( __( 'Invalid code for %1$s (method: %2$s).', 'oli-security' ), $user->user_login, $provider->get_label() ),
			array(
				'user'    => $user,
				'context' => array(
					'method'   => $provider->get_key(),
					'failures' => $failed,
				),
			)
		);

		/**
		 * Fires after an invalid second-factor code.
		 *
		 * @param WP_User $user     User.
		 * @param string  $provider Provider key.
		 */
		do_action( 'olisec_2fa_failed', $user, $provider->get_key() );

		return new WP_Error( 'olisec_2fa_invalid', __( 'Invalid verification code.', 'oli-security' ) );
	}

	/**
	 * Minimum delay before the next attempt, doubling after each failure (max 15 minutes).
	 *
	 * @param WP_User $user User.
	 * @return int Seconds.
	 */
	public static function get_user_time_delay( WP_User $user ) {
		$failed = (int) get_user_meta( $user->ID, self::FAILED_META, true );
		$delay  = 0;
		if ( $failed > 0 ) {
			$delay = (int) min( 15 * MINUTE_IN_SECONDS, 2 ** min( $failed, 20 ) );
		}

		/**
		 * Filters the delay before the next second-factor attempt.
		 *
		 * @param int     $delay Seconds.
		 * @param WP_User $user  User.
		 */
		return (int) apply_filters( 'olisec_2fa_rate_limit', $delay, $user );
	}

	/**
	 * Whether the user must wait before trying another code.
	 *
	 * @param WP_User $user User.
	 * @return bool
	 */
	public static function is_rate_limited( WP_User $user ) {
		$last = (int) get_user_meta( $user->ID, self::LAST_FAILED_META, true );
		return $last && $last + self::get_user_time_delay( $user ) > time();
	}

	/**
	 * Completes the login after a valid code.
	 *
	 * @param WP_User         $user        User.
	 * @param Olisec_Provider $provider    Provider.
	 * @param string          $redirect_to Redirect target.
	 * @param bool            $rememberme  Remember me.
	 * @return void
	 */
	public static function complete_login( WP_User $user, Olisec_Provider $provider, $redirect_to, $rememberme ) {
		global $interim_login;

		self::delete_login_nonce( $user->ID );

		$key = $provider->get_key();
		if ( $provider instanceof Olisec_Provider_Backup_Codes ) {
			Olisec_Activity_Log::log(
				'tfa_backup_used',
				/* translators: %d: remaining codes. */
				sprintf( _n( 'Backup code used, %d code left.', 'Backup code used, %d codes left.', $provider->remaining( $user ), 'oli-security' ), $provider->remaining( $user ) ),
				array( 'user' => $user )
			);
		}

		Olisec_Activity_Log::log(
			'tfa_success',
			/* translators: %s: method name. */
			sprintf( __( 'Second step completed with: %s.', 'oli-security' ), $provider->get_label() ),
			array(
				'user'    => $user,
				'context' => array( 'method' => $key ),
			)
		);

		$interim_login = isset( $_REQUEST['interim-login'] ); // phpcs:ignore WordPress.WP.GlobalVariablesOverride.Prohibited, WordPress.Security.NonceVerification.Recommended -- Core global used by login_header(); login nonce already verified.

		if ( ! empty( $_POST['olisec_remember_device'] ) && ! $interim_login ) { // phpcs:ignore WordPress.Security.NonceVerification.Missing -- Login nonce already verified.
			Olisec_Remember_Device::remember( $user );
		}

		$session_callback = static function ( $session, $user_id ) use ( $user, $key ) {
			if ( (int) $user_id === (int) $user->ID ) {
				$session[ self::SESSION_KEY ]          = time();
				$session[ self::SESSION_KEY . '-via' ] = $key;
			}
			return $session;
		};

		add_filter( 'attach_session_information', $session_callback, 10, 2 );
		remove_filter( 'send_auth_cookies', '__return_false', PHP_INT_MAX );
		wp_set_auth_cookie( $user->ID, $rememberme );
		remove_filter( 'attach_session_information', $session_callback );

		Olisec_Activity_Log::log(
			'login_success',
			/* translators: %s: username. */
			sprintf( __( 'User %s logged in with two-factor authentication.', 'oli-security' ), $user->user_login ),
			array(
				'user'    => $user,
				'context' => array( 'method' => $key ),
			)
		);

		/**
		 * Fires after a successful second step.
		 *
		 * @param WP_User $user     User.
		 * @param string  $provider Provider key.
		 */
		do_action( 'olisec_2fa_authenticated', $user, $key );

		if ( $interim_login ) {
			$interim_login = 'success'; // phpcs:ignore WordPress.WP.GlobalVariablesOverride.Prohibited -- Core global used by login_header().
			login_header( '', '<p class="message">' . esc_html__( 'You have logged in successfully.', 'oli-security' ) . '</p>' );
			echo '</div>';
			/** This action is documented in wp-login.php */
			do_action( 'login_footer' ); // phpcs:ignore WordPress.NamingConventions.PrefixAllGlobals.NonPrefixedHooknameFound -- Core hook.
			echo '</body></html>';
			return;
		}

		wp_safe_redirect( self::get_redirect( $user, $redirect_to ) );
		exit;
	}

	/**
	 * Final redirect, mirroring wp-login.php.
	 *
	 * @param WP_User $user        User.
	 * @param string  $redirect_to Requested target.
	 * @return string
	 */
	public static function get_redirect( WP_User $user, $redirect_to ) {
		if ( self::is_enforced( $user ) && ! self::has_method( $user ) ) {
			return admin_url( 'profile.php#olisec-2fa' );
		}

		$requested   = $redirect_to;
		$redirect_to = '' !== $redirect_to ? $redirect_to : admin_url();
		$redirect_to = (string) apply_filters( 'login_redirect', $redirect_to, $requested, $user ); // phpcs:ignore WordPress.NamingConventions.PrefixAllGlobals.NonPrefixedHooknameFound -- Core hook.

		if ( '' === $redirect_to || 'wp-admin/' === $redirect_to || admin_url() === $redirect_to ) {
			if ( is_multisite() && ! get_active_blog_for_user( $user->ID ) && ! is_super_admin( $user->ID ) ) {
				$redirect_to = user_admin_url();
			} elseif ( is_multisite() && ! $user->has_cap( 'read' ) ) {
				$redirect_to = get_dashboard_url( $user->ID );
			} elseif ( ! $user->has_cap( 'edit_posts' ) ) {
				$redirect_to = $user->has_cap( 'read' ) ? admin_url( 'profile.php' ) : home_url();
			}
		}

		return $redirect_to;
	}

	/**
	 * Adds the 2FA flag to sessions (remembered devices).
	 *
	 * @param int      $user_id User ID.
	 * @param string[] $tokens  Session tokens.
	 * @param string   $via     How the second factor was satisfied.
	 * @return void
	 */
	public static function flag_sessions( $user_id, array $tokens, $via ) {
		$manager = WP_Session_Tokens::get_instance( $user_id );
		foreach ( array_unique( $tokens ) as $token ) {
			$session = $manager->get( $token );
			if ( is_array( $session ) ) {
				$session[ self::SESSION_KEY ]          = time();
				$session[ self::SESSION_KEY . '-via' ] = $via;
				$manager->update( $token, $session );
			}
		}
	}

	/**
	 * Marks a session token of a user as having passed a second factor.
	 *
	 * For integrations that verify a second factor themselves. Sessions created
	 * while the `olisec_2fa_trusted_login` filter returns true are marked automatically.
	 *
	 * @param int    $user_id User ID.
	 * @param string $token   Session token (defaults to the current one).
	 * @param string $via     Short label stored in the session.
	 * @return void
	 */
	public static function mark_session_verified( $user_id, $token = '', $via = 'trusted' ) {
		$token = '' !== $token ? $token : wp_get_session_token();
		if ( '' !== $token ) {
			self::flag_sessions( (int) $user_id, array( $token ), sanitize_key( $via ) );
		}
	}

	/**
	 * Marks new sessions that a trusted integration has already verified.
	 *
	 * @param array<string, mixed> $session Session data.
	 * @param int                  $user_id User ID.
	 * @return array<string, mixed>
	 */
	public static function attach_session_information( $session, $user_id ) {
		/**
		 * Filters whether a session being created already satisfies two-factor
		 * authentication (for example an integration that checked its own second factor).
		 *
		 * @param bool $trusted False by default.
		 * @param int  $user_id User ID.
		 */
		if ( empty( $session[ self::SESSION_KEY ] ) && apply_filters( 'olisec_2fa_trusted_login', false, (int) $user_id ) ) {
			$session[ self::SESSION_KEY ]          = time();
			$session[ self::SESSION_KEY . '-via' ] = 'trusted';
		}
		return $session;
	}

	/**
	 * Session tokens carried by the request's authentication cookies for a user.
	 *
	 * @param WP_User $user User.
	 * @return string[]
	 */
	private static function cookie_tokens( WP_User $user ) {
		$tokens = array();
		foreach ( array( 'logged_in', 'secure_auth', 'auth' ) as $scheme ) {
			$parsed = wp_parse_auth_cookie( '', $scheme );
			if ( $parsed && '' !== $parsed['token'] && $parsed['username'] === $user->user_login ) {
				$tokens[] = $parsed['token'];
			}
		}
		return array_unique( $tokens );
	}

	/**
	 * Refuses cookie sessions of two-factor users that never passed the second step.
	 *
	 * Login hooks can be skipped by plugins that call wp_set_auth_cookie() directly or by
	 * a stolen pre-2FA session, so every authenticated request is checked: the session
	 * behind the auth cookie must carry the flag set by complete_login(), a remembered
	 * device, enrolment or a trusted integration. Otherwise the session is destroyed and the
	 * request continues logged out. Application passwords and custom authentication
	 * without WordPress cookies are not affected.
	 *
	 * @param int|false $user_id User ID determined so far.
	 * @return int|false
	 */
	public static function enforce_session( $user_id ) {
		// WP-CLI has no browser session to check. Its admin context signs in an
		// administrator with a session of its own: do not destroy it, log it or start a
		// grace period for it, and do not turn the command into a logged-out request.
		if ( ! $user_id || self::$enforcing || Olisec_Plugin::is_cli() ) {
			return $user_id;
		}

		self::$enforcing = true;
		try {
			$user = get_userdata( (int) $user_id );
			if ( ! $user ) {
				return $user_id;
			}

			// The grace period starts with the first authenticated request, whatever the login path.
			self::maybe_start_grace( $user );

			// No REST exemption here (M7): URLs like ?rest_route= / path /wp-json are attacker-
			// controlled. Real REST restores a grace user later from rest_api_init.
			// A validated WooCommerce key is kept so rest_authentication_errors can allow
			// /wc/ and still refuse every other route. The decision stays in that filter.
			if ( self::grace_expired( $user ) && ! self::setup_request_allowed( $user->ID ) && ! self::woocommerce_key_may_continue( $user ) ) {
				self::log_setup_required( $user );
				return 0;
			}

			if ( in_array( (int) $user_id, self::$app_password_user_ids, true ) || ! self::uses_2fa( $user ) ) {
				return $user_id;
			}

			$manager  = WP_Session_Tokens::get_instance( $user->ID );
			$rejected = array();
			foreach ( self::cookie_tokens( $user ) as $token ) {
				$session = $manager->get( $token );
				if ( ! is_array( $session ) || ! empty( $session[ self::SESSION_KEY ] ) ) {
					continue;
				}

				/**
				 * Filters whether a session without the two-factor flag is accepted.
				 * Return true from a trusted integration; the session is then marked.
				 *
				 * @param bool                 $verified False by default.
				 * @param WP_User              $user     User.
				 * @param array<string, mixed> $session  Session data.
				 */
				if ( apply_filters( 'olisec_2fa_session_verified', false, $user, $session ) ) {
					self::flag_sessions( $user->ID, array( $token ), 'trusted' );
					continue;
				}
				$rejected[] = $token;
			}

			if ( ! $rejected ) {
				return $user_id;
			}

			foreach ( $rejected as $token ) {
				$manager->destroy( $token );
			}
			if ( ! headers_sent() ) {
				wp_clear_auth_cookie();
			}
			self::log_session_rejected( $user );
			return 0;
		} finally {
			self::$enforcing = false;
		}
	}

	/**
	 * Arms grace-user restore for a genuine REST request (rest_api_init only).
	 *
	 * @return void
	 */
	public static function register_rest_session_bridge() {
		// N16: never restore unless WordPress itself defined REST_REQUEST (not URL spoofing).
		if ( ! defined( 'REST_REQUEST' ) || ! REST_REQUEST ) {
			return;
		}
		self::$rest_bridge_active = true;
		if ( false === has_filter( 'determine_current_user', array( __CLASS__, 'rest_restore_grace_user' ) ) ) {
			add_filter( 'determine_current_user', array( __CLASS__, 'rest_restore_grace_user' ), 101 );
		}
		// enforce_session may already have cleared a cached user before REST_REQUEST existed.
		if ( ! is_user_logged_in() ) {
			wp_set_current_user( 0 );
			$GLOBALS['current_user'] = null; // phpcs:ignore WordPress.WP.GlobalVariablesOverride.Prohibited
			wp_get_current_user();
		}
	}

	/**
	 * After enforce_session cleared a grace-expired enrollee, restore them for real REST
	 * so cookie + X-WP-Nonce still work; rest_authentication_errors applies the allowlist.
	 *
	 * @param int|false $user_id User ID determined so far.
	 * @return int|false
	 */
	public static function rest_restore_grace_user( $user_id ) {
		if ( ! defined( 'REST_REQUEST' ) || ! REST_REQUEST ) {
			return $user_id;
		}
		if ( ! self::$rest_bridge_active ) {
			return $user_id;
		}
		if ( $user_id ) {
			return $user_id;
		}
		$cookie_id = wp_validate_auth_cookie( '', 'logged_in' );
		if ( ! $cookie_id ) {
			return $user_id;
		}
		$user = get_userdata( (int) $cookie_id );
		if ( ! $user ) {
			return $user_id;
		}
		// Sessions that skipped 2FA were destroyed; do not resurrect them.
		if ( self::uses_2fa( $user ) ) {
			return $user_id;
		}
		// Restore grace / non-2FA cookie users for REST allowlist + nonce checks.
		return (int) $cookie_id;
	}

	/**
	 * Whether a user past the grace period may stay logged in for this request.
	 *
	 * Only what is needed to set up two-factor is allowed: dashboard screens (which
	 * enforce_setup() redirects to the profile), wp-login.php (to log out) and the
	 * admin-ajax actions in the `olisec_2fa_setup_ajax_actions` filter. Everything else,
	 * including admin-post.php, other admin-ajax actions, the front end and application
	 * passwords, runs as a logged-out visitor, so `nopriv` handlers keep working.
	 *
	 * @param int $user_id User being authenticated.
	 * @return bool
	 */
	private static function setup_request_allowed( $user_id ) {
		global $pagenow;

		if ( defined( 'WP_CLI' ) && WP_CLI ) {
			return true;
		}
		if ( wp_doing_ajax() ) {
			// phpcs:ignore WordPress.Security.NonceVerification.Recommended -- Only reads the action name to decide authentication.
			$action = isset( $_REQUEST['action'] ) && is_string( $_REQUEST['action'] ) ? sanitize_key( wp_unslash( $_REQUEST['action'] ) ) : '';

			/**
			 * Filters the admin-ajax actions a user past the two-factor grace period may run
			 * while logged in (the profile screen needs them to set up two-factor).
			 *
			 * @param string[] $actions Action names.
			 */
			$allowed = (array) apply_filters( 'olisec_2fa_setup_ajax_actions', array( 'heartbeat' ) );
			return '' !== $action && in_array( $action, $allowed, true );
		}
		$script = isset( $pagenow ) && is_string( $pagenow ) ? $pagenow : '';
		if ( 'admin-post.php' === $script || in_array( (int) $user_id, self::$app_password_user_ids, true ) ) {
			return false;
		}
		return 'wp-login.php' === $script || ( is_admin() && ! in_array( $script, array( 'async-upload.php' ), true ) );
	}

	/**
	 * Logs (once per request) that a user past the grace period was treated as logged out.
	 *
	 * Deferred until init so Activity_Log::__() / severities() never run before the
	 * textdomain is loaded (WP 6.7+ just-in-time notices).
	 *
	 * @param WP_User $user User.
	 * @return void
	 */
	private static function log_setup_required( WP_User $user ) {
		if ( isset( self::$setup_logged[ $user->ID ] ) ) {
			return;
		}
		self::$setup_logged[ $user->ID ] = true;
		$user_id                         = (int) $user->ID;
		$write                           = static function () use ( $user_id ) {
			$account = get_userdata( $user_id );
			if ( ! $account ) {
				return;
			}
			Olisec_Activity_Log::log(
				'tfa_setup_required',
				__( 'Request refused: the grace period to set up two-factor authentication has ended.', 'oli-security' ),
				array(
					'user'     => $account,
					'severity' => 'warning',
				)
			);
		};
		if ( did_action( 'init' ) ) {
			$write();
		} else {
			add_action( 'init', $write, 20 );
		}
	}

	/**
	 * Logs a rejected session without the two-factor flag (deferred until init when needed).
	 *
	 * @param WP_User $user User.
	 * @return void
	 */
	private static function log_session_rejected( WP_User $user ) {
		$user_id = (int) $user->ID;
		$write   = static function () use ( $user_id ) {
			$account = get_userdata( $user_id );
			if ( ! $account ) {
				return;
			}
			Olisec_Activity_Log::log(
				'tfa_session_rejected',
				__( 'A login session that did not pass two-factor authentication was closed.', 'oli-security' ),
				array(
					'user'     => $account,
					'severity' => 'warning',
				)
			);
		};
		if ( did_action( 'init' ) ) {
			$write();
		} else {
			add_action( 'init', $write, 20 );
		}
	}

	/**
	 * Keeps enforced users without a method out of a real HTTP REST request after the
	 * grace period, like enforce_setup() does for the dashboard.
	 *
	 * Hooked only on rest_authentication_errors, which WP_REST_Server::serve_request()
	 * calls and rest_do_request() does not. An internal dispatch (WooCommerce webhook
	 * payload, Action Scheduler, cron) therefore keeps its payload.
	 *
	 * @param mixed                $result  Authentication result.
	 * @param WP_REST_Server|null  $server  Unused. Present so older direct callers still match.
	 * @param WP_REST_Request|null $request Route, when a caller already built one.
	 * @return mixed
	 */
	public static function rest_setup_required( $result, $server = null, $request = null ) {
		unset( $server );
		if ( is_wp_error( $result ) ) {
			return $result;
		}
		// true means cookie or application-password auth succeeded; null means continue.
		if ( null !== $result && true !== $result ) {
			return $result;
		}

		$user = self::rest_authentication_user();
		if ( ! $user instanceof WP_User || ! $user->exists() ) {
			return $result;
		}

		// Validated WooCommerce key on /wc/ only. Cookie, nonce, application password
		// and a bare consumer_key parameter do not reach this, and key permissions
		// still run in WooCommerce's own rest_pre_dispatch callback.
		if ( self::woocommerce_key_skips_setup( $user, $request ) ) {
			return $result;
		}

		$app_password = in_array( (int) $user->ID, self::$app_password_user_ids, true );
		// An enrolled account uses an application password instead of a browser session.
		if ( $app_password && self::uses_2fa( $user ) ) {
			return $result;
		}

		// Unverified two-factor sessions must not use the HTTP REST API.
		if ( self::uses_2fa( $user ) && ! self::current_session_verified() ) {
			self::log_session_rejected( $user );
			return self::setup_required_error();
		}

		if ( ! self::grace_expired( $user ) ) {
			return $result;
		}

		if ( ! $request instanceof WP_REST_Request ) {
			$request = self::http_rest_request();
		}
		// Profile needs a few read-only routes for the current user only.
		if ( self::rest_request_allowed_during_setup( $request, (int) $user->ID ) ) {
			return $result;
		}

		self::log_setup_required( $user );
		return self::setup_required_error();
	}

	/**
	 * The account a real REST authentication is about.
	 *
	 * Application-password authentication can be cleared by enforce_session before this
	 * filter runs. The user WordPress already accepted is then read back so the same
	 * 403 is returned.
	 *
	 * @return WP_User|null
	 */
	private static function rest_authentication_user() {
		if ( is_user_logged_in() ) {
			return wp_get_current_user();
		}
		global $wp_rest_application_password_status;
		if ( $wp_rest_application_password_status instanceof WP_User && $wp_rest_application_password_status->exists() ) {
			return $wp_rest_application_password_status;
		}
		if ( self::$wc_key_user_id > 0 ) {
			$key_user = get_userdata( self::$wc_key_user_id );
			if ( $key_user instanceof WP_User && $key_user->exists() ) {
				return $key_user;
			}
		}
		return null;
	}

	/**
	 * Remembers the user id before WooCommerce's determine_current_user callback.
	 *
	 * @param int|false $user_id User ID determined so far.
	 * @return int|false
	 */
	public static function note_user_before_woocommerce( $user_id ) {
		self::$user_id_before_wc_auth = $user_id;
		self::$wc_key_user_id         = 0;
		return $user_id;
	}

	/**
	 * Records a user id that WooCommerce's validated key introduced.
	 *
	 * Runs at priority 16, after WC_REST_Authentication::authenticate (15) and before
	 * application passwords (20). A cookie that already authenticated at priority 10
	 * leaves the before and after ids equal, so it is not recorded.
	 *
	 * @param int|false $user_id User ID determined so far.
	 * @return int|false
	 */
	public static function note_woocommerce_key_user( $user_id ) {
		self::$wc_key_user_id = 0;
		if ( ! empty( self::$user_id_before_wc_auth ) || empty( $user_id ) ) {
			return $user_id;
		}
		$key_user = self::validated_woocommerce_key_user_id();
		if ( $key_user > 0 && $key_user === (int) $user_id ) {
			self::$wc_key_user_id = $key_user;
		}
		return $user_id;
	}

	/**
	 * Records the same validated key when WooCommerce authenticates in its fallback.
	 *
	 * authentication_fallback() calls authenticate() directly when determine_current_user
	 * already ran before the request was known to be REST. The flag is set only when
	 * nothing was authenticated before WooCommerce and the auth object now holds a
	 * validated key for the current user.
	 *
	 * @param mixed $result Authentication result so far.
	 * @return mixed
	 */
	public static function note_woocommerce_key_fallback( $result ) {
		if ( self::$wc_key_user_id > 0 ) {
			return $result;
		}
		// Resolve the user first. determine_current_user (priorities 14 and 16) records
		// whether anything was authenticated before WooCommerce.
		$current = (int) get_current_user_id();
		if ( ! empty( self::$user_id_before_wc_auth ) || $current <= 0 || self::authenticated_without_woocommerce_key( $current ) ) {
			return $result;
		}
		$key_user = self::validated_woocommerce_key_user_id();
		if ( $key_user > 0 && $key_user === $current ) {
			self::$wc_key_user_id = $key_user;
		}
		return $result;
	}

	/**
	 * Whether this user id was established by an application password.
	 *
	 * @param int $user_id User ID.
	 * @return bool
	 */
	private static function authenticated_without_woocommerce_key( $user_id ) {
		if ( in_array( (int) $user_id, self::$app_password_user_ids, true ) ) {
			return true;
		}
		global $wp_rest_application_password_status;
		return $wp_rest_application_password_status instanceof WP_User
			&& (int) $wp_rest_application_password_status->ID === (int) $user_id;
	}

	/**
	 * The WC_REST_Authentication instance hooked at priority 15, if it validated a key.
	 *
	 * The id is read from that object's protected state. The request is never treated
	 * as a key because consumer_key is present.
	 *
	 * @return int
	 */
	private static function validated_woocommerce_key_user_id() {
		$auth = self::woocommerce_auth_object();
		if ( ! is_object( $auth ) ) {
			return 0;
		}
		$error  = self::read_auth_property( $auth, 'error' );
		$method = self::read_auth_property( $auth, 'auth_method' );
		$user   = self::read_auth_property( $auth, 'user' );
		if ( ! empty( $error ) || ! is_string( $method ) || '' === $method ) {
			return 0;
		}
		if ( ! is_object( $user ) || ! isset( $user->user_id ) ) {
			return 0;
		}
		$user_id = (int) $user->user_id;
		return $user_id > 0 ? $user_id : 0;
	}

	/**
	 * WooCommerce's REST authenticator, already hooked, never constructed here.
	 *
	 * WC()->api is used when that object is the hooked authenticator. Otherwise the
	 * WC_REST_Authentication instance registered on determine_current_user at priority 15.
	 *
	 * @return object|null
	 */
	private static function woocommerce_auth_object() {
		$hooked = self::hooked_woocommerce_authenticator();
		if ( ! is_object( $hooked ) ) {
			return null;
		}
		if ( function_exists( 'WC' ) ) {
			$wc = WC();
			if ( is_object( $wc ) && isset( $wc->api ) && $wc->api === $hooked ) {
				return $hooked;
			}
		}
		return is_a( $hooked, 'WC_REST_Authentication' ) ? $hooked : null;
	}

	/**
	 * The object whose authenticate method is hooked at WooCommerce's priority.
	 *
	 * @return object|null
	 */
	private static function hooked_woocommerce_authenticator() {
		global $wp_filter;
		if ( ! isset( $wp_filter['determine_current_user'] ) || ! $wp_filter['determine_current_user'] instanceof WP_Hook ) {
			return null;
		}
		$callbacks = $wp_filter['determine_current_user']->callbacks;
		if ( empty( $callbacks[15] ) || ! is_array( $callbacks[15] ) ) {
			return null;
		}
		foreach ( $callbacks[15] as $callback ) {
			if ( empty( $callback['function'] ) || ! is_array( $callback['function'] ) ) {
				continue;
			}
			$function = $callback['function'];
			if ( ! is_object( $function[0] ) || ! isset( $function[1] ) || 'authenticate' !== $function[1] ) {
				continue;
			}
			if ( is_a( $function[0], 'WC_REST_Authentication' ) ) {
				return $function[0];
			}
		}
		return null;
	}

	/**
	 * Reads one property of the WooCommerce auth object.
	 *
	 * The validated-key fields are protected. They are read only to confirm that
	 * WooCommerce itself accepted a key.
	 *
	 * @param object $auth Auth object.
	 * @param string $name Property name.
	 * @return mixed|null
	 */
	private static function read_auth_property( $auth, $name ) {
		try {
			$property = new ReflectionProperty( $auth, $name );
		} catch ( ReflectionException $exception ) {
			unset( $exception );
			return null;
		}
		$property->setAccessible( true );
		return $property->getValue( $auth );
	}

	/**
	 * Whether a validated WooCommerce key should keep its user through session enforcement.
	 *
	 * True only during a real REST request, and only when the route is /wc/ or WordPress
	 * has not put the route in the query var yet. Every other route is still logged out
	 * here; rest_authentication_errors repeats the route check.
	 *
	 * @param WP_User $user User.
	 * @return bool
	 */
	private static function woocommerce_key_may_continue( WP_User $user ) {
		if ( ! self::wc_key_established( $user ) ) {
			return false;
		}
		if ( ! defined( 'REST_REQUEST' ) || ! REST_REQUEST ) {
			return false;
		}
		$route = self::current_rest_route();
		if ( null === $route ) {
			return true;
		}
		return self::is_wc_rest_route( $route );
	}

	/**
	 * Whether this HTTP REST request is a validated WooCommerce key on a /wc/ route.
	 *
	 * @param WP_User              $user    User.
	 * @param WP_REST_Request|null $request Route, when the caller has one.
	 * @return bool
	 */
	private static function woocommerce_key_skips_setup( WP_User $user, $request ) {
		if ( ! self::wc_key_established( $user ) ) {
			return false;
		}
		if ( ! $request instanceof WP_REST_Request ) {
			$request = self::http_rest_request();
		}
		return self::is_wc_rest_route( (string) $request->get_route() );
	}

	/**
	 * Whether this user is the one a validated WooCommerce key established.
	 *
	 * @param WP_User $user User.
	 * @return bool
	 */
	private static function wc_key_established( WP_User $user ) {
		if ( (int) self::$wc_key_user_id <= 0 || (int) self::$wc_key_user_id !== (int) $user->ID ) {
			return false;
		}
		return ! self::authenticated_without_woocommerce_key( (int) $user->ID );
	}

	/**
	 * REST route already parsed into the main query, or null when it is not there yet.
	 *
	 * @return string|null
	 */
	private static function current_rest_route() {
		if ( ! isset( $GLOBALS['wp'] ) || ! isset( $GLOBALS['wp']->query_vars['rest_route'] ) || ! is_string( $GLOBALS['wp']->query_vars['rest_route'] ) ) {
			return null;
		}
		$route = untrailingslashit( $GLOBALS['wp']->query_vars['rest_route'] );
		return '' === $route ? '/' : $route;
	}

	/**
	 * Whether a route is under /wc/.
	 *
	 * @param string $route Route beginning with a slash.
	 * @return bool
	 */
	private static function is_wc_rest_route( $route ) {
		$route = '/' . ltrim( (string) $route, '/' );
		return 1 === preg_match( '#^/wc(?:/|$)#', $route );
	}

	/**
	 * The route serve_request() is about to dispatch.
	 *
	 * Same inputs as WP_REST_Server::serve_request(): the rest_route query var, the
	 * request method, and ?_method= or X-HTTP-Method-Override. Internal rest_do_request()
	 * never reaches this method.
	 *
	 * @return WP_REST_Request
	 */
	private static function http_rest_request() {
		$route = '/';
		if ( isset( $GLOBALS['wp'] ) && isset( $GLOBALS['wp']->query_vars['rest_route'] ) && is_string( $GLOBALS['wp']->query_vars['rest_route'] ) ) {
			$route = untrailingslashit( $GLOBALS['wp']->query_vars['rest_route'] );
			if ( '' === $route ) {
				$route = '/';
			}
		}
		$method = isset( $_SERVER['REQUEST_METHOD'] ) ? strtoupper( sanitize_text_field( wp_unslash( $_SERVER['REQUEST_METHOD'] ) ) ) : 'GET';
		// phpcs:disable WordPress.Security.NonceVerification.Recommended -- Method override, same inputs as serve_request().
		if ( isset( $_GET['_method'] ) && is_string( $_GET['_method'] ) ) {
			$method = strtoupper( sanitize_text_field( wp_unslash( $_GET['_method'] ) ) );
		} elseif ( isset( $_SERVER['HTTP_X_HTTP_METHOD_OVERRIDE'] ) ) {
			// phpcs:enable WordPress.Security.NonceVerification.Recommended
			$method = strtoupper( sanitize_text_field( wp_unslash( $_SERVER['HTTP_X_HTTP_METHOD_OVERRIDE'] ) ) );
		}
		return new WP_REST_Request( $method, $route );
	}

	/**
	 * 403 returned when this account must finish two-factor setup first.
	 *
	 * @return WP_Error
	 */
	private static function setup_required_error() {
		return new WP_Error(
			'olisec_2fa_setup_required',
			__( 'Two-factor authentication is required for your account. Set it up on your profile first.', 'oli-security' ),
			array( 'status' => 403 )
		);
	}

	/**
	 * Whether a REST request is a safe read of the current user's own account during 2FA setup.
	 *
	 * @param WP_REST_Request $request Request (effective method already applied).
	 * @param int             $user_id Current user ID.
	 * @return bool
	 */
	private static function rest_request_allowed_during_setup( WP_REST_Request $request, $user_id ) {
		$method = strtoupper( (string) $request->get_method() );
		if ( ! in_array( $method, array( 'GET', 'HEAD', 'OPTIONS' ), true ) ) {
			return false;
		}
		$route = (string) $request->get_route();
		if ( preg_match( '#^/wp/v2/users/me(?:/application-passwords(?:/[^/]+)?)?/?$#', $route ) ) {
			return true;
		}
		$user_id = (int) $user_id;
		if ( $user_id <= 0 ) {
			return false;
		}
		$pattern = '#^/wp/v2/users/' . preg_quote( (string) $user_id, '#' ) . '(?:/application-passwords(?:/[^/]+)?)?/?$#';
		return (bool) preg_match( $pattern, $route );
	}

	/**
	 * Whether the current session passed a second factor (or the user has none).
	 *
	 * @return bool
	 */
	public static function current_session_verified() {
		$user = wp_get_current_user();
		if ( ! $user->exists() ) {
			return false;
		}
		if ( ! self::uses_2fa( $user ) ) {
			return true;
		}
		$token   = wp_get_session_token();
		$session = $token ? WP_Session_Tokens::get_instance( $user->ID )->get( $token ) : null;
		return is_array( $session ) && ! empty( $session[ self::SESSION_KEY ] );
	}

	/**
	 * Whether the current session entered a second-factor code within the window.
	 *
	 * Remembered devices, enrolment without a code and sessions trusted by an integration do not count.
	 *
	 * @param int $window Seconds.
	 * @return bool
	 */
	public static function session_recently_verified( $window = self::REAUTH_WINDOW ) {
		$user  = wp_get_current_user();
		$token = wp_get_session_token();
		if ( ! $user->exists() || '' === $token ) {
			return false;
		}
		$session = WP_Session_Tokens::get_instance( $user->ID )->get( $token );
		if ( ! is_array( $session ) || empty( $session[ self::SESSION_KEY ] ) ) {
			return false;
		}
		$via = isset( $session[ self::SESSION_KEY . '-via' ] ) ? (string) $session[ self::SESSION_KEY . '-via' ] : '';
		return in_array( $via, array_merge( array_keys( self::providers() ), array( 'reauth' ) ), true )
			&& (int) $session[ self::SESSION_KEY ] >= time() - $window;
	}

	/**
	 * Confirms the identity of the logged-in user with one of their second factors.
	 *
	 * Six digits are checked against the authenticator app, eight digits against an email
	 * code, anything else against the backup codes. Failures count like failed login codes.
	 * On success the session counts as recently verified.
	 *
	 * @param WP_User $user    User.
	 * @param string  $code    Code.
	 * @param string  $purpose Purpose an email code must have been sent for: `confirm` or `enrol`.
	 * @return true|WP_Error
	 */
	public static function confirm_identity( WP_User $user, $code, $purpose = 'confirm' ) {
		$code   = preg_replace( '/\s+/', '', (string) $code );
		$totp   = self::provider( 'totp' );
		$email  = self::provider( 'email' );
		$backup = self::provider( 'backup_codes' );

		if ( $totp && $totp->is_configured( $user ) && preg_match( '/^\d{6}$/', $code ) ) {
			$provider = $totp;
		} elseif ( $email && preg_match( '/^\d{' . Olisec_Provider_Email::TOKEN_DIGITS . '}$/', $code ) ) {
			$provider = $email;
		} elseif ( $backup && $backup->is_configured( $user ) ) {
			$provider = $backup;
		} elseif ( $totp && $totp->is_configured( $user ) ) {
			$provider = $totp;
		} else {
			$provider = $email;
		}
		if ( ! $provider ) {
			return new WP_Error( 'olisec_2fa_invalid', __( 'Invalid verification code.', 'oli-security' ) );
		}

		$result = self::verify_code( $user, $provider, $code, 'enrol' === $purpose ? 'enrol' : 'confirm' );
		if ( true !== $result ) {
			return $result;
		}

		self::mark_session_verified( $user->ID, '', 'reauth' );
		Olisec_Activity_Log::log(
			'tfa_reauth',
			/* translators: %s: method name. */
			sprintf( __( 'Identity confirmed with: %s.', 'oli-security' ), $provider->get_label() ),
			array(
				'user'    => $user,
				'context' => array( 'method' => $provider->get_key() ),
			)
		);
		return true;
	}

	/*
	 * ------------------------------------------------------------------
	 * Login nonce (adapted from Two-Factor).
	 * ------------------------------------------------------------------
	 */

	/**
	 * Hash of a login nonce bound to the user and expiration.
	 *
	 * @param array<string, mixed> $nonce Nonce data.
	 * @return string
	 */
	private static function hash_login_nonce( array $nonce ) {
		return wp_hash( (string) wp_json_encode( $nonce ), 'nonce' );
	}

	/**
	 * Creates and stores (hashed) a login nonce.
	 *
	 * @param int $user_id User ID.
	 * @return string|false Plain nonce.
	 */
	public static function create_login_nonce( $user_id ) {
		$data = array(
			'user_id'    => (int) $user_id,
			'expiration' => time() + self::NONCE_LIFETIME,
			'key'        => bin2hex( random_bytes( 32 ) ),
		);

		$stored = array(
			'expiration' => $data['expiration'],
			'key'        => self::hash_login_nonce( $data ),
		);

		return update_user_meta( $user_id, self::NONCE_META, $stored ) ? $data['key'] : false;
	}

	/**
	 * Verifies a login nonce without consuming it.
	 *
	 * @param int    $user_id User ID.
	 * @param string $nonce   Plain nonce.
	 * @return bool
	 */
	public static function verify_login_nonce( $user_id, $nonce ) {
		$stored = get_user_meta( $user_id, self::NONCE_META, true );
		if ( ! is_array( $stored ) || empty( $stored['key'] ) || empty( $stored['expiration'] ) ) {
			return false;
		}
		if ( time() >= (int) $stored['expiration'] ) {
			self::delete_login_nonce( $user_id );
			return false;
		}
		$expected = self::hash_login_nonce(
			array(
				'user_id'    => (int) $user_id,
				'expiration' => (int) $stored['expiration'],
				'key'        => (string) $nonce,
			)
		);
		return hash_equals( (string) $stored['key'], $expected );
	}

	/**
	 * Deletes the login nonce.
	 *
	 * @param int $user_id User ID.
	 * @return void
	 */
	public static function delete_login_nonce( $user_id ) {
		delete_user_meta( $user_id, self::NONCE_META );
	}

	/*
	 * ------------------------------------------------------------------
	 * Login screen.
	 * ------------------------------------------------------------------
	 */

	/**
	 * URL of the second step.
	 *
	 * @param array<string, mixed> $params Query args.
	 * @param string               $scheme URL scheme context.
	 * @return string
	 */
	public static function login_url( array $params = array(), $scheme = 'login' ) {
		$url = add_query_arg( 'action', self::ACTION, set_url_scheme( wp_login_url( '', false ), $scheme ) );
		return $params ? add_query_arg( urlencode_deep( $params ), $url ) : $url;
	}

	/**
	 * Renders the second-step form (requires wp-login.php's login_header()).
	 *
	 * @param WP_User              $user        User.
	 * @param Olisec_Provider|null $provider    Provider.
	 * @param string               $redirect_to Redirect target.
	 * @param bool                 $rememberme  Remember me.
	 * @param string               $error       Error message.
	 * @param string               $message     Info message.
	 * @return void
	 */
	public static function render_form( WP_User $user, $provider, $redirect_to, $rememberme, $error = '', $message = '' ) {
		if ( ! $provider ) {
			wp_die( esc_html__( 'No two-factor method is available for this account. Contact the site administrator.', 'oli-security' ) );
		}

		$nonce = self::create_login_nonce( $user->ID );
		if ( ! $nonce || ! function_exists( 'login_header' ) ) {
			wp_die( esc_html__( 'Failed to start the verification step.', 'oli-security' ) );
		}

		$interim   = isset( $_REQUEST['interim-login'] ); // phpcs:ignore WordPress.Security.NonceVerification.Recommended -- Display flag only.
		$available = self::available_providers( $user );
		$errors    = new WP_Error();
		if ( '' !== $error ) {
			$errors->add( 'olisec_2fa', esc_html( $error ) );
		}

		add_filter( 'login_display_language_dropdown', '__return_false' );

		login_header( __( 'Two-factor authentication', 'oli-security' ), '' !== $message ? '<p class="message">' . esc_html( $message ) . '</p>' : '', $errors );
		?>
		<form name="olisec_2fa_form" id="loginform" action="<?php echo esc_url( self::login_url( array(), 'login_post' ) ); ?>" method="post" autocomplete="off">
			<input type="hidden" name="provider" value="<?php echo esc_attr( $provider->get_key() ); ?>" />
			<input type="hidden" name="wp-auth-id" value="<?php echo esc_attr( (string) $user->ID ); ?>" />
			<input type="hidden" name="wp-auth-nonce" value="<?php echo esc_attr( $nonce ); ?>" />
			<input type="hidden" name="rememberme" value="<?php echo esc_attr( $rememberme ? '1' : '' ); ?>" />
			<?php if ( $interim ) : ?>
				<input type="hidden" name="interim-login" value="1" />
			<?php else : ?>
				<input type="hidden" name="redirect_to" value="<?php echo esc_attr( $redirect_to ); ?>" />
			<?php endif; ?>

			<?php $provider->render_login_fields( $user ); ?>

			<?php if ( Olisec_Remember_Device::enabled() && ! $interim ) : ?>
				<p class="forgetmenot olisec-remember">
					<input type="checkbox" name="olisec_remember_device" id="olisec_remember_device" value="1" />
					<label for="olisec_remember_device">
						<?php
						echo esc_html(
							sprintf(
								/* translators: %d: number of days. */
								_n( 'Trust this device for %d day', 'Trust this device for %d days', (int) Olisec_Settings::get( 'tfa_remember_days' ), 'oli-security' ),
								(int) Olisec_Settings::get( 'tfa_remember_days' )
							)
						);
						?>
					</label>
				</p>
			<?php endif; ?>

			<p class="submit">
				<input type="submit" name="wp-submit" id="wp-submit" class="button button-primary button-large" value="<?php esc_attr_e( 'Verify', 'oli-security' ); ?>" />
			</p>
		</form>
		<?php
		$others = array_diff_key( $available, array( $provider->get_key() => true ) );
		if ( $others ) {
			echo '<div class="olisec-alternatives"><p>' . esc_html__( 'Having problems?', 'oli-security' ) . '</p><ul>';
			foreach ( $others as $key => $other ) {
				$args = array(
					'wp-auth-id'    => $user->ID,
					'wp-auth-nonce' => $nonce,
					'provider'      => $key,
				);
				if ( $rememberme ) {
					$args['rememberme'] = 1;
				}
				if ( $interim ) {
					$args['interim-login'] = 1;
				} elseif ( '' !== $redirect_to ) {
					$args['redirect_to'] = $redirect_to;
				}
				echo '<li><a href="' . esc_url( self::login_url( $args ) ) . '">' . esc_html( $other->get_alternative_label() ) . '</a></li>';
			}
			echo '</ul></div>';
		}

		login_footer( 'olisec_code' );
	}

	/**
	 * Messages after redirects back to the login form.
	 *
	 * @param WP_Error $errors Errors.
	 * @return WP_Error
	 */
	public static function login_errors( $errors ) {
		if ( ! $errors instanceof WP_Error || empty( $_GET['olisec_error'] ) ) { // phpcs:ignore WordPress.Security.NonceVerification.Recommended -- Display only.
			return $errors;
		}

		$code = sanitize_key( wp_unslash( $_GET['olisec_error'] ) ); // phpcs:ignore WordPress.Security.NonceVerification.Recommended -- Display only.
		if ( 'expired' === $code ) {
			$errors->add( 'olisec_expired', esc_html__( 'Your verification session has expired. Please log in again.', 'oli-security' ) );
		} elseif ( 'locked' === $code ) {
			$errors->add( 'olisec_locked', esc_html__( 'Too many failed attempts. Please try again later.', 'oli-security' ) );
		}
		return $errors;
	}

	/**
	 * Login screen styles.
	 *
	 * @return void
	 */
	public static function login_styles() {
		wp_enqueue_style( 'olisec-login', OLISEC_URL . 'assets/css/login.css', array(), OLISEC_VERSION );
	}

	/*
	 * ------------------------------------------------------------------
	 * Enforcement UI.
	 * ------------------------------------------------------------------
	 */

	/**
	 * Notice for enforced users without a method.
	 *
	 * @return void
	 */
	public static function enforcement_notice() {
		if ( ! Olisec_Admin::on_plugin_screen() ) {
			return;
		}
		$user = wp_get_current_user();
		if ( ! $user->exists() || ! self::is_enforced( $user ) || self::has_method( $user ) ) {
			return;
		}

		$deadline = self::grace_deadline( $user );
		$url      = admin_url( 'profile.php#olisec-2fa' );
		$soon     = $deadline && $deadline - time() <= 2 * DAY_IN_SECONDS;
		$class    = self::grace_expired( $user ) || $soon ? 'notice-error' : 'notice-warning';

		if ( self::grace_expired( $user ) ) {
			$text = __( 'Two-factor authentication is required for your account. Set it up now to continue using the site: you will need a backup code or a code sent to your email address.', 'oli-security' );
		} else {
			$text = sprintf(
				/* translators: 1: date, 2: email address. */
				__( 'Two-factor authentication is required for your account. Please set it up before %1$s. After that date, your password alone will no longer be enough to set it up: you will need a code sent to %2$s, and the rest of the site will treat you as logged out until it is done.', 'oli-security' ),
				wp_date( get_option( 'date_format' ) . ' ' . get_option( 'time_format' ), $deadline ? $deadline : time() ),
				$user->user_email
			);
		}

		printf(
			'<div class="notice %1$s is-dismissible"><p>%2$s <a href="%3$s">%4$s</a></p></div>',
			esc_attr( $class ),
			esc_html( $text ),
			esc_url( $url ),
			esc_html__( 'Set up two-factor authentication', 'oli-security' )
		);
	}

	/**
	 * After the grace period, keeps enforced users on their profile until a method is set up.
	 *
	 * @return void
	 */
	public static function enforce_setup() {
		global $pagenow;

		if ( wp_doing_ajax() || wp_doing_cron() || Olisec_Plugin::is_cli() || ! is_user_logged_in() ) {
			return;
		}
		if ( in_array( $pagenow, array( 'profile.php', 'admin-ajax.php', 'admin-post.php' ), true ) ) {
			return;
		}

		$user = wp_get_current_user();
		if ( self::grace_expired( $user ) ) {
			wp_safe_redirect( admin_url( 'profile.php#olisec-2fa' ) );
			exit;
		}
	}

	/**
	 * Sends users past the grace period to their profile after a password login (the rest
	 * of the site treats them as logged out until two-factor is set up).
	 *
	 * @param string             $redirect_to Target.
	 * @param string|WP_User     $requested   Requested target (login_redirect) or user (WooCommerce).
	 * @param WP_User|null|mixed $user        User (login_redirect).
	 * @return string
	 */
	public static function setup_redirect( $redirect_to, $requested = '', $user = null ) {
		$user = $requested instanceof WP_User ? $requested : $user;
		if ( $user instanceof WP_User && self::grace_expired( $user ) ) {
			return admin_url( 'profile.php#olisec-2fa' );
		}
		return $redirect_to;
	}

	/**
	 * Users list column.
	 *
	 * @param array<string, string> $columns Columns.
	 * @return array<string, string>
	 */
	public static function users_column( $columns ) {
		$columns['olisec_2fa'] = __( 'Two-factor', 'oli-security' );
		return $columns;
	}

	/**
	 * Users list column value.
	 *
	 * @param string $output      Output.
	 * @param string $column_name Column.
	 * @param int    $user_id     User ID.
	 * @return string
	 */
	public static function users_column_value( $output, $column_name, $user_id ) {
		if ( 'olisec_2fa' !== $column_name ) {
			return $output;
		}
		$user = get_userdata( $user_id );
		if ( ! $user ) {
			return $output;
		}

		$methods = array();
		foreach ( self::providers() as $provider ) {
			if ( $provider->is_configured( $user ) ) {
				$methods[] = $provider->get_label();
			}
		}

		if ( self::has_method( $user ) ) {
			return esc_html( implode( ', ', $methods ) );
		}
		if ( self::is_enforced( $user ) ) {
			return '<span class="olisec-required">' . esc_html__( 'Required, not set up', 'oli-security' ) . '</span>';
		}
		return esc_html__( 'Off', 'oli-security' );
	}

	/**
	 * User meta keys removed on uninstall.
	 *
	 * @return string[]
	 */
	public static function meta_keys() {
		return array( self::NONCE_META, self::FAILED_META, self::LAST_FAILED_META, self::GRACE_META );
	}
}
