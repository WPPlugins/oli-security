<?php
/**
 * Anti-bot settings: option schema, sanitizing and provider keys.
 *
 * @package OliSecurity
 */

if ( ! defined( 'ABSPATH' ) ) {
	exit;
}

/**
 * Stores the anti-bot settings in their own option (olisec_antibot).
 *
 * Secret keys are encrypted with Olisec_Crypto (libsodium secretbox, context "antibot").
 * Constants in wp-config.php take priority over the stored keys:
 * OLISEC_TURNSTILE_SITE_KEY / OLISEC_TURNSTILE_SECRET_KEY,
 * OLISEC_RECAPTCHA_SITE_KEY / OLISEC_RECAPTCHA_SECRET_KEY (reCAPTCHA v2) and
 * OLISEC_RECAPTCHA_V3_SITE_KEY / OLISEC_RECAPTCHA_V3_SECRET_KEY (reCAPTCHA v3).
 */
class Olisec_Antibot_Settings {

	/**
	 * Option name.
	 */
	const OPTION = 'olisec_antibot';

	/**
	 * Settings group (options.php).
	 */
	const GROUP = 'olisec_antibot';

	/**
	 * Encryption context of the secret keys.
	 */
	const CRYPTO_CONTEXT = 'antibot';

	/**
	 * Providers.
	 */
	const TURNSTILE    = 'turnstile';
	const RECAPTCHA_V2 = 'recaptcha_v2';
	const RECAPTCHA_V3 = 'recaptcha_v3';

	/**
	 * Per-request cache of the merged option.
	 *
	 * @var array<string, mixed>|null
	 */
	private static $cache = null;

	/**
	 * Set while maybe_rekey() writes the option, so sanitize() keeps the stored values.
	 *
	 * @var bool
	 */
	private static $internal_write = false;

	/**
	 * Provider identifiers and their labels.
	 *
	 * @return array<string, string>
	 */
	public static function providers() {
		return array(
			self::TURNSTILE    => __( 'Cloudflare Turnstile (recommended)', 'oli-security' ),
			self::RECAPTCHA_V2 => __( 'Google reCAPTCHA v2 (checkbox)', 'oli-security' ),
			self::RECAPTCHA_V3 => __( 'Google reCAPTCHA v3 (invisible score)', 'oli-security' ),
		);
	}

	/**
	 * Stable identifiers of the protected forms (no translation, safe before init).
	 *
	 * @return array<int, string>
	 */
	public static function form_ids() {
		return array( 'wp_login', 'wp_register', 'wp_lostpassword', 'wc_checkout', 'wc_register', 'wc_lostpassword', 'cf7', 'oli_contact', 'mailerlite' );
	}

	/**
	 * Protected forms with their labels, shown on the settings tab. Call at init or later.
	 *
	 * @return array<string, string>
	 */
	public static function forms() {
		return array(
			'wp_login'        => __( 'WordPress login (wp-login.php)', 'oli-security' ),
			'wp_register'     => __( 'WordPress registration (wp-login.php)', 'oli-security' ),
			'wp_lostpassword' => __( 'WordPress lost password (wp-login.php)', 'oli-security' ),
			'wc_checkout'     => __( 'WooCommerce checkout (classic and block checkout)', 'oli-security' ),
			'wc_register'     => __( 'WooCommerce account registration', 'oli-security' ),
			'wc_lostpassword' => __( 'WooCommerce lost password', 'oli-security' ),
			'cf7'             => __( 'Contact Form 7', 'oli-security' ),
			'oli_contact'     => __( 'Oli Contact Form', 'oli-security' ),
			'mailerlite'      => __( 'MailerLite custom forms', 'oli-security' ),
		);
	}

	/**
	 * Default values. Every form is off until an administrator turns it on.
	 *
	 * @return array<string, mixed>
	 */
	public static function defaults() {
		return array(
			'provider'            => self::TURNSTILE,
			'forms'               => array_fill_keys( self::form_ids(), false ),
			'turnstile_site'      => '',
			'turnstile_secret'    => '',
			'recaptcha_v2_site'   => '',
			'recaptcha_v2_secret' => '',
			'recaptcha_v3_site'   => '',
			'recaptcha_v3_secret' => '',
			'v3_threshold'        => 0.5,
			'theme'               => 'auto',
			'min_delay'           => 2,
		);
	}

	/**
	 * Stored settings merged with the defaults.
	 *
	 * @return array<string, mixed>
	 */
	public static function all() {
		if ( null !== self::$cache ) {
			return self::$cache;
		}
		$stored   = get_option( self::OPTION, array() );
		$stored   = is_array( $stored ) ? $stored : array();
		$defaults = self::defaults();
		$merged   = array_merge( $defaults, array_intersect_key( $stored, $defaults ) );
		$forms    = isset( $stored['forms'] ) && is_array( $stored['forms'] ) ? $stored['forms'] : array();

		$merged['forms'] = array();
		foreach ( self::form_ids() as $form ) {
			$merged['forms'][ $form ] = ! empty( $forms[ $form ] );
		}
		self::$cache = $merged;
		return $merged;
	}

	/**
	 * One setting.
	 *
	 * @param string $key Key.
	 * @return mixed
	 */
	public static function get( $key ) {
		$all = self::all();
		return isset( $all[ $key ] ) ? $all[ $key ] : null;
	}

	/**
	 * Forgets the per-request cache (after a save, and in tests).
	 *
	 * @return void
	 */
	public static function flush() {
		self::$cache = null;
	}

	/**
	 * Selected provider.
	 *
	 * @return string
	 */
	public static function provider() {
		$provider = (string) self::get( 'provider' );
		return array_key_exists( $provider, self::providers() ) ? $provider : self::TURNSTILE;
	}

	/**
	 * Whether a form switch is on.
	 *
	 * @param string $form Form identifier.
	 * @return bool
	 */
	public static function form_enabled( $form ) {
		$forms = (array) self::get( 'forms' );
		return ! empty( $forms[ $form ] );
	}

	/**
	 * Whether at least one form switch is on.
	 *
	 * @return bool
	 */
	public static function any_form_enabled() {
		return in_array( true, (array) self::get( 'forms' ), true );
	}

	/**
	 * Names of the constants of a provider.
	 *
	 * @param string $provider Provider.
	 * @return array{site: string, secret: string}
	 */
	public static function constant_names( $provider ) {
		$names = array(
			self::TURNSTILE    => array( 'OLISEC_TURNSTILE_SITE_KEY', 'OLISEC_TURNSTILE_SECRET_KEY' ),
			self::RECAPTCHA_V2 => array( 'OLISEC_RECAPTCHA_SITE_KEY', 'OLISEC_RECAPTCHA_SECRET_KEY' ),
			self::RECAPTCHA_V3 => array( 'OLISEC_RECAPTCHA_V3_SITE_KEY', 'OLISEC_RECAPTCHA_V3_SECRET_KEY' ),
		);
		$pair  = isset( $names[ $provider ] ) ? $names[ $provider ] : $names[ self::TURNSTILE ];
		return array(
			'site'   => $pair[0],
			'secret' => $pair[1],
		);
	}

	/**
	 * Value of a non-empty string constant.
	 *
	 * @param string $name Constant name.
	 * @return string
	 */
	private static function constant_value( $name ) {
		if ( defined( $name ) ) {
			$value = constant( $name );
			if ( is_string( $value ) && '' !== trim( $value ) ) {
				return trim( $value );
			}
		}
		return '';
	}

	/**
	 * Where the keys of a provider come from.
	 *
	 * @param string $provider Provider.
	 * @return array{site: string, secret: string} Each value is "constant", "stored" or "".
	 */
	public static function key_sources( $provider ) {
		$names  = self::constant_names( $provider );
		$prefix = self::option_prefix( $provider );
		return array(
			'site'   => '' !== self::constant_value( $names['site'] ) ? 'constant' : ( '' !== (string) self::get( $prefix . '_site' ) ? 'stored' : '' ),
			'secret' => '' !== self::constant_value( $names['secret'] ) ? 'constant' : ( '' !== (string) self::get( $prefix . '_secret' ) ? 'stored' : '' ),
		);
	}

	/**
	 * Option key prefix of a provider.
	 *
	 * @param string $provider Provider.
	 * @return string
	 */
	private static function option_prefix( $provider ) {
		return array_key_exists( $provider, self::providers() ) ? $provider : self::TURNSTILE;
	}

	/**
	 * Public site key of a provider (constant first).
	 *
	 * @param string $provider Provider.
	 * @return string
	 */
	public static function site_key( $provider ) {
		$names    = self::constant_names( $provider );
		$constant = self::constant_value( $names['site'] );
		if ( '' !== $constant ) {
			return $constant;
		}
		return (string) self::get( self::option_prefix( $provider ) . '_site' );
	}

	/**
	 * Secret key of a provider (constant first, then the decrypted stored value).
	 *
	 * Never print the returned value.
	 *
	 * @param string $provider Provider.
	 * @return string Empty when there is no key or the stored value cannot be decrypted.
	 */
	public static function secret_key( $provider ) {
		$names    = self::constant_names( $provider );
		$constant = self::constant_value( $names['secret'] );
		if ( '' !== $constant ) {
			return $constant;
		}
		$stored = (string) self::get( self::option_prefix( $provider ) . '_secret' );
		if ( '' === $stored ) {
			return '';
		}
		$plain = Olisec_Crypto::decrypt( $stored, self::CRYPTO_CONTEXT );
		return is_string( $plain ) ? $plain : '';
	}

	/**
	 * Whether a stored secret exists but can no longer be decrypted (encryption key changed).
	 *
	 * @param string $provider Provider.
	 * @return bool
	 */
	public static function secret_unreadable( $provider ) {
		$sources = self::key_sources( $provider );
		return 'stored' === $sources['secret'] && '' === self::secret_key( $provider );
	}

	/**
	 * Whether the selected provider has both keys, so the widget is used.
	 * Without keys the forms get the basic protection only.
	 *
	 * @return bool
	 */
	public static function has_keys() {
		$provider = self::provider();
		return '' !== self::site_key( $provider ) && '' !== self::secret_key( $provider );
	}

	/**
	 * Registers the option with its sanitize callback.
	 *
	 * @return void
	 */
	public static function register() {
		static $done = false;
		if ( $done ) {
			return;
		}
		$done = true;
		register_setting(
			self::GROUP,
			self::OPTION,
			array(
				'type'              => 'array',
				'show_in_rest'      => false,
				'sanitize_callback' => array( __CLASS__, 'sanitize' ),
			)
		);
	}

	/**
	 * Sanitizes a submitted settings array.
	 *
	 * An empty secret field keeps the stored secret. The "remove" checkbox clears it.
	 * New secrets are encrypted before they reach the database.
	 *
	 * @param mixed $input Submitted value.
	 * @return array<string, mixed>
	 */
	public static function sanitize( $input ) {
		$input   = is_array( $input ) ? $input : array();
		$current = get_option( self::OPTION, array() );
		$current = is_array( $current ) ? $current : array();
		$out     = array_merge( self::defaults(), array_intersect_key( $current, self::defaults() ) );

		// Internal re-encryption write (maybe_rekey()): the value was built from the stored option.
		if ( self::$internal_write ) {
			return array_merge( $out, array_intersect_key( $input, self::defaults() ) );
		}

		$provider        = isset( $input['provider'] ) ? sanitize_key( $input['provider'] ) : '';
		$out['provider'] = array_key_exists( $provider, self::providers() ) ? $provider : self::TURNSTILE;

		$forms        = isset( $input['forms'] ) && is_array( $input['forms'] ) ? $input['forms'] : array();
		$out['forms'] = array();
		foreach ( self::form_ids() as $form ) {
			$out['forms'][ $form ] = ! empty( $forms[ $form ] );
		}

		foreach ( array_keys( self::providers() ) as $key ) {
			if ( isset( $input[ $key . '_site' ] ) ) {
				$out[ $key . '_site' ] = self::sanitize_key_string( $input[ $key . '_site' ] );
			}
			if ( ! empty( $input[ $key . '_secret_remove' ] ) ) {
				$out[ $key . '_secret' ] = '';
			} elseif ( isset( $input[ $key . '_secret' ] ) && self::is_own_ciphertext( $input[ $key . '_secret' ] ) ) {
				// Second pass of the same save: add_option() sanitizes the value update_option() already sanitized.
				$out[ $key . '_secret' ] = $input[ $key . '_secret' ];
			} elseif ( isset( $input[ $key . '_secret' ] ) ) {
				$secret = self::sanitize_key_string( $input[ $key . '_secret' ] );
				if ( self::is_test_secret( $secret ) && self::refuses_test_secret() ) {
					$secret = '';
					self::add_error( 'olisec_antibot_test_secret', __( 'This is a Cloudflare test secret key. It accepts every token, so it cannot protect a production site. It was not saved. Use the secret key of a real Turnstile widget.', 'oli-security' ) );
				}
				if ( '' !== $secret ) {
					$out[ $key . '_secret' ] = Olisec_Crypto::encrypt( $secret, self::CRYPTO_CONTEXT );
				}
			}

			// A secret without a site key protects nothing, and would come back to life the day a site key is typed in.
			if ( '' !== (string) $out[ $key . '_secret' ] && '' === self::submitted_site_key( $key, $out ) ) {
				$out[ $key . '_secret' ] = '';
				self::add_error( 'olisec_antibot_secret_cleared_' . $key, __( 'A secret key was saved without a site key for the same provider. It was removed. Enter both keys to use that provider.', 'oli-security' ) );
			}
		}

		$threshold           = isset( $input['v3_threshold'] ) ? (float) $input['v3_threshold'] : 0.5;
		$out['v3_threshold'] = max( 0.1, min( 0.9, round( $threshold, 1 ) ) );

		$theme        = isset( $input['theme'] ) ? sanitize_key( $input['theme'] ) : 'auto';
		$out['theme'] = in_array( $theme, array( 'auto', 'light', 'dark' ), true ) ? $theme : 'auto';

		$delay            = isset( $input['min_delay'] ) ? absint( $input['min_delay'] ) : 2;
		$out['min_delay'] = min( 30, $delay );

		self::flush();
		return $out;
	}

	/**
	 * Site key a save leaves in place for a provider (constant first, then the submitted or kept value).
	 *
	 * @param string               $provider Provider.
	 * @param array<string, mixed> $out      Settings being saved.
	 * @return string
	 */
	private static function submitted_site_key( $provider, array $out ) {
		$names    = self::constant_names( $provider );
		$constant = self::constant_value( $names['site'] );
		if ( '' !== $constant ) {
			return $constant;
		}
		return isset( $out[ $provider . '_site' ] ) ? (string) $out[ $provider . '_site' ] : '';
	}

	/**
	 * Whether a secret key is one of the Cloudflare Turnstile test secrets (1x, 2x or 3x followed by zeros).
	 * They accept any token, and the hostname check is skipped for them.
	 *
	 * @param mixed $secret Secret key.
	 * @return bool
	 */
	public static function is_test_secret( $secret ) {
		return is_string( $secret ) && 1 === preg_match( '/^[123]x0{5,}/', $secret );
	}

	/**
	 * Whether this site must refuse a test secret key: only a production environment does.
	 *
	 * @return bool
	 */
	public static function refuses_test_secret() {
		/**
		 * Filters the environment type used to decide whether a Cloudflare test secret key is refused.
		 *
		 * @param string $type Value of wp_get_environment_type().
		 */
		return 'production' === apply_filters( 'olisec_antibot_environment_type', wp_get_environment_type() );
	}

	/**
	 * Queues a settings error shown once on the Bot protection screen (one entry per code).
	 *
	 * @param string $code    Error code.
	 * @param string $message Message.
	 * @return void
	 */
	private static function add_error( $code, $message ) {
		foreach ( get_settings_errors( self::OPTION ) as $error ) {
			if ( isset( $error['code'] ) && $error['code'] === $code ) {
				return;
			}
		}
		add_settings_error( self::OPTION, $code, $message, 'error' );
	}

	/**
	 * Whether a value is a secret already encrypted by this module (it must decrypt).
	 *
	 * @param mixed $value Value.
	 * @return bool
	 */
	private static function is_own_ciphertext( $value ) {
		return is_string( $value ) && 0 === strpos( $value, Olisec_Crypto::PREFIX ) && is_string( Olisec_Crypto::decrypt( $value, self::CRYPTO_CONTEXT ) );
	}

	/**
	 * Sanitizes a site or secret key: printable ASCII without spaces, 200 characters at most.
	 *
	 * @param mixed $value Value.
	 * @return string
	 */
	public static function sanitize_key_string( $value ) {
		if ( ! is_scalar( $value ) ) {
			return '';
		}
		$value = trim( wp_unslash( (string) $value ) );
		if ( '' === $value || strlen( $value ) > 200 || ! preg_match( '/^[A-Za-z0-9_\-.]+$/', $value ) ) {
			return '';
		}
		return $value;
	}

	/**
	 * Re-encrypts stored secrets that were encrypted with a previous key.
	 * Called from the settings tab only, never on the front end.
	 *
	 * @return void
	 */
	public static function maybe_rekey() {
		$stored = get_option( self::OPTION, array() );
		if ( ! is_array( $stored ) ) {
			return;
		}
		$changed = false;
		foreach ( array_keys( self::providers() ) as $key ) {
			if ( empty( $stored[ $key . '_secret' ] ) || ! is_string( $stored[ $key . '_secret' ] ) ) {
				continue;
			}
			$new = Olisec_Crypto::reencrypt( $stored[ $key . '_secret' ], self::CRYPTO_CONTEXT );
			if ( is_string( $new ) ) {
				$stored[ $key . '_secret' ] = $new;
				$changed                    = true;
			}
		}
		if ( $changed ) {
			self::$internal_write = true;
			update_option( self::OPTION, $stored );
			self::$internal_write = false;
			self::flush();
		}
	}
}
