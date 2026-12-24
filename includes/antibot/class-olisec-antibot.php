<?php
/**
 * Anti-bot module: shared rendering, verification, assets and logging.
 *
 * @package OliSecurity
 */

if ( ! defined( 'ABSPATH' ) ) {
	exit;
}

/**
 * Protects public forms with Cloudflare Turnstile (default), Google reCAPTCHA v2 or v3,
 * or, when no key is configured, a basic protection (honeypot, minimum delay, signed token).
 *
 * Each integration renders the fields with render_fields() and calls verify() from the
 * validation hook of its form. Every form has its own switch; all are off by default.
 */
class Olisec_Antibot {

	/**
	 * Field that carries the provider token (copied by the script from the widget).
	 */
	const TOKEN_FIELD = 'olisec_ab_token';

	/**
	 * Store API extension namespace (block checkout).
	 */
	const STORE_NAMESPACE = 'olisec-antibot';

	/**
	 * REST namespace of the token refresh route (basic protection on cached pages).
	 */
	const REST_NAMESPACE = 'olisec/v1';

	/**
	 * Script and style handle.
	 */
	const HANDLE = 'olisec-antibot';

	/**
	 * Results already computed in this request, per form.
	 *
	 * @var array<string, array<string, mixed>>
	 */
	private static $verified = array();

	/**
	 * Forms rendered in this request.
	 *
	 * @var string[]
	 */
	private static $rendered = array();

	/**
	 * Registers the module.
	 *
	 * @return void
	 */
	public static function init() {
		Olisec_Antibot_Settings::register();

		if ( is_admin() ) {
			Olisec_Antibot_Admin::init();
		}

		if ( ! Olisec_Antibot_Settings::any_form_enabled() ) {
			return;
		}

		Olisec_Antibot_WP_Login::init();
		Olisec_Antibot_Woocommerce::init();
		Olisec_Antibot_CF7::init();
		Olisec_Antibot_Oli_Contact::init();
		Olisec_Antibot_Mailerlite::init();

		add_action( 'wp_enqueue_scripts', array( __CLASS__, 'register_assets' ), 5 );
		add_action( 'login_enqueue_scripts', array( __CLASS__, 'register_assets' ), 5 );
		add_action( 'rest_api_init', array( __CLASS__, 'register_rest_route' ) );
	}

	/**
	 * Whether a form is protected in this request.
	 *
	 * @param string $form Form identifier.
	 * @return bool
	 */
	public static function applies( $form ) {
		if ( ! Olisec_Antibot_Settings::form_enabled( $form ) ) {
			return false;
		}
		/**
		 * Filters whether a form skips the anti-bot check (rendering and verification).
		 *
		 * Use it when other code already protects the same form, so visitors do not get
		 * two challenges and the token is not verified twice. Example for a must-use
		 * plugin that already guards the lost password forms:
		 *
		 *     add_filter( 'olisec_antibot_skip_form', function ( $skip, $form ) {
		 *         return $skip || in_array( $form, array( 'wp_lostpassword', 'wc_lostpassword' ), true );
		 *     }, 10, 2 );
		 *
		 * @param bool   $skip Default false (integrations may set true when the form plugin
		 *                     has its own captcha turned on).
		 * @param string $form Form identifier.
		 */
		return ! apply_filters( 'olisec_antibot_skip_form', false, $form );
	}

	/**
	 * Whether the provider widget is used (both keys present), rather than the basic protection.
	 *
	 * @return bool
	 */
	public static function provider_mode() {
		return Olisec_Antibot_Settings::has_keys();
	}

	/**
	 * Markup of the protection fields for a form.
	 *
	 * @param string $form Form identifier.
	 * @return string
	 */
	public static function fields_html( $form ) {
		if ( ! self::applies( $form ) ) {
			return '';
		}
		self::$rendered[] = $form;
		self::enqueue();

		$html  = '<div class="olisec-ab" data-olisec-ab-form="' . esc_attr( $form ) . '">';
		$html .= '<div class="olisec-ab-hp" aria-hidden="true" style="position:absolute!important;left:-10000px!important;top:auto;width:1px;height:1px;overflow:hidden;">';
		$html .= '<label>' . esc_html__( 'Leave this field empty', 'oli-security' ) . ' <input type="text" name="' . esc_attr( Olisec_Antibot_Basic::HONEYPOT ) . '" value="" tabindex="-1" autocomplete="off" /></label>';
		$html .= '</div>';
		$html .= '<input type="hidden" name="' . esc_attr( Olisec_Antibot_Basic::TOKEN ) . '" value="' . esc_attr( Olisec_Antibot_Basic::issue( $form ) ) . '" />';
		if ( self::provider_mode() ) {
			$html .= '<input type="hidden" name="' . esc_attr( self::TOKEN_FIELD ) . '" value="" />';
			if ( Olisec_Antibot_Settings::RECAPTCHA_V3 !== Olisec_Antibot_Settings::provider() ) {
				$html .= '<div class="olisec-ab-widget"></div>';
			}
			$html .= '<noscript><p class="olisec-ab-noscript">' . esc_html__( 'Please enable JavaScript to send this form.', 'oli-security' ) . '</p></noscript>';
		}
		$html .= '</div>';
		return $html;
	}

	/**
	 * Prints the protection fields.
	 *
	 * @param string $form Form identifier.
	 * @return void
	 */
	public static function render_fields( $form ) {
		echo self::fields_html( $form ); // phpcs:ignore WordPress.Security.EscapeOutput.OutputNotEscaped -- Built from escaped parts in fields_html().
	}

	/**
	 * Inserts the protection fields before the closing tag of the first form in some markup.
	 *
	 * @param string $html Markup.
	 * @param string $form Form identifier.
	 * @return string
	 */
	public static function inject_into_form( $html, $form ) {
		if ( ! is_string( $html ) || false === stripos( $html, '</form>' ) || false !== strpos( $html, 'data-olisec-ab-form=' ) ) {
			return $html;
		}
		$fields = self::fields_html( $form );
		if ( '' === $fields ) {
			return $html;
		}
		$pos = stripos( $html, '</form>' );
		return substr( $html, 0, $pos ) . $fields . substr( $html, $pos );
	}

	/**
	 * Reads the protection fields of a classic form POST.
	 *
	 * The integrations call this from the validation hook of their form; the anti-bot token
	 * is the check itself, and the forms (login, registration, contact) are public, so there
	 * is no WordPress nonce to verify here. The form plugin checks its own nonce.
	 *
	 * @return array{token: string, hp: string|null, ts: string}
	 */
	public static function input_from_post() {
		// phpcs:disable WordPress.Security.NonceVerification.Missing -- Public form; the anti-bot token is the check. See the method comment.
		$input = array(
			'token' => isset( $_POST[ self::TOKEN_FIELD ] ) && is_string( $_POST[ self::TOKEN_FIELD ] ) ? sanitize_text_field( wp_unslash( $_POST[ self::TOKEN_FIELD ] ) ) : '',
			'hp'    => isset( $_POST[ Olisec_Antibot_Basic::HONEYPOT ] ) ? ( is_string( $_POST[ Olisec_Antibot_Basic::HONEYPOT ] ) ? sanitize_text_field( wp_unslash( $_POST[ Olisec_Antibot_Basic::HONEYPOT ] ) ) : 'x' ) : null,
			'ts'    => isset( $_POST[ Olisec_Antibot_Basic::TOKEN ] ) && is_string( $_POST[ Olisec_Antibot_Basic::TOKEN ] ) ? sanitize_text_field( wp_unslash( $_POST[ Olisec_Antibot_Basic::TOKEN ] ) ) : '',
		);
		// phpcs:enable WordPress.Security.NonceVerification.Missing
		return $input;
	}

	/**
	 * Verifies a submitted form.
	 *
	 * The result is computed once per form and request, so a second hook of the same
	 * submission (or another plugin calling this) does not redeem the token twice.
	 *
	 * With the option "lite", the provider is not asked: only the honeypot and the
	 * single-use signed token are checked (express payments, where no widget is shown).
	 *
	 * @param string               $form    Form identifier.
	 * @param array<string, mixed> $input   Fields: token, hp (null when absent), ts.
	 * @param array<string, mixed> $options Options: lite (bool).
	 * @return array{ok: bool, reason: string, message: string}
	 */
	public static function verify( $form, array $input, array $options = array() ) {
		if ( ! self::applies( $form ) ) {
			return self::outcome( true, 'not_applied' );
		}
		if ( isset( self::$verified[ $form ] ) ) {
			return self::$verified[ $form ];
		}

		$hp    = array_key_exists( 'hp', $input ) ? $input['hp'] : null;
		$token = isset( $input['token'] ) ? (string) $input['token'] : '';
		$ts    = isset( $input['ts'] ) ? (string) $input['ts'] : '';

		if ( Olisec_Antibot_Basic::honeypot_filled( $hp ) ) {
			$result = self::outcome( false, 'honeypot' );
		} elseif ( self::provider_mode() && empty( $options['lite'] ) ) {
			$provider = Olisec_Antibot_Settings::provider();
			$check    = Olisec_Antibot_Verifier::verify(
				$provider,
				Olisec_Antibot_Settings::secret_key( $provider ),
				$token,
				array(
					'remote_ip' => self::client_ip(),
					'action'    => self::action_name( $form ),
					'threshold' => (float) Olisec_Antibot_Settings::get( 'v3_threshold' ),
					'hostname'  => true,
				)
			);
			if ( $check['unreachable'] && self::fail_open( $form ) ) {
				self::log_fail_open( $form, $provider, $check['reason'] );
				$result = self::outcome( true, 'fail_open' );
			} else {
				$result = self::outcome( $check['ok'], $check['reason'] );
			}
		} else {
			$reason = Olisec_Antibot_Basic::check( $form, $ts );
			if ( 'passed' === $reason && ! Olisec_Antibot_Basic::claim( $form, $ts ) ) {
				$reason = 'used_token';
			}
			$result = self::outcome( 'passed' === $reason, $reason );
		}

		/**
		 * Filters the anti-bot result of a submission.
		 *
		 * @param array  $result Result: ok, reason, message.
		 * @param string $form   Form identifier.
		 * @param array  $input  Submitted fields (token, hp, ts).
		 */
		$result = (array) apply_filters( 'olisec_antibot_result', $result, $form, $input );
		$result = self::outcome( ! empty( $result['ok'] ), isset( $result['reason'] ) ? (string) $result['reason'] : 'filtered' );

		if ( ! $result['ok'] ) {
			self::log_block( $form, $result['reason'] );
		}
		self::$verified[ $form ] = $result;
		return $result;
	}

	/**
	 * Builds a result with its visitor message.
	 *
	 * @param bool   $ok     Passed.
	 * @param string $reason Machine code.
	 * @return array{ok: bool, reason: string, message: string}
	 */
	private static function outcome( $ok, $reason ) {
		return array(
			'ok'      => (bool) $ok,
			'reason'  => (string) $reason,
			'message' => $ok ? '' : self::message( (string) $reason ),
		);
	}

	/**
	 * Visitor message for a failure. Deliberately vague: it does not say which check failed.
	 *
	 * @param string $reason Machine code.
	 * @return string
	 */
	public static function message( $reason ) {
		if ( 'too_fast' === $reason ) {
			return __( 'This form was sent too quickly. Please wait a few seconds and try again.', 'oli-security' );
		}
		if ( 'expired' === $reason ) {
			return __( 'This page has expired. Please reload it and try again.', 'oli-security' );
		}
		if ( 'used_token' === $reason ) {
			return __( 'This form was already sent. Please reload the page and try again.', 'oli-security' );
		}
		if ( 'missing_token' === $reason && self::provider_mode() ) {
			return __( 'Please complete the anti-bot check and try again.', 'oli-security' );
		}
		return __( 'The anti-bot check failed. Please reload the page and try again.', 'oli-security' );
	}

	/**
	 * Action name sent to the provider (Turnstile action or reCAPTCHA v3 action).
	 *
	 * @param string $form Form identifier.
	 * @return string
	 */
	public static function action_name( $form ) {
		return substr( preg_replace( '/[^a-z0-9_]/', '_', strtolower( (string) $form ) ), 0, 32 );
	}

	/**
	 * Whether a provider outage lets the form through.
	 *
	 * @param string $form Form identifier.
	 * @return bool
	 */
	private static function fail_open( $form ) {
		/**
		 * Filters whether a form is accepted when the provider cannot be reached.
		 *
		 * @param bool   $open Default true (fail-open). Return false to refuse the form.
		 * @param string $form Form identifier.
		 */
		return (bool) apply_filters( 'olisec_antibot_fail_open', true, $form );
	}

	/**
	 * Visitor IP address, resolved by the plugin's proxy settings.
	 *
	 * @return string
	 */
	private static function client_ip() {
		$ip = class_exists( 'Olisec_IP' ) ? (string) Olisec_IP::get_client_ip() : '';
		return rest_is_ip_address( $ip ) ? $ip : '';
	}

	/**
	 * Whether this hour's log budget allows one more entry.
	 *
	 * @param string $bucket Bucket name.
	 * @param int    $max    Entries per hour.
	 * @return bool
	 */
	private static function log_budget( $bucket, $max ) {
		$key   = 'olisec_ab_log_' . $bucket . '_' . gmdate( 'YmdH' );
		$count = (int) get_transient( $key );
		if ( $count >= $max ) {
			return false;
		}
		set_transient( $key, $count + 1, HOUR_IN_SECONDS );
		return true;
	}

	/**
	 * Logs a refused submission (at most 30 entries per hour, filterable).
	 *
	 * @param string $form   Form identifier.
	 * @param string $reason Machine code.
	 * @return void
	 */
	private static function log_block( $form, $reason ) {
		if ( ! class_exists( 'Olisec_Activity_Log' ) || ! self::log_budget( 'block', (int) apply_filters( 'olisec_antibot_log_limit', 30 ) ) ) {
			return;
		}
		$forms = Olisec_Antibot_Settings::forms();
		Olisec_Activity_Log::log(
			'antibot_blocked',
			sprintf(
				/* translators: 1: form name, 2: reason code. */
				__( 'Anti-bot check refused a submission of the form "%1$s" (%2$s).', 'oli-security' ),
				isset( $forms[ $form ] ) ? $forms[ $form ] : $form,
				$reason
			),
			array(
				'severity' => 'notice',
				'context'  => array(
					'form'   => $form,
					'reason' => $reason,
					'mode'   => self::provider_mode() ? Olisec_Antibot_Settings::provider() : 'basic',
				),
			)
		);
	}

	/**
	 * Logs a fail-open acceptance (at most 6 entries per hour).
	 *
	 * @param string $form     Form identifier.
	 * @param string $provider Provider.
	 * @param string $reason   Machine code of the outage.
	 * @return void
	 */
	private static function log_fail_open( $form, $provider, $reason ) {
		if ( ! class_exists( 'Olisec_Activity_Log' ) || ! self::log_budget( 'open', 6 ) ) {
			return;
		}
		Olisec_Activity_Log::log(
			'antibot_fail_open',
			sprintf(
				/* translators: 1: provider name, 2: reason code. */
				__( 'The anti-bot provider %1$s could not be reached (%2$s). The form was accepted without the check.', 'oli-security' ),
				$provider,
				$reason
			),
			array(
				'severity' => 'warning',
				'context'  => array(
					'form'     => $form,
					'provider' => $provider,
					'reason'   => $reason,
				),
			)
		);
	}

	/**
	 * Registers the front-end assets. They are enqueued only when a protected form renders.
	 *
	 * @return void
	 */
	public static function register_assets() {
		$file = self::plugin_file();
		wp_register_style( self::HANDLE, plugins_url( 'assets/css/antibot.css', $file ), array(), self::version() );
		wp_register_script(
			self::HANDLE,
			plugins_url( 'assets/js/antibot.js', $file ),
			array(),
			self::version(),
			array( 'in_footer' => true )
		);
		wp_add_inline_script( self::HANDLE, 'window.olisecAntibot = ' . wp_json_encode( self::script_config() ) . ';', 'before' );

		if ( ! self::provider_mode() ) {
			return;
		}
		$provider = Olisec_Antibot_Settings::provider();
		if ( Olisec_Antibot_Settings::TURNSTILE === $provider ) {
			$url = 'https://challenges.cloudflare.com/turnstile/v0/api.js?render=explicit&onload=olisecAbOnload'; // phpcs:ignore PluginCheck.CodeAnalysis.Offloading.OffloadedContent -- Cloudflare Turnstile widget script; it must be served by Cloudflare. Listed in readme.txt, External services.
		} elseif ( Olisec_Antibot_Settings::RECAPTCHA_V3 === $provider ) {
			$url = 'https://www.google.com/recaptcha/api.js?onload=olisecAbOnload&render=' . rawurlencode( Olisec_Antibot_Settings::site_key( $provider ) );
		} else {
			$url = 'https://www.google.com/recaptcha/api.js?onload=olisecAbOnload&render=explicit';
		}
		wp_register_script(
			self::HANDLE . '-provider',
			$url,
			array( self::HANDLE ),
			null, // phpcs:ignore WordPress.WP.EnqueuedResourceParameters.MissingVersion -- The provider scripts reject an extra ?ver= argument.
			array(
				'in_footer' => true,
				'strategy'  => 'defer',
			)
		);
	}

	/**
	 * Enqueues the assets (called when a protected form renders).
	 *
	 * @return void
	 */
	public static function enqueue() {
		if ( ! wp_script_is( self::HANDLE, 'registered' ) ) {
			self::register_assets();
		}
		wp_enqueue_style( self::HANDLE );
		wp_enqueue_script( self::HANDLE );
		if ( self::provider_mode() ) {
			wp_enqueue_script( self::HANDLE . '-provider' );
		}
	}

	/**
	 * Configuration passed to the script.
	 *
	 * @return array<string, mixed>
	 */
	private static function script_config() {
		$provider = Olisec_Antibot_Settings::provider();
		$mode     = self::provider_mode();
		return array(
			'mode'         => $mode ? $provider : 'basic',
			'siteKey'      => $mode ? Olisec_Antibot_Settings::site_key( $provider ) : '',
			'theme'        => (string) Olisec_Antibot_Settings::get( 'theme' ),
			'language'     => substr( (string) determine_locale(), 0, 2 ),
			'tokenField'   => self::TOKEN_FIELD,
			'tsField'      => Olisec_Antibot_Basic::TOKEN,
			'hpField'      => Olisec_Antibot_Basic::HONEYPOT,
			'namespace'    => self::STORE_NAMESPACE,
			'refreshUrl'   => esc_url_raw( rest_url( self::REST_NAMESPACE . '/antibot-token' ) ),
			'refreshAfter' => 600,
			'tokenTtl'     => Olisec_Antibot_Basic::max_age( '' ),
			'blockForms'   => Olisec_Antibot_Woocommerce::block_checkout_config(),
			'messages'     => array(
				'pending' => __( 'Please wait for the anti-bot check to finish, then send the form again.', 'oli-security' ),
			),
		);
	}

	/**
	 * Registers the token refresh route (basic protection only).
	 *
	 * The route is public on purpose: visitors of cached pages are logged out. It only
	 * returns a signed timestamp for an enabled form, never stores anything and is not cached.
	 *
	 * @return void
	 */
	public static function register_rest_route() {
		if ( self::provider_mode() ) {
			return;
		}
		register_rest_route(
			self::REST_NAMESPACE,
			'/antibot-token',
			array(
				'methods'             => 'GET',
				'callback'            => array( __CLASS__, 'rest_token' ),
				'permission_callback' => '__return_true',
				'args'                => array(
					'form' => array(
						'type'              => 'string',
						'required'          => true,
						'sanitize_callback' => 'sanitize_key',
					),
				),
			)
		);
	}

	/**
	 * REST callback: fresh basic-protection token.
	 *
	 * @param WP_REST_Request $request Request.
	 * @return WP_REST_Response|WP_Error
	 */
	public static function rest_token( $request ) {
		$form = (string) $request->get_param( 'form' );
		if ( ! in_array( $form, Olisec_Antibot_Settings::form_ids(), true ) || ! self::applies( $form ) ) {
			return new WP_Error( 'olisec_antibot_form', __( 'Unknown form.', 'oli-security' ), array( 'status' => 404 ) );
		}
		$response = new WP_REST_Response( array( 'token' => Olisec_Antibot_Basic::issue( $form ) ) );
		$response->header( 'Cache-Control', 'no-store, no-cache, must-revalidate, max-age=0' );
		return $response;
	}

	/**
	 * Main plugin file, for plugins_url().
	 *
	 * @return string
	 */
	public static function plugin_file() {
		return OLISEC_FILE;
	}

	/**
	 * Asset version.
	 *
	 * @return string
	 */
	private static function version() {
		return defined( 'OLISEC_VERSION' ) ? OLISEC_VERSION : '0';
	}

	/**
	 * Forgets the per-request state (tests).
	 *
	 * @return void
	 */
	public static function reset_request_state() {
		self::$verified = array();
		self::$rendered = array();
	}
}
