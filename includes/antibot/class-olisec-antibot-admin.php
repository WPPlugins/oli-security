<?php
/**
 * Anti-bot settings tab ("Bot protection") and key test.
 *
 * @package OliSecurity
 */

if ( ! defined( 'ABSPATH' ) ) {
	exit;
}

/**
 * Renders the anti-bot tab of Settings > Oli Security and answers the key test.
 *
 * Secret keys are never printed: the screen only says whether one is saved, or set by a
 * constant in wp-config.php.
 */
class Olisec_Antibot_Admin {

	/**
	 * Tab slug.
	 */
	const TAB = 'antibot';

	/**
	 * AJAX action and nonce of the key test.
	 */
	const AJAX = 'olisec_antibot_test';

	/**
	 * Registers hooks.
	 *
	 * @return void
	 */
	public static function init() {
		add_filter( 'olisec_admin_tabs', array( __CLASS__, 'add_tab' ) );
		add_action( 'olisec_admin_render_tab_' . self::TAB, array( __CLASS__, 'render' ) );
		add_filter( 'option_page_capability_' . Olisec_Antibot_Settings::GROUP, array( __CLASS__, 'capability' ) );
		add_action( 'admin_init', array( 'Olisec_Antibot_Settings', 'register' ) );
		add_action( 'admin_enqueue_scripts', array( __CLASS__, 'enqueue' ) );
		add_action( 'wp_ajax_' . self::AJAX, array( __CLASS__, 'ajax_test' ) );
		add_action( 'update_option_' . Olisec_Antibot_Settings::OPTION, array( __CLASS__, 'log_change' ), 10, 0 );
	}

	/**
	 * Capability required to manage the module (the plugin's own capability).
	 *
	 * @return string
	 */
	public static function capability() {
		return class_exists( 'Olisec_Admin' ) ? Olisec_Admin::capability() : 'manage_options';
	}

	/**
	 * Adds the tab after "Login security".
	 *
	 * @param array<string, string> $tabs Tabs.
	 * @return array<string, string>
	 */
	public static function add_tab( $tabs ) {
		$out = array();
		foreach ( (array) $tabs as $key => $label ) {
			$out[ $key ] = $label;
			if ( 'login' === $key ) {
				$out[ self::TAB ] = __( 'Bot protection', 'oli-security' );
			}
		}
		if ( ! isset( $out[ self::TAB ] ) ) {
			$out[ self::TAB ] = __( 'Bot protection', 'oli-security' );
		}
		return $out;
	}

	/**
	 * Whether the current screen is this tab.
	 *
	 * @param string $hook Admin page hook.
	 * @return bool
	 */
	private static function on_tab( $hook ) {
		// phpcs:ignore WordPress.Security.NonceVerification.Recommended -- Navigation only.
		$tab = isset( $_GET['tab'] ) ? sanitize_key( wp_unslash( $_GET['tab'] ) ) : '';
		return 'settings_page_' . Olisec_Admin::SLUG === $hook && self::TAB === $tab;
	}

	/**
	 * Enqueues the tab script, and the provider script when keys are present (key test).
	 *
	 * @param string $hook Admin page hook.
	 * @return void
	 */
	public static function enqueue( $hook ) {
		if ( ! self::on_tab( $hook ) || ! current_user_can( self::capability() ) ) {
			return;
		}
		$provider = Olisec_Antibot_Settings::provider();
		$site_key = Olisec_Antibot_Settings::site_key( $provider );
		wp_enqueue_script( 'olisec-antibot-admin', plugins_url( 'assets/js/antibot-admin.js', OLISEC_FILE ), array(), OLISEC_VERSION, true );
		wp_localize_script(
			'olisec-antibot-admin',
			'olisecAntibotAdmin',
			array(
				'ajaxUrl'  => admin_url( 'admin-ajax.php' ),
				'action'   => self::AJAX,
				'nonce'    => wp_create_nonce( self::AJAX ),
				'provider' => $provider,
				'siteKey'  => $site_key,
				'i18n'     => array(
					'running' => __( 'Testing…', 'oli-security' ),
					'solve'   => __( 'Complete the challenge below to test the full verification.', 'oli-security' ),
					'error'   => __( 'The test could not run. Reload the page and try again.', 'oli-security' ),
					'widget'  => __( 'The widget did not load: the site key is probably wrong or this domain is not allowed for it.', 'oli-security' ),
				),
			)
		);
		if ( '' === $site_key ) {
			return;
		}
		if ( Olisec_Antibot_Settings::TURNSTILE === $provider ) {
			$url = 'https://challenges.cloudflare.com/turnstile/v0/api.js?render=explicit&onload=olisecAbAdminOnload'; // phpcs:ignore PluginCheck.CodeAnalysis.Offloading.OffloadedContent -- Cloudflare Turnstile widget script for the key test. Listed in readme.txt, External services.
		} elseif ( Olisec_Antibot_Settings::RECAPTCHA_V3 === $provider ) {
			$url = 'https://www.google.com/recaptcha/api.js?onload=olisecAbAdminOnload&render=' . rawurlencode( $site_key );
		} else {
			$url = 'https://www.google.com/recaptcha/api.js?onload=olisecAbAdminOnload&render=explicit';
		}
		wp_enqueue_script(
			'olisec-antibot-admin-provider',
			$url,
			array( 'olisec-antibot-admin' ),
			null, // phpcs:ignore WordPress.WP.EnqueuedResourceParameters.MissingVersion -- The provider scripts reject an extra ?ver= argument.
			array(
				'in_footer' => true,
				'strategy'  => 'defer',
			)
		);
	}

	/**
	 * Field name in the option array.
	 *
	 * @param string $key Key.
	 * @return string
	 */
	private static function name( $key ) {
		return Olisec_Antibot_Settings::OPTION . '[' . $key . ']';
	}

	/**
	 * Renders the tab.
	 *
	 * @return void
	 */
	public static function render() {
		if ( ! current_user_can( self::capability() ) ) {
			return;
		}
		Olisec_Antibot_Settings::maybe_rekey();
		$settings = Olisec_Antibot_Settings::all();
		$provider = Olisec_Antibot_Settings::provider();

		settings_errors( Olisec_Antibot_Settings::OPTION );

		echo '<h2>' . esc_html__( 'Bot protection', 'oli-security' ) . '</h2>';
		echo '<p>' . esc_html__( 'Adds Cloudflare Turnstile (recommended) or Google reCAPTCHA to the forms you choose. Without keys, the chosen forms get a basic protection that needs no outside service: a hidden field bots fill in, a minimum delay, and a signed token.', 'oli-security' ) . '</p>';
		self::render_status( $provider );

		echo '<form method="post" action="' . esc_url( admin_url( 'options.php' ) ) . '">';
		settings_fields( Olisec_Antibot_Settings::GROUP );
		echo '<table class="form-table" role="presentation"><tbody>';

		echo '<tr><th scope="row">' . esc_html__( 'Provider', 'oli-security' ) . '</th><td><fieldset>';
		foreach ( Olisec_Antibot_Settings::providers() as $key => $label ) {
			printf(
				'<label><input type="radio" name="%1$s" value="%2$s" %3$s /> %4$s</label><br />',
				esc_attr( self::name( 'provider' ) ),
				esc_attr( $key ),
				checked( $provider, $key, false ),
				esc_html( $label )
			);
		}
		echo '</fieldset></td></tr>';

		foreach ( Olisec_Antibot_Settings::providers() as $key => $label ) {
			self::render_key_rows( $key, $label, $settings );
		}

		echo '<tr><th scope="row"><label for="olisec-ab-threshold">' . esc_html__( 'reCAPTCHA v3 minimum score', 'oli-security' ) . '</label></th><td>';
		printf( '<input type="number" id="olisec-ab-threshold" name="%1$s" value="%2$s" min="0.1" max="0.9" step="0.1" class="small-text" />', esc_attr( self::name( 'v3_threshold' ) ), esc_attr( (string) $settings['v3_threshold'] ) );
		echo '<p class="description">' . esc_html__( 'From 0.1 (lenient) to 0.9 (strict). 0.5 is a good start.', 'oli-security' ) . '</p></td></tr>';

		echo '<tr><th scope="row"><label for="olisec-ab-theme">' . esc_html__( 'Widget theme', 'oli-security' ) . '</label></th><td><select id="olisec-ab-theme" name="' . esc_attr( self::name( 'theme' ) ) . '">';
		foreach ( array(
			'auto'  => __( 'Automatic', 'oli-security' ),
			'light' => __( 'Light', 'oli-security' ),
			'dark'  => __( 'Dark', 'oli-security' ),
		) as $value => $label ) {
			printf( '<option value="%1$s" %2$s>%3$s</option>', esc_attr( $value ), selected( $settings['theme'], $value, false ), esc_html( $label ) );
		}
		echo '</select></td></tr>';

		echo '<tr><th scope="row"><label for="olisec-ab-delay">' . esc_html__( 'Minimum delay (basic protection)', 'oli-security' ) . '</label></th><td>';
		printf( '<input type="number" id="olisec-ab-delay" name="%1$s" value="%2$d" min="0" max="30" class="small-text" /> %3$s', esc_attr( self::name( 'min_delay' ) ), (int) $settings['min_delay'], esc_html__( 'seconds', 'oli-security' ) );
		echo '<p class="description">' . esc_html__( 'A form sent faster than this after the page loaded is refused. Used only when no keys are configured.', 'oli-security' ) . '</p></td></tr>';

		echo '<tr><th scope="row">' . esc_html__( 'Protected forms', 'oli-security' ) . '</th><td><fieldset>';
		foreach ( Olisec_Antibot_Settings::forms() as $form => $label ) {
			printf(
				'<label><input type="checkbox" name="%1$s" value="1" %2$s /> %3$s</label>',
				esc_attr( self::name( 'forms' ) . '[' . $form . ']' ),
				checked( ! empty( $settings['forms'][ $form ] ), true, false ),
				esc_html( $label )
			);
			$note = self::form_note( $form );
			if ( '' !== $note ) {
				echo ' <span class="description">— ' . esc_html( $note ) . '</span>';
			}
			if ( 'wc_checkout' === $form ) {
				echo '<br /><span class="description">' . esc_html__( 'Does not protect against card testing: express payment buttons (Stripe Express Checkout with Apple Pay or Google Pay, WooPayments, PayPal Payments) skip this check by default. Use the payment gateway’s own protections (for example Stripe Radar) and rate limiting at the gateway.', 'oli-security' ) . '</span>';
			}
			echo '<br />';
		}
		echo '<p class="description">' . esc_html__( 'Every form is off until you turn it on. Turn them on one at a time and test each form in a private window.', 'oli-security' ) . '</p>';
		echo '</fieldset></td></tr>';

		echo '</tbody></table>';
		submit_button();
		echo '</form>';

		self::render_test();
		self::render_guide();
	}

	/**
	 * Status line: which protection the forms get right now.
	 *
	 * @param string $provider Provider.
	 * @return void
	 */
	private static function render_status( $provider ) {
		$labels = Olisec_Antibot_Settings::providers();
		if ( Olisec_Antibot_Settings::secret_unreadable( $provider ) ) {
			echo '<div class="notice notice-warning inline"><p>' . esc_html__( 'The saved secret key can no longer be read (the encryption key of the site changed). Enter the secret key again. Until then the forms get the basic protection.', 'oli-security' ) . '</p></div>';
		} elseif ( Olisec_Antibot_Settings::has_keys() ) {
			/* translators: %s: provider name. */
			echo '<div class="notice notice-success inline"><p>' . esc_html( sprintf( __( 'Active protection: %s.', 'oli-security' ), $labels[ $provider ] ) ) . '</p></div>';
		} else {
			echo '<div class="notice notice-info inline"><p>' . esc_html__( 'Active protection: basic (no keys for the selected provider).', 'oli-security' ) . '</p></div>';
		}
		self::render_key_warnings();
	}

	/**
	 * Warnings about keys that cannot protect anything: a secret saved without a site key,
	 * and a Cloudflare test secret key on a production site.
	 *
	 * @return void
	 */
	private static function render_key_warnings() {
		foreach ( Olisec_Antibot_Settings::providers() as $key => $label ) {
			$sources = Olisec_Antibot_Settings::key_sources( $key );
			if ( 'stored' === $sources['secret'] && '' === $sources['site'] ) {
				/* translators: %s: provider name. */
				$message = sprintf( __( 'A secret key is saved for %s without a site key. It is not used, but it would be used again as soon as a site key is entered. Save this screen to remove it, or tick “Remove the saved secret key”.', 'oli-security' ), $label );
				echo '<div class="notice notice-warning inline"><p>' . esc_html( $message ) . '</p></div>';
			}
			if ( '' !== $sources['secret'] && Olisec_Antibot_Settings::refuses_test_secret() && Olisec_Antibot_Settings::is_test_secret( Olisec_Antibot_Settings::secret_key( $key ) ) ) {
				/* translators: %s: provider name. */
				$message = sprintf( __( 'The secret key of %s is a Cloudflare test key. It accepts every token and does not protect this production site. Replace it with the secret key of a real widget.', 'oli-security' ), $label );
				echo '<div class="notice notice-error inline"><p>' . esc_html( $message ) . '</p></div>';
			}
		}
	}

	/**
	 * Site key and secret key rows of a provider.
	 *
	 * @param string               $key      Provider.
	 * @param string               $label    Provider label.
	 * @param array<string, mixed> $settings Settings.
	 * @return void
	 */
	private static function render_key_rows( $key, $label, array $settings ) {
		$sources = Olisec_Antibot_Settings::key_sources( $key );
		$names   = Olisec_Antibot_Settings::constant_names( $key );

		echo '<tr class="olisec-ab-keys" data-provider="' . esc_attr( $key ) . '"><th scope="row">' . esc_html( $label ) . '</th><td>';

		echo '<p><label for="olisec-ab-' . esc_attr( $key ) . '-site">' . esc_html__( 'Site key', 'oli-security' ) . '</label><br />';
		if ( 'constant' === $sources['site'] ) {
			/* translators: %s: constant name. */
			echo '<code>' . esc_html( Olisec_Antibot_Settings::site_key( $key ) ) . '</code> <span class="description">' . esc_html( sprintf( __( 'Set by %s in wp-config.php.', 'oli-security' ), $names['site'] ) ) . '</span>';
		} else {
			printf(
				'<input type="text" class="regular-text code" id="olisec-ab-%1$s-site" name="%2$s" value="%3$s" autocomplete="off" spellcheck="false" />',
				esc_attr( $key ),
				esc_attr( self::name( $key . '_site' ) ),
				esc_attr( (string) $settings[ $key . '_site' ] )
			);
		}
		echo '</p>';

		echo '<p><label for="olisec-ab-' . esc_attr( $key ) . '-secret">' . esc_html__( 'Secret key', 'oli-security' ) . '</label><br />';
		if ( 'constant' === $sources['secret'] ) {
			/* translators: %s: constant name. */
			echo '<span class="description">' . esc_html( sprintf( __( 'Set by %s in wp-config.php (not shown).', 'oli-security' ), $names['secret'] ) ) . '</span>';
		} else {
			$saved = 'stored' === $sources['secret'];
			printf(
				'<input type="password" class="regular-text code" id="olisec-ab-%1$s-secret" name="%2$s" value="" autocomplete="new-password" spellcheck="false" placeholder="%3$s" />',
				esc_attr( $key ),
				esc_attr( self::name( $key . '_secret' ) ),
				esc_attr( $saved ? __( 'Saved — leave empty to keep it', 'oli-security' ) : '' )
			);
			if ( $saved ) {
				printf(
					'<br /><label><input type="checkbox" name="%1$s" value="1" /> %2$s</label>',
					esc_attr( self::name( $key . '_secret_remove' ) ),
					esc_html__( 'Remove the saved secret key', 'oli-security' )
				);
			}
			echo '<br /><span class="description">' . esc_html(
				sprintf(
					/* translators: %s: constant name. */
					__( 'Stored encrypted. To keep it out of the database, define %s in wp-config.php instead.', 'oli-security' ),
					$names['secret']
				)
			) . '</span>';
		}
		echo '</p></td></tr>';
	}

	/**
	 * Short status of a form's plugin.
	 *
	 * @param string $form Form identifier.
	 * @return string
	 */
	private static function form_note( $form ) {
		$woo = class_exists( 'WooCommerce' ) || function_exists( 'WC' );
		switch ( $form ) {
			case 'wc_checkout':
			case 'wc_register':
			case 'wc_lostpassword':
				return $woo ? '' : __( 'WooCommerce is not active.', 'oli-security' );
			case 'cf7':
				if ( ! defined( 'WPCF7_VERSION' ) ) {
					return __( 'Contact Form 7 is not active.', 'oli-security' );
				}
				return Olisec_Antibot_CF7::native_captcha_active() ? __( 'Contact Form 7 already uses its own captcha; this switch has no effect.', 'oli-security' ) : '';
			case 'oli_contact':
				if ( ! defined( 'OLI_CF_VERSION' ) && ! class_exists( 'Oli_CF' ) ) {
					return __( 'Oli Contact Form is not active.', 'oli-security' );
				}
				return Olisec_Antibot_Oli_Contact::native_captcha_active() ? __( 'Oli Contact Form already uses its own captcha; this switch has no effect.', 'oli-security' ) : '';
			case 'mailerlite':
				return __( 'Custom forms only (sent through this site). Embedded forms post straight to MailerLite.', 'oli-security' );
		}
		return '';
	}

	/**
	 * Key test box.
	 *
	 * @return void
	 */
	private static function render_test() {
		echo '<h2 id="olisec-ab-test">' . esc_html__( 'Test the keys', 'oli-security' ) . '</h2>';
		echo '<p>' . esc_html__( 'Save first. The test checks the secret key with the provider, then shows the widget with the site key and verifies its answer on the server, like a real form.', 'oli-security' ) . '</p>';
		echo '<p><button type="button" class="button button-secondary" id="olisec-ab-test-button">' . esc_html__( 'Test the keys', 'oli-security' ) . '</button></p>';
		echo '<div id="olisec-ab-test-widget"></div>';
		echo '<div id="olisec-ab-test-result" aria-live="polite"></div>';
	}

	/**
	 * Eight-step setup guide.
	 *
	 * @return void
	 */
	private static function render_guide() {
		echo '<h2>' . esc_html__( 'Setup guide', 'oli-security' ) . '</h2><ol class="olisec-ab-guide">';
		$steps = array(
			__( 'Sign in to the Cloudflare dashboard (a free account is enough) and open Turnstile. For reCAPTCHA, open the Google reCAPTCHA admin console instead.', 'oli-security' ),
			__( 'Add a widget (Turnstile) or register a new site (reCAPTCHA). Give it the name of this site.', 'oli-security' ),
			__( 'Add the domain of this site, and the domain of its staging copy if you test there. Without it, the widget refuses to load.', 'oli-security' ),
			__( 'Choose the widget mode: "Managed" for Turnstile, or the type that matches the provider you select here (reCAPTCHA v2 checkbox or v3).', 'oli-security' ),
			__( 'Create the widget and copy the site key and the secret key. Keep the secret key private.', 'oli-security' ),
			__( 'Paste both keys above and choose the same provider, then save. You can instead define the constants shown above in wp-config.php; they take priority.', 'oli-security' ),
			__( 'Click "Test the keys": the secret key is checked, then complete the challenge to confirm the whole verification works on this domain.', 'oli-security' ),
			__( 'Turn on the forms one at a time. Test each one in a private window, then watch the Activity log for refused submissions during the first days.', 'oli-security' ),
		);
		foreach ( $steps as $step ) {
			echo '<li>' . esc_html( $step ) . '</li>';
		}
		echo '</ol>';
		echo '<p class="description">' . esc_html__( 'Test keys from Cloudflare always pass and can be used on a staging site: site key 1x00000000000000000000AA, secret key 1x0000000000000000000000000000000AA.', 'oli-security' ) . '</p>';
	}

	/**
	 * AJAX: tests the saved keys of the selected provider.
	 *
	 * Step "secret": the secret key is sent with a token no provider accepts; the error
	 * code tells a wrong key from a right one. Step "token": a token produced by the
	 * widget on this screen is verified like a form submission.
	 *
	 * @return void
	 */
	public static function ajax_test() {
		check_ajax_referer( self::AJAX, 'nonce' );
		if ( ! current_user_can( self::capability() ) ) {
			wp_send_json_error( array( 'message' => __( 'Sorry, you are not allowed to do that.', 'oli-security' ) ), 403 );
		}
		$provider = Olisec_Antibot_Settings::provider();
		$secret   = Olisec_Antibot_Settings::secret_key( $provider );
		if ( '' === Olisec_Antibot_Settings::site_key( $provider ) || '' === $secret ) {
			wp_send_json_error( array( 'message' => __( 'Save a site key and a secret key for the selected provider first.', 'oli-security' ) ) );
		}

		$step = isset( $_POST['step'] ) ? sanitize_key( wp_unslash( $_POST['step'] ) ) : 'secret';
		if ( 'token' === $step ) {
			$token  = isset( $_POST['token'] ) ? sanitize_text_field( wp_unslash( $_POST['token'] ) ) : '';
			$result = Olisec_Antibot_Verifier::verify(
				$provider,
				$secret,
				$token,
				array(
					'hostname'  => true,
					'threshold' => (float) Olisec_Antibot_Settings::get( 'v3_threshold' ),
				)
			);
			if ( $result['ok'] ) {
				$message = null === $result['score']
					? __( 'Full test passed: the widget loaded with the site key and the server accepted its answer.', 'oli-security' )
					/* translators: %s: reCAPTCHA v3 score. */
					: sprintf( __( 'Full test passed. reCAPTCHA v3 score: %s.', 'oli-security' ), number_format_i18n( (float) $result['score'], 1 ) );
				wp_send_json_success( array( 'message' => $message ) );
			}
			wp_send_json_error( array( 'message' => self::reason_text( $result['reason'], $result['codes'] ) ) );
		}

		$probe    = Olisec_Antibot_Verifier::probe_secret( $provider, $secret );
		$messages = array(
			'valid'          => __( 'Secret key accepted by the provider.', 'oli-security' ),
			'test_key'       => __( 'This is a test secret key: it accepts every answer. Replace it with your real keys on the live site.', 'oli-security' ),
			'invalid_secret' => __( 'The provider rejected the secret key. Copy it again from the dashboard of the provider.', 'oli-security' ),
			'unreachable'    => __( 'The provider could not be reached from this server. Forms are accepted without the check while it is unreachable (an Activity log entry is written).', 'oli-security' ),
			'unknown'        => __( 'Unexpected answer from the provider. Check that the keys belong to the selected provider.', 'oli-security' ),
		);
		$ok       = in_array( $probe, array( 'valid', 'test_key' ), true );
		$payload  = array(
			'message' => isset( $messages[ $probe ] ) ? $messages[ $probe ] : $messages['unknown'],
			'next'    => $ok ? 'widget' : '',
		);
		if ( $ok ) {
			wp_send_json_success( $payload );
		}
		wp_send_json_error( $payload );
	}

	/**
	 * Readable failure of a full test.
	 *
	 * @param string   $reason Reason code.
	 * @param string[] $codes  Provider error codes.
	 * @return string
	 */
	private static function reason_text( $reason, array $codes ) {
		switch ( $reason ) {
			case 'hostname':
				return __( 'The token was issued for another domain. Add this domain to the widget in the dashboard of the provider.', 'oli-security' );
			case 'low_score':
				return __( 'reCAPTCHA v3 returned a score below the minimum.', 'oli-security' );
			case 'missing_token':
				return __( 'No answer from the widget.', 'oli-security' );
			case 'unreachable':
			case 'provider_error':
				return __( 'The provider could not be reached from this server.', 'oli-security' );
		}
		/* translators: %s: provider error codes. */
		return sprintf( __( 'The provider refused the answer (%s). The site key and the secret key may not belong to the same widget.', 'oli-security' ), $codes ? implode( ', ', $codes ) : $reason );
	}

	/**
	 * Logs a settings change (never the keys).
	 *
	 * @return void
	 */
	public static function log_change() {
		Olisec_Antibot_Settings::flush();
		if ( ! class_exists( 'Olisec_Activity_Log' ) ) {
			return;
		}
		$on = array_keys( array_filter( (array) Olisec_Antibot_Settings::get( 'forms' ) ) );
		Olisec_Activity_Log::log(
			'antibot_settings',
			__( 'Anti-bot settings updated.', 'oli-security' ),
			array(
				'severity' => 'info',
				'context'  => array(
					'provider' => Olisec_Antibot_Settings::provider(),
					'keys'     => Olisec_Antibot_Settings::has_keys(),
					'forms'    => $on,
				),
			)
		);
	}
}
