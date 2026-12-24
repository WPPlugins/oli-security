<?php
/**
 * Anti-bot integration: Oli Contact Form.
 *
 * @package OliSecurity
 */

if ( ! defined( 'ABSPATH' ) ) {
	exit;
}

/**
 * Adds the fields to Oli Contact Form forms (shortcode and block) and checks the
 * submission before the form plugin processes it (AJAX and classic POST).
 *
 * When the form plugin has its own reCAPTCHA or Turnstile check turned on, this
 * integration steps aside.
 */
class Olisec_Antibot_Oli_Contact {

	/**
	 * Registers hooks.
	 *
	 * @return void
	 */
	public static function init() {
		if ( ! Olisec_Antibot_Settings::form_enabled( 'oli_contact' ) || ! ( defined( 'OLI_CF_VERSION' ) || class_exists( 'Oli_CF' ) ) ) {
			return;
		}
		add_filter( 'olisec_antibot_skip_form', array( __CLASS__, 'skip_when_native_captcha' ), 5, 2 );
		add_filter( 'do_shortcode_tag', array( __CLASS__, 'filter_shortcode' ), 10, 2 );
		add_filter( 'render_block_oli-cf/contact-form', array( __CLASS__, 'filter_block' ) );
		add_action( 'wp_ajax_oli_cf_submit_form', array( __CLASS__, 'check_ajax' ), 1 );
		add_action( 'wp_ajax_nopriv_oli_cf_submit_form', array( __CLASS__, 'check_ajax' ), 1 );
		add_action( 'wp_loaded', array( __CLASS__, 'check_post' ), 1 );
	}

	/**
	 * Whether the form plugin has its own captcha turned on.
	 *
	 * @return bool
	 */
	public static function native_captcha_active() {
		$settings = get_option( 'oli_cf_settings', array() );
		if ( ! is_array( $settings ) ) {
			return false;
		}
		return ( ! empty( $settings['recaptcha_enabled'] ) && ! empty( $settings['recaptcha_secret_key'] ) )
			|| ( ! empty( $settings['turnstile_enabled'] ) && ! empty( $settings['turnstile_secret_key'] ) );
	}

	/**
	 * Skips the form when its own captcha is on.
	 *
	 * @param bool   $skip Skip.
	 * @param string $form Form identifier.
	 * @return bool
	 */
	public static function skip_when_native_captcha( $skip, $form ) {
		if ( 'oli_contact' === $form && ! $skip ) {
			return self::native_captcha_active();
		}
		return $skip;
	}

	/**
	 * Adds the fields to the shortcode output.
	 *
	 * @param string $output Output.
	 * @param string $tag    Shortcode tag.
	 * @return string
	 */
	public static function filter_shortcode( $output, $tag ) {
		$tags = array( 'oli_contact_form' );
		if ( ! defined( 'WPCF7_VERSION' ) ) {
			// The form plugin answers the legacy Contact Form 7 shortcode when Contact Form 7 is gone.
			$tags[] = 'contact-form-7';
		}
		if ( ! in_array( $tag, $tags, true ) ) {
			return $output;
		}
		return Olisec_Antibot::inject_into_form( $output, 'oli_contact' );
	}

	/**
	 * Adds the fields to the block output.
	 *
	 * @param string $content Block markup.
	 * @return string
	 */
	public static function filter_block( $content ) {
		return Olisec_Antibot::inject_into_form( $content, 'oli_contact' );
	}

	/**
	 * AJAX submission: answers like the form plugin does for spam, before it runs.
	 *
	 * @return void
	 */
	public static function check_ajax() {
		$result = Olisec_Antibot::verify( 'oli_contact', Olisec_Antibot::input_from_post() );
		if ( $result['ok'] ) {
			return;
		}
		wp_send_json_error(
			array(
				'success' => false,
				'status'  => 'spam',
				'message' => $result['message'],
			)
		);
	}

	/**
	 * Classic (no JavaScript) submission.
	 *
	 * @return void
	 */
	public static function check_post() {
		// phpcs:ignore WordPress.Security.NonceVerification.Missing -- Presence check only; the form plugin verifies its nonce.
		if ( wp_doing_ajax() || ! isset( $_POST['oli_cf_submit'], $_POST['oli_cf_form_id'] ) ) {
			return;
		}
		$result = Olisec_Antibot::verify( 'oli_contact', Olisec_Antibot::input_from_post() );
		if ( $result['ok'] ) {
			return;
		}
		wp_die(
			esc_html( $result['message'] ),
			esc_html__( 'Form not sent', 'oli-security' ),
			array(
				'response'  => 403,
				'back_link' => true,
			)
		);
	}
}
