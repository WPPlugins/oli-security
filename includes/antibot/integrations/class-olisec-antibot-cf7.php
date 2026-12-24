<?php
/**
 * Anti-bot integration: Contact Form 7.
 *
 * @package OliSecurity
 */

if ( ! defined( 'ABSPATH' ) ) {
	exit;
}

/**
 * Adds the fields to every Contact Form 7 form and marks failing submissions as spam
 * (Contact Form 7 then shows its own spam message and sends nothing).
 *
 * When the Turnstile or reCAPTCHA integration of Contact Form 7 itself is active, this
 * integration steps aside so the visitor does not get two challenges.
 */
class Olisec_Antibot_CF7 {

	/**
	 * Registers hooks.
	 *
	 * @return void
	 */
	public static function init() {
		if ( ! defined( 'WPCF7_VERSION' ) || ! Olisec_Antibot_Settings::form_enabled( 'cf7' ) ) {
			return;
		}
		add_filter( 'olisec_antibot_skip_form', array( __CLASS__, 'skip_when_native_captcha' ), 5, 2 );
		add_filter( 'wpcf7_form_elements', array( __CLASS__, 'add_fields' ) );
		add_filter( 'wpcf7_spam', array( __CLASS__, 'check' ), 20, 2 );
	}

	/**
	 * Whether Contact Form 7 has its own captcha service turned on.
	 *
	 * @return bool
	 */
	public static function native_captcha_active() {
		foreach ( array( 'WPCF7_RECAPTCHA', 'WPCF7_Turnstile' ) as $class ) {
			if ( class_exists( $class ) && is_callable( array( $class, 'get_instance' ) ) ) {
				$service = call_user_func( array( $class, 'get_instance' ) );
				if ( is_object( $service ) && method_exists( $service, 'is_active' ) && $service->is_active() ) {
					return true;
				}
			}
		}
		return false;
	}

	/**
	 * Skips the cf7 form when Contact Form 7 already uses a captcha service.
	 *
	 * @param bool   $skip Skip.
	 * @param string $form Form identifier.
	 * @return bool
	 */
	public static function skip_when_native_captcha( $skip, $form ) {
		if ( 'cf7' === $form && ! $skip ) {
			return self::native_captcha_active();
		}
		return $skip;
	}

	/**
	 * Appends the fields to the form markup.
	 *
	 * @param string $html Form inner markup.
	 * @return string
	 */
	public static function add_fields( $html ) {
		return (string) $html . Olisec_Antibot::fields_html( 'cf7' );
	}

	/**
	 * Marks a failing submission as spam.
	 *
	 * @param bool                 $spam       Spam so far.
	 * @param WPCF7_Submission|null $submission Submission.
	 * @return bool
	 */
	public static function check( $spam, $submission = null ) {
		if ( $spam ) {
			return $spam;
		}
		$result = Olisec_Antibot::verify( 'cf7', Olisec_Antibot::input_from_post() );
		if ( $result['ok'] ) {
			return false;
		}
		if ( is_object( $submission ) && method_exists( $submission, 'add_spam_log' ) ) {
			$submission->add_spam_log(
				array(
					'agent'  => 'oli-security',
					'reason' => $result['reason'],
				)
			);
		}
		return true;
	}
}
