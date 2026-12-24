<?php
/**
 * Anti-bot integration: MailerLite custom forms.
 *
 * @package OliSecurity
 */

if ( ! defined( 'ABSPATH' ) ) {
	exit;
}

/**
 * Protects the "custom" forms of the official MailerLite sign-up forms plugin: they are
 * rendered on the site and sent through admin-ajax.php (action mailerlite_subscribe_form).
 * Embedded forms that post straight to MailerLite never reach the site and cannot be
 * checked here.
 *
 * Themes with their own sign-up form can use the same protection: print
 * Olisec_Antibot::fields_html( 'mailerlite' ) inside the form, and call
 * Olisec_Antibot::verify( 'mailerlite', Olisec_Antibot::input_from_post() ) in the handler.
 */
class Olisec_Antibot_Mailerlite {

	/**
	 * Registers hooks.
	 *
	 * @return void
	 */
	public static function init() {
		if ( ! Olisec_Antibot_Settings::form_enabled( 'mailerlite' ) ) {
			return;
		}
		add_filter( 'do_shortcode_tag', array( __CLASS__, 'filter_shortcode' ), 10, 2 );
		add_filter( 'render_block_mailerlite/form-block', array( __CLASS__, 'filter_block' ) );
		add_filter( 'widget_text', array( __CLASS__, 'filter_widget' ), 99 );
		add_action( 'wp_ajax_mailerlite_subscribe_form', array( __CLASS__, 'check_ajax' ), 1 );
		add_action( 'wp_ajax_nopriv_mailerlite_subscribe_form', array( __CLASS__, 'check_ajax' ), 1 );
	}

	/**
	 * Adds the fields to the shortcode output of a custom form.
	 *
	 * @param string $output Output.
	 * @param string $tag    Shortcode tag.
	 * @return string
	 */
	public static function filter_shortcode( $output, $tag ) {
		if ( 'mailerlite_form' !== $tag || ! self::is_custom_form( $output ) ) {
			return $output;
		}
		return Olisec_Antibot::inject_into_form( $output, 'mailerlite' );
	}

	/**
	 * Adds the fields to the block output of a custom form.
	 *
	 * @param string $content Block markup.
	 * @return string
	 */
	public static function filter_block( $content ) {
		return self::is_custom_form( $content ) ? Olisec_Antibot::inject_into_form( $content, 'mailerlite' ) : $content;
	}

	/**
	 * Adds the fields to a text widget that contains a custom form.
	 *
	 * @param string $text Widget text.
	 * @return string
	 */
	public static function filter_widget( $text ) {
		return self::is_custom_form( $text ) ? Olisec_Antibot::inject_into_form( $text, 'mailerlite' ) : $text;
	}

	/**
	 * Whether some markup is a MailerLite custom form (sent through admin-ajax.php).
	 *
	 * @param string $html Markup.
	 * @return bool
	 */
	private static function is_custom_form( $html ) {
		return is_string( $html ) && false !== strpos( $html, 'mailerlite_subscribe_form' );
	}

	/**
	 * Checks the submission before the MailerLite handler sends anything to MailerLite.
	 *
	 * @return void
	 */
	public static function check_ajax() {
		$result = Olisec_Antibot::verify( 'mailerlite', Olisec_Antibot::input_from_post() );
		if ( $result['ok'] ) {
			return;
		}
		wp_send_json_error( array( 'message' => $result['message'] ), 400 );
	}
}
