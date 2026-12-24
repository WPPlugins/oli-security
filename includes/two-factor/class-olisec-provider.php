<?php
/**
 * Base class for second-factor providers.
 *
 * Adapted from Two_Factor_Provider in the "Two-Factor" plugin
 * (https://github.com/WordPress/two-factor), Copyright its contributors, GPL-2.0-or-later.
 *
 * @package OliSecurity
 */

if ( ! defined( 'ABSPATH' ) ) {
	exit;
}

/**
 * Second-factor provider.
 */
abstract class Olisec_Provider {

	/**
	 * Unique key.
	 *
	 * @return string
	 */
	abstract public function get_key();

	/**
	 * Human readable name.
	 *
	 * @return string
	 */
	abstract public function get_label();

	/**
	 * Label of the link offering this method as an alternative on the login screen.
	 *
	 * @return string
	 */
	abstract public function get_alternative_label();

	/**
	 * Whether the provider is set up for the user.
	 *
	 * @param WP_User $user User.
	 * @return bool
	 */
	abstract public function is_configured( WP_User $user );

	/**
	 * Prints the input fields of the second step form.
	 *
	 * @param WP_User $user User.
	 * @return void
	 */
	abstract public function render_login_fields( WP_User $user );

	/**
	 * Validates a submitted code.
	 *
	 * @param WP_User $user User.
	 * @param string  $code Code.
	 * @return bool
	 */
	abstract public function validate( WP_User $user, $code );

	/**
	 * Runs before the form is displayed (e.g. to send an email code).
	 *
	 * @param WP_User $user User.
	 * @return void
	 */
	public function pre_process( WP_User $user ) {}

	/**
	 * Removes every trace of the provider for a user.
	 *
	 * @param WP_User $user User.
	 * @return void
	 */
	abstract public function reset( WP_User $user );

	/**
	 * Removes spaces and dashes from a submitted code.
	 *
	 * @param mixed $code Raw code.
	 * @return string
	 */
	public static function normalize_code( $code ) {
		if ( ! is_scalar( $code ) ) {
			return '';
		}
		return (string) preg_replace( '/[\s\-]+/', '', (string) $code );
	}

	/**
	 * Prints the code input.
	 *
	 * @param string $label        Label.
	 * @param string $inputmode    numeric or text.
	 * @param string $autocomplete Autocomplete token.
	 * @return void
	 */
	protected function render_code_input( $label, $inputmode = 'numeric', $autocomplete = 'one-time-code' ) {
		?>
		<p>
			<label for="olisec_code"><?php echo esc_html( $label ); ?></label>
			<input type="text" name="olisec_code" id="olisec_code" class="input olisec-code" value="" size="20" inputmode="<?php echo esc_attr( $inputmode ); ?>" autocomplete="<?php echo esc_attr( $autocomplete ); ?>" autocapitalize="off" spellcheck="false" required autofocus />
		</p>
		<?php
	}
}
