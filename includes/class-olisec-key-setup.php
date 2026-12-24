<?php
/**
 * Helps an administrator add a dedicated encryption key to wp-config.php and re-encrypts secrets.
 *
 * The plugin never writes, copies or stages wp-config.php. It shows the define() line
 * once, to a re-authenticated administrator, who adds it to wp-config.php by hand (or a
 * developer uses WP-CLI). Once the constant is defined, a button re-encrypts the stored
 * two-factor secrets with it.
 *
 * @package OliSecurity
 */

if ( ! defined( 'ABSPATH' ) ) {
	exit;
}

/**
 * Manual creation of OLISEC_ENCRYPTION_KEY.
 */
class Olisec_Key_Setup {

	/**
	 * Activity log event when secrets were re-encrypted with the dedicated key.
	 */
	const EVENT = 'crypto_key_installed';

	/**
	 * Activity log event when the define() line was shown. The message never contains the key.
	 */
	const EVENT_SHOWN = 'crypto_key_line_shown';

	/**
	 * When true, behaves as if the constant is already defined.
	 *
	 * @var bool|null
	 */
	private static $defined_for_tests = null;

	/**
	 * How many encryption keys this process generated.
	 *
	 * @var int
	 */
	private static $keys_minted = 0;

	/**
	 * Forces the "constant already defined" branch.
	 *
	 * @param bool|null $defined True, false, or null to read the real constant.
	 * @return void
	 */
	public static function set_defined_for_tests( $defined ) {
		self::$defined_for_tests = null === $defined ? null : (bool) $defined;
	}

	/**
	 * Keys generated, for tests.
	 *
	 * @return int
	 */
	public static function keys_minted_for_tests() {
		return self::$keys_minted;
	}

	/**
	 * Clears counters used by tests.
	 *
	 * @return void
	 */
	public static function reset_runtime_for_tests() {
		self::$keys_minted = 0;
	}

	/**
	 * Whether wp-config.php already defines a dedicated key for this process.
	 *
	 * @return bool
	 */
	public static function constant_is_defined() {
		if ( null !== self::$defined_for_tests ) {
			return self::$defined_for_tests;
		}
		return defined( 'OLISEC_ENCRYPTION_KEY' ) && is_string( OLISEC_ENCRYPTION_KEY ) && '' !== OLISEC_ENCRYPTION_KEY;
	}

	/**
	 * What the screen, and a later wizard step, should show.
	 *
	 * "manual": no key yet, the define() line can be shown. "rekey": the key is defined
	 * but some secrets still use an older key. "protected": nothing to do.
	 *
	 * @return array{code: string, writable: bool}
	 */
	public static function describe() {
		if ( ! self::constant_is_defined() ) {
			return array(
				'code'     => 'manual',
				'writable' => false,
			);
		}
		$check = Olisec_Provider_Totp::rekey_all( true );
		return array(
			'code'     => ( (int) $check['rekeyed'] > 0 ) ? 'rekey' : 'protected',
			'writable' => false,
		);
	}

	/**
	 * Overview line with a collapsed explanation. Nothing is printed for a user who cannot manage options.
	 *
	 * @return void
	 */
	public static function render() {
		if ( ! current_user_can( 'manage_options' ) ) {
			return;
		}

		$state = self::describe();
		if ( 'protected' === $state['code'] ) {
			return;
		}

		// A single quiet line on this screen only. It never appears in admin_notices.
		echo '<details class="olisec-key-setup">';
		echo '<summary>' . esc_html__( 'Optional: keep two-factor codes readable if the WordPress keys change', 'oli-security' ) . '</summary>';

		if ( 'rekey' === $state['code'] ) {
			echo '<p>' . esc_html__( 'The dedicated encryption key is defined in wp-config.php. Some stored two-factor secrets still use the previous key. Re-encrypt them now so they no longer depend on the WordPress secret keys.', 'oli-security' ) . '</p>';
			echo '<form method="post" action="' . esc_url( admin_url( 'admin-post.php' ) ) . '" id="olisec-key-rekey-form">';
			echo '<input type="hidden" name="action" value="olisec_rekey_secrets" />';
			wp_nonce_field( 'olisec_rekey_secrets' );
			submit_button( __( 'Re-encrypt the codes now', 'oli-security' ), 'primary', 'submit', false );
			echo '</form>';
			echo '</details>';
			return;
		}

		echo '<p>' . esc_html__( 'Protect your two-factor codes if the WordPress secret keys change (new host, restored site, or replaced salts). Without this step, those codes may stop working and each account would have to set them up again. This uses a separate key that you add to wp-config.php yourself. Oli Security never edits or copies wp-config.php.', 'oli-security' ) . '</p>';
		echo '<form method="post" action="' . esc_url( admin_url( 'admin-post.php' ) ) . '" id="olisec-key-setup-form">';
		echo '<input type="hidden" name="action" value="olisec_create_encryption_key" />';
		wp_nonce_field( 'olisec_create_encryption_key' );
		echo '<p><label for="olisec-key-password">' . esc_html__( 'Current password', 'oli-security' ) . '</label><br />';
		echo '<input type="password" class="regular-text" id="olisec-key-password" name="olisec_current_password" value="" autocomplete="current-password" /></p>';
		if ( Olisec_Package_Trust::code_confirmation_available() ) {
			echo '<p><label for="olisec-key-code">' . esc_html__( 'Or a current two-factor code', 'oli-security' ) . '</label><br />';
			echo '<input type="text" class="regular-text" id="olisec-key-code" name="olisec_reauth_code" value="" autocomplete="one-time-code" maxlength="20" /></p>';
		}
		submit_button( __( 'Show the line to add to wp-config.php', 'oli-security' ), 'primary', 'submit', false );
		echo '</form>';
		echo '<details class="olisec-key-setup-manual"><summary>' . esc_html__( 'For developers', 'oli-security' ) . '</summary>';
		echo '<ol><li><code>wp oli-security key generate</code></li><li><code>wp oli-security crypto rekey</code></li></ol>';
		echo '<p>' . esc_html__( 'The first command prints the line on the server. Add it to wp-config.php, above the line that says to stop editing, then run the second command.', 'oli-security' ) . '</p>';
		echo '</details>';
		echo '</details>';
	}

	/**
	 * POST handler: shows a freshly generated define() line once. Nothing is stored or written.
	 *
	 * @return void
	 */
	public static function handle_post() {
		self::check_request( 'olisec_create_encryption_key' );

		if ( self::constant_is_defined() ) {
			self::redirect( 'key_protected' );
		}

		$confirmed = Olisec_Package_Trust::confirm_actor();
		if ( true !== $confirmed ) {
			self::redirect( 'key_refused' );
		}

		$line = self::define_line();
		if ( '' === $line ) {
			self::redirect( 'key_failed' );
		}

		Olisec_Activity_Log::log(
			self::EVENT_SHOWN,
			__( 'The line that defines a dedicated encryption key was shown to an administrator. The key was not recorded here.', 'oli-security' ),
			array( 'severity' => 'info' )
		);

		$back = Olisec_Admin::url( 'overview' );
		$html = '<h1>' . esc_html__( 'Add this line to wp-config.php', 'oli-security' ) . '</h1>'
			. '<p>' . esc_html__( 'Copy this line into wp-config.php, above the line that says to stop editing. It is shown only once and is not stored anywhere by Oli Security. Do not share it.', 'oli-security' ) . '</p>'
			. '<p><textarea readonly="readonly" rows="2" cols="90" class="large-text code" autocomplete="off" spellcheck="false">' . esc_textarea( $line ) . '</textarea></p>'
			. '<p>' . esc_html__( 'Then return to the Oli Security overview and choose “Re-encrypt the codes now”. Until then, two-factor codes keep working with the current key.', 'oli-security' ) . '</p>'
			. '<p><a class="button button-primary" href="' . esc_url( $back ) . '">' . esc_html__( 'Back to the overview', 'oli-security' ) . '</a></p>';
		self::wipe( $line );

		// wp_die() sends no-cache headers, so the page with the line is not cached.
		wp_die(
			wp_kses(
				$html,
				array(
					'h1'       => array(),
					'p'        => array(),
					'a'        => array(
						'class' => true,
						'href'  => true,
					),
					'textarea' => array(
						'readonly'     => true,
						'rows'         => true,
						'cols'         => true,
						'class'        => true,
						'autocomplete' => true,
						'spellcheck'   => true,
					),
				)
			),
			esc_html__( 'Dedicated encryption key', 'oli-security' ),
			array( 'response' => 200 )
		);
	}

	/**
	 * POST handler: re-encrypts stored two-factor secrets with the key defined in wp-config.php.
	 *
	 * @return void
	 */
	public static function handle_rekey() {
		self::check_request( 'olisec_rekey_secrets' );

		if ( ! self::constant_is_defined() ) {
			self::redirect( 'key_manual' );
		}
		$result = self::install();
		self::redirect( 'key_' . $result['code'] );
	}

	/**
	 * Re-encrypts the stored secrets with the dedicated key, when it is defined.
	 *
	 * Kept for the setup wizard. It never writes wp-config.php: without the constant it
	 * returns "manual" so the caller shows the steps.
	 *
	 * @return array{ok: bool, code: string}
	 */
	public static function install() {
		if ( ! self::constant_is_defined() ) {
			return array(
				'ok'   => false,
				'code' => 'manual',
			);
		}
		$result = Olisec_Provider_Totp::rekey_all( false );
		if ( ! empty( $result['unreadable'] ) ) {
			return array(
				'ok'   => false,
				'code' => 'rekey_partial',
			);
		}
		if ( (int) $result['rekeyed'] > 0 ) {
			Olisec_Activity_Log::log(
				self::EVENT,
				__( 'Stored two-factor secrets were re-encrypted with the dedicated encryption key from wp-config.php. The key was not recorded here.', 'oli-security' ),
				array( 'severity' => 'info' )
			);
			return array(
				'ok'   => true,
				'code' => 'rekeyed',
			);
		}
		return array(
			'ok'   => true,
			'code' => 'protected',
		);
	}

	/**
	 * The define() line with a new random key, or an empty string.
	 *
	 * @return string
	 */
	private static function define_line() {
		try {
			$key = bin2hex( random_bytes( 32 ) );
		} catch ( Exception $error ) {
			unset( $error );
			return '';
		}
		++self::$keys_minted;
		$line = "define( 'OLISEC_ENCRYPTION_KEY', '" . $key . "' );";
		self::wipe( $key );
		return $line;
	}

	/**
	 * Method, capability and nonce checks shared by both handlers.
	 *
	 * @param string $action Nonce action.
	 * @return void
	 */
	private static function check_request( $action ) {
		$method = isset( $_SERVER['REQUEST_METHOD'] ) ? strtoupper( sanitize_text_field( wp_unslash( $_SERVER['REQUEST_METHOD'] ) ) ) : '';
		if ( 'POST' !== $method ) {
			wp_die( esc_html__( 'This action cannot be completed from a link.', 'oli-security' ), '', array( 'response' => 405 ) );
		}
		if ( ! current_user_can( 'manage_options' ) ) {
			wp_die( esc_html__( 'Sorry, you are not allowed to do that.', 'oli-security' ), 403 );
		}
		check_admin_referer( $action );
	}

	/**
	 * Clears a key string.
	 *
	 * @param string $key Key material.
	 * @return void
	 */
	private static function wipe( &$key ) {
		if ( function_exists( 'sodium_memzero' ) ) {
			try {
				sodium_memzero( $key );
			} catch ( Throwable $error ) { // phpcs:ignore Generic.CodeAnalysis.EmptyStatement.DetectedCatch -- A failed wipe must not hide the result.
				unset( $error );
			}
		}
		$key = '';
	}

	/**
	 * Sends the administrator back to the overview.
	 *
	 * @param string $notice Notice code.
	 * @return void
	 */
	private static function redirect( $notice ) {
		wp_safe_redirect( Olisec_Admin::url( 'overview', array( 'olisec_notice' => $notice ) ) );
		exit;
	}
}
