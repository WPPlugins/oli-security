<?php
/**
 * Two-factor settings on the user profile screen.
 *
 * @package OliSecurity
 */

if ( ! defined( 'ABSPATH' ) ) {
	exit;
}

/**
 * Profile screen UI and save handler.
 */
class Olisec_Two_Factor_Profile {

	const NONCE_ACTION = 'olisec_2fa_profile_';
	const NONCE_FIELD  = '_olisec_2fa_nonce';
	const LATE_OPTION  = 'olisec_late_enrolments';

	/**
	 * Errors collected while saving.
	 *
	 * @var string[]
	 */
	private static $errors = array();

	/**
	 * Result of the "Confirm it is you" code in this request (null: not checked yet).
	 *
	 * @var true|WP_Error|null
	 */
	private static $confirmation = null;

	/**
	 * New email addresses whose change was authorized in this request, by user ID.
	 *
	 * @var array<int, string>
	 */
	private static $authorized_emails = array();

	/**
	 * Failed current-password confirmations allowed per quarter hour.
	 */
	const MAX_PASSWORD_FAILURES = 5;

	/**
	 * Forgets errors collected in the current request.
	 *
	 * @return void
	 */
	public static function reset_request_state() {
		self::$errors            = array();
		self::$confirmation      = null;
		self::$authorized_emails = array();
	}

	/**
	 * Registers hooks.
	 *
	 * @return void
	 */
	public static function init() {
		add_action( 'show_user_profile', array( __CLASS__, 'render' ) );
		add_action( 'edit_user_profile', array( __CLASS__, 'render' ) );
		// Before core emails a confirmation link to a new address (priority 10).
		add_action( 'personal_options_update', array( __CLASS__, 'guard_credentials' ), 0 );
		add_action( 'edit_user_profile_update', array( __CLASS__, 'guard_credentials' ), 0 );
		add_action( 'personal_options_update', array( __CLASS__, 'save' ) );
		add_action( 'edit_user_profile_update', array( __CLASS__, 'save' ) );
		add_action( 'admin_init', array( __CLASS__, 'guard_email_confirmation_link' ), 0 );
		add_filter( 'rest_request_before_callbacks', array( __CLASS__, 'guard_rest_credentials' ), 10, 3 );
		add_filter( 'wp_pre_insert_user_data', array( __CLASS__, 'guard_email_write' ), 10, 3 );
		// Front-end account forms that run this validation hook (store account pages).
		add_action( 'woocommerce_save_account_details_errors', array( __CLASS__, 'guard_account_form' ), 10, 2 );
		add_action( 'user_profile_update_errors', array( __CLASS__, 'add_errors' ) );
		add_action( 'admin_enqueue_scripts', array( __CLASS__, 'enqueue' ) );
		add_action( 'admin_notices', array( __CLASS__, 'late_enrolment_notice' ) );
		add_action( 'admin_post_olisec_dismiss_late_enrolments', array( __CLASS__, 'handle_dismiss_late_enrolments' ) );
	}

	/**
	 * Styles on profile screens.
	 *
	 * @param string $hook Screen hook.
	 * @return void
	 */
	public static function enqueue( $hook ) {
		if ( in_array( $hook, array( 'profile.php', 'user-edit.php' ), true ) ) {
			wp_enqueue_style( 'olisec-admin', OLISEC_URL . 'assets/css/admin.css', array(), OLISEC_VERSION );
			wp_enqueue_script( 'olisec-profile', OLISEC_URL . 'assets/js/profile.js', array(), OLISEC_VERSION, true );
		}
	}

	/**
	 * Allowed SVG markup for the QR code.
	 *
	 * @return array<string, array<string, bool>>
	 */
	private static function svg_kses() {
		return array(
			'svg'  => array(
				'xmlns'           => true,
				'viewbox'         => true,
				'width'           => true,
				'height'          => true,
				'role'            => true,
				'aria-label'      => true,
				'shape-rendering' => true,
			),
			'rect' => array(
				'width'  => true,
				'height' => true,
				'fill'   => true,
			),
			'path' => array(
				'd'    => true,
				'fill' => true,
			),
		);
	}

	/**
	 * Renders the section.
	 *
	 * @param WP_User $user Profile user.
	 * @return void
	 */
	public static function render( $user ) {
		if ( ! $user instanceof WP_User ) {
			return;
		}

		$is_self = get_current_user_id() === (int) $user->ID;
		$totp    = Olisec_Two_Factor::provider( 'totp' );
		$email   = Olisec_Two_Factor::provider( 'email' );
		$backup  = Olisec_Two_Factor::provider( 'backup_codes' );

		echo '<h2 id="olisec-2fa">' . esc_html__( 'Two-factor authentication', 'oli-security' ) . '</h2>';
		wp_nonce_field( self::NONCE_ACTION . $user->ID, self::NONCE_FIELD );

		echo '<table class="form-table olisec-2fa" role="presentation"><tbody>';

		self::render_status_row( $user );

		if ( ! $is_self ) {
			self::render_credentials_row( wp_get_current_user(), true );
			if ( current_user_can( Olisec_Admin::capability() ) ) {
				echo '<tr><th scope="row">' . esc_html__( 'Reset', 'oli-security' ) . '</th><td><label><input type="checkbox" name="olisec_reset" value="1" /> ';
				esc_html_e( 'Remove all two-factor methods and remembered devices of this user', 'oli-security' );
				echo '</label><p class="description">' . esc_html__( 'Use this when the user lost access to their methods. If their role requires two-factor authentication, they will be asked to set it up again.', 'oli-security' ) . '</p></td></tr>';
			}
			echo '</tbody></table>';
			return;
		}

		if ( ! Olisec_Two_Factor::current_session_verified() ) {
			echo '<tr><td colspan="2"><p class="olisec-warning">' . esc_html__( 'To change your two-factor settings, log out and log in again using your second factor.', 'oli-security' ) . '</p></td></tr>';
			echo '</tbody></table>';
			return;
		}

		self::render_flash( $user->ID );
		$code_row = false;
		if ( Olisec_Two_Factor::grace_expired( $user ) && ! Olisec_Two_Factor::session_recently_verified() ) {
			self::render_late_enrolment_row( $user );
		} elseif ( Olisec_Two_Factor::uses_2fa( $user ) && ! Olisec_Two_Factor::session_recently_verified() ) {
			self::render_confirm_row( $user );
			$code_row = true;
		}
		self::render_credentials_row( $user, ! $code_row );

		// Authenticator app.
		echo '<tr><th scope="row">' . esc_html( $totp->get_label() ) . '</th><td>';
		if ( $totp->is_configured( $user ) ) {
			echo '<p><span class="olisec-badge olisec-on">' . esc_html__( 'Active', 'oli-security' ) . '</span></p>';
			echo '<label><input type="checkbox" name="olisec_totp_remove" value="1" /> ' . esc_html__( 'Remove the authenticator app', 'oli-security' ) . '</label>';
		} else {
			$secret = $totp->get_pending_secret( $user->ID );
			$uri    = Olisec_Provider_Totp::get_uri( $user, $secret );
			echo '<ol class="olisec-steps">';
			echo '<li>' . esc_html__( 'Scan this QR code with your authenticator app, or enter the key manually.', 'oli-security' ) . '</li>';
			echo '<li>' . esc_html__( 'Enter the 6-digit code shown by the app and click "Update Profile".', 'oli-security' ) . '</li>';
			echo '</ol>';
			try {
				$svg = Olisec_QR_Code::encode( $uri )->to_svg( 200, 4, __( 'QR code for your authenticator app', 'oli-security' ) );
				echo '<div class="olisec-qr">' . wp_kses( $svg, self::svg_kses() ) . '</div>';
			} catch ( InvalidArgumentException $e ) {
				echo '<p>' . esc_html__( 'The QR code could not be generated. Enter the key manually.', 'oli-security' ) . '</p>';
			}
			echo '<p>' . esc_html__( 'Key:', 'oli-security' ) . ' <code class="olisec-secret">' . esc_html( trim( chunk_split( $secret, 4, ' ' ) ) ) . '</code></p>';
			echo '<p><label for="olisec_totp_code">' . esc_html__( 'Verification code', 'oli-security' ) . '</label><br />';
			echo '<input type="text" id="olisec_totp_code" name="olisec_totp_code" class="regular-text" inputmode="numeric" autocomplete="one-time-code" pattern="[0-9 ]*" maxlength="8" /></p>';
		}
		echo '</td></tr>';

		// Email.
		if ( Olisec_Settings::get( 'tfa_email_enabled' ) ) {
			$enabled = (bool) get_user_meta( $user->ID, Olisec_Provider_Email::ENABLED_META, true );
			echo '<tr><th scope="row">' . esc_html( $email->get_label() ) . '</th><td>';
			if ( $email->is_suspended( $user ) ) {
				self::render_email_reconfirmation( $user, $email, $enabled );
			} else {
				echo '<label><input type="checkbox" name="olisec_email_enabled" value="1" ' . checked( $enabled, true, false ) . ' /> ';
				echo esc_html(
					sprintf(
						/* translators: %s: email address. */
						__( 'Send login codes to %s', 'oli-security' ),
						$user->user_email
					)
				);
				echo '</label><p class="description">' . esc_html__( 'Less secure than an authenticator app: anyone who can read this mailbox can also reset your password. Codes are only sent if you enable this option.', 'oli-security' ) . '</p>';
			}
			echo '</td></tr>';
		}

		// Backup codes.
		echo '<tr><th scope="row">' . esc_html( $backup->get_label() ) . '</th><td>';
		$new_codes = self::pull_new_codes( $user->ID );
		if ( $new_codes ) {
			echo '<div class="notice notice-warning inline"><p><strong>' . esc_html__( 'Save these backup codes now. They will not be shown again.', 'oli-security' ) . '</strong></p>';
			echo '<ol class="olisec-codes">';
			foreach ( $new_codes as $code ) {
				echo '<li><code>' . esc_html( $code ) . '</code></li>';
			}
			echo '</ol></div>';
		}
		$remaining = $backup->remaining( $user );
		echo '<p>' . esc_html(
			sprintf(
				/* translators: %d: number of codes. */
				_n( '%d unused code.', '%d unused codes.', $remaining, 'oli-security' ),
				$remaining
			)
		) . '</p>';
		if ( Olisec_Two_Factor::has_method( $user ) ) {
			echo '<p><button type="submit" class="button" name="olisec_backup_generate" value="1">' . esc_html__( 'Generate new backup codes', 'oli-security' ) . '</button></p>';
			echo '<p class="description">' . esc_html__( 'Each code works once. Generating new codes invalidates the previous ones.', 'oli-security' ) . '</p>';
		} else {
			echo '<p class="description">' . esc_html__( 'Backup codes stand in for another method: set up the authenticator app or email codes first, and backup codes are created with it.', 'oli-security' ) . '</p>';
		}
		echo '</td></tr>';

		// Remembered devices.
		if ( Olisec_Remember_Device::enabled() ) {
			echo '<tr><th scope="row">' . esc_html__( 'Trusted devices', 'oli-security' ) . '</th><td>';
			echo '<label><input type="checkbox" name="olisec_forget_devices" value="1" /> ' . esc_html__( 'Forget all trusted devices (the second step will be asked again everywhere)', 'oli-security' ) . '</label>';
			echo '</td></tr>';
		}

		echo '</tbody></table>';
	}

	/**
	 * Email codes while a new account address is not confirmed: where codes go now, and the
	 * fields to send them to the new address.
	 *
	 * @param WP_User               $user    User.
	 * @param Olisec_Provider_Email $email   Provider.
	 * @param bool                  $enabled Whether codes still go to the previous address.
	 * @return void
	 */
	private static function render_email_reconfirmation( WP_User $user, Olisec_Provider_Email $email, $enabled ) {
		$previous = $email->previous_address( $user );
		if ( $enabled && '' !== $previous ) {
			/* translators: %s: previous email address. */
			$status = sprintf( __( 'The email address of this account changed. Until the new address is confirmed, login codes are still sent to the previous address, %s.', 'oli-security' ), $previous );
		} else {
			$status = __( 'Email codes were turned off because the email address of this account changed.', 'oli-security' );
		}
		echo '<div class="notice notice-warning inline"><p>' . esc_html( $status ) . '</p></div>';

		if ( ! Olisec_Two_Factor::has_method( $user ) ) {
			echo '<p class="description">' . esc_html__( 'This account has no other second factor to confirm the change: ask an administrator to reset your two-factor settings.', 'oli-security' ) . '</p>';
			return;
		}
		echo '<label><input type="checkbox" name="olisec_email_reconfirm" value="1" /> ';
		echo esc_html(
			sprintf(
				/* translators: %s: email address. */
				__( 'Send login codes to the new address, %s', 'oli-security' ),
				$user->user_email
			)
		);
		echo '</label><p class="description">' . esc_html__( 'First confirm it is you with your authenticator app, a backup code or a code sent to the previous address, tick this box and update the profile: a confirmation code is sent to the new address. Then enter it below and update the profile again.', 'oli-security' ) . '</p>';
		echo '<p><label for="olisec_email_verify_code">' . esc_html__( 'Email confirmation code', 'oli-security' ) . '</label><br />';
		echo '<input type="text" id="olisec_email_verify_code" name="olisec_email_verify_code" class="regular-text" inputmode="numeric" autocomplete="one-time-code" maxlength="12" /></p>';
	}

	/**
	 * Row asking for the current password (and a second factor) before the account email
	 * address or password can change.
	 *
	 * @param WP_User $user          User whose credentials are on the screen (the actor on their own profile).
	 * @param bool    $with_code_row Whether to include a second-factor field for the actor.
	 * @return void
	 */
	private static function render_credentials_row( WP_User $user, $with_code_row ) {
		$actor = wp_get_current_user();
		echo '<tr><th scope="row"><label for="olisec_current_password">' . esc_html__( 'Change email or password', 'oli-security' ) . '</label></th><td>';
		if ( Olisec_Two_Factor::grace_expired( $actor ) ) {
			echo '<p class="description">' . esc_html__( 'Set up two-factor authentication before changing the email address or the password.', 'oli-security' ) . '</p></td></tr>';
			return;
		}
		echo '<input type="password" id="olisec_current_password" name="olisec_current_password" class="regular-text" autocomplete="current-password" />';
		$needs_code = Olisec_Two_Factor::uses_2fa( $actor ) && ! Olisec_Two_Factor::session_recently_verified();
		if ( $with_code_row && $needs_code ) {
			echo '<p><label for="olisec_reauth_code">' . esc_html__( 'Current two-factor code', 'oli-security' ) . '</label><br />';
			echo '<input type="text" id="olisec_reauth_code" name="olisec_reauth_code" class="regular-text" autocomplete="one-time-code" maxlength="20" /></p>';
		}
		echo '<p class="description">' . esc_html(
			$needs_code
				? __( 'Required to change an email address or a password on this screen: your current password, and a current code from your authenticator app or a backup code.', 'oli-security' )
				: __( 'Required to change an email address or a password on this screen: your current password.', 'oli-security' )
		) . '</p></td></tr>';
	}

	/**
	 * Checks the "Confirm it is you" code once per request (single-use codes cannot be
	 * consumed twice by the handlers that need them).
	 *
	 * @param WP_User $user    User confirming.
	 * @param string  $purpose `confirm` or `enrol`.
	 * @return true|WP_Error|null Null when no code was entered.
	 */
	private static function confirm_once( WP_User $user, $purpose = 'confirm' ) {
		if ( null !== self::$confirmation ) {
			return self::$confirmation;
		}
		$code = isset( $_POST['olisec_reauth_code'] ) ? sanitize_text_field( wp_unslash( $_POST['olisec_reauth_code'] ) ) : ''; // phpcs:ignore WordPress.Security.NonceVerification.Missing -- Called from nonce-checked profile handlers.
		if ( '' === $code ) {
			return null;
		}
		self::$confirmation = Olisec_Two_Factor::confirm_identity( $user, $code, $purpose );
		return self::$confirmation;
	}

	/**
	 * Requested changes to the account email address or password.
	 *
	 * @param WP_User $target Edited user.
	 * @return string[] `email` and/or `password`.
	 */
	public static function credential_changes( WP_User $target ) {
		// phpcs:disable WordPress.Security.NonceVerification.Missing -- Core checked the profile nonce before these hooks.
		$changes = array();
		if ( isset( $_POST['email'] ) ) {
			$email = sanitize_email( wp_unslash( $_POST['email'] ) );
			if ( '' !== $email && strtolower( $email ) !== strtolower( (string) $target->user_email ) ) {
				$changes[] = 'email';
			}
		}
		if ( ! empty( $_POST['pass1'] ) ) {
			$changes[] = 'password';
		}
		// phpcs:enable
		return $changes;
	}

	/**
	 * Whether the logged-in user proved it is them for an email or password change.
	 *
	 * @param WP_User $actor Logged-in user.
	 * @return true|WP_Error
	 */
	public static function authorize_credentials_change( WP_User $actor ) {
		return self::reauthenticate(
			$actor,
			array(
				'setup_first'  => __( 'Set up two-factor authentication before changing the email address or the password.', 'oli-security' ),
				'rate_limited' => __( 'Too many wrong passwords. Wait 15 minutes before changing the email address or the password.', 'oli-security' ),
				'password'     => __( 'Enter your current password to change an email address or a password.', 'oli-security' ),
				'code'         => __( 'Enter a current two-factor code to change an email address or a password.', 'oli-security' ),
			)
		);
	}

	/**
	 * Whether the logged-in administrator proved it is them before a confirmed security change.
	 *
	 * A current password or a two-factor code is enough. The password is never stored.
	 *
	 * @param WP_User $actor Logged-in user.
	 * @return true|WP_Error
	 */
	public static function authorize_security_change( WP_User $actor ) {
		if ( ! $actor->exists() || ! current_user_can( Olisec_Admin::capability() ) ) {
			return new WP_Error( 'olisec_forbidden', __( 'You are not allowed to change these security settings.', 'oli-security' ) );
		}
		return self::confirm_password_or_code( $actor );
	}

	/**
	 * Current password or a two-factor code. Failures reuse the login lockout.
	 *
	 * The caller has already checked the settings nonce. An empty submission is not
	 * counted, so the form can ask for confirmation after a save made without JavaScript.
	 *
	 * @param WP_User $actor Logged-in user.
	 * @return true|WP_Error
	 */
	public static function confirm_password_or_code( WP_User $actor ) {
		if ( self::reauth_is_limited( $actor ) ) {
			return new WP_Error( 'olisec_reauth_limited', __( 'Too many attempts. Wait until the lockout ends, then try again.', 'oli-security' ) );
		}

		// phpcs:ignore WordPress.Security.NonceVerification.Missing, WordPress.Security.ValidatedSanitizedInput.InputNotSanitized -- Caller verified the settings nonce. Passwords are not sanitized.
		$password = isset( $_POST['olisec_current_password'] ) ? (string) wp_unslash( $_POST['olisec_current_password'] ) : '';
		$code     = isset( $_POST['olisec_reauth_code'] ) ? sanitize_text_field( wp_unslash( $_POST['olisec_reauth_code'] ) ) : ''; // phpcs:ignore WordPress.Security.NonceVerification.Missing -- Caller verified the settings nonce.

		if ( '' !== $password && wp_check_password( $password, $actor->user_pass, $actor->ID ) ) {
			return true;
		}

		if ( '' !== $code ) {
			$result = Olisec_Two_Factor::confirm_identity( $actor, $code, 'confirm' );
			if ( true === $result ) {
				return true;
			}
			self::reauth_count_code_failure( $actor );
			return new WP_Error( 'olisec_reauth_failed', __( 'The password or two-factor code was not accepted.', 'oli-security' ) );
		}

		if ( '' !== $password ) {
			self::reauth_count_password_failure( $actor );
			return new WP_Error( 'olisec_reauth_failed', __( 'The password or two-factor code was not accepted.', 'oli-security' ) );
		}

		return new WP_Error( 'olisec_reauth_required', __( 'Enter your current password or a current two-factor code to confirm this change.', 'oli-security' ) );
	}

	/**
	 * Whether another attempt must be refused before the secret is checked.
	 *
	 * @param WP_User $actor Logged-in user.
	 * @return bool
	 */
	private static function reauth_is_limited( WP_User $actor ) {
		$ip = Olisec_IP::get_client_ip();
		if ( Olisec_Lockout::enabled() && ! Olisec_Lockout::is_allowlisted( $ip ) && null !== Olisec_Lockout::get_active_lockout( $ip, $actor->user_login ) ) {
			return true;
		}
		if ( ! Olisec_Lockout::enabled() || Olisec_Lockout::is_allowlisted( $ip ) ) {
			return (int) get_transient( 'olisec_pw_confirm_' . $actor->ID ) >= self::MAX_PASSWORD_FAILURES;
		}
		return false;
	}

	/**
	 * Counts a wrong password toward the login lockout, or the existing password
	 * confirmation limit when the lockout cannot count this address.
	 *
	 * @param WP_User $actor Logged-in user.
	 * @return void
	 */
	private static function reauth_count_password_failure( WP_User $actor ) {
		$ip = Olisec_IP::get_client_ip();
		if ( Olisec_Lockout::enabled() && ! Olisec_Lockout::is_allowlisted( $ip ) ) {
			Olisec_Lockout::record_failure( $ip, $actor->user_login, 'login' );
			return;
		}
		self::bump_password_confirmations( $actor );
	}

	/**
	 * A wrong code is already counted by the two-factor verifier when the lockout
	 * applies. Otherwise use the same confirmation limit as a wrong password.
	 *
	 * @param WP_User $actor Logged-in user.
	 * @return void
	 */
	private static function reauth_count_code_failure( WP_User $actor ) {
		$ip = Olisec_IP::get_client_ip();
		if ( Olisec_Lockout::enabled() && ! Olisec_Lockout::is_allowlisted( $ip ) ) {
			return;
		}
		self::bump_password_confirmations( $actor );
	}

	/**
	 * Five wrong confirmations per 15 minutes, the same counter as an email or password change.
	 *
	 * @param WP_User $actor Logged-in user.
	 * @return void
	 */
	private static function bump_password_confirmations( WP_User $actor ) {
		$key = 'olisec_pw_confirm_' . $actor->ID;
		set_transient( $key, (int) get_transient( $key ) + 1, 15 * MINUTE_IN_SECONDS );
	}

	/**
	 * Sends email codes to the new account address, once the user confirmed it is them
	 * (checked by the caller) and entered a code sent to that address (first save sends it,
	 * the next one checks it).
	 *
	 * @param WP_User               $user  User.
	 * @param Olisec_Provider_Email $email Provider.
	 * @return void
	 */
	private static function reconfirm_email( WP_User $user, Olisec_Provider_Email $email ) {
		$code = isset( $_POST['olisec_email_verify_code'] ) ? sanitize_text_field( wp_unslash( $_POST['olisec_email_verify_code'] ) ) : ''; // phpcs:ignore WordPress.Security.NonceVerification.Missing -- Called from the nonce-checked profile handler.
		if ( '' === $code ) {
			$sent = $email->resend( $user, 'verify' );
			self::flash(
				$user->ID,
				$sent
					/* translators: %s: email address. */
					? sprintf( __( 'A confirmation code was sent to %s. Enter it in "Email confirmation code", tick the box again and update your profile.', 'oli-security' ), $user->user_email )
					: __( 'A code was sent recently. Wait a minute before asking for another one.', 'oli-security' )
			);
			return;
		}
		$result = Olisec_Two_Factor::verify_code( $user, $email, $code, 'verify' );
		if ( true !== $result ) {
			self::$errors[] = is_wp_error( $result ) ? $result->get_error_message() : __( 'The email confirmation code is not valid.', 'oli-security' );
			return;
		}
		$email->reconfirm( $user );
		Olisec_Activity_Log::log( 'tfa_enabled', __( 'Email codes sent to the new address after it was confirmed.', 'oli-security' ), array( 'context' => array( 'method' => 'email' ) ) );
	}

	/**
	 * Re-authentication of the logged-in user: not past the two-factor grace period,
	 * current password (5 wrong ones per 15 minutes, counted as login failures), and a
	 * second factor when they use two-factor (a code, or one entered in the last minutes).
	 *
	 * @param WP_User               $actor    Logged-in user.
	 * @param array<string, string> $messages Error messages: setup_first, rate_limited, password, code.
	 * @return true|WP_Error
	 */
	private static function reauthenticate( WP_User $actor, array $messages ) {
		if ( Olisec_Two_Factor::grace_expired( $actor ) ) {
			return new WP_Error( 'olisec_setup_first', $messages['setup_first'] );
		}

		$password = self::check_current_password( $actor, 'olisec_current_password', $messages );
		if ( true !== $password ) {
			return $password;
		}

		if ( Olisec_Two_Factor::uses_2fa( $actor ) && ! Olisec_Two_Factor::session_recently_verified() ) {
			$result = self::confirm_once( $actor );
			if ( null === $result ) {
				return new WP_Error( 'olisec_second_factor', $messages['code'] );
			}
			if ( true !== $result ) {
				return $result;
			}
		}
		delete_transient( 'olisec_pw_confirm_' . $actor->ID );
		return true;
	}

	/**
	 * Checks the current password posted in a field: 5 wrong ones per 15 minutes, counted as
	 * login failures.
	 *
	 * @param WP_User               $actor    Logged-in user.
	 * @param string                $field    POST field.
	 * @param array<string, string> $messages Error messages: rate_limited, password.
	 * @return true|WP_Error
	 */
	private static function check_current_password( WP_User $actor, $field, array $messages ) {
		$key      = 'olisec_pw_confirm_' . $actor->ID;
		$failures = (int) get_transient( $key );
		if ( $failures >= self::MAX_PASSWORD_FAILURES ) {
			return new WP_Error( 'olisec_password_rate_limited', $messages['rate_limited'] );
		}
		$password = isset( $_POST[ $field ] ) ? (string) wp_unslash( $_POST[ $field ] ) : ''; // phpcs:ignore WordPress.Security.NonceVerification.Missing, WordPress.Security.ValidatedSanitizedInput.InputNotSanitized -- Nonce checked by the form handler; passwords are not sanitized.
		if ( '' === $password || ! wp_check_password( $password, $actor->user_pass, $actor->ID ) ) {
			if ( '' !== $password ) {
				set_transient( $key, $failures + 1, 15 * MINUTE_IN_SECONDS );
				Olisec_Lockout::record_failure( Olisec_IP::get_client_ip(), $actor->user_login, 'login' );
			}
			return new WP_Error( 'olisec_current_password', $messages['password'] );
		}
		return true;
	}

	/**
	 * Whether an email address change by the actor touches two-factor: the account uses it
	 * (or waits for a new address to be confirmed), or the actor does.
	 *
	 * @param WP_User $actor  Logged-in user.
	 * @param WP_User $target Edited user.
	 * @return bool
	 */
	private static function email_change_protected( WP_User $actor, WP_User $target ) {
		$email = Olisec_Two_Factor::provider( 'email' );
		return Olisec_Two_Factor::uses_2fa( $target ) || Olisec_Two_Factor::uses_2fa( $actor )
			|| ( $email && $email->is_suspended( $target ) );
	}

	/**
	 * Lets the next write of this address for this user through (its request passed one of
	 * the checks below).
	 *
	 * @param int    $user_id User ID.
	 * @param string $email   New address.
	 * @return void
	 */
	private static function authorize_email( $user_id, $email ) {
		self::$authorized_emails[ (int) $user_id ] = strtolower( trim( (string) $email ) );
	}

	/**
	 * Last line for email address changes made in a logged-in web request by any code
	 * (front-end account pages, other plugins' forms or endpoints): when two-factor is
	 * involved and neither the profile screen, the REST check, the confirmation link nor an
	 * account form check authorized it, the session must have entered a second factor in the
	 * last minutes. Otherwise the address is kept and the refusal is logged. WP-CLI, cron
	 * and requests without a logged-in user are not affected.
	 *
	 * @param array<string, mixed> $data    User data about to be saved.
	 * @param bool                 $update  Whether an existing user is updated.
	 * @param int|null             $user_id User ID.
	 * @return array<string, mixed>
	 */
	public static function guard_email_write( $data, $update, $user_id = null ) {
		if ( ! $update || ! is_array( $data ) || ! isset( $data['user_email'] ) || ( defined( 'WP_CLI' ) && WP_CLI ) || wp_doing_cron() || ! is_user_logged_in() ) {
			return $data;
		}
		$target = get_userdata( (int) $user_id );
		$new    = strtolower( trim( (string) $data['user_email'] ) );
		if ( ! $target || strtolower( trim( (string) $target->user_email ) ) === $new ) {
			return $data;
		}
		$actor = wp_get_current_user();
		if ( ! self::email_change_protected( $actor, $target )
			|| ( isset( self::$authorized_emails[ $target->ID ] ) && self::$authorized_emails[ $target->ID ] === $new )
			|| Olisec_Two_Factor::session_recently_verified() ) {
			return $data;
		}

		$data['user_email'] = $target->user_email;
		Olisec_Activity_Log::log(
			'credentials_change_refused',
			/* translators: %s: username. */
			sprintf( __( 'Email address change refused without a recent second factor (account: %s).', 'oli-security' ), $target->user_login ),
			array(
				'context' => array(
					'target'    => (int) $target->ID,
					'requested' => $new,
				),
			)
		);
		return $data;
	}

	/**
	 * Front-end account forms (validation hook of store account pages, used only when it
	 * runs): an email address change needs the current password from the form and a second
	 * factor entered in the last minutes. The error stops the form from saving.
	 *
	 * @param WP_Error $errors Form errors.
	 * @param object   $user   Submitted user data (ID, user_email).
	 * @return void
	 */
	public static function guard_account_form( $errors, $user ) {
		if ( ! $errors instanceof WP_Error || ! is_object( $user ) || empty( $user->ID ) || ! isset( $user->user_email ) ) {
			return;
		}
		$target = get_userdata( (int) $user->ID );
		$actor  = wp_get_current_user();
		if ( ! $target || ! $actor->exists() || strtolower( trim( (string) $user->user_email ) ) === strtolower( trim( (string) $target->user_email ) ) ) {
			return;
		}
		if ( ! self::email_change_protected( $actor, $target ) ) {
			return;
		}

		$minutes = (int) ceil( Olisec_Two_Factor::REAUTH_WINDOW / MINUTE_IN_SECONDS );
		$result  = Olisec_Two_Factor::grace_expired( $actor )
			? new WP_Error( 'olisec_setup_first', __( 'Set up two-factor authentication before changing the email address or the password.', 'oli-security' ) )
			: self::check_current_password(
				$actor,
				'password_current',
				array(
					'rate_limited' => __( 'Too many wrong passwords. Wait 15 minutes before changing the email address or the password.', 'oli-security' ),
					/* translators: %d: minutes. */
					'password'     => sprintf( __( 'To change the email address, enter your current password, and log in with your second factor less than %d minutes before saving.', 'oli-security' ), $minutes ),
				)
			);
		if ( true === $result && ! Olisec_Two_Factor::session_recently_verified() ) {
			/* translators: %d: minutes. */
			$result = new WP_Error( 'olisec_second_factor', sprintf( __( 'To change the email address, log out and log in again with your second factor, then save within %d minutes.', 'oli-security' ), $minutes ) );
		}

		if ( true === $result ) {
			delete_transient( 'olisec_pw_confirm_' . $actor->ID );
			self::authorize_email( $target->ID, $user->user_email );
			Olisec_Activity_Log::log(
				'credentials_change_confirmed',
				/* translators: %s: username. */
				sprintf( __( 'Account page email change with the current password and a recent second factor (account: %s).', 'oli-security' ), $target->user_login ),
				array( 'context' => array( 'target' => (int) $target->ID ) )
			);
			return;
		}
		$errors->add( $result->get_error_code(), $result->get_error_message() );
		Olisec_Activity_Log::log(
			'credentials_change_refused',
			/* translators: %s: username. */
			sprintf( __( 'Account page email change refused without the current password and a recent second factor (account: %s).', 'oli-security' ), $target->user_login ),
			array( 'context' => array( 'target' => (int) $target->ID ) )
		);
	}

	/**
	 * Profile update (own or another user's): refuses email and password changes until the
	 * logged-in user re-authenticates. The error stops core from saving the profile, and
	 * the confirmation link for a new address is not sent.
	 *
	 * @param int $user_id Edited user.
	 * @return void
	 */
	public static function guard_credentials( $user_id ) {
		$target = get_userdata( $user_id );
		$actor  = wp_get_current_user();
		if ( ! $target || ! $actor->exists() ) {
			return;
		}
		$changes = self::credential_changes( $target );
		if ( ! $changes ) {
			return;
		}
		$result = self::authorize_credentials_change( $actor );
		if ( true === $result ) {
			if ( in_array( 'email', $changes, true ) && isset( $_POST['email'] ) ) { // phpcs:ignore WordPress.Security.NonceVerification.Missing -- Core checked the profile nonce before this hook.
				self::authorize_email( $target->ID, sanitize_email( wp_unslash( $_POST['email'] ) ) ); // phpcs:ignore WordPress.Security.NonceVerification.Missing
			}
			Olisec_Activity_Log::log(
				'credentials_change_confirmed',
				sprintf(
					/* translators: 1: changed fields, e.g. "email, password", 2: username. */
					__( 'Re-authenticated to change: %1$s (account: %2$s).', 'oli-security' ),
					implode( ', ', $changes ),
					$target->user_login
				),
				array( 'context' => array( 'target' => (int) $target->ID ) )
			);
			return;
		}
		self::$errors[] = $result->get_error_message();
		remove_action( 'personal_options_update', 'send_confirmation_on_profile_email' );
		Olisec_Activity_Log::log(
			'credentials_change_refused',
			sprintf(
				/* translators: 1: changed fields, 2: username. */
				__( 'Change refused without re-authentication: %1$s (account: %2$s).', 'oli-security' ),
				implode( ', ', $changes ),
				$target->user_login
			),
			array( 'context' => array( 'target' => (int) $target->ID ) )
		);
	}

	/**
	 * A pending address change cannot be confirmed by a user past the grace period: the
	 * new address would receive the codes that let them set up two-factor.
	 *
	 * @return void
	 */
	public static function guard_email_confirmation_link() {
		if ( ! isset( $_GET['newuseremail'] ) || ! is_user_logged_in() ) { // phpcs:ignore WordPress.Security.NonceVerification.Recommended -- Core verifies the hash in the link.
			return;
		}
		$user    = wp_get_current_user();
		$pending = get_user_meta( $user->ID, '_new_email', true );
		if ( ! Olisec_Two_Factor::grace_expired( $user ) ) {
			// Requested on the profile with the password and a second factor; the link proves the new mailbox.
			if ( is_array( $pending ) && isset( $pending['hash'], $pending['newemail'] ) && hash_equals( (string) $pending['hash'], sanitize_text_field( wp_unslash( $_GET['newuseremail'] ) ) ) ) { // phpcs:ignore WordPress.Security.NonceVerification.Recommended
				self::authorize_email( $user->ID, $pending['newemail'] );
			}
			return;
		}
		if ( $pending ) {
			delete_user_meta( $user->ID, '_new_email' );
			Olisec_Activity_Log::log(
				'credentials_change_refused',
				/* translators: %s: username. */
				sprintf( __( 'Pending email address change dropped: the account is past the two-factor grace period (account: %s).', 'oli-security' ), $user->user_login ),
				array( 'context' => array( 'target' => (int) $user->ID ) )
			);
		}
	}

	/**
	 * REST user updates (`/wp/v2/users/me` and `/wp/v2/users/<id>`): an email or password
	 * change needs a session whose second factor was entered in the last minutes (at login
	 * or with "Confirm it is you" on the profile). The API cannot ask for the password, so
	 * users without two-factor and application-password requests change these on the
	 * profile screen; accounts past the grace period cannot change them at all.
	 *
	 * Hooked before the endpoint callbacks (`rest_pre_insert_user` errors are ignored by
	 * the users controller), for its update callbacks only, and only when the user may
	 * edit the target so that core's own permission errors stay unchanged.
	 *
	 * @param mixed           $response Response so far (null to run the endpoint).
	 * @param array           $handler  Route handler.
	 * @param WP_REST_Request $request  Request.
	 * @return mixed
	 */
	public static function guard_rest_credentials( $response, $handler, $request ) {
		$callback = isset( $handler['callback'] ) ? $handler['callback'] : null;
		if ( null !== $response || ! $request instanceof WP_REST_Request || ! is_array( $callback ) || 2 !== count( $callback )
			|| ! $callback[0] instanceof WP_REST_Users_Controller || ! in_array( $callback[1], array( 'update_item', 'update_current_item' ), true ) ) {
			return $response;
		}
		$actor     = wp_get_current_user();
		$target_id = 'update_current_item' === $callback[1] ? (int) $actor->ID : (int) $request['id'];
		$target    = $target_id ? get_userdata( $target_id ) : false;
		if ( ! $target || ! current_user_can( 'edit_user', $target->ID ) ) {
			return $response;
		}

		$changes = array();
		if ( isset( $request['email'] ) && strtolower( (string) $request['email'] ) !== strtolower( (string) $target->user_email ) ) {
			$changes[] = 'email';
		}
		if ( isset( $request['password'] ) ) {
			$changes[] = 'password';
		}
		if ( ! $changes ) {
			return $response;
		}

		if ( Olisec_Two_Factor::grace_expired( $actor ) ) {
			$message = __( 'Set up two-factor authentication before changing the email address or the password.', 'oli-security' );
		} elseif ( null !== rest_get_authenticated_app_password() ) {
			$message = __( 'Application passwords cannot change an email address or a password. Use the profile screen.', 'oli-security' );
		} elseif ( ! Olisec_Two_Factor::session_recently_verified() ) {
			$message = sprintf(
				/* translators: %d: minutes. */
				__( 'Changing an email address or a password through the REST API needs a two-factor code entered in the last %d minutes (at login, or with "Confirm it is you" on your profile). Otherwise, use the profile screen.', 'oli-security' ),
				(int) ceil( Olisec_Two_Factor::REAUTH_WINDOW / MINUTE_IN_SECONDS )
			);
		} else {
			if ( in_array( 'email', $changes, true ) ) {
				self::authorize_email( $target->ID, (string) $request['email'] );
			}
			Olisec_Activity_Log::log(
				'credentials_change_confirmed',
				sprintf(
					/* translators: 1: changed fields, e.g. "email, password", 2: username. */
					__( 'REST API change with a recent second factor: %1$s (account: %2$s).', 'oli-security' ),
					implode( ', ', $changes ),
					$target->user_login
				),
				array( 'context' => array( 'target' => (int) $target->ID ) )
			);
			return $response;
		}

		Olisec_Activity_Log::log(
			'credentials_change_refused',
			sprintf(
				/* translators: 1: changed fields, 2: username. */
				__( 'REST API change refused without a recent second factor: %1$s (account: %2$s).', 'oli-security' ),
				implode( ', ', $changes ),
				$target->user_login
			),
			array( 'context' => array( 'target' => (int) $target->ID ) )
		);
		return new WP_Error( 'rest_forbidden', $message, array( 'status' => 403 ) );
	}

	/**
	 * Row asking for a current code before sensitive changes.
	 *
	 * @param WP_User $user User.
	 * @return void
	 */
	private static function render_confirm_row( WP_User $user ) {
		$email = Olisec_Two_Factor::provider( 'email' );
		echo '<tr><th scope="row"><label for="olisec_reauth_code">' . esc_html__( 'Confirm it is you', 'oli-security' ) . '</label></th><td>';
		echo '<input type="text" id="olisec_reauth_code" name="olisec_reauth_code" class="regular-text" autocomplete="one-time-code" maxlength="20" />';
		if ( $email && $email->is_configured( $user ) ) {
			echo ' <button type="submit" class="button" name="olisec_reauth_send" value="1">' . esc_html__( 'Email me a code', 'oli-security' ) . '</button>';
		}
		echo '<p class="description">' . esc_html(
			sprintf(
				/* translators: %d: minutes. */
				__( 'Required to add or remove a method, send login codes to a new address or generate new backup codes: enter a current code from your authenticator app, a backup code or an email code. Not needed for %d minutes after logging in with your second factor.', 'oli-security' ),
				(int) ( Olisec_Two_Factor::REAUTH_WINDOW / MINUTE_IN_SECONDS )
			)
		) . '</p></td></tr>';
	}

	/**
	 * Row asking a user past the grace period to prove it is them before setting up two-factor.
	 *
	 * @param WP_User $user User.
	 * @return void
	 */
	private static function render_late_enrolment_row( WP_User $user ) {
		echo '<tr><th scope="row"><label for="olisec_reauth_code">' . esc_html__( 'Confirm it is you', 'oli-security' ) . '</label></th><td>';
		echo '<input type="text" id="olisec_reauth_code" name="olisec_reauth_code" class="regular-text" autocomplete="one-time-code" maxlength="20" />';
		if ( Olisec_Two_Factor::provider( 'backup_codes' )->is_configured( $user ) ) {
			echo '<p class="description">' . esc_html__( 'The grace period to set up two-factor authentication has ended, so your password alone is not enough: enter one of your backup codes here, together with the authenticator code below.', 'oli-security' ) . '</p>';
		} else {
			echo ' <button type="submit" class="button" name="olisec_enrol_send" value="1">' . esc_html__( 'Email me a code', 'oli-security' ) . '</button>';
			echo '<p class="description">' . esc_html(
				sprintf(
					/* translators: %s: email address. */
					__( 'The grace period to set up two-factor authentication has ended, so your password alone is not enough. Ask for a code sent to %s and enter it here, together with the authenticator code below. Administrators are notified. If you cannot read that mailbox, ask an administrator to reset your two-factor settings.', 'oli-security' ),
					$user->user_email
				)
			) . '</p>';
		}
		echo '</td></tr>';
	}

	/**
	 * One-time message kept across the profile redirect.
	 *
	 * @param int    $user_id User ID.
	 * @param string $message Message.
	 * @return void
	 */
	private static function flash( $user_id, $message ) {
		set_transient( 'olisec_profile_msg_' . $user_id, $message, 5 * MINUTE_IN_SECONDS );
	}

	/**
	 * Shows and clears the one-time message.
	 *
	 * @param int $user_id User ID.
	 * @return void
	 */
	private static function render_flash( $user_id ) {
		$message = get_transient( 'olisec_profile_msg_' . $user_id );
		if ( is_string( $message ) && '' !== $message ) {
			delete_transient( 'olisec_profile_msg_' . $user_id );
			echo '<tr><td colspan="2"><div class="notice notice-info inline"><p>' . esc_html( $message ) . '</p></div></td></tr>';
		}
	}

	/**
	 * Status row.
	 *
	 * @param WP_User $user User.
	 * @return void
	 */
	private static function render_status_row( WP_User $user ) {
		echo '<tr><th scope="row">' . esc_html__( 'Status', 'oli-security' ) . '</th><td>';
		if ( Olisec_Two_Factor::has_method( $user ) ) {
			echo '<span class="olisec-badge olisec-on">' . esc_html__( 'Enabled', 'oli-security' ) . '</span>';
		} else {
			echo '<span class="olisec-badge olisec-off">' . esc_html__( 'Not set up', 'oli-security' ) . '</span>';
		}
		if ( Olisec_Two_Factor::is_enforced( $user ) ) {
			echo ' <span class="description">' . esc_html__( 'Required for this role.', 'oli-security' ) . '</span>';
			$deadline = Olisec_Two_Factor::grace_deadline( $user );
			if ( ! Olisec_Two_Factor::has_method( $user ) && $deadline ) {
				echo ' <span class="description">' . esc_html(
					sprintf(
						/* translators: %s: date. */
						__( 'Grace period ends on %s.', 'oli-security' ),
						wp_date( get_option( 'date_format' ), $deadline )
					)
				) . '</span>';
			}
		}
		echo '</td></tr>';
	}

	/**
	 * Saves the section.
	 *
	 * @param int $user_id User ID.
	 * @return void
	 */
	public static function save( $user_id ) {
		if ( ! isset( $_POST[ self::NONCE_FIELD ] ) || ! wp_verify_nonce( sanitize_text_field( wp_unslash( $_POST[ self::NONCE_FIELD ] ) ), self::NONCE_ACTION . $user_id ) ) {
			return;
		}
		if ( ! current_user_can( 'edit_user', $user_id ) ) {
			return;
		}

		$user = get_userdata( $user_id );
		if ( ! $user ) {
			return;
		}

		if ( get_current_user_id() !== (int) $user_id ) {
			if ( ! empty( $_POST['olisec_reset'] ) && current_user_can( Olisec_Admin::capability() ) ) {
				Olisec_Two_Factor::reset_user( $user );
			}
			return;
		}

		if ( ! Olisec_Two_Factor::current_session_verified() ) {
			return;
		}

		$had_2fa     = Olisec_Two_Factor::uses_2fa( $user );
		$had_primary = Olisec_Two_Factor::has_method( $user );
		$enforced    = Olisec_Two_Factor::is_enforced( $user );
		$totp        = Olisec_Two_Factor::provider( 'totp' );
		$email       = Olisec_Two_Factor::provider( 'email' );
		$backup      = Olisec_Two_Factor::provider( 'backup_codes' );
		$verified    = false;

		if ( ! empty( $_POST['olisec_reauth_send'] ) && $email->is_configured( $user ) ) {
			$sent = $email->resend( $user, 'confirm' );
			self::flash(
				$user->ID,
				$sent ? __( 'A code was sent to the email address of your account. Enter it in "Confirm it is you" and update your profile again.', 'oli-security' )
					: __( 'A code was sent recently. Wait a minute before asking for another one.', 'oli-security' )
			);
		}

		$late = Olisec_Two_Factor::grace_expired( $user );
		if ( $late && ! empty( $_POST['olisec_enrol_send'] ) && ! $backup->is_configured( $user ) ) {
			$sent = $email->resend( $user, 'enrol' );
			if ( $sent ) {
				Olisec_Activity_Log::log( 'tfa_late_enrolment', __( 'Code sent to the account email address to set up two-factor after the grace period.', 'oli-security' ), array( 'user' => $user ) );
			}
			self::flash(
				$user->ID,
				$sent ? __( 'A code was sent to the email address of your account. Enter it in "Confirm it is you", together with the authenticator code, and update your profile again.', 'oli-security' )
					: __( 'A code was sent recently. Wait a minute before asking for another one.', 'oli-security' )
			);
		}

		$email_on        = (bool) Olisec_Settings::get( 'tfa_email_enabled' );
		$suspended       = $email_on && $email->is_suspended( $user );
		$wants_backup    = ! empty( $_POST['olisec_backup_generate'] );
		$wants_reconfirm = $suspended && ! empty( $_POST['olisec_email_reconfirm'] );
		if ( $wants_reconfirm && ! $had_2fa ) {
			self::$errors[]  = __( 'This account has no other second factor to confirm the change: ask an administrator to reset your two-factor settings.', 'oli-security' );
			$wants_reconfirm = false;
		}
		$wants_sensitive = ( $totp->is_configured( $user ) && ! empty( $_POST['olisec_totp_remove'] ) )
			|| $wants_backup
			|| ( $email_on && ! $suspended && $email->is_configured( $user ) && empty( $_POST['olisec_email_enabled'] ) );
		$wants_enrol     = ( ! $totp->is_configured( $user ) && ! empty( $_POST['olisec_totp_code'] ) )
			|| ( $email_on && ! $suspended && ! $email->is_configured( $user ) && ! empty( $_POST['olisec_email_enabled'] ) );
		// A session alone cannot add a factor to an account that has one (it would become a
		// second factor of its own), nor move codes to a new address. Generating backup codes
		// is part of enrolling when the account has no factor yet.
		$needs_confirm = ( $had_2fa && ( $wants_sensitive || $wants_enrol ) ) || $wants_reconfirm || ( $late && ( $wants_enrol || $wants_backup ) );
		$confirmed     = ! $needs_confirm || Olisec_Two_Factor::session_recently_verified();
		if ( ! $confirmed ) {
			$code = isset( $_POST['olisec_reauth_code'] ) ? sanitize_text_field( wp_unslash( $_POST['olisec_reauth_code'] ) ) : '';
			if ( '' === $code ) {
				if ( $late ) {
					self::$errors[] = __( 'The grace period has ended: confirm it is you with a backup code or a code sent to your email address before setting up two-factor authentication.', 'oli-security' );
				} elseif ( empty( $_POST['olisec_reauth_send'] ) ) {
					self::$errors[] = __( 'Enter a current code in "Confirm it is you" to add or remove a method, send login codes to a new address or generate new backup codes.', 'oli-security' );
				}
			} elseif ( $late && $backup->is_configured( $user ) && preg_match( '/^\d+$/', preg_replace( '/\s+/', '', $code ) ) ) {
				self::$errors[] = __( 'Enter one of your backup codes.', 'oli-security' );
			} else {
				$result = self::confirm_once( $user, $late ? 'enrol' : 'confirm' );
				if ( true === $result ) {
					$confirmed = true;
				} else {
					self::$errors[] = $result->get_error_message();
				}
			}
		}

		// Authenticator app. Unconfirmed removals already have an error from the confirmation above.
		if ( $totp->is_configured( $user ) && ! empty( $_POST['olisec_totp_remove'] ) ) {
			$keeps_email = Olisec_Settings::get( 'tfa_email_enabled' ) && ( $email->is_configured( $user ) || ! empty( $_POST['olisec_email_enabled'] ) );
			if ( $confirmed && $enforced && ! $keeps_email ) {
				self::$errors[] = __( 'Your role requires two-factor authentication: set up another method before removing the authenticator app.', 'oli-security' );
			} elseif ( $confirmed ) {
				$totp->reset( $user );
				Olisec_Activity_Log::log( 'tfa_disabled', __( 'Authenticator app removed.', 'oli-security' ), array( 'context' => array( 'method' => 'totp' ) ) );
			}
		} elseif ( ! $totp->is_configured( $user ) && ! empty( $_POST['olisec_totp_code'] ) && $confirmed ) {
			$code = sanitize_text_field( wp_unslash( $_POST['olisec_totp_code'] ) );
			if ( $totp->complete_enrolment( $user->ID, $code ) ) {
				$verified = true;
				Olisec_Activity_Log::log( 'tfa_enabled', __( 'Authenticator app enabled.', 'oli-security' ), array( 'context' => array( 'method' => 'totp' ) ) );
				if ( 0 === $backup->remaining( $user ) ) {
					self::stash_new_codes( $user->ID, $backup->generate( $user ) );
				}
			} else {
				self::$errors[] = __( 'The authenticator code is not valid. Check the time on your device and try again.', 'oli-security' );
			}
		}

		// Email. Turning codes on or off, or moving them to a new address, needs the confirmation above.
		if ( $wants_reconfirm && $confirmed ) {
			self::reconfirm_email( $user, $email );
		} elseif ( $email_on && ! $suspended ) {
			$want    = ! empty( $_POST['olisec_email_enabled'] );
			$current = (bool) get_user_meta( $user->ID, Olisec_Provider_Email::ENABLED_META, true );
			if ( $want !== $current && $confirmed ) {
				if ( ! $want && $enforced && ! $totp->is_configured( $user ) ) {
					self::$errors[] = __( 'Your role requires two-factor authentication: set up the authenticator app before disabling email codes.', 'oli-security' );
				} else {
					$email->set_enabled( $user, $want );
					Olisec_Activity_Log::log(
						$want ? 'tfa_enabled' : 'tfa_disabled',
						$want ? __( 'Email codes enabled.', 'oli-security' ) : __( 'Email codes disabled.', 'oli-security' ),
						array( 'context' => array( 'method' => 'email' ) )
					);
				}
			}
		}

		// Backup codes only back up a primary method; without one they would be a way to enrol.
		if ( $had_primary && ! Olisec_Two_Factor::has_method( $user ) ) {
			$backup->reset( $user );
		}
		if ( $wants_backup && ! Olisec_Two_Factor::has_method( $user ) ) {
			self::$errors[] = __( 'Set up the authenticator app or email codes first: backup codes are created with them.', 'oli-security' );
		} elseif ( $wants_backup && $confirmed ) {
			self::stash_new_codes( $user->ID, $backup->generate( $user ) );
			Olisec_Activity_Log::log( 'tfa_backup_generated', __( 'New backup codes generated.', 'oli-security' ) );
		}

		// Trusted devices.
		if ( ! empty( $_POST['olisec_forget_devices'] ) ) {
			Olisec_Remember_Device::forget_all( $user->ID );
		}

		if ( $late && Olisec_Two_Factor::has_method( $user ) ) {
			self::record_late_enrolment( $user );
		}

		if ( ! $had_2fa && Olisec_Two_Factor::has_method( $user ) ) {
			$token = wp_get_session_token();
			if ( $token ) {
				Olisec_Two_Factor::flag_sessions( $user->ID, array( $token ), $verified ? 'totp' : 'enrolment' );
			}
		}
	}

	/**
	 * Adds collected errors to the profile update.
	 *
	 * @param WP_Error $errors Errors.
	 * @return void
	 */
	public static function add_errors( $errors ) {
		foreach ( self::$errors as $i => $message ) {
			$errors->add( 'olisec_2fa_' . $i, esc_html( $message ) );
		}
		self::$errors = array();
	}

	/**
	 * Keeps freshly generated codes (encrypted, 10 minutes) for display after the redirect.
	 *
	 * @param int      $user_id User ID.
	 * @param string[] $codes   Codes.
	 * @return void
	 */
	private static function stash_new_codes( $user_id, array $codes ) {
		set_transient( 'olisec_new_codes_' . $user_id, Olisec_Crypto::encrypt( (string) wp_json_encode( $codes ), 'backup-display' ), 10 * MINUTE_IN_SECONDS );
	}

	/**
	 * Returns and deletes stashed codes.
	 *
	 * @param int $user_id User ID.
	 * @return string[]
	 */
	private static function pull_new_codes( $user_id ) {
		$stored = get_transient( 'olisec_new_codes_' . $user_id );
		if ( ! $stored ) {
			return array();
		}
		delete_transient( 'olisec_new_codes_' . $user_id );
		$json  = Olisec_Crypto::decrypt( $stored, 'backup-display' );
		$codes = is_string( $json ) ? json_decode( $json, true ) : null;
		return is_array( $codes ) ? array_map( 'strval', $codes ) : array();
	}

	/**
	 * Logs a late enrolment and queues the administrator notice.
	 *
	 * @param WP_User $user User.
	 * @return void
	 */
	private static function record_late_enrolment( WP_User $user ) {
		Olisec_Activity_Log::log( 'tfa_late_enrolment', __( 'Two-factor set up after the grace period, confirmed with a second code.', 'oli-security' ), array( 'user' => $user ) );
		$list   = (array) get_option( self::LATE_OPTION, array() );
		$list[] = array(
			'user_id' => (int) $user->ID,
			'time'    => time(),
		);
		update_option( self::LATE_OPTION, array_slice( $list, -20 ), false );
	}

	/**
	 * Tells administrators who set up two-factor after the grace period.
	 *
	 * @return void
	 */
	public static function late_enrolment_notice() {
		if ( ! current_user_can( Olisec_Admin::capability() ) || ! Olisec_Admin::on_plugin_screen() ) {
			return;
		}
		$names = array();
		foreach ( (array) get_option( self::LATE_OPTION, array() ) as $entry ) {
			$user = isset( $entry['user_id'] ) ? get_userdata( (int) $entry['user_id'] ) : false;
			if ( $user ) {
				$names[] = $user->user_login;
			}
		}
		if ( ! $names ) {
			return;
		}
		printf(
			'<div class="notice notice-warning is-dismissible"><p><strong>%1$s</strong> %2$s</p><form method="post" action="%3$s"><input type="hidden" name="action" value="olisec_dismiss_late_enrolments" />',
			esc_html__( 'Oli Security & 2FA:', 'oli-security' ),
			esc_html(
				sprintf(
					/* translators: %s: usernames. */
					__( 'These accounts set up two-factor authentication after their grace period, confirmed with a backup code or a code sent to their email address: %s. If you did not expect it, reset their two-factor settings and their password.', 'oli-security' ),
					implode( ', ', array_unique( $names ) )
				)
			),
			esc_url( admin_url( 'admin-post.php' ) )
		);
		wp_nonce_field( 'olisec_dismiss_late_enrolments' );
		echo '<p><button type="submit" class="button">' . esc_html__( 'Dismiss', 'oli-security' ) . '</button></p></form></div>';
	}

	/**
	 * Clears the late enrolment notice.
	 *
	 * @return void
	 */
	public static function handle_dismiss_late_enrolments() {
		if ( ! current_user_can( Olisec_Admin::capability() ) ) {
			wp_die( esc_html__( 'Sorry, you are not allowed to do that.', 'oli-security' ), 403 );
		}
		check_admin_referer( 'olisec_dismiss_late_enrolments' );
		delete_option( self::LATE_OPTION );
		wp_safe_redirect( wp_get_referer() ? wp_get_referer() : admin_url() );
		exit;
	}
}
