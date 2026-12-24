<?php
/**
 * Email one-time codes.
 *
 * Adapted from Two_Factor_Email in the "Two-Factor" plugin
 * (https://github.com/WordPress/two-factor), Copyright its contributors, GPL-2.0-or-later.
 *
 * @package OliSecurity
 */

if ( ! defined( 'ABSPATH' ) ) {
	exit;
}

/**
 * Email code provider.
 */
class Olisec_Provider_Email extends Olisec_Provider {

	const TOKEN_META   = '_olisec_email_token';
	const TIME_META    = '_olisec_email_token_time';
	const PURPOSE_META = '_olisec_email_token_purpose';
	const PURPOSES     = array( 'login', 'confirm', 'enrol', 'verify' );
	const ENABLED_META = '_olisec_email_enabled';

	/**
	 * Set when the account email address changed while email codes were on, until the new
	 * address is confirmed: array with `time` and `previous` (the last confirmed address).
	 */
	const SUSPENDED_META = '_olisec_email_suspended';

	const LIFETIME     = 15 * MINUTE_IN_SECONDS;
	const RESEND_DELAY = 60;
	const TOKEN_DIGITS = 8;
	const RESEND_FIELD = 'olisec_resend';
	const HASH_CONTEXT = 'olisec-email-code';
	const MAX_PER_HOUR = 10;
	const COUNTER_META = '_olisec_email_sent';

	/**
	 * Fixed time for tests.
	 *
	 * @var int|null
	 */
	public static $now = null;

	/**
	 * Current time.
	 *
	 * @return int
	 */
	private static function time() {
		return null === self::$now ? time() : (int) self::$now;
	}

	/**
	 * {@inheritDoc}
	 */
	public function get_key() {
		return 'email';
	}

	/**
	 * {@inheritDoc}
	 */
	public function get_label() {
		return __( 'Email code', 'oli-security' );
	}

	/**
	 * {@inheritDoc}
	 */
	public function get_alternative_label() {
		return __( 'Send a code to my email address', 'oli-security' );
	}

	/**
	 * Whether the user chose email as a method.
	 *
	 * @param WP_User $user User.
	 * @return bool
	 */
	public function is_configured( WP_User $user ) {
		return (bool) Olisec_Settings::get( 'tfa_email_enabled' ) && (bool) get_user_meta( $user->ID, self::ENABLED_META, true ) && is_email( $this->recipient( $user ) );
	}

	/**
	 * Address codes are sent to: while a new account address is not confirmed, the previous
	 * one, except for the code that confirms the new address.
	 *
	 * @param WP_User $user    User.
	 * @param string  $purpose See send_code().
	 * @return string
	 */
	public function recipient( WP_User $user, $purpose = 'login' ) {
		$previous = $this->previous_address( $user );
		return ( '' !== $previous && 'verify' !== $purpose ) ? $previous : (string) $user->user_email;
	}

	/**
	 * Last confirmed address of a user whose new address is not confirmed yet.
	 *
	 * @param WP_User $user User.
	 * @return string Empty when there is none.
	 */
	public function previous_address( WP_User $user ) {
		$state = get_user_meta( $user->ID, self::SUSPENDED_META, true );
		return ( is_array( $state ) && ! empty( $state['previous'] ) && is_email( $state['previous'] ) ) ? (string) $state['previous'] : '';
	}

	/**
	 * Enables or disables email as a method.
	 *
	 * @param WP_User $user    User.
	 * @param bool    $enabled Enabled.
	 * @return void
	 */
	public function set_enabled( WP_User $user, $enabled ) {
		if ( $enabled ) {
			update_user_meta( $user->ID, self::ENABLED_META, 1 );
		} else {
			delete_user_meta( $user->ID, self::ENABLED_META );
		}
	}

	/**
	 * Whether the account email address changed while email codes were on and the new
	 * address is not confirmed yet.
	 *
	 * @param WP_User $user User.
	 * @return bool
	 */
	public function is_suspended( WP_User $user ) {
		return (bool) get_user_meta( $user->ID, self::SUSPENDED_META, true );
	}

	/**
	 * Sends codes to the current address again, once it was confirmed.
	 *
	 * @param WP_User $user User.
	 * @return void
	 */
	public function reconfirm( WP_User $user ) {
		delete_user_meta( $user->ID, self::SUSPENDED_META );
		$this->set_enabled( $user, true );
	}

	/**
	 * Any change of a user's email address (profile screen, REST API, wp_update_user() from
	 * any plugin, such as a store's account page): pending codes are discarded and the change
	 * is logged. If the user had email codes, the new address gets no code until it is
	 * confirmed: users with an authenticator app lose email codes until then, and for the
	 * others codes keep going to the last confirmed address, so the account never falls back
	 * to the password alone. That address is kept across further changes and is told.
	 *
	 * @param int          $user_id       User ID.
	 * @param WP_User|null $old_user_data User before the update.
	 * @return void
	 */
	public static function on_profile_update( $user_id, $old_user_data = null ) {
		$user = get_userdata( (int) $user_id );
		if ( ! $user || ! $old_user_data instanceof WP_User ) {
			return;
		}
		$old_email = trim( (string) $old_user_data->user_email );
		if ( strtolower( $old_email ) === strtolower( trim( (string) $user->user_email ) ) ) {
			return;
		}

		delete_user_meta( $user->ID, self::TOKEN_META );
		delete_user_meta( $user->ID, self::PURPOSE_META );
		delete_user_meta( $user->ID, self::TIME_META );

		$state     = get_user_meta( $user->ID, self::SUSPENDED_META, true );
		$enabled   = (bool) get_user_meta( $user->ID, self::ENABLED_META, true );
		$had_codes = $enabled || is_array( $state );
		$previous  = is_array( $state ) && isset( $state['previous'] ) ? (string) $state['previous'] : $old_email;
		$keeps_old = false;

		if ( $had_codes && strtolower( $previous ) === strtolower( trim( (string) $user->user_email ) ) ) {
			delete_user_meta( $user->ID, self::SUSPENDED_META );
			Olisec_Activity_Log::log(
				'user_email_changed',
				/* translators: 1: username, 2: old address, 3: new address. */
				sprintf( __( 'Email address of %1$s changed back from %2$s to the confirmed address %3$s.', 'oli-security' ), $user->user_login, $old_email, $user->user_email ),
				array( 'context' => array( 'target' => (int) $user->ID ) )
			);
			return;
		}

		if ( $had_codes ) {
			$totp      = Olisec_Two_Factor::provider( 'totp' );
			$keeps_old = $enabled && is_email( $previous ) && ! ( $totp && $totp->is_configured( $user ) );
			update_user_meta(
				$user->ID,
				self::SUSPENDED_META,
				array(
					'time'     => time(),
					'previous' => is_email( $previous ) ? $previous : '',
				)
			);
			if ( ! $keeps_old ) {
				delete_user_meta( $user->ID, self::ENABLED_META );
			}
		}

		if ( ! $had_codes ) {
			$message = sprintf(
				/* translators: 1: username, 2: old address, 3: new address. */
				__( 'Email address of %1$s changed from %2$s to %3$s.', 'oli-security' ),
				$user->user_login,
				$old_email,
				$user->user_email
			);
		} elseif ( $keeps_old ) {
			$message = sprintf(
				/* translators: 1: username, 2: old address, 3: new address, 4: last confirmed address. */
				__( 'Email address of %1$s changed from %2$s to %3$s: codes are sent to %4$s until the new address is confirmed.', 'oli-security' ),
				$user->user_login,
				$old_email,
				$user->user_email,
				$previous
			);
		} else {
			$message = sprintf(
				/* translators: 1: username, 2: old address, 3: new address. */
				__( 'Email address of %1$s changed from %2$s to %3$s: email codes are off until the new address is confirmed.', 'oli-security' ),
				$user->user_login,
				$old_email,
				$user->user_email
			);
		}
		Olisec_Activity_Log::log( $had_codes ? 'tfa_email_suspended' : 'user_email_changed', $message, array( 'context' => array( 'target' => (int) $user->ID ) ) );

		if ( $had_codes && is_email( $previous ) ) {
			$site = wp_specialchars_decode( get_bloginfo( 'name' ), ENT_QUOTES );
			wp_mail(
				$previous,
				/* translators: %s: site name. */
				sprintf( __( '[%s] The email address of your account was changed', 'oli-security' ), $site ),
				sprintf(
					/* translators: 1: username, 2: site URL, 3: new address, 4: what happens to login codes. */
					__( "The email address of your account %1\$s on %2\$s was changed to %3\$s.\n\n%4\$s\n\nIf you did not make this change, contact the site administrator immediately: someone may have access to your account.", 'oli-security' ),
					$user->user_login,
					home_url( '/' ),
					$user->user_email,
					$keeps_old
						? __( 'Login codes are still sent to this address until the new address is confirmed on the profile screen, which needs a code sent here.', 'oli-security' )
						: __( 'Login codes are no longer sent by email until the new address is confirmed on the profile screen.', 'oli-security' )
				)
			);
		}
	}

	/**
	 * Keyed hash of a token, bound to the user and to what the code was sent for.
	 *
	 * @param int    $user_id User ID.
	 * @param string $token   Token.
	 * @param string $purpose See send_code().
	 * @return string
	 */
	private static function hash_token( $user_id, $token, $purpose ) {
		return hash_hmac( 'sha256', $user_id . '|' . $purpose . '|' . $token, wp_salt( 'nonce' ) . self::HASH_CONTEXT );
	}

	/**
	 * Known purpose, `login` otherwise.
	 *
	 * @param string $purpose Purpose.
	 * @return string
	 */
	private static function purpose( $purpose ) {
		return in_array( $purpose, self::PURPOSES, true ) ? $purpose : 'login';
	}

	/**
	 * Whether the user has an unexpired token for a purpose.
	 *
	 * @param WP_User $user    User.
	 * @param string  $purpose See send_code().
	 * @return bool
	 */
	public function has_valid_token( WP_User $user, $purpose = 'login' ) {
		$time = (int) get_user_meta( $user->ID, self::TIME_META, true );
		return '' !== (string) get_user_meta( $user->ID, self::TOKEN_META, true )
			&& self::purpose( $purpose ) === (string) get_user_meta( $user->ID, self::PURPOSE_META, true )
			&& $time + self::LIFETIME > self::time();
	}

	/**
	 * Creates a token and emails it.
	 *
	 * @param WP_User $user    User.
	 * @param string  $purpose "login", "confirm" (sensitive change on the profile), "enrol"
	 *                         (setting up two-factor after the grace period) or "verify"
	 *                         (confirming a new address before email codes are turned back on).
	 * @return bool
	 */
	public function send_code( WP_User $user, $purpose = 'login' ) {
		$purpose = self::purpose( $purpose );
		$sent    = get_user_meta( $user->ID, self::COUNTER_META, true );
		$sent    = is_array( $sent ) ? array_filter(
			$sent,
			static function ( $t ) {
				return (int) $t > self::time() - HOUR_IN_SECONDS;
			}
		) : array();

		if ( count( $sent ) >= self::MAX_PER_HOUR ) {
			return false;
		}

		$token = str_pad( (string) random_int( 0, ( 10 ** self::TOKEN_DIGITS ) - 1 ), self::TOKEN_DIGITS, '0', STR_PAD_LEFT );
		update_user_meta( $user->ID, self::TOKEN_META, self::hash_token( $user->ID, $token, $purpose ) );
		update_user_meta( $user->ID, self::PURPOSE_META, $purpose );
		update_user_meta( $user->ID, self::TIME_META, self::time() );
		$sent[] = self::time();
		update_user_meta( $user->ID, self::COUNTER_META, array_values( $sent ) );

		$site    = wp_specialchars_decode( get_bloginfo( 'name' ), ENT_QUOTES );
		$subject = sprintf(
			/* translators: %s: site name. */
			__( '[%s] Your login confirmation code', 'oli-security' ),
			$site
		);
		if ( 'confirm' === $purpose ) {
			$subject = sprintf(
				/* translators: %s: site name. */
				__( '[%s] Confirm a change to your two-factor settings', 'oli-security' ),
				$site
			);
			/* translators: 1: code, 2: validity in minutes, 3: IP address. */
			$template = __( "Enter this code on your profile screen to confirm a change to your two-factor settings: %1\$s\n\nThe code is valid for %2\$d minutes.\nRequest from IP address: %3\$s\n\nIf you did not request it, someone is logged in to your account: change your password immediately.", 'oli-security' );
		} elseif ( 'verify' === $purpose ) {
			$subject = sprintf(
				/* translators: %s: site name. */
				__( '[%s] Confirm your email address for login codes', 'oli-security' ),
				$site
			);
			/* translators: 1: code, 2: validity in minutes, 3: IP address. */
			$template = __( "Enter this code on your profile screen to receive login codes at this address again: %1\$s\n\nThe code is valid for %2\$d minutes.\nRequest from IP address: %3\$s\n\nIf you did not request it, ignore this message.", 'oli-security' );
		} elseif ( 'enrol' === $purpose ) {
			$subject = sprintf(
				/* translators: %s: site name. */
				__( '[%s] Code to set up two-factor authentication', 'oli-security' ),
				$site
			);
			/* translators: 1: code, 2: validity in minutes, 3: IP address. */
			$template = __( "Your grace period to set up two-factor authentication has ended. Enter this code on your profile screen to set it up: %1\$s\n\nThe code is valid for %2\$d minutes.\nRequest from IP address: %3\$s\n\nIf you did not request it, change your password immediately and contact the site administrator.", 'oli-security' );
		} else {
			/* translators: 1: code, 2: validity in minutes, 3: IP address. */
			$template = __( "Enter this code to complete your login: %1\$s\n\nThe code is valid for %2\$d minutes.\nRequest from IP address: %3\$s\n\nIf you did not try to log in, change your password immediately.", 'oli-security' );
		}
		$message = sprintf( $template, $token, (int) ( self::LIFETIME / MINUTE_IN_SECONDS ), Olisec_IP::get_client_ip() );

		/**
		 * Filters the email code message.
		 *
		 * @param array   $email { to, subject, message }.
		 * @param string  $token Plain token.
		 * @param WP_User $user  User.
		 */
		$email = apply_filters(
			'olisec_email_code_message',
			array(
				'to'      => $this->recipient( $user, $purpose ),
				'subject' => $subject,
				'message' => $message,
			),
			$token,
			$user
		);

		return wp_mail( $email['to'], $email['subject'], $email['message'] );
	}

	/**
	 * Sends a code when the form is shown and no valid code exists.
	 *
	 * @param WP_User $user User.
	 * @return void
	 */
	public function pre_process( WP_User $user ) {
		if ( ! $this->has_valid_token( $user ) ) {
			$this->send_code( $user );
		}
	}

	/**
	 * Re-sends a code, throttled.
	 *
	 * @param WP_User $user    User.
	 * @param string  $purpose See send_code().
	 * @return bool Whether a code was sent.
	 */
	public function resend( WP_User $user, $purpose = 'login' ) {
		$time = (int) get_user_meta( $user->ID, self::TIME_META, true );
		if ( $time + self::RESEND_DELAY > self::time() ) {
			return false;
		}
		return $this->send_code( $user, $purpose );
	}

	/**
	 * {@inheritDoc}
	 *
	 * @param WP_User $user User.
	 */
	public function render_login_fields( WP_User $user ) {
		echo '<p class="olisec-prompt">' . esc_html(
			'' !== $this->previous_address( $user )
				? __( 'A verification code has been sent to the previous email address of your account: the new one is not confirmed yet.', 'oli-security' )
				: __( 'A verification code has been sent to the email address of your account.', 'oli-security' )
		) . '</p>';
		$this->render_code_input( __( 'Verification code', 'oli-security' ) );
		echo '<p class="olisec-resend"><button type="submit" class="button-link" name="' . esc_attr( self::RESEND_FIELD ) . '" value="1" formnovalidate>' . esc_html__( 'Resend code', 'oli-security' ) . '</button></p>';
	}

	/**
	 * Validates and consumes the token. A code only works for the purpose it was sent for:
	 * a login code cannot confirm a profile change or an enrolment, and the reverse.
	 *
	 * @param WP_User $user    User.
	 * @param string  $code    Code.
	 * @param string  $purpose See send_code().
	 * @return bool
	 */
	public function validate( WP_User $user, $code, $purpose = 'login' ) {
		$purpose = self::purpose( $purpose );
		$code    = self::normalize_code( $code );
		if ( ! preg_match( '/^\d{' . self::TOKEN_DIGITS . '}$/', $code ) || ! $this->has_valid_token( $user, $purpose ) ) {
			return false;
		}

		$stored = (string) get_user_meta( $user->ID, self::TOKEN_META, true );
		if ( ! hash_equals( $stored, self::hash_token( $user->ID, $code, $purpose ) ) ) {
			return false;
		}

		delete_user_meta( $user->ID, self::TOKEN_META );
		delete_user_meta( $user->ID, self::PURPOSE_META );
		delete_user_meta( $user->ID, self::TIME_META );
		return true;
	}

	/**
	 * {@inheritDoc}
	 *
	 * @param WP_User $user User.
	 */
	public function reset( WP_User $user ) {
		foreach ( self::meta_keys() as $key ) {
			delete_user_meta( $user->ID, $key );
		}
	}

	/**
	 * User meta keys removed on uninstall.
	 *
	 * @return string[]
	 */
	public static function meta_keys() {
		return array( self::TOKEN_META, self::TIME_META, self::PURPOSE_META, self::ENABLED_META, self::COUNTER_META, self::SUSPENDED_META );
	}
}
