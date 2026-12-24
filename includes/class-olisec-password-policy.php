<?php
/**
 * Password strength policy and optional Have I Been Pwned check.
 *
 * Direct wp_set_password() / `wp user update` calls that skip the profile /
 * registration / reset hooks are not blocked (documented intentionally).
 *
 * @package OliSecurity
 */

if ( ! defined( 'ABSPATH' ) ) {
	exit;
}

/**
 * Enforces minimum zxcvbn-compatible strength by role and optional HIBP.
 */
class Olisec_Password_Policy {

	/**
	 * Strength labels (WordPress zxcvbn meter levels).
	 *
	 * @return array<int, string>
	 */
	public static function score_labels() {
		return array(
			0 => __( 'No extra requirement', 'oli-security' ),
			1 => __( 'Weak', 'oli-security' ),
			2 => __( 'Medium', 'oli-security' ),
			3 => __( 'Strong', 'oli-security' ),
			4 => __( 'Very strong', 'oli-security' ),
		);
	}

	/**
	 * Label for a score.
	 *
	 * @param int $score Score 0–4.
	 * @return string
	 */
	public static function score_label( $score ) {
		$labels = self::score_labels();
		$score  = max( 0, min( 4, (int) $score ) );
		return $labels[ $score ];
	}

	/**
	 * Default per-role minimum scores.
	 *
	 * @return array<string, int>
	 */
	public static function default_scores() {
		$scores = array();
		foreach ( array_keys( wp_roles()->roles ) as $role ) {
			$scores[ $role ] = in_array( $role, array( 'administrator', 'editor' ), true ) ? 3 : 2;
		}
		return $scores;
	}

	/**
	 * Stored minimum scores. A role with no entry uses the Medium floor (see score_for_role()).
	 *
	 * @return array<string, int>
	 */
	public static function min_scores() {
		$stored = (array) Olisec_Settings::get( 'password_min_scores' );
		$out    = array();
		foreach ( $stored as $role => $score ) {
			$role = sanitize_key( (string) $role );
			if ( '' !== $role ) {
				$out[ $role ] = max( 0, min( 4, (int) $score ) );
			}
		}
		return $out;
	}

	/**
	 * Effective minimum for one role.
	 *
	 * A role absent from the saved list keeps the implicit Medium floor (2). An explicit
	 * saved score, including 0, is kept.
	 *
	 * @param string $role Role slug.
	 * @return int
	 */
	public static function score_for_role( $role ) {
		$role = sanitize_key( (string) $role );
		$mins = self::min_scores();
		if ( isset( $mins[ $role ] ) ) {
			return (int) $mins[ $role ];
		}
		return 2;
	}

	/**
	 * Highest minimum score among a user's roles (0 = no extra requirement).
	 *
	 * @param WP_User $user User.
	 * @return int
	 */
	public static function required_score_for_user( $user ) {
		if ( ! $user instanceof WP_User ) {
			return 0;
		}
		$highest = 0;
		foreach ( (array) $user->roles as $role ) {
			$score = self::score_for_role( $role );
			if ( $score > $highest ) {
				$highest = $score;
			}
		}
		return $highest;
	}

	/**
	 * Whether the policy is active.
	 *
	 * @return bool
	 */
	public static function enabled() {
		return (bool) Olisec_Settings::get( 'password_policy_enabled' );
	}

	/**
	 * Whether the optional HIBP check is on.
	 *
	 * @return bool
	 */
	public static function hibp_enabled() {
		return (bool) Olisec_Settings::get( 'password_hibp_enabled' );
	}

	/**
	 * Registers hooks.
	 *
	 * @return void
	 */
	public static function init() {
		add_action( 'user_profile_update_errors', array( __CLASS__, 'profile_errors' ), 10, 3 );
		add_action( 'validate_password_reset', array( __CLASS__, 'reset_errors' ), 10, 2 );
		add_filter( 'registration_errors', array( __CLASS__, 'registration_errors' ), 10, 3 );
		add_action( 'update_option_' . Olisec_Settings::OPTION, array( __CLASS__, 'on_settings_update' ), 10, 2 );
	}

	/**
	 * Profile / user-edit password validation.
	 *
	 * Core's edit_user() passes a stdClass, not a WP_User.
	 *
	 * @param WP_Error      $errors Errors.
	 * @param bool          $update Whether updating.
	 * @param WP_User|object $user  User being saved (WP_User or stdClass from edit_user()).
	 * @return void
	 */
	public static function profile_errors( $errors, $update, $user ) {
		unset( $update );
		if ( ! $errors instanceof WP_Error || ! is_object( $user ) ) {
			return;
		}
		$password = self::posted_password( 'pass1' );
		if ( '' === $password ) {
			return;
		}
		self::validate_into( $errors, $password, self::resolve_target_user( $user ) );
	}

	/**
	 * Resolves the account the policy applies to (target user, not the actor).
	 *
	 * A submitted role is honoured only when the actor can promote the target and the
	 * request is not the profile page. The stricter (highest) of the current and
	 * submitted thresholds always wins — demotions cannot lower the bar.
	 *
	 * @param WP_User|object $user User or edit_user() stdClass.
	 * @return WP_User
	 */
	public static function resolve_target_user( $user ) {
		$submitted = '';
		if ( is_object( $user ) && ! empty( $user->role ) ) {
			$submitted = sanitize_key( (string) $user->role );
		} elseif ( isset( $_POST['role'] ) ) { // phpcs:ignore WordPress.Security.NonceVerification.Missing -- Same request as edit_user(); role only selects the policy threshold.
			$submitted = sanitize_key( wp_unslash( $_POST['role'] ) ); // phpcs:ignore WordPress.Security.NonceVerification.Missing -- See above.
		}

		$base = null;
		if ( $user instanceof WP_User ) {
			$base = $user;
		} else {
			$id = is_object( $user ) && isset( $user->ID ) ? (int) $user->ID : 0;
			if ( $id > 0 ) {
				$existing = get_userdata( $id );
				if ( $existing instanceof WP_User ) {
					$base = $existing;
				}
			}
		}

		if ( $base instanceof WP_User ) {
			$pagenow     = isset( $GLOBALS['pagenow'] ) ? (string) $GLOBALS['pagenow'] : '';
			$on_profile  = ( defined( 'IS_PROFILE_PAGE' ) && IS_PROFILE_PAGE )
				|| ( 'profile.php' === $pagenow && (int) get_current_user_id() === (int) $base->ID );
			$may_promote = '' !== $submitted
				&& ! $on_profile
				&& current_user_can( 'promote_user', (int) $base->ID );

			if ( $may_promote ) {
				// Union roles so required_score_for_user keeps the strictest threshold.
				$clone        = clone $base;
				$clone->roles = array_values( array_unique( array_merge( (array) $base->roles, array( $submitted ) ) ) );
				return $clone;
			}
			return $base;
		}

		// New user (no ID yet): the form role is the only role that will exist.
		if ( '' === $submitted ) {
			$submitted = (string) get_option( 'default_role', 'subscriber' );
		}
		$temp        = new WP_User();
		$temp->roles = array( $submitted );
		return $temp;
	}

	/**
	 * Password-reset validation.
	 *
	 * @param WP_Error         $errors Errors.
	 * @param WP_User|WP_Error $user   User.
	 * @return void
	 */
	public static function reset_errors( $errors, $user ) {
		if ( ! $errors instanceof WP_Error || ! $user instanceof WP_User ) {
			return;
		}
		$password = self::posted_password( 'pass1' );
		if ( '' === $password ) {
			return;
		}
		self::validate_into( $errors, $password, $user );
	}

	/**
	 * Registration validation.
	 *
	 * @param WP_Error $errors Errors.
	 * @param string   $login  Login.
	 * @param string   $email  Email.
	 * @return WP_Error
	 */
	public static function registration_errors( $errors, $login, $email ) {
		unset( $login, $email );
		if ( ! $errors instanceof WP_Error ) {
			$errors = new WP_Error();
		}
		$password = self::posted_password( 'user_pass' );
		if ( '' === $password ) {
			$password = self::posted_password( 'pass1' );
		}
		if ( '' === $password ) {
			return $errors;
		}
		$user        = new WP_User();
		$user->roles = array( get_option( 'default_role', 'subscriber' ) );
		self::validate_into( $errors, $password, $user );
		return $errors;
	}

	/**
	 * Reads a password field from the current POST request.
	 *
	 * A password is never sanitized, because sanitizing would change the password being checked.
	 * It is validated instead: only a string is accepted, and an array or any other type counts
	 * as "no password submitted". The value is only measured against the policy and never output.
	 *
	 * @param string $field Field name.
	 * @return string
	 */
	private static function posted_password( $field ) {
		// phpcs:ignore WordPress.Security.NonceVerification.Missing -- Core profile, reset and registration forms; the value is only checked against the policy.
		if ( ! isset( $_POST[ $field ] ) || ! is_string( $_POST[ $field ] ) ) {
			return '';
		}
		// phpcs:ignore WordPress.Security.NonceVerification.Missing, WordPress.Security.ValidatedSanitizedInput.InputNotSanitized -- Passwords must not be sanitized; type validated above.
		return (string) wp_unslash( $_POST[ $field ] );
	}

	/**
	 * Applies policy checks into a WP_Error.
	 *
	 * @param WP_Error $errors   Errors.
	 * @param string   $password Password.
	 * @param WP_User  $user     Target account.
	 * @return void
	 */
	public static function validate_into( $errors, $password, $user ) {
		if ( ! self::enabled() ) {
			return;
		}
		$required = self::required_score_for_user( $user );
		if ( $required > 0 ) {
			$score = self::score( $password, $user );
			if ( $score < $required ) {
				$errors->add(
					'olisec_password_strength',
					sprintf(
						/* translators: %s: required strength label. */
						__( 'The new password is not strong enough. Choose a password that the strength meter rates at least as “%s”.', 'oli-security' ),
						self::score_label( $required )
					)
				);
				Olisec_Activity_Log::log(
					'password_rejected_strength',
					__( 'Password rejected: insufficient strength', 'oli-security' ),
					array(
						'user'    => $user->ID ? $user : null,
						'context' => array(
							'required' => $required,
							'score'    => $score,
						),
					)
				);
				return;
			}
		}

		if ( self::hibp_enabled() ) {
			$breached = self::is_breached( $password );
			if ( true === $breached ) {
				$errors->add(
					'olisec_password_hibp',
					__( 'This password appears in a known data breach. Choose a different password.', 'oli-security' )
				);
				Olisec_Activity_Log::log(
					'password_rejected_hibp',
					__( 'Password rejected: found in a known data breach', 'oli-security' ),
					array(
						'user' => $user->ID ? $user : null,
					)
				);
			}
		}
	}

	/**
	 * Estimates password strength on the WordPress zxcvbn 0–4 scale.
	 *
	 * Uses the bundled ZxcvbnPhp library (same model as wp.passwordStrength / zxcvbn.min.js).
	 * Existing passwords are never re-checked. Without mbstring, lightweight polyfills are
	 * installed so the zxcvbn path still runs (no length-heuristic fallback).
	 *
	 * @param string       $password Password.
	 * @param WP_User|null $user     Optional target user (login/email/name penalised like the meter).
	 * @return int 0–4.
	 */
	public static function score( $password, $user = null ) {
		$password = (string) $password;
		if ( '' === $password ) {
			return 0;
		}
		self::ensure_mb_polyfills();
		self::load_zxcvbn();
		$inputs = array();
		if ( $user instanceof WP_User ) {
			foreach ( array( $user->user_login, $user->user_email, $user->display_name, get_bloginfo( 'name' ) ) as $piece ) {
				$piece = trim( (string) $piece );
				if ( '' !== $piece ) {
					$inputs[] = $piece;
				}
			}
		}
		$zxcvbn = new \ZxcvbnPhp\Zxcvbn();
		$result = $zxcvbn->passwordStrength( $password, $inputs );
		return isset( $result['score'] ) ? max( 0, min( 4, (int) $result['score'] ) ) : 0;
	}

	/**
	 * Defines ASCII-safe mb_* shims when the mbstring extension is missing.
	 *
	 * @return void
	 */
	public static function ensure_mb_polyfills() {
		if ( ! function_exists( 'mb_strtolower' ) ) {
			/**
			 * @param string      $text     Text.
			 * @param string|null $encoding Unused.
			 * @return string
			 */
			function mb_strtolower( $text, $encoding = null ) { // phpcs:ignore WordPress.NamingConventions.PrefixAllGlobals.NonPrefixedFunctionFound -- PHP polyfill when mbstring is absent.
				unset( $encoding );
				return strtolower( (string) $text );
			}
		}
		if ( ! function_exists( 'mb_strpos' ) ) {
			/**
			 * @param string      $haystack Haystack.
			 * @param string      $needle   Needle.
			 * @param int         $offset   Offset.
			 * @param string|null $encoding Unused.
			 * @return int|false
			 */
			function mb_strpos( $haystack, $needle, $offset = 0, $encoding = null ) { // phpcs:ignore WordPress.NamingConventions.PrefixAllGlobals.NonPrefixedFunctionFound -- PHP polyfill when mbstring is absent.
				unset( $encoding );
				return strpos( (string) $haystack, (string) $needle, (int) $offset );
			}
		}
		if ( ! function_exists( 'mb_substr' ) ) {
			/**
			 * @param string      $text     Text.
			 * @param int         $start    Start.
			 * @param int|null    $length   Length.
			 * @param string|null $encoding Unused.
			 * @return string
			 */
			function mb_substr( $text, $start, $length = null, $encoding = null ) { // phpcs:ignore WordPress.NamingConventions.PrefixAllGlobals.NonPrefixedFunctionFound -- PHP polyfill when mbstring is absent.
				unset( $encoding );
				return null === $length ? substr( (string) $text, (int) $start ) : substr( (string) $text, (int) $start, (int) $length );
			}
		}
		if ( ! function_exists( 'mb_strlen' ) ) {
			/**
			 * @param string      $text     Text.
			 * @param string|null $encoding Unused.
			 * @return int
			 */
			function mb_strlen( $text, $encoding = null ) { // phpcs:ignore WordPress.NamingConventions.PrefixAllGlobals.NonPrefixedFunctionFound -- PHP polyfill when mbstring is absent.
				unset( $encoding );
				return strlen( (string) $text );
			}
		}
		if ( ! function_exists( 'mb_detect_encoding' ) ) {
			/**
			 * @param string            $text      Text.
			 * @param string|array|null $encodings Unused.
			 * @param bool              $strict    Unused.
			 * @return string|false
			 */
			function mb_detect_encoding( $text, $encodings = null, $strict = false ) { // phpcs:ignore WordPress.NamingConventions.PrefixAllGlobals.NonPrefixedFunctionFound -- PHP polyfill when mbstring is absent.
				unset( $encodings, $strict );
				$text = (string) $text;
				$ok   = function_exists( 'wp_is_valid_utf8' ) ? wp_is_valid_utf8( $text ) : (bool) preg_match( '//u', $text );
				return $ok ? 'UTF-8' : 'ASCII';
			}
		}
		if ( ! function_exists( 'mb_ord' ) ) {
			/**
			 * @param string      $text     Character.
			 * @param string|null $encoding Unused.
			 * @return int|false
			 */
			function mb_ord( $text, $encoding = null ) { // phpcs:ignore WordPress.NamingConventions.PrefixAllGlobals.NonPrefixedFunctionFound -- PHP polyfill when mbstring is absent.
				unset( $encoding );
				$text = (string) $text;
				if ( '' === $text ) {
					return false;
				}
				$values = unpack( 'N', "\x00\x00\x00" . $text[0] );
				if ( false === $values ) {
					return false;
				}
				$code = $values[1];
				if ( $code < 0x80 ) {
					return $code;
				}
				if ( function_exists( 'iconv' ) ) {
					$converted = @iconv( 'UTF-8', 'UCS-4BE', $text ); // phpcs:ignore WordPress.PHP.NoSilencedErrors.Discouraged -- Best-effort polyfill.
					if ( false !== $converted && '' !== $converted ) {
						$values = unpack( 'N', substr( $converted, 0, 4 ) );
						return false === $values ? false : $values[1];
					}
				}
				return $code;
			}
		}
	}

	/**
	 * Registers the bundled ZxcvbnPhp autoloader once.
	 *
	 * @return void
	 */
	private static function load_zxcvbn() {
		static $loaded = false;
		if ( $loaded ) {
			return;
		}
		$loaded = true;
		spl_autoload_register(
			static function ( $class_name ) {
				if ( 0 !== strpos( $class_name, 'ZxcvbnPhp\\' ) ) {
					return;
				}
				$relative = str_replace( '\\', '/', substr( $class_name, strlen( 'ZxcvbnPhp\\' ) ) );
				$path     = OLISEC_DIR . 'includes/lib/zxcvbn-php/' . $relative . '.php';
				if ( is_readable( $path ) ) {
					require_once $path;
				}
			}
		);
	}

	/**
	 * Checks Have I Been Pwned (k-anonymity). Fail-open on network errors.
	 *
	 * @param string $password Password.
	 * @return bool|null true = breached, false = clean, null = unreachable (fail-open).
	 */
	public static function is_breached( $password ) {
		$hash   = strtoupper( sha1( $password ) );
		$prefix = substr( $hash, 0, 5 );
		$suffix = substr( $hash, 5 );

		$response = wp_remote_get(
			'https://api.pwnedpasswords.com/range/' . $prefix,
			array(
				'timeout' => 5,
				'headers' => array(
					'Add-Padding' => 'true',
					'User-Agent'  => 'Oli-Security/' . OLISEC_VERSION,
				),
			)
		);

		if ( is_wp_error( $response ) || 200 !== (int) wp_remote_retrieve_response_code( $response ) ) {
			Olisec_Activity_Log::log(
				'hibp_unreachable',
				__( 'Compromised-password check skipped: the service was unreachable', 'oli-security' ),
				array( 'severity' => 'warning' )
			);
			return null;
		}

		$body = (string) wp_remote_retrieve_body( $response );
		foreach ( preg_split( '/\r\n|\r|\n/', $body ) as $line ) {
			$parts = explode( ':', $line, 2 );
			if ( ! isset( $parts[0] ) || strtoupper( trim( $parts[0] ) ) !== $suffix ) {
				continue;
			}
			// Add-Padding responses include fictional SUFFIX:0 lines — ignore a zero count.
			$count = isset( $parts[1] ) ? (int) $parts[1] : 0;
			if ( $count > 0 ) {
				return true;
			}
		}
		return false;
	}

	/**
	 * Logs password-policy setting changes.
	 *
	 * @param mixed $old_value Old value.
	 * @param mixed $value     New value.
	 * @return void
	 */
	public static function on_settings_update( $old_value, $value ) {
		$old_value = is_array( $old_value ) ? $old_value : array();
		$value     = is_array( $value ) ? $value : array();
		$keys      = array( 'password_policy_enabled', 'password_min_scores', 'password_hibp_enabled' );
		$changed   = false;
		foreach ( $keys as $key ) {
			$a = isset( $old_value[ $key ] ) ? $old_value[ $key ] : null;
			$b = isset( $value[ $key ] ) ? $value[ $key ] : null;
			if ( $a !== $b ) {
				$changed = true;
				break;
			}
		}
		if ( $changed ) {
			Olisec_Activity_Log::log( 'password_policy_updated', __( 'Password policy updated', 'oli-security' ) );
		}
	}
}
