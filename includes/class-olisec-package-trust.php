<?php
/**
 * One-use WP-CLI install expectations and the approved plugin/theme slug list.
 *
 * The Author header of a package is never read. It can be forged, so it is not
 * an approval.
 *
 * @package OliSecurity
 */

if ( ! defined( 'ABSPATH' ) ) {
	exit;
}

/**
 * Records installs an operator announced, and slugs an administrator approved.
 */
class Olisec_Package_Trust {

	/**
	 * One-use expectations. Not autoloaded.
	 */
	const EXPECTED = 'olisec_expected_installs';

	/**
	 * Approved slugs. Not autoloaded.
	 */
	const APPROVED = 'olisec_approved_packages';

	/**
	 * Default lifetime of an expectation, in seconds.
	 */
	const TTL_DEFAULT = 900;

	/**
	 * Longest lifetime of an expectation, in seconds.
	 */
	const TTL_MAX = 3600;

	/**
	 * Test override. Null follows the WP_CLI constant.
	 *
	 * @var bool|null
	 */
	private static $wp_cli = null;

	/**
	 * Forces the WP-CLI check in tests. Null restores the constant.
	 *
	 * @param bool|null $enabled True, false, or null.
	 * @return void
	 */
	public static function set_wp_cli_for_tests( $enabled ) {
		self::$wp_cli = null === $enabled ? null : (bool) $enabled;
	}

	/**
	 * Whether this request is WP-CLI.
	 *
	 * @return bool
	 */
	public static function in_wp_cli() {
		if ( null !== self::$wp_cli ) {
			return self::$wp_cli;
		}
		return defined( 'WP_CLI' ) && WP_CLI;
	}

	/**
	 * Caps a TTL. A missing value is the default. Zero and below stay invalid.
	 *
	 * @param int|null $ttl Seconds, or null when the operator omitted it.
	 * @return int|WP_Error
	 */
	public static function cap_ttl( $ttl ) {
		if ( null === $ttl ) {
			return self::TTL_DEFAULT;
		}
		$ttl = (int) $ttl;
		if ( $ttl < 1 ) {
			return new WP_Error( 'olisec_expect_ttl', __( 'The lifetime must be at least 1 second.', 'oli-security' ) );
		}
		return min( self::TTL_MAX, $ttl );
	}

	/**
	 * Keeps a plugin or theme directory name.
	 *
	 * @param string $slug Raw slug.
	 * @return string Empty when the value is not a single directory name.
	 */
	public static function sanitize_slug( $slug ) {
		$slug = trim( (string) $slug );
		if ( ! preg_match( '/^[A-Za-z0-9][A-Za-z0-9._-]{0,190}$/', $slug ) ) {
			return '';
		}
		if ( in_array( strtolower( $slug ), array( 'plugins', 'themes', 'mu-plugins' ), true ) ) {
			return '';
		}
		return $slug;
	}

	/**
	 * Short note stored with an expectation.
	 *
	 * @param string $note Raw note.
	 * @return string
	 */
	public static function sanitize_note( $note ) {
		$note = sanitize_text_field( (string) $note );
		if ( strlen( $note ) > 200 ) {
			$note = substr( $note, 0, 200 );
		}
		return $note;
	}

	/**
	 * Account that recorded an expectation: the WordPress user, otherwise the OS user.
	 *
	 * @return string
	 */
	public static function cli_user() {
		$user = wp_get_current_user();
		if ( $user->exists() ) {
			return (string) $user->user_login;
		}
		if ( function_exists( 'posix_geteuid' ) && function_exists( 'posix_getpwuid' ) ) {
			$info = posix_getpwuid( posix_geteuid() );
			if ( is_array( $info ) && ! empty( $info['name'] ) && is_string( $info['name'] ) ) {
				return $info['name'];
			}
		}
		$env = getenv( 'USER' );
		return is_string( $env ) ? $env : '';
	}

	/**
	 * Records one expectation per slug. A repeat for the same type and slug replaces it.
	 *
	 * @param string   $type  plugin or theme.
	 * @param string[] $slugs Directory names.
	 * @param int      $ttl   Seconds, already capped.
	 * @param string   $note  Operator note.
	 * @return array<int, array<string, mixed>>|WP_Error Rows written for this call.
	 */
	public static function expect( $type, array $slugs, $ttl, $note ) {
		if ( ! in_array( $type, array( 'plugin', 'theme' ), true ) ) {
			return new WP_Error( 'olisec_expect_type', __( 'Type must be plugin or theme.', 'oli-security' ) );
		}
		$ttl = (int) $ttl;
		if ( $ttl < 1 || $ttl > self::TTL_MAX ) {
			return new WP_Error( 'olisec_expect_ttl', __( 'The lifetime must be between 1 and 3600 seconds.', 'oli-security' ) );
		}
		$clean = array();
		foreach ( $slugs as $slug ) {
			$slug = self::sanitize_slug( $slug );
			if ( '' === $slug ) {
				return new WP_Error( 'olisec_expect_slug', __( 'A slug must be a single directory name.', 'oli-security' ) );
			}
			$clean[ strtolower( $slug ) ] = $slug;
		}
		if ( ! $clean ) {
			return new WP_Error( 'olisec_expect_slug', __( 'Name at least one slug.', 'oli-security' ) );
		}

		$rows   = self::expectations();
		$kept   = array();
		$note   = self::sanitize_note( $note );
		$user   = self::cli_user();
		$expiry = time() + $ttl;
		foreach ( $rows as $row ) {
			if ( $row['type'] === $type && isset( $clean[ strtolower( $row['slug'] ) ] ) ) {
				continue;
			}
			$kept[] = $row;
		}
		$written = array();
		foreach ( $clean as $slug ) {
			$entry     = array(
				'type'    => $type,
				'slug'    => $slug,
				'expires' => $expiry,
				'note'    => $note,
				'user'    => $user,
			);
			$kept[]    = $entry;
			$written[] = $entry;
		}
		self::write( self::EXPECTED, $kept );
		return $written;
	}

	/**
	 * Stored expectations, including expired ones.
	 *
	 * @return array<int, array{type: string, slug: string, expires: int, note: string, user: string}>
	 */
	public static function expectations() {
		$raw  = get_option( self::EXPECTED, array() );
		$rows = array();
		if ( ! is_array( $raw ) ) {
			return $rows;
		}
		foreach ( $raw as $row ) {
			if ( ! is_array( $row ) ) {
				continue;
			}
			$type = isset( $row['type'] ) ? (string) $row['type'] : '';
			$slug = isset( $row['slug'] ) ? self::sanitize_slug( $row['slug'] ) : '';
			if ( ! in_array( $type, array( 'plugin', 'theme' ), true ) || '' === $slug ) {
				continue;
			}
			$rows[] = array(
				'type'    => $type,
				'slug'    => $slug,
				'expires' => isset( $row['expires'] ) ? (int) $row['expires'] : 0,
				'note'    => isset( $row['note'] ) ? self::sanitize_note( $row['note'] ) : '',
				'user'    => isset( $row['user'] ) ? sanitize_text_field( (string) $row['user'] ) : '',
			);
		}
		return $rows;
	}

	/**
	 * Deletes every expectation.
	 *
	 * @return void
	 */
	public static function clear_expectations() {
		delete_option( self::EXPECTED );
	}

	/**
	 * Uses one unexpired expectation. Other rows stay.
	 *
	 * @param string $type plugin or theme.
	 * @param string $slug Directory name.
	 * @return array{type: string, slug: string, expires: int, note: string, user: string}|null
	 */
	public static function consume_expected( $type, $slug ) {
		$slug = self::sanitize_slug( $slug );
		if ( '' === $slug || ! in_array( $type, array( 'plugin', 'theme' ), true ) ) {
			return null;
		}
		$now   = time();
		$match = null;
		$kept  = array();
		foreach ( self::expectations() as $row ) {
			if ( null === $match && $row['type'] === $type && 0 === strcasecmp( $row['slug'], $slug ) && $row['expires'] > $now ) {
				$match = $row;
				continue;
			}
			$kept[] = $row;
		}
		if ( null === $match ) {
			return null;
		}
		self::write( self::EXPECTED, $kept );
		return $match;
	}

	/**
	 * Approved slugs.
	 *
	 * @return array<int, array{type: string, slug: string}>
	 */
	public static function approved() {
		$raw  = get_option( self::APPROVED, array() );
		$rows = array();
		if ( ! is_array( $raw ) ) {
			return $rows;
		}
		$seen = array();
		foreach ( $raw as $row ) {
			if ( ! is_array( $row ) ) {
				continue;
			}
			$type = isset( $row['type'] ) ? (string) $row['type'] : '';
			$slug = isset( $row['slug'] ) ? self::sanitize_slug( $row['slug'] ) : '';
			if ( ! in_array( $type, array( 'plugin', 'theme' ), true ) || '' === $slug ) {
				continue;
			}
			$key = $type . '|' . strtolower( $slug );
			if ( isset( $seen[ $key ] ) ) {
				continue;
			}
			$seen[ $key ] = true;
			$rows[]       = array(
				'type' => $type,
				'slug' => $slug,
			);
		}
		return $rows;
	}

	/**
	 * Whether a slug is approved.
	 *
	 * @param string $type plugin or theme.
	 * @param string $slug Directory name.
	 * @return bool
	 */
	public static function is_approved( $type, $slug ) {
		$slug = self::sanitize_slug( $slug );
		if ( '' === $slug ) {
			return false;
		}
		foreach ( self::approved() as $row ) {
			if ( $row['type'] === $type && 0 === strcasecmp( $row['slug'], $slug ) ) {
				return true;
			}
		}
		return false;
	}

	/**
	 * Adds one approved slug.
	 *
	 * @param string $type plugin or theme.
	 * @param string $slug Directory name.
	 * @return bool True when the list changed.
	 */
	public static function add_approved( $type, $slug ) {
		$slug = self::sanitize_slug( $slug );
		if ( '' === $slug || ! in_array( $type, array( 'plugin', 'theme' ), true ) || self::is_approved( $type, $slug ) ) {
			return false;
		}
		$rows   = self::approved();
		$rows[] = array(
			'type' => $type,
			'slug' => $slug,
		);
		self::write( self::APPROVED, $rows );
		return true;
	}

	/**
	 * Replaces the approved list.
	 *
	 * @param array<int, array{type: string, slug: string}> $rows Rows.
	 * @return void
	 */
	public static function replace_approved( array $rows ) {
		$clean = array();
		$seen  = array();
		foreach ( $rows as $row ) {
			if ( ! is_array( $row ) ) {
				continue;
			}
			$type = isset( $row['type'] ) ? (string) $row['type'] : '';
			$slug = isset( $row['slug'] ) ? self::sanitize_slug( $row['slug'] ) : '';
			if ( ! in_array( $type, array( 'plugin', 'theme' ), true ) || '' === $slug ) {
				continue;
			}
			$key = $type . '|' . strtolower( $slug );
			if ( isset( $seen[ $key ] ) ) {
				continue;
			}
			$seen[ $key ] = true;
			$clean[]      = array(
				'type' => $type,
				'slug' => $slug,
			);
		}
		self::write( self::APPROVED, $clean );
	}

	/**
	 * Directory name of a package path.
	 *
	 * @param string $path Absolute or relative path.
	 * @return string
	 */
	public static function slug_of_path( $path ) {
		return self::sanitize_slug( basename( untrailingslashit( wp_normalize_path( (string) $path ) ) ) );
	}

	/**
	 * Whether the path is the directory of one plugin or one theme, matching the type.
	 *
	 * @param string $path Absolute path.
	 * @param string $type plugin or theme.
	 * @return bool
	 */
	public static function path_matches_type( $path, $type ) {
		$abs = untrailingslashit( wp_normalize_path( (string) $path ) );
		if ( 'plugin' === $type ) {
			$base = Olisec_Paths::plugins_dir();
		} elseif ( 'theme' === $type && function_exists( 'get_theme_root' ) ) {
			$base = untrailingslashit( wp_normalize_path( get_theme_root() ) );
		} else {
			return false;
		}
		if ( '' === $base || 0 !== strpos( $abs, $base . '/' ) ) {
			return false;
		}
		$rest = substr( $abs, strlen( $base ) + 1 );
		return '' !== $rest && false === strpos( $rest, '/' );
	}

	/**
	 * How many wrong or empty confirmations are kept, per user.
	 */
	const REAUTH_LIMIT = 5;

	/**
	 * Whether changing the approved list or creating the key must be confirmed.
	 *
	 * The current password is required even when two-factor authentication is off.
	 *
	 * @return bool
	 */
	public static function confirmation_required() {
		return true;
	}

	/**
	 * Whether a two-factor code may be used instead of the password.
	 *
	 * @return bool
	 */
	public static function code_confirmation_available() {
		return 'on' === Olisec_Plugin::two_factor_state();
	}

	/**
	 * Confirms the logged-in user with the current password, or a code when
	 * two-factor authentication is on.
	 *
	 * An empty password and a wrong password return the same message. Five
	 * failures in 15 minutes are refused and written to the activity log.
	 * This method does not create a key or write a file.
	 *
	 * @return true|WP_Error
	 */
	public static function confirm_actor() {
		$actor = wp_get_current_user();
		if ( ! $actor->exists() ) {
			return new WP_Error( 'olisec_reauth_required', self::confirm_error_message() );
		}
		if ( self::reauth_is_limited( $actor->ID ) ) {
			self::log_reauth_limit( $actor );
			return new WP_Error( 'olisec_reauth_required', self::confirm_error_message() );
		}

		// phpcs:ignore WordPress.Security.NonceVerification.Missing, WordPress.Security.ValidatedSanitizedInput.InputNotSanitized -- The caller verified the nonce. Passwords are not sanitized.
		$password = isset( $_POST['olisec_current_password'] ) ? (string) wp_unslash( $_POST['olisec_current_password'] ) : '';
		if ( '' !== $password && wp_check_password( $password, $actor->user_pass, $actor->ID ) ) {
			delete_transient( self::reauth_key( $actor->ID ) );
			return true;
		}

		if ( self::code_confirmation_available() ) {
			$code = isset( $_POST['olisec_reauth_code'] ) ? sanitize_text_field( wp_unslash( $_POST['olisec_reauth_code'] ) ) : ''; // phpcs:ignore WordPress.Security.NonceVerification.Missing -- The caller verified the nonce.
			if ( '' !== $code && true === Olisec_Two_Factor::confirm_identity( $actor, $code, 'confirm' ) ) {
				delete_transient( self::reauth_key( $actor->ID ) );
				return true;
			}
		}

		self::reauth_count_failure( $actor );
		return new WP_Error( 'olisec_reauth_required', self::confirm_error_message() );
	}

	/**
	 * The same sentence for a missing password and a wrong password.
	 *
	 * @return string
	 */
	public static function confirm_error_message() {
		if ( self::code_confirmation_available() ) {
			return __( 'Enter your current password or a current two-factor code to confirm this change.', 'oli-security' );
		}
		return __( 'Enter your current password to confirm this change.', 'oli-security' );
	}

	/**
	 * Transient that counts confirmation failures for one user.
	 *
	 * @param int $user_id User id.
	 * @return string
	 */
	private static function reauth_key( $user_id ) {
		return 'olisec_actor_reauth_' . (int) $user_id;
	}

	/**
	 * Whether this user has used the five attempts of the last 15 minutes.
	 *
	 * @param int $user_id User id.
	 * @return bool
	 */
	private static function reauth_is_limited( $user_id ) {
		return (int) get_transient( self::reauth_key( $user_id ) ) >= self::REAUTH_LIMIT;
	}

	/**
	 * Counts one empty or wrong confirmation and logs it. The password is not logged.
	 *
	 * @param WP_User $actor Logged-in user.
	 * @return void
	 */
	private static function reauth_count_failure( WP_User $actor ) {
		$key   = self::reauth_key( $actor->ID );
		$count = (int) get_transient( $key ) + 1;
		set_transient( $key, $count, 15 * MINUTE_IN_SECONDS );
		if ( $count >= self::REAUTH_LIMIT ) {
			self::log_reauth_limit( $actor );
			return;
		}
		Olisec_Activity_Log::log(
			'settings_change_refused',
			__( 'A confirmation was refused.', 'oli-security' ),
			array(
				'severity' => 'warning',
				'user'     => $actor,
			)
		);
	}

	/**
	 * Writes that this user must wait before confirming again.
	 *
	 * @param WP_User $actor Logged-in user.
	 * @return void
	 */
	private static function log_reauth_limit( WP_User $actor ) {
		Olisec_Activity_Log::log(
			'reauth_limited',
			__( 'Too many confirmation attempts. Wait 15 minutes, then try again.', 'oli-security' ),
			array(
				'severity' => 'warning',
				'user'     => $actor,
			)
		);
	}

	/**
	 * Writes an option without autoload, or deletes it when empty.
	 *
	 * @param string                       $option Option name.
	 * @param array<int, array<string, mixed>> $rows   Rows.
	 * @return void
	 */
	private static function write( $option, array $rows ) {
		if ( ! $rows ) {
			delete_option( $option );
			return;
		}
		update_option( $option, $rows, false );
	}
}
