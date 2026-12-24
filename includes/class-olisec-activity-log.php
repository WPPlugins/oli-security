<?php
/**
 * Activity log storage and event hooks.
 *
 * @package OliSecurity
 */

if ( ! defined( 'ABSPATH' ) ) {
	exit;
}

/**
 * Records security-relevant events into a custom table.
 */
class Olisec_Activity_Log {

	/**
	 * Registers hooks.
	 *
	 * @return void
	 */
	public static function init() {
		add_action( 'wp_login', array( __CLASS__, 'on_login' ), 10, 2 );
		add_action( 'wp_login_failed', array( __CLASS__, 'on_login_failed' ), 10, 2 );
		add_action( 'wp_logout', array( __CLASS__, 'on_logout' ) );
		add_action( 'olisec_lockout', array( __CLASS__, 'on_lockout' ), 10, 4 );
		add_action( 'olisec_lockouts_released', array( __CLASS__, 'on_lockouts_released' ), 10, 2 );
		add_action( 'user_register', array( __CLASS__, 'on_user_register' ) );
		add_action( 'delete_user', array( __CLASS__, 'on_delete_user' ), 10, 3 );
		add_action( 'set_user_role', array( __CLASS__, 'on_set_user_role' ), 10, 3 );
		add_action( 'add_user_role', array( __CLASS__, 'on_add_user_role' ), 10, 2 );
		add_action( 'remove_user_role', array( __CLASS__, 'on_remove_user_role' ), 10, 2 );
		add_action( 'activated_plugin', array( __CLASS__, 'on_activated_plugin' ) );
		add_action( 'deactivated_plugin', array( __CLASS__, 'on_deactivated_plugin' ) );
		add_action( 'deleted_plugin', array( __CLASS__, 'on_deleted_plugin' ), 10, 2 );
		add_action( 'switch_theme', array( __CLASS__, 'on_switch_theme' ), 10, 3 );
		add_action( 'deleted_theme', array( __CLASS__, 'on_deleted_theme' ), 10, 2 );
		add_action( 'upgrader_process_complete', array( __CLASS__, 'on_upgrader_complete' ), 10, 2 );
		add_action( 'update_option_' . Olisec_Settings::OPTION, array( __CLASS__, 'on_settings_updated' ), 10, 2 );
	}

	/**
	 * Event labels and default severities.
	 *
	 * @return array<string, array{0: string, 1: string}>
	 */
	public static function events() {
		return array(
			'login_success'                => array( __( 'Login succeeded', 'oli-security' ), 'info' ),
			'login_failed'                 => array( __( 'Login failed', 'oli-security' ), 'warning' ),
			'logout'                       => array( __( 'Logout', 'oli-security' ), 'info' ),
			'lockout'                      => array( __( 'Lockout', 'oli-security' ), 'critical' ),
			'lockout_released'             => array( __( 'Lockout released', 'oli-security' ), 'notice' ),
			'tfa_success'                  => array( __( 'Two-factor code accepted', 'oli-security' ), 'info' ),
			'tfa_failed'                   => array( __( 'Two-factor code rejected', 'oli-security' ), 'warning' ),
			'tfa_enabled'                  => array( __( 'Two-factor method enabled', 'oli-security' ), 'notice' ),
			'tfa_disabled'                 => array( __( 'Two-factor method disabled', 'oli-security' ), 'warning' ),
			'tfa_reset'                    => array( __( 'Two-factor reset', 'oli-security' ), 'warning' ),
			'2fa_admin_enabled'            => array( __( 'Email two-factor enabled by an administrator', 'oli-security' ), 'notice' ),
			'tfa_backup_generated'         => array( __( 'Backup codes generated', 'oli-security' ), 'notice' ),
			'tfa_backup_used'              => array( __( 'Backup code used', 'oli-security' ), 'notice' ),
			'tfa_setup_required'           => array( __( 'Request refused until two-factor is set up', 'oli-security' ), 'warning' ),
			'tfa_late_enrolment'           => array( __( 'Two-factor set up after the grace period', 'oli-security' ), 'warning' ),
			'tfa_reauth'                   => array( __( 'Identity confirmed with a second factor', 'oli-security' ), 'info' ),
			'credentials_change_confirmed' => array( __( 'Re-authenticated to change an email address or password', 'oli-security' ), 'info' ),
			'credentials_change_refused'   => array( __( 'Email address or password change refused', 'oli-security' ), 'warning' ),
			'tfa_email_suspended'          => array( __( 'Email codes turned off after an email address change', 'oli-security' ), 'warning' ),
			'user_email_changed'           => array( __( 'Account email address changed', 'oli-security' ), 'notice' ),
			'tfa_module_off'               => array( __( 'Two-factor authentication turned off', 'oli-security' ), 'critical' ),
			'tfa_module_on'                => array( __( 'Two-factor authentication turned on', 'oli-security' ), 'notice' ),
			'tfa_module_off_refused'       => array( __( 'Turning two-factor authentication off refused', 'oli-security' ), 'warning' ),
			'settings_lowered'             => array( __( 'Settings that lower protection saved', 'oli-security' ), 'warning' ),
			'settings_change_refused'      => array( __( 'Settings change refused without re-authentication', 'oli-security' ), 'warning' ),
			'reauth_limited'               => array( __( 'Confirmation attempts limited', 'oli-security' ), 'warning' ),
			'crypto_key_conflict'          => array( __( 'Encryption key was not written because wp-config.php changed', 'oli-security' ), 'warning' ),
			'weakening'                    => array( __( 'Confirmed security change', 'oli-security' ), 'warning' ),
			'ip_range_forced'              => array( __( 'Wide IP range added with force', 'oli-security' ), 'warning' ),
			'ip_range_forced_removed'      => array( __( 'Forced IP range removed', 'oli-security' ), 'warning' ),
			'ip_range_legacy'              => array( __( 'Legacy IP ranges checked', 'oli-security' ), 'info' ),
			'weakening_refused'            => array( __( 'Security change refused', 'oli-security' ), 'warning' ),
			'tfa_conflict'                 => array( __( 'Another two-factor plugin is active', 'oli-security' ), 'warning' ),
			'tfa_remembered_device'        => array( __( 'Remembered device used', 'oli-security' ), 'info' ),
			'tfa_api_blocked'              => array( __( 'API login blocked for two-factor user', 'oli-security' ), 'warning' ),
			'tfa_session_rejected'         => array( __( 'Session without second factor refused', 'oli-security' ), 'warning' ),
			'tfa_grace_cleared'            => array( __( 'Two-factor grace period removed for a role that is not required', 'oli-security' ), 'info' ),
			'crypto_key_installed'         => array( __( 'Two-factor secrets re-encrypted with the dedicated key', 'oli-security' ), 'info' ),
			'crypto_key_line_shown'        => array( __( 'Encryption key line shown to an administrator', 'oli-security' ), 'info' ),
			'crypto_key_changed'           => array( __( 'Encryption key changed', 'oli-security' ), 'warning' ),
			'crypto_rekeyed'               => array( __( 'Secrets re-encrypted', 'oli-security' ), 'notice' ),
			'crypto_unreadable'            => array( __( 'Secret cannot be decrypted', 'oli-security' ), 'critical' ),
			'user_created'                 => array( __( 'User created', 'oli-security' ), 'notice' ),
			'user_deleted'                 => array( __( 'User deleted', 'oli-security' ), 'warning' ),
			'user_role_changed'            => array( __( 'User role changed', 'oli-security' ), 'warning' ),
			'plugin_activated'             => array( __( 'Plugin activated', 'oli-security' ), 'notice' ),
			'plugin_deactivated'           => array( __( 'Plugin deactivated', 'oli-security' ), 'notice' ),
			'plugin_installed'             => array( __( 'Plugin installed', 'oli-security' ), 'notice' ),
			'plugin_updated'               => array( __( 'Plugin updated', 'oli-security' ), 'info' ),
			'plugin_deleted'               => array( __( 'Plugin deleted', 'oli-security' ), 'notice' ),
			'theme_switched'               => array( __( 'Theme switched', 'oli-security' ), 'notice' ),
			'theme_installed'              => array( __( 'Theme installed', 'oli-security' ), 'notice' ),
			'theme_updated'                => array( __( 'Theme updated', 'oli-security' ), 'info' ),
			'theme_deleted'                => array( __( 'Theme deleted', 'oli-security' ), 'notice' ),
			'core_updated'                 => array( __( 'WordPress updated', 'oli-security' ), 'info' ),
			'settings_changed'             => array( __( 'Security settings changed', 'oli-security' ), 'notice' ),
			'scan_completed'               => array( __( 'File scan completed', 'oli-security' ), 'info' ),
			'scan_baseline_created'        => array( __( 'Baseline created', 'oli-security' ), 'info' ),
			'scan_baseline_recreated'      => array( __( 'Baseline recreated', 'oli-security' ), 'warning' ),
			'scan_changes'                 => array( __( 'File changes detected', 'oli-security' ), 'critical' ),
			'scan_uploads_executable'      => array( __( 'Executable file in uploads', 'oli-security' ), 'critical' ),
			'scan_incomplete'              => array( __( 'File scan incomplete', 'oli-security' ), 'warning' ),
			'scan_resolved'                => array( __( 'File findings resolved', 'oli-security' ), 'info' ),
			'scan_rebaselined'             => array( __( 'Baseline updated after install, update or deletion', 'oli-security' ), 'info' ),
			'scan_update_replaced'         => array( __( 'Update replaced files with unexpected changes', 'oli-security' ), 'warning' ),
			'scan_package_installed'       => array( __( 'New plugin, theme or drop-in installed', 'oli-security' ), 'warning' ),
			'scan_expected_install'        => array( __( 'Expected installation accepted (WP-CLI)', 'oli-security' ), 'info' ),
			'scan_approved_install'        => array( __( 'Approved package accepted', 'oli-security' ), 'info' ),
			'scan_approved_list'           => array( __( 'Approved plugins and themes changed', 'oli-security' ), 'warning' ),
			'scan_package_replaced'        => array( __( 'Existing package replaced from an unapproved source', 'oli-security' ), 'warning' ),
			'scan_update_offsite'          => array( __( 'Update downloaded from outside wordpress.org', 'oli-security' ), 'warning' ),
			'scan_update_official'         => array( __( 'Official update accepted', 'oli-security' ), 'info' ),
			'scan_findings_accepted'       => array( __( 'File changes accepted by an administrator', 'oli-security' ), 'notice' ),
			'csp_report'                   => array( __( 'CSP violation report', 'oli-security' ), 'notice' ),
			'headers_scan'                 => array( __( 'Homepage header analysis', 'oli-security' ), 'info' ),
			'headers_enabled'              => array( __( 'Security header enabled from the homepage analysis', 'oli-security' ), 'info' ),
			'meta_strip_failed'            => array( __( 'Media metadata strip failed', 'oli-security' ), 'warning' ),
			'hide_login_enabled'           => array( __( 'Custom login URL enabled', 'oli-security' ), 'info' ),
			'hide_login_changed'           => array( __( 'Custom login slug changed', 'oli-security' ), 'info' ),
			'hide_login_disabled'          => array( __( 'Custom login URL disabled', 'oli-security' ), 'info' ),
			'ban_added'                    => array( __( 'Permanent ban added', 'oli-security' ), 'info' ),
			'ban_auto_added'               => array( __( 'Automatic ban added', 'oli-security' ), 'warning' ),
			'ban_removed'                  => array( __( 'Permanent ban removed', 'oli-security' ), 'info' ),
			'password_policy_updated'      => array( __( 'Password policy updated', 'oli-security' ), 'info' ),
			'rest_logged_in_updated'       => array( __( 'REST logged-in-only mode updated', 'oli-security' ), 'info' ),
			'password_rejected_strength'   => array( __( 'Password rejected: insufficient strength', 'oli-security' ), 'warning' ),
			'password_rejected_hibp'       => array( __( 'Password rejected: known data breach', 'oli-security' ), 'warning' ),
			'hibp_unreachable'             => array( __( 'Compromised-password check skipped', 'oli-security' ), 'warning' ),
			'antibot_blocked'              => array( __( 'Anti-bot check refused a form', 'oli-security' ), 'notice' ),
			'antibot_fail_open'            => array( __( 'Anti-bot provider unreachable, form accepted', 'oli-security' ), 'warning' ),
			'antibot_settings'             => array( __( 'Anti-bot settings updated', 'oli-security' ), 'info' ),
		);
	}

	/**
	 * Severity labels.
	 *
	 * @return array<string, string>
	 */
	public static function severities() {
		return array(
			'info'     => __( 'Info', 'oli-security' ),
			'notice'   => __( 'Notice', 'oli-security' ),
			'warning'  => __( 'Warning', 'oli-security' ),
			'error'    => __( 'Error', 'oli-security' ),
			'critical' => __( 'Critical', 'oli-security' ),
		);
	}

	/**
	 * Writes a log entry.
	 *
	 * @param string               $event   Event key.
	 * @param string               $message Human readable message (plain text).
	 * @param array<string, mixed> $args    Optional: user (WP_User|int), severity, object_type, object_id, context, ip.
	 * @return int|false Inserted ID.
	 */
	public static function log( $event, $message, array $args = array() ) {
		global $wpdb;

		if ( ! Olisec_Settings::get( 'log_enabled' ) ) {
			return false;
		}

		// Avoid calling events()/severities() (they translate) when a severity is provided —
		// callers that may run before init must pass severity explicitly.
		if ( isset( $args['severity'] ) ) {
			$severity = (string) $args['severity'];
		} else {
			$events   = self::events();
			$severity = isset( $events[ $event ] ) ? $events[ $event ][1] : 'info';
		}

		$user = isset( $args['user'] ) ? $args['user'] : wp_get_current_user();
		if ( is_numeric( $user ) ) {
			$user = get_userdata( (int) $user );
		}
		$user_id  = $user instanceof WP_User ? (int) $user->ID : 0;
		$username = $user instanceof WP_User ? $user->user_login : '';
		if ( isset( $args['username'] ) ) {
			$username = (string) $args['username'];
		}

		$context = isset( $args['context'] ) && is_array( $args['context'] ) ? $args['context'] : array();

		$severity_keys = array( 'info', 'notice', 'warning', 'error', 'critical' );
		$row           = array(
			'created_at'  => time(),
			'event'       => substr( sanitize_key( $event ), 0, 64 ),
			'severity'    => in_array( $severity, $severity_keys, true ) ? $severity : 'info',
			'user_id'     => $user_id,
			'username'    => substr( $username, 0, 191 ),
			'ip'          => isset( $args['ip'] ) ? (string) $args['ip'] : Olisec_IP::get_client_ip(),
			'object_type' => isset( $args['object_type'] ) ? substr( (string) $args['object_type'], 0, 32 ) : '',
			'object_id'   => isset( $args['object_id'] ) ? substr( (string) $args['object_id'], 0, 191 ) : '',
			'message'     => wp_strip_all_tags( (string) $message ),
			'context'     => (string) wp_json_encode( $context ),
		);

		/**
		 * Filters a log entry before it is stored. Return false to skip it.
		 *
		 * @param array|false $row Row.
		 */
		$row = apply_filters( 'olisec_log_entry', $row );
		if ( ! is_array( $row ) ) {
			return false;
		}

		$inserted = $wpdb->insert( Olisec_Installer::table( 'olisec_log' ), $row, array( '%d', '%s', '%s', '%d', '%s', '%s', '%s', '%s', '%s', '%s' ) ); // phpcs:ignore WordPress.DB.DirectDatabaseQuery.DirectQuery, WordPress.DB.DirectDatabaseQuery.NoCaching -- Custom table.

		if ( ! $inserted ) {
			return false;
		}

		/**
		 * Fires after an entry is written to the activity log.
		 *
		 * @param array $row Row.
		 */
		do_action( 'olisec_logged', $row );

		return (int) $wpdb->insert_id;
	}

	/**
	 * Message shown in the activity log.
	 *
	 * The legacy-range migration stores an untranslated sentence because it runs
	 * before init. The counts in the context are translated here, at display time.
	 *
	 * @param object $item Log row.
	 * @return string
	 */
	public static function format_message( $item ) {
		$message = isset( $item->message ) ? (string) $item->message : '';
		if ( ! isset( $item->event ) || 'ip_range_legacy' !== (string) $item->event ) {
			return $message;
		}
		$context = isset( $item->context ) ? json_decode( (string) $item->context, true ) : null;
		if ( ! is_array( $context ) || ! isset( $context['allowlist_disabled'], $context['proxies_marked'] ) ) {
			return $message;
		}
		return sprintf(
			/* translators: 1: number of allowlist entries, 2: number of trusted proxies. */
			__( 'Legacy range check: %1$d wide allowlist entries disabled, %2$d wide proxy entries kept for review.', 'oli-security' ),
			(int) $context['allowlist_disabled'],
			(int) $context['proxies_marked']
		);
	}

	/**
	 * Queries log entries.
	 *
	 * @param array<string, mixed> $args event, severity, user, ip, search, date_from, date_to (Y-m-d), per_page, paged, order.
	 * @return array{items: object[], total: int}
	 */
	public static function query( array $args = array() ) {
		global $wpdb;

		$args = wp_parse_args(
			$args,
			array(
				'event'     => '',
				'severity'  => '',
				'user'      => '',
				'ip'        => '',
				'search'    => '',
				'date_from' => '',
				'date_to'   => '',
				'per_page'  => 50,
				'paged'     => 1,
				'order'     => 'DESC',
			)
		);

		$from = 0;
		if ( '' !== $args['date_from'] ) {
			$from = (int) strtotime( $args['date_from'] . ' 00:00:00 ' . wp_timezone_string() );
		}
		$to = PHP_INT_MAX;
		if ( '' !== $args['date_to'] ) {
			$to = (int) strtotime( $args['date_to'] . ' 23:59:59 ' . wp_timezone_string() );
			$to = $to ? $to : PHP_INT_MAX;
		}

		$table    = Olisec_Installer::table( 'olisec_log' );
		$per_page = max( 1, (int) $args['per_page'] );
		$offset   = max( 0, ( (int) $args['paged'] - 1 ) * $per_page );

		$event    = (string) $args['event'];
		$severity = (string) $args['severity'];
		$user     = (string) $args['user'];
		$ip       = (string) $args['ip'];
		$search   = (string) $args['search'];
		$like     = '%' . $wpdb->esc_like( $search ) . '%';

		// Empty filters are neutralised by the "%s = ''" guards, so the SQL stays static.
		// phpcs:disable WordPress.DB.DirectDatabaseQuery.DirectQuery, WordPress.DB.DirectDatabaseQuery.NoCaching -- Custom table, filtered admin listing.
		$total = (int) $wpdb->get_var(
			$wpdb->prepare(
				"SELECT COUNT(*) FROM %i WHERE ( %s = '' OR event = %s ) AND ( %s = '' OR severity = %s ) AND ( %s = '' OR username = %s ) AND ( %s = '' OR ip = %s ) AND ( %s = '' OR message LIKE %s ) AND created_at >= %d AND created_at <= %d",
				$table,
				$event,
				$event,
				$severity,
				$severity,
				$user,
				$user,
				$ip,
				$ip,
				$search,
				$like,
				$from,
				$to
			)
		);

		if ( 'ASC' === strtoupper( $args['order'] ) ) {
			$items = $wpdb->get_results(
				$wpdb->prepare(
					"SELECT * FROM %i WHERE ( %s = '' OR event = %s ) AND ( %s = '' OR severity = %s ) AND ( %s = '' OR username = %s ) AND ( %s = '' OR ip = %s ) AND ( %s = '' OR message LIKE %s ) AND created_at >= %d AND created_at <= %d ORDER BY created_at ASC, id ASC LIMIT %d OFFSET %d",
					$table,
					$event,
					$event,
					$severity,
					$severity,
					$user,
					$user,
					$ip,
					$ip,
					$search,
					$like,
					$from,
					$to,
					$per_page,
					$offset
				)
			);
		} else {
			$items = $wpdb->get_results(
				$wpdb->prepare(
					"SELECT * FROM %i WHERE ( %s = '' OR event = %s ) AND ( %s = '' OR severity = %s ) AND ( %s = '' OR username = %s ) AND ( %s = '' OR ip = %s ) AND ( %s = '' OR message LIKE %s ) AND created_at >= %d AND created_at <= %d ORDER BY created_at DESC, id DESC LIMIT %d OFFSET %d",
					$table,
					$event,
					$event,
					$severity,
					$severity,
					$user,
					$user,
					$ip,
					$ip,
					$search,
					$like,
					$from,
					$to,
					$per_page,
					$offset
				)
			);
		}
		// phpcs:enable

		return array(
			'items' => (array) $items,
			'total' => $total,
		);
	}

	/**
	 * Deletes entries older than the retention period.
	 *
	 * @return int Rows deleted.
	 */
	public static function purge() {
		global $wpdb;
		$cutoff = time() - (int) Olisec_Settings::get( 'log_retention_days' ) * DAY_IN_SECONDS;
		return (int) $wpdb->query( $wpdb->prepare( 'DELETE FROM %i WHERE created_at < %d', Olisec_Installer::table( 'olisec_log' ), $cutoff ) ); // phpcs:ignore WordPress.DB.DirectDatabaseQuery.DirectQuery, WordPress.DB.DirectDatabaseQuery.NoCaching -- Custom table.
	}

	/**
	 * Successful login (skipped while the second factor is pending).
	 *
	 * @param string  $user_login Login.
	 * @param WP_User $user       User.
	 * @return void
	 */
	public static function on_login( $user_login, $user ) {
		if ( ! $user instanceof WP_User ) {
			return;
		}

		/**
		 * Whether this password login will be followed by a second factor step.
		 *
		 * @param bool    $pending Pending.
		 * @param WP_User $user    User.
		 */
		if ( apply_filters( 'olisec_login_pending_2fa', false, $user ) ) {
			return;
		}

		self::log(
			'login_success',
			/* translators: %s: username. */
			sprintf( __( 'User %s logged in.', 'oli-security' ), $user->user_login ),
			array( 'user' => $user )
		);
	}

	/**
	 * Failed login.
	 *
	 * @param string        $username Username.
	 * @param WP_Error|null $error    Error.
	 * @return void
	 */
	public static function on_login_failed( $username, $error = null ) {
		$code = $error instanceof WP_Error ? $error->get_error_code() : '';
		if ( 'olisec_locked_out' === $code ) {
			return;
		}

		self::log(
			'login_failed',
			/* translators: %s: submitted username. */
			sprintf( __( 'Failed login for "%s".', 'oli-security' ), $username ),
			array(
				'user'     => 0,
				'username' => (string) $username,
				'context'  => array( 'code' => $code ),
			)
		);
	}

	/**
	 * Logout.
	 *
	 * @param int $user_id User ID.
	 * @return void
	 */
	public static function on_logout( $user_id = 0 ) {
		$user = get_userdata( (int) $user_id );
		if ( ! $user ) {
			return;
		}
		/* translators: %s: username. */
		self::log( 'logout', sprintf( __( 'User %s logged out.', 'oli-security' ), $user->user_login ), array( 'user' => $user ) );
	}

	/**
	 * Lockout created.
	 *
	 * @param string $type     ip|user.
	 * @param string $value    Value.
	 * @param int    $duration Seconds.
	 * @param string $reason   Reason.
	 * @return void
	 */
	public static function on_lockout( $type, $value, $duration, $reason ) {
		self::log(
			'lockout',
			'ip' === $type
				/* translators: 1: IP address, 2: duration. */
				? sprintf( __( 'IP address %1$s locked out for %2$s.', 'oli-security' ), $value, human_time_diff( 0, $duration ) )
				/* translators: 1: username, 2: duration. */
				: sprintf( __( 'Username %1$s locked out for %2$s.', 'oli-security' ), $value, human_time_diff( 0, $duration ) ),
			array(
				'user'        => 0,
				'object_type' => $type,
				'object_id'   => $value,
				'context'     => array(
					'duration' => (int) $duration,
					'reason'   => $reason,
				),
			)
		);
	}

	/**
	 * Lockouts released.
	 *
	 * @param int      $count Released.
	 * @param int|null $id    Lockout ID.
	 * @return void
	 */
	public static function on_lockouts_released( $count, $id ) {
		/* translators: %d: number of lockouts. */
		self::log( 'lockout_released', sprintf( _n( '%d lockout released.', '%d lockouts released.', $count, 'oli-security' ), $count ), array( 'context' => array( 'id' => $id ) ) );
	}

	/**
	 * User created.
	 *
	 * @param int $user_id User ID.
	 * @return void
	 */
	public static function on_user_register( $user_id ) {
		$user = get_userdata( $user_id );
		if ( ! $user ) {
			return;
		}
		self::log(
			'user_created',
			/* translators: 1: username, 2: roles. */
			sprintf( __( 'User %1$s created with role(s): %2$s.', 'oli-security' ), $user->user_login, implode( ', ', $user->roles ) ),
			array(
				'object_type' => 'user',
				'object_id'   => (string) $user_id,
				'context'     => array( 'roles' => $user->roles ),
			)
		);
	}

	/**
	 * User deleted.
	 *
	 * @param int          $user_id  User ID.
	 * @param int|null     $reassign Reassign ID.
	 * @param WP_User|null $user     User.
	 * @return void
	 */
	public static function on_delete_user( $user_id, $reassign = null, $user = null ) {
		$login = $user instanceof WP_User ? $user->user_login : (string) $user_id;
		self::log(
			'user_deleted',
			/* translators: %s: username. */
			sprintf( __( 'User %s deleted.', 'oli-security' ), $login ),
			array(
				'object_type' => 'user',
				'object_id'   => (string) $user_id,
			)
		);
	}

	/**
	 * Role set.
	 *
	 * @param int      $user_id   User ID.
	 * @param string   $role      New role.
	 * @param string[] $old_roles Old roles.
	 * @return void
	 */
	public static function on_set_user_role( $user_id, $role, $old_roles = array() ) {
		if ( empty( $old_roles ) || array( $role ) === array_values( (array) $old_roles ) ) {
			return;
		}
		$user = get_userdata( $user_id );
		self::log(
			'user_role_changed',
			/* translators: 1: username, 2: old roles, 3: new role. */
			sprintf( __( 'Role of %1$s changed from %2$s to %3$s.', 'oli-security' ), $user ? $user->user_login : $user_id, implode( ', ', (array) $old_roles ), $role ),
			array(
				'object_type' => 'user',
				'object_id'   => (string) $user_id,
				'context'     => array(
					'old' => array_values( (array) $old_roles ),
					'new' => $role,
				),
			)
		);
	}

	/**
	 * Role added.
	 *
	 * @param int    $user_id User ID.
	 * @param string $role    Role.
	 * @return void
	 */
	public static function on_add_user_role( $user_id, $role ) {
		$user = get_userdata( $user_id );
		self::log(
			'user_role_changed',
			/* translators: 1: role, 2: username. */
			sprintf( __( 'Role %1$s added to %2$s.', 'oli-security' ), $role, $user ? $user->user_login : $user_id ),
			array(
				'object_type' => 'user',
				'object_id'   => (string) $user_id,
				'context'     => array( 'added' => $role ),
			)
		);
	}

	/**
	 * Role removed.
	 *
	 * @param int    $user_id User ID.
	 * @param string $role    Role.
	 * @return void
	 */
	public static function on_remove_user_role( $user_id, $role ) {
		$user = get_userdata( $user_id );
		self::log(
			'user_role_changed',
			/* translators: 1: role, 2: username. */
			sprintf( __( 'Role %1$s removed from %2$s.', 'oli-security' ), $role, $user ? $user->user_login : $user_id ),
			array(
				'object_type' => 'user',
				'object_id'   => (string) $user_id,
				'context'     => array( 'removed' => $role ),
			)
		);
	}

	/**
	 * Plugin activated.
	 *
	 * @param string $plugin Plugin file.
	 * @return void
	 */
	public static function on_activated_plugin( $plugin ) {
		/* translators: %s: plugin file. */
		self::log( 'plugin_activated', sprintf( __( 'Plugin %s activated.', 'oli-security' ), $plugin ), self::object( 'plugin', $plugin ) );
	}

	/**
	 * Plugin deactivated.
	 *
	 * @param string $plugin Plugin file.
	 * @return void
	 */
	public static function on_deactivated_plugin( $plugin ) {
		/* translators: %s: plugin file. */
		self::log( 'plugin_deactivated', sprintf( __( 'Plugin %s deactivated.', 'oli-security' ), $plugin ), self::object( 'plugin', $plugin ) );
	}

	/**
	 * Plugin deleted.
	 *
	 * @param string $plugin  Plugin file.
	 * @param bool   $deleted Success.
	 * @return void
	 */
	public static function on_deleted_plugin( $plugin, $deleted ) {
		// After this plugin's own uninstall, its tables are gone.
		if ( $deleted && plugin_basename( OLISEC_FILE ) !== $plugin ) {
			/* translators: %s: plugin file. */
			self::log( 'plugin_deleted', sprintf( __( 'Plugin %s deleted.', 'oli-security' ), $plugin ), self::object( 'plugin', $plugin ) );
		}
	}

	/**
	 * Theme switched.
	 *
	 * @param string   $new_name  New theme name.
	 * @param WP_Theme $new_theme New theme.
	 * @param WP_Theme $old_theme Old theme.
	 * @return void
	 */
	public static function on_switch_theme( $new_name, $new_theme = null, $old_theme = null ) {
		$old = $old_theme instanceof WP_Theme ? $old_theme->get( 'Name' ) : '';
		/* translators: 1: old theme, 2: new theme. */
		self::log( 'theme_switched', sprintf( __( 'Theme switched from %1$s to %2$s.', 'oli-security' ), $old, $new_name ), self::object( 'theme', $new_theme instanceof WP_Theme ? $new_theme->get_stylesheet() : $new_name ) );
	}

	/**
	 * Theme deleted.
	 *
	 * @param string $stylesheet Stylesheet.
	 * @param bool   $deleted    Success.
	 * @return void
	 */
	public static function on_deleted_theme( $stylesheet, $deleted ) {
		if ( $deleted ) {
			/* translators: %s: theme directory. */
			self::log( 'theme_deleted', sprintf( __( 'Theme %s deleted.', 'oli-security' ), $stylesheet ), self::object( 'theme', $stylesheet ) );
		}
	}

	/**
	 * Installs and updates.
	 *
	 * @param WP_Upgrader          $upgrader   Upgrader.
	 * @param array<string, mixed> $hook_extra Extra data.
	 * @return void
	 */
	public static function on_upgrader_complete( $upgrader, $hook_extra ) {
		$type   = isset( $hook_extra['type'] ) ? (string) $hook_extra['type'] : '';
		$action = isset( $hook_extra['action'] ) ? (string) $hook_extra['action'] : '';

		if ( 'core' === $type ) {
			/* translators: %s: WordPress version. */
			self::log( 'core_updated', sprintf( __( 'WordPress updated to %s.', 'oli-security' ), get_bloginfo( 'version' ) ), self::object( 'core', get_bloginfo( 'version' ) ) );
			return;
		}

		if ( ! in_array( $type, array( 'plugin', 'theme' ), true ) || ! in_array( $action, array( 'install', 'update' ), true ) ) {
			return;
		}

		$items = array();
		if ( 'plugin' === $type ) {
			if ( ! empty( $hook_extra['plugins'] ) ) {
				$items = (array) $hook_extra['plugins'];
			} elseif ( ! empty( $hook_extra['plugin'] ) ) {
				$items = array( $hook_extra['plugin'] );
			} elseif ( $upgrader instanceof Plugin_Upgrader && $upgrader->plugin_info() ) {
				$items = array( $upgrader->plugin_info() );
			}
		} elseif ( ! empty( $hook_extra['themes'] ) ) {
			$items = (array) $hook_extra['themes'];
		} elseif ( ! empty( $hook_extra['theme'] ) ) {
			$items = array( $hook_extra['theme'] );
		} elseif ( $upgrader instanceof Theme_Upgrader && $upgrader->theme_info() ) {
			$items = array( $upgrader->theme_info()->get_stylesheet() );
		}

		$event = $type . '_' . ( 'install' === $action ? 'installed' : 'updated' );
		foreach ( $items as $item ) {
			$item = (string) $item;
			if ( 'plugin' === $type ) {
				$message = 'install' === $action
					/* translators: %s: plugin file. */
					? sprintf( __( 'Plugin %s installed.', 'oli-security' ), $item )
					/* translators: %s: plugin file. */
					: sprintf( __( 'Plugin %s updated.', 'oli-security' ), $item );
			} else {
				$message = 'install' === $action
					/* translators: %s: theme directory. */
					? sprintf( __( 'Theme %s installed.', 'oli-security' ), $item )
					/* translators: %s: theme directory. */
					: sprintf( __( 'Theme %s updated.', 'oli-security' ), $item );
			}
			self::log( $event, $message, self::object( $type, $item ) );
		}
	}

	/**
	 * Plugin settings changed (keys and scalar values only).
	 *
	 * @param mixed $old_value Old value.
	 * @param mixed $new_value New value.
	 * @return void
	 */
	public static function on_settings_updated( $old_value, $new_value ) {
		$old_value = is_array( $old_value ) ? $old_value : array();
		$new_value = is_array( $new_value ) ? $new_value : array();
		$changes   = array();

		foreach ( $new_value as $key => $value ) {
			$before = array_key_exists( $key, $old_value ) ? $old_value[ $key ] : null;
			if ( $before === $value ) {
				continue;
			}
			if ( 'hide_login_slug' === $key ) {
				$old_slug        = is_string( $before ) ? $before : '';
				$new_slug        = is_string( $value ) ? $value : '';
				$changes[ $key ] = array(
					'old' => '' === $old_slug ? '' : Olisec_Hide_Login::mask_slug( $old_slug ),
					'new' => '' === $new_slug ? '' : Olisec_Hide_Login::mask_slug( $new_slug ),
				);
				continue;
			}
			$changes[ $key ] = array(
				'old' => $before,
				'new' => $value,
			);
		}

		if ( ! $changes ) {
			return;
		}

		self::log(
			'settings_changed',
			/* translators: %s: comma separated setting keys. */
			sprintf( __( 'Settings changed: %s.', 'oli-security' ), implode( ', ', array_keys( $changes ) ) ),
			array(
				'object_type' => 'settings',
				'context'     => $changes,
			)
		);
	}

	/**
	 * Helper for object arguments.
	 *
	 * @param string $type Object type.
	 * @param string $id   Object ID.
	 * @return array<string, string>
	 */
	private static function object( $type, $id ) {
		return array(
			'object_type' => $type,
			'object_id'   => (string) $id,
		);
	}
}
