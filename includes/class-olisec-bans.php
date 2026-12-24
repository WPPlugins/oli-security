<?php
/**
 * Permanent IP / CIDR bans (distinct from temporary lockouts).
 *
 * @package OliSecurity
 */

if ( ! defined( 'ABSPATH' ) ) {
	exit;
}

/**
 * Durable ban list. Allowlisted addresses still bypass temporary lockouts only.
 */
class Olisec_Bans {

	const OPTION = 'olisec_permanent_bans';

	const PER_PAGE = 20;

	/**
	 * Transient prefix: brief session grace after a forced self-ban so the warning is visible.
	 */
	const SELF_GRACE_PREFIX = 'olisec_ban_self_grace_';

	/**
	 * Option: recent client IPs of users with manage_options (auto-ban exemption).
	 */
	const ADMIN_IPS_OPTION = 'olisec_admin_client_ips';

	/**
	 * How long a remembered admin IP stays exempt (seconds).
	 */
	const ADMIN_IP_TTL = 30 * DAY_IN_SECONDS;

	/**
	 * Max remembered admin IPs (newest kept).
	 */
	const ADMIN_IP_MAX = 50;

	/**
	 * Registers hooks.
	 *
	 * authenticate runs at 100 so core's username/password check (20) cannot overwrite the refusal.
	 *
	 * @return void
	 */
	public static function init() {
		add_filter( 'authenticate', array( __CLASS__, 'block_authenticate' ), 100, 1 );
		add_filter( 'wp_authenticate_application_password_errors', array( __CLASS__, 'block_application_password' ), 10, 1 );
		add_action( 'login_init', array( __CLASS__, 'gate_login' ), 0 );
		add_action( 'admin_init', array( __CLASS__, 'gate_admin' ), 0 );
		add_action( 'admin_init', array( __CLASS__, 'remember_current_admin_ip' ), 1 );
		add_action( 'init', array( __CLASS__, 'gate_custom_login' ), 1 );
		add_action( 'olisec_lockout', array( __CLASS__, 'maybe_auto_ban' ), 10, 4 );
		add_action( 'olisec_daily_cleanup', array( __CLASS__, 'purge_expired' ) );
		add_action( 'wp_login', array( __CLASS__, 'on_admin_login' ), 20, 2 );
		add_filter( 'attach_session_information', array( __CLASS__, 'attach_client_ip' ), 10, 2 );
	}

	/**
	 * Active bans (newest first). Expired rows are dropped.
	 *
	 * @return array<int, array{value:string,note:string,created_at:int,created_by:int,created_by_label:string,expires_at:?int,source:string}>
	 */
	public static function all() {
		$stored = get_option( self::OPTION, array() );
		if ( ! is_array( $stored ) ) {
			return array();
		}
		$now     = time();
		$out     = array();
		$changed = false;
		foreach ( $stored as $row ) {
			if ( ! is_array( $row ) || empty( $row['value'] ) ) {
				$changed = true;
				continue;
			}
			$value = self::normalize_value( (string) $row['value'] );
			if ( '' === $value ) {
				$changed = true;
				continue;
			}
			$expires = array_key_exists( 'expires_at', $row ) && null !== $row['expires_at'] && '' !== $row['expires_at']
				? (int) $row['expires_at']
				: null;
			if ( null !== $expires && $expires > 0 && $expires <= $now ) {
				$changed = true;
				continue;
			}
			$source = isset( $row['source'] ) ? sanitize_key( (string) $row['source'] ) : 'manual';
			if ( ! in_array( $source, array( 'manual', 'auto', 'cli' ), true ) ) {
				$source = 'manual';
			}
			$out[] = array(
				'value'            => $value,
				'note'             => isset( $row['note'] ) ? (string) $row['note'] : '',
				'created_at'       => isset( $row['created_at'] ) ? (int) $row['created_at'] : 0,
				'created_by'       => isset( $row['created_by'] ) ? (int) $row['created_by'] : 0,
				'created_by_label' => isset( $row['created_by_label'] ) ? (string) $row['created_by_label'] : '',
				'expires_at'       => ( null === $expires || $expires <= 0 ) ? null : $expires,
				'source'           => $source,
			);
		}
		usort(
			$out,
			static function ( $a, $b ) {
				return $b['created_at'] <=> $a['created_at'];
			}
		);
		if ( $changed ) {
			update_option( self::OPTION, $out, false );
		}
		return $out;
	}

	/**
	 * Drops expired bans (cron).
	 *
	 * @return void
	 */
	public static function purge_expired() {
		self::all();
	}

	/**
	 * Number of active bans.
	 *
	 * @return int
	 */
	public static function count() {
		return count( self::all() );
	}

	/**
	 * Paginated list.
	 *
	 * @param int $page Page (1-based).
	 * @return array{items: array, total: int, pages: int, page: int}
	 */
	public static function page( $page = 1 ) {
		$all   = self::all();
		$total = count( $all );
		$pages = max( 1, (int) ceil( $total / self::PER_PAGE ) );
		$page  = max( 1, min( $pages, (int) $page ) );
		$slice = array_slice( $all, ( $page - 1 ) * self::PER_PAGE, self::PER_PAGE );
		return array(
			'items' => $slice,
			'total' => $total,
			'pages' => $pages,
			'page'  => $page,
		);
	}

	/**
	 * Normalises an IP or CIDR for storage and comparison.
	 *
	 * @param string $value Raw value.
	 * @return string Empty when invalid.
	 */
	public static function normalize_value( $value ) {
		$value = trim( (string) $value );
		if ( ! Olisec_IP::is_valid_range( $value ) ) {
			return '';
		}
		$parts = explode( '/', $value, 2 );
		$ip    = Olisec_IP::normalize( $parts[0] );
		if ( '' === $ip ) {
			return '';
		}
		if ( isset( $parts[1] ) ) {
			return $ip . '/' . (int) $parts[1];
		}
		return $ip;
	}

	/**
	 * Whether an IP matches any active ban.
	 *
	 * @param string $ip IP.
	 * @return bool
	 */
	public static function is_banned( $ip ) {
		$ip = Olisec_IP::normalize( $ip );
		if ( '' === $ip ) {
			return false;
		}
		$ranges = array();
		foreach ( self::all() as $row ) {
			$ranges[] = $row['value'];
		}
		return Olisec_IP::in_ranges( $ip, $ranges );
	}

	/**
	 * Adds a ban.
	 *
	 * @param string   $value      IP or CIDR.
	 * @param string   $note       Optional note.
	 * @param bool     $force_self Allow banning the current IP.
	 * @param int|null $user_id    Actor (0 = WP-CLI).
	 * @param array    $args       Optional: expires_at (int|null), source (manual|auto|cli), days (int, 0 = permanent).
	 * @return true|WP_Error
	 */
	public static function add( $value, $note = '', $force_self = false, $user_id = null, $args = array() ) {
		$normalized = self::normalize_value( $value );
		if ( '' === $normalized ) {
			return new WP_Error( 'invalid', __( 'Enter a valid IPv4 or IPv6 address, or a CIDR range.', 'oli-security' ) );
		}

		foreach ( self::all() as $row ) {
			if ( $row['value'] === $normalized ) {
				return new WP_Error( 'duplicate', __( 'This address or range is already on the list.', 'oli-security' ) );
			}
		}

		$current = Olisec_IP::get_client_ip();
		$self    = '' !== $current && Olisec_IP::in_range( $current, $normalized );
		if ( $self && ! $force_self ) {
			return new WP_Error(
				'self_ban',
				sprintf(
					/* translators: %s: current IP address. */
					__( 'This entry includes your current IP address (%s). It was not added. Check “Add anyway” only if you have another way to get back in (WP-CLI or a different network).', 'oli-security' ),
					$current
				),
				array( 'ip' => $current )
			);
		}

		if ( null === $user_id ) {
			$user_id = get_current_user_id();
		}

		$note = sanitize_text_field( (string) $note );
		if ( strlen( $note ) > 200 ) {
			$note = substr( $note, 0, 200 );
		}

		$source = isset( $args['source'] ) ? sanitize_key( (string) $args['source'] ) : ( ( defined( 'WP_CLI' ) && WP_CLI && 0 === (int) $user_id ) ? 'cli' : 'manual' );
		if ( ! in_array( $source, array( 'manual', 'auto', 'cli' ), true ) ) {
			$source = 'manual';
		}

		$label = '';
		if ( $user_id > 0 ) {
			$user  = get_userdata( $user_id );
			$label = $user ? $user->user_login : (string) $user_id;
		} elseif ( 'auto' === $source ) {
			$label = __( 'Auto-ban', 'oli-security' );
		} elseif ( defined( 'WP_CLI' ) && WP_CLI ) {
			$label = 'WP-CLI';
		}

		$expires = null;
		if ( array_key_exists( 'expires_at', $args ) ) {
			$expires = null === $args['expires_at'] || '' === $args['expires_at'] || 0 === (int) $args['expires_at']
				? null
				: (int) $args['expires_at'];
		} elseif ( isset( $args['days'] ) ) {
			$days    = max( 0, (int) $args['days'] );
			$expires = 0 === $days ? null : time() + $days * DAY_IN_SECONDS;
		}

		$rows   = self::all();
		$rows[] = array(
			'value'            => $normalized,
			'note'             => $note,
			'created_at'       => time(),
			'created_by'       => (int) $user_id,
			'created_by_label' => $label,
			'expires_at'       => $expires,
			'source'           => $source,
		);
		update_option( self::OPTION, $rows, false );

		$event = 'auto' === $source ? 'ban_auto_added' : 'ban_added';
		$msg   = 'auto' === $source
			? sprintf(
				/* translators: %s: IP or CIDR. */
				__( 'Automatic ban added: %s', 'oli-security' ),
				$normalized
			)
			: sprintf(
				/* translators: %s: IP or CIDR. */
				__( 'Permanent ban added: %s', 'oli-security' ),
				$normalized
			);

		Olisec_Activity_Log::log(
			$event,
			$msg,
			array(
				'severity' => $self ? 'warning' : 'info',
				'context'  => array(
					'value'      => $normalized,
					'self'       => $self,
					'source'     => $source,
					'expires_at' => $expires,
				),
			)
		);

		if ( $self && $force_self ) {
			self::grant_self_ban_grace();
		}

		return true;
	}

	/**
	 * After an IP lockout, bans the address when enough lockouts fall in the window.
	 *
	 * @param string $type     ip|user.
	 * @param string $value    IP or username.
	 * @param int    $duration Duration in seconds.
	 * @param string $reason   Reason code.
	 * @return void
	 */
	public static function maybe_auto_ban( $type, $value, $duration, $reason ) {
		unset( $duration, $reason );
		if ( 'ip' !== $type || ! Olisec_Settings::get( 'auto_ban_enabled' ) ) {
			return;
		}

		$ip = Olisec_IP::normalize( (string) $value );
		if ( '' === $ip ) {
			return;
		}
		if ( Olisec_Lockout::is_allowlisted( $ip ) ) {
			return;
		}
		if ( self::is_banned( $ip ) ) {
			return;
		}

		if ( self::is_protected_admin_ip( $ip ) ) {
			return;
		}

		$needed = max( 2, min( 20, (int) Olisec_Settings::get( 'auto_ban_lockouts' ) ) );
		$window = max( 1, (int) Olisec_Settings::get( 'auto_ban_window_hours' ) ) * HOUR_IN_SECONDS;
		$count  = self::count_ip_lockouts( $ip, time() - $window );
		if ( $count < $needed ) {
			return;
		}

		$days = max( 0, min( 365, (int) Olisec_Settings::get( 'auto_ban_duration_days' ) ) );
		$note = sprintf(
			/* translators: %d: number of lockouts that triggered the ban. */
			__( 'Automatic: %d lockouts', 'oli-security' ),
			$count
		);
		self::add(
			$ip,
			$note,
			true,
			0,
			array(
				'source' => 'auto',
				'days'   => $days,
			)
		);
	}

	/**
	 * Stores the plugin client IP on new sessions (core's session IP is REMOTE_ADDR only).
	 *
	 * @param array $session Session data.
	 * @param int   $user_id User ID.
	 * @return array
	 */
	public static function attach_client_ip( $session, $user_id ) {
		unset( $user_id );
		if ( ! is_array( $session ) ) {
			$session = array();
		}
		$ip = Olisec_IP::get_client_ip();
		if ( '' !== $ip ) {
			$session['olisec_client_ip'] = $ip;
		}
		return $session;
	}

	/**
	 * Remembers an administrator's client IP after a successful login.
	 *
	 * @param string  $user_login Login.
	 * @param WP_User $user       User.
	 * @return void
	 */
	public static function on_admin_login( $user_login, $user ) {
		unset( $user_login );
		if ( $user instanceof WP_User && user_can( $user, 'manage_options' ) ) {
			self::remember_admin_ip( Olisec_IP::get_client_ip(), (int) $user->ID );
		}
	}

	/**
	 * Refreshes the remembered IP while an administrator browses wp-admin.
	 *
	 * @return void
	 */
	public static function remember_current_admin_ip() {
		// WP-CLI's admin context is not a visit from an administrator's IP.
		if ( Olisec_Plugin::is_cli() || ! is_user_logged_in() || ! current_user_can( 'manage_options' ) ) {
			return;
		}
		self::remember_admin_ip( Olisec_IP::get_client_ip(), get_current_user_id() );
	}

	/**
	 * Records a client IP used by a manage_options user (30-day TTL, capped list).
	 *
	 * @param string $ip      IP.
	 * @param int    $user_id User ID.
	 * @return void
	 */
	public static function remember_admin_ip( $ip, $user_id ) {
		$ip = Olisec_IP::normalize( (string) $ip );
		if ( '' === $ip || (int) $user_id <= 0 ) {
			return;
		}
		$now  = time();
		$rows = get_option( self::ADMIN_IPS_OPTION, array() );
		if ( ! is_array( $rows ) ) {
			$rows = array();
		}
		$kept = array();
		foreach ( $rows as $row ) {
			if ( ! is_array( $row ) || empty( $row['ip'] ) || empty( $row['seen'] ) ) {
				continue;
			}
			if ( (int) $row['seen'] < $now - self::ADMIN_IP_TTL ) {
				continue;
			}
			if ( Olisec_IP::normalize( (string) $row['ip'] ) === $ip ) {
				continue;
			}
			$kept[] = array(
				'ip'      => Olisec_IP::normalize( (string) $row['ip'] ),
				'user_id' => isset( $row['user_id'] ) ? (int) $row['user_id'] : 0,
				'seen'    => (int) $row['seen'],
			);
		}
		$kept[] = array(
			'ip'      => $ip,
			'user_id' => (int) $user_id,
			'seen'    => $now,
		);
		if ( count( $kept ) > self::ADMIN_IP_MAX ) {
			$kept = array_slice( $kept, -self::ADMIN_IP_MAX );
		}
		update_option( self::ADMIN_IPS_OPTION, $kept, false );
	}

	/**
	 * Whether this IP belongs to a remembered or currently signed-in administrator.
	 *
	 * Covers cookieless failed logins from an office NAT the admin recently used.
	 *
	 * @param string $ip IP.
	 * @return bool
	 */
	public static function is_protected_admin_ip( $ip ) {
		$ip = Olisec_IP::normalize( (string) $ip );
		if ( '' === $ip ) {
			return false;
		}

		$current = Olisec_IP::get_client_ip();
		if ( '' !== $current && $current === $ip && is_user_logged_in() && current_user_can( 'manage_options' ) ) {
			return true;
		}

		$now  = time();
		$rows = get_option( self::ADMIN_IPS_OPTION, array() );
		if ( is_array( $rows ) ) {
			foreach ( $rows as $row ) {
				if ( ! is_array( $row ) || empty( $row['ip'] ) || empty( $row['seen'] ) ) {
					continue;
				}
				if ( (int) $row['seen'] < $now - self::ADMIN_IP_TTL ) {
					continue;
				}
				if ( Olisec_IP::normalize( (string) $row['ip'] ) === $ip ) {
					return true;
				}
			}
		}

		if ( ! class_exists( 'WP_Session_Tokens', false ) ) {
			return false;
		}
		$admins = get_users(
			array(
				'capability' => 'manage_options',
				'fields'     => 'ID',
				'number'     => 100,
			)
		);
		foreach ( $admins as $uid ) {
			$sessions = WP_Session_Tokens::get_instance( (int) $uid )->get_all();
			foreach ( $sessions as $session ) {
				if ( ! empty( $session['olisec_client_ip'] ) && Olisec_IP::normalize( (string) $session['olisec_client_ip'] ) === $ip ) {
					return true;
				}
			}
		}
		return false;
	}

	/**
	 * Counts IP lockout rows for an address since a timestamp (exact IP, as lockouts store it).
	 *
	 * @param string $ip    IP.
	 * @param int    $since Unix timestamp.
	 * @return int
	 */
	public static function count_ip_lockouts( $ip, $since ) {
		global $wpdb;
		$ip = Olisec_IP::normalize( $ip );
		if ( '' === $ip ) {
			return 0;
		}
		return (int) $wpdb->get_var( // phpcs:ignore WordPress.DB.DirectDatabaseQuery.DirectQuery, WordPress.DB.DirectDatabaseQuery.NoCaching -- Real-time counter.
			$wpdb->prepare(
				'SELECT COUNT(*) FROM %i WHERE type = %s AND value = %s AND created_at >= %d',
				Olisec_Installer::table( 'olisec_lockouts' ),
				'ip',
				$ip,
				(int) $since
			)
		);
	}

	/**
	 * Grants a short grace for the current session so an admin who just self-banned can see the rescue notice.
	 *
	 * @param int|null $user_id User ID (defaults to current).
	 * @return void
	 */
	public static function grant_self_ban_grace( $user_id = null ) {
		if ( null === $user_id ) {
			$user_id = get_current_user_id();
		}
		$user_id = (int) $user_id;
		$token   = function_exists( 'wp_get_session_token' ) ? (string) wp_get_session_token() : '';
		if ( $user_id <= 0 || '' === $token ) {
			return;
		}
		set_transient( self::SELF_GRACE_PREFIX . $user_id . '_' . hash( 'sha256', $token ), 1, 2 * MINUTE_IN_SECONDS );
	}

	/**
	 * Whether the current session has an active self-ban grace period.
	 *
	 * @return bool
	 */
	public static function has_self_ban_grace() {
		$user_id = get_current_user_id();
		$token   = function_exists( 'wp_get_session_token' ) ? (string) wp_get_session_token() : '';
		return $user_id > 0 && '' !== $token && (bool) get_transient( self::SELF_GRACE_PREFIX . $user_id . '_' . hash( 'sha256', $token ) );
	}

	/**
	 * Removes a ban by normalised value.
	 *
	 * @param string $value IP or CIDR.
	 * @return true|WP_Error
	 */
	public static function remove( $value ) {
		$normalized = self::normalize_value( $value );
		if ( '' === $normalized ) {
			return new WP_Error( 'invalid', __( 'Enter a valid IPv4 or IPv6 address, or a CIDR range.', 'oli-security' ) );
		}
		$before = self::all();
		$after  = array();
		$found  = false;
		foreach ( $before as $row ) {
			if ( $row['value'] === $normalized ) {
				$found = true;
				continue;
			}
			$after[] = $row;
		}
		if ( ! $found ) {
			return new WP_Error( 'missing', __( 'This address or range is not on the list.', 'oli-security' ) );
		}
		update_option( self::OPTION, $after, false );
		Olisec_Activity_Log::log(
			'ban_removed',
			sprintf(
				/* translators: %s: IP or CIDR. */
				__( 'Permanent ban removed: %s', 'oli-security' ),
				$normalized
			),
			array( 'context' => array( 'value' => $normalized ) )
		);
		return true;
	}

	/**
	 * Blocks authentication for banned IPs (after core credential checks).
	 *
	 * @param mixed $user User or error so far.
	 * @return mixed
	 */
	public static function block_authenticate( $user ) {
		$ip = Olisec_IP::get_client_ip();
		if ( '' !== $ip && self::is_banned( $ip ) ) {
			return new WP_Error( 'olisec_banned', __( 'Access denied.', 'oli-security' ), array( 'status' => 403 ) );
		}
		return $user;
	}

	/**
	 * Blocks application-password authentication for banned IPs.
	 *
	 * @param WP_Error $error Errors so far.
	 * @return WP_Error
	 */
	public static function block_application_password( $error ) {
		if ( ! $error instanceof WP_Error ) {
			$error = new WP_Error();
		}
		$ip = Olisec_IP::get_client_ip();
		if ( '' !== $ip && self::is_banned( $ip ) ) {
			$error->add( 'olisec_banned', __( 'Access denied.', 'oli-security' ), array( 'status' => 403 ) );
		}
		return $error;
	}

	/**
	 * 403 on wp-login.php for banned IPs.
	 *
	 * @return void
	 */
	public static function gate_login() {
		self::maybe_forbid();
	}

	/**
	 * 403 on wp-admin for banned IPs (not public admin-ajax).
	 *
	 * @return void
	 */
	public static function gate_admin() {
		if ( wp_doing_ajax() || Olisec_Plugin::is_cli() ) {
			return;
		}
		self::maybe_forbid();
	}

	/**
	 * 403 on the custom login URL for banned IPs.
	 *
	 * @return void
	 */
	public static function gate_custom_login() {
		if ( class_exists( 'Olisec_Hide_Login', false ) && Olisec_Hide_Login::is_custom_login_request() ) {
			self::maybe_forbid();
		}
	}

	/**
	 * Sends 403 when the client IP is banned.
	 *
	 * @return void
	 * @throws WPDieException When the test suite is loaded.
	 */
	private static function maybe_forbid() {
		$ip = Olisec_IP::get_client_ip();
		if ( '' === $ip || ! self::is_banned( $ip ) ) {
			return;
		}
		if ( self::has_self_ban_grace() ) {
			return;
		}
		status_header( 403 );
		nocache_headers();
		$message = __( 'Access denied.', 'oli-security' );
		if ( class_exists( 'WPDieException', false ) ) {
			throw new WPDieException( esc_html( $message ), 403 );
		}
		wp_die( esc_html( $message ), '', array( 'response' => 403 ) );
	}
}
