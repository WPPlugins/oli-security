<?php
/**
 * Settings storage, defaults, sanitising and constant/filter overrides.
 *
 * @package OliSecurity
 */

if ( ! defined( 'ABSPATH' ) ) {
	exit;
}

/**
 * Settings registry.
 *
 * Every setting `foo_bar` can be forced with the constant `OLISEC_FOO_BAR` and filtered
 * with `olisec_setting_foo_bar`. The whole array can be filtered with `olisec_settings`.
 */
class Olisec_Settings {

	const OPTION = 'olisec_settings';

	/**
	 * Inherited ranges that are wider than the current limit. Allowlist entries here are
	 * kept and not applied. Trusted proxies here stay active and are marked for review.
	 */
	const RANGE_REVIEW_OPTION = 'olisec_range_review';

	/**
	 * Whether the current write comes from replace_stored().
	 *
	 * @var bool
	 */
	private static $trusted_write = false;

	/**
	 * Results of re-authentication checks for this request, keyed by the change set.
	 *
	 * WordPress sanitises a missing option twice (update_option, then add_option).
	 * The same change must reuse its first result, so a one-time two-factor code is
	 * not accepted and then refused. A different change in the same request is checked
	 * on its own.
	 *
	 * @var array<string, array<string, mixed>>
	 */
	private static $reauth_memo = array();

	/**
	 * Shared hosts dropped from a host list in this sanitization.
	 *
	 * @var string[]
	 */
	private static $rejected_hosts = array();

	/**
	 * Alert-recipient lines that are not email addresses.
	 *
	 * @var string[]
	 */
	private static $rejected_emails = array();

	/**
	 * IP or CIDR entries refused because they are too wide, private or whole networks.
	 *
	 * @var array<int, array{key: string, entry: string, problem: string}>
	 */
	private static $rejected_ranges = array();

	/**
	 * When true, the next sanitise keeps a range the dashboard would refuse.
	 * Only WP-CLI --force sets this, and the caller logs that use.
	 *
	 * @var bool
	 */
	private static $force_wide_ranges = false;

	/**
	 * One allowlist entry this request is allowed to turn back on. Re-authentication
	 * still applies. Empty unless an administrator confirmed that entry.
	 *
	 * @var string
	 */
	private static $confirm_range = '';

	/**
	 * Invalid REST allowlist routes dropped in this sanitization.
	 *
	 * @var string[]
	 */
	private static $rejected_routes = array();

	/**
	 * Whether hide-login fields were rejected this request (keep previous values).
	 *
	 * @var bool
	 */
	private static $hide_login_rejected = false;

	/**
	 * Domains (and their subdomains) that serve files uploaded by anyone: listing one as a
	 * trusted update server would trust every account on it.
	 */
	const SHARED_HOSTS = array( 'github.com', 'githubusercontent.com', 'github.io', 'bitbucket.org', 'bitbucket.io', 'gitlab.com', 'gitlab.io' );

	/**
	 * Settings schema.
	 *
		 * Types: bool, int, enum, text, string_list, roles, ip_list, email_list, host_list, score_map, route_list.
	 *
	 * @return array<string, array<string, mixed>>
	 */
	public static function schema() {
		return array(
			// Two-factor.
			// Guarded: no constant or filter can turn it off (see Olisec_Plugin::two_factor_state()).
			'tfa_enabled'               => array(
				'tab'     => 'twofa',
				'type'    => 'bool',
				'default' => true,
				'guarded' => true,
			),
			'tfa_enforced_roles'        => array(
				'tab'     => 'twofa',
				'type'    => 'roles',
				'default' => array(),
			),
			'tfa_grace_days'            => array(
				'tab'     => 'twofa',
				'type'    => 'int',
				'default' => 7,
				'min'     => 0,
				'max'     => 90,
			),
			'tfa_email_enabled'         => array(
				'tab'     => 'twofa',
				'type'    => 'bool',
				'default' => false,
			),
			'tfa_remember_enabled'      => array(
				'tab'     => 'twofa',
				'type'    => 'bool',
				'default' => true,
			),
			'tfa_remember_days'         => array(
				'tab'     => 'twofa',
				'type'    => 'int',
				'default' => 30,
				'min'     => 1,
				'max'     => 365,
			),
			'tfa_api_policy'            => array(
				'tab'     => 'twofa',
				'type'    => 'enum',
				'default' => 'app_passwords',
				'choices' => array( 'app_passwords', 'block_xmlrpc' ),
			),
			'app_passwords_enabled'     => array(
				'tab'     => 'twofa',
				'type'    => 'bool',
				'default' => true,
			),

			// Login security — custom login URL.
			'hide_login_enabled'        => array(
				'tab'     => 'login',
				'type'    => 'bool',
				'default' => false,
			),
			'hide_login_slug'           => array(
				'tab'     => 'login',
				'type'    => 'text',
				'default' => '',
			),
			// Passwords.
			'password_policy_enabled'   => array(
				'tab'     => 'passwords',
				'type'    => 'bool',
				'default' => true,
			),
			'password_min_scores'       => array(
				'tab'     => 'passwords',
				'type'    => 'score_map',
				'default' => array(
					'administrator' => 3,
					'editor'        => 3,
					'author'        => 2,
					'contributor'   => 2,
					'subscriber'    => 2,
				),
			),
			'password_hibp_enabled'     => array(
				'tab'     => 'passwords',
				'type'    => 'bool',
				'default' => false,
			),

			// Login security.
			'lockout_enabled'           => array(
				'tab'     => 'login',
				'type'    => 'bool',
				'default' => true,
			),
			'lockout_ip_threshold'      => array(
				'tab'     => 'login',
				'type'    => 'int',
				'default' => 5,
				'min'     => 1,
				'max'     => 1000,
			),
			'lockout_user_threshold'    => array(
				'tab'     => 'login',
				'type'    => 'int',
				'default' => 10,
				'min'     => 1,
				'max'     => 1000,
			),
			'lockout_window'            => array(
				'tab'     => 'login',
				'type'    => 'int',
				'default' => 15,
				'min'     => 1,
				'max'     => 1440,
			),
			'lockout_duration'          => array(
				'tab'     => 'login',
				'type'    => 'int',
				'default' => 15,
				'min'     => 1,
				'max'     => 10080,
			),
			'lockout_progressive'       => array(
				'tab'     => 'login',
				'type'    => 'bool',
				'default' => true,
			),
			'lockout_max_duration'      => array(
				'tab'     => 'login',
				'type'    => 'int',
				'default' => 1440,
				'min'     => 1,
				'max'     => 43200,
			),
			'lockout_user_max_duration' => array(
				'tab'     => 'login',
				'type'    => 'int',
				'default' => 60,
				'min'     => 1,
				'max'     => 1440,
			),
			'lockout_allowlist'         => array(
				'tab'     => 'login',
				'type'    => 'ip_list',
				'default' => array(),
			),
			'lockout_block_admin'       => array(
				'tab'     => 'login',
				'type'    => 'bool',
				'default' => false,
			),
			'lockout_notify'            => array(
				'tab'     => 'login',
				'type'    => 'bool',
				'default' => false,
			),
			'auto_ban_enabled'          => array(
				'tab'     => 'login',
				'type'    => 'bool',
				'default' => false,
			),
			'auto_ban_lockouts'         => array(
				'tab'     => 'login',
				'type'    => 'int',
				'default' => 3,
				'min'     => 2,
				'max'     => 20,
			),
			'auto_ban_window_hours'     => array(
				'tab'     => 'login',
				'type'    => 'int',
				'default' => 24,
				'min'     => 1,
				'max'     => 168,
			),
			'auto_ban_duration_days'    => array(
				'tab'     => 'login',
				'type'    => 'int',
				'default' => 7,
				'min'     => 0,
				'max'     => 365,
			),
			'generic_login_errors'      => array(
				'tab'     => 'login',
				'type'    => 'bool',
				'default' => true,
			),
			'ip_source'                 => array(
				'tab'     => 'login',
				'type'    => 'enum',
				'default' => 'remote_addr',
				'choices' => array( 'remote_addr', 'x_forwarded_for', 'cf_connecting_ip', 'x_real_ip' ),
			),
			'trusted_proxies'           => array(
				'tab'     => 'login',
				'type'    => 'ip_list',
				'default' => array(),
			),

			// File change detection.
			'scan_enabled'              => array(
				'tab'     => 'files',
				'type'    => 'bool',
				'default' => true,
			),
			'scan_frequency'            => array(
				'tab'     => 'files',
				'type'    => 'enum',
				'default' => 'daily',
				'choices' => array( 'twicedaily', 'daily', 'weekly' ),
			),
			'scan_core'                 => array(
				'tab'     => 'files',
				'type'    => 'bool',
				'default' => true,
			),
			'scan_plugins'              => array(
				'tab'     => 'files',
				'type'    => 'bool',
				'default' => true,
			),
			'scan_themes'               => array(
				'tab'     => 'files',
				'type'    => 'bool',
				'default' => true,
			),
			'scan_mu_plugins'           => array(
				'tab'     => 'files',
				'type'    => 'bool',
				'default' => true,
			),
			'scan_config'               => array(
				'tab'     => 'files',
				'type'    => 'bool',
				'default' => true,
			),
			'scan_dropins'              => array(
				'tab'     => 'files',
				'type'    => 'bool',
				'default' => true,
			),
			'scan_uploads'              => array(
				'tab'     => 'files',
				'type'    => 'bool',
				'default' => true,
			),
			'scan_core_checksums'       => array(
				'tab'     => 'files',
				'type'    => 'bool',
				'default' => false,
			),
			'scan_excludes'             => array(
				'tab'     => 'files',
				'type'    => 'string_list',
				'default' => array(
					'wp-content/cache',
					'wp-content/upgrade',
					'wp-content/upgrade-temp-backup',
					'wp-content/backup*',
					'**/node_modules',
					'**/.git',
				),
			),
			'scan_auto_accept_installs' => array(
				'tab'     => 'files',
				'type'    => 'bool',
				'default' => false,
			),
			'scan_replaced_alert'       => array(
				'tab'     => 'files',
				'type'    => 'bool',
				'default' => true,
			),
			'scan_trusted_update_hosts' => array(
				'tab'     => 'files',
				'type'    => 'host_list',
				'default' => array(),
			),
			'scan_alert_mode'           => array(
				'tab'     => 'files',
				'type'    => 'enum',
				'default' => 'admin',
				'choices' => array( 'none', 'admin', 'custom' ),
			),
			'scan_recipients'           => array(
				'tab'     => 'files',
				'type'    => 'email_list',
				'default' => array(),
			),

			// Activity log.
			'log_enabled'               => array(
				'tab'     => 'log',
				'type'    => 'bool',
				'default' => true,
			),
			'log_retention_days'        => array(
				'tab'     => 'log',
				'type'    => 'int',
				'default' => 90,
				'min'     => 1,
				'max'     => 3650,
			),

			// Hardening.
			// Choices strongest first so `later` marks a move toward "off" as weaker.
			'harden_xmlrpc_mode'        => array(
				'tab'     => 'hardening',
				'type'    => 'enum',
				'default' => 'off',
				'choices' => array( 'full', 'limited', 'off' ),
			),
			'harden_rest_users'         => array(
				'tab'     => 'hardening',
				'type'    => 'bool',
				'default' => true,
			),
			'harden_rest_logged_in'     => array(
				'tab'     => 'hardening',
				'type'    => 'bool',
				'default' => false,
			),
			'harden_rest_allowlist'     => array(
				'tab'     => 'hardening',
				'type'    => 'route_list',
				'default' => array(
					'/oembed/1.0',
					'/contact-form-7/v1',
					'/wpforms/v1',
					'/gf/v2',
					'/ninja-forms',
					'/wc/store',
					'/wc/store/v1',
				),
			),
			'harden_author_enum'        => array(
				'tab'     => 'hardening',
				'type'    => 'bool',
				'default' => true,
			),
			'harden_file_edit'          => array(
				'tab'     => 'hardening',
				'type'    => 'bool',
				'default' => false,
			),
			'harden_hide_version'       => array(
				'tab'     => 'hardening',
				'type'    => 'bool',
				'default' => false,
			),

			// Security headers (all off by default).
			'headers_hsts'              => array(
				'tab'     => 'headers',
				'type'    => 'bool',
				'default' => false,
			),
			'headers_hsts_max_age'      => array(
				'tab'     => 'headers',
				'type'    => 'enum',
				'default' => '300',
				'choices' => array( '31536000', '300' ),
			),
			'headers_hsts_subdomains'   => array(
				'tab'     => 'headers',
				'type'    => 'bool',
				'default' => false,
			),
			'headers_hsts_preload'      => array(
				'tab'     => 'headers',
				'type'    => 'bool',
				'default' => false,
			),
			'headers_xcto'              => array(
				'tab'     => 'headers',
				'type'    => 'bool',
				'default' => false,
			),
			'headers_xfo'               => array(
				'tab'     => 'headers',
				'type'    => 'bool',
				'default' => false,
			),
			'headers_xfo_value'         => array(
				'tab'     => 'headers',
				'type'    => 'enum',
				'default' => 'SAMEORIGIN',
				'choices' => array( 'DENY', 'SAMEORIGIN' ),
			),
			'headers_referrer'          => array(
				'tab'     => 'headers',
				'type'    => 'bool',
				'default' => false,
			),
			'headers_referrer_value'    => array(
				'tab'     => 'headers',
				'type'    => 'enum',
				'default' => 'strict-origin-when-cross-origin',
				'choices' => array(
					'no-referrer',
					'strict-origin',
					'strict-origin-when-cross-origin',
					'same-origin',
				),
			),
			'headers_permissions'       => array(
				'tab'     => 'headers',
				'type'    => 'bool',
				'default' => false,
			),
			'headers_permissions_value' => array(
				'tab'     => 'headers',
				'type'    => 'text',
				'default' => 'camera=(), microphone=(), geolocation=(), payment=()',
			),
			'headers_csp_report_only'   => array(
				'tab'     => 'headers',
				'type'    => 'bool',
				'default' => false,
			),
			'headers_csp_allowlist'     => array(
				'tab'     => 'headers',
				'type'    => 'string_list',
				'default' => array(),
			),
			'headers_csp_report'        => array(
				'tab'     => 'headers',
				'type'    => 'bool',
				'default' => false,
			),

			// Media metadata stripping (off by default; never blocks uploads).
			'meta_strip_images'         => array(
				'tab'     => 'metadata',
				'type'    => 'bool',
				'default' => false,
			),
			'meta_strip_office'         => array(
				'tab'     => 'metadata',
				'type'    => 'bool',
				'default' => false,
			),
			'meta_strip_mime_excludes'  => array(
				'tab'     => 'metadata',
				'type'    => 'string_list',
				'default' => array(),
			),
			'meta_strip_backup_days'    => array(
				'tab'     => 'metadata',
				'type'    => 'int',
				'default' => 30,
				'min'     => 1,
				'max'     => 365,
			),
		);
	}

	/**
	 * Default values.
	 *
	 * @return array<string, mixed>
	 */
	public static function defaults() {
		return wp_list_pluck( self::schema(), 'default' );
	}

	/**
	 * Name of the constant that can force a setting.
	 *
	 * @param string $key Setting key.
	 * @return string
	 */
	public static function constant_name( $key ) {
		return 'OLISEC_' . strtoupper( $key );
	}

	/**
	 * Whether a setting is forced by a constant.
	 *
	 * @param string $key Setting key.
	 * @return bool
	 */
	public static function is_locked( $key ) {
		return ! self::is_guarded( $key ) && defined( self::constant_name( $key ) );
	}

	/**
	 * Whether a setting can only change through the settings screen (no constant, no filter).
	 *
	 * @param string $key Setting key.
	 * @return bool
	 */
	public static function is_guarded( $key ) {
		$schema = self::schema();
		return ! empty( $schema[ $key ]['guarded'] );
	}

	/**
	 * Stored values merged with defaults (without constants or filters).
	 *
	 * @return array<string, mixed>
	 */
	public static function stored() {
		$stored = get_option( self::OPTION, array() );
		if ( ! is_array( $stored ) ) {
			$stored = array();
		}
		return array_merge( self::defaults(), array_intersect_key( $stored, self::schema() ) );
	}

	/**
	 * Effective settings after constants and filters.
	 *
	 * @return array<string, mixed>
	 */
	public static function all() {
		$values = array();
		foreach ( array_keys( self::schema() ) as $key ) {
			$values[ $key ] = self::get( $key );
		}

		/**
		 * Filters all effective settings.
		 *
		 * @param array $values Settings.
		 */
		$filtered = (array) apply_filters( 'olisec_settings', $values );
		foreach ( array_keys( $values ) as $key ) {
			if ( self::is_guarded( $key ) ) {
				$filtered[ $key ] = $values[ $key ];
			}
		}
		return $filtered;
	}

	/**
	 * Returns one effective setting.
	 *
	 * @param string $key Setting key.
	 * @return mixed
	 */
	public static function get( $key ) {
		$schema = self::schema();
		if ( ! isset( $schema[ $key ] ) ) {
			return null;
		}

		if ( self::is_locked( $key ) ) {
			$value = self::sanitize_value( $key, constant( self::constant_name( $key ) ) );
		} else {
			$stored = self::stored();
			$value  = $stored[ $key ];
		}

		if ( self::is_guarded( $key ) ) {
			return $value;
		}

		/**
		 * Filters one effective setting. The dynamic part is the setting key.
		 *
		 * @param mixed $value Setting value.
		 */
		return apply_filters( "olisec_setting_{$key}", $value );
	}

	/**
	 * Updates stored settings (constants still win when reading).
	 *
	 * @param array<string, mixed> $values Partial settings.
	 * @return bool
	 */
	public static function update( array $values ) {
		$stored = self::stored();
		foreach ( $values as $key => $value ) {
			if ( array_key_exists( $key, $stored ) ) {
				$stored[ $key ] = self::sanitize_value( $key, $value );
			}
		}
		return self::replace_stored( $stored );
	}

	/**
	 * Saves the whole settings array from code (installer migrations, WP-CLI, tests).
	 *
	 * Writes through this API are trusted: only update_option() calls from elsewhere (the
	 * options.php form, other plugins) go through re-authentication for the few changes
	 * that require it.
	 *
	 * @param array<string, mixed> $stored Settings.
	 * @return bool
	 */
	public static function replace_stored( array $stored ) {
		self::$trusted_write = true;
		try {
			return update_option( self::OPTION, $stored );
		} finally {
			self::$trusted_write = false;
		}
	}

	/**
	 * Setting keys that require re-authentication before they are saved.
	 *
	 * Only an actual change is listed: two-factor turned off, a role removed from
	 * mandatory two-factor, a longer grace period, login limiting or automatic bans
	 * turned off, the custom login URL turned off, XML-RPC moved toward enabled, the
	 * client IP source moved from REMOTE_ADDR to a proxy header, an allowlist entry
	 * added or widened, or a trusted proxy added or widened. Removing an entry does
	 * not. Adding a trusted proxy asks for confirmation whichever IP source is in use.
	 *
	 * @param array<string, mixed> $before Stored settings.
	 * @param array<string, mixed> $after  Settings about to be saved.
	 * @return string[] Setting keys.
	 */
	public static function reauth_changes( array $before, array $after ) {
		$keys = array();

		if ( ! empty( $before['tfa_enabled'] ) && empty( $after['tfa_enabled'] ) ) {
			$keys[] = 'tfa_enabled';
		}

		$old_roles = isset( $before['tfa_enforced_roles'] ) ? array_map( 'strval', (array) $before['tfa_enforced_roles'] ) : array();
		$new_roles = isset( $after['tfa_enforced_roles'] ) ? array_map( 'strval', (array) $after['tfa_enforced_roles'] ) : array();
		if ( array_diff( $old_roles, $new_roles ) ) {
			$keys[] = 'tfa_enforced_roles';
		}

		if ( isset( $before['tfa_grace_days'], $after['tfa_grace_days'] ) && (int) $after['tfa_grace_days'] > (int) $before['tfa_grace_days'] ) {
			$keys[] = 'tfa_grace_days';
		}

		if ( ! empty( $before['lockout_enabled'] ) && empty( $after['lockout_enabled'] ) ) {
			$keys[] = 'lockout_enabled';
		}

		if ( ! empty( $before['auto_ban_enabled'] ) && empty( $after['auto_ban_enabled'] ) ) {
			$keys[] = 'auto_ban_enabled';
		}

		if ( ! empty( $before['hide_login_enabled'] ) && empty( $after['hide_login_enabled'] ) ) {
			$keys[] = 'hide_login_enabled';
		}

		$rank    = array(
			'full'    => 0,
			'limited' => 1,
			'off'     => 2,
		);
		$old_xml = isset( $before['harden_xmlrpc_mode'] ) ? (string) $before['harden_xmlrpc_mode'] : 'off';
		$new_xml = isset( $after['harden_xmlrpc_mode'] ) ? (string) $after['harden_xmlrpc_mode'] : 'off';
		if ( isset( $rank[ $old_xml ], $rank[ $new_xml ] ) && $rank[ $new_xml ] > $rank[ $old_xml ] ) {
			$keys[] = 'harden_xmlrpc_mode';
		}

		$old_ip = isset( $before['ip_source'] ) ? (string) $before['ip_source'] : 'remote_addr';
		$new_ip = isset( $after['ip_source'] ) ? (string) $after['ip_source'] : 'remote_addr';
		if ( 'remote_addr' === $old_ip && 'remote_addr' !== $new_ip ) {
			$keys[] = 'ip_source';
		}

		if ( self::ip_list_weakened( $before, $after, 'lockout_allowlist' ) ) {
			$keys[] = 'lockout_allowlist';
		}

		if ( self::ip_list_weakened( $before, $after, 'trusted_proxies' ) ) {
			$keys[] = 'trusted_proxies';
		}

		if ( empty( $before['app_passwords_enabled'] ) && ! empty( $after['app_passwords_enabled'] ) ) {
			$keys[] = 'app_passwords_enabled';
		}

		foreach ( array( 'lockout_ip_threshold', 'lockout_user_threshold' ) as $threshold ) {
			if ( isset( $before[ $threshold ], $after[ $threshold ] ) && (int) $after[ $threshold ] > (int) $before[ $threshold ] ) {
				$keys[] = $threshold;
			}
		}

		foreach ( array( 'lockout_duration', 'lockout_max_duration', 'lockout_user_max_duration' ) as $duration ) {
			if ( isset( $before[ $duration ], $after[ $duration ] ) && (int) $after[ $duration ] < (int) $before[ $duration ] ) {
				$keys[] = $duration;
			}
		}

		if ( self::ban_duration_weakened( $before, $after ) ) {
			$keys[] = 'auto_ban_duration_days';
		}

		if ( ! empty( $before['scan_enabled'] ) && empty( $after['scan_enabled'] ) ) {
			$keys[] = 'scan_enabled';
		}

		$old_alert = isset( $before['scan_alert_mode'] ) ? (string) $before['scan_alert_mode'] : 'admin';
		$new_alert = isset( $after['scan_alert_mode'] ) ? (string) $after['scan_alert_mode'] : 'admin';
		if ( 'none' !== $old_alert && 'none' === $new_alert ) {
			$keys[] = 'scan_alert_mode';
		}

		if ( ! empty( $before['scan_replaced_alert'] ) && empty( $after['scan_replaced_alert'] ) ) {
			$keys[] = 'scan_replaced_alert';
		}

		if ( empty( $before['scan_auto_accept_installs'] ) && ! empty( $after['scan_auto_accept_installs'] ) ) {
			$keys[] = 'scan_auto_accept_installs';
		}

		return $keys;
	}

	/**
	 * Whether the automatic-ban duration now expires sooner.
	 *
	 * Zero means the ban never expires, so moving to 0 strengthens protection and
	 * leaving 0 for a positive number weakens it.
	 *
	 * @param array<string, mixed> $before Stored settings.
	 * @param array<string, mixed> $after  Settings about to be saved.
	 * @return bool
	 */
	private static function ban_duration_weakened( array $before, array $after ) {
		if ( ! isset( $before['auto_ban_duration_days'], $after['auto_ban_duration_days'] ) ) {
			return false;
		}
		$old = (int) $before['auto_ban_duration_days'];
		$new = (int) $after['auto_ban_duration_days'];
		$old = 0 === $old ? PHP_INT_MAX : $old;
		$new = 0 === $new ? PHP_INT_MAX : $new;
		return $new < $old;
	}

	/**
	 * Whether the new list adds an entry or replaces one with a wider range.
	 *
	 * An entry that is already present, or that sits entirely inside an entry that
	 * was already stored, is not a weakening. Deleting an entry is not either.
	 *
	 * @param array<string, mixed> $before Stored settings.
	 * @param array<string, mixed> $after  Settings about to be saved.
	 * @param string               $key    lockout_allowlist or trusted_proxies.
	 * @return bool
	 */
	private static function ip_list_weakened( array $before, array $after, $key ) {
		$old = isset( $before[ $key ] ) ? (array) $before[ $key ] : array();
		$new = isset( $after[ $key ] ) ? (array) $after[ $key ] : array();
		foreach ( $new as $entry ) {
			$entry   = (string) $entry;
			$covered = false;
			foreach ( $old as $previous ) {
				$previous = (string) $previous;
				if ( 0 === strcasecmp( $previous, $entry ) || Olisec_IP::range_covers( $previous, $entry ) ) {
					$covered = true;
					break;
				}
			}
			if ( ! $covered ) {
				return true;
			}
		}
		return false;
	}

	/**
	 * Adds one IP or CIDR to an allowlist or the trusted-proxy list.
	 *
	 * @param string $key    lockout_allowlist or trusted_proxies.
	 * @param string $cidr   IP or CIDR.
	 * @param bool   $force  Keep a range the dashboard would refuse. This method writes the forced add to the activity log.
	 * @param string $source cli or admin. Empty picks WP-CLI when that constant is set, otherwise admin.
	 * @return true|WP_Error
	 */
	public static function save_ip_entry( $key, $cidr, $force = false, $source = '' ) {
		if ( ! in_array( $key, array( 'lockout_allowlist', 'trusted_proxies' ), true ) ) {
			return new WP_Error( 'olisec_range_key', __( 'That list does not accept IP addresses.', 'oli-security' ) );
		}
		$cidr    = trim( sanitize_text_field( (string) $cidr ) );
		$problem = Olisec_IP::range_problem( $cidr, $key );
		if ( 'invalid' === $problem || ( '' !== $problem && ! $force ) ) {
			return new WP_Error( 'olisec_range_refused', self::range_error_message( $key, $cidr, '' === $problem ? 'invalid' : $problem ) );
		}
		if ( '' !== $problem ) {
			self::$force_wide_ranges = true;
		}
		$list   = (array) self::get( $key );
		$list[] = $cidr;
		self::update( array( $key => $list ) );
		self::$force_wide_ranges = false;
		$saved                   = false;
		foreach ( (array) self::get( $key ) as $item ) {
			if ( 0 === strcasecmp( (string) $item, $cidr ) ) {
				$saved = true;
				break;
			}
		}
		if ( ! $saved ) {
			return new WP_Error( 'olisec_range_refused', self::range_error_message( $key, $cidr, '' === $problem ? 'invalid' : $problem ) );
		}
		if ( '' !== $problem ) {
			self::set_range_mark( $key, $cidr, 'forced', $problem );
		} else {
			self::forget_range_mark( $key, $cidr );
		}
		if ( '' !== $problem ) {
			self::log_forced_range( 'add', $key, $cidr, $source, $problem );
		}
		return true;
	}

	/**
	 * Inherited ranges for one list, or both lists.
	 *
	 * @param string $key lockout_allowlist, trusted_proxies, or empty for both.
	 * @return array<int, array{entry: string, problem: string, status: string}>|array<string, array<int, array{entry: string, problem: string, status: string}>>
	 */
	public static function range_review( $key = '' ) {
		$stored = get_option( self::RANGE_REVIEW_OPTION, array() );
		if ( ! is_array( $stored ) ) {
			$stored = array();
		}
		$clean = array(
			'lockout_allowlist' => array(),
			'trusted_proxies'   => array(),
		);
		foreach ( array_keys( $clean ) as $name ) {
			if ( empty( $stored[ $name ] ) || ! is_array( $stored[ $name ] ) ) {
				continue;
			}
			foreach ( $stored[ $name ] as $row ) {
				if ( ! is_array( $row ) || empty( $row['entry'] ) ) {
					continue;
				}
				$status = isset( $row['status'] ) ? (string) $row['status'] : '';
				if ( ! in_array( $status, array( 'disabled', 'review', 'confirmed', 'forced' ), true ) ) {
					continue;
				}
				$clean[ $name ][] = array(
					'entry'   => (string) $row['entry'],
					'problem' => isset( $row['problem'] ) ? (string) $row['problem'] : '',
					'status'  => $status,
				);
			}
		}
		if ( '' !== $key ) {
			return isset( $clean[ $key ] ) ? $clean[ $key ] : array();
		}
		return $clean;
	}

	/**
	 * Replaces the inherited-range store.
	 *
	 * @param array<string, array<int, array{entry: string, problem: string, status: string}>> $review Review rows.
	 * @return void
	 */
	public static function replace_range_review( array $review ) {
		update_option( self::RANGE_REVIEW_OPTION, $review, false );
	}

	/**
	 * Drops the mark for one entry and leaves the active list alone.
	 *
	 * @param string $key   lockout_allowlist or trusted_proxies.
	 * @param string $entry IP or CIDR.
	 * @return void
	 */
	public static function forget_range_mark( $key, $entry ) {
		$review = self::range_review();
		if ( ! isset( $review[ $key ] ) ) {
			return;
		}
		$review[ $key ] = self::review_without( $review[ $key ], $entry );
		self::replace_range_review( $review );
	}

	/**
	 * Keeps one wide entry and records why it is still allowed.
	 *
	 * @param string $key     lockout_allowlist or trusted_proxies.
	 * @param string $entry   IP or CIDR.
	 * @param string $status  confirmed or forced.
	 * @param string $problem wide, private or whole.
	 * @return void
	 */
	private static function set_range_mark( $key, $entry, $status, $problem ) {
		$review = self::range_review();
		if ( ! isset( $review[ $key ] ) ) {
			return;
		}
		$review[ $key ]   = self::review_without( $review[ $key ], $entry );
		$review[ $key ][] = array(
			'entry'   => $entry,
			'problem' => $problem,
			'status'  => $status,
		);
		self::replace_range_review( $review );
	}

	/**
	 * Removes an inherited entry. This is the only way to drop one, apart from confirming
	 * a disabled allowlist entry back on. No re-authentication. Removing a forced entry
	 * is written to the activity log.
	 *
	 * @param string $key    lockout_allowlist or trusted_proxies.
	 * @param string $entry  IP or CIDR.
	 * @param string $source cli or admin. Empty picks WP-CLI when that constant is set, otherwise admin.
	 * @return void
	 */
	public static function remove_range_review( $key, $entry, $source = '' ) {
		$entry  = trim( sanitize_text_field( (string) $entry ) );
		$status = '';
		if ( isset( self::range_review()[ $key ] ) ) {
			foreach ( self::range_review( $key ) as $row ) {
				if ( 0 === strcasecmp( $row['entry'], $entry ) ) {
					$status = $row['status'];
					break;
				}
			}
		}
		self::forget_range_mark( $key, $entry );
		$list = array();
		foreach ( (array) self::get( $key ) as $item ) {
			if ( 0 !== strcasecmp( (string) $item, $entry ) ) {
				$list[] = $item;
			}
		}
		self::update( array( $key => $list ) );
		if ( 'forced' === $status ) {
			self::log_forced_range( 'remove', $key, $entry, $source, '' );
		}
	}

	/**
	 * Writes one forced add or remove to the activity log.
	 *
	 * The row stores who (the current user, or WP-CLI when nobody is logged in),
	 * when (created_at and the message), the source and the CIDR.
	 *
	 * @param string $action  add or remove.
	 * @param string $key     lockout_allowlist or trusted_proxies.
	 * @param string $entry   IP or CIDR.
	 * @param string $source  cli or admin, or empty to detect it.
	 * @param string $problem wide, private, whole, or empty.
	 * @return void
	 */
	private static function log_forced_range( $action, $key, $entry, $source, $problem ) {
		$source = self::range_actor_source( $source );
		$user   = wp_get_current_user();
		$known  = $user instanceof WP_User && $user->exists();
		$who    = $known ? $user->user_login : ( 'cli' === $source ? 'WP-CLI' : 'unknown' );
		$when   = gmdate( 'Y-m-d H:i:s' ) . ' UTC';
		if ( 'remove' === $action ) {
			$message = sprintf(
				/* translators: 1: IP or CIDR, 2: setting key, 3: username, 4: cli or admin, 5: UTC time. */
				__( 'Forced range %1$s was removed from %2$s by %3$s via %4$s at %5$s.', 'oli-security' ),
				$entry,
				$key,
				$who,
				$source,
				$when
			);
			$event = 'ip_range_forced_removed';
		} else {
			$message = sprintf(
				/* translators: 1: IP or CIDR, 2: setting key, 3: username, 4: cli or admin, 5: UTC time. */
				__( 'Forced range %1$s was added to %2$s by %3$s via %4$s at %5$s.', 'oli-security' ),
				$entry,
				$key,
				$who,
				$source,
				$when
			);
			$event = 'ip_range_forced';
		}
		Olisec_Activity_Log::log(
			$event,
			$message,
			array(
				'severity' => 'warning',
				'user'     => $known ? $user : 0,
				'context'  => array(
					'action'  => 'remove' === $action ? 'remove' : 'add',
					'entry'   => $entry,
					'setting' => $key,
					'source'  => $source,
					'actor'   => $who,
					'when'    => $when,
					'problem' => $problem,
				),
			)
		);
	}

	/**
	 * cli or admin for a forced range change.
	 *
	 * @param string $source Requested source.
	 * @return string
	 */
	private static function range_actor_source( $source ) {
		$source = sanitize_key( (string) $source );
		if ( in_array( $source, array( 'cli', 'admin' ), true ) ) {
			return $source;
		}
		if ( defined( 'WP_CLI' ) && WP_CLI ) {
			return 'cli';
		}
		return 'admin';
	}

	/**
	 * Turns a disabled allowlist entry back on after the logged-in administrator confirms.
	 *
	 * @param string $entry IP or CIDR.
	 * @return true|WP_Error
	 */
	public static function confirm_disabled_range( $entry ) {
		$entry   = trim( sanitize_text_field( (string) $entry ) );
		$found   = false;
		$problem = '';
		foreach ( self::range_review( 'lockout_allowlist' ) as $row ) {
			if ( 'disabled' === $row['status'] && 0 === strcasecmp( $row['entry'], $entry ) ) {
				$found   = true;
				$problem = $row['problem'];
				break;
			}
		}
		if ( ! $found ) {
			return new WP_Error( 'olisec_range_review', __( 'That allowlist entry is not waiting for confirmation.', 'oli-security' ) );
		}
		if ( ! is_user_logged_in() || ! current_user_can( Olisec_Admin::capability() ) ) {
			return new WP_Error( 'olisec_forbidden', __( 'You are not allowed to change these security settings.', 'oli-security' ) );
		}

		self::$confirm_range         = strtolower( $entry );
		$_REQUEST['_wpnonce']        = wp_create_nonce( 'olisec_settings-options' );
		$stored                      = self::stored();
		$list                        = isset( $stored['lockout_allowlist'] ) ? (array) $stored['lockout_allowlist'] : array();
		$list[]                      = $entry;
		$stored['lockout_allowlist'] = $list;
		update_option( self::OPTION, $stored );
		self::$confirm_range = '';

		foreach ( (array) self::get( 'lockout_allowlist' ) as $item ) {
			if ( 0 === strcasecmp( (string) $item, $entry ) ) {
				self::set_range_mark( 'lockout_allowlist', $entry, 'confirmed', $problem );
				return true;
			}
		}
		return new WP_Error( 'olisec_reauth_required', __( 'The allowlist entry was not turned back on.', 'oli-security' ) );
	}

	/**
	 * Review rows other than one entry.
	 *
	 * @param array<int, array{entry: string, problem: string, status: string}> $rows  Rows.
	 * @param string                                                            $entry IP or CIDR.
	 * @return array<int, array{entry: string, problem: string, status: string}>
	 */
	private static function review_without( array $rows, $entry ) {
		$kept = array();
		foreach ( $rows as $row ) {
			if ( 0 !== strcasecmp( $row['entry'], $entry ) ) {
				$kept[] = $row;
			}
		}
		return $kept;
	}

	/**
	 * Whether this entry is an inherited mark of the given status.
	 *
	 * @param string $key    Setting key.
	 * @param string $entry  IP or CIDR.
	 * @param string $status disabled or review.
	 * @return bool
	 */
	private static function range_marked( $key, $entry, $status ) {
		foreach ( self::range_review( $key ) as $row ) {
			if ( $row['status'] === $status && 0 === strcasecmp( $row['entry'], $entry ) ) {
				return true;
			}
		}
		return false;
	}

	/**
	 * Whether a wide entry was already accepted and must survive a later save.
	 *
	 * @param string $key   Setting key.
	 * @param string $entry IP or CIDR.
	 * @return bool
	 */
	private static function range_is_kept( $key, $entry ) {
		$statuses = 'trusted_proxies' === $key
			? array( 'review', 'confirmed', 'forced' )
			: array( 'confirmed', 'forced' );
		foreach ( $statuses as $status ) {
			if ( self::range_marked( $key, $entry, $status ) ) {
				return true;
			}
		}
		return false;
	}

	/**
	 * Error shown when an IP list entry is refused.
	 *
	 * @param string $key     Setting key.
	 * @param string $entry   IP or CIDR.
	 * @param string $problem wide, private, whole or invalid.
	 * @return string
	 */
	public static function range_error_message( $key, $entry, $problem ) {
		if ( 'trusted_proxies' === $key ) {
			return sprintf(
				/* translators: %s: IP address or CIDR range. */
				__( 'The trusted proxy entry %s was not saved. Use a prefix of /12 or narrower for IPv4 and /32 or narrower for IPv6.', 'oli-security' ),
				$entry
			);
		}
		if ( 'private' === $problem ) {
			return sprintf(
				/* translators: %s: IP address or CIDR range. */
				__( 'The allowlist entry %s was not saved. Private, loopback and carrier-grade NAT ranges are refused. A single address is still accepted.', 'oli-security' ),
				$entry
			);
		}
		if ( 'whole' === $problem ) {
			return sprintf(
				/* translators: %s: IP address or CIDR range. */
				__( 'The allowlist entry %s was not saved. 0.0.0.0/0, ::/0 and other whole networks are refused.', 'oli-security' ),
				$entry
			);
		}
		if ( 'invalid' === $problem ) {
			return sprintf(
				/* translators: %s: submitted text. */
				__( 'The entry %s is not an IP address or a CIDR range.', 'oli-security' ),
				$entry
			);
		}
		return sprintf(
			/* translators: %s: IP address or CIDR range. */
			__( 'The allowlist entry %s was not saved. Use a public prefix of /24 or narrower for IPv4 and /48 or narrower for IPv6.', 'oli-security' ),
			$entry
		);
	}

	/**
	 * Keeps a confirmed security change only when the logged-in user re-authenticated
	 * (current password or a two-factor code). WP-CLI, cron, requests with no logged-in
	 * user and replace_stored() are trusted and skip the check.
	 *
	 * @param array<string, mixed> $before Stored settings.
	 * @param array<string, mixed> $after  Settings about to be saved.
	 * @return array<string, mixed>
	 */
	private static function guard_reauth( array $before, array $after ) {
		if ( self::$trusted_write || ( defined( 'WP_CLI' ) && WP_CLI ) || wp_doing_cron() || ! is_user_logged_in() ) {
			return $after;
		}
		$key = self::reauth_memo_key( $before, $after );
		if ( isset( self::$reauth_memo[ $key ] ) ) {
			return self::$reauth_memo[ $key ];
		}

		$keys = array_values(
			array_filter(
				self::reauth_changes( $before, $after ),
				static function ( $key ) {
					return ! self::is_locked( $key );
				}
			)
		);
		if ( ! $keys ) {
			self::$reauth_memo[ $key ] = $after;
			return $after;
		}

		$actor = wp_get_current_user();
		if ( ! $actor->exists() || ! current_user_can( Olisec_Admin::capability() ) ) {
			return self::remember_reauth( $key, self::refuse_reauth( $before, $after, $keys, new WP_Error( 'olisec_forbidden', __( 'You are not allowed to change these security settings.', 'oli-security' ) ) ) );
		}

		if ( ! self::settings_nonce_ok() ) {
			return self::remember_reauth( $key, self::refuse_reauth( $before, $after, $keys, new WP_Error( 'olisec_reauth_nonce', __( 'The security check expired. Reload the page and try again.', 'oli-security' ) ) ) );
		}

		$result = Olisec_Two_Factor_Profile::confirm_password_or_code( $actor );
		if ( true !== $result ) {
			return self::remember_reauth( $key, self::refuse_reauth( $before, $after, $keys, $result ) );
		}

		$ip = Olisec_IP::truncate( Olisec_IP::get_client_ip() );
		Olisec_Activity_Log::log(
			'weakening',
			sprintf(
				/* translators: 1: username, 2: setting keys, 3: truncated IP address. */
				__( 'Confirmed security change by %1$s: %2$s (IP %3$s).', 'oli-security' ),
				$actor->user_login,
				implode( ', ', $keys ),
				'' !== $ip ? $ip : '-'
			),
			array(
				'severity' => 'warning',
				'ip'       => $ip,
				'context'  => array(
					'settings' => $keys,
					'user'     => $actor->user_login,
				),
			)
		);
		self::mail_weakening( $actor, $keys, $ip );
		return self::remember_reauth( $key, $after );
	}

	/**
	 * Stable key for one before/after pair. The same change sanitised twice shares a
	 * result; a different change does not.
	 *
	 * @param array<string, mixed> $before Stored settings.
	 * @param array<string, mixed> $after  Settings about to be saved.
	 * @return string
	 */
	private static function reauth_memo_key( array $before, array $after ) {
		$names = array_unique( array_merge( array_keys( $before ), array_keys( $after ) ) );
		sort( $names );
		$changed = array();
		foreach ( $names as $name ) {
			$left  = array_key_exists( $name, $before ) ? $before[ $name ] : null;
			$right = array_key_exists( $name, $after ) ? $after[ $name ] : null;
			if ( wp_json_encode( $left ) !== wp_json_encode( $right ) ) {
				$changed[ $name ] = array( $left, $right );
			}
		}
		return md5( (string) wp_json_encode( $changed ) );
	}

	/**
	 * Keeps the settings this change set already accepted or refused.
	 *
	 * @param string               $key      Change-set key.
	 * @param array<string, mixed> $settings Settings.
	 * @return array<string, mixed>
	 */
	private static function remember_reauth( $key, array $settings ) {
		self::$reauth_memo[ $key ] = $settings;
		return $settings;
	}

	/**
	 * Whether the settings form nonce is present and valid.
	 *
	 * @return bool
	 */
	private static function settings_nonce_ok() {
		$nonce = '';
		if ( isset( $_REQUEST['_wpnonce'] ) ) { // phpcs:ignore WordPress.Security.NonceVerification.Recommended -- This is the verification.
			$nonce = sanitize_text_field( wp_unslash( $_REQUEST['_wpnonce'] ) );
		}
		return false !== wp_verify_nonce( $nonce, 'olisec_settings-options' );
	}

	/**
	 * Restores the previous values and records the refusal. The password is never logged.
	 *
	 * @param array<string, mixed> $before Stored settings.
	 * @param array<string, mixed> $after  Candidate settings.
	 * @param string[]             $keys   Keys that required confirmation.
	 * @param WP_Error             $error  Why confirmation failed.
	 * @return array<string, mixed>
	 */
	private static function refuse_reauth( array $before, array $after, array $keys, WP_Error $error ) {
		foreach ( $keys as $key ) {
			if ( array_key_exists( $key, $before ) ) {
				$after[ $key ] = $before[ $key ];
			}
		}

		if ( function_exists( 'add_settings_error' ) ) {
			add_settings_error(
				self::OPTION,
				in_array( 'tfa_enabled', $keys, true ) ? 'olisec_tfa_off_refused' : 'olisec_reauth_required',
				sprintf(
					/* translators: 1: confirmation error, 2: setting keys. */
					__( '%1$s These settings were not changed: %2$s.', 'oli-security' ),
					$error->get_error_message(),
					implode( ', ', $keys )
				)
			);
		}

		if ( is_user_logged_in() ) {
			set_transient( 'olisec_reauth_prompt_' . get_current_user_id(), '1', 10 * MINUTE_IN_SECONDS );
		}

		Olisec_Activity_Log::log(
			'weakening_refused',
			sprintf(
				/* translators: %s: setting keys. */
				__( 'A security change was refused: %s.', 'oli-security' ),
				implode( ', ', $keys )
			),
			array(
				'severity' => 'warning',
				'ip'       => Olisec_IP::truncate( Olisec_IP::get_client_ip() ),
				'context'  => array( 'settings' => $keys ),
			)
		);
		return $after;
	}

	/**
	 * Emails the alert recipients after a confirmed security change is applied.
	 *
	 * @param WP_User  $actor User who confirmed the change.
	 * @param string[] $keys  Setting keys.
	 * @param string   $ip    Truncated IP address.
	 * @return void
	 */
	private static function mail_weakening( WP_User $actor, array $keys, $ip ) {
		$recipients = Olisec_File_Scanner::alert_recipients();
		if ( ! $recipients ) {
			return;
		}

		$site  = wp_specialchars_decode( (string) get_option( 'blogname' ), ENT_QUOTES );
		$lines = array(
			sprintf(
				/* translators: %s: site URL. */
				__( 'A confirmed security change was saved on %s.', 'oli-security' ),
				home_url( '/' )
			),
			'',
			sprintf(
				/* translators: %s: username. */
				__( 'Logged-in user: %s', 'oli-security' ),
				$actor->user_login
			),
			sprintf(
				/* translators: %s: setting keys. */
				__( 'Settings: %s', 'oli-security' ),
				implode( ', ', $keys )
			),
			sprintf(
				/* translators: %s: truncated IP address. */
				__( 'IP address (truncated): %s', 'oli-security' ),
				'' !== $ip ? $ip : '-'
			),
			sprintf(
				/* translators: %s: date and time. */
				__( 'Date: %s', 'oli-security' ),
				wp_date( 'Y-m-d H:i:s T' )
			),
			'',
			admin_url( 'options-general.php?page=oli-security&tab=log' ),
		);

		wp_mail(
			$recipients,
			sprintf(
				/* translators: %s: site name. */
				__( '[%s] Security settings were changed', 'oli-security' ),
				$site
			),
			implode( "\n", $lines )
		);
	}

	/**
	 * Clears per-request state (tests run many requests in one process).
	 *
	 * @return void
	 */
	public static function reset_request_state() {
		self::$trusted_write     = false;
		self::$force_wide_ranges = false;
		self::$confirm_range     = '';
		self::$rejected_ranges   = array();
		self::$rejected_emails   = array();
		self::$reauth_memo       = array();
	}

	/**
	 * Sanitize callback for the Settings API. Only the keys of the submitted tab change.
	 *
	 * @param mixed $input Raw input.
	 * @return array<string, mixed>
	 */
	public static function sanitize_input( $input ) {
		$current = self::stored();
		if ( ! is_array( $input ) ) {
			return $current;
		}

		$before                    = $current;
		self::$rejected_hosts      = array();
		self::$rejected_routes     = array();
		self::$rejected_ranges     = array();
		self::$rejected_emails     = array();
		self::$hide_login_rejected = false;

		// A full or partial settings array (update_option() from code, or a form without a tab).
		if ( ! isset( $input['_tab'] ) ) {
			foreach ( self::schema() as $key => $def ) {
				if ( array_key_exists( $key, $input ) ) {
					$current[ $key ] = self::sanitize_value( $key, $input[ $key ] );
				}
			}
			self::report_rejected_hosts();
			self::report_rejected_routes();
			self::report_rejected_ranges();
			self::report_rejected_emails();
			return self::guard_reauth( $before, $current );
		}

		$tab = sanitize_key( $input['_tab'] );
		foreach ( self::schema() as $key => $def ) {
			if ( $def['tab'] !== $tab || self::is_locked( $key ) ) {
				continue;
			}
			if ( 'bool' === $def['type'] ) {
				$current[ $key ] = ! empty( $input[ $key ] );
				continue;
			}
			if ( 'roles' === $def['type'] && ! isset( $input[ $key ] ) ) {
				$current[ $key ] = array();
				continue;
			}
			if ( 'score_map' === $def['type'] && ! isset( $input[ $key ] ) ) {
				continue;
			}
			if ( array_key_exists( $key, $input ) ) {
				$current[ $key ] = self::sanitize_value( $key, $input[ $key ] );
			}
		}

		if ( 'login' === $tab ) {
			$current = self::sanitize_hide_login( $before, $current, $input );
		}
		if ( 'files' === $tab ) {
			$current = self::sanitize_scan_alerts( $before, $current );
		}

		self::report_rejected_hosts();
		self::report_rejected_routes();
		self::report_rejected_ranges();
		self::report_rejected_emails();
		return self::guard_reauth( $before, $current );
	}

	/**
	 * A custom alert list must contain an address. It is not replaced with the
	 * administration email when it is empty.
	 *
	 * @param array<string, mixed> $before  Previous stored settings.
	 * @param array<string, mixed> $current Candidate settings.
	 * @return array<string, mixed>
	 */
	private static function sanitize_scan_alerts( array $before, array $current ) {
		if ( 'custom' !== ( isset( $current['scan_alert_mode'] ) ? (string) $current['scan_alert_mode'] : '' ) ) {
			return $current;
		}
		$list = isset( $current['scan_recipients'] ) ? array_filter( (array) $current['scan_recipients'] ) : array();
		if ( $list ) {
			return $current;
		}
		if ( function_exists( 'add_settings_error' ) ) {
			add_settings_error(
				self::OPTION,
				'olisec_scan_recipients_empty',
				__( 'Enter at least one email address, or choose not to send email. An empty list is not replaced with the site administration email.', 'oli-security' )
			);
		}
		$current['scan_alert_mode'] = isset( $before['scan_alert_mode'] ) ? $before['scan_alert_mode'] : 'admin';
		$current['scan_recipients'] = isset( $before['scan_recipients'] ) ? $before['scan_recipients'] : array();
		return $current;
	}

	/**
	 * Validates custom-login fields: refuses activation/slug change without confirmation
	 * or when the slug is invalid; keeps the previous state on failure.
	 *
	 * @param array<string, mixed> $before Previous stored settings.
	 * @param array<string, mixed> $current Candidate settings.
	 * @param array<string, mixed> $input   Raw input.
	 * @return array<string, mixed>
	 */
	private static function sanitize_hide_login( array $before, array $current, array $input ) { // phpcs:ignore Generic.CodeAnalysis.UnusedFunctionParameter.FoundAfterLastUsed -- Signature kept for call-site clarity; raw confirm is read from $_POST.
		unset( $input );
		// A disabled control is not submitted. Plain permalinks and the emergency
		// constant disable the fields, so a missing checkbox must not turn the feature off.
		if ( Olisec_Hide_Login::disabled_by_constant() || ! Olisec_Hide_Login::permalinks_ok() ) {
			$current['hide_login_enabled'] = ! empty( $before['hide_login_enabled'] );
			$current['hide_login_slug']    = isset( $before['hide_login_slug'] ) ? (string) $before['hide_login_slug'] : '';
			return $current;
		}

		$was_on   = ! empty( $before['hide_login_enabled'] );
		$want_on  = ! empty( $current['hide_login_enabled'] );
		$old_slug = isset( $before['hide_login_slug'] ) ? (string) $before['hide_login_slug'] : '';
		$new_slug = isset( $current['hide_login_slug'] ) ? trim( (string) $current['hide_login_slug'] ) : '';

		// Turning off needs no slug confirmation. Re-authentication is applied afterwards.
		if ( $was_on && ! $want_on ) {
			$current['hide_login_slug'] = $old_slug;
			return $current;
		}

		if ( ! $want_on && '' === $new_slug ) {
			$current['hide_login_enabled'] = false;
			$current['hide_login_slug']    = '';
			return $current;
		}

		$slug_changing = $was_on && $want_on && $old_slug !== $new_slug;
		$activating    = ! $was_on && $want_on;
		// A save that omits the confirmation checkbox must not turn the address off
		// or replace the slug. Confirmation is required only to switch it on or to
		// change the slug. Switching it off is the enable checkbox, then re-authentication.

		if ( $activating || $slug_changing ) {
			if ( ! Olisec_Hide_Login::permalinks_ok() ) {
				self::hide_login_error( 'plain_permalinks', __( 'A custom login URL cannot be enabled while permalinks are set to Plain.', 'oli-security' ) );
				$current['hide_login_enabled'] = $before['hide_login_enabled'];
				$current['hide_login_slug']    = $old_slug;
				return $current;
			}

			// phpcs:ignore WordPress.Security.NonceVerification.Missing -- Settings API already verified the nonce.
			$confirmed = ! empty( $_POST['olisec_hide_login_confirm'] );
			if ( ! $confirmed ) {
				self::hide_login_error( 'confirm_required', __( 'Confirm that you have copied the new URL before enabling or changing it.', 'oli-security' ) );
				$current['hide_login_enabled'] = $before['hide_login_enabled'];
				$current['hide_login_slug']    = $old_slug;
				return $current;
			}

			$check = Olisec_Hide_Login::validate_slug( $new_slug );
			if ( is_wp_error( $check ) ) {
				self::hide_login_error( $check->get_error_code(), $check->get_error_message() );
				$current['hide_login_enabled'] = $before['hide_login_enabled'];
				$current['hide_login_slug']    = $old_slug;
				return $current;
			}
		} elseif ( $want_on && '' === $new_slug ) {
			self::hide_login_error( 'slug_required', __( 'Enter a login slug before enabling the custom login URL.', 'oli-security' ) );
			$current['hide_login_enabled'] = $before['hide_login_enabled'];
			$current['hide_login_slug']    = $old_slug;
			return $current;
		} elseif ( $want_on && $new_slug === $old_slug ) {
			// Still active, slug unchanged: keep as-is.
			$current['hide_login_slug'] = $old_slug;
		}

		$current['hide_login_slug'] = $new_slug;
		return $current;
	}

	/**
	 * Adds a settings error for hide-login validation and marks the field for focus.
	 *
	 * @param string $code    Error code.
	 * @param string $message Message.
	 * @return void
	 */
	private static function hide_login_error( $code, $message ) {
		self::$hide_login_rejected = true;
		if ( function_exists( 'add_settings_error' ) ) {
			add_settings_error( self::OPTION, 'olisec_hide_login_' . $code, $message );
		}
		set_transient( 'olisec_hide_login_focus_' . get_current_user_id(), 'slug_required' === $code || 'confirm_required' === $code ? ( 'confirm_required' === $code ? 'olisec-hide_login_confirm' : 'olisec-hide_login_slug' ) : 'olisec-hide_login_slug', MINUTE_IN_SECONDS );
	}

	/**
	 * Settings error for an IP range the dashboard refuses.
	 *
	 * @return void
	 */
	private static function report_rejected_ranges() {
		if ( ! self::$rejected_ranges || ! function_exists( 'add_settings_error' ) ) {
			return;
		}
		foreach ( self::$rejected_ranges as $row ) {
			add_settings_error(
				self::OPTION,
				'olisec_range_refused',
				self::range_error_message( $row['key'], $row['entry'], $row['problem'] )
			);
		}
	}

	/**
	 * Settings error for an alert recipient that is not an email address.
	 *
	 * @return void
	 */
	private static function report_rejected_emails() {
		if ( ! self::$rejected_emails || ! function_exists( 'add_settings_error' ) ) {
			return;
		}
		foreach ( array_unique( self::$rejected_emails ) as $line ) {
			add_settings_error(
				self::OPTION,
				'olisec_scan_recipient_invalid',
				sprintf(
					/* translators: %s: the rejected line. */
					__( 'This alert recipient is not a valid email address and was not saved: %s', 'oli-security' ),
					esc_html( $line )
				)
			);
		}
	}

	/**
	 * Settings error for shared hosts dropped from a host list.
	 *
	 * @return void
	 */
	private static function report_rejected_hosts() {
		if ( ! self::$rejected_hosts || ! function_exists( 'add_settings_error' ) ) {
			return;
		}
		add_settings_error(
			self::OPTION,
			'olisec_shared_host_refused',
			sprintf(
				/* translators: %s: host names. */
				__( 'These hosts serve files uploaded by anyone and cannot be trusted update servers: %s.', 'oli-security' ),
				implode( ', ', array_unique( self::$rejected_hosts ) )
			)
		);
	}

	/**
	 * Settings error for invalid REST allowlist routes.
	 *
	 * @return void
	 */
	private static function report_rejected_routes() {
		if ( ! self::$rejected_routes || ! function_exists( 'add_settings_error' ) ) {
			return;
		}
		foreach ( array_unique( self::$rejected_routes ) as $route ) {
			add_settings_error(
				self::OPTION,
				'olisec_rest_allowlist_invalid',
				sprintf(
					/* translators: %s: invalid route. */
					__( 'Invalid allowlist route: %s', 'oli-security' ),
					$route
				)
			);
		}
	}

	/**
	 * Whether a host serves files uploaded by anyone (see SHARED_HOSTS).
	 *
	 * @param string $host Lowercase host name.
	 * @return bool
	 */
	public static function is_shared_host( $host ) {
		foreach ( self::SHARED_HOSTS as $domain ) {
			if ( $host === $domain || substr( $host, -strlen( '.' . $domain ) ) === '.' . $domain ) {
				return true;
			}
		}
		return false;
	}

	/**
	 * Sanitises a single value according to the schema.
	 *
	 * @param string $key   Setting key.
	 * @param mixed  $value Raw value.
	 * @return mixed
	 */
	public static function sanitize_value( $key, $value ) {
		$schema = self::schema();
		if ( ! isset( $schema[ $key ] ) ) {
			return null;
		}
		$def = $schema[ $key ];

		switch ( $def['type'] ) {
			case 'bool':
				return (bool) $value;

			case 'int':
				$value = is_numeric( $value ) ? (int) $value : (int) $def['default'];
				return max( (int) $def['min'], min( (int) $def['max'], $value ) );

			case 'enum':
				$raw = is_string( $value ) || is_numeric( $value ) ? trim( (string) $value ) : '';
				return in_array( $raw, $def['choices'], true ) ? $raw : $def['default'];

			case 'text':
				$text = is_string( $value ) || is_numeric( $value ) ? sanitize_text_field( (string) $value ) : (string) $def['default'];
				if ( 'hide_login_slug' === $key ) {
					// Do not lowercase: uppercase input must be refused by validate_slug (§2.3).
					return substr( trim( $text ), 0, 50 );
				}
				return substr( $text, 0, 1000 );

			case 'roles':
				$roles = array();
				foreach ( self::to_list( $value ) as $role ) {
					$role = sanitize_key( $role );
					if ( '' !== $role ) {
						$roles[] = $role;
					}
				}
				return array_values( array_unique( $roles ) );

			case 'ip_list':
				$ips = array();
				foreach ( self::to_list( $value ) as $entry ) {
					$entry = trim( sanitize_text_field( $entry ) );
					if ( ! Olisec_IP::is_valid_range( $entry ) ) {
						continue;
					}
					$problem = Olisec_IP::range_problem( $entry, $key );
					$confirm = '' !== self::$confirm_range && 0 === strcasecmp( self::$confirm_range, $entry );
					$kept    = self::range_is_kept( $key, $entry );
					if ( self::range_marked( $key, $entry, 'disabled' ) && ! self::$force_wide_ranges && ! $confirm ) {
						continue;
					}
					if ( '' !== $problem && ! self::$force_wide_ranges && ! $confirm && ! $kept ) {
						self::$rejected_ranges[] = array(
							'key'     => $key,
							'entry'   => $entry,
							'problem' => $problem,
						);
						continue;
					}
					$ips[] = $entry;
				}
				$keep_status = 'trusted_proxies' === $key
					? array( 'review', 'confirmed', 'forced' )
					: array( 'confirmed', 'forced' );
				foreach ( self::range_review( $key ) as $row ) {
					if ( ! in_array( $row['status'], $keep_status, true ) ) {
						continue;
					}
					$already = false;
					foreach ( $ips as $kept_entry ) {
						if ( 0 === strcasecmp( $kept_entry, $row['entry'] ) ) {
							$already = true;
							break;
						}
					}
					if ( ! $already ) {
						$ips[] = $row['entry'];
					}
				}
				return array_values( array_unique( $ips ) );

			case 'email_list':
				$emails = array();
				foreach ( self::to_list( $value ) as $entry ) {
					$entry = trim( $entry );
					if ( '' === $entry ) {
						continue;
					}
					// is_email() rejects the line as written. sanitize_email() would turn
					// "Bcc: ev@il.com" into "Bccev@il.com" and keep it.
					if ( ! is_email( $entry ) ) {
						self::$rejected_emails[] = $entry;
						continue;
					}
					$emails[] = $entry;
				}
				return array_values( array_unique( $emails ) );

			case 'host_list':
				$hosts = array();
				foreach ( self::to_list( $value ) as $entry ) {
					$entry = strtolower( trim( sanitize_text_field( $entry ) ) );
					if ( false !== strpos( $entry, '/' ) ) {
						$host  = wp_parse_url( false !== strpos( $entry, '://' ) ? $entry : 'https://' . $entry, PHP_URL_HOST );
						$entry = is_string( $host ) ? $host : '';
					}
					if ( self::is_host_name( $entry ) && self::is_shared_host( $entry ) ) {
						self::$rejected_hosts[] = $entry;
					} elseif ( self::is_host_name( $entry ) ) {
						$hosts[] = $entry;
					}
				}
				return array_values( array_unique( $hosts ) );

			case 'string_list':
				$items = array();
				foreach ( self::to_list( $value ) as $entry ) {
					$entry = trim( sanitize_text_field( $entry ) );
					if ( '' !== $entry ) {
						$items[] = $entry;
					}
				}
				return array_values( array_unique( $items ) );

			case 'score_map':
				$scores = array();
				if ( ! is_array( $value ) ) {
					return (array) $def['default'];
				}
				foreach ( $value as $role => $score ) {
					$role = sanitize_key( (string) $role );
					if ( '' === $role ) {
						continue;
					}
					$scores[ $role ] = max( 0, min( 4, (int) $score ) );
				}
				return $scores ? $scores : (array) $def['default'];

			case 'route_list':
				$routes = array();
				foreach ( self::to_list( $value ) as $entry ) {
					$raw = trim( (string) $entry );
					if ( '' === $raw || '#' === $raw[0] ) {
						continue;
					}
					$entry = sanitize_text_field( $raw );
					if ( '' === $entry || false !== strpos( $entry, ' ' ) || false !== strpos( $entry, '*' ) || preg_match( '#^https?://#i', $entry ) || '/' !== $entry[0] ) {
						self::$rejected_routes[] = $raw;
						continue;
					}
					$routes[] = $entry;
				}
				return array_values( array_unique( $routes ) );
		}

		return null;
	}

	/**
	 * Whether a value is a fully qualified host name (no wildcard, port or IP literal).
	 *
	 * @param string $host Lowercase host.
	 * @return bool
	 */
	public static function is_host_name( $host ) {
		return strlen( $host ) <= 253
			&& 1 === preg_match( '/^(?:[a-z0-9](?:[a-z0-9-]{0,61}[a-z0-9])?\.)+[a-z](?:[a-z0-9-]{0,61}[a-z0-9])?$/', $host );
	}

	/**
	 * Converts an array or a newline/comma separated string into a list of strings.
	 *
	 * @param mixed $value Raw value.
	 * @return string[]
	 */
	public static function to_list( $value ) {
		if ( is_string( $value ) ) {
			$value = preg_split( '/[\r\n,]+/', $value );
		}
		if ( ! is_array( $value ) ) {
			return array();
		}
		return array_values( array_filter( array_map( 'strval', array_filter( $value, 'is_scalar' ) ), 'strlen' ) );
	}
}
