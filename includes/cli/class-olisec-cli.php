<?php
/**
 * WP-CLI commands.
 *
 * @package OliSecurity
 */

if ( ! defined( 'ABSPATH' ) ) {
	exit;
}

/**
 * Manages Oli Security & 2FA from the command line.
 */
class Olisec_CLI {

	/**
	 * Command name to callback. A name must not be both a finished command and the
	 * start of another, or WP-CLI refuses to load the plugin.
	 *
	 * @return array<string, string> Command name => method.
	 */
	public static function command_map() {
		return array(
			'oli-security status'           => 'status',
			'oli-security 2fa reset'        => 'tfa_reset',
			'oli-security 2fa enable-email' => 'tfa_enable_email',
			'oli-security 2fa status'       => 'tfa_status',
			'oli-security login-url'        => 'login_url',
			'oli-security bans'             => 'bans',
			'oli-security allowlist add'    => 'allowlist_add',
			'oli-security allowlist remove' => 'allowlist_remove',
			'oli-security proxy add'        => 'proxy_add',
			'oli-security proxy remove'     => 'proxy_remove',
			'oli-security lockouts list'    => 'lockouts_list',
			'oli-security lockouts clear'   => 'lockouts_clear',
			'oli-security scan run'         => 'scan_run',
			'oli-security scan findings'    => 'scan_findings',
			'oli-security baseline reset'   => 'baseline_reset',
			'oli-security baseline accept'  => 'baseline_accept',
			'oli-security expect'           => 'expect',
			'oli-security key generate'     => 'key_generate',
			'oli-security proxy forget'     => 'proxy_forget',
			'oli-security crypto status'    => 'crypto_status',
			'oli-security crypto rekey'     => 'crypto_rekey',
			'oli-security strip-metadata'   => 'strip_metadata',
			'oli-security restore-metadata' => 'restore_metadata',
		);
	}

	/**
	 * Registers commands.
	 *
	 * @return void
	 */
	public static function register() {
		foreach ( self::command_map() as $name => $method ) {
			WP_CLI::add_command( $name, array( __CLASS__, $method ) );
		}
	}

	/**
	 * Names that are both a finished command and the prefix of another command.
	 *
	 * @param string[] $names Command names. Defaults to the registered list.
	 * @return string[] Conflicts, each "parent / child".
	 */
	public static function command_prefix_conflicts( array $names = array() ) {
		if ( ! $names ) {
			$names = array_keys( self::command_map() );
		}
		$conflicts = array();
		foreach ( $names as $name ) {
			$prefix = $name . ' ';
			foreach ( $names as $other ) {
				if ( $other !== $name && 0 === strpos( $other, $prefix ) ) {
					$conflicts[] = $name . ' / ' . $other;
				}
			}
		}
		return $conflicts;
	}

	/**
	 * Strips privacy-sensitive metadata from existing media library files.
	 *
	 * Only MIME types whose matching setting is enabled are processed. Each
	 * replaced file is backed up first (protected folder under uploads).
	 * Failures are reported and never delete the file. Counts only verified changes.
	 *
	 * ## OPTIONS
	 *
	 * [--dry-run]
	 * : List what would be processed without writing files.
	 *
	 * [--batch=<n>]
	 * : Attachments per batch (default 50).
	 *
	 * ## EXAMPLES
	 *
	 *     wp oli-security strip-metadata --dry-run
	 *     wp oli-security strip-metadata
	 *
	 * @param string[]              $args       Positional arguments.
	 * @param array<string, string> $assoc_args Associative arguments.
	 * @return void
	 */
	public static function strip_metadata( $args, $assoc_args ) {
		$dry_run = ! empty( $assoc_args['dry-run'] );
		$batch   = isset( $assoc_args['batch'] ) ? max( 1, min( 100, absint( $assoc_args['batch'] ) ) ) : 50;
		Olisec_Metadata::reset_batch();

		$total = array(
			'processed' => 0,
			'stripped'  => 0,
			'failed'    => 0,
			'skipped'   => 0,
		);

		do {
			$result = Olisec_Metadata::process_batch( $batch, $dry_run );
			foreach ( array( 'processed', 'stripped', 'failed', 'skipped' ) as $key ) {
				$total[ $key ] += $result[ $key ];
			}
			WP_CLI::log(
				sprintf(
					'Batch: processed=%d stripped=%d failed=%d skipped=%d done=%s',
					$result['processed'],
					$result['stripped'],
					$result['failed'],
					$result['skipped'],
					$result['done'] ? 'yes' : 'no'
				)
			);
		} while ( ! $result['done'] );

		WP_CLI::success(
			sprintf(
				'%sComplete. processed=%d stripped=%d failed=%d skipped=%d',
				$dry_run ? 'Dry run. ' : '',
				$total['processed'],
				$total['stripped'],
				$total['failed'],
				$total['skipped']
			)
		);
	}

	/**
	 * Restores a metadata backup over the current uploads file.
	 *
	 * ## OPTIONS
	 *
	 * <id>
	 * : Attachment ID.
	 *
	 * [--relative=<path>]
	 * : Relative path under uploads (defaults to the main attached file).
	 *
	 * ## EXAMPLES
	 *
	 *     wp oli-security restore-metadata 123
	 *
	 * @param string[]              $args       Positional arguments.
	 * @param array<string, string> $assoc_args Associative arguments.
	 * @return void
	 */
	public static function restore_metadata( $args, $assoc_args ) {
		$id       = isset( $args[0] ) ? absint( $args[0] ) : 0;
		$relative = isset( $assoc_args['relative'] ) ? (string) $assoc_args['relative'] : '';
		if ( ! $id ) {
			WP_CLI::error( 'Attachment ID required.' );
		}
		$result = Olisec_Metadata::restore_backup( $id, $relative );
		if ( is_wp_error( $result ) ) {
			WP_CLI::error( $result->get_error_message() );
		}
		WP_CLI::success( sprintf( 'Restored backup for attachment %d.', $id ) );
	}

	/**
	 * Comma-separated keys that are truthy, or "off".
	 *
	 * @param array<string, mixed> $flags Flag map.
	 * @return string
	 */
	private static function enabled_list( array $flags ) {
		$list = implode( ',', array_keys( array_filter( $flags ) ) );
		return '' !== $list ? $list : 'off';
	}

	/**
	 * Clears proxy detection data stored by older versions.
	 *
	 * Deletes the detected-proxy option. It does not change the trusted proxy list.
	 *
	 * ## EXAMPLES
	 *
	 *     wp oli-security proxy forget
	 *
	 * @return void
	 */
	public static function proxy_forget() {
		Olisec_IP::forget();
		WP_CLI::success( 'Stored proxy detection data has been cleared.' );
	}

	/**
	 * 32 random bytes, hex-encoded, for OLISEC_ENCRYPTION_KEY.
	 *
	 * The value is not stored. Print it with `key generate` and put it in wp-config.php.
	 *
	 * @return string 64 hexadecimal characters.
	 */
	public static function key_material() {
		return bin2hex( random_bytes( 32 ) );
	}

	/**
	 * Prints a wp-config.php line with a new encryption key.
	 *
	 * The key is produced on the server and is not written to the database or the dashboard.
	 * After adding it, run `wp oli-security crypto rekey` so secrets encrypted with the
	 * WordPress salts are re-encrypted with the new key.
	 *
	 * ## EXAMPLES
	 *
	 *     wp oli-security key generate
	 *
	 * @return void
	 */
	public static function key_generate() {
		$hex = self::key_material();
		WP_CLI::log( "define( 'OLISEC_ENCRYPTION_KEY', '" . $hex . "' );" );
		WP_CLI::log( 'Add that line to wp-config.php, above the line that says to stop editing, then run: wp oli-security crypto rekey' );
		WP_CLI::success( 'The key was generated on this server and was not stored.' );
	}

	/**
	 * Shows the encryption key in use and whether stored secrets can be decrypted.
	 *
	 * ## EXAMPLES
	 *
	 *     wp oli-security crypto status
	 *
	 * @return void
	 */
	public static function crypto_status() {
		Olisec_Crypto::detect_key_change();
		$state = Olisec_Crypto::state();
		$check = Olisec_Provider_Totp::rekey_all( true );

		WP_CLI::log( sprintf( 'Key source: %s', Olisec_Crypto::current_source() ) );
		WP_CLI::log( sprintf( 'Key fingerprint: %s (version %d)', $state['fingerprint'], $state['version'] ) );
		WP_CLI::log( sprintf( 'Known keys: %d', count( Olisec_Crypto::keys() ) ) );
		WP_CLI::log( sprintf( 'Authenticator secrets: %d (current key: %d, older key: %d, unreadable: %d)', $check['total'], $check['current'], $check['rekeyed'], count( $check['unreadable'] ) ) );

		if ( $check['unreadable'] ) {
			WP_CLI::warning( sprintf( 'Unreadable secrets for user IDs: %s', implode( ', ', array_slice( $check['unreadable'], 0, 50 ) ) ) );
		}
	}

	/**
	 * Re-encrypts stored secrets with the current key.
	 *
	 * Secrets encrypted with an older key (OLISEC_PREVIOUS_ENCRYPTION_KEYS, or the salts
	 * after OLISEC_ENCRYPTION_KEY was added) are decrypted and encrypted again with the
	 * current key.
	 *
	 * ## OPTIONS
	 *
	 * [--dry-run]
	 * : Only report what would change.
	 *
	 * ## EXAMPLES
	 *
	 *     wp oli-security crypto rekey
	 *
	 * @param string[]              $args       Positional arguments.
	 * @param array<string, string> $assoc_args Associative arguments.
	 * @return void
	 */
	public static function crypto_rekey( $args, $assoc_args ) {
		$dry_run = ! empty( $assoc_args['dry-run'] );
		$result  = $dry_run ? Olisec_Provider_Totp::rekey_all( true ) : Olisec_Health::rekey();

		WP_CLI::log( sprintf( 'Secrets: %d, already current: %d, %s: %d, unreadable: %d', $result['total'], $result['current'], $dry_run ? 'to re-encrypt' : 're-encrypted', $result['rekeyed'], count( $result['unreadable'] ) ) );
		if ( $result['unreadable'] ) {
			WP_CLI::warning( sprintf( 'Unreadable secrets for user IDs: %s. Add the previous key to OLISEC_PREVIOUS_ENCRYPTION_KEYS, or reset two-factor for these users.', implode( ', ', array_slice( $result['unreadable'], 0, 50 ) ) ) );
			return;
		}
		WP_CLI::success( $dry_run ? 'Dry run complete.' : 'All secrets use the current key.' );
	}

	/**
	 * Shows the security status.
	 *
	 * ## OPTIONS
	 *
	 * [--format=<format>]
	 * : Output format.
	 * ---
	 * default: table
	 * options:
	 *   - table
	 *   - json
	 *   - yaml
	 * ---
	 *
	 * ## EXAMPLES
	 *
	 *     wp oli-security status
	 *
	 * @param string[]              $args       Positional arguments.
	 * @param array<string, string> $assoc_args Associative arguments.
	 * @return void
	 */
	public static function status( $args, $assoc_args ) {
		$last  = get_option( Olisec_File_Scanner::LAST );
		$items = array(
			array(
				'check' => 'version',
				'value' => OLISEC_VERSION,
			),
			array(
				'check' => 'two_factor',
				'value' => ( Olisec_Plugin::instance()->two_factor_loaded() ? 'running' : ( 'off_constant' === Olisec_Plugin::two_factor_state() ? 'off (OLISEC_DISABLE_2FA)' : 'off' ) )
					. ( Olisec_Plugin::two_factor_plugin_active() ? ' (another two-factor plugin is active: ' . implode( ', ', Olisec_Plugin::conflicting_two_factor() ) . ')' : '' ),
			),
			array(
				'check' => 'enforced_roles',
				'value' => implode( ',', (array) Olisec_Settings::get( 'tfa_enforced_roles' ) ),
			),
			array(
				'check' => 'login_limiting',
				'value' => Olisec_Lockout::enabled() ? 'on' : 'off',
			),
			array(
				'check' => 'active_lockouts',
				'value' => (string) count( Olisec_Lockout::list_active() ),
			),
			array(
				'check' => 'ip_source',
				'value' => (string) Olisec_Settings::get( 'ip_source' ),
			),
			array(
				'check' => 'file_scan',
				'value' => Olisec_Settings::get( 'scan_enabled' ) ? (string) Olisec_Settings::get( 'scan_frequency' ) : 'off',
			),
			array(
				'check' => 'scan_running',
				'value' => Olisec_File_Scanner::is_running() ? 'yes' : 'no',
			),
			array(
				'check' => 'last_scan',
				'value' => is_array( $last ) && isset( $last['status'] ) ? sprintf( '%s %s (open: +%d ~%d -%d core:%d, executable:%d)', gmdate( 'Y-m-d H:i:s', (int) $last['finished'] ) . ' UTC', $last['status'], $last['counts']['added'], $last['counts']['modified'], $last['counts']['removed'], $last['counts']['core'], $last['counts']['executable'] ) : 'never',
			),
			array(
				'check' => 'activity_log',
				'value' => Olisec_Settings::get( 'log_enabled' ) ? 'on (' . (int) Olisec_Settings::get( 'log_retention_days' ) . ' days)' : 'off',
			),
			array(
				'check' => 'file_editor',
				'value' => Olisec_Hardening::file_edit_status(),
			),
			array(
				'check' => 'xmlrpc',
				'value' => Olisec_Hardening::xmlrpc_mode(),
			),
			array(
				'check' => 'security_headers',
				'value' => self::enabled_list(
					array(
						'hsts'        => Olisec_Settings::get( 'headers_hsts' ),
						'xcto'        => Olisec_Settings::get( 'headers_xcto' ),
						'xfo'         => Olisec_Settings::get( 'headers_xfo' ),
						'referrer'    => Olisec_Settings::get( 'headers_referrer' ),
						'permissions' => Olisec_Settings::get( 'headers_permissions' ),
						'csp'         => Olisec_Settings::get( 'headers_csp_report_only' ),
					)
				),
			),
			array(
				'check' => 'meta_strip',
				'value' => self::enabled_list(
					array(
						'images' => Olisec_Settings::get( 'meta_strip_images' ),
						'office' => Olisec_Settings::get( 'meta_strip_office' ),
					)
				),
			),
		);

		WP_CLI\Utils\format_items( isset( $assoc_args['format'] ) ? $assoc_args['format'] : 'table', $items, array( 'check', 'value' ) );
	}

	/**
	 * Removes all two-factor methods and trusted devices of a user.
	 *
	 * If their role requires two-factor authentication, a new grace period starts at their
	 * next request, during which their password is enough to set it up again. Use it for a
	 * user who is past the grace period and cannot read their account mailbox.
	 *
	 * ## OPTIONS
	 *
	 * <user>
	 * : User ID, login or email.
	 *
	 * ## EXAMPLES
	 *
	 *     wp oli-security 2fa reset <user>
	 *
	 * @param string[] $args Positional arguments.
	 * @return void
	 */
	public static function tfa_reset( $args ) {
		$user = self::find_user( $args[0] );
		if ( ! $user ) {
			WP_CLI::error( 'User not found.' );
		}
		Olisec_Two_Factor::reset_user( $user );
		WP_CLI::success( sprintf( 'Two-factor authentication reset for %s. A new grace period starts at their next request if their role requires it.', $user->user_login ) );
	}

	/**
	 * Enables email two-factor for existing users without interactive enrolment.
	 *
	 * Marks the email method enrolled and active so the next login asks for the emailed
	 * code (no grace, no setup screen). Idempotent.
	 *
	 * ## OPTIONS
	 *
	 * [<user>...]
	 * : User ID, login or email. Repeatable.
	 *
	 * [--all-with-role=<role>]
	 * : Enable for every user with this role.
	 *
	 * [--dry-run]
	 * : List who would be changed without writing.
	 *
	 * ## EXAMPLES
	 *
	 *     wp oli-security 2fa enable-email editor1 editor2
	 *     wp oli-security 2fa enable-email --all-with-role=editor
	 *     wp oli-security 2fa enable-email --all-with-role=administrator --dry-run
	 *
	 * @param string[]              $args       Positional arguments.
	 * @param array<string, string> $assoc_args Associative arguments.
	 * @return void
	 */
	public static function tfa_enable_email( $args, $assoc_args ) {
		$dry   = ! empty( $assoc_args['dry-run'] );
		$users = array();
		foreach ( (array) $args as $value ) {
			$user = self::find_user( $value );
			if ( ! $user ) {
				WP_CLI::warning( sprintf( 'User not found: %s', $value ) );
				continue;
			}
			$users[ (int) $user->ID ] = $user;
		}
		if ( ! empty( $assoc_args['all-with-role'] ) ) {
			$role = sanitize_key( $assoc_args['all-with-role'] );
			foreach ( get_users(
				array(
					'role'   => $role,
					'fields' => 'all',
				)
			) as $user ) {
				$users[ (int) $user->ID ] = $user;
			}
		}
		if ( ! $users ) {
			WP_CLI::error( 'No users selected. Pass user logins/IDs or --all-with-role=<role>.' );
		}

		$result = Olisec_Two_Factor::admin_enable_email_users( array_values( $users ), $dry );
		foreach ( $result['skipped'] as $user ) {
			WP_CLI::log( sprintf( 'Already enrolled: %s (%s)', $user->user_login, Olisec_Two_Factor::mask_email( $user->user_email ) ) );
		}
		foreach ( $result['would_enable'] as $user ) {
			WP_CLI::log( sprintf( 'Would enable email 2FA: %s (%s)', $user->user_login, Olisec_Two_Factor::mask_email( $user->user_email ) ) );
		}
		foreach ( $result['enabled'] as $user ) {
			WP_CLI::log( sprintf( 'Enabled email 2FA: %s (%s)', $user->user_login, Olisec_Two_Factor::mask_email( $user->user_email ) ) );
		}

		$changed = $dry ? count( $result['would_enable'] ) : count( $result['enabled'] );
		$skipped = count( $result['skipped'] );
		WP_CLI::success(
			sprintf(
				'%s%d user(s) %s, %d already enrolled.',
				$dry ? 'Dry run. ' : '',
				$changed,
				$dry ? 'would be enabled' : 'enabled',
				$skipped
			)
		);
	}

	/**
	 * Lists two-factor status for users.
	 *
	 * ## OPTIONS
	 *
	 * [--format=<format>]
	 * : Output format.
	 * ---
	 * default: table
	 * options:
	 *   - table
	 *   - csv
	 *   - json
	 * ---
	 *
	 * ## EXAMPLES
	 *
	 *     wp oli-security 2fa status
	 *     wp oli-security 2fa status --format=json
	 *
	 * @param string[]              $args       Positional arguments.
	 * @param array<string, string> $assoc_args Associative arguments.
	 * @return void
	 */
	public static function tfa_status( $args, $assoc_args ) {
		unset( $args );
		WP_CLI\Utils\format_items(
			isset( $assoc_args['format'] ) ? $assoc_args['format'] : 'table',
			Olisec_Two_Factor::status_rows(),
			array( 'user_login', 'email', 'roles', 'methods', 'enrolled', 'required', 'grace_until' )
		);
	}

	/**
	 * Shows or changes the custom login URL.
	 *
	 * ## OPTIONS
	 *
	 * [<action>]
	 * : Optional action: disable, or set.
	 *
	 * [<slug>]
	 * : Login slug when action is set.
	 *
	 * ## EXAMPLES
	 *
	 *     wp oli-security login-url
	 *     wp oli-security login-url disable
	 *     wp oli-security login-url set my-access
	 *
	 * @param string[] $args Positional arguments.
	 * @return void
	 */
	public static function login_url( $args ) {
		$action = isset( $args[0] ) ? $args[0] : '';
		if ( 'disable' === $action ) {
			Olisec_Hide_Login::disable();
			WP_CLI::success( 'Custom login URL disabled. wp-login.php works as usual again.' );
			return;
		}
		if ( 'set' === $action ) {
			$slug   = isset( $args[1] ) ? $args[1] : '';
			$result = Olisec_Hide_Login::set_slug( $slug );
			if ( is_wp_error( $result ) ) {
				WP_CLI::error( $result->get_error_message() );
			}
			WP_CLI::success( sprintf( 'Custom login URL enabled: %s', Olisec_Hide_Login::login_url() ) );
			return;
		}
		if ( '' !== $action ) {
			WP_CLI::error( 'Unknown action. Use: wp oli-security login-url [disable|set <slug>]' );
		}
		$enabled = Olisec_Hide_Login::enabled();
		WP_CLI::log( sprintf( 'Enabled: %s', $enabled ? 'yes' : 'no' ) );
		if ( Olisec_Hide_Login::disabled_by_constant() ) {
			WP_CLI::log( 'Forced off by OLISEC_DISABLE_HIDE_LOGIN.' );
		}
		WP_CLI::log( sprintf( 'Slug: %s', Olisec_Hide_Login::slug() !== '' ? Olisec_Hide_Login::slug() : '(none)' ) );
		WP_CLI::log( sprintf( 'URL: %s', $enabled ? Olisec_Hide_Login::login_url() : site_url( 'wp-login.php' ) ) );
	}

	/**
	 * Adds an address to the lockout allowlist.
	 *
	 * ## OPTIONS
	 *
	 * <cidr>
	 * : IP address or CIDR range.
	 *
	 * [--force]
	 * : Store a range the dashboard would refuse. The add is written to the activity log with the actor, the time, the source and the CIDR.
	 *
	 * ## EXAMPLES
	 *
	 *     wp oli-security allowlist add 198.51.100.10
	 *     wp oli-security allowlist add 0.0.0.0/0 --force
	 *
	 * @param string[]              $args       Positional arguments.
	 * @param array<string, string> $assoc_args Associative arguments.
	 * @return void
	 */
	public static function allowlist_add( $args, $assoc_args ) {
		self::edit_ip_list( 'lockout_allowlist', 'add', isset( $args[0] ) ? $args[0] : '', $assoc_args );
	}

	/**
	 * Removes an address from the lockout allowlist.
	 *
	 * ## OPTIONS
	 *
	 * <cidr>
	 * : IP address or CIDR range.
	 *
	 * ## EXAMPLES
	 *
	 *     wp oli-security allowlist remove 198.51.100.10
	 *
	 * @param string[]              $args       Positional arguments.
	 * @param array<string, string> $assoc_args Associative arguments.
	 * @return void
	 */
	public static function allowlist_remove( $args, $assoc_args ) {
		self::edit_ip_list( 'lockout_allowlist', 'remove', isset( $args[0] ) ? $args[0] : '', $assoc_args );
	}

	/**
	 * Adds a trusted proxy.
	 *
	 * ## OPTIONS
	 *
	 * <cidr>
	 * : IP address or CIDR range.
	 *
	 * [--force]
	 * : Store a range the dashboard would refuse. The add is written to the activity log with the actor, the time, the source and the CIDR.
	 *
	 * ## EXAMPLES
	 *
	 *     wp oli-security proxy add 203.0.113.0/24
	 *     wp oli-security proxy add 10.0.0.0/8 --force
	 *
	 * @param string[]              $args       Positional arguments.
	 * @param array<string, string> $assoc_args Associative arguments.
	 * @return void
	 */
	public static function proxy_add( $args, $assoc_args ) {
		self::edit_ip_list( 'trusted_proxies', 'add', isset( $args[0] ) ? $args[0] : '', $assoc_args );
	}

	/**
	 * Removes a trusted proxy.
	 *
	 * ## OPTIONS
	 *
	 * <cidr>
	 * : IP address or CIDR range.
	 *
	 * ## EXAMPLES
	 *
	 *     wp oli-security proxy remove 203.0.113.0/24
	 *
	 * @param string[]              $args       Positional arguments.
	 * @param array<string, string> $assoc_args Associative arguments.
	 * @return void
	 */
	public static function proxy_remove( $args, $assoc_args ) {
		self::edit_ip_list( 'trusted_proxies', 'remove', isset( $args[0] ) ? $args[0] : '', $assoc_args );
	}

	/**
	 * Adds or removes one entry of an IP list.
	 *
	 * @param string                $key        Setting key.
	 * @param string                $action     add or remove.
	 * @param string                $cidr       IP or CIDR.
	 * @param array<string, string> $assoc_args Associative arguments.
	 * @return void
	 */
	private static function edit_ip_list( $key, $action, $cidr, $assoc_args ) {
		if ( 'remove' === $action ) {
			Olisec_Settings::remove_range_review( $key, $cidr, 'cli' );
			WP_CLI::success( sprintf( 'Removed %s.', $cidr ) );
			return;
		}
		if ( 'add' !== $action ) {
			WP_CLI::error( 'Unknown action. Use: add or remove.' );
		}
		$force  = isset( $assoc_args['force'] );
		$result = Olisec_Settings::save_ip_entry( $key, $cidr, $force, 'cli' );
		if ( is_wp_error( $result ) ) {
			WP_CLI::error( $result->get_error_message() );
		}
		WP_CLI::success( sprintf( 'Added %s.', trim( $cidr ) ) );
	}

	/**
	 * Lists, adds or removes permanent bans.
	 *
	 * ## OPTIONS
	 *
	 * [<action>]
	 * : list, add or remove. Defaults to list.
	 * ---
	 * default: list
	 * options:
	 *   - list
	 *   - add
	 *   - remove
	 * ---
	 *
	 * [<ip-or-cidr>]
	 * : Address or range to add or remove.
	 *
	 * [--note=<note>]
	 * : Note stored with an added ban.
	 *
	 * [--days=<days>]
	 * : Days until the ban expires. 0 never expires.
	 *
	 * [--format=<format>]
	 * : Render output in a particular format.
	 * ---
	 * default: table
	 * options:
	 *   - table
	 *   - json
	 *   - csv
	 *   - yaml
	 *   - count
	 * ---
	 *
	 * ## EXAMPLES
	 *
	 *     wp oli-security bans list
	 *     wp oli-security bans add 192.0.2.10 --note="attacker"
	 *     wp oli-security bans add 192.0.2.10 --days=7
	 *     wp oli-security bans remove 192.0.2.10
	 *
	 * @param string[]              $args       Positional arguments.
	 * @param array<string, string> $assoc_args Associative arguments.
	 * @return void
	 */
	public static function bans( $args, $assoc_args ) {
		$action = isset( $args[0] ) ? $args[0] : 'list';
		if ( 'list' === $action ) {
			$items = array();
			foreach ( Olisec_Bans::all() as $row ) {
				$items[] = array(
					'value'    => $row['value'],
					'note'     => $row['note'],
					'source'   => isset( $row['source'] ) ? $row['source'] : 'manual',
					'expires'  => empty( $row['expires_at'] ) ? 'never' : gmdate( 'Y-m-d H:i:s', (int) $row['expires_at'] ) . ' UTC',
					'added'    => $row['created_at'] ? gmdate( 'Y-m-d H:i:s', (int) $row['created_at'] ) . ' UTC' : '',
					'added_by' => '' !== $row['created_by_label']
						? $row['created_by_label']
						: ( ( isset( $row['source'] ) && 'auto' === $row['source'] ) ? 'Auto-ban' : 'WP-CLI' ),
				);
			}
			WP_CLI\Utils\format_items( isset( $assoc_args['format'] ) ? $assoc_args['format'] : 'table', $items, array( 'value', 'note', 'source', 'expires', 'added', 'added_by' ) );
			return;
		}
		if ( 'add' === $action ) {
			$value = isset( $args[1] ) ? $args[1] : '';
			$note  = isset( $assoc_args['note'] ) ? $assoc_args['note'] : '';
			$extra = array( 'source' => 'cli' );
			if ( isset( $assoc_args['days'] ) ) {
				$raw = $assoc_args['days'];
				if ( ! is_numeric( $raw ) || (string) (int) $raw !== (string) $raw || (int) $raw < 0 ) {
					WP_CLI::error( '--days must be an integer greater than or equal to 0.' );
				}
				$extra['days'] = (int) $raw;
			}
			$result = Olisec_Bans::add( $value, $note, true, 0, $extra );
			if ( is_wp_error( $result ) ) {
				WP_CLI::error( $result->get_error_message() );
			}
			WP_CLI::success( sprintf( 'Banned %s.', Olisec_Bans::normalize_value( $value ) ) );
			return;
		}
		if ( 'remove' === $action ) {
			$value  = isset( $args[1] ) ? $args[1] : '';
			$result = Olisec_Bans::remove( $value );
			if ( is_wp_error( $result ) ) {
				WP_CLI::error( $result->get_error_message() );
			}
			WP_CLI::success( sprintf( 'Removed ban on %s.', Olisec_Bans::normalize_value( $value ) ) );
			return;
		}
		WP_CLI::error( 'Unknown action. Use: list, add or remove.' );
	}

	/**
	 * Lists active lockouts.
	 *
	 * ## OPTIONS
	 *
	 * [--format=<format>]
	 * : Output format.
	 * ---
	 * default: table
	 * options:
	 *   - table
	 *   - json
	 *   - csv
	 *   - yaml
	 *   - count
	 * ---
	 *
	 * @param string[]              $args       Positional arguments.
	 * @param array<string, string> $assoc_args Associative arguments.
	 * @return void
	 */
	public static function lockouts_list( $args, $assoc_args ) {
		$items = array();
		foreach ( Olisec_Lockout::list_active() as $lockout ) {
			$items[] = array(
				'id'      => (int) $lockout->id,
				'type'    => $lockout->type,
				'value'   => $lockout->value,
				'reason'  => $lockout->reason,
				'expires' => gmdate( 'Y-m-d H:i:s', (int) $lockout->expires_at ) . ' UTC',
			);
		}
		WP_CLI\Utils\format_items( isset( $assoc_args['format'] ) ? $assoc_args['format'] : 'table', $items, array( 'id', 'type', 'value', 'reason', 'expires' ) );
	}

	/**
	 * Releases lockouts.
	 *
	 * ## OPTIONS
	 *
	 * [--id=<id>]
	 * : Release one lockout. Without it, every active lockout is released and failure counters are cleared.
	 *
	 * @param string[]              $args       Positional arguments.
	 * @param array<string, string> $assoc_args Associative arguments.
	 * @return void
	 */
	public static function lockouts_clear( $args, $assoc_args ) {
		$released = Olisec_Lockout::release( isset( $assoc_args['id'] ) ? absint( $assoc_args['id'] ) : null );
		WP_CLI::success( sprintf( '%d lockout(s) released.', $released ) );
	}

	/**
	 * Runs a complete file change scan now (continues a running scan if any).
	 *
	 * ## EXAMPLES
	 *
	 *     wp oli-security scan run
	 *
	 * @return void
	 */
	public static function scan_run() {
		$summary = Olisec_File_Scanner::run_now();
		if ( ! is_array( $summary ) ) {
			WP_CLI::error( 'Another process is running a scan batch. Try again in a few minutes.' );
		}

		WP_CLI::log( sprintf( 'Files checked: %d', $summary['scanned'] ) );
		if ( $summary['initial'] ) {
			WP_CLI::log( 'Baseline created.' );
		}
		foreach ( Olisec_File_Scanner::TYPES as $type ) {
			WP_CLI::log( sprintf( '%s: %d open (%d new)', ucfirst( $type ), $summary['counts'][ $type ], $summary['new'][ $type ] ) );
		}
		WP_CLI::log( sprintf( 'Executable files among them: %d', $summary['counts']['executable'] ) );
		foreach ( Olisec_File_Scanner::incomplete_reasons( $summary ) as $reason ) {
			WP_CLI::warning( $reason );
		}

		if ( 'clean' === $summary['status'] ) {
			WP_CLI::success( 'No unexpected changes.' );
		} else {
			WP_CLI::warning( sprintf( 'Status: %s. List the findings with "wp oli-security scan findings".', $summary['status'] ) );
		}
	}

	/**
	 * Lists open file findings, executable files first.
	 *
	 * ## OPTIONS
	 *
	 * [--type=<type>]
	 * : Only one change type.
	 * ---
	 * options:
	 *   - installed
	 *   - added
	 *   - modified
	 *   - removed
	 *   - core
	 * ---
	 *
	 * [--area=<area>]
	 * : Only one area: core, plugins, themes, mu-plugins, dropins, content, uploads, config, other.
	 *
	 * [--executable]
	 * : Only executable files.
	 *
	 * [--format=<format>]
	 * : Output format.
	 * ---
	 * default: table
	 * options:
	 *   - table
	 *   - json
	 *   - csv
	 *   - yaml
	 *   - count
	 * ---
	 *
	 * ## EXAMPLES
	 *
	 *     wp oli-security scan findings --executable
	 *     wp oli-security scan findings --format=csv > findings.csv
	 *
	 * @param string[]              $args       Positional arguments.
	 * @param array<string, string> $assoc_args Associative arguments.
	 * @return void
	 */
	public static function scan_findings( $args, $assoc_args ) {
		$items = array();
		$page  = 1;
		do {
			$result = Olisec_File_Scanner::query_findings(
				array(
					'type'       => isset( $assoc_args['type'] ) ? $assoc_args['type'] : '',
					'area'       => isset( $assoc_args['area'] ) ? $assoc_args['area'] : '',
					'executable' => ! empty( $assoc_args['executable'] ),
					'per_page'   => 1000,
					'paged'      => $page,
				)
			);
			foreach ( $result['items'] as $row ) {
				$items[] = array(
					'id'         => (int) $row->id,
					'change'     => $row->change_type,
					'path'       => $row->path,
					'area'       => $row->area,
					'executable' => $row->executable ? 'yes' : 'no',
					'size'       => (int) $row->size,
					'modified'   => $row->mtime ? gmdate( 'Y-m-d H:i:s', (int) $row->mtime ) . ' UTC' : '',
					'first_seen' => gmdate( 'Y-m-d H:i:s', (int) $row->first_seen ) . ' UTC',
					'details'    => 'package' === $row->kind ? Olisec_File_Scanner::describe_install( Olisec_File_Scanner::package_details( $row ) ) : '',
				);
			}
			++$page;
			$fetched = count( $result['items'] );
		} while ( 1000 === $fetched );

		WP_CLI\Utils\format_items( isset( $assoc_args['format'] ) ? $assoc_args['format'] : 'table', $items, array( 'id', 'change', 'path', 'area', 'executable', 'size', 'modified', 'first_seen', 'details' ) );
	}

	/**
	 * Accepts findings: their current state becomes the approved baseline.
	 *
	 * ## OPTIONS
	 *
	 * [<id>...]
	 * : Finding IDs (see "scan findings").
	 *
	 * [--all]
	 * : Accept every open finding (optionally limited by --type).
	 *
	 * [--type=<type>]
	 * : With --all, only one change type.
	 *
	 * ## EXAMPLES
	 *
	 *     wp oli-security baseline accept 12 13
	 *     wp oli-security baseline accept --all --type=modified
	 *
	 * @param string[]              $args       Positional arguments.
	 * @param array<string, string> $assoc_args Associative arguments.
	 * @return void
	 */
	public static function baseline_accept( $args, $assoc_args ) {
		if ( ! empty( $assoc_args['all'] ) ) {
			$count = Olisec_File_Scanner::accept_all( array( 'type' => isset( $assoc_args['type'] ) ? $assoc_args['type'] : '' ) );
		} elseif ( $args ) {
			$count = Olisec_File_Scanner::accept_findings( array_map( 'absint', $args ) );
		} else {
			WP_CLI::error( 'Give finding IDs or --all.' );
			return;
		}
		WP_CLI::success( sprintf( '%d finding(s) accepted.', $count ) );
	}

	/**
	 * Deletes the file baseline. The next scan rebuilds it, emails non-trivial
	 * executable files in uploads, and leaves them open until they are accepted.
	 *
	 * ## OPTIONS
	 *
	 * [--rescan]
	 * : Rebuild the baseline immediately.
	 *
	 * @param string[]              $args       Positional arguments.
	 * @param array<string, string> $assoc_args Associative arguments.
	 * @return void
	 */
	public static function baseline_reset( $args, $assoc_args ) {
		Olisec_File_Scanner::reset_baseline();
		if ( ! empty( $assoc_args['rescan'] ) ) {
			$summary = Olisec_File_Scanner::run_now();
			WP_CLI::success( sprintf( 'Baseline rebuilt with %d files.', is_array( $summary ) ? $summary['scanned'] : 0 ) );
			return;
		}
		WP_CLI::success( 'Baseline deleted. The next scan rebuilds it, emails non-trivial executable files in uploads, and leaves them open until they are accepted.' );
	}

	/**
	 * Announces plugin or theme installs that a deployment is about to run.
	 *
	 * The expectation must be recorded before `wp plugin install` or `wp theme install`.
	 * Recording it afterwards does not accept an installation that already happened.
	 * Each slug is used once. An expectation does not apply outside WP-CLI.
	 *
	 * ## OPTIONS
	 *
	 * [<type>]
	 * : `plugin` or `theme`. Required unless `--list` or `--clear` is set.
	 *
	 * [<slug>...]
	 * : Directory name of each package. Required unless `--list` or `--clear` is set.
	 *
	 * [--ttl=<seconds>]
	 * : How long the expectation stays valid. Default 900. Maximum 3600.
	 *
	 * [--note=<text>]
	 * : Short note stored with the expectation and written to the activity log.
	 *
	 * [--list]
	 * : Show expectations, including expired ones.
	 *
	 * [--clear]
	 * : Delete every expectation.
	 *
	 * ## EXAMPLES
	 *
	 *     wp oli-security expect plugin akismet --note="Scheduled deploy"
	 *     wp oli-security expect theme twentytwentyfive --ttl=600
	 *     wp oli-security expect --list
	 *     wp oli-security expect --clear
	 *
	 * @param string[]              $args       Type, then one or more slugs.
	 * @param array<string, string> $assoc_args Flags.
	 * @return void
	 */
	public static function expect( $args, $assoc_args ) {
		$list  = ! empty( $assoc_args['list'] );
		$clear = ! empty( $assoc_args['clear'] );
		if ( $list && $clear ) {
			WP_CLI::error( 'Use --list or --clear, not both.' );
		}
		if ( $clear ) {
			if ( $args ) {
				WP_CLI::error( 'Use --clear on its own.' );
			}
			Olisec_Package_Trust::clear_expectations();
			WP_CLI::success( 'Expected installations cleared.' );
			return;
		}
		if ( $list ) {
			if ( $args ) {
				WP_CLI::error( 'Use --list on its own.' );
			}
			$rows = Olisec_Package_Trust::expectations();
			if ( ! $rows ) {
				WP_CLI::log( 'No expected installations.' );
				return;
			}
			foreach ( $rows as $row ) {
				$state = $row['expires'] > time() ? 'pending' : 'expired';
				WP_CLI::log( $row['type'] . ' ' . $row['slug'] . ' ' . $state . ' ' . gmdate( 'Y-m-d H:i:s', $row['expires'] ) . ' UTC ' . $row['note'] );
			}
			return;
		}
		if ( count( $args ) < 2 ) {
			WP_CLI::error( 'Usage: wp oli-security expect <plugin|theme> <slug> [<slug>...] [--ttl=<seconds>] [--note=<text>]' );
		}
		$type = (string) $args[0];
		$ttl  = Olisec_Package_Trust::cap_ttl( isset( $assoc_args['ttl'] ) ? (int) $assoc_args['ttl'] : null );
		if ( is_wp_error( $ttl ) ) {
			WP_CLI::error( $ttl->get_error_message() );
		}
		$note   = isset( $assoc_args['note'] ) ? (string) $assoc_args['note'] : '';
		$result = Olisec_Package_Trust::expect( $type, array_slice( $args, 1 ), (int) $ttl, $note );
		if ( is_wp_error( $result ) ) {
			WP_CLI::error( $result->get_error_message() );
		}
		WP_CLI::success( sprintf( 'Expecting %d installation(s) for %d seconds. Record this before the install.', count( $result ), (int) $ttl ) );
	}

	/**
	 * Finds a user by ID, login or email.
	 *
	 * @param string $value Value.
	 * @return WP_User|false
	 */
	private static function find_user( $value ) {
		if ( ctype_digit( (string) $value ) ) {
			$user = get_user_by( 'id', (int) $value );
			if ( $user ) {
				return $user;
			}
		}
		$user = get_user_by( 'login', $value );
		if ( ! $user && is_email( $value ) ) {
			$user = get_user_by( 'email', $value );
		}
		return $user;
	}
}
