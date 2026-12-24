<?php
/**
 * Plugin bootstrap.
 *
 * @package OliSecurity
 */

if ( ! defined( 'ABSPATH' ) ) {
	exit;
}

/**
 * Wires the modules together.
 */
final class Olisec_Plugin {

	/**
	 * Instance.
	 *
	 * @var Olisec_Plugin|null
	 */
	private static $instance = null;

	/**
	 * Option: last recorded two-factor state.
	 */
	const STATE_OPTION = 'olisec_2fa_state';

	/**
	 * Option: last recorded conflicting plugins.
	 */
	const CONFLICTS_OPTION = 'olisec_2fa_conflicts';

	/**
	 * Whether the two-factor module is running.
	 *
	 * @var bool
	 */
	private $two_factor_loaded = false;

	/**
	 * Returns the instance, booting the plugin on first call.
	 *
	 * @return Olisec_Plugin
	 */
	public static function instance() {
		if ( null === self::$instance ) {
			self::$instance = new self();
			self::$instance->boot();
		}
		return self::$instance;
	}

	/**
	 * Whether the two-factor module is running.
	 *
	 * @return bool
	 */
	public function two_factor_loaded() {
		return $this->two_factor_loaded;
	}

	/**
	 * Whether another two-factor plugin is active. Both prompts may then run: the
	 * two-factor module stays on and administrators see an error until one is removed.
	 *
	 * @return bool
	 */
	public static function two_factor_plugin_active() {
		return (bool) self::conflicting_two_factor();
	}

	/**
	 * Whether the two-factor module should run, and what turned it off.
	 *
	 * Only two switches turn it off: the OLISEC_DISABLE_2FA constant, and the setting,
	 * which administrators can only clear after re-authenticating (no constant or filter
	 * overrides it).
	 *
	 * @return string `on`, `off_constant` or `off_setting`.
	 */
	public static function two_factor_state() {
		if ( defined( 'OLISEC_DISABLE_2FA' ) && OLISEC_DISABLE_2FA ) {
			return 'off_constant';
		}
		return Olisec_Settings::get( 'tfa_enabled' ) ? 'on' : 'off_setting';
	}

	/**
	 * Main classes of the two-factor plugins this plugin knows, with an optional check
	 * for suites whose two-factor module can be switched off.
	 *
	 * @return array<string, callable|null>
	 */
	private static function known_two_factor_classes() {
		return array(
			'Two_Factor_Core'                    => null,
			'WP2FA\WP2FA'                        => null,
			'WordfenceLS\Controller_WordfenceLS' => null,
			'ITSEC_Modules'                      => static function () {
				return ! ( defined( 'ITSEC_DISABLE_TWO_FACTOR' ) && ITSEC_DISABLE_TWO_FACTOR )
					&& is_callable( array( 'ITSEC_Modules', 'is_active' ) )
					&& call_user_func( array( 'ITSEC_Modules', 'is_active' ), 'two-factor' );
			},
		);
	}

	/**
	 * Other active plugins that add their own second login step.
	 *
	 * Only known plugins are detected (by their main class), and only when the class
	 * belongs to an active plugin whose main file exists. Detection never turns the
	 * two-factor module off.
	 *
	 * @return string[] Plugin basenames.
	 */
	public static function conflicting_two_factor() {
		$found = array();
		foreach ( self::known_two_factor_classes() as $class => $check ) {
			if ( class_exists( $class, false ) && ( null === $check || $check() ) ) {
				$found[] = self::plugin_of_class( $class );
			}
		}

		/**
		 * Filters the active plugins reported as a second two-factor implementation.
		 *
		 * Only affects the administrator notice: entries must be active plugin basenames
		 * whose file exists, and the two-factor module keeps running either way.
		 *
		 * @param string[] $found Plugin basenames.
		 */
		$found  = (array) apply_filters( 'olisec_conflicting_2fa', array_values( array_filter( array_unique( $found ) ) ) );
		$active = self::active_plugins();
		$own    = plugin_basename( OLISEC_FILE );
		$valid  = array();
		foreach ( $found as $basename ) {
			if ( is_string( $basename ) && $basename !== $own && in_array( $basename, $active, true ) && self::plugin_file_exists( $basename ) ) {
				$valid[] = $basename;
			}
		}
		$valid = array_values( array_unique( $valid ) );
		sort( $valid );
		return $valid;
	}

	/**
	 * Whether a plugin main file exists.
	 *
	 * @param string $basename Plugin basename.
	 * @return bool
	 */
	private static function plugin_file_exists( $basename ) {
		return 0 === validate_file( $basename ) && is_file( Olisec_Paths::plugins_dir() . '/' . $basename );
	}

	/**
	 * Basenames of active plugins (site and network).
	 *
	 * @return string[]
	 */
	private static function active_plugins() {
		$plugins = (array) get_option( 'active_plugins', array() );
		if ( is_multisite() ) {
			$plugins = array_merge( $plugins, array_keys( (array) get_site_option( 'active_sitewide_plugins', array() ) ) );
		}
		return array_values( array_unique( array_filter( $plugins, 'is_string' ) ) );
	}

	/**
	 * Active plugin that declares a class.
	 *
	 * @param string $class_name Class.
	 * @return string Plugin basename, or an empty string when it cannot be resolved.
	 */
	private static function plugin_of_class( $class_name ) {
		try {
			$reflection = new ReflectionClass( $class_name );
			$file       = (string) $reflection->getFileName();
		} catch ( ReflectionException $e ) {
			return '';
		}
		if ( '' === $file ) {
			return '';
		}
		$relative = plugin_basename( $file );
		$folder   = strtok( $relative, '/' );
		foreach ( self::active_plugins() as $basename ) {
			if ( $basename === $relative || ( false !== strpos( $relative, '/' ) && 0 === strpos( $basename, $folder . '/' ) ) ) {
				return $basename;
			}
		}
		return '';
	}

	/**
	 * Readable names of the conflicting plugins.
	 *
	 * @return string
	 */
	public static function conflicting_two_factor_names() {
		$names = array();
		if ( ! function_exists( 'get_plugins' ) ) {
			require_once Olisec_Paths::admin_include( 'plugin.php' );
		}
		$plugins = get_plugins();
		foreach ( self::conflicting_two_factor() as $item ) {
			$names[] = isset( $plugins[ $item ]['Name'] ) && '' !== $plugins[ $item ]['Name'] ? $plugins[ $item ]['Name'] : $item;
		}
		return implode( ', ', $names );
	}

	/**
	 * Boots modules.
	 *
	 * @return void
	 */
	private function boot() {
		Olisec_Installer::maybe_upgrade();

		Olisec_Activity_Log::init();
		Olisec_Lockout::init();
		Olisec_Bans::init();
		Olisec_Hide_Login::init();
		Olisec_Password_Policy::init();
		Olisec_Hardening::init();
		Olisec_Headers::init();
		Olisec_Metadata::init();
		Olisec_User_Audit::init();
		Olisec_File_Scanner::init();
		Olisec_Health::init();

		if ( 'on' === self::two_factor_state() ) {
			Olisec_Two_Factor::init();
			$this->two_factor_loaded = true;
			// If something already resolved the user before our determine_current_user
			// filter was registered, re-apply authentication with enforcement in place.
			// Not on the command line: WP-CLI's admin context has already chosen its user.
			if ( ! self::is_cli() ) {
				self::reresolve_current_user();
			}
		}
		add_action( 'admin_notices', array( $this, 'two_factor_conflict_notice' ) );
		add_action( 'network_admin_notices', array( $this, 'two_factor_conflict_notice' ) );
		add_action( 'init', array( __CLASS__, 'watch_two_factor_state' ), 20 );
		add_action( 'update_option_' . Olisec_Settings::OPTION, array( __CLASS__, 'watch_two_factor_state' ), 30, 0 );

		add_action( 'profile_update', array( 'Olisec_Provider_Email', 'on_profile_update' ), 10, 2 );
		add_action( 'olisec_daily_cleanup', array( __CLASS__, 'daily_cleanup' ) );
		add_action( 'update_option_' . Olisec_Settings::OPTION, array( 'Olisec_Installer', 'schedule_events' ), 20 );
		// Every write is sanitized by the sanitize_callback of register_setting(), registered once here
		// so that front-end, cron and WP-CLI writes are sanitized too. admin_init calls it again; it is idempotent.
		// No 'default' is passed: a registered default makes update_option() treat a missing row as the default
		// and add it through add_option(), which does not fire update_option_olisec_settings. Olisec_Settings::stored()
		// already merges the defaults.
		Olisec_Admin::register_setting();

		if ( is_admin() ) {
			Olisec_Admin::init();
		}

		if ( defined( 'WP_CLI' ) && WP_CLI ) {
			Olisec_CLI::register();
		}
	}

	/**
	 * Whether this process runs on the command line (WP-CLI, or the PHP CLI binary).
	 *
	 * A command-line process has no visitor, no browser and no login form. Since WP-CLI
	 * 3.0, commands such as `wp plugin list` run in an emulated admin context: WP-CLI
	 * defines WP_ADMIN, signs in the first administrator with a session of its own (it
	 * destroys that session at shutdown) and fakes the authentication cookies. The
	 * web-only gates (private login 404, two-factor session check, setup redirect, admin
	 * IP memory) must not act on that process. Web requests
	 * never run under the CLI SAPI, so this cannot be triggered from a browser.
	 *
	 * @return bool
	 */
	public static function is_cli() {
		$cli = ( defined( 'WP_CLI' ) && WP_CLI ) || 'cli' === PHP_SAPI || 'phpdbg' === PHP_SAPI;

		/**
		 * Filters whether Oli Security treats this process as a command-line process.
		 *
		 * @param bool $cli Whether WP-CLI is running or PHP uses its CLI SAPI.
		 */
		return (bool) apply_filters( 'olisec_is_cli', $cli );
	}

	/**
	 * Re-runs determine_current_user when a user was already cached without our filters.
	 *
	 * @return void
	 */
	private static function reresolve_current_user() {
		if ( empty( $GLOBALS['current_user'] ) || ! $GLOBALS['current_user'] instanceof WP_User || ! $GLOBALS['current_user']->exists() ) {
			return;
		}
		$resolved = apply_filters( 'determine_current_user', false ); // phpcs:ignore WordPress.NamingConventions.PrefixAllGlobals.NonPrefixedHooknameFound -- Core hook.
		wp_set_current_user( $resolved ? (int) $resolved : 0 );
	}

	/**
	 * Daily maintenance.
	 *
	 * @return void
	 */
	public static function daily_cleanup() {
		Olisec_Lockout::cleanup();
		Olisec_Bans::purge_expired();
		Olisec_Activity_Log::purge();
		Olisec_Health::rekey();
	}

	/**
	 * Records the two-factor state and the conflicting plugins, and reports changes:
	 * the module turning off or on is logged and emailed to the alert recipients, a new
	 * conflicting plugin is logged. The first run only records the state.
	 *
	 * @return void
	 */
	public static function watch_two_factor_state() {
		$state    = self::two_factor_state();
		$previous = get_option( self::STATE_OPTION, '' );
		if ( $previous !== $state ) {
			update_option( self::STATE_OPTION, $state );
			if ( '' !== $previous ) {
				self::report_state_change( (string) $previous, $state );
			}
		}

		$conflicts = self::conflicting_two_factor();
		$known     = (array) get_option( self::CONFLICTS_OPTION, array() );
		if ( $conflicts !== $known ) {
			update_option( self::CONFLICTS_OPTION, $conflicts, false );
			$new = array_diff( $conflicts, $known );
			if ( $new ) {
				Olisec_Activity_Log::log(
					'tfa_conflict',
					/* translators: %s: plugin basenames. */
					sprintf( __( 'Another two-factor plugin is active: %s. Users may be asked for two codes.', 'oli-security' ), implode( ', ', $new ) ),
					array( 'context' => array( 'plugins' => array_values( $new ) ) )
				);
			}
		}
	}

	/**
	 * Logs and emails a change of the two-factor state.
	 *
	 * @param string $previous Previous state.
	 * @param string $state    New state.
	 * @return void
	 */
	private static function report_state_change( $previous, $state ) {
		$reasons = array(
			'on'           => __( 'Two-factor authentication is on again.', 'oli-security' ),
			'off_constant' => __( 'Two-factor authentication was turned off by the OLISEC_DISABLE_2FA constant in wp-config.php.', 'oli-security' ),
			'off_setting'  => __( 'Two-factor authentication was turned off on the settings screen.', 'oli-security' ),
		);
		$text    = isset( $reasons[ $state ] ) ? $reasons[ $state ] : $state;
		$actor   = wp_get_current_user();
		Olisec_Activity_Log::log(
			'on' === $state ? 'tfa_module_on' : 'tfa_module_off',
			$text,
			array(
				'context' => array(
					'previous' => $previous,
					'state'    => $state,
				),
			)
		);

		$site  = wp_specialchars_decode( (string) get_option( 'blogname' ), ENT_QUOTES );
		$lines = array(
			$text,
			'',
			/* translators: %s: site URL. */
			sprintf( __( 'Site: %s', 'oli-security' ), home_url( '/' ) ),
			/* translators: %s: date and time. */
			sprintf( __( 'Date: %s', 'oli-security' ), wp_date( 'Y-m-d H:i:s T' ) ),
		);
		if ( $actor->exists() ) {
			/* translators: %s: username. */
			$lines[] = sprintf( __( 'Logged-in user: %s', 'oli-security' ), $actor->user_login );
		}
		if ( 'on' !== $state ) {
			$lines[] = '';
			$lines[] = __( 'While it is off, accounts only need their password to log in. If you did not expect this change, check the activity log and wp-config.php.', 'oli-security' );
		}
		$lines[] = admin_url( 'options-general.php?page=oli-security&tab=log' );

		$to = self::state_change_recipients();
		if ( ! $to ) {
			Olisec_Activity_Log::log(
				'on' === $state ? 'tfa_module_on' : 'tfa_module_off',
				__( 'The two-factor state email was not sent because no recipient address is available.', 'oli-security' ),
				array( 'severity' => 'warning' )
			);
			return;
		}

		wp_mail(
			$to,
			'on' === $state
				/* translators: %s: site name. */
				? sprintf( __( '[%s] Two-factor authentication is on again', 'oli-security' ), $site )
				/* translators: %s: site name. */
				: sprintf( __( '[%s] Two-factor authentication was turned off', 'oli-security' ), $site ),
			implode( "\n", $lines )
		);
	}

	/**
	 * Addresses for the two-factor state email.
	 *
	 * The alert-recipient setting, including when scheduled scanning is off.
	 * `none` is nobody, `custom` is that list only, and `admin` is the site
	 * administration email. There is no other fallback, and an empty list is
	 * not passed to wp_mail().
	 *
	 * @return string[]
	 */
	private static function state_change_recipients() {
		$emails = array();
		foreach ( (array) Olisec_File_Scanner::alert_recipients() as $email ) {
			$email = sanitize_email( (string) $email );
			if ( is_email( $email ) ) {
				$emails[] = $email;
			}
		}
		return array_values( array_unique( $emails ) );
	}

	/**
	 * Persistent error shown while another two-factor plugin is active.
	 *
	 * @return void
	 */
	public function two_factor_conflict_notice() {
		if ( ! current_user_can( Olisec_Admin::capability() ) || ! Olisec_Admin::on_plugin_screen() ) {
			return;
		}
		$names = self::conflicting_two_factor_names();
		if ( '' === $names ) {
			return;
		}
		echo '<div class="notice notice-error is-dismissible"><p>' . esc_html(
			sprintf(
				/* translators: %s: plugin names. */
				__( 'Oli Security & 2FA: another two-factor plugin is active (%s). The two-factor module of Oli Security keeps running, so users may be asked for two codes. Deactivate the other plugin, or turn the two-factor module of Oli Security off on its settings screen (your current password or a two-factor code is required).', 'oli-security' ),
				$names
			)
		) . '</p></div>';
	}
}
