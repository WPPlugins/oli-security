<?php
/**
 * Settings screen.
 *
 * @package OliSecurity
 */

if ( ! defined( 'ABSPATH' ) ) {
	exit;
}

/**
 * Settings > Oli Security, with tabs.
 */
class Olisec_Admin {

	const SLUG = 'oli-security';

	/**
	 * Tab of the settings form currently being rendered.
	 *
	 * @var string
	 */
	private static $form_tab = '';

	/**
	 * Registers hooks.
	 *
	 * @return void
	 */
	public static function init() {
		add_action( 'admin_menu', array( __CLASS__, 'menu' ) );
		add_action( 'admin_init', array( __CLASS__, 'register_setting' ) );
		add_action( 'admin_enqueue_scripts', array( __CLASS__, 'enqueue' ) );
		add_filter( 'option_page_capability_olisec_settings', array( __CLASS__, 'capability' ) );
		add_filter( 'plugin_action_links_' . plugin_basename( OLISEC_FILE ), array( __CLASS__, 'action_links' ) );

		add_action( 'admin_post_olisec_release_lockout', array( __CLASS__, 'handle_release_lockout' ) );
		add_action( 'admin_post_olisec_add_ban', array( __CLASS__, 'handle_add_ban' ) );
		add_action( 'admin_post_olisec_remove_ban', array( __CLASS__, 'handle_remove_ban' ) );
		add_action( 'admin_post_olisec_remove_range_review', array( __CLASS__, 'handle_remove_range_review' ) );
		add_action( 'admin_post_olisec_confirm_range_review', array( __CLASS__, 'handle_confirm_range_review' ) );
		add_action( 'admin_post_olisec_scan_now', array( __CLASS__, 'handle_scan_now' ) );
		add_action( 'admin_post_olisec_reset_baseline', array( __CLASS__, 'handle_reset_baseline' ) );
		add_action( 'admin_post_olisec_export_log', array( __CLASS__, 'handle_export_log' ) );
		add_action( 'admin_post_olisec_accept_findings', array( __CLASS__, 'handle_accept_findings' ) );
		add_action( 'admin_post_olisec_trust_package', array( __CLASS__, 'handle_trust_package' ) );
		add_action( 'admin_post_olisec_approved_packages', array( __CLASS__, 'handle_approved_packages' ) );
		add_action( 'admin_post_olisec_create_encryption_key', array( 'Olisec_Key_Setup', 'handle_post' ) );
		add_action( 'admin_post_olisec_rekey_secrets', array( 'Olisec_Key_Setup', 'handle_rekey' ) );
		add_action( 'admin_post_olisec_export_findings', array( __CLASS__, 'handle_export_findings' ) );
		add_action( 'admin_post_olisec_export_user_audit', array( __CLASS__, 'handle_export_user_audit' ) );
		add_action( 'admin_post_olisec_meta_batch', array( __CLASS__, 'handle_meta_batch' ) );
		add_action( 'admin_post_olisec_meta_batch_reset', array( __CLASS__, 'handle_meta_batch_reset' ) );
		add_action( 'admin_post_olisec_meta_restore', array( __CLASS__, 'handle_meta_restore' ) );
		add_action( 'admin_post_olisec_headers_scan', array( 'Olisec_Header_Scan', 'handle_scan' ) );
		add_action( 'admin_post_olisec_headers_enable', array( 'Olisec_Header_Scan', 'handle_enable' ) );
	}

	/**
	 * Capability required to manage the plugin.
	 *
	 * @return string
	 */
	public static function capability() {
		/**
		 * Filters the capability required to manage the plugin.
		 *
		 * @param string $capability Capability.
		 */
		return (string) apply_filters( 'olisec_manage_capability', 'manage_options' );
	}

	/**
	 * Settings page URL.
	 *
	 * @param string               $tab  Tab.
	 * @param array<string, mixed> $args Extra args.
	 * @return string
	 */
	public static function url( $tab = 'overview', array $args = array() ) {
		$query = array(
			'page' => self::SLUG,
			'tab'  => $tab,
		);
		return add_query_arg( array_merge( $query, $args ), admin_url( 'options-general.php' ) );
	}

	/**
	 * Adds the menu entry.
	 *
	 * @return void
	 */
	public static function menu() {
		add_options_page(
			__( 'Oli Security & 2FA', 'oli-security' ),
			__( 'Oli Security', 'oli-security' ),
			self::capability(),
			self::SLUG,
			array( __CLASS__, 'render' )
		);
	}

	/**
	 * Registers the option.
	 *
	 * @return void
	 */
	public static function register_setting() {
		static $registered = false;
		if ( $registered ) {
			return;
		}
		$registered = true;
		register_setting(
			'olisec_settings',
			Olisec_Settings::OPTION,
			array(
				'type'              => 'array',
				'show_in_rest'      => false,
				// Sanitizes every key of the option (see Olisec_Settings::sanitize_value()).
				'sanitize_callback' => array( 'Olisec_Settings', 'sanitize_input' ),
			)
		);
	}

	/**
	 * Focus target for the custom login URL, captured before the transient is deleted.
	 *
	 * @var string|null
	 */
	private static $hide_login_focus = null;

	/**
	 * Styles.
	 *
	 * @param string $hook Screen hook.
	 * @return void
	 */
	public static function enqueue( $hook ) {
		if ( 'settings_page_' . self::SLUG !== $hook ) {
			return;
		}
		wp_enqueue_style( 'olisec-admin', OLISEC_URL . 'assets/css/admin.css', array(), OLISEC_VERSION );
		wp_enqueue_script( 'olisec-admin', OLISEC_URL . 'assets/js/admin.js', array(), OLISEC_VERSION, true );
		$focus = get_transient( 'olisec_hide_login_focus_' . get_current_user_id() );
		if ( $focus ) {
			delete_transient( 'olisec_hide_login_focus_' . get_current_user_id() );
		}
		self::$hide_login_focus = is_string( $focus ) ? $focus : '';
		wp_localize_script(
			'olisec-admin',
			'olisecAdmin',
			array(
				'homeUrl'       => home_url( '/' ),
				'trailingSlash' => '/' === substr( (string) user_trailingslashit( 'x' ), -1 ),
				/* translators: %s: full login URL wrapped in code by the script. */
				'fullUrlLabel'  => __( 'Full URL: %s', 'oli-security' ),
				'focusField'    => is_string( $focus ) ? $focus : '',
			)
		);
	}

	/**
	 * Plugin list link.
	 *
	 * @param string[] $links Links.
	 * @return string[]
	 */
	public static function action_links( $links ) {
		array_unshift( $links, '<a href="' . esc_url( self::url() ) . '">' . esc_html__( 'Settings', 'oli-security' ) . '</a>' );
		return $links;
	}

	/**
	 * Tabs.
	 *
	 * @return array<string, string>
	 */
	public static function tabs() {
		$tabs = array(
			'overview'  => __( 'Overview', 'oli-security' ),
			'twofa'     => __( 'Two-factor', 'oli-security' ),
			'passwords' => __( 'Passwords', 'oli-security' ),
			'login'     => __( 'Login security', 'oli-security' ),
			'files'     => __( 'File changes', 'oli-security' ),
			'log'       => __( 'Activity log', 'oli-security' ),
			'hardening' => __( 'Hardening', 'oli-security' ),
			'headers'   => __( 'Headers', 'oli-security' ),
			'metadata'  => __( 'Media metadata', 'oli-security' ),
			'users'     => __( 'User audit', 'oli-security' ),
		);

		/**
		 * Filters the settings tabs. Modules add their tab here and render it on
		 * the olisec_admin_render_tab_{tab} action.
		 *
		 * @param array<string, string> $tabs Tab slug => label.
		 */
		return (array) apply_filters( 'olisec_admin_tabs', $tabs );
	}

	/**
	 * Current tab.
	 *
	 * @return string
	 */
	private static function current_tab() {
		$tab = isset( $_GET['tab'] ) ? sanitize_key( wp_unslash( $_GET['tab'] ) ) : 'overview'; // phpcs:ignore WordPress.Security.NonceVerification.Recommended -- Navigation only.
		return array_key_exists( $tab, self::tabs() ) ? $tab : 'overview';
	}

	/**
	 * Renders the page.
	 *
	 * @return void
	 */
	public static function render() {
		if ( ! current_user_can( self::capability() ) ) {
			wp_die( esc_html__( 'Sorry, you are not allowed to access this page.', 'oli-security' ) );
		}

		$tab = self::current_tab();

		echo '<div class="wrap olisec-wrap">';
		echo '<h1>' . esc_html__( 'Oli Security & 2FA', 'oli-security' ) . '</h1>';
		echo '<span id="olisec-copy-live" class="screen-reader-text" aria-live="polite"></span>';

		// options-general.php already prints settings errors from admin-header.php.
		self::render_notice();

		echo '<nav class="nav-tab-wrapper">';
		foreach ( self::tabs() as $key => $label ) {
			printf(
				'<a href="%1$s" class="nav-tab%2$s"%3$s>%4$s</a>',
				esc_url( self::url( $key ) ),
				$key === $tab ? ' nav-tab-active' : '',
				$key === $tab ? ' aria-current="page"' : '',
				esc_html( $label )
			);
		}
		echo '</nav>';

		switch ( $tab ) {
			case 'twofa':
				self::render_twofa();
				break;
			case 'passwords':
				self::render_passwords();
				break;
			case 'login':
				self::render_login();
				break;
			case 'files':
				self::render_files();
				break;
			case 'log':
				self::render_log();
				break;
			case 'hardening':
				self::render_hardening();
				break;
			case 'headers':
				self::render_headers();
				break;
			case 'metadata':
				self::render_metadata();
				break;
			case 'users':
				self::render_users();
				break;
			default:
				if ( 'overview' !== $tab && has_action( 'olisec_admin_render_tab_' . $tab ) ) {
					/**
					 * Renders a tab added with the olisec_admin_tabs filter.
					 */
					do_action( 'olisec_admin_render_tab_' . $tab );
					break;
				}
				self::render_overview();
		}

		echo '</div>';
	}

	/**
	 * Notice after admin-post actions.
	 *
	 * @return void
	 */
	private static function render_notice() {
		$notice   = isset( $_GET['olisec_notice'] ) ? sanitize_key( wp_unslash( $_GET['olisec_notice'] ) ) : ''; // phpcs:ignore WordPress.Security.NonceVerification.Recommended -- Display only.
		$messages = array(
			'released'              => __( 'Lockouts released.', 'oli-security' ),
			'scan_started'          => __( 'A file scan has been started in the background.', 'oli-security' ),
			'scan_running'          => __( 'A file scan is already running.', 'oli-security' ),
			'baseline_reset'        => __( 'The baseline has been deleted. The next scan rebuilds it.', 'oli-security' ),
			'approved_saved'        => __( 'Approved plugins and themes were saved.', 'oli-security' ),
			'approved_refused'      => __( 'Approved plugins and themes were not changed. Enter your current password or a current two-factor code.', 'oli-security' ),
			'package_trusted'       => __( 'The installation was accepted and the slug was added to Approved plugins and themes.', 'oli-security' ),
			'trust_refused'         => __( 'The installation was not accepted. Enter your current password or a current two-factor code.', 'oli-security' ),
			'key_rekeyed'           => __( 'Your two-factor codes are now encrypted with the dedicated key from wp-config.php.', 'oli-security' ),
			'key_protected'         => __( 'Two-factor codes are protected.', 'oli-security' ),
			'key_refused'           => __( 'The line was not shown. Enter your current password or a current two-factor code.', 'oli-security' ),
			'key_failed'            => __( 'A key could not be generated. Nothing was changed.', 'oli-security' ),
			'key_rekey_partial'     => __( 'Some two-factor codes could not be read and were not re-encrypted. Those accounts need to set up two-factor authentication again.', 'oli-security' ),
			'key_manual'            => __( 'Add the dedicated key to wp-config.php first. The steps are on this page.', 'oli-security' ),
			'meta_batch_reset'      => __( 'The media metadata batch cursor has been reset.', 'oli-security' ),
			'meta_restored'         => __( 'The metadata backup was restored over the current file.', 'oli-security' ),
			'headers_busy'          => __( 'An analysis is already running.', 'oli-security' ),
			'headers_enabled'       => __( 'The header was enabled. The homepage was analysed again.', 'oli-security' ),
			'headers_enabled_stale' => __( 'The header was enabled. Analyse the homepage again to refresh the estimate.', 'oli-security' ),
		);

		$hide_notice = Olisec_Hide_Login::consume_notice();
		if ( $hide_notice ) {
			if ( 'disabled' === $hide_notice['type'] ) {
				echo '<div class="notice notice-success is-dismissible" role="status" id="olisec-hide-login-success" tabindex="-1"><p>' . esc_html__( 'The custom login URL is off. wp-login.php works as usual again.', 'oli-security' ) . '</p></div>';
			} elseif ( ! empty( $hide_notice['url'] ) ) {
				echo '<div class="notice notice-success is-dismissible" role="status" id="olisec-hide-login-success" tabindex="-1"><p>';
				echo wp_kses(
					sprintf(
						/* translators: %s: full login URL in a code element. */
						__( 'Your new login URL is %s', 'oli-security' ),
						'<code data-olisec-login-url="notice">' . esc_html( $hide_notice['url'] ) . '</code>'
					),
					array(
						'code' => array(
							'data-olisec-login-url' => true,
						),
					)
				);
				echo ' <button type="button" class="button" data-olisec-copy="[data-olisec-login-url=notice]" data-olisec-copied="' . esc_attr__( 'Copied', 'oli-security' ) . '" aria-label="' . esc_attr__( 'Copy login URL', 'oli-security' ) . '">' . esc_html__( 'Copy', 'oli-security' ) . '</button> ';
				echo esc_html__( 'Bookmark this address.', 'oli-security' );
				echo '</p></div>';
			}
		}

		if ( 'ban_added' === $notice ) {
			$value = get_transient( 'olisec_ban_notice_value_' . get_current_user_id() );
			delete_transient( 'olisec_ban_notice_value_' . get_current_user_id() );
			$value               = is_string( $value ) ? $value : '';
			$messages[ $notice ] = sprintf(
				/* translators: %s: IP or CIDR. */
				__( 'The address %s has been banned.', 'oli-security' ),
				$value
			);
		}
		if ( 'ban_removed' === $notice ) {
			$value = get_transient( 'olisec_ban_notice_value_' . get_current_user_id() );
			delete_transient( 'olisec_ban_notice_value_' . get_current_user_id() );
			$value               = is_string( $value ) ? $value : '';
			$messages[ $notice ] = sprintf(
				/* translators: %s: IP or CIDR. */
				__( 'The ban on %s has been removed.', 'oli-security' ),
				$value
			);
		}
		if ( 'ban_error' === $notice ) {
			$err = get_transient( 'olisec_ban_error_' . get_current_user_id() );
			delete_transient( 'olisec_ban_error_' . get_current_user_id() );
			$messages[ $notice ] = is_string( $err ) ? $err : '';
		}
		$self_warn = get_transient( 'olisec_ban_self_warning_' . get_current_user_id() );
		if ( is_string( $self_warn ) && '' !== $self_warn ) {
			delete_transient( 'olisec_ban_self_warning_' . get_current_user_id() );
			echo '<div class="notice notice-warning is-dismissible" role="alert"><p>' . esc_html(
				sprintf(
					/* translators: %s: IP or CIDR. */
					__( 'This ban includes your current IP address. If you are locked out, run: wp oli-security bans remove %s', 'oli-security' ),
					$self_warn
				)
			) . '</p></div>';
		}
		if ( 'meta_restore_failed' === $notice ) {
			$messages[ $notice ] = __( 'Could not restore the metadata backup. Check the attachment ID and that a backup still exists.', 'oli-security' );
		}
		if ( 'meta_batch' === $notice ) {
			$messages[ $notice ] = sprintf(
				/* translators: 1: processed, 2: stripped, 3: failed, 4: skipped. */
				__( 'Batch step finished: %1$d processed, %2$d stripped, %3$d failed, %4$d skipped.', 'oli-security' ),
				isset( $_GET['processed'] ) ? absint( $_GET['processed'] ) : 0, // phpcs:ignore WordPress.Security.NonceVerification.Recommended
				isset( $_GET['stripped'] ) ? absint( $_GET['stripped'] ) : 0, // phpcs:ignore WordPress.Security.NonceVerification.Recommended
				isset( $_GET['failed'] ) ? absint( $_GET['failed'] ) : 0, // phpcs:ignore WordPress.Security.NonceVerification.Recommended
				isset( $_GET['skipped'] ) ? absint( $_GET['skipped'] ) : 0 // phpcs:ignore WordPress.Security.NonceVerification.Recommended
			);
		}
		if ( 'headers_enable_error' === $notice ) {
			$err = get_transient( 'olisec_headers_enable_error_' . get_current_user_id() );
			delete_transient( 'olisec_headers_enable_error_' . get_current_user_id() );
			$messages[ $notice ] = is_string( $err ) ? $err : '';
		}
		if ( 'range_confirmed' === $notice ) {
			$value = get_transient( 'olisec_range_notice_' . get_current_user_id() );
			delete_transient( 'olisec_range_notice_' . get_current_user_id() );
			$value               = is_string( $value ) ? $value : '';
			$messages[ $notice ] = sprintf(
				/* translators: %s: IP address or CIDR range. */
				__( 'The allowlist entry %s is active again.', 'oli-security' ),
				$value
			);
		}
		if ( 'range_confirm_refused' === $notice ) {
			$value = get_transient( 'olisec_range_notice_' . get_current_user_id() );
			delete_transient( 'olisec_range_notice_' . get_current_user_id() );
			$messages[ $notice ] = is_string( $value ) ? $value : '';
		}
		if ( 'accepted' === $notice ) {
			$count               = isset( $_GET['count'] ) ? absint( $_GET['count'] ) : 0; // phpcs:ignore WordPress.Security.NonceVerification.Recommended -- Display only.
			$messages[ $notice ] = sprintf(
				/* translators: %d: number of findings. */
				_n( '%d finding accepted: the file is now part of the approved baseline.', '%d findings accepted: the files are now part of the approved baseline.', $count, 'oli-security' ),
				$count
			);
		}
		if ( isset( $messages[ $notice ] ) && '' !== $messages[ $notice ] ) {
			if ( false !== strpos( $notice, 'failed' ) || 'ban_error' === $notice || 'headers_enable_error' === $notice || 'range_confirm_refused' === $notice || 'approved_refused' === $notice || 'trust_refused' === $notice || 'key_refused' === $notice ) {
				$class = 'notice-error';
				$role  = 'alert';
			} elseif ( 'headers_busy' === $notice ) {
				$class = 'notice-info';
				$role  = 'status';
			} elseif ( 'key_manual' === $notice || 'key_rekey_partial' === $notice || 'ban_self_warning' === $notice ) {
				$class = 'notice-warning';
				$role  = 'alert';
			} else {
				$class = 'notice-success';
				$role  = 'status';
			}
			$focus = ( isset( $_GET['olisec_focus'] ) && 'notice' === sanitize_key( wp_unslash( $_GET['olisec_focus'] ) ) ) ? ' data-olisec-focus="1" tabindex="-1"' : ''; // phpcs:ignore WordPress.Security.NonceVerification.Recommended -- Display only.
			echo '<div class="notice ' . esc_attr( $class ) . ' is-dismissible" role="' . esc_attr( $role ) . '"' . $focus . '><p>' . esc_html( $messages[ $notice ] ) . '</p></div>'; // phpcs:ignore WordPress.Security.EscapeOutput.OutputNotEscaped -- $focus is a fixed attribute string.
		}
	}

	/*
	 * ------------------------------------------------------------------
	 * Field helpers.
	 * ------------------------------------------------------------------
	 */

	/**
	 * Opens a settings form for a tab.
	 *
	 * @param string $tab Tab.
	 * @return void
	 */
	private static function form_open( $tab ) {
		self::$form_tab = $tab;
		echo '<form method="post" action="' . esc_url( admin_url( 'options.php' ) ) . '">';
		settings_fields( 'olisec_settings' );
		echo '<input type="hidden" name="' . esc_attr( Olisec_Settings::OPTION ) . '[_tab]" value="' . esc_attr( $tab ) . '" />';
		echo '<table class="form-table" role="presentation"><tbody>';
	}

	/**
	 * Closes a settings form.
	 *
	 * @return void
	 */
	private static function form_close() {
		if ( in_array( self::$form_tab, array( 'twofa', 'login', 'hardening', 'files' ), true ) ) {
			self::render_reauth_row();
		}
		echo '</tbody></table>';
		if ( in_array( self::$form_tab, array( 'twofa', 'login', 'hardening', 'files' ), true ) ) {
			echo '<noscript><p class="description">' . esc_html__( 'If you change a protected setting, save the form. You will be asked to confirm it is you before that change is kept.', 'oli-security' ) . '</p></noscript>';
		}
		submit_button();
		echo '</form>';
	}

	/**
	 * Data attributes that show the confirmation row when this control changes.
	 *
	 * @param string $mode off|role-remove|decrease|xmlrpc|ip-header. Empty disables watching.
	 * @param string $was  Value currently saved.
	 * @return string
	 */
	private static function watch_attr( $mode, $was ) {
		if ( '' === $mode ) {
			return '';
		}
		return ' data-olisec-watch="' . esc_attr( $mode ) . '" data-olisec-was="' . esc_attr( (string) $was ) . '"';
	}

	/**
	 * Field name attribute.
	 *
	 * @param string $key Key.
	 * @return string
	 */
	private static function name( $key ) {
		return Olisec_Settings::OPTION . '[' . $key . ']';
	}

	/**
	 * Note shown for constant-locked settings.
	 *
	 * @param string $key Key.
	 * @return void
	 */
	private static function locked_note( $key ) {
		if ( Olisec_Settings::is_locked( $key ) ) {
			echo '<p class="description olisec-locked">' . esc_html(
				sprintf(
					/* translators: %s: PHP constant name. */
					__( 'Defined by the %s constant.', 'oli-security' ),
					Olisec_Settings::constant_name( $key )
				)
			) . '</p>';
		}
	}

	/**
	 * Row start.
	 *
	 * @param string $key   Key.
	 * @param string $label Label.
	 * @return void
	 */
	private static function row_open( $key, $label ) {
		echo '<tr><th scope="row"><label for="olisec-' . esc_attr( $key ) . '">' . esc_html( $label ) . '</label></th><td>';
	}

	/**
	 * Row end with description.
	 *
	 * @param string $key         Key.
	 * @param string $description Description.
	 * @return void
	 */
	private static function row_close( $key, $description ) {
		if ( '' !== $description ) {
			echo '<p class="description">' . esc_html( $description ) . '</p>';
		}
		self::locked_note( $key );
		echo '</td></tr>';
	}

	/**
	 * Checkbox field.
	 *
	 * @param string $key         Key.
	 * @param string $label       Row label.
	 * @param string $text        Checkbox text.
	 * @param string $description Description.
	 * @return void
	 */
	private static function checkbox( $key, $label, $text, $description = '', $watch = '' ) {
		$on = (bool) Olisec_Settings::get( $key );
		if ( Olisec_Settings::is_locked( $key ) ) {
			$watch = '';
		}
		self::row_open( $key, $label );
		printf(
			'<label><input type="checkbox" id="olisec-%1$s" name="%2$s" value="1" %3$s %4$s%5$s /> %6$s</label>',
			esc_attr( $key ),
			esc_attr( self::name( $key ) ),
			checked( $on, true, false ),
			disabled( Olisec_Settings::is_locked( $key ), true, false ),
			self::watch_attr( $watch, $on ? '1' : '0' ), // phpcs:ignore WordPress.Security.EscapeOutput.OutputNotEscaped -- Escaped in watch_attr().
			esc_html( $text )
		);
		self::row_close( $key, $description );
	}

	/**
	 * Number field.
	 *
	 * @param string $key         Key.
	 * @param string $label       Label.
	 * @param string $unit        Unit text.
	 * @param string $description Description.
	 * @return void
	 */
	private static function number( $key, $label, $unit, $description = '', $watch = '' ) {
		$schema = Olisec_Settings::schema();
		$value  = (int) Olisec_Settings::get( $key );
		if ( Olisec_Settings::is_locked( $key ) ) {
			$watch = '';
		}
		self::row_open( $key, $label );
		printf(
			'<input type="number" class="small-text" id="olisec-%1$s" name="%2$s" value="%3$d" min="%4$d" max="%5$d" %6$s%7$s /> %8$s',
			esc_attr( $key ),
			esc_attr( self::name( $key ) ),
			absint( $value ),
			(int) $schema[ $key ]['min'],
			(int) $schema[ $key ]['max'],
			disabled( Olisec_Settings::is_locked( $key ), true, false ),
			self::watch_attr( $watch, (string) $value ), // phpcs:ignore WordPress.Security.EscapeOutput.OutputNotEscaped -- Escaped in watch_attr().
			esc_html( $unit )
		);
		self::row_close( $key, $description );
	}

	/**
	 * Textarea for list settings (one entry per line).
	 *
	 * @param string $key         Key.
	 * @param string $label       Label.
	 * @param string $description Description.
	 * @return void
	 */
	private static function textarea( $key, $label, $description = '', $watch = '' ) {
		$value = implode( "\n", (array) Olisec_Settings::get( $key ) );
		if ( Olisec_Settings::is_locked( $key ) ) {
			$watch = '';
		}
		self::row_open( $key, $label );
		printf(
			'<textarea class="large-text code" rows="5" id="olisec-%1$s" name="%2$s" %3$s%4$s>%5$s</textarea>',
			esc_attr( $key ),
			esc_attr( self::name( $key ) ),
			disabled( Olisec_Settings::is_locked( $key ), true, false ),
			self::watch_attr( $watch, $value ), // phpcs:ignore WordPress.Security.EscapeOutput.OutputNotEscaped -- Escaped in watch_attr().
			esc_textarea( $value )
		);
		self::row_close( $key, $description );
	}

	/**
	 * Select / radio list.
	 *
	 * @param string                $key         Key.
	 * @param string                $label       Label.
	 * @param array<string, string> $choices     Choices.
	 * @param string                $description Description.
	 * @return void
	 */
	private static function select( $key, $label, array $choices, $description = '', $watch = '' ) {
		$current = (string) Olisec_Settings::get( $key );
		if ( Olisec_Settings::is_locked( $key ) ) {
			$watch = '';
		}
		self::row_open( $key, $label );
		printf(
			'<select id="olisec-%1$s" name="%2$s" %3$s%4$s>',
			esc_attr( $key ),
			esc_attr( self::name( $key ) ),
			disabled( Olisec_Settings::is_locked( $key ), true, false ),
			self::watch_attr( $watch, $current ) // phpcs:ignore WordPress.Security.EscapeOutput.OutputNotEscaped -- Escaped in watch_attr().
		);
		foreach ( $choices as $value => $text ) {
			printf( '<option value="%1$s" %2$s>%3$s</option>', esc_attr( $value ), selected( Olisec_Settings::get( $key ), $value, false ), esc_html( $text ) );
		}
		echo '</select>';
		self::row_close( $key, $description );
	}

	/*
	 * ------------------------------------------------------------------
	 * Tabs.
	 * ------------------------------------------------------------------
	 */

	/**
	 * Overview tab.
	 *
	 * @return void
	 */
	private static function render_overview() {
		Olisec_Key_Setup::render();

		$plugin  = Olisec_Plugin::instance();
		$last    = get_option( Olisec_File_Scanner::LAST );
		$counts  = count_users();
		$enabled = 0;

		if ( $plugin->two_factor_loaded() ) {
			$users = get_users(
				array(
					'fields' => 'ID',
					'number' => 1000,
				)
			);
			foreach ( $users as $user_id ) {
				$user = get_userdata( (int) $user_id );
				if ( $user && Olisec_Two_Factor::has_method( $user ) ) {
					++$enabled;
				}
			}
		}

		$measures = Olisec_Hardening::measure_counts();

		$recent = Olisec_Activity_Log::query(
			array(
				'date_from' => wp_date( 'Y-m-d', time() - DAY_IN_SECONDS ),
				'per_page'  => 1,
			)
		);

		echo '<div class="olisec-cards">';

		self::card(
			__( 'Two-factor authentication', 'oli-security' ),
			$plugin->two_factor_loaded()
				/* translators: 1: users with two-factor, 2: total users. */
				? sprintf( __( '%1$d of %2$d users have set up two-factor authentication.', 'oli-security' ), $enabled, (int) $counts['total_users'] )
				: ( 'off_constant' === Olisec_Plugin::two_factor_state() ? __( 'Off: the OLISEC_DISABLE_2FA constant is defined in wp-config.php.', 'oli-security' ) : __( 'Disabled.', 'oli-security' ) ),
			'twofa'
		);

		$login_parts = array();
		if ( Olisec_Hide_Login::enabled() ) {
			$login_parts[] = __( 'Custom login URL enabled.', 'oli-security' );
		}
		if ( Olisec_Lockout::enabled() ) {
			$n             = count( Olisec_Lockout::list_active() );
			$login_parts[] = sprintf(
				/* translators: %d: number of lockouts. */
				_n( '%d active lockout.', '%d active lockouts.', $n, 'oli-security' ),
				$n
			);
		} else {
			$login_parts[] = __( 'Login limiting is disabled.', 'oli-security' );
		}
		$ban_count = Olisec_Bans::count();
		if ( $ban_count > 0 || Olisec_Hide_Login::enabled() ) {
			$login_parts[] = sprintf(
				/* translators: %d: number of permanent bans. */
				_n( '%d permanent ban.', '%d permanent bans.', $ban_count, 'oli-security' ),
				$ban_count
			);
		}
		self::card( __( 'Login security', 'oli-security' ), implode( ' ', $login_parts ), 'login' );

		$admin_score = Olisec_Password_Policy::score_for_role( 'administrator' );
		self::card(
			__( 'Passwords', 'oli-security' ),
			sprintf(
				/* translators: 1: strength label, 2: on/off. */
				__( 'Minimum strength: %1$s for administrators. Compromised-password check %2$s.', 'oli-security' ),
				Olisec_Password_Policy::score_label( $admin_score ),
				Olisec_Password_Policy::hibp_enabled() ? __( 'on', 'oli-security' ) : __( 'off', 'oli-security' )
			),
			'passwords'
		);

		if ( Olisec_File_Scanner::is_running() ) {
			$scan_text = __( 'A scan is running.', 'oli-security' );
		} elseif ( is_array( $last ) && isset( $last['status'] ) ) {
			$scan_text = sprintf(
				/* translators: 1: date, 2: scan status, 3: number of findings. */
				__( 'Last scan: %1$s, %2$s, %3$d findings waiting for review.', 'oli-security' ),
				wp_date( get_option( 'date_format' ) . ' ' . get_option( 'time_format' ), (int) $last['finished'] ),
				self::scan_status_label( (string) $last['status'] ),
				Olisec_File_Scanner::finding_counts()['total']
			);
		} else {
			$scan_text = __( 'No scan has run yet.', 'oli-security' );
		}
		self::card( __( 'File changes', 'oli-security' ), $scan_text, 'files' );

		/* translators: %d: number of events. */
		self::card( __( 'Activity log', 'oli-security' ), sprintf( _n( '%d event in the last 24 hours.', '%d events in the last 24 hours.', $recent['total'], 'oli-security' ), $recent['total'] ), 'log' );

		self::card(
			__( 'Hardening', 'oli-security' ),
			sprintf(
				/* translators: 1: enabled measures, 2: total measures. */
				__( '%1$d of %2$d measures enabled.', 'oli-security' ),
				$measures['enabled'],
				$measures['total']
			),
			'hardening'
		);

		$header_on = 0;
		foreach ( array( 'headers_hsts', 'headers_xcto', 'headers_xfo', 'headers_referrer', 'headers_permissions', 'headers_csp_report_only' ) as $key ) {
			$header_on += Olisec_Settings::get( $key ) ? 1 : 0;
		}
		$header_text = sprintf(
			/* translators: %d: number of enabled headers. */
			__( '%d header groups enabled.', 'oli-security' ),
			$header_on
		);
		$header_scan = Olisec_Header_Scan::cached();
		if ( is_array( $header_scan ) && ! empty( $header_scan['ok'] ) && isset( $header_scan['headers'] ) && is_array( $header_scan['headers'] ) ) {
			$header_grade = Olisec_Header_Scan::grade( $header_scan['headers'], ! empty( $header_scan['https'] ) );
			$header_text .= ' ' . sprintf(
				/* translators: 1: grade letter, 2: date and time. */
				__( 'Last estimate: %1$s on %2$s.', 'oli-security' ),
				$header_grade['letter'],
				wp_date( get_option( 'date_format' ) . ' ' . get_option( 'time_format' ), isset( $header_scan['at'] ) ? (int) $header_scan['at'] : time() )
			);
		}
		self::card( __( 'Security headers', 'oli-security' ), $header_text, 'headers' );
		self::card( __( 'User audit', 'oli-security' ), __( 'Administrators and editors with two-factor status and last login.', 'oli-security' ), 'users' );

		echo '</div>';

		echo '<p class="description">' . esc_html__( 'This plugin makes no external requests, except the optional comparison of WordPress core files with the official checksums (off by default).', 'oli-security' ) . '</p>';
		if ( Olisec_Password_Policy::hibp_enabled() ) {
			echo '<p class="description">' . esc_html__( 'The optional Have I Been Pwned check, when enabled, sends a 5-character password-hash prefix to that service. Nothing else leaves the site.', 'oli-security' ) . '</p>';
		}
	}

	/**
	 * Overview card.
	 *
	 * @param string $title Title.
	 * @param string $text  Text.
	 * @param string $tab   Tab link.
	 * @return void
	 */
	private static function card( $title, $text, $tab ) {
		printf(
			'<div class="olisec-card"><h2>%1$s</h2><p>%2$s</p><p><a href="%3$s">%4$s</a></p></div>',
			esc_html( $title ),
			esc_html( $text ),
			esc_url( self::url( $tab ) ),
			esc_html__( 'Configure', 'oli-security' )
		);
	}

	/**
	 * Password or two-factor code, shown only after a protected control changes.
	 *
	 * The row is hidden until JavaScript sees a change. If JavaScript did not run,
	 * a refused save sets a short-lived flag so the next page shows the fields.
	 *
	 * @return void
	 */
	private static function render_reauth_row() {
		$user = wp_get_current_user();
		$show = '1' === (string) get_transient( 'olisec_reauth_prompt_' . $user->ID );
		if ( $show ) {
			delete_transient( 'olisec_reauth_prompt_' . $user->ID );
		}
		$needs_code = Olisec_Two_Factor::uses_2fa( $user );

		echo '<tr id="olisec-reauth"' . ( $show ? '' : ' hidden="hidden"' ) . '>';
		echo '<th scope="row"><label for="olisec_current_password">' . esc_html__( 'Confirm it is you', 'oli-security' ) . '</label></th><td>';
		echo '<input type="password" id="olisec_current_password" name="olisec_current_password" class="regular-text" autocomplete="current-password" />';
		if ( $needs_code ) {
			echo '<p><label for="olisec_reauth_code">' . esc_html__( 'Or a current two-factor code', 'oli-security' ) . '</label><br />';
			echo '<input type="text" id="olisec_reauth_code" name="olisec_reauth_code" class="regular-text" autocomplete="one-time-code" maxlength="20" /></p>';
		}
		echo '<p class="description">' . esc_html__( 'Shown only when this form turns two-factor off, removes a required role, lengthens the grace period, turns off login limiting or automatic bans, turns off the custom login URL, turns XML-RPC back on, reads the client IP from a proxy header, adds or widens an allowlist or trusted-proxy entry, turns application passwords on, allows more login attempts, shortens a lockout or a ban, turns the file scan off, turns on automatic acceptance of new installs, or stops the weakening or package-replaced email. Enter your current password or a two-factor code. The password is not stored.', 'oli-security' ) . '</p>';
		echo '</td></tr>';
	}

	/**
	 * Two-factor tab.
	 *
	 * @return void
	 */
	private static function render_twofa() {
		if ( 'off_constant' === Olisec_Plugin::two_factor_state() ) {
			echo '<div class="notice notice-error inline"><p>' . esc_html__( 'Two-factor authentication is off because the OLISEC_DISABLE_2FA constant is defined in wp-config.php. Remove it to turn two-factor authentication back on.', 'oli-security' ) . '</p></div>';
		}

		self::form_open( 'twofa' );

		self::checkbox( 'tfa_enabled', __( 'Two-factor authentication', 'oli-security' ), __( 'Enable two-factor authentication', 'oli-security' ), __( 'Users set up their methods on their profile screen: authenticator app (TOTP), email codes and backup codes.', 'oli-security' ), 'off' );

		echo '<tr><th scope="row">' . esc_html__( 'Recommended setup', 'oli-security' ) . '</th><td>';
		echo '<p class="description">' . esc_html__( 'Check Administrator and Editor, and any other role that should set up two-factor authentication. Only a checked role is required. Leave a short grace period so existing accounts can enrol before access is limited to the profile screen.', 'oli-security' ) . '</p>';
		echo '</td></tr>';

		self::row_open( 'tfa_enforced_roles', __( 'Required for roles', 'oli-security' ) );
		$selected = (array) Olisec_Settings::get( 'tfa_enforced_roles' );
		$locked   = Olisec_Settings::is_locked( 'tfa_enforced_roles' );
		echo '<fieldset>';
		foreach ( wp_roles()->get_names() as $role => $name ) {
			$on = in_array( $role, $selected, true );
			printf(
				'<label><input type="checkbox" name="%1$s[]" value="%2$s" %3$s %4$s%5$s /> %6$s</label><br />',
				esc_attr( self::name( 'tfa_enforced_roles' ) ),
				esc_attr( $role ),
				checked( $on, true, false ),
				disabled( $locked, true, false ),
				$locked ? '' : self::watch_attr( 'role-remove', $on ? '1' : '0' ), // phpcs:ignore WordPress.Security.EscapeOutput.OutputNotEscaped -- Escaped in watch_attr().
				esc_html( translate_user_role( $name ) )
			);
		}
		echo '</fieldset>';
		self::row_close( 'tfa_enforced_roles', __( 'Users with a checked role must set up two-factor authentication. Recommended: Administrator and Editor. A role is required only when its box is checked. What the role can do does not add it.', 'oli-security' ) );

		self::number( 'tfa_grace_days', __( 'Grace period', 'oli-security' ), __( 'days', 'oli-security' ), __( 'Counted from the first login after the requirement applies. Afterwards, the dashboard is limited to the profile screen until a method is set up.', 'oli-security' ), 'increase' );
		self::checkbox( 'tfa_email_enabled', __( 'Email codes', 'oli-security' ), __( 'Let users choose email codes as their method', 'oli-security' ), __( 'Off by default. Email codes are weaker than an authenticator app because the same mailbox receives password reset links. They are only sent to users who enable them on their profile, never as an automatic fallback (backup codes are the fallback). Codes are valid 15 minutes.', 'oli-security' ) );
		self::checkbox( 'tfa_remember_enabled', __( 'Trusted devices', 'oli-security' ), __( 'Let users skip the second step on a trusted device', 'oli-security' ), __( 'Uses a signed, HttpOnly cookie. Changing the password or resetting two-factor revokes all trusted devices.', 'oli-security' ) );
		self::number( 'tfa_remember_days', __( 'Trust duration', 'oli-security' ), __( 'days', 'oli-security' ) );
		self::select(
			'tfa_api_policy',
			__( 'XML-RPC and API logins', 'oli-security' ),
			array(
				'app_passwords' => __( 'Require application passwords for users with two-factor (recommended)', 'oli-security' ),
				'block_xmlrpc'  => __( 'Block XML-RPC completely for users with two-factor; REST requires application passwords', 'oli-security' ),
			),
			__( 'A regular password is never accepted over XML-RPC or the REST API for users with two-factor authentication.', 'oli-security' )
		);
		self::checkbox( 'app_passwords_enabled', __( 'Application passwords', 'oli-security' ), __( 'Allow application passwords on this site', 'oli-security' ), __( 'On by default, which is the WordPress behaviour. Turning them on after they were off asks you to confirm it is you.', 'oli-security' ), 'on' );

		self::form_close();
	}

	/**
	 * Passwords tab.
	 *
	 * @return void
	 */
	private static function render_passwords() {
		self::form_open( 'passwords' );

		self::checkbox(
			'password_policy_enabled',
			__( 'Password policy', 'oli-security' ),
			__( 'Require a minimum password strength by role', 'oli-security' ),
			__( 'This applies the next time a password is set or changed (profile, new user, password reset or registration). Existing passwords are not rejected and nobody is signed out.', 'oli-security' )
		);

		$labels = Olisec_Password_Policy::score_labels();
		$locked = Olisec_Settings::is_locked( 'password_min_scores' );
		echo '<tr><th scope="row">' . esc_html__( 'Minimum strength', 'oli-security' ) . '</th><td><fieldset>';
		echo '<legend class="screen-reader-text"><span>' . esc_html__( 'Minimum strength', 'oli-security' ) . '</span></legend>';
		foreach ( wp_roles()->get_names() as $role => $name ) {
			$current = Olisec_Password_Policy::score_for_role( $role );
			printf(
				'<label for="olisec-password_min_scores-%1$s">%2$s</label> ',
				esc_attr( $role ),
				esc_html( translate_user_role( $name ) )
			);
			printf(
				'<select id="olisec-password_min_scores-%1$s" name="%2$s[%1$s]" %3$s>',
				esc_attr( $role ),
				esc_attr( self::name( 'password_min_scores' ) ),
				disabled( $locked, true, false )
			);
			foreach ( $labels as $value => $label ) {
				printf(
					'<option value="%1$d" %2$s>%3$s</option>',
					(int) $value,
					selected( $current, (int) $value, false ),
					esc_html( $label )
				);
			}
			echo '</select><br />';
		}
		echo '</fieldset>';
		self::row_close( 'password_min_scores', __( 'WordPress measures strength with zxcvbn (the built-in meter). Choose a higher level for privileged roles.', 'oli-security' ) );

		self::checkbox(
			'password_hibp_enabled',
			__( 'Compromised passwords', 'oli-security' ),
			__( 'Reject passwords found in known data breaches (Have I Been Pwned)', 'oli-security' ),
			__( 'Off by default. When this is on, the site sends only the first 5 characters of a SHA-1 hash of the new password to api.pwnedpasswords.com (k-anonymity). The password itself, the rest of the hash, and any account data stay on the site. Have I Been Pwned is a third-party service with its own privacy policy.', 'oli-security' )
		);

		self::form_close();
	}

	/**
	 * Login security tab.
	 *
	 * @return void
	 */
	private static function render_login() {
		self::form_open( 'login' );

		self::render_hide_login_fields();

		self::checkbox( 'lockout_enabled', __( 'Login limiting', 'oli-security' ), __( 'Lock out IP addresses and usernames after repeated failures', 'oli-security' ), '', 'off' );
		self::number( 'lockout_ip_threshold', __( 'Failures per IP', 'oli-security' ), __( 'attempts', 'oli-security' ), '', 'increase' );
		self::number( 'lockout_user_threshold', __( 'Failures per username', 'oli-security' ), __( 'attempts', 'oli-security' ), __( 'Counted from all IP addresses together, to stop distributed attacks on one account. A username lockout never blocks allowlisted IP addresses, nor browsers the user trusted at a two-factor login ("Trust this device"), so attackers cannot lock the owner out.', 'oli-security' ), 'increase' );
		self::number( 'lockout_window', __( 'Counting window', 'oli-security' ), __( 'minutes', 'oli-security' ) );
		self::number( 'lockout_duration', __( 'Lockout duration', 'oli-security' ), __( 'minutes', 'oli-security' ), '', 'decrease' );
		self::checkbox( 'lockout_progressive', __( 'Progressive lockouts', 'oli-security' ), __( 'Double the duration for each repeated lockout within 24 hours', 'oli-security' ) );
		self::number( 'lockout_max_duration', __( 'Maximum duration', 'oli-security' ), __( 'minutes', 'oli-security' ), '', 'decrease' );
		self::number( 'lockout_user_max_duration', __( 'Maximum username lockout', 'oli-security' ), __( 'minutes', 'oli-security' ), __( 'Anyone who knows a username can trigger its lockout, so username lockouts stay short (60 minutes by default) whatever the maximum above.', 'oli-security' ), 'decrease' );
		self::textarea( 'lockout_allowlist', __( 'Allowlist', 'oli-security' ), __( 'One IP address or CIDR range per line (IPv4 or IPv6). These addresses bypass lockouts, not two-factor authentication. A public prefix may be /24 or narrower for IPv4 and /48 or narrower for IPv6. 0.0.0.0/0, ::/0, private ranges and whole networks are refused. Adding or widening an entry asks you to confirm it is you.', 'oli-security' ), 'list-add' );
		self::checkbox( 'lockout_block_admin', __( '"admin" username', 'oli-security' ), __( 'Immediately lock out IP addresses trying to log in as "admin"', 'oli-security' ), __( 'Only applies when no user is called "admin".', 'oli-security' ) );
		self::checkbox( 'generic_login_errors', __( 'Login errors', 'oli-security' ), __( 'Use a generic message that does not reveal whether the username exists', 'oli-security' ), __( 'Also answers lost-password requests on wp-login.php for unknown accounts with the usual "check your email" screen.', 'oli-security' ) );
		self::checkbox( 'lockout_notify', __( 'Notifications', 'oli-security' ), __( 'Email the alert recipients when a lockout happens (maximum 10 emails per hour)', 'oli-security' ), __( 'The addresses are the Email alerts choice on the File changes tab, including when scheduled scanning is off. Nothing is sent when that choice is no email or the list is empty.', 'oli-security' ) );

		self::checkbox( 'auto_ban_enabled', __( 'Automatic ban', 'oli-security' ), __( 'Ban an IP address after repeated lockouts', 'oli-security' ), __( 'Counts IP lockouts only. Allowlisted addresses never reach a lockout, so they are never auto-banned. Client IPs recently used by administrators (including cookieless failures from those IPs) are also skipped. Duration defaults to 7 days; set 0 for a permanent ban.', 'oli-security' ), 'off' );
		self::number( 'auto_ban_lockouts', __( 'Lockouts before ban', 'oli-security' ), __( 'lockouts', 'oli-security' ), __( 'How many lockouts of the same IP within the window trigger an automatic ban.', 'oli-security' ) );
		self::number( 'auto_ban_window_hours', __( 'Automatic ban window', 'oli-security' ), __( 'hours', 'oli-security' ) );
		self::number( 'auto_ban_duration_days', __( 'Automatic ban duration', 'oli-security' ), __( 'days', 'oli-security' ), __( '0 means the ban never expires (same as a manual permanent ban). Shortening a ban that does expire, or leaving a permanent ban, asks you to confirm it is you.', 'oli-security' ), 'ban-duration' );

		self::select(
			'ip_source',
			__( 'Client IP source', 'oli-security' ),
			array(
				'remote_addr'      => __( 'REMOTE_ADDR only (default, safest)', 'oli-security' ),
				'x_forwarded_for'  => __( 'X-Forwarded-For header from trusted proxies', 'oli-security' ),
				'cf_connecting_ip' => __( 'CF-Connecting-IP header from trusted proxies', 'oli-security' ),
				'x_real_ip'        => __( 'X-Real-IP header from trusted proxies', 'oli-security' ),
			),
			__( 'Only change this when the site is behind a reverse proxy or CDN. Headers are ignored unless the request comes from a trusted proxy below; otherwise attackers could fake their IP address.', 'oli-security' ),
			'ip-header'
		);
		self::textarea( 'trusted_proxies', __( 'Trusted proxies', 'oli-security' ), __( 'IP addresses or CIDR ranges of your proxies or CDN, one per line. A prefix may be /12 or narrower for IPv4 and /32 or narrower for IPv6. Adding or widening an entry asks you to confirm it is you, whichever client IP source is selected.', 'oli-security' ), 'list-add' );

		$diagnosis = Olisec_IP::diagnose();
		echo '<tr><th scope="row">' . esc_html__( 'Detected', 'oli-security' ) . '</th><td><p>';
		echo esc_html(
			sprintf(
				/* translators: 1: REMOTE_ADDR value, 2: resolved client IP, 3: proxy headers or "-". */
				__( 'REMOTE_ADDR: %1$s, resolved client IP: %2$s, proxy headers: %3$s', 'oli-security' ),
				'' !== $diagnosis['remote'] ? $diagnosis['remote'] : '-',
				'' !== $diagnosis['client'] ? $diagnosis['client'] : '-',
				$diagnosis['headers'] ? implode( ', ', $diagnosis['headers'] ) : '-'
			)
		);
		echo '</p>';
		if ( Olisec_Health::proxy_notice_applies( $diagnosis ) ) {
			echo '<p class="olisec-warning">' . esc_html( Olisec_Health::proxy_message( $diagnosis ) ) . '</p>';
		}
		echo '</td></tr>';

		self::form_close();

		self::render_range_review();
		self::render_lockouts();
		self::render_bans();
	}

	/**
	 * Inherited ranges, outside the settings form so their buttons are not nested.
	 *
	 * Saving the Login tab does not change these. Remove drops one. Confirm turns a
	 * disabled allowlist entry back on and asks for the current password or a code.
	 *
	 * @return void
	 */
	private static function render_range_review() {
		$review = Olisec_Settings::range_review();
		$rows   = array();
		foreach ( $review['lockout_allowlist'] as $row ) {
			$row['key'] = 'lockout_allowlist';
			$rows[]     = $row;
		}
		foreach ( $review['trusted_proxies'] as $row ) {
			$row['key'] = 'trusted_proxies';
			$rows[]     = $row;
		}
		if ( ! $rows ) {
			return;
		}
		echo '<h2>' . esc_html__( 'Inherited IP ranges', 'oli-security' ) . '</h2>';
		echo '<p>' . esc_html__( 'Saving this tab leaves these entries as they are. Remove drops one. Confirm turns a disabled allowlist entry back on.', 'oli-security' ) . '</p>';
		echo '<table class="widefat striped"><thead><tr><th>' . esc_html__( 'List', 'oli-security' ) . '</th><th>' . esc_html__( 'Entry', 'oli-security' ) . '</th><th>' . esc_html__( 'State', 'oli-security' ) . '</th><th></th></tr></thead><tbody>';
		foreach ( $rows as $row ) {
			$list = 'trusted_proxies' === $row['key']
				? __( 'Trusted proxies', 'oli-security' )
				: __( 'Allowlist', 'oli-security' );
			if ( 'disabled' === $row['status'] ) {
				$state = __( 'Disabled, kept, not applied', 'oli-security' );
			} elseif ( 'confirmed' === $row['status'] ) {
				$state = __( 'Active, confirmed', 'oli-security' );
			} elseif ( 'forced' === $row['status'] ) {
				$state = __( 'Active, forced', 'oli-security' );
			} else {
				$state = __( 'Active, to review', 'oli-security' );
			}
			echo '<tr><td>' . esc_html( $list ) . '</td><td><code>' . esc_html( $row['entry'] ) . '</code></td><td>' . esc_html( $state ) . '</td><td>';
			echo '<form method="post" action="' . esc_url( admin_url( 'admin-post.php' ) ) . '" style="display:inline">';
			echo '<input type="hidden" name="action" value="olisec_remove_range_review" />';
			echo '<input type="hidden" name="key" value="' . esc_attr( $row['key'] ) . '" />';
			echo '<input type="hidden" name="entry" value="' . esc_attr( $row['entry'] ) . '" />';
			wp_nonce_field( 'olisec_remove_range_review' );
			echo '<button type="submit" class="button">' . esc_html__( 'Remove', 'oli-security' ) . '</button></form> ';
			if ( 'disabled' === $row['status'] ) {
				echo '<form method="post" action="' . esc_url( admin_url( 'admin-post.php' ) ) . '" style="display:inline">';
				echo '<input type="hidden" name="action" value="olisec_confirm_range_review" />';
				echo '<input type="hidden" name="entry" value="' . esc_attr( $row['entry'] ) . '" />';
				wp_nonce_field( 'olisec_confirm_range_review' );
				echo '<label>' . esc_html__( 'Current password', 'oli-security' ) . ' <input type="password" name="olisec_current_password" autocomplete="current-password" /></label> ';
				echo '<label>' . esc_html__( 'Two-factor code', 'oli-security' ) . ' <input type="text" name="olisec_reauth_code" autocomplete="one-time-code" /></label> ';
				echo '<button type="submit" class="button button-primary">' . esc_html__( 'Confirm', 'oli-security' ) . '</button></form>';
			}
			echo '</td></tr>';
		}
		echo '</tbody></table>';
	}

	/**
	 * Drops one inherited range. No re-authentication.
	 *
	 * @return void
	 */
	public static function handle_remove_range_review() {
		if ( ! current_user_can( self::capability() ) ) {
			wp_die( esc_html__( 'Sorry, you are not allowed to do that.', 'oli-security' ), 403 );
		}
		check_admin_referer( 'olisec_remove_range_review' );
		$key   = isset( $_POST['key'] ) ? sanitize_key( wp_unslash( $_POST['key'] ) ) : '';
		$entry = isset( $_POST['entry'] ) ? sanitize_text_field( wp_unslash( $_POST['entry'] ) ) : '';
		if ( in_array( $key, array( 'lockout_allowlist', 'trusted_proxies' ), true ) && '' !== $entry ) {
			Olisec_Settings::remove_range_review( $key, $entry, 'admin' );
		}
		wp_safe_redirect( self::url( 'login' ) );
		exit;
	}

	/**
	 * Turns a disabled allowlist entry back on after re-authentication.
	 *
	 * @return void
	 */
	public static function handle_confirm_range_review() {
		if ( ! current_user_can( self::capability() ) ) {
			wp_die( esc_html__( 'Sorry, you are not allowed to do that.', 'oli-security' ), 403 );
		}
		check_admin_referer( 'olisec_confirm_range_review' );
		$entry  = isset( $_POST['entry'] ) ? sanitize_text_field( wp_unslash( $_POST['entry'] ) ) : '';
		$result = Olisec_Settings::confirm_disabled_range( $entry );
		wp_safe_redirect( self::url( 'login', self::range_confirm_redirect_args( $result, $entry ) ) );
		exit;
	}

	/**
	 * Notice arguments after confirming an inherited allowlist entry.
	 *
	 * @param true|WP_Error $result Result of the confirmation.
	 * @param string        $entry  IP or CIDR.
	 * @return array<string, string>
	 */
	public static function range_confirm_redirect_args( $result, $entry ) {
		if ( is_wp_error( $result ) ) {
			$detail = $result->get_error_message();
			$errors = array_reverse( get_settings_errors( Olisec_Settings::OPTION ) );
			foreach ( $errors as $error ) {
				$code = isset( $error['code'] ) ? (string) $error['code'] : '';
				if ( in_array( $code, array( 'olisec_reauth_required', 'olisec_tfa_off_refused', 'olisec_reauth_nonce' ), true ) && ! empty( $error['message'] ) ) {
					$detail = (string) $error['message'];
					break;
				}
			}
			set_transient( 'olisec_range_notice_' . get_current_user_id(), $detail, MINUTE_IN_SECONDS );
			return array( 'olisec_notice' => 'range_confirm_refused' );
		}
		set_transient( 'olisec_range_notice_' . get_current_user_id(), $entry, MINUTE_IN_SECONDS );
		return array( 'olisec_notice' => 'range_confirmed' );
	}

	/**
	 * Custom login URL fields (top of the login tab).
	 *
	 * @return void
	 */
	private static function render_hide_login_fields() {
		$disabled_const = Olisec_Hide_Login::disabled_by_constant();
		$plain          = ! Olisec_Hide_Login::permalinks_ok();
		$enabled        = Olisec_Hide_Login::enabled();
		$slug           = Olisec_Hide_Login::slug();
		$locked_en      = Olisec_Settings::is_locked( 'hide_login_enabled' ) || $disabled_const || $plain;
		$locked_slug    = Olisec_Settings::is_locked( 'hide_login_slug' ) || $disabled_const || $plain;

		if ( $disabled_const ) {
			echo '<div class="notice notice-error inline"><p>' . esc_html__( 'The custom login URL is off because the OLISEC_DISABLE_HIDE_LOGIN constant is defined in wp-config.php. Remove it to use a custom login URL again.', 'oli-security' ) . '</p></div>';
		}
		if ( $plain ) {
			echo '<div class="notice notice-warning inline"><p>' . esc_html__( 'A custom login URL requires pretty permalinks. Choose a permalink structure other than Plain, then return here.', 'oli-security' ) . ' <a href="' . esc_url( admin_url( 'options-permalink.php' ) ) . '">' . esc_html__( 'Permalinks', 'oli-security' ) . '</a></p></div>';
		}

		if ( $enabled && '' !== $slug ) {
			$url = Olisec_Hide_Login::login_url();
			echo '<div class="olisec-box" id="olisec-hide-login-active"><h2>' . esc_html__( 'Private address active:', 'oli-security' ) . '</h2>';
			echo '<p><code class="screen-reader-text" data-olisec-login-url="active">' . esc_html( $url ) . '</code>';
			echo '<code id="olisec-login-address" aria-hidden="true" data-olisec-mask="' . esc_attr( self::mask_login_slug( $slug ) ) . '">' . esc_html( self::mask_login_slug( $slug ) ) . '</code> ';
			echo '<button type="button" class="button" id="olisec-login-reveal" aria-pressed="false" aria-controls="olisec-login-address" data-olisec-show="' . esc_attr__( 'Show address', 'oli-security' ) . '" data-olisec-hide="' . esc_attr__( 'Hide address', 'oli-security' ) . '">' . esc_html__( 'Show address', 'oli-security' ) . '</button> ';
			echo '<button type="button" class="button" data-olisec-copy="[data-olisec-login-url=active]" data-olisec-copied="' . esc_attr__( 'Copied', 'oli-security' ) . '" aria-label="' . esc_attr__( 'Copy login URL', 'oli-security' ) . '">' . esc_html__( 'Copy', 'oli-security' ) . '</button></p>';
			echo '<p>' . esc_html__( 'Bookmark this address.', 'oli-security' ) . '</p></div>';
		}

		echo '<div class="olisec-box" id="olisec-hide-login-rescue"><h2>' . esc_html__( 'If you are locked out', 'oli-security' ) . '</h2>';
		echo '<p>' . esc_html__( 'Add this line to wp-config.php, then sign in at wp-login.php as usual. Remove the line once you have access again.', 'oli-security' ) . '</p>';
		echo '<pre><code>define( \'OLISEC_DISABLE_HIDE_LOGIN\', true );</code></pre>';
		echo '<p>' . esc_html__( 'Or from WP-CLI:', 'oli-security' ) . ' <code>wp oli-security login-url disable</code></p>';
		echo '</div>';

		self::row_open( 'hide_login_enabled', __( 'Custom login URL', 'oli-security' ) );
		$hide_on = (bool) Olisec_Settings::get( 'hide_login_enabled' ) && ! $disabled_const;
		printf(
			'<label><input type="checkbox" id="olisec-%1$s" name="%2$s" value="1" %3$s %4$s%5$s /> %6$s</label>',
			'hide_login_enabled',
			esc_attr( self::name( 'hide_login_enabled' ) ),
			checked( $hide_on, true, false ),
			disabled( $locked_en, true, false ),
			$locked_en ? '' : self::watch_attr( 'off', $hide_on ? '1' : '0' ), // phpcs:ignore WordPress.Security.EscapeOutput.OutputNotEscaped -- Escaped in watch_attr().
			esc_html__( 'Replace wp-login.php with a private slug', 'oli-security' )
		);
		echo '<p class="description" id="olisec-hide_login_enabled-desc">' . esc_html__( 'When this is on, wp-login.php and wp-admin (while logged out) return a 404. Bookmark the new URL before you sign out. Password-reset, new-user and logout links in e-mails will use the new URL. Forms or scripts that still post to wp-login.php will stop working.', 'oli-security' ) . '</p>';
		self::locked_note( 'hide_login_enabled' );
		echo '</td></tr>';

		self::row_open( 'hide_login_slug', __( 'Login slug', 'oli-security' ) );
		printf(
			'<input type="text" class="regular-text code" id="olisec-hide_login_slug" name="%1$s" value="%2$s" data-olisec-saved="%4$s" autocomplete="off" spellcheck="false" pattern="[a-z0-9-]{4,50}" minlength="4" maxlength="50" placeholder="my-access" aria-describedby="olisec-hide_login_slug-desc olisec-hide_login_preview" %3$s />',
			esc_attr( self::name( 'hide_login_slug' ) ),
			esc_attr( $slug ),
			disabled( $locked_slug, true, false ),
			esc_attr( $slug )
		);
		echo '<p class="description" id="olisec-hide_login_slug-desc">' . esc_html__( '4 to 50 characters: lowercase letters, digits and hyphens only. Reserved slugs and existing page, post or term slugs are rejected.', 'oli-security' ) . '</p>';
		echo '<p class="description" id="olisec-hide_login_preview" aria-live="polite"></p>';
		self::locked_note( 'hide_login_slug' );
		echo '</td></tr>';

		// Already active: the checkbox is not in the form. It returns only when the
		// slug changes or the feature is switched on (script), or after the server
		// refused a change that needed confirmation (no JavaScript).
		if ( $enabled && '' !== $slug && 'olisec-hide_login_confirm' !== self::hide_login_confirm_focus() ) {
			echo '<template id="olisec-hide-login-confirm-template">' . self::hide_login_confirm_markup( true ) . '</template>'; // phpcs:ignore WordPress.Security.EscapeOutput.OutputNotEscaped -- Built from escaped markup.
			return;
		}
		echo self::hide_login_confirm_markup( false ); // phpcs:ignore WordPress.Security.EscapeOutput.OutputNotEscaped -- Built from escaped markup.
	}

	/**
	 * Confirmation row for enabling or changing the private login address.
	 *
	 * @param bool $inserted True when the row is a script template, not the form.
	 * @return string
	 */
	private static function hide_login_confirm_markup( $inserted ) {
		$flag = $inserted ? ' data-olisec-inserted="1"' : '';
		return '<tr id="olisec-hide-login-confirm-row"' . $flag . '><th scope="row"><label for="olisec-hide_login_confirm">' . esc_html__( 'Confirmation', 'oli-security' ) . '</label></th><td><label><input type="checkbox" id="olisec-hide_login_confirm" name="olisec_hide_login_confirm" value="1" aria-describedby="olisec-hide-login-rescue" /> ' . esc_html__( 'I have copied the full URL and I understand that I can lock myself out if I lose it.', 'oli-security' ) . '</label></td></tr>';
	}

	/**
	 * Slug with the middle hidden, for the active-address panel.
	 *
	 * @param string $slug Saved slug.
	 * @return string
	 */
	private static function mask_login_slug( $slug ) {
		return Olisec_Hide_Login::mask_slug( $slug );
	}

	/**
	 * Field id the custom-login error asked to focus, if any.
	 *
	 * @return string
	 */
	private static function hide_login_confirm_focus() {
		if ( null !== self::$hide_login_focus ) {
			return self::$hide_login_focus;
		}
		$focus = get_transient( 'olisec_hide_login_focus_' . get_current_user_id() );
		return is_string( $focus ) ? $focus : '';
	}

	/**
	 * Permanent bans UI (outside the settings form).
	 *
	 * @return void
	 */
	private static function render_bans() {
		$current_ip = Olisec_IP::get_client_ip();
		$page       = isset( $_GET['ban_paged'] ) ? max( 1, absint( $_GET['ban_paged'] ) ) : 1; // phpcs:ignore WordPress.Security.NonceVerification.Recommended
		$list       = Olisec_Bans::page( $page );

		echo '<h2>' . esc_html__( 'Permanent bans', 'oli-security' ) . '</h2>';
		echo '<p>' . esc_html__( 'Banned addresses cannot sign in, and they receive a 403 on wp-login, wp-admin and the custom login URL. They do not expire. IPv4 and IPv6 addresses or CIDR ranges, one at a time.', 'oli-security' ) . '</p>';

		echo '<form method="post" action="' . esc_url( admin_url( 'admin-post.php' ) ) . '">';
		echo '<input type="hidden" name="action" value="olisec_add_ban" />';
		wp_nonce_field( 'olisec_add_ban' );
		echo '<table class="form-table" role="presentation"><tbody>';
		echo '<tr><th scope="row"><label for="olisec-ban_value">' . esc_html__( 'IP address or range', 'oli-security' ) . '</label></th><td>';
		echo '<input type="text" class="regular-text code" id="olisec-ban_value" name="ban_value" required aria-describedby="olisec-ban_value-desc olisec-ban_anyway-desc" />';
		echo '<p class="description" id="olisec-ban_value-desc">' . esc_html__( 'Examples: 192.0.2.10, 192.0.2.0/24, 2001:db8::1, 2001:db8::/32.', 'oli-security' ) . '</p>';
		if ( '' !== $current_ip ) {
			echo '<p class="description">' . esc_html(
				sprintf(
					/* translators: %s: current IP. */
					__( 'Your current IP address is %s.', 'oli-security' ),
					$current_ip
				)
			) . '</p>';
		}
		echo '</td></tr>';
		echo '<tr><th scope="row"><label for="olisec-ban_note">' . esc_html__( 'Note (optional)', 'oli-security' ) . '</label></th><td>';
		echo '<input type="text" class="regular-text" id="olisec-ban_note" name="ban_note" maxlength="200" />';
		echo '</td></tr>';
		echo '<tr><th scope="row"></th><td>';
		echo '<label><input type="checkbox" id="olisec-ban_anyway" name="ban_anyway" value="1" aria-describedby="olisec-ban_anyway-desc" /> ' . esc_html__( 'Add anyway (this range includes my current IP and I may lose access)', 'oli-security' ) . '</label>';
		echo '<p class="description" id="olisec-ban_anyway-desc">' . esc_html__( 'Check this only when the address or range includes your current IP and you have another way back in.', 'oli-security' ) . '</p>';
		echo '</td></tr></tbody></table>';
		submit_button( __( 'Add ban', 'oli-security' ), 'primary', 'submit', false );
		echo '</form>';

		echo '<p class="description"><code>wp oli-security bans list</code> · <code>wp oli-security bans add &lt;ip-or-cidr&gt; [--note=…] [--days=&lt;n&gt;]</code> · <code>wp oli-security bans remove &lt;ip-or-cidr&gt;</code></p>';

		if ( ! $list['items'] ) {
			echo '<p>' . esc_html__( 'No permanent bans.', 'oli-security' ) . '</p>';
			return;
		}

		echo '<table class="widefat striped"><thead><tr>';
		echo '<th>' . esc_html__( 'Address', 'oli-security' ) . '</th>';
		echo '<th>' . esc_html__( 'Note', 'oli-security' ) . '</th>';
		echo '<th>' . esc_html__( 'Source', 'oli-security' ) . '</th>';
		echo '<th>' . esc_html__( 'Expires', 'oli-security' ) . '</th>';
		echo '<th>' . esc_html__( 'Added', 'oli-security' ) . '</th>';
		echo '<th>' . esc_html__( 'Added by', 'oli-security' ) . '</th>';
		echo '<th></th></tr></thead><tbody>';
		foreach ( $list['items'] as $row ) {
			$src = isset( $row['source'] ) ? (string) $row['source'] : 'manual';
			if ( 'auto' === $src ) {
				$src_label = __( 'Automatic', 'oli-security' );
				$who       = '' !== $row['created_by_label'] ? $row['created_by_label'] : __( 'Auto-ban', 'oli-security' );
			} elseif ( 'cli' === $src ) {
				$src_label = 'WP-CLI';
				$who       = '' !== $row['created_by_label'] ? $row['created_by_label'] : 'WP-CLI';
			} else {
				$src_label = __( 'Manual', 'oli-security' );
				$who       = '' !== $row['created_by_label'] ? $row['created_by_label'] : ( $row['created_by'] ? (string) $row['created_by'] : '—' );
			}
			$expires_label = empty( $row['expires_at'] )
				? __( 'Never', 'oli-security' )
				: wp_date( get_option( 'date_format' ) . ' ' . get_option( 'time_format' ), (int) $row['expires_at'] );
			echo '<tr>';
			echo '<td><code>' . esc_html( $row['value'] ) . '</code></td>';
			echo '<td>' . esc_html( $row['note'] ) . '</td>';
			echo '<td>' . esc_html( $src_label ) . '</td>';
			echo '<td>' . esc_html( $expires_label ) . '</td>';
			echo '<td>' . esc_html( $row['created_at'] ? wp_date( get_option( 'date_format' ) . ' ' . get_option( 'time_format' ), (int) $row['created_at'] ) : '—' ) . '</td>';
			echo '<td>' . esc_html( $who ) . '</td>';
			echo '<td>';
			$confirm = sprintf(
				/* translators: %s: IP or CIDR. */
				__( 'Remove the permanent ban on %s?', 'oli-security' ),
				$row['value']
			);
			echo '<form method="post" action="' . esc_url( admin_url( 'admin-post.php' ) ) . '" class="olisec-inline-form" onsubmit="return window.confirm(' . esc_attr( wp_json_encode( $confirm ) ) . ');">';
			echo '<input type="hidden" name="action" value="olisec_remove_ban" />';
			wp_nonce_field( 'olisec_remove_ban' );
			echo '<input type="hidden" name="ban_value" value="' . esc_attr( $row['value'] ) . '" />';
			printf(
				'<button type="submit" class="button" aria-label="%1$s">%2$s</button>',
				esc_attr(
					sprintf(
						/* translators: %s: IP or CIDR. */
						__( 'Remove %s', 'oli-security' ),
						$row['value']
					)
				),
				esc_html__( 'Remove', 'oli-security' )
			);
			echo '</form></td></tr>';
		}
		echo '</tbody></table>';
		echo '<p class="description">' . esc_html__( 'Allowlisted addresses still bypass temporary lockouts, not permanent bans.', 'oli-security' ) . '</p>';

		if ( $list['pages'] > 1 ) {
			echo '<div class="tablenav"><div class="tablenav-pages">';
			echo wp_kses_post(
				paginate_links(
					array(
						'base'      => add_query_arg( 'ban_paged', '%#%' ),
						'format'    => '',
						'current'   => $list['page'],
						'total'     => $list['pages'],
						'prev_text' => '&laquo;',
						'next_text' => '&raquo;',
					)
				)
			);
			echo '</div></div>';
		}
	}

	/**
	 * Active lockouts table.
	 *
	 * @return void
	 */
	private static function render_lockouts() {
		$lockouts = Olisec_Lockout::list_active();

		echo '<h2>' . esc_html__( 'Active lockouts', 'oli-security' ) . '</h2>';

		if ( ! $lockouts ) {
			echo '<p>' . esc_html__( 'No active lockouts.', 'oli-security' ) . '</p>';
			return;
		}

		echo '<table class="widefat striped"><thead><tr><th>' . esc_html__( 'Type', 'oli-security' ) . '</th><th>' . esc_html__( 'Value', 'oli-security' ) . '</th><th>' . esc_html__( 'Reason', 'oli-security' ) . '</th><th>' . esc_html__( 'Expires', 'oli-security' ) . '</th><th></th></tr></thead><tbody>';
		foreach ( $lockouts as $lockout ) {
			echo '<tr>';
			echo '<td>' . esc_html( 'ip' === $lockout->type ? __( 'IP address', 'oli-security' ) : __( 'Username', 'oli-security' ) ) . '</td>';
			echo '<td><code>' . esc_html( $lockout->value ) . '</code></td>';
			echo '<td>' . esc_html( $lockout->reason ) . '</td>';
			echo '<td>' . esc_html( wp_date( get_option( 'date_format' ) . ' ' . get_option( 'time_format' ), (int) $lockout->expires_at ) ) . '</td>';
			echo '<td>';
			self::action_button( 'olisec_release_lockout', __( 'Release', 'oli-security' ), array( 'id' => (int) $lockout->id ) );
			echo '</td></tr>';
		}
		echo '</tbody></table><p>';
		self::action_button( 'olisec_release_lockout', __( 'Release all lockouts', 'oli-security' ), array( 'id' => 'all' ) );
		echo '</p>';
	}

	/**
	 * Small admin-post form.
	 *
	 * @param string                $action       Action.
	 * @param string                $label        Button label.
	 * @param array<string, scalar> $fields       Hidden fields.
	 * @param string                $button_class Button class.
	 * @param string                $confirm      Native confirmation shown before submit. Empty skips it.
	 * @return void
	 */
	private static function action_button( $action, $label, array $fields = array(), $button_class = 'button', $confirm = '' ) {
		echo '<form method="post" action="' . esc_url( admin_url( 'admin-post.php' ) ) . '" class="olisec-inline-form">';
		echo '<input type="hidden" name="action" value="' . esc_attr( $action ) . '" />';
		wp_nonce_field( $action );
		foreach ( $fields as $name => $value ) {
			echo '<input type="hidden" name="' . esc_attr( $name ) . '" value="' . esc_attr( (string) $value ) . '" />';
		}
		echo '<button type="submit" class="' . esc_attr( $button_class ) . '"';
		if ( '' !== $confirm ) {
			echo ' onclick="' . esc_attr( 'return window.confirm(' . wp_json_encode( $confirm ) . ');' ) . '"';
		}
		echo '>' . esc_html( $label ) . '</button>';
		echo '</form>';
	}

	/**
	 * File changes tab.
	 *
	 * @return void
	 */
	private static function render_files() {
		self::render_scan_status();

		self::form_open( 'files' );

		self::checkbox( 'scan_enabled', __( 'Scheduled scan', 'oli-security' ), __( 'Scan files for changes automatically', 'oli-security' ), __( 'The first scan records files already on disk and sends no alert, except an executable file in uploads. An empty index.php, an index.php that contains only the <?php tag, comments and whitespace, and a .htaccess file that only denies access, are not reported. If the baseline is emptied after that, the next scan rebuilds it, emails those upload files, and leaves them open until you accept them. Resetting the baseline also clears findings that are waiting for review. Installs, updates and deletions done through WordPress update the baseline for the files of that package only; other changes stay listed until you accept them.', 'oli-security' ), 'off' );
		self::select(
			'scan_frequency',
			__( 'Frequency', 'oli-security' ),
			array(
				'twicedaily' => __( 'Twice daily', 'oli-security' ),
				'daily'      => __( 'Daily', 'oli-security' ),
				'weekly'     => __( 'Weekly', 'oli-security' ),
			)
		);

		echo '<tr><th scope="row">' . esc_html__( 'Scanned locations', 'oli-security' ) . '</th><td><fieldset>';
		$paths = array(
			'scan_core'       => __( 'WordPress core (root files, wp-admin, wp-includes) and executable files in every other folder of the site', 'oli-security' ),
			'scan_plugins'    => __( 'Plugins', 'oli-security' ),
			'scan_themes'     => __( 'Themes', 'oli-security' ),
			'scan_mu_plugins' => __( 'Must-use plugins', 'oli-security' ),
			'scan_config'     => __( 'wp-config.php', 'oli-security' ),
			'scan_dropins'    => __( 'Drop-ins (db.php, object-cache.php, advanced-cache.php, sunrise.php, maintenance.php...) and executable files in every other wp-content folder (languages, cache, unknown folders...)', 'oli-security' ),
			'scan_uploads'    => __( 'Executable files in uploads (PHP and other scripts; media files are ignored)', 'oli-security' ),
		);
		foreach ( $paths as $key => $text ) {
			printf(
				'<label><input type="checkbox" name="%1$s" value="1" %2$s %3$s /> %4$s</label><br />',
				esc_attr( self::name( $key ) ),
				checked( (bool) Olisec_Settings::get( $key ), true, false ),
				disabled( Olisec_Settings::is_locked( $key ), true, false ),
				esc_html( $text )
			);
		}
		echo '</fieldset></td></tr>';

		self::checkbox( 'scan_core_checksums', __( 'Official core checksums', 'oli-security' ), __( 'Also compare core files with the official WordPress.org checksums', 'oli-security' ), __( 'Off by default. When enabled, the scan downloads the checksum list for your WordPress version from api.wordpress.org through the WordPress core API. No data about your site is sent besides the version and locale.', 'oli-security' ) );
		self::textarea( 'scan_excludes', __( 'Excluded folders', 'oli-security' ), __( 'One folder per line, relative to the WordPress directory, e.g. wp-content/cache. * matches within one folder name (wp-content/backup* matches wp-content/backup-2026 but no file), ** matches any number of folders (**/node_modules). Patterns only match folders, never files. Executable files inside excluded folders are still checked.', 'oli-security' ) );
		self::effective_excludes_row();
		self::checkbox( 'scan_auto_accept_installs', __( 'New plugins and themes', 'oli-security' ), __( 'Accept installs by two-factor verified administrators', 'oli-security' ), __( 'Off by default. When this is on, a new plugin or theme installed by an administrator whose current session passed two-factor authentication is accepted automatically, and the email alert is still sent. Updates never need a review. Turning this on asks for your current password. Approved slugs, in the list below this form, are separate: a later install from wordpress.org is accepted with no email.', 'oli-security' ), 'on' );
		self::checkbox( 'scan_replaced_alert', __( 'Replaced packages', 'oli-security' ), __( 'Email when an existing plugin or theme is replaced from outside the official update channel', 'oli-security' ), __( 'On by default. This includes Oli Security itself and zip uploads. An update from the official channel stays silent. The event is still written to the activity log when email is off. Recipients are the email alert choice, including when scheduled scanning is off. Turning this off asks you to confirm it is you.', 'oli-security' ), 'off' );
		self::textarea( 'scan_trusted_update_hosts', __( 'Trusted update servers', 'oli-security' ), __( 'One host name per line, e.g. updates.example.com. Updates downloaded over HTTPS from these exact hosts are not reported as coming from outside WordPress.org. Updates from any other source are still reported, and every update is still compared with the baseline. Hosts that serve files uploaded by anyone (code hosting sites such as github.com, bitbucket.org or gitlab.com, including their raw-file and release subdomains) cannot be added.', 'oli-security' ) );
		self::select(
			'scan_alert_mode',
			__( 'Email alerts', 'oli-security' ),
			array(
				'none'   => __( 'Do not send email', 'oli-security' ),
				'admin'  => __( 'Site administration email', 'oli-security' ),
				'custom' => __( 'The addresses below', 'oli-security' ),
			),
			sprintf(
				/* translators: %s: site administration email address. */
				__( 'File-change alerts are sent only while scheduled scanning is on. Lockout notifications use this same choice even when scanning is off. Choose no email, the site administration email (%s), or the list below. An empty list is not replaced with the administration email. Choosing no email also stops the weakening message and asks you to confirm it is you.', 'oli-security' ),
				(string) get_option( 'admin_email' )
			),
			'alert-none'
		);
		self::textarea( 'scan_recipients', __( 'Alert recipients', 'oli-security' ), __( 'One valid email address per line. Used only when "The addresses below" is selected. An address that is not valid is reported in a notice and is not saved.', 'oli-security' ) );

		self::form_close();
		self::render_approved_packages();
	}

	/**
	 * Approved slug list. A separate form so adding a slug is not buried in the
	 * settings save, and so the confirmation fields apply only to this change.
	 *
	 * @return void
	 */
	private static function render_approved_packages() {
		$rows = Olisec_Package_Trust::approved();
		echo '<h2>' . esc_html__( 'Approved plugins and themes', 'oli-security' ) . '</h2>';
		echo '<p class="description">' . esc_html__( 'Every new plugin or theme triggers an alert. An approved one installed again from wordpress.org is accepted with no email. A copy from any other source still waits for review. Nothing is ever blocked or turned off. Adding or removing an item asks you to confirm it is you while two-factor is on. File checksums are not compared.', 'oli-security' ) . '</p>';
		echo '<form method="post" action="' . esc_url( admin_url( 'admin-post.php' ) ) . '">';
		echo '<input type="hidden" name="action" value="olisec_approved_packages" />';
		wp_nonce_field( 'olisec_approved_packages' );
		if ( $rows ) {
			echo '<table class="widefat striped"><thead><tr><th scope="col">' . esc_html__( 'Remove', 'oli-security' ) . '</th><th scope="col">' . esc_html__( 'Type', 'oli-security' ) . '</th><th scope="col">' . esc_html__( 'Directory', 'oli-security' ) . '</th></tr></thead><tbody>';
			foreach ( $rows as $row ) {
				$token = $row['type'] . '|' . $row['slug'];
				echo '<tr><td><label><input type="checkbox" name="remove_approved[]" value="' . esc_attr( $token ) . '" /> <span class="screen-reader-text">' . esc_html(
					sprintf(
						/* translators: 1: plugin or theme, 2: slug. */
						__( 'Remove %1$s %2$s', 'oli-security' ),
						$row['type'],
						$row['slug']
					)
				) . '</span></label></td><td>' . esc_html( $row['type'] ) . '</td><td><code>' . esc_html( $row['slug'] ) . '</code></td></tr>';
			}
			echo '</tbody></table>';
		} else {
			echo '<p>' . esc_html__( 'No slug is approved.', 'oli-security' ) . '</p>';
		}
		echo '<table class="form-table" role="presentation"><tbody>';
		echo '<tr><th scope="row"><label for="olisec-approved-slug">' . esc_html__( 'Add a plugin or theme', 'oli-security' ) . '</label></th><td>';
		echo '<select name="approved_type" id="olisec-approved-type">';
		echo '<option value="plugin">' . esc_html__( 'Plugin', 'oli-security' ) . '</option>';
		echo '<option value="theme">' . esc_html__( 'Theme', 'oli-security' ) . '</option>';
		echo '</select> ';
		echo '<input type="text" class="regular-text" id="olisec-approved-slug" name="approved_slug" value="" autocomplete="off" />';
		echo '<p class="description">' . esc_html__( 'The directory name, for example akismet. Not the Author name.', 'oli-security' ) . '</p>';
		echo '</td></tr>';
		echo '<tr><th scope="row">' . esc_html__( 'Confirm it is you', 'oli-security' ) . '</th><td>';
		echo '<label for="olisec-approved-password">' . esc_html__( 'Current password', 'oli-security' ) . '</label><br />';
		echo '<input type="password" class="regular-text" id="olisec-approved-password" name="olisec_current_password" value="" autocomplete="current-password" />';
		if ( Olisec_Package_Trust::code_confirmation_available() ) {
			echo '<p><label for="olisec-approved-code">' . esc_html__( 'Or a current two-factor code', 'oli-security' ) . '</label><br />';
			echo '<input type="text" class="regular-text" id="olisec-approved-code" name="olisec_reauth_code" value="" autocomplete="one-time-code" maxlength="20" /></p>';
		}
		echo '<p class="description">' . esc_html__( 'Needed only to always trust a plugin or theme. The password is not stored.', 'oli-security' ) . '</p>';
		echo '</td></tr>';
		echo '</tbody></table>';
		submit_button( __( 'Save the approved list', 'oli-security' ) );
		echo '</form>';
	}

	/**
	 * Read-only list of the exclusions in effect (settings, constants and filters).
	 *
	 * @return void
	 */
	private static function effective_excludes_row() {
		$patterns = Olisec_File_Scanner::exclude_patterns();
		echo '<tr><th scope="row">' . esc_html__( 'Exclusions in effect', 'oli-security' ) . '</th><td>';
		if ( $patterns ) {
			echo '<ul class="olisec-effective-excludes">';
			foreach ( $patterns as $pattern ) {
				echo '<li><code>' . esc_html( $pattern ) . '</code></li>';
			}
			echo '</ul>';
		} else {
			echo '<p>' . esc_html__( 'None.', 'oli-security' ) . '</p>';
		}
		echo '<p class="description">' . esc_html__( 'Only non-executable files are skipped in these folders: PHP and other scripts (.php, .phtml, .phar...), .htaccess and .user.ini files there are still checked.', 'oli-security' ) . '</p>';
		$ignored = Olisec_File_Scanner::ignored_extensions();
		if ( $ignored ) {
			echo '<p class="description">' . esc_html(
				sprintf(
					/* translators: %s: list of file extensions, e.g. ".log". */
					__( 'Non-executable files with these extensions are never hashed anywhere: %s', 'oli-security' ),
					'.' . implode( ', .', $ignored )
				)
			) . '</p>';
		}
		echo '</td></tr>';
	}

	/**
	 * Label of a scan status.
	 *
	 * @param string $status clean|needs_review|incomplete.
	 * @return string
	 */
	public static function scan_status_label( $status ) {
		$labels = array(
			'clean'        => __( 'clean', 'oli-security' ),
			'needs_review' => __( 'needs review', 'oli-security' ),
			'incomplete'   => __( 'incomplete, needs review', 'oli-security' ),
		);
		return isset( $labels[ $status ] ) ? $labels[ $status ] : $status;
	}

	/**
	 * Scan status box and findings.
	 *
	 * @return void
	 */
	private static function render_scan_status() {
		$last   = get_option( Olisec_File_Scanner::LAST );
		$state  = Olisec_File_Scanner::get_state();
		$counts = Olisec_File_Scanner::finding_counts();

		echo '<div class="olisec-box"><h2>' . esc_html__( 'Scan status', 'oli-security' ) . '</h2>';

		if ( $state && Olisec_File_Scanner::is_running() ) {
			echo '<p>' . esc_html(
				sprintf(
					/* translators: %d: number of files. */
					__( 'A scan is running: %d files checked so far.', 'oli-security' ),
					(int) $state['scanned']
				)
			) . '</p>';
		}
		if ( is_array( $last ) && isset( $last['status'] ) ) {
			$class = 'clean' === $last['status'] ? 'olisec-ok' : 'olisec-warning';
			echo '<p class="' . esc_attr( $class ) . '"><strong>' . esc_html(
				sprintf(
					/* translators: 1: date, 2: number of files, 3: status. */
					__( 'Last scan %1$s: %2$d files checked, status: %3$s.', 'oli-security' ),
					wp_date( get_option( 'date_format' ) . ' ' . get_option( 'time_format' ), (int) $last['finished'] ),
					(int) $last['scanned'],
					self::scan_status_label( (string) $last['status'] )
				)
			) . '</strong></p>';
			if ( ! empty( $last['initial'] ) ) {
				echo '<p>' . esc_html__( 'This scan created the baseline.', 'oli-security' ) . '</p>';
			}
			foreach ( Olisec_File_Scanner::incomplete_reasons( $last ) as $reason ) {
				echo '<p class="olisec-warning">' . esc_html( $reason ) . '</p>';
			}
		} elseif ( ! $state ) {
			echo '<p>' . esc_html__( 'No scan has run yet.', 'oli-security' ) . '</p>';
		}

		if ( $counts['total'] > 0 ) {
			$summary = Olisec_File_Scanner::format_change_counts( $counts );
			if ( '' !== $summary ) {
				echo '<p>' . esc_html(
					sprintf(
						/* translators: %s: comma-separated counts, with a singular or plural phrase for each count that is not zero. */
						__( 'Waiting for review: %s', 'oli-security' ),
						$summary
					)
				) . '</p>';
			}
		}
		if ( $counts['uploads'] > 0 ) {
			echo '<p class="olisec-warning"><strong>' . esc_html(
				sprintf(
					/* translators: %d: number of files. */
					_n( '%d executable file in uploads. Uploads should only contain media: check it before accepting.', '%d executable files in uploads. Uploads should only contain media: check them before accepting.', $counts['uploads'], 'oli-security' ),
					$counts['uploads']
				)
			) . '</strong></p>';
		}

		$next = wp_next_scheduled( 'olisec_scan_start' );
		if ( $next ) {
			echo '<p>' . esc_html(
				sprintf(
					/* translators: %s: date. */
					__( 'Next scheduled scan: %s', 'oli-security' ),
					wp_date( get_option( 'date_format' ) . ' ' . get_option( 'time_format' ), $next )
				)
			) . '</p>';
		}

		echo '<p>';
		self::action_button( 'olisec_scan_now', __( 'Run a scan now', 'oli-security' ), array(), 'button button-primary' );
		self::action_button(
			'olisec_reset_baseline',
			__( 'Reset baseline', 'oli-security' ),
			array(),
			'button',
			__( 'This deletes the baseline and the findings waiting for review. The next scan rebuilds the baseline. Continue?', 'oli-security' )
		);
		echo '</p></div>';

		self::render_findings();
	}

	/**
	 * Findings table with accept and export actions.
	 *
	 * @return void
	 */
	private static function render_findings() {
		$filters = Olisec_Findings_List_Table::current_filters();
		$table   = new Olisec_Findings_List_Table();
		$table->prepare_items();

		echo '<h2>' . esc_html__( 'Files waiting for review', 'oli-security' ) . '</h2>';
		echo '<p class="description">' . esc_html__( 'Executable files are listed first. A finding stays here until you accept it, or until the file matches the approved version again. Accepting makes the reported version the approved one; check the file first.', 'oli-security' ) . '</p>';
		if ( Olisec_Settings::get( 'scan_auto_accept_installs' ) ) {
			echo '<p><strong>' . esc_html__( 'Automatic acceptance of installs by two-factor verified administrators is on.', 'oli-security' ) . '</strong> ' . esc_html__( 'Those installs are accepted without a review. The email alert is still sent.', 'oli-security' ) . '</p>';
		} else {
			echo '<p><strong>' . esc_html__( 'Automatic acceptance of installs by two-factor verified administrators is off.', 'oli-security' ) . '</strong> ' . esc_html__( 'Turn it on in the form below if you want those installs accepted without a review. The email alert is still sent.', 'oli-security' ) . '</p>';
		}
		$table->views();

		echo '<form id="olisec-findings" method="post" action="' . esc_url( admin_url( 'admin-post.php' ) ) . '">';
		echo '<input type="hidden" name="action" value="olisec_accept_findings" />';
		// Own field name: the list table prints a second _wpnonce (bulk-*) inside this form.
		wp_nonce_field( 'olisec_accept_findings', 'olisec_findings_nonce' );
		// First submit control, and disabled, so Enter in the password field does not accept a row.
		echo '<button type="submit" class="screen-reader-text" disabled aria-hidden="true" tabindex="-1">' . esc_html__( 'Submit', 'oli-security' ) . '</button>';
		echo '<div class="olisec-box"><h2>' . esc_html__( 'Confirm it is you', 'oli-security' ) . '</h2>';
		echo '<p><label for="olisec-findings-password">' . esc_html__( 'Current password', 'oli-security' ) . '</label><br />';
		echo '<input type="password" class="regular-text" id="olisec-findings-password" name="olisec_current_password" value="" autocomplete="current-password" /></p>';
		if ( Olisec_Package_Trust::code_confirmation_available() ) {
			echo '<p><label for="olisec-findings-code">' . esc_html__( 'Or a current two-factor code', 'oli-security' ) . '</label><br />';
			echo '<input type="text" class="regular-text" id="olisec-findings-code" name="olisec_reauth_code" value="" autocomplete="one-time-code" maxlength="20" /></p>';
		}
		echo '<p class="description">' . esc_html__( 'Needed only to always trust a plugin or theme. The password is not stored.', 'oli-security' ) . '</p></div>';
		$table->display();
		foreach ( $filters as $key => $value ) {
			echo '<input type="hidden" name="' . esc_attr( $key ) . '" value="' . esc_attr( $value ) . '" />';
		}
		if ( $table->has_items() ) {
			echo '<p>';
			submit_button( __( 'Accept selected', 'oli-security' ), 'secondary', 'olisec_accept_selected', false );
			echo ' ';
			submit_button( __( 'Accept all listed (current filter)', 'oli-security' ), 'secondary', 'olisec_accept_all', false, array( 'onclick' => 'return window.confirm(' . wp_json_encode( __( 'Accept every finding of the current filter as expected?', 'oli-security' ) ) . ');' ) );
			echo '</p>';
		}
		echo '</form>';

		if ( $table->has_items() ) {
			self::action_button( 'olisec_export_findings', __( 'Export CSV (current filter)', 'oli-security' ), $filters );
		}
	}

	/**
	 * Activity log tab.
	 *
	 * @return void
	 */
	private static function render_log() {
		self::form_open( 'log' );
		self::checkbox( 'log_enabled', __( 'Activity log', 'oli-security' ), __( 'Record security events', 'oli-security' ) );
		self::number( 'log_retention_days', __( 'Retention', 'oli-security' ), __( 'days', 'oli-security' ), __( 'Older entries are deleted daily.', 'oli-security' ) );
		self::form_close();

		$table = new Olisec_Activity_List_Table();
		$table->prepare_items();

		echo '<h2>' . esc_html__( 'Events', 'oli-security' ) . '</h2>';
		echo '<form method="get" action="' . esc_url( admin_url( 'options-general.php' ) ) . '">';
		echo '<input type="hidden" name="page" value="' . esc_attr( self::SLUG ) . '" />';
		echo '<input type="hidden" name="tab" value="log" />';
		$table->search_box( __( 'Search messages', 'oli-security' ), 'olisec-log-search' );
		$table->display();
		echo '</form>';

		$filters = Olisec_Activity_List_Table::current_filters();
		self::action_button( 'olisec_export_log', __( 'Export CSV (current filters)', 'oli-security' ), $filters );
	}

	/**
	 * Hardening tab.
	 *
	 * @return void
	 */
	private static function render_hardening() {
		$status = Olisec_Hardening::file_edit_status();
		if ( 'off' === $status ) {
			echo '<div class="notice notice-warning inline"><p>' . esc_html__( 'The plugin and theme file editor is enabled. Anyone who obtains an administrator session can use it to run code. Define DISALLOW_FILE_EDIT in wp-config.php or enable the option below.', 'oli-security' ) . '</p></div>';
		} elseif ( 'constant' === $status ) {
			echo '<div class="notice notice-success inline"><p>' . esc_html__( 'DISALLOW_FILE_EDIT is already defined in your configuration: the file editor is disabled.', 'oli-security' ) . '</p></div>';
		}

		self::form_open( 'hardening' );
		self::select(
			'harden_xmlrpc_mode',
			__( 'XML-RPC', 'oli-security' ),
			array(
				'off'     => __( 'Leave XML-RPC enabled (default)', 'oli-security' ),
				'limited' => __( 'Disable pingbacks and system.multicall only', 'oli-security' ),
				'full'    => __( 'Disable XML-RPC completely', 'oli-security' ),
			),
			__( 'Full disable removes every method, pingbacks and the X-Pingback header (breaks legacy mobile apps and remote publishing). The limited mode keeps other methods and only blocks pingback amplification and multicall brute force.', 'oli-security' ),
			'xmlrpc'
		);
		self::checkbox( 'harden_rest_users', __( 'REST API users', 'oli-security' ), __( 'Hide the REST API user endpoints from visitors who are not logged in', 'oli-security' ), __( 'Prevents listing usernames through /wp-json/wp/v2/users. Logged-in users keep full access, so the editor keeps working. This remains in effect even if a route is later added to the allowlist below.', 'oli-security' ) );

		self::checkbox(
			'harden_rest_logged_in',
			__( 'REST API access', 'oli-security' ),
			__( 'Allow only logged-in users to use the REST API, except the routes in the allowlist', 'oli-security' ),
			__( 'Off by default. Logged-in users, including the block editor, keep full access. Application passwords and other authenticated REST requests keep working. Anonymous requests to routes not on the allowlist receive a 401.', 'oli-security' )
		);
		echo '<tr id="olisec-rest-logged-in-warning"' . ( Olisec_Settings::get( 'harden_rest_logged_in' ) ? '' : ' hidden' ) . '><td colspan="2"><div class="notice notice-warning inline"><p>' . esc_html__( 'This can break public forms, guest checkout, headless or mobile apps, and any plugin that calls the REST API without a login. Test those flows after enabling. The block editor is not affected for signed-in users.', 'oli-security' ) . '</p></div></td></tr>';
		self::row_open( 'harden_rest_allowlist', __( 'REST allowlist', 'oli-security' ) );
		printf(
			'<textarea class="large-text code" rows="8" id="olisec-%1$s" name="%2$s" aria-describedby="olisec-harden_rest_allowlist-desc" %3$s>%4$s</textarea>',
			'harden_rest_allowlist',
			esc_attr( self::name( 'harden_rest_allowlist' ) ),
			disabled( Olisec_Settings::is_locked( 'harden_rest_allowlist' ), true, false ),
			esc_textarea( implode( "\n", (array) Olisec_Settings::get( 'harden_rest_allowlist' ) ) )
		);
		echo '<p class="description" id="olisec-harden_rest_allowlist-desc">' . esc_html__( 'One route prefix per line, starting with a slash (for example /oembed/1.0). A line matches that route and anything under it. Lines starting with # are ignored.', 'oli-security' ) . '</p>';
		self::locked_note( 'harden_rest_allowlist' );
		echo '</td></tr>';

		self::checkbox( 'harden_author_enum', __( 'Author enumeration', 'oli-security' ), __( 'Block ?author=N lookups and the users sitemap for visitors', 'oli-security' ), __( 'Author archive pages by slug keep working; only the numeric enumeration that reveals usernames is blocked.', 'oli-security' ) );
		self::checkbox( 'harden_file_edit', __( 'File editor', 'oli-security' ), __( 'Disable the plugin and theme file editor (DISALLOW_FILE_EDIT)', 'oli-security' ), __( 'Has no effect if the constant is already defined in wp-config.php.', 'oli-security' ) );
		self::checkbox( 'harden_hide_version', __( 'WordPress version', 'oli-security' ), __( 'Hide the WordPress version in the page source', 'oli-security' ), __( 'Removes the generator tag and the version parameter of core assets. Low impact, makes automated fingerprinting slightly harder.', 'oli-security' ) );
		self::form_close();
	}

	/**
	 * Security headers tab.
	 *
	 * @return void
	 */
	private static function render_headers() {
		Olisec_Header_Scan::render( isset( $_GET['olisec_focus'] ) ? sanitize_key( wp_unslash( $_GET['olisec_focus'] ) ) : '' ); // phpcs:ignore WordPress.Security.NonceVerification.Recommended -- Display only.
		echo '<div class="notice notice-info inline"><p>' . esc_html__( 'Every header below is off by default. They are sent on front-end responses of this WordPress install, including sub-paths and aliases that share the same bootstrap. They are not sent in wp-admin, AJAX, REST (except the CSP report sink), XML-RPC or WP-CLI.', 'oli-security' ) . '</p></div>';

		self::form_open( 'headers' );
		self::checkbox( 'headers_hsts', __( 'HSTS', 'oli-security' ), __( 'Send Strict-Transport-Security (HTTPS only)', 'oli-security' ), __( 'Only enable this when the whole site is permanently served over HTTPS. A wrong HSTS policy is hard to undo in browsers.', 'oli-security' ) );
		self::select(
			'headers_hsts_max_age',
			__( 'HSTS max-age', 'oli-security' ),
			array(
				'300'      => __( '300 seconds (testing)', 'oli-security' ),
				'31536000' => __( '31536000 seconds (1 year)', 'oli-security' ),
			)
		);
		self::checkbox( 'headers_hsts_subdomains', __( 'HSTS includeSubDomains', 'oli-security' ), __( 'Apply HSTS to all subdomains', 'oli-security' ), __( 'Warning: every subdomain must be HTTPS-ready. HTTP-only subdomains will become unreachable in supporting browsers.', 'oli-security' ) );
		self::checkbox( 'headers_hsts_preload', __( 'HSTS preload', 'oli-security' ), __( 'Add the preload directive', 'oli-security' ), __( 'Warning: preload is effectively permanent once submitted to browser preload lists. Only enable after includeSubDomains and a long max-age are confirmed safe.', 'oli-security' ) );
		self::checkbox( 'headers_xcto', __( 'X-Content-Type-Options', 'oli-security' ), __( 'Send nosniff', 'oli-security' ) );
		self::checkbox( 'headers_xfo', __( 'Clickjacking', 'oli-security' ), __( 'Send X-Frame-Options (and frame-ancestors in CSP Report-Only when that is on)', 'oli-security' ) );
		self::select(
			'headers_xfo_value',
			__( 'X-Frame-Options value', 'oli-security' ),
			array(
				'SAMEORIGIN' => 'SAMEORIGIN (' . __( 'default, Customizer-safe', 'oli-security' ) . ')',
				'DENY'       => 'DENY',
			),
			__( 'SAMEORIGIN is recommended. DENY blocks framing everywhere, including the Customizer preview (headers are skipped automatically while the Customizer preview runs).', 'oli-security' )
		);
		self::checkbox( 'headers_referrer', __( 'Referrer-Policy', 'oli-security' ), __( 'Send a Referrer-Policy header', 'oli-security' ) );
		self::select(
			'headers_referrer_value',
			__( 'Referrer-Policy value', 'oli-security' ),
			array(
				'no-referrer'                     => 'no-referrer',
				'strict-origin'                   => 'strict-origin',
				'strict-origin-when-cross-origin' => 'strict-origin-when-cross-origin',
				'same-origin'                     => 'same-origin',
			)
		);
		self::checkbox( 'headers_permissions', __( 'Permissions-Policy', 'oli-security' ), __( 'Send a Permissions-Policy header', 'oli-security' ) );
		self::row_open( 'headers_permissions_value', __( 'Permissions-Policy value', 'oli-security' ) );
		printf(
			'<input type="text" class="large-text code" id="olisec-%1$s" name="%2$s" value="%3$s" %4$s />',
			esc_attr( 'headers_permissions_value' ),
			esc_attr( self::name( 'headers_permissions_value' ) ),
			esc_attr( (string) Olisec_Settings::get( 'headers_permissions_value' ) ),
			disabled( Olisec_Settings::is_locked( 'headers_permissions_value' ), true, false )
		);
		self::row_close( 'headers_permissions_value', __( 'Safe default disables camera, microphone, geolocation and payment prompts.', 'oli-security' ) );
		self::checkbox( 'headers_csp_report_only', __( 'CSP Report-Only', 'oli-security' ), __( 'Send Content-Security-Policy-Report-Only (does not block resources)', 'oli-security' ), __( 'Use this to observe violations before enforcing a policy elsewhere. An empty allowlist uses a conservative default policy.', 'oli-security' ) );
		self::textarea( 'headers_csp_allowlist', __( 'CSP directives', 'oli-security' ), __( 'One CSP directive per line (without a trailing semicolon), for example: script-src \'self\'. Leave empty for the built-in default. report-uri is added automatically when reporting is enabled.', 'oli-security' ) );
		self::checkbox(
			'headers_csp_report',
			__( 'CSP report endpoint', 'oli-security' ),
			__( 'Accept CSP reports and store them in the activity log (site-wide per-minute cap, plus per IP / IPv6 /64)', 'oli-security' ),
			sprintf(
				/* translators: %s: report URL. */
				__( 'Reports are posted to %s. Oversized or mistyped reports are dropped, an identical report is stored once every few minutes, and the number of reports accepted per minute is capped for each IP address and for the whole site.', 'oli-security' ),
				Olisec_Headers::report_url()
			)
		);
		self::form_close();
	}

	/**
	 * Media metadata tab.
	 *
	 * @return void
	 */
	private static function render_metadata() {
		echo '<div class="notice notice-info inline"><p>' . esc_html__( 'Metadata stripping writes through a temporary file, then replaces the original. On upload, no durable backup is kept (the file just arrived). The batch tool below keeps a backup before changing existing library files. Failures are logged and never block an upload. PDF metadata stripping is not available in this version.', 'oli-security' ) . '</p></div>';

		$dir = Olisec_Metadata::backup_dir( false );
		if ( ! is_wp_error( $dir ) && $dir && is_dir( $dir ) ) {
			echo '<div class="notice notice-info inline"><p>' . esc_html(
				sprintf(
					/* translators: %s: absolute backup directory path. */
					__( 'Batch backups are stored in a protected folder under uploads, with a random name, and direct web access is denied by .htaccess and web.config: %s', 'oli-security' ),
					$dir
				)
			) . '</p></div>';
		} else {
			echo '<div class="notice notice-info inline"><p>' . esc_html__( 'No batch backup folder yet. One is created in a protected folder under uploads when the batch tool first writes a backup.', 'oli-security' ) . '</p></div>';
		}

		self::form_open( 'metadata' );
		self::checkbox( 'meta_strip_images', __( 'Images', 'oli-security' ), __( 'Strip EXIF, IPTC, XMP and GPS from images on upload', 'oli-security' ), __( 'JPEG is cleaned losslessly (segments dropped, ICC kept, orientation retained). Other formats use Imagick when available. GD re-encode is never used; unsupported images are skipped with a warning. Upload stripping does not keep a backup.', 'oli-security' ) );
		self::checkbox( 'meta_strip_office', __( 'Office documents', 'oli-security' ), __( 'Clear docx / xlsx / pptx core and app properties on upload', 'oli-security' ) );
		self::textarea( 'meta_strip_mime_excludes', __( 'MIME exclusions', 'oli-security' ), __( 'One MIME type per line to skip even when the matching toggle is on. Developers can also use the olisec_strip_metadata_mimes filter.', 'oli-security' ) );
		self::number( 'meta_strip_backup_days', __( 'Backup retention (batch only)', 'oli-security' ), __( 'days', 'oli-security' ), __( 'Applies to backups created by the batch tool. Older backups are deleted by the daily cleanup. Restore with the form below or wp oli-security restore-metadata.', 'oli-security' ) );
		self::form_close();

		echo '<div class="olisec-box"><h2>' . esc_html__( 'Existing media', 'oli-security' ) . '</h2>';
		echo '<p>' . esc_html__( 'Process the media library in small, resumable batches (main file, -scaled original and all sizes). Only MIME types whose toggle is on are touched. Each replaced file is backed up first (random non-guessable name). Status counts only files that were actually changed and verified. You can also run: wp oli-security strip-metadata [--dry-run]', 'oli-security' ) . '</p>';
		$state = get_option( Olisec_Metadata::BATCH_OPTION, array() );
		if ( is_array( $state ) && ! empty( $state['offset'] ) ) {
			echo '<p>' . esc_html(
				sprintf(
					/* translators: %d: current offset. */
					__( 'Batch in progress (offset %d).', 'oli-security' ),
					(int) $state['offset']
				)
			) . '</p>';
		}
		self::action_button( 'olisec_meta_batch', __( 'Process next batch', 'oli-security' ) );
		self::action_button( 'olisec_meta_batch_reset', __( 'Reset batch cursor', 'oli-security' ) );

		echo '<h3>' . esc_html__( 'Restore a backup', 'oli-security' ) . '</h3>';
		echo '<p>' . esc_html__( 'Replace the current uploads file with the protected backup created before stripping. You can also run: wp oli-security restore-metadata <id>', 'oli-security' ) . '</p>';
		echo '<form method="post" action="' . esc_url( admin_url( 'admin-post.php' ) ) . '" class="olisec-inline-form">';
		echo '<input type="hidden" name="action" value="olisec_meta_restore" />';
		wp_nonce_field( 'olisec_meta_restore' );
		echo '<label for="olisec-meta-restore-id">' . esc_html__( 'Attachment ID', 'oli-security' ) . '</label> ';
		echo '<input type="number" min="1" name="attachment_id" id="olisec-meta-restore-id" value="" required /> ';
		echo '<label for="olisec-meta-restore-rel">' . esc_html__( 'Relative path (optional)', 'oli-security' ) . '</label> ';
		echo '<input type="text" name="relative" id="olisec-meta-restore-rel" value="" class="regular-text" placeholder="2024/01/photo.jpg" /> ';
		echo '<button type="submit" class="button">' . esc_html__( 'Restore backup', 'oli-security' ) . '</button>';
		echo '</form>';
		echo '</div>';
	}

	/**
	 * User audit tab.
	 *
	 * @return void
	 */
	private static function render_users() {
		$rows = Olisec_User_Audit::rows();
		echo '<p>' . esc_html__( 'Administrators and editors, with two-factor status and last recorded login. Last login is stored after a completed password login, or after the second factor when two-factor is used.', 'oli-security' ) . '</p>';
		self::action_button( 'olisec_export_user_audit', __( 'Export CSV', 'oli-security' ) );

		echo '<table class="widefat striped"><thead><tr>';
		echo '<th>' . esc_html__( 'User', 'oli-security' ) . '</th>';
		echo '<th>' . esc_html__( 'Roles', 'oli-security' ) . '</th>';
		echo '<th>' . esc_html__( 'Two-factor', 'oli-security' ) . '</th>';
		echo '<th>' . esc_html__( 'Enforced', 'oli-security' ) . '</th>';
		echo '<th>' . esc_html__( 'Grace', 'oli-security' ) . '</th>';
		echo '<th>' . esc_html__( 'Last login', 'oli-security' ) . '</th>';
		echo '</tr></thead><tbody>';
		if ( ! $rows ) {
			echo '<tr><td colspan="6">' . esc_html__( 'No administrators or editors found.', 'oli-security' ) . '</td></tr>';
		}
		foreach ( $rows as $row ) {
			$tfa_label = 'yes' === $row['tfa']
				? ( $row['tfa_methods'] ? $row['tfa_methods'] : __( 'Yes', 'oli-security' ) )
				: __( 'No', 'oli-security' );
			$grace     = $row['grace'];
			if ( 'expired' === $grace ) {
				$grace = __( 'Expired', 'oli-security' );
			} elseif ( 'not_started' === $grace ) {
				$grace = __( 'Not started', 'oli-security' );
			}
			echo '<tr>';
			echo '<td><strong>' . esc_html( $row['user_login'] ) . '</strong><br /><span class="description">' . esc_html( $row['user_email'] ) . '</span></td>';
			echo '<td>' . esc_html( $row['roles'] ) . '</td>';
			echo '<td>' . esc_html( $tfa_label ) . '</td>';
			echo '<td>' . esc_html( 'yes' === $row['enforced'] ? __( 'Yes', 'oli-security' ) : __( 'No', 'oli-security' ) ) . '</td>';
			echo '<td>' . esc_html( (string) $grace ) . '</td>';
			echo '<td>' . esc_html( $row['last_login'] ? $row['last_login'] : '—' ) . '</td>';
			echo '</tr>';
		}
		echo '</tbody></table>';
	}

	/*
	 * ------------------------------------------------------------------
	 * Actions.
	 * ------------------------------------------------------------------
	 */

	/**
	 * Whether the current admin screen is the plugin's own settings screen.
	 *
	 * Guideline 11: the plugin's admin notices are shown there only.
	 *
	 * @return bool
	 */
	public static function on_plugin_screen() {
		if ( ! function_exists( 'get_current_screen' ) ) {
			return false;
		}
		$screen = get_current_screen();
		return $screen instanceof WP_Screen && 'settings_page_' . self::SLUG === $screen->id;
	}

	/**
	 * Verifies capability and nonce for an admin-post action.
	 *
	 * @return void
	 */
	private static function check_capability() {
		if ( ! current_user_can( self::capability() ) ) {
			wp_die( esc_html__( 'Sorry, you are not allowed to do that.', 'oli-security' ), '', array( 'response' => 403 ) );
		}
	}

	/**
	 * Releases lockouts.
	 *
	 * @return void
	 */
	public static function handle_release_lockout() {
		self::check_capability();
		check_admin_referer( 'olisec_release_lockout' );
		$id = isset( $_POST['id'] ) ? sanitize_key( wp_unslash( $_POST['id'] ) ) : '';
		Olisec_Lockout::release( 'all' === $id ? null : absint( $id ) );
		wp_safe_redirect( self::url( 'login', array( 'olisec_notice' => 'released' ) ) );
		exit;
	}

	/**
	 * Adds a permanent ban.
	 *
	 * @return void
	 */
	public static function handle_add_ban() {
		self::check_capability();
		check_admin_referer( 'olisec_add_ban' );
		$value  = isset( $_POST['ban_value'] ) ? sanitize_text_field( wp_unslash( $_POST['ban_value'] ) ) : '';
		$note   = isset( $_POST['ban_note'] ) ? sanitize_text_field( wp_unslash( $_POST['ban_note'] ) ) : '';
		$force  = ! empty( $_POST['ban_anyway'] );
		$result = Olisec_Bans::add( $value, $note, $force );
		if ( is_wp_error( $result ) ) {
			set_transient( 'olisec_ban_error_' . get_current_user_id(), $result->get_error_message(), MINUTE_IN_SECONDS );
			wp_safe_redirect( self::url( 'login', array( 'olisec_notice' => 'ban_error' ) ) );
			exit;
		}
		$normalized = Olisec_Bans::normalize_value( $value );
		$current    = Olisec_IP::get_client_ip();
		if ( $force && '' !== $current && Olisec_IP::in_range( $current, $normalized ) ) {
			set_transient(
				'olisec_ban_self_warning_' . get_current_user_id(),
				$normalized,
				MINUTE_IN_SECONDS
			);
		}
		set_transient( 'olisec_ban_notice_value_' . get_current_user_id(), $normalized, MINUTE_IN_SECONDS );
		wp_safe_redirect( self::url( 'login', array( 'olisec_notice' => 'ban_added' ) ) );
		exit;
	}

	/**
	 * Removes a permanent ban.
	 *
	 * @return void
	 */
	public static function handle_remove_ban() {
		self::check_capability();
		check_admin_referer( 'olisec_remove_ban' );
		$value  = isset( $_POST['ban_value'] ) ? sanitize_text_field( wp_unslash( $_POST['ban_value'] ) ) : '';
		$result = Olisec_Bans::remove( $value );
		if ( is_wp_error( $result ) ) {
			set_transient( 'olisec_ban_error_' . get_current_user_id(), $result->get_error_message(), MINUTE_IN_SECONDS );
			wp_safe_redirect( self::url( 'login', array( 'olisec_notice' => 'ban_error' ) ) );
			exit;
		}
		set_transient( 'olisec_ban_notice_value_' . get_current_user_id(), Olisec_Bans::normalize_value( $value ), MINUTE_IN_SECONDS );
		wp_safe_redirect( self::url( 'login', array( 'olisec_notice' => 'ban_removed' ) ) );
		exit;
	}

	/**
	 * Starts a scan.
	 *
	 * @return void
	 */
	public static function handle_scan_now() {
		self::check_capability();
		check_admin_referer( 'olisec_scan_now' );
		$started = Olisec_File_Scanner::start( true );
		if ( $started ) {
			spawn_cron();
		}
		wp_safe_redirect( self::url( 'files', array( 'olisec_notice' => $started ? 'scan_started' : 'scan_running' ) ) );
		exit;
	}

	/**
	 * Resets the baseline.
	 *
	 * @return void
	 */
	public static function handle_reset_baseline() {
		self::check_capability();
		check_admin_referer( 'olisec_reset_baseline' );
		Olisec_File_Scanner::reset_baseline();
		wp_safe_redirect( self::url( 'files', array( 'olisec_notice' => 'baseline_reset' ) ) );
		exit;
	}

	/**
	 * Accepts findings.
	 *
	 * @return void
	 */
	public static function handle_accept_findings() {
		self::require_post();
		self::check_capability();
		check_admin_referer( 'olisec_accept_findings', 'olisec_findings_nonce' );

		if ( ! empty( $_POST['olisec_trust_one'] ) ) {
			self::trust_open_finding( absint( wp_unslash( $_POST['olisec_trust_one'] ) ) );
			return;
		}

		$filters = Olisec_Findings_List_Table::current_filters( wp_unslash( $_POST ) ); // phpcs:ignore WordPress.Security.ValidatedSanitizedInput.InputNotSanitized -- Validated by current_filters().
		if ( ! empty( $_POST['olisec_accept_one'] ) ) {
			$_POST['finding'] = array( absint( wp_unslash( $_POST['olisec_accept_one'] ) ) );
		}
		if ( ! empty( $_POST['olisec_accept_all'] ) ) {
			$count = Olisec_File_Scanner::accept_all(
				array(
					'type'       => $filters['type'],
					'area'       => $filters['area'],
					'executable' => (bool) $filters['executable'],
				)
			);
		} else {
			$ids   = isset( $_POST['finding'] ) && is_array( $_POST['finding'] ) ? array_map( 'absint', wp_unslash( $_POST['finding'] ) ) : array();
			$count = Olisec_File_Scanner::accept_findings( $ids );
		}

		wp_safe_redirect(
			self::url(
				'files',
				array_merge(
					array_filter( $filters ),
					array(
						'olisec_notice' => 'accepted',
						'count'         => $count,
					)
				)
			)
		);
		exit;
	}

	/**
	 * Accepts one installed package and adds its slug to the approved list.
	 *
	 * @return void
	 */
	public static function handle_trust_package() {
		self::require_post();
		self::check_capability();
		check_admin_referer( 'olisec_trust_package' );

		$id = isset( $_POST['finding'] ) ? absint( wp_unslash( $_POST['finding'] ) ) : 0;
		self::trust_open_finding( $id );
	}

	/**
	 * Accepts one open installed package and adds its slug to the approved list.
	 *
	 * The caller has already checked the request method, the capability and a nonce.
	 *
	 * @param int $id Finding id.
	 * @return void
	 */
	private static function trust_open_finding( $id ) {
		$row = Olisec_File_Scanner::get_open_finding( $id );
		if ( ! $row || 'package' !== $row->kind || 'installed' !== $row->change_type ) {
			wp_safe_redirect( self::url( 'files', array( 'olisec_notice' => 'trust_refused' ) ) );
			exit;
		}
		$type = self::package_type_of_finding( $row );
		$slug = Olisec_Package_Trust::slug_of_path( $row->path );
		if ( ! in_array( $type, array( 'plugin', 'theme' ), true ) || '' === $slug ) {
			wp_safe_redirect( self::url( 'files', array( 'olisec_notice' => 'trust_refused' ) ) );
			exit;
		}

		$confirmed = Olisec_Package_Trust::confirm_actor();
		if ( true !== $confirmed ) {
			Olisec_Activity_Log::log(
				'scan_approved_list',
				__( 'Approved plugins and themes were not changed. Confirmation failed.', 'oli-security' ),
				array(
					'severity' => 'warning',
					'context'  => array( 'slug' => $slug ),
				)
			);
			wp_safe_redirect( self::url( 'files', array( 'olisec_notice' => 'trust_refused' ) ) );
			exit;
		}

		Olisec_Package_Trust::add_approved( $type, $slug );
		Olisec_File_Scanner::accept_findings( array( (int) $row->id ) );
		self::log_approved_list_change( array( $type . ' ' . $slug ), array() );
		wp_safe_redirect( self::url( 'files', array( 'olisec_notice' => 'package_trusted' ) ) );
		exit;
	}

	/**
	 * Saves the approved slug list.
	 *
	 * @return void
	 */
	public static function handle_approved_packages() {
		self::require_post();
		self::check_capability();
		check_admin_referer( 'olisec_approved_packages' );

		$before = Olisec_Package_Trust::approved();
		$remove = array();
		if ( isset( $_POST['remove_approved'] ) && is_array( $_POST['remove_approved'] ) ) {
			foreach ( wp_unslash( $_POST['remove_approved'] ) as $token ) { // phpcs:ignore WordPress.Security.ValidatedSanitizedInput.InputNotSanitized -- Compared with stored type|slug tokens below.
				$remove[] = is_string( $token ) ? $token : '';
			}
		}
		$after = array();
		foreach ( $before as $row ) {
			if ( ! in_array( $row['type'] . '|' . $row['slug'], $remove, true ) ) {
				$after[] = $row;
			}
		}
		$add_type = isset( $_POST['approved_type'] ) ? sanitize_key( wp_unslash( $_POST['approved_type'] ) ) : '';
		$add_slug = isset( $_POST['approved_slug'] ) ? Olisec_Package_Trust::sanitize_slug( sanitize_text_field( wp_unslash( $_POST['approved_slug'] ) ) ) : '';
		if ( '' !== $add_slug && in_array( $add_type, array( 'plugin', 'theme' ), true ) && ! Olisec_Package_Trust::is_approved( $add_type, $add_slug ) ) {
			$after[] = array(
				'type' => $add_type,
				'slug' => $add_slug,
			);
		}

		$added_labels   = array();
		$removed_labels = array();
		foreach ( $after as $row ) {
			if ( ! self::approved_row_exists( $before, $row ) ) {
				$added_labels[] = $row['type'] . ' ' . $row['slug'];
			}
		}
		foreach ( $before as $row ) {
			if ( ! self::approved_row_exists( $after, $row ) ) {
				$removed_labels[] = $row['type'] . ' ' . $row['slug'];
			}
		}
		if ( ! $added_labels && ! $removed_labels ) {
			wp_safe_redirect( self::url( 'files', array( 'olisec_notice' => 'approved_saved' ) ) );
			exit;
		}

		$confirmed = Olisec_Package_Trust::confirm_actor();
		if ( true !== $confirmed ) {
			Olisec_Activity_Log::log(
				'scan_approved_list',
				__( 'Approved plugins and themes were not changed. Confirmation failed.', 'oli-security' ),
				array( 'severity' => 'warning' )
			);
			wp_safe_redirect( self::url( 'files', array( 'olisec_notice' => 'approved_refused' ) ) );
			exit;
		}

		Olisec_Package_Trust::replace_approved( $after );
		self::log_approved_list_change( $added_labels, $removed_labels );
		wp_safe_redirect( self::url( 'files', array( 'olisec_notice' => 'approved_saved' ) ) );
		exit;
	}

	/**
	 * Refuses an admin-post action that arrived as a link.
	 *
	 * @return void
	 */
	private static function require_post() {
		$method = isset( $_SERVER['REQUEST_METHOD'] ) ? strtoupper( sanitize_text_field( wp_unslash( $_SERVER['REQUEST_METHOD'] ) ) ) : '';
		if ( 'POST' !== $method ) {
			wp_die( esc_html__( 'This action cannot be completed from a link.', 'oli-security' ), '', array( 'response' => 405 ) );
		}
	}

	/**
	 * plugin or theme for an installed-package finding.
	 *
	 * @param object $row Finding row.
	 * @return string
	 */
	private static function package_type_of_finding( $row ) {
		$details = Olisec_File_Scanner::package_details( $row );
		$type    = isset( $details['type'] ) ? (string) $details['type'] : '';
		if ( in_array( $type, array( 'plugin', 'theme' ), true ) ) {
			return $type;
		}
		if ( isset( $row->area ) && 'themes' === $row->area ) {
			return 'theme';
		}
		if ( isset( $row->area ) && 'plugins' === $row->area ) {
			return 'plugin';
		}
		return '';
	}

	/**
	 * Whether a type and slug are already in a list.
	 *
	 * @param array<int, array{type: string, slug: string}> $rows List.
	 * @param array{type: string, slug: string}             $row  Candidate.
	 * @return bool
	 */
	private static function approved_row_exists( array $rows, array $row ) {
		foreach ( $rows as $item ) {
			if ( $item['type'] === $row['type'] && 0 === strcasecmp( $item['slug'], $row['slug'] ) ) {
				return true;
			}
		}
		return false;
	}

	/**
	 * Writes the approved-list change. The password is never included.
	 *
	 * @param string[] $added   Labels that were added.
	 * @param string[] $removed Labels that were removed.
	 * @return void
	 */
	private static function log_approved_list_change( array $added, array $removed ) {
		$actor = wp_get_current_user();
		Olisec_Activity_Log::log(
			'scan_approved_list',
			sprintf(
				/* translators: 1: username, 2: added slugs, 3: removed slugs. */
				__( 'Approved plugins and themes changed by %1$s. Added: %2$s. Removed: %3$s.', 'oli-security' ),
				$actor->exists() ? $actor->user_login : __( 'unknown user', 'oli-security' ),
				$added ? implode( ', ', $added ) : '—',
				$removed ? implode( ', ', $removed ) : '—'
			),
			array(
				'severity' => 'warning',
				'context'  => array(
					'added'   => $added,
					'removed' => $removed,
				),
			)
		);
	}

	/**
	 * Streams the findings as CSV.
	 *
	 * @return void
	 */
	public static function handle_export_findings() {
		self::check_capability();
		check_admin_referer( 'olisec_export_findings' );

		$filters = Olisec_Findings_List_Table::current_filters( wp_unslash( $_POST ) ); // phpcs:ignore WordPress.Security.ValidatedSanitizedInput.InputNotSanitized -- Validated by current_filters().

		nocache_headers();
		header( 'Content-Type: text/csv; charset=utf-8' );
		header( 'Content-Disposition: attachment; filename=oli-security-file-changes-' . gmdate( 'Y-m-d' ) . '.csv' );

		echo self::csv_line( array( 'id', 'change', 'path', 'area', 'executable', 'sha256_or_md5', 'size', 'file_date_utc', 'first_reported_utc', 'emailed' ) ); // phpcs:ignore WordPress.Security.EscapeOutput.OutputNotEscaped -- CSV download, cells are escaped by csv_line().

		$page = 1;
		do {
			$result = Olisec_File_Scanner::query_findings(
				array(
					'type'       => $filters['type'],
					'area'       => $filters['area'],
					'executable' => (bool) $filters['executable'],
					'per_page'   => 1000,
					'paged'      => $page,
				)
			);
			foreach ( $result['items'] as $row ) {
				$cells = array(
					$row->id,
					$row->change_type,
					$row->path,
					$row->area,
					$row->executable ? 'yes' : 'no',
					$row->hash,
					$row->size,
					$row->mtime ? gmdate( 'Y-m-d H:i:s', (int) $row->mtime ) : '',
					gmdate( 'Y-m-d H:i:s', (int) $row->first_seen ),
					$row->notified ? 'yes' : 'no',
				);
				echo self::csv_line( $cells ); // phpcs:ignore WordPress.Security.EscapeOutput.OutputNotEscaped -- CSV download, cells are escaped by csv_line().
			}
			++$page;
			$fetched = count( $result['items'] );
		} while ( 1000 === $fetched );

		exit;
	}

	/**
	 * Runs one metadata strip batch.
	 *
	 * @return void
	 */
	public static function handle_meta_batch() {
		self::check_capability();
		check_admin_referer( 'olisec_meta_batch' );
		$result = Olisec_Metadata::process_batch( 25, false );
		wp_safe_redirect(
			self::url(
				'metadata',
				array(
					'olisec_notice' => 'meta_batch',
					'processed'     => $result['processed'],
					'stripped'      => $result['stripped'],
					'failed'        => $result['failed'],
					'skipped'       => $result['skipped'],
				)
			)
		);
		exit;
	}

	/**
	 * Resets the metadata batch cursor.
	 *
	 * @return void
	 */
	public static function handle_meta_batch_reset() {
		self::check_capability();
		check_admin_referer( 'olisec_meta_batch_reset' );
		Olisec_Metadata::reset_batch();
		wp_safe_redirect( self::url( 'metadata', array( 'olisec_notice' => 'meta_batch_reset' ) ) );
		exit;
	}

	/**
	 * Restores a metadata backup for one attachment.
	 *
	 * @return void
	 */
	public static function handle_meta_restore() {
		self::check_capability();
		check_admin_referer( 'olisec_meta_restore' );
		$id       = isset( $_POST['attachment_id'] ) ? absint( $_POST['attachment_id'] ) : 0;
		$relative = isset( $_POST['relative'] ) ? sanitize_text_field( wp_unslash( $_POST['relative'] ) ) : '';
		$result   = Olisec_Metadata::restore_backup( $id, $relative );
		$notice   = is_wp_error( $result ) ? 'meta_restore_failed' : 'meta_restored';
		wp_safe_redirect( self::url( 'metadata', array( 'olisec_notice' => $notice ) ) );
		exit;
	}

	/**
	 * Streams the user audit as CSV.
	 *
	 * @return void
	 */
	public static function handle_export_user_audit() {
		self::check_capability();
		check_admin_referer( 'olisec_export_user_audit' );

		nocache_headers();
		header( 'Content-Type: text/csv; charset=utf-8' );
		header( 'Content-Disposition: attachment; filename=oli-security-user-audit-' . gmdate( 'Y-m-d' ) . '.csv' );

		echo self::csv_line( array( 'id', 'user_login', 'user_email', 'roles', 'tfa', 'tfa_methods', 'enforced', 'grace', 'last_login_utc' ) ); // phpcs:ignore WordPress.Security.EscapeOutput.OutputNotEscaped -- CSV download.

		foreach ( Olisec_User_Audit::rows() as $row ) {
			$cells = array(
				$row['ID'],
				$row['user_login'],
				$row['user_email'],
				$row['roles'],
				$row['tfa'],
				$row['tfa_methods'],
				$row['enforced'],
				$row['grace'],
				$row['last_login_ts'] ? gmdate( 'Y-m-d H:i:s', (int) $row['last_login_ts'] ) : '',
			);
			echo self::csv_line( $cells ); // phpcs:ignore WordPress.Security.EscapeOutput.OutputNotEscaped -- CSV download, cells are escaped by csv_line().
		}
		exit;
	}

	/**
	 * Streams the activity log as CSV.
	 *
	 * @return void
	 */
	public static function handle_export_log() {
		self::check_capability();
		check_admin_referer( 'olisec_export_log' );

		$filters = Olisec_Activity_List_Table::current_filters( wp_unslash( $_POST ) ); // phpcs:ignore WordPress.Security.ValidatedSanitizedInput.InputNotSanitized -- Each value is sanitized and validated by current_filters().

		nocache_headers();
		header( 'Content-Type: text/csv; charset=utf-8' );
		header( 'Content-Disposition: attachment; filename=oli-security-activity-' . gmdate( 'Y-m-d' ) . '.csv' );

		echo self::csv_line( array( 'id', 'date_utc', 'event', 'severity', 'user_id', 'username', 'ip', 'object_type', 'object_id', 'message', 'context' ) ); // phpcs:ignore WordPress.Security.EscapeOutput.OutputNotEscaped -- CSV download, cells are escaped by csv_line().

		$page = 1;
		do {
			$result = Olisec_Activity_Log::query(
				array(
					'event'     => $filters['event'],
					'severity'  => $filters['severity'],
					'user'      => $filters['user'],
					'ip'        => $filters['ip'],
					'search'    => $filters['s'],
					'date_from' => $filters['date_from'],
					'date_to'   => $filters['date_to'],
					'per_page'  => 500,
					'paged'     => $page,
				)
			);
			foreach ( $result['items'] as $row ) {
				$cells = array(
					$row->id,
					gmdate( 'Y-m-d H:i:s', (int) $row->created_at ),
					$row->event,
					$row->severity,
					$row->user_id,
					$row->username,
					$row->ip,
					$row->object_type,
					$row->object_id,
					Olisec_Activity_Log::format_message( $row ),
					$row->context,
				);
				echo self::csv_line( $cells ); // phpcs:ignore WordPress.Security.EscapeOutput.OutputNotEscaped -- CSV download, cells are escaped by csv_line().
			}
			++$page;
			$fetched = count( $result['items'] );
		} while ( 500 === $fetched );

		exit;
	}

	/**
	 * Formats a CSV line, neutralising spreadsheet formulas.
	 *
	 * @param array<int, mixed> $cells Cells.
	 * @return string
	 */
	public static function csv_line( array $cells ) {
		$out = array();
		foreach ( $cells as $cell ) {
			$cell = (string) $cell;
			if ( '' !== $cell && in_array( $cell[0], array( '=', '+', '-', '@', "\t", "\r" ), true ) ) {
				$cell = "'" . $cell;
			}
			$out[] = '"' . str_replace( '"', '""', $cell ) . '"';
		}
		return implode( ',', $out ) . "\r\n";
	}
}
