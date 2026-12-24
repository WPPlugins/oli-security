<?php
/**
 * Installation, database schema and scheduled events.
 *
 * @package OliSecurity
 */

if ( ! defined( 'ABSPATH' ) ) {
	exit;
}

/**
 * Creates tables and schedules events.
 */
class Olisec_Installer {

	const DB_VERSION = '10';

	/**
	 * Table names (without prefix).
	 *
	 * @var string[]
	 */
	const TABLES = array( 'olisec_attempts', 'olisec_lockouts', 'olisec_log', 'olisec_files', 'olisec_file_changes' );

	/**
	 * Full table name.
	 *
	 * @param string $name Table name without prefix, e.g. "olisec_log".
	 * @return string
	 */
	public static function table( $name ) {
		global $wpdb;
		return $wpdb->prefix . $name;
	}

	/**
	 * Activation hook.
	 *
	 * @return void
	 */
	public static function activate() {
		self::create_tables();
		if ( false === get_option( Olisec_Settings::OPTION ) ) {
			add_option( Olisec_Settings::OPTION, Olisec_Settings::defaults() );
		}
		self::apply_migration_preset();
		self::schedule_events();
		Olisec_File_Scanner::adopt_existing_baseline();
		Olisec_Crypto::detect_key_change();
	}

	/**
	 * Deactivation hook: removes scheduled events, keeps data.
	 *
	 * @return void
	 */
	public static function deactivate() {
		foreach ( array( 'olisec_daily_cleanup', 'olisec_scan_start', 'olisec_scan_batch', 'olisec_crypto_rekey' ) as $hook ) {
			wp_clear_scheduled_hook( $hook );
		}
		delete_option( 'olisec_scan_lock' );
	}

	/**
	 * Runs schema upgrades when the stored DB version is outdated.
	 *
	 * @return void
	 */
	public static function maybe_upgrade() {
		$installed = get_option( 'olisec_db_version' );
		if ( self::DB_VERSION !== $installed ) {
			// The tables come first: the legacy range migration below writes to the activity log, and a
			// site that never ran the activation hook (copied files, WP-CLI, test suite) has no table yet.
			self::create_tables();
			if ( in_array( $installed, array( '1', '2', '3', '4', '5' ), true ) || false === $installed ) {
				self::migrate_legacy_ranges();
			}
			if ( '1' === $installed ) {
				// Uploads used to be excluded by default; executable files there are now scanned.
				$stored = get_option( Olisec_Settings::OPTION );
				if ( is_array( $stored ) && isset( $stored['scan_excludes'] ) && is_array( $stored['scan_excludes'] ) ) {
					$stored['scan_excludes'] = array_values( array_diff( $stored['scan_excludes'], array( 'wp-content/uploads' ) ) );
					Olisec_Settings::replace_stored( $stored );
				}
				delete_option( 'olisec_scan_suppress' );
			}
			if ( in_array( $installed, array( '1', '2' ), true ) ) {
				self::migrate_excludes();
			}
			if ( in_array( $installed, array( '1', '2', '3' ), true ) ) {
				self::migrate_xmlrpc_mode();
			}
			if ( in_array( $installed, array( '1', '2', '3', '4' ), true ) ) {
				self::migrate_scan_alerts();
			}
			self::apply_migration_preset();
			self::mask_legacy_hide_login_logs();
			Olisec_Two_Factor::maybe_clear_legacy_grace();
			self::schedule_events();
			// A baseline written before 0.3.3 has rows and no marker. Record it without email.
			Olisec_File_Scanner::adopt_existing_baseline();
		}
	}

	/**
	 * Rewrites hide-login log rows from 0.3.4 and earlier so the slug is masked.
	 *
	 * Also masks hide_login_slug old/new inside settings_changed. Newer rows already
	 * store the mask. The message and every other context key stay as they are.
	 *
	 * @return void
	 */
	private static function mask_legacy_hide_login_logs() {
		global $wpdb;

		$table = self::table( 'olisec_log' );
		$rows  = $wpdb->get_results( // phpcs:ignore WordPress.DB.DirectDatabaseQuery.DirectQuery, WordPress.DB.DirectDatabaseQuery.NoCaching -- One-time schema upgrade.
			$wpdb->prepare(
				'SELECT id, event, message, context FROM %i WHERE event IN (%s, %s) OR ( event = %s AND context LIKE %s )',
				$table,
				'hide_login_enabled',
				'hide_login_changed',
				'settings_changed',
				'%' . $wpdb->esc_like( 'hide_login_slug' ) . '%'
			)
		);
		foreach ( (array) $rows as $row ) {
			$context = json_decode( (string) $row->context, true );
			if ( ! is_array( $context ) ) {
				$context = array();
			}
			if ( 'settings_changed' === $row->event ) {
				self::mask_legacy_settings_slug( $table, $row, $context );
				continue;
			}
			$slug = isset( $context['slug'] ) ? (string) $context['slug'] : '';
			if ( '' === $slug && preg_match( '/slug:\s*([^)\s]+)/', (string) $row->message, $match ) ) {
				$slug = $match[1];
			}
			if ( '' === $slug || false !== strpos( $slug, '•' ) ) {
				continue;
			}
			$masked  = Olisec_Hide_Login::mask_slug( $slug );
			$message = (string) $row->message;
			if ( false !== strpos( $message, $slug ) ) {
				$message = str_replace( $slug, $masked, $message );
			} elseif ( 'hide_login_enabled' === $row->event ) {
				$message = sprintf( 'Custom login URL enabled (slug: %s)', $masked );
			}
			$context['slug'] = $masked;
			$wpdb->update( // phpcs:ignore WordPress.DB.DirectDatabaseQuery.DirectQuery, WordPress.DB.DirectDatabaseQuery.NoCaching -- One-time schema upgrade.
				$table,
				array(
					'message' => $message,
					'context' => (string) wp_json_encode( $context ),
				),
				array( 'id' => (int) $row->id ),
				array( '%s', '%s' ),
				array( '%d' )
			);
		}
	}

	/**
	 * Masks a clear hide_login_slug inside one settings_changed row.
	 *
	 * @param string               $table   Log table.
	 * @param object               $row     Log row.
	 * @param array<string, mixed> $context Decoded context.
	 * @return void
	 */
	private static function mask_legacy_settings_slug( $table, $row, array $context ) {
		global $wpdb;

		if ( ! isset( $context['hide_login_slug'] ) || ! is_array( $context['hide_login_slug'] ) ) {
			return;
		}
		$pair    = $context['hide_login_slug'];
		$changed = false;
		foreach ( array( 'old', 'new' ) as $side ) {
			if ( ! isset( $pair[ $side ] ) || ! is_string( $pair[ $side ] ) || '' === $pair[ $side ] ) {
				continue;
			}
			if ( false !== strpos( $pair[ $side ], '•' ) ) {
				continue;
			}
			$pair[ $side ] = Olisec_Hide_Login::mask_slug( $pair[ $side ] );
			$changed       = true;
		}
		if ( ! $changed ) {
			return;
		}
		$context['hide_login_slug'] = $pair;
		$wpdb->update( // phpcs:ignore WordPress.DB.DirectDatabaseQuery.DirectQuery, WordPress.DB.DirectDatabaseQuery.NoCaching -- One-time schema upgrade.
			$table,
			array(
				'context' => (string) wp_json_encode( $context ),
			),
			array( 'id' => (int) $row->id ),
			array( '%s' ),
			array( '%d' )
		);
	}

	/**
	 * Schema 6: ranges saved before the prefix limits stay in the database.
	 * A trusted proxy wider than /12 or /32 stays active and is marked for review.
	 * An allowlist entry wider than /24 or /48, or a private or whole network, is kept
	 * and marked, and is no longer applied. The check is always written to the log.
	 *
	 * @return void
	 */
	private static function migrate_legacy_ranges() {
		$stored = get_option( Olisec_Settings::OPTION );
		$review = array(
			'lockout_allowlist' => array(),
			'trusted_proxies'   => array(),
		);
		if ( is_array( $stored ) ) {
			$allow                       = isset( $stored['lockout_allowlist'] ) ? (array) $stored['lockout_allowlist'] : array();
			$proxy                       = isset( $stored['trusted_proxies'] ) ? (array) $stored['trusted_proxies'] : array();
			$stored['lockout_allowlist'] = self::split_legacy_ranges( $allow, 'lockout_allowlist', 'disabled', $review['lockout_allowlist'] );
			$stored['trusted_proxies']   = self::split_legacy_ranges( $proxy, 'trusted_proxies', 'review', $review['trusted_proxies'] );
			Olisec_Settings::replace_range_review( $review );
			// Write the lists without sanitising. Sanitising would fill missing keys and
			// would drop a wide proxy that the review row has only just recorded.
			remove_filter( 'sanitize_option_' . Olisec_Settings::OPTION, array( 'Olisec_Settings', 'sanitize_input' ) );
			update_option( Olisec_Settings::OPTION, $stored );
			add_filter( 'sanitize_option_' . Olisec_Settings::OPTION, array( 'Olisec_Settings', 'sanitize_input' ) );
		} else {
			Olisec_Settings::replace_range_review( $review );
		}

		$disabled = count( $review['lockout_allowlist'] );
		$marked   = count( $review['trusted_proxies'] );
		// Do not translate here. This runs on plugins_loaded, before init, and a
		// translation function would load the text domain too early. The activity
		// log translates this event from the stored counts when it is displayed.
		$message = sprintf(
			'Legacy range check: %1$d wide allowlist entries disabled, %2$d wide proxy entries kept for review.',
			$disabled,
			$marked
		);
		Olisec_Activity_Log::log(
			'ip_range_legacy',
			$message,
			array(
				'severity' => ( $disabled || $marked ) ? 'warning' : 'info',
				'context'  => array(
					'allowlist_disabled' => $disabled,
					'proxies_marked'     => $marked,
				),
			)
		);
	}

	/**
	 * Splits one stored list into the entries that stay active and the ones to mark.
	 * A trusted proxy with a problem stays in the active list. An allowlist entry does not.
	 *
	 * @param array<int, mixed>                                                 $entries Stored entries.
	 * @param string                                                            $key     Setting key.
	 * @param string                                                            $status  disabled or review.
	 * @param array<int, array{entry: string, problem: string, status: string}> $marked  Filled with marks.
	 * @return string[] Active entries.
	 */
	private static function split_legacy_ranges( array $entries, $key, $status, array &$marked ) {
		$active = array();
		$seen   = array();
		foreach ( $entries as $entry ) {
			$entry = trim( sanitize_text_field( (string) $entry ) );
			if ( '' === $entry || isset( $seen[ strtolower( $entry ) ] ) ) {
				continue;
			}
			$seen[ strtolower( $entry ) ] = true;
			$problem                      = Olisec_IP::range_problem( $entry, $key );
			if ( '' === $problem || 'invalid' === $problem ) {
				if ( '' === $problem ) {
					$active[] = $entry;
				}
				continue;
			}
			$marked[] = array(
				'entry'   => $entry,
				'problem' => $problem,
				'status'  => $status,
			);
			if ( 'review' === $status ) {
				$active[] = $entry;
			}
		}
		return $active;
	}

	/**
	 * Schema 5: an empty alert list used to mean the administration email. Store that
	 * choice explicitly, and keep a non-empty list as the custom list.
	 *
	 * Runs only for schemas 1–4, before `scan_alert_mode` existed. An earlier step of
	 * the same upgrade can merge defaults and write `admin` while the saved list is
	 * still there. That list is the custom choice and is not replaced.
	 *
	 * @return void
	 */
	private static function migrate_scan_alerts() {
		$stored = get_option( Olisec_Settings::OPTION );
		if ( ! is_array( $stored ) ) {
			return;
		}
		$mode = isset( $stored['scan_alert_mode'] ) ? (string) $stored['scan_alert_mode'] : '';
		if ( 'custom' === $mode || 'none' === $mode ) {
			return;
		}
		$list = isset( $stored['scan_recipients'] ) ? array_filter( (array) $stored['scan_recipients'] ) : array();
		if ( 'admin' === $mode && ! $list ) {
			return;
		}
		$stored['scan_alert_mode'] = $list ? 'custom' : 'admin';
		Olisec_Settings::replace_stored( $stored );
	}

	/**
	 * Stores an alert-recipient preset supplied for this migration or activation.
	 *
	 * The filter receives an empty array. It may return `scan_alert_mode`
	 * (`none`, `admin` or `custom`) and `scan_recipients`. A fresh install with no
	 * preset keeps the default `admin` (the site administration email). A preset that sets `custom` and a list is stored as given
	 * and is not replaced with that address. The plugin contains no recipient address.
	 *
	 * A list without a mode is stored as `custom`, so the addresses are the ones used.
	 *
	 * @return void
	 */
	public static function apply_migration_preset() {
		/**
		 * Filters the alert-recipient values applied on activation and on upgrade.
		 *
		 * @param array<string, mixed> $preset { scan_alert_mode, scan_recipients }.
		 */
		$preset = apply_filters( 'olisec_migration_preset', array() );
		if ( ! is_array( $preset ) ) {
			return;
		}
		$preset = array_intersect_key(
			$preset,
			array(
				'scan_alert_mode' => true,
				'scan_recipients' => true,
			)
		);
		if ( ! $preset ) {
			return;
		}

		$stored = get_option( Olisec_Settings::OPTION );
		if ( ! is_array( $stored ) ) {
			$stored = Olisec_Settings::defaults();
		}
		if ( array_key_exists( 'scan_recipients', $preset ) ) {
			$stored['scan_recipients'] = Olisec_Settings::sanitize_value( 'scan_recipients', $preset['scan_recipients'] );
		}
		if ( array_key_exists( 'scan_alert_mode', $preset ) ) {
			$mode = is_scalar( $preset['scan_alert_mode'] ) ? trim( (string) $preset['scan_alert_mode'] ) : '';
			if ( in_array( $mode, array( 'none', 'admin', 'custom' ), true ) ) {
				$stored['scan_alert_mode'] = $mode;
			}
		} elseif ( ! empty( $stored['scan_recipients'] ) ) {
			$stored['scan_alert_mode'] = 'custom';
		}
		Olisec_Settings::replace_stored( $stored );
	}

	/**
	 * Schema 4: replace the boolean XML-RPC toggle with an enum (off / limited / full).
	 *
	 * @return void
	 */
	private static function migrate_xmlrpc_mode() {
		$stored = get_option( Olisec_Settings::OPTION );
		if ( ! is_array( $stored ) ) {
			return;
		}
		if ( ! empty( $stored['harden_disable_xmlrpc'] ) ) {
			$stored['harden_xmlrpc_mode'] = 'full';
		} elseif ( empty( $stored['harden_xmlrpc_mode'] ) || ! in_array( $stored['harden_xmlrpc_mode'], array( 'full', 'limited', 'off' ), true ) ) {
			$stored['harden_xmlrpc_mode'] = 'off';
		}
		unset( $stored['harden_disable_xmlrpc'], $stored['meta_strip_pdfs'] );
		Olisec_Settings::replace_stored( array_merge( Olisec_Settings::defaults(), array_intersect_key( $stored, Olisec_Settings::schema() ) ) );
	}

	/**
	 * Schema 3: exclude patterns match folders only, anchored to the WordPress folder.
	 * File-name patterns such as `*.log` are dropped (log files are ignored by default);
	 * patterns that start with a single-folder wildcard, and bare folder names, get the
	 * any-depth wildcard so they keep matching where they used to.
	 *
	 * @return void
	 */
	private static function migrate_excludes() {
		$stored = get_option( Olisec_Settings::OPTION );
		if ( ! is_array( $stored ) || ! isset( $stored['scan_excludes'] ) || ! is_array( $stored['scan_excludes'] ) ) {
			return;
		}
		$patterns = array();
		foreach ( $stored['scan_excludes'] as $pattern ) {
			$pattern = trim( (string) $pattern, '/ ' );
			if ( '' === $pattern || preg_match( '/^\*\.[a-z0-9]+$/i', $pattern ) ) {
				continue;
			}
			if ( 0 === strpos( $pattern, '*/' ) ) {
				$pattern = '*' . $pattern;
			} elseif ( false === strpos( $pattern, '/' ) ) {
				$pattern = '**/' . $pattern;
			}
			$patterns[] = $pattern;
		}
		$stored['scan_excludes'] = array_values( array_unique( $patterns ) );
		Olisec_Settings::replace_stored( $stored );
	}

	/**
	 * Creates or updates the custom tables.
	 *
	 * @return void
	 */
	public static function create_tables() {
		global $wpdb;

		require_once Olisec_Paths::admin_include( 'upgrade.php' );

		$charset_collate = $wpdb->get_charset_collate();
		$attempts        = self::table( 'olisec_attempts' );
		$lockouts        = self::table( 'olisec_lockouts' );
		$log             = self::table( 'olisec_log' );
		$files           = self::table( 'olisec_files' );
		$changes         = self::table( 'olisec_file_changes' );

		dbDelta(
			"CREATE TABLE {$attempts} (
				id bigint(20) unsigned NOT NULL AUTO_INCREMENT,
				ip varchar(45) NOT NULL DEFAULT '',
				username varchar(191) NOT NULL DEFAULT '',
				type varchar(16) NOT NULL DEFAULT 'login',
				created_at bigint(20) unsigned NOT NULL DEFAULT 0,
				PRIMARY KEY  (id),
				KEY ip_time (ip,created_at),
				KEY user_time (username,created_at),
				KEY created_at (created_at)
			) {$charset_collate};"
		);

		dbDelta(
			"CREATE TABLE {$lockouts} (
				id bigint(20) unsigned NOT NULL AUTO_INCREMENT,
				type varchar(8) NOT NULL DEFAULT 'ip',
				value varchar(191) NOT NULL DEFAULT '',
				reason varchar(32) NOT NULL DEFAULT '',
				created_at bigint(20) unsigned NOT NULL DEFAULT 0,
				expires_at bigint(20) unsigned NOT NULL DEFAULT 0,
				PRIMARY KEY  (id),
				KEY lookup (type,value,expires_at),
				KEY expires_at (expires_at)
			) {$charset_collate};"
		);

		dbDelta(
			"CREATE TABLE {$log} (
				id bigint(20) unsigned NOT NULL AUTO_INCREMENT,
				created_at bigint(20) unsigned NOT NULL DEFAULT 0,
				event varchar(64) NOT NULL DEFAULT '',
				severity varchar(16) NOT NULL DEFAULT 'info',
				user_id bigint(20) unsigned NOT NULL DEFAULT 0,
				username varchar(191) NOT NULL DEFAULT '',
				ip varchar(45) NOT NULL DEFAULT '',
				object_type varchar(32) NOT NULL DEFAULT '',
				object_id varchar(191) NOT NULL DEFAULT '',
				message text NOT NULL,
				context longtext NOT NULL,
				PRIMARY KEY  (id),
				KEY created_at (created_at),
				KEY event_time (event,created_at),
				KEY user_id (user_id),
				KEY ip (ip)
			) {$charset_collate};"
		);

		dbDelta(
			"CREATE TABLE {$files} (
				path_hash char(40) NOT NULL,
				path text NOT NULL,
				hash char(64) NOT NULL DEFAULT '',
				size bigint(20) unsigned NOT NULL DEFAULT 0,
				mtime bigint(20) unsigned NOT NULL DEFAULT 0,
				scan_id bigint(20) unsigned NOT NULL DEFAULT 0,
				PRIMARY KEY  (path_hash),
				KEY scan_id (scan_id)
			) {$charset_collate};"
		);

		dbDelta(
			"CREATE TABLE {$changes} (
				id bigint(20) unsigned NOT NULL AUTO_INCREMENT,
				path_hash char(40) NOT NULL,
				kind varchar(10) NOT NULL DEFAULT 'file',
				path text NOT NULL,
				change_type varchar(10) NOT NULL DEFAULT '',
				area varchar(16) NOT NULL DEFAULT '',
				executable tinyint(1) unsigned NOT NULL DEFAULT 0,
				hash char(64) NOT NULL DEFAULT '',
				size bigint(20) unsigned NOT NULL DEFAULT 0,
				mtime bigint(20) unsigned NOT NULL DEFAULT 0,
				first_seen bigint(20) unsigned NOT NULL DEFAULT 0,
				scan_id bigint(20) unsigned NOT NULL DEFAULT 0,
				notified tinyint(1) unsigned NOT NULL DEFAULT 0,
				status varchar(10) NOT NULL DEFAULT 'open',
				details text NULL,
				PRIMARY KEY  (id),
				UNIQUE KEY finding (path_hash,kind),
				KEY listing (status,executable,change_type),
				KEY scan_id (scan_id)
			) {$charset_collate};"
		);

		update_option( 'olisec_db_version', self::DB_VERSION, false );
	}

	/**
	 * (Re)schedules recurring events according to settings.
	 *
	 * @return void
	 */
	public static function schedule_events() {
		if ( ! wp_next_scheduled( 'olisec_daily_cleanup' ) ) {
			wp_schedule_event( time() + HOUR_IN_SECONDS, 'daily', 'olisec_daily_cleanup' );
		}

		$frequency = (string) Olisec_Settings::get( 'scan_frequency' );
		$event     = wp_get_scheduled_event( 'olisec_scan_start' );

		if ( ! Olisec_Settings::get( 'scan_enabled' ) ) {
			wp_clear_scheduled_hook( 'olisec_scan_start' );
			return;
		}

		if ( $event && $event->schedule !== $frequency ) {
			wp_clear_scheduled_hook( 'olisec_scan_start' );
			$event = false;
		}

		if ( ! $event ) {
			wp_schedule_event( time() + 5 * MINUTE_IN_SECONDS, $frequency, 'olisec_scan_start' );
		}
	}
}
