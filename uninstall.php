<?php
/**
 * Removes every option, table, user meta key, attachment meta, backup files and scheduled event of the plugin.
 *
 * @package OliSecurity
 */

if ( ! defined( 'WP_UNINSTALL_PLUGIN' ) ) {
	exit;
}

/**
 * Deletes the plugin data of the current site.
 *
 * @return void
 */
function olisec_uninstall_site() {
	global $wpdb;

	// Backups and their attachment meta before options that locate them are removed.
	olisec_uninstall_delete_meta_backups();
	delete_metadata( 'post', 0, '_olisec_meta_backups', '', true );

	$options = array(
		'olisec_settings',
		'olisec_antibot',
		'olisec_db_version',
		'olisec_grace_cleanup_version',
		'olisec_scan_state',
		'olisec_scan_lock',
		'olisec_scan_suppress',
		'olisec_last_scan',
		'olisec_last_scan_id',
		'olisec_baseline_initialized',
		'olisec_expected_installs',
		'olisec_approved_packages',
		'olisec_crypto_state',
		'olisec_proxy_detected',
		'olisec_key_notice',
		'olisec_late_enrolments',
		'olisec_2fa_state',
		'olisec_2fa_conflicts',
		'olisec_meta_batch',
		'olisec_meta_backup_path',
		'olisec_meta_backup_token',
		'olisec_meta_backup_history',
		'olisec_permanent_bans',
		'olisec_hide_login_rewrite',
		'olisec_package_replaced',
		'olisec_range_review',
		'olisec_legacy_ranges_seen',
		'olisec_admin_client_ips',
	);
	foreach ( $options as $option ) {
		delete_option( $option );
	}

	foreach ( array( 'olisec_daily_cleanup', 'olisec_scan_start', 'olisec_scan_batch', 'olisec_crypto_rekey' ) as $hook ) {
		wp_unschedule_hook( $hook );
	}

	foreach ( array( 'olisec_attempts', 'olisec_lockouts', 'olisec_log', 'olisec_files', 'olisec_file_changes' ) as $table ) {
		$wpdb->query( $wpdb->prepare( 'DROP TABLE IF EXISTS %i', $wpdb->prefix . $table ) ); // phpcs:ignore WordPress.DB.DirectDatabaseQuery.DirectQuery, WordPress.DB.DirectDatabaseQuery.NoCaching, WordPress.DB.DirectDatabaseQuery.SchemaChange -- Removing the plugin's own tables.
	}

	$wpdb->query( // phpcs:ignore WordPress.DB.DirectDatabaseQuery.DirectQuery, WordPress.DB.DirectDatabaseQuery.NoCaching -- Bulk cleanup of the plugin's transients.
		$wpdb->prepare(
			"DELETE FROM {$wpdb->options} WHERE option_name LIKE %s OR option_name LIKE %s",
			$wpdb->esc_like( '_transient_olisec_' ) . '%',
			$wpdb->esc_like( '_transient_timeout_olisec_' ) . '%'
		)
	);
}

/**
 * Removes only plugin-owned metadata backup files (sentinel + filename pattern).
 *
 * @return void
 */
function olisec_uninstall_delete_meta_backups() {
	$dirs    = array();
	$path    = get_option( 'olisec_meta_backup_path', '' );
	$history = get_option( 'olisec_meta_backup_history', array() );
	$token   = get_option( 'olisec_meta_backup_token', '' );

	if ( is_string( $path ) && '' !== $path ) {
		$dirs[] = untrailingslashit( $path );
	}
	if ( is_array( $history ) ) {
		foreach ( $history as $h ) {
			if ( is_string( $h ) && '' !== $h ) {
				$dirs[] = untrailingslashit( $h );
			}
		}
	}

	$uploads = wp_upload_dir( null, false );
	$base    = isset( $uploads['basedir'] ) ? untrailingslashit( (string) $uploads['basedir'] ) : '';
	if ( $base && is_string( $token ) && '' !== $token ) {
		$dirs[] = $base . '/oli-security/oli-security-meta-backups-' . $token;
		$dirs[] = $base . '/oli-security-meta-backups-' . $token;
		$dirs[] = $base . '/olisec-mb-' . $token;
	}
	if ( $base ) {
		$dirs[] = $base . '/oli-security-meta-backups';
	}

	foreach ( array_unique( $dirs ) as $dir ) {
		olisec_uninstall_rm_backup_dir( $dir );
	}
}

/**
 * Deletes plugin backup files inside a name+sentinel-guarded directory only.
 *
 * @param string $dir Directory path.
 * @return void
 */
function olisec_uninstall_rm_backup_dir( $dir ) {
	$dir = untrailingslashit( (string) $dir );
	if ( '' === $dir || ! is_dir( $dir ) ) {
		return;
	}
	if ( ! preg_match( '/^oli-security-meta-backups-[a-f0-9]{32}$/', basename( $dir ) ) ) {
		return;
	}
	$sentinel = $dir . '/.olisec-meta-backup';
	if ( ! is_file( $sentinel ) ) {
		return;
	}
	$contents = (string) file_get_contents( $sentinel ); // phpcs:ignore WordPress.WP.AlternativeFunctions.file_get_contents_file_get_contents
	if ( 0 !== strpos( $contents, 'oli-security-meta-backup' ) ) {
		return;
	}

	$markers = array( '.olisec-meta-backup', '.htaccess', 'index.php', 'web.config' );
	$entries = @scandir( $dir ); // phpcs:ignore WordPress.PHP.NoSilencedErrors.Discouraged
	if ( ! is_array( $entries ) ) {
		return;
	}
	foreach ( $entries as $name ) {
		if ( '.' === $name || '..' === $name ) {
			continue;
		}
		$path = $dir . '/' . $name;
		if ( ! is_file( $path ) && ! is_link( $path ) ) {
			continue;
		}
		$is_backup = (bool) preg_match( '/^[a-f0-9]{32}(?:\.[a-z0-9]{1,10})?$/', $name );
		if ( $is_backup || in_array( $name, $markers, true ) ) {
			wp_delete_file( $path );
		}
	}
	$left = array_diff( scandir( $dir ), array( '.', '..' ) );
	if ( ! $left ) {
		// phpcs:ignore WordPress.WP.AlternativeFunctions.file_system_operations_rmdir, WordPress.PHP.NoSilencedErrors.Discouraged -- Uninstall cleanup.
		@rmdir( $dir );
	}
}

olisec_uninstall_site();

if ( is_multisite() ) {
	$olisec_site_ids = get_sites(
		array(
			'fields' => 'ids',
			'number' => 0,
		)
	);
	foreach ( $olisec_site_ids as $olisec_site_id ) {
		switch_to_blog( (int) $olisec_site_id );
		olisec_uninstall_site();
		restore_current_blog();
	}
}

// User meta is global (one usermeta table per network).
$olisec_meta_keys = array(
	'_olisec_totp_secret',
	'_olisec_totp_pending',
	'_olisec_totp_last_step',
	'_olisec_backup_codes',
	'_olisec_email_token',
	'_olisec_email_token_time',
	'_olisec_email_token_purpose',
	'_olisec_email_enabled',
	'_olisec_email_sent',
	'_olisec_email_suspended',
	'_olisec_device_key',
	'_olisec_device_version',
	'_olisec_login_nonce',
	'_olisec_failed_count',
	'_olisec_last_failed',
	'_olisec_grace_start',
	'_olisec_last_login',
	'_olisec_dismissed_key_notice',
	'_olisec_dismissed_proxy_notice',
);
foreach ( $olisec_meta_keys as $olisec_meta_key ) {
	delete_metadata( 'user', 0, $olisec_meta_key, '', true );
}
