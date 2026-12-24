<?php
/**
 * Site Health tests and configuration warnings.
 *
 * @package OliSecurity
 */

if ( ! defined( 'ABSPATH' ) ) {
	exit;
}

/**
 * Configuration problems that silently weaken protection are surfaced here.
 */
class Olisec_Health {

	/**
	 * Per-user dismissal of the proxy notice, stored as the IP source that was dismissed.
	 */
	const PROXY_NOTICE_META = '_olisec_dismissed_proxy_notice';

	/**
	 * Option storing the signature of inherited ranges already marked as seen in Site Health.
	 */
	const LEGACY_RANGES_SEEN = 'olisec_legacy_ranges_seen';

	/**
	 * Registers hooks.
	 *
	 * @return void
	 */
	public static function init() {
		add_filter( 'site_status_tests', array( __CLASS__, 'register_tests' ) );
		add_action( 'admin_init', array( __CLASS__, 'check_encryption_key' ) );
		add_action( 'admin_notices', array( __CLASS__, 'admin_notices' ) );
		add_action( 'network_admin_notices', array( __CLASS__, 'admin_notices' ) );
		add_action( 'olisec_crypto_rekey', array( __CLASS__, 'rekey' ) );
		add_action( 'admin_post_olisec_dismiss_proxy_notice', array( __CLASS__, 'handle_dismiss_proxy_notice' ) );
		add_action( 'admin_post_olisec_mark_package_seen', array( __CLASS__, 'handle_mark_package_seen' ) );
		add_action( 'admin_post_olisec_mark_legacy_ranges_seen', array( __CLASS__, 'handle_mark_legacy_ranges_seen' ) );
	}

	/**
	 * Detects a new encryption key and schedules re-encryption of stored secrets.
	 *
	 * @return void
	 */
	public static function check_encryption_key() {
		if ( Olisec_Crypto::detect_key_change() && ! wp_next_scheduled( 'olisec_crypto_rekey' ) ) {
			wp_schedule_single_event( time(), 'olisec_crypto_rekey' );
		}
	}

	/**
	 * Explanation of a client IP problem for the current request.
	 *
	 * @param array<string, mixed> $diagnosis Result of Olisec_IP::diagnose().
	 * @return string
	 */
	public static function proxy_message( array $diagnosis ) {
		if ( $diagnosis['private_remote'] ) {
			$first = sprintf(
				/* translators: %s: IP address. */
				__( 'Requests reach WordPress from %s, a private or local address. The site is probably behind a reverse proxy, load balancer or CDN, so every visitor appears to have the same IP address.', 'oli-security' ),
				$diagnosis['remote']
			);
		} elseif ( $diagnosis['headers'] ) {
			$first = sprintf(
				/* translators: %s: list of HTTP headers. */
				__( 'Proxy headers were detected (%s) but no trusted proxy is configured. If the site is behind a reverse proxy or CDN, every visitor may appear with the proxy\'s IP address.', 'oli-security' ),
				implode( ', ', $diagnosis['headers'] )
			);
		} else {
			$first = sprintf(
				/* translators: %s: IP address. */
				__( 'The resolved client address %s is a trusted proxy: the configured header is missing from the request.', 'oli-security' ),
				$diagnosis['client']
			);
		}

		$second = $diagnosis['shared']
			? __( 'To avoid locking out everyone at once, IP lockouts are paused for this address until the proxy is configured. Username lockouts still apply.', 'oli-security' )
			: __( 'IP lockouts keep applying to the addresses WordPress sees.', 'oli-security' );

		$third = __( 'Fix: in Settings > Oli Security > Login security, choose the header your proxy sets (usually X-Forwarded-For) as client IP source and list the proxy addresses or ranges under Trusted proxies. Your host or CDN documents both.', 'oli-security' );

		return $first . ' ' . $second . ' ' . $third;
	}

	/**
	 * Re-encrypts stored secrets with the current key (cron and WP-CLI).
	 *
	 * @return array{total: int, current: int, rekeyed: int, unreadable: int[]}
	 */
	public static function rekey() {
		Olisec_Crypto::detect_key_change();
		$result = Olisec_Provider_Totp::rekey_all();

		if ( $result['rekeyed'] > 0 ) {
			Olisec_Activity_Log::log(
				'crypto_rekeyed',
				/* translators: %d: number of secrets. */
				sprintf( _n( '%d authenticator secret re-encrypted with the current key.', '%d authenticator secrets re-encrypted with the current key.', $result['rekeyed'], 'oli-security' ), $result['rekeyed'] ),
				array(
					'user' => 0,
					'ip'   => '',
				)
			);
		}

		return $result;
	}

	/**
	 * Registers Site Health tests.
	 *
	 * @param array<string, array> $tests Tests.
	 * @return array<string, array>
	 */
	public static function register_tests( $tests ) {
		$tests['direct']['olisec_encryption']       = array(
			'label' => __( 'Two-factor secrets can be decrypted', 'oli-security' ),
			'test'  => array( __CLASS__, 'test_encryption' ),
		);
		$tests['direct']['olisec_client_ip']        = array(
			'label' => __( 'Visitor IP addresses are detected correctly', 'oli-security' ),
			'test'  => array( __CLASS__, 'test_client_ip' ),
		);
		$tests['direct']['olisec_package_replaced'] = array(
			'label' => __( 'Plugins and themes replaced from outside the official update channel', 'oli-security' ),
			'test'  => array( __CLASS__, 'test_package_replaced' ),
		);
		$tests['direct']['olisec_legacy_ranges']    = array(
			'label' => __( 'Inherited IP ranges', 'oli-security' ),
			'test'  => array( __CLASS__, 'test_legacy_ranges' ),
		);
		return $tests;
	}

	/**
	 * Site Health: a package was replaced from a source other than wordpress.org.
	 *
	 * @return array<string, mixed>
	 */
	public static function test_package_replaced() {
		$last   = get_option( 'olisec_package_replaced', array() );
		$result = array(
			'label'       => __( 'No plugin or theme was replaced from outside the official update channel', 'oli-security' ),
			'status'      => 'good',
			'badge'       => array(
				'label' => __( 'Security', 'oli-security' ),
				'color' => 'blue',
			),
			'description' => '<p>' . esc_html__( 'Replacing an existing plugin or theme, including Oli Security, from an upload or from outside the official update channel is written to the activity log and emailed to the chosen recipients.', 'oli-security' ) . '</p>',
			'actions'     => '',
			'test'        => 'olisec_package_replaced',
		);
		if ( is_array( $last ) && ! empty( $last['path'] ) ) {
			$result['status']       = 'recommended';
			$result['label']        = __( 'A plugin or theme was replaced from outside the official update channel', 'oli-security' );
			$result['description'] .= '<p>' . esc_html(
				sprintf(
					/* translators: 1: package path, 2: source. */
					__( 'Latest replacement: %1$s (source: %2$s).', 'oli-security' ),
					(string) $last['path'],
					isset( $last['source'] ) && '' !== $last['source'] ? (string) $last['source'] : __( 'unknown', 'oli-security' )
				)
			) . '</p>';
			$result['actions'] = '<p><a href="' . esc_url( Olisec_Admin::url( 'log' ) ) . '">' . esc_html__( 'View the activity log', 'oli-security' ) . '</a></p>'
				. '<form method="post" action="' . esc_url( admin_url( 'admin-post.php' ) ) . '">'
				. '<input type="hidden" name="action" value="olisec_mark_package_seen" />'
				. wp_nonce_field( 'olisec_mark_package_seen', '_wpnonce', true, false )
				. '<p><button type="submit" class="button">' . esc_html__( 'Mark as seen', 'oli-security' ) . '</button></p></form>';
		}
		return $result;
	}

	/**
	 * Clears the Site Health line for a replaced package. No re-authentication.
	 *
	 * @return void
	 */
	public static function mark_package_seen() {
		delete_option( 'olisec_package_replaced' );
	}

	/**
	 * Handles the Site Health "Mark as seen" button.
	 *
	 * @return void
	 */
	public static function handle_mark_package_seen() {
		if ( ! current_user_can( Olisec_Admin::capability() ) ) {
			wp_die( esc_html__( 'Sorry, you are not allowed to do that.', 'oli-security' ), 403 );
		}
		check_admin_referer( 'olisec_mark_package_seen' );
		self::mark_package_seen();
		wp_safe_redirect( wp_get_referer() ? wp_get_referer() : admin_url( 'site-health.php' ) );
		exit;
	}

	/**
	 * Site Health: ranges inherited from before the prefix limits.
	 *
	 * @return array<string, mixed>
	 */
	public static function test_legacy_ranges() {
		$text   = self::legacy_range_text();
		$result = array(
			'label'       => __( 'No inherited IP range is waiting for review', 'oli-security' ),
			'status'      => 'good',
			'badge'       => array(
				'label' => __( 'Security', 'oli-security' ),
				'color' => 'blue',
			),
			'description' => '<p>' . esc_html__( 'Trusted proxies wider than /12 (IPv4) or /32 (IPv6) stay active and are marked for review. Wider allowlist entries, and private or whole networks, are kept and are no longer applied until an administrator confirms them.', 'oli-security' ) . '</p>',
			'actions'     => '',
			'test'        => 'olisec_legacy_ranges',
		);
		if ( '' !== $text && ! self::legacy_ranges_seen() ) {
			$result['status'] = 'recommended';
			// Forced entries were already accepted. "Need a decision" is only
			// accurate while a disabled allowlist entry or a proxy marked for
			// review is still in the set.
			if ( self::legacy_ranges_need_decision() ) {
				$result['label'] = __( 'Inherited IP ranges need a decision', 'oli-security' );
			} else {
				$result['label'] = __( 'Forced IP ranges changed since the last review', 'oli-security' );
			}
			$result['description'] .= '<p>' . esc_html( $text ) . '</p>';
			$result['actions']      = '<p><a href="' . esc_url( Olisec_Admin::url( 'login' ) ) . '">' . esc_html__( 'Review inherited IP ranges', 'oli-security' ) . '</a></p>'
				. '<form method="post" action="' . esc_url( admin_url( 'admin-post.php' ) ) . '">'
				. '<input type="hidden" name="action" value="olisec_mark_legacy_ranges_seen" />'
				. wp_nonce_field( 'olisec_mark_legacy_ranges_seen', '_wpnonce', true, false )
				. '<p><button type="submit" class="button">' . esc_html__( 'Mark as seen', 'oli-security' ) . '</button></p></form>';
		}
		return $result;
	}

	/**
	 * Signature of the ranges covered by "Mark as seen".
	 *
	 * The set is every entry that still needs a decision, plus every entry added
	 * with force. Marking Site Health as seen applies to this signature only. A
	 * later entry, including a new forced one, changes it and the line comes back.
	 *
	 * @return string
	 */
	public static function legacy_ranges_signature() {
		$review = Olisec_Settings::range_review();
		$parts  = array();
		foreach ( array( 'lockout_allowlist', 'trusted_proxies' ) as $key ) {
			foreach ( $review[ $key ] as $row ) {
				if ( ! in_array( $row['status'], array( 'disabled', 'review', 'forced' ), true ) ) {
					continue;
				}
				$parts[] = $key . '|' . $row['status'] . '|' . strtolower( $row['entry'] );
			}
		}
		sort( $parts );
		return md5( implode( "\n", $parts ) );
	}

	/**
	 * Whether Site Health was marked seen for the current inherited ranges.
	 *
	 * @return bool
	 */
	public static function legacy_ranges_seen() {
		$stored = get_option( self::LEGACY_RANGES_SEEN, '' );
		return is_string( $stored ) && '' !== $stored && hash_equals( self::legacy_ranges_signature(), $stored );
	}

	/**
	 * Hides the Site Health line for the inherited ranges that exist now.
	 *
	 * @return void
	 */
	public static function mark_legacy_ranges_seen() {
		update_option( self::LEGACY_RANGES_SEEN, self::legacy_ranges_signature(), false );
	}

	/**
	 * Handles the Site Health "Mark as seen" button for inherited ranges.
	 *
	 * @return void
	 */
	public static function handle_mark_legacy_ranges_seen() {
		if ( ! current_user_can( Olisec_Admin::capability() ) ) {
			wp_die( esc_html__( 'Sorry, you are not allowed to do that.', 'oli-security' ), 403 );
		}
		check_admin_referer( 'olisec_mark_legacy_ranges_seen' );
		self::mark_legacy_ranges_seen();
		wp_safe_redirect( wp_get_referer() ? wp_get_referer() : admin_url( 'site-health.php' ) );
		exit;
	}

	/**
	 * Notice text for inherited ranges, or empty when there are none.
	 *
	 * @return string
	 */
	public static function legacy_range_text() {
		$review = Olisec_Settings::range_review();
		$allow  = 0;
		$proxy  = 0;
		$forced = array();
		foreach ( array( 'lockout_allowlist', 'trusted_proxies' ) as $key ) {
			foreach ( $review[ $key ] as $row ) {
				if ( 'lockout_allowlist' === $key && 'disabled' === $row['status'] ) {
					++$allow;
				}
				if ( 'trusted_proxies' === $key && 'review' === $row['status'] ) {
					++$proxy;
				}
				if ( 'forced' === $row['status'] ) {
					$forced[] = $row['entry'];
				}
			}
		}
		$parts = array();
		if ( $allow || $proxy ) {
			$parts[] = sprintf(
				/* translators: 1: number of allowlist entries, 2: number of trusted proxies. */
				__( 'Legacy IP ranges: %1$d allowlist entries are disabled and kept, %2$d trusted proxies are still active and marked for review.', 'oli-security' ),
				$allow,
				$proxy
			);
		}
		if ( $forced ) {
			$forced = array_values( array_unique( $forced ) );
			sort( $forced );
			$parts[] = sprintf(
				/* translators: %s: comma-separated IP addresses or CIDR ranges. */
				__( 'Forced IP ranges are active and included in the acknowledgement: %s.', 'oli-security' ),
				implode( ', ', $forced )
			);
		}
		return implode( ' ', $parts );
	}

	/**
	 * Whether an inherited range is still waiting for a decision.
	 *
	 * Forced entries are not waiting: they are active, and the acknowledgement
	 * can hide them until the set changes.
	 *
	 * @return bool
	 */
	public static function legacy_ranges_need_decision() {
		$review = Olisec_Settings::range_review();
		foreach ( $review['lockout_allowlist'] as $row ) {
			if ( 'disabled' === $row['status'] ) {
				return true;
			}
		}
		foreach ( $review['trusted_proxies'] as $row ) {
			if ( 'review' === $row['status'] ) {
				return true;
			}
		}
		return false;
	}

	/**
	 * Site Health: client IP detection behind proxies.
	 *
	 * @return array<string, mixed>
	 */
	public static function test_client_ip() {
		$diagnosis = Olisec_IP::diagnose();
		$result    = array(
			'label'       => __( 'Visitor IP addresses are detected correctly', 'oli-security' ),
			'status'      => 'good',
			'badge'       => array(
				'label' => __( 'Security', 'oli-security' ),
				'color' => 'blue',
			),
			'description' => '<p>' . esc_html(
				sprintf(
					/* translators: %s: IP address. */
					__( 'Your address as seen by login limiting: %s.', 'oli-security' ),
					'' !== $diagnosis['client'] ? $diagnosis['client'] : '-'
				)
			) . '</p>',
			'actions'     => '',
			'test'        => 'olisec_client_ip',
		);

		if ( $diagnosis['problem'] && self::proxy_notice_applies( $diagnosis ) ) {
			$result['status']       = $diagnosis['shared'] ? 'critical' : 'recommended';
			$result['label']        = __( 'Visitor IP addresses may be hidden by a proxy', 'oli-security' );
			$result['description'] .= '<p>' . esc_html( self::proxy_message( $diagnosis ) ) . '</p>';
			$result['actions']      = '<p><a href="' . esc_url( Olisec_Admin::url( 'login' ) ) . '">' . esc_html__( 'Configure the client IP source', 'oli-security' ) . '</a></p>';
		}

		return $result;
	}

	/**
	 * Site Health: stored authenticator secrets and encryption key.
	 *
	 * @return array<string, mixed>
	 */
	public static function test_encryption() {
		$check  = Olisec_Provider_Totp::rekey_all( true );
		$result = array(
			'label'       => __( 'Two-factor secrets can be decrypted', 'oli-security' ),
			'status'      => 'good',
			'badge'       => array(
				'label' => __( 'Security', 'oli-security' ),
				'color' => 'blue',
			),
			'description' => '<p>' . esc_html(
				sprintf(
					/* translators: %d: number of secrets. */
					_n( '%d authenticator secret is stored, encrypted with the current key.', '%d authenticator secrets are stored, encrypted with the current key.', $check['total'], 'oli-security' ),
					$check['total']
				)
			) . '</p>',
			'actions'     => '',
			'test'        => 'olisec_encryption',
		);

		$unreadable = count( $check['unreadable'] );
		if ( $unreadable > 0 ) {
			$result['status']      = 'critical';
			$result['label']       = __( 'Some two-factor secrets cannot be decrypted', 'oli-security' );
			$result['description'] = '<p>' . esc_html( self::unreadable_message( $unreadable ) ) . '</p><p>' . esc_html( self::recovery_steps() ) . '</p>';
			return $result;
		}

		if ( ! self::has_dedicated_key() ) {
			$result['status']       = $check['total'] > 0 ? 'critical' : 'recommended';
			$result['label']        = __( 'Define OLISEC_ENCRYPTION_KEY: two-factor secrets depend on the WordPress salts', 'oli-security' );
			$result['description'] .= '<p>' . esc_html( self::key_risk_message() ) . '</p>';
			$result['actions']      = '<p>' . esc_html( self::key_risk_message() ) . '</p>';
		}

		return $result;
	}

	/**
	 * Message about unreadable secrets.
	 *
	 * @param int $count Number of users.
	 * @return string
	 */
	private static function unreadable_message( $count ) {
		return sprintf(
			/* translators: %d: number of users. */
			_n(
				'The authenticator secret of %d user cannot be decrypted with the configured encryption keys. This happens when OLISEC_ENCRYPTION_KEY changes or the WordPress salts are rotated without keeping the previous key. That user can only log in with backup codes (or email codes, if enabled) and must set up the authenticator app again.',
				'The authenticator secrets of %d users cannot be decrypted with the configured encryption keys. This happens when OLISEC_ENCRYPTION_KEY changes or the WordPress salts are rotated without keeping the previous key. Those users can only log in with backup codes (or email codes, if enabled) and must set up the authenticator app again.',
				$count,
				'oli-security'
			),
			$count
		);
	}

	/**
	 * Recovery instructions for unreadable secrets.
	 *
	 * @return string
	 */
	private static function recovery_steps() {
		return __( 'If you still have the previous key, add it to wp-config.php as OLISEC_PREVIOUS_ENCRYPTION_KEYS (for old salts: the previous SECURE_AUTH_KEY immediately followed by the previous SECURE_AUTH_SALT), then run "wp oli-security crypto rekey" or wait for the daily maintenance. Otherwise reset two-factor for the affected users.', 'oli-security' );
	}

	/**
	 * Admin notices for administrators.
	 *
	 * @return void
	 */
	public static function admin_notices() {
		if ( ! current_user_can( Olisec_Admin::capability() ) || ! Olisec_Admin::on_plugin_screen() ) {
			return;
		}

		$state      = Olisec_Crypto::state();
		$unreadable = count( $state['unreadable'] );
		if ( $unreadable > 0 ) {
			printf(
				'<div class="notice notice-error is-dismissible"><p><strong>%1$s</strong> %2$s</p><p>%3$s <a href="%4$s">%5$s</a></p></div>',
				esc_html__( 'Oli Security & 2FA:', 'oli-security' ),
				esc_html( self::unreadable_message( $unreadable ) ),
				esc_html( self::recovery_steps() ),
				esc_url( admin_url( 'site-health.php' ) ),
				esc_html__( 'Open Site Health', 'oli-security' )
			);
		}

		$screen  = function_exists( 'get_current_screen' ) ? get_current_screen() : null;
		$screens = array( 'settings_page_' . Olisec_Admin::SLUG );

		$on_login_tab = isset( $_GET['tab'] ) && 'login' === $_GET['tab']; // phpcs:ignore WordPress.Security.NonceVerification.Recommended -- Display only; that tab shows the same message inline.
		if ( Olisec_Lockout::enabled() && $screen && in_array( $screen->id, $screens, true ) && ! $on_login_tab ) {
			self::proxy_notice();
		}

		$text = self::legacy_range_text();
		// Ranges that still need a decision stay visible. A set that is only
		// forced entries follows "Mark as seen" and returns when that set changes.
		if ( '' !== $text && ( self::legacy_ranges_need_decision() || ! self::legacy_ranges_seen() ) ) {
			printf(
				'<div class="notice notice-warning is-dismissible"><p><strong>%1$s</strong> %2$s <a href="%3$s">%4$s</a></p></div>',
				esc_html__( 'Oli Security & 2FA:', 'oli-security' ),
				esc_html( $text ),
				esc_url( Olisec_Admin::url( 'login' ) ),
				esc_html__( 'Review inherited IP ranges', 'oli-security' )
			);
		}
	}

	/**
	 * Whether the proxy notice applies to this diagnosis.
	 *
	 * Header-only warnings are not shown while the client IP source is REMOTE_ADDR.
	 * A private address or a shared range is still reported.
	 *
	 * @param array<string, mixed> $diagnosis Result of Olisec_IP::diagnose().
	 * @return bool
	 */
	public static function proxy_notice_applies( array $diagnosis ) {
		return ! empty( $diagnosis['problem'] );
	}

	/**
	 * Whether this user dismissed the proxy notice for the current IP source.
	 *
	 * @return bool
	 */
	public static function proxy_notice_dismissed() {
		$stored = get_user_meta( get_current_user_id(), self::PROXY_NOTICE_META, true );
		return is_string( $stored ) && (string) Olisec_Settings::get( 'ip_source' ) === $stored;
	}

	/**
	 * Proxy configuration notice, with a per-user dismiss control.
	 *
	 * @return void
	 */
	public static function proxy_notice() {
		$diagnosis = Olisec_IP::diagnose();
		if ( ! self::proxy_notice_applies( $diagnosis ) || self::proxy_notice_dismissed() ) {
			return;
		}
		printf(
			'<div class="notice notice-warning is-dismissible"><p><strong>%1$s</strong> %2$s</p><p><a href="%3$s">%4$s</a></p><form method="post" action="%5$s"><input type="hidden" name="action" value="olisec_dismiss_proxy_notice" />',
			esc_html__( 'Oli Security & 2FA:', 'oli-security' ),
			esc_html( self::proxy_message( $diagnosis ) ),
			esc_url( Olisec_Admin::url( 'login' ) ),
			esc_html__( 'Configure the client IP source', 'oli-security' ),
			esc_url( admin_url( 'admin-post.php' ) )
		);
		wp_nonce_field( 'olisec_dismiss_proxy_notice' );
		echo '<p><button type="submit" class="button">' . esc_html__( 'Dismiss', 'oli-security' ) . '</button></p></form></div>';
	}

	/**
	 * Dismisses the proxy notice for the current client IP source.
	 *
	 * @return bool
	 */
	public static function dismiss_proxy_notice() {
		if ( ! is_user_logged_in() ) {
			return false;
		}
		update_user_meta( get_current_user_id(), self::PROXY_NOTICE_META, (string) Olisec_Settings::get( 'ip_source' ) );
		return true;
	}

	/**
	 * Handles the proxy-notice dismiss button.
	 *
	 * @return void
	 */
	public static function handle_dismiss_proxy_notice() {
		if ( ! current_user_can( Olisec_Admin::capability() ) ) {
			wp_die( esc_html__( 'Sorry, you are not allowed to do that.', 'oli-security' ), 403 );
		}
		check_admin_referer( 'olisec_dismiss_proxy_notice' );
		self::dismiss_proxy_notice();
		wp_safe_redirect( wp_get_referer() ? wp_get_referer() : admin_url() );
		exit;
	}

	/**
	 * Whether a dedicated encryption key is defined in wp-config.php.
	 *
	 * @return bool
	 */
	public static function has_dedicated_key() {
		return 'constant' === Olisec_Crypto::current_source();
	}

	/**
	 * Why the dedicated key matters.
	 *
	 * @return string
	 */
	private static function key_risk_message() {
		return __( 'Authenticator secrets are encrypted with a key derived from SECURE_AUTH_KEY and SECURE_AUTH_SALT. Some hosts and security tools rotate these salts automatically; when that happens, every authenticator secret becomes unreadable and users must fall back to backup codes. On the server, run wp oli-security key generate, add the printed line to wp-config.php, then run wp oli-security crypto rekey. Existing secrets are re-encrypted with the new key and rotating the salts no longer affects two-factor authentication. The key is never stored in the database. The Oli Security overview can also show the line once to an administrator. Keep a copy with your backups.', 'oli-security' );
	}
}
