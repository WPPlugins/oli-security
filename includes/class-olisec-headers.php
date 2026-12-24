<?php
/**
 * HTTP security headers for front-end responses.
 *
 * @package OliSecurity
 */

if ( ! defined( 'ABSPATH' ) ) {
	exit;
}

/**
 * Sends opt-in security headers on every front-end route of this install.
 */
class Olisec_Headers {

	/**
	 * Query var / REST route slug for CSP reports.
	 */
	const REPORT_ROUTE = 'olisec-csp-report';

	/**
	 * Transient prefix for the per-IP CSP report counters (one key per minute window).
	 */
	const REPORT_RATE = 'olisec_csp_rl_';

	/**
	 * Transient prefix for the site-wide CSP report counter (one key per minute window).
	 */
	const REPORT_GLOBAL_RATE = 'olisec_csp_rl_global_';

	/**
	 * Transient prefix for the "already stored" markers used to deduplicate reports (one key per window).
	 */
	const REPORT_SEEN = 'olisec_csp_seen_';

	/**
	 * Default for the site-wide cap: reports accepted per minute.
	 */
	const REPORT_GLOBAL_LIMIT = 20;

	/**
	 * Default for the per-IP cap: reports accepted per minute (IPv4 address or IPv6 /64).
	 */
	const REPORT_IP_LIMIT = 5;

	/**
	 * Default for the largest accepted request body, in bytes.
	 */
	const REPORT_MAX_BODY = 8192;

	/**
	 * Default for the deduplication window, in seconds.
	 */
	const REPORT_DEDUPE_WINDOW = 300;

	/**
	 * Whether headers were already applied for this request.
	 *
	 * @var bool
	 */
	private static $sent = false;

	/**
	 * Registers hooks.
	 *
	 * @return void
	 */
	public static function init() {
		add_action( 'send_headers', array( __CLASS__, 'send' ) );
		add_filter( 'wp_headers', array( __CLASS__, 'filter_headers' ) );
		add_action( 'rest_api_init', array( __CLASS__, 'register_report_route' ) );
	}

	/**
	 * Clears the per-request sent flag (tests).
	 *
	 * @return void
	 */
	public static function reset_request_state() {
		self::$sent = false;
	}

	/**
	 * Whether the current request should receive security headers.
	 *
	 * Front-end only (including pretty permalinks and sub-paths). Admin, AJAX,
	 * cron, REST (except our report sink), XML-RPC, WP-CLI and Customizer preview
	 * are skipped.
	 *
	 * @return bool
	 */
	public static function applies() {
		if ( is_admin() || wp_doing_ajax() || wp_doing_cron() || ( defined( 'WP_CLI' ) && WP_CLI ) ) {
			return false;
		}
		if ( defined( 'XMLRPC_REQUEST' ) && XMLRPC_REQUEST ) {
			return false;
		}
		if ( defined( 'REST_REQUEST' ) && REST_REQUEST ) {
			return false;
		}
		if ( function_exists( 'is_customize_preview' ) && is_customize_preview() ) {
			return false;
		}
		if ( ! empty( $GLOBALS['wp_customize'] ) && is_a( $GLOBALS['wp_customize'], 'WP_Customize_Manager' ) && $GLOBALS['wp_customize']->is_preview() ) {
			return false;
		}

		/**
		 * Filters whether security headers apply to this request.
		 *
		 * @param bool $applies Whether to send headers.
		 */
		return (bool) apply_filters( 'olisec_security_headers_apply', true );
	}

	/**
	 * Builds the header map from settings.
	 *
	 * @return array<string, string>
	 */
	public static function build() {
		$headers = array();

		if ( Olisec_Settings::get( 'headers_xcto' ) ) {
			$headers['X-Content-Type-Options'] = 'nosniff';
		}

		if ( Olisec_Settings::get( 'headers_xfo' ) ) {
			$value                      = (string) Olisec_Settings::get( 'headers_xfo_value' );
			$headers['X-Frame-Options'] = 'DENY' === $value ? 'DENY' : 'SAMEORIGIN';
		}

		if ( Olisec_Settings::get( 'headers_referrer' ) ) {
			$headers['Referrer-Policy'] = (string) Olisec_Settings::get( 'headers_referrer_value' );
		}

		if ( Olisec_Settings::get( 'headers_permissions' ) ) {
			$policy = (string) Olisec_Settings::get( 'headers_permissions_value' );
			if ( '' === $policy ) {
				$policy = 'camera=(), microphone=(), geolocation=(), payment=()';
			}
			$headers['Permissions-Policy'] = $policy;
		}

		if ( Olisec_Settings::get( 'headers_hsts' ) && self::is_https() ) {
			$max_age = (string) Olisec_Settings::get( 'headers_hsts_max_age' );
			$max_age = in_array( $max_age, array( '300', '31536000' ), true ) ? $max_age : '300';
			$hsts    = 'max-age=' . $max_age;
			if ( Olisec_Settings::get( 'headers_hsts_subdomains' ) ) {
				$hsts .= '; includeSubDomains';
			}
			if ( Olisec_Settings::get( 'headers_hsts_preload' ) ) {
				$hsts .= '; preload';
			}
			$headers['Strict-Transport-Security'] = $hsts;
		}

		if ( Olisec_Settings::get( 'headers_csp_report_only' ) ) {
			$csp = self::build_csp();
			if ( '' !== $csp ) {
				$headers['Content-Security-Policy-Report-Only'] = $csp;
			}
		}

		/**
		 * Filters the security headers about to be sent.
		 *
		 * @param array<string, string> $headers Header name => value.
		 */
		return (array) apply_filters( 'olisec_security_headers', $headers );
	}

	/**
	 * Builds the CSP Report-Only policy string.
	 *
	 * @return string
	 */
	public static function build_csp() {
		$directives = array();
		foreach ( (array) Olisec_Settings::get( 'headers_csp_allowlist' ) as $line ) {
			$line = trim( (string) $line );
			$line = rtrim( $line, ';' );
			if ( '' !== $line && false === stripos( $line, 'report-uri' ) && false === stripos( $line, 'report-to' ) ) {
				$directives[] = $line;
			}
		}

		if ( ! $directives ) {
			$frame = "'self'";
			if ( Olisec_Settings::get( 'headers_xfo' ) && 'DENY' === (string) Olisec_Settings::get( 'headers_xfo_value' ) ) {
				$frame = "'none'";
			}
			$directives = array(
				"default-src 'self'",
				"base-uri 'self'",
				"object-src 'none'",
				'frame-ancestors ' . $frame,
			);
		} elseif ( Olisec_Settings::get( 'headers_xfo' ) ) {
			$has_fa = false;
			foreach ( $directives as $d ) {
				if ( 0 === stripos( $d, 'frame-ancestors' ) ) {
					$has_fa = true;
					break;
				}
			}
			if ( ! $has_fa ) {
				$frame        = 'DENY' === (string) Olisec_Settings::get( 'headers_xfo_value' ) ? "'none'" : "'self'";
				$directives[] = 'frame-ancestors ' . $frame;
			}
		}

		if ( Olisec_Settings::get( 'headers_csp_report' ) ) {
			$directives[] = 'report-uri ' . esc_url_raw( self::report_url() );
		}

		return implode( '; ', $directives );
	}

	/**
	 * Public URL of the CSP report endpoint.
	 *
	 * @return string
	 */
	public static function report_url() {
		return rest_url( 'oli-security/v1/' . self::REPORT_ROUTE );
	}

	/**
	 * Whether the site is served over HTTPS.
	 *
	 * @return bool
	 */
	public static function is_https() {
		if ( is_ssl() ) {
			return true;
		}
		if ( ! isset( $_SERVER['HTTPS'] ) ) {
			return false;
		}
		$https = strtolower( sanitize_text_field( wp_unslash( $_SERVER['HTTPS'] ) ) );
		return '' !== $https && 'off' !== $https;
	}

	/**
	 * Sends headers via send_headers (theme / front controller). Once per request.
	 *
	 * @return void
	 */
	public static function send() {
		if ( self::$sent || ! self::applies() || headers_sent() ) {
			return;
		}
		foreach ( self::build() as $name => $value ) {
			if ( is_string( $name ) && is_string( $value ) && '' !== $name && '' !== $value ) {
				header( $name . ': ' . $value, true );
			}
		}
		self::$sent = true;
	}

	/**
	 * Merges headers into WordPress' wp_headers list when send_headers did not run.
	 *
	 * @param array<string, string> $headers Existing headers.
	 * @return array<string, string>
	 */
	public static function filter_headers( $headers ) {
		if ( self::$sent || ! self::applies() ) {
			return $headers;
		}
		self::$sent = true;
		return array_merge( is_array( $headers ) ? $headers : array(), self::build() );
	}

	/**
	 * Registers the CSP report REST route.
	 *
	 * @return void
	 */
	public static function register_report_route() {
		if ( ! Olisec_Settings::get( 'headers_csp_report_only' ) || ! Olisec_Settings::get( 'headers_csp_report' ) ) {
			return;
		}
		register_rest_route(
			'oli-security/v1',
			'/' . self::REPORT_ROUTE,
			array(
				'methods'             => 'POST',
				'callback'            => array( __CLASS__, 'receive_report' ),
				'permission_callback' => '__return_true',
			)
		);
	}

	/**
	 * Effective limits of the CSP report endpoint.
	 *
	 * Filterable with `olisec_csp_report_limits`. The result is clamped so a bad filter
	 * cannot turn the endpoint into an unbounded one.
	 *
	 * @return array{max_body:int,ip_per_minute:int,global_per_minute:int,dedupe_window:int,content_types:string[]}
	 */
	public static function report_limits() {
		$defaults = array(
			'max_body'          => self::REPORT_MAX_BODY,
			'ip_per_minute'     => self::REPORT_IP_LIMIT,
			'global_per_minute' => self::REPORT_GLOBAL_LIMIT,
			'dedupe_window'     => self::REPORT_DEDUPE_WINDOW,
			'content_types'     => array( 'application/csp-report', 'application/json', 'application/reports+json' ),
		);

		/**
		 * Filters the limits applied to CSP violation reports.
		 *
		 * Keys: max_body (bytes), ip_per_minute and global_per_minute (accepted reports per
		 * minute), dedupe_window (seconds, 0 turns deduplication off), content_types (accepted
		 * media types).
		 *
		 * @param array $defaults Default limits.
		 */
		$limits = apply_filters( 'olisec_csp_report_limits', $defaults );
		$limits = is_array( $limits ) ? array_merge( $defaults, $limits ) : $defaults;

		$types = array();
		foreach ( (array) $limits['content_types'] as $type ) {
			if ( is_string( $type ) && '' !== trim( $type ) ) {
				$types[] = strtolower( trim( $type ) );
			}
		}

		return array(
			'max_body'          => max( 256, min( 65536, (int) $limits['max_body'] ) ),
			'ip_per_minute'     => max( 1, min( 1000, (int) $limits['ip_per_minute'] ) ),
			'global_per_minute' => max( 1, min( 10000, (int) $limits['global_per_minute'] ) ),
			'dedupe_window'     => max( 0, min( DAY_IN_SECONDS, (int) $limits['dedupe_window'] ) ),
			'content_types'     => $types ? $types : $defaults['content_types'],
		);
	}

	/**
	 * Whether a request path or query targets the CSP report route.
	 *
	 * @param string $uri        Request URI (path and query).
	 * @param string $rest_route Value of the rest_route query argument, if any.
	 * @return bool
	 */
	public static function is_report_request_target( $uri, $rest_route = '' ) {
		$suffix = '/oli-security/v1/' . self::REPORT_ROUTE;
		$path   = (string) wp_parse_url( (string) $uri, PHP_URL_PATH );
		$path   = rtrim( $path, '/' );
		if ( '' !== $path && substr( $path, -strlen( $suffix ) ) === $suffix ) {
			return true;
		}
		return rtrim( (string) $rest_route, '/' ) === $suffix;
	}

	/**
	 * Cheap checks that need no body: method, size announced, content type, caps.
	 *
	 * Reads only; nothing is written. Returns a short reason when the report must be
	 * dropped, or an empty string when it may go on.
	 *
	 * @param string $content_type   Content-Type header value.
	 * @param int    $content_length Announced Content-Length, or -1 when absent.
	 * @param string $ip             Client IP.
	 * @return string
	 */
	public static function precheck_report( $content_type, $content_length, $ip ) {
		$limits = self::report_limits();
		if ( $content_length > $limits['max_body'] ) {
			return 'too_large';
		}
		if ( ! self::content_type_allowed( $content_type, $limits ) ) {
			return 'content_type';
		}
		if ( self::limit_reached( $ip, $limits ) ) {
			return 'rate_limited';
		}
		return '';
	}

	/**
	 * Whether a Content-Type header names an accepted media type.
	 *
	 * @param string     $content_type Header value, parameters allowed.
	 * @param array|null $limits       Limits, or null for the current ones.
	 * @return bool
	 */
	public static function content_type_allowed( $content_type, $limits = null ) {
		$limits = is_array( $limits ) ? $limits : self::report_limits();
		$type   = strtolower( trim( (string) strtok( (string) $content_type, ';' ) ) );
		return '' !== $type && in_array( $type, $limits['content_types'], true );
	}

	/**
	 * Early gate, run when the plugin file loads, before themes and most of WordPress.
	 *
	 * A report that is too big, has the wrong content type, or comes from a client that is
	 * over its cap gets an empty 204 here, without REST routing, theme loading or any write.
	 * Anything else goes on to the REST route as before.
	 *
	 * @return void
	 */
	public static function early_gate() {
		if ( defined( 'WP_CLI' ) && WP_CLI ) {
			return;
		}
		$method = isset( $_SERVER['REQUEST_METHOD'] ) && is_string( $_SERVER['REQUEST_METHOD'] ) ? strtoupper( sanitize_text_field( wp_unslash( $_SERVER['REQUEST_METHOD'] ) ) ) : ''; // Compared to a fixed value.
		if ( 'POST' !== $method ) {
			return;
		}
		$uri        = isset( $_SERVER['REQUEST_URI'] ) && is_string( $_SERVER['REQUEST_URI'] ) ? $_SERVER['REQUEST_URI'] : ''; // phpcs:ignore WordPress.Security.ValidatedSanitizedInput.InputNotSanitized, WordPress.Security.ValidatedSanitizedInput.MissingUnslash -- Only parsed for its path.
		$rest_route = isset( $_GET['rest_route'] ) && is_string( $_GET['rest_route'] ) ? $_GET['rest_route'] : ''; // phpcs:ignore WordPress.Security.NonceVerification.Recommended, WordPress.Security.ValidatedSanitizedInput.InputNotSanitized, WordPress.Security.ValidatedSanitizedInput.MissingUnslash -- Compared to a fixed value.
		if ( ! self::is_report_request_target( $uri, $rest_route ) ) {
			return;
		}
		// The route only exists while both settings are on; otherwise WordPress answers as usual.
		if ( ! Olisec_Settings::get( 'headers_csp_report_only' ) || ! Olisec_Settings::get( 'headers_csp_report' ) ) {
			return;
		}

		$type   = isset( $_SERVER['CONTENT_TYPE'] ) && is_string( $_SERVER['CONTENT_TYPE'] ) ? sanitize_text_field( wp_unslash( $_SERVER['CONTENT_TYPE'] ) ) : ( isset( $_SERVER['HTTP_CONTENT_TYPE'] ) && is_string( $_SERVER['HTTP_CONTENT_TYPE'] ) ? sanitize_text_field( wp_unslash( $_SERVER['HTTP_CONTENT_TYPE'] ) ) : '' ); // phpcs:ignore WordPress.Security.ValidatedSanitizedInput.InputNotSanitized -- Only the media type is compared.
		$length = isset( $_SERVER['CONTENT_LENGTH'] ) && is_numeric( $_SERVER['CONTENT_LENGTH'] ) ? (int) $_SERVER['CONTENT_LENGTH'] : -1;

		if ( '' === self::precheck_report( $type, $length, Olisec_IP::get_client_ip() ) ) {
			return;
		}

		status_header( 204 );
		header( 'Cache-Control: no-store' );
		exit;
	}

	/**
	 * Stores a CSP report in the activity log.
	 *
	 * Order of the checks, cheapest first, reads only until the report is accepted: body size,
	 * content type, per-IP and site-wide caps, JSON shape, duplicate. A dropped report gets the
	 * same empty 204 as an accepted one and writes nothing. Accepting a report costs one counter
	 * update per cap, one duplicate marker and one activity log row.
	 *
	 * @param WP_REST_Request $request Request.
	 * @return WP_REST_Response
	 */
	public static function receive_report( $request ) {
		$limits = self::report_limits();
		$ip     = Olisec_IP::get_client_ip();

		$raw = $request->get_body();
		if ( ! is_string( $raw ) || strlen( $raw ) > $limits['max_body'] ) {
			return new WP_REST_Response( null, 204 );
		}
		if ( ! self::content_type_allowed( (string) $request->get_header( 'content_type' ), $limits ) ) {
			return new WP_REST_Response( null, 204 );
		}
		if ( self::limit_reached( $ip, $limits ) ) {
			return new WP_REST_Response( null, 204 );
		}

		$data = json_decode( $raw, true );
		if ( ! is_array( $data ) ) {
			return new WP_REST_Response( null, 204 );
		}

		$report = isset( $data['csp-report'] ) && is_array( $data['csp-report'] ) ? $data['csp-report'] : $data;
		$safe   = array();
		foreach ( array( 'document-uri', 'violated-directive', 'effective-directive', 'blocked-uri', 'disposition', 'status-code' ) as $key ) {
			if ( isset( $report[ $key ] ) && is_scalar( $report[ $key ] ) ) {
				$safe[ $key ] = substr( sanitize_text_field( (string) $report[ $key ] ), 0, 500 );
			}
		}
		if ( ! $safe ) {
			return new WP_REST_Response( null, 204 );
		}

		// Fixed windows: the window number is part of the key, so an expired marker is never read.
		$window   = max( 1, $limits['dedupe_window'] );
		$seen_key = self::REPORT_SEEN . md5( self::fingerprint( $safe ) ) . '_' . (int) floor( time() / $window );
		if ( $limits['dedupe_window'] > 0 && self::counter_read( $seen_key ) > 0 ) {
			return new WP_REST_Response( null, 204 );
		}

		// Counters are claimed atomically, so a burst of simultaneous requests cannot all pass
		// a limit that each of them read as still open.
		if ( ! self::claim_slots( $ip, $limits ) ) {
			return new WP_REST_Response( null, 204 );
		}
		if ( $limits['dedupe_window'] > 0 && self::counter_hit( $seen_key, $limits['dedupe_window'] ) > 1 ) {
			return new WP_REST_Response( null, 204 );
		}

		Olisec_Activity_Log::log(
			'csp_report',
			__( 'Content-Security-Policy violation report received.', 'oli-security' ),
			array(
				'severity' => 'notice',
				'ip'       => $ip,
				'context'  => $safe,
			)
		);

		return new WP_REST_Response( null, 204 );
	}

	/**
	 * Deduplication fingerprint: directive, blocked URI and document, without query or fragment.
	 *
	 * @param array<string, string> $safe Sanitised report fields.
	 * @return string
	 */
	public static function fingerprint( array $safe ) {
		$directive = '';
		foreach ( array( 'effective-directive', 'violated-directive' ) as $key ) {
			if ( ! empty( $safe[ $key ] ) ) {
				$directive = strtolower( (string) strtok( $safe[ $key ], ' ' ) );
				break;
			}
		}
		$parts = array( $directive );
		foreach ( array( 'blocked-uri', 'document-uri' ) as $key ) {
			$uri     = isset( $safe[ $key ] ) ? (string) $safe[ $key ] : '';
			$parts[] = (string) strtok( $uri, '?#' );
		}
		return implode( '|', $parts );
	}

	/**
	 * Rate-limit bucket key: full IPv4, or IPv6 /64 network.
	 *
	 * @param string $ip Client IP.
	 * @return string
	 */
	public static function rate_limit_bucket( $ip ) {
		$ip = Olisec_IP::normalize( (string) $ip );
		if ( '' === $ip ) {
			return 'unknown';
		}
		if ( filter_var( $ip, FILTER_VALIDATE_IP, FILTER_FLAG_IPV6 ) ) {
			$packed = @inet_pton( $ip ); // phpcs:ignore WordPress.PHP.NoSilencedErrors.Discouraged
			if ( false !== $packed && strlen( $packed ) >= 8 ) {
				return bin2hex( substr( $packed, 0, 8 ) ) . '/64';
			}
		}
		return $ip;
	}

	/**
	 * Transient key of the per-IP counter for the current minute. The IP is hashed.
	 *
	 * @param string $ip     Client IP.
	 * @param int    $minute Minute window number.
	 * @return string
	 */
	public static function ip_counter_key( $ip, $minute ) {
		$salt = defined( 'NONCE_SALT' ) && is_string( NONCE_SALT ) ? NONCE_SALT : 'olisec';
		return self::REPORT_RATE . substr( hash_hmac( 'sha256', self::rate_limit_bucket( $ip ), $salt ), 0, 24 ) . '_' . $minute;
	}

	/**
	 * Whether the per-IP or the site-wide cap is already reached for the current minute. Reads only.
	 *
	 * @param string     $ip     Client IP.
	 * @param array|null $limits Limits, or null for the current ones.
	 * @return bool
	 */
	public static function limit_reached( $ip, $limits = null ) {
		$limits = is_array( $limits ) ? $limits : self::report_limits();
		$minute = (int) floor( time() / MINUTE_IN_SECONDS );
		if ( self::counter_read( self::REPORT_GLOBAL_RATE . $minute ) >= $limits['global_per_minute'] ) {
			return true;
		}
		return self::counter_read( self::ip_counter_key( $ip, $minute ) ) >= $limits['ip_per_minute'];
	}

	/**
	 * Counts one report against the per-IP and site-wide caps of the current minute.
	 *
	 * Each counter is incremented atomically. Returns false when either cap was already full.
	 *
	 * @param string     $ip     Client IP.
	 * @param array|null $limits Limits, or null for the current ones.
	 * @return bool
	 */
	public static function claim_slots( $ip, $limits = null ) {
		$limits = is_array( $limits ) ? $limits : self::report_limits();
		$minute = (int) floor( time() / MINUTE_IN_SECONDS );
		if ( self::counter_hit( self::ip_counter_key( $ip, $minute ), 2 * MINUTE_IN_SECONDS ) > $limits['ip_per_minute'] ) {
			return false;
		}
		return self::counter_hit( self::REPORT_GLOBAL_RATE . $minute, 2 * MINUTE_IN_SECONDS ) <= $limits['global_per_minute'];
	}

	/**
	 * Checks the caps and, when the report may go through, counts it.
	 *
	 * @param string $ip Client IP.
	 * @return bool
	 */
	public static function allow_report( $ip ) {
		return ! self::limit_reached( $ip ) && self::claim_slots( $ip );
	}

	/**
	 * Reads a short-lived counter. Nothing is written.
	 *
	 * With a persistent object cache the counter lives there and the database is not touched.
	 * Otherwise it is a transient-shaped row of the options table, read straight from the
	 * database so that a value written by another request is seen at once.
	 *
	 * @param string $key Counter key (a transient name).
	 * @return int
	 */
	private static function counter_read( $key ) {
		global $wpdb;
		if ( wp_using_ext_object_cache() ) {
			return (int) wp_cache_get( $key, 'transient' );
		}
		return (int) $wpdb->get_var( $wpdb->prepare( "SELECT option_value FROM {$wpdb->options} WHERE option_name = %s", '_transient_' . $key ) ); // phpcs:ignore WordPress.DB.DirectDatabaseQuery.DirectQuery, WordPress.DB.DirectDatabaseQuery.NoCaching -- Atomic counter, read must not be cached.
	}

	/**
	 * Adds one to a short-lived counter, atomically, and returns the new value.
	 *
	 * Persistent object cache: add + increment (atomic on Redis and Memcached). Otherwise one
	 * UPDATE on a transient-shaped options row (autoload off); the first hit creates the row and a
	 * timeout row, so WordPress' own expired-transient cleanup removes it.
	 *
	 * @param string $key Counter key (a transient name).
	 * @param int    $ttl Lifetime in seconds, set when the counter is created.
	 * @return int New value.
	 */
	private static function counter_hit( $key, $ttl ) {
		global $wpdb;
		if ( wp_using_ext_object_cache() ) {
			wp_cache_add( $key, 0, 'transient', $ttl );
			$value = wp_cache_incr( $key, 1, 'transient' );
			return false === $value ? 1 : (int) $value;
		}

		$name = '_transient_' . $key;
		// phpcs:disable WordPress.DB.DirectDatabaseQuery.DirectQuery, WordPress.DB.DirectDatabaseQuery.NoCaching -- Atomic counter on a transient-shaped row.
		// LAST_INSERT_ID(expr) hands back the value this very statement wrote, even when other
		// requests increment the same row at the same time.
		if ( $wpdb->query( $wpdb->prepare( "UPDATE {$wpdb->options} SET option_value = LAST_INSERT_ID( option_value + 1 ) WHERE option_name = %s", $name ) ) ) {
			return max( 1, (int) $wpdb->get_var( 'SELECT LAST_INSERT_ID()' ) );
		}

		// No row yet: create it. If another request created it first, this becomes an increment.
		$changed = (int) $wpdb->query( $wpdb->prepare( "INSERT INTO {$wpdb->options} (option_name, option_value, autoload) VALUES (%s, '1', 'no') ON DUPLICATE KEY UPDATE option_value = LAST_INSERT_ID( option_value + 1 )", $name ) );
		if ( 1 === $changed ) {
			// Row just created: give it an expiry (one more write, once per counter).
			$wpdb->query( $wpdb->prepare( "INSERT INTO {$wpdb->options} (option_name, option_value, autoload) VALUES (%s, %s, 'no') ON DUPLICATE KEY UPDATE option_value = VALUES(option_value)", '_transient_timeout_' . $key, (string) ( time() + (int) $ttl ) ) );
			return 1;
		}
		$value = (int) $wpdb->get_var( 'SELECT LAST_INSERT_ID()' );
		// phpcs:enable
		return max( 1, $value );
	}
}
