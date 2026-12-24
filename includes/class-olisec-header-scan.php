<?php
/**
 * One-shot analysis of the homepage security headers.
 *
 * The request runs only when an administrator clicks the button. It talks to this
 * site's own homepage, stores the headers (not the body) for 15 minutes, and never
 * calls a third-party grading service.
 *
 * @package OliSecurity
 */

if ( ! defined( 'ABSPATH' ) ) {
	exit;
}

/**
 * Local homepage header scan and estimated grade.
 */
class Olisec_Header_Scan {

	/**
	 * Transient holding the latest analysis.
	 */
	const TRANSIENT = 'olisec_headers_scan';

	/**
	 * How long a result is kept for the overview card.
	 */
	const TTL = 900;

	/**
	 * Seconds before another click may start a new request.
	 */
	const DEBOUNCE = 10;

	/**
	 * Points on the public scale.
	 */
	const MAX_POINTS = 160;

	/**
	 * Plugin settings an administrator may turn on from the analysis.
	 *
	 * @var array<string, string>
	 */
	const SETTINGS = array(
		'hsts'            => 'headers_hsts',
		'xcto'            => 'headers_xcto',
		'xfo'             => 'headers_xfo',
		'referrer'        => 'headers_referrer',
		'permissions'     => 'headers_permissions',
		'csp_report_only' => 'headers_csp_report_only',
	);

	/**
	 * Latest finished analysis, without contacting the homepage.
	 *
	 * @return array<string, mixed>|null
	 */
	public static function cached() {
		$cached = get_transient( self::TRANSIENT );
		if ( ! is_array( $cached ) || empty( $cached['done'] ) ) {
			return null;
		}
		return $cached;
	}

	/**
	 * Drops the stored analysis.
	 *
	 * @return void
	 */
	public static function forget() {
		delete_transient( self::TRANSIENT );
	}

	/**
	 * Reads the homepage, or returns the fresh result when the last click was recent.
	 *
	 * @param bool $force Skip the debounce (used after a header was just enabled).
	 * @return array<string, mixed>
	 */
	public static function run( $force = false ) {
		$now    = time();
		$cached = get_transient( self::TRANSIENT );
		if ( ! $force && is_array( $cached ) && isset( $cached['started'] ) && ( $now - (int) $cached['started'] ) < self::DEBOUNCE ) {
			if ( ! empty( $cached['done'] ) ) {
				return $cached;
			}
			return array(
				'busy' => true,
				'ok'   => false,
			);
		}

		set_transient(
			self::TRANSIENT,
			array(
				'started' => $now,
				'done'    => false,
			),
			self::TTL
		);

		$result            = self::perform( home_url( '/' ) );
		$result['started'] = $now;
		$result['done']    = true;
		$result['at']      = $now;
		$result['busy']    = false;
		set_transient( self::TRANSIENT, $result, self::TTL );
		self::log_scan( $result );
		return $result;
	}

	/**
	 * Turns on one header with the safe defaults. Refuses anything already present.
	 *
	 * @param string $key Closed list key: hsts, xcto, xfo, referrer, permissions, csp_report_only.
	 * @return true|WP_Error
	 */
	public static function enable( $key ) {
		$key = sanitize_key( (string) $key );
		if ( ! isset( self::SETTINGS[ $key ] ) ) {
			return new WP_Error( 'olisec_headers_unknown', __( 'That header is not one this plugin can enable.', 'oli-security' ) );
		}

		$setting = self::SETTINGS[ $key ];
		if ( Olisec_Settings::is_locked( $setting ) ) {
			return new WP_Error(
				'olisec_headers_locked',
				sprintf(
					/* translators: %s: PHP constant name. */
					__( 'Defined by the %s constant.', 'oli-security' ),
					Olisec_Settings::constant_name( $setting )
				)
			);
		}

		$cached = self::cached();
		if ( ! is_array( $cached ) || empty( $cached['ok'] ) || ! isset( $cached['headers'] ) || ! is_array( $cached['headers'] ) ) {
			return new WP_Error( 'olisec_headers_no_scan', __( 'Analyse the homepage before enabling a header.', 'oli-security' ) );
		}
		if ( 'hsts' === $key && empty( $cached['https'] ) ) {
			return new WP_Error( 'olisec_headers_http', __( 'HSTS can be enabled only on an HTTPS homepage.', 'oli-security' ) );
		}

		$grade = self::grade( $cached['headers'], ! empty( $cached['https'] ) );
		$row   = null;
		foreach ( $grade['rows'] as $candidate ) {
			if ( $candidate['id'] === $key ) {
				$row = $candidate;
				break;
			}
		}
		if ( ! is_array( $row ) || 'absent' !== $row['status'] ) {
			return new WP_Error( 'olisec_headers_present', __( 'That header is already present, so it was not enabled again.', 'oli-security' ) );
		}
		if ( Olisec_Settings::get( $setting ) ) {
			return new WP_Error( 'olisec_headers_already', __( 'Oli Security is already set to send this header.', 'oli-security' ) );
		}

		$values = array( $setting => true );
		if ( 'permissions' === $key && '' === trim( (string) Olisec_Settings::get( 'headers_permissions_value' ) ) ) {
			$values['headers_permissions_value'] = 'camera=(), microphone=(), geolocation=(), payment=()';
		}
		Olisec_Settings::update( $values );
		self::forget();

		Olisec_Activity_Log::log(
			'headers_enabled',
			sprintf(
				/* translators: %s: setting key. */
				__( 'Security header enabled from the homepage analysis: %s.', 'oli-security' ),
				$setting
			),
			array(
				'severity' => 'info',
				'context'  => array( 'setting' => $setting ),
			)
		);
		return true;
	}

	/**
	 * Scores a header map. Report-Only CSP, COOP, CORP and COEP do not score.
	 *
	 * @param array<string, mixed> $headers Header name => value or list of values.
	 * @param bool                 $https   Whether the final URL is HTTPS.
	 * @return array<string, mixed>
	 */
	public static function grade( array $headers, $https ) {
		$headers  = self::normalize( $headers );
		$https    = (bool) $https;
		$warnings = array();
		$caps     = array();
		$points   = $https ? 30 : 0;
		if ( ! $https ) {
			$caps[] = 'http';
		}

		$hsts = self::score_hsts( $headers );
		$csp  = self::score_csp( $headers, $warnings, $caps );
		$xfo  = self::score_xfo( $headers );
		$xcto = self::score_xcto( $headers );
		$ref  = self::score_referrer( $headers );
		$perm = self::score_permissions( $headers );

		$points += $hsts['points'] + $csp['points'] + $xfo['points'] + $xcto['points'] + $ref['points'] + $perm['points'];
		$letter  = self::letter_for_points( $points );
		if ( in_array( 'csp', $caps, true ) ) {
			$letter = self::cap_letter( $letter, 'A' );
		}
		if ( in_array( 'http', $caps, true ) ) {
			$letter = self::cap_letter( $letter, 'B' );
		}

		return array(
			'letter'   => $letter,
			'points'   => $points,
			'https'    => $https,
			'rows'     => array( $hsts, $csp, $xfo, $xcto, $ref, $perm ),
			'bonus'    => self::bonus_rows( $headers, $warnings ),
			'warnings' => $warnings,
			'caps'     => $caps,
			'server'   => self::server_line( $headers ),
		);
	}

	/**
	 * Letter from the public percentage bands.
	 *
	 * @param int $points Points out of 160.
	 * @return string
	 */
	public static function letter_for_points( $points ) {
		$percent = (int) floor( ( (int) $points * 100 ) / self::MAX_POINTS );
		if ( $percent >= 95 ) {
			return 'A+';
		}
		if ( $percent >= 75 ) {
			return 'A';
		}
		if ( $percent >= 60 ) {
			return 'B';
		}
		if ( $percent >= 50 ) {
			return 'C';
		}
		if ( $percent >= 29 ) {
			return 'D';
		}
		if ( $percent >= 14 ) {
			return 'E';
		}
		return 'F';
	}

	/**
	 * Whether the address, or the site environment, is local or staging.
	 *
	 * @param string $url URL.
	 * @return bool
	 */
	public static function is_local_url( $url ) {
		if ( function_exists( 'wp_get_environment_type' ) && in_array( wp_get_environment_type(), array( 'local', 'development', 'staging' ), true ) ) {
			return true;
		}
		if ( defined( 'WP_ENVIRONMENT_TYPE' ) && in_array( (string) WP_ENVIRONMENT_TYPE, array( 'local', 'development', 'staging' ), true ) ) {
			return true;
		}
		$host = strtolower( (string) wp_parse_url( $url, PHP_URL_HOST ) );
		$host = trim( $host, '[]' );
		if ( '' === $host ) {
			return false;
		}
		if ( in_array( $host, array( 'localhost', '127.0.0.1', '::1' ), true ) ) {
			return true;
		}
		foreach ( array( '.local', '.test', '.invalid' ) as $suffix ) {
			if ( substr( $host, -strlen( $suffix ) ) === $suffix ) {
				return true;
			}
		}
		if ( false !== filter_var( $host, FILTER_VALIDATE_IP, FILTER_FLAG_IPV4 ) ) {
			$public = filter_var( $host, FILTER_VALIDATE_IP, FILTER_FLAG_IPV4 | FILTER_FLAG_NO_PRIV_RANGE | FILTER_FLAG_NO_RES_RANGE );
			return false === $public;
		}
		if ( false !== filter_var( $host, FILTER_VALIDATE_IP, FILTER_FLAG_IPV6 ) ) {
			$packed = inet_pton( $host );
			if ( ! is_string( $packed ) || 16 !== strlen( $packed ) ) {
				return false;
			}
			return 0xfc === ( ord( $packed[0] ) & 0xfe );
		}
		return false;
	}

	/**
	 * Manual link. The plugin never requests this URL.
	 *
	 * @return string
	 */
	public static function report_url() {
		return 'https://securityheaders.com/?q=' . rawurlencode( home_url( '/' ) ) . '&followRedirects=on';
	}

	/**
	 * Short display of a header value. The full value stays available to the caller.
	 *
	 * @param string $value Value.
	 * @return string
	 */
	public static function excerpt( $value ) {
		$value = (string) $value;
		if ( strlen( $value ) <= 120 ) {
			return $value;
		}
		return substr( $value, 0, 117 ) . '...';
	}

	/**
	 * Status label.
	 *
	 * @param string $status Status key.
	 * @return string
	 */
	public static function status_label( $status ) {
		switch ( $status ) {
			case 'present':
				return __( 'Present', 'oli-security' );
			case 'weak':
				return __( 'Weak', 'oli-security' );
			case 'report_only':
				return __( 'Report-Only', 'oli-security' );
			case 'duplicate':
				return __( 'Duplicate', 'oli-security' );
			default:
				return __( 'Absent', 'oli-security' );
		}
	}

	/**
	 * Human text for a failed analysis. No grade is implied.
	 *
	 * @param string $code Error code.
	 * @return string
	 */
	public static function error_message( $code ) {
		switch ( $code ) {
			case 'timeout':
				return __( 'The homepage could not be analysed: the request timed out.', 'oli-security' );
			case 'ssl':
				return __( 'The homepage could not be analysed: the TLS certificate was not accepted.', 'oli-security' );
			case 'loopback':
				return __( 'The homepage could not be analysed: this site could not connect to itself.', 'oli-security' );
			case 'redirect':
				return __( 'The homepage could not be analysed: a redirect left this site.', 'oli-security' );
			case 'blocked':
				return __( 'Request blocked by the host firewall; this is normal.', 'oli-security' );
			case 'http':
				return __( 'The homepage could not be analysed: the homepage returned an error.', 'oli-security' );
			default:
				return __( 'The homepage could not be analysed.', 'oli-security' );
		}
	}

	/**
	 * Arguments for the homepage request. No cookies and no authorization header.
	 *
	 * @return array<string, mixed>
	 */
	public static function request_args() {
		return array(
			'timeout'     => 10,
			'redirection' => 0,
			'sslverify'   => true,
			'cookies'     => array(),
			'headers'     => array(
				'User-Agent' => 'Oli Security header check/' . OLISEC_VERSION . '; ' . home_url( '/' ),
			),
		);
	}

	/**
	 * Analysis box, printed outside the settings form.
	 *
	 * @param string $focus "result" focuses the result region.
	 * @return void
	 */
	public static function render( $focus = '' ) {
		$cached = self::cached();
		echo '<div class="olisec-box">';
		echo '<h2>' . esc_html__( 'Homepage headers', 'oli-security' ) . '</h2>';
		echo '<p class="description">' . esc_html__( 'This reads only the homepage of this site, when you click the button. Nothing is scanned on a schedule, and no grade is shown if the request fails.', 'oli-security' ) . '</p>';

		echo '<form method="post" action="' . esc_url( admin_url( 'admin-post.php' ) ) . '" class="olisec-inline-form">';
		echo '<input type="hidden" name="action" value="olisec_headers_scan" />';
		wp_nonce_field( 'olisec-headers-scan' );
		submit_button( __( 'Analyse the homepage', 'oli-security' ), 'secondary', 'submit', false );
		echo '</form>';

		if ( 'result' === $focus ) {
			echo '<div id="olisec-headers-result" tabindex="-1" aria-live="polite" data-olisec-focus="1">';
		} else {
			echo '<div id="olisec-headers-result" tabindex="-1" aria-live="polite">';
		}
		if ( is_array( $cached ) && empty( $cached['ok'] ) ) {
			echo '<div class="notice notice-error inline" role="alert"><p>' . esc_html( self::error_message( isset( $cached['error'] ) ? (string) $cached['error'] : '' ) ) . '</p></div>';
		} elseif ( is_array( $cached ) && ! empty( $cached['ok'] ) && isset( $cached['headers'] ) && is_array( $cached['headers'] ) ) {
			self::render_result( self::grade( $cached['headers'], ! empty( $cached['https'] ) ), ! empty( $cached['local'] ) );
		}
		echo '</div>';

		echo '<p><a href="' . esc_url( self::report_url() ) . '" target="_blank" rel="noopener noreferrer">' . esc_html__( 'Open the homepage on securityheaders.com', 'oli-security' ) . '</a></p>';
		echo '<p class="description">' . esc_html__( 'Opening that report sends this homepage address to securityheaders.com. The estimate on this page uses the public grading method published by Snyk. This plugin does not contact either service.', 'oli-security' ) . '</p>';
		echo '</div>';
	}

	/**
	 * Administrator action: analyse the homepage.
	 *
	 * @return void
	 */
	public static function handle_scan() {
		self::authorize();
		check_admin_referer( 'olisec-headers-scan' );
		$result = self::run();
		$args   = array( 'olisec_focus' => 'result' );
		if ( ! empty( $result['busy'] ) ) {
			$args['olisec_notice'] = 'headers_busy';
		}
		wp_safe_redirect( Olisec_Admin::url( 'headers', $args ) );
		exit;
	}

	/**
	 * Administrator action: enable one safe header and analyse again.
	 *
	 * @return void
	 */
	public static function handle_enable() {
		self::authorize();
		check_admin_referer( 'olisec-headers-enable' );
		// phpcs:ignore WordPress.Security.NonceVerification.Missing -- check_admin_referer() above.
		$key     = isset( $_POST['olisec_header'] ) ? sanitize_key( wp_unslash( $_POST['olisec_header'] ) ) : '';
		$enabled = self::enable( $key );
		if ( is_wp_error( $enabled ) ) {
			set_transient( 'olisec_headers_enable_error_' . get_current_user_id(), $enabled->get_error_message(), MINUTE_IN_SECONDS );
			wp_safe_redirect(
				Olisec_Admin::url(
					'headers',
					array(
						'olisec_notice' => 'headers_enable_error',
						'olisec_focus'  => 'notice',
					)
				)
			);
			exit;
		}
		$again  = self::run( true );
		$notice = ! empty( $again['ok'] ) ? 'headers_enabled' : 'headers_enabled_stale';
		wp_safe_redirect(
			Olisec_Admin::url(
				'headers',
				array(
					'olisec_notice' => $notice,
					'olisec_focus'  => 'notice',
				)
			)
		);
		exit;
	}

	/**
	 * Stops a request that cannot manage the plugin.
	 *
	 * @return void
	 */
	private static function authorize() {
		if ( ! current_user_can( Olisec_Admin::capability() ) ) {
			wp_die( esc_html__( 'Sorry, you are not allowed to do that.', 'oli-security' ), '', array( 'response' => 403 ) );
		}
	}

	/**
	 * Fetches the URL, following at most three redirects that stay on the same site.
	 *
	 * @param string $start Homepage URL.
	 * @return array<string, mixed>
	 */
	private static function perform( $start ) {
		$url  = $start;
		$seen = array();
		for ( $hop = 0; $hop < 4; $hop++ ) {
			if ( isset( $seen[ $url ] ) ) {
				return self::failure( 'redirect' );
			}
			$seen[ $url ] = true;
			$response     = self::request( $url );
			if ( is_wp_error( $response ) ) {
				return self::failure( self::failure_kind( $response ) );
			}
			$code = (int) wp_remote_retrieve_response_code( $response );
			if ( $code >= 300 && $code < 400 ) {
				$next = self::absolute_location( self::header_value( $response, 'location' ), $url );
				if ( '' === $next || ! self::same_site( $next, $start ) ) {
					return self::failure( 'redirect' );
				}
				$url = $next;
				continue;
			}
			if ( 403 === $code ) {
				return self::failure( 'blocked' );
			}
			if ( $code < 200 || $code >= 400 ) {
				return self::failure( 'http' );
			}
			$headers             = self::response_headers( $response );
			$https               = 'https' === strtolower( (string) wp_parse_url( $url, PHP_URL_SCHEME ) );
			$result              = self::failure( '' );
			$result['ok']        = true;
			$result['error']     = '';
			$result['https']     = $https;
			$result['final_url'] = $url;
			$result['local']     = self::is_local_url( $url );
			$result['headers']   = self::kept( $headers );
			$grade               = self::grade( $headers, $https );
			$result['letter']    = $grade['letter'];
			$result['points']    = $grade['points'];
			return $result;
		}
		return self::failure( 'redirect' );
	}

	/**
	 * HEAD, then GET when HEAD is refused or fails for a reason other than timeout or TLS.
	 *
	 * @param string $url URL.
	 * @return array<string, mixed>|WP_Error
	 */
	private static function request( $url ) {
		$args = self::request_args();
		$head = wp_remote_head( $url, $args );
		if ( ! self::should_get( $head ) ) {
			return $head;
		}
		return wp_remote_get( $url, $args );
	}

	/**
	 * Whether GET should replace a HEAD response.
	 *
	 * @param array<string, mixed>|WP_Error $response Response.
	 * @return bool
	 */
	private static function should_get( $response ) {
		if ( is_wp_error( $response ) ) {
			return ! in_array( self::failure_kind( $response ), array( 'timeout', 'ssl' ), true );
		}
		$code = (int) wp_remote_retrieve_response_code( $response );
		return in_array( $code, array( 405, 501 ), true );
	}

	/**
	 * Classifies a transport error.
	 *
	 * @param WP_Error $error Error.
	 * @return string timeout|ssl|loopback|request
	 */
	private static function failure_kind( WP_Error $error ) {
		$message = strtolower( $error->get_error_message() );
		if ( false !== strpos( $message, 'timed out' ) || false !== strpos( $message, 'curl error 28' ) ) {
			return 'timeout';
		}
		if ( false !== strpos( $message, 'ssl' ) || false !== strpos( $message, 'certificate' ) || false !== strpos( $message, 'curl error 60' ) || false !== strpos( $message, 'curl error 51' ) ) {
			return 'ssl';
		}
		if ( false !== strpos( $message, 'curl error 7' ) || false !== strpos( $message, 'connection refused' ) || false !== strpos( $message, 'could not connect' ) || false !== strpos( $message, 'couldn\'t connect' ) || false !== strpos( $message, 'failed to connect' ) ) {
			return 'loopback';
		}
		return 'request';
	}

	/**
	 * Empty failed result.
	 *
	 * @param string $code Error code.
	 * @return array<string, mixed>
	 */
	private static function failure( $code ) {
		return array(
			'ok'        => false,
			'error'     => (string) $code,
			'https'     => false,
			'final_url' => '',
			'local'     => false,
			'headers'   => array(),
			'letter'    => '',
			'points'    => 0,
		);
	}

	/**
	 * Header value, or the first value when the transport returns a list.
	 *
	 * @param array<string, mixed> $response Response.
	 * @param string               $name     Header name.
	 * @return string
	 */
	private static function header_value( array $response, $name ) {
		$value = wp_remote_retrieve_header( $response, $name );
		if ( is_array( $value ) ) {
			$value = reset( $value );
		}
		return is_string( $value ) ? trim( $value ) : '';
	}

	/**
	 * Response headers as a normalized map. The body is ignored.
	 *
	 * @param array<string, mixed> $response Response.
	 * @return array<string, string[]>
	 */
	private static function response_headers( array $response ) {
		$headers = wp_remote_retrieve_headers( $response );
		if ( is_object( $headers ) && method_exists( $headers, 'getAll' ) ) {
			$headers = $headers->getAll();
		} elseif ( is_object( $headers ) ) {
			$headers = iterator_to_array( $headers );
		}
		return self::normalize( is_array( $headers ) ? $headers : array() );
	}

	/**
	 * Lower-case names and a list of non-empty values.
	 *
	 * @param array<string, mixed> $headers Headers.
	 * @return array<string, string[]>
	 */
	private static function normalize( array $headers ) {
		$out = array();
		foreach ( $headers as $name => $value ) {
			$name   = strtolower( trim( (string) $name ) );
			$values = is_array( $value ) ? $value : array( $value );
			foreach ( $values as $one ) {
				if ( is_array( $one ) ) {
					continue;
				}
				$one = trim( (string) $one );
				if ( '' !== $name && '' !== $one ) {
					$out[ $name ][] = $one;
				}
			}
		}
		return $out;
	}

	/**
	 * Headers worth keeping for the screen. Cookies and the body are not included.
	 *
	 * @param array<string, string[]> $headers Normalized headers.
	 * @return array<string, string[]>
	 */
	private static function kept( array $headers ) {
		$names = array(
			'strict-transport-security',
			'content-security-policy',
			'content-security-policy-report-only',
			'x-frame-options',
			'x-content-type-options',
			'referrer-policy',
			'permissions-policy',
			'cross-origin-opener-policy',
			'cross-origin-resource-policy',
			'cross-origin-embedder-policy',
			'server',
			'x-powered-by',
		);
		$out   = array();
		foreach ( $names as $name ) {
			if ( isset( $headers[ $name ] ) ) {
				$out[ $name ] = array_slice( $headers[ $name ], 0, 5 );
			}
		}
		return $out;
	}

	/**
	 * Whether a redirect target is this site, including the www and apex names.
	 *
	 * @param string $url    Target.
	 * @param string $origin Homepage.
	 * @return bool
	 */
	private static function same_site( $url, $origin ) {
		$scheme = strtolower( (string) wp_parse_url( $url, PHP_URL_SCHEME ) );
		if ( ! in_array( $scheme, array( 'http', 'https' ), true ) ) {
			return false;
		}
		if ( null !== wp_parse_url( $url, PHP_URL_USER ) ) {
			return false;
		}
		$host = strtolower( (string) wp_parse_url( $url, PHP_URL_HOST ) );
		$home = strtolower( (string) wp_parse_url( $origin, PHP_URL_HOST ) );
		if ( '' === $host || '' === $home ) {
			return false;
		}
		return self::apex( $host ) === self::apex( $home );
	}

	/**
	 * Host without a leading www label.
	 *
	 * @param string $host Host.
	 * @return string
	 */
	private static function apex( $host ) {
		$host = strtolower( $host );
		if ( 0 === strpos( $host, 'www.' ) ) {
			return substr( $host, 4 );
		}
		return $host;
	}

	/**
	 * Resolves a Location value against the current URL.
	 *
	 * @param string $location Location header.
	 * @param string $current  Current URL.
	 * @return string
	 */
	private static function absolute_location( $location, $current ) {
		$location = trim( $location );
		if ( '' === $location || false !== strpos( $location, "\n" ) || false !== strpos( $location, "\r" ) ) {
			return '';
		}
		if ( 0 === strpos( $location, '//' ) ) {
			$scheme   = wp_parse_url( $current, PHP_URL_SCHEME );
			$location = ( is_string( $scheme ) && '' !== $scheme ? $scheme : 'https' ) . ':' . $location;
		}
		if ( preg_match( '/^[a-z][a-z0-9+.-]*:/i', $location ) && ! preg_match( '/^https?:/i', $location ) ) {
			return '';
		}
		if ( preg_match( '/^https?:\/\//i', $location ) ) {
			return $location;
		}
		$parts = wp_parse_url( $current );
		if ( empty( $parts['scheme'] ) || empty( $parts['host'] ) ) {
			return '';
		}
		$origin = $parts['scheme'] . '://' . $parts['host'];
		if ( isset( $parts['port'] ) ) {
			$origin .= ':' . (int) $parts['port'];
		}
		if ( 0 === strpos( $location, '/' ) ) {
			return $origin . $location;
		}
		return $origin . '/' . ltrim( $location, '/' );
	}

	/**
	 * @param array<string, string[]> $headers Headers.
	 * @return array<string, mixed>
	 */
	private static function score_hsts( array $headers ) {
		$values = isset( $headers['strict-transport-security'] ) ? $headers['strict-transport-security'] : array();
		$row    = self::row( 'hsts', 'Strict-Transport-Security', 'headers_hsts', 25 );
		if ( count( $values ) > 1 ) {
			return self::fill( $row, 'duplicate', $values, 0 );
		}
		if ( ! $values ) {
			return self::fill( $row, 'absent', array(), 0 );
		}
		$weak = true;
		if ( preg_match( '/(?:^|;)\s*max-age\s*=\s*(\d+)/i', $values[0], $match ) && (int) $match[1] >= 31536000 ) {
			$weak = false;
		}
		return self::fill( $row, $weak ? 'weak' : 'present', $values, 25 );
	}

	/**
	 * @param array<string, string[]> $headers  Headers.
	 * @param string[]                $warnings Warning keys, by reference.
	 * @param string[]                $caps     Cap keys, by reference.
	 * @return array<string, mixed>
	 */
	private static function score_csp( array $headers, array &$warnings, array &$caps ) {
		$row      = self::row( 'csp_report_only', 'Content-Security-Policy', 'headers_csp_report_only', 25 );
		$enforced = isset( $headers['content-security-policy'] ) ? $headers['content-security-policy'] : array();
		$report   = isset( $headers['content-security-policy-report-only'] ) ? $headers['content-security-policy-report-only'] : array();
		if ( count( $enforced ) > 1 ) {
			return self::fill( $row, 'duplicate', $enforced, 0 );
		}
		if ( 1 === count( $enforced ) ) {
			$directives = self::directives( $enforced[0] );
			if ( self::unsafe_script( $directives ) ) {
				$caps[] = 'csp';
			}
			if ( self::has_token( isset( $directives['style-src'] ) ? $directives['style-src'] : array(), 'unsafe-inline' ) ) {
				$warnings[] = 'style';
			}
			return self::fill( $row, 'present', $enforced, 25 );
		}
		if ( $report ) {
			return self::fill( $row, 'report_only', $report, 0 );
		}
		return self::fill( $row, 'absent', array(), 0 );
	}

	/**
	 * @param array<string, string[]> $headers Headers.
	 * @return array<string, mixed>
	 */
	private static function score_xfo( array $headers ) {
		$values = isset( $headers['x-frame-options'] ) ? $headers['x-frame-options'] : array();
		$row    = self::row( 'xfo', 'X-Frame-Options', 'headers_xfo', 20 );
		$framed = self::frame_ancestors_protect( $headers );
		if ( count( $values ) > 1 ) {
			return self::fill( $row, 'duplicate', $values, $framed ? 20 : 0 );
		}
		if ( $framed ) {
			$shown = $values ? $values : array( 'frame-ancestors' );
			return self::fill( $row, 'present', $shown, 20 );
		}
		if ( ! $values ) {
			return self::fill( $row, 'absent', array(), 0 );
		}
		$token = strtoupper( trim( $values[0] ) );
		if ( in_array( $token, array( 'DENY', 'SAMEORIGIN' ), true ) ) {
			return self::fill( $row, 'present', $values, 20 );
		}
		return self::fill( $row, 'weak', $values, 0 );
	}

	/**
	 * @param array<string, string[]> $headers Headers.
	 * @return array<string, mixed>
	 */
	private static function score_xcto( array $headers ) {
		$values = isset( $headers['x-content-type-options'] ) ? $headers['x-content-type-options'] : array();
		$row    = self::row( 'xcto', 'X-Content-Type-Options', 'headers_xcto', 20 );
		if ( count( $values ) > 1 ) {
			return self::fill( $row, 'duplicate', $values, 0 );
		}
		if ( ! $values ) {
			return self::fill( $row, 'absent', array(), 0 );
		}
		if ( 'nosniff' === strtolower( $values[0] ) ) {
			return self::fill( $row, 'present', $values, 20 );
		}
		return self::fill( $row, 'weak', $values, 0 );
	}

	/**
	 * @param array<string, string[]> $headers Headers.
	 * @return array<string, mixed>
	 */
	private static function score_referrer( array $headers ) {
		$values = isset( $headers['referrer-policy'] ) ? $headers['referrer-policy'] : array();
		$row    = self::row( 'referrer', 'Referrer-Policy', 'headers_referrer', 20 );
		$known  = array(
			'no-referrer',
			'no-referrer-when-downgrade',
			'origin',
			'origin-when-cross-origin',
			'same-origin',
			'strict-origin',
			'strict-origin-when-cross-origin',
			'unsafe-url',
		);
		if ( count( $values ) > 1 ) {
			return self::fill( $row, 'duplicate', $values, 0 );
		}
		if ( ! $values ) {
			return self::fill( $row, 'absent', array(), 0 );
		}
		if ( in_array( strtolower( $values[0] ), $known, true ) ) {
			return self::fill( $row, 'present', $values, 20 );
		}
		return self::fill( $row, 'weak', $values, 0 );
	}

	/**
	 * @param array<string, string[]> $headers Headers.
	 * @return array<string, mixed>
	 */
	private static function score_permissions( array $headers ) {
		$values = isset( $headers['permissions-policy'] ) ? $headers['permissions-policy'] : array();
		$row    = self::row( 'permissions', 'Permissions-Policy', 'headers_permissions', 20 );
		if ( count( $values ) > 1 ) {
			return self::fill( $row, 'duplicate', $values, 0 );
		}
		if ( ! $values || '' === trim( $values[0] ) ) {
			return self::fill( $row, 'absent', array(), 0 );
		}
		return self::fill( $row, 'present', $values, 20 );
	}

	/**
	 * @param array<string, string[]> $headers  Headers.
	 * @param string[]                $warnings Warning keys, by reference.
	 * @return array<int, array<string, mixed>>
	 */
	private static function bonus_rows( array $headers, array &$warnings ) {
		$map  = array(
			'coop' => array( 'cross-origin-opener-policy', 'Cross-Origin-Opener-Policy' ),
			'corp' => array( 'cross-origin-resource-policy', 'Cross-Origin-Resource-Policy' ),
			'coep' => array( 'cross-origin-embedder-policy', 'Cross-Origin-Embedder-Policy' ),
		);
		$rows = array();
		foreach ( $map as $id => $spec ) {
			$values = isset( $headers[ $spec[0] ] ) ? $headers[ $spec[0] ] : array();
			$row    = self::row( $id, $spec[1], '', 0 );
			if ( count( $values ) > 1 ) {
				$rows[] = self::fill( $row, 'duplicate', $values, 0 );
			} elseif ( $values ) {
				if ( 'coep' === $id ) {
					$warnings[] = 'coep';
				}
				$rows[] = self::fill( $row, 'present', $values, 0 );
			} else {
				$rows[] = self::fill( $row, 'absent', array(), 0 );
			}
		}
		return $rows;
	}

	/**
	 * @param array<string, string[]> $headers Headers.
	 * @return string
	 */
	private static function server_line( array $headers ) {
		$parts = array();
		foreach ( array( 'server', 'x-powered-by' ) as $name ) {
			if ( ! empty( $headers[ $name ][0] ) ) {
				$parts[] = $headers[ $name ][0];
			}
		}
		return implode( ' | ', $parts );
	}

	/**
	 * Enforcing frame-ancestors counts only when it is a single policy and not `*`.
	 *
	 * @param array<string, string[]> $headers Headers.
	 * @return bool
	 */
	private static function frame_ancestors_protect( array $headers ) {
		if ( empty( $headers['content-security-policy'] ) || 1 !== count( $headers['content-security-policy'] ) ) {
			return false;
		}
		$directives = self::directives( $headers['content-security-policy'][0] );
		if ( empty( $directives['frame-ancestors'] ) ) {
			return false;
		}
		foreach ( $directives['frame-ancestors'] as $token ) {
			if ( '*' === strtolower( trim( $token, "'\"" ) ) ) {
				return false;
			}
		}
		return true;
	}

	/**
	 * @param string $policy Policy.
	 * @return array<string, string[]>
	 */
	private static function directives( $policy ) {
		$out = array();
		foreach ( explode( ';', (string) $policy ) as $part ) {
			$part = trim( $part );
			if ( '' === $part ) {
				continue;
			}
			$bits = preg_split( '/\s+/', $part );
			if ( ! is_array( $bits ) || ! $bits ) {
				continue;
			}
			$name         = strtolower( (string) array_shift( $bits ) );
			$out[ $name ] = $bits;
		}
		return $out;
	}

	/**
	 * Unsafe script source without a nonce or a hash caps the grade at A.
	 *
	 * @param array<string, string[]> $directives Directives.
	 * @return bool
	 */
	private static function unsafe_script( array $directives ) {
		if ( isset( $directives['script-src'] ) ) {
			$source = $directives['script-src'];
		} elseif ( isset( $directives['default-src'] ) ) {
			$source = $directives['default-src'];
		} else {
			return false;
		}
		$unsafe = self::has_token( $source, 'unsafe-inline' ) || self::has_token( $source, 'unsafe-eval' );
		if ( ! $unsafe ) {
			return false;
		}
		foreach ( $source as $token ) {
			$token = strtolower( trim( $token, "'\"" ) );
			if ( 0 === strpos( $token, 'nonce-' ) || 0 === strpos( $token, 'sha256-' ) || 0 === strpos( $token, 'sha384-' ) || 0 === strpos( $token, 'sha512-' ) ) {
				return false;
			}
		}
		return true;
	}

	/**
	 * @param string[] $tokens Tokens.
	 * @param string   $needle Needle without quotes.
	 * @return bool
	 */
	private static function has_token( array $tokens, $needle ) {
		foreach ( $tokens as $token ) {
			if ( strtolower( trim( $token, "'\"" ) ) === $needle ) {
				return true;
			}
		}
		return false;
	}

	/**
	 * @param string $letter Current letter.
	 * @param string $max    Highest letter still allowed.
	 * @return string
	 */
	private static function cap_letter( $letter, $max ) {
		$rank = array(
			'A+' => 0,
			'A'  => 1,
			'B'  => 2,
			'C'  => 3,
			'D'  => 4,
			'E'  => 5,
			'F'  => 6,
		);
		if ( ! isset( $rank[ $letter ], $rank[ $max ] ) ) {
			return $letter;
		}
		return $rank[ $letter ] < $rank[ $max ] ? $max : $letter;
	}

	/**
	 * @param string $id      Row id.
	 * @param string $label   Header name.
	 * @param string $setting Setting key, or empty.
	 * @param int    $max     Points available.
	 * @return array<string, mixed>
	 */
	private static function row( $id, $label, $setting, $max ) {
		return array(
			'id'      => $id,
			'label'   => $label,
			'status'  => 'absent',
			'values'  => array(),
			'points'  => 0,
			'max'     => $max,
			'setting' => $setting,
		);
	}

	/**
	 * @param array<string, mixed> $row    Row.
	 * @param string               $status Status.
	 * @param string[]             $values Values.
	 * @param int                  $points Points.
	 * @return array<string, mixed>
	 */
	private static function fill( array $row, $status, array $values, $points ) {
		$row['status'] = $status;
		$row['values'] = $values;
		$row['points'] = $points;
		return $row;
	}

	/**
	 * @param array<string, mixed> $result Result.
	 * @return void
	 */
	private static function log_scan( array $result ) {
		if ( ! empty( $result['ok'] ) ) {
			$message = sprintf(
				/* translators: 1: grade letter, 2: points. */
				__( 'Homepage header analysis finished. Estimated grade %1$s (%2$d points).', 'oli-security' ),
				isset( $result['letter'] ) ? (string) $result['letter'] : '',
				isset( $result['points'] ) ? (int) $result['points'] : 0
			);
		} else {
			$message = sprintf(
				/* translators: %s: error code. */
				__( 'Homepage header analysis failed (%s).', 'oli-security' ),
				isset( $result['error'] ) ? (string) $result['error'] : ''
			);
		}
		Olisec_Activity_Log::log(
			'headers_scan',
			$message,
			array(
				'severity' => 'info',
				'context'  => array(
					'ok'     => ! empty( $result['ok'] ),
					'grade'  => isset( $result['letter'] ) ? (string) $result['letter'] : '',
					'error'  => isset( $result['error'] ) ? (string) $result['error'] : '',
					'points' => isset( $result['points'] ) ? (int) $result['points'] : 0,
				),
			)
		);
	}

	/**
	 * Grade, table and warnings for a successful analysis.
	 *
	 * @param array<string, mixed> $grade Grade from grade().
	 * @param bool                 $local Whether the homepage looks local or staging.
	 * @return void
	 */
	private static function render_result( array $grade, $local ) {
		echo '<p class="olisec-grade">' . esc_html( (string) $grade['letter'] ) . '</p>';
		echo '<p>' . esc_html(
			sprintf(
				/* translators: 1: grade letter, 2: points earned, 3: points available. */
				__( 'Estimated grade %1$s, %2$d of %3$d points. This is an estimate for this homepage, not a certificate.', 'oli-security' ),
				(string) $grade['letter'],
				(int) $grade['points'],
				self::MAX_POINTS
			)
		) . '</p>';
		if ( empty( $grade['https'] ) ) {
			echo '<p class="olisec-warning">' . esc_html__( 'This homepage is served over HTTP. The estimate cannot reach A, and HSTS cannot be enabled here.', 'oli-security' ) . '</p>';
		}
		if ( in_array( 'csp', (array) $grade['caps'], true ) ) {
			echo '<p class="olisec-warning">' . esc_html__( 'The enforcing Content-Security-Policy allows unsafe scripts without a nonce or a hash, so the estimate cannot be A+.', 'oli-security' ) . '</p>';
		}
		if ( in_array( 'style', (array) $grade['warnings'], true ) ) {
			echo '<p class="olisec-severity-warning">' . esc_html__( 'style-src allows unsafe-inline. That does not change the grade.', 'oli-security' ) . '</p>';
		}
		if ( $local ) {
			echo '<p class="description">' . esc_html__( 'This address looks like a local or staging site. The estimate describes this environment.', 'oli-security' ) . '</p>';
		}

		self::render_table( $grade['rows'], ! empty( $grade['https'] ) );
		echo '<h3>' . esc_html__( 'Additional headers (not scored)', 'oli-security' ) . '</h3>';
		self::render_table( $grade['bonus'], ! empty( $grade['https'] ) );
		if ( in_array( 'coep', (array) $grade['warnings'], true ) ) {
			echo '<p class="olisec-warning">' . esc_html__( 'Cross-Origin-Embedder-Policy can stop cross-origin images, scripts and frames from loading. This plugin does not set it.', 'oli-security' ) . '</p>';
		}
		if ( ! empty( $grade['server'] ) ) {
			$full  = (string) $grade['server'];
			$short = self::excerpt( $full );
			echo '<p>' . esc_html__( 'Server software:', 'oli-security' ) . ' <code title="' . esc_attr( $full ) . '">' . esc_html( $short ) . '</code></p>';
		}
	}

	/**
	 * @param array<int, array<string, mixed>> $rows  Rows.
	 * @param bool                             $https Final URL is HTTPS.
	 * @return void
	 */
	private static function render_table( array $rows, $https ) {
		echo '<table class="widefat striped olisec-headers-table"><thead><tr>';
		echo '<th scope="col">' . esc_html__( 'Header', 'oli-security' ) . '</th>';
		echo '<th scope="col">' . esc_html__( 'Status', 'oli-security' ) . '</th>';
		echo '<th scope="col">' . esc_html__( 'Value received', 'oli-security' ) . '</th>';
		echo '<th scope="col">' . esc_html__( 'What to do', 'oli-security' ) . '</th>';
		echo '</tr></thead><tbody>';
		foreach ( $rows as $row ) {
			echo '<tr>';
			echo '<th scope="row">' . esc_html( (string) $row['label'] ) . '</th>';
			echo '<td><span class="olisec-badge ' . esc_attr( self::badge_class( (string) $row['status'] ) ) . '">' . esc_html( self::status_label( (string) $row['status'] ) ) . '</span></td>';
			echo '<td>';
			if ( empty( $row['values'] ) ) {
				echo esc_html__( 'None', 'oli-security' );
			} else {
				foreach ( (array) $row['values'] as $value ) {
					$value = (string) $value;
					echo '<code title="' . esc_attr( $value ) . '">' . esc_html( self::excerpt( $value ) ) . '</code> ';
				}
			}
			echo '</td><td>';
			self::render_action( $row, $https );
			echo '</td></tr>';
		}
		echo '</tbody></table>';
	}

	/**
	 * @param array<string, mixed> $row   Row.
	 * @param bool                 $https Final URL is HTTPS.
	 * @return void
	 */
	private static function render_action( array $row, $https ) {
		$setting = isset( $row['setting'] ) ? (string) $row['setting'] : '';
		$status  = isset( $row['status'] ) ? (string) $row['status'] : 'absent';
		if ( '' !== $setting && Olisec_Settings::is_locked( $setting ) ) {
			echo '<p class="description olisec-locked">' . esc_html(
				sprintf(
					/* translators: %s: PHP constant name. */
					__( 'Defined by the %s constant.', 'oli-security' ),
					Olisec_Settings::constant_name( $setting )
				)
			) . '</p>';
			return;
		}
		if ( 'hsts' === $row['id'] && 'absent' === $status && ! $https ) {
			echo esc_html__( 'HSTS can be enabled only on an HTTPS homepage.', 'oli-security' );
			self::render_snippet( (string) $row['id'] );
			return;
		}
		if ( '' !== $setting && Olisec_Settings::get( $setting ) ) {
			echo esc_html__( 'Oli Security is already set to send this header.', 'oli-security' );
			return;
		}
		if ( 'absent' === $status && isset( self::SETTINGS[ $row['id'] ] ) ) {
			echo '<form method="post" action="' . esc_url( admin_url( 'admin-post.php' ) ) . '">';
			echo '<input type="hidden" name="action" value="olisec_headers_enable" />';
			echo '<input type="hidden" name="olisec_header" value="' . esc_attr( (string) $row['id'] ) . '" />';
			wp_nonce_field( 'olisec-headers-enable' );
			submit_button( __( 'Enable in Oli Security', 'oli-security' ), 'secondary', 'submit', false );
			echo '</form>';
			self::render_snippet( (string) $row['id'] );
			return;
		}
		switch ( $status ) {
			case 'present':
				echo esc_html__( 'Already received. Enabling it here as well would send a second copy.', 'oli-security' );
				break;
			case 'duplicate':
				echo esc_html__( 'Received more than once. Remove the extra copy before relying on it.', 'oli-security' );
				break;
			case 'weak':
				echo esc_html__( 'Received, with a weaker value than the usual recommendation.', 'oli-security' );
				self::render_snippet( (string) $row['id'] );
				break;
			case 'report_only':
				echo esc_html__( 'Only a Report-Only policy was received. It does not count toward the grade. This plugin does not send a blocking policy.', 'oli-security' );
				break;
			default:
				echo esc_html__( 'Not received. This header is not part of the grade.', 'oli-security' );
				break;
		}
	}

	/**
	 * @param string $id Row id.
	 * @return void
	 */
	private static function render_snippet( $id ) {
		$snippet = self::snippet( $id );
		if ( '' === $snippet ) {
			return;
		}
		echo '<details><summary>' . esc_html__( 'Server snippet', 'oli-security' ) . '</summary>';
		echo '<pre class="olisec-paths">' . esc_html( $snippet ) . '</pre></details>';
	}

	/**
	 * Generic server examples. They are not written to disk.
	 *
	 * @param string $id Row id.
	 * @return string
	 */
	private static function snippet( $id ) {
		switch ( $id ) {
			case 'hsts':
				return "# Apache\nHeader always set Strict-Transport-Security \"max-age=31536000\"\n\n# Nginx\nadd_header Strict-Transport-Security \"max-age=31536000\" always;\n\n# CDN, including Cloudflare: set the same header at the edge, without includeSubDomains or preload.";
			case 'xcto':
				return "# Apache\nHeader always set X-Content-Type-Options \"nosniff\"\n\n# Nginx\nadd_header X-Content-Type-Options \"nosniff\" always;";
			case 'xfo':
				return "# Apache\nHeader always set X-Frame-Options \"SAMEORIGIN\"\n\n# Nginx\nadd_header X-Frame-Options \"SAMEORIGIN\" always;";
			case 'referrer':
				return "# Apache\nHeader always set Referrer-Policy \"strict-origin-when-cross-origin\"\n\n# Nginx\nadd_header Referrer-Policy \"strict-origin-when-cross-origin\" always;";
			case 'permissions':
				return "# Apache\nHeader always set Permissions-Policy \"camera=(), microphone=(), geolocation=(), payment=()\"\n\n# Nginx\nadd_header Permissions-Policy \"camera=(), microphone=(), geolocation=(), payment=()\" always;";
			case 'csp_report_only':
				return "# A starting point for an enforcing policy. This plugin only sends a Report-Only policy.\n# Apache\nHeader always set Content-Security-Policy \"default-src 'self'; base-uri 'self'; object-src 'none'; frame-ancestors 'self'\"\n\n# Nginx\nadd_header Content-Security-Policy \"default-src 'self'; base-uri 'self'; object-src 'none'; frame-ancestors 'self'\" always;";
			default:
				return '';
		}
	}

	/**
	 * @param string $status Status.
	 * @return string
	 */
	private static function badge_class( $status ) {
		switch ( $status ) {
			case 'present':
				return 'olisec-on';
			case 'weak':
			case 'report_only':
				return 'olisec-severity-warning';
			case 'duplicate':
				return 'olisec-off';
			default:
				return 'olisec-off';
		}
	}
}
