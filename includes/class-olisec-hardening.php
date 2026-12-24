<?php
/**
 * Hardening toggles. Anti-enumeration (REST users, ?author=N) is on by default, the rest off.
 *
 * @package OliSecurity
 */

if ( ! defined( 'ABSPATH' ) ) {
	exit;
}

/**
 * Applies enabled hardening measures.
 */
class Olisec_Hardening {

	/**
	 * Registers hooks for enabled toggles.
	 *
	 * @return void
	 */
	public static function init() {
		if ( Olisec_Settings::get( 'harden_file_edit' ) && ! defined( 'DISALLOW_FILE_EDIT' ) ) {
			define( 'DISALLOW_FILE_EDIT', true ); // phpcs:ignore WordPress.NamingConventions.PrefixAllGlobals.NonPrefixedConstantFound -- Core constant.
		}

		$xmlrpc = self::xmlrpc_mode();
		if ( 'full' === $xmlrpc ) {
			add_filter( 'xmlrpc_enabled', '__return_false' );
			add_filter( 'xmlrpc_methods', '__return_empty_array', PHP_INT_MAX );
			add_filter( 'wp_headers', array( __CLASS__, 'remove_pingback_header' ) );
			add_filter( 'pings_open', '__return_false', PHP_INT_MAX );
			remove_action( 'wp_head', 'rsd_link' );
			// When already on/after init, call refuse directly (registering at the same
			// priority mid-init never fires). From plugins_loaded, schedule on init:0.
			if ( self::is_xmlrpc_request() ) {
				if ( doing_action( 'init' ) || did_action( 'init' ) ) {
					self::refuse_xmlrpc();
				} else {
					add_action( 'init', array( __CLASS__, 'refuse_xmlrpc' ), 0 );
				}
			}
		} elseif ( 'limited' === $xmlrpc ) {
			add_filter( 'xmlrpc_methods', array( __CLASS__, 'limit_xmlrpc_methods' ), PHP_INT_MAX );
			// IXR_Server re-adds system.multicall after xmlrpc_methods; use our server subclass.
			add_filter( 'wp_xmlrpc_server_class', array( __CLASS__, 'limited_xmlrpc_server_class' ) );
			add_filter( 'wp_headers', array( __CLASS__, 'remove_pingback_header' ) );
			add_filter( 'pings_open', '__return_false', PHP_INT_MAX );
			remove_action( 'wp_head', 'rsd_link' );
		}

		if ( Olisec_Settings::get( 'harden_rest_users' ) ) {
			add_filter( 'rest_request_before_callbacks', array( __CLASS__, 'restrict_rest_users' ), 10, 3 );
		}

		if ( Olisec_Settings::get( 'harden_rest_logged_in' ) ) {
			// After rest_cookie_check_errors (100) so a cookie without a nonce is treated as anonymous.
			add_filter( 'rest_authentication_errors', array( __CLASS__, 'restrict_rest_anonymous' ), 101 );
			// dispatch() itself does not call check_authentication(); cover internal/dispatch paths too.
			add_filter( 'rest_pre_dispatch', array( __CLASS__, 'restrict_rest_pre_dispatch' ), 10, 3 );
		}

		add_action( 'update_option_' . Olisec_Settings::OPTION, array( __CLASS__, 'on_settings_update' ), 10, 2 );

		if ( Olisec_Settings::get( 'harden_author_enum' ) ) {
			add_action( 'parse_request', array( __CLASS__, 'block_author_query' ) );
			add_filter( 'wp_sitemaps_add_provider', array( __CLASS__, 'remove_users_sitemap' ), 10, 2 );
			add_filter( 'oembed_response_data', array( __CLASS__, 'strip_oembed_author' ) );
		}

		if ( Olisec_Settings::get( 'harden_hide_version' ) ) {
			remove_action( 'wp_head', 'wp_generator' );
			add_filter( 'the_generator', '__return_empty_string' );
			add_filter( 'style_loader_src', array( __CLASS__, 'strip_version_arg' ), PHP_INT_MAX );
			add_filter( 'script_loader_src', array( __CLASS__, 'strip_version_arg' ), PHP_INT_MAX );
		}
	}

	/**
	 * Test-only override for XMLRPC_REQUEST. Null = use the constant. Never set in production.
	 *
	 * @var bool|null
	 */
	public static $xmlrpc_request = null;

	/**
	 * Effective XML-RPC mode: full, limited or off.
	 *
	 * @return string
	 */
	public static function xmlrpc_mode() {
		$mode = (string) Olisec_Settings::get( 'harden_xmlrpc_mode' );
		return in_array( $mode, array( 'full', 'limited', 'off' ), true ) ? $mode : 'off';
	}

	/**
	 * Whether this request is XML-RPC (or a test override says so).
	 *
	 * @return bool
	 */
	public static function is_xmlrpc_request() {
		if ( null !== self::$xmlrpc_request ) {
			return (bool) self::$xmlrpc_request;
		}
		return defined( 'XMLRPC_REQUEST' ) && XMLRPC_REQUEST;
	}

	/**
	 * Answers every XML-RPC request, including the built-in system.* methods, with a fault.
	 *
	 * @return void
	 * @throws WPDieException When the WordPress test suite is loaded (instead of exit).
	 */
	public static function refuse_xmlrpc() {
		if ( ! headers_sent() ) {
			status_header( 403 );
			header( 'Content-Type: text/xml; charset=' . get_option( 'blog_charset' ) );
		}
		$message = __( 'XML-RPC services are disabled on this site.', 'oli-security' );
		echo '<?xml version="1.0"?><methodResponse><fault><value><struct>'
			. '<member><name>faultCode</name><value><int>403</int></value></member>'
			. '<member><name>faultString</name><value><string>' . esc_html( $message ) . '</string></value></member>'
			. '</struct></value></fault></methodResponse>';
		if ( class_exists( 'WPDieException', false ) ) {
			throw new WPDieException( esc_html( $message ), 403 );
		}
		exit;
	}

	/**
	 * Method names removed in limited XML-RPC mode.
	 *
	 * @return string[]
	 */
	public static function limited_removed_methods() {
		return array(
			'pingback.ping',
			'pingback.extensions.getPingbacks',
			'system.multicall',
		);
	}

	/**
	 * Removes pingback methods and system.multicall while leaving other XML-RPC methods.
	 *
	 * Note: IXR_Server re-adds system.* after this filter; Olisec_Limited_XMLRPC_Server
	 * finishes the job for listMethods and multicall dispatch.
	 *
	 * @param array<string, callable> $methods Methods.
	 * @return array<string, callable>
	 */
	public static function limit_xmlrpc_methods( $methods ) {
		if ( ! is_array( $methods ) ) {
			return array();
		}
		foreach ( self::limited_removed_methods() as $name ) {
			unset( $methods[ $name ] );
		}
		return $methods;
	}

	/**
	 * Server class that hides and rejects limited-mode methods after IXR merges system.*.
	 *
	 * @param string $class Class name.
	 * @return string
	 */
	public static function limited_xmlrpc_server_class( $class_name ) {
		unset( $class_name );
		return 'Olisec_Limited_XMLRPC_Server';
	}

	/**
	 * Removes the X-Pingback header.
	 *
	 * @param array<string, string> $headers Headers.
	 * @return array<string, string>
	 */
	public static function remove_pingback_header( $headers ) {
		unset( $headers['X-Pingback'] );
		return $headers;
	}

	/**
	 * Denies the users endpoints to anonymous requests.
	 *
	 * Stays in effect even when a matching prefix is later added to the REST allowlist.
	 *
	 * @param mixed           $response Response so far.
	 * @param array           $handler  Handler.
	 * @param WP_REST_Request $request  Request.
	 * @return mixed
	 */
	public static function restrict_rest_users( $response, $handler, $request ) {
		if ( is_user_logged_in() || ! $request instanceof WP_REST_Request ) {
			return $response;
		}

		if ( self::is_users_route( $request->get_route() ) ) {
			return new WP_Error(
				'rest_user_cannot_view',
				__( 'Sorry, you are not allowed to list users.', 'oli-security' ),
				array( 'status' => rest_authorization_required_code() )
			);
		}

		return $response;
	}

	/**
	 * Whether a REST route is the users collection or a user resource.
	 *
	 * Matching is case-insensitive: core's REST router is too.
	 *
	 * @param string $route Route.
	 * @return bool
	 */
	public static function is_users_route( $route ) {
		return (bool) preg_match( '#^/wp/v2/users(?:/|$)#i', (string) $route );
	}

	/**
	 * Restricts the REST API to logged-in users, except allowlisted route prefixes.
	 *
	 * /wp/v2/users is never open to anonymous visitors via the allowlist.
	 * The REST index (`/` / empty route) stays public so discovery still works.
	 *
	 * @param mixed $result Previous authentication result.
	 * @return mixed
	 */
	public static function restrict_rest_anonymous( $result ) {
		// rest_cookie_check_errors returns true for anonymous requests; treat that as undecided.
		if ( is_wp_error( $result ) || is_user_logged_in() ) {
			return $result;
		}

		$error = self::anonymous_rest_refusal( self::current_rest_route() );
		return null === $error ? $result : $error;
	}

	/**
	 * Blocks anonymous REST dispatch when logged-in-only mode is on.
	 *
	 * WP_REST_Server::dispatch() does not call check_authentication(); this covers
	 * rest_do_request() / internal dispatch the same way serve_request does via
	 * rest_authentication_errors.
	 *
	 * @param mixed           $result  Pre-dispatch result.
	 * @param WP_REST_Server  $server  Server.
	 * @param WP_REST_Request $request Request.
	 * @return mixed
	 */
	public static function restrict_rest_pre_dispatch( $result, $server, $request ) {
		unset( $server );
		if ( ! empty( $result ) || is_user_logged_in() || ! $request instanceof WP_REST_Request ) {
			return $result;
		}
		$error = self::anonymous_rest_refusal( $request->get_route() );
		return null === $error ? $result : $error;
	}

	/**
	 * Route for the current REST request (query var, then REQUEST_URI).
	 *
	 * @return string Route beginning with /.
	 */
	public static function current_rest_route() {
		$route = '';
		if ( isset( $GLOBALS['wp']->query_vars['rest_route'] ) ) {
			$route = (string) $GLOBALS['wp']->query_vars['rest_route'];
		}
		if ( '' === $route && isset( $_SERVER['REQUEST_URI'] ) ) {
			$path = (string) wp_parse_url( wp_unslash( $_SERVER['REQUEST_URI'] ), PHP_URL_PATH ); // phpcs:ignore WordPress.Security.ValidatedSanitizedInput.InputNotSanitized
			$base = '/' . trim( (string) rest_get_url_prefix(), '/' );
			if ( 0 === stripos( $path, $base ) ) {
				$route = substr( $path, strlen( $base ) );
			}
		}
		return '/' . ltrim( $route, '/' );
	}

	/**
	 * WP_Error when an anonymous caller may not hit this route, or null when allowed.
	 *
	 * @param string $route REST route.
	 * @return WP_Error|null
	 */
	public static function anonymous_rest_refusal( $route ) {
		$route = '/' . ltrim( (string) $route, '/' );

		// Allow the REST index document.
		if ( '/' === $route || '' === $route ) {
			return null;
		}

		if ( self::is_users_route( $route ) ) {
			return new WP_Error(
				'rest_user_cannot_view',
				__( 'Sorry, you are not allowed to list users.', 'oli-security' ),
				array( 'status' => rest_authorization_required_code() )
			);
		}

		if ( self::route_allowlisted( $route ) ) {
			return null;
		}

		return new WP_Error(
			'rest_not_logged_in',
			__( 'You are not currently logged in.', 'oli-security' ),
			array( 'status' => 401 )
		);
	}

	/**
	 * Whether a route matches an allowlisted prefix.
	 *
	 * @param string $route Route path starting with /.
	 * @return bool
	 */
	public static function route_allowlisted( $route ) {
		$route = '/' . ltrim( (string) $route, '/' );
		if ( self::is_users_route( $route ) ) {
			return false;
		}
		$route_l = strtolower( $route );
		foreach ( (array) Olisec_Settings::get( 'harden_rest_allowlist' ) as $prefix ) {
			$prefix = '/' . ltrim( (string) $prefix, '/' );
			if ( '#' === substr( $prefix, 0, 1 ) || '/' === $prefix ) {
				continue;
			}
			$normalized = strtolower( rtrim( $prefix, '/' ) );
			if ( strtolower( $prefix ) === $route_l || $normalized === $route_l || 0 === strpos( $route_l, $normalized . '/' ) ) {
				return true;
			}
		}
		return false;
	}

	/**
	 * Count of enabled hardening measures and the total available.
	 *
	 * @return array{enabled:int,total:int}
	 */
	public static function measure_counts() {
		$total   = 0;
		$enabled = 0;
		++$total;
		if ( 'off' !== self::xmlrpc_mode() ) {
			++$enabled;
		}
		foreach ( array( 'harden_rest_users', 'harden_rest_logged_in', 'harden_author_enum', 'harden_file_edit', 'harden_hide_version' ) as $key ) {
			++$total;
			if ( Olisec_Settings::get( $key ) ) {
				++$enabled;
			}
		}
		return array(
			'enabled' => $enabled,
			'total'   => $total,
		);
	}

	/**
	 * Logs REST logged-in-only setting changes.
	 *
	 * @param mixed $old_value Old value.
	 * @param mixed $value     New value.
	 * @return void
	 */
	public static function on_settings_update( $old_value, $value ) {
		$old_value = is_array( $old_value ) ? $old_value : array();
		$value     = is_array( $value ) ? $value : array();
		$a         = ! empty( $old_value['harden_rest_logged_in'] );
		$b         = ! empty( $value['harden_rest_logged_in'] );
		$al        = isset( $old_value['harden_rest_allowlist'] ) ? (array) $old_value['harden_rest_allowlist'] : array();
		$bl        = isset( $value['harden_rest_allowlist'] ) ? (array) $value['harden_rest_allowlist'] : array();
		if ( $a !== $b || $al !== $bl ) {
			Olisec_Activity_Log::log( 'rest_logged_in_updated', __( 'REST logged-in-only mode updated', 'oli-security' ) );
		}
	}

	/**
	 * Blocks ?author=N enumeration for anonymous visitors.
	 *
	 * @param WP $wp Request object.
	 * @return void
	 */
	public static function block_author_query( $wp ) {
		if ( is_user_logged_in() || is_admin() ) {
			return;
		}

		if ( isset( $wp->query_vars['author'] ) && '' !== (string) $wp->query_vars['author'] && empty( $wp->query_vars['author_name'] ) ) {
			wp_safe_redirect( home_url( '/' ), 301 );
			exit;
		}
	}

	/**
	 * Removes the users sitemap provider.
	 *
	 * @param WP_Sitemaps_Provider|false $provider Provider.
	 * @param string                     $name     Provider name.
	 * @return WP_Sitemaps_Provider|false
	 */
	public static function remove_users_sitemap( $provider, $name ) {
		return 'users' === $name ? false : $provider;
	}

	/**
	 * Removes author details from oEmbed responses.
	 *
	 * @param array<string, mixed> $data Data.
	 * @return array<string, mixed>
	 */
	public static function strip_oembed_author( $data ) {
		unset( $data['author_name'], $data['author_url'] );
		return $data;
	}

	/**
	 * Removes ver=<WordPress version> from asset URLs.
	 *
	 * @param string $src Source URL.
	 * @return string
	 */
	public static function strip_version_arg( $src ) {
		if ( is_string( $src ) && false !== strpos( $src, 'ver=' . get_bloginfo( 'version' ) ) ) {
			$src = remove_query_arg( 'ver', $src );
		}
		return $src;
	}

	/**
	 * Status of DISALLOW_FILE_EDIT for display.
	 *
	 * @return string One of "constant", "plugin", "off".
	 */
	public static function file_edit_status() {
		if ( defined( 'DISALLOW_FILE_EDIT' ) && DISALLOW_FILE_EDIT ) {
			return Olisec_Settings::get( 'harden_file_edit' ) ? 'plugin' : 'constant';
		}
		return 'off';
	}
}
