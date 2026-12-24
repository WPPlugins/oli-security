<?php
/**
 * Custom login URL (hide wp-login.php).
 *
 * @package OliSecurity
 */

if ( ! defined( 'ABSPATH' ) ) {
	exit;
}

/**
 * Replaces wp-login.php with a private slug when enabled.
 *
 * Emergency bypass: define( 'OLISEC_DISABLE_HIDE_LOGIN', true ); in wp-config.php,
 * or run `wp oli-security login-url disable`.
 */
class Olisec_Hide_Login {

	/**
	 * Option that stores the last rewritten slug (for flush detection).
	 */
	const REWRITE_OPTION = 'olisec_hide_login_rewrite';

	/**
	 * Transient key for the post-save success notice.
	 */
	const NOTICE_TRANSIENT = 'olisec_hide_login_notice';

	/**
	 * Closed list of reserved slugs (case-insensitive).
	 *
	 * @return string[]
	 */
	public static function reserved_slugs() {
		$slugs = array(
			'wp-admin',
			'wp-content',
			'wp-includes',
			'wp-json',
			'wp-cron',
			'wp-login',
			'wp-login.php',
			'wp-signup',
			'wp-register',
			'wp-activate',
			'wp-mail',
			'wp-comments-post',
			'wp-trackback',
			'xmlrpc',
			'feed',
			'rdf',
			'rss',
			'rss2',
			'atom',
			'comments',
			'comment',
			'trackback',
			'embed',
			'attachment',
			'page',
			'paged',
			'author',
			'category',
			'tag',
			'post',
			'posts',
			'archives',
			'search',
			'index',
			'favicon',
			'robots',
			'sitemap',
			'login',
			'logout',
			'register',
			'signup',
			'signin',
			'sign-in',
			'sign-out',
			'admin',
			'administrator',
			'dashboard',
			'user',
			'users',
			'account',
			'profile',
			'lost-password',
			'reset-password',
			'reset',
			'forgot-password',
			'retrieve-password',
			'cron',
			'rest',
			'api',
			'graphql',
			'ajax',
			'admin-ajax',
			'admin-post',
			'async-upload',
			'checkout',
			'cart',
			'my-account',
			'shop',
			'css',
			'js',
			'static',
			'assets',
			'includes',
			'content',
			'well-known',
		);

		/**
		 * Filters the reserved custom-login slugs.
		 *
		 * @param string[] $slugs Reserved slugs.
		 */
		return array_values( array_unique( array_map( 'strtolower', (array) apply_filters( 'olisec_hide_login_reserved_slugs', $slugs ) ) ) );
	}

	/**
	 * Whether the emergency constant forces the feature off.
	 *
	 * @return bool
	 */
	public static function disabled_by_constant() {
		return defined( 'OLISEC_DISABLE_HIDE_LOGIN' ) && OLISEC_DISABLE_HIDE_LOGIN;
	}

	/**
	 * Whether pretty permalinks are available.
	 *
	 * @return bool
	 */
	public static function permalinks_ok() {
		return (string) get_option( 'permalink_structure' ) !== '';
	}

	/**
	 * Configured slug (may be empty).
	 *
	 * @return string
	 */
	public static function slug() {
		return (string) Olisec_Settings::get( 'hide_login_slug' );
	}

	/**
	 * Whether the custom login URL is active.
	 *
	 * @return bool
	 */
	public static function enabled() {
		if ( self::disabled_by_constant() ) {
			return false;
		}
		if ( ! Olisec_Settings::get( 'hide_login_enabled' ) ) {
			return false;
		}
		$slug = self::slug();
		return '' !== $slug && self::permalinks_ok();
	}

	/**
	 * Full custom login URL for a given slug (or the active one).
	 *
	 * @param string|null $slug Slug.
	 * @return string
	 */
	public static function login_url( $slug = null ) {
		$slug = null === $slug ? self::slug() : (string) $slug;
		if ( '' === $slug ) {
			return '';
		}
		return home_url( user_trailingslashit( $slug ) );
	}

	/**
	 * Registers hooks.
	 *
	 * @return void
	 */
	public static function init() {
		add_action( 'init', array( __CLASS__, 'add_rewrite' ), 5 );
		add_action( 'init', array( __CLASS__, 'maybe_flush_rewrite' ), 20 );
		add_filter( 'query_vars', array( __CLASS__, 'query_vars' ) );
		// Before WP_Customize_Manager::setup_theme → auth_redirect() (default priority 10).
		// The 404 for anonymous wp-login.php and wp-admin runs here. The login form
		// itself is served only on wp_loaded, after init has registered scripts.
		add_action( 'setup_theme', array( __CLASS__, 'handle_request' ), 0 );
		add_action( 'wp_loaded', array( __CLASS__, 'handle_request' ), 0 );
		// Core's /login → wp-login.php redirect would leak the private slug via site_url.
		add_action( 'template_redirect', array( __CLASS__, 'suppress_admin_location_redirects' ), 0 );

		add_filter( 'login_url', array( __CLASS__, 'filter_login_url' ), 10, 3 );
		add_filter( 'logout_url', array( __CLASS__, 'filter_logout_url' ), 10, 2 );
		add_filter( 'lostpassword_url', array( __CLASS__, 'filter_lostpassword_url' ), 10, 2 );
		add_filter( 'register_url', array( __CLASS__, 'filter_register_url' ) );
		add_filter( 'site_url', array( __CLASS__, 'filter_site_url' ), 10, 4 );
		add_filter( 'network_site_url', array( __CLASS__, 'filter_network_site_url' ), 10, 3 );
		add_filter( 'wp_redirect', array( __CLASS__, 'filter_redirect' ) );

		add_action( 'update_option_' . Olisec_Settings::OPTION, array( __CLASS__, 'on_settings_update' ), 10, 2 );
	}

	/**
	 * Stops core from redirecting /login, /admin, /dashboard to wp-login.php (slug leak).
	 *
	 * @return void
	 */
	public static function suppress_admin_location_redirects() {
		if ( self::enabled() ) {
			remove_action( 'template_redirect', 'wp_redirect_admin_locations', 1000 );
		}
	}

	/**
	 * Adds the rewrite rule for the private slug.
	 *
	 * @return void
	 */
	public static function add_rewrite() {
		if ( ! self::enabled() ) {
			return;
		}
		$slug = preg_quote( self::slug(), '/' );
		add_rewrite_rule( '^' . $slug . '/?$', 'index.php?olisec_login=1', 'top' );
	}

	/**
	 * Query vars.
	 *
	 * @param string[] $vars Vars.
	 * @return string[]
	 */
	public static function query_vars( $vars ) {
		$vars[] = 'olisec_login';
		return $vars;
	}

	/**
	 * Flushes rewrite rules when the active slug changes.
	 *
	 * @return void
	 */
	public static function maybe_flush_rewrite() {
		$wanted = self::enabled() ? self::slug() : '';
		$have   = (string) get_option( self::REWRITE_OPTION, '' );
		if ( $wanted !== $have ) {
			flush_rewrite_rules( false );
			update_option( self::REWRITE_OPTION, $wanted, false );
		}
	}

	/**
	 * Request URI path relative to the home path (no leading slash).
	 *
	 * @return string
	 */
	public static function request_path() {
		$uri  = isset( $_SERVER['REQUEST_URI'] ) ? wp_unslash( $_SERVER['REQUEST_URI'] ) : '/'; // phpcs:ignore WordPress.Security.ValidatedSanitizedInput.InputNotSanitized -- Path only; sanitized below.
		$path = (string) wp_parse_url( $uri, PHP_URL_PATH );
		$path = rawurldecode( $path );
		$home = (string) wp_parse_url( home_url( '/' ), PHP_URL_PATH );
		$home = is_string( $home ) ? trailingslashit( $home ) : '/';
		if ( '/' !== $home && 0 === strpos( $path, rtrim( $home, '/' ) ) ) {
			$path = substr( $path, strlen( rtrim( $home, '/' ) ) );
		}
		$path = trim( $path, '/' );
		return $path;
	}

	/**
	 * Whether the current request targets wp-login.php.
	 *
	 * @return bool
	 */
	public static function is_wp_login_request() {
		$path = self::request_path();
		return 'wp-login.php' === $path || substr( $path, -strlen( '/wp-login.php' ) ) === '/wp-login.php' || ( isset( $GLOBALS['pagenow'] ) && 'wp-login.php' === $GLOBALS['pagenow'] );
	}

	/**
	 * Whether the current request targets the custom slug.
	 *
	 * @return bool
	 */
	public static function is_custom_login_request() {
		if ( ! self::enabled() ) {
			return false;
		}
		$path = self::request_path();
		$slug = self::slug();
		return $path === $slug || 0 === strpos( $path, $slug . '/' );
	}

	/**
	 * Serves the login form on the custom slug, or 404s wp-login.php / wp-admin when locked.
	 *
	 * @return void
	 */
	public static function handle_request() {
		// A WP-CLI command is not a visit: never answer it with the login 404, even in
		// WP-CLI's emulated admin context (WP_ADMIN is true there).
		if ( ! self::enabled() || Olisec_Plugin::is_cli() ) {
			return;
		}

		if ( self::is_custom_login_request() ) {
			// setup_theme is before init. wp-login.php would then register scripts
			// without _wpUtilSettings, and the password-reset page would post
			// "generate-password" back to this URL and clear the reset cookie.
			if ( ! self::login_environment_ready() ) {
				return;
			}
			self::serve_login();
			return;
		}

		if ( self::is_wp_login_request() ) {
			// Post-password forms must stay on wp-login.php?action=postpass (no slug leak).
			if ( self::is_postpass_request() ) {
				return;
			}
			self::forbid_404();
			return;
		}

		// Single-site signup / register / activate scripts would redirect to the slug.
		if ( ! is_multisite() && self::is_registration_script_request() ) {
			self::forbid_404();
			return;
		}

		// Logged-out visitors hitting /wp-admin get a 404 (do not reveal the slug).
		if ( ! is_user_logged_in() && self::is_admin_area_request() ) {
			self::forbid_404();
		}
	}

	/**
	 * Whether this request is the public post-password form action.
	 *
	 * Must match core's raw action exactly: sanitize_key() would let PostPass / postpass%00
	 * through the exemption while core falls back to the login form (slug leak).
	 *
	 * @return bool
	 */
	public static function is_postpass_request() {
		$method = isset( $_SERVER['REQUEST_METHOD'] ) ? strtoupper( sanitize_text_field( wp_unslash( $_SERVER['REQUEST_METHOD'] ) ) ) : '';
		if ( 'POST' !== $method ) {
			return false;
		}
		// phpcs:ignore WordPress.Security.NonceVerification.Recommended, WordPress.Security.ValidatedSanitizedInput.InputNotSanitized -- Strict raw compare; must not sanitize.
		if ( ! isset( $_REQUEST['action'] ) || ! is_string( $_REQUEST['action'] ) ) {
			return false;
		}
		// phpcs:ignore WordPress.Security.NonceVerification.Recommended, WordPress.Security.ValidatedSanitizedInput.InputNotSanitized -- Strict equality with core's raw action.
		return 'postpass' === wp_unslash( $_REQUEST['action'] );
	}

	/**
	 * Whether this request targets wp-signup / wp-activate / wp-register.
	 *
	 * Uses REQUEST_URI and SCRIPT_FILENAME so standalone scripts (wp-activate.php)
	 * are 404'd before core can redirect them.
	 *
	 * @return bool
	 */
	public static function is_registration_script_request() {
		$scripts = array( 'wp-signup.php', 'wp-activate.php', 'wp-register.php' );
		$path    = self::request_path();
		foreach ( $scripts as $script ) {
			if ( $path === $script || substr( $path, -strlen( '/' . $script ) ) === '/' . $script ) {
				return true;
			}
		}
		if ( ! empty( $_SERVER['SCRIPT_FILENAME'] ) ) {
			$base = self::script_filename_basename();
			if ( in_array( $base, $scripts, true ) ) {
				return true;
			}
		}
		return false;
	}

	/**
	 * Whether this is a wp-admin request (not admin-ajax / admin-post).
	 *
	 * Decides from the executed script ($pagenow / SCRIPT_FILENAME), not REQUEST_URI
	 * prefixes, so nginx-normalized paths cannot bypass the 404.
	 *
	 * @return bool
	 */
	public static function is_admin_area_request() {
		if ( wp_doing_ajax() ) {
			return false;
		}

		$script = self::executed_admin_script();
		if ( in_array( $script, array( 'admin-ajax.php', 'admin-post.php' ), true ) ) {
			return false;
		}

		$path = self::request_path();
		if ( 0 === strpos( $path, 'wp-admin' ) ) {
			return true;
		}

		return is_admin();
	}

	/**
	 * Basename of the PHP script WordPress is executing, when it is under wp-admin.
	 *
	 * @return string Lowercase basename or empty.
	 */
	private static function executed_admin_script() {
		if ( isset( $GLOBALS['pagenow'] ) && is_string( $GLOBALS['pagenow'] ) && '' !== $GLOBALS['pagenow'] ) {
			return strtolower( $GLOBALS['pagenow'] );
		}
		if ( empty( $_SERVER['SCRIPT_FILENAME'] ) ) {
			return '';
		}
		return self::script_filename_basename();
	}

	/**
	 * Lowercase basename of SCRIPT_FILENAME, sanitized, or '' when it is not set or not a string.
	 *
	 * SCRIPT_FILENAME is set by the web server, but it is sanitized like any other input:
	 * sanitize_file_name() on the basename only removes characters a core script name never has.
	 *
	 * @return string
	 */
	private static function script_filename_basename() {
		if ( empty( $_SERVER['SCRIPT_FILENAME'] ) ) {
			return '';
		}
		// phpcs:ignore WordPress.Security.ValidatedSanitizedInput.InputNotSanitized -- Sanitized on the next line.
		$file = wp_unslash( $_SERVER['SCRIPT_FILENAME'] );
		if ( ! is_string( $file ) ) {
			return '';
		}
		return strtolower( sanitize_file_name( wp_basename( $file ) ) );
	}

	/**
	 * Whether init has run, so wp-login.php can be included with its scripts.
	 *
	 * @return bool
	 */
	private static function login_environment_ready() {
		if ( 'setup_theme' === current_action() ) {
			return false;
		}
		return did_action( 'init' ) > 0;
	}

	/**
	 * Loads the native login screen under the custom URL.
	 *
	 * @return void
	 */
	private static function serve_login() {
		// These must be declared in this method. wp-login.php is included below, so
		// its top-level variables live here, and login_header() reads the same
		// names with the global keyword. Without this, PHP 8 logs
		// "Undefined variable $user_login" (wp-login.php around line 1517).
		// phpcs:disable WordPress.WP.GlobalVariablesOverride.Prohibited -- Core reads these from the global scope while rendering wp-login.php.
		global $user_login, $error, $interim_login, $action;
		if ( ! is_string( $user_login ) ) {
			$user_login = '';
		}
		if ( ! isset( $error ) ) {
			$error = '';
		}
		if ( ! isset( $interim_login ) ) {
			$interim_login = false;
		}
		if ( ! is_string( $action ) || '' === $action ) {
			$action = 'login';
		}
		// phpcs:enable WordPress.WP.GlobalVariablesOverride.Prohibited

		// phpcs:ignore WordPress.WP.GlobalVariablesOverride.Prohibited -- Required to boot wp-login.php.
		$GLOBALS['pagenow'] = 'wp-login.php';
		if ( ! defined( 'WP_USE_THEMES' ) ) {
			define( 'WP_USE_THEMES', false ); // phpcs:ignore WordPress.NamingConventions.PrefixAllGlobals.NonPrefixedConstantFound -- Core constant required to boot wp-login.php.
		}
		// Mirror core: expose action query args to wp-login.php.
		require_once Olisec_Paths::root() . 'wp-login.php';
		// The included file runs in this method. Tests set the constant so they can
		// assert on the result; a real request must stop here.
		if ( defined( 'OLISEC_HIDE_LOGIN_SKIP_EXIT' ) && OLISEC_HIDE_LOGIN_SKIP_EXIT ) {
			return;
		}
		exit;
	}

	/**
	 * Whether a 404 document is being rendered (URL filters must not reveal the slug).
	 *
	 * @var bool
	 */
	private static $rendering_404 = false;

	/**
	 * Whether the theme has been loaded (functions.php is available).
	 *
	 * handle_request() runs on setup_theme, which fires before WordPress includes
	 * the theme's functions.php. Including 404.php at that point fatals when the
	 * template calls a theme function defined only after functions.php loads.
	 *
	 * @return bool
	 */
	private static function theme_ready_for_404() {
		/**
		 * Filters whether the active theme can render the hide-login 404.
		 *
		 * @param bool $ready Whether after_setup_theme has run.
		 */
		return (bool) apply_filters( 'olisec_hide_login_theme_ready', (bool) did_action( 'after_setup_theme' ) );
	}

	/**
	 * Stops WP_Customize_Manager::setup_theme() from calling auth_redirect()
	 * before the deferred 404 can run (that redirect would leak the private slug).
	 *
	 * @return void
	 */
	private static function prevent_customize_auth_redirect() {
		global $wp_customize;
		if ( isset( $wp_customize ) && is_object( $wp_customize ) && method_exists( $wp_customize, 'setup_theme' ) ) {
			remove_action( 'setup_theme', array( $wp_customize, 'setup_theme' ) );
		}
	}

	/**
	 * Whether URL filters must keep wp-login.php instead of the private slug.
	 *
	 * True while a 404 is rendered.
	 *
	 * @return bool
	 */
	private static function slug_hidden() {
		return self::$rendering_404;
	}

	/**
	 * Ends the request with the 404, even before the theme is loaded.
	 *
	 * @return void
	 * @throws WPDieException When the test suite is loaded.
	 */
	public static function respond_404() {
		if ( ! self::theme_ready_for_404() ) {
			self::finish_404( self::safe_404_html() );
		}
		self::forbid_404();
	}

	/**
	 * Sends a 404 without revealing that a custom login exists.
	 *
	 * @return void
	 * @throws WPDieException When the test suite is loaded.
	 */
	public static function forbid_404() {
		status_header( 404 );
		nocache_headers();
		if ( ! headers_sent() ) {
			header_remove( 'Location' );
		}
		global $wp_query;
		if ( $wp_query instanceof WP_Query ) {
			$wp_query->set_404();
		}

		// Too early for the theme. Do not send the REST Link header here: wp_loaded
		// renders the page once, and sending it now as well duplicates the header.
		if ( ! self::theme_ready_for_404() ) {
			self::prevent_customize_auth_redirect();
			return;
		}

		self::prepare_front_404();
		$template = self::theme_404_template();
		if ( '' !== $template ) {
			$html = self::capture_404(
				static function () use ( $template ) {
					include $template;
				}
			);
			if ( is_string( $html ) ) {
				self::finish_404( $html );
			}
		}

		$html = self::capture_404( array( __CLASS__, 'render_themed_fallback' ) );
		if ( is_string( $html ) && '' !== $html ) {
			self::finish_404( $html );
		}

		self::finish_404( self::safe_404_html() );
	}

	/**
	 * Active theme 404.php, when the theme provides one.
	 *
	 * @return string Absolute path, or empty.
	 */
	private static function theme_404_template() {
		$candidates = array();
		if ( function_exists( 'get_query_template' ) ) {
			$found = get_query_template( '404' );
			if ( is_string( $found ) && '' !== $found ) {
				$candidates[] = $found;
			}
		}
		if ( function_exists( 'get_stylesheet_directory' ) ) {
			$candidates[] = get_stylesheet_directory() . '/404.php';
		}
		if ( function_exists( 'get_template_directory' ) ) {
			$candidates[] = get_template_directory() . '/404.php';
		}
		foreach ( array_unique( $candidates ) as $file ) {
			if ( is_string( $file ) && is_readable( $file ) ) {
				return $file;
			}
		}
		return '';
	}

	/**
	 * Runs a renderer and returns its output, or null when it fatals.
	 *
	 * URL filters stay on the public login URL for the duration so a theme header
	 * cannot print the private slug. Redirects are dropped.
	 *
	 * @param callable $callback Renderer.
	 * @return string|null
	 */
	private static function capture_404( $callback ) {
		self::$rendering_404 = true;
		$stop_redirect       = static function () {
			return false;
		};
		add_filter( 'wp_redirect', $stop_redirect, 0 );
		$level = ob_get_level();
		ob_start();
		try {
			call_user_func( $callback );
			$html = ob_get_clean();
			return is_string( $html ) ? $html : '';
		} catch ( \Throwable $e ) {
			unset( $e );
			while ( ob_get_level() > $level ) {
				ob_end_clean();
			}
			return null;
		} finally {
			self::$rendering_404 = false;
			remove_filter( 'wp_redirect', $stop_redirect, 0 );
		}
	}

	/**
	 * Theme header and footer around a plain not-found message.
	 *
	 * @return void
	 */
	private static function render_themed_fallback() {
		if ( ! function_exists( 'get_header' ) || ! function_exists( 'get_footer' ) ) {
			return;
		}
		get_header();
		echo '<main id="olisec-not-found"><h1>' . esc_html__( 'Page not found', 'oli-security' ) . '</h1>';
		echo '<p>' . esc_html__( 'Nothing was found at this address.', 'oli-security' ) . '</p></main>';
		get_footer();
	}

	/**
	 * Minimal document used when the theme cannot render.
	 *
	 * @return string
	 */
	private static function safe_404_html() {
		$title = __( 'Page not found', 'oli-security' );
		return '<!DOCTYPE html><html><head><meta charset="utf-8"><title>' . esc_html( $title ) . '</title></head><body><h1>' . esc_html( $title ) . '</h1><p>' . esc_html__( 'Nothing was found at this address.', 'oli-security' ) . '</p></body></html>';
	}

	/**
	 * Sends the REST discovery Link header once, replacing any previous copy.
	 *
	 * @return void
	 */
	private static function send_rest_link_once() {
		if ( headers_sent() || ! function_exists( 'get_rest_url' ) ) {
			return;
		}
		if ( function_exists( 'headers_list' ) ) {
			foreach ( headers_list() as $header ) {
				if ( 0 === stripos( $header, 'Link:' ) && false !== strpos( $header, 'api.w.org' ) ) {
					return;
				}
			}
		}
		header( 'Link: <' . esc_url_raw( get_rest_url() ) . '>; rel="https://api.w.org/"', true );
	}

	/**
	 * Makes a 404 rendered from wp-admin match a front-end 404.
	 *
	 * is_admin() is true here, so WordPress leaves the deprecated print_emoji_styles
	 * callback on wp_print_styles. A front-end 404 removes it. Leaving it prints a
	 * deprecation notice into debug.log.
	 *
	 * @return void
	 */
	private static function prepare_front_404() {
		remove_action( 'wp_print_styles', 'print_emoji_styles' );
		remove_action( 'admin_print_styles', 'print_emoji_styles' );
	}

	/**
	 * Ends the 404. Tests receive the body on WPDieException; otherwise it is printed.
	 *
	 * @param string $html Document.
	 * @return void
	 * @throws WPDieException When the test suite is loaded.
	 */
	private static function finish_404( $html ) {
		self::send_rest_link_once();
		if ( ! headers_sent() ) {
			header_remove( 'Location' );
		}
		if ( class_exists( 'WPDieException', false ) ) {
			// phpcs:ignore WordPress.Security.EscapeOutput.ExceptionNotEscaped -- Full 404 document. Our markup is escaped; a theme template is the response body.
			throw new WPDieException( $html, 404 );
		}
		// phpcs:ignore WordPress.Security.EscapeOutput.OutputNotEscaped -- Full 404 document. Our markup is escaped; a theme template is the response body.
		echo $html;
		exit;
	}

	/**
	 * Replaces wp-login.php in login_url.
	 *
	 * Anonymous visitors already in wp-admin must not receive the private slug
	 * (e.g. customize.php → auth_redirect() before our wp_loaded gate).
	 *
	 * @param string $login_url    URL.
	 * @param string $redirect     Redirect.
	 * @param bool   $force_reauth Force reauth.
	 * @return string
	 */
	public static function filter_login_url( $login_url, $redirect = '', $force_reauth = false ) {
		unset( $force_reauth );
		if ( self::slug_hidden() || ! self::enabled() ) {
			return $login_url;
		}
		if ( ! Olisec_Plugin::is_cli() && ! is_user_logged_in() && ! self::is_custom_login_request() && self::is_admin_area_request() ) {
			self::prevent_customize_auth_redirect();
			// wp_login_url() during setup_theme would otherwise return the slug, and
			// auth_redirect() would send it as a Location header. End the request here.
			self::respond_404();
			return $login_url;
		}
		if ( self::is_public_registry_call() ) {
			return self::public_login_url();
		}
		$url = self::login_url();
		if ( '' !== (string) $redirect ) {
			$url = add_query_arg( 'redirect_to', rawurlencode( $redirect ), $url );
		}
		return $url;
	}

	/**
	 * Whether wp_login_url() is being called to fill WooCommerce's public script data.
	 *
	 * WooCommerce Blocks prints `wpLoginUrl` (from wp_login_url()) in the page source
	 * as part of `wcSettings`, for every anonymous visitor, on any page that loads
	 * wc-settings.js (cart, checkout, product pages with an express checkout button).
	 * That would publish the private login address. The call is recognised from the
	 * call stack (a short, bounded look at the nearest frames, run only for an
	 * anonymous front-end visitor) because WooCommerce overwrites the value after its
	 * own filter has run. If the stack cannot be read, the normal behaviour applies.
	 *
	 * @return bool
	 */
	private static function is_public_registry_call() {
		if ( is_admin() ) {
			return false;
		}
		// phpcs:ignore WordPress.PHP.DevelopmentFunctions.error_log_debug_backtrace -- Bounded, argument-free look at the nearest frames.
		$frames = debug_backtrace( DEBUG_BACKTRACE_IGNORE_ARGS, 12 );
		$found  = false;
		foreach ( $frames as $frame ) {
			if ( isset( $frame['class'] ) && false !== strpos( (string) $frame['class'], 'AssetDataRegistry' ) ) {
				$found = true;
				break;
			}
		}
		if ( ! $found ) {
			return false;
		}
		return ! is_user_logged_in() && ! self::is_custom_login_request();
	}

	/**
	 * Converts a front-end address to the current TranslatePress language, with its
	 * translated slug (for example /en/my-account/ instead of /en/mon-compte/).
	 *
	 * TranslatePress only rewrites links in the HTML it outputs, not values inside
	 * script data, so without this the account link would point to an untranslated slug
	 * that TranslatePress then redirects. Does nothing when TranslatePress is not active,
	 * when the current language is unknown, or when the conversion fails.
	 *
	 * @param string $url Address.
	 * @return string
	 */
	private static function translate_url( $url ) {
		$language = isset( $GLOBALS['TRP_LANGUAGE'] ) && is_string( $GLOBALS['TRP_LANGUAGE'] ) ? $GLOBALS['TRP_LANGUAGE'] : '';
		if ( '' === (string) $url || '' === $language || ! class_exists( 'TRP_Translate_Press' ) || ! is_callable( array( 'TRP_Translate_Press', 'get_trp_instance' ) ) ) {
			return $url;
		}
		try {
			$trp       = call_user_func( array( 'TRP_Translate_Press', 'get_trp_instance' ) );
			$converter = is_object( $trp ) && method_exists( $trp, 'get_component' ) ? $trp->get_component( 'url_converter' ) : null;
			if ( is_object( $converter ) && method_exists( $converter, 'get_url_for_language' ) ) {
				$converted = (string) $converter->get_url_for_language( $language, $url, '' );
				if ( '' !== $converted ) {
					return $converted;
				}
			}
		} catch ( Throwable $e ) {
			return $url;
		}
		return $url;
	}

	/**
	 * Public replacement for the login address in script data: the account page, else the home page.
	 *
	 * @return string
	 */
	public static function public_login_url() {
		$home = home_url( '/' );
		$url  = function_exists( 'wc_get_page_permalink' ) ? (string) wc_get_page_permalink( 'myaccount' ) : '';
		if ( '' === $url || untrailingslashit( $url ) === untrailingslashit( $home ) ) {
			$url = $home;
		}
		$url  = self::translate_url( $url );
		$slug = self::slug();
		if ( '' !== $slug && false !== strpos( $url, '/' . $slug ) ) {
			$url = $home;
		}

		/**
		 * Filters the login address shown to anonymous visitors in WooCommerce's public script data.
		 *
		 * @param string $url Account page address, or the home page.
		 */
		return (string) apply_filters( 'olisec_hide_login_public_login_url', $url );
	}

	/**
	 * Replaces logout URL.
	 *
	 * @param string $logout_url URL.
	 * @param string $redirect   Redirect.
	 * @return string
	 */
	public static function filter_logout_url( $logout_url, $redirect = '' ) {
		if ( self::slug_hidden() || ! self::enabled() ) {
			return $logout_url;
		}
		$args = array( 'action' => 'logout' );
		if ( '' !== (string) $redirect ) {
			$args['redirect_to'] = rawurlencode( $redirect );
		}
		$url = add_query_arg( $args, self::login_url() );
		return wp_nonce_url( $url, 'log-out' );
	}

	/**
	 * Replaces lost-password URL.
	 *
	 * @param string $url      URL.
	 * @param string $redirect Redirect.
	 * @return string
	 */
	public static function filter_lostpassword_url( $url, $redirect = '' ) {
		if ( self::slug_hidden() || ! self::enabled() ) {
			return $url;
		}
		$url = (string) $url;
		// WooCommerce (and anything else) may already point at its own screen.
		// Only a core wp-login.php URL is rewritten, so the private slug is not
		// written into public account HTML.
		if ( false !== strpos( $url, 'my-account/lost-password' ) || false === strpos( $url, 'wp-login.php' ) ) {
			return $url;
		}
		$args = array( 'action' => 'lostpassword' );
		if ( '' !== (string) $redirect ) {
			$args['redirect_to'] = $redirect;
		}
		return add_query_arg( $args, self::login_url() );
	}

	/**
	 * Replaces registration URL.
	 *
	 * @param string $url URL.
	 * @return string
	 */
	public static function filter_register_url( $url ) {
		if ( self::slug_hidden() || ! self::enabled() ) {
			return $url;
		}
		return add_query_arg( 'action', 'register', self::login_url() );
	}

	/**
	 * Rewrites site_url() calls that point at wp-login.php.
	 *
	 * @param string      $url     URL.
	 * @param string      $path    Path.
	 * @param string|null $scheme  Scheme.
	 * @param int|null    $blog_id Blog ID.
	 * @return string
	 */
	public static function filter_site_url( $url, $path, $scheme, $blog_id ) {
		unset( $scheme, $blog_id );
		return self::rewrite_login_path( $url, $path );
	}

	/**
	 * Rewrites network_site_url() calls that point at wp-login.php.
	 *
	 * @param string      $url    URL.
	 * @param string      $path   Path.
	 * @param string|null $scheme Scheme.
	 * @return string
	 */
	public static function filter_network_site_url( $url, $path, $scheme ) {
		unset( $scheme );
		return self::rewrite_login_path( $url, $path );
	}

	/**
	 * Shared rewriter for site_url / network_site_url.
	 *
	 * @param string $url  URL.
	 * @param string $path Path.
	 * @return string
	 */
	private static function rewrite_login_path( $url, $path ) {
		if ( self::slug_hidden() || ! self::enabled() || ! is_string( $path ) ) {
			return $url;
		}
		$path = ltrim( $path, '/' );
		if ( 0 !== strpos( $path, 'wp-login.php' ) ) {
			return $url;
		}
		$query = '';
		if ( false !== strpos( $path, '?' ) ) {
			$parts = explode( '?', $path, 2 );
			$path  = $parts[0];
			$query = $parts[1];
		}
		// Keep post-password forms on wp-login.php so the slug is never exposed publicly.
		if ( '' !== $query ) {
			parse_str( $query, $args );
			if ( isset( $args['action'] ) && 'postpass' === $args['action'] ) {
				return $url;
			}
		}
		$out = self::login_url();
		return '' !== $query ? $out . ( false === strpos( $out, '?' ) ? '?' : '&' ) . $query : $out;
	}

	/**
	 * Rewrites redirects that still point at wp-login.php.
	 *
	 * Logged-in users and requests already on the private slug (lost-password / 2FA /
	 * logout) are rewritten to the slug. Anonymous visitors never get the slug: the
	 * location is left on wp-login.php (which 404s) so a forged Referer or redirect_to
	 * cannot reveal it.
	 *
	 * @param string $location Location.
	 * @return string|false False while a 404 is rendering, so no Location header is sent.
	 */
	public static function filter_redirect( $location ) {
		if ( self::$rendering_404 ) {
			return false;
		}
		if ( ! self::enabled() || ! is_string( $location ) || '' === $location || self::slug_hidden() ) {
			return $location;
		}
		if ( false === strpos( $location, 'wp-login.php' ) ) {
			return $location;
		}

		$parsed = wp_parse_url( $location );
		$path   = isset( $parsed['path'] ) ? (string) $parsed['path'] : '';
		if ( '' === $path || false === strpos( $path, 'wp-login.php' ) ) {
			return $location;
		}

		$query = isset( $parsed['query'] ) ? (string) $parsed['query'] : '';
		if ( '' !== $query ) {
			parse_str( $query, $args );
			if ( isset( $args['action'] ) && 'postpass' === $args['action'] ) {
				return $location;
			}
		}

		// Anonymous oracle: never rewrite toward the private slug.
		if ( ! is_user_logged_in() && ! self::is_custom_login_request() ) {
			return $location;
		}

		$out = self::login_url();
		if ( '' !== $query ) {
			$out .= ( false === strpos( $out, '?' ) ? '?' : '&' ) . $query;
		}
		if ( ! empty( $parsed['fragment'] ) ) {
			$out .= '#' . $parsed['fragment'];
		}
		return $out;
	}

	/**
	 * Validates a candidate slug. Returns a WP_Error code from the spec, or true.
	 *
	 * @param string $slug Raw slug.
	 * @return true|WP_Error
	 */
	public static function validate_slug( $slug ) {
		$slug = (string) $slug;
		if ( '' === $slug ) {
			return new WP_Error( 'slug_required', __( 'Enter a login slug before enabling the custom login URL.', 'oli-security' ) );
		}

		$sanitized = sanitize_title( $slug );
		if ( $sanitized !== $slug || ! preg_match( '/^[a-z0-9-]{4,50}$/', $slug ) || '-' === $slug[0] || '-' === substr( $slug, -1 ) || false !== strpos( $slug, '--' ) ) {
			return new WP_Error( 'slug_format', __( 'The login slug must be 4 to 50 characters and may contain only lowercase letters, digits and hyphens.', 'oli-security' ) );
		}

		if ( in_array( strtolower( $slug ), self::reserved_slugs(), true ) ) {
			return new WP_Error( 'slug_reserved', __( 'This slug is reserved. Choose a different one.', 'oli-security' ) );
		}

		if ( preg_match( '/^\d{4}(?:-\d{1,2})?$/', $slug ) || ctype_digit( $slug ) ) {
			return new WP_Error( 'slug_reserved', __( 'This slug is reserved. Choose a different one.', 'oli-security' ) );
		}

		$rest_prefix = trim( (string) rest_get_url_prefix(), '/' );
		if ( '' !== $rest_prefix && strtolower( $slug ) === strtolower( $rest_prefix ) ) {
			return new WP_Error( 'slug_reserved', __( 'This slug is reserved. Choose a different one.', 'oli-security' ) );
		}

		if ( self::slug_taken( $slug ) ) {
			return new WP_Error( 'slug_taken', __( 'This slug is already used by content on the site. Choose a different one.', 'oli-security' ) );
		}

		return true;
	}

	/**
	 * Whether a slug is used by a post, page, attachment or term.
	 *
	 * @param string $slug Slug.
	 * @return bool
	 */
	public static function slug_taken( $slug ) {
		$post = get_page_by_path( $slug, OBJECT, array( 'post', 'page', 'attachment' ) );
		if ( $post ) {
			return true;
		}
		global $wpdb;
		$found = $wpdb->get_var( // phpcs:ignore WordPress.DB.DirectDatabaseQuery.DirectQuery, WordPress.DB.DirectDatabaseQuery.NoCaching -- One-off slug conflict check.
			$wpdb->prepare(
				"SELECT ID FROM {$wpdb->posts} WHERE post_name = %s AND post_status NOT IN ('trash','auto-draft') LIMIT 1",
				$slug
			)
		);
		if ( $found ) {
			return true;
		}
		$taxonomies = get_taxonomies( array(), 'names' );
		foreach ( $taxonomies as $taxonomy ) {
			$term = get_term_by( 'slug', $slug, $taxonomy );
			if ( $term && ! is_wp_error( $term ) ) {
				return true;
			}
		}
		return false;
	}

	/**
	 * Logs enable / disable / slug change after settings are saved.
	 *
	 * @param mixed $old_value Previous option value.
	 * @param mixed $value     New option value.
	 * @return void
	 */
	public static function on_settings_update( $old_value, $value ) {
		$old_value = is_array( $old_value ) ? $old_value : array();
		$value     = is_array( $value ) ? $value : array();

		$was = ! empty( $old_value['hide_login_enabled'] ) && ! empty( $old_value['hide_login_slug'] );
		$now = ! empty( $value['hide_login_enabled'] ) && ! empty( $value['hide_login_slug'] );

		$old_slug = isset( $old_value['hide_login_slug'] ) ? (string) $old_value['hide_login_slug'] : '';
		$new_slug = isset( $value['hide_login_slug'] ) ? (string) $value['hide_login_slug'] : '';

		if ( ! $was && $now ) {
			Olisec_Activity_Log::log(
				'hide_login_enabled',
				sprintf(
					/* translators: %s: login slug, with the middle hidden. */
					__( 'Custom login URL enabled (slug: %s)', 'oli-security' ),
					self::mask_slug( $new_slug )
				),
				array( 'context' => array( 'slug' => self::mask_slug( $new_slug ) ) )
			);
			self::store_notice( 'enabled', $new_slug );
		} elseif ( $was && ! $now ) {
			Olisec_Activity_Log::log( 'hide_login_disabled', __( 'Custom login URL disabled', 'oli-security' ) );
			self::store_notice( 'disabled', '' );
		} elseif ( $was && $now && $old_slug !== $new_slug ) {
			Olisec_Activity_Log::log( 'hide_login_changed', __( 'Custom login slug changed', 'oli-security' ), array( 'context' => array( 'slug' => self::mask_slug( $new_slug ) ) ) );
			self::store_notice( 'changed', $new_slug );
		}
	}

	/**
	 * Slug with the middle hidden, for logs and the active-address panel.
	 *
	 * @param string $slug Saved slug.
	 * @return string
	 */
	public static function mask_slug( $slug ) {
		$slug   = (string) $slug;
		$length = strlen( $slug );
		if ( $length < 2 ) {
			return str_repeat( '•', max( 1, $length ) );
		}
		$keep = $length >= 8 ? 2 : 1;
		if ( $length <= $keep * 2 ) {
			$keep = 1;
		}
		return substr( $slug, 0, $keep ) . str_repeat( '•', $length - ( $keep * 2 ) ) . substr( $slug, -1 * $keep );
	}

	/**
	 * Stores a one-shot admin notice.
	 *
	 * @param string $type enabled|changed|disabled.
	 * @param string $slug Slug.
	 * @return void
	 */
	private static function store_notice( $type, $slug ) {
		set_transient(
			self::NOTICE_TRANSIENT . '_' . get_current_user_id(),
			array(
				'type' => $type,
				'slug' => $slug,
				'url'  => '' !== $slug ? self::login_url( $slug ) : '',
			),
			MINUTE_IN_SECONDS
		);
	}

	/**
	 * Consumes the one-shot admin notice, if any.
	 *
	 * @return array{type:string,slug:string,url:string}|null
	 */
	public static function consume_notice() {
		$key  = self::NOTICE_TRANSIENT . '_' . get_current_user_id();
		$data = get_transient( $key );
		delete_transient( $key );
		return is_array( $data ) ? $data : null;
	}

	/**
	 * Disables the feature (WP-CLI / emergency).
	 *
	 * @return void
	 */
	public static function disable() {
		Olisec_Settings::update(
			array(
				'hide_login_enabled' => false,
			)
		);
	}

	/**
	 * Sets the slug and enables the feature (WP-CLI).
	 *
	 * @param string $slug Slug.
	 * @return true|WP_Error
	 */
	public static function set_slug( $slug ) {
		if ( ! self::permalinks_ok() ) {
			return new WP_Error( 'plain_permalinks', __( 'A custom login URL cannot be enabled while permalinks are set to Plain.', 'oli-security' ) );
		}
		$check = self::validate_slug( $slug );
		if ( is_wp_error( $check ) ) {
			return $check;
		}
		Olisec_Settings::update(
			array(
				'hide_login_enabled' => true,
				'hide_login_slug'    => $slug,
			)
		);
		return true;
	}
}
