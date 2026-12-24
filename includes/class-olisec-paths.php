<?php
/**
 * Locations of WordPress files, resolved at runtime.
 *
 * The plugin does not build paths from WordPress's internal constants. The core
 * directory is where WordPress's own code was loaded from, the plugins directory is
 * the parent of this plugin's directory (plugin_dir_path()), and wp-config.php is
 * located the same way WordPress looks for it.
 *
 * @package OliSecurity
 */

if ( ! defined( 'ABSPATH' ) ) {
	exit;
}

/**
 * Runtime path helpers.
 */
class Olisec_Paths {

	/**
	 * Cached core directory.
	 *
	 * @var string|null
	 */
	private static $root = null;

	/**
	 * WordPress core directory (where wp-settings.php, wp-admin and wp-includes live), with a trailing slash.
	 *
	 * Resolved from the file that defines the core class WP, which always lives in the
	 * core "includes" directory, so a moved content or plugins directory does not matter.
	 *
	 * @return string
	 */
	public static function root() {
		if ( null === self::$root ) {
			self::$root = trailingslashit( dirname( self::includes_dir() ) );
		}
		return self::$root;
	}

	/**
	 * WordPress core "includes" directory, without a trailing slash.
	 *
	 * @return string
	 */
	public static function includes_dir() {
		$reflection = new ReflectionClass( 'WP' );
		return untrailingslashit( wp_normalize_path( dirname( (string) $reflection->getFileName() ) ) );
	}

	/**
	 * WordPress core admin directory, without a trailing slash.
	 *
	 * @return string
	 */
	public static function admin_dir() {
		return self::root() . 'wp-admin';
	}

	/**
	 * A file under the core admin "includes" directory, e.g. "plugin.php".
	 *
	 * @param string $file File name.
	 * @return string
	 */
	public static function admin_include( $file ) {
		return self::admin_dir() . '/includes/' . ltrim( $file, '/' );
	}

	/**
	 * Plugins directory, without a trailing slash: the parent of this plugin's directory.
	 *
	 * @return string
	 */
	public static function plugins_dir() {
		global $wp_plugin_paths;

		$own = untrailingslashit( wp_normalize_path( plugin_dir_path( OLISEC_FILE ) ) );
		// A symlinked plugin directory: WordPress records the link path next to the real path.
		if ( is_array( $wp_plugin_paths ) ) {
			$link = array_search( $own, array_map( 'wp_normalize_path', $wp_plugin_paths ), true );
			if ( is_string( $link ) && '' !== $link ) {
				$own = untrailingslashit( wp_normalize_path( $link ) );
			}
		}

		/**
		 * Filters the plugins directory used by the file scanner and package checks.
		 *
		 * @param string $dir Parent of this plugin's directory, without a trailing slash.
		 */
		return untrailingslashit( wp_normalize_path( (string) apply_filters( 'olisec_plugins_dir', dirname( $own ) ) ) );
	}

	/**
	 * Must-use plugins directory, without a trailing slash.
	 *
	 * @return string
	 */
	public static function mu_plugins_dir() {
		return untrailingslashit( wp_normalize_path( WPMU_PLUGIN_DIR ) );
	}

	/**
	 * Content directory, without a trailing slash.
	 *
	 * @return string
	 */
	public static function content_dir() {
		return untrailingslashit( wp_normalize_path( WP_CONTENT_DIR ) );
	}

	/**
	 * Path of wp-config.php, read-only use (file change detection). Empty when not found.
	 *
	 * WordPress loads it from the core directory, or from its parent when the parent
	 * is not itself a WordPress install.
	 *
	 * @return string
	 */
	public static function config_path() {
		$root = self::root();
		if ( file_exists( $root . 'wp-config.php' ) ) {
			return $root . 'wp-config.php';
		}
		$parent = dirname( untrailingslashit( $root ) );
		if ( file_exists( $parent . '/wp-config.php' ) && ! file_exists( $parent . '/wp-settings.php' ) ) {
			return $parent . '/wp-config.php';
		}
		return '';
	}
}
