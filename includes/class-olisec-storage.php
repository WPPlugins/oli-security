<?php
/**
 * Protected plugin folder under the uploads directory.
 *
 * @package OliSecurity
 */

if ( ! defined( 'ABSPATH' ) ) {
	exit;
}

/**
 * Resolves and protects `wp_upload_dir()/oli-security/`.
 *
 * Every file the plugin writes outside the database (temporary copies of
 * metadata batch backups) lives in this
 * folder. The folder holds an index.php, a .htaccess that denies direct access
 * (Apache) and a web.config that does the same (IIS).
 */
class Olisec_Storage {

	/**
	 * Folder name, the plugin slug.
	 */
	const DIRNAME = 'oli-security';

	/**
	 * Absolute path of the protected plugin folder, with a trailing slash.
	 *
	 * @param bool $create Create and protect the folder when missing.
	 * @return string Empty when the uploads directory is unavailable or not writable.
	 */
	public static function dir( $create = true ) {
		$uploads = wp_upload_dir( null, false );
		if ( ! empty( $uploads['error'] ) || empty( $uploads['basedir'] ) ) {
			return '';
		}
		$dir = trailingslashit( wp_normalize_path( (string) $uploads['basedir'] ) ) . self::DIRNAME;
		if ( ! is_dir( $dir ) ) {
			if ( ! $create || ! wp_mkdir_p( $dir ) ) {
				return '';
			}
		}
		if ( is_link( $dir ) ) {
			return '';
		}
		if ( $create ) {
			self::protect( $dir );
		}
		return trailingslashit( $dir );
	}

	/**
	 * Absolute path the protected plugin folder has, or would have, with a trailing slash.
	 *
	 * Touches nothing on disk: the folder is not created, protected or even checked.
	 *
	 * @return string Empty when the uploads directory is unavailable.
	 */
	public static function planned_dir() {
		$uploads = wp_upload_dir( null, false );
		if ( ! empty( $uploads['error'] ) || empty( $uploads['basedir'] ) ) {
			return '';
		}
		return trailingslashit( trailingslashit( wp_normalize_path( (string) $uploads['basedir'] ) ) . self::DIRNAME );
	}

	/**
	 * Writes the web-access blockers into the plugin folder.
	 *
	 * @param string $dir Absolute directory.
	 * @return void
	 */
	public static function protect( $dir ) {
		if ( ! is_dir( $dir ) ) {
			return;
		}
		$files = array(
			'index.php'  => "<?php\n// Silence is golden.\n",
			'.htaccess'  => "<IfModule mod_authz_core.c>\n\tRequire all denied\n</IfModule>\n<IfModule !mod_authz_core.c>\n\tOrder deny,allow\n\tDeny from all\n</IfModule>\n",
			'web.config' => "<?xml version=\"1.0\" encoding=\"UTF-8\"?>\n<configuration>\n\t<system.webServer>\n\t\t<authorization>\n\t\t\t<deny users=\"*\" />\n\t\t</authorization>\n\t</system.webServer>\n</configuration>\n",
		);
		foreach ( $files as $name => $contents ) {
			$path = trailingslashit( $dir ) . $name;
			if ( ! file_exists( $path ) ) {
				// phpcs:ignore WordPress.WP.AlternativeFunctions.file_system_operations_file_put_contents -- Local protection files in the plugin's own uploads folder.
				file_put_contents( $path, $contents );
			}
		}
	}

	/**
	 * Whether a path is inside the protected plugin folder (symlinks resolved).
	 *
	 * @param string $path File or directory.
	 * @return bool
	 */
	public static function contains( $path ) {
		$root = self::dir( false );
		if ( '' === $root ) {
			return false;
		}
		$root = realpath( untrailingslashit( $root ) );
		if ( false === $root ) {
			return false;
		}
		$real = realpath( (string) $path );
		if ( false === $real ) {
			$parent = realpath( dirname( (string) $path ) );
			if ( false === $parent ) {
				return false;
			}
			$real = $parent . '/' . basename( (string) $path );
		}
		$root = trailingslashit( wp_normalize_path( $root ) );
		$real = wp_normalize_path( $real );
		return 0 === strpos( trailingslashit( $real ), $root );
	}
}
