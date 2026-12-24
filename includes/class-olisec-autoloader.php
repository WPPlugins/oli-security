<?php
/**
 * Class autoloader.
 *
 * @package OliSecurity
 */

if ( ! defined( 'ABSPATH' ) ) {
	exit;
}

/**
 * Maps Olisec_* class names to files following the WordPress naming convention.
 */
class Olisec_Autoloader {

	/**
	 * Sub-directories of includes/ searched for class files.
	 *
	 * @var string[]
	 */
	private static $dirs = array( '', 'two-factor/', 'admin/', 'cli/' );

	/**
	 * Registers the autoloader.
	 *
	 * @return void
	 */
	public static function register() {
		spl_autoload_register( array( __CLASS__, 'load' ) );
	}

	/**
	 * Loads a class file.
	 *
	 * @param string $class_name Class name.
	 * @return void
	 */
	public static function load( $class_name ) {
		if ( 0 !== strpos( $class_name, 'Olisec_' ) ) {
			return;
		}

		$file = 'class-' . str_replace( '_', '-', strtolower( $class_name ) ) . '.php';

		foreach ( self::$dirs as $dir ) {
			$path = OLISEC_DIR . 'includes/' . $dir . $file;
			if ( is_readable( $path ) ) {
				require_once $path;
				return;
			}
		}
	}
}
