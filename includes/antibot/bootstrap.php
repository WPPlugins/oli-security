<?php
/**
 * Anti-bot module bootstrap.
 *
 * The module lives in its own folder and is wired in with a single require in the main
 * plugin file. It registers its own autoloader for Olisec_Antibot* classes and boots on
 * plugins_loaded, after the rest of the plugin.
 *
 * @package OliSecurity
 */

if ( ! defined( 'ABSPATH' ) ) {
	exit;
}

/**
 * Loads Olisec_Antibot* classes from includes/antibot/ and includes/antibot/integrations/.
 *
 * @param string $class_name Class name.
 * @return void
 */
function olisec_antibot_autoload( $class_name ) {
	if ( 0 !== strpos( $class_name, 'Olisec_Antibot' ) ) {
		return;
	}
	$file = 'class-' . str_replace( '_', '-', strtolower( $class_name ) ) . '.php';
	// Own files only, from OLISEC_DIR (plugin_dir_path() of the main file), like the main autoloader.
	$base = OLISEC_DIR . 'includes/antibot/';
	foreach ( array( '', 'integrations/' ) as $dir ) {
		if ( is_readable( $base . $dir . $file ) ) {
			require_once $base . $dir . $file;
			return;
		}
	}
}
spl_autoload_register( 'olisec_antibot_autoload' );

add_action( 'plugins_loaded', array( 'Olisec_Antibot', 'init' ), 20 );
