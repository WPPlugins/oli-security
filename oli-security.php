<?php
/**
 * Plugin Name:       Oli Security & 2FA
 * Description:       Two-factor authentication, login limiting, file change detection, activity log and hardening for WordPress. No external services required.
 * Version:           0.3.17
 * Requires at least: 6.4
 * Requires PHP:      7.4
 * Author:            Oli Security contributors
 * License:           GPL-2.0-or-later
 * License URI:       https://www.gnu.org/licenses/gpl-2.0.html
 * Text Domain:       oli-security
 *
 * @package OliSecurity
 */

/*
 * Copyright (C) 2026 Oli Security contributors.
 *
 * This program is free software; you can redistribute it and/or modify it under the terms
 * of the GNU General Public License as published by the Free Software Foundation; either
 * version 2 of the License, or (at your option) any later version.
 *
 * Portions of the two-factor module are adapted from the "Two-Factor" plugin
 * (https://github.com/WordPress/two-factor), Copyright its contributors, GPL-2.0-or-later.
 */

if ( ! defined( 'ABSPATH' ) ) {
	exit;
}


define( 'OLISEC_VERSION', '0.3.17' );
// Marks a build where the private login address stays out of WooCommerce's public script data.
define( 'OLISEC_WC_LOGIN_URL_FIX', true );
define( 'OLISEC_FILE', __FILE__ );
define( 'OLISEC_DIR', plugin_dir_path( __FILE__ ) );
define( 'OLISEC_URL', plugin_dir_url( __FILE__ ) );

require_once OLISEC_DIR . 'includes/class-olisec-autoloader.php';
Olisec_Autoloader::register();

// Cheap early answer (empty 204) for CSP reports that are too big, mistyped or over their cap.
Olisec_Headers::early_gate();

// Anti-bot module (own folder, own autoloader; boots on plugins_loaded).
require_once OLISEC_DIR . 'includes/antibot/bootstrap.php';

register_activation_hook( __FILE__, array( 'Olisec_Installer', 'activate' ) );
register_deactivation_hook( __FILE__, array( 'Olisec_Installer', 'deactivate' ) );

/**
 * Tells WordPress where the bundled translations (languages/) are.
 *
 * By default WordPress registers the plugin root as the translation directory, so the
 * bundled files in languages/ are never found. No "Domain Path" header is used: the
 * wordpress.org package does not ship languages/, and Plugin Check would warn about the
 * missing folder. Language packs in wp-content/languages/plugins keep precedence: the
 * bundled folder is only a fallback. load_plugin_textdomain() is discouraged by Plugin
 * Check, so the textdomain registry is used directly. Registering a path loads nothing,
 * so this is safe before init.
 *
 * @return void
 */
function olisec_register_bundled_translations() {
	global $wp_textdomain_registry, $l10n;
	if ( ! isset( $wp_textdomain_registry ) || ! is_callable( array( $wp_textdomain_registry, 'set_custom_path' ) ) ) {
		return;
	}
	$wp_textdomain_registry->set_custom_path( 'oli-security', OLISEC_DIR . 'languages' );
	// A translation requested before this point may have stored an empty result: let it try again.
	if ( isset( $l10n['oli-security'] ) && $l10n['oli-security'] instanceof NOOP_Translations ) {
		unset( $l10n['oli-security'] );
	}
}
olisec_register_bundled_translations();

// Hooks (session enforcement, etc.) must register before WordPress resolves the user.
// Bundled translations are registered above and loaded just in time, at init or later.
add_action( 'plugins_loaded', array( 'Olisec_Plugin', 'instance' ) );
