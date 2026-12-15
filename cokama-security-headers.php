<?php
/**
 * Plugin Name:       Cokama Security Headers
 * Plugin URI:        https://cokama.com/plugins/security-headers/
 * Description:       Checks your site's HTTP security headers and HTTPS setup, and can set the missing ones from WordPress.
 * Version:           1.2.22
 * Requires at least: 6.5
 * Requires PHP:      7.4
 * Author:            iWorks Ireland
 * Author URI:        https://cokama.com/
 * License:           GPL-2.0-or-later
 * License URI:       https://www.gnu.org/licenses/gpl-2.0.html
 * Text Domain:       cokama-security-headers
 * Domain Path:       /languages
 *
 * @package Cokama\SecurityHeaders
 */

defined( 'ABSPATH' ) || exit;

define( 'COKAMA_SH_VERSION', '1.2.22' );
define( 'COKAMA_SH_FILE', __FILE__ );
define( 'COKAMA_SH_PATH', plugin_dir_path( __FILE__ ) );
define( 'COKAMA_SH_URL', plugin_dir_url( __FILE__ ) );
define( 'COKAMA_SH_MIN_PHP', '7.4' );
define( 'COKAMA_SH_MIN_WP', '6.5' );

/**
 * Admin notice when requirements are not met.
 *
 * @param string $message Notice text.
 * @return void
 */
function cokama_sh_requirements_notice( $message ) {
	add_action(
		'admin_notices',
		static function () use ( $message ) {
			echo '<div class="notice notice-error"><p>' . esc_html( $message ) . '</p></div>';
		}
	);
}

if ( version_compare( PHP_VERSION, COKAMA_SH_MIN_PHP, '<' ) ) {
	cokama_sh_requirements_notice(
		sprintf(
			/* translators: 1: required PHP version, 2: current PHP version */
			__( 'Cokama Security Headers & SSL requires PHP %1$s or higher. This site is running PHP %2$s.', 'cokama-security-headers' ),
			COKAMA_SH_MIN_PHP,
			PHP_VERSION
		)
	);
	return;
}

global $wp_version;
if ( isset( $wp_version ) && version_compare( $wp_version, COKAMA_SH_MIN_WP, '<' ) ) {
	cokama_sh_requirements_notice(
		sprintf(
			/* translators: 1: required WordPress version, 2: current WordPress version */
			__( 'Cokama Security Headers & SSL requires WordPress %1$s or higher. This site is running WordPress %2$s.', 'cokama-security-headers' ),
			COKAMA_SH_MIN_WP,
			$wp_version
		)
	);
	return;
}

$cokama_sh_prefixed = COKAMA_SH_PATH . 'vendor-prefixed/autoload.php';
if ( ! is_readable( $cokama_sh_prefixed ) ) {
	cokama_sh_requirements_notice(
		__( 'Cokama Security Headers & SSL is missing its vendor-prefixed library. Run composer install, or install the release zip from cokama.com.', 'cokama-security-headers' )
	);
	return;
}
require_once $cokama_sh_prefixed;

$cokama_sh_autoload = COKAMA_SH_PATH . 'vendor/autoload.php';
if ( is_readable( $cokama_sh_autoload ) ) {
	require_once $cokama_sh_autoload;
} else {
	spl_autoload_register(
		static function ( $class_name ) {
			$prefix = 'Cokama\\SecurityHeaders\\';
			if ( 0 !== strpos( $class_name, $prefix ) ) {
				return;
			}
			$relative = substr( $class_name, strlen( $prefix ) );
			$file     = COKAMA_SH_PATH . 'src/' . str_replace( '\\', '/', $relative ) . '.php';
			if ( is_readable( $file ) ) {
				require_once $file;
			}
		}
	);
}

add_action(
	'plugins_loaded',
	static function () {
		if ( ! class_exists( '\Cokama\SecurityHeaders\Vendor\Cokama\Core\Core' ) ) {
			cokama_sh_requirements_notice(
				__( 'Cokama Security Headers & SSL could not load its shared tools library.', 'cokama-security-headers' )
			);
			return;
		}
		add_action(
			'init',
			static function () {
				\Cokama\SecurityHeaders\Plugin::instance()->boot();
			},
			5
		);
	},
	5
);

register_activation_hook(
	__FILE__,
	static function ( $network_wide ) {
		require_once COKAMA_SH_PATH . 'vendor-prefixed/autoload.php';
		$cokama_sh_autoload = COKAMA_SH_PATH . 'vendor/autoload.php';
		if ( is_readable( $cokama_sh_autoload ) ) {
			require_once $cokama_sh_autoload;
		}
		\Cokama\SecurityHeaders\Support\Installer::activate( (bool) $network_wide );
	}
);

register_deactivation_hook(
	__FILE__,
	static function () {
		// Sending stops because the plugin is no longer loaded. Nothing is written to .htaccess.
	}
);

add_action(
	'wp_initialize_site',
	static function ( $site ) {
		if ( ! function_exists( 'is_plugin_active_for_network' ) ) {
			require_once ABSPATH . 'wp-admin/includes/plugin.php';
		}
		if ( is_plugin_active_for_network( plugin_basename( COKAMA_SH_FILE ) ) ) {
			\Cokama\SecurityHeaders\Support\Installer::activate_new_site( $site );
		}
	}
);
