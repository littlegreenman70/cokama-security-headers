<?php
/**
 * Plugin Name:       iWorks.ie Security Headers & SSL
 * Plugin URI:        https://iworks.ie/wp-tools/security-headers/
 * Description:       Checks your site's HTTP security headers and HTTPS setup, and can set the missing ones from WordPress.
 * Version:           1.2.19
 * Requires at least: 6.5
 * Requires PHP:      7.4
 * Author:            iWorks.ie
 * Author URI:        https://iworks.ie/
 * License:           GPL-2.0-or-later
 * License URI:       https://www.gnu.org/licenses/gpl-2.0.html
 * Text Domain:       iworksie-security-headers
 * Domain Path:       /languages
 *
 * @package IWorksIE\SecurityHeaders
 */

defined( 'ABSPATH' ) || exit;

define( 'IWIESH_VERSION', '1.2.19' );
define( 'IWIESH_FILE', __FILE__ );
define( 'IWIESH_PATH', plugin_dir_path( __FILE__ ) );
define( 'IWIESH_URL', plugin_dir_url( __FILE__ ) );
define( 'IWIESH_MIN_PHP', '7.4' );
define( 'IWIESH_MIN_WP', '6.5' );

/**
 * Admin notice when requirements are not met.
 *
 * @param string $message Notice text.
 * @return void
 */
function iwiesh_requirements_notice( $message ) {
	add_action(
		'admin_notices',
		static function () use ( $message ) {
			echo '<div class="notice notice-error"><p>' . esc_html( $message ) . '</p></div>';
		}
	);
}

if ( version_compare( PHP_VERSION, IWIESH_MIN_PHP, '<' ) ) {
	iwiesh_requirements_notice(
		sprintf(
			/* translators: 1: required PHP version, 2: current PHP version */
			__( 'iWorks.ie Security Headers & SSL requires PHP %1$s or higher. This site is running PHP %2$s.', 'iworksie-security-headers' ),
			IWIESH_MIN_PHP,
			PHP_VERSION
		)
	);
	return;
}

global $wp_version;
if ( isset( $wp_version ) && version_compare( $wp_version, IWIESH_MIN_WP, '<' ) ) {
	iwiesh_requirements_notice(
		sprintf(
			/* translators: 1: required WordPress version, 2: current WordPress version */
			__( 'iWorks.ie Security Headers & SSL requires WordPress %1$s or higher. This site is running WordPress %2$s.', 'iworksie-security-headers' ),
			IWIESH_MIN_WP,
			$wp_version
		)
	);
	return;
}

$iwiesh_prefixed = IWIESH_PATH . 'vendor-prefixed/autoload.php';
if ( ! is_readable( $iwiesh_prefixed ) ) {
	iwiesh_requirements_notice(
		__( 'iWorks.ie Security Headers & SSL is missing its vendor-prefixed library. Run composer install, or install the release zip from iworks.ie.', 'iworksie-security-headers' )
	);
	return;
}
require_once $iwiesh_prefixed;

$iwiesh_autoload = IWIESH_PATH . 'vendor/autoload.php';
if ( is_readable( $iwiesh_autoload ) ) {
	require_once $iwiesh_autoload;
} else {
	spl_autoload_register(
		static function ( $class_name ) {
			$prefix = 'IWorksIE\\SecurityHeaders\\';
			if ( 0 !== strpos( $class_name, $prefix ) ) {
				return;
			}
			$relative = substr( $class_name, strlen( $prefix ) );
			$file     = IWIESH_PATH . 'src/' . str_replace( '\\', '/', $relative ) . '.php';
			if ( is_readable( $file ) ) {
				require_once $file;
			}
		}
	);
}

add_action(
	'plugins_loaded',
	static function () {
		if ( ! class_exists( '\IWorksIE\SecurityHeaders\Vendor\IWorksIE\Core\Core' ) ) {
			iwiesh_requirements_notice(
				__( 'iWorks.ie Security Headers & SSL could not load its shared tools library.', 'iworksie-security-headers' )
			);
			return;
		}
		add_action(
			'init',
			static function () {
				\IWorksIE\SecurityHeaders\Plugin::instance()->boot();
			},
			5
		);
	},
	5
);

register_activation_hook(
	__FILE__,
	static function ( $network_wide ) {
		require_once IWIESH_PATH . 'vendor-prefixed/autoload.php';
		$iwiesh_autoload = IWIESH_PATH . 'vendor/autoload.php';
		if ( is_readable( $iwiesh_autoload ) ) {
			require_once $iwiesh_autoload;
		}
		\IWorksIE\SecurityHeaders\Support\Installer::activate( (bool) $network_wide );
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
		if ( is_plugin_active_for_network( plugin_basename( IWIESH_FILE ) ) ) {
			\IWorksIE\SecurityHeaders\Support\Installer::activate_new_site( $site );
		}
	}
);
