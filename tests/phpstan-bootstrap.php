<?php
/**
 * PHPStan bootstrap stubs.
 *
 * @package IWorksIE\SecurityHeaders
 */

if ( ! defined( 'ABSPATH' ) ) {
	define( 'ABSPATH', '/tmp/wordpress/' );
}
if ( ! defined( 'WPINC' ) ) {
	define( 'WPINC', 'wp-includes' );
}
if ( ! defined( 'IWIESH_VERSION' ) ) {
	define( 'IWIESH_VERSION', '1.2.19' );
}
if ( ! defined( 'IWIESH_FILE' ) ) {
	define( 'IWIESH_FILE', '/tmp/iworksie-security-headers/iworksie-security-headers.php' );
}
if ( ! defined( 'IWIESH_PATH' ) ) {
	define( 'IWIESH_PATH', '/tmp/iworksie-security-headers/' );
}
if ( ! defined( 'IWIESH_URL' ) ) {
	define( 'IWIESH_URL', 'https://example.com/wp-content/plugins/iworksie-security-headers/' );
}
if ( ! defined( 'IWIESH_MIN_PHP' ) ) {
	define( 'IWIESH_MIN_PHP', '7.4' );
}
if ( ! defined( 'IWIESH_MIN_WP' ) ) {
	define( 'IWIESH_MIN_WP', '6.5' );
}

if ( ! class_exists( '\IWorksIE\SecurityHeaders\Vendor\IWorksIE\Core\Core' ) && is_readable( dirname( __DIR__ ) . '/vendor-prefixed/autoload.php' ) ) {
	require_once dirname( __DIR__ ) . '/vendor-prefixed/autoload.php';
}
