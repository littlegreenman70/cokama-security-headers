<?php
/**
 * PHPStan bootstrap stubs.
 *
 * @package Cokama\SecurityHeaders
 */

if ( ! defined( 'ABSPATH' ) ) {
	define( 'ABSPATH', '/tmp/wordpress/' );
}
if ( ! defined( 'WPINC' ) ) {
	define( 'WPINC', 'wp-includes' );
}
if ( ! defined( 'COKAMA_SH_VERSION' ) ) {
	define( 'COKAMA_SH_VERSION', '1.2.20' );
}
if ( ! defined( 'COKAMA_SH_FILE' ) ) {
	define( 'COKAMA_SH_FILE', '/tmp/cokama-security-headers/cokama-security-headers.php' );
}
if ( ! defined( 'COKAMA_SH_PATH' ) ) {
	define( 'COKAMA_SH_PATH', '/tmp/cokama-security-headers/' );
}
if ( ! defined( 'COKAMA_SH_URL' ) ) {
	define( 'COKAMA_SH_URL', 'https://example.com/wp-content/plugins/cokama-security-headers/' );
}
if ( ! defined( 'COKAMA_SH_MIN_PHP' ) ) {
	define( 'COKAMA_SH_MIN_PHP', '7.4' );
}
if ( ! defined( 'COKAMA_SH_MIN_WP' ) ) {
	define( 'COKAMA_SH_MIN_WP', '6.5' );
}

if ( ! class_exists( '\Cokama\SecurityHeaders\Vendor\Cokama\Core\Core' ) && is_readable( dirname( __DIR__ ) . '/vendor-prefixed/autoload.php' ) ) {
	require_once dirname( __DIR__ ) . '/vendor-prefixed/autoload.php';
}
