<?php
/**
 * PHPUnit bootstrap.
 *
 * @package Cokama\SecurityHeaders
 */

$cokama_sh_root = dirname( __DIR__ );

require_once $cokama_sh_root . '/vendor/autoload.php';

$cokama_sh_prefixed = $cokama_sh_root . '/vendor-prefixed/autoload.php';
if ( is_readable( $cokama_sh_prefixed ) ) {
	require_once $cokama_sh_prefixed;
}

$cokama_sh_suite = getenv( 'COKAMA_SH_TESTSUITE' );
if ( ! $cokama_sh_suite ) {
	$cokama_sh_suite = 'unit';
}

if ( 'unit' === $cokama_sh_suite && ! function_exists( '__' ) ) {
	/**
	 * @param string      $text   Text.
	 * @param string|null $domain Domain.
	 * @return string
	 */
	function __( $text, $domain = null ) { // phpcs:ignore Universal.NamingConventions.NoReservedKeywordParameterNames.domainFound
		return $text;
	}
}

if ( 'integration' === $cokama_sh_suite ) {
	$cokama_sh_wp_tests = getenv( 'WP_TESTS_DIR' );
	if ( ! $cokama_sh_wp_tests ) {
		$cokama_sh_wp_tests = $cokama_sh_root . '/tests/wordpress/wordpress-tests-lib';
	}
	if ( ! is_readable( $cokama_sh_wp_tests . '/includes/functions.php' ) ) {
		fwrite( STDERR, "WP test suite not found at {$cokama_sh_wp_tests}. Run bin/install-wp-tests.sh first.\n" );
		exit( 1 );
	}
	require_once $cokama_sh_wp_tests . '/includes/functions.php';

	tests_add_filter(
		'muplugins_loaded',
		static function () use ( $cokama_sh_root ) {
			$plugin = $cokama_sh_root . '/cokama-security-headers.php';
			if ( is_readable( $plugin ) ) {
				require $plugin;
				add_action(
					'init',
					static function () {
						\Cokama\SecurityHeaders\Plugin::instance()->boot();
					},
					5
				);
			}
		}
	);

	require_once $cokama_sh_wp_tests . '/includes/bootstrap.php';
}
