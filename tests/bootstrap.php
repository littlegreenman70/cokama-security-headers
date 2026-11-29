<?php
/**
 * PHPUnit bootstrap.
 *
 * @package IWorksIE\SecurityHeaders
 */

$iwiesh_root = dirname( __DIR__ );

require_once $iwiesh_root . '/vendor/autoload.php';

$iwiesh_prefixed = $iwiesh_root . '/vendor-prefixed/autoload.php';
if ( is_readable( $iwiesh_prefixed ) ) {
	require_once $iwiesh_prefixed;
}

$iwiesh_suite = getenv( 'IWIESH_TESTSUITE' );
if ( ! $iwiesh_suite ) {
	$iwiesh_suite = 'unit';
}

if ( 'unit' === $iwiesh_suite && ! function_exists( '__' ) ) {
	/**
	 * @param string      $text   Text.
	 * @param string|null $domain Domain.
	 * @return string
	 */
	function __( $text, $domain = null ) { // phpcs:ignore Universal.NamingConventions.NoReservedKeywordParameterNames.domainFound
		return $text;
	}
}

if ( 'integration' === $iwiesh_suite ) {
	$iwiesh_wp_tests = getenv( 'WP_TESTS_DIR' );
	if ( ! $iwiesh_wp_tests ) {
		$iwiesh_wp_tests = $iwiesh_root . '/tests/wordpress/wordpress-tests-lib';
	}
	if ( ! is_readable( $iwiesh_wp_tests . '/includes/functions.php' ) ) {
		fwrite( STDERR, "WP test suite not found at {$iwiesh_wp_tests}. Run bin/install-wp-tests.sh first.\n" );
		exit( 1 );
	}
	require_once $iwiesh_wp_tests . '/includes/functions.php';

	tests_add_filter(
		'muplugins_loaded',
		static function () use ( $iwiesh_root ) {
			$plugin = $iwiesh_root . '/iworksie-security-headers.php';
			if ( is_readable( $plugin ) ) {
				require $plugin;
				add_action(
					'init',
					static function () {
						\IWorksIE\SecurityHeaders\Plugin::instance()->boot();
					},
					5
				);
			}
		}
	);

	require_once $iwiesh_wp_tests . '/includes/bootstrap.php';
}
