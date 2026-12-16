<?php
/**
 * Main admin screen translates under de_DE.
 *
 * @package Cokama\SecurityHeaders
 */

namespace Cokama\SecurityHeaders\Tests\Integration;

use Cokama\SecurityHeaders\Admin\Screens;
use Cokama\SecurityHeaders\Plugin;
use WP_UnitTestCase;

/**
 * Proof test for the bundled German translation catalog.
 */
final class TranslationTest extends WP_UnitTestCase {

	/**
	 * Render the main screen and assert a known German string appears while the English does not.
	 *
	 * @return void
	 */
	public function test_main_screen_is_translated_in_german() {
		wp_set_current_user( self::factory()->user->create( array( 'role' => 'administrator' ) ) );
		$switched = switch_to_locale( 'de_DE' );
		$loaded   = load_textdomain( 'cokama-security-headers', COKAMA_SH_PATH . 'languages/cokama-security-headers-de_DE.mo' );
		try {
			$this->assertTrue( $switched );
			$this->assertTrue( $loaded );
			$plugin = Plugin::instance();
			$core   = $plugin->core();
			if ( null === $core ) {
				$plugin->boot();
				$core = $plugin->core();
			}
			$this->assertNotNull( $core );
		$screens = new Screens( $core );
			ob_start();
			$screens->render();
			$html = (string) ob_get_clean();
			$this->assertStringContainsString( 'Header festlegen', $html );
			$this->assertStringNotContainsString( 'Set headers', $html );
		} finally {
			restore_previous_locale();
		}
	}
}
