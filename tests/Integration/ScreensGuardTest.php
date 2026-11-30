<?php
/**
 * Screens::save() and turn_off() refuse a bad nonce and a user without manage_options.
 *
 * @package IWorksIE\SecurityHeaders
 */

namespace IWorksIE\SecurityHeaders\Tests\Integration;

use IWorksIE\SecurityHeaders\Admin\Screens;
use IWorksIE\SecurityHeaders\Plugin;
use WPDieException;
use WP_UnitTestCase;

/**
 * @covers \IWorksIE\SecurityHeaders\Admin\Screens
 */
final class ScreensGuardTest extends WP_UnitTestCase {

	/**
	 * Build a Screens instance from the booted plugin.
	 *
	 * @return Screens
	 */
	private function screens() {
		$plugin = Plugin::instance();
		$plugin->boot();
		$core = $plugin->core();
		$this->assertNotNull( $core );
		return new Screens( $core );
	}

	/**
	 * Wrong nonce is refused.
	 *
	 * @return void
	 */
	public function test_save_wrong_nonce_is_refused() {
		wp_set_current_user( self::factory()->user->create( array( 'role' => 'administrator' ) ) );
		$_REQUEST['_wpnonce'] = 'nope';
		$_POST['_wpnonce']    = 'nope';
		$this->expectException( WPDieException::class );
		$this->screens()->save();
	}

	/**
	 * A subscriber cannot save.
	 *
	 * @return void
	 */
	public function test_save_without_capability_is_refused() {
		wp_set_current_user( self::factory()->user->create( array( 'role' => 'subscriber' ) ) );
		$_REQUEST['_wpnonce'] = wp_create_nonce( 'iwiesh_save' );
		$_POST['_wpnonce']    = $_REQUEST['_wpnonce'];
		$this->expectException( WPDieException::class );
		$this->screens()->save();
	}

	/**
	 * Wrong nonce on Turn all off is refused.
	 *
	 * @return void
	 */
	public function test_turn_off_wrong_nonce_is_refused() {
		wp_set_current_user( self::factory()->user->create( array( 'role' => 'administrator' ) ) );
		$_REQUEST['_wpnonce'] = 'nope';
		$_POST['_wpnonce']    = 'nope';
		$this->expectException( WPDieException::class );
		$this->screens()->turn_off();
	}

	/**
	 * A subscriber cannot turn headers off.
	 *
	 * @return void
	 */
	public function test_turn_off_without_capability_is_refused() {
		wp_set_current_user( self::factory()->user->create( array( 'role' => 'subscriber' ) ) );
		$_REQUEST['_wpnonce'] = wp_create_nonce( 'iwiesh_turn_off' );
		$_POST['_wpnonce']    = $_REQUEST['_wpnonce'];
		$this->expectException( WPDieException::class );
		$this->screens()->turn_off();
	}
}
