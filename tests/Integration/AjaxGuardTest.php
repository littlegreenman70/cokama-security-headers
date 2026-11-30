<?php
/**
 * Ajax::run_check() refuses a bad nonce and a user without manage_options.
 *
 * @package IWorksIE\SecurityHeaders
 */

namespace IWorksIE\SecurityHeaders\Tests\Integration;

use IWorksIE\SecurityHeaders\Admin\Ajax;
use IWorksIE\SecurityHeaders\Plugin;
use WPDieException;
use WP_UnitTestCase;

/**
 * @covers \IWorksIE\SecurityHeaders\Admin\Ajax::run_check
 */
final class AjaxGuardTest extends WP_UnitTestCase {

	/**
	 * Make wp_die throw so check_ajax_referer cannot exit the process.
	 *
	 * @return void
	 */
	public function set_up() {
		parent::set_up();
		add_filter( 'wp_doing_ajax', '__return_true' );
		add_filter( 'wp_die_ajax_handler', array( $this, 'get_wp_die_handler' ) );
	}

	/**
	 * Build an Ajax instance from the booted plugin.
	 *
	 * @return Ajax
	 */
	private function ajax() {
		$plugin = Plugin::instance();
		$plugin->boot();
		$core = $plugin->core();
		$this->assertNotNull( $core );
		return new Ajax( $core );
	}

	/**
	 * Wrong nonce is refused.
	 *
	 * @return void
	 */
	public function test_run_check_wrong_nonce_is_refused() {
		wp_set_current_user( self::factory()->user->create( array( 'role' => 'administrator' ) ) );
		$_REQUEST['nonce'] = 'nope';
		$_POST['nonce']    = 'nope';
		$this->expectException( WPDieException::class );
		$this->ajax()->run_check();
	}

	/**
	 * A subscriber cannot run the check.
	 *
	 * @return void
	 */
	public function test_run_check_without_capability_is_refused() {
		wp_set_current_user( self::factory()->user->create( array( 'role' => 'subscriber' ) ) );
		$nonce                = wp_create_nonce( 'iwiesh_check' );
		$_REQUEST['nonce']    = $nonce;
		$_POST['nonce']       = $nonce;
		$_REQUEST['_wpnonce'] = $nonce;
		$this->expectOutputRegex( '/You cannot run this tool/' );
		$this->expectException( WPDieException::class );
		$this->ajax()->run_check();
	}
}
