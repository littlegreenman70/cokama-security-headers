<?php
/**
 * Uninstall on multisite clears every site's iwiesh_* options.
 *
 * @package IWorksIE\SecurityHeaders
 */

namespace IWorksIE\SecurityHeaders\Tests\Integration;

use IWorksIE\SecurityHeaders\Support\Installer;
use IWorksIE\SecurityHeaders\Support\Settings;
use WP_UnitTestCase;

/**
 * @covers \IWorksIE\SecurityHeaders\Support\Installer::uninstall
 */
final class MultisiteUninstallTest extends WP_UnitTestCase {

	/**
	 * Uninstall walks every site when WordPress is a network.
	 *
	 * @return void
	 */
	public function test_uninstall_on_multisite_clears_every_site() {
		if ( ! is_multisite() ) {
			$this->markTestSkipped( 'This test needs WordPress multisite.' );
		}
		$ids   = array( get_current_blog_id() );
		$extra = wp_insert_site(
			array(
				'domain' => 'example.test',
				'path'   => '/site2/',
				'title'  => 'Site 2',
			)
		);
		if ( ! is_wp_error( $extra ) ) {
			$ids[] = (int) $extra;
		}
		foreach ( $ids as $id ) {
			switch_to_blog( (int) $id );
			Installer::activate( false );
			update_option( Settings::OPTION, Settings::defaults() );
			restore_current_blog();
		}
		Installer::uninstall();
		foreach ( $ids as $id ) {
			switch_to_blog( (int) $id );
			$this->assertFalse( get_option( Settings::OPTION, false ) );
			$this->assertFalse( get_option( Installer::OPTION_VERSION, false ) );
			restore_current_blog();
		}
	}

	/**
	 * On a single site, uninstall still deletes this plugin's options.
	 *
	 * @return void
	 */
	public function test_uninstall_clears_this_site() {
		Installer::activate( false );
		$this->assertNotFalse( get_option( Installer::OPTION_VERSION, false ) );
		Installer::uninstall_site();
		$this->assertFalse( get_option( Settings::OPTION, false ) );
		$this->assertFalse( get_option( Installer::OPTION_VERSION, false ) );
	}
}
