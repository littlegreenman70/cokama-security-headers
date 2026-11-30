<?php
/**
 * Headers sent only when on, not duplicated, Turn all off, uninstall.
 *
 * @package IWorksIE\SecurityHeaders
 */

namespace IWorksIE\SecurityHeaders\Tests\Integration;

use IWorksIE\SecurityHeaders\Support\Catalog;
use IWorksIE\SecurityHeaders\Support\Installer;
use IWorksIE\SecurityHeaders\Support\Sender;
use IWorksIE\SecurityHeaders\Support\Settings;
use WP_UnitTestCase;

/**
 * @covers \IWorksIE\SecurityHeaders\Support\Sender
 */
final class SendUninstallTest extends WP_UnitTestCase {

	/**
	 * @return void
	 */
	public function test_nothing_sent_until_enabled_then_turn_off() {
		Installer::activate( false );
		$s = Settings::get();
		foreach ( $s['headers'] as $row ) {
			$this->assertFalse( $row['enabled'] );
		}
		$this->assertSame( array(), Sender::planned( array() ) );

		Settings::save(
			array(
				'headers' => array(
					Catalog::XCTO => array(
						'enabled'  => true,
						'value'    => 'nosniff',
						'override' => false,
					),
					Catalog::XFO  => array(
						'enabled'  => true,
						'value'    => 'SAMEORIGIN',
						'override' => false,
					),
				),
			)
		);
		$planned = Sender::planned( array() );
		$names   = array();
		foreach ( $planned as $item ) {
			$names[] = $item['name'] . ': ' . $item['value'];
		}
		$this->assertContains( 'X-Content-Type-Options: nosniff', $names );
		$this->assertContains( 'X-Frame-Options: SAMEORIGIN', $names );

		$skipped = Sender::planned( array( 'x-content-type-options' => true ) );
		$left    = array();
		foreach ( $skipped as $item ) {
			$left[] = $item['name'];
		}
		$this->assertNotContains( 'X-Content-Type-Options', $left );
		$this->assertContains( 'X-Frame-Options', $left );

		Settings::turn_all_off();
		$this->assertSame( array(), Sender::planned( array() ) );
	}

	/**
	 * @return void
	 */
	public function test_uninstall_file_targets_only_this_prefix() {
		$src = (string) file_get_contents( dirname( __DIR__, 2 ) . '/uninstall.php' );
		$this->assertStringContainsString( 'Installer::uninstall()', $src );
		$this->assertStringNotContainsString( 'DROP TABLE', $src );
		$installer = (string) file_get_contents( dirname( __DIR__, 2 ) . '/src/Support/Installer.php' );
		$this->assertStringContainsString( "'number' => 0", $installer );
		$this->assertStringContainsString( "\$prefix = 'iwiesh_'", $installer );
	}
}
