<?php
/**
 * Sender over HTTP vs HTTPS, Override, and the max-age=0 forget period.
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
final class SenderHttpsTest extends WP_UnitTestCase {

	/**
	 * Enable HSTS for these tests.
	 *
	 * @return void
	 */
	public function setUp(): void {
		parent::setUp();
		Installer::activate( false );
		Settings::save(
			array(
				'headers' => array(
					Catalog::HSTS => array(
						'enabled'  => true,
						'value'    => 'max-age=300',
						'override' => false,
					),
					Catalog::XCTO => array(
						'enabled'  => true,
						'value'    => 'nosniff',
						'override' => true,
					),
				),
			)
		);
	}

	/**
	 * HSTS is not sent over HTTP. XCTO still is.
	 *
	 * @return void
	 */
	public function test_hsts_not_sent_over_http() {
		$_SERVER['HTTPS'] = '';
		$names            = $this->planned_names( array() );
		$this->assertNotContains( 'Strict-Transport-Security: max-age=300', $names );
		$this->assertContains( 'X-Content-Type-Options: nosniff', $names );
	}

	/**
	 * HSTS is sent over HTTPS.
	 *
	 * @return void
	 */
	public function test_hsts_sent_over_https() {
		$_SERVER['HTTPS'] = 'on';
		$names            = $this->planned_names( array() );
		$this->assertContains( 'Strict-Transport-Security: max-age=300', $names );
	}

	/**
	 * Override replaces a header already present.
	 *
	 * @return void
	 */
	public function test_override_sends_when_already_present() {
		$_SERVER['HTTPS'] = 'on';
		$with             = $this->planned_names( array( 'x-content-type-options' => true ) );
		$this->assertContains( 'X-Content-Type-Options: nosniff', $with );
	}

	/**
	 * Turning HSTS off with the forget box sends max-age=0 over HTTPS.
	 *
	 * @return void
	 */
	public function test_max_age_zero_after_turning_off() {
		$_SERVER['HTTPS'] = 'on';
		Settings::turn_all_off( true );
		$names = $this->planned_names( array() );
		$this->assertContains( 'Strict-Transport-Security: max-age=0', $names );
		$this->assertNotContains( 'X-Content-Type-Options: nosniff', $names );
	}

	/**
	 * Collect name: value lines from Sender::planned().
	 *
	 * @param array<string,true> $present Already queued.
	 * @return array<int,string>
	 */
	private function planned_names( $present ) {
		$out = array();
		foreach ( Sender::planned( $present ) as $item ) {
			$out[] = $item['name'] . ': ' . $item['value'];
		}
		return $out;
	}
}
