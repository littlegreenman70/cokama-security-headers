<?php
/**
 * HSTS sanitiser rebuilds from parsed directives only.
 *
 * @package IWorksIE\SecurityHeaders
 */

namespace IWorksIE\SecurityHeaders\Tests\Unit;

use IWorksIE\SecurityHeaders\Support\Catalog;
use IWorksIE\SecurityHeaders\Support\Settings;
use PHPUnit\Framework\TestCase;

/**
 * @covers \IWorksIE\SecurityHeaders\Support\Settings::sanitize_hsts
 */
final class HstsSanitizeTest extends TestCase {

	/**
	 * Preload in any casing is dropped.
	 *
	 * @return void
	 */
	public function test_drops_preload_in_any_case() {
		$this->assertSame( 'max-age=300', Settings::sanitize_hsts( 'max-age=300; Preload' ) );
		$this->assertSame( 'max-age=300', Settings::sanitize_hsts( 'max-age=300; PRELOAD' ) );
		$this->assertSame( 'max-age=300', Settings::sanitize_hsts( 'max-age=300; preload' ) );
	}

	/**
	 * Preload as a mid-string token is dropped with other junk.
	 *
	 * @return void
	 */
	public function test_drops_preload_mid_string_and_junk() {
		$this->assertSame(
			'max-age=300; includeSubDomains',
			Settings::sanitize_hsts( 'max-age=300; includeSubDomains; foo=preload; bogus=1' )
		);
	}

	/**
	 * A 10-year max-age is capped at one year.
	 *
	 * @return void
	 */
	public function test_caps_ten_year_max_age() {
		$this->assertSame( 'max-age=' . Catalog::HSTS_MAX_AGE_CAP, Settings::sanitize_hsts( 'max-age=315360000' ) );
	}

	/**
	 * Unknown directives are dropped. Default is max-age=300.
	 *
	 * @return void
	 */
	public function test_drops_junk_and_defaults_when_empty() {
		$this->assertSame( 'max-age=300', Settings::sanitize_hsts( 'not-a-header' ) );
		$this->assertSame( 'max-age=300', Settings::sanitize_hsts( 'includeSubDomains; preload' ) );
		$this->assertSame( 'max-age=300; includeSubDomains', Settings::sanitize_hsts( 'max-age=300; includeSubDomains; preload' ) );
	}
}
