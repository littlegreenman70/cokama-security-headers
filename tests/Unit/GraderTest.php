<?php
/**
 * Header grading (SH1).
 *
 * @package IWorksIE\SecurityHeaders
 */

namespace IWorksIE\SecurityHeaders\Tests\Unit;

use IWorksIE\SecurityHeaders\Support\Catalog;
use IWorksIE\SecurityHeaders\Support\Grader;
use PHPUnit\Framework\TestCase;

/**
 * @covers \IWorksIE\SecurityHeaders\Support\Grader
 */
final class GraderTest extends TestCase {

	/**
	 * @return void
	 */
	public function test_missing_when_empty() {
		$g = Grader::grade( Catalog::XCTO, '' );
		$this->assertSame( Grader::MISSING, $g['grade'] );
	}

	/**
	 * @return void
	 */
	public function test_xcto_nosniff_is_good() {
		$g = Grader::grade( Catalog::XCTO, 'nosniff' );
		$this->assertSame( Grader::GOOD, $g['grade'] );
	}

	/**
	 * @return void
	 */
	public function test_hsts_without_https_couldnt_test() {
		$g = Grader::grade( Catalog::HSTS, 'max-age=31536000', false );
		$this->assertSame( Grader::COULDNT_TEST, $g['grade'] );
	}

	/**
	 * @return void
	 */
	public function test_hsts_preload_needs_attention() {
		$g = Grader::grade( Catalog::HSTS, 'max-age=31536000; includeSubDomains; preload', true );
		$this->assertSame( Grader::NEEDS_ATTENTION, $g['grade'] );
	}

	/**
	 * @return void
	 */
	public function test_hsts_300_is_good() {
		$g = Grader::grade( Catalog::HSTS, 'max-age=300', true );
		$this->assertSame( Grader::GOOD, $g['grade'] );
	}

	/**
	 * @return void
	 */
	public function test_xfo_sameorigin_good_allowfrom_attention() {
		$this->assertSame( Grader::GOOD, Grader::grade( Catalog::XFO, 'SAMEORIGIN' )['grade'] );
		$this->assertSame( Grader::NEEDS_ATTENTION, Grader::grade( Catalog::XFO, 'ALLOW-FROM https://evil.example' )['grade'] );
	}

	/**
	 * @return void
	 */
	public function test_referrer_and_coop() {
		$this->assertSame( Grader::GOOD, Grader::grade( Catalog::REFERRER, 'strict-origin-when-cross-origin' )['grade'] );
		$this->assertSame( Grader::NEEDS_ATTENTION, Grader::grade( Catalog::REFERRER, 'unsafe-url' )['grade'] );
		$this->assertSame( Grader::GOOD, Grader::grade( Catalog::COOP, 'same-origin' )['grade'] );
	}

	/**
	 * @return void
	 */
	public function test_leak_version_needs_attention() {
		$g = Grader::grade_leak( 'server', 'Apache/2.4.62' );
		$this->assertSame( Grader::NEEDS_ATTENTION, $g['grade'] );
		$this->assertSame( Grader::GOOD, Grader::grade_leak( 'x-powered-by', '' )['grade'] );
	}

	/**
	 * @return void
	 */
	public function test_csp_frame_ancestors() {
		$this->assertTrue( Grader::csp_has_frame_ancestors( "default-src 'self'; frame-ancestors 'self'" ) );
		$this->assertFalse( Grader::csp_has_frame_ancestors( "default-src 'self'" ) );
	}
}
