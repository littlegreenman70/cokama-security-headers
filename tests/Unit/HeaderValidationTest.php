<?php
/**
 * Per-header value checks reject bad XFO, XCTO, Referrer-Policy and Permissions-Policy.
 *
 * @package IWorksIE\SecurityHeaders
 */

namespace IWorksIE\SecurityHeaders\Tests\Unit;

use IWorksIE\SecurityHeaders\Support\Catalog;
use IWorksIE\SecurityHeaders\Support\Settings;
use PHPUnit\Framework\TestCase;

/**
 * @covers \IWorksIE\SecurityHeaders\Support\Settings::validate_header_value
 */
final class HeaderValidationTest extends TestCase {

	/**
	 * ALLOW-FROM is not stored. DENY and SAMEORIGIN are.
	 *
	 * @return void
	 */
	public function test_xfo_rejects_allow_from() {
		$bad = Settings::validate_header_value( Catalog::XFO, 'ALLOW-FROM https://evil.example' );
		$this->assertFalse( $bad['ok'] );
		$ok = Settings::validate_header_value( Catalog::XFO, 'deny' );
		$this->assertTrue( $ok['ok'] );
		$this->assertSame( 'DENY', $ok['value'] );
	}

	/**
	 * X-Content-Type-Options must be nosniff.
	 *
	 * @return void
	 */
	public function test_xcto_rejects_other_tokens() {
		$bad = Settings::validate_header_value( Catalog::XCTO, 'sniff' );
		$this->assertFalse( $bad['ok'] );
		$ok = Settings::validate_header_value( Catalog::XCTO, 'nosniff' );
		$this->assertTrue( $ok['ok'] );
	}

	/**
	 * Referrer-Policy must be on the allowed list.
	 *
	 * @return void
	 */
	public function test_referrer_policy_rejects_unknown() {
		$bad = Settings::validate_header_value( Catalog::REFERRER, 'please-trust-me' );
		$this->assertFalse( $bad['ok'] );
		$ok = Settings::validate_header_value( Catalog::REFERRER, 'strict-origin-when-cross-origin' );
		$this->assertTrue( $ok['ok'] );
	}

	/**
	 * Permissions-Policy must be feature=(...) items.
	 *
	 * @return void
	 */
	public function test_permissions_policy_requires_feature_syntax() {
		$bad = Settings::validate_header_value( Catalog::PERMISSIONS, 'camera=*' );
		$this->assertFalse( $bad['ok'] );
		$ok = Settings::validate_header_value( Catalog::PERMISSIONS, 'camera=(), microphone=()' );
		$this->assertTrue( $ok['ok'] );
	}
}
