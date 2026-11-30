<?php
/**
 * A failed loopback never grades as Good, Missing, or mixed-content 0.
 *
 * @package IWorksIE\SecurityHeaders
 */

namespace IWorksIE\SecurityHeaders\Tests\Integration;

use IWorksIE\SecurityHeaders\Support\Checker;
use IWorksIE\SecurityHeaders\Support\Grader;
use WP_Error;
use WP_UnitTestCase;

/**
 * @covers \IWorksIE\SecurityHeaders\Support\Checker
 */
final class CheckerFailTest extends WP_UnitTestCase {

	/**
	 * pre_http_request returning WP_Error marks every header, leak and mixed row Couldn't test.
	 *
	 * @return void
	 */
	public function test_failed_fetch_never_grades_good_or_missing() {
		add_filter(
			'pre_http_request',
			static function () {
				return new WP_Error( 'http_request_failed', 'cURL error 60: SSL certificate problem' );
			}
		);
		$check = Checker::run();
		$this->assertFalse( $check['loopback_ok'] );
		foreach ( $check['headers'] as $row ) {
			$this->assertSame( Grader::COULDNT_TEST, $row['grade'] );
			$this->assertNotSame( Grader::GOOD, $row['grade'] );
			$this->assertNotSame( Grader::MISSING, $row['grade'] );
			foreach ( $row['contexts'] as $cell ) {
				$this->assertSame( Grader::COULDNT_TEST, $cell['grade'] );
			}
		}
		foreach ( $check['leaks'] as $row ) {
			$this->assertSame( Grader::COULDNT_TEST, $row['grade'] );
			$this->assertNotSame( Grader::GOOD, $row['grade'] );
		}
		$this->assertSame( Grader::COULDNT_TEST, $check['ssl']['mixed']['grade'] );
		$this->assertArrayNotHasKey( 'count', $check['ssl']['mixed'] );
		$this->assertStringContainsString( 'couldnt_test', strtolower( \IWorksIE\SecurityHeaders\Support\Report::text( $check ) ) );
	}
}
