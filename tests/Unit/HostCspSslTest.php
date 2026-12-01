<?php
/**
 * www-twin, CSP builder, HTTPS redirect and mixed-content helpers.
 *
 * @package Cokama\SecurityHeaders
 */

namespace Cokama\SecurityHeaders\Tests\Unit;

use Cokama\SecurityHeaders\Support\Csp;
use Cokama\SecurityHeaders\Support\Host;
use Cokama\SecurityHeaders\Support\Settings;
use Cokama\SecurityHeaders\Support\Ssl;
use PHPUnit\Framework\TestCase;

/**
 * @covers \Cokama\SecurityHeaders\Support\Host
 * @covers \Cokama\SecurityHeaders\Support\Csp
 * @covers \Cokama\SecurityHeaders\Support\Ssl
 */
final class HostCspSslTest extends TestCase {

	/**
	 * @return void
	 */
	public function test_www_twin_both_directions() {
		$this->assertTrue( Host::is_home_twin( 'www.cokama.com', 'cokama.com' ) );
		$this->assertTrue( Host::is_home_twin( 'cokama.com', 'www.cokama.com' ) );
		$this->assertFalse( Host::is_home_twin( 'cdn.cokama.com', 'cokama.com' ) );
	}

	/**
	 * @return void
	 */
	public function test_csp_from_seen_hosts() {
		$html = '<script src="https://cdn.example.com/a.js"></script><img src="https://www.cokama.com/x.png"><a href="https://evil.example/page">x</a><style>@font-face{src:url("https://fonts.example/x.woff2")}</style>';
		$hosts = Csp::hosts_from_html( $html, 'https://cokama.com/' );
		$this->assertContains( 'cdn.example.com', $hosts );
		$this->assertContains( 'www.cokama.com', $hosts );
		$this->assertContains( 'cokama.com', $hosts );
		$this->assertContains( 'fonts.example', $hosts );
		$this->assertNotContains( 'evil.example', $hosts );
		$policy = Csp::report_only_policy( $hosts );
		$this->assertStringContainsString( "'self'", $policy );
		$this->assertStringContainsString( 'https://cdn.example.com', $policy );
		$this->assertStringContainsString( "frame-ancestors 'self'", $policy );
	}

	/**
	 * @return void
	 */
	public function test_https_redirect_accepts_www_twin() {
		$this->assertTrue( Ssl::redirect_is_https_twin( 'http://cokama.com/', 'https://www.cokama.com/', 'https://cokama.com/' ) );
		$this->assertTrue( Ssl::redirect_is_https_twin( 'http://www.cokama.com/', 'https://cokama.com/', 'https://www.cokama.com/' ) );
		$this->assertFalse( Ssl::redirect_is_https_twin( 'http://cokama.com/', 'https://other.example/', 'https://cokama.com/' ) );
		$this->assertFalse( Ssl::redirect_is_https_twin( 'http://cokama.com/', 'http://cokama.com/', 'https://cokama.com/' ) );
	}

	/**
	 * @return void
	 */
	public function test_hsts_sanitize_strips_preload() {
		$this->assertSame( 'max-age=300', Settings::sanitize_hsts( 'max-age=300; preload' ) );
		$this->assertSame( 'max-age=300', Settings::sanitize_hsts( 'not-a-header' ) );
	}

	/**
	 * Canonical and other non-loaded link rels are not mixed content.
	 *
	 * @return void
	 */
	public function test_mixed_content_counts_http_assets() {
		$html = '<script src="http://cdn.example/a.js"></script><img src="https://ok.example/x.png"><iframe src="http://evil.example/"></iframe><link rel="canonical" href="http://cdn.example/can">';
		$m    = Ssl::mixed_content( $html, 'https://cokama.com/' );
		$this->assertSame( 2, $m['count'] );
	}

	/**
	 * Mixed content is not graded on HTTP home URLs.
	 *
	 * @return void
	 */
	public function test_mixed_content_skips_http_home() {
		$m = Ssl::mixed_content( '<script src="http://cdn.example/a.js"></script>', 'http://cokama.com/' );
		$this->assertSame( 'couldnt_test', $m['grade'] );
		$this->assertArrayNotHasKey( 'count', $m );
	}
}
