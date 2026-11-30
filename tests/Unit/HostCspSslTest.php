<?php
/**
 * www-twin, CSP builder, HTTPS redirect and mixed-content helpers.
 *
 * @package IWorksIE\SecurityHeaders
 */

namespace IWorksIE\SecurityHeaders\Tests\Unit;

use IWorksIE\SecurityHeaders\Support\Csp;
use IWorksIE\SecurityHeaders\Support\Host;
use IWorksIE\SecurityHeaders\Support\Settings;
use IWorksIE\SecurityHeaders\Support\Ssl;
use PHPUnit\Framework\TestCase;

/**
 * @covers \IWorksIE\SecurityHeaders\Support\Host
 * @covers \IWorksIE\SecurityHeaders\Support\Csp
 * @covers \IWorksIE\SecurityHeaders\Support\Ssl
 */
final class HostCspSslTest extends TestCase {

	/**
	 * @return void
	 */
	public function test_www_twin_both_directions() {
		$this->assertTrue( Host::is_home_twin( 'www.iworks.ie', 'iworks.ie' ) );
		$this->assertTrue( Host::is_home_twin( 'iworks.ie', 'www.iworks.ie' ) );
		$this->assertFalse( Host::is_home_twin( 'cdn.iworks.ie', 'iworks.ie' ) );
	}

	/**
	 * @return void
	 */
	public function test_csp_from_seen_hosts() {
		$html = '<script src="https://cdn.example.com/a.js"></script><img src="https://www.iworks.ie/x.png"><a href="https://evil.example/page">x</a><style>@font-face{src:url("https://fonts.example/x.woff2")}</style>';
		$hosts = Csp::hosts_from_html( $html, 'https://iworks.ie/' );
		$this->assertContains( 'cdn.example.com', $hosts );
		$this->assertContains( 'www.iworks.ie', $hosts );
		$this->assertContains( 'iworks.ie', $hosts );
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
		$this->assertTrue( Ssl::redirect_is_https_twin( 'http://iworks.ie/', 'https://www.iworks.ie/', 'https://iworks.ie/' ) );
		$this->assertTrue( Ssl::redirect_is_https_twin( 'http://www.iworks.ie/', 'https://iworks.ie/', 'https://www.iworks.ie/' ) );
		$this->assertFalse( Ssl::redirect_is_https_twin( 'http://iworks.ie/', 'https://other.example/', 'https://iworks.ie/' ) );
		$this->assertFalse( Ssl::redirect_is_https_twin( 'http://iworks.ie/', 'http://iworks.ie/', 'https://iworks.ie/' ) );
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
		$m    = Ssl::mixed_content( $html, 'https://iworks.ie/' );
		$this->assertSame( 2, $m['count'] );
	}

	/**
	 * Mixed content is not graded on HTTP home URLs.
	 *
	 * @return void
	 */
	public function test_mixed_content_skips_http_home() {
		$m = Ssl::mixed_content( '<script src="http://cdn.example/a.js"></script>', 'http://iworks.ie/' );
		$this->assertSame( 'couldnt_test', $m['grade'] );
		$this->assertArrayNotHasKey( 'count', $m );
	}
}
