<?php
/**
 * Certificate inspect: trusted handshake vs self-signed fallback.
 *
 * @package IWorksIE\SecurityHeaders
 */

namespace IWorksIE\SecurityHeaders\Tests\Integration;

use IWorksIE\SecurityHeaders\Support\Grader;
use IWorksIE\SecurityHeaders\Support\Ssl;
use WP_UnitTestCase;

/**
 * @covers \IWorksIE\SecurityHeaders\Support\Ssl::inspect
 */
final class SslInspectTest extends WP_UnitTestCase {

	/**
	 * A self-signed cert resource for openssl_x509_parse, or null if OpenSSL cannot sign.
	 *
	 * @var mixed
	 */
	private $cert = null;

	/**
	 * Build a short-lived self-signed certificate.
	 *
	 * @return void
	 */
	public function setUp(): void {
		parent::setUp();
		if ( ! function_exists( 'openssl_csr_new' ) ) {
			return;
		}
		$dn      = array(
			'countryName' => 'IE',
			'commonName'  => 'www.example.test',
		);
		$privkey = openssl_pkey_new();
		$csr     = openssl_csr_new( $dn, $privkey );
		if ( false === $csr ) {
			return;
		}
		$this->cert = openssl_csr_sign( $csr, null, $privkey, 365 );
	}

	/**
	 * A verified handshake grades Good when the name matches.
	 *
	 * @return void
	 */
	public function test_trusted_path_grades_good() {
		if ( ! $this->cert ) {
			$this->markTestSkipped( 'OpenSSL could not sign a fixture certificate.' );
		}
		$cert = $this->cert;
		add_filter(
			'iwiesh_ssl_handshake',
			static function ( $pre, $host, $port, $verify ) use ( $cert ) {
				if ( $verify ) {
					return array(
						'ok'    => true,
						'cert'  => $cert,
						'error' => '',
					);
				}
				return array(
					'ok'    => false,
					'cert'  => null,
					'error' => 'unused',
				);
			},
			10,
			4
		);
		$result = Ssl::inspect( 'www.example.test' );
		$this->assertSame( Grader::GOOD, $result['grade'] );
		$this->assertTrue( $result['trusted'] );
	}

	/**
	 * A failed verify plus an unverified second connection is Needs attention, not Good.
	 *
	 * @return void
	 */
	public function test_untrusted_path_needs_attention() {
		if ( ! $this->cert ) {
			$this->markTestSkipped( 'OpenSSL could not sign a fixture certificate.' );
		}
		$cert = $this->cert;
		add_filter(
			'iwiesh_ssl_handshake',
			static function ( $pre, $host, $port, $verify ) use ( $cert ) {
				if ( $verify ) {
					return array(
						'ok'    => false,
						'cert'  => null,
						'error' => 'self signed certificate',
					);
				}
				return array(
					'ok'    => true,
					'cert'  => $cert,
					'error' => '',
				);
			},
			10,
			4
		);
		$result = Ssl::inspect( 'www.example.test' );
		$this->assertSame( Grader::NEEDS_ATTENTION, $result['grade'] );
		$this->assertFalse( $result['trusted'] );
		$this->assertStringContainsString( 'Not trusted by browsers', $result['why'] );
	}
}
