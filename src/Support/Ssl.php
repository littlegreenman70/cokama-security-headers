<?php
/**
 * Certificate and mixed-content checks (SH2). Couldn't test when OpenSSL is missing (L13).
 *
 * @package IWorksIE\SecurityHeaders
 */

namespace IWorksIE\SecurityHeaders\Support;

/**
 * TLS certificate via stream_socket_client.
 */
final class Ssl {

	/**
	 * @param string $host Host.
	 * @param int    $port Port.
	 * @return array<string,mixed>
	 */
	public static function inspect( $host, $port = 443 ) {
		if ( ! function_exists( 'stream_socket_client' ) || ! function_exists( 'openssl_x509_parse' ) ) {
			return array(
				'ok'    => false,
				'error' => __( 'OpenSSL is not available, so the certificate could not be tested.', 'iworksie-security-headers' ),
				'grade' => Grader::COULDNT_TEST,
			);
		}
		$context = stream_context_create(
			array(
				'ssl' => array(
					'capture_peer_cert' => true,
					'verify_peer'       => false,
					'verify_peer_name'  => false,
					'SNI_enabled'       => true,
					'peer_name'         => $host,
				),
			)
		);
		$errno   = 0;
		$errstr  = '';
		$client  = @stream_socket_client( // phpcs:ignore WordPress.PHP.NoSilencedErrors.Discouraged -- connection failure is the result.
			'ssl://' . $host . ':' . (int) $port,
			$errno,
			$errstr,
			8,
			STREAM_CLIENT_CONNECT,
			$context
		);
		if ( ! $client ) {
			return array(
				'ok'    => false,
				'error' => sprintf(
					/* translators: 1: host, 2: error */
					__( 'Could not open a TLS connection to %1$s: %2$s', 'iworksie-security-headers' ),
					$host,
					$errstr ? $errstr : (string) $errno
				),
				'grade' => Grader::COULDNT_TEST,
			);
		}
		$params = stream_context_get_params( $client );
		fclose( $client ); // phpcs:ignore WordPress.WP.AlternativeFunctions.file_system_operations_fclose -- TLS socket, not a filesystem path.
		$cert = isset( $params['options']['ssl']['peer_certificate'] ) ? $params['options']['ssl']['peer_certificate'] : null;
		if ( ! $cert ) {
			return array(
				'ok'    => false,
				'error' => __( 'The TLS handshake did not return a certificate.', 'iworksie-security-headers' ),
				'grade' => Grader::COULDNT_TEST,
			);
		}
		$parsed = openssl_x509_parse( $cert );
		if ( ! is_array( $parsed ) ) {
			return array(
				'ok'    => false,
				'error' => __( 'The certificate could not be parsed.', 'iworksie-security-headers' ),
				'grade' => Grader::COULDNT_TEST,
			);
		}
		$valid_from = isset( $parsed['validFrom_time_t'] ) ? (int) $parsed['validFrom_time_t'] : 0;
		$valid_to   = isset( $parsed['validTo_time_t'] ) ? (int) $parsed['validTo_time_t'] : 0;
		$day_secs   = defined( 'DAY_IN_SECONDS' ) ? DAY_IN_SECONDS : 86400;
		$days       = $valid_to ? (int) floor( ( $valid_to - time() ) / $day_secs ) : 0;
		$issuer     = '';
		if ( isset( $parsed['issuer']['CN'] ) ) {
			$issuer = (string) $parsed['issuer']['CN'];
		} elseif ( isset( $parsed['issuer']['O'] ) ) {
			$issuer = (string) $parsed['issuer']['O'];
		}
		$names   = self::names( $parsed );
		$twins   = Host::twins( $host );
		$matches = false;
		foreach ( $twins as $candidate ) {
			if ( self::name_matches( $candidate, $names ) ) {
				$matches = true;
				break;
			}
		}
		$grade = Grader::GOOD;
		$why   = __( 'The certificate is valid for this host and its www twin.', 'iworksie-security-headers' );
		if ( $days < 0 ) {
			$grade = Grader::NEEDS_ATTENTION;
			$why   = __( 'The certificate has expired.', 'iworksie-security-headers' );
		} elseif ( $days < 21 ) {
			$grade = Grader::NEEDS_ATTENTION;
			$why   = __( 'The certificate expires in under three weeks.', 'iworksie-security-headers' );
		} elseif ( ! $matches ) {
			$grade = Grader::NEEDS_ATTENTION;
			$why   = __( 'The certificate does not list this host and its www twin.', 'iworksie-security-headers' );
		}
		return array(
			'ok'         => true,
			'error'      => '',
			'grade'      => $grade,
			'why'        => $why,
			'issuer'     => $issuer,
			'valid_from' => $valid_from,
			'valid_to'   => $valid_to,
			'days_left'  => $days,
			'names'      => $names,
			'matches'    => $matches,
		);
	}

	/**
	 * http:// src/href on scripts, styles, images, iframes (SH2).
	 *
	 * @param string $html HTML.
	 * @return array{count:int,samples:array<int,string>}
	 */
	public static function mixed_content( $html ) {
		$samples = array();
		$count   = 0;
		if ( preg_match_all( '/<(?:script|img|iframe|link|source)\b[^>]*(?:src|href)\s*=\s*([\'"])(http:\/\/.*?)\1/i', (string) $html, $m ) ) {
			foreach ( $m[2] as $url ) {
				++$count;
				if ( count( $samples ) < 20 ) {
					$samples[] = $url;
				}
			}
		}
		return array(
			'count'   => $count,
			'samples' => $samples,
		);
	}

	/**
	 * Whether an HTTP URL redirects to HTTPS on the same host or its www twin (L6).
	 *
	 * @param string $from     Request URL.
	 * @param string $location Location header.
	 * @param string $home     Home URL.
	 * @return bool
	 */
	public static function redirect_is_https_twin( $from, $location, $home ) {
		$loc = trim( (string) $location );
		if ( '' === $loc ) {
			return false;
		}
		if ( 0 === strpos( $loc, '/' ) ) {
			$from_parts = parse_url( (string) $from ); // phpcs:ignore WordPress.WP.AlternativeFunctions.parse_url_parse_url -- unit-tested without WordPress loaded.
			$scheme     = 'https';
			$host       = is_array( $from_parts ) && ! empty( $from_parts['host'] ) ? $from_parts['host'] : '';
			$loc        = $scheme . '://' . $host . $loc;
		}
		$lp = parse_url( $loc ); // phpcs:ignore WordPress.WP.AlternativeFunctions.parse_url_parse_url -- unit-tested without WordPress loaded.
		$hp = parse_url( (string) $home ); // phpcs:ignore WordPress.WP.AlternativeFunctions.parse_url_parse_url -- unit-tested without WordPress loaded.
		if ( ! is_array( $lp ) || ! is_array( $hp ) || empty( $lp['scheme'] ) || empty( $lp['host'] ) || empty( $hp['host'] ) ) {
			return false;
		}
		if ( 'https' !== strtolower( (string) $lp['scheme'] ) ) {
			return false;
		}
		return Host::is_home_twin( (string) $lp['host'], (string) $hp['host'] );
	}

	/**
	 * @param array<string,mixed> $parsed Parsed cert.
	 * @return array<int,string>
	 */
	private static function names( $parsed ) {
		$names = array();
		if ( isset( $parsed['subject']['CN'] ) ) {
			$names[] = strtolower( (string) $parsed['subject']['CN'] );
		}
		if ( isset( $parsed['extensions']['subjectAltName'] ) ) {
			foreach ( explode( ',', (string) $parsed['extensions']['subjectAltName'] ) as $piece ) {
				$piece = trim( $piece );
				if ( 0 === strpos( $piece, 'DNS:' ) ) {
					$names[] = strtolower( substr( $piece, 4 ) );
				}
			}
		}
		return array_values( array_unique( $names ) );
	}

	/**
	 * @param string            $host  Host.
	 * @param array<int,string> $names Names.
	 * @return bool
	 */
	private static function name_matches( $host, $names ) {
		$host = strtolower( (string) $host );
		foreach ( $names as $name ) {
			if ( $host === $name ) {
				return true;
			}
			if ( 0 === strpos( $name, '*.' ) ) {
				$suffix = substr( $name, 1 );
				if ( substr( $host, -strlen( $suffix ) ) === $suffix && substr_count( $host, '.' ) === substr_count( $name, '.' ) ) {
					return true;
				}
			}
		}
		return false;
	}
}
