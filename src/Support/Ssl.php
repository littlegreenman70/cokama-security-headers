<?php
/**
 * Certificate and mixed-content checks. Couldn't test when OpenSSL is missing.
 *
 * @package IWorksIE\SecurityHeaders
 */

namespace IWorksIE\SecurityHeaders\Support;

/**
 * TLS certificate via stream_socket_client, with a verified handshake first.
 */
final class Ssl {

	/**
	 * Inspect the certificate for a host.
	 *
	 * Connects first with peer verification. If that fails, reconnects without
	 * verification only to read dates and names. The second connection sends no data.
	 *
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
		$trusted = self::handshake( $host, $port, true );
		if ( ! empty( $trusted['ok'] ) && ! empty( $trusted['cert'] ) ) {
			return self::grade_parsed( $host, openssl_x509_parse( $trusted['cert'] ), true );
		}
		$untrusted = self::handshake( $host, $port, false );
		if ( empty( $untrusted['ok'] ) || empty( $untrusted['cert'] ) ) {
			$err = isset( $trusted['error'] ) ? (string) $trusted['error'] : '';
			if ( isset( $untrusted['error'] ) && '' !== (string) $untrusted['error'] ) {
				$err = (string) $untrusted['error'];
			}
			return array(
				'ok'    => false,
				'error' => $err ? $err : __( 'Could not open a TLS connection.', 'iworksie-security-headers' ),
				'grade' => Grader::COULDNT_TEST,
			);
		}
		return self::grade_parsed( $host, openssl_x509_parse( $untrusted['cert'] ), false );
	}

	/**
	 * Open a TLS socket and capture the peer certificate.
	 *
	 * Tests may short-circuit this with the iwiesh_ssl_handshake filter.
	 *
	 * @param string $host   Host.
	 * @param int    $port   Port.
	 * @param bool   $verify Whether to verify the peer against the CA bundle.
	 * @return array{ok:bool,cert:mixed,error:string}
	 */
	public static function handshake( $host, $port, $verify ) {
		$filtered = apply_filters( 'iwiesh_ssl_handshake', null, $host, (int) $port, (bool) $verify );
		if ( is_array( $filtered ) ) {
			return $filtered;
		}
		$ssl = array(
			'capture_peer_cert' => true,
			'SNI_enabled'       => true,
			'peer_name'         => $host,
		);
		if ( $verify ) {
			$ssl['verify_peer']      = true;
			$ssl['verify_peer_name'] = true;
			$bundle                  = ABSPATH . WPINC . '/certificates/ca-bundle.crt';
			if ( is_readable( $bundle ) ) {
				$ssl['cafile'] = $bundle;
			}
		} else {
			// Second connection, used only to read dates and names. Sends no data.
			$ssl['verify_peer']      = false;
			$ssl['verify_peer_name'] = false;
		}
		$context = stream_context_create( array( 'ssl' => $ssl ) );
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
				'cert'  => null,
				'error' => sprintf(
					/* translators: 1: host, 2: error */
					__( 'Could not open a TLS connection to %1$s: %2$s', 'iworksie-security-headers' ),
					$host,
					$errstr ? $errstr : (string) $errno
				),
			);
		}
		$params = stream_context_get_params( $client );
		fclose( $client ); // phpcs:ignore WordPress.WP.AlternativeFunctions.file_system_operations_fclose -- TLS socket, not a filesystem path. Sends no data.
		$cert = isset( $params['options']['ssl']['peer_certificate'] ) ? $params['options']['ssl']['peer_certificate'] : null;
		if ( ! $cert ) {
			return array(
				'ok'    => false,
				'cert'  => null,
				'error' => __( 'The TLS handshake did not return a certificate.', 'iworksie-security-headers' ),
			);
		}
		return array(
			'ok'    => true,
			'cert'  => $cert,
			'error' => '',
		);
	}

	/**
	 * http:// loaded resources on scripts, styles, images, iframes and fonts.
	 *
	 * Link rel values that are not loaded (canonical, alternate, and similar)
	 * are ignored. When the site is not on HTTPS this returns Couldn't test.
	 *
	 * @param string $html     HTML.
	 * @param string $home_url Home URL.
	 * @return array<string,mixed>
	 */
	public static function mixed_content( $html, $home_url = '' ) {
		if ( '' !== $home_url && 0 !== strpos( $home_url, 'https://' ) ) {
			return array(
				'grade'   => Grader::COULDNT_TEST,
				'why'     => __( "Site isn't on HTTPS", 'iworksie-security-headers' ),
				'samples' => array(),
			);
		}
		$samples = array();
		$count   = 0;
		$html    = (string) $html;
		$skip    = array( 'alternate', 'canonical', 'shortlink', 'pingback', 'edituri', 'wlwmanifest', 'profile', 'author', 'next', 'prev' );
		if ( preg_match_all( '/<(script|img|iframe|link|source)\b([^>]*)>/i', $html, $tags, PREG_SET_ORDER ) ) {
			foreach ( $tags as $tag ) {
				$name  = strtolower( $tag[1] );
				$attrs = $tag[2];
				if ( 'link' === $name ) {
					$rel = self::attr( $attrs, 'rel' );
					if ( in_array( strtolower( $rel ), $skip, true ) ) {
						continue;
					}
					if ( '' !== $rel && 0 !== strcasecmp( $rel, 'stylesheet' ) && 0 !== strcasecmp( $rel, 'preload' ) && 0 !== strcasecmp( $rel, 'icon' ) && 0 !== strcasecmp( $rel, 'apple-touch-icon' ) ) {
						continue;
					}
					self::collect_http( self::attr( $attrs, 'href' ), $count, $samples );
					continue;
				}
				self::collect_http( self::attr( $attrs, 'src' ), $count, $samples );
				if ( 'img' === $name ) {
					self::collect_srcset( self::attr( $attrs, 'srcset' ), $count, $samples );
				}
			}
		}
		if ( preg_match_all( '/<style\b[^>]*>(.*?)<\/style>/is', $html, $styles ) ) {
			foreach ( $styles[1] as $css ) {
				if ( preg_match_all( '/url\(\s*[\'"]?(https?:\/\/[^\'")\s]+)/i', (string) $css, $urls ) ) {
					foreach ( $urls[1] as $url ) {
						self::collect_http( $url, $count, $samples );
					}
				}
			}
		}
		$grade = $count > 0 ? Grader::NEEDS_ATTENTION : Grader::GOOD;
		$why   = $count > 0
			? __( 'The home page loads resources over HTTP.', 'iworksie-security-headers' )
			: __( 'No mixed content found on the home page.', 'iworksie-security-headers' );
		return array(
			'grade'   => $grade,
			'why'     => $why,
			'count'   => $count,
			'samples' => $samples,
		);
	}

	/**
	 * Whether an HTTP URL redirects to HTTPS on the same host or its www twin.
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
	 * Grade a parsed certificate, marking untrusted issuers as Needs attention.
	 *
	 * @param string                    $host    Host.
	 * @param array<string,mixed>|false $parsed  openssl_x509_parse result.
	 * @param bool                      $trusted Whether the verified handshake succeeded.
	 * @return array<string,mixed>
	 */
	private static function grade_parsed( $host, $parsed, $trusted ) {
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
		if ( ! $trusted ) {
			$grade = Grader::NEEDS_ATTENTION;
			$why   = __( 'Not trusted by browsers (self-signed or unknown issuer)', 'iworksie-security-headers' );
		} elseif ( $days < 0 ) {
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
			'trusted'    => $trusted,
		);
	}

	/**
	 * Read a quoted HTML attribute.
	 *
	 * @param string $attrs Attribute string.
	 * @param string $name  Attribute name.
	 * @return string
	 */
	private static function attr( $attrs, $name ) {
		if ( preg_match( '/\b' . preg_quote( $name, '/' ) . '\s*=\s*([\'"])(.*?)\1/i', (string) $attrs, $match ) ) {
			return (string) $match[2];
		}
		return '';
	}

	/**
	 * Add an http:// URL to the mixed-content list.
	 *
	 * @param string            $url     URL.
	 * @param int               $count   Count.
	 * @param array<int,string> $samples Samples.
	 * @return void
	 */
	private static function collect_http( $url, &$count, &$samples ) {
		$url = trim( (string) $url );
		if ( 0 !== strpos( $url, 'http://' ) ) {
			return;
		}
		++$count;
		if ( count( $samples ) < 20 ) {
			$samples[] = $url;
		}
	}

	/**
	 * Collect http:// URLs from an img srcset.
	 *
	 * @param string            $srcset  Srcset.
	 * @param int               $count   Count.
	 * @param array<int,string> $samples Samples.
	 * @return void
	 */
	private static function collect_srcset( $srcset, &$count, &$samples ) {
		foreach ( preg_split( '/\s*,\s*/', (string) $srcset ) as $item ) {
			$item = trim( (string) $item );
			if ( '' === $item ) {
				continue;
			}
			$bits = preg_split( '/\s+/', $item );
			if ( is_array( $bits ) && isset( $bits[0] ) ) {
				self::collect_http( $bits[0], $count, $samples );
			}
		}
	}

	/**
	 * Subject CN and SAN DNS names from a parsed certificate.
	 *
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
	 * Whether a host matches a certificate name, including wildcards.
	 *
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
