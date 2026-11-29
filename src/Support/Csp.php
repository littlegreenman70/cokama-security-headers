<?php
/**
 * Build a Report-Only CSP from hosts seen on the home page (SH3).
 *
 * @package IWorksIE\SecurityHeaders
 */

namespace IWorksIE\SecurityHeaders\Support;

/**
 * CSP helper.
 */
final class Csp {

	/**
	 * Hosts from src/href of script, style, img, iframe, link, font.
	 *
	 * @param string $html     HTML.
	 * @param string $home_url Home URL for relative links.
	 * @return array<int,string>
	 */
	public static function hosts_from_html( $html, $home_url ) {
		$hosts = array();
		$html  = (string) $html;
		if ( preg_match_all( '/\s(?:src|href)\s*=\s*([\'"])(.*?)\1/i', $html, $m ) ) {
			foreach ( $m[2] as $url ) {
				$host = self::host_of( $url, $home_url );
				if ( '' !== $host ) {
					$hosts[ $host ] = true;
				}
			}
		}
		$home = parse_url( (string) $home_url ); // phpcs:ignore WordPress.WP.AlternativeFunctions.parse_url_parse_url -- unit-tested without WordPress loaded.
		if ( is_array( $home ) && ! empty( $home['host'] ) ) {
			$hosts[ strtolower( (string) $home['host'] ) ] = true;
		}
		$out = array_keys( $hosts );
		sort( $out );
		return $out;
	}

	/**
	 * Report-Only policy covering seen hosts plus 'self'.
	 *
	 * @param array<int,string> $hosts Hosts.
	 * @return string
	 */
	public static function report_only_policy( $hosts ) {
		$parts = array( "'self'" );
		foreach ( $hosts as $host ) {
			$host = strtolower( trim( (string) $host ) );
			if ( '' === $host || 'self' === $host ) {
				continue;
			}
			if ( preg_match( '/[^a-z0-9.\-]/', $host ) ) {
				continue;
			}
			$parts[] = 'https://' . $host;
		}
		$parts = array_values( array_unique( $parts ) );
		$src   = implode( ' ', $parts );
		return "default-src {$src}; frame-ancestors 'self'";
	}

	/**
	 * @param string $url      URL.
	 * @param string $home_url Home.
	 * @return string
	 */
	private static function host_of( $url, $home_url ) {
		$url = trim( (string) $url );
		if ( '' === $url || 0 === strpos( $url, 'data:' ) || 0 === strpos( $url, 'blob:' ) || 0 === strpos( $url, '#' ) ) {
			return '';
		}
		if ( 0 === strpos( $url, '//' ) ) {
			$url = 'https:' . $url;
		}
		$parts = parse_url( $url ); // phpcs:ignore WordPress.WP.AlternativeFunctions.parse_url_parse_url -- unit-tested without WordPress loaded.
		if ( is_array( $parts ) && ! empty( $parts['host'] ) ) {
			return strtolower( (string) $parts['host'] );
		}
		$home = parse_url( (string) $home_url ); // phpcs:ignore WordPress.WP.AlternativeFunctions.parse_url_parse_url -- unit-tested without WordPress loaded.
		return is_array( $home ) && ! empty( $home['host'] ) ? strtolower( (string) $home['host'] ) : '';
	}
}
