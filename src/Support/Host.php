<?php
/**
 * Same-site host matching, including the www twin (L6).
 *
 * @package IWorksIE\SecurityHeaders
 */

namespace IWorksIE\SecurityHeaders\Support;

/**
 * URL / host helpers that do not call WordPress.
 */
final class Host {

	/**
	 * Bare host and www twin for a hostname.
	 *
	 * @param string $host Hostname.
	 * @return array{0:string,1:string} Bare, www.
	 */
	public static function twins( $host ) {
		$host = strtolower( (string) $host );
		$host = (string) preg_replace( '/:\d+$/', '', $host );
		$bare = (string) preg_replace( '/^www\./', '', $host );
		return array( $bare, 'www.' . $bare );
	}

	/**
	 * Whether $host is the site host or its www twin.
	 *
	 * Other subdomains are treated as external.
	 *
	 * @param string $host      Candidate host.
	 * @param string $home_host Site home host.
	 * @return bool
	 */
	public static function is_home_twin( $host, $home_host ) {
		$host      = strtolower( (string) $host );
		$home_host = strtolower( (string) $home_host );
		$host      = (string) preg_replace( '/:\d+$/', '', $host );
		$home_host = (string) preg_replace( '/:\d+$/', '', $home_host );
		return in_array( $host, self::twins( $home_host ), true );
	}

	/**
	 * Rewrite a URL onto the real home host when it is the www twin.
	 *
	 * @param string $url       URL.
	 * @param string $home_url  Site home URL.
	 * @return string
	 */
	public static function normalise_to_home_host( $url, $home_url ) {
		$parts = parse_url( (string) $url ); // phpcs:ignore WordPress.WP.AlternativeFunctions.parse_url_parse_url -- unit-tested without WordPress loaded.
		$home  = parse_url( (string) $home_url ); // phpcs:ignore WordPress.WP.AlternativeFunctions.parse_url_parse_url -- unit-tested without WordPress loaded.
		if ( ! is_array( $parts ) || ! is_array( $home ) || empty( $parts['host'] ) || empty( $home['host'] ) ) {
			return (string) $url;
		}
		if ( ! self::is_home_twin( (string) $parts['host'], (string) $home['host'] ) ) {
			return (string) $url;
		}
		$parts['host'] = $home['host'];
		$scheme        = isset( $parts['scheme'] ) ? $parts['scheme'] . '://' : ( isset( $home['scheme'] ) ? $home['scheme'] . '://' : 'https://' );
		$path          = isset( $parts['path'] ) ? $parts['path'] : '/';
		$query         = isset( $parts['query'] ) ? '?' . $parts['query'] : '';
		return $scheme . $parts['host'] . $path . $query;
	}
}
