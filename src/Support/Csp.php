<?php
/**
 * Build a Report-Only CSP from hosts seen on loaded resources.
 *
 * @package IWorksIE\SecurityHeaders
 */

namespace IWorksIE\SecurityHeaders\Support;

/**
 * CSP helper. Hosts come from scripts, stylesheets, images, iframes, sources and fonts, not from links.
 */
final class Csp {

	/**
	 * Hosts from script src, stylesheet href, img src/srcset, iframe src, source src, and font URLs in stylesheets.
	 *
	 * Anchor hrefs are ignored so a crawled page does not open default-src to every linked domain.
	 *
	 * @param string $html     HTML.
	 * @param string $home_url Home URL for relative links.
	 * @return array<int,string>
	 */
	public static function hosts_from_html( $html, $home_url ) {
		$hosts = array();
		$html  = (string) $html;
		if ( preg_match_all( '/<(script|img|iframe|link|source)\b([^>]*)>/i', $html, $tags, PREG_SET_ORDER ) ) {
			foreach ( $tags as $tag ) {
				$name  = strtolower( $tag[1] );
				$attrs = $tag[2];
				if ( 'link' === $name ) {
					$rel = self::attr( $attrs, 'rel' );
					if ( 0 !== strcasecmp( $rel, 'stylesheet' ) ) {
						continue;
					}
					self::add_host( self::attr( $attrs, 'href' ), $home_url, $hosts );
					continue;
				}
				self::add_host( self::attr( $attrs, 'src' ), $home_url, $hosts );
				if ( 'img' === $name ) {
					self::add_srcset_hosts( self::attr( $attrs, 'srcset' ), $home_url, $hosts );
				}
			}
		}
		if ( preg_match_all( '/<style\b[^>]*>(.*?)<\/style>/is', $html, $styles ) ) {
			foreach ( $styles[1] as $css ) {
				if ( preg_match_all( '/url\(\s*[\'"]?([^\'")\s]+)/i', (string) $css, $urls ) ) {
					foreach ( $urls[1] as $url ) {
						self::add_host( $url, $home_url, $hosts );
					}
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
	 * Collect hosts from an img srcset.
	 *
	 * @param string             $srcset   Srcset.
	 * @param string             $home_url Home URL.
	 * @param array<string,true> $hosts    Host map.
	 * @return void
	 */
	private static function add_srcset_hosts( $srcset, $home_url, &$hosts ) {
		foreach ( preg_split( '/\s*,\s*/', (string) $srcset ) as $item ) {
			$item = trim( (string) $item );
			if ( '' === $item ) {
				continue;
			}
			$bits = preg_split( '/\s+/', $item );
			if ( is_array( $bits ) && isset( $bits[0] ) ) {
				self::add_host( $bits[0], $home_url, $hosts );
			}
		}
	}

	/**
	 * Add the host of a URL to the map.
	 *
	 * @param string             $url      URL.
	 * @param string             $home_url Home.
	 * @param array<string,true> $hosts    Host map.
	 * @return void
	 */
	private static function add_host( $url, $home_url, &$hosts ) {
		$host = self::host_of( $url, $home_url );
		if ( '' !== $host ) {
			$hosts[ $host ] = true;
		}
	}

	/**
	 * Host of a URL, resolving relatives against home.
	 *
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
