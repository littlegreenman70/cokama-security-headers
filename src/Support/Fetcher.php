<?php
/**
 * Fetch the site's own URLs for header checks. Loopback may fail.
 *
 * @package IWorksIE\SecurityHeaders
 */

namespace IWorksIE\SecurityHeaders\Support;

/**
 * Remote get wrapper with TLS verification on.
 */
final class Fetcher {

	/**
	 * GET a URL on this site. sslverify stays true.
	 *
	 * @param string $url         URL.
	 * @param int    $redirection Redirects to follow.
	 * @return array{ok:bool,code:int,headers:array<string,string>,body:string,error:string}
	 */
	public static function get( $url, $redirection = 3 ) {
		$response = wp_remote_get(
			$url,
			array(
				'timeout'     => 8,
				'redirection' => max( 0, (int) $redirection ),
				'sslverify'   => true,
				'user-agent'  => 'iWorks.ie Security Headers (+https://iworks.ie/wp-tools/security-headers/)',
			)
		);
		if ( is_wp_error( $response ) ) {
			return array(
				'ok'      => false,
				'code'    => 0,
				'headers' => array(),
				'body'    => '',
				'error'   => $response->get_error_message(),
			);
		}
		return array(
			'ok'      => true,
			'code'    => (int) wp_remote_retrieve_response_code( $response ),
			'headers' => self::flatten_headers( wp_remote_retrieve_headers( $response ) ),
			'body'    => (string) wp_remote_retrieve_body( $response ),
			'error'   => '',
		);
	}

	/**
	 * One hop, no follow. Used for HTTP to HTTPS redirect checks.
	 *
	 * @param string $url URL.
	 * @return array{ok:bool,code:int,location:string,error:string}
	 */
	public static function head_no_follow( $url ) {
		$response = wp_remote_get(
			$url,
			array(
				'timeout'     => 8,
				'redirection' => 0,
				'sslverify'   => true,
				'user-agent'  => 'iWorks.ie Security Headers (+https://iworks.ie/wp-tools/security-headers/)',
			)
		);
		if ( is_wp_error( $response ) ) {
			return array(
				'ok'       => false,
				'code'     => 0,
				'location' => '',
				'error'    => $response->get_error_message(),
			);
		}
		return array(
			'ok'       => true,
			'code'     => (int) wp_remote_retrieve_response_code( $response ),
			'location' => (string) wp_remote_retrieve_header( $response, 'location' ),
			'error'    => '',
		);
	}

	/**
	 * Flatten a WP header collection into a lowercase name map.
	 *
	 * @param mixed $headers Header bag.
	 * @return array<string,string>
	 */
	private static function flatten_headers( $headers ) {
		$flat = array();
		if ( is_object( $headers ) && method_exists( $headers, 'getAll' ) ) {
			foreach ( $headers->getAll() as $name => $values ) {
				$flat[ strtolower( (string) $name ) ] = is_array( $values ) ? implode( ', ', $values ) : (string) $values;
			}
			return $flat;
		}
		if ( is_array( $headers ) ) {
			foreach ( $headers as $name => $value ) {
				$flat[ strtolower( (string) $name ) ] = is_array( $value ) ? implode( ', ', $value ) : (string) $value;
			}
		}
		return $flat;
	}
}
