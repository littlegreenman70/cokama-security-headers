<?php
/**
 * Fetch the site's own URLs for header checks (SH1). Loopback may fail (L13).
 *
 * @package IWorksIE\SecurityHeaders
 */

namespace IWorksIE\SecurityHeaders\Support;

/**
 * Remote get wrapper.
 */
final class Fetcher {

	/**
	 * @param string $url URL.
	 * @return array{ok:bool,code:int,headers:array<string,string>,body:string,error:string}
	 */
	public static function get( $url ) {
		$response = wp_remote_get(
			$url,
			array(
				'timeout'     => 8,
				'redirection' => 3,
				'sslverify'   => true,
				'user-agent'  => 'iWorks.ie Security Headers/1.0 (+https://iworks.ie/wp-tools/security-headers/)',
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
		$headers = wp_remote_retrieve_headers( $response );
		$flat    = array();
		if ( is_object( $headers ) && method_exists( $headers, 'getAll' ) ) {
			foreach ( $headers->getAll() as $name => $values ) {
				$flat[ strtolower( (string) $name ) ] = is_array( $values ) ? implode( ', ', $values ) : (string) $values;
			}
		} elseif ( is_array( $headers ) ) {
			foreach ( $headers as $name => $value ) {
				$flat[ strtolower( (string) $name ) ] = is_array( $value ) ? implode( ', ', $value ) : (string) $value;
			}
		}
		return array(
			'ok'      => true,
			'code'    => (int) wp_remote_retrieve_response_code( $response ),
			'headers' => $flat,
			'body'    => (string) wp_remote_retrieve_body( $response ),
			'error'   => '',
		);
	}

	/**
	 * One hop, no follow. Used for HTTP→HTTPS redirect checks.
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
				'sslverify'   => false,
				'user-agent'  => 'iWorks.ie Security Headers/1.0 (+https://iworks.ie/wp-tools/security-headers/)',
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
}
