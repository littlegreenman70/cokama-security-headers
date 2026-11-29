<?php
/**
 * Run the header and SSL checks (SH1, SH2).
 *
 * @package IWorksIE\SecurityHeaders
 */

namespace IWorksIE\SecurityHeaders\Support;

/**
 * Check orchestrator.
 */
final class Checker {

	/**
	 * @return array<string,mixed>
	 */
	public static function run() {
		$home = home_url( '/' );
		$out  = array(
			'home_url'     => $home,
			'site_url'     => site_url( '/' ),
			'fetched'      => array(),
			'loopback_ok'  => true,
			'loopback_err' => '',
			'headers'      => array(),
			'ssl'          => array(),
			'would_send'   => Settings::preview_lines(),
		);

		$targets = array(
			'home'  => $home,
			'login' => wp_login_url(),
			'admin' => admin_url(),
		);
		foreach ( $targets as $key => $url ) {
			$got                    = Fetcher::get( $url );
			$out['fetched'][ $key ] = $got;
			if ( ! $got['ok'] ) {
				$out['loopback_ok']  = false;
				$out['loopback_err'] = $got['error'];
			}
		}

		$home_headers = isset( $out['fetched']['home']['headers'] ) ? $out['fetched']['home']['headers'] : array();
		$https        = 0 === strpos( $home, 'https://' );
		foreach ( Catalog::sendable_ids() as $id ) {
			$http          = strtolower( Catalog::http_name( $id ) );
			$val           = isset( $home_headers[ $http ] ) ? $home_headers[ $http ] : '';
			$g             = Grader::grade( $id, $val, $https );
			$g['value']    = $val;
			$g['id']       = $id;
			$g['name']     = Catalog::http_name( $id );
			$g['contexts'] = array();
			foreach ( array( 'home', 'login', 'admin' ) as $ctx ) {
				$h                     = isset( $out['fetched'][ $ctx ]['headers'][ $http ] ) ? $out['fetched'][ $ctx ]['headers'][ $http ] : '';
				$g['contexts'][ $ctx ] = $h;
			}
			if ( Catalog::XFO === $id ) {
				$csp = isset( $home_headers['content-security-policy'] ) ? $home_headers['content-security-policy'] : '';
				if ( '' === $val && Grader::csp_has_frame_ancestors( $csp ) ) {
					$g['grade'] = Grader::GOOD;
					$g['why']   = __( 'X-Frame-Options is missing, but CSP frame-ancestors covers clickjacking.', 'iworksie-security-headers' );
				}
			}
			$out['headers'][ $id ] = $g;
		}

		foreach ( array( 'x-powered-by', 'server' ) as $leak ) {
			$val                   = isset( $home_headers[ $leak ] ) ? $home_headers[ $leak ] : '';
			$g                     = Grader::grade_leak( $leak, $val );
			$g['value']            = $val;
			$g['name']             = $leak;
			$out['leaks'][ $leak ] = $g;
		}

		$out['ssl'] = self::ssl_block( $home, isset( $out['fetched']['home']['body'] ) ? $out['fetched']['home']['body'] : '' );
		return $out;
	}

	/**
	 * @param string $home Home URL.
	 * @param string $html Home HTML.
	 * @return array<string,mixed>
	 */
	private static function ssl_block( $home, $html ) {
		$site   = site_url( '/' );
		$https  = ( 0 === strpos( $home, 'https://' ) && 0 === strpos( $site, 'https://' ) );
		$host_p = wp_parse_url( $home );
		$host   = is_array( $host_p ) && ! empty( $host_p['host'] ) ? (string) $host_p['host'] : '';
		$twins  = Host::twins( $host );
		$http_a = 'http://' . $twins[0] . '/';
		$http_b = 'http://' . $twins[1] . '/';
		$redir  = array();
		foreach ( array( $http_a, $http_b ) as $url ) {
			$got     = Fetcher::head_no_follow( $url );
			$ok      = $got['ok'] && Ssl::redirect_is_https_twin( $url, $got['location'], $home );
			$redir[] = array(
				'url'      => $url,
				'ok'       => $ok,
				'code'     => $got['code'],
				'location' => $got['location'],
				'error'    => $got['error'],
				'grade'    => $got['ok'] ? ( $ok ? Grader::GOOD : Grader::NEEDS_ATTENTION ) : Grader::COULDNT_TEST,
			);
		}
		$cert  = $host ? Ssl::inspect( $host ) : array(
			'ok'    => false,
			'error' => __( 'The site host could not be read.', 'iworksie-security-headers' ),
			'grade' => Grader::COULDNT_TEST,
		);
		$mixed = Ssl::mixed_content( $html );
		return array(
			'home_https' => $https,
			'redirects'  => $redir,
			'cert'       => $cert,
			'mixed'      => $mixed,
		);
	}
}
