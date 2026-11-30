<?php
/**
 * Run the header and SSL checks against this site's own URLs.
 *
 * @package IWorksIE\SecurityHeaders
 */

namespace IWorksIE\SecurityHeaders\Support;

/**
 * Check orchestrator. A failed fetch never grades as Good or Missing.
 */
final class Checker {

	/**
	 * Run every check and return a structure the admin screen can render.
	 *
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
			'leaks'        => array(),
			'ssl'          => array(),
			'would_send'   => Settings::preview_lines(),
		);

		$targets = array(
			'home'  => $home,
			'login' => wp_login_url(),
			'admin' => admin_url(),
		);
		foreach ( $targets as $key => $url ) {
			$got                    = Fetcher::get( $url, 'admin' === $key ? 0 : 3 );
			$got                    = self::mark_admin_login_redirect( $key, $got );
			$out['fetched'][ $key ] = $got;
			if ( ! $got['ok'] ) {
				$out['loopback_ok'] = false;
				if ( '' === $out['loopback_err'] ) {
					$out['loopback_err'] = isset( $got['error'] ) ? (string) $got['error'] : '';
				}
			}
		}

		$https = 0 === strpos( $home, 'https://' );
		foreach ( Catalog::checkable_ids() as $id ) {
			$out['headers'][ $id ] = self::grade_header_row( $id, $out['fetched'], $https );
		}

		$home_failed = empty( $out['fetched']['home']['ok'] );
		$home_err    = self::fetch_error_text( isset( $out['fetched']['home'] ) ? $out['fetched']['home'] : array() );
		foreach ( array( 'x-powered-by', 'server' ) as $leak ) {
			if ( $home_failed ) {
				$out['leaks'][ $leak ] = self::couldnt_test_row( $leak, $home_err );
				continue;
			}
			$home_headers          = isset( $out['fetched']['home']['headers'] ) ? $out['fetched']['home']['headers'] : array();
			$val                   = isset( $home_headers[ $leak ] ) ? $home_headers[ $leak ] : '';
			$g                     = Grader::grade_leak( $leak, $val );
			$g['value']            = $val;
			$g['name']             = $leak;
			$out['leaks'][ $leak ] = $g;
		}

		$out['ssl'] = self::ssl_block( $home, $out['fetched'] );
		return $out;
	}

	/**
	 * If admin redirected to wp-login.php, never grade it.
	 *
	 * @param string              $key Target key.
	 * @param array<string,mixed> $got Fetch result.
	 * @return array<string,mixed>
	 */
	private static function mark_admin_login_redirect( $key, $got ) {
		if ( 'admin' !== $key || empty( $got['ok'] ) ) {
			return $got;
		}
		$code = isset( $got['code'] ) ? (int) $got['code'] : 0;
		if ( $code < 300 || $code >= 400 ) {
			return $got;
		}
		$loc = '';
		if ( isset( $got['headers']['location'] ) ) {
			$loc = (string) $got['headers']['location'];
		}
		if ( false === strpos( strtolower( $loc ), 'wp-login.php' ) ) {
			return $got;
		}
		$got['ok']                 = false;
		$got['redirects_to_login'] = true;
		$got['headers']            = array();
		$got['body']               = '';
		$got['error']              = __( 'Redirects to login (not tested)', 'iworksie-security-headers' );
		return $got;
	}

	/**
	 * Grade one header across home, login and admin.
	 *
	 * @param string                            $id      Catalog id.
	 * @param array<string,array<string,mixed>> $fetched Fetch map.
	 * @param bool                              $https   Home is HTTPS.
	 * @return array<string,mixed>
	 */
	private static function grade_header_row( $id, $fetched, $https ) {
		$http = strtolower( Catalog::http_name( $id ) );
		$row  = array(
			'id'       => $id,
			'name'     => Catalog::http_name( $id ),
			'grade'    => Grader::COULDNT_TEST,
			'why'      => '',
			'value'    => '',
			'contexts' => array(),
		);
		foreach ( array( 'home', 'login', 'admin' ) as $ctx ) {
			$got = isset( $fetched[ $ctx ] ) ? $fetched[ $ctx ] : array();
			if ( empty( $got['ok'] ) ) {
				$err                     = self::fetch_error_text( $got );
				$row['contexts'][ $ctx ] = array(
					'grade' => Grader::COULDNT_TEST,
					'value' => '',
					'why'   => $err,
				);
				continue;
			}
			$headers = isset( $got['headers'] ) ? $got['headers'] : array();
			$val     = isset( $headers[ $http ] ) ? (string) $headers[ $http ] : '';
			$g       = Grader::grade( $id, $val, $https );
			if ( Catalog::XFO === $id && '' === $val ) {
				$csp = isset( $headers['content-security-policy'] ) ? $headers['content-security-policy'] : '';
				if ( Grader::csp_has_frame_ancestors( $csp ) ) {
					$g['grade'] = Grader::GOOD;
					$g['why']   = __( 'X-Frame-Options is missing, but CSP frame-ancestors covers clickjacking.', 'iworksie-security-headers' );
				}
			}
			$row['contexts'][ $ctx ] = array(
				'grade' => $g['grade'],
				'value' => $val,
				'why'   => $g['why'],
			);
		}
		$home_ctx     = isset( $row['contexts']['home'] ) ? $row['contexts']['home'] : array();
		$row['grade'] = isset( $home_ctx['grade'] ) ? $home_ctx['grade'] : Grader::COULDNT_TEST;
		$row['why']   = isset( $home_ctx['why'] ) ? $home_ctx['why'] : '';
		$row['value'] = isset( $home_ctx['value'] ) ? $home_ctx['value'] : '';
		return $row;
	}

	/**
	 * Build the SSL block. Mixed content is Couldn't test when home fetch failed.
	 *
	 * @param string                            $home    Home URL.
	 * @param array<string,array<string,mixed>> $fetched Fetch map.
	 * @return array<string,mixed>
	 */
	private static function ssl_block( $home, $fetched ) {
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
		$cert     = $host ? Ssl::inspect( $host ) : array(
			'ok'    => false,
			'error' => __( 'The site host could not be read.', 'iworksie-security-headers' ),
			'grade' => Grader::COULDNT_TEST,
		);
		$home_got = isset( $fetched['home'] ) ? $fetched['home'] : array();
		if ( empty( $home_got['ok'] ) ) {
			$mixed = array(
				'grade'   => Grader::COULDNT_TEST,
				'why'     => self::fetch_error_text( $home_got ),
				'samples' => array(),
			);
		} else {
			$body  = isset( $home_got['body'] ) ? (string) $home_got['body'] : '';
			$mixed = Ssl::mixed_content( $body, $home );
		}
		return array(
			'home_https' => $https,
			'redirects'  => $redir,
			'cert'       => $cert,
			'mixed'      => $mixed,
		);
	}

	/**
	 * A leak or mixed-content stand-in when the fetch failed.
	 *
	 * @param string $name Header name.
	 * @param string $err  Error text.
	 * @return array<string,mixed>
	 */
	private static function couldnt_test_row( $name, $err ) {
		return array(
			'name'  => $name,
			'value' => '',
			'grade' => Grader::COULDNT_TEST,
			'why'   => $err,
		);
	}

	/**
	 * Plain-English fetch failure plus the raw error.
	 *
	 * @param array<string,mixed> $got Fetch result.
	 * @return string
	 */
	private static function fetch_error_text( $got ) {
		if ( ! empty( $got['redirects_to_login'] ) ) {
			return __( 'Redirects to login (not tested)', 'iworksie-security-headers' );
		}
		$raw = isset( $got['error'] ) ? trim( (string) $got['error'] ) : '';
		if ( '' === $raw ) {
			return __( "Couldn't test this URL. WordPress could not fetch it.", 'iworksie-security-headers' );
		}
		return sprintf(
			/* translators: %s: raw HTTP error */
			__( "Couldn't test this URL. WordPress could not fetch it (%s).", 'iworksie-security-headers' ),
			$raw
		);
	}
}
