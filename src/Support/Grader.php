<?php
/**
 * Grade observed header values without talking to the network.
 *
 * @package Cokama\SecurityHeaders
 */

namespace Cokama\SecurityHeaders\Support;

/**
 * Pure grading. Grades are good, needs_attention, missing, and couldnt_test.
 */
final class Grader {

	const GOOD            = 'good';
	const NEEDS_ATTENTION = 'needs_attention';
	const MISSING         = 'missing';
	const COULDNT_TEST    = 'couldnt_test';

	/**
	 * Grade one header value.
	 *
	 * @param string      $id    Catalog id.
	 * @param string|null $value Header value, or null if absent. Empty string is absent.
	 * @param bool        $https Whether the request was HTTPS.
	 * @return array{grade:string,why:string}
	 */
	public static function grade( $id, $value, $https = true ) {
		if ( null === $value ) {
			$value = '';
		}
		$value = trim( (string) $value );
		if ( Catalog::HSTS === $id ) {
			return self::grade_hsts( $value, $https );
		}
		if ( Catalog::CSP === $id || Catalog::CSPRO === $id ) {
			return self::grade_csp( $value );
		}
		if ( Catalog::XCTO === $id ) {
			if ( '' === $value ) {
				return self::result( self::MISSING, __( 'The browser can still guess file types.', 'cokama-security-headers' ) );
			}
			if ( 0 === strcasecmp( $value, 'nosniff' ) ) {
				return self::result( self::GOOD, __( 'nosniff stops MIME sniffing.', 'cokama-security-headers' ) );
			}
			return self::result( self::NEEDS_ATTENTION, __( 'This is not nosniff.', 'cokama-security-headers' ) );
		}
		if ( Catalog::XFO === $id ) {
			return self::grade_xfo( $value );
		}
		if ( Catalog::REFERRER === $id ) {
			return self::grade_referrer( $value );
		}
		if ( Catalog::PERMISSIONS === $id ) {
			if ( '' === $value ) {
				return self::result( self::MISSING, __( 'The browser can still use camera, microphone and location unless you say otherwise.', 'cokama-security-headers' ) );
			}
			return self::result( self::GOOD, __( 'A Permissions-Policy is present.', 'cokama-security-headers' ) );
		}
		if ( Catalog::COOP === $id ) {
			if ( '' === $value ) {
				return self::result( self::MISSING, __( 'The page is not isolated from other windows.', 'cokama-security-headers' ) );
			}
			$lower = strtolower( $value );
			if ( 'same-origin' === $lower || 'same-origin-allow-popups' === $lower ) {
				return self::result( self::GOOD, __( 'Cross-Origin-Opener-Policy isolates the window.', 'cokama-security-headers' ) );
			}
			return self::result( self::NEEDS_ATTENTION, __( 'This COOP value is unusual. Check it.', 'cokama-security-headers' ) );
		}
		return self::result( self::COULDNT_TEST, __( 'This header is not graded.', 'cokama-security-headers' ) );
	}

	/**
	 * Leak flags for Server and X-Powered-By.
	 *
	 * @param string $name  Header name.
	 * @param string $value Value.
	 * @return array{grade:string,why:string}
	 */
	public static function grade_leak( $name, $value ) {
		$value = trim( (string) $value );
		if ( '' === $value ) {
			return self::result( self::GOOD, __( 'The header is not sent.', 'cokama-security-headers' ) );
		}
		if ( preg_match( '/\d/', $value ) ) {
			return self::result( self::NEEDS_ATTENTION, __( 'A version string is visible. That helps attackers pick an exploit.', 'cokama-security-headers' ) );
		}
		return self::result( self::NEEDS_ATTENTION, __( 'The header is present. Hiding it is safer.', 'cokama-security-headers' ) );
	}

	/**
	 * Whether CSP frame-ancestors already covers clickjacking.
	 *
	 * @param string $csp CSP value.
	 * @return bool
	 */
	public static function csp_has_frame_ancestors( $csp ) {
		return (bool) preg_match( '/frame-ancestors\s/i', (string) $csp );
	}

	/**
	 * Grade Strict-Transport-Security.
	 *
	 * @param string $value Value.
	 * @param bool   $https HTTPS.
	 * @return array{grade:string,why:string}
	 */
	private static function grade_hsts( $value, $https ) {
		if ( ! $https ) {
			return self::result( self::COULDNT_TEST, __( 'HSTS only applies on HTTPS. Serve the site over HTTPS first.', 'cokama-security-headers' ) );
		}
		if ( '' === $value ) {
			return self::result( self::MISSING, __( 'Browsers are not told to stick to HTTPS.', 'cokama-security-headers' ) );
		}
		if ( preg_match( '/preload/i', $value ) ) {
			return self::result( self::NEEDS_ATTENTION, __( 'preload is set. Removing it from the HSTS preload list is slow and difficult. This plugin will not add preload.', 'cokama-security-headers' ) );
		}
		$max = 0;
		if ( preg_match( '/max-age\s*=\s*(\d+)/i', $value, $m ) ) {
			$max = (int) $m[1];
		}
		if ( $max < 300 ) {
			return self::result( self::NEEDS_ATTENTION, __( 'max-age is under 300 seconds, so HSTS barely lasts.', 'cokama-security-headers' ) );
		}
		return self::result( self::GOOD, __( 'HSTS is on with a max-age of at least 5 minutes.', 'cokama-security-headers' ) );
	}

	/**
	 * Grade Content-Security-Policy or Report-Only.
	 *
	 * @param string $value Value.
	 * @return array{grade:string,why:string}
	 */
	private static function grade_csp( $value ) {
		if ( '' === $value ) {
			return self::result( self::MISSING, __( 'No Content-Security-Policy is set.', 'cokama-security-headers' ) );
		}
		if ( preg_match( '/unsafe-inline|unsafe-eval/i', $value ) && ! preg_match( '/default-src|script-src|frame-ancestors/i', $value ) ) {
			return self::result( self::NEEDS_ATTENTION, __( 'The policy is present but very loose.', 'cokama-security-headers' ) );
		}
		return self::result( self::GOOD, __( 'A Content-Security-Policy is present.', 'cokama-security-headers' ) );
	}

	/**
	 * Grade X-Frame-Options.
	 *
	 * @param string $value Value.
	 * @return array{grade:string,why:string}
	 */
	private static function grade_xfo( $value ) {
		if ( '' === $value ) {
			return self::result( self::MISSING, __( 'Other sites can put this page in an iframe unless CSP frame-ancestors is set.', 'cokama-security-headers' ) );
		}
		$upper = strtoupper( $value );
		if ( 'SAMEORIGIN' === $upper || 'DENY' === $upper ) {
			return self::result( self::GOOD, __( 'Clickjacking is restricted.', 'cokama-security-headers' ) );
		}
		return self::result( self::NEEDS_ATTENTION, __( 'ALLOW-FROM is obsolete in modern browsers.', 'cokama-security-headers' ) );
	}

	/**
	 * Grade Referrer-Policy.
	 *
	 * @param string $value Value.
	 * @return array{grade:string,why:string}
	 */
	private static function grade_referrer( $value ) {
		if ( '' === $value ) {
			return self::result( self::MISSING, __( 'The full URL may be sent as Referer.', 'cokama-security-headers' ) );
		}
		$good = array(
			'no-referrer',
			'strict-origin',
			'strict-origin-when-cross-origin',
			'same-origin',
			'origin',
			'origin-when-cross-origin',
		);
		if ( in_array( strtolower( $value ), $good, true ) ) {
			return self::result( self::GOOD, __( 'A sensible Referrer-Policy is set.', 'cokama-security-headers' ) );
		}
		if ( 0 === strcasecmp( $value, 'unsafe-url' ) ) {
			return self::result( self::NEEDS_ATTENTION, __( 'unsafe-url sends the full URL everywhere.', 'cokama-security-headers' ) );
		}
		return self::result( self::NEEDS_ATTENTION, __( 'Check this Referrer-Policy value.', 'cokama-security-headers' ) );
	}

	/**
	 * Pack a grade and a reason.
	 *
	 * @param string $grade Grade.
	 * @param string $why   Why.
	 * @return array{grade:string,why:string}
	 */
	private static function result( $grade, $why ) {
		return array(
			'grade' => $grade,
			'why'   => $why,
		);
	}
}
