<?php
/**
 * Header keys, recommended values, and what could break.
 *
 * @package IWorksIE\SecurityHeaders
 */

namespace IWorksIE\SecurityHeaders\Support;

/**
 * Catalog of headers this plugin can check and send.
 */
final class Catalog {

	const HSTS        = 'strict_transport_security';
	const CSP         = 'content_security_policy';
	const CSPRO       = 'content_security_policy_report_only';
	const XCTO        = 'x_content_type_options';
	const XFO         = 'x_frame_options';
	const REFERRER    = 'referrer_policy';
	const PERMISSIONS = 'permissions_policy';
	const COOP        = 'cross_origin_opener_policy';
	const XPWR        = 'x_powered_by_remove';

	const HSTS_MAX_AGE_CAP = 31536000;
	const HSTS_DEFAULT_AGE = 300;
	const HSTS_WARN_AGE    = 86400;
	const HSTS_FORGET_DAYS = 30;

	/**
	 * Headers that can be sent (not leak flags, not enforced CSP).
	 *
	 * @return array<int,string>
	 */
	public static function sendable_ids() {
		return array(
			self::HSTS,
			self::CSPRO,
			self::XCTO,
			self::XFO,
			self::REFERRER,
			self::PERMISSIONS,
			self::COOP,
		);
	}

	/**
	 * Headers graded on the check screen, including enforced CSP.
	 *
	 * @return array<int,string>
	 */
	public static function checkable_ids() {
		return array(
			self::HSTS,
			self::CSP,
			self::CSPRO,
			self::XCTO,
			self::XFO,
			self::REFERRER,
			self::PERMISSIONS,
			self::COOP,
		);
	}

	/**
	 * HTTP header name for a catalog id.
	 *
	 * @param string $id Catalog id.
	 * @return string
	 */
	public static function http_name( $id ) {
		$map = array(
			self::HSTS        => 'Strict-Transport-Security',
			self::CSP         => 'Content-Security-Policy',
			self::CSPRO       => 'Content-Security-Policy-Report-Only',
			self::XCTO        => 'X-Content-Type-Options',
			self::XFO         => 'X-Frame-Options',
			self::REFERRER    => 'Referrer-Policy',
			self::PERMISSIONS => 'Permissions-Policy',
			self::COOP        => 'Cross-Origin-Opener-Policy',
			self::XPWR        => 'X-Powered-By',
		);
		return isset( $map[ $id ] ) ? $map[ $id ] : $id;
	}

	/**
	 * Recommended starting value when the user switches a header on.
	 *
	 * @param string $id Catalog id.
	 * @return string
	 */
	public static function recommended( $id ) {
		$rec = array(
			self::HSTS        => 'max-age=' . self::HSTS_DEFAULT_AGE,
			self::CSPRO       => "default-src 'self'",
			self::XCTO        => 'nosniff',
			self::XFO         => 'SAMEORIGIN',
			self::REFERRER    => 'strict-origin-when-cross-origin',
			self::PERMISSIONS => 'camera=(), microphone=(), geolocation=()',
			self::COOP        => 'same-origin',
		);
		return isset( $rec[ $id ] ) ? $rec[ $id ] : '';
	}

	/**
	 * Return a translatable label for a catalog id.
	 *
	 * @param string $id Catalog id.
	 * @return string
	 */
	public static function label( $id ) {
		$labels = array(
			self::HSTS        => __( 'HTTP Strict Transport Security (HSTS)', 'iworksie-security-headers' ),
			self::CSP         => __( 'Content-Security-Policy', 'iworksie-security-headers' ),
			self::CSPRO       => __( 'Content-Security-Policy-Report-Only', 'iworksie-security-headers' ),
			self::XCTO        => __( 'X-Content-Type-Options', 'iworksie-security-headers' ),
			self::XFO         => __( 'X-Frame-Options', 'iworksie-security-headers' ),
			self::REFERRER    => __( 'Referrer-Policy', 'iworksie-security-headers' ),
			self::PERMISSIONS => __( 'Permissions-Policy', 'iworksie-security-headers' ),
			self::COOP        => __( 'Cross-Origin-Opener-Policy', 'iworksie-security-headers' ),
			self::XPWR        => __( 'Remove X-Powered-By', 'iworksie-security-headers' ),
		);
		return isset( $labels[ $id ] ) ? $labels[ $id ] : $id;
	}

	/**
	 * Return the risk line shown under a header on the Set screen.
	 *
	 * @param string $id Catalog id.
	 * @return string
	 */
	public static function risk_line( $id ) {
		$lines = array(
			self::HSTS        => __( 'What this does: tells browsers to use HTTPS for a short time. What could break: visitors on HTTP bookmarks wait for the max-age to expire if you turn HTTPS off. Preload is never sent. max-age is capped at one year. Turning the header off cannot undo a value already stored in browsers.', 'iworksie-security-headers' ),
			self::CSP         => __( 'Checked only. This plugin does not send an enforcing Content-Security-Policy, because a first guess can blank the front end. Use Report-Only first.', 'iworksie-security-headers' ),
			self::CSPRO       => __( 'What this does: reports CSP problems without blocking anything. What could break: nothing on the page; only extra reports in the browser console.', 'iworksie-security-headers' ),
			self::XCTO        => __( 'What this does: stops the browser guessing file types. What could break: a rare old script that relied on MIME sniffing.', 'iworksie-security-headers' ),
			self::XFO         => __( 'What this does: stops other sites putting yours in an iframe. What could break: a page you intend to embed on another domain.', 'iworksie-security-headers' ),
			self::REFERRER    => __( 'What this does: limits the URL sent as Referer. What could break: analytics that need the full referring path.', 'iworksie-security-headers' ),
			self::PERMISSIONS => __( 'What this does: turns camera, microphone and geolocation off unless a page asks. What could break: a feature that needs those APIs.', 'iworksie-security-headers' ),
			self::COOP        => __( 'What this does: isolates the browsing context. What could break: pop-ups that talk to the opener window.', 'iworksie-security-headers' ),
			self::XPWR        => __( 'What this does: hides the PHP version from X-Powered-By where PHP allows it. Off by default.', 'iworksie-security-headers' ),
		);
		return isset( $lines[ $id ] ) ? $lines[ $id ] : '';
	}

	/**
	 * Allowed Referrer-Policy tokens.
	 *
	 * @return array<int,string>
	 */
	public static function allowed_referrer_policies() {
		return array(
			'no-referrer',
			'no-referrer-when-downgrade',
			'origin',
			'origin-when-cross-origin',
			'same-origin',
			'strict-origin',
			'strict-origin-when-cross-origin',
			'unsafe-url',
		);
	}

	/**
	 * Allowed Cross-Origin-Opener-Policy tokens.
	 *
	 * @return array<int,string>
	 */
	public static function allowed_coop_values() {
		return array(
			'same-origin',
			'same-origin-allow-popups',
			'unsafe-none',
		);
	}

	/**
	 * Human list of allowed values for a sendable header, or empty if free text.
	 *
	 * @param string $id Catalog id.
	 * @return string
	 */
	public static function allowed_help( $id ) {
		if ( self::XFO === $id ) {
			return 'DENY, SAMEORIGIN';
		}
		if ( self::XCTO === $id ) {
			return 'nosniff';
		}
		if ( self::REFERRER === $id ) {
			return implode( ', ', self::allowed_referrer_policies() );
		}
		if ( self::COOP === $id ) {
			return implode( ', ', self::allowed_coop_values() );
		}
		if ( self::PERMISSIONS === $id ) {
			return __( 'items of the form feature=(...) separated by commas, for example camera=(), microphone=()', 'iworksie-security-headers' );
		}
		return '';
	}
}
