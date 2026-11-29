<?php
/**
 * Plain-text report of findings (SH8).
 *
 * @package IWorksIE\SecurityHeaders
 */

namespace IWorksIE\SecurityHeaders\Support;

/**
 * Copy-to-clipboard report.
 */
final class Report {

	/**
	 * @param array<string,mixed> $check Checker::run() result.
	 * @return string
	 */
	public static function text( $check ) {
		$lines   = array();
		$lines[] = 'iWorks.ie Security Headers & SSL report';
		$lines[] = 'Home: ' . ( isset( $check['home_url'] ) ? $check['home_url'] : '' );
		$lines[] = 'Site: ' . ( isset( $check['site_url'] ) ? $check['site_url'] : '' );
		$lines[] = '';
		if ( empty( $check['loopback_ok'] ) ) {
			$lines[] = 'Loopback: Could not fetch this site. ' . ( isset( $check['loopback_err'] ) ? $check['loopback_err'] : '' );
			$lines[] = '';
		}
		$lines[] = 'Headers';
		foreach ( isset( $check['headers'] ) ? $check['headers'] : array() as $row ) {
			$lines[] = '- ' . ( isset( $row['name'] ) ? $row['name'] : '' ) . ': ' . ( isset( $row['grade'] ) ? $row['grade'] : '' ) . ' | seen=' . ( isset( $row['value'] ) ? $row['value'] : '' ) . ' | ' . ( isset( $row['why'] ) ? $row['why'] : '' );
		}
		$lines[] = '';
		$lines[] = 'Leaks';
		foreach ( isset( $check['leaks'] ) ? $check['leaks'] : array() as $row ) {
			$lines[] = '- ' . ( isset( $row['name'] ) ? $row['name'] : '' ) . ': ' . ( isset( $row['grade'] ) ? $row['grade'] : '' ) . ' | ' . ( isset( $row['value'] ) ? $row['value'] : '' );
		}
		$lines[] = '';
		$ssl     = isset( $check['ssl'] ) ? $check['ssl'] : array();
		$lines[] = 'HTTPS home/site: ' . ( ! empty( $ssl['home_https'] ) ? 'yes' : 'no' );
		if ( isset( $ssl['cert'] ) && is_array( $ssl['cert'] ) ) {
			$c       = $ssl['cert'];
			$lines[] = 'Certificate: grade=' . ( isset( $c['grade'] ) ? $c['grade'] : '' ) . ' issuer=' . ( isset( $c['issuer'] ) ? $c['issuer'] : '' ) . ' days_left=' . ( isset( $c['days_left'] ) ? $c['days_left'] : '' );
			if ( ! empty( $c['error'] ) ) {
				$lines[] = 'Certificate error: ' . $c['error'];
			}
		}
		if ( isset( $ssl['mixed']['count'] ) ) {
			$lines[] = 'Mixed content count: ' . (int) $ssl['mixed']['count'];
		}
		$lines[] = '';
		$lines[] = 'Would send:';
		foreach ( isset( $check['would_send'] ) ? $check['would_send'] : array() as $line ) {
			$lines[] = '  ' . $line;
		}
		if ( empty( $check['would_send'] ) ) {
			$lines[] = '  (none. Installing this plugin changes nothing until you switch a header on.)';
		}
		return implode( "\n", $lines );
	}
}
