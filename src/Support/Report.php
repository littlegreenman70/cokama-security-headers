<?php
/**
 * Plain-text report of findings, for copy and paste.
 *
 * @package Cokama\SecurityHeaders
 */

namespace Cokama\SecurityHeaders\Support;

/**
 * Copy-to-clipboard report. Failed fetches are written as Couldn't test, never as a pass.
 */
final class Report {

	/**
	 * Build a plain-text report from Checker::run() output.
	 *
	 * @param array<string,mixed> $check Checker::run() result.
	 * @return string
	 */
	public static function text( $check ) {
		$lines   = array();
		$lines[] = __( 'Cokama Security Headers & SSL report', 'cokama-security-headers' );
		$lines[] = __( 'Home', 'cokama-security-headers' ) . ': ' . ( isset( $check['home_url'] ) ? $check['home_url'] : '' );
		$lines[] = __( 'Site', 'cokama-security-headers' ) . ': ' . ( isset( $check['site_url'] ) ? $check['site_url'] : '' );
		$lines[] = '';
		if ( empty( $check['loopback_ok'] ) ) {
			$lines[] = __( 'Loopback: Couldn\'t test.', 'cokama-security-headers' ) . ' ' . ( isset( $check['loopback_err'] ) ? $check['loopback_err'] : '' );
			$lines[] = '';
		}
		$lines[] = __( 'Headers', 'cokama-security-headers' );
		foreach ( isset( $check['headers'] ) ? $check['headers'] : array() as $row ) {
			$lines[] = '- ' . ( isset( $row['name'] ) ? $row['name'] : '' ) . ': ' . ( isset( $row['grade'] ) ? $row['grade'] : '' ) . ' | seen=' . ( isset( $row['value'] ) ? $row['value'] : '' ) . ' | ' . ( isset( $row['why'] ) ? $row['why'] : '' );
			if ( isset( $row['contexts'] ) && is_array( $row['contexts'] ) ) {
				foreach ( $row['contexts'] as $ctx => $cell ) {
					$lines[] = '    ' . $ctx . ': ' . ( isset( $cell['grade'] ) ? $cell['grade'] : '' ) . ' | ' . ( isset( $cell['why'] ) ? $cell['why'] : '' );
				}
			}
		}
		$lines[] = '';
		$lines[] = __( 'Leaks', 'cokama-security-headers' );
		foreach ( isset( $check['leaks'] ) ? $check['leaks'] : array() as $row ) {
			$lines[] = '- ' . ( isset( $row['name'] ) ? $row['name'] : '' ) . ': ' . ( isset( $row['grade'] ) ? $row['grade'] : '' ) . ' | ' . ( isset( $row['value'] ) ? $row['value'] : '' ) . ' | ' . ( isset( $row['why'] ) ? $row['why'] : '' );
		}
		$lines[] = '';
		$ssl     = isset( $check['ssl'] ) ? $check['ssl'] : array();
		$lines[] = __( 'HTTPS home/site', 'cokama-security-headers' ) . ': ' . ( ! empty( $ssl['home_https'] ) ? __( 'yes', 'cokama-security-headers' ) : __( 'no', 'cokama-security-headers' ) );
		if ( isset( $ssl['cert'] ) && is_array( $ssl['cert'] ) ) {
			$c       = $ssl['cert'];
			$lines[] = __( 'Certificate', 'cokama-security-headers' ) . ': grade=' . ( isset( $c['grade'] ) ? $c['grade'] : '' ) . ' | ' . ( isset( $c['why'] ) ? $c['why'] : '' ) . ' ' . __( 'issuer', 'cokama-security-headers' ) . '=' . ( isset( $c['issuer'] ) ? $c['issuer'] : '' ) . ' days_left=' . ( isset( $c['days_left'] ) ? $c['days_left'] : '' );
			if ( ! empty( $c['error'] ) ) {
				$lines[] = __( 'Certificate error', 'cokama-security-headers' ) . ': ' . $c['error'];
			}
		}
		if ( isset( $ssl['mixed'] ) && is_array( $ssl['mixed'] ) ) {
			$mixed = $ssl['mixed'];
			if ( isset( $mixed['grade'] ) && Grader::COULDNT_TEST === $mixed['grade'] ) {
				$lines[] = __( 'Mixed content', 'cokama-security-headers' ) . ': couldnt_test | ' . ( isset( $mixed['why'] ) ? $mixed['why'] : '' );
			} else {
				$lines[] = __( 'Mixed content count', 'cokama-security-headers' ) . ': ' . ( isset( $mixed['count'] ) ? (int) $mixed['count'] : 0 ) . ' | ' . ( isset( $mixed['why'] ) ? $mixed['why'] : '' );
			}
		}
		$lines[] = '';
		$lines[] = __( 'Would send', 'cokama-security-headers' ) . ':';
		foreach ( isset( $check['would_send'] ) ? $check['would_send'] : array() as $line ) {
			$lines[] = '  ' . $line;
		}
		if ( empty( $check['would_send'] ) ) {
			$lines[] = '  ' . __( '(none. Installing this plugin changes nothing until you switch a header on.)', 'cokama-security-headers' );
		}
		return implode( "\n", $lines );
	}
}
