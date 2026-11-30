<?php
/**
 * Plain-text report of findings, for copy and paste.
 *
 * @package IWorksIE\SecurityHeaders
 */

namespace IWorksIE\SecurityHeaders\Support;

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
		$lines[] = 'iWorks.ie Security Headers & SSL report';
		$lines[] = 'Home: ' . ( isset( $check['home_url'] ) ? $check['home_url'] : '' );
		$lines[] = 'Site: ' . ( isset( $check['site_url'] ) ? $check['site_url'] : '' );
		$lines[] = '';
		if ( empty( $check['loopback_ok'] ) ) {
			$lines[] = 'Loopback: Couldn\'t test. ' . ( isset( $check['loopback_err'] ) ? $check['loopback_err'] : '' );
			$lines[] = '';
		}
		$lines[] = 'Headers';
		foreach ( isset( $check['headers'] ) ? $check['headers'] : array() as $row ) {
			$lines[] = '- ' . ( isset( $row['name'] ) ? $row['name'] : '' ) . ': ' . ( isset( $row['grade'] ) ? $row['grade'] : '' ) . ' | seen=' . ( isset( $row['value'] ) ? $row['value'] : '' ) . ' | ' . ( isset( $row['why'] ) ? $row['why'] : '' );
			if ( isset( $row['contexts'] ) && is_array( $row['contexts'] ) ) {
				foreach ( $row['contexts'] as $ctx => $cell ) {
					$lines[] = '    ' . $ctx . ': ' . ( isset( $cell['grade'] ) ? $cell['grade'] : '' ) . ' | ' . ( isset( $cell['why'] ) ? $cell['why'] : '' );
				}
			}
		}
		$lines[] = '';
		$lines[] = 'Leaks';
		foreach ( isset( $check['leaks'] ) ? $check['leaks'] : array() as $row ) {
			$lines[] = '- ' . ( isset( $row['name'] ) ? $row['name'] : '' ) . ': ' . ( isset( $row['grade'] ) ? $row['grade'] : '' ) . ' | ' . ( isset( $row['value'] ) ? $row['value'] : '' ) . ' | ' . ( isset( $row['why'] ) ? $row['why'] : '' );
		}
		$lines[] = '';
		$ssl     = isset( $check['ssl'] ) ? $check['ssl'] : array();
		$lines[] = 'HTTPS home/site: ' . ( ! empty( $ssl['home_https'] ) ? 'yes' : 'no' );
		if ( isset( $ssl['cert'] ) && is_array( $ssl['cert'] ) ) {
			$c       = $ssl['cert'];
			$lines[] = 'Certificate: grade=' . ( isset( $c['grade'] ) ? $c['grade'] : '' ) . ' | ' . ( isset( $c['why'] ) ? $c['why'] : '' ) . ' issuer=' . ( isset( $c['issuer'] ) ? $c['issuer'] : '' ) . ' days_left=' . ( isset( $c['days_left'] ) ? $c['days_left'] : '' );
			if ( ! empty( $c['error'] ) ) {
				$lines[] = 'Certificate error: ' . $c['error'];
			}
		}
		if ( isset( $ssl['mixed'] ) && is_array( $ssl['mixed'] ) ) {
			$mixed = $ssl['mixed'];
			if ( isset( $mixed['grade'] ) && Grader::COULDNT_TEST === $mixed['grade'] ) {
				$lines[] = 'Mixed content: couldnt_test | ' . ( isset( $mixed['why'] ) ? $mixed['why'] : '' );
			} else {
				$lines[] = 'Mixed content count: ' . ( isset( $mixed['count'] ) ? (int) $mixed['count'] : 0 ) . ' | ' . ( isset( $mixed['why'] ) ? $mixed['why'] : '' );
			}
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
