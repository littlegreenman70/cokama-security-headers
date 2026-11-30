<?php
/**
 * Check and CSP-suggest AJAX handlers.
 *
 * @package IWorksIE\SecurityHeaders
 */

namespace IWorksIE\SecurityHeaders\Admin;

use IWorksIE\SecurityHeaders\Support\Checker;
use IWorksIE\SecurityHeaders\Support\Csp;
use IWorksIE\SecurityHeaders\Support\Fetcher;
use IWorksIE\SecurityHeaders\Support\Report;
use IWorksIE\SecurityHeaders\Vendor\IWorksIE\Core\Core;

/**
 * AJAX handlers for the check screen and the Suggest a policy button.
 */
final class Ajax {

	/**
	 * Shared tools core.
	 *
	 * @var Core
	 */
	private $core;

	/**
	 * Store the shared tools core.
	 *
	 * @param Core $core Core.
	 */
	public function __construct( Core $core ) {
		$this->core = $core;
	}

	/**
	 * Register AJAX actions.
	 *
	 * @return void
	 */
	public function hooks() {
		add_action( 'wp_ajax_iwiesh_do_check', array( $this, 'run_check' ) );
		add_action( 'wp_ajax_iwiesh_suggest_csp', array( $this, 'suggest_csp' ) );
	}

	/**
	 * Run the header and SSL check.
	 *
	 * @return void
	 */
	public function run_check() {
		$this->guard();
		$check = Checker::run();
		wp_send_json_success(
			array(
				'check'  => $check,
				'report' => Report::text( $check ),
			)
		);
	}

	/**
	 * Build a Report-Only CSP from the home page when the user asks.
	 *
	 * @return void
	 */
	public function suggest_csp() {
		$this->guard();
		$home = home_url( '/' );
		$got  = Fetcher::get( $home );
		if ( empty( $got['ok'] ) ) {
			$raw = isset( $got['error'] ) ? (string) $got['error'] : '';
			wp_send_json_error(
				array(
					'message' => sprintf(
						/* translators: %s: raw HTTP error */
						__( "Couldn't fetch the home page to suggest a policy (%s).", 'iworksie-security-headers' ),
						$raw
					),
				)
			);
		}
		$body   = isset( $got['body'] ) ? (string) $got['body'] : '';
		$policy = Csp::report_only_policy( Csp::hosts_from_html( $body, $home ) );
		wp_send_json_success( array( 'policy' => $policy ) );
	}

	/**
	 * Require a valid nonce and manage_options.
	 *
	 * @return void
	 */
	private function guard() {
		check_ajax_referer( 'iwiesh_check', 'nonce' );
		$cap = (string) $this->core->config( 'capability' );
		if ( ! current_user_can( $cap ? $cap : 'manage_options' ) ) {
			wp_send_json_error( array( 'message' => __( 'You cannot run this tool.', 'iworksie-security-headers' ) ), 403 );
		}
	}
}
