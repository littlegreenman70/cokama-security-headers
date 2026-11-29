<?php
/**
 * Check AJAX (SH1, L8).
 *
 * @package IWorksIE\SecurityHeaders
 */

namespace IWorksIE\SecurityHeaders\Admin;

use IWorksIE\SecurityHeaders\Support\Checker;
use IWorksIE\SecurityHeaders\Support\Report;
use IWorksIE\SecurityHeaders\Vendor\IWorksIE\Core\Core;

/**
 * AJAX handlers.
 */
final class Ajax {

	/**
	 * @var Core
	 */
	private $core;

	/**
	 * @param Core $core Core.
	 */
	public function __construct( Core $core ) {
		$this->core = $core;
	}

	/**
	 * @return void
	 */
	public function hooks() {
		// Core already registers wp_ajax_{prefix}_run_check (nonce {prefix}_checks).
		add_action( 'wp_ajax_iwiesh_do_check', array( $this, 'run_check' ) );
	}

	/**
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
