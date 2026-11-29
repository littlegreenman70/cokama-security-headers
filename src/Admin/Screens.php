<?php
/**
 * Admin screens (SH1–SH8).
 *
 * @package IWorksIE\SecurityHeaders
 */

namespace IWorksIE\SecurityHeaders\Admin;

use IWorksIE\SecurityHeaders\Support\Catalog;
use IWorksIE\SecurityHeaders\Support\Csp;
use IWorksIE\SecurityHeaders\Support\Fetcher;
use IWorksIE\SecurityHeaders\Support\Settings;
use IWorksIE\SecurityHeaders\Vendor\IWorksIE\Core\Core;

/**
 * Pages.
 */
final class Screens {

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
		add_action( 'admin_post_iwiesh_save', array( $this, 'save' ) );
		add_action( 'admin_post_iwiesh_turn_off', array( $this, 'turn_off' ) );
	}

	/**
	 * @return void
	 */
	public function render() {
		if ( ! current_user_can( 'manage_options' ) ) {
			wp_die( esc_html__( 'Sorry, you are not allowed to do that.', 'iworksie-security-headers' ) );
		}
		$this->core->page()->render(
			array(
				'title'   => (string) $this->core->config( 'name' ),
				'version' => (string) $this->core->config( 'version' ),
				'tagline' => (string) $this->core->config( 'tagline' ),
				'tabs'    => array(
					'check' => __( 'Check', 'iworksie-security-headers' ),
					'set'   => __( 'Set headers', 'iworksie-security-headers' ),
				),
			),
			function ( $active ) {
				if ( 'set' === $active ) {
					$this->render_set();
				} else {
					$this->render_check();
				}
			}
		);
	}

	/**
	 * @return void
	 */
	private function render_check() {
		echo '<div class="notice notice-error" id="iwiesh-error" hidden></div>';
		echo '<p>' . esc_html__( 'This fetches your home page, login page and admin headers. If the request to this site fails, you will see Couldn\'t test with the reason. That is not a pass.', 'iworksie-security-headers' ) . '</p>';
		echo '<p><button type="button" class="button button-primary" id="iwiesh-run">' . esc_html__( 'Run check', 'iworksie-security-headers' ) . '</button></p>';
		echo '<div id="iwiesh-results"></div>';
		echo '<p><button type="button" class="button" id="iwiesh-copy" hidden>' . esc_html__( 'Copy report', 'iworksie-security-headers' ) . '</button></p>';
		echo '<textarea id="iwiesh-report" hidden rows="12" cols="80"></textarea>';
	}

	/**
	 * @return void
	 */
	private function render_set() {
		$s        = Settings::get();
		$home_got = Fetcher::get( home_url( '/' ) );
		if ( ! empty( $home_got['ok'] ) && isset( $s['headers'][ Catalog::CSPRO ] ) ) {
			$built = Csp::report_only_policy( Csp::hosts_from_html( $home_got['body'], home_url( '/' ) ) );
			if ( Catalog::recommended( Catalog::CSPRO ) === $s['headers'][ Catalog::CSPRO ]['value'] ) {
				$s['headers'][ Catalog::CSPRO ]['value'] = $built;
			}
		}
		echo '<div class="notice notice-info"><p>' . esc_html__( 'Nothing is on until you tick a header and save. This plugin does not write .htaccess or server config, so deactivating it stops every header it sends. Preload is never added: it is very hard to undo.', 'iworksie-security-headers' ) . '</p></div>';
		echo '<form method="post" action="' . esc_url( admin_url( 'admin-post.php' ) ) . '" id="iwiesh-set-form">';
		echo '<input type="hidden" name="action" value="iwiesh_save" />';
		wp_nonce_field( 'iwiesh_save' );
		echo '<table class="widefat striped"><thead><tr><th>' . esc_html__( 'On', 'iworksie-security-headers' ) . '</th><th>' . esc_html__( 'Header', 'iworksie-security-headers' ) . '</th><th>' . esc_html__( 'Value', 'iworksie-security-headers' ) . '</th><th>' . esc_html__( 'Override server', 'iworksie-security-headers' ) . '</th></tr></thead><tbody>';
		foreach ( Catalog::sendable_ids() as $id ) {
			$row     = isset( $s['headers'][ $id ] ) ? $s['headers'][ $id ] : array();
			$enabled = ! empty( $row['enabled'] ) ? ' checked' : '';
			$over    = ! empty( $row['override'] ) ? ' checked' : '';
			$val     = isset( $row['value'] ) ? (string) $row['value'] : Catalog::recommended( $id );
			echo '<tr>';
			echo '<td><input type="checkbox" name="headers[' . esc_attr( $id ) . '][enabled]" value="1"' . $enabled . ' /></td>'; // phpcs:ignore WordPress.Security.EscapeOutput.OutputNotEscaped
			echo '<td><strong>' . esc_html( Catalog::label( $id ) ) . '</strong><br /><span class="description">' . esc_html( Catalog::risk_line( $id ) ) . '</span></td>';
			echo '<td><input type="text" class="large-text" name="headers[' . esc_attr( $id ) . '][value]" value="' . esc_attr( $val ) . '" placeholder="' . esc_attr( Catalog::recommended( $id ) ) . '" /></td>';
			echo '<td><label><input type="checkbox" name="headers[' . esc_attr( $id ) . '][override]" value="1"' . $over . ' /> ' . esc_html__( 'Override', 'iworksie-security-headers' ) . '</label></td>'; // phpcs:ignore WordPress.Security.EscapeOutput.OutputNotEscaped
			echo '</tr>';
		}
		echo '</tbody></table>';
		$xp = ! empty( $s['remove_x_powered'] ) ? ' checked' : '';
		echo '<p><label><input type="checkbox" name="remove_x_powered" value="1"' . $xp . ' /> ' . esc_html__( 'Remove X-Powered-By where PHP allows (off by default).', 'iworksie-security-headers' ) . '</label></p>'; // phpcs:ignore WordPress.Security.EscapeOutput.OutputNotEscaped
		echo '<h2>' . esc_html__( 'Preview of lines that will be sent', 'iworksie-security-headers' ) . '</h2>';
		echo '<pre id="iwiesh-preview" class="iwiesh-preview">';
		$lines = Settings::preview_lines( $s );
		echo $lines ? esc_html( implode( "\n", $lines ) ) : esc_html__( '(none. Nothing is switched on.)', 'iworksie-security-headers' );
		echo '</pre>';
		submit_button( __( 'Save headers', 'iworksie-security-headers' ) );
		echo '</form>';
		echo '<form method="post" action="' . esc_url( admin_url( 'admin-post.php' ) ) . '" onsubmit="return confirm(\'' . esc_js( __( 'Turn every header this plugin sends back off?', 'iworksie-security-headers' ) ) . '\');">';
		echo '<input type="hidden" name="action" value="iwiesh_turn_off" />';
		wp_nonce_field( 'iwiesh_turn_off' );
		submit_button( __( 'Turn all off', 'iworksie-security-headers' ), 'delete', 'submit', false );
		echo '</form>';
	}

	/**
	 * @return void
	 */
	public function save() {
		if ( ! current_user_can( 'manage_options' ) ) {
			wp_die( esc_html__( 'Sorry, you are not allowed to do that.', 'iworksie-security-headers' ) );
		}
		check_admin_referer( 'iwiesh_save' );
		$headers = isset( $_POST['headers'] ) ? wp_unslash( $_POST['headers'] ) : array(); // phpcs:ignore WordPress.Security.ValidatedSanitizedInput.InputNotSanitized
		Settings::save(
			array(
				'headers'          => is_array( $headers ) ? $headers : array(),
				'remove_x_powered' => ! empty( $_POST['remove_x_powered'] ),
			)
		);
		wp_safe_redirect( admin_url( 'admin.php?page=iworksie-security-headers&tab=set&saved=1' ) );
		exit;
	}

	/**
	 * @return void
	 */
	public function turn_off() {
		if ( ! current_user_can( 'manage_options' ) ) {
			wp_die( esc_html__( 'Sorry, you are not allowed to do that.', 'iworksie-security-headers' ) );
		}
		check_admin_referer( 'iwiesh_turn_off' );
		Settings::turn_all_off();
		wp_safe_redirect( admin_url( 'admin.php?page=iworksie-security-headers&tab=set&off=1' ) );
		exit;
	}
}
