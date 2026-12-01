<?php
/**
 * Admin screens for the check and the header toggles.
 *
 * @package Cokama\SecurityHeaders
 */

namespace Cokama\SecurityHeaders\Admin;

use Cokama\SecurityHeaders\Support\Catalog;
use Cokama\SecurityHeaders\Support\Settings;
use Cokama\SecurityHeaders\Vendor\Cokama\Core\Core;

/**
 * Pages under Cokama Tools → Security Headers.
 */
final class Screens {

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
	 * Register admin-post handlers.
	 *
	 * @return void
	 */
	public function hooks() {
		add_action( 'admin_post_cokama_sh_save', array( $this, 'save' ) );
		add_action( 'admin_post_cokama_sh_turn_off', array( $this, 'turn_off' ) );
	}

	/**
	 * Render the plugin page.
	 *
	 * @return void
	 */
	public function render() {
		if ( ! current_user_can( 'manage_options' ) ) {
			wp_die( esc_html__( 'Sorry, you are not allowed to do that.', 'cokama-security-headers' ) );
		}
		$this->core->page()->render(
			array(
				'title'   => (string) $this->core->config( 'name' ),
				'version' => (string) $this->core->config( 'version' ),
				'tagline' => (string) $this->core->config( 'tagline' ),
				'tabs'    => array(
					'check' => __( 'Check', 'cokama-security-headers' ),
					'set'   => __( 'Set headers', 'cokama-security-headers' ),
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
	 * Render the check tab.
	 *
	 * @return void
	 */
	private function render_check() {
		echo '<div class="notice notice-error" id="cokama-sh-error" hidden></div>';
		echo '<p>' . esc_html__( 'This fetches your home page, login page and admin headers. If the request to this site fails, every row from that URL is Couldn\'t test, with the reason. That is never a pass.', 'cokama-security-headers' ) . '</p>';
		echo '<p><button type="button" class="button button-primary" id="cokama-sh-run">' . esc_html__( 'Run check', 'cokama-security-headers' ) . '</button></p>';
		echo '<div id="cokama-sh-results"></div>';
		echo '<p><button type="button" class="button" id="cokama-sh-copy" hidden>' . esc_html__( 'Copy report', 'cokama-security-headers' ) . '</button></p>';
		echo '<textarea id="cokama-sh-report" hidden rows="12" cols="80"></textarea>';
	}

	/**
	 * Render the set-headers tab.
	 *
	 * @return void
	 */
	private function render_set() {
		$s       = Settings::get();
		$https   = Settings::home_is_https();
		$hsts_on = ! empty( $s['headers'][ Catalog::HSTS ]['enabled'] );
		$this->render_notices();
		echo '<div class="notice notice-info"><p>' . esc_html__( 'Nothing is on until you tick a header and save. This plugin does not write .htaccess or server config, so deactivating it stops every header it sends. Preload is never added. HSTS already stored in a browser stays until it expires; turning the plugin off cannot undo that.', 'cokama-security-headers' ) . '</p></div>';
		echo '<form method="post" action="' . esc_url( admin_url( 'admin-post.php' ) ) . '" id="cokama-sh-set-form">';
		echo '<input type="hidden" name="action" value="cokama_sh_save" />';
		wp_nonce_field( 'cokama_sh_save' );
		echo '<table class="widefat striped"><thead><tr><th>' . esc_html__( 'On', 'cokama-security-headers' ) . '</th><th>' . esc_html__( 'Header', 'cokama-security-headers' ) . '</th><th>' . esc_html__( 'Value', 'cokama-security-headers' ) . '</th><th>' . esc_html__( 'Override server', 'cokama-security-headers' ) . '</th></tr></thead><tbody>';
		foreach ( Catalog::sendable_ids() as $id ) {
			$row     = isset( $s['headers'][ $id ] ) ? $s['headers'][ $id ] : array();
			$enabled = ! empty( $row['enabled'] );
			$over    = ! empty( $row['override'] );
			$val     = isset( $row['value'] ) ? (string) $row['value'] : Catalog::recommended( $id );
			$hsts    = Catalog::HSTS === $id;
			echo '<tr>';
			echo '<td><input type="checkbox" name="headers[' . esc_attr( $id ) . '][enabled]" value="1"' . checked( $enabled, true, false );
			if ( $hsts && ! $https ) {
				echo ' disabled="disabled"';
			}
			echo ' /></td>';
			echo '<td><strong>' . esc_html( Catalog::label( $id ) ) . '</strong><br /><span class="description">' . esc_html( Catalog::risk_line( $id ) ) . '</span>';
			if ( $hsts && ! $https ) {
				echo '<p class="description">' . esc_html__( 'HSTS can only be sent over HTTPS. Change Home URL to https:// first.', 'cokama-security-headers' ) . '</p>';
			}
			echo '</td>';
			echo '<td><input type="text" class="large-text" data-header="' . esc_attr( Catalog::http_name( $id ) ) . '" name="headers[' . esc_attr( $id ) . '][value]" value="' . esc_attr( $val ) . '" placeholder="' . esc_attr( Catalog::recommended( $id ) ) . '" />';
			if ( $hsts ) {
				echo '<p class="description cokama-sh-hsts-warn">' . esc_html( Settings::hsts_warning_text() ) . '</p>';
			}
			if ( Catalog::CSPRO === $id ) {
				echo '<p><button type="button" class="button" id="cokama-sh-suggest-csp">' . esc_html__( 'Suggest a policy', 'cokama-security-headers' ) . '</button></p>';
			}
			echo '</td>';
			echo '<td><label><input type="checkbox" name="headers[' . esc_attr( $id ) . '][override]" value="1"' . checked( $over, true, false ) . ' /> ' . esc_html__( 'Override', 'cokama-security-headers' ) . '</label></td>';
			echo '</tr>';
		}
		echo '</tbody></table>';
		echo '<p><label><input type="checkbox" name="remove_x_powered" value="1"' . checked( ! empty( $s['remove_x_powered'] ), true, false ) . ' /> ' . esc_html__( 'Remove X-Powered-By where PHP allows (off by default).', 'cokama-security-headers' ) . '</label></p>';
		if ( $hsts_on ) {
			echo '<p><label><input type="checkbox" name="hsts_forget" value="1" checked="checked" /> ' . esc_html__( 'Send max-age=0 for 30 days to tell browsers to forget it', 'cokama-security-headers' ) . '</label></p>';
		}
		echo '<h2>' . esc_html__( 'Preview of lines that will be sent', 'cokama-security-headers' ) . '</h2>';
		echo '<pre id="cokama-sh-preview" class="cokama-sh-preview">';
		$lines = Settings::preview_lines( $s );
		echo $lines ? esc_html( implode( "\n", $lines ) ) : esc_html__( '(none. Nothing is switched on.)', 'cokama-security-headers' );
		echo '</pre>';
		submit_button( __( 'Save headers', 'cokama-security-headers' ) );
		echo '</form>';
		echo '<form method="post" action="' . esc_url( admin_url( 'admin-post.php' ) ) . '" onsubmit="return confirm(\'' . esc_js( __( 'Turn every header this plugin sends back off?', 'cokama-security-headers' ) ) . '\');">';
		echo '<input type="hidden" name="action" value="cokama_sh_turn_off" />';
		wp_nonce_field( 'cokama_sh_turn_off' );
		echo '<p><label><input type="checkbox" name="hsts_forget" value="1" checked="checked" /> ' . esc_html__( 'Send max-age=0 for 30 days to tell browsers to forget it', 'cokama-security-headers' ) . '</label></p>';
		submit_button( __( 'Turn all off', 'cokama-security-headers' ), 'delete', 'submit', false );
		echo '</form>';
	}

	/**
	 * Save posted header settings.
	 *
	 * @return void
	 */
	public function save() {
		if ( ! current_user_can( 'manage_options' ) ) {
			wp_die( esc_html__( 'Sorry, you are not allowed to do that.', 'cokama-security-headers' ) );
		}
		check_admin_referer( 'cokama_sh_save' );
		$headers = isset( $_POST['headers'] ) ? wp_unslash( $_POST['headers'] ) : array(); // phpcs:ignore WordPress.Security.ValidatedSanitizedInput.InputNotSanitized
		Settings::save(
			array(
				'headers'          => is_array( $headers ) ? $headers : array(),
				'remove_x_powered' => ! empty( $_POST['remove_x_powered'] ),
			),
			! empty( $_POST['hsts_forget'] )
		);
		self::store_flash(
			array(
				'errors'   => Settings::last_errors(),
				'warnings' => Settings::last_warnings(),
			)
		);
		wp_safe_redirect( admin_url( 'admin.php?page=cokama-security-headers&tab=set&saved=1' ) );
		exit;
	}

	/**
	 * Turn every header this plugin sends back off.
	 *
	 * @return void
	 */
	public function turn_off() {
		if ( ! current_user_can( 'manage_options' ) ) {
			wp_die( esc_html__( 'Sorry, you are not allowed to do that.', 'cokama-security-headers' ) );
		}
		check_admin_referer( 'cokama_sh_turn_off' );
		Settings::turn_all_off( ! empty( $_POST['hsts_forget'] ) );
		wp_safe_redirect( admin_url( 'admin.php?page=cokama-security-headers&tab=set&off=1' ) );
		exit;
	}

	/**
	 * Show saved, off, error and warning notices.
	 *
	 * @return void
	 */
	private function render_notices() {
		// phpcs:ignore WordPress.Security.NonceVerification.Recommended -- query flag after a redirect we issued.
		$saved = isset( $_GET['saved'] ) ? sanitize_text_field( wp_unslash( $_GET['saved'] ) ) : '';
		if ( '1' === $saved ) {
			echo '<div class="notice notice-success is-dismissible"><p>' . esc_html__( 'Settings saved.', 'cokama-security-headers' ) . '</p></div>';
		}
		// phpcs:ignore WordPress.Security.NonceVerification.Recommended -- query flag after a redirect we issued.
		$off = isset( $_GET['off'] ) ? sanitize_text_field( wp_unslash( $_GET['off'] ) ) : '';
		if ( '1' === $off ) {
			echo '<div class="notice notice-success is-dismissible"><p>' . esc_html__( 'All headers turned off.', 'cokama-security-headers' ) . '</p></div>';
		}
		$flash = self::take_flash();
		if ( isset( $flash['errors'] ) && is_array( $flash['errors'] ) ) {
			foreach ( $flash['errors'] as $error ) {
				echo '<div class="notice notice-error"><p>' . esc_html( (string) $error ) . '</p></div>';
			}
		}
		if ( isset( $flash['warnings'] ) && is_array( $flash['warnings'] ) ) {
			foreach ( $flash['warnings'] as $warning ) {
				echo '<div class="notice notice-warning"><p>' . esc_html( (string) $warning ) . '</p></div>';
			}
		}
	}

	/**
	 * Store a short-lived admin notice for this user.
	 *
	 * @param array<string,mixed> $flash Flash.
	 * @return void
	 */
	private static function store_flash( $flash ) {
		set_transient( 'cokama_sh_flash_' . get_current_user_id(), $flash, 60 );
	}

	/**
	 * Read and delete the flash notice.
	 *
	 * @return array<string,mixed>
	 */
	private static function take_flash() {
		$key = 'cokama_sh_flash_' . get_current_user_id();
		$got = get_transient( $key );
		delete_transient( $key );
		return is_array( $got ) ? $got : array();
	}
}
