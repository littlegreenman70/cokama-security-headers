<?php
/**
 * Plugin bootstrap and admin asset loader.
 *
 * @package Cokama\SecurityHeaders
 */

namespace Cokama\SecurityHeaders;

use Cokama\SecurityHeaders\Admin\Ajax;
use Cokama\SecurityHeaders\Admin\Screens;
use Cokama\SecurityHeaders\Support\Installer;
use Cokama\SecurityHeaders\Support\Sender;
use Cokama\SecurityHeaders\Vendor\Cokama\Core\Core;

/**
 * Singleton plugin entry.
 */
final class Plugin {

	/**
	 * Singleton instance.
	 *
	 * @var self|null
	 */
	private static $instance = null;

	/**
	 * Shared tools core once booted.
	 *
	 * @var Core|null
	 */
	private $core = null;

	/**
	 * Return the singleton instance.
	 *
	 * @return self
	 */
	public static function instance() {
		if ( null === self::$instance ) {
			self::$instance = new self();
		}
		return self::$instance;
	}

	/**
	 * Return the booted tools core, or null before boot.
	 *
	 * @return Core|null
	 */
	public function core() {
		return $this->core;
	}

	/**
	 * Boot the plugin once: install, sender, menu, AJAX and assets.
	 *
	 * @return void
	 */
	public function boot() {
		if ( null !== $this->core ) {
			return;
		}

		Installer::maybe_upgrade();
		Sender::hooks();

		$this->core = Core::boot(
			array(
				'plugin_file'   => COKAMA_SH_FILE,
				'slug'          => 'cokama-security-headers',
				'prefix'        => 'cokama_sh',
				'name'          => __( 'Security Headers & SSL', 'cokama-security-headers' ),
				'version'       => COKAMA_SH_VERSION,
				'text_domain'   => 'cokama-security-headers',
				'capability'    => 'manage_options',
				'wporg_url'     => 'https://wordpress.org/plugins/cokama-security-headers/',
				'description'   => __( 'Checks your site\'s HTTP security headers and HTTPS setup, and can set the missing ones from WordPress.', 'cokama-security-headers' ),
				'icon'          => 'dashicons-lock',
				'tagline'       => __( 'Installing this plugin changes nothing. Each header is switched on by you.', 'cokama-security-headers' ),
				'site_page_url' => 'https://cokama.com/plugins/security-headers/',
				'service_line'  => __( 'Want your headers and SSL set up properly and kept that way? iWorks Ireland can do it on a yearly plan →', 'cokama-security-headers' ),
			)
		);

		$screens = new Screens( $this->core );
		$screens->hooks();
		$this->core->menu()->add_submenu(
			__( 'Security Headers', 'cokama-security-headers' ),
			__( 'Security Headers', 'cokama-security-headers' ),
			'cokama-security-headers',
			array( $screens, 'render' )
		);

		$ajax = new Ajax( $this->core );
		$ajax->hooks();
		add_action( 'admin_enqueue_scripts', array( $this, 'enqueue_assets' ) );
	}

	/**
	 * Enqueue the admin script and localised strings on this plugin's screen.
	 *
	 * @param string $hook Hook suffix.
	 * @return void
	 */
	public function enqueue_assets( $hook ) {
		if ( null === $this->core || false === strpos( (string) $hook, 'cokama-security-headers' ) ) {
			return;
		}
		wp_enqueue_script(
			'cokama-sh-admin',
			COKAMA_SH_URL . 'assets/js/admin.js',
			array( 'jquery', 'cokama_sh-iwt-core', 'wp-i18n' ),
			COKAMA_SH_VERSION,
			true
		);
		wp_set_script_translations( 'cokama-sh-admin', 'cokama-security-headers', COKAMA_SH_PATH . 'languages' );
		wp_localize_script(
			'cokama-sh-admin',
			'cokama_shAdmin',
			array(
				'ajaxUrl' => admin_url( 'admin-ajax.php' ),
				'nonce'   => wp_create_nonce( 'cokama_sh_check' ),
				'strings' => array(
					'ajaxFailed'     => __( 'The check could not run. Refresh this page and try again. If you are no longer logged in, sign in first.', 'cokama-security-headers' ),
					'nonceFailed'    => __( 'Your login session expired. Refresh this page, then run the check again.', 'cokama-security-headers' ),
					'timeout'        => __( 'The server took too long to answer. Try again. If it keeps happening, the loopback request to this site may be blocked.', 'cokama-security-headers' ),
					'server'         => __( 'The server returned an error (HTTP 500). Look in wp-content/debug.log, then try again.', 'cokama-security-headers' ),
					'copied'         => __( 'Report copied.', 'cokama-security-headers' ),
					'good'           => __( 'Good', 'cokama-security-headers' ),
					'needsAttention' => __( 'Needs attention', 'cokama-security-headers' ),
					'missing'        => __( 'Missing', 'cokama-security-headers' ),
					'couldntTest'    => __( "Couldn't test", 'cokama-security-headers' ),
					'header'         => __( 'Header', 'cokama-security-headers' ),
					'grade'          => __( 'Grade', 'cokama-security-headers' ),
					'home'           => __( 'Home', 'cokama-security-headers' ),
					'login'          => __( 'Login', 'cokama-security-headers' ),
					'admin'          => __( 'Admin', 'cokama-security-headers' ),
					'valueSeen'      => __( 'Value seen', 'cokama-security-headers' ),
					'why'            => __( 'Why', 'cokama-security-headers' ),
					'leaks'          => __( 'Information leaks', 'cokama-security-headers' ),
					'https'          => __( 'HTTPS', 'cokama-security-headers' ),
					/* translators: %s: yes or no */
					'httpsYesNo'     => __( 'Home and Site URL use HTTPS: %s', 'cokama-security-headers' ),
					'yes'            => __( 'yes', 'cokama-security-headers' ),
					'no'             => __( 'no', 'cokama-security-headers' ),
					'certificate'    => __( 'Certificate', 'cokama-security-headers' ),
					/* translators: 1: issuer name, 2: days remaining, 3: extra note */
					'issuerDays'     => __( 'Issuer: %1$s. Days left: %2$s. %3$s', 'cokama-security-headers' ),
					/* translators: %s: mixed-content count or Couldn't test */
					'mixed'          => __( 'Mixed content on the home page: %s', 'cokama-security-headers' ),
					'wouldSend'      => __( 'What this plugin would send', 'cokama-security-headers' ),
					'none'           => __( '(none. Nothing is switched on.)', 'cokama-security-headers' ),
					'loopbackBanner' => __( "Couldn't test the live response.", 'cokama-security-headers' ),
					'loopbackHelp'   => __( 'Check that WordPress can request its own URL (loopback). Rows below from a failed URL are Couldn\'t test, not a pass.', 'cokama-security-headers' ),
					'suggestFailed'  => __( 'Could not suggest a policy.', 'cokama-security-headers' ),
				),
			)
		);
		wp_enqueue_style(
			'cokama-sh-admin',
			COKAMA_SH_URL . 'assets/css/admin.css',
			array( 'cokama_sh-iwt-core' ),
			COKAMA_SH_VERSION
		);
	}
}
