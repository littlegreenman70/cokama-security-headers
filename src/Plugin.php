<?php
/**
 * Plugin bootstrap and admin asset loader.
 *
 * @package IWorksIE\SecurityHeaders
 */

namespace IWorksIE\SecurityHeaders;

use IWorksIE\SecurityHeaders\Admin\Ajax;
use IWorksIE\SecurityHeaders\Admin\Screens;
use IWorksIE\SecurityHeaders\Support\Installer;
use IWorksIE\SecurityHeaders\Support\Sender;
use IWorksIE\SecurityHeaders\Vendor\IWorksIE\Core\Core;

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
				'plugin_file'   => IWIESH_FILE,
				'slug'          => 'iworksie-security-headers',
				'prefix'        => 'iwiesh',
				'name'          => __( 'Security Headers & SSL', 'iworksie-security-headers' ),
				'version'       => IWIESH_VERSION,
				'text_domain'   => 'iworksie-security-headers',
				'capability'    => 'manage_options',
				'wporg_url'     => 'https://wordpress.org/plugins/iworksie-security-headers/',
				'description'   => __( 'Checks your site\'s HTTP security headers and HTTPS setup, and can set the missing ones from WordPress.', 'iworksie-security-headers' ),
				'icon'          => 'dashicons-lock',
				'tagline'       => __( 'Installing this plugin changes nothing. Each header is switched on by you.', 'iworksie-security-headers' ),
				'site_page_url' => 'https://iworks.ie/wp-tools/security-headers/',
				'service_line'  => __( 'Want your headers and SSL set up properly and kept that way? iWorks can do it on a yearly plan →', 'iworksie-security-headers' ),
			)
		);

		$screens = new Screens( $this->core );
		$screens->hooks();
		$this->core->menu()->add_submenu(
			__( 'Security Headers', 'iworksie-security-headers' ),
			__( 'Security Headers', 'iworksie-security-headers' ),
			'iworksie-security-headers',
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
		if ( null === $this->core || false === strpos( (string) $hook, 'iworksie-security-headers' ) ) {
			return;
		}
		wp_enqueue_script(
			'iwiesh-admin',
			IWIESH_URL . 'assets/js/admin.js',
			array( 'jquery', 'iwiesh-iwt-core' ),
			IWIESH_VERSION,
			true
		);
		wp_localize_script(
			'iwiesh-admin',
			'iwieshAdmin',
			array(
				'ajaxUrl' => admin_url( 'admin-ajax.php' ),
				'nonce'   => wp_create_nonce( 'iwiesh_check' ),
				'strings' => array(
					'ajaxFailed'     => __( 'The check could not run. Refresh this page and try again. If you are no longer logged in, sign in first.', 'iworksie-security-headers' ),
					'nonceFailed'    => __( 'Your login session expired. Refresh this page, then run the check again.', 'iworksie-security-headers' ),
					'timeout'        => __( 'The server took too long to answer. Try again. If it keeps happening, the loopback request to this site may be blocked.', 'iworksie-security-headers' ),
					'server'         => __( 'The server returned an error (HTTP 500). Look in wp-content/debug.log, then try again.', 'iworksie-security-headers' ),
					'copied'         => __( 'Report copied.', 'iworksie-security-headers' ),
					'good'           => __( 'Good', 'iworksie-security-headers' ),
					'needsAttention' => __( 'Needs attention', 'iworksie-security-headers' ),
					'missing'        => __( 'Missing', 'iworksie-security-headers' ),
					'couldntTest'    => __( "Couldn't test", 'iworksie-security-headers' ),
					'header'         => __( 'Header', 'iworksie-security-headers' ),
					'grade'          => __( 'Grade', 'iworksie-security-headers' ),
					'home'           => __( 'Home', 'iworksie-security-headers' ),
					'login'          => __( 'Login', 'iworksie-security-headers' ),
					'admin'          => __( 'Admin', 'iworksie-security-headers' ),
					'valueSeen'      => __( 'Value seen', 'iworksie-security-headers' ),
					'why'            => __( 'Why', 'iworksie-security-headers' ),
					'leaks'          => __( 'Information leaks', 'iworksie-security-headers' ),
					'https'          => __( 'HTTPS', 'iworksie-security-headers' ),
					/* translators: %s: yes or no */
					'httpsYesNo'     => __( 'Home and Site URL use HTTPS: %s', 'iworksie-security-headers' ),
					'yes'            => __( 'yes', 'iworksie-security-headers' ),
					'no'             => __( 'no', 'iworksie-security-headers' ),
					'certificate'    => __( 'Certificate', 'iworksie-security-headers' ),
					/* translators: 1: issuer name, 2: days remaining, 3: extra note */
					'issuerDays'     => __( 'Issuer: %1$s. Days left: %2$s. %3$s', 'iworksie-security-headers' ),
					/* translators: %s: mixed-content count or Couldn't test */
					'mixed'          => __( 'Mixed content on the home page: %s', 'iworksie-security-headers' ),
					'wouldSend'      => __( 'What this plugin would send', 'iworksie-security-headers' ),
					'none'           => __( '(none. Nothing is switched on.)', 'iworksie-security-headers' ),
					'loopbackBanner' => __( "Couldn't test the live response.", 'iworksie-security-headers' ),
					'loopbackHelp'   => __( 'Check that WordPress can request its own URL (loopback). Rows below from a failed URL are Couldn\'t test, not a pass.', 'iworksie-security-headers' ),
					'suggestFailed'  => __( 'Could not suggest a policy.', 'iworksie-security-headers' ),
				),
			)
		);
		wp_enqueue_style(
			'iwiesh-admin',
			IWIESH_URL . 'assets/css/admin.css',
			array( 'iwiesh-iwt-core' ),
			IWIESH_VERSION
		);
	}
}
