<?php
/**
 * Plugin bootstrap.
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
	 * @var self|null
	 */
	private static $instance = null;

	/**
	 * @var Core|null
	 */
	private $core = null;

	/**
	 * @return self
	 */
	public static function instance() {
		if ( null === self::$instance ) {
			self::$instance = new self();
		}
		return self::$instance;
	}

	/**
	 * @return Core|null
	 */
	public function core() {
		return $this->core;
	}

	/**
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
					'ajaxFailed'  => __( 'The check could not run. Refresh this page and try again. If you are no longer logged in, sign in first.', 'iworksie-security-headers' ),
					'nonceFailed' => __( 'Your login session expired. Refresh this page, then run the check again.', 'iworksie-security-headers' ),
					'timeout'     => __( 'The server took too long to answer. Try again. If it keeps happening, the loopback request to this site may be blocked.', 'iworksie-security-headers' ),
					'server'      => __( 'The server returned an error (HTTP 500). Look in wp-content/debug.log, then try again.', 'iworksie-security-headers' ),
					'copied'      => __( 'Report copied.', 'iworksie-security-headers' ),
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
