<?php
/**
 * Uninstall cleanup for iWorks.ie Security Headers & SSL.
 *
 * @package IWorksIE\SecurityHeaders
 */

defined( 'WP_UNINSTALL_PLUGIN' ) || exit;

global $wpdb;

$iwiesh_prefix = 'iwiesh_';

// phpcs:ignore WordPress.DB.DirectDatabaseQuery.DirectQuery,WordPress.DB.DirectDatabaseQuery.NoCaching
$iwiesh_options = $wpdb->get_col(
	$wpdb->prepare(
		"SELECT option_name FROM {$wpdb->options} WHERE option_name LIKE %s",
		$wpdb->esc_like( $iwiesh_prefix ) . '%'
	)
);

if ( is_array( $iwiesh_options ) ) {
	foreach ( $iwiesh_options as $iwiesh_option ) {
		delete_option( $iwiesh_option );
	}
}

// phpcs:ignore WordPress.DB.DirectDatabaseQuery.DirectQuery,WordPress.DB.DirectDatabaseQuery.NoCaching
$iwiesh_transients = $wpdb->get_col(
	$wpdb->prepare(
		"SELECT option_name FROM {$wpdb->options} WHERE option_name LIKE %s OR option_name LIKE %s",
		$wpdb->esc_like( '_transient_' . $iwiesh_prefix ) . '%',
		$wpdb->esc_like( '_transient_timeout_' . $iwiesh_prefix ) . '%'
	)
);

if ( is_array( $iwiesh_transients ) ) {
	foreach ( $iwiesh_transients as $iwiesh_transient_option ) {
		if ( 0 === strpos( $iwiesh_transient_option, '_transient_timeout_' ) ) {
			$iwiesh_key = substr( $iwiesh_transient_option, strlen( '_transient_timeout_' ) );
			delete_transient( $iwiesh_key );
			continue;
		}
		if ( 0 === strpos( $iwiesh_transient_option, '_transient_' ) ) {
			$iwiesh_key = substr( $iwiesh_transient_option, strlen( '_transient_' ) );
			delete_transient( $iwiesh_key );
		}
	}
}

if ( is_multisite() ) {
	// phpcs:ignore WordPress.DB.DirectDatabaseQuery.DirectQuery,WordPress.DB.DirectDatabaseQuery.NoCaching
	$iwiesh_site_options = $wpdb->get_col(
		$wpdb->prepare(
			"SELECT meta_key FROM {$wpdb->sitemeta} WHERE meta_key LIKE %s",
			$wpdb->esc_like( $iwiesh_prefix ) . '%'
		)
	);
	if ( is_array( $iwiesh_site_options ) ) {
		foreach ( $iwiesh_site_options as $iwiesh_site_option ) {
			delete_site_option( $iwiesh_site_option );
		}
	}
}
