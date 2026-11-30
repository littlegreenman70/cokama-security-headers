<?php
/**
 * Send enabled headers on the front end, admin and login.
 *
 * @package IWorksIE\SecurityHeaders
 */

namespace IWorksIE\SecurityHeaders\Support;

/**
 * header() sender. HSTS is sent only over HTTPS.
 */
final class Sender {

	/**
	 * Hook send_headers, admin_init and login_init.
	 *
	 * @return void
	 */
	public static function hooks() {
		add_action( 'send_headers', array( self::class, 'send' ), 100 );
		add_action( 'admin_init', array( self::class, 'send' ), 0 );
		add_action( 'login_init', array( self::class, 'send' ), 0 );
	}

	/**
	 * Send the planned headers if none have gone out yet.
	 *
	 * @return void
	 */
	public static function send() {
		if ( headers_sent() ) {
			return;
		}
		foreach ( self::planned() as $item ) {
			header( $item['name'] . ': ' . $item['value'], ! empty( $item['replace'] ) );
		}
		$settings = Settings::get();
		if ( ! empty( $settings['remove_x_powered'] ) && function_exists( 'header_remove' ) ) {
			header_remove( 'X-Powered-By' );
		}
	}

	/**
	 * Headers this plugin would send, skipping ones already present unless Override is on.
	 *
	 * @param array<string,true>|null $present Lowercase names already queued.
	 * @return array<int,array{name:string,value:string,replace:bool}>
	 */
	public static function planned( $present = null ) {
		if ( null === $present ) {
			$present = self::present_names();
		}
		$settings = Settings::get();
		$out      = array();
		$ssl      = function_exists( 'is_ssl' ) ? is_ssl() : false;
		foreach ( Catalog::sendable_ids() as $id ) {
			$row = isset( $settings['headers'][ $id ] ) ? $settings['headers'][ $id ] : array();
			if ( empty( $row['enabled'] ) ) {
				continue;
			}
			if ( Catalog::HSTS === $id && ! $ssl ) {
				continue;
			}
			$name = Catalog::http_name( $id );
			if ( isset( $present[ strtolower( $name ) ] ) && empty( $row['override'] ) ) {
				continue;
			}
			$value = isset( $row['value'] ) ? (string) $row['value'] : '';
			if ( '' === $value ) {
				continue;
			}
			$out[] = array(
				'name'    => $name,
				'value'   => $value,
				'replace' => ! empty( $row['override'] ),
			);
		}
		if ( $ssl && Settings::hsts_forget_active() ) {
			$hsts_on = ! empty( $settings['headers'][ Catalog::HSTS ]['enabled'] );
			if ( ! $hsts_on && ! isset( $present['strict-transport-security'] ) ) {
				$out[] = array(
					'name'    => 'Strict-Transport-Security',
					'value'   => 'max-age=0',
					'replace' => true,
				);
			}
		}
		return $out;
	}

	/**
	 * Headers already queued this response.
	 *
	 * @return array<string,true>
	 */
	public static function present_names() {
		$out = array();
		foreach ( headers_list() as $line ) {
			$parts = explode( ':', $line, 2 );
			if ( isset( $parts[0] ) ) {
				$out[ strtolower( trim( $parts[0] ) ) ] = true;
			}
		}
		return $out;
	}
}
