<?php
/**
 * Send enabled headers on the front end, admin and login (SH3, SH4).
 *
 * @package IWorksIE\SecurityHeaders
 */

namespace IWorksIE\SecurityHeaders\Support;

/**
 * header() sender.
 */
final class Sender {

	/**
	 * @return void
	 */
	public static function hooks() {
		add_action( 'send_headers', array( self::class, 'send' ), 100 );
		add_action( 'admin_init', array( self::class, 'send' ), 0 );
		add_action( 'login_init', array( self::class, 'send' ), 0 );
	}

	/**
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
	 * Headers this plugin would send, skipping ones already present unless Override is on (SH4).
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
		foreach ( Catalog::sendable_ids() as $id ) {
			$row = isset( $settings['headers'][ $id ] ) ? $settings['headers'][ $id ] : array();
			if ( empty( $row['enabled'] ) ) {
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
