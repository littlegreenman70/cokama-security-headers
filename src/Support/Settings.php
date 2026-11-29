<?php
/**
 * Header toggles. All off by default (installing changes nothing).
 *
 * @package IWorksIE\SecurityHeaders
 */

namespace IWorksIE\SecurityHeaders\Support;

/**
 * Settings option.
 */
final class Settings {

	const OPTION = 'iwiesh_settings';
	const UNDO   = 'iwiesh_undo';

	/**
	 * @return array<string,mixed>
	 */
	public static function defaults() {
		$headers = array();
		foreach ( Catalog::sendable_ids() as $id ) {
			$headers[ $id ] = array(
				'enabled'  => false,
				'value'    => Catalog::recommended( $id ),
				'override' => false,
			);
		}
		return array(
			'headers'          => $headers,
			'remove_x_powered' => false,
			'use_iworks_csp'   => false,
		);
	}

	/**
	 * @return void
	 */
	public static function defaults_if_missing() {
		if ( false === get_option( self::OPTION, false ) ) {
			add_option( self::OPTION, self::defaults(), '', false );
		}
	}

	/**
	 * @return array<string,mixed>
	 */
	public static function get() {
		$stored = get_option( self::OPTION, array() );
		if ( ! is_array( $stored ) ) {
			$stored = array();
		}
		$defaults       = self::defaults();
		$out            = array_merge( $defaults, $stored );
		$out['headers'] = array();
		foreach ( Catalog::sendable_ids() as $id ) {
			$row                   = isset( $stored['headers'][ $id ] ) && is_array( $stored['headers'][ $id ] ) ? $stored['headers'][ $id ] : array();
			$out['headers'][ $id ] = array(
				'enabled'  => ! empty( $row['enabled'] ),
				'value'    => isset( $row['value'] ) ? (string) $row['value'] : Catalog::recommended( $id ),
				'override' => ! empty( $row['override'] ),
			);
		}
		$out['remove_x_powered'] = ! empty( $stored['remove_x_powered'] );
		return $out;
	}

	/**
	 * @param array<string,mixed> $input Raw.
	 * @return array<string,mixed>
	 */
	public static function sanitize( $input ) {
		$out = self::defaults();
		if ( isset( $input['headers'] ) && is_array( $input['headers'] ) ) {
			foreach ( Catalog::sendable_ids() as $id ) {
				$row   = isset( $input['headers'][ $id ] ) && is_array( $input['headers'][ $id ] ) ? $input['headers'][ $id ] : array();
				$value = isset( $row['value'] ) ? sanitize_text_field( wp_unslash( (string) $row['value'] ) ) : Catalog::recommended( $id );
				if ( Catalog::HSTS === $id ) {
					$value = self::sanitize_hsts( $value );
				}
				$out['headers'][ $id ] = array(
					'enabled'  => ! empty( $row['enabled'] ),
					'value'    => $value,
					'override' => ! empty( $row['override'] ),
				);
			}
		}
		$out['remove_x_powered'] = ! empty( $input['remove_x_powered'] );
		return $out;
	}

	/**
	 * Strip preload. Keep max-age and optional includeSubDomains.
	 *
	 * @param string $value HSTS.
	 * @return string
	 */
	public static function sanitize_hsts( $value ) {
		$value = str_replace( 'preload', '', (string) $value );
		$value = trim( $value, " \t,;" );
		if ( ! preg_match( '/max-age\s*=\s*\d+/i', $value ) ) {
			return Catalog::recommended( Catalog::HSTS );
		}
		return $value;
	}

	/**
	 * @param array<string,mixed> $settings Settings.
	 * @return void
	 */
	public static function save( $settings ) {
		$current = self::get();
		$clean   = self::sanitize( $settings );
		if ( false === get_option( self::UNDO, false ) ) {
			update_option( self::UNDO, $current, false );
		}
		update_option( self::OPTION, $clean, false );
	}

	/**
	 * SH6: restore the snapshot from before this plugin changed anything.
	 *
	 * @return void
	 */
	public static function turn_all_off() {
		$undo = get_option( self::UNDO, false );
		if ( is_array( $undo ) ) {
			update_option( self::OPTION, self::sanitize( $undo ), false );
			return;
		}
		update_option( self::OPTION, self::defaults(), false );
	}

	/**
	 * Header lines that would be sent from current settings (SH5).
	 *
	 * @param array<string,mixed>|null $settings Settings.
	 * @return array<int,string>
	 */
	public static function preview_lines( $settings = null ) {
		if ( null === $settings ) {
			$settings = self::get();
		}
		$lines = array();
		foreach ( Catalog::sendable_ids() as $id ) {
			$row = isset( $settings['headers'][ $id ] ) ? $settings['headers'][ $id ] : array();
			if ( empty( $row['enabled'] ) ) {
				continue;
			}
			$lines[] = Catalog::http_name( $id ) . ': ' . ( isset( $row['value'] ) ? $row['value'] : '' );
		}
		return $lines;
	}
}
