<?php
/**
 * Header toggles. All off by default (installing changes nothing).
 *
 * @package Cokama\SecurityHeaders
 */

namespace Cokama\SecurityHeaders\Support;

/**
 * Settings option, HSTS sanitiser, and per-header value checks.
 */
final class Settings {

	const OPTION       = 'cokama_sh_settings';
	const UNDO         = 'cokama_sh_undo';
	const FORGET_UNTIL = 'cokama_sh_hsts_forget_until';

	/**
	 * Validation errors from the last sanitize() call.
	 *
	 * @var array<int,string>
	 */
	private static $last_errors = array();

	/**
	 * Warnings from the last sanitize() call.
	 *
	 * @var array<int,string>
	 */
	private static $last_warnings = array();

	/**
	 * Return the default settings array. Every header starts off.
	 *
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
		);
	}

	/**
	 * Store defaults once if the option is missing. Autoload is on because
	 * Sender reads this on every front-end request.
	 *
	 * @return void
	 */
	public static function defaults_if_missing() {
		if ( false === get_option( self::OPTION, false ) ) {
			add_option( self::OPTION, self::defaults(), '', true );
		}
	}

	/**
	 * Return merged settings for the current site.
	 *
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
	 * Sanitize posted settings. Invalid header values are dropped and the
	 * previous value is kept. Errors and warnings are stored for the notice.
	 *
	 * @param array<string,mixed> $input Raw.
	 * @return array<string,mixed>
	 */
	public static function sanitize( $input ) {
		self::$last_errors   = array();
		self::$last_warnings = array();
		$previous            = self::get();
		$out                 = self::defaults();
		if ( isset( $input['headers'] ) && is_array( $input['headers'] ) ) {
			foreach ( Catalog::sendable_ids() as $id ) {
				$row      = isset( $input['headers'][ $id ] ) && is_array( $input['headers'][ $id ] ) ? $input['headers'][ $id ] : array();
				$incoming = isset( $row['value'] ) ? sanitize_text_field( wp_unslash( (string) $row['value'] ) ) : Catalog::recommended( $id );
				$kept     = isset( $previous['headers'][ $id ]['value'] ) ? (string) $previous['headers'][ $id ]['value'] : Catalog::recommended( $id );
				$checked  = self::validate_header_value( $id, $incoming );
				if ( ! $checked['ok'] ) {
					self::$last_errors[] = $checked['error'];
					$incoming            = $kept;
				} else {
					$incoming = $checked['value'];
				}
				$out['headers'][ $id ] = array(
					'enabled'  => ! empty( $row['enabled'] ),
					'value'    => $incoming,
					'override' => ! empty( $row['override'] ),
				);
			}
		}
		$out['remove_x_powered'] = ! empty( $input['remove_x_powered'] );
		$hsts                    = isset( $out['headers'][ Catalog::HSTS ]['value'] ) ? (string) $out['headers'][ Catalog::HSTS ]['value'] : '';
		if ( self::hsts_needs_warning( $hsts ) && ! empty( $out['headers'][ Catalog::HSTS ]['enabled'] ) ) {
			self::$last_warnings[] = self::hsts_warning_text();
		}
		return $out;
	}

	/**
	 * Return errors from the last sanitize() call.
	 *
	 * @return array<int,string>
	 */
	public static function last_errors() {
		return self::$last_errors;
	}

	/**
	 * Return warnings from the last sanitize() call.
	 *
	 * @return array<int,string>
	 */
	public static function last_warnings() {
		return self::$last_warnings;
	}

	/**
	 * Validate one header value. HSTS is rebuilt from parsed directives.
	 *
	 * @param string $id    Catalog id.
	 * @param string $value Raw value.
	 * @return array{ok:bool,value:string,error:string}
	 */
	public static function validate_header_value( $id, $value ) {
		$value = trim( (string) $value );
		if ( Catalog::HSTS === $id ) {
			return array(
				'ok'    => true,
				'value' => self::sanitize_hsts( $value ),
				'error' => '',
			);
		}
		if ( Catalog::CSPRO === $id ) {
			if ( '' === $value ) {
				$value = Catalog::recommended( $id );
			}
			return array(
				'ok'    => true,
				'value' => $value,
				'error' => '',
			);
		}
		if ( Catalog::XCTO === $id ) {
			if ( 0 === strcasecmp( $value, 'nosniff' ) ) {
				return array(
					'ok'    => true,
					'value' => 'nosniff',
					'error' => '',
				);
			}
			return self::reject( $id, $value );
		}
		if ( Catalog::XFO === $id ) {
			$upper = strtoupper( $value );
			if ( 'DENY' === $upper || 'SAMEORIGIN' === $upper ) {
				return array(
					'ok'    => true,
					'value' => $upper,
					'error' => '',
				);
			}
			return self::reject( $id, $value );
		}
		if ( Catalog::REFERRER === $id ) {
			$lower = strtolower( $value );
			if ( in_array( $lower, Catalog::allowed_referrer_policies(), true ) ) {
				return array(
					'ok'    => true,
					'value' => $lower,
					'error' => '',
				);
			}
			return self::reject( $id, $value );
		}
		if ( Catalog::COOP === $id ) {
			$lower = strtolower( $value );
			if ( in_array( $lower, Catalog::allowed_coop_values(), true ) ) {
				return array(
					'ok'    => true,
					'value' => $lower,
					'error' => '',
				);
			}
			return self::reject( $id, $value );
		}
		if ( Catalog::PERMISSIONS === $id ) {
			if ( self::permissions_policy_is_valid( $value ) ) {
				return array(
					'ok'    => true,
					'value' => $value,
					'error' => '',
				);
			}
			return self::reject( $id, $value );
		}
		return array(
			'ok'    => true,
			'value' => $value,
			'error' => '',
		);
	}

	/**
	 * Rebuild an HSTS value from parsed directives only.
	 *
	 * Drops preload in any case and any unknown directive. Caps max-age at
	 * one year. Default when the value is empty or has no max-age is max-age=300.
	 *
	 * @param string $value HSTS.
	 * @return string
	 */
	public static function sanitize_hsts( $value ) {
		$parts       = preg_split( '/\s*;\s*/', (string) $value );
		$max_age     = null;
		$include_sub = false;
		$part_list   = is_array( $parts ) ? $parts : array();
		foreach ( $part_list as $part ) {
			$part = trim( (string) $part );
			if ( '' === $part ) {
				continue;
			}
			if ( preg_match( '/\bpreload\b/i', $part ) ) {
				continue;
			}
			if ( preg_match( '/^max-age\s*=\s*(\d+)$/i', $part, $match ) ) {
				$max_age = (int) $match[1];
				continue;
			}
			if ( 0 === strcasecmp( $part, 'includeSubDomains' ) ) {
				$include_sub = true;
			}
		}
		if ( null === $max_age ) {
			return Catalog::recommended( Catalog::HSTS );
		}
		if ( $max_age > Catalog::HSTS_MAX_AGE_CAP ) {
			$max_age = Catalog::HSTS_MAX_AGE_CAP;
		}
		if ( $max_age < 0 ) {
			$max_age = 0;
		}
		$out = 'max-age=' . $max_age;
		if ( $include_sub ) {
			$out .= '; includeSubDomains';
		}
		return $out;
	}

	/**
	 * Whether a sanitised HSTS value should show the long-lived warning.
	 *
	 * @param string $value Sanitised HSTS.
	 * @return bool
	 */
	public static function hsts_needs_warning( $value ) {
		$max = 0;
		if ( preg_match( '/max-age\s*=\s*(\d+)/i', (string) $value, $match ) ) {
			$max = (int) $match[1];
		}
		if ( $max > Catalog::HSTS_WARN_AGE ) {
			return true;
		}
		return (bool) preg_match( '/includeSubDomains/i', (string) $value );
	}

	/**
	 * Warning shown on save and under the HSTS field.
	 *
	 * @return string
	 */
	public static function hsts_warning_text() {
		return __( 'Browsers will keep forcing HTTPS for this max-age even after the plugin is turned off. includeSubDomains applies that to every subdomain. Deactivating this plugin cannot undo a value already stored in a browser.', 'cokama-security-headers' );
	}

	/**
	 * Whether Home URL is https.
	 *
	 * @return bool
	 */
	public static function home_is_https() {
		return 0 === strpos( (string) home_url( '/' ), 'https://' );
	}

	/**
	 * Persist settings. Autoload stays on.
	 *
	 * @param array<string,mixed> $settings Settings.
	 * @param bool                $forget_hsts Offer max-age=0 when turning HSTS off.
	 * @return array<string,mixed>
	 */
	public static function save( $settings, $forget_hsts = false ) {
		$current = self::get();
		$clean   = self::sanitize( $settings );
		if ( false === get_option( self::UNDO, false ) ) {
			update_option( self::UNDO, $current, false );
		}
		self::maybe_start_hsts_forget( $current, $clean, $forget_hsts );
		update_option( self::OPTION, $clean, true );
		return $clean;
	}

	/**
	 * Restore the snapshot from before this plugin changed anything.
	 *
	 * @param bool $forget_hsts Send max-age=0 for 30 days when HSTS was on.
	 * @return void
	 */
	public static function turn_all_off( $forget_hsts = true ) {
		$current = self::get();
		$undo    = get_option( self::UNDO, false );
		if ( is_array( $undo ) ) {
			$clean = self::sanitize( $undo );
		} else {
			$clean = self::defaults();
		}
		foreach ( Catalog::sendable_ids() as $id ) {
			$clean['headers'][ $id ]['enabled'] = false;
		}
		$clean['remove_x_powered'] = false;
		self::maybe_start_hsts_forget( $current, $clean, $forget_hsts );
		update_option( self::OPTION, $clean, true );
	}

	/**
	 * Unix time until which max-age=0 should be sent, or 0.
	 *
	 * @return int
	 */
	public static function hsts_forget_until() {
		return (int) get_option( self::FORGET_UNTIL, 0 );
	}

	/**
	 * Whether the max-age=0 forget period is still active.
	 *
	 * @return bool
	 */
	public static function hsts_forget_active() {
		$until = self::hsts_forget_until();
		return $until > time();
	}

	/**
	 * Header lines that would be sent from current settings.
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
			if ( Catalog::HSTS === $id && ! self::home_is_https() ) {
				continue;
			}
			$lines[] = Catalog::http_name( $id ) . ': ' . ( isset( $row['value'] ) ? $row['value'] : '' );
		}
		if ( self::hsts_forget_active() && self::home_is_https() ) {
			$hsts_on = ! empty( $settings['headers'][ Catalog::HSTS ]['enabled'] );
			if ( ! $hsts_on ) {
				$lines[] = 'Strict-Transport-Security: max-age=0';
			}
		}
		return $lines;
	}

	/**
	 * Start the 30-day max-age=0 window when HSTS is being turned off.
	 *
	 * @param array<string,mixed> $current Previous settings.
	 * @param array<string,mixed> $clean   Incoming settings.
	 * @param bool                $forget  User asked to send max-age=0.
	 * @return void
	 */
	private static function maybe_start_hsts_forget( $current, $clean, $forget ) {
		$was_on = ! empty( $current['headers'][ Catalog::HSTS ]['enabled'] );
		$now_on = ! empty( $clean['headers'][ Catalog::HSTS ]['enabled'] );
		if ( $now_on ) {
			delete_option( self::FORGET_UNTIL );
			return;
		}
		if ( $forget && $was_on ) {
			$until = time() + ( Catalog::HSTS_FORGET_DAYS * ( defined( 'DAY_IN_SECONDS' ) ? DAY_IN_SECONDS : 86400 ) );
			update_option( self::FORGET_UNTIL, $until, true );
		}
	}

	/**
	 * Whether a Permissions-Policy value is a list of feature=(...) items.
	 *
	 * @param string $value Value.
	 * @return bool
	 */
	private static function permissions_policy_is_valid( $value ) {
		$value = trim( (string) $value );
		if ( '' === $value ) {
			return false;
		}
		return (bool) preg_match( '/^[a-z0-9-]+\s*=\s*\([^)]*\)(\s*,\s*[a-z0-9-]+\s*=\s*\([^)]*\))*$/i', $value );
	}

	/**
	 * Build a rejection result that names the header and allowed values.
	 *
	 * @param string $id    Catalog id.
	 * @param string $value Rejected value.
	 * @return array{ok:bool,value:string,error:string}
	 */
	private static function reject( $id, $value ) {
		$help = Catalog::allowed_help( $id );
		return array(
			'ok'    => false,
			'value' => $value,
			'error' => sprintf(
				/* translators: 1: header name, 2: allowed values */
				__( '%1$s was not saved. Allowed values: %2$s. The previous value was kept.', 'cokama-security-headers' ),
				Catalog::http_name( $id ),
				$help
			),
		);
	}
}
