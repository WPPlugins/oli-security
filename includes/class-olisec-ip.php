<?php
/**
 * Client IP resolution and IP range matching.
 *
 * @package OliSecurity
 */

if ( ! defined( 'ABSPATH' ) ) {
	exit;
}

/**
 * Resolves the client IP. REMOTE_ADDR is used unless the site opted in to a proxy header
 * AND the request comes from a configured trusted proxy.
 */
class Olisec_IP {

	/**
	 * Map of IP source settings to $_SERVER keys.
	 *
	 * @var array<string, string>
	 */
	const HEADERS = array(
		'x_forwarded_for'  => 'HTTP_X_FORWARDED_FOR',
		'cf_connecting_ip' => 'HTTP_CF_CONNECTING_IP',
		'x_real_ip'        => 'HTTP_X_REAL_IP',
	);

	/**
	 * Headers that reveal a reverse proxy or CDN in front of the site.
	 *
	 * @var array<string, string>
	 */
	const PROXY_HEADERS = array(
		'HTTP_X_FORWARDED_FOR'      => 'X-Forwarded-For',
		'HTTP_FORWARDED'            => 'Forwarded',
		'HTTP_X_REAL_IP'            => 'X-Real-IP',
		'HTTP_CF_CONNECTING_IP'     => 'CF-Connecting-IP',
		'HTTP_TRUE_CLIENT_IP'       => 'True-Client-IP',
		'HTTP_X_CLIENT_IP'          => 'X-Client-IP',
		'HTTP_X_CLUSTER_CLIENT_IP'  => 'X-Cluster-Client-IP',
		'HTTP_X_FORWARDED_HOST'     => 'X-Forwarded-Host',
		'HTTP_X_FORWARDED_PROTO'    => 'X-Forwarded-Proto',
		'HTTP_X_FORWARDED_SERVER'   => 'X-Forwarded-Server',
		'HTTP_VIA'                  => 'Via',
		'HTTP_X_ORIGINAL_FORWARDED' => 'X-Original-Forwarded-For',
	);

	/**
	 * Private, loopback, link-local, shared (CGNAT) and unspecified ranges: a REMOTE_ADDR
	 * in these ranges is a load balancer, proxy or local tool, never an internet client.
	 *
	 * @var string[]
	 */
	const NON_PUBLIC_RANGES = array(
		'10.0.0.0/8',
		'172.16.0.0/12',
		'192.168.0.0/16',
		'127.0.0.0/8',
		'100.64.0.0/10',
		'169.254.0.0/16',
		'0.0.0.0/8',
		'::1/128',
		'::/128',
		'fc00::/7',
		'fe80::/10',
	);

	const DETECTED_OPTION = 'olisec_proxy_detected';

	/**
	 * How long a learned proxy range stays in effect (7 days).
	 */
	const RANGE_TTL = 604800;

	/**
	 * Returns the client IP for the current request.
	 *
	 * @return string Empty string when no valid IP is available.
	 */
	public static function get_client_ip() {
		if ( defined( 'WP_CLI' ) && WP_CLI ) {
			return 'cli';
		}
		$ip = self::resolve(
			self::server_vars(),
			(string) Olisec_Settings::get( 'ip_source' ),
			(array) Olisec_Settings::get( 'trusted_proxies' )
		);

		/**
		 * Filters the resolved client IP.
		 *
		 * @param string $ip Client IP (may be empty).
		 */
		return (string) apply_filters( 'olisec_client_ip', $ip );
	}

	/**
	 * Pure resolution logic (unit tested).
	 *
	 * @param array<string, string> $server          Server variables.
	 * @param string                $source          One of remote_addr, x_forwarded_for, cf_connecting_ip, x_real_ip.
	 * @param string[]              $trusted_proxies Trusted proxy IPs or CIDR ranges.
	 * @return string
	 */
	public static function resolve( array $server, $source, array $trusted_proxies ) {
		$remote = isset( $server['REMOTE_ADDR'] ) ? self::normalize( $server['REMOTE_ADDR'] ) : '';

		if ( '' === $remote || 'remote_addr' === $source || ! isset( self::HEADERS[ $source ] ) ) {
			return $remote;
		}

		if ( ! self::in_ranges( $remote, $trusted_proxies ) ) {
			return $remote;
		}

		$header = self::HEADERS[ $source ];
		if ( empty( $server[ $header ] ) ) {
			return $remote;
		}

		if ( 'x_forwarded_for' !== $source ) {
			$candidate = self::normalize( $server[ $header ] );
			return '' !== $candidate ? $candidate : $remote;
		}

		// Walk the chain right to left: the right-most entry not belonging to a trusted proxy is the client.
		$chain = array_reverse( array_map( 'trim', explode( ',', $server[ $header ] ) ) );
		$last  = '';
		foreach ( $chain as $entry ) {
			$candidate = self::normalize( $entry );
			if ( '' === $candidate ) {
				// A malformed hop means anything further left cannot be trusted.
				break;
			}
			$last = $candidate;
			if ( ! self::in_ranges( $candidate, $trusted_proxies ) ) {
				return $candidate;
			}
		}

		return '' !== $last ? $last : $remote;
	}

	/**
	 * Validates and normalises an IP, stripping an IPv4 port suffix and IPv6 brackets.
	 *
	 * IPv4-mapped IPv6 addresses (::ffff:192.0.2.1, as reported by dual-stack servers) are
	 * converted to plain IPv4 so they match IPv4 allowlists, proxies and lockouts.
	 *
	 * @param string $ip Raw IP.
	 * @return string Normalised IP or empty string.
	 */
	public static function normalize( $ip ) {
		$ip = trim( (string) $ip );

		if ( preg_match( '/^\[([0-9a-fA-F:.]+)\](?::\d+)?$/', $ip, $m ) ) {
			$ip = $m[1];
		} elseif ( preg_match( '/^(\d{1,3}(?:\.\d{1,3}){3}):\d+$/', $ip, $m ) ) {
			$ip = $m[1];
		}

		if ( false === filter_var( $ip, FILTER_VALIDATE_IP ) ) {
			return '';
		}

		$packed = inet_pton( $ip );
		if ( false === $packed ) {
			return '';
		}
		$packed = self::unmap( $packed );
		return (string) inet_ntop( $packed );
	}

	/**
	 * Converts a packed IPv4-mapped IPv6 address to packed IPv4.
	 *
	 * @param string $packed Packed address.
	 * @return string
	 */
	private static function unmap( $packed ) {
		if ( 16 === strlen( $packed ) && 0 === strncmp( $packed, str_repeat( "\0", 10 ) . "\xff\xff", 12 ) ) {
			return substr( $packed, 12 );
		}
		return $packed;
	}

	/**
	 * Whether an address can belong to an internet client (not private, loopback, etc.).
	 *
	 * @param string $ip IP address.
	 * @return bool
	 */
	public static function is_public( $ip ) {
		return false !== filter_var( $ip, FILTER_VALIDATE_IP ) && ! self::in_ranges( $ip, self::NON_PUBLIC_RANGES );
	}

	/**
	 * Proxy headers present in a set of server variables.
	 *
	 * @param array<string, mixed> $server Server variables.
	 * @return string[] Header names.
	 */
	public static function proxy_headers_present( array $server ) {
		$found = array();
		foreach ( self::PROXY_HEADERS as $key => $name ) {
			if ( ! empty( $server[ $key ] ) ) {
				$found[] = $name;
			}
		}
		return $found;
	}

	/**
	 * Whether a proxy configuration (header source + trusted proxies) is in place.
	 *
	 * @return bool
	 */
	public static function proxy_configured() {
		return 'remote_addr' !== Olisec_Settings::get( 'ip_source' ) && array() !== (array) Olisec_Settings::get( 'trusted_proxies' );
	}

	/**
	 * Whether a resolved client IP is probably shared by many visitors (a proxy, CDN node or
	 * load balancer), in which case IP lockouts would lock out everyone behind it.
	 *
	 * Only signals an attacker cannot forge are used: a non-public REMOTE_ADDR, an address
	 * listed as trusted proxy (the real client header was missing), or a proxy range learned
	 * from administrators' own requests. Proxy headers on other requests are ignored here,
	 * otherwise anyone could disable IP lockouts by sending such a header.
	 *
	 * @param string $ip Resolved client IP.
	 * @return bool
	 */
	public static function is_shared( $ip ) {
		if ( '' === $ip ) {
			return false;
		}
		return ! self::is_public( $ip ) || self::in_ranges( $ip, (array) Olisec_Settings::get( 'trusted_proxies' ) );
	}

	/**
	 * Whether REMOTE_ADDR is a private, loopback or carrier-grade NAT address.
	 *
	 * @param string $ip IP address.
	 * @return bool
	 */
	public static function is_proxy_signal_address( $ip ) {
		if ( '' === $ip || false === filter_var( $ip, FILTER_VALIDATE_IP ) ) {
			return false;
		}
		return self::in_ranges(
			$ip,
			array(
				'10.0.0.0/8',
				'172.16.0.0/12',
				'192.168.0.0/16',
				'127.0.0.0/8',
				'::1/128',
				'fc00::/7',
				'100.64.0.0/10',
			)
		);
	}

	/**
	 * Proxy detection data learned from administrators' requests.
	 *
	 * @return array{ranges: string[], headers: string[], remote: string, last: int}
	 */
	public static function detected() {
		$data = self::load_detection();
		return array(
			'ranges'  => $data['ranges'],
			'headers' => $data['headers'],
			'remote'  => $data['remote'],
			'last'    => $data['last'],
		);
	}

	/**
	 * Stored detection with expired ranges removed.
	 *
	 * A range without its own expiry uses `last` plus RANGE_TTL. Ranges past that
	 * time no longer pause IP lockouts.
	 *
	 * @return array{ranges: string[], range_expires: array<string, int>, headers: string[], remote: string, last: int}
	 */
	public static function load_detection() {
		$data    = get_option( self::DETECTED_OPTION );
		$data    = is_array( $data ) ? $data : array();
		$now     = time();
		$expires = isset( $data['range_expires'] ) && is_array( $data['range_expires'] ) ? $data['range_expires'] : array();
		$last    = isset( $data['last'] ) ? (int) $data['last'] : 0;
		$ranges  = array();
		$kept    = array();
		foreach ( isset( $data['ranges'] ) ? (array) $data['ranges'] : array() as $range ) {
			$range = (string) $range;
			if ( ! self::is_valid_range( $range ) ) {
				continue;
			}
			if ( isset( $expires[ $range ] ) ) {
				$until = (int) $expires[ $range ];
			} elseif ( $last > 0 ) {
				$until = $last + self::RANGE_TTL;
			} else {
				$until = $now + self::RANGE_TTL;
			}
			if ( $until <= $now ) {
				continue;
			}
			$ranges[]       = $range;
			$kept[ $range ] = $until;
		}
		return array(
			'ranges'        => array_values( $ranges ),
			'range_expires' => $kept,
			'headers'       => isset( $data['headers'] ) ? array_map( 'strval', (array) $data['headers'] ) : array(),
			'remote'        => isset( $data['remote'] ) ? (string) $data['remote'] : '',
			'last'          => $last,
		);
	}

	/**
	 * Deletes proxy detection data stored by older versions.
	 *
	 * @return void
	 */
	public static function forget() {
		delete_option( self::DETECTED_OPTION );
	}

	/**
	 * Whether every proxy header on the request carries an address other than REMOTE_ADDR.
	 *
	 * @param array<string, mixed> $server Server variables.
	 * @param string               $remote Normalised REMOTE_ADDR.
	 * @return bool
	 */
	public static function headers_all_differ( array $server, $remote ) {
		if ( '' === $remote || ! self::proxy_headers_present( $server ) ) {
			return false;
		}
		return ! self::header_matches_remote( $server, $remote );
	}

	/**
	 * Privacy-truncated form of an IP address for audit records (/24 or /48).
	 *
	 * @param string $ip IP address.
	 * @return string CIDR network, or an empty string when the address is not valid.
	 */
	public static function truncate( $ip ) {
		$ip = self::normalize( (string) $ip );
		if ( '' === $ip ) {
			return '';
		}
		return self::network_of( $ip );
	}

	/**
	 * Network range (/24 for IPv4, /48 for IPv6) around an address.
	 *
	 * @param string $ip IP address.
	 * @return string CIDR.
	 */
	public static function network_of( $ip ) {
		$packed = inet_pton( $ip );
		if ( false === $packed ) {
			return '';
		}
		if ( 4 === strlen( $packed ) ) {
			return inet_ntop( substr( $packed, 0, 3 ) . "\0" ) . '/24';
		}
		return inet_ntop( substr( $packed, 0, 6 ) . str_repeat( "\0", 10 ) ) . '/48';
	}

	/**
	 * Whether a proxy header already reports the same client as REMOTE_ADDR.
	 *
	 * Typical when the host has applied real_ip in front of a CDN. In that case
	 * REMOTE_ADDR is the visitor, not a shared proxy node, and must not be recorded
	 * as a range for which IP lockouts are paused.
	 *
	 * @param array<string, mixed> $server Server variables.
	 * @param string               $remote Normalised REMOTE_ADDR.
	 * @return bool
	 */
	public static function header_matches_remote( array $server, $remote ) {
		if ( '' === $remote ) {
			return false;
		}
		foreach ( array( 'HTTP_CF_CONNECTING_IP', 'HTTP_X_REAL_IP', 'HTTP_TRUE_CLIENT_IP' ) as $key ) {
			if ( ! empty( $server[ $key ] ) && self::normalize( (string) $server[ $key ] ) === $remote ) {
				return true;
			}
		}
		if ( ! empty( $server['HTTP_X_FORWARDED_FOR'] ) ) {
			foreach ( array_map( 'trim', explode( ',', (string) $server['HTTP_X_FORWARDED_FOR'] ) ) as $entry ) {
				if ( self::normalize( $entry ) === $remote ) {
					return true;
				}
			}
		}
		return false;
	}

	/**
	 * Diagnoses the client IP setup for the current request.
	 *
	 * @return array{problem: bool, remote: string, client: string, headers: string[], private_remote: bool, shared: bool}
	 */
	public static function diagnose() {
		$server = self::server_vars();
		$remote = isset( $server['REMOTE_ADDR'] ) ? self::normalize( $server['REMOTE_ADDR'] ) : '';
		$client = self::get_client_ip();

		$headers = self::proxy_headers_present( $server );
		$private = self::is_proxy_signal_address( $remote );
		$proxies = (array) Olisec_Settings::get( 'trusted_proxies' );
		$matched = '' !== $remote && self::in_ranges( $remote, $proxies );
		$source  = (string) Olisec_Settings::get( 'ip_source' );
		$shared  = self::is_shared( $client );
		// A public REMOTE_ADDR with the default source never raises the notice.
		$problem = ( $private && ! $matched ) || ( 'remote_addr' !== $source && array() === $proxies );

		return array(
			'problem'        => $problem,
			'remote'         => $remote,
			'client'         => $client,
			'headers'        => $headers,
			'private_remote' => $private,
			'shared'         => $shared,
		);
	}

	/**
	 * Sanitised copy of the server variables used for IP resolution and proxy detection.
	 *
	 * @return array<string, string>
	 */
	public static function server_vars() {
		$server = array();
		$keys   = array_unique( array_merge( array( 'REMOTE_ADDR' ), array_values( self::HEADERS ), array_keys( self::PROXY_HEADERS ) ) );
		foreach ( $keys as $key ) {
			if ( isset( $_SERVER[ $key ] ) && is_string( $_SERVER[ $key ] ) ) {
				$server[ $key ] = sanitize_text_field( wp_unslash( $_SERVER[ $key ] ) );
			}
		}
		return $server;
	}

	/**
	 * Whether a string is a valid IP or CIDR range.
	 *
	 * @param string $range IP or CIDR.
	 * @return bool
	 */
	public static function is_valid_range( $range ) {
		return null !== self::range_parts( $range );
	}

	/**
	 * Why a range cannot be stored, or an empty string when it can.
	 *
	 * The allowlist stops at /24 and /48, and also refuses 0.0.0.0/0, ::/0, private
	 * ranges and any other whole network. A single address is still accepted.
	 * Trusted proxies may be as wide as the published CDN ranges: /12 and /32.
	 *
	 * @param string $range   IP or CIDR.
	 * @param string $context lockout_allowlist or trusted_proxies.
	 * @return string wide|private|whole or empty.
	 */
	public static function range_problem( $range, $context ) {
		$parts = self::range_parts( $range );
		if ( null === $parts ) {
			return 'invalid';
		}
		if ( 0 === $parts['bits'] ) {
			return 'whole';
		}
		$limit = 'trusted_proxies' === $context ? ( $parts['v4'] ? 12 : 32 ) : ( $parts['v4'] ? 24 : 48 );
		if ( $parts['bits'] < $limit ) {
			return 'wide';
		}
		if ( 'lockout_allowlist' === $context && $parts['bits'] < $parts['max'] && ! self::is_public( $parts['ip'] ) ) {
			return 'private';
		}
		return '';
	}

	/**
	 * Whether every address of $inner is inside $outer.
	 *
	 * @param string $outer IP or CIDR.
	 * @param string $inner IP or CIDR.
	 * @return bool
	 */
	public static function range_covers( $outer, $inner ) {
		$outer_parts = self::range_parts( $outer );
		$inner_parts = self::range_parts( $inner );
		if ( null === $outer_parts || null === $inner_parts || $outer_parts['v4'] !== $inner_parts['v4'] ) {
			return false;
		}
		if ( $inner_parts['bits'] < $outer_parts['bits'] ) {
			return false;
		}
		return self::in_range( $inner_parts['ip'], $outer );
	}

	/**
	 * Parsed IP and prefix, or null when the text is not an IP or CIDR.
	 *
	 * @param string $range IP or CIDR.
	 * @return array{ip: string, bits: int, max: int, v4: bool}|null
	 */
	private static function range_parts( $range ) {
		$parts = explode( '/', trim( (string) $range ), 2 );
		$raw   = isset( $parts[0] ) ? trim( $parts[0] ) : '';
		if ( preg_match( '/^\[(.+)\]$/', $raw, $match ) ) {
			$raw = $match[1];
		}
		if ( false === filter_var( $raw, FILTER_VALIDATE_IP ) ) {
			return null;
		}
		$v4  = false !== filter_var( $raw, FILTER_VALIDATE_IP, FILTER_FLAG_IPV4 );
		$max = $v4 ? 32 : 128;
		$ip  = self::normalize( $raw );
		if ( '' === $ip ) {
			return null;
		}
		if ( ! isset( $parts[1] ) || '' === $parts[1] ) {
			return array(
				'ip'   => $ip,
				'bits' => $max,
				'max'  => $max,
				'v4'   => $v4,
			);
		}
		if ( ! ctype_digit( $parts[1] ) || (int) $parts[1] > $max ) {
			return null;
		}
		return array(
			'ip'   => $ip,
			'bits' => (int) $parts[1],
			'max'  => $max,
			'v4'   => $v4,
		);
	}

	/**
	 * Whether an IP is inside any of the ranges.
	 *
	 * @param string   $ip     IP address.
	 * @param string[] $ranges IPs or CIDR ranges.
	 * @return bool
	 */
	public static function in_ranges( $ip, array $ranges ) {
		foreach ( $ranges as $range ) {
			if ( self::in_range( $ip, (string) $range ) ) {
				return true;
			}
		}
		return false;
	}

	/**
	 * Whether an IP is inside a single IP or CIDR range (IPv4 and IPv6).
	 *
	 * @param string $ip    IP address.
	 * @param string $range IP or CIDR.
	 * @return bool
	 */
	public static function in_range( $ip, $range ) {
		if ( ! self::is_valid_range( $range ) || false === filter_var( $ip, FILTER_VALIDATE_IP ) ) {
			return false;
		}

		$parts     = explode( '/', trim( $range ), 2 );
		$ip_bin    = inet_pton( $ip );
		$range_bin = inet_pton( $parts[0] );

		if ( false === $ip_bin || false === $range_bin ) {
			return false;
		}

		$bits    = isset( $parts[1] ) ? (int) $parts[1] : strlen( $range_bin ) * 8;
		$ip_bin  = self::unmap( $ip_bin );
		$ip_bits = strlen( $ip_bin );
		if ( 4 === $ip_bits && 16 === strlen( $range_bin ) ) {
			// IPv4 client against an IPv6 range: compare as an IPv4-mapped address.
			$ip_bin = str_repeat( "\0", 10 ) . "\xff\xff" . $ip_bin;
		} elseif ( 16 === $ip_bits && 4 === strlen( $range_bin ) ) {
			return false;
		}

		$full_bytes = intdiv( $bits, 8 );
		if ( $full_bytes > 0 && 0 !== substr_compare( $ip_bin, $range_bin, 0, $full_bytes ) ) {
			return false;
		}

		$remaining = $bits % 8;
		if ( 0 === $remaining ) {
			return true;
		}

		$mask = ( 0xFF << ( 8 - $remaining ) ) & 0xFF;
		return ( ord( $ip_bin[ $full_bytes ] ) & $mask ) === ( ord( $range_bin[ $full_bytes ] ) & $mask );
	}
}
