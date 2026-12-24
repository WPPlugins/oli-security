<?php
/**
 * Symmetric encryption of secrets at rest, with key fingerprints and rotation.
 *
 * @package OliSecurity
 */

if ( ! defined( 'ABSPATH' ) ) {
	exit;
}

/**
 * Encrypts small secrets (TOTP keys) with XSalsa20-Poly1305 (libsodium secretbox).
 *
 * Key material, in order of preference:
 *
 * 1. OLISEC_ENCRYPTION_KEY, when defined (recommended).
 * 2. wp_salt( 'secure_auth' ), i.e. SECURE_AUTH_KEY . SECURE_AUTH_SALT.
 * 3. OLISEC_PREVIOUS_ENCRYPTION_KEYS (string or array): retired key material, for example
 *    the old salts after a rotation.
 *
 * The first entry encrypts; every entry can decrypt. Each encryption key is derived with
 * HKDF-SHA256 per purpose. Ciphertexts carry a fingerprint of the key material that
 * produced them ("olisec2:<fingerprint>:<base64>"), so the right key is picked directly and
 * values encrypted with an older key are detected and re-encrypted with the current one.
 * The fingerprint is an HMAC of a derived key and reveals nothing about the key itself.
 */
class Olisec_Crypto {

	const PREFIX    = 'olisec2:';
	const PREFIX_V1 = 'olisec1:';
	const STATE     = 'olisec_crypto_state';

	/**
	 * Key material, current first, indexed by fingerprint.
	 *
	 * @return array<string, array{source: string, ikm: string}>
	 */
	public static function keys() {
		$list = array();

		if ( defined( 'OLISEC_ENCRYPTION_KEY' ) && is_string( OLISEC_ENCRYPTION_KEY ) && '' !== OLISEC_ENCRYPTION_KEY ) {
			$list[] = array(
				'source' => 'constant',
				'ikm'    => OLISEC_ENCRYPTION_KEY,
			);
		}

		$list[] = array(
			'source' => 'salts',
			'ikm'    => wp_salt( 'secure_auth' ),
		);

		if ( defined( 'OLISEC_PREVIOUS_ENCRYPTION_KEYS' ) ) {
			foreach ( (array) OLISEC_PREVIOUS_ENCRYPTION_KEYS as $previous ) {
				if ( is_string( $previous ) && '' !== $previous ) {
					$list[] = array(
						'source' => 'previous',
						'ikm'    => $previous,
					);
				}
			}
		}

		/**
		 * Filters the key material. The first entry encrypts, all entries decrypt.
		 *
		 * Use it to load keys from a secrets manager. Each entry is an array with
		 * "source" (label) and "ikm" (secret string).
		 *
		 * @param array[] $list Key material.
		 */
		$list = (array) apply_filters( 'olisec_encryption_keys', $list );

		$keys = array();
		foreach ( $list as $entry ) {
			if ( ! is_array( $entry ) || empty( $entry['ikm'] ) || ! is_string( $entry['ikm'] ) ) {
				continue;
			}
			$fingerprint = self::fingerprint( $entry['ikm'] );
			if ( ! isset( $keys[ $fingerprint ] ) ) {
				$keys[ $fingerprint ] = array(
					'source' => isset( $entry['source'] ) ? (string) $entry['source'] : 'custom',
					'ikm'    => $entry['ikm'],
				);
			}
		}
		return $keys;
	}

	/**
	 * Fingerprint of key material (16 hex characters).
	 *
	 * @param string $ikm Key material.
	 * @return string
	 */
	public static function fingerprint( $ikm ) {
		$derived = hash_hkdf( 'sha256', $ikm, 32, 'oli-security:fingerprint' );
		return substr( hash_hmac( 'sha256', 'olisec-key-fingerprint', $derived ), 0, 16 );
	}

	/**
	 * Fingerprint of the key currently used for encryption.
	 *
	 * @return string
	 */
	public static function current_fingerprint() {
		$keys = self::keys();
		return (string) key( $keys );
	}

	/**
	 * Source of the current key: "constant", "salts" or a custom label.
	 *
	 * @return string
	 */
	public static function current_source() {
		$keys = self::keys();
		$key  = reset( $keys );
		return $key ? $key['source'] : '';
	}

	/**
	 * Derives the 32-byte encryption key for a purpose.
	 *
	 * @param string $ikm     Key material.
	 * @param string $context Purpose label.
	 * @return string Raw key.
	 */
	private static function derive( $ikm, $context ) {
		return hash_hkdf( 'sha256', $ikm, SODIUM_CRYPTO_SECRETBOX_KEYBYTES, 'oli-security:' . $context );
	}

	/**
	 * Encrypts a value with the current key.
	 *
	 * @param string $plaintext Value.
	 * @param string $context   Purpose label (binds the ciphertext to its use).
	 * @return string Encoded ciphertext.
	 */
	public static function encrypt( $plaintext, $context = 'default' ) {
		$keys        = self::keys();
		$fingerprint = (string) key( $keys );
		$nonce       = random_bytes( SODIUM_CRYPTO_SECRETBOX_NONCEBYTES );
		$cipher      = sodium_crypto_secretbox( (string) $plaintext, $nonce, self::derive( $keys[ $fingerprint ]['ikm'], $context ) );

		return self::PREFIX . $fingerprint . ':' . base64_encode( $nonce . $cipher ); // phpcs:ignore WordPress.PHP.DiscouragedPHPFunctions.obfuscation_base64_encode -- Binary-safe storage of ciphertext, not obfuscation.
	}

	/**
	 * Decrypts a value produced by encrypt(), with any known key.
	 *
	 * @param string    $encoded     Encoded ciphertext.
	 * @param string    $context     Purpose label used for encryption.
	 * @param bool|null $needs_rekey Set to true when the value should be re-encrypted with the current key.
	 * @return string|false Plaintext or false when no known key can authenticate the value.
	 */
	public static function decrypt( $encoded, $context = 'default', &$needs_rekey = null ) {
		$needs_rekey = false;
		if ( ! is_string( $encoded ) ) {
			return false;
		}

		$keys    = self::keys();
		$current = (string) key( $keys );

		if ( 0 === strpos( $encoded, self::PREFIX ) ) {
			$parts = explode( ':', substr( $encoded, strlen( self::PREFIX ) ), 2 );
			if ( 2 !== count( $parts ) || ! isset( $keys[ $parts[0] ] ) ) {
				return false;
			}
			$plain       = self::open( $parts[1], $keys[ $parts[0] ]['ikm'], $context );
			$needs_rekey = false !== $plain && $parts[0] !== $current;
			return $plain;
		}

		if ( 0 === strpos( $encoded, self::PREFIX_V1 ) ) {
			// Version 1 values carry no fingerprint: try every key.
			foreach ( $keys as $key ) {
				$plain = self::open( substr( $encoded, strlen( self::PREFIX_V1 ) ), $key['ikm'], $context );
				if ( false !== $plain ) {
					$needs_rekey = true;
					return $plain;
				}
			}
		}

		return false;
	}

	/**
	 * Re-encrypts a value with the current key when needed.
	 *
	 * @param string $encoded Encoded ciphertext.
	 * @param string $context Purpose label.
	 * @return string|false|null New ciphertext, null when already current, false when unreadable.
	 */
	public static function reencrypt( $encoded, $context ) {
		$plain = self::decrypt( $encoded, $context, $needs_rekey );
		if ( false === $plain ) {
			return false;
		}
		return $needs_rekey ? self::encrypt( $plain, $context ) : null;
	}

	/**
	 * Opens a base64 payload with one key.
	 *
	 * @param string $payload Base64 nonce + ciphertext.
	 * @param string $ikm     Key material.
	 * @param string $context Purpose label.
	 * @return string|false
	 */
	private static function open( $payload, $ikm, $context ) {
		$raw = base64_decode( $payload, true ); // phpcs:ignore WordPress.PHP.DiscouragedPHPFunctions.obfuscation_base64_decode -- Binary-safe storage of ciphertext, not obfuscation.
		if ( false === $raw || strlen( $raw ) < SODIUM_CRYPTO_SECRETBOX_NONCEBYTES + SODIUM_CRYPTO_SECRETBOX_MACBYTES ) {
			return false;
		}

		$nonce  = substr( $raw, 0, SODIUM_CRYPTO_SECRETBOX_NONCEBYTES );
		$cipher = substr( $raw, SODIUM_CRYPTO_SECRETBOX_NONCEBYTES );

		try {
			$plain = sodium_crypto_secretbox_open( $cipher, $nonce, self::derive( $ikm, $context ) );
		} catch ( Exception $e ) {
			return false;
		}

		return false === $plain ? false : $plain;
	}

	/*
	 * ------------------------------------------------------------------
	 * Key state: fingerprint, version and unreadable secrets.
	 * ------------------------------------------------------------------
	 */

	/**
	 * Stored key state.
	 *
	 * @return array{fingerprint: string, source: string, version: int, changed: int, checked: int, unreadable: int[]}
	 */
	public static function state() {
		$state = get_option( self::STATE );
		$state = is_array( $state ) ? $state : array();
		return array(
			'fingerprint' => isset( $state['fingerprint'] ) ? (string) $state['fingerprint'] : '',
			'source'      => isset( $state['source'] ) ? (string) $state['source'] : '',
			'version'     => isset( $state['version'] ) ? (int) $state['version'] : 0,
			'changed'     => isset( $state['changed'] ) ? (int) $state['changed'] : 0,
			'checked'     => isset( $state['checked'] ) ? (int) $state['checked'] : 0,
			'unreadable'  => isset( $state['unreadable'] ) ? array_map( 'intval', (array) $state['unreadable'] ) : array(),
		);
	}

	/**
	 * Saves the key state.
	 *
	 * @param array<string, mixed> $state State.
	 * @return void
	 */
	private static function save_state( array $state ) {
		update_option( self::STATE, $state, true );
	}

	/**
	 * Detects a key change (new constant, rotated salts) and bumps the key version.
	 *
	 * @return bool Whether the key changed since the last call.
	 */
	public static function detect_key_change() {
		$state       = self::state();
		$fingerprint = self::current_fingerprint();
		if ( $state['fingerprint'] === $fingerprint ) {
			return false;
		}

		$first                = '' === $state['fingerprint'];
		$state['fingerprint'] = $fingerprint;
		$state['source']      = self::current_source();
		$state['version']     = $state['version'] + 1;
		$state['changed']     = time();
		self::save_state( $state );

		if ( ! $first ) {
			$version = (int) $state['version'];
			$log     = static function () use ( $fingerprint, $state, $version ) {
				Olisec_Activity_Log::log(
					'crypto_key_changed',
					/* translators: %d: key version. */
					sprintf( __( 'The encryption key changed (key version %d). Stored secrets are being re-encrypted.', 'oli-security' ), $version ),
					array(
						'user'    => 0,
						'ip'      => '',
						'context' => array(
							'fingerprint' => $fingerprint,
							'source'      => $state['source'],
						),
					)
				);
			};
			if ( did_action( 'init' ) ) {
				$log();
			} else {
				add_action( 'init', $log, 20 );
			}
		}

		/**
		 * Fires when the encryption key differs from the one recorded last time.
		 *
		 * @param int  $version Key version.
		 * @param bool $first   Whether this is the first recorded key.
		 */
		do_action( 'olisec_encryption_key_changed', $state['version'], $first );

		return ! $first;
	}

	/**
	 * Records the result of a full check of stored secrets.
	 *
	 * @param int[] $unreadable User IDs whose secret cannot be decrypted.
	 * @return void
	 */
	public static function set_unreadable( array $unreadable ) {
		$state               = self::state();
		$state['unreadable'] = array_slice( array_values( array_unique( array_map( 'intval', $unreadable ) ) ), 0, 1000 );
		$state['checked']    = time();
		if ( '' === $state['fingerprint'] ) {
			$state['fingerprint'] = self::current_fingerprint();
			$state['source']      = self::current_source();
			$state['version']     = 1;
		}
		self::save_state( $state );
	}

	/**
	 * Adds or removes one user from the unreadable list.
	 *
	 * @param int  $user_id    User ID.
	 * @param bool $unreadable Whether the user's secret is unreadable.
	 * @return bool Whether the list changed.
	 */
	public static function flag_unreadable( $user_id, $unreadable ) {
		$state = self::state();
		$list  = $state['unreadable'];
		$found = in_array( (int) $user_id, $list, true );
		if ( $found === (bool) $unreadable ) {
			return false;
		}
		$list                = $unreadable ? array_merge( $list, array( (int) $user_id ) ) : array_diff( $list, array( (int) $user_id ) );
		$state['unreadable'] = array_slice( array_values( $list ), 0, 1000 );
		self::save_state( $state );
		return true;
	}
}
