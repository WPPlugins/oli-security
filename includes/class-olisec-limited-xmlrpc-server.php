<?php
/**
 * XML-RPC server for limited mode (pingbacks + multicall disabled).
 *
 * @package OliSecurity
 */

if ( ! defined( 'ABSPATH' ) ) {
	exit;
}

if ( ! class_exists( 'wp_xmlrpc_server', false ) ) {
	require_once Olisec_Paths::includes_dir() . '/class-wp-xmlrpc-server.php';
}

/**
 * Extends core XML-RPC so IXR cannot re-expose removed methods after xmlrpc_methods.
 */
class Olisec_Limited_XMLRPC_Server extends wp_xmlrpc_server {

	/**
	 * Serves the request after removing limited-mode methods from IXR callbacks.
	 *
	 * @return void
	 */
	public function serve_request() {
		$this->setCapabilities();
		$this->callbacks = is_array( $this->methods ) ? $this->methods : array();
		foreach ( Olisec_Hardening::limited_removed_methods() as $name ) {
			unset( $this->callbacks[ $name ] );
		}
		// IXR setCallbacks() only appends system.* (including multicall).
		$this->setCallbacks();
		$this->callbacks['system.listMethods'] = array( $this, 'olisec_list_methods' );
		$this->callbacks['system.multicall']   = array( $this, 'olisec_multicall' );
		$this->serve();
	}

	/**
	 * Lists methods without advertising removed ones (including system.multicall).
	 *
	 * @param mixed $args Unused.
	 * @return string[]
	 */
	public function olisec_list_methods( $args = null ) {
		unset( $args );
		$removed = array_fill_keys( Olisec_Hardening::limited_removed_methods(), true );
		$out     = array();
		foreach ( array_keys( $this->callbacks ) as $name ) {
			if ( isset( $removed[ $name ] ) ) {
				continue;
			}
			$out[] = $name;
		}
		return array_reverse( $out );
	}

	/**
	 * Rejects multicall when it wraps a removed method; otherwise rejects multicall entirely
	 * (limited mode disables system.multicall).
	 *
	 * @param array $methodcalls Multicall payload.
	 * @return IXR_Error
	 */
	public function olisec_multicall( $methodcalls ) {
		$removed = array_fill_keys( Olisec_Hardening::limited_removed_methods(), true );
		if ( is_array( $methodcalls ) ) {
			foreach ( $methodcalls as $call ) {
				$name = '';
				if ( is_array( $call ) && isset( $call['methodName'] ) ) {
					$name = (string) $call['methodName'];
				}
				if ( isset( $removed[ $name ] ) ) {
					return new IXR_Error( 403, sprintf( 'XML-RPC method %s is disabled on this site.', $name ) );
				}
			}
		}
		return new IXR_Error( 403, 'XML-RPC method system.multicall is disabled on this site.' );
	}
}
