<?php
/**
 * Anti-bot integration: WooCommerce checkout (classic and block), registration and lost password.
 *
 * @package OliSecurity
 */

if ( ! defined( 'ABSPATH' ) ) {
	exit;
}

/**
 * Protects the WooCommerce forms. Does nothing when WooCommerce is not active.
 *
 * Express payment buttons (Apple Pay, Google Pay, payment request buttons) show no widget,
 * so they are handled apart, and only when the server can confirm the real context:
 * a genuine WooCommerce checkout request (the checkout nonce, or the Store API route and
 * nonce) and a payment gateway that is registered and available for this cart. A value
 * sent by the browser (a payment method name, a flag in the payment data) is never
 * enough by itself:
 * - a dedicated express gateway (its own gateway id) skips the provider challenge;
 * - a general gateway (card gateway with a wallet button) that only carries a browser flag
 *   still has to present the single-use signed token ("lite" check, no widget needed);
 * - anything else gets the normal check.
 */
class Olisec_Antibot_Woocommerce {

	/**
	 * Registers hooks.
	 *
	 * @return void
	 */
	public static function init() {
		if ( ! class_exists( 'WooCommerce' ) && ! function_exists( 'WC' ) ) {
			return;
		}

		if ( Olisec_Antibot_Settings::form_enabled( 'wc_checkout' ) ) {
			add_action( 'woocommerce_review_order_before_submit', array( __CLASS__, 'render_checkout' ) );
			add_action( 'woocommerce_checkout_process', array( __CLASS__, 'check_classic_checkout' ) );
			add_action( 'woocommerce_blocks_loaded', array( __CLASS__, 'register_store_api_data' ) );
			add_action( 'woocommerce_store_api_checkout_update_order_from_request', array( __CLASS__, 'check_store_api_checkout' ), 10, 2 );
			add_action( 'wp_enqueue_scripts', array( __CLASS__, 'maybe_enqueue_block_checkout' ), 20 );
		}
		if ( Olisec_Antibot_Settings::form_enabled( 'wc_register' ) ) {
			add_action( 'woocommerce_register_form', array( __CLASS__, 'render_register' ), 30 );
			add_filter( 'woocommerce_process_registration_errors', array( __CLASS__, 'check_register' ), 10, 1 );
		}
		if ( Olisec_Antibot_Settings::form_enabled( 'wc_lostpassword' ) ) {
			add_action( 'woocommerce_lostpassword_form', array( __CLASS__, 'render_lostpassword' ) );
			add_action( 'lostpassword_post', array( __CLASS__, 'check_lostpassword' ), 5, 1 );
		}
	}

	/**
	 * Classic checkout fields (inside the order review fragment).
	 *
	 * @return void
	 */
	public static function render_checkout() {
		Olisec_Antibot::render_fields( 'wc_checkout' );
	}

	/**
	 * Registration form fields (My Account).
	 *
	 * @return void
	 */
	public static function render_register() {
		Olisec_Antibot::render_fields( 'wc_register' );
	}

	/**
	 * Lost password form fields (My Account).
	 *
	 * @return void
	 */
	public static function render_lostpassword() {
		Olisec_Antibot::render_fields( 'wc_lostpassword' );
	}

	/**
	 * Classic checkout validation. WooCommerce has verified its checkout nonce before this hook.
	 *
	 * @return void
	 */
	public static function check_classic_checkout() {
		$mode = self::express_mode( null );
		if ( 'skip' === $mode ) {
			return;
		}
		$result = Olisec_Antibot::verify( 'wc_checkout', Olisec_Antibot::input_from_post(), 'lite' === $mode ? array( 'lite' => true ) : array() );
		if ( ! $result['ok'] && function_exists( 'wc_add_notice' ) ) {
			wc_add_notice( esc_html( $result['message'] ), 'error' );
		}
	}

	/**
	 * Declares the Store API checkout extension data (block checkout).
	 *
	 * @return void
	 */
	public static function register_store_api_data() {
		if ( ! function_exists( 'woocommerce_store_api_register_endpoint_data' ) ) {
			return;
		}
		woocommerce_store_api_register_endpoint_data(
			array(
				'endpoint'        => 'checkout',
				'namespace'       => Olisec_Antibot::STORE_NAMESPACE,
				'schema_callback' => array( __CLASS__, 'store_api_schema' ),
				'schema_type'     => ARRAY_A,
			)
		);
	}

	/**
	 * Schema of the extension data.
	 *
	 * @return array<string, array<string, mixed>>
	 */
	public static function store_api_schema() {
		$field = array(
			'type'     => 'string',
			'context'  => array( 'view', 'edit' ),
			'readonly' => false,
		);
		return array(
			'token' => $field + array( 'description' => __( 'Anti-bot provider token.', 'oli-security' ) ),
			'ts'    => $field + array( 'description' => __( 'Anti-bot time token.', 'oli-security' ) ),
			'hp'    => $field + array( 'description' => __( 'Anti-bot honeypot (must stay empty).', 'oli-security' ) ),
		);
	}

	/**
	 * Block checkout validation, when the Store API places the order (POST only).
	 *
	 * @param WC_Order        $order   Order.
	 * @param WP_REST_Request $request Request.
	 * @return void
	 * @throws \Automattic\WooCommerce\StoreApi\Exceptions\RouteException When the check fails.
	 * @throws Exception When the check fails on a WooCommerce without RouteException.
	 */
	public static function check_store_api_checkout( $order, $request ) {
		unset( $order );
		if ( ! is_object( $request ) || ! method_exists( $request, 'get_method' ) || 'POST' !== $request->get_method() ) {
			return;
		}
		$mode = self::express_mode( $request );
		if ( 'skip' === $mode ) {
			return;
		}
		$result = Olisec_Antibot::verify( 'wc_checkout', self::input_from_request( $request ), 'lite' === $mode ? array( 'lite' => true ) : array() );
		if ( $result['ok'] ) {
			return;
		}
		if ( class_exists( '\Automattic\WooCommerce\StoreApi\Exceptions\RouteException' ) ) {
			throw new \Automattic\WooCommerce\StoreApi\Exceptions\RouteException( 'olisec_antibot', esc_html( $result['message'] ), 400 );
		}
		throw new Exception( esc_html( $result['message'] ), 400 );
	}

	/**
	 * Reads the extension data of a Store API request.
	 *
	 * @param WP_REST_Request $request Request.
	 * @return array{token: string, hp: string|null, ts: string}
	 */
	public static function input_from_request( $request ) {
		$data = array();
		if ( method_exists( $request, 'get_param' ) ) {
			$extensions = $request->get_param( 'extensions' );
			if ( is_array( $extensions ) && isset( $extensions[ Olisec_Antibot::STORE_NAMESPACE ] ) && is_array( $extensions[ Olisec_Antibot::STORE_NAMESPACE ] ) ) {
				$data = $extensions[ Olisec_Antibot::STORE_NAMESPACE ];
			}
		}
		$text = static function ( $key ) use ( $data ) {
			return isset( $data[ $key ] ) && is_string( $data[ $key ] ) ? sanitize_text_field( $data[ $key ] ) : '';
		};
		return array(
			'token' => $text( 'token' ),
			'hp'    => isset( $data['hp'] ) ? ( is_string( $data['hp'] ) ? sanitize_text_field( $data['hp'] ) : 'x' ) : null,
			'ts'    => $text( 'ts' ),
		);
	}

	/**
	 * Registration validation (My Account form only; an account created at checkout is
	 * covered by the checkout check).
	 *
	 * @param WP_Error $errors Errors.
	 * @return WP_Error
	 */
	public static function check_register( $errors ) {
		if ( ! $errors instanceof WP_Error ) {
			return $errors;
		}
		$result = Olisec_Antibot::verify( 'wc_register', Olisec_Antibot::input_from_post() );
		if ( ! $result['ok'] ) {
			$errors->add( 'olisec_antibot', $result['message'] );
		}
		return $errors;
	}

	/**
	 * Lost password validation (My Account form only, recognised by its wc_reset_password field).
	 *
	 * @param WP_Error $errors Errors.
	 * @return void
	 */
	public static function check_lostpassword( $errors ) {
		// phpcs:ignore WordPress.Security.NonceVerification.Missing -- WooCommerce verifies its lost-password nonce before this hook.
		if ( ! $errors instanceof WP_Error || ! isset( $_POST['wc_reset_password'] ) || 'lostpassword' === Olisec_Antibot_WP_Login::screen() ) {
			return;
		}
		$result = Olisec_Antibot::verify( 'wc_lostpassword', Olisec_Antibot::input_from_post() );
		if ( ! $result['ok'] ) {
			$errors->add( 'olisec_antibot', $result['message'] );
		}
	}

	/**
	 * Enqueues the assets on a block checkout page, where no PHP hook renders the fields.
	 *
	 * @return void
	 */
	public static function maybe_enqueue_block_checkout() {
		if ( ! self::is_block_checkout_page() || ! Olisec_Antibot::applies( 'wc_checkout' ) ) {
			return;
		}
		Olisec_Antibot::enqueue();
		if ( wp_script_is( 'wp-api-fetch', 'registered' ) ) {
			wp_enqueue_script( 'wp-api-fetch' );
		}
	}

	/**
	 * Whether the current page is a checkout built with the checkout block.
	 *
	 * @return bool
	 */
	private static function is_block_checkout_page() {
		if ( ! function_exists( 'is_checkout' ) || ! is_checkout() ) {
			return false;
		}
		if ( function_exists( 'is_order_received_page' ) && is_order_received_page() ) {
			return false;
		}
		$page_id = function_exists( 'wc_get_page_id' ) ? (int) wc_get_page_id( 'checkout' ) : 0;
		return $page_id > 0 && has_block( 'woocommerce/checkout', $page_id );
	}

	/**
	 * Script configuration of the block checkout: where to insert the fields, and a
	 * fresh time token.
	 *
	 * @return array<int, array<string, string>>
	 */
	public static function block_checkout_config() {
		if ( ! Olisec_Antibot_Settings::form_enabled( 'wc_checkout' ) || ! self::is_block_checkout_page() || ! Olisec_Antibot::applies( 'wc_checkout' ) ) {
			return array();
		}
		return array(
			array(
				'form'   => 'wc_checkout',
				'anchor' => '.wc-block-checkout__actions, .wc-block-components-checkout-place-order-button',
				'ts'     => Olisec_Antibot_Basic::issue( 'wc_checkout' ),
				'path'   => '/wc/store',
			),
		);
	}

	/**
	 * How an express payment is handled: "skip" (no check), "lite" (honeypot and single-use
	 * signed token, no provider widget) or "none" (normal check).
	 *
	 * Default: a wallet payment (Apple Pay, Google Pay, PayPal) is never refused for lack of a
	 * token, because the product page and the cart carry no token field. The server still
	 * requires a real checkout request (Store API nonce or checkout nonce) and a gateway that
	 * is registered and available for the cart. The strict mode (single-use token required for
	 * flagged requests) is an option: see the olisec_antibot_express_strict filter.
	 *
	 * @param WP_REST_Request|null $request Store API request, or null on the classic checkout.
	 * @return string
	 */
	private static function express_mode( $request ) {
		/**
		 * Filters whether express payments get their own handling.
		 *
		 * @param bool                 $handle  Default true. False: every checkout gets the normal check.
		 * @param WP_REST_Request|null $request Store API request, or null on the classic checkout.
		 */
		if ( ! apply_filters( 'olisec_antibot_skip_express_payments', true, $request ) ) {
			return 'none';
		}
		if ( ! self::is_real_checkout_request( $request ) ) {
			return 'none';
		}

		$method = '';
		$flags  = array();
		if ( is_object( $request ) && method_exists( $request, 'get_param' ) ) {
			$method       = is_string( $request->get_param( 'payment_method' ) ) ? sanitize_key( $request->get_param( 'payment_method' ) ) : '';
			$payment_data = $request->get_param( 'payment_data' );
			if ( is_array( $payment_data ) ) {
				foreach ( $payment_data as $entry ) {
					if ( is_array( $entry ) && isset( $entry['key'], $entry['value'] ) && is_string( $entry['key'] ) && is_scalar( $entry['value'] ) ) {
						$flags[ $entry['key'] ] = strtolower( sanitize_text_field( (string) $entry['value'] ) );
					}
				}
			}
		} else {
			// phpcs:disable WordPress.Security.NonceVerification.Missing -- The checkout nonce is verified in is_real_checkout_request().
			$method = isset( $_POST['payment_method'] ) && is_string( $_POST['payment_method'] ) ? sanitize_key( wp_unslash( $_POST['payment_method'] ) ) : '';
			foreach ( array( 'payment_request_type', 'paymentRequestType', 'express_checkout_type', 'wc-stripe-is-express-checkout', 'is_express', 'paypal_order_id' ) as $key ) {
				if ( isset( $_POST[ $key ] ) && is_string( $_POST[ $key ] ) ) {
					$flags[ $key ] = strtolower( sanitize_text_field( wp_unslash( $_POST[ $key ] ) ) );
				}
			}
			// phpcs:enable WordPress.Security.NonceVerification.Missing
		}

		// The gateway must really exist and be available for this cart: a made-up name proves nothing.
		if ( '' === $method || ! in_array( $method, self::available_gateway_ids(), true ) ) {
			return 'none';
		}

		/**
		 * Filters the ids of dedicated express gateways (a gateway that only serves a wallet button).
		 *
		 * @param string[] $ids Gateway IDs.
		 */
		$dedicated = array_map(
			'strval',
			(array) apply_filters(
				'olisec_antibot_express_payment_ids',
				array( 'apple_pay', 'google_pay', 'stripe_applepay', 'stripe_googlepay', 'stripe_payment_request', 'payment_request', 'woocommerce_payments_apple_pay', 'woocommerce_payments_google_pay', 'ppcp-applepay', 'ppcp-googlepay', 'amazon_payments_advanced' )
			)
		);
		/**
		 * Filters the ids of general gateways that also serve wallet buttons. For these, a wallet
		 * flag in a real checkout request is enough by default (see olisec_antibot_express_strict).
		 *
		 * @param string[] $ids Gateway IDs.
		 */
		$flagged = array_map(
			'strval',
			(array) apply_filters( 'olisec_antibot_express_flag_gateway_ids', array( 'stripe', 'woocommerce_payments', 'ppcp-gateway' ) )
		);

		$mode = 'none';
		if ( in_array( $method, $dedicated, true ) ) {
			$mode = 'skip';
		} elseif ( in_array( $method, $flagged, true ) && self::has_express_flag( $flags, $method ) ) {
			/**
			 * Filters the strict express mode. Default false: a wallet flag in a real checkout request
			 * passes without a token (the flag is sent by the browser, so a bot able to build a valid
			 * nonce and a real gateway request can imitate it; the gateway itself still has to
			 * authorise the payment). True: such a request must carry the single-use basic token.
			 *
			 * @param bool                 $strict  Default false.
			 * @param string               $method  Payment gateway id.
			 * @param WP_REST_Request|null $request Store API request, or null on the classic checkout.
			 */
			$mode = apply_filters( 'olisec_antibot_express_strict', false, $method, $request ) ? 'lite' : 'skip';
		}

		/**
		 * Filters how an express payment is handled.
		 *
		 * @param string               $mode    "skip", "lite" or "none".
		 * @param string               $method  Payment gateway id.
		 * @param WP_REST_Request|null $request Store API request, or null on the classic checkout.
		 */
		$mode = (string) apply_filters( 'olisec_antibot_express_mode', $mode, $method, $request );
		return in_array( $mode, array( 'skip', 'lite' ), true ) ? $mode : 'none';
	}

	/**
	 * Whether the request carries a wallet flag (sent by the browser; only meaningful inside a
	 * checkout request that the server has confirmed).
	 *
	 * @param array<string, string> $flags  Flags of the request (lower-cased values).
	 * @param string                $method Payment gateway id.
	 * @return bool
	 */
	private static function has_express_flag( array $flags, $method = '' ) {
		$keys   = array( 'payment_request_type', 'paymentRequestType', 'express_checkout_type', 'express_payment_type', 'expressPaymentType', 'wc-stripe-is-express-checkout', 'isExpressCheckout', 'is_express', 'isExpress' );
		$values = array( '1', 'true', 'yes', 'apple_pay', 'google_pay', 'apple-pay', 'google-pay', 'applepay', 'googlepay', 'payment_request', 'payment_request_api', 'express' );
		foreach ( $keys as $key ) {
			if ( isset( $flags[ $key ] ) && in_array( $flags[ $key ], $values, true ) ) {
				return true;
			}
		}
		// PayPal: the buttons (product page, cart, checkout) hand the gateway an order already created
		// and approved at PayPal; the gateway fetches and checks it, so a made-up id cannot pay.
		return 'ppcp-gateway' === $method && isset( $flags['paypal_order_id'] ) && 1 === preg_match( '/^[a-z0-9_-]{8,64}$/', $flags['paypal_order_id'] );
	}

	/**
	 * Whether this is a genuine WooCommerce checkout request, confirmed by the server.
	 *
	 * Store API: a POST to the checkout route with a valid Store API nonce. Classic checkout:
	 * a valid checkout nonce. A bare parameter is never enough.
	 *
	 * @param WP_REST_Request|null $request Store API request, or null on the classic checkout.
	 * @return bool
	 */
	private static function is_real_checkout_request( $request ) {
		if ( is_object( $request ) && method_exists( $request, 'get_route' ) && method_exists( $request, 'get_header' ) && method_exists( $request, 'get_method' ) ) {
			if ( 'POST' !== $request->get_method() || ! preg_match( '#^/wc/store(/v\d+)?/checkout/?$#', (string) $request->get_route() ) ) {
				return false;
			}
			$nonce = $request->get_header( 'Nonce' );
			if ( null === $nonce || '' === $nonce ) {
				$nonce = $request->get_header( 'X-WC-Store-API-Nonce' );
			}
			return is_string( $nonce ) && '' !== $nonce && false !== wp_verify_nonce( sanitize_text_field( $nonce ), 'wc_store_api' );
		}
		if ( null !== $request ) {
			return false;
		}
		// phpcs:disable WordPress.Security.NonceVerification.Missing -- This is the nonce check itself.
		$nonce = '';
		foreach ( array( 'woocommerce-process-checkout-nonce', '_wpnonce' ) as $field ) {
			if ( isset( $_POST[ $field ] ) && is_string( $_POST[ $field ] ) && '' !== $_POST[ $field ] ) {
				$nonce = sanitize_text_field( wp_unslash( $_POST[ $field ] ) );
				break;
			}
		}
		// phpcs:enable WordPress.Security.NonceVerification.Missing
		return '' !== $nonce && false !== wp_verify_nonce( $nonce, 'woocommerce-process_checkout' );
	}

	/**
	 * Ids of the payment gateways registered and available for the current cart.
	 *
	 * @return string[]
	 */
	private static function available_gateway_ids() {
		$ids = array();
		if ( function_exists( 'WC' ) && is_object( WC() ) && is_object( WC()->payment_gateways() ) && method_exists( WC()->payment_gateways(), 'get_available_payment_gateways' ) ) {
			$ids = array_map( 'strval', array_keys( (array) WC()->payment_gateways()->get_available_payment_gateways() ) );
		}
		/**
		 * Filters the ids of the available payment gateways, as seen by the express payment check.
		 *
		 * @param string[] $ids Gateway IDs.
		 */
		return array_map( 'strval', (array) apply_filters( 'olisec_antibot_available_gateway_ids', $ids ) );
	}
}
