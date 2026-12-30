<?php
/**
 * AI Capture control.
 *
 * Everything gateway-specific about holding a suspected-fraud order lives here:
 * forcing a single order to authorize without capturing, capturing that
 * authorization later, and voiding it.
 *
 * Every filter is scoped to one order ID and torn down after payment, so
 * nothing leaks into another order in the same request.
 *
 * IMPORTANT: force_auth_only() only reports that the filters were registered.
 * It cannot know the gateway honored them, which is why is_authorized() reads
 * the gateway's OWN captured-state meta rather than trusting our own.
 *
 * @package MightyShield
 * @since   1.8.0
 */
namespace MightyShield\Includes;

defined( 'ABSPATH' ) || exit;

class ai_capture {

    /**
     * Order ID currently being forced to authorize-only.
     *
     * @since   1.8.0
     */
    private static $order_id = 0;

    /**
     * Registered teardown callbacks.
     *
     * @since   1.8.0
     */
    private static $teardown = [];

    /**
     * Gateways running the SkyVerge Payment Gateway Framework.
     *
     * Square, Authorize.Net, and Braintree ship the same framework, so one code
     * path covers all three for authorize, capture, void, and state detection.
     * Square is a renamespaced fork, which matters only if you reach for the
     * framework's classes directly — the public gateway API is identical.
     *
     * @since   1.8.0
     */
    const SKYVERGE = [
        'square_credit_card',
        'authorize_net_cim_credit_card',
        'braintree_credit_card',
        'braintree_paypal',
    ];

    /**
     * Gateways with their own per-order authorize-only filter.
     *
     * @since   1.8.0
     */
    const NATIVE = [
        'stripe_cc',
        'stripe',
        'woocommerce_payments',
    ];

    /**
     * Whether a gateway can be forced to authorize a single order.
     *
     * ppcp-gateway is deliberately absent: WooCommerce PayPal Payments fixes
     * the intent when the PayPal order is created, in the separate
     * ppc-create-order request fired by its JS button — before the WooCommerce
     * order exists and long before our hook runs. Its orders can still be
     * captured and voided (see capture()/void()) when the merchant has set
     * PayPal's global intent to Authorize.
     *
     * @since   1.8.0
     *
     * @param   string  $gateway    Gateway ID.
     * @return  bool
     */
    public static function supports_auth_only( $gateway ) {

        return \in_array( $gateway, self::NATIVE, true ) || \in_array( $gateway, self::SKYVERGE, true );

    }

    /**
     * Whether any gateway available at checkout can authorize-only.
     *
     * Drives both the settings UI and its sanitize callback, so the store can
     * never be left on a verdict action it cannot honor.
     *
     * @since   1.8.0
     *
     * @return  bool
     */
    public static function any_gateway_supports_auth_only() {

        if( ! function_exists( 'WC' ) || ! WC()->payment_gateways() ) return false;

        foreach( WC()->payment_gateways()->get_available_payment_gateways() as $id => $gateway ) {
            if( self::supports_auth_only( $id ) ) return true;
        }

        return false;

    }

    /**
     * Gateway IDs available at checkout that can authorize-only.
     *
     * @since   1.8.0
     *
     * @return  array
     */
    public static function supporting_gateways() {

        $supported = [];

        if( ! function_exists( 'WC' ) || ! WC()->payment_gateways() ) return $supported;

        foreach( WC()->payment_gateways()->get_available_payment_gateways() as $id => $gateway ) {
            if( self::supports_auth_only( $id ) ) $supported[ $id ] = $gateway->get_title();
        }

        return $supported;

    }

    /**
     * Force an order to authorize without capturing.
     *
     * @since   1.8.0
     *
     * @param   \WC_Order   $order
     * @return  bool    True only when authorize-only was actually arranged.
     */
    public static function force_auth_only( $order ) {

        $gateway  = $order->get_payment_method();
        $order_id = (int) $order->get_id();

        // Without an ID there is nothing for is_target() to match, so every
        // filter would silently fall through — report failure rather than
        // claiming an authorization hold that was never actually arranged.
        if( empty( $gateway ) || $order_id <= 0 ) return false;

        self::$order_id = $order_id;

        // Tear down once payment has been taken, so a later order in the same
        // request is unaffected.
        //
        // NOT on woocommerce_checkout_order_processed. This is CALLED from that
        // hook (risk_recorder::record_classic at priority 50), and WordPress
        // runs a callback added at a later priority inside the in-flight
        // do_action -- so a teardown at 999 fired before the action returned,
        // and WooCommerce only reaches process_order_payment() afterwards
        // (class-wc-checkout.php:1427, then :1445). Every authorize-only filter
        // was therefore removed before the gateway was ever called: the card was
        // charged in full while the order note said it had only been authorized.
        //
        // adapter_stripe::request_3ds() does the same job for 3-D Secure and
        // omits this hook for the same reason; that one worked.
        //
        // shutdown still bounds the filters to this request, and is_target()
        // scopes them to one order id regardless.
        add_action( 'woocommerce_payment_complete', [ __CLASS__, 'teardown' ], 999 );
        add_action( 'shutdown', [ __CLASS__, 'teardown' ], 1 );

        // Site-specific integrations win, so an unsupported gateway can be
        // handled without changing plugin code.
        if( apply_filters( 'mshield_ai_authorize_only', false, $order, $gateway ) === true ) return true;

        if( \in_array( $gateway, self::SKYVERGE, true ) ) return self::hook_skyverge( $gateway );

        switch( $gateway ) {

            case 'stripe_cc':
                return self::hook( 'wc_stripe_payment_intent_args', function( $args, $intent_order = null ) {
                    // Left out while a 3-D Secure prompt is open, when Stripe
                    // does not take a change to it. The first try set it.
                    if( self::is_target( $intent_order ) && isset( $args['capture_method'] ) ) $args['capture_method'] = 'manual';
                    return $args;
                }, 10, 2 );

            case 'stripe':
                // Stripe 11 runs this same filter for SetupIntents (a card
                // saved for a free trial or a zero-total order), with a fourth
                // argument saying so. A SetupIntent has nothing to capture and
                // Stripe rejects capture_method on one, which failed exactly
                // the checkout the reviewer had decided to hold.
                return self::hook( 'wc_stripe_generate_create_intent_request', function( $request, $intent_order = null, $prepared_source = null, $is_setup_intent = false ) {
                    if( $is_setup_intent ) return $request;
                    if( ! self::is_target( $intent_order ) || ! is_array( $request ) ) return $request;
                    // Two shapes: normally top-level, but the confirmation-token
                    // flow (and Amazon Pay) nests it under payment_method_options.
                    if( isset( $request['capture_method'] ) ) {
                        $request['capture_method'] = 'manual';
                    } elseif( isset( $request['payment_method_options'] ) && is_array( $request['payment_method_options'] ) ) {
                        foreach( $request['payment_method_options'] as $type => $options ) {
                            $request['payment_method_options'][ $type ]['capture_method'] = 'manual';
                        }
                    } else {
                        $request['capture_method'] = 'manual';
                    }
                    return $request;
                }, 10, 4 );

            case 'woocommerce_payments':
                return self::hook( 'wcpay_create_and_confirm_intent_request', function( $request, $payment_information = null ) {
                    if( ! is_object( $request ) || ! method_exists( $request, 'set_capture_method' ) ) return $request;
                    $target = null;
                    if( is_object( $payment_information ) && method_exists( $payment_information, 'get_order' ) ) {
                        $target = $payment_information->get_order();
                    }
                    if( self::is_target( $target ) ) $request->set_capture_method( true );
                    return $request;
                }, 10, 2 );

        }

        // Nothing here can authorize-only on this gateway. Say so honestly —
        // the caller falls back to flagging the order after payment.
        self::teardown();
        return false;

    }

    /**
     * Register the SkyVerge authorize-only filter pair.
     *
     * Both are required: the API call branches on the CHARGE filter, while the
     * AUTHORIZATION filter is what makes the framework record the charge as
     * uncaptured. Filtering only one produces a captured order that claims to
     * be authorized, or vice versa.
     *
     * @since   1.8.0
     *
     * @param   string  $gateway    Gateway ID.
     * @return  bool
     */
    private static function hook_skyverge( $gateway ) {

        self::hook( 'wc_' . $gateway . '_perform_credit_card_charge', function( $perform, $order = null ) {
            return self::is_target( $order ) ? false : $perform;
        }, 10, 2 );

        self::hook( 'wc_' . $gateway . '_perform_credit_card_authorization', function( $perform, $order = null ) {
            return self::is_target( $order ) ? true : $perform;
        }, 10, 2 );

        return true;

    }

    /**
     * Register a scoped filter and record its teardown.
     *
     * @since   1.8.0
     *
     * @param   string      $hook
     * @param   callable    $callback
     * @param   int         $priority
     * @param   int         $args
     * @return  bool
     */
    private static function hook( $hook, $callback, $priority, $args ) {

        add_filter( $hook, $callback, $priority, $args );
        self::$teardown[] = [ $hook, $callback, $priority ];

        return true;

    }

    /**
     * Whether a gateway callback is acting on the order we targeted.
     *
     * Several of these filters are also fired with a null order from reporting
     * paths. Returning false there makes the callback fall through to the
     * gateway's own value, which is what we want.
     *
     * @since   1.8.0
     *
     * @param   mixed   $order
     * @return  bool
     */
    private static function is_target( $order ) {

        if( ! is_object( $order ) || ! method_exists( $order, 'get_id' ) ) return false;

        return (int) $order->get_id() === (int) self::$order_id && self::$order_id > 0;

    }

    /**
     * Remove every filter this class registered.
     *
     * @since   1.8.0
     */
    public static function teardown() {

        foreach( self::$teardown as $entry ) {
            remove_filter( $entry[0], $entry[1], $entry[2] );
        }

        self::$teardown = [];
        self::$order_id = 0;

    }

    /**
     * Resolve the gateway object handling an order.
     *
     * @since   1.8.0
     *
     * @param   \WC_Order   $order
     * @return  \WC_Payment_Gateway|null
     */
    private static function gateway_for( $order ) {

        if( ! function_exists( 'WC' ) || ! WC()->payment_gateways() ) return null;

        $gateways = WC()->payment_gateways()->payment_gateways();
        $id       = $order->get_payment_method();

        return isset( $gateways[ $id ] ) ? $gateways[ $id ] : null;

    }

    /**
     * Whether the order currently holds an authorization that has not been
     * captured.
     *
     * Reads the GATEWAY's own state, never MightyShield's — force_auth_only()
     * records intent, not outcome, and telling a merchant funds are merely
     * reserved when they were actually taken is the worst failure here.
     *
     * @since   1.8.0
     *
     * @param   \WC_Order   $order
     * @return  bool
     */
    public static function is_authorized( $order ) {

        $id = $order->get_payment_method();

        if( \in_array( $id, self::SKYVERGE, true ) ) {
            return $order->get_meta( '_wc_' . $id . '_charge_captured' ) === 'no';
        }

        switch( $id ) {

            case 'stripe':
                return $order->get_meta( '_stripe_charge_captured' ) === 'no';

            case 'woocommerce_payments':
                return $order->get_meta( '_intention_status' ) === 'requires_capture';

            case 'stripe_cc':
                // Payment Plugins keeps the authoritative captured flag on the
                // Stripe intent rather than on the order, and this runs on every
                // panel render, so it cannot ask the API. What it can do is
                // require positive evidence of an authorization instead of
                // inferring one:
                //
                //   - MightyShield arranged an authorize-only charge for THIS
                //     order (_mshield_hold is 'authorized', not 'paid'), and
                //   - the gateway has not captured it since, because its capture
                //     path calls payment_complete(), which takes the order out
                //     of on-hold, or records the paid date on one held here.
                //
                // The old test was "has an intent id and is on-hold", which is
                // equally true of an order that was CHARGED and then held, and
                // of any manual on-hold. Blocking one of those called
                // void_charge(), whose succeeded branch issues a full refund,
                // and reported "nothing to refund" while the money went back.
                return $order->get_meta( '_mshield_hold' ) === 'authorized'
                    && ! empty( $order->get_meta( '_payment_intent_id' ) )
                    && ! $order->get_date_paid()
                    && $order->has_status( [ 'on-hold', hold::STATUS ] );

            case 'ppcp-gateway':
                return strtoupper( (string) $order->get_meta( '_ppcp_paypal_intent' ) ) === 'AUTHORIZE'
                    && ! wc_string_to_bool( $order->get_meta( '_ppcp_paypal_captured' ) );

        }

        return false;

    }

    /**
     * Capture a previously authorized order.
     *
     * @since   1.8.0
     *
     * @param   \WC_Order   $order
     * @return  true|\WP_Error
     */
    public static function capture( $order ) {

        $gateway = self::gateway_for( $order );
        $id      = $order->get_payment_method();

        if( ! $gateway ) return new \WP_Error( 'mshield_no_gateway', __( 'The payment gateway for this order is not available.', 'mighty-shield' ) );

        try {

        if( \in_array( $id, self::SKYVERGE, true ) ) {

            if( ! method_exists( $gateway, 'get_capture_handler' ) ) {
                return new \WP_Error( 'mshield_no_capture', __( 'This gateway does not support capturing.', 'mighty-shield' ) );
            }

            $result = $gateway->get_capture_handler()->perform_capture( $order );

            if( empty( $result['success'] ) ) {
                return new \WP_Error( 'mshield_capture_failed', ! empty( $result['message'] ) ? $result['message'] : __( 'Capture failed.', 'mighty-shield' ) );
            }

            return true;

        }

        switch( $id ) {

            case 'stripe_cc':
                $result = $gateway->capture_charge( $order->get_total(), $order );
                return is_wp_error( $result ) ? $result : true;

            case 'stripe':
                if( ! class_exists( '\WC_Stripe_Order_Handler' ) ) {
                    return new \WP_Error( 'mshield_no_capture', __( 'Stripe order handler unavailable.', 'mighty-shield' ) );
                }
                \WC_Stripe_Order_Handler::get_instance()->capture_payment( $order->get_id() );
                // The handler reports through order notes rather than a return
                // value, so re-read the gateway's own state as the verdict --
                // from a FRESH order. capture_payment() loads and saves its own
                // instance, so the one passed in here still says 'no' after a
                // successful capture, and a captured order was being reported to
                // the merchant as "Capture failed. The order is still on hold."
                $fresh = wc_get_order( $order->get_id() );
                return ( ! $fresh || self::is_authorized( $fresh ) )
                    ? new \WP_Error( 'mshield_capture_failed', __( 'Stripe did not capture the authorization. Check the order notes.', 'mighty-shield' ) )
                    : true;

            case 'woocommerce_payments':
                $result = $gateway->capture_charge( $order );
                if( is_array( $result ) && isset( $result['status'] ) && $result['status'] === 'succeeded' ) return true;
                return new \WP_Error( 'mshield_capture_failed', ! empty( $result['message'] ) ? $result['message'] : __( 'Capture failed.', 'mighty-shield' ) );

            case 'ppcp-gateway':
                do_action( 'woocommerce_order_action_ppcp_authorize_order', $order );
                $fresh = wc_get_order( $order->get_id() );
                return ( $fresh && ! self::is_authorized( $fresh ) )
                    ? true
                    : new \WP_Error( 'mshield_capture_failed', __( 'PayPal did not capture the authorization. Check the order notes.', 'mighty-shield' ) );

        }

        } catch( \Throwable $e ) {

            // A gateway that throws is reporting a failure. Without this it
            // surfaced as a fatal on admin-post.php, which loses the "the order
            // remains on hold" message the caller exists to show.
            return new \WP_Error( 'mshield_capture_exception', $e->getMessage() );

        }

        return new \WP_Error( 'mshield_no_capture', __( 'Capturing is not supported for this gateway.', 'mighty-shield' ) );

    }

    /**
     * Returned by void() when the release was requested but the processor gave
     * us nothing to check it against.
     *
     * Not a success and not a failure. The merchant-facing wording has to
     * differ, because "the authorization was released, there is nothing to
     * refund" is a claim about somebody's money and must not be made on a
     * request whose outcome we never saw.
     *
     * @since   2.0.0
     */
    const UNCONFIRMED = 'unconfirmed';

    /**
     * The money had been taken after all, and the gateway gave it back.
     *
     * @since   3.2.0
     */
    const REFUNDED = 'refunded';

    /**
     * Whether Stripe says a reserved payment has been let go.
     *
     * @since   3.2.0
     *
     * @param   \WC_Order   $order
     * @return  bool    False when it has not, and when Stripe did not say.
     */
    private static function stripe_released( $order ) {

        $intent = (string) $order->get_meta( '_stripe_intent_id' );

        if( $intent === '' || ! class_exists( '\WC_Stripe_API' ) ) return false;

        $answer = \WC_Stripe_API::retrieve( 'payment_intents/' . rawurlencode( $intent ) );

        return is_object( $answer ) && ! is_wp_error( $answer ) && ( $answer->status ?? '' ) === 'canceled';

    }

    /**
     * Void / release an authorization without capturing it.
     *
     * Three outcomes, not two. Some gateways report what happened and some do
     * not, and flattening "we could not tell" into "it worked" is how a
     * merchant ends up believing a customer's funds were released when they
     * were not.
     *
     *   true          the processor confirmed the release
     *   WP_Error      the processor confirmed a failure, or threw
     *   UNCONFIRMED   the request went out; the API returned nothing to check
     *
     * Every call is wrapped: a gateway that throws is reporting a failure, and
     * without this it surfaced as a fatal on admin-post.php rather than as the
     * WP_Error the caller is written to handle.
     *
     * @since   1.8.0
     * @since   2.0.0 Verifies where the gateway allows it; never claims success it did not see.
     *
     * @param   \WC_Order   $order
     * @return  true|string|\WP_Error
     */
    public static function void( $order ) {

        $gateway = self::gateway_for( $order );
        $id      = $order->get_payment_method();

        if( ! $gateway ) return new \WP_Error( 'mshield_no_gateway', __( 'The payment gateway for this order is not available.', 'mighty-shield' ) );

        try {

            if( \in_array( $id, self::SKYVERGE, true ) ) {
                // The framework routes an uncaptured full-amount refund to a void.
                // Partial amounts are rejected, so always pass the full total.
                $result = $gateway->process_refund( $order->get_id(), $order->get_total() );
                return is_wp_error( $result ) ? $result : true;
            }

            switch( $id ) {

                case 'stripe_cc':
                    // void_charge() returns null when the intent is already
                    // cancelled or in a status it does not handle, and null is
                    // not a WP_Error -- so "nothing happened" was being reported
                    // as a confirmed release, and block() cancelled the order
                    // saying the authorization had been released.
                    $result = $gateway->void_charge( $order );

                    if( is_wp_error( $result ) ) return $result;

                    // Captured in the Stripe dashboard, and the order has not
                    // heard yet: void_charge() refunds it in full instead.
                    if( ( $result->object ?? '' ) === 'refund' ) return self::REFUNDED;

                    return $result ? true : self::UNCONFIRMED;

                case 'stripe':
                    if( ! class_exists( '\WC_Stripe_Order_Handler' ) ) {
                        return new \WP_Error( 'mshield_no_void', __( 'Stripe order handler unavailable.', 'mighty-shield' ) );
                    }
                    // cancel_payment() releases the pre-auth and returns
                    // nothing, and the order only learns of it from a webhook
                    // that may never come. So Stripe is asked. Asked rather
                    // than assumed on a second try too, when there is nothing
                    // left to release.
                    \WC_Stripe_Order_Handler::get_instance()->cancel_payment( $order->get_id() );
                    return self::stripe_released( $order ) ? true : self::UNCONFIRMED;

                case 'woocommerce_payments':
                    // Returns [ status, id, message, http_code ]. Canceled is
                    // the only status that means the money was released; the
                    // gateway writes its own failure note for the rest.
                    $result = $gateway->cancel_authorization( $order );

                    if( is_array( $result ) && isset( $result['status'] ) && $result['status'] === 'canceled' ) return true;

                    return new \WP_Error(
                        'mshield_void_failed',
                        ! empty( $result['message'] )
                            ? $result['message']
                            : __( 'The processor did not confirm the authorization was cancelled.', 'mighty-shield' )
                    );

                case 'ppcp-gateway':
                    // Refunding an authorize-intent order voids it.
                    $result = $gateway->process_refund( $order->get_id(), $order->get_total() );
                    return is_wp_error( $result ) ? $result : true;

            }

        } catch( \Throwable $e ) {

            return new \WP_Error( 'mshield_void_exception', $e->getMessage() );

        }

        return new \WP_Error( 'mshield_no_void', __( 'Voiding is not supported for this gateway.', 'mighty-shield' ) );

    }

}
