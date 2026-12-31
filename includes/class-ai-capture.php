<?php
/**
 * AI Capture control.
 *
 * Everything gateway-specific about holding a suspected-fraud order lives here:
 * forcing a single order to authorize without capturing, capturing that
 * authorization later, and voiding it.
 *
 * The gateways' filters are always registered, and each asks the order it is
 * given whether it is to be reserved. Arranging that per request missed the
 * customer who tries a second card later, on a page or a route of the gateway's
 * own.
 *
 * IMPORTANT: force_auth_only() only reports that a gateway can be asked. It
 * cannot know the gateway honored it, which is why is_authorized() reads the
 * gateway's OWN captured-state meta rather than trusting our own.
 *
 * @package MightyShield
 * @since   1.8.0
 */
namespace MightyShield\Includes;

defined( 'ABSPATH' ) || exit;

class ai_capture {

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
     * Where each gateway keeps the ID of a payment it has started.
     *
     * @since   3.2.0
     */
    const UNFINISHED = [
        '_payment_intent_id' => 'stripe_cc',
        '_stripe_intent_id'  => 'stripe',
        '_intent_id'         => 'woocommerce_payments',
    ];

    /**
     * The finished payments each gateway picks up again when the customer
     * retries. Any other one would be paid for twice.
     *
     * @since   3.2.0
     */
    const PICKED_UP = [
        'stripe_cc'            => [ 'requires_capture', 'succeeded', 'processing' ],
        'stripe'               => [ 'requires_capture' ],
        'woocommerce_payments' => [ 'requires_capture', 'succeeded' ],
    ];

    /**
     * Where both Stripe plugins keep the ID of an Adaptive Pricing payment.
     *
     * @since   3.2.0
     */
    const SESSION = '_stripe_checkout_session_id';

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
     * The payments saved during this request, by order. The copy of the order
     * that was passed around does not have them.
     *
     * @since   3.2.0
     */
    private static $saved = [];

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
     * Ask every gateway that can to reserve the orders that are to be reserved.
     *
     * Last on every filter. A store with a capture rule of its own would
     * otherwise have the money taken on an order that says it was not.
     *
     * @since   3.2.0
     */
    public static function init() {

        // Each remembers the payment before this one first. A second request
        // for the same order can have started it since this one began.

        // Payment Plugins for Stripe.
        add_filter( 'wc_stripe_payment_intent_args', function( $args, $order = null ) {
            self::remember( $order );
            // Left out while a 3-D Secure prompt is open, when Stripe does not
            // take a change to it. close_unfinished() has seen to that one.
            if( isset( $args['capture_method'] ) && self::is_target( $order ) ) $args['capture_method'] = 'manual';
            return $args;
        }, PHP_INT_MAX, 2 );

        // Made, and about to be confirmed. Another request can be about to
        // write its own over this one on the order.
        add_filter( 'wc_stripe_payment_intent_confirmation_args', function( $args, $payment = null, $order = null ) {
            if( $order instanceof \WC_Order && ! empty( $payment->id ) ) self::keep_payments( $order, [ (string) $payment->id => 'stripe_cc' ] );
            return $args;
        }, PHP_INT_MAX, 3 );

        // Stripe 11 runs this same filter for SetupIntents (a card saved for a
        // free trial or a zero-total order), with a fourth argument saying so.
        // A SetupIntent has nothing to capture and Stripe rejects
        // capture_method on one, which failed exactly the checkout the reviewer
        // had decided to hold.
        add_filter( 'wc_stripe_generate_create_intent_request', function( $request, $order = null, $prepared_source = null, $is_setup_intent = false ) {
            self::remember( $order );
            if( $is_setup_intent || ! is_array( $request ) || ! self::is_target( $order ) ) return $request;
            // Two shapes: normally top-level, but the confirmation-token
            // flow (and Amazon Pay) nests it under payment_method_options.
            if( ! isset( $request['capture_method'] ) && isset( $request['payment_method_options'] ) && is_array( $request['payment_method_options'] ) ) {
                foreach( $request['payment_method_options'] as $type => $options ) {
                    $request['payment_method_options'][ $type ]['capture_method'] = 'manual';
                }
            } else {
                $request['capture_method'] = 'manual';
            }
            return $request;
        }, PHP_INT_MAX, 4 );

        add_filter( 'wcpay_create_and_confirm_intent_request', function( $request, $payment_information = null ) {
            if( ! is_object( $payment_information ) || ! method_exists( $payment_information, 'get_order' ) ) return $request;
            self::remember( $payment_information->get_order() );
            if( ! is_object( $request ) || ! method_exists( $request, 'set_capture_method' ) ) return $request;
            if( self::is_target( $payment_information->get_order() ) ) $request->set_capture_method( true );
            return $request;
        }, PHP_INT_MAX, 2 );

        // Its pay page makes a new Adaptive Pricing session just by opening.
        add_filter( 'wc_stripe_checkout_session_order_params', function( $params, $order = null ) {
            self::remember( $order );
            return $params;
        }, PHP_INT_MAX, 2 );

        // Both are required: the API call branches on the CHARGE filter, while
        // the AUTHORIZATION filter is what makes the SkyVerge framework record
        // the charge as uncaptured. Filtering only one produces a captured
        // order that claims to be authorized, or vice versa.
        foreach( self::SKYVERGE as $gateway ) {
            add_filter( 'wc_' . $gateway . '_perform_credit_card_charge', function( $perform, $order = null ) {
                return self::is_target( $order ) ? false : $perform;
            }, PHP_INT_MAX, 2 );
            add_filter( 'wc_' . $gateway . '_perform_credit_card_authorization', function( $perform, $order = null ) {
                return self::is_target( $order ) ? true : $perform;
            }, PHP_INT_MAX, 2 );
        }

    }

    /**
     * Whether an order can be authorized without capturing.
     *
     * The order's _mshield_hold of 'authorized' is what does the asking: see
     * init().
     *
     * @since   1.8.0
     *
     * @param   \WC_Order   $order
     * @param   string      $gateway    When it is not the one on the order yet.
     * @param   array|null  $sent       What the checkout sent for the gateway, when that is not $_POST.
     * @return  bool
     */
    public static function force_auth_only( $order, $gateway = '', $sent = null ) {

        if( $gateway === '' ) $gateway = $order->get_payment_method();

        if( empty( $gateway ) || (int) $order->get_id() <= 0 ) return false;

        // Site-specific integrations win, so an unsupported gateway can be
        // handled without changing plugin code.
        if( apply_filters( 'mshield_ai_authorize_only', false, $order, $gateway ) === true ) return true;

        // Stripe's Adaptive Pricing pays through a Checkout Session that was
        // made before the order, and that can only charge. The form saying it
        // is a saved card proves nothing: it is the shopper who sends it.
        if( $gateway === 'stripe' ) {
            // phpcs:ignore WordPress.Security.NonceVerification.Missing -- only looked at, and WooCommerce has checked its own nonce
            $sent = $sent ?? $_POST;
            if( ! empty( $sent['wc_stripe_checkout_session_id'] ) ) return false;

            // Nor can a payment that was made in advance, as for BLIK. Stripe
            // picks what to do by the method sent, so that has to be this one.
            if( ! empty( $sent['wc_payment_intent_id'] ) ) return false;
            if( ! empty( $sent['payment_method'] ) && $sent['payment_method'] !== $gateway ) return false;
        }

        return self::supports_auth_only( $gateway );

    }

    /**
     * Whether a payment made for this order now is to be reserved, not taken.
     *
     * Not once it is placed, or somebody has let it go: nothing would hold it
     * then, and the reservation would run out.
     *
     * @since   3.2.0
     *
     * @param   \WC_Order   $order
     * @return  bool
     */
    public static function to_reserve( $order ) {

        return (string) $order->get_meta( '_mshield_hold' ) === 'authorized' && response::is_due( $order ) && ! hold::is_placed( $order );

    }

    /**
     * Whether a gateway callback is acting on an order that is to be reserved.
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

        // Read again: the gateway may have loaded its copy before the rating.
        $order = wc_get_order( (int) $order->get_id() );

        return $order instanceof \WC_Order && self::to_reserve( $order );

    }

    /**
     * Whether a payment was started for this order, by a gateway that can leave
     * one unfinished.
     *
     * @since   3.2.0
     *
     * @param   \WC_Order   $order
     * @return  bool
     */
    public static function was_tried( $order ) {

        return self::payments_of( $order ) !== [];

    }

    /**
     * Every payment that was started for this order.
     *
     * A gateway only keeps the last one, and makes a new one when the customer
     * tries again. The one before can still be open in another tab.
     *
     * @since   3.2.0
     *
     * @param   \WC_Order   $order
     * @return  array   ID => the gateway that made it, SESSION for a Checkout Session, or '' once it is cancelled.
     */
    private static function payments_of( $order ) {

        $payments = self::add_to( self::$saved[ $order->get_id() ] ?? [], self::saved_on( $order ) );

        foreach( self::UNFINISHED + [ self::SESSION => self::SESSION ] as $key => $made_by ) {
            // Two requests at the same moment can both have added one.
            foreach( $order->get_meta( $key, false ) as $row ) {
                if( \is_string( $row->value ) && $row->value !== '' ) $payments = self::add_to( $payments, [ $row->value => $made_by ] );
            }
        }

        return $payments;

    }

    /**
     * Whether a payment that was started for this order may still be out there.
     *
     * @since   3.2.0
     *
     * @param   \WC_Order   $order
     * @return  bool
     */
    public static function has_open( $order ) {

        return self::open_payments( $order ) !== [];

    }

    /**
     * The payments of an order that nobody has seen the end of.
     *
     * @since   3.2.0
     *
     * @param   \WC_Order   $order
     * @return  array   See payments_of().
     */
    private static function open_payments( $order ) {

        // Not a SetupIntent: that saves a card, and takes nothing.
        return array_filter( self::payments_of( $order ), function( $made_by, $id ) {
            return $made_by === self::SESSION || ( $made_by !== '' && strpos( (string) $id, 'pi_' ) === 0 );
        }, ARRAY_FILTER_USE_BOTH );

    }

    /**
     * Put two lists of payments together. Cancelled on either is cancelled.
     *
     * @since   3.2.0
     *
     * @param   array   $list   See payments_of().
     * @param   array   $more
     * @return  array
     */
    private static function add_to( $list, $more ) {

        foreach( $more as $id => $made_by ) {
            if( $made_by === '' || ! isset( $list[ $id ] ) ) $list[ $id ] = $made_by;
        }

        return $list;

    }

    /**
     * The payments keep_payments() has saved on an order.
     *
     * @since   3.2.0
     *
     * @param   \WC_Order   $order
     * @return  array   See payments_of().
     */
    private static function saved_on( $order ) {

        $list = [];

        foreach( $order->get_meta( '_mshield_payments', false ) as $row ) {
            if( \is_array( $row->value ) ) $list = self::add_to( $list, $row->value );
        }

        return $list;

    }

    /**
     * Keep hold of the payments on an order, before another try replaces them.
     *
     * Not done as the order is saved: WooPayments writes its own without that.
     *
     * @since   3.2.0
     *
     * @param   mixed   $order
     */
    public static function remember( $order ) {

        if( $order instanceof \WC_Order ) self::keep_payments( $order, self::payments_of( $order ) );

    }

    /**
     * Save the list of payments, when there is anything new on it.
     *
     * Added in a row of its own, never written over the ones that are there.
     * Another request can be adding to it at the same moment, and a payment
     * that is on no list is one staff are told was never made.
     *
     * @since   3.2.0
     *
     * @param   \WC_Order   $order
     * @param   array       $payments   See payments_of().
     */
    private static function keep_payments( $order, $payments ) {

        $stored = $order->get_id() > 0 ? wc_get_order( $order->get_id() ) : null;
        if( ! $stored instanceof \WC_Order ) return;

        // wc_get_order() can answer from its cache.
        $stored->read_meta_data( true );

        $list = self::saved_on( $stored );
        $all  = self::add_to( self::payments_of( $stored ), $payments );
        $new  = array_diff_assoc( $all, $list );

        if( $new !== [] ) {
            $stored->add_meta_data( '_mshield_payments', $new );
            self::save_meta( $stored );
        }

        self::$saved[ $order->get_id() ] = $all;

    }

    /**
     * Save only an order's meta, and have it read again after.
     *
     * Older versions of WooCommerce go on handing out the copy from before.
     *
     * @since   3.2.0
     *
     * @param   \WC_Order   $order
     */
    private static function save_meta( $order ) {

        $order->save_meta_data();

        $cache = '\Automattic\WooCommerce\Caches\OrderCache';
        if( class_exists( $cache ) ) wc_get_container()->get( ltrim( $cache, '\\' ) )->remove( $order->get_id() );

    }

    /**
     * Cancel what earlier tries left unfinished, before one that charges.
     *
     * The order goes on whatever comes of it, so staff are told when one of
     * them could not be stopped.
     *
     * @since   3.2.0
     *
     * @param   \WC_Order   $order
     * @param   string      $gateway    The one about to charge.
     * @param   array|null  $sent       See force_auth_only().
     */
    public static function close_before_charge( $order, $gateway, $sent = null ) {

        static $told = [];

        if( self::close_unfinished( $order, $gateway, true, $sent ) || isset( $told[ $order->get_id() ] ) ) return;

        $told[ $order->get_id() ] = true;
        $order->add_order_note( 'MightyShield: ' . __( 'An earlier payment for this order may have gone through as well, and could not be cancelled. Check with your payment processor that the customer has not paid twice.', 'mighty-shield' ) );

    }

    /**
     * Note which payments were still out there when an order was sent back to
     * its customer to pay. The caller saves the order.
     *
     * @since   3.2.0
     *
     * @param   \WC_Order   $order
     */
    public static function note_leftovers( $order ) {

        $left = array_keys( self::open_payments( $order ) );
        if( $left === [] ) return;

        $order->update_meta_data( '_mshield_leftover', $left );
        $order->update_meta_data( '_mshield_unsettled', 'yes' );

    }

    /**
     * Cancel those, now that the customer is paying again.
     *
     * A reservation as well. The gateway would put it on the order instead of
     * charging, nobody would take it, and it would run out: the order shipped
     * and the store was never paid. Only what was there at the approval, not a
     * reservation this payment has just made.
     *
     * @since   3.2.0
     *
     * @param   \WC_Order   $order
     * @param   string      $gateway    The one about to charge.
     * @param   array|null  $sent       See force_auth_only().
     */
    public static function release_leftovers( $order, $gateway, $sent = null ) {

        $left = $order->get_meta( '_mshield_leftover' );
        if( ! \is_array( $left ) || $left === [] ) return;

        $payments = self::payments_of( $order );
        $in_use   = self::in_use( $order, $gateway, $sent );
        $settled  = true;

        foreach( $left as $id ) {

            $made_by = $payments[ $id ] ?? '';
            if( $made_by === '' || \in_array( $id, $in_use, true ) ) continue;

            $closed = $made_by === self::SESSION
                ? self::close_session( $order, $id, true )
                : self::close_payment( $order, $id, $made_by, '', false, true );

            if( $closed === true )  $payments[ $id ] = '';
            if( $closed === false ) $settled = false;

        }

        self::keep_payments( $order, $payments );

        if( ! $settled ) {
            $order->add_order_note( 'MightyShield: ' . __( 'The customer is paying for this order again, and an earlier payment for it could not be cancelled. Check with your payment processor that the money was taken, and only once, before you ship it.', 'mighty-shield' ) );
            return;
        }

        $order->delete_meta_data( '_mshield_leftover' );
        $order->update_meta_data( '_mshield_unsettled', '' );
        self::save_meta( $order );

    }

    /**
     * Cancel the payments an earlier try left unfinished.
     *
     * One that is open in another tab, or waiting for the customer's bank,
     * could still be finished after the order was held. And one that was made
     * to charge cannot always be changed to reserve.
     *
     * A finished one is never cancelled here, not even a reservation. The
     * customer agreed to it, and that is for staff to decide about.
     *
     * @since   3.2.0
     *
     * @param   \WC_Order   $order
     * @param   string      $paying_with    The gateway about to be used, when there is to be another try.
     * @param   bool        $to_charge      It is to charge, not to reserve.
     * @param   array|null  $sent           See force_auth_only().
     * @return  bool    False when one of them may still take the money, or has.
     */
    public static function close_unfinished( $order, $paying_with = '', $to_charge = false, $sent = null ) {

        self::remember( $order );

        $payments = self::payments_of( $order );
        $in_use   = $to_charge ? self::in_use( $order, $paying_with, $sent ) : [];
        $settled  = true;

        foreach( $payments as $id => $made_by ) {

            if( $made_by === '' || \in_array( $id, $in_use, true ) ) continue;

            $closed = $made_by === self::SESSION
                ? self::close_session( $order, $id, $to_charge )
                : self::close_payment( $order, $id, $made_by, $paying_with, $to_charge );

            if( $closed === true )  $payments[ $id ] = '';
            if( $closed === false ) $settled = false;

        }

        self::keep_payments( $order, $payments );

        return $settled;

    }

    /**
     * Cancel one payment, if it is unfinished.
     *
     * @since   3.2.0
     *
     * @param   \WC_Order   $order
     * @param   string      $id
     * @param   string      $gateway        The one that made it.
     * @param   string      $paying_with    See close_unfinished().
     * @param   bool        $to_charge      See close_unfinished().
     * @param   bool        $reserved       Give a reservation back as well.
     * @return  bool|null   Null when the gateway is about to pick it up again.
     */
    private static function close_payment( $order, $id, $gateway, $paying_with, $to_charge = false, $reserved = false ) {

        // Not a SetupIntent: that saves a card, and takes nothing.
        if( strpos( $id, 'pi_' ) !== 0 ) return true;

        try {

            $payment = self::ask_about( $gateway, $order, $id );
            $status  = self::status_of( $payment );

            if( \in_array( $status, [ 'canceled', 'gone' ], true ) ) return true;
            if( $status !== '' && self::is_of_another( $payment, $order ) ) return true;

            $open = \in_array( $status, [ 'requires_payment_method', 'requires_confirmation', 'requires_action' ], true );

            // Only the last one: the gateway has forgotten about the others.
            if( self::is_same_plugin( $gateway, $paying_with ) && $id === (string) $order->get_meta( array_search( $gateway, self::UNFINISHED, true ) ) ) {

                // Halfway through: confirming it is the next step of Payment
                // Plugins for Stripe. The others make a new one.
                if( $gateway === 'stripe_cc' && $status === 'requires_confirmation' && ( $to_charge || ( $payment->capture_method ?? '' ) === 'manual' ) ) return null;

                // The customer has answered their bank, and the same gateway
                // puts that payment on the order instead of making another.
                if( \in_array( $status, self::PICKED_UP[ $gateway ], true ) ) return null;

            }

            if( $reserved && $status === 'requires_capture' && self::give_back( $order, $id, $gateway, $payment ) ) return true;

            if( $open && self::status_of( self::ask_about( $gateway, $order, $id, true ) ) === 'canceled' ) return true;

            $why = 'it is ' . ( $status !== '' ? $status : 'not known' );

        } catch( \Throwable $e ) {
            $why = $e->getMessage();
        }

        db::log_event( ip_utils::order_ip( $order ), 'risk_engine', 'degraded', "Could not cancel an unfinished payment ($id): $why", '', (int) $order->get_id() );

        return false;

    }

    /**
     * Whether the plugin that made a payment is the one about to be used.
     *
     * Payments are listed under the plugin's own gateway. iDEAL and the like
     * have one each, and pick up the plugin's payment all the same.
     *
     * @since   3.2.0
     *
     * @param   string  $made_by        One of UNFINISHED.
     * @param   string  $paying_with
     * @return  bool
     */
    private static function is_same_plugin( $made_by, $paying_with ) {

        if( $made_by === $paying_with || \in_array( $paying_with, self::NATIVE, true ) ) return $made_by === $paying_with;

        // Both Stripe plugins name them this way.
        return strpos( $paying_with, $made_by === 'woocommerce_payments' ? 'woocommerce_payments_' : 'stripe_' ) === 0;

    }

    /**
     * What a customer is paying through right now, if it was made in advance:
     * a Checkout Session, or a payment for BLIK and the like.
     *
     * That one is this payment, not one an earlier try left behind.
     *
     * @since   3.2.0
     *
     * @param   \WC_Order   $order
     * @param   string      $gateway
     * @param   array|null  $sent       See force_auth_only().
     * @return  array   IDs.
     */
    private static function in_use( $order, $gateway, $sent ) {

        if( strpos( $gateway, 'stripe' ) !== 0 ) return [];

        // phpcs:ignore WordPress.Security.NonceVerification.Missing -- only compared, and WooCommerce has checked its own nonce
        $sent  = $sent ?? $_POST;
        $saved = ! \in_array( $sent[ "wc-$gateway-payment-token" ] ?? '', [ '', 'new' ], true );

        // Payment Plugins for Stripe does not send its session. It leaves that
        // for a saved card on the block checkout only.
        if( $gateway === 'stripe_upm' ) {
            return $saved && doing_action( 'woocommerce_rest_checkout_process_payment_with_context' ) ? [] : [ (string) $order->get_meta( self::SESSION ) ];
        }

        // The official plugin's methods that send their payment. It ignores
        // that from the others, and the session when a saved card is used.
        if( \in_array( $gateway, [ 'stripe_blik', 'stripe_acss_debit' ], true ) ) return [ $sent['wc_payment_intent_id'] ?? '' ];

        return $saved ? [] : [ $sent['wc_stripe_checkout_session_id'] ?? '' ];

    }

    /**
     * Cancel a reservation without the gateway cancelling its order over it.
     *
     * Stripe reports one as a refund. Both Stripe plugins would act on that:
     * the order the customer has just paid for became Cancelled or Refunded.
     *
     * @since   3.2.0
     *
     * @param   \WC_Order   $order
     * @param   string      $id
     * @param   string      $gateway
     * @param   object      $payment
     * @return  bool
     */
    private static function give_back( $order, $id, $gateway, $payment ) {

        if( $gateway === 'stripe_cc' ) {

            // What Payment Plugins for Stripe writes when it does this itself.
            $charge = (string) ( $payment->latest_charge->id ?? $payment->latest_charge ?? '' );
            if( $charge === '' ) return false;

            $marked = \WC_Stripe_Gateway::load()->mode( $order )->charges->update( $charge, [ 'metadata' => [ 'cancellation_via' => 'woocommerce_admin' ] ] );
            if( is_wp_error( $marked ) ) return false;

        }

        // The official plugin looks the order up by this.
        $key  = '_stripe_intent_id';
        $last = $gateway === 'stripe' && $id === (string) $order->get_meta( $key );

        if( $last ) {
            $order->delete_meta_data( $key );
            self::save_meta( $order );
        }

        $done = false;

        try {
            $done = self::status_of( self::ask_about( $gateway, $order, $id, true ) ) === 'canceled';
        } finally {
            if( $last && ! $done ) {
                $order->update_meta_data( $key, $id );
                self::save_meta( $order );
            }
        }

        return $done;

    }

    /**
     * Whether a payment was made for a different order, which this one was
     * copied from.
     *
     * @since   3.2.0
     *
     * @param   object      $payment    Or a Checkout Session.
     * @param   \WC_Order   $order
     * @param   string      $session    The ID, when it is one.
     * @return  bool
     */
    private static function is_of_another( $payment, $order, $session = '' ) {

        $data = method_exists( $payment, 'get_metadata' ) ? $payment->get_metadata() : ( $payment->metadata ?? null );
        $data = \is_array( $data ) ? (object) $data : $data;
        $for  = (string) ( $data->order_id ?? '' );

        // The official plugin keeps this one to itself, for a day.
        if( $for === '' && $session !== '' && is_callable( [ '\WC_Stripe_Checkout_Session_Context', 'get_context' ] ) ) {
            $for = (string) ( \WC_Stripe_Checkout_Session_Context::get_context( $session )['order_id'] ?? '' );
            if( $for === '0' ) $for = '';
        }

        // Some of Stripe's payment methods put the order number there.
        return $for !== '' && ! \in_array( $for, [ (string) $order->get_id(), (string) $order->get_order_number() ], true );

    }

    /**
     * Expire the Checkout Session that Stripe's Adaptive Pricing left open.
     *
     * @since   3.2.0
     *
     * @param   \WC_Order   $order
     * @param   string      $id
     * @param   bool        $to_charge  See close_unfinished().
     * @return  bool|null   False when it may still take the money, or has. Null when it is the payment being recorded.
     */
    private static function close_session( $order, $id, $to_charge = false ) {

        $last = $id === (string) $order->get_meta( self::SESSION );

        try {

            $session = self::ask_about_session( $order, $id );
            $status  = self::status_of( $session );

            if( \in_array( $status, [ 'expired', 'gone' ], true ) ) return true;
            if( $status !== '' && self::is_of_another( $session, $order, $id ) ) return true;

            // The customer is back from paying through it. close_payment() sees
            // to the payment itself.
            $paid = $session->payment_intent->id ?? $session->payment_intent ?? '';
            if( $to_charge && $status === 'complete' && $paid !== '' && $paid === $order->get_meta( '_payment_intent_id' ) ) return null;

            if( $status === 'open' ) {

                // Off the order first. Stripe tells the store about it, and its
                // plugin cancels the order it finds.
                if( $last ) $order->delete_meta_data( self::SESSION );
                self::save_meta( $order );

                if( self::status_of( self::ask_about_session( $order, $id, true ) ) === 'expired' ) return true;

                if( $last ) $order->update_meta_data( self::SESSION, $id );
                self::save_meta( $order );

            }

            $why = 'it is ' . ( $status !== '' ? $status : 'not known' );

        } catch( \Throwable $e ) {

            $why = $e->getMessage();
            if( $last ) $order->update_meta_data( self::SESSION, $id );
            self::save_meta( $order );

        }

        db::log_event( ip_utils::order_ip( $order ), 'risk_engine', 'degraded', "Could not close an unfinished checkout session ($id): $why", '', (int) $order->get_id() );

        return false;

    }

    /**
     * Read a Checkout Session, or expire it.
     *
     * Both Stripe plugins keep the ID in the same place, so the order does not
     * say which one made it.
     *
     * @since   3.2.0
     *
     * @param   \WC_Order   $order
     * @param   string      $id
     * @param   bool        $expire
     * @return  mixed   For status_of().
     */
    private static function ask_about_session( $order, $id, $expire = false ) {

        $answer = null;

        if( class_exists( '\WC_Stripe_API' ) ) {
            $path   = 'checkout/sessions/' . rawurlencode( $id );
            $answer = $expire ? \WC_Stripe_API::request( [], $path . '/expire' ) : \WC_Stripe_API::retrieve( $path );
        }

        if( \in_array( self::status_of( $answer ), [ '', 'gone' ], true ) && function_exists( 'wc_stripe_get_container' ) ) {
            // Not the client ask_about() uses: that one has no sessions.
            $sessions = wc_stripe_get_container()->get( \PaymentPlugins\Stripe\Client\StripeClient::class )->mode( $order )->checkout->sessions;
            $answer   = $expire ? $sessions->expire( $id ) : $sessions->retrieve( $id );
        }

        return $answer;

    }

    /**
     * Read a payment from the gateway that made it, or cancel it.
     *
     * @since   3.2.0
     *
     * @param   string      $gateway
     * @param   \WC_Order   $order
     * @param   string      $id
     * @param   bool        $cancel
     * @return  mixed       Null when that gateway is not active.
     */
    private static function ask_about( $gateway, $order, $id, $cancel = false ) {

        switch( $gateway ) {

            case 'stripe_cc':
                if( ! class_exists( '\WC_Stripe_Gateway' ) || ! method_exists( '\WC_Stripe_Gateway', 'load' ) ) return null;
                $payments = \WC_Stripe_Gateway::load()->mode( $order )->paymentIntents;
                return $cancel ? $payments->cancel( $id ) : $payments->retrieve( $id );

            case 'stripe':
                if( ! class_exists( '\WC_Stripe_API' ) ) return null;
                $path = 'payment_intents/' . rawurlencode( $id );
                return $cancel ? \WC_Stripe_API::request( [], $path . '/cancel' ) : \WC_Stripe_API::retrieve( $path );

            case 'woocommerce_payments':
                if( ! class_exists( '\WCPay\Core\Server\Request\Get_Intention' ) ) return null;
                $request = $cancel ? \WCPay\Core\Server\Request\Cancel_Intention::create( $id ) : \WCPay\Core\Server\Request\Get_Intention::create( $id );
                $request->set_hook_args( $order );
                return $request->send();

        }

        return null;

    }

    /**
     * What a gateway said about a payment, in Stripe's words.
     *
     * @since   3.2.0
     *
     * @param   mixed   $answer
     * @return  string  'gone' when Stripe has no such payment. '' when it did not say.
     */
    private static function status_of( $answer ) {

        // Payment Plugins for Stripe keeps Stripe's own answer in the details.
        if( is_wp_error( $answer ) ) return ( ( (array) $answer->get_error_data() )['code'] ?? '' ) === 'resource_missing' ? 'gone' : '';
        if( ! is_object( $answer ) ) return '';
        if( ! empty( $answer->error ) ) return ( $answer->error->code ?? '' ) === 'resource_missing' ? 'gone' : '';

        return (string) ( method_exists( $answer, 'get_status' ) ? $answer->get_status() : ( $answer->status ?? '' ) );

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
