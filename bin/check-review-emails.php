<?php
/**
 * Checks which staff emails an order produces, hold by hold.
 *
 * The plugin has no test suite. This plays real orders through the real hooks
 * and records what WooCommerce tried to send, because the bugs here live in
 * the ORDER of those hooks rather than in any one function.
 *
 * Usage:
 *     wp eval-file bin/check-review-emails.php            every check
 *     wp eval-file bin/check-review-emails.php held-paid  the checks named
 *
 * Local sites only. No email leaves: every send is recorded and dropped.
 * Settings are overridden with filters, never written, and the orders this
 * creates are deleted again. Does not ship in the release ZIP (.distignore).
 */

use MightyShield\Admin\order_panel;
use MightyShield\Includes\db;
use MightyShield\Includes\response;
use MightyShield\Protection\ai_async;

if( ! defined( 'WP_CLI' ) || ! WP_CLI ) exit( 1 );
if( wp_get_environment_type() !== 'local' ) WP_CLI::error( 'Local sites only: this creates and deletes orders.' );

/**
 * State and helpers for one run.
 */
class mshield_email_check {

    const IP = '203.0.113.9';

    public static $sent     = [];
    public static $orders   = [];
    public static $things   = [];
    public static $options  = [];
    public static $failures = [];
    public static $skipped  = '';
    public static $ai_trust = 90;

    private static $last_id = '';

    public static function boot() {

        $_SERVER['REMOTE_ADDR'] = self::IP;

        self::shipped();

        // Which WooCommerce email is being sent, noted just before wp_mail().
        add_filter( 'woocommerce_mail_callback_params', function( $params, $email ) {
            self::$last_id = is_object( $email ) ? $email->id : '';
            return $params;
        }, 10, 2 );

        add_filter( 'pre_wp_mail', function( $return, $mail ) {
            self::$sent[] = [
                'id'      => self::$last_id !== '' ? self::$last_id : 'plain',
                'to'      => implode( ',', (array) $mail['to'] ),
                'subject' => $mail['subject'],
                'body'    => $mail['message'],
            ];
            self::$last_id = '';
            return true;
        }, 1, 2 );

        // The AI provider, answered locally.
        add_filter( 'pre_http_request', function( $pre, $args, $url ) {
            if( strpos( $url, 'api.anthropic.com' ) === false ) return $pre;
            return [
                'headers'  => [], 'cookies' => [], 'filename' => null,
                'response' => [ 'code' => 200, 'message' => 'OK' ],
                'body'     => wp_json_encode( [ 'content' => [ [ 'type' => 'tool_use', 'input' => [
                    'trust' => self::$ai_trust, 'verdict' => 'review', 'reasons' => [ 'check script' ], 'confidence' => 0.9,
                ] ] ] ] ),
            ];
        }, 10, 3 );

    }

    /** Override options for the length of one check. */
    public static function options( $values ) {
        foreach( $values as $key => $value ) {
            if( ! isset( self::$options[ $key ] ) ) {
                add_filter( 'pre_option_' . $key, function( $pre ) use ( $key ) {
                    return self::$options[ $key ] ?? $pre;
                } );
            }
            self::$options[ $key ] = $value;
        }
    }

    /** The block checkout's payment hook as a new request finds it: holding an order before payment clears it. */
    private static $payment_hook = null;

    public static function reset() {
        global $wp_filter;
        $hook = 'woocommerce_rest_checkout_process_payment_with_context';
        if( self::$payment_hook === null ) self::$payment_hook = clone $wp_filter[ $hook ];
        $wp_filter[ $hook ] = clone self::$payment_hook;
        self::$sent = [];
        foreach( array_keys( self::$options ) as $key ) self::$options[ $key ] = null;
        self::$options  = array_filter( self::$options );
        self::$ai_trust = 90;
        self::options( [
            'mshield_enforcement_mode' => 'enforce',
            'mshield_ip_whitelist'     => [],
            'mshield_ai_enabled'       => 'no',
        ] );
        foreach( [ 'mshield_alert_sent', 'mshield_alert_pending', 'mshield_review_email_count' ] as $key ) delete_transient( $key );
    }

    public static function order( $method = 'cod' ) {
        $order = wc_create_order( [ 'status' => 'pending' ] );
        $fee   = new WC_Order_Item_Fee();
        $fee->set_name( 'Check item' );
        $fee->set_total( '40' );
        $order->add_item( $fee );
        $order->set_payment_method( $method );
        $order->set_billing_first_name( 'Check' );
        $order->set_billing_last_name( 'Script' );
        $order->set_billing_email( 'check-' . wp_generate_password( 10, false ) . '@example.com' );
        $order->set_billing_country( 'US' );
        $order->update_meta_data( '_mshield_ip', self::IP );
        $order->calculate_totals();
        $order->save();
        self::$orders[] = $order->get_id();
        return $order;
    }

    /**
     * An order that goes to Processing when it is paid: something to ship, and
     * not cash on delivery, which WooCommerce takes straight to Completed.
     */
    public static function parcel() {
        $order = self::order( 'card' );
        $order->add_product( wc_get_product( self::shelf()[0] ) );
        $order->calculate_totals();
        $order->save();
        return $order;
    }

    /** Hold before payment, the way the block checkout does it. */
    public static function hold_unpaid( $order ) {
        response::detain_store_api( $order, 'Check.' );
        $context = (object) [ 'order' => $order ];
        $result  = new class { public function set_redirect_url( $u ) {} public function set_status( $s ) {} };
        response::store_api_payment_result( $context, $result );
    }

    /** Authorize, then hold: the gateway sets On hold itself. */
    public static function hold_authorized( $order ) {
        $order->update_meta_data( '_mshield_hold', 'authorized' );
        $order->update_meta_data( '_mshield_flagged', 'risk_hold' );
        $order->update_meta_data( '_stripe_charge_captured', 'no' );
        $order->save();
        wc_get_order( $order->get_id() )->update_status( 'on-hold', 'Authorized.' );
    }

    /** Stripe's answer, which arrives after payment_complete(). */
    public static function stripe_answers( $order, $check ) {
        do_action( 'wc_gateway_stripe_process_response', (object) [
            'object' => 'charge',
            'id'     => 'ch_check_' . $order->get_id(),
            'payment_method_details' => (object) [ 'card' => (object) [
                'country' => 'US',
                'checks'  => (object) [
                    'address_line1_check' => $check, 'address_postal_code_check' => $check, 'cvc_check' => $check,
                ],
            ] ],
        ], $order );
    }

    /** Background AI review on, answering with this trust rating. */
    public static function ai( $trust ) {
        self::$ai_trust = $trust;
        $options = [
            'mshield_ai_enabled'       => 'yes',
            'mshield_ai_mode'          => 'async',
            'mshield_ai_provider'      => 'anthropic',
            'mshield_ai_anthropic_key' => 'check-script',
            'mshield_level_high_action' => 'hold_unpaid',
        ];
        foreach( [ 'trusted', 'low', 'elevated', 'high' ] as $level ) $options[ 'mshield_level_' . $level . '_ai' ] = 'yes';
        self::options( $options );
    }

    /** What the WooCommerce app does: a PUT to wc/v3, as a store manager. */
    public static function api( $order, $body, $path = '', $method = 'PUT', $version = 'v3' ) {
        $request = new WP_REST_Request( $method, '/wc/' . $version . '/orders/' . ( $path !== '' ? $path : $order->get_id() ) );
        $request->set_body_params( $body );
        $admins = get_users( [ 'role' => 'administrator', 'number' => 1, 'fields' => 'ID' ] );
        wp_set_current_user( (int) $admins[0] );
        $response = rest_do_request( $request );
        wp_set_current_user( 0 );
        return $response;
    }

    /** A status a shipping plugin might add. */
    public static function shipped() {
        register_post_status( 'wc-shipped', [ 'label' => 'Shipped' ] );
        add_filter( 'wc_order_statuses', function( $all ) { return $all + [ 'wc-shipped' => 'Shipped' ]; } );
    }

    /** The order status hooks that ran while this did. */
    public static function fired( $do ) {
        $ran   = [];
        $watch = function( $hook ) use ( &$ran ) {
            if( strpos( $hook, 'woocommerce_order_status_' ) === 0 ) $ran[] = substr( $hook, 25 );
        };
        add_action( 'all', $watch );
        $do();
        remove_action( 'all', $watch );
        return $ran;
    }

    /** Every order rates High and is held after payment. */
    public static function rated_low() {
        self::options( [
            'mshield_level_high_threshold'     => '100',
            'mshield_level_rejected_threshold' => '-1',
            'mshield_level_high_action'        => 'hold_paid',
        ] );
    }

    /** WooCommerce's emails go through its background queue from here on, or stop doing so. */
    public static function defer( $on ) {
        $from  = [ 'WC_Emails', $on ? 'send_transactional_email' : 'queue_transactional_email' ];
        $to    = [ 'WC_Emails', $on ? 'queue_transactional_email' : 'send_transactional_email' ];
        // WooCommerce before it had a queue class of its own kept it elsewhere.
        if( property_exists( 'WC_Emails', 'deferred_queue' ) ) {
            $queue = new ReflectionProperty( 'WC_Emails', 'deferred_queue' );
            $queue->setAccessible( true );
            $queue->setValue( null, $on ? wc_get_container()->get( \Automattic\WooCommerce\Internal\Email\DeferredEmailQueue::class ) : null );
        }
        foreach( array_keys( $GLOBALS['wp_filter'] ) as $hook ) {
            if( has_action( $hook, $from ) === false ) continue;
            remove_action( $hook, $from, 10 );
            add_action( $hook, $to, 10, 10 );
        }
    }

    /** Run what defer() put off, as the background queue would. */
    public static function run_deferred() {
        // Not there on the oldest WooCommerce this supports.
        if( class_exists( \Automattic\WooCommerce\Internal\Email\DeferredEmailQueue::class ) ) wc_get_container()->get( \Automattic\WooCommerce\Internal\Email\DeferredEmailQueue::class )->dispatch();
        foreach( as_get_scheduled_actions( [ 'hook' => 'woocommerce_send_queued_transactional_email', 'status' => 'pending', 'per_page' => 50, 'order' => 'ASC' ] ) as $id => $job ) {
            as_unschedule_action( $job->get_hook(), $job->get_args(), $job->get_group() );
            do_action_ref_array( $job->get_hook(), array_values( $job->get_args() ) );
        }
    }

    /** The emails sent while this ran, by id. */
    public static function sends( $do ) {
        self::$sent = [];
        $do();
        self::end_request();
        self::run_deferred();
        $ids = array_column( self::$sent, 'id' );
        sort( $ids );
        return $ids;
    }

    /** An order as 3.1.0 left it: On hold, with these marks on it. */
    public static function old_hold( $method, $marks, $paid = false ) {
        $order = self::order( $method );
        $order->update_status( 'on-hold' );
        $order = wc_get_order( $order->get_id() );
        foreach( $marks as $key => $value ) $order->update_meta_data( '_mshield_' . $key, $value );
        if( $paid ) $order->set_date_paid( time() );
        $order->save();
        return $order;
    }

    /** What happens when the checkout request ends. */
    public static function end_request() {
        if( class_exists( '\MightyShield\Includes\review_email' ) && method_exists( '\MightyShield\Includes\review_email', 'end_of_request' ) ) {
            \MightyShield\Includes\review_email::end_of_request();
        }
    }

    /** One of the order panel's own decisions, without its redirect. */
    public static function decide( $order, $do ) {
        $panel  = ( new ReflectionClass( '\MightyShield\Admin\order_panel' ) )->newInstanceWithoutConstructor();
        $method = new ReflectionMethod( $panel, $do );
        $method->setAccessible( true );
        response::deciding( true );
        try {
            return $method->invoke( $panel, wc_get_order( $order->get_id() ) );
        } finally {
            response::deciding( false );
        }
    }

    public static function count( $id ) {
        return count( array_filter( self::$sent, function( $m ) use ( $id ) { return $m['id'] === $id; } ) );
    }

    public static function subject( $id ) {
        foreach( array_reverse( self::$sent ) as $m ) if( $m['id'] === $id ) return $m['subject'];
        return '';
    }

    /** Say that a check could not be made on this site, instead of passing it. */
    public static function skip( $why ) {
        self::$skipped = $why;
    }

    public static function status( $order ) {
        return wc_get_order( $order->get_id() )->get_status();
    }

    public static function same( $what, $expected, $actual ) {
        if( $expected === $actual ) return;
        self::$failures[] = sprintf( '%s: expected %s, got %s', $what, wp_json_encode( $expected ), wp_json_encode( $actual ) );
    }

    /** New order emails, then review emails. */
    public static function emails( $new, $review, $when = '' ) {
        self::same( trim( $when . ' new order emails' ), $new, self::count( 'new_order' ) );
        self::same( trim( $when . ' review emails' ), $review, self::count( 'mshield_review_order' ) );
    }

    /** A stocked product and a coupon, so an order has something to use up. */
    public static function shelf() {
        $product = new WC_Product_Simple();
        $product->set_name( 'Check product' );
        $product->set_regular_price( '10' );
        $product->set_manage_stock( true );
        $product->set_stock_quantity( 100 );
        $product->save();
        $coupon = new WC_Coupon();
        $coupon->set_code( 'check-' . strtolower( wp_generate_password( 10, false ) ) );
        $coupon->set_amount( 1 );
        $coupon->save();
        self::$things[] = $product;
        self::$things[] = $coupon;
        return [ $product->get_id(), $coupon->get_code() ];
    }

    /** What an order taken through these statuses did to stock, coupon uses and sales, step by step. */
    public static function used_up( $steps ) {
        list( $product, $code ) = self::shelf();
        $order = self::order();
        $order->add_product( wc_get_product( $product ), 2 );
        $order->apply_coupon( $code );
        $order->save();
        $trail = [];
        foreach( $steps as $step ) {
            $fresh = wc_get_order( $order->get_id() );
            if( $step === 'paid' ) $fresh->payment_complete(); else $fresh->update_status( $step );
            $trail[] = [
                wc_get_product( $product )->get_stock_quantity() - 100,
                ( new WC_Coupon( $code ) )->get_usage_count(),
                (int) wc_get_product( $product )->get_total_sales(),
            ];
        }
        return $trail;
    }

    public static function cleanup() {
        global $wpdb;
        foreach( self::$things as $thing ) $thing->delete( true );
        foreach( self::$orders as $id ) {
            $order = wc_get_order( $id );
            if( $order ) $order->delete( true );
            foreach( [ 'risk', 'log', 'entity_links' ] as $table ) {
                $wpdb->delete( $wpdb->prefix . 'mshield_' . $table, [ 'order_id' => $id ] );
            }
            foreach( [ 'mshield_send_new_order', 'mshield_ai_review_order' ] as $hook ) {
                if( function_exists( 'as_unschedule_all_actions' ) ) as_unschedule_all_actions( $hook, [ $id ] );
            }
        }
    }

}

$c = 'mshield_email_check';

$checks = [

    'normal' => function() use ( $c ) {
        $o = $c::order();
        $o->payment_complete();
        $c::end_request();
        $c::emails( 1, 0 );
    },

    'flagged-not-held' => function() use ( $c ) {
        $o = $c::order();
        response::flag( $o, 'risk_engine', 'Check.' );
        $o->payment_complete();
        $c::end_request();
        $c::emails( 1, 0 );
    },

    'bank-transfer' => function() use ( $c ) {
        $o = $c::order( 'bacs' );
        $o->update_status( 'on-hold' );
        $c::end_request();
        $c::emails( 1, 0 );
    },

    'observe' => function() use ( $c ) {
        $c::options( [ 'mshield_enforcement_mode' => 'observe' ] );
        $o = $c::order( 'stripe' );
        $o->payment_complete();
        $c::emails( 1, 0, 'straight away:' );
        $c::stripe_answers( $o, 'fail' );
        $c::end_request();
        $c::emails( 1, 0 );
    },

    'held-unpaid' => function() use ( $c ) {
        $o = $c::order();
        $c::hold_unpaid( $o );
        $c::end_request();
        $c::same( 'status', 'needs-review', $c::status( $o ) );
        $c::emails( 0, 1 );
    },

    'held-authorized' => function() use ( $c ) {
        $o = $c::order( 'stripe' );
        $c::hold_authorized( $o );
        $c::end_request();
        $c::emails( 0, 1 );
    },

    'held-paid' => function() use ( $c ) {
        $o = $c::order();
        response::hold_paid( $o, 'Check.' );
        $o->payment_complete();
        $c::end_request();
        $c::same( 'status', 'needs-review', $c::status( $o ) );
        $c::emails( 0, 1 );
    },

    'already-on-hold' => function() use ( $c ) {
        $o = $c::order( 'bacs' );
        $o->update_status( 'on-hold' );
        $c::hold_unpaid( $o );
        $c::end_request();
        $c::emails( 1, 1 );
    },

    'nobody-paid-yet' => function() use ( $c ) {
        // Cash on delivery, or a card that has yet to be charged: the order is
        // held, and no money has moved.
        $o = $c::parcel();
        $o->set_payment_method( 'cod' );
        $o->save();
        MightyShield\Includes\response::hold_paid( $o, '' );
        $o = wc_get_order( $o->get_id() );
        $o->update_status( 'processing' );
        $o     = wc_get_order( $o->get_id() );
        $notes = implode( ' ', wp_list_pluck( wc_get_order_notes( [ 'order_id' => $o->get_id() ] ), 'content' ) );
        $c::same( 'held', 'needs-review', $o->get_status() );
        $c::same( 'a note says money was taken', 0, preg_match( '/money has been taken|after payment/i', $notes ) );
        $c::same( 'the reason says it was paid', 0, preg_match( '/after payment/i', MightyShield\Admin\order_panel::hold_reason( $o ) ) );
        $o->set_date_paid( time() );
        $c::same( 'the reason once it is paid', 1, preg_match( '/after payment/i', MightyShield\Admin\order_panel::hold_reason( $o ) ) );
    },
    // Two people, or one person clicking twice. The other request is a second
    // connection to the database holding the same order.
    'one-decision-at-a-time' => function() use ( $c ) {
        $o     = $c::order();
        $panel = '\MightyShield\Admin\order_panel';
        $c::same( 'can be claimed', true, method_exists( $panel, 'claim' ) );
        if( ! method_exists( $panel, 'claim' ) ) return;
        $other = new wpdb( DB_USER, DB_PASSWORD, DB_NAME, DB_HOST );
        $lock  = $panel::lock_name( $o->get_id() );
        $c::same( 'the other request has it', '1', $other->get_var( $other->prepare( 'SELECT GET_LOCK( %s, 0 )', $lock ) ) );
        $c::same( 'refused meanwhile', false, $panel::claim( $o->get_id(), 0 ) );
        $c::same( 'another order is free', true, $panel::claim( $o->get_id() + 1, 0 ) );
        $panel::unclaim( $o->get_id() + 1 );
        $other->get_var( $other->prepare( 'SELECT RELEASE_LOCK( %s )', $lock ) );
        $c::same( 'free afterwards', true, $panel::claim( $o->get_id(), 0 ) );
        $c::same( 'and held by us', '0', $other->get_var( $other->prepare( 'SELECT GET_LOCK( %s, 0 )', $lock ) ) );
        $panel::unclaim( $o->get_id() );
        $c::same( 'and let go', '1', $other->get_var( $other->prepare( 'SELECT GET_LOCK( %s, 0 )', $lock ) ) );
        $other->close();
    },

    // Stripe's plugin gives no answer to a release, so Stripe is asked.
    'deny-asks-stripe' => function() use ( $c ) {
        if( ! class_exists( 'WC_Stripe_API' ) ) return $c::skip( 'needs the official Stripe plugin' );
        foreach( [ 'canceled' => 'cancelled', 'requires_capture' => 'needs-review', '' => 'needs-review' ] as $says => $status ) {
            $o = $c::order( 'stripe' );
            $o->update_meta_data( '_mshield_hold', 'authorized' );
            $o->update_meta_data( '_stripe_charge_captured', 'no' );
            $o->update_meta_data( '_stripe_intent_id', 'pi_check' );
            $o->update_status( 'needs-review' );
            $stripe = function( $pre, $args, $url ) use ( $says ) {
                if( strpos( $url, 'api.stripe.com' ) === false ) return $pre;
                if( $says === '' ) return new WP_Error( 'down', 'No answer.' );
                return [ 'headers' => [], 'cookies' => [], 'response' => [ 'code' => 200, 'message' => 'OK' ], 'body' => wp_json_encode( [ 'id' => 'pi_check', 'object' => 'payment_intent', 'status' => $says ] ) ];
            };
            add_filter( 'pre_http_request', $stripe, PHP_INT_MAX, 3 );
            $r = $c::decide( $o, 'block' );
            remove_filter( 'pre_http_request', $stripe, PHP_INT_MAX );
            $c::same( "Stripe says '$says', status", $status, $c::status( $o ) );
            $c::same( "Stripe says '$says', told", [ 'canceled' => 'success', 'requires_capture' => 'warning', '' => 'error' ][ $says ], $r[1] );
            $c::same( "Stripe says '$says', verdict", $says === 'canceled' ? 'fraud' : '', (string) wc_get_order( $o->get_id() )->get_meta( '_mshield_review' ) );
        }
    },

    // Stripe tells a store about a payment again, and a held order looks to it
    // like one still waiting for the money.
    'paid-once' => function() use ( $c ) {
        $o = $c::order();
        response::hold_paid( $o, 'Check.' );
        $times = 0;
        $count = function() use ( &$times ) { $times++; };
        add_action( 'woocommerce_payment_complete', $count );
        $o->payment_complete( 'first' );
        $paid = wc_get_order( $o->get_id() )->get_date_paid();
        wc_get_order( $o->get_id() )->payment_complete( 'first' );
        remove_action( 'woocommerce_payment_complete', $count );
        $f = wc_get_order( $o->get_id() );
        $c::same( 'status', 'needs-review', $f->get_status() );
        $c::same( 'completed', 1, $times );
        $c::same( 'paid date', $paid->getTimestamp(), $f->get_date_paid()->getTimestamp() );
        $c::decide( $o, 'approve' );
        $c::same( 'still approves', true, in_array( $c::status( $o ), [ 'processing', 'completed' ], true ) );
    },

    // The searches have to work on posts storage, where WooCommerce drops
    // meta_query without a word and hands back every order.
    'searches-find-only-theirs' => function() use ( $c ) {
        $mk = function( $meta ) use ( $c ) {
            $o = $c::order();
            foreach( $meta as $k => $v ) $o->update_meta_data( $k, $v );
            $o->save();
            $o->update_status( 'processing' );
            return $o->get_id();
        };
        $flagged = $mk( [ '_mshield_flagged' => 'risk_hold' ] );
        $plain   = $mk( [] );
        $decided = $mk( [ '_mshield_flagged' => 'risk_hold', '_mshield_review' => 'clean' ] );
        $cleared = $mk( [ '_mshield_flagged' => 'risk_hold', '_mshield_review' => '' ] );
        $queue   = \MightyShield\Admin\fraud_review::pending_ids();
        $c::same( 'flagged is listed', true, in_array( $flagged, $queue, true ) );
        $c::same( 'an ordinary order is not', false, in_array( $plain, $queue, true ) );
        $c::same( 'a decided one is not', false, in_array( $decided, $queue, true ) );
        $c::same( 'an empty decision is none', true, in_array( $cleared, $queue, true ) );

        $wrong = 0;
        $watch = function() use ( &$wrong ) { $wrong++; };
        add_action( 'doing_it_wrong_run', $watch );
        \MightyShield\Admin\fraud_review::pending_ids();
        do_action( 'mshield_daily_cleanup' );
        do_action( 'mshield_move_held' );
        remove_action( 'doing_it_wrong_run', $watch );
        $c::same( 'searches WooCommerce does not support', 0, $wrong );
    },

    'late-hold' => function() use ( $c ) {
        $o = $c::order();
        $o->payment_complete();
        $c::end_request();
        response::hold_paid( wc_get_order( $o->get_id() ), 'Check.' );
        $c::same( 'status', 'needs-review', $c::status( $o ) );
        $c::emails( 1, 1 );
        $c::same( 'says stop', true, stripos( $c::subject( 'mshield_review_order' ), 'do not ship' ) !== false );
    },

    'declined' => function() use ( $c ) {
        $o = $c::order( 'stripe' );
        $o->update_meta_data( '_mshield_hold', 'authorized' );
        $o->save();
        $o->update_status( 'failed' );
        $c::end_request();
        $c::emails( 0, 0 );
    },

    'two-in-an-hour' => function() use ( $c ) {
        foreach( [ 1, 2 ] as $n ) $c::hold_unpaid( $c::order() );
        $c::emails( 0, 2 );
    },

    'approve-paid' => function() use ( $c ) {
        $o = $c::parcel();
        response::hold_paid( $o, 'Check.' );
        $o->payment_complete();
        $c::end_request();
        $c::decide( $o, 'approve' );
        $c::end_request();
        $c::same( 'status', 'processing', $c::status( $o ) );
        $c::emails( 1, 1 );
    },

    'approve-late-hold' => function() use ( $c ) {
        $o = $c::parcel();
        $o->payment_complete();
        $c::end_request();
        response::hold_paid( wc_get_order( $o->get_id() ), 'Check.' );
        $c::decide( $o, 'approve' );
        $c::end_request();
        $c::emails( 2, 1 );
    },

    'approve-unpaid' => function() use ( $c ) {
        $o = $c::order();
        $c::hold_unpaid( $o );
        $c::decide( $o, 'approve' );
        $c::end_request();
        $c::same( 'status', 'pending', $c::status( $o ) );
        $c::emails( 0, 1, 'before payment:' );
        wc_get_order( $o->get_id() )->payment_complete();
        $c::end_request();
        $c::emails( 1, 1, 'after payment:' );
    },

    // A New order email already went out, then a hold said stop. Approving
    // sends the order back to wait for its bank transfer, and says so again.
    'approve-unpaid-late' => function() use ( $c ) {
        $o = $c::order( 'bacs' );
        $o->update_status( 'on-hold' );
        $c::hold_unpaid( $o );
        $c::decide( $o, 'approve' );
        $c::end_request();
        $c::same( 'status', 'on-hold', $c::status( $o ) );
        $c::emails( 2, 1, 'before payment:' );
        wc_get_order( $o->get_id() )->payment_complete();
        $c::end_request();
        $c::emails( 2, 1, 'after payment:' );
    },

    'capture-fails' => function() use ( $c ) {
        // No such charge, so the gateway cannot capture it.
        $o = $c::order( 'stripe' );
        $c::hold_authorized( $o );
        $r = $c::decide( $o, 'approve' );
        $c::end_request();
        $c::same( 'result', 'error', $r[1] );
        $c::same( 'status', 'needs-review', $c::status( $o ) );
        $c::emails( 0, 1 );
    },

    'deny' => function() use ( $c ) {
        $o = $c::order();
        $c::hold_unpaid( $o );
        $c::decide( $o, 'block' );
        $c::end_request();
        $c::same( 'status', 'cancelled', $c::status( $o ) );
        $c::emails( 0, 1 );
    },

    'stripe-card-fails' => function() use ( $c ) {
        $o = $c::order( 'stripe' );
        $o->payment_complete();
        $c::stripe_answers( $o, 'fail' );
        $c::end_request();
        $c::same( 'status', 'needs-review', $c::status( $o ) );
        $c::emails( 0, 1 );
    },

    'stripe-card-passes' => function() use ( $c ) {
        $o = $c::order( 'stripe' );
        $o->payment_complete();
        $c::stripe_answers( $o, 'pass' );
        $c::end_request();
        $c::emails( 1, 0 );
    },

    'stripe-never-answers' => function() use ( $c ) {
        $o = $c::order( 'stripe' );
        $o->payment_complete();
        $c::emails( 0, 0, 'before the request ends:' );
        $c::end_request();
        $c::emails( 1, 0 );
        $c::same( 'fallback jobs left', false, as_next_scheduled_action( 'mshield_send_new_order', [ $o->get_id() ] ) );
    },

    // The request died before it could send, so the scheduled job does.
    'stripe-request-dies' => function() use ( $c ) {
        $o = $c::order( 'stripe' );
        $o->payment_complete();
        $c::emails( 0, 0, 'before the job runs:' );
        $c::same( 'fallback job scheduled', true, (bool) as_next_scheduled_action( 'mshield_send_new_order', [ $o->get_id() ] ) );
        do_action( 'mshield_send_new_order', $o->get_id() );
        $c::emails( 1, 0, 'after the job runs:' );
        $c::end_request();
        $c::emails( 1, 0, 'after both:' );
    },

    'ai-holds-unpaid' => function() use ( $c ) {
        $c::ai( 40 );
        $o = $c::order( 'bacs' );
        ai_async::queue( $o );
        $o->update_status( 'on-hold' );
        ai_async::run( $o->get_id() );
        $f = wc_get_order( $o->get_id() );
        $c::same( 'ai rating', '40', (string) $f->get_meta( '_mshield_ai_rating' ) );
        $c::same( 'claims to have stopped the payment', '', (string) $f->get_meta( '_mshield_detained' ) );
        $c::same( 'money', 'No payment yet', order_panel::money_short( $f ) );
        $c::same( 'left in the queue', '', (string) $f->get_meta( '_mshield_ai_queued' ) );
        $c::same( 'status', 'needs-review', $f->get_status() );
        $c::end_request();
        $c::emails( 0, 1 );
    },

    // The shopper is still at the bank's 3-D Secure prompt when the review runs.
    'ai-holds-mid-payment' => function() use ( $c ) {
        $c::ai( 40 );
        $o = $c::parcel();
        ai_async::queue( $o );
        ai_async::run( $o->get_id() );
        $c::same( 'can still pay', 'pending', $c::status( $o ) );
        wc_get_order( $o->get_id() )->payment_complete( 'late' );
        $f = wc_get_order( $o->get_id() );
        $c::same( 'status', 'needs-review', $f->get_status() );
        $c::same( 'paid', true, (bool) $f->get_date_paid() );
        $c::same( 'money', 'Taken in full', order_panel::money_short( $f ) );
        $c::end_request();
        $c::emails( 0, 1 );
        $c::decide( $o, 'approve' );
        $c::same( 'approved', 'processing', $c::status( $o ) );
    },
    // Stopped before payment, then paid all the same.
    'stopped-then-paid' => function() use ( $c ) {
        $o = $c::parcel();
        $c::hold_unpaid( $o );
        $c::same( 'before', 'Never charged', order_panel::money_short( wc_get_order( $o->get_id() ) ) );
        wc_get_order( $o->get_id() )->payment_complete( 'late' );
        $f = wc_get_order( $o->get_id() );
        $c::same( 'after', 'Taken in full', order_panel::money_short( $f ) );
        $c::same( 'says to refund', true, strpos( order_panel::block_confirm( $f ), 'not refunded' ) !== false );
    },
    'ai-holds-paid' => function() use ( $c ) {
        $c::ai( 40 );
        $c::options( [ 'mshield_level_high_action' => 'hold_paid' ] );
        $o = $c::order();
        ai_async::queue( $o );
        $o->payment_complete();
        $c::end_request();
        $c::emails( 0, 0, 'before the review:' );
        ai_async::run( $o->get_id() );
        $c::same( 'status', 'needs-review', $c::status( $o ) );
        $c::emails( 0, 1, 'after the review:' );
    },

    'ai-passes' => function() use ( $c ) {
        $c::ai( 90 );
        $o = $c::order();
        ai_async::queue( $o );
        $o->payment_complete();
        $c::end_request();
        $c::emails( 0, 0, 'before the review:' );
        ai_async::run( $o->get_id() );
        $c::emails( 1, 0, 'after the review:' );
        $c::same( 'fallback jobs left', false, as_next_scheduled_action( 'mshield_send_new_order', [ $o->get_id() ] ) );
    },

    // Reviewed before the customer paid: WooCommerce sends it on payment.
    'ai-passes-unpaid' => function() use ( $c ) {
        $c::ai( 90 );
        $o = $c::order( 'stripe' );
        ai_async::queue( $o );
        ai_async::run( $o->get_id() );
        $c::emails( 0, 0, 'before payment:' );
        wc_get_order( $o->get_id() )->payment_complete();
        $c::end_request();
        $c::emails( 1, 0, 'after payment:' );
    },

    'ai-stripe' => function() use ( $c ) {
        $c::ai( 90 );
        $o = $c::order( 'stripe' );
        ai_async::queue( $o );
        $o->payment_complete();
        $c::stripe_answers( $o, 'pass' );
        $c::end_request();
        $c::emails( 0, 0, 'before the review:' );
        ai_async::run( $o->get_id() );
        $c::emails( 1, 0, 'after the review:' );
    },

    'ai-never-finishes' => function() use ( $c ) {
        $c::ai( 40 );
        $c::options( [ 'mshield_level_high_action' => 'hold_paid' ] );
        $o = $c::order();
        ai_async::queue( $o );
        $o->payment_complete();
        $c::end_request();
        $at = as_next_scheduled_action( 'mshield_send_new_order', [ $o->get_id() ] );
        $c::same( 'fallback within 10 minutes', true, is_int( $at ) && $at <= time() + 600 );
        as_unschedule_action( 'mshield_send_new_order', [ $o->get_id() ] );
        do_action( 'mshield_send_new_order', $o->get_id() );
        $c::emails( 1, 0, 'after 10 minutes:' );
        ai_async::run( $o->get_id() );
        $c::emails( 1, 1, 'reviewed late:' );
        $c::same( 'a stop', true, stripos( $c::subject( 'mshield_review_order' ), 'do not ship' ) !== false );
    },

    'flood' => function() use ( $c ) {
        for( $i = 1; $i <= 25; $i++ ) $c::hold_unpaid( $c::order() );
        $c::emails( 0, 25, '25 holds:' );
        $c::hold_unpaid( $c::order() );
        $c::emails( 0, 26, '26 holds:' );
        $c::same( 'the last is a summary', true, stripos( $c::subject( 'mshield_review_order' ), 'many orders' ) !== false );
        $c::hold_unpaid( $c::order() );
        $c::emails( 0, 26, '27 holds:' );
    },

    'one-email-not-two' => function() use ( $c ) {
        $c::rated_low();
        $o = $c::order();
        do_action( 'woocommerce_checkout_order_processed', $o->get_id(), [], $o );
        wc_get_order( $o->get_id() )->payment_complete();
        $c::end_request();
        $c::emails( 0, 1 );
        $c::same( 'rating alerts', 0, $c::count( 'plain' ) );
    },

    'review-email-off' => function() use ( $c ) {
        $c::rated_low();
        $email = WC()->mailer()->get_emails()['MShield_Email_Review_Order'];
        $was   = $email->enabled;
        $email->enabled = 'no';
        $o = $c::order();
        do_action( 'woocommerce_checkout_order_processed', $o->get_id(), [], $o );
        wc_get_order( $o->get_id() )->payment_complete();
        $c::end_request();
        $email->enabled = $was;
        $c::emails( 0, 0 );
        $c::same( 'rating alerts', 1, $c::count( 'plain' ) );
    },

    'app-refused' => function() use ( $c ) {
        foreach( [ 'hold_unpaid', 'hold_authorized' ] as $hold ) {
            foreach( [ [ 'status' => 'processing' ], [ 'status' => 'completed' ], [ 'set_paid' => true ],
                [ 'status' => 'completed', 'meta_data' => [ [ 'key' => '_mshield_review', 'value' => 'clean' ] ] ] ] as $body ) {
                $o    = $c::order( $hold === 'hold_authorized' ? 'stripe' : 'bacs' );
                $c::$hold( $o );
                $sent = count( $c::$sent );
                $r    = $c::api( $o, $body );
                $when = $hold . ' ' . wp_json_encode( $body );
                $c::same( $when . ' response', 409, $r->get_status() );
                $c::same( $when . ' has the link', true, strpos( (string) ( $r->get_data()['message'] ?? '' ), 'order_id=' . $o->get_id() ) !== false );
                $f = wc_get_order( $o->get_id() );
                $c::same( $when . ' status', 'needs-review', $f->get_status() );
                $c::same( $when . ' paid date', null, $f->get_date_paid() );
                $c::same( $when . ' review', '', (string) $f->get_meta( '_mshield_review' ) );
                $c::same( $when . ' emails sent', 0, count( $c::$sent ) - $sent );
            }
        }
    },

    'app-batch-refused' => function() use ( $c ) {
        $held = $c::order();
        $fine = $c::order( 'bacs' );
        $c::hold_unpaid( $held );
        $fine->update_status( 'on-hold' );
        $r = $c::api( null, [ 'update' => [
            [ 'id' => $held->get_id(), 'status' => 'completed' ],
            [ 'id' => $fine->get_id(), 'status' => 'completed' ],
        ] ], 'batch', 'POST' );
        $c::same( 'held one refused', 'mshield_order_held', $r->get_data()['update'][0]['error']['code'] ?? '' );
        $c::same( 'held one', 'needs-review', $c::status( $held ) );
        $c::same( 'other one', 'completed', $c::status( $fine ) );
    },

    'app-allowed' => function() use ( $c ) {
        $o = $c::order();
        $c::hold_unpaid( $o );
        $c::same( 'address edit', 200, $c::api( $o, [ 'billing' => [ 'city' => 'Austin' ] ] )->get_status() );
        $c::same( 'note', 201, $c::api( $o, [ 'note' => 'Called them.' ], $o->get_id() . '/notes', 'POST' )->get_status() );
        $c::same( 'cancel', 200, $c::api( $o, [ 'status' => 'cancelled' ] )->get_status() );
        $c::same( 'status', 'cancelled', $c::status( $o ) );

        $p = $c::order();
        $c::same( 'an order nobody held', 200, $c::api( $p, [ 'status' => 'processing', 'set_paid' => true ] )->get_status() );
        $c::same( 'its status', 'processing', $c::status( $p ) );

        $q = $c::order();
        response::hold_paid( $q, 'Check.' );
        $q->payment_complete();
        $c::same( 'refund', 201, $c::api( $q, [ 'amount' => '5', 'api_refund' => false ], $q->get_id() . '/refunds', 'POST' )->get_status() );
        $c::decide( $q, 'approve' );
        $c::same( 'complete after approval', 200, $c::api( $q, [ 'status' => 'completed' ] )->get_status() );
        $c::same( 'final status', 'completed', $c::status( $q ) );
    },

    'note-has-link' => function() use ( $c ) {
        $o = $c::order();
        response::hold_paid( $o, 'Check.' );
        $o->payment_complete();
        wc_get_order( $o->get_id() )->update_status( 'completed' );
        $notes = array_filter( wc_get_order_notes( [ 'order_id' => $o->get_id() ] ), function( $n ) use ( $o ) {
            return strpos( $n->content, 'order_id=' . $o->get_id() ) !== false && ! $n->customer_note;
        } );
        // One when it was held, one saying why it did not move.
        $c::same( 'private notes with the review link', 2, count( $notes ) );
    },

    // The order is never in the status it was going to, so nothing that
    // listens for that status hears about it.
    'held-directly' => function() use ( $c ) {
        $paid   = function( $o ) { response::hold_paid( $o, 'Check.' ); $o->payment_complete( 'txn' ); };
        $moves  = function( $to ) { return function( $o ) use ( $to ) { response::hold_paid( $o, 'Check.' ); wc_get_order( $o->get_id() )->update_status( $to, 'Gateway says.' ); }; };
        foreach( [
            // how it is held, method, paid, where Approve sends it
            'before payment'   => [ [ $c, 'hold_unpaid' ], 'cod', false, 'pending' ],
            'authorized'       => [ [ $c, 'hold_authorized' ], 'stripe', false, null ],
            'paid'             => [ $paid, 'stripe', true, 'completed' ],
            'cash on delivery' => [ $moves( 'processing' ), 'cod', false, 'processing' ],
            'bank transfer'    => [ $moves( 'on-hold' ), 'bacs', false, 'on-hold' ],
        ] as $when => list( $hold, $method, $is_paid, $to ) ) {
            $o       = $c::order( $method );
            $c::$sent = [];
            $fired   = $c::fired( function() use ( $hold, $o ) { $hold( $o ); } );
            $c::end_request();
            $f = wc_get_order( $o->get_id() );
            $c::same( $when . ' status', 'needs-review', $f->get_status() );
            $c::same( $when . ' status hooks', [], array_values( array_filter( $fired, function( $h ) { return strpos( $h, 'processing' ) !== false || strpos( $h, 'completed' ) !== false || strpos( $h, 'on-hold' ) !== false; } ) ) );
            $ids = array_column( $c::$sent, 'id' );
            sort( $ids );
            $c::same( $when . ' emails', [ 'mshield_order_received', 'mshield_review_order' ], $ids );
            $c::same( $when . ' paid', $is_paid, (bool) $f->get_date_paid() );
            $c::same( $when . ' completed date', null, $f->get_date_completed() );
            $notes = implode( ' | ', wp_list_pluck( wc_get_order_notes( [ 'order_id' => $o->get_id() ] ), 'content' ) );
            $c::same( $when . ' notes name another status', 0, preg_match( '/to (Processing|On hold|Completed)/i', $notes ) );
            if( $method === 'cod' && $to === 'processing' ) $c::same( $when . ' keeps the gateway note', true, strpos( $notes, 'Gateway says.' ) !== false );
            if( $to === null ) continue;
            $c::decide( $o, 'approve' );
            $c::same( $when . ' approved', $to, $c::status( $o ) );
        }
    },

    // Approving is when WooCommerce's own emails go out, once each, and nobody
    // is told a second time what they already know.
    'approve-emails' => function() use ( $c ) {
        $approve = function( $o ) use ( $c ) { return $c::sends( function() use ( $c, $o ) { $c::decide( $o, 'approve' ); } ); };
        $move    = function( $o, $to ) { wc_get_order( $o->get_id() )->update_status( $to ); };
        // Only what an unheld order sends when it is cancelled is expected of a held one.
        $o = $c::parcel();
        $o->payment_complete();
        $cancelled = $c::sends( function() use ( $o, $move ) { $move( $o, 'cancelled' ); } );
        $c::same( 'WooCommerce tells staff', true, in_array( 'cancelled_order', $cancelled, true ) );

        foreach( [ 'at once', 'deferred' ] as $how ) {
            $c::defer( $how === 'deferred' );
            try {
                $o = $c::parcel();
                response::hold_paid( $o, 'Check.' );
                $o->payment_complete();
                $c::same( $how . ', paid', [ 'customer_processing_order', 'new_order' ], $approve( $o ) );
                $c::same( $how . ', paid, status', 'processing', $c::status( $o ) );

                WC()->payment_gateways()->payment_gateways()['bacs']->instructions = 'Pay the check bank.';
                $o = $c::order( 'bacs' );
                response::hold_paid( $o, 'Check.' );
                $move( $o, 'on-hold' );
                $c::same( $how . ', bank transfer', [ 'customer_on_hold_order', 'new_order' ], $approve( $o ) );
                $body = implode( '', array_column( array_filter( $c::$sent, function( $m ) { return $m['id'] === 'customer_on_hold_order'; } ), 'body' ) );
                $c::same( $how . ', bank transfer, how to pay', true, strpos( $body, 'Pay the check bank.' ) !== false );

                $o = $c::order();
                response::hold_paid( $o, 'Check.' );
                $o->payment_complete();
                $c::same( $how . ', completed', [ 'customer_completed_order', 'new_order' ], $approve( $o ) );

                $o = $c::order();
                $c::hold_unpaid( $o );
                $c::same( $how . ', unpaid', [], $approve( $o ) );

                // Held late: the customer had their email before the hold.
                foreach( [ [ 'parcel', [ 'new_order' ] ], [ 'order', [] ] ] as list( $kind, $expected ) ) {
                    $o = $c::$kind();
                    $c::sends( function() use ( $o ) { $o->payment_complete(); } );
                    response::hold_paid( wc_get_order( $o->get_id() ), 'Check.' );
                    $c::same( $how . ', late ' . $kind, $expected, $approve( $o ) );
                }

                // That was about one approval, not about the order for ever.
                $o = $c::parcel();
                $c::sends( function() use ( $o ) { $o->payment_complete(); } );
                $move( $o, 'needs-review' );
                $approve( $o );
                $move( $o, 'on-hold' );
                $c::same( $how . ', moved again later', [ 'customer_processing_order' ], $c::sends( function() use ( $o, $move ) { $move( $o, 'processing' ); } ) );

                foreach( [ 'cancelled', 'denied' ] as $end ) {
                    $o = $c::parcel();
                    response::hold_paid( $o, 'Check.' );
                    $o->payment_complete();
                    $c::run_deferred();
                    $c::same( $how . ', ' . $end, $cancelled, $c::sends( function() use ( $c, $o, $end, $move ) {
                        if( $end === 'denied' ) $c::decide( $o, 'block' ); else $move( $o, 'cancelled' );
                    } ) );
                }
            } finally {
                $c::defer( false );
            }
        }
    },

    // Taking reserved money makes most gateways record the payment at once,
    // in the middle of the approval.
    'approve-emails-on-capture' => function() use ( $c ) {
        $o = $c::parcel();
        $o->update_meta_data( '_mshield_hold', 'authorized' );
        $o->save();
        wc_get_order( $o->get_id() )->update_status( 'on-hold' );
        $c::same( 'emails', [ 'customer_processing_order', 'new_order' ], $c::sends( function() use ( $o ) {
            response::deciding( true );
            wc_get_order( $o->get_id() )->payment_complete( 'captured' );
            response::deciding( false );
        } ) );
    },

    // What the customer hears while their order is held: that it arrived, and
    // nothing to make them wonder.
    'receipt' => function() use ( $c ) {
        $email = WC()->mailer()->get_emails()['MShield_Email_Order_Received'] ?? null;
        $c::same( 'in the email settings', true, (bool) $email );
        if( ! $email ) return;
        $was = $email->email_type;
        foreach( [ 'html', 'plain' ] as $type ) {
            $email->email_type = $type;
            $o = $c::parcel();
            $c::$sent = [];
            $c::hold_unpaid( $o );
            $sent = array_values( array_filter( $c::$sent, function( $m ) { return $m['id'] === 'mshield_order_received'; } ) );
            $c::same( $type . ' sent', 1, count( $sent ) );
            $text = $sent[0]['subject'] . ' ' . wp_strip_all_tags( $sent[0]['body'] );
            $c::same( $type . ' to the customer', $o->get_billing_email(), $sent[0]['to'] );
            $c::same( $type . ' says too much', 0, preg_match( '/fraud|review|hold|suspici|mighty|risk|approv/i', $text ) );
            $c::same( $type . ' order number', true, strpos( $text, '#' . $o->get_order_number() ) !== false );
            $c::same( $type . ' what they bought', true, strpos( $text, 'Check product' ) !== false );
        }
        $email->email_type = $was;

        // Switched off, and staff are still asked.
        $email->enabled = 'no';
        $o = $c::order();
        $c::same( 'switched off', [ 'mshield_review_order' ], $c::sends( function() use ( $c, $o ) { $c::hold_unpaid( $o ); } ) );
        $email->enabled = 'yes';

        // Held later, or by hand: they have had their email, or it is not
        // about an order they have just placed.
        $o = $c::parcel();
        $o->payment_complete();
        $c::same( 'held late', [ 'mshield_review_order' ], $c::sends( function() use ( $o ) { response::hold_paid( wc_get_order( $o->get_id() ), 'Check.' ); } ) );
        foreach( [ 'pending', 'processing' ] as $from ) {
            $o = $c::parcel();
            if( $from !== 'pending' ) $o->update_status( $from );
            $c::end_request();
            $c::same( 'by hand from ' . $from, [ 'mshield_review_order' ], $c::sends( function() use ( $o ) { wc_get_order( $o->get_id() )->update_status( 'needs-review', '', true ); } ) );
        }
    },

    // Updating a store that has orders held the old way.
    'old-holds-move' => function() use ( $c ) {
        // Any this site already had go first, so the count below is of these.
        while( get_option( 'mshield_held_moved' ) === 'running' ) do_action( 'mshield_move_held' );
        $kinds = [
            // marks, method, paid, moves, where Approve then sends it
            'before payment'    => [ [ 'detained' => 'yes' ], 'cod', false, true, 'pending' ],
            'reserved'          => [ [ 'hold' => 'authorized' ], 'stripe', false, true, null ],
            'paid'              => [ [ 'hold' => 'paid' ], 'card', true, true, 'completed' ],
            'bank transfer'     => [ [ 'hold' => 'paid' ], 'bacs', false, true, 'on-hold' ],
            'cash on delivery'  => [ [ 'hold' => 'paid' ], 'cod', false, true, 'processing' ],
            'verdict, no action' => [ [ 'hold' => 'paid', 'review' => 'fraud' ], 'card', true, true, null ],
            'let go, unpaid'    => [ [ 'detained' => 'released', 'review' => 'clean' ], 'bacs', false, false, null ],
            'approved'          => [ [ 'hold' => 'released', 'review' => 'clean' ], 'bacs', false, false, null ],
            'charged on approval' => [ [ 'hold' => 'authorized', 'review' => 'clean' ], 'stripe', true, false, null ],
            'only flagged'      => [ [ 'flagged' => 'risk_engine' ], 'bacs', false, false, null ],
            'ordinary transfer' => [ [], 'bacs', false, false, null ],
        ];
        $all = [];
        for( $i = 0; $i < 6; $i++ ) foreach( $kinds as $kind => $k ) $all[] = [ $kind, $c::old_hold( $k[1], $k[0], $k[2] ) ];
        $c::end_request();
        $notes = [];
        foreach( $all as list( , $o ) ) $notes[ $o->get_id() ] = count( wc_get_order_notes( [ 'order_id' => $o->get_id() ] ) );
        $c::$sent = [];

        delete_option( 'mshield_held_moved' );
        \MightyShield\Includes\hold::start_moving();
        $c::same( 'a job is waiting', true, (bool) as_next_scheduled_action( 'mshield_move_held' ) );
        $count = function() use ( $all, $c ) { return count( array_filter( $all, function( $a ) use ( $c ) { return $c::status( $a[1] ) === 'needs-review'; } ) ); };
        $fired = $c::fired( function() use ( $c, $count ) {
            do_action( 'mshield_move_held' );
            $c::same( 'after one batch', 25, $count() );
            // The job after that one never ran, and the daily tidy-up notices.
            as_unschedule_all_actions( 'mshield_move_held' );
            do_action( 'mshield_daily_cleanup' );
            $c::same( 'picked up again', true, (bool) as_next_scheduled_action( 'mshield_move_held' ) );
            do_action( 'mshield_move_held' );
            do_action( 'mshield_move_held' );
        } );
        $c::same( 'status hooks', [], $fired );
        $c::same( 'emails', [], array_column( $c::$sent, 'id' ) );
        $c::same( 'finished', 'done', get_option( 'mshield_held_moved' ) );
        as_unschedule_all_actions( 'mshield_move_held' );
        \MightyShield\Includes\hold::start_moving();
        $c::same( 'not started twice', false, as_next_scheduled_action( 'mshield_move_held' ) );

        $tried = [];
        foreach( $all as list( $kind, $o ) ) {
            list( , , $paid, $moves, $to ) = $kinds[ $kind ];
            $f = wc_get_order( $o->get_id() );
            $c::same( $kind . ' status', $moves ? 'needs-review' : 'on-hold', $f->get_status() );
            $c::same( $kind . ' notes added', $moves ? 1 : 0, count( wc_get_order_notes( [ 'order_id' => $o->get_id() ] ) ) - $notes[ $o->get_id() ] );
            $c::same( $kind . ' paid date', $paid, (bool) $f->get_date_paid() );
            if( $to === null || isset( $tried[ $kind ] ) ) continue;
            $tried[ $kind ] = true;
            $c::decide( $o, 'approve' );
            $c::same( $kind . ' approved', $to, $c::status( $o ) );
        }
    },

    // Without the plugin WooCommerce does not know the status and leaves the
    // order out of its lists, so none may be left in it.
    'switched-off-and-on' => function() use ( $c ) {
        $hold    = '\\MightyShield\\Includes\\hold';
        $restart = function() use ( $hold ) {
            delete_option( 'mshield_held_moved' );
            $hold::start_moving();
            while( get_option( 'mshield_held_moved' ) === 'running' ) do_action( 'mshield_move_held' );
            as_unschedule_all_actions( 'mshield_move_held' );
        };
        $make = [
            // how it is held, where Approve sends it once it is back
            'paid'            => [ function() use ( $c ) { $o = $c::parcel(); response::hold_paid( $o, 'Check.' ); $o->payment_complete(); return $o; }, 'processing' ],
            'before payment'  => [ function() use ( $c ) { $o = $c::order(); $c::hold_unpaid( $o ); return $o; }, 'pending' ],
            'by hand'         => [ function() use ( $c ) { $o = $c::order( 'bacs' ); $o->update_status( 'on-hold' ); wc_get_order( $o->get_id() )->update_status( 'needs-review', '', true ); return $o; }, 'on-hold' ],
            'created in it'   => [ function() use ( $c ) { $o = wc_create_order( [ 'status' => 'needs-review' ] ); $c::$orders[] = $o->get_id(); return $o; }, 'pending' ],
            'by hand, again'  => [ function() use ( $c ) { $o = $c::parcel(); $o->update_status( 'processing' ); $f = wc_get_order( $o->get_id() ); $f->update_status( 'needs-review' ); $c::decide( $o, 'approve' ); wc_get_order( $o->get_id() )->update_status( 'needs-review' ); return $o; }, 'processing' ],
        ];
        $orders = array_map( function( $m ) { return $m[0](); }, $make );
        $decided  = $make['by hand'][0]();
        $ordinary = $c::order( 'bacs' );
        $ordinary->update_status( 'on-hold' );
        $c::end_request();
        $c::$sent = [];
        update_option( 'mshield_held_moved', 'running' );
        $hold::keep_moving();

        $fired = $c::fired( function() use ( $hold ) { $hold::put_back(); } );
        $c::same( 'jobs left', false, as_next_scheduled_action( 'mshield_move_held' ) );
        $c::same( 'none left behind', [], wc_get_orders( [ 'status' => 'needs-review', 'limit' => -1, 'return' => 'ids' ] ) );
        foreach( $orders as $kind => $o ) {
            $c::same( $kind . ' is On hold', 'on-hold', $c::status( $o ) );
            $c::same( $kind . ' note', true, strpos( wc_get_order_notes( [ 'order_id' => $o->get_id() ] )[0]->content, 'On hold' ) !== false );
        }

        // While it was off, an older version approved one.
        $f = wc_get_order( $decided->get_id() );
        $f->update_meta_data( '_mshield_review', 'clean' );
        $f->update_meta_data( '_mshield_review_at', '2027-01-01 00:00:00' );
        $f->save();

        $fired = array_merge( $fired, $c::fired( $restart ) );
        $c::same( 'status hooks', [], $fired );
        $c::same( 'emails', [], array_column( $c::$sent, 'id' ) );
        $c::same( 'decided meanwhile', 'on-hold', $c::status( $decided ) );
        $c::same( 'ordinary transfer', 'on-hold', $c::status( $ordinary ) );
        foreach( $orders as $kind => $o ) {
            $c::same( $kind . ' is back', 'needs-review', $c::status( $o ) );
            $c::decide( $o, 'approve' );
            $c::same( $kind . ' approved', $make[ $kind ][1], $c::status( $o ) );
        }

        // Approved orders stay approved the next time round.
        $hold::put_back();
        $restart();
        $c::same( 'approved, then off and on', 'on-hold', $c::status( $orders['by hand'] ) );
    },

    // The bank refused the card, then the customer paid with another one.
    'held-on-second-try' => function() use ( $c ) {
        $o = $c::order( 'stripe' );
        response::hold_paid( $o, 'Check.' );
        wc_get_order( $o->get_id() )->update_status( 'failed' );
        $c::same( 'after the decline', 'failed', $c::status( $o ) );
        wc_get_order( $o->get_id() )->payment_complete();
        $c::end_request();
        $c::same( 'after paying', 'needs-review', $c::status( $o ) );
        $c::emails( 0, 1 );
    },

    // Some stores send paid orders to a status of their own.
    'held-from-own-status' => function() use ( $c ) {
        $c::shipped();
        $own = function() { return 'shipped'; };
        add_filter( 'woocommerce_payment_complete_order_status', $own );
        $o = $c::order( 'stripe' );
        response::hold_paid( $o, 'Check.' );
        $o->payment_complete();
        $c::same( 'status', 'needs-review', $c::status( $o ) );
        $c::decide( $o, 'approve' );
        $c::same( 'approved', 'shipped', $c::status( $o ) );
        remove_filter( 'woocommerce_payment_complete_order_status', $own );
    },

    // Nobody has vouched for a held order, so it earns the customer nothing
    // until somebody does.
    'credited-at-approval' => function() use ( $c ) {
        $o = $c::order( 'stripe' );
        response::hold_paid( $o, 'Check.' );
        $o->payment_complete();
        $c::same( 'while held', '', (string) wc_get_order( $o->get_id() )->get_meta( '_mshield_paid_counted' ) );
        $c::decide( $o, 'approve' );
        $c::same( 'once approved', 'yes', (string) wc_get_order( $o->get_id() )->get_meta( '_mshield_paid_counted' ) );
    },

    // A slow verdict must not overrule a person, or interrupt one.
    'late-verdict-after-approval' => function() use ( $c ) {
        $o = $c::parcel();
        response::hold_paid( $o, 'Check.' );
        $o->payment_complete();
        $c::decide( $o, 'approve' );
        response::hold_paid( wc_get_order( $o->get_id() ), 'Late.' );
        $c::same( 'already approved', 'processing', $c::status( $o ) );
        $p = $c::parcel();
        $p->payment_complete();
        response::deciding( true );
        response::hold_paid( wc_get_order( $p->get_id() ), 'Late.' );
        response::deciding( false );
        $c::same( 'being approved', 'processing', $c::status( $p ) );
    },

    // Stripe's checkout script reads the redirect from the payment details, as
    // the gateway would have sent it, and fails in front of the shopper without.
    'block-checkout-goes-on' => function() use ( $c ) {
        $o      = $c::order( 'stripe' );
        $result = new \Automattic\WooCommerce\StoreApi\Payments\PaymentResult();
        response::detain_store_api( $o, 'Check.' );
        response::store_api_payment_result( (object) [ 'order' => $o ], $result );
        $c::same( 'status', 'success', $result->status );
        $c::same( 'redirect', $o->get_checkout_order_received_url(), $result->redirect_url );
        $c::same( 'details', [ 'result' => 'success', 'redirect' => $o->get_checkout_order_received_url() ], $result->payment_details );
    },

    // Stripe's plugin has to see a held order as it sees one On hold, and
    // nobody else does.
    'stripe-sees-on-hold' => function() use ( $c ) {
        $o = $c::order( 'stripe' );
        $o->update_status( 'needs-review' );
        $c::same( 'anybody else', false, wc_get_order( $o->get_id() )->has_status( 'on-hold' ) );
    },

    // Needs Review has to use up what On hold uses up, and give it back.
    'uses-up-like-on-hold' => function() use ( $c ) {
        foreach( [ [ 'HELD', 'processing', 'completed' ], [ 'HELD', 'cancelled' ], [ 'paid', 'HELD', 'processing' ] ] as $steps ) {
            $trail = [];
            foreach( [ 'on-hold', 'needs-review' ] as $status ) {
                $trail[ $status ] = $c::used_up( str_replace( 'HELD', $status, $steps ) );
            }
            $c::same( implode( ' > ', $steps ), $trail['on-hold'], $trail['needs-review'] );
        }
        $c::same( 'one held order', [ [ -2, 1, 2 ] ], $c::used_up( [ 'needs-review' ] ) );
    },

    'status-is-known' => function() use ( $c ) {
        $o = $c::order();
        $o->update_status( 'needs-review' );
        $c::same( 'status', 'needs-review', $c::status( $o ) );
        $c::same( 'editable', true, wc_get_order( $o->get_id() )->is_editable() );
        $c::same( 'in the default order list', true, in_array( $o->get_id(), wc_get_orders( [ 'limit' => 20, 'return' => 'ids' ] ), true ) );
        $c::same( 'in the reports', true, in_array( 'needs-review', apply_filters( 'woocommerce_reports_order_statuses', [ 'completed', 'processing', 'on-hold' ] ), true ) );
        $c::same( 'in the refunds report', [ 'refunded' ], apply_filters( 'woocommerce_reports_order_statuses', [ 'refunded' ] ) );
        $admins = get_users( [ 'role' => 'administrator', 'number' => 1, 'fields' => 'ID' ] );
        wp_set_current_user( (int) $admins[0] );
        $totals = rest_do_request( new WP_REST_Request( 'GET', '/wc/v3/reports/orders/totals' ) )->get_data();
        wp_set_current_user( 0 );
        $c::same( 'offered to the app', [ 'needs-review' => 'Needs Review' ], array_intersect_key( wp_list_pluck( $totals, 'name', 'slug' ), [ 'needs-review' => 1 ] ) );
    },

    // Approve sends an order where it was headed when it was held. Set by hand
    // here, which leaves it headed for the status it had.
    'approve-returns' => function() use ( $c ) {
        foreach( [
            // from, method, paid first, expected, New order emails after approval
            [ 'processing', 'cod', true, 'processing', 1 ],
            [ 'processing', 'cod', false, 'processing', 1 ],
            [ 'on-hold', 'bacs', false, 'on-hold', 1 ],
            [ 'pending', 'cod', false, 'pending', 0 ],
            [ 'completed', 'cod', true, 'completed', 0 ],
            [ 'cancelled', 'cod', false, 'cancelled', 0 ],
        ] as list( $from, $method, $paid, $to, $emails ) ) {
            $o = $c::order( $method );
            if( $paid ) $o->payment_complete();
            if( wc_get_order( $o->get_id() )->get_status() !== $from ) wc_get_order( $o->get_id() )->update_status( $from );
            $c::end_request();
            wc_get_order( $o->get_id() )->update_status( 'needs-review' );
            $c::same( $from . ' waits for a decision', true, \MightyShield\Admin\order_panel::needs_decision( wc_get_order( $o->get_id() ) ) );
            $c::same( $from . ' is in the queue', true, in_array( $o->get_id(), \MightyShield\Admin\fraud_review::pending_ids(), true ) );
            $c::$sent = [];
            $r = $c::decide( $o, 'approve' );
            $c::end_request();
            $f = wc_get_order( $o->get_id() );
            $c::same( $from . ' result', 'success', $r[1] );
            $c::same( $from . ' goes to', $to, $f->get_status() );
            $c::same( $from . ' verdict', 'clean', $f->get_meta( '_mshield_review' ) );
            $c::same( $from . ' New order emails', $emails, $c::count( 'new_order' ) );
            $c::same( $from . ' still in the queue', false, in_array( $o->get_id(), \MightyShield\Admin\fraud_review::pending_ids(), true ) );
        }
    },

    // Held a second time by hand, after somebody had already cleared it.
    'approve-twice' => function() use ( $c ) {
        $o = $c::order();
        $o->update_status( 'processing' );
        foreach( [ 1, 2 ] as $time ) {
            wc_get_order( $o->get_id() )->update_status( 'needs-review' );
            $c::same( 'waits, time ' . $time, true, \MightyShield\Admin\order_panel::needs_decision( wc_get_order( $o->get_id() ) ) );
            $c::same( 'in the queue, time ' . $time, true, in_array( $o->get_id(), \MightyShield\Admin\fraud_review::pending_ids(), true ) );
            $c::decide( $o, 'approve' );
            $c::same( 'status, time ' . $time, 'processing', $c::status( $o ) );
        }
    },

    // The card is reserved, and there is no such charge to take.
    'review-capture-fails' => function() use ( $c ) {
        $o = $c::order( 'stripe' );
        $o->update_meta_data( '_mshield_hold', 'authorized' );
        $o->update_meta_data( '_stripe_charge_captured', 'no' );
        $o->update_status( 'needs-review' );
        $c::$sent = [];
        $r = $c::decide( $o, 'approve' );
        $c::same( 'result', 'error', $r[1] );
        $c::same( 'status', 'needs-review', $c::status( $o ) );
        $c::same( 'emails', 0, count( $c::$sent ) );
    },

    'review-deny' => function() use ( $c ) {
        foreach( [ false, true ] as $paid ) {
            $o = $c::order( 'bacs' );
            if( $paid ) $o->payment_complete(); else $o->update_status( 'on-hold' );
            wc_get_order( $o->get_id() )->update_status( 'needs-review' );
            $r = $c::decide( $o, 'block' );
            $c::same( 'status', 'cancelled', $c::status( $o ) );
            $c::same( 'told to refund', $paid, strpos( $r[0], 'so refund it' ) !== false );
        }
    },

    'hand-held' => function() use ( $c ) {
        $o = $c::order();
        $o->update_status( 'processing' );
        $c::end_request();
        wc_get_order( $o->get_id() )->update_status( 'needs-review', '', true );
        $c::end_request();
        $c::emails( 1, 1 );
        $c::same( 'says stop', true, stripos( $c::subject( 'mshield_review_order' ), 'do not ship' ) !== false );
        // Cleared, then held again: that is a new question for staff.
        $c::decide( $o, 'approve' );
        wc_get_order( $o->get_id() )->update_status( 'needs-review', '', true );
        $c::emails( 2, 2, 'second time:' );
    },

    // Nothing but a decision, a cancellation or a refund gets a held order out.
    'held-stays-held' => function() use ( $c ) {
        $o = $c::order( 'bacs' );
        $o->update_status( 'on-hold' );
        wc_get_order( $o->get_id() )->update_status( 'needs-review', '', true );
        foreach( [ 'processing', 'completed', 'on-hold', 'pending', 'failed', 'shipped' ] as $to ) {
            foreach( [ [ '', true ], [ 'Order status changed by bulk edit:', true ], [ '', false ] ] as list( $note, $manual ) ) {
                $before = count( wc_get_order_notes( [ 'order_id' => $o->get_id() ] ) );
                $fired  = $c::fired( function() use ( $o, $to, $note, $manual ) {
                    wc_get_order( $o->get_id() )->update_status( $to, $note, $manual );
                } );
                $f = wc_get_order( $o->get_id() );
                $c::same( $to . ' status', 'needs-review', $f->get_status() );
                $c::same( $to . ' paid date', null, $f->get_date_paid() );
                $c::same( $to . ' completed date', null, $f->get_date_completed() );
                $c::same( $to . ' status hooks', [], $fired );
                $notes = wc_get_order_notes( [ 'order_id' => $o->get_id() ] );
                $c::same( $to . ' notes added', 1, count( $notes ) - $before );
                $c::same( $to . ' note has the link', true, strpos( $notes[0]->content, 'order_id=' . $o->get_id() ) !== false );
            }
        }
        // A gateway with something to say is still heard.
        wc_get_order( $o->get_id() )->update_status( 'on-hold', 'A dispute was created for this order.' );
        $c::same( 'gateway note', 'A dispute was created for this order.', trim( wc_get_order_notes( [ 'order_id' => $o->get_id() ] )[0]->content ) );
        $c::decide( $o, 'approve' );
        $c::same( 'still headed for', 'on-hold', $c::status( $o ) );
    },

    // WooCommerce's "this order has just been paid for", which extensions wait on.
    'tells-others-it-was-paid' => function() use ( $c ) {
        $heard = 0;
        $listen = function() use ( &$heard ) { $heard++; };
        add_action( 'woocommerce_order_payment_status_changed', $listen );
        $o = $c::parcel();
        $o->update_meta_data( '_mshield_hold', 'paid' );
        $o->save();
        $o->payment_complete( 'x' );
        $c::same( 'while held', 0, $heard );
        $c::same( 'payable while held', false, wc_get_order( $o->get_id() )->needs_payment() );
        $c::decide( $o, 'approve' );
        $c::same( 'approved', 1, $heard );

        // Already said once, before a late hold.
        $o = $c::parcel();
        $o->payment_complete( 'x' );
        wc_get_order( $o->get_id() )->update_status( 'needs-review' );
        $heard = 0;
        $c::decide( $o, 'approve' );
        $c::same( 'approved after a late hold', 0, $heard );
        remove_action( 'woocommerce_order_payment_status_changed', $listen );
    },
    // What WooCommerce Subscriptions copies from an order to its subscription,
    // and from there to every renewal.
    'renewals-start-clean' => function() use ( $c ) {
        $kept = apply_filters( 'wc_subscriptions_object_data', [ '_mshield_hold' => 'paid', '_mshield_flagged' => 'risk_hold', '_billing_city' => 'Austin' ], null, null, 'renewal_order' );
        $c::same( 'copied', [ '_billing_city' => 'Austin' ], $kept );
    },
    // The real thing. Does nothing where Subscriptions is not running.
    'subscriptions' => function() use ( $c ) {
        if( ! function_exists( 'wcs_create_subscription' ) ) return $c::skip( 'needs WooCommerce Subscriptions' );
        foreach( [ 'paid', 'authorized' ] as $hold ) {
            $o   = $c::parcel();
            $sub = wcs_create_subscription( [ 'order_id' => $o->get_id(), 'billing_period' => 'month', 'billing_interval' => 1, 'customer_id' => 1 ] );
            if( is_wp_error( $sub ) ) { $c::same( 'subscription made', '', $sub->get_error_message() ); return; }
            $c::$orders[] = $sub->get_id();
            $o->update_meta_data( '_mshield_hold', $hold );
            $o->save();
            wcs_copy_order_meta( $o, $sub, 'subscription' );
            if( $hold === 'paid' ) $o->payment_complete( 'x' ); else $o->update_status( 'on-hold' );
            $c::same( "$hold: subscription while held", 'pending', wcs_get_subscription( $sub->get_id() )->get_status() );
            $c::decide( $o, 'approve' );
            if( $hold === 'authorized' ) wc_get_order( $o->get_id() )->payment_complete( 'x' );
            $c::same( "$hold: subscription once approved", 'active', wcs_get_subscription( $sub->get_id() )->get_status() );

            $renewal = wcs_create_renewal_order( wcs_get_subscription( $sub->get_id() ) );
            $c::$orders[] = $renewal->get_id();
            wc_get_order( $renewal->get_id() )->payment_complete( 'x' );
            $c::same( "$hold: renewal held again", 'no', $c::status( $renewal ) === 'needs-review' ? 'yes' : 'no' );

            // And a renewal that is held for its own reasons.
            wcs_get_subscription( $sub->get_id() )->update_status( 'on-hold' );
            $renewal = wcs_create_renewal_order( wcs_get_subscription( $sub->get_id() ) );
            $c::$orders[] = $renewal->get_id();
            $renewal = wc_get_order( $renewal->get_id() );
            $renewal->update_meta_data( '_mshield_hold', 'paid' );
            $renewal->save();
            $renewal->payment_complete( 'x' );
            $c::same( "$hold: subscription, renewal held", 'on-hold', wcs_get_subscription( $sub->get_id() )->get_status() );
            $c::same( "$hold: customer can reactivate it", false, ! wcs_get_subscription( $sub->get_id() )->needs_payment() );
            $c::decide( $renewal, 'approve' );
            $c::same( "$hold: subscription, renewal approved", 'active', wcs_get_subscription( $sub->get_id() )->get_status() );
        }
    },
    // Gateways do not all record a payment the same way.
    'money-is-described-truly' => function() use ( $c ) {
        // Straight to Processing, without payment_complete().
        $o = $c::parcel();
        response::hold_paid( $o, 'Check.' );
        $o->set_transaction_id( 'x' );
        $o->update_status( 'processing' );
        $c::same( 'moved without payment_complete', [ 'needs-review', 'Taken in full' ], [ $c::status( $o ), order_panel::money_short( wc_get_order( $o->get_id() ) ) ] );

        // Stripe's own review: charged, then put On hold with no paid date.
        $o = $c::order( 'stripe' );
        response::hold_paid( $o, 'Check.' );
        $o->update_meta_data( '_stripe_charge_captured', 'yes' );
        $o->update_status( 'on-hold' );
        $c::same( 'charged, in Stripe review', 'Taken in full', order_panel::money_short( wc_get_order( $o->get_id() ) ) );

        // A bank debit on its way, or a gateway we cannot read.
        $o = $c::order( 'card' );
        response::hold_paid( $o, 'Check.' );
        $o->set_transaction_id( 'x' );
        $o->update_status( 'on-hold' );
        $f = wc_get_order( $o->get_id() );
        $c::same( 'a transaction, no payment', 'Check with processor', order_panel::money_short( $f ) );
        $c::same( 'says nothing to refund', false, strpos( order_panel::decision_hint( $f ) . $c::decide( $o, 'block' )[0], 'nothing to refund' ) );

        // Cash on delivery is still unpaid.
        $o = $c::order( 'cod' );
        response::hold_paid( $o, 'Check.' );
        $o->update_status( 'processing' );
        $c::same( 'cash on delivery', 'No payment yet', order_panel::money_short( wc_get_order( $o->get_id() ) ) );

        // Payment Plugins set to reserve only, with reserved orders in Processing.
        $o = $c::parcel();
        $o->set_payment_method( 'stripe_cc' );
        response::hold_paid( $o, 'Check.' );
        $o->set_transaction_id( 'ch_check' );
        $o->update_status( 'processing' );
        $c::same( 'reserved by the gateway itself', 'Check with processor', order_panel::money_short( wc_get_order( $o->get_id() ) ) );

        // The same settings on its Google Pay.
        $o = $c::parcel();
        $o->set_payment_method( 'stripe_googlepay' );
        response::hold_paid( $o, 'Check.' );
        $o->set_transaction_id( 'ch_check' );
        $o->update_status( 'processing' );
        $c::same( 'reserved with Google Pay', 'Check with processor', order_panel::money_short( wc_get_order( $o->get_id() ) ) );

        // An invoice nobody has paid.
        $o = $c::parcel();
        response::hold_paid( $o, 'Check.' );
        $o->update_status( 'processing' );
        $c::same( 'invoice', 'No payment yet', order_panel::money_short( wc_get_order( $o->get_id() ) ) );
    },
    // Nothing to pay, so WooCommerce never asks a gateway for anything.
    'free-order' => function() use ( $c ) {
        foreach( [ 'block', 'classic' ] as $checkout ) {
            $o = $c::parcel();
            foreach( $o->get_items( [ 'line_item', 'fee' ] ) as $item ) $item->set_total( 0 );
            $o->calculate_totals();
            $o->save();
            if( $checkout === 'block' ) {
                // The route's own test, then what it does next.
                response::detain_store_api( $o, 'Check.' );
                $c::same( 'a free trial that asks for a card would reach the gateway', true, (bool) has_action( 'woocommerce_rest_checkout_process_payment_with_context', [ 'MightyShield\\Includes\\response', 'store_api_payment_result' ] ) );
                if( ! $o->needs_payment() ) $o->payment_complete();
            } else {
                $c::hold_unpaid( $o );
            }
            $f = wc_get_order( $o->get_id() );
            $c::same( "$checkout: status", 'needs-review', $f->get_status() );
            $c::same( "$checkout: money", 'Nothing to pay', order_panel::money_short( $f ) );
            $c::same( "$checkout: hint", true, strpos( order_panel::decision_hint( $f ), 'to Processing' ) !== false );
            $c::decide( $o, 'approve' );
            $c::same( "$checkout: approved", 'processing', $c::status( $o ) );
        }
    },
    // Approved before anybody had seen the card, which then turns out bad.
    'bad-card-after-approval' => function() use ( $c ) {
        $o = $c::parcel();
        $c::hold_unpaid( $o );
        $c::decide( $o, 'approve' );
        wc_get_order( $o->get_id() )->payment_complete( 'x' );
        $c::same( 'paid', 'processing', $c::status( $o ) );
        $c::end_request();
        $c::$sent = [];
        response::hold_paid( wc_get_order( $o->get_id() ), 'Bad card.' );
        $c::end_request();
        $c::same( 'bad card', 'needs-review', $c::status( $o ) );
        $c::same( 'in the queue', true, in_array( $o->get_id(), \MightyShield\Admin\fraud_review::pending_ids(), true ) );
        $c::emails( 0, 1 );
        // The person who approves it now has seen the card.
        $c::decide( $o, 'approve' );
        response::hold_paid( wc_get_order( $o->get_id() ), 'Again.' );
        $c::same( 'approved again', 'processing', $c::status( $o ) );
    },
    // The one email that stops a parcel is never dropped to save on email.
    'stop-email-in-a-flood' => function() use ( $c ) {
        add_filter( 'mshield_review_emails_per_hour', $cap = function() { return 1; } );
        for( $i = 0; $i < 3; $i++ ) { $o = $c::order(); $c::hold_unpaid( $o ); }
        $o = $c::parcel();
        $o->payment_complete( 'x' );
        $c::same( 'staff were told to ship', true, wc_get_order( $o->get_id() )->get_new_order_email_sent() );
        $c::$sent = [];
        response::hold_paid( wc_get_order( $o->get_id() ), 'Late.' );
        $c::end_request();
        remove_filter( 'mshield_review_emails_per_hour', $cap );
        $c::emails( 0, 1 );
        $c::same( 'says stop', true, stripos( end( $c::$sent )['subject'] ?? '', 'stop' ) !== false );
    },
    'captured-in-stripe' => function() use ( $c ) {
        $o = $c::order( 'stripe_cc' );
        $o->update_meta_data( '_mshield_hold', 'authorized' );
        $o->update_meta_data( '_payment_intent_id', 'pi_check' );
        $o->set_transaction_id( 'ch_check' );
        $o->update_status( 'on-hold' );
        $c::same( 'reserved', 'Reserved, not taken', order_panel::money_short( wc_get_order( $o->get_id() ) ) );
        wc_get_order( $o->get_id() )->payment_complete( 'ch_check' );
        $c::same( 'captured in the dashboard', 'Taken in full', order_panel::money_short( wc_get_order( $o->get_id() ) ) );

        // Set to put reserved payments in Processing, which WooCommerce dates as paid.
        $o = $c::parcel();
        $o->set_payment_method( 'stripe_cc' );
        $o->update_meta_data( '_mshield_hold', 'authorized' );
        $o->update_meta_data( '_payment_intent_id', 'pi_check' );
        $o->set_transaction_id( 'ch_check' );
        $o->save();
        $o->update_status( 'processing' );
        $c::same( 'reserved, in Processing', 'Reserved, not taken', order_panel::money_short( wc_get_order( $o->get_id() ) ) );
    },
    // On a network the main site can have WooCommerce switched off while another
    // site's orders are held. Nothing of WooCommerce or MightyShield is loaded.
    'put-back-without-woocommerce' => function() use ( $c ) {
        $o = $c::order();
        $c::hold_unpaid( $o );
        $c::end_request();
        $code = 'namespace { define( "MSHIELD_PATH", ' . var_export( MSHIELD_PATH, true ) . ' ); }' . "\n" . 'namespace MightyShield { ';
        $main = file_get_contents( MSHIELD_PATH . 'mighty-shield.php' );
        $from = strpos( $main, 'function put_held_orders_back()' );
        $code .= substr( $main, $from, strpos( $main, "\n}\n", $from ) - $from + 3 ) . ' put_held_orders_back(); } ';
        $file  = wp_tempnam( 'put-back' );
        file_put_contents( $file, "<?php\n" . $code );
        // Spelt out, because a child of WP-CLI's own does not get its php.ini.
        $ran = shell_exec( implode( ' ', array_map( 'escapeshellarg', [ PHP_BINARY, '-c', (string) php_ini_loaded_file(), $GLOBALS['argv'][0], '--path=' . ABSPATH, 'eval-file', $file, '--skip-plugins' ] ) ) . ' 2>&1' );
        wp_delete_file( $file );
        wp_cache_flush();
        $c::same( 'ran', '', trim( (string) $ran ) );
        $c::same( 'put back', 'on-hold', $c::status( $o ) );
        delete_option( 'mshield_held_moved' );
    },
    'back-from-the-trash' => function() use ( $c ) {
        $o = $c::order( 'bacs' );
        response::hold_paid( $o, 'Check.' );
        $o->update_status( 'on-hold' );
        $c::same( 'held', 'needs-review', $c::status( $o ) );
        wc_get_order( $o->get_id() )->delete( false );
        wp_cache_flush(); // WooCommerce 8.0 goes on reading its old copy
        $c::same( 'binned', 'trash', $c::status( $o ) );
        $f = wc_get_order( $o->get_id() );
        method_exists( $f, 'untrash' ) ? $f->untrash() : wp_untrash_post( $o->get_id() );
        $c::same( 'restored', 'needs-review', $c::status( $o ) );
        $c::decide( $o, 'approve' );
        $c::same( 'still knows where it was going', 'on-hold', $c::status( $o ) );
    },
    // A visitor's page load, while the plugin is being switched off.
    'page-load-while-switching-off' => function() use ( $c ) {
        $hold = '\\MightyShield\\Includes\\hold';
        $o    = $c::order();
        $c::hold_unpaid( $o );
        $hold::put_back();
        $hold::start_moving();
        do_action( 'mshield_move_held' );
        $c::same( 'stays put', 'on-hold', $c::status( $o ) );
        // Another site of a network, where the activation hook does not run.
        update_option( 'mshield_held_moved', 'off:' . ( time() - 600 ) );
        $hold::start_moving();
        $c::same( 'starts again later', 'running', get_option( 'mshield_held_moved' ) );
        while( get_option( 'mshield_held_moved' ) === 'running' ) do_action( 'mshield_move_held' );
        as_unschedule_all_actions( 'mshield_move_held' );
        $c::same( 'back', 'needs-review', $c::status( $o ) );
    },
    'queue-loads-few-orders' => function() use ( $c ) {
        $queue = '\\MightyShield\\Admin\\fraud_review';
        $o = $c::order( 'bacs' );
        $o->update_meta_data( '_mshield_flagged', 'risk_engine' );
        $o->update_status( 'on-hold' );
        $decided = $c::order( 'bacs' );
        $decided->update_meta_data( '_mshield_flagged', 'risk_engine' );
        $decided->update_meta_data( '_mshield_review', 'clean' );
        $decided->update_status( 'on-hold' );
        // Reviewed, never flagged: nothing to do with the queue.
        $other = $c::order( 'bacs' );
        $other->update_meta_data( '_mshield_review', 'clean' );
        $other->update_status( 'on-hold' );
        // Cleared again when a release failed, so still to be decided.
        $cleared = $c::order( 'bacs' );
        $cleared->update_meta_data( '_mshield_flagged', 'risk_engine' );
        $cleared->update_meta_data( '_mshield_review', '' );
        $cleared->update_status( 'on-hold' );
        $held = $c::parcel();
        $held->update_meta_data( '_mshield_review', 'fraud' );
        $held->update_status( 'needs-review' );
        $loads = [];
        $watch = function( $class, $type, $id ) use ( &$loads ) { $loads[] = (int) $id; return $class; };
        add_filter( 'woocommerce_order_class', $watch, 10, 3 );
        $ids = $queue::pending_ids();
        remove_filter( 'woocommerce_order_class', $watch, 10 );
        foreach( [ 'flagged' => [ $o, true ], 'decided' => [ $decided, false ], 'cleared' => [ $cleared, true ], 'held' => [ $held, true ] ] as $kind => $k ) {
            $c::same( $kind . ' in the queue', $k[1], in_array( $k[0]->get_id(), $ids, true ) );
        }
        $c::same( 'loads an order it need not', false, in_array( $other->get_id(), $loads, true ) || in_array( $held->get_id(), $loads, true ) );
        $c::same( 'loads of a decided order', 1, count( array_keys( $loads, $decided->get_id(), true ) ) );
    },
    // The receipt says nothing about a review, so the account must not either.
    'customer-sees-on-hold' => function() use ( $c ) {
        $name = function() { return wc_get_order_status_name( 'needs-review' ); };
        $c::same( 'in a checkout, a job or an email', 'Needs Review', $name() );
        \MightyShield\Includes\hold::page_starts( 'x.php' );
        $c::same( 'on a page, to a customer', 'On hold', $name() );
        $admins = get_users( [ 'role' => 'administrator', 'number' => 1, 'fields' => 'ID' ] );
        wp_set_current_user( (int) $admins[0] );
        $c::same( 'on a page, to staff', 'Needs Review', $name() );
        wp_set_current_user( 0 );
        \MightyShield\Includes\hold::page_starts( 'x.php', false );
    },
    // The hold before payment on classic checkout ends the request. Whoever is
    // waiting on the same hook still has to have their turn first.
    'classic-hold-lets-others-finish' => function() use ( $c ) {
        global $wp_filter;
        $hook = 'woocommerce_checkout_order_processed';
        $kept = $wp_filter[ $hook ] ?? null;
        unset( $wp_filter[ $hook ] );
        $o    = $c::parcel();
        $seen = [];
        add_action( $hook, function() use ( $o ) { response::detain_classic( $o, 'Check.' ); }, 50 );
        // Where WooCommerce Subscriptions makes the subscription.
        add_action( $hook, function() use ( &$seen, $c, $o ) { $seen[] = 'subscription'; $seen[] = $c::status( $o ); }, 100 );
        // Where the request ends.
        $end = function() use ( &$seen ) { $seen[] = 'redirect'; throw new \Exception( 'ended' ); };
        add_filter( 'mshield_detained_redirect', $end );
        try { do_action( $hook, $o->get_id(), [], $o ); $seen[] = 'went on to payment'; } catch( \Exception $e ) {}
        remove_filter( 'mshield_detained_redirect', $end );
        if( $kept ) $wp_filter[ $hook ] = $kept; else unset( $wp_filter[ $hook ] );
        $c::same( 'order', [ 'subscription', 'needs-review', 'redirect' ], $seen );
    },
    'fraud-verdict-before-payment' => function() use ( $c ) {
        $o = $c::parcel();
        response::hold_paid( $o, 'Check.' );
        \MightyShield\Protection\outcomes::set_manual( wc_get_order( $o->get_id() ), 'fraud' );
        wc_get_order( $o->get_id() )->payment_complete( 'x' );
        $c::same( 'called fraud', 'needs-review', $c::status( $o ) );
        $o = $c::parcel();
        response::hold_paid( $o, 'Check.' );
        \MightyShield\Protection\outcomes::set_manual( wc_get_order( $o->get_id() ), 'clean' );
        wc_get_order( $o->get_id() )->payment_complete( 'x' );
        $c::same( 'called clean', 'processing', $c::status( $o ) );
    },
    'late-ai-review-after-approval' => function() use ( $c ) {
        // Both at once: held before payment and reviewed in the background.
        $c::ai( 40 );
        $o = $c::parcel();
        ai_async::queue( $o );
        $c::hold_unpaid( $o );
        ai_async::run( $o->get_id() );
        $c::decide( $o, 'approve' );
        wc_get_order( $o->get_id() )->payment_complete( 'x' );
        response::hold_paid( wc_get_order( $o->get_id() ), 'Bad card.' );
        $c::same( 'bad card after both', 'needs-review', $c::status( $o ) );

        // The review runs so late that somebody has already approved.
        $o = $c::parcel();
        ai_async::queue( $o );
        $c::hold_unpaid( $o );
        $c::decide( $o, 'approve' );
        ai_async::run( $o->get_id() );
        wc_get_order( $o->get_id() )->payment_complete( 'x' );
        $c::same( 'review after approval', 'processing', $c::status( $o ) );
        $c::same( 'left in the queue', '', (string) wc_get_order( $o->get_id() )->get_meta( '_mshield_ai_queued' ) );
    },
    'reserved-again-on-retry' => function() use ( $c ) {
        $o = $c::order( 'stripe' );
        response::dispatch( $o, 'hold_authorized', 'First card.' );
        $c::same( 'asked', 'authorized', $o->get_meta( '_mshield_hold' ) );
        // Declined, and tried again in a request that starts with nothing set up.
        $asked = 0;
        add_filter( 'mshield_ai_authorize_only', $count = function( $done ) use ( &$asked ) { $asked++; return $done; } );
        response::dispatch( wc_get_order( $o->get_id() ), 'hold_authorized', 'Second card.' );
        $c::same( 'second card only reserved', 1, $asked );
        // Reserved and held: nothing left to arrange.
        wc_get_order( $o->get_id() )->update_status( 'on-hold' );
        response::dispatch( wc_get_order( $o->get_id() ), 'hold_authorized', 'Again.' );
        remove_filter( 'mshield_ai_authorize_only', $count );
        $c::same( 'once it is held', 1, $asked );
    },
    // The checkout's own answer is the first thing a card tester reads.
    'answer-does-not-name-it' => function() use ( $c ) {
        $ask = function( $route ) {
            return apply_filters( 'rest_post_dispatch', new WP_REST_Response( [ 'status' => 'needs-review' ] ), rest_get_server(), new WP_REST_Request( 'POST', $route ) )->get_data()['status'];
        };
        $c::same( 'block checkout', 'on-hold', $ask( '/wc/store/v1/checkout' ) );
        $c::same( 'the same, spelt another way', 'on-hold', $ask( '/WC/Store/v1/checkout' ) );
        $c::same( 'the app', 'needs-review', $ask( '/wc/v3/orders/1' ) );
    },
    // Captured in the Stripe dashboard, and nothing has told the order yet.
    'deny-says-refunded' => function() use ( $c ) {
        $gateways = &WC()->payment_gateways()->payment_gateways;
        $was      = $gateways;
        foreach( [ 'refund' => 'refunded in full', 'payment_intent' => 'nothing to refund' ] as $object => $says ) {
            $gateways['stripe_cc'] = new class( $object ) {
                public $id = 'stripe_cc';
                private $object;
                public function __construct( $object ) { $this->object = $object; }
                public function void_charge( $order ) { return (object) [ 'object' => $this->object ]; }
            };
            $o = $c::order( 'stripe_cc' );
            $o->update_meta_data( '_mshield_hold', 'authorized' );
            $o->update_meta_data( '_payment_intent_id', 'pi_check' );
            $o->update_status( 'on-hold' );
            $said = $c::decide( $o, 'block' );
            $c::same( $object . ' status', 'cancelled', $c::status( $o ) );
            $c::same( $object . ' says', true, strpos( $said[0], $says ) !== false );
        }
        $gateways = $was;
    },
    // Payment Plugins for Stripe runs the classic checkout inside a REST request.
    'classic-checkout-inside-rest' => function() use ( $c ) {
        if( ! defined( 'REST_REQUEST' ) ) define( 'REST_REQUEST', true );
        global $wp_filter;
        $hook = 'woocommerce_checkout_order_processed';
        $kept = $wp_filter[ $hook ] ?? null;
        unset( $wp_filter[ $hook ] );
        $o = $c::parcel();
        add_action( $hook, function() use ( $o ) { response::dispatch( $o, 'hold_unpaid', 'Check.' ); }, 50 );
        $end = function() { throw new \Exception( 'ended' ); };
        add_filter( 'mshield_detained_redirect', $end );
        $ended = false;
        try { do_action( $hook, $o->get_id(), [], $o ); } catch( \Exception $e ) { $ended = true; }
        remove_filter( 'mshield_detained_redirect', $end );
        if( $kept ) $wp_filter[ $hook ] = $kept; else unset( $wp_filter[ $hook ] );
        $c::same( 'ends before the payment', true, $ended );
        $c::same( 'held', 'needs-review', $c::status( $o ) );
    },
    // The block checkout fell over after we had marked the order and before the
    // payment, and the customer paid it from their account.
    'block-checkout-stopped-short' => function() use ( $c ) {
        $o = $c::parcel();
        response::detain_store_api( $o, 'Check.' );
        wc_get_order( $o->get_id() )->payment_complete( 'x' );
        $c::same( 'paid elsewhere', 'needs-review', $c::status( $o ) );
        $c::same( 'money', 'Taken in full', order_panel::money_short( wc_get_order( $o->get_id() ) ) );
    },
    // Reserved and declined on the first try, stopped before payment on the second.
    'declined-then-stopped' => function() use ( $c ) {
        // Stripe has to be there to say that the card was declined.
        if( ! class_exists( 'WC_Stripe_API' ) ) return $c::skip( 'needs the official Stripe plugin' );
        $http = function( $pre, $args, $url ) {
            if( strpos( $url, 'payment_intents/pi_check' ) === false ) return $pre;
            $status = substr( $url, -7 ) === '/cancel' ? 'canceled' : 'requires_payment_method';
            return [ 'headers' => [], 'cookies' => [], 'filename' => null, 'response' => [ 'code' => 200, 'message' => 'OK' ], 'body' => '{"id":"pi_check","status":"' . $status . '"}' ];
        };
        add_filter( 'pre_http_request', $http, 5, 3 );
        $o = $c::order( 'stripe' );
        $o->update_meta_data( '_mshield_hold', 'authorized' );
        $o->update_meta_data( '_stripe_intent_id', 'pi_check' );
        $o->save();
        $c::hold_unpaid( $o );
        remove_filter( 'pre_http_request', $http, 5 );
        $c::same( 'money', 'Never charged', order_panel::money_short( wc_get_order( $o->get_id() ) ) );
        $c::decide( $o, 'approve' );
        $c::same( 'approved', 'pending', $c::status( $o ) );
    },
    // The pay page is a request of its own, with nothing set up for it.
    'reserved-on-the-pay-page' => function() use ( $c ) {
        // Nothing is arranged first: another request, and a gateway that charges
        // before WooCommerce's own pay form is sent.
        $asks = function( $o ) {
            return [
                apply_filters( 'wc_stripe_payment_intent_args', [ 'capture_method' => 'automatic' ], $o )['capture_method'],
                apply_filters( 'wc_stripe_generate_create_intent_request', [ 'capture_method' => 'automatic' ], $o, null )['capture_method'],
                apply_filters( 'wc_square_credit_card_perform_credit_card_charge', true, $o ),
                apply_filters( 'wc_square_credit_card_perform_credit_card_authorization', false, $o ),
            ];
        };
        $charges  = [ 'automatic', 'automatic', true, false ];
        $reserves = [ 'manual', 'manual', false, true ];
        $o = $c::order( 'stripe_cc' );
        $c::same( 'an ordinary order', $charges, $asks( $o ) );
        $o->update_meta_data( '_mshield_hold', 'authorized' );
        $o->save();
        $c::same( 'one to be reserved, whoever takes the payment', $reserves, $asks( $o ) );
        // Mid 3-D Secure, the gateway leaves this out because Stripe will not have it changed.
        $c::same( 'payment under way', [], apply_filters( 'wc_stripe_payment_intent_args', [], $o ) );
        $o->update_meta_data( '_mshield_review', 'clean' );
        $o->save();
        $c::same( 'marked clean since', $charges, $asks( $o ) );
    },
    'cannot-reserve-on-the-pay-page' => function() use ( $c ) {
        $due = function() use ( $c ) {
            $o = $c::order( 'stripe' );
            $o->update_meta_data( '_mshield_hold', 'authorized' );
            $o->save();
            return $o;
        };
        $end = function() { throw new \Exception( 'ended' ); };
        // WooCommerce's pay form, with another method chosen.
        foreach( [ 'cod' => 'needs-review', 'stripe' => 'pending' ] as $method => $status ) {
            $o = $due();
            $_POST['payment_method'] = $method;
            add_filter( 'mshield_detained_redirect', $end );
            try { do_action( 'woocommerce_before_pay_action', $o ); } catch( \Exception $e ) {}
            remove_filter( 'mshield_detained_redirect', $end );
            unset( $_POST['payment_method'] );
            $c::same( "pay form, $method", $status, $c::status( $o ) );
        }
        // Payment Plugins for Stripe's own pay route.
        foreach( [ 'stripe_klarna' => 'needs-review', 'stripe_cc' => 'pending' ] as $method => $status ) {
            $o      = $due();
            $answer = apply_filters( 'wc_stripe_process_payment_result', null, $o, (object) [ 'id' => $method ] );
            $c::same( "pay route, $method", $status, $c::status( $o ) );
            $c::same( "pay route answer, $method", $status === 'pending' ? null : 'success', $answer['result'] ?? null );
        }
        // The block checkout's pay route.
        foreach( [ 'cod' => 'needs-review', 'stripe' => 'pending' ] as $method => $status ) {
            global $wp_filter;
            $hook = 'woocommerce_rest_checkout_process_payment_with_context';
            $kept = isset( $wp_filter[ $hook ] ) ? clone $wp_filter[ $hook ] : null;
            $paid = 0;
            // The gateways' own handlers want WooCommerce's real payment context.
            foreach( array_keys( $wp_filter[ $hook ]->callbacks ?? [] ) as $priority ) if( $priority !== PHP_INT_MIN ) remove_all_actions( $hook, $priority );
            add_action( $hook, function() use ( &$paid ) { $paid++; }, 5 );
            $o      = $due();
            $result = new class { public function set_redirect_url( $u ) {} public function set_status( $s ) {} };
            do_action_ref_array( $hook, [ (object) [ 'order' => $o, 'payment_method' => $method, 'payment_data' => [] ], &$result ] );
            if( $kept ) $wp_filter[ $hook ] = $kept; else unset( $wp_filter[ $hook ] );
            $c::same( "block pay route, $method", $status, $c::status( $o ) );
            $c::same( "block pay route, gateway asked, $method", $status === 'pending' ? 1 : 0, $paid );
        }
    },
    'open-prompt-is-closed' => function() use ( $c ) {
        // Whichever Stripe plugin is missing here is stood in for. The one that
        // is here is answered over HTTP.
        if( class_exists( 'WC_Stripe_Gateway' ) ) return $c::skip( 'needs Payment Plugins for Stripe switched off' );
        // Its plugin is switched off, so nobody can say how the payment ended.
        $o = $c::order( 'stripe_cc' );
        $o->update_meta_data( '_payment_intent_id', 'pi_check' );
        $o->save();
        $c::hold_unpaid( $o );
        $c::same( 'plugin switched off, money', 'Check with processor', order_panel::money_short( wc_get_order( $o->get_id() ) ) );
        if( ! class_exists( 'WC_Stripe_API' ) ) {
            $o = $c::order( 'cod' );
            $o->update_meta_data( '_stripe_checkout_session_id', 'cs_check' );
            $o->save();
            $c::hold_unpaid( $o );
            $c::same( 'plugin switched off, checkout session, money', 'Check with processor', order_panel::money_short( wc_get_order( $o->get_id() ) ) );
        }
        $GLOBALS['mshield_check_pay'] = (object) [ 'answer' => null, 'cancelled' => 0, 'refuses' => false, 'done' => [] ];
        eval( 'class WC_Stripe_Gateway { public $paymentIntents, $charges;
            public static function load() { $me = new self(); $me->paymentIntents = $me; $me->charges = $me; return $me; }
            public function update( $id, $args ) { $GLOBALS["mshield_check_pay"]->marked = [ $id, $args["metadata"]["cancellation_via"] ?? "" ]; return (object) []; }
            public function mode( $o ) { return $this; }
            public function retrieve( $id ) { $p = $GLOBALS["mshield_check_pay"]; return $p->done[ $id ] ?? $p->answer; }
            public function cancel( $id ) { $p = $GLOBALS["mshield_check_pay"]; if( $p->refuses ) return new WP_Error( "no", "no" ); $p->cancelled++; return $p->done[ $id ] = (object) [ "id" => $id, "status" => "canceled" ]; } }' );
        // Its checkout sessions are only on the newer of its two clients.
        eval( 'namespace PaymentPlugins\Stripe\Client; class StripeClient extends \WC_Stripe_Gateway { public $checkout, $sessions;
            public function get( $class ) { $this->checkout = $this->sessions = $this; return $this; }
            public function expire( $id ) { $this->cancel( $id ); return $GLOBALS["mshield_check_pay"]->done[ $id ] = (object) [ "id" => $id, "status" => "expired" ]; } }' );
        eval( 'function wc_stripe_get_container() { return new \PaymentPlugins\Stripe\Client\StripeClient(); }' );
        // WooPayments, whose payments say nothing about how they are captured.
        if( ! class_exists( 'WCPay\Core\Server\Request\Get_Intention' ) ) eval( 'namespace WCPay\Core\Server\Request;
            class Get_Intention { public static function create( $id ) { return new static(); } public function set_hook_args( $o ) {}
                public function get_status() { $p = $GLOBALS["mshield_check_pay"]; return ( $p->done["pi_check"] ?? $p->answer )->status; } public function get_metadata() { return []; } public function send() { return $this; } }
            class Cancel_Intention extends Get_Intention { public function send() { $p = $GLOBALS["mshield_check_pay"]; if( $p->refuses ) throw new \Exception( "no" ); $p->cancelled++; $p->done["pi_check"] = (object) [ "status" => "canceled" ]; return $this; } }' );
        $http = function( $pre, $args, $url ) {
            if( strpos( $url, 'api.stripe.com/v1/payment_intents/pi_check' ) === false && strpos( $url, 'api.stripe.com/v1/checkout/sessions/cs_check' ) === false ) return $pre;
            $p  = $GLOBALS['mshield_check_pay'];
            $id = preg_replace( '#^.*/((pi|cs)_[a-z_]+).*$#', '$1', $url );
            if( preg_match( '#/(cancel|expire)$#', $url, $m ) ) {
                if( $p->refuses ) return [ 'headers' => [], 'cookies' => [], 'filename' => null, 'response' => [ 'code' => 400, 'message' => '' ], 'body' => '{"error":{"code":"no","message":"no"}}' ];
                $p->cancelled++;
                $p->done[ $id ] = (object) [ 'id' => $id, 'status' => $m[1] === 'cancel' ? 'canceled' : 'expired' ];
            }
            return [ 'headers' => [], 'cookies' => [], 'filename' => null, 'response' => [ 'code' => 200, 'message' => 'OK' ], 'body' => wp_json_encode( $p->done[ $id ] ?? $p->answer ) ];
        };
        add_filter( 'pre_http_request', $http, 5, 3 );
        $last = null;
        $try  = function( $meta, $status, $capture, $do, $refuses = false, $method = '' ) use ( $c, &$last ) {
            $p = $GLOBALS['mshield_check_pay'];
            $p->cancelled = 0;
            $p->done      = [];
            $p->refuses   = $refuses;
            $p->answer    = (object) [ 'id' => 'pi_check', 'status' => $status, 'capture_method' => $capture ];
            $o = $c::order( $method ?: [ '_payment_intent_id' => 'stripe_cc', '_intent_id' => 'woocommerce_payments' ][ $meta ] ?? 'stripe' );
            $o->update_meta_data( $meta, $meta === '_stripe_checkout_session_id' ? 'cs_check' : 'pi_check' );
            $o->save();
            $do( $o );
            $last = $o;
            return $p->cancelled;
        };
        $reserve = function( $o ) { response::hold_authorized( $o, 'Check.' ); };
        $hold    = function( $o ) use ( $c ) { $c::hold_unpaid( $o ); };
        $money   = function() use ( &$last ) { return order_panel::money_short( wc_get_order( $last->get_id() ) ); };
        foreach( array_filter( [ '_payment_intent_id', class_exists( 'WC_Stripe_API' ) ? '_stripe_intent_id' : '' ] ) as $meta ) {
            foreach( [ 'requires_action', 'requires_payment_method', 'requires_confirmation' ] as $status ) {
                $c::same( "$meta, to be reserved, would charge, $status", 1, $try( $meta, $status, 'automatic', $reserve ) );
                // Left open, it could be finished next to the new one. Only one
                // that waits to be confirmed is picked up again, and only by
                // Payment Plugins for Stripe.
                $c::same( "$meta, to be reserved, reserves, $status", $status === 'requires_confirmation' && $meta === '_payment_intent_id' ? 0 : 1, $try( $meta, $status, 'manual', $reserve ) );
                $c::same( "$meta, held before payment, $status", 1, $try( $meta, $status, 'manual', $hold ) );
                $c::same( "$meta, money, $status", 'Never charged', $money() );
                $c::same( "$meta, says it never got there, $status", false, stripos( order_panel::money_state( wc_get_order( $last->get_id() ) ), 'never reached' ) !== false );
            }
            $try( $meta, 'requires_action', 'automatic', $hold, true );
            $c::same( "$meta, could not cancel, held", 'needs-review', $c::status( $last ) );
            $c::same( "$meta, could not cancel, money", 'Check with processor', $money() );
            $try( $meta, 'succeeded', 'automatic', $hold );
            $c::same( "$meta, already charged, money", 'Check with processor', $money() );
            $try( $meta, 'requires_action', 'automatic', $reserve, true );
            $c::same( "$meta, could not cancel, cannot be reserved", 'unavailable', wc_get_order( $last->get_id() )->get_meta( '_mshield_hold' ) );
        }
        foreach( [ 'reserve' => $reserve, 'hold' => $hold ] as $name => $do ) {
            $c::same( "_intent_id, open, $name", 1, $try( '_intent_id', 'requires_action', 'manual', $do ) );
        }
        // Paid again from the pay page, where nothing is rated.
        $page = function( $route, $method ) use ( $c ) {
            return function( $o ) use ( $c, $route, $method ) {
                $end = function() { throw new \Exception( 'ended' ); };
                add_filter( 'mshield_detained_redirect', $end );
                try {
                    if( $route === 'form' ) {
                        $_POST['payment_method'] = $method;
                        \MightyShield\Includes\hold::pay_form( $o );
                    } elseif( $route === 'block' ) {
                        // Leaves the gateways out: they want WooCommerce's own context.
                        $result  = new class { public function set_redirect_url( $u ) {} public function set_status( $s ) {} };
                        \MightyShield\Includes\hold::pay_block( (object) [ 'order' => $o, 'payment_method' => $method, 'payment_data' => [] ], $result );
                    } else {
                        \MightyShield\Includes\hold::pay_stripe_cc( null, $o, (object) [ 'id' => $method ] );
                    }
                } catch( \Exception $e ) { if( $e->getMessage() !== 'ended' ) throw $e; }
                remove_filter( 'mshield_detained_redirect', $end );
                unset( $_POST['payment_method'] );
            };
        };
        $marked = function( $hold, $do ) {
            return function( $o ) use ( $hold, $do ) {
                $o->update_meta_data( '_mshield_hold', $hold );
                $o->save();
                $do( $o );
            };
        };
        $routes = [ [ 'route', 'stripe_cc', '_payment_intent_id' ] ];
        if( class_exists( 'WC_Stripe_API' ) ) array_push( $routes, [ 'form', 'stripe', '_stripe_intent_id' ], [ 'block', 'stripe', '_stripe_intent_id' ] );
        foreach( $routes as [ $route, $method, $meta ] ) {
            foreach( [ 'authorized', 'paid' ] as $as ) {
                $c::same( "pay page, $route, $as, prompt closed", 1, $try( $meta, 'requires_action', 'automatic', $marked( $as, $page( $route, $method ) ) ) );
                $c::same( "pay page, $route, $as, goes on", 'pending', $c::status( $last ) );
                $try( $meta, 'requires_action', 'automatic', $marked( $as, $page( $route, $method ) ), true );
                $c::same( "pay page, $route, $as, cannot be closed", $as === 'paid' ? 'pending' : 'needs-review', $c::status( $last ) );
                $c::same( "pay page, $route, $as, finished by the customer", 0, $try( $meta, 'requires_capture', 'manual', $marked( $as, $page( $route, $method ) ) ) );
            }
        }
        // Tried again at checkout, and rated better or to be charged first.
        $checkout = function( $o ) {
            $o->update_meta_data( '_mshield_hold', $GLOBALS['mshield_check_pay']->was );
            $o->save();
            do_action( 'woocommerce_checkout_order_processed', $o->get_id(), [], $o );
        };
        foreach( array_filter( [ '_payment_intent_id', class_exists( 'WC_Stripe_API' ) ? '_stripe_intent_id' : '' ] ) as $meta ) {
            foreach( [ [ 'authorized', 'none', 'authorized' ], [ 'authorized', 'flag', 'authorized' ], [ 'authorized', 'verify_3ds', 'authorized' ], [ 'authorized', 'hold_paid', 'authorized' ], [ '', 'hold_paid', 'paid' ], [ 'paid', 'none', 'paid' ], [ 'paid', 'flag', 'paid' ] ] as [ $was, $level, $is ] ) {
                foreach( [ 'trusted', 'low', 'elevated', 'high', 'rejected' ] as $l ) $c::options( [ "mshield_level_{$l}_action" => $level ] );
                $GLOBALS['mshield_check_pay']->was = $was;
                $c::same( "$meta, checkout, '$was' then $level, prompt closed", 1, $try( $meta, 'requires_action', 'automatic', $checkout ) );
                $c::same( "$meta, checkout, '$was' then $level, hold", $is, wc_get_order( $last->get_id() )->get_meta( '_mshield_hold' ) );
            }
            // It cannot be stopped, and the order is charged all the same.
            $try( $meta, 'requires_action', 'automatic', $checkout, true );
            $notes = implode( ' ', wp_list_pluck( wc_get_order_notes( [ 'order_id' => $last->get_id() ] ), 'content' ) );
            $c::same( "$meta, checkout, not closed, staff are told", 1, substr_count( $notes, 'paid twice' ) );
        }
        // Reserved, held before payment, approved, and paid from the link.
        foreach( array_filter( [ '_payment_intent_id' => 'route', '_stripe_intent_id' => class_exists( 'WC_Stripe_API' ) ? 'form' : '', '_intent_id' => 'block' ] ) as $meta => $route ) {
            foreach( [ false, true ] as $refuses ) {
                $method = [ '_payment_intent_id' => 'stripe_cc', '_stripe_intent_id' => 'stripe', '_intent_id' => 'woocommerce_payments' ][ $meta ];
                $link   = function( $o ) use ( $c, $hold, $page, $route, $method ) {
                    $GLOBALS['mshield_check_pay']->answer->latest_charge = 'ch_check';
                    $hold( $o );
                    $c::decide( $o, 'approve' );
                    $page( $route, $method )( wc_get_order( $o->get_id() ) );
                };
                $GLOBALS['mshield_check_pay']->marked = null;
                $c::same( "$meta, paid from the link, given back, refused: " . (int) $refuses, $refuses ? 0 : 1, $try( $meta, 'requires_capture', 'manual', $link, $refuses ) );
                $f     = wc_get_order( $last->get_id() );
                $notes = implode( ' ', wp_list_pluck( wc_get_order_notes( [ 'order_id' => $last->get_id() ] ), 'content' ) );
                $c::same( "$meta, paid from the link, goes on", 'pending', $f->get_status() );
                $c::same( "$meta, paid from the link, staff are told", $refuses, strpos( $notes, 'paying for this order again' ) !== false );
                $c::same( "$meta, paid from the link, unsettled", $refuses ? 'yes' : '', (string) $f->get_meta( '_mshield_unsettled' ) );
                // The official plugin would cancel the order it finds by this.
                if( $meta === '_stripe_intent_id' ) $c::same( 'still on the order', $refuses ? 'pi_check' : '', (string) $f->get_meta( $meta ) );
                if( $meta === '_payment_intent_id' ) $c::same( 'marked as its own', [ 'ch_check', 'woocommerce_admin' ], $GLOBALS['mshield_check_pay']->marked );
                if( $refuses ) continue;
                // This payment's own reservation, on a store that always reserves.
                $p = $GLOBALS['mshield_check_pay'];
                $p->cancelled = 0;
                $p->done      = [];
                $f->update_meta_data( $meta, 'pi_check_own' );
                $f->save();
                $page( $route, $method )( wc_get_order( $f->get_id() ) );
                $c::same( "$meta, its own reservation", 0, $p->cancelled );
            }
        }
        $listed = function( $o ) {
            $list = [];
            foreach( wc_get_order( $o->get_id() )->get_meta( '_mshield_payments', false ) as $row ) $list = $row->value + $list;
            ksort( $list );
            return $list;
        };
        $warned = function() use ( &$last ) {
            return substr_count( implode( ' ', wp_list_pluck( wc_get_order_notes( [ 'order_id' => $last->get_id() ] ), 'content' ) ), 'paid twice' );
        };
        // Another request starts a payment while this one has an old copy.
        foreach( [ 'wc_stripe_payment_intent_args' => '_payment_intent_id', 'wc_stripe_generate_create_intent_request' => '_stripe_intent_id', 'wc_stripe_checkout_session_order_params' => '_stripe_checkout_session_id' ] as $filter => $meta ) {
            $old = $c::order( 'cod' );
            $new = wc_get_order( $old->get_id() );
            $new->update_meta_data( $meta, 'pi_other_request' );
            $new->save();
            apply_filters( $filter, [], $old, null );
            $c::same( "$filter, remembers", true, isset( $listed( $old )['pi_other_request'] ) );
        }
        // Two at the same moment: made, and not on the order yet.
        $old = $c::order( 'cod' );
        foreach( [ 'pi_one', 'pi_two' ] as $id ) apply_filters( 'wc_stripe_payment_intent_confirmation_args', [], (object) [ 'id' => $id ], $old );
        $c::same( 'made at the same moment', [ 'pi_one' => 'stripe_cc', 'pi_two' => 'stripe_cc' ], $listed( $old ) );
        // Both saved theirs on the order, in a row each.
        $old = $c::order( 'cod' );
        foreach( [ 'pi_one', 'pi_two' ] as $id ) $old->add_meta_data( '_payment_intent_id', $id );
        $old->save();
        \MightyShield\Includes\ai_capture::remember( $old );
        $c::same( 'a row each', [ 'pi_one' => 'stripe_cc', 'pi_two' => 'stripe_cc' ], $listed( $old ) );
        // The session being paid through is this payment, not a leftover.
        $sessions = [ [ 'stripe_upm', 'route', false, 0 ], [ 'stripe_cc', 'route', true, 0 ], [ 'stripe_cc', 'route', false, 1 ] ];
        if( class_exists( 'WC_Stripe_API' ) ) array_push( $sessions, [ 'stripe', 'form', true, 0 ], [ 'stripe', 'form', false, 1 ], [ 'stripe', 'checkout', true, 0 ], [ 'stripe', 'checkout', false, 1 ] );
        foreach( $sessions as [ $method, $route, $through, $closed ] ) {
            $pays = function( $o ) use ( $page, $checkout, $method, $route, $through ) {
                $GLOBALS['mshield_check_pay']->was = 'paid';
                if( $through ) $_POST['wc_stripe_checkout_session_id'] = 'cs_check';
                if( $route === 'checkout' ) $checkout( $o );
                elseif( $route === 'route' && $through ) \MightyShield\Includes\hold::pay_stripe_cc( null, $o, (object) [ 'id' => $method, 'has_parent_gateway' => true ] );
                else $page( $route, $method )( $o );
                unset( $_POST['wc_stripe_checkout_session_id'] );
            };
            $c::same( "session, $method, $route, paid through: " . (int) $through, $closed, $try( '_stripe_checkout_session_id', 'open', '', $marked( 'paid', $pays ), false, $method ) );
        }
        // Back from iDEAL: the payment on the order is the one being recorded.
        $try( '_payment_intent_id', 'succeeded', 'automatic', $marked( 'paid', $page( 'route', 'stripe_ideal' ) ), false, 'stripe_ideal' );
        $c::same( 'back from iDEAL, no warning', 0, $warned() );
        // Back from paying through a session, by a gateway that says nothing of it.
        foreach( [ 'pi_check' => 0, 'pi_check_other' => 1 ] as $paid => $told ) {
            $back = function( $o ) use ( $page, $paid ) {
                $GLOBALS['mshield_check_pay']->answer->payment_intent = $paid;
                $GLOBALS['mshield_check_pay']->done['pi_check'] = (object) [ 'id' => 'pi_check', 'status' => 'succeeded' ];
                $o->update_meta_data( '_payment_intent_id', 'pi_check' );
                $o->save();
                $page( 'route', 'stripe_cc' )( $o );
            };
            $try( '_stripe_checkout_session_id', 'complete', '', $marked( 'paid', $back ), false, 'stripe_cc' );
            $c::same( "back from a session that made $paid, warned", $told, $warned() );
        }
        // BLIK is tried again with the same payment and a new code. A card is not.
        if( class_exists( 'WC_Stripe_API' ) ) {
            foreach( [ [ 'stripe_blik', 'pi_check', 0 ], [ 'stripe_blik', '', 1 ], [ 'stripe', 'pi_check', 1 ] ] as [ $method, $made, $closed ] ) {
                $pays = function( $o ) use ( $checkout, $made ) {
                    $GLOBALS['mshield_check_pay']->was = 'paid';
                    $_POST['wc_payment_intent_id'] = $made;
                    $checkout( $o );
                    unset( $_POST['wc_payment_intent_id'] );
                };
                $c::same( "$method again, made in advance: '$made'", $closed, $try( '_stripe_intent_id', 'requires_payment_method', 'automatic', $pays, false, $method ) );
            }
            // The session is in the form still, and a saved card is what pays.
            $saved = function( $o ) use ( $checkout ) {
                $GLOBALS['mshield_check_pay']->was = 'paid';
                $_POST += [ 'wc_stripe_checkout_session_id' => 'cs_check', 'wc-stripe-payment-token' => '12' ];
                $checkout( $o );
                unset( $_POST['wc_stripe_checkout_session_id'], $_POST['wc-stripe-payment-token'] );
            };
            $c::same( 'saved card, session closed', 1, $try( '_stripe_checkout_session_id', 'open', '', $saved ) );
        }
        // Approved, then rated again as one to charge and hold.
        $again = function( $o ) use ( $c, $hold, $page ) {
            $GLOBALS['mshield_check_pay']->answer->latest_charge = 'ch_check';
            $hold( $o );
            $c::decide( $o, 'approve' );
            $f = wc_get_order( $o->get_id() );
            $f->update_meta_data( '_mshield_review', '' );
            $f->update_meta_data( '_mshield_hold', 'paid' );
            $f->save();
            $page( 'route', 'stripe_cc' )( wc_get_order( $o->get_id() ) );
        };
        $c::same( 'approved and rated again, given back', 1, $try( '_payment_intent_id', 'requires_capture', 'manual', $again ) );
        // Saved as the order was being held, too late to be cancelled.
        $c::same( 'before the late one', 'Never charged', ( function() use ( $try, $hold, $money ) { $try( '_payment_intent_id', 'requires_action', 'automatic', $hold ); return $money(); } )() );
        $f = wc_get_order( $last->get_id() );
        $f->update_meta_data( '_payment_intent_id', 'pi_late' );
        $f->save();
        $c::same( 'a late one, money', 'Check with processor', $money() );
        // A finished reservation is the customer's own yes, and is left alone.
        $late = function( $o ) {
            $o->update_meta_data( '_mshield_hold', 'authorized' );
            $o->save();
            $end = function() { throw new \Exception( 'ended' ); };
            add_filter( 'mshield_detained_redirect', $end );
            try { response::dispatch( $o, \MightyShield\Includes\actions::HOLD_AUTHORIZED, 'Check.' ); } catch( \Exception $e ) { $GLOBALS['mshield_check_pay']->cancelled = 'ended the request'; }
            remove_filter( 'mshield_detained_redirect', $end );
        };
        foreach( array_filter( [ '_payment_intent_id', class_exists( 'WC_Stripe_API' ) ? '_stripe_intent_id' : '', '_intent_id' ] ) as $meta ) {
            $c::same( "$meta, reserved, then held before payment", 0, $try( $meta, 'requires_capture', 'manual', $hold ) );
            $c::same( "$meta, reserved, then held before payment, money", 'Check with processor', $money() );
            $c::same( "$meta, reserved, tried again", 0, $try( $meta, 'requires_capture', 'manual', $reserve ) );
            $c::same( "$meta, reserved, tried again, goes on", 'authorized', $last->get_meta( '_mshield_hold' ) );
            $c::same( "$meta, reserved, another method that reserves", 0, $try( $meta, 'requires_capture', 'manual', $reserve, false, 'square_credit_card' ) );
            $c::same( "$meta, reserved, another method that reserves, stops", 'unavailable', $last->get_meta( '_mshield_hold' ) );
            $c::same( "$meta, reserved, late check", 0, $try( $meta, 'requires_capture', 'manual', $late ) );
            $c::same( "$meta, reserved, late check, order", 'pending', $c::status( $last ) );
            $c::same( "$meta, waiting for the bank, late check", 0, $try( $meta, 'requires_action', 'manual', $late ) );
        }
        foreach( [ 'requires_capture' => 'manual', 'succeeded' => 'automatic' ] as $status => $capture ) {
            $c::same( "back from the bank, $status", 0, $try( '_payment_intent_id', $status, $capture, $reserve ) );
            $c::same( "back from the bank, $status, goes on", 'authorized', $last->get_meta( '_mshield_hold' ) );
        }
        if( class_exists( 'WC_Stripe_API' ) ) {
            $c::same( 'checkout session', 1, $try( '_stripe_checkout_session_id', 'open', '', $hold ) );
            $c::same( 'checkout session, says it never got there', false, stripos( order_panel::money_state( wc_get_order( $last->get_id() ) ), 'never reached' ) !== false );
        }
        $copied = function( $o ) use ( $hold ) {
            $GLOBALS['mshield_check_pay']->answer->metadata = (object) [ 'order_id' => '1' ];
            $hold( $o );
        };
        $c::same( "another order's checkout session", 0, $try( '_stripe_checkout_session_id', 'open', '', $copied ) );
        $c::same( "another order's checkout session, money", 'Never charged', $money() );
        // The official plugin says whose it is in a place of its own.
        if( class_exists( 'WC_Stripe_Checkout_Session_Context' ) ) {
            $key = new ReflectionMethod( 'WC_Stripe_Checkout_Session_Context', 'get_context_cache_key' );
            $key->setAccessible( true );
            foreach( [ 1 => 0, 0 => 1 ] as $for => $closed ) {
                WC_Stripe_Database_Cache::set( $key->invoke( null, 'cs_check' ), [ 'order_id' => $for ] );
                $c::same( "checkout session, official plugin says order $for", $closed, $try( '_stripe_checkout_session_id', 'open', '', $hold ) );
            }
            WC_Stripe_Database_Cache::delete( $key->invoke( null, 'cs_check' ) );
        }
        if( ! class_exists( 'WC_Stripe_API' ) ) {
            $c::same( 'checkout session, its own client', 1, $try( '_stripe_checkout_session_id', 'open', '', $hold ) );
            $c::same( 'checkout session, its own client, money', 'Never charged', $money() );
        }
        // Payment Plugins for Stripe answers with an error, and keeps Stripe's
        // own code for it in the details.
        $fails = function( $code, $do ) {
            return function( $o ) use ( $code, $do ) {
                $GLOBALS['mshield_check_pay']->answer = new WP_Error( 'paymentIntents-error', 'no', [ 'code' => $code ] );
                $do( $o );
            };
        };
        $try( '_payment_intent_id', '', '', $fails( 'rate_limit', $reserve ) );
        $c::same( 'lookup failed, not reserved', 'unavailable', $last->get_meta( '_mshield_hold' ) );
        $logged = $GLOBALS['wpdb']->get_var( "SELECT COUNT(*) FROM {$GLOBALS['wpdb']->prefix}mshield_log WHERE order_id = " . (int) $last->get_id() . " AND reason LIKE '%unfinished payment%'" );
        $c::same( 'lookup failed, logged', '1', $logged );
        $try( '_payment_intent_id', '', '', $fails( 'resource_missing', $hold ) );
        $c::same( 'no such payment, money', 'Never charged', $money() );
        // Two tries left open: the gateway only keeps the last one.
        foreach( array_filter( [ '_payment_intent_id' => 'stripe_cc', '_stripe_intent_id' => class_exists( 'WC_Stripe_API' ) ? 'stripe' : '' ] ) as $meta => $method ) {
            foreach( [ 'unpaid' => [ $hold, 'yes' ], 'reserve' => [ $reserve, '' ] ] as $name => $what ) {
                $twice = function( $o ) use ( $meta, $what ) {
                    do_action( 'woocommerce_before_pay_action', $o );
                    $o->update_meta_data( $meta, 'pi_check_two' );
                    $o->save();
                    $what[0]( wc_get_order( $o->get_id() ) );
                };
                $c::same( "$meta, two tries left open, $name", 2, $try( $meta, 'requires_action', 'automatic', $twice ) );
            }
            // Copied from another order, with everything else on it.
            $other = function( $o ) use ( $hold ) {
                $GLOBALS['mshield_check_pay']->answer->metadata = (object) [ 'order_id' => '1' ];
                $hold( $o );
            };
            $c::same( "$meta, another order's payment", 0, $try( $meta, 'requires_action', 'automatic', $other ) );
            $c::same( "$meta, another order's payment, money", 'Never charged', $money() );
            $own = function( $o ) use ( $hold ) {
                $GLOBALS['mshield_check_pay']->answer->metadata = (object) [ 'order_id' => $o->get_order_number() ];
                $hold( $o );
            };
            $c::same( "$meta, its own payment", 1, $try( $meta, 'requires_action', 'automatic', $own ) );
        }
        foreach( [ 'woocommerce_checkout_order_processed', 'woocommerce_store_api_checkout_order_processed' ] as $hook ) {
            $o = $c::order( 'stripe' );
            $o->update_meta_data( '_stripe_intent_id', 'pi_check' );
            $o->save();
            $c::options( [ 'mshield_enforcement_mode' => 'observe' ] );
            $hook === 'woocommerce_checkout_order_processed' ? do_action( $hook, $o->get_id(), [], $o ) : do_action( $hook, $o );
            $c::same( $hook, [ 'pi_check' ], array_keys( (array) wc_get_order( $o->get_id() )->get_meta( '_mshield_payments' ) ) );
        }
        remove_filter( 'pre_http_request', $http, 5 );
    },
    'switched-at-checkout' => function() use ( $c ) {
        // The second try rates better, and is by a method that can only charge.
        $record = new ReflectionMethod( '\MightyShield\Protection\risk_recorder', 'record' );
        $record->setAccessible( true );
        foreach( [ 'trusted', 'low', 'elevated', 'high', 'rejected' ] as $level ) $c::options( [ "mshield_level_{$level}_action" => 'none' ] );
        foreach( [ 'cod' => 'needs-review', 'stripe' => 'pending' ] as $method => $status ) {
            $o = $c::order( $method );
            $o->update_meta_data( '_mshield_hold', 'authorized' );
            $o->save();
            $end = function() { throw new \Exception( 'ended' ); };
            add_filter( 'mshield_detained_redirect', $end );
            try { $record->invoke( ( new ReflectionClass( '\MightyShield\Protection\risk_recorder' ) )->newInstance(), $o ); } catch( \Exception $e ) {}
            remove_filter( 'mshield_detained_redirect', $end );
            $c::same( $method, $status, $c::status( $o ) );
        }
        // The second try is to be charged and then held.
        foreach( [ 'trusted', 'low', 'elevated', 'high', 'rejected' ] as $level ) $c::options( [ "mshield_level_{$level}_action" => 'hold_paid' ] );
        foreach( [ 'authorized', '' ] as $before ) {
            $o = $c::order( 'stripe' );
            if( $before !== '' ) $o->update_meta_data( '_mshield_hold', $before );
            $o->save();
            $record->invoke( ( new ReflectionClass( '\MightyShield\Protection\risk_recorder' ) )->newInstance(), $o );
            $c::same( 'charge, then hold, after ' . ( $before ?: 'nothing' ), $before ?: 'paid', wc_get_order( $o->get_id() )->get_meta( '_mshield_hold' ) );
        }
    },
    'session-cannot-reserve' => function() use ( $c ) {
        $o = $c::order( 'stripe' );
        // Payment Plugins for Stripe answers for the other plugin's orders.
        if( $o->get_payment_method() !== 'stripe' ) return $c::skip( 'needs Payment Plugins for Stripe switched off' );
        $c::same( 'card', true, \MightyShield\Includes\ai_capture::force_auth_only( $o ) );
        $_POST['wc_stripe_checkout_session_id'] = 'cs_check';
        $c::same( 'checkout session', false, \MightyShield\Includes\ai_capture::force_auth_only( $o ) );
        $_POST['wc-stripe-payment-token'] = '12';
        // The shopper says so, and Stripe may read it differently.
        $c::same( 'says it is a saved card', false, \MightyShield\Includes\ai_capture::force_auth_only( $o ) );
        unset( $_POST['wc_stripe_checkout_session_id'] );
        $c::same( 'saved card, no session', true, \MightyShield\Includes\ai_capture::force_auth_only( $o ) );
        $sent = [ 'payment_method' => 'x', 'wc-stripe-payment-token' => '1', 'wc_stripe_checkout_session_id' => 'cs_check' ];
        $c::same( 'crafted block checkout', false, \MightyShield\Includes\ai_capture::force_auth_only( $o, 'stripe', $sent ) );
        unset( $_POST['wc_stripe_checkout_session_id'], $_POST['wc-stripe-payment-token'] );
        // What the real block checkout sends for a card, then two crafted ones.
        foreach( [ [ 'stripe', '', true ], [ 'stripe', 'pi_check', false ], [ 'stripe_blik', '', false ] ] as [ $method, $made, $can ] ) {
            $c::same( "sent $method, made in advance: '$made'", $can, \MightyShield\Includes\ai_capture::force_auth_only( $o, 'stripe', [ 'payment_method' => $method, 'wc_payment_intent_id' => $made ] ) );
        }
    },
    'own-capture-rule-loses' => function() use ( $c ) {
        $o = $c::order( 'stripe' );
        $o->update_meta_data( '_mshield_hold', 'authorized' );
        $o->save();
        $rule = function( $args ) { $args['capture_method'] = 'automatic'; return $args; };
        foreach( [ 'wc_stripe_payment_intent_args', 'wc_stripe_generate_create_intent_request' ] as $hook ) {
            add_filter( $hook, $rule );
            $c::same( $hook, 'manual', apply_filters( $hook, [ 'capture_method' => 'automatic' ], $o, null )['capture_method'] );
            remove_filter( $hook, $rule );
        }
    },
    'cleared-then-tried-again' => function() use ( $c ) {
        foreach( [ 'hold_authorized', 'hold_paid' ] as $do ) {
            $o = $c::order( 'stripe' );
            $o->update_meta_data( '_mshield_review', 'clean' );
            $o->save();
            $c::same( "$do, dealt with", true, response::$do( $o, 'Check.' ) );
            $o = wc_get_order( $o->get_id() );
            $notes = implode( ' ', wp_list_pluck( wc_get_order_notes( [ 'order_id' => $o->get_id() ] ), 'content' ) );
            $c::same( "$do, says held", false, stripos( $notes, 'held for review' ) !== false );
            $c::same( "$do, says why not", true, stripos( $notes, 'already approved' ) !== false );
            $c::same( "$do, marked", '', (string) $o->get_meta( '_mshield_hold' ) );
        }
    },
    'staff-take-a-payment' => function() use ( $c ) {
        $o = $c::order( 'stripe_cc' );
        $o->update_meta_data( '_mshield_hold', 'authorized' );
        $o->save();
        $admins = get_users( [ 'role' => 'administrator', 'number' => 1, 'fields' => 'ID' ] );
        wp_set_current_user( (int) $admins[0] );
        foreach( [ 'stripe_cc', 'stripe_link' ] as $method ) {
            $c::same( "$method, to be reserved", true, is_wp_error( apply_filters( 'wc_stripe_process_payment_result', null, $o, (object) [ 'id' => $method ] ) ) );
        }
        $c::same( 'left alone', 'pending', $c::status( $o ) );
        $c::same( 'an ordinary order', null, apply_filters( 'wc_stripe_process_payment_result', null, $c::order( 'stripe_cc' ), (object) [ 'id' => 'stripe_cc' ] ) );
        wp_set_current_user( 0 );
    },
    'check-before-asking-to-pay' => function() use ( $c ) {
        foreach( [ 'yes' => true, '' => false ] as $unsettled => $first ) {
            $o = $c::order( 'stripe' );
            $o->update_meta_data( '_mshield_unsettled', $unsettled );
            $o->update_status( 'needs-review' );
            $f = wc_get_order( $o->get_id() );
            $c::same( 'goes back to pay', 'pending', \MightyShield\Includes\hold::destination( $f ) );
            $said = [ 'hint' => order_panel::decision_hint( $f ), 'result' => $c::decide( $o, 'approve' )[0] ];
            foreach( $said as $where => $text ) {
                $c::same( "$where, check first, unsettled: '$unsettled'", $first, stripos( $text, 'check with your payment processor first' ) !== false );
                $c::same( "$where, do not send the link, unsettled: '$unsettled'", $first, stripos( $text, 'do not send' ) !== false );
            }
            $c::same( 'the link is there', true, strpos( $said['result'], 'pay_for_order' ) !== false );

            // The message above is shown once. The page keeps offering the link.
            $page = new \ReflectionMethod( \MightyShield\Admin\fraud_review::class, 'render_order_decision' );
            $page->setAccessible( true );
            ob_start();
            $page->invoke( ( new \ReflectionClass( \MightyShield\Admin\fraud_review::class ) )->newInstanceWithoutConstructor(), wc_get_order( $o->get_id() ) );
            $html = ob_get_clean();
            $c::same( 'the page has the link', true, strpos( $html, 'pay_for_order' ) !== false );
            $c::same( "the page, check first, unsettled: '$unsettled'", $first, stripos( $html, 'check with your payment processor first' ) !== false );
            $c::same( 'released', 'pending', $c::status( $o ) );
        }
    },
    'pay-form-is-checked-first' => function() use ( $c ) {
        $try = function( $post, $options = [] ) use ( $c ) {
            $c::reset();
            $c::options( $options );
            $o = $c::order( 'stripe' );
            $o->update_meta_data( '_mshield_hold', 'authorized' );
            $o->save();
            $_POST = $post;
            $end   = function() { throw new \Exception( 'ended' ); };
            add_filter( 'mshield_detained_redirect', $end );
            try { do_action( 'woocommerce_before_pay_action', $o ); } catch( \Exception $e ) {}
            remove_filter( 'mshield_detained_redirect', $end );
            $_POST = [];
            return $c::status( $o );
        };
        $c::same( 'terms not ticked', 'pending', $try( [ 'payment_method' => 'cod', 'terms-field' => '1' ] ) );
        $c::same( 'terms ticked', 'needs-review', $try( [ 'payment_method' => 'cod', 'terms-field' => '1', 'terms' => 'on' ] ) );
        $c::same( 'no such method', 'pending', $try( [ 'payment_method' => 'no_such_method' ] ) );
        // WooCommerce only looks at the order's own country after this.
        $hide = function( $gateways ) { unset( $gateways['cod'] ); return $gateways; };
        add_filter( 'woocommerce_available_payment_gateways', $hide );
        $c::same( "hidden by the shopper's country", 'needs-review', $try( [ 'payment_method' => 'cod' ] ) );
        remove_filter( 'woocommerce_available_payment_gateways', $hide );
        $cod = WC()->payment_gateways()->payment_gateways()['cod'];
        $was = $cod->enabled;
        $cod->enabled = 'no';
        $c::same( 'method switched off', 'pending', $try( [ 'payment_method' => 'cod' ] ) );
        $cod->enabled = $was;
        $c::same( 'Observe mode', 'pending', $try( [ 'payment_method' => 'cod' ], [ 'mshield_enforcement_mode' => 'observe' ] ) );
        $c::same( 'switched off', 'pending', $try( [ 'payment_method' => 'cod' ], [ 'mshield_enabled' => 'no' ] ) );
    },
    'firewall-ignores-capitals' => function() use ( $c ) {
        $classes = [ '\MightyShield\Firewall\ip_blocklist', '\MightyShield\Firewall\api_firewall' ];
        foreach( $classes as $class ) {
            $patterns = ( new ReflectionClass( $class ) )->getConstant( 'PROTECTED_PATTERNS' );
            foreach( [ '/wc/store/v1/checkout', '/WC/Store/V1/Checkout', '/wc/STORE/cart/add-item' ] as $route ) {
                $c::same( "$class $route", true, (bool) array_filter( $patterns, function( $p ) use ( $route ) { return preg_match( $p, $route ); } ) );
            }
            $c::same( "$class products", false, (bool) array_filter( $patterns, function( $p ) { return preg_match( $p, '/wc/store/v1/products' ); } ) );
        }
    },
    'pay-route-does-not-tell' => function() use ( $c ) {
        $o = $c::order( 'stripe_cc' );
        apply_filters( 'wc_stripe_order_pay_can_process', true, $o );
        $c::same( 'an ordinary order', 'Needs Review', wc_get_order_status_name( 'needs-review' ) );
        $c::hold_unpaid( $o );
        apply_filters( 'wc_stripe_order_pay_can_process', false, wc_get_order( $o->get_id() ) );
        $c::same( 'a held one', 'On hold', wc_get_order_status_name( 'needs-review' ) );
        \MightyShield\Includes\hold::page_starts( '', false );
    },
    'blocked-before-the-ai' => function() use ( $c ) {
        $c::ai( 5 );
        $o = $c::order();
        $o->update_meta_data( '_mshield_ai_queued', time() );
        $o->save();
        $c::hold_unpaid( $o );
        $c::decide( $o, 'block' );
        $c::same( 'blocked', 'cancelled', $c::status( $o ) );
        $notes = count( wc_get_order_notes( [ 'order_id' => $o->get_id() ] ) );
        \MightyShield\Protection\ai_async::run( $o->get_id() );
        $o = wc_get_order( $o->get_id() );
        $c::same( 'new notes', 0, count( wc_get_order_notes( [ 'order_id' => $o->get_id() ] ) ) - $notes );
        $c::same( 'asked the AI', '', (string) $o->get_meta( '_mshield_ai_rating' ) );
        $c::same( 'out of the queue', '', (string) $o->get_meta( '_mshield_ai_queued' ) );
    },
    'approved-then-stopped-short' => function() use ( $c ) {
        $o = $c::parcel();
        $c::hold_unpaid( $o );
        $c::decide( $o, 'approve' );
        response::detain_store_api( wc_get_order( $o->get_id() ), 'Check.' );
        wc_get_order( $o->get_id() )->payment_complete( 'x' );
        $c::same( 'paid elsewhere', 'needs-review', $c::status( $o ) );
    },
    'decided-while-the-ai-answers' => function() use ( $c ) {
        $c::ai( 40 );
        $o = $c::parcel();
        ai_async::queue( $o );
        $c::hold_unpaid( $o );
        $approve = function( $pre, $args, $url ) use ( $c, $o ) {
            if( strpos( $url, 'api.anthropic.com' ) !== false ) $c::decide( $o, 'approve' );
            return $pre;
        };
        add_filter( 'pre_http_request', $approve, 1, 3 );
        ai_async::run( $o->get_id() );
        remove_filter( 'pre_http_request', $approve, 1 );
        $c::same( 'marked after the approval', '', (string) wc_get_order( $o->get_id() )->get_meta( '_mshield_hold' ) );
        $c::same( 'still approved', 'clean', (string) wc_get_order( $o->get_id() )->get_meta( '_mshield_review' ) );

        // Called fraud before the review has run: the review still counts.
        $o = $c::parcel();
        ai_async::queue( $o );
        \MightyShield\Protection\outcomes::set_manual( wc_get_order( $o->get_id() ), 'fraud' );
        ai_async::run( $o->get_id() );
        wc_get_order( $o->get_id() )->payment_complete( 'x' );
        $c::same( 'called fraud first', 'needs-review', $c::status( $o ) );
    },
    'held-then-paid' => function() use ( $c ) {
        $o = $c::order( 'bacs' );
        $o->update_status( 'on-hold' );
        wc_get_order( $o->get_id() )->update_status( 'needs-review' );
        $fired = $c::fired( function() use ( $o ) { wc_get_order( $o->get_id() )->payment_complete( 'late' ); } );
        $f = wc_get_order( $o->get_id() );
        $c::same( 'status', 'needs-review', $f->get_status() );
        $c::same( 'paid', true, (bool) $f->get_date_paid() );
        $c::same( 'transaction', 'late', $f->get_transaction_id() );
        $c::same( 'status hooks', [], $fired );
        $c::decide( $o, 'approve' );
        $c::same( 'approved', 'completed', $c::status( $o ) );
    },

    'held-can-leave' => function() use ( $c ) {
        $hold = function() use ( $c ) {
            $o = $c::order();
            $o->update_status( 'processing' );
            wc_get_order( $o->get_id() )->update_status( 'needs-review' );
            return $o;
        };
        $o = $hold();
        wc_get_order( $o->get_id() )->update_status( 'cancelled', '', true );
        $c::same( 'cancelled', 'cancelled', $c::status( $o ) );
        $o = $hold();
        wc_create_refund( [ 'order_id' => $o->get_id(), 'amount' => 5 ] );
        $c::same( 'part refunded', 'needs-review', $c::status( $o ) );
        wc_create_refund( [ 'order_id' => $o->get_id(), 'amount' => wc_get_order( $o->get_id() )->get_remaining_refund_amount() ] );
        $c::same( 'refunded', 'refunded', $c::status( $o ) );
        $o = $hold();
        $f = wc_get_order( $o->get_id() );
        $f->set_billing_city( 'Reno' );
        $f->save();
        $c::same( 'edited', 'Reno', wc_get_order( $o->get_id() )->get_billing_city() );
        $f->delete( false );
        wp_cache_flush(); // WooCommerce 8.0 goes on reading its old copy
        $c::same( 'trashed', 'trash', $c::status( $o ) );
        $f = wc_get_order( $o->get_id() );
        method_exists( $f, 'untrash' ) ? $f->untrash() : wp_untrash_post( $f->get_id() );
        $c::same( 'back from the trash', 'needs-review', $c::status( $o ) );
    },

    'hand-held-api' => function() use ( $c ) {
        $o = $c::order( 'bacs' );
        $o->update_status( 'on-hold' );
        $c::same( 'the app can set it', 200, $c::api( $o, [ 'status' => 'needs-review' ] )->get_status() );
        $c::same( 'it is set', 'needs-review', $c::status( $o ) );
        foreach( [ 'v2', 'v3' ] as $version ) {
            $refused = [ [ 'set_paid' => true ], [ 'status' => 'completed', 'meta_data' => [ [ 'key' => '_mshield_review', 'value' => 'clean' ] ] ] ];
            foreach( [ 'processing', 'completed', 'on-hold', 'pending', 'failed' ] as $to ) $refused[] = [ 'status' => $to ];
            foreach( $refused as $body ) {
                $r    = $c::api( $o, $body, '', 'PUT', $version );
                $when = $version . ' ' . wp_json_encode( $body );
                $c::same( $when . ' code', 'mshield_order_held', $r->get_data()['code'] ?? $r->get_status() );
                $c::same( $when . ' link', true, strpos( $r->get_data()['message'] ?? '', 'order_id=' . $o->get_id() ) !== false );
                $c::same( $when . ' status', 'needs-review', $c::status( $o ) );
                $c::same( $when . ' paid date', null, wc_get_order( $o->get_id() )->get_date_paid() );
            }
            $c::same( $version . ' meta alone', 200, $c::api( $o, [ 'meta_data' => [ [ 'key' => '_mshield_review', 'value' => 'clean' ] ] ], '', 'PUT', $version )->get_status() );
            $c::same( $version . ' meta does not release', true, \MightyShield\Includes\hold::is_held( wc_get_order( $o->get_id() ) ) );
            $c::same( $version . ' address', 200, $c::api( $o, [ 'status' => 'needs-review', 'billing' => [ 'city' => 'Reno' ] ], '', 'PUT', $version )->get_status() );
        }
        $c::same( 'cancel', 200, $c::api( $o, [ 'status' => 'cancelled' ] )->get_status() );
        $c::same( 'cancelled', 'cancelled', $c::status( $o ) );
    },

    'approved-looks-trusted' => function() use ( $c ) {
        $panel = function( $o ) {
            ob_start();
            ( new \ReflectionMethod( order_panel::class, 'render_badge' ) )->invoke(
                ( new \ReflectionClass( order_panel::class ) )->newInstanceWithoutConstructor(),
                $o,
                \MightyShield\Includes\rescore::stored( $o )
            );
            return ob_get_clean();
        };
        // [ class, number, name ] as the orders list shows them.
        $list = function( $o ) {
            $cell = \MightyShield\Admin\order_column::cell( $o );
            preg_match( '/mshield-rating (s-[a-z]+)/', $cell, $class );
            preg_match( '/ms-score">(\d+)</', $cell, $score );
            return [ $class[1] ?? '', $score[1] ?? '' ];
        };
        $rated = function( $trust, $level ) use ( $c ) {
            $o = $c::order( 'bacs' );
            $o->update_meta_data( '_mshield_risk_trust', $trust );
            $o->update_meta_data( '_mshield_risk_level', $level );
            $o->set_status( 'processing' );
            $o->save();
            db::save_risk( $o->get_id(), [ 'trust' => $trust, 'risk_level' => $level, 'rated_by' => 'checkout' ] );
            return $o->get_id();
        };

        $id = $rated( 23, 'rejected' );
        $c::same( 'undecided, list', [ 's-rejected', '23' ], $list( wc_get_order( $id ) ) );

        \MightyShield\Protection\outcomes::set_manual( wc_get_order( $id ), 'clean' );
        $o = wc_get_order( $id );
        $c::same( 'clean, list', [ 's-trusted', '100' ], $list( $o ) );
        $c::same( 'clean, list says what it was', true, strpos( \MightyShield\Admin\order_column::cell( $o ), '23' ) !== false );
        $c::same( 'clean, panel', true, strpos( $panel( $o ), 'ms-badge s-trusted' ) !== false );
        $c::same( 'clean, panel says what it was', true, strpos( $panel( $o ), '23' ) !== false );
        $c::same( 'stored on the order', '23', (string) $o->get_meta( '_mshield_risk_trust' ) );
        $c::same( 'stored for the reports', [ 23.0, 'rejected' ], [ (float) db::get_risk( $id )['trust'], db::get_risk( $id )['risk_level'] ] );

        // Held again after it was approved: the bad rating is news again.
        $o->set_status( 'needs-review' );
        $c::same( 'held, list', [ 's-rejected', '23' ], $list( $o ) );

        \MightyShield\Protection\outcomes::set_manual( wc_get_order( $id ), 'fraud' );
        $c::same( 'fraud, list', [ 's-rejected', '23' ], $list( wc_get_order( $id ) ) );

        \MightyShield\Protection\outcomes::set_manual( wc_get_order( $id ), 'clean' );
        \MightyShield\Protection\outcomes::record( wc_get_order( $id ), 'chargeback' );
        $c::same( 'charged back, list', [ 's-rejected', '23' ], $list( wc_get_order( $id ) ) );

        // Trusted already: its own number stands.
        $id = $rated( 97, 'trusted' );
        \MightyShield\Protection\outcomes::set_manual( wc_get_order( $id ), 'clean' );
        $c::same( 'already trusted, list', [ 's-trusted', '97' ], $list( wc_get_order( $id ) ) );
    },

    'stripe-observe' => function() use ( $c ) {
        $c::options( [ 'mshield_enforcement_mode' => 'observe' ] );
        $o = $c::order( 'stripe' );
        $o->payment_complete();
        $c::emails( 1, 0 );
    },

];

$only = $args;
if( array_diff( $only, array_keys( $checks ) ) ) WP_CLI::error( 'No such check. Try: ' . implode( ', ', array_keys( $checks ) ) );

$blocklist = get_option( 'mshield_ip_blocklist', [] );
$bad       = 0;

$c::boot();

try {

    foreach( $checks as $name => $check ) {

        if( $only && ! in_array( $name, $only, true ) ) continue;

        $c::reset();
        $c::$failures = [];
        $c::$skipped  = '';

        try {
            $check();
        } catch( \Throwable $e ) {
            $c::$failures[] = get_class( $e ) . ': ' . $e->getMessage() . ' at ' . basename( $e->getFile() ) . ':' . $e->getLine();
        }

        if( empty( $c::$failures ) && $c::$skipped !== '' ) {
            WP_CLI::log( 'SKIP  ' . $name . ': ' . $c::$skipped );
            continue;
        }

        if( empty( $c::$failures ) ) {
            WP_CLI::log( 'PASS  ' . $name );
            continue;
        }

        $bad++;
        WP_CLI::log( 'FAIL  ' . $name );
        foreach( $c::$failures as $failure ) WP_CLI::log( '        ' . $failure );

    }

} finally {

    $c::cleanup();
    update_option( 'mshield_ip_blocklist', $blocklist );

}

if( $bad > 0 ) WP_CLI::error( $bad . ' failed.' );
WP_CLI::success( 'All passed.' );
