<?php
/**
 * The Needs Review order status, which is what holding an order means.
 *
 * MightyShield used to park suspicious orders On hold. WooCommerce reads that
 * as "waiting for the money", so staff got a New order email, the app
 * announced a sale and gateways acted on it. Needs Review means one thing.
 *
 * Loaded whether or not protection is switched on: WooCommerce leaves orders
 * whose status is not registered out of its lists, so an order held last week
 * would vanish the moment the switch was turned off.
 *
 * @package MightyShield
 * @since   3.2.0
 */
namespace MightyShield\Includes;

defined( 'ABSPATH' ) || exit;

class hold {

    /**
     * The status, as WooCommerce's order methods spell it.
     *
     * @since   3.2.0
     */
    const STATUS = 'needs-review';

    /**
     * Order meta: the status the order was going to when it was held, which is
     * where Approve sends it.
     *
     * @since   3.2.0
     */
    private const HEADED_FOR = '_mshield_headed_for';

    /**
     * Order meta: the status the order was already in when it was held, so
     * WooCommerce's emails about that status have gone out.
     *
     * @since   3.2.0
     */
    private const WAS_IN = '_mshield_held_from';

    /**
     * The ways out of Needs Review that are not a decision to ship.
     *
     * @since   3.2.0
     */
    private const EXITS = [ 'cancelled', 'refunded', 'trash' ];

    /**
     * Statuses that mean there is nothing to hold back: the order has not been
     * placed yet, or it is over.
     *
     * Named this way round because a store can send its paid orders to a
     * status of its own.
     *
     * @since   3.2.0
     */
    private const NOT_PLACED = [ 'checkout-draft', 'auto-draft', 'draft', 'pending', 'failed', 'cancelled', 'refunded', 'trash' ];

    /**
     * Action Scheduler hook, and the option that says how far it has got, for
     * moving the orders an earlier version held On hold.
     *
     * @since   3.2.0
     */
    const MOVE_HOOK    = 'mshield_move_held';
    private const MOVE = 'mshield_held_moved';

    /**
     * Order meta: put back On hold because the plugin was being deactivated,
     * and when it had last been reviewed by then.
     *
     * @since   3.2.0
     */
    private const PUT_BACK = '_mshield_put_back';

    /**
     * How many orders one job moves.
     *
     * @since   3.2.0
     */
    private const BATCH = 25;

    /**
     * Set while an order is being given a different status for the same hold.
     *
     * @since   3.2.0
     */
    private static $renaming = false;

    /**
     * Set once WordPress starts printing a page of the shop.
     *
     * @since   3.2.0
     */
    private static $on_a_page = false;

    /**
     * Orders WooCommerce is recording a payment on right now.
     *
     * @since   3.2.0
     */
    private static $paying = [];

    /**
     * Register the hooks.
     *
     * @since   3.2.0
     */
    public static function register() {

        // Beside WooCommerce's own, which register at 9.
        add_action( 'init', [ __CLASS__, 'register_status' ], 9 );
        add_filter( 'wc_order_statuses', [ __CLASS__, 'add_status' ] );
        add_filter( 'template_include', [ __CLASS__, 'page_starts' ], PHP_INT_MAX );

        // WooCommerce does these for On hold and for no status it does not
        // know. Without them the item in a held order could be sold twice.
        // Each one keeps its own record on the order, so none counts twice.
        add_action( 'woocommerce_order_status_' . self::STATUS, 'wc_maybe_reduce_stock_levels' );
        add_action( 'woocommerce_order_status_' . self::STATUS, 'wc_release_stock_for_order', 11 );
        add_action( 'woocommerce_order_status_' . self::STATUS, 'wc_update_coupon_usage_counts' );
        add_action( 'woocommerce_order_status_' . self::STATUS, 'wc_update_total_sales_counts' );
        add_action( 'woocommerce_order_status_' . self::STATUS . '_to_cancelled', 'wc_update_total_sales_counts' );

        // A payment can still be recorded, the order can still be edited, and
        // the sales reports still count it.
        add_filter( 'woocommerce_valid_order_statuses_for_payment_complete', [ __CLASS__, 'can_be_paid' ], 10, 2 );
        add_filter( 'woocommerce_reports_order_statuses', [ __CLASS__, 'beside_on_hold' ] );
        add_filter( 'wc_order_is_editable', [ __CLASS__, 'editable' ], 10, 2 );

        // Approved, a held order reads as newly paid to whoever was waiting.
        add_filter( 'woocommerce_valid_order_statuses_for_payment', [ __CLASS__, 'was_unpaid' ], 10, 2 );
        add_filter( 'wc_subscriptions_object_data', [ __CLASS__, 'keep_off_renewals' ] );
        add_filter( 'woocommerce_subscription_needs_payment', [ __CLASS__, 'subscription_waits' ], 10, 2 );

        add_filter( 'rest_post_dispatch', [ __CLASS__, 'hide_from_shopper' ], 10, 3 );

        // Before anything else looks at another try, or pays for it.
        add_action( 'woocommerce_checkout_order_processed', [ __CLASS__, 'another_try' ], 1, 3 );
        add_action( 'woocommerce_store_api_checkout_order_processed', [ __CLASS__, 'another_try' ], 1 );
        add_action( 'woocommerce_checkout_order_processed', [ __CLASS__, 'pay_classic' ], PHP_INT_MAX );

        // Every way a customer can pay for an order that already exists.
        add_action( 'woocommerce_before_pay_action', [ __CLASS__, 'pay_form' ] );
        add_action( 'woocommerce_rest_checkout_process_payment_with_context', [ __CLASS__, 'pay_block' ], PHP_INT_MIN, 2 );
        add_filter( 'wc_stripe_process_payment_result', [ __CLASS__, 'pay_stripe_cc' ], 1, 3 );
        add_filter( 'wc_stripe_order_pay_can_process', [ __CLASS__, 'pay_refused' ], PHP_INT_MAX, 2 );

        // Last, so nothing changes the status after this has looked at it.
        add_action( 'woocommerce_before_order_object_save', [ __CLASS__, 'before_save' ], PHP_INT_MAX );
        add_action( 'woocommerce_pre_payment_complete', [ __CLASS__, 'payment_starts' ] );
        add_action( 'woocommerce_payment_complete', [ __CLASS__, 'payment_ends' ], PHP_INT_MAX );

        add_filter( 'woocommerce_order_has_status', [ __CLASS__, 'on_hold_to_stripe' ], 10, 3 );

        // Orders held before there was a status for it.
        add_action( 'init', [ __CLASS__, 'start_moving' ], 20 );
        add_action( 'mshield_daily_cleanup', [ __CLASS__, 'keep_moving' ] );
        add_action( self::MOVE_HOOK, [ __CLASS__, 'move_old' ] );

    }

    /**
     * Register the status with WordPress.
     *
     * @since   3.2.0
     */
    public static function register_status() {

        register_post_status( 'wc-' . self::STATUS, [
            'label'                     => _x( 'Needs Review', 'Order status', 'mighty-shield' ),
            'public'                    => false,
            'exclude_from_search'       => false,
            'show_in_admin_all_list'    => true,
            'show_in_admin_status_list' => true,
            /* translators: %s: number of orders. */
            'label_count'               => _n_noop( 'Needs Review <span class="count">(%s)</span>', 'Needs Review <span class="count">(%s)</span>', 'mighty-shield' ),
        ] );

    }

    /**
     * Add the status to WooCommerce's list, which is also the list the
     * WooCommerce app offers.
     *
     * @since   3.2.0
     *
     * @param   array   $statuses
     * @return  array
     */
    public static function add_status( $statuses ) {

        $out  = [];
        $name = _x( 'Needs Review', 'Order status', 'mighty-shield' );

        // A customer looking at their own order. "Needs Review" would tell a
        // fraudster they had been caught, and worry everybody else.
        if( self::$on_a_page && ! current_user_can( 'edit_shop_orders' ) ) $name = $statuses['wc-on-hold'] ?? _x( 'On hold', 'Order status', 'mighty-shield' );

        foreach( (array) $statuses as $key => $label ) {
            $out[ $key ] = $label;
            if( $key === 'wc-on-hold' ) $out[ 'wc-' . self::STATUS ] = $name;
        }

        // Another plugin removed On hold. The status still has to be there.
        if( ! isset( $out[ 'wc-' . self::STATUS ] ) ) $out[ 'wc-' . self::STATUS ] = $name;

        return $out;

    }

    /**
     * Add the status to a list that has On hold in it.
     *
     * The reports use one filter for several lists, and the ones asking for
     * refunded or completed orders alone must be left alone.
     *
     * @since   3.2.0
     *
     * @param   mixed   $statuses
     * @return  mixed
     */
    public static function beside_on_hold( $statuses ) {

        if( is_array( $statuses ) && \in_array( 'on-hold', $statuses, true ) && ! \in_array( self::STATUS, $statuses, true ) ) {
            $statuses[] = self::STATUS;
        }

        return $statuses;

    }

    /**
     * Let a payment complete on a held order, once.
     *
     * Stripe tells the store about some payments a second time, and only skips
     * an order it can see has moved on. A held one has not, so its payment was
     * completed again, along with whatever other plugins do when one is.
     *
     * @since   3.2.0
     *
     * @param   mixed           $statuses
     * @param   \WC_Order|null  $order
     * @return  mixed
     */
    public static function can_be_paid( $statuses, $order = null ) {

        if( $order instanceof \WC_Order && self::is_held( $order ) && $order->get_date_paid() ) return $statuses;

        return self::beside_on_hold( $statuses );

    }

    /**
     * Let staff edit a held order, as they can one that is On hold.
     *
     * @since   3.2.0
     *
     * @param   bool        $editable
     * @param   \WC_Order   $order
     * @return  bool
     */
    public static function editable( $editable, $order ) {

        return $editable || ( $order instanceof \WC_Order && $order->get_status() === self::STATUS );

    }

    /**
     * Whether an order is held. The status is the whole of the answer.
     *
     * @since   3.2.0
     *
     * @param   mixed   $order
     * @return  bool
     */
    public static function is_held( $order ) {

        return $order instanceof \WC_Order && $order->get_status() === self::STATUS;

    }

    /**
     * Look at a status change just before it is saved.
     *
     * @since   3.2.0
     *
     * @param   \WC_Order   $order  With the change on it, unsaved.
     */
    public static function before_save( $order ) {

        if( self::$renaming || ! $order instanceof \WC_Order || ! $order->get_id() ) return;
        if( ! array_key_exists( 'status', $order->get_changes() ) ) return;

        // Read again: $order has already forgotten what it is changing from.
        $stored = wc_get_order( $order->get_id() );
        if( ! $stored instanceof \WC_Order ) return;

        if( self::is_held( $stored ) ) {

            if( ! self::may_leave( $order->get_status() ) ) self::keep( $order, $stored );

        } elseif( self::is_held( $order ) ) {

            // Restored from the trash, it still knows where it was going.
            if( $stored->get_status() === 'trash' && (string) $order->get_meta( self::HEADED_FOR ) !== '' ) return;

            $order->update_meta_data( self::HEADED_FOR, $stored->get_status() );
            $order->update_meta_data( self::WAS_IN, $stored->get_status() );

        } else {

            // It has moved on since it was approved.
            $order->delete_meta_data( self::WAS_IN );

            if( self::is_placed( $order ) && ! response::is_deciding() && response::is_due( $stored ) ) self::divert( $order, $stored );

        }

    }

    /**
     * Note that a page of the shop is about to be printed.
     *
     * The work of a request is done by then: checkouts and returns from a bank
     * have moved the order and written its notes, which staff read and which
     * have to name the real status.
     *
     * @since   3.2.0
     *
     * @param   string  $template
     * @param   bool    $on
     * @return  string
     */
    public static function page_starts( $template, $on = true ) {

        // Not the order received page: some gateways finish the payment while
        // it is printed, and it does not name the status.
        self::$on_a_page = $on && ! ( function_exists( 'is_order_received_page' ) && is_order_received_page() );

        return $template;

    }

    /**
     * Whether an order is to be reserved, and this gateway can only charge.
     *
     * It is then held before payment instead, as it is at checkout. The gateway
     * can be another one than at checkout: the customer's first card was
     * declined, and they chose something else.
     *
     * Not while MightyShield is off or only observing. It stops no payment then.
     *
     * @since   3.2.0
     *
     * @param   mixed       $order
     * @param   string      $gateway
     * @param   array|null  $sent       See ai_capture::force_auth_only().
     * @return  bool
     */
    public static function cannot_reserve( $order, $gateway, $sent = null ) {

        if( ! self::stops_payments() ) return false;

        // Read again: the gateway may have loaded its copy before the rating.
        $order = $order instanceof \WC_Order ? wc_get_order( $order->get_id() ) : null;

        return $order instanceof \WC_Order && ai_capture::to_reserve( $order ) && ! ai_capture::force_auth_only( $order, $gateway, $sent );

    }

    /**
     * Deal with what earlier tries left behind, before a customer pays again.
     *
     * @since   3.2.0
     *
     * @param   mixed       $order
     * @param   string      $gateway
     * @param   array|null  $sent       See ai_capture::force_auth_only().
     * @return  bool    Whether the order has to be held before payment instead.
     */
    private static function must_stop( $order, $gateway, $sent = null ) {

        // Read again: the gateway may have loaded its copy before the rating.
        $order = $order instanceof \WC_Order ? wc_get_order( $order->get_id() ) : null;

        if( ! $order instanceof \WC_Order || self::is_placed( $order ) ) return false;

        if( ! ai_capture::to_reserve( $order ) ) {
            self::before_charge( $order, $gateway, $sent );
            return false;
        }

        // One that was made to charge must not be picked up again, or finished
        // in another tab.
        return ! ( ai_capture::force_auth_only( $order, $gateway, $sent ) && ai_capture::close_unfinished( $order, $gateway ) ) && self::stops_payments();

    }

    /**
     * Deal with what earlier tries left behind, before an order is charged.
     *
     * @since   3.2.0
     *
     * @param   \WC_Order   $order
     * @param   string      $gateway
     * @param   array|null  $sent       See ai_capture::force_auth_only().
     */
    public static function before_charge( $order, $gateway, $sent = null ) {

        ai_capture::release_leftovers( $order, $gateway, $sent );

        // A bank prompt from an earlier try could still be answered, and the
        // customer would pay twice.
        if( (string) $order->get_meta( '_mshield_hold' ) === 'paid' && response::is_due( $order ) ) {
            ai_capture::close_before_charge( $order, $gateway, $sent );
        }

    }

    /**
     * Whether MightyShield is to act on orders at all.
     *
     * @since   3.2.0
     *
     * @return  bool
     */
    private static function stops_payments() {

        return settings::get( 'mshield_enabled' ) === 'yes' && response::is_enforcing();

    }

    /**
     * A checkout is about to pay for an order. Perhaps not for the first time.
     *
     * @since   3.2.0
     *
     * @param   int|\WC_Order   $id     The order itself on the block checkout.
     * @param   array           $posted
     * @param   \WC_Order|null  $order
     */
    public static function another_try( $id, $posted = [], $order = null ) {

        ai_capture::remember( $order ?? $id );

    }

    /**
     * The classic checkout is about to pay for an order, and it has been rated.
     *
     * The other ways to pay have a hook of their own as the payment starts.
     *
     * @since   3.2.0
     *
     * @param   int     $id
     */
    public static function pay_classic( $id ) {

        $order = wc_get_order( $id );

        // Held, or reserved: the rating has seen to those.
        if( ! $order instanceof \WC_Order || self::is_placed( $order ) || ai_capture::to_reserve( $order ) ) return;

        self::before_charge( $order, (string) $order->get_payment_method() );

    }

    /**
     * A customer pays from WooCommerce's pay page.
     *
     * @since   3.2.0
     *
     * @param   \WC_Order   $order
     */
    public static function pay_form( $order ) {

        ai_capture::remember( $order );

        // phpcs:disable WordPress.Security.NonceVerification.Missing -- WooCommerce has checked its own nonce before this hook

        // WooCommerce refuses both of these itself, right after this.
        if( ! empty( $_POST['terms-field'] ) && empty( $_POST['terms'] ) ) return;

        $gateway = isset( $_POST['payment_method'] ) && is_string( $_POST['payment_method'] ) ? wc_clean( wp_unslash( $_POST['payment_method'] ) ) : '';

        // phpcs:enable

        // Switched on is enough. Which methods are offered depends on the
        // address, and WooCommerce changes that to the order's after this.
        $method = WC()->payment_gateways()->payment_gateways()[ $gateway ] ?? null;

        if( ! $method || $method->enabled !== 'yes' ) return;

        if( self::must_stop( $order, $gateway ) ) response::detain_classic( $order );

    }

    /**
     * A customer pays through the block checkout, for a new order or an old one.
     *
     * @since   3.2.0
     *
     * @param   object  $context    PaymentContext.
     * @param   object  $result     PaymentResult, passed by reference.
     */
    public static function pay_block( $context, &$result ) {

        ai_capture::remember( $context->order );

        if( ! self::must_stop( $context->order, (string) $context->payment_method, (array) $context->payment_data ) ) return;

        remove_all_actions( 'woocommerce_rest_checkout_process_payment_with_context' );
        response::store_api_payment_result( $context, $result );

    }

    /**
     * A customer pays through Payment Plugins for Stripe, which has a pay route
     * of its own and has taken the money before WooCommerce hears about it.
     *
     * @since   3.2.0
     *
     * @param   mixed       $result     Null, for the plugin to go on and pay.
     * @param   \WC_Order   $order
     * @param   object      $gateway
     * @return  mixed
     */
    public static function pay_stripe_cc( $result, $order, $gateway ) {

        if( $result !== null || ! $order instanceof \WC_Order ) return $result;

        ai_capture::remember( $order );

        // Staff taking the payment for a customer. Reserved or held, it would
        // read to them as paid.
        $stored = wc_get_order( $order->get_id() );
        if( $stored instanceof \WC_Order && ai_capture::to_reserve( $stored )
            && self::stops_payments() && current_user_can( 'edit_shop_orders' ) && (int) $stored->get_customer_id() !== get_current_user_id() ) {
            return new \WP_Error( 'mshield_needs_decision', __( 'MightyShield is waiting for a decision on this order, so no payment was taken. Mark the order as clean first, then take the payment.', 'mighty-shield' ) );
        }

        // Its other gateways can pay through the session of the universal one.
        $id   = (string) $gateway->id;
        $sent = ! empty( $gateway->has_parent_gateway ) ? [ 'wc_stripe_checkout_session_id' => (string) $order->get_meta( ai_capture::SESSION ) ] : null;

        if( self::must_stop( $order, $id, $sent ) ) return [ 'result' => 'success', 'redirect' => response::detain_here( $order ) ];

        return $result;

    }

    /**
     * Payment Plugins for Stripe is about to refuse a payment for a held order,
     * and to say what its status is.
     *
     * @since   3.2.0
     *
     * @param   bool        $can
     * @param   \WC_Order   $order
     * @return  bool
     */
    public static function pay_refused( $can, $order ) {

        // Nothing else happens in this request, so no note can pick it up.
        if( ! $can && self::is_held( $order ) ) self::$on_a_page = true;

        return $can;

    }

    /**
     * Whether an order has got far enough for there to be something to hold.
     *
     * @since   3.2.0
     *
     * @param   \WC_Order   $order
     * @return  bool
     */
    public static function is_placed( $order ) {

        return ! \in_array( $order->get_status(), self::NOT_PLACED, true );

    }

    /**
     * Send an order that is due to be held to Needs Review, instead of where
     * the gateway was sending it.
     *
     * Whenever that turns out to be: in the checkout request, in a webhook, or
     * on the way back from a 3-D Secure challenge.
     *
     * @since   3.2.0
     *
     * @param   \WC_Order   $order      With the change on it, unsaved.
     * @param   \WC_Order   $stored     As it is in the database.
     */
    private static function divert( $order, $stored ) {

        $change = self::transition( $order );

        // Held before payment, so nobody has paid whatever this says, unless
        // a payment is what is being recorded.
        $unpaid = response::is_detained( $stored ) && ! isset( self::$paying[ $order->get_id() ] );

        $order->update_meta_data( self::HEADED_FOR, $unpaid ? 'pending' : $order->get_status() );
        $order->update_meta_data( self::WAS_IN, $stored->get_status() );
        $order->set_status( self::STATUS, (string) ( $change['note'] ?? '' ), ! empty( $change['manual'] ) );
        $order->set_date_completed( $stored->get_date_completed() );

        // WooCommerce dates any order moved to Processing as paid. Without a
        // transaction that is an invoice nobody has paid. Payment Plugins for
        // Stripe moves reserved cards there too, and calls payment_complete()
        // for the ones it has charged.
        $paying  = isset( self::$paying[ $order->get_id() ] );
        $guessed = ! $paying && ( (string) $order->get_transaction_id() === ''
            || strpos( (string) $order->get_payment_method(), 'stripe_' ) === 0
            || (string) $stored->get_meta( '_mshield_hold' ) === 'authorized' );

        if( $unpaid || $guessed ) $order->set_date_paid( $stored->get_date_paid() );

    }

    /**
     * Hold an order that has already been placed.
     *
     * For a verdict that arrives after the order has moved: the card check and
     * the background review both do. One that has not been placed yet is held
     * by before_save() when it is, because an order that leaves Pending any
     * earlier can no longer be paid for.
     *
     * @since   3.2.0
     *
     * @param   int     $order_id
     */
    public static function if_placed( $order_id ) {

        // Read again: the gateway's copy can be older than its own payment.
        $order = wc_get_order( $order_id );

        if( ! $order instanceof \WC_Order || ! self::is_placed( $order ) || self::is_held( $order ) ) return;

        // A person has decided, or is deciding right now: taking the money can
        // bring the card's verdict back in the middle of an approval.
        if( response::is_deciding() || ! response::is_due( $order ) ) return;

        $order->update_status( self::STATUS, __( 'MightyShield: held for review.', 'mighty-shield' ) );

    }

    /**
     * Tell the Stripe plugin that a held order is On hold.
     *
     * It asks that to learn whether it has already dealt with a payment. Told
     * no, it took a second payment when a customer resubmitted the same cart,
     * and never recorded a bank debit that cleared days later. Only Stripe's
     * own files get this answer: to everyone else On hold means what it says.
     *
     * @since   3.2.0
     *
     * @param   bool            $has
     * @param   \WC_Order       $order
     * @param   string|array    $asked
     * @return  bool
     */
    public static function on_hold_to_stripe( $has, $order, $asked ) {

        if( $has || ! defined( 'WC_STRIPE_PLUGIN_PATH' ) || ! self::is_held( $order ) || ! \in_array( 'on-hold', (array) $asked, true ) ) return $has;

        // phpcs:ignore WordPress.PHP.DevelopmentFunctions.error_log_debug_backtrace -- who is asking is the whole question
        foreach( debug_backtrace( DEBUG_BACKTRACE_IGNORE_ARGS, 10 ) as $frame ) {
            if( ( $frame['function'] ?? '' ) !== 'has_status' ) continue;
            return strpos( wp_normalize_path( $frame['file'] ?? '' ), trailingslashit( wp_normalize_path( WC_STRIPE_PLUGIN_PATH ) ) ) === 0;
        }

        return $has;

    }

    /**
     * Whether a held order may move to this status now.
     *
     * @since   3.2.0
     *
     * @param   string  $to
     * @return  bool
     */
    public static function may_leave( $to ) {

        if( \in_array( $to, self::EXITS, true ) ) return true;

        // Approve is moving it. Never to Failed, though: that is Stripe giving
        // up on a capture, and the order still needs somebody to look at it.
        return response::is_deciding() && $to !== 'failed';

    }

    /**
     * Put the status back before the change is ever written.
     *
     * WooCommerce runs a status's hooks after the save, and those hooks are
     * what charge a reserved card and email the customer. Changed back here,
     * the order was never in the other status and none of them run.
     *
     * @since   3.2.0
     *
     * @param   \WC_Order   $order      With the change on it, unsaved.
     * @param   \WC_Order   $stored     As it is in the database.
     */
    private static function keep( $order, $stored ) {

        $to     = $order->get_status();
        $change = self::transition( $order );
        $note   = trim( (string) ( $change['note'] ?? '' ) );
        $paying = isset( self::$paying[ $order->get_id() ] );

        $order->set_status( self::STATUS );
        self::transition( $order, true );
        self::undo_dates( $order, $stored );

        // A gateway reporting a dispute or a payment has something to say, and
        // the order is the only place it says it.
        if( $note !== '' && empty( $change['manual'] ) ) {
            $order->add_order_note( $note );
            return;
        }

        if( $paying ) return;

        $order->add_order_note( sprintf(
            /* translators: 1: order status, e.g. Processing. 2: link to the review page. */
            __( 'MightyShield: not moved to %1$s, because this order is held for review. Approve or deny it here: %2$s', 'mighty-shield' ),
            wc_get_order_status_name( $to ),
            \MightyShield\Admin\fraud_review::order_url( $order )
        ), 0, ! empty( $change['manual'] ) );

    }

    /**
     * Take back a paid or completed date that only the status change set.
     *
     * WooCommerce stamps them as the status is set. A payment that is really
     * being recorded keeps its date.
     *
     * @since   3.2.0
     *
     * @param   \WC_Order   $order
     * @param   \WC_Order   $stored
     */
    private static function undo_dates( $order, $stored ) {

        $order->set_date_completed( $stored->get_date_completed() );

        if( ! isset( self::$paying[ $order->get_id() ] ) ) $order->set_date_paid( $stored->get_date_paid() );

    }

    /**
     * Read the status change an order is carrying, or drop it.
     *
     * WooCommerce has no method for either. Without dropping it, an order put
     * back to Needs Review logs a change from Needs Review to Needs Review.
     *
     * @since   3.2.0
     *
     * @param   \WC_Order   $order
     * @param   bool        $drop
     * @return  array
     */
    private static function transition( $order, $drop = false ) {

        $reach = \Closure::bind( function() use ( $drop ) {
            $change = $this->status_transition ?? false;
            if( $drop ) $this->status_transition = false;
            return $change;
        }, $order, \WC_Order::class );

        $change = $reach();

        return is_array( $change ) ? $change : [];

    }

    /**
     * WooCommerce has begun recording a payment.
     *
     * @since   3.2.0
     *
     * @param   int     $order_id
     */
    public static function payment_starts( $order_id ) {

        self::$paying[ (int) $order_id ] = true;

    }

    /**
     * WooCommerce has finished recording a payment.
     *
     * @since   3.2.0
     *
     * @param   int     $order_id
     */
    public static function payment_ends( $order_id ) {

        unset( self::$paying[ (int) $order_id ] );

    }

    /**
     * Where Approve will send a held order.
     *
     * @since   3.2.0
     *
     * @param   \WC_Order   $order
     * @param   bool        $captured   The money was reserved, and has just been taken.
     * @return  string      Status, without the wc- prefix.
     */
    public static function destination( $order, $captured = false ) {

        $to   = (string) $order->get_meta( self::HEADED_FOR );
        $paid = $captured || $order->get_date_paid() || self::is_free( $order );

        // A status that no longer exists, because the plugin that added it has
        // gone, or an order created in Needs Review that never had another.
        if( ! isset( wc_get_order_statuses()[ 'wc-' . $to ] ) || $to === self::STATUS ) $to = 'pending';

        // It was waiting for money that has arrived since.
        if( $paid && \in_array( $to, [ 'pending', 'on-hold', 'failed', 'checkout-draft' ], true ) ) {
            $to = apply_filters( 'woocommerce_payment_complete_order_status', $order->needs_processing() ? 'processing' : 'completed', $order->get_id(), $order );
        }

        // Unpaid and headed for one of these means the customer still has to
        // pay, and only Pending lets them.
        return \in_array( $to, [ 'failed', 'checkout-draft' ], true ) ? 'pending' : $to;

    }

    /**
     * Whether there is nothing to pay on a held order.
     *
     * Not the total alone: a free trial costs nothing today, and WooCommerce
     * Subscriptions still asks for a card. WooCommerce only answers for an
     * order that is Pending, so a copy is asked.
     *
     * @since   3.2.0
     *
     * @param   \WC_Order   $order
     * @return  bool
     */
    public static function is_free( $order ) {

        // Nothing on it yet is not free: somebody is still building it.
        if( (float) $order->get_total() > 0 || ! $order->get_items( [ 'line_item', 'fee', 'shipping' ] ) ) return false;

        $copy = clone $order;
        $copy->set_status( 'pending' );

        return ! $copy->needs_payment();

    }

    /**
     * Whether an order was in this status before it was held.
     *
     * @since   3.2.0
     *
     * @param   \WC_Order   $order
     * @param   string      $status
     * @return  bool
     */
    public static function was_in( $order, $status ) {

        return (string) $order->get_meta( self::WAS_IN ) === $status;

    }

    /**
     * Count Needs Review as unpaid while an approval moves an order out of it.
     *
     * WooCommerce announces a payment only when an order goes from an unpaid
     * status to a paid one, and WooCommerce Subscriptions starts and renews
     * subscriptions on the same test. An order that went by way of Needs Review
     * failed it, so the customer paid and the subscription never began.
     *
     * Only where the status it was held from would have counted, so nothing is
     * announced twice. Never while it is still held: that would let a customer
     * pay for it.
     *
     * @since   3.2.0
     *
     * @param   string[]        $statuses
     * @param   \WC_Order|null  $order      In the status it has just moved to.
     * @return  string[]
     */
    public static function was_unpaid( $statuses, $order = null ) {

        if( ! response::is_deciding() || ! $order instanceof \WC_Order || self::is_held( $order ) ) return $statuses;

        if( \in_array( (string) $order->get_meta( self::WAS_IN ), (array) $statuses, true ) ) $statuses[] = self::STATUS;

        return $statuses;

    }

    /**
     * Keep what MightyShield wrote about one order off the next.
     *
     * WooCommerce Subscriptions copies an order's details to the subscription,
     * and the subscription's to every renewal. The mark that held the first
     * order went with them, and held each renewal after it had been approved.
     *
     * @since   3.2.0
     *
     * @param   array   $data   Keyed by meta key.
     * @return  array
     */
    public static function keep_off_renewals( $data ) {

        return array_filter( (array) $data, function( $key ) {
            return strpos( (string) $key, '_mshield_' ) !== 0;
        }, ARRAY_FILTER_USE_KEY );

    }

    /**
     * Keep a subscription waiting while its order is held.
     *
     * WooCommerce Subscriptions lets a customer switch a suspended subscription
     * back on unless its last order is unpaid or On hold. It does not know
     * Needs Review, so a held renewal let them do it without paying.
     *
     * @since   3.2.0
     *
     * @param   bool                $needs
     * @param   \WC_Subscription    $subscription
     * @return  bool
     */
    public static function subscription_waits( $needs, $subscription ) {

        if( $needs ) return $needs;

        return self::is_held( $subscription->get_parent() )
            || ( function_exists( 'wcs_get_last_non_early_renewal_order' ) && self::is_held( wcs_get_last_non_early_renewal_order( $subscription ) ) );

    }

    /**
     * Say On hold in what the block checkout tells the shopper's browser.
     *
     * Somebody testing stolen cards reads that answer, and it would tell them
     * which ones were noticed.
     *
     * @since   3.2.0
     *
     * @param   mixed               $response
     * @param   \WP_REST_Server     $server
     * @param   \WP_REST_Request    $request
     * @return  mixed
     */
    public static function hide_from_shopper( $response, $server, $request ) {

        // WordPress does not mind how a route is capitalised, so neither can this.
        if( ! $response instanceof \WP_REST_Response || stripos( $request->get_route(), '/wc/store/' ) !== 0 ) return $response;

        $data = $response->get_data();

        if( \is_array( $data ) && ( $data['status'] ?? '' ) === self::STATUS ) {
            $data['status'] = 'on-hold';
            $response->set_data( $data );
        }

        return $response;

    }

    /**
     * Let a held order go, and send it where it was headed.
     *
     * Moves no money. Call between response::deciding( true ) and ( false ).
     *
     * @since   3.2.0
     *
     * @param   \WC_Order   $order
     * @param   bool        $captured   The money was reserved, and has just been taken.
     * @return  string      The status it went to.
     */
    public static function release( $order, $captured = false ) {

        $to = self::destination( $order, $captured );

        // The marks that asked for the hold are spent. A later refund can wipe
        // the reviewer's verdict, and with these still set the order would be
        // held all over again.
        $detained = response::is_detained( $order );

        if( $detained ) $order->update_meta_data( '_mshield_detained', 'released' );

        if( $detained && ! $order->get_date_paid() ) {
            // Nobody has paid, so whatever else marked it said nothing about
            // the card. hold_paid() asks for a new decision when that comes.
            $order->delete_meta_data( '_mshield_hold' );
            ai_capture::note_leftovers( $order );
        } elseif( $detained || (string) $order->get_meta( '_mshield_hold' ) !== '' ) {
            $order->update_meta_data( '_mshield_hold', 'released' );
        }
        $order->delete_meta_data( self::HEADED_FOR );
        review_email::forget( $order );

        // Most gateways move the order on themselves when they take the money.
        if( ! self::is_held( $order ) ) {
            $order->add_order_note( 'MightyShield: ' . __( 'Approved in review.', 'mighty-shield' ) );
            $order->save();
            return $order->get_status();
        }

        if( $to === 'pending' ) {
            response::release( $order );
        } else {
            $order->update_status( $to, __( 'MightyShield: approved in review.', 'mighty-shield' ) );
        }

        return $to;

    }

    /**
     * Begin moving the orders an earlier version held On hold.
     *
     * @since   3.2.0
     */
    public static function start_moving() {

        if( ! function_exists( 'as_schedule_single_action' ) ) return;

        $state = (string) get_option( self::MOVE, '' );

        // Switched off a while ago, so this is a plugin that is back on.
        if( strpos( $state, 'off:' ) === 0 && (int) substr( $state, 4 ) < time() - 5 * MINUTE_IN_SECONDS ) {
            delete_option( self::MOVE );
            $state = '';
        }

        if( $state !== '' ) return;

        // Only one of two requests arriving together gets to add it.
        if( add_option( self::MOVE, 'running', '', true ) ) self::keep_moving();

    }

    /**
     * Make sure there is a job for the orders still to be moved. Once a day as
     * well, for a job that died.
     *
     * @since   3.2.0
     */
    public static function keep_moving() {

        if( get_option( self::MOVE ) !== 'running' || ! function_exists( 'as_schedule_single_action' ) ) return;

        if( ! as_next_scheduled_action( self::MOVE_HOOK ) ) {
            as_schedule_single_action( time(), self::MOVE_HOOK, [], 'mighty-shield' );
        }

    }

    /**
     * Move one batch, and ask for another if that was not all of them.
     *
     * An order that has moved no longer matches, so stopping anywhere and
     * starting again moves nothing twice.
     *
     * @since   3.2.0
     */
    public static function move_old() {

        $moved = 0;

        foreach( self::marked_on_hold() as $id ) {

            if( $moved >= self::BATCH ) {
                as_schedule_single_action( time(), self::MOVE_HOOK, [], 'mighty-shield' );
                return;
            }

            if( self::is_switched_off() ) return;

            $order = wc_get_order( $id );
            if( ! $order instanceof \WC_Order || ! self::is_old_hold( $order ) ) continue;

            // One put back by put_back() still knows where it was going, or
            // never did.
            if( (string) $order->get_meta( self::PUT_BACK ) === '' ) {
                // Held before payment: nobody has been asked for the money yet.
                // Cash on delivery is packed first and paid at the door, so it
                // never waits On hold for money. Unless there is something to
                // download: WooCommerce keeps that back until it is paid for.
                $to = $order->get_payment_method() === 'cod' && ! $order->has_downloadable_item() ? 'processing' : 'on-hold';
                $order->update_meta_data( self::HEADED_FOR, response::is_detained( $order ) ? 'pending' : $to );
                $order->update_meta_data( self::WAS_IN, 'on-hold' );
            }

            $order->delete_meta_data( self::PUT_BACK );

            if( self::rename( $order, self::STATUS, __( 'MightyShield: moved from On hold to Needs Review, which is where held orders are kept now. It is still waiting for a decision.', 'mighty-shield' ) ) ) $moved++;

        }

        if( self::is_switched_off() ) return;

        update_option( self::MOVE, 'done', true );
        delete_transient( 'mshield_ai_pending_count' );

    }

    /**
     * Whether the plugin has been switched off, possibly since this request
     * began: a batch can be halfway through when somebody deactivates it.
     *
     * @since   3.2.0
     *
     * @return  bool
     */
    private static function is_switched_off() {

        global $wpdb;

        // phpcs:ignore WordPress.DB.DirectDatabaseQuery -- the cached copy is this request's own
        $state = (string) $wpdb->get_var( $wpdb->prepare( "SELECT option_value FROM {$wpdb->options} WHERE option_name = %s", self::MOVE ) );

        return strpos( $state, 'off:' ) === 0;

    }

    /**
     * On hold orders that carry a mark of MightyShield's.
     *
     * One question per query: see fraud_review::pending_ids() for what asking
     * them together did.
     *
     * @since   3.2.0
     *
     * @return  int[]
     */
    private static function marked_on_hold() {

        $ids = [];

        foreach( [
            [ 'meta_key' => '_mshield_detained', 'meta_value' => 'yes' ],
            [ 'meta_key' => '_mshield_hold', 'meta_value' => 'paid' ],
            [ 'meta_key' => '_mshield_hold', 'meta_value' => 'authorized' ],
            [ 'meta_key' => self::PUT_BACK, 'meta_compare' => 'EXISTS' ],
        ] as $clause ) {
            $ids = array_merge( $ids, (array) wc_get_orders( [
                'status'     => 'on-hold',
                'limit'      => -1,
                'return'     => 'ids',
            ] + $clause ) );
        }

        return array_unique( array_map( 'intval', $ids ) );

    }

    /**
     * Whether an On hold order is one an earlier version was still holding.
     *
     * A verdict on its own is not a decision: until Approve or Block moved it,
     * the order stayed in the queue with its money taken or reserved.
     *
     * @since   3.2.0
     *
     * @param   \WC_Order   $order
     * @return  bool
     */
    private static function is_old_hold( $order ) {

        if( $order->get_status() !== 'on-hold' ) return false;

        // Put back by put_back(), unless somebody has reviewed it since: an
        // older version can be running in between.
        $put_back = (string) $order->get_meta( self::PUT_BACK );
        if( $put_back !== '' ) return $put_back === self::last_reviewed( $order );

        if( ! response::is_marked( $order ) ) return false;

        // Approving a reserved payment took the money and left the mark, so
        // this one was approved, and put On hold since for some other reason.
        return ! ( (string) $order->get_meta( '_mshield_review' ) !== '' && $order->get_date_paid()
            && (string) $order->get_meta( '_mshield_hold' ) === 'authorized' );

    }

    /**
     * Put every held order back On hold, because the plugin is going away.
     *
     * WooCommerce leaves an order out of its lists when nothing registers its
     * status, so a paid order waiting for review would vanish. All of them,
     * now: nothing of this plugin's runs after this request. Activating it
     * again moves the undecided ones back.
     *
     * Straight to the database, unlike everything else here. Saving an order
     * takes WooCommerce about 60 milliseconds, so an attack that left two
     * thousand held would take two minutes, and a host that gave up halfway
     * would lose the rest from sight.
     *
     * @since   3.2.0
     */
    public static function put_back() {

        global $wpdb;

        if( function_exists( 'as_unschedule_all_actions' ) ) as_unschedule_all_actions( self::MOVE_HOOK );

        // Not deleted: this plugin is still running for everybody else until
        // the request ends, and the next page load would start moving them back.
        update_option( self::MOVE, 'off:' . time(), true );

        // Whichever of the two WooCommerce keeps its orders in, and both when
        // it is keeping them in step.
        $stores = [ [ $wpdb->posts, 'ID', 'post_status', 'post_type', $wpdb->postmeta, 'post_id' ] ];
        $orders = $wpdb->prefix . 'wc_orders';

        // phpcs:disable WordPress.DB.DirectDatabaseQuery, WordPress.DB.PreparedSQL.InterpolatedNotPrepared, WordPress.DB.PreparedSQLPlaceholders.UnfinishedPrepare -- table and column names from the lists above, see the docblock for why
        if( $wpdb->get_var( $wpdb->prepare( 'SHOW TABLES LIKE %s', $wpdb->esc_like( $orders ) ) ) === $orders ) {
            $stores[] = [ $orders, 'id', 'status', 'type', $orders . '_meta', 'order_id' ];
        }

        // Asked of the tables: WooCommerce itself may not be running here.
        $ids = [];

        foreach( $stores as list( $table, $id, $status, $type ) ) {
            $ids = array_merge( $ids, $wpdb->get_col( $wpdb->prepare( "SELECT {$id} FROM {$table} WHERE {$status} = %s AND {$type} = 'shop_order'", 'wc-' . self::STATUS ) ) );
        }

        $ids = array_unique( array_map( 'intval', $ids ) );
        if( empty( $ids ) ) return;

        self::note_put_back( $ids );

        foreach( $stores as list( $table, $id, $status, $type, $meta, $owner ) ) {

            // The marks that bring them back go on first. If this stops
            // anywhere, an order is either still held or properly put back.
            $wpdb->query( $wpdb->prepare(
                "DELETE m FROM {$meta} m JOIN {$table} o ON o.{$id} = m.{$owner} WHERE o.{$status} = %s AND o.{$type} = 'shop_order' AND m.meta_key = %s",
                'wc-' . self::STATUS, self::PUT_BACK
            ) );

            // The same words as last_reviewed().
            $wpdb->query( $wpdb->prepare(
                "INSERT INTO {$meta} ( {$owner}, meta_key, meta_value )
                 SELECT o.{$id}, %s, CONCAT( 'reviewed:', COALESCE( MAX( v.meta_value ), '' ), ':', COALESCE( MAX( w.meta_value ), '' ) )
                   FROM {$table} o
              LEFT JOIN {$meta} v ON v.{$owner} = o.{$id} AND v.meta_key = '_mshield_review'
              LEFT JOIN {$meta} w ON w.{$owner} = o.{$id} AND w.meta_key = '_mshield_review_at'
                  WHERE o.{$status} = %s AND o.{$type} = 'shop_order'
               GROUP BY o.{$id}",
                self::PUT_BACK, 'wc-' . self::STATUS
            ) );

            $wpdb->query( $wpdb->prepare(
                "UPDATE {$table} SET {$status} = 'wc-on-hold' WHERE {$status} = %s AND {$type} = 'shop_order'",
                'wc-' . self::STATUS
            ) );

        }

        // WooCommerce Analytics keeps a status of its own.
        $stats = $wpdb->prefix . 'wc_order_stats';

        if( $wpdb->get_var( $wpdb->prepare( 'SHOW TABLES LIKE %s', $wpdb->esc_like( $stats ) ) ) === $stats ) {
            $wpdb->query( $wpdb->prepare( "UPDATE {$stats} SET status = 'wc-on-hold' WHERE status = %s", 'wc-' . self::STATUS ) );
        }
        // phpcs:enable

        // Orders and their counts are cached in more places than can be named
        // from here, and a stale copy would still say Needs Review.
        wp_cache_flush();
        delete_transient( 'mshield_ai_pending_count' );

    }

    /**
     * Leave a private note on orders that are being put back On hold.
     *
     * @since   3.2.0
     *
     * @param   int[]   $ids
     */
    private static function note_put_back( $ids ) {

        global $wpdb;

        $note = __( 'MightyShield: put back On hold, because MightyShield was deactivated. This order was still waiting for a decision, so check it before you ship it.', 'mighty-shield' );

        foreach( array_chunk( $ids, 500 ) as $some ) {

            $rows = [];

            foreach( $some as $id ) {
                $rows[] = $wpdb->prepare( "( %d, 'WooCommerce', %s, %s, %s, '1', 'WooCommerce', 'order_note' )", $id, current_time( 'mysql' ), current_time( 'mysql', true ), $note );
            }

            // phpcs:ignore WordPress.DB.DirectDatabaseQuery, WordPress.DB.PreparedSQL.NotPrepared -- every row prepared above
            $wpdb->query( "INSERT INTO {$wpdb->comments} ( comment_post_ID, comment_author, comment_date, comment_date_gmt, comment_content, comment_approved, comment_agent, comment_type ) VALUES " . implode( ', ', $rows ) );

        }

    }

    /**
     * When an order was last reviewed, in a form that is never empty.
     *
     * @since   3.2.0
     *
     * @param   \WC_Order   $order
     * @return  string
     */
    private static function last_reviewed( $order ) {

        return 'reviewed:' . $order->get_meta( '_mshield_review' ) . ':' . $order->get_meta( '_mshield_review_at' );

    }

    /**
     * Give a held order a different status without anything hearing about it.
     *
     * The order was held before and is held after, so there is nobody to email
     * and no stock to move. WooCommerce does all of that for a status change
     * it knows about, and this is one it is not told of.
     *
     * @since   3.2.0
     *
     * @param   \WC_Order   $order
     * @param   string      $to
     * @param   string      $note
     * @return  bool        Whether it was saved.
     */
    private static function rename( $order, $to, $note ) {

        self::$renaming = true;

        // One order that cannot be saved must not strand the rest.
        try {
            $order->set_status( $to );
            self::transition( $order, true );
            $order->save();
            $order->add_order_note( $note );
        } catch( \Throwable $e ) {
            wc_get_logger()->error( 'Order #' . $order->get_id() . ' could not be moved to ' . $to . ': ' . $e->getMessage(), [ 'source' => 'mighty-shield' ] );
        } finally {
            self::$renaming = false;
        }

        // WooCommerce logs a failed save rather than throwing it.
        $saved = wc_get_order( $order->get_id() );

        return $saved instanceof \WC_Order && $saved->get_status() === $to;

    }

}
