<?php
/**
 * What staff are emailed about an order MightyShield is holding.
 *
 * WooCommerce's "New order" email means "ship this" to the stores that print
 * it and pack from it. An order held for suspected fraud must not say that, so
 * staff are asked to review it instead.
 *
 * Loaded whether or not protection is switched on: orders that were held stay
 * held after the switch is turned off.
 *
 * @package MightyShield
 * @since   3.2.0
 */
namespace MightyShield\Includes;

defined( 'ABSPATH' ) || exit;

class review_email {

    /**
     * The email's key in WooCommerce's list, and in its settings URL.
     *
     * @since   3.2.0
     */
    private const EMAIL = 'MShield_Email_Review_Order';

    /**
     * Order meta recording that the review email went out.
     *
     * @since   3.2.0
     */
    private const SENT = '_mshield_review_email_sent';

    /**
     * Order meta recording that the note with the review link was added.
     *
     * @since   3.2.0
     */
    private const NOTED = '_mshield_review_noted';

    /**
     * The job that sends a New order email nothing else got round to sending.
     *
     * While it is scheduled, that order's email is waiting; there is no other
     * record of it.
     *
     * @since   3.2.0
     */
    const HOOK = 'mshield_send_new_order';

    /**
     * Longest a New order email waits for a check, in seconds.
     *
     * @since   3.2.0
     */
    private const LONGEST_WAIT = 600;

    /**
     * Counts this hour's review emails.
     *
     * @since   3.2.0
     */
    private const COUNT_KEY = 'mshield_review_email_count';

    /**
     * Orders whose New order email is waiting for this request to finish.
     *
     * @since   3.2.0
     */
    private static $waiting = [];

    /**
     * Set while a New order email that has waited is being sent.
     *
     * @since   3.2.0
     */
    private static $sending = false;

    /**
     * Where an order is while its customer is still checking out.
     *
     * @since   3.2.0
     */
    const FROM_CHECKOUT = [ 'pending', 'failed' ];

    /**
     * WooCommerce's emails for a held order that moves on, by the status it
     * moves to. The same ones an order that was never held would have sent.
     *
     * @since   3.2.0
     */
    private const ON_THE_WAY_OUT = [
        'processing' => [ 'WC_Email_New_Order', 'WC_Email_Customer_Processing_Order' ],
        'completed'  => [ 'WC_Email_New_Order' ],
        'on-hold'    => [ 'WC_Email_New_Order', 'WC_Email_Customer_On_Hold_Order' ],
        'cancelled'  => [ 'WC_Email_Cancelled_Order', 'WC_Email_Customer_Cancelled_Order' ],
    ];

    /**
     * Register the hooks.
     *
     * @since   3.2.0
     */
    public static function register() {

        add_filter( 'woocommerce_email_classes', [ __CLASS__, 'add_email' ] );

        // Late, so everything else that reacts to the hold has finished with
        // the order before it is described to somebody.
        add_action( 'woocommerce_order_status_' . hold::STATUS, [ __CLASS__, 'request' ], 9999 );

        add_filter( 'woocommerce_email_enabled_new_order', [ __CLASS__, 'allow_new_order' ], 9999, 2 );
        add_filter( 'woocommerce_email_actions', [ __CLASS__, 'add_actions' ] );
        foreach( array_keys( self::ON_THE_WAY_OUT ) as $to ) {
            add_action( 'woocommerce_order_status_' . hold::STATUS . '_to_' . $to . '_notification', [ __CLASS__, 'announce' ] );
        }
        add_filter( 'woocommerce_email_enabled_customer_completed_order', [ __CLASS__, 'allow_completed' ], 9999, 2 );
        add_action( 'shutdown', [ __CLASS__, 'end_of_request' ], 0 );
        add_action( self::HOOK, [ __CLASS__, 'send_waiting' ] );

    }

    /**
     * Add the review email to WooCommerce's list, which is what gives it an
     * on/off switch, recipients and a subject under Settings > Emails.
     *
     * @since   3.2.0
     *
     * @param   array   $emails
     * @return  array
     */
    public static function add_email( $emails ) {

        // Here and not in the main load(): WC_Email does not exist until
        // WooCommerce builds its mailer.
        require_once MSHIELD_PATH . 'includes/emails/class-email-review-order.php';

        require_once MSHIELD_PATH . 'includes/emails/class-email-order-received.php';

        $emails[ self::EMAIL ]                  = new email_review_order();
        $emails['MShield_Email_Order_Received'] = new email_order_received();

        return $emails;

    }

    /**
     * Ask staff to review an order, once.
     *
     * Runs for every order that goes On hold, which includes every bank
     * transfer, so the first question is whether the hold is ours.
     *
     * @since   3.2.0
     *
     * @param   int     $order_id
     */
    public static function request( $order_id ) {

        $order = wc_get_order( $order_id );

        if( ! $order instanceof \WC_Order || ! response::is_held( $order ) ) return;

        self::add_note( $order );

        if( (string) $order->get_meta( self::SENT ) !== '' ) return;

        // An attack is a hundred held orders in ten minutes. After so many in
        // an hour staff get one email pointing at the queue, then nothing
        // more; the queue has every order either way.
        $cap    = max( 1, (int) apply_filters( 'mshield_review_emails_per_hour', 25 ) );
        $number = self::count_one();

        if( $number > $cap + 1 ) return;

        $summary = $number > $cap;

        // This runs inside a checkout or a payment webhook. A mail plugin that
        // throws must not take either of them down.
        try {
            $sent = self::send( $order, $summary );
        } catch( \Throwable $e ) {
            $sent = false;
            wc_get_logger()->error( 'Review email for order #' . $order->get_id() . ' failed: ' . $e->getMessage(), [ 'source' => 'mighty-shield' ] );
        }

        // Only on success, so an order held again later gets another try. A
        // summary is not about this order, so it does not count as one.
        if( $sent && ! $summary ) {
            $order->update_meta_data( self::SENT, gmdate( 'Y-m-d H:i:s' ) );
            $order->save_meta_data();
        }

    }

    /**
     * Start afresh on an order that has been approved, so that holding it a
     * second time asks staff a second time.
     *
     * @since   3.2.0
     *
     * @param   \WC_Order   $order  Saved by the caller.
     */
    public static function forget( $order ) {

        $order->delete_meta_data( self::SENT );
        $order->delete_meta_data( self::NOTED );

    }

    /**
     * Put the way to the review page on the order itself.
     *
     * The WooCommerce app shows private notes and nothing else a plugin can
     * add, so for somebody working from the app this is the only pointer.
     *
     * @since   3.2.0
     *
     * @param   \WC_Order   $order
     */
    private static function add_note( $order ) {

        if( (string) $order->get_meta( self::NOTED ) !== '' ) return;

        $order->add_order_note( sprintf(
            /* translators: %s: link to the review page. */
            __( 'MightyShield: do not ship this order yet. Approve or deny it here: %s', 'mighty-shield' ),
            \MightyShield\Admin\fraud_review::order_url( $order )
        ) );

        $order->update_meta_data( self::NOTED, 'yes' );
        $order->save_meta_data();

    }

    /**
     * Count one more review email, and say which of this hour's it is.
     *
     * The hour starts at the first one. Setting the transient afresh each time
     * would push its expiry along, and a slow trickle would never reset it.
     *
     * @since   3.2.0
     *
     * @return  int
     */
    private static function count_one() {

        $stored = get_transient( self::COUNT_KEY );

        if( ! is_array( $stored ) || time() - $stored['since'] >= HOUR_IN_SECONDS ) {
            $stored = [ 'since' => time(), 'count' => 0 ];
        }

        $stored['count']++;

        set_transient( self::COUNT_KEY, $stored, HOUR_IN_SECONDS );

        return $stored['count'];

    }

    /**
     * Send the review email through WooCommerce's mailer.
     *
     * @since   3.2.0
     *
     * @param   \WC_Order   $order
     * @param   bool        $summary    Point at the queue instead of this order.
     * @return  bool
     */
    private static function send( $order, $summary ) {

        $email = self::email();

        return $email && $email->trigger( $order, $summary );

    }

    /**
     * Whether staff will be asked to review an order this action holds.
     *
     * @since   3.2.0
     *
     * @param   string  $action     Action key.
     * @return  bool
     */
    public static function covers( $action ) {

        if( ! \in_array( $action, [ actions::HOLD_UNPAID, actions::HOLD_AUTHORIZED, actions::HOLD_PAID ], true ) ) return false;

        $email = self::email();

        return $email && $email->is_enabled();

    }

    /**
     * The review email, as WooCommerce has it configured.
     *
     * @since   3.2.0
     *
     * @return  email_review_order|null
     */
    private static function email() {

        $emails = WC()->mailer()->get_emails();

        return isset( $emails[ self::EMAIL ] ) ? $emails[ self::EMAIL ] : null;

    }

    /**
     * Keep the New order email back while MightyShield holds the order, or
     * while a check that could hold it is still running.
     *
     * @since   3.2.0
     *
     * @param   bool    $enabled
     * @param   mixed   $order      WC_Order, or nothing on the settings screen.
     * @return  bool
     */
    public static function allow_new_order( $enabled, $order = null ) {

        if( ! $enabled || ! $order instanceof \WC_Order ) return $enabled;

        // Read again: a gateway can carry on with a copy of the order from
        // before it was held.
        $fresh = wc_get_order( $order->get_id() );

        if( ! $fresh instanceof \WC_Order ) return $enabled;

        // Taking reserved money records the payment, which sends this email,
        // before the approval that asked for it is written down.
        if( ! response::is_deciding() && response::is_held( $fresh ) ) return false;

        return self::$sending || ! self::must_wait( $fresh );

    }

    /**
     * Whether a check is still to come that could hold this order, and the
     * email has been put off because of it.
     *
     * @since   3.2.0
     *
     * @param   \WC_Order   $order
     * @return  bool
     */
    private static function must_wait( $order ) {

        // Nothing can hold an order in Observe mode or with protection off,
        // and an email that went out already is being resent by somebody.
        if( ! response::is_enforcing() || get_option( 'mshield_enabled', 'yes' ) !== 'yes' ) return false;
        if( $order->get_new_order_email_sent() ) return false;

        // Without a scheduler there is no safety net, and a New order email
        // that never arrives is worse than one that arrives too soon.
        if( ! function_exists( 'as_schedule_single_action' ) || ! function_exists( 'as_unschedule_action' ) ) return false;

        // A background review outlasts this request, so it sends the email
        // itself when it is done: see ai_async::dequeue().
        $for_review = (string) $order->get_meta( '_mshield_ai_queued' ) !== '';

        if( ! $for_review && ! self::awaiting_card_check( $order ) ) return false;

        $id = $order->get_id();

        if( ! as_next_scheduled_action( self::HOOK, [ $id ] ) ) {
            if( ! as_schedule_single_action( time() + self::LONGEST_WAIT, self::HOOK, [ $id ], 'mighty-shield' ) ) return false;
        }

        if( ! $for_review ) self::$waiting[ $id ] = $id;

        return true;

    }

    /**
     * Whether the processor has yet to say how the card checks went.
     *
     * Stripe marks the order paid, which sends the email, and only then hands
     * over the card's address and security code results. Both happen in one
     * request, so waiting for the end of it is enough.
     *
     * @since   3.2.0
     *
     * @param   \WC_Order   $order
     * @return  bool
     */
    private static function awaiting_card_check( $order ) {

        return $order->get_meta( '_mshield_card_read' ) !== 'yes'
            && gateways::supports( 'card_signals', $order->get_payment_method() );

    }

    /**
     * Send what this request put off. The card checks have answered by now, or
     * are not going to in this request.
     *
     * @since   3.2.0
     */
    public static function end_of_request() {

        $waiting       = self::$waiting;
        self::$waiting = [];

        foreach( $waiting as $id ) self::stop_waiting( $id );

    }

    /**
     * The check is over: send the New order email, if one was waiting for it.
     *
     * @since   3.2.0
     *
     * @param   int     $order_id
     */
    public static function stop_waiting( $order_id ) {

        if( ! function_exists( 'as_unschedule_action' ) ) return;

        // Nothing to unschedule means nothing waited, or the job sent it.
        if( as_unschedule_action( self::HOOK, [ (int) $order_id ], 'mighty-shield' ) ) self::send_waiting( (int) $order_id );

    }

    /**
     * Send a New order email that waited, unless the order was held meanwhile.
     *
     * @since   3.2.0
     *
     * @param   int     $order_id
     */
    public static function send_waiting( $order_id ) {

        self::$sending = true;
        self::trigger( 'WC_Email_New_Order', $order_id );
        self::$sending = false;

    }

    /**
     * Have WooCommerce treat going into and out of Needs Review as something
     * to email about, in the background if that is how the store does it.
     *
     * @since   3.2.0
     *
     * @param   array   $actions
     * @return  array
     */
    public static function add_actions( $actions ) {

        foreach( array_keys( self::ON_THE_WAY_OUT ) as $to ) {
            $actions[] = 'woocommerce_order_status_' . hold::STATUS . '_to_' . $to;
        }

        foreach( self::FROM_CHECKOUT as $from ) {
            $actions[] = 'woocommerce_order_status_' . $from . '_to_' . hold::STATUS;
        }

        return $actions;

    }

    /**
     * Send WooCommerce's own emails for an order that has left Needs Review.
     *
     * @since   3.2.0
     *
     * @param   int     $order_id
     */
    public static function announce( $order_id ) {

        $order = wc_get_order( $order_id );
        if( ! $order instanceof \WC_Order ) return;

        $to   = substr( current_action(), \strlen( 'woocommerce_order_status_' . hold::STATUS . '_to_' ), -\strlen( '_notification' ) );
        $back = hold::was_in( $order, $to );

        // The bank transfer details are added by the gateway, which is not
        // loaded when an order is approved.
        WC()->payment_gateways();

        foreach( self::ON_THE_WAY_OUT[ $to ] ?? [] as $email ) {

            if( $email === 'WC_Email_New_Order' ) {

                // Sent even if one went out before the hold: staff have been
                // told to stop since. Not for a completed order, though, which
                // had already shipped.
                if( $to === 'completed' ) self::send_waiting( $order_id ); else self::send_new_order( $order_id );

            } elseif( ! $back ) {

                self::trigger( $email, $order_id );

            }

        }

    }

    /**
     * Keep the customer's Completed email back when an order returns to
     * Completed from a review, because they had it the first time.
     *
     * WooCommerce sends that one for any move to Completed, so it cannot be
     * left out of announce() like the others.
     *
     * @since   3.2.0
     *
     * @param   bool    $enabled
     * @param   mixed   $order      WC_Order, or nothing on the settings screen.
     * @return  bool
     */
    public static function allow_completed( $enabled, $order = null ) {

        // Somebody resending it by hand means it.
        if( ! $enabled || ! $order instanceof \WC_Order || ! doing_action( 'woocommerce_order_status_completed_notification' ) ) return $enabled;

        return ! hold::was_in( $order, 'completed' );

    }

    /**
     * Send the New order email even if this order has had one.
     *
     * @since   3.2.0
     *
     * @param   int     $order_id
     */
    public static function send_new_order( $order_id ) {

        add_filter( 'woocommerce_new_order_email_allows_resend', '__return_true', 9999 );
        self::send_waiting( $order_id );
        remove_filter( 'woocommerce_new_order_email_allows_resend', '__return_true', 9999 );

    }

    /**
     * Trigger one of WooCommerce's own emails.
     *
     * @since   3.2.0
     *
     * @param   string  $email      Its class name.
     * @param   int     $order_id
     */
    private static function trigger( $email, $order_id ) {

        // The money has moved and an approval stands, whatever mail does.
        try {
            $emails = WC()->mailer()->get_emails();
            if( isset( $emails[ $email ] ) ) $emails[ $email ]->trigger( $order_id );
        } catch( \Throwable $e ) {
            wc_get_logger()->error( $email . ' for order #' . $order_id . ' failed: ' . $e->getMessage(), [ 'source' => 'mighty-shield' ] );
        }

    }

}
