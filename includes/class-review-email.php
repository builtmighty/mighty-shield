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
     * Register the hooks.
     *
     * @since   3.2.0
     */
    public static function register() {

        add_filter( 'woocommerce_email_classes', [ __CLASS__, 'add_email' ] );

        // Late, so everything else that reacts to On hold has finished with
        // the order before it is described to somebody.
        add_action( 'woocommerce_order_status_on-hold', [ __CLASS__, 'request' ], 9999 );

        add_filter( 'woocommerce_email_enabled_new_order', [ __CLASS__, 'allow_new_order' ], 9999, 2 );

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

        $emails[ self::EMAIL ] = new email_review_order();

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
        if( (string) $order->get_meta( self::SENT ) !== '' ) return;

        // This runs inside a checkout or a payment webhook. A mail plugin that
        // throws must not take either of them down.
        try {
            $sent = self::send( $order );
        } catch( \Throwable $e ) {
            $sent = false;
            wc_get_logger()->error( 'Review email for order #' . $order->get_id() . ' failed: ' . $e->getMessage(), [ 'source' => 'mighty-shield' ] );
        }

        // Only on success, so an order held again later gets another try.
        if( $sent ) {
            $order->update_meta_data( self::SENT, gmdate( 'Y-m-d H:i:s' ) );
            $order->save_meta_data();
        }

    }

    /**
     * Send the review email through WooCommerce's mailer.
     *
     * @since   3.2.0
     *
     * @param   \WC_Order   $order
     * @return  bool
     */
    private static function send( $order ) {

        $emails = WC()->mailer()->get_emails();

        return isset( $emails[ self::EMAIL ] ) && $emails[ self::EMAIL ]->trigger( $order );

    }

    /**
     * Keep the New order email back while MightyShield holds the order.
     *
     * @since   3.2.0
     *
     * @param   bool    $enabled
     * @param   mixed   $order      WC_Order, or nothing on the settings screen.
     * @return  bool
     */
    public static function allow_new_order( $enabled, $order = null ) {

        if( ! $enabled || ! $order instanceof \WC_Order ) return $enabled;

        // Read again. An order held after payment is put back On hold from
        // inside its move to Processing, and WooCommerce then carries on with
        // the copy it had before that happened.
        $fresh = wc_get_order( $order->get_id() );

        return ! ( $fresh instanceof \WC_Order && response::is_held( $fresh ) );

    }

    /**
     * Send the New order email for an order that has just been approved.
     *
     * WooCommerce has no New order email for On hold to Processing, so without
     * this a store that ships from that email would never hear about it. Sent
     * even if one went out before the hold: staff have since been told to stop.
     *
     * @since   3.2.0
     *
     * @param   int     $order_id
     */
    public static function send_new_order( $order_id ) {

        add_filter( 'woocommerce_new_order_email_allows_resend', '__return_true', 9999 );

        // The money has moved and the approval stands, whatever mail does.
        try {
            $emails = WC()->mailer()->get_emails();
            if( isset( $emails['WC_Email_New_Order'] ) ) $emails['WC_Email_New_Order']->trigger( $order_id );
        } catch( \Throwable $e ) {
            wc_get_logger()->error( 'New order email for order #' . $order_id . ' failed: ' . $e->getMessage(), [ 'source' => 'mighty-shield' ] );
        }

        remove_filter( 'woocommerce_new_order_email_allows_resend', '__return_true', 9999 );

    }

}
