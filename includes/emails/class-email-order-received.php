<?php
/**
 * The "we received your order" email, for a customer whose order is held.
 *
 * Sent in place of WooCommerce's Processing or On hold email, which follow
 * once the order is approved. It never says the order is being looked at: most
 * held orders are genuine, and a fraudster should not be told either.
 *
 * @package MightyShield
 * @since   3.2.0
 */
namespace MightyShield\Includes;

defined( 'ABSPATH' ) || exit;

class email_order_received extends \WC_Email {

    /**
     * Construct.
     *
     * @since   3.2.0
     */
    public function __construct() {

        $this->id             = 'mshield_order_received';
        $this->customer_email = true;
        $this->title          = __( 'Order received (held for review)', 'mighty-shield' );
        $this->description    = __( 'Tells a customer their order arrived while MightyShield holds it for review. It does not mention the review. WooCommerce\'s usual email follows once the order is approved.', 'mighty-shield' );
        $this->template_base  = MSHIELD_PATH . 'templates/';
        $this->template_html  = 'emails/order-received.php';
        $this->template_plain = 'emails/plain/order-received.php';
        $this->placeholders   = [ '{order_date}' => '', '{order_number}' => '' ];

        // Only an order that was on its way through checkout. One held later
        // has had WooCommerce's own email.
        foreach( review_email::FROM_CHECKOUT as $from ) {
            add_action( 'woocommerce_order_status_' . $from . '_to_' . hold::STATUS . '_notification', [ $this, 'trigger' ] );
        }

        parent::__construct();

    }

    /**
     * Default subject.
     *
     * @since   3.2.0
     *
     * @return  string
     */
    public function get_default_subject() {

        return __( 'Your {site_title} order has been received!', 'mighty-shield' );

    }

    /**
     * Default heading.
     *
     * @since   3.2.0
     *
     * @return  string
     */
    public function get_default_heading() {

        return __( 'Thank you for your order', 'mighty-shield' );

    }

    /**
     * Send it.
     *
     * @since   3.2.0
     *
     * @param   int     $order_id
     */
    public function trigger( $order_id ) {

        $order = wc_get_order( $order_id );

        // Staff who set the status by hand are not telling the customer
        // anything, and the order may be weeks old.
        if( ! $order instanceof \WC_Order || ! response::is_marked( $order ) ) return;

        $this->setup_locale();

        $this->object                         = $order;
        $this->recipient                      = $order->get_billing_email();
        $this->placeholders['{order_date}']   = wc_format_datetime( $order->get_date_created() );
        $this->placeholders['{order_number}'] = $order->get_order_number();

        // This runs inside a checkout or a payment webhook. A mail plugin that
        // throws must not take either of them down.
        try {
            if( $this->is_enabled() && $this->get_recipient() ) {
                $this->send( $this->get_recipient(), $this->get_subject(), $this->get_content(), $this->get_headers(), $this->get_attachments() );
            }
        } catch( \Throwable $e ) {
            wc_get_logger()->error( 'Order received email for order #' . $order_id . ' failed: ' . $e->getMessage(), [ 'source' => 'mighty-shield' ] );
        }

        $this->restore_locale();

    }

    /**
     * What both templates are given.
     *
     * @since   3.2.0
     *
     * @param   bool    $plain
     * @return  array
     */
    private function template_args( $plain ) {

        return [
            'order'              => $this->object,
            'email_heading'      => $this->get_heading(),
            'additional_content' => $this->get_additional_content(),
            'sent_to_admin'      => false,
            'plain_text'         => $plain,
            'email'              => $this,
        ];

    }

    /**
     * HTML body.
     *
     * @since   3.2.0
     *
     * @return  string
     */
    public function get_content_html() {

        return wc_get_template_html( $this->template_html, $this->template_args( false ), '', $this->template_base );

    }

    /**
     * Plain text body.
     *
     * @since   3.2.0
     *
     * @return  string
     */
    public function get_content_plain() {

        return wc_get_template_html( $this->template_plain, $this->template_args( true ), '', $this->template_base );

    }

}
