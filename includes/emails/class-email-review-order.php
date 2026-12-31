<?php
/**
 * The "please review this order" email.
 *
 * @package MightyShield
 * @since   3.2.0
 */
namespace MightyShield\Includes;

defined( 'ABSPATH' ) || exit;

use MightyShield\Admin\fraud_review;
use MightyShield\Admin\order_panel;

class email_review_order extends \WC_Email {

    /**
     * Whether the New order email already went out for this order, which makes
     * this a "stop" rather than a "please look".
     *
     * @since   3.2.0
     */
    private $late = false;

    /**
     * Whether this is the one that stands in for the rest of the hour's.
     *
     * @since   3.2.0
     */
    private $summary = false;

    /**
     * Construct.
     *
     * @since   3.2.0
     */
    public function __construct() {

        $this->id             = 'mshield_review_order';
        $this->title          = __( 'Order held for fraud review', 'mighty-shield' );
        $this->description    = __( 'Asks staff to approve or deny an order MightyShield is holding. Sent instead of the New order email, which follows once the order is approved.', 'mighty-shield' );
        $this->template_base  = MSHIELD_PATH . 'templates/';
        $this->template_html  = 'emails/review-order.php';
        $this->template_plain = 'emails/plain/review-order.php';
        $this->placeholders   = [ '{order_number}' => '' ];

        parent::__construct();

        $this->recipient = $this->get_option( 'recipient' );

    }

    /**
     * Default subject.
     *
     * @since   3.2.0
     *
     * @return  string
     */
    public function get_default_subject() {

        if( $this->summary ) return __( '[{site_title}]: Many orders held for review. Check the queue', 'mighty-shield' );

        return $this->late
            ? __( '[{site_title}]: Stop, do not ship order #{order_number}. It needs review', 'mighty-shield' )
            : __( '[{site_title}]: Review needed: order #{order_number}', 'mighty-shield' );

    }

    /**
     * Default heading.
     *
     * @since   3.2.0
     *
     * @return  string
     */
    public function get_default_heading() {

        if( $this->summary ) return __( 'Many orders are being held', 'mighty-shield' );

        return $this->late
            ? __( 'Stop, do not ship order #{order_number}', 'mighty-shield' )
            : __( 'Review needed: order #{order_number}', 'mighty-shield' );

    }

    /**
     * A store's own subject replaces the ordinary one only. The stop has to
     * read as a stop, and the summary is not about one order.
     *
     * @since   3.2.0
     *
     * @return  string
     */
    public function get_subject() {

        return $this->late || $this->summary ? $this->format_string( $this->get_default_subject() ) : parent::get_subject();

    }

    /**
     * The same for the heading.
     *
     * @since   3.2.0
     *
     * @return  string
     */
    public function get_heading() {

        return $this->late || $this->summary ? $this->format_string( $this->get_default_heading() ) : parent::get_heading();

    }

    /**
     * Whoever gets the New order email, unless the store named somebody else.
     *
     * Read when the email is sent, so changing the New order recipients
     * changes these as well, and passed through that email's own filter
     * because some stores route orders with it.
     *
     * @since   3.2.0
     *
     * @return  string
     */
    public function get_recipient() {

        $own = $this->recipient;

        if( trim( (string) $own ) === '' ) {

            $emails = WC()->mailer()->get_emails();
            $new    = isset( $emails['WC_Email_New_Order'] ) ? $emails['WC_Email_New_Order'] : null;

            $this->recipient = $new
                ? apply_filters( 'woocommerce_email_recipient_new_order', $new->recipient, $this->object, $new )
                : get_option( 'admin_email' );

        }

        $recipient       = parent::get_recipient();
        $this->recipient = $own;

        return $recipient;

    }

    /**
     * Send it.
     *
     * @since   3.2.0
     *
     * @param   \WC_Order   $order
     * @param   bool        $summary    Point at the queue instead of this order.
     * @return  bool        Whether it was sent.
     */
    public function trigger( $order, $summary = false ) {

        $this->setup_locale();

        $this->object                         = $order;
        $this->summary                        = $summary;
        $this->late                           = ! $summary && $order->get_new_order_email_sent();
        $this->placeholders['{order_number}'] = $order->get_order_number();

        $sent = $this->is_enabled() && $this->get_recipient()
            && $this->send( $this->get_recipient(), $this->get_subject(), $this->get_content(), $this->get_headers(), $this->get_attachments() );

        $this->restore_locale();

        return $sent;

    }

    /**
     * What both templates are given.
     *
     * The facts are deliberately not WooCommerce's order table: an email that
     * looks like a packing slip gets packed.
     *
     * @since   3.2.0
     *
     * @param   bool    $plain
     * @return  array
     */
    private function template_args( $plain ) {

        $order = $this->object;
        $facts = [];
        $url   = '';

        // No order on WooCommerce's settings screen or in its preview.
        if( $this->summary ) {

            $url = fraud_review::queue_url();

        } elseif( $order instanceof \WC_Order ) {

            $row   = rescore::stored( $order );
            $url   = fraud_review::order_url( $order );
            $facts = [
                __( 'Why it is held', 'mighty-shield' ) => order_panel::hold_reason( $order ),
                __( 'Trust rating', 'mighty-shield' )   => $row
                    ? sprintf( '%s/100, %s', round( (float) $row['trust'] ), risk_levels::label( (string) $row['risk_level'] ) )
                    : __( 'Not rated', 'mighty-shield' ),
                __( 'Customer', 'mighty-shield' )       => trim( $order->get_formatted_billing_full_name() . ', ' . $order->get_billing_email(), ', ' ),
                __( 'Total', 'mighty-shield' )          => html_entity_decode( wp_strip_all_tags( $order->get_formatted_order_total() ), ENT_QUOTES, 'UTF-8' ),
                __( 'Payment', 'mighty-shield' )        => order_panel::money_state( $order ),
            ];

        }

        return [
            'order'              => $order,
            'late'               => $this->late,
            'summary'            => $this->summary,
            'facts'              => array_filter( $facts ),
            'url'                => $url,
            'email_heading'      => $this->get_heading(),
            'additional_content' => $this->get_additional_content(),
            'sent_to_admin'      => true,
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

    /**
     * WooCommerce's usual fields, plus who receives it.
     *
     * @since   3.2.0
     */
    public function init_form_fields() {

        parent::init_form_fields();

        $this->form_fields = array_slice( $this->form_fields, 0, 1, true ) + [
            'recipient' => [
                'title'       => __( 'Recipient(s)', 'mighty-shield' ),
                'type'        => 'text',
                'description' => __( 'Enter recipients (comma separated). Leave empty to use the New order email\'s recipients.', 'mighty-shield' ),
                'placeholder' => __( 'Same as the New order email', 'mighty-shield' ),
                'default'     => '',
                'desc_tip'    => true,
            ],
        ] + $this->form_fields;

    }

}
