<?php
/**
 * Order received email, HTML. Goes to a customer whose order is held.
 *
 * Copy to yourtheme/woocommerce/emails/order-received.php to change it. Do not
 * mention a review: the customer has not been told about one.
 *
 * @package MightyShield
 * @since   3.2.0
 *
 * @var     \WC_Order   $order
 * @var     string      $email_heading
 * @var     string      $additional_content
 * @var     bool        $sent_to_admin
 * @var     bool        $plain_text
 * @var     \WC_Email   $email
 */
defined( 'ABSPATH' ) || exit;

do_action( 'woocommerce_email_header', $email_heading, $email ); ?>

<p>
<?php
echo $order->get_billing_first_name() !== ''
    /* translators: %s: the customer's first name. */
    ? esc_html( sprintf( __( 'Hi %s,', 'mighty-shield' ), $order->get_billing_first_name() ) )
    : esc_html__( 'Hi,', 'mighty-shield' );
?>
</p>
<p><?php
/* translators: %s: order number. */
echo esc_html( sprintf( __( 'We received your order #%s. We will be in touch if we need anything, and we will email you when it is on its way.', 'mighty-shield' ), $order->get_order_number() ) );
?></p>

<?php
do_action( 'woocommerce_email_order_details', $order, $sent_to_admin, $plain_text, $email );
do_action( 'woocommerce_email_order_meta', $order, $sent_to_admin, $plain_text, $email );
do_action( 'woocommerce_email_customer_details', $order, $sent_to_admin, $plain_text, $email );

if( $additional_content ) echo wp_kses_post( wpautop( wptexturize( $additional_content ) ) );

do_action( 'woocommerce_email_footer', $email );
