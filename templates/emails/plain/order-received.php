<?php
/**
 * Order received email, plain text. Goes to a customer whose order is held.
 *
 * Copy to yourtheme/woocommerce/emails/plain/order-received.php to change it.
 * Do not mention a review: the customer has not been told about one.
 *
 * @package MightyShield
 * @since   3.2.0
 *
 * @see     templates/emails/order-received.php for the variables.
 */
defined( 'ABSPATH' ) || exit;

// phpcs:disable WordPress.Security.EscapeOutput.OutputNotEscaped -- plain text, where O'Neil must not become O&#039;Neil
echo wp_strip_all_tags( $email_heading ) . "\n\n";

echo wp_strip_all_tags( $order->get_billing_first_name() !== ''
    /* translators: %s: the customer's first name. */
    ? sprintf( __( 'Hi %s,', 'mighty-shield' ), $order->get_billing_first_name() )
    : __( 'Hi,', 'mighty-shield' ) ) . "\n\n";

/* translators: %s: order number. */
echo wp_strip_all_tags( sprintf( __( 'We received your order #%s. We will be in touch if we need anything, and we will email you when it is on its way.', 'mighty-shield' ), $order->get_order_number() ) ) . "\n\n";
// phpcs:enable

do_action( 'woocommerce_email_order_details', $order, $sent_to_admin, $plain_text, $email );
echo "\n";
do_action( 'woocommerce_email_order_meta', $order, $sent_to_admin, $plain_text, $email );
echo "\n";
do_action( 'woocommerce_email_customer_details', $order, $sent_to_admin, $plain_text, $email );

if( $additional_content ) echo "\n" . esc_html( wp_strip_all_tags( wptexturize( $additional_content ) ) ) . "\n";

echo "\n" . wp_kses_post( apply_filters( 'woocommerce_email_footer_text', get_option( 'woocommerce_email_footer_text' ) ) );
