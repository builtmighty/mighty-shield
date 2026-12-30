<?php
/**
 * Review email, plain text.
 *
 * Copy to yourtheme/woocommerce/emails/plain/review-order.php to change it.
 *
 * @package MightyShield
 * @since   3.2.0
 *
 * @see     templates/emails/review-order.php for the variables.
 */
defined( 'ABSPATH' ) || exit;

echo esc_html( wp_strip_all_tags( $email_heading ) ) . "\n\n";

if( $summary ) {

    echo esc_html__( 'MightyShield is holding more orders than usual, which can mean your store is under attack. To spare your inbox, orders held in the rest of this hour will not get an email each. They are all in the review queue:', 'mighty-shield' ) . "\n" . esc_url_raw( $url ) . "\n"; // phpcs:ignore WordPress.Security.EscapeOutput.OutputNotEscaped -- plain text
    return;

}

echo $late
    ? esc_html__( 'You may already have a New order email for this order. Do not ship it. MightyShield has since put it on hold for suspected fraud.', 'mighty-shield' )
    : esc_html__( 'Do not ship this order yet. MightyShield put it on hold for suspected fraud. Please approve or deny it.', 'mighty-shield' );

echo "\n\n";

foreach( $facts as $label => $value ) {
    echo wp_strip_all_tags( $label . ': ' . $value ) . "\n"; // phpcs:ignore WordPress.Security.EscapeOutput.OutputNotEscaped -- plain text, where O'Neil must not become O&#039;Neil
}

if( $url !== '' ) {
    echo "\n" . esc_html__( 'Approve lets the order go ahead. Deny cancels it and blocks the IP address it came from. Do either one here, after signing in:', 'mighty-shield' ) . "\n" . esc_url_raw( $url ) . "\n"; // phpcs:ignore WordPress.Security.EscapeOutput.OutputNotEscaped -- plain text, where &amp; would break the link
}

if( $additional_content ) echo "\n" . esc_html( wp_strip_all_tags( wptexturize( $additional_content ) ) ) . "\n";
