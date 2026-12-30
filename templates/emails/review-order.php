<?php
/**
 * Review email, HTML.
 *
 * Copy to yourtheme/woocommerce/emails/review-order.php to change it.
 *
 * @package MightyShield
 * @since   3.2.0
 *
 * @var     bool        $late                   The New order email already went out.
 * @var     bool        $summary                Many orders are held: point at the queue, not at one.
 * @var     array       $facts                  Label => value.
 * @var     string      $url                    The review page.
 * @var     string      $email_heading
 * @var     string      $additional_content
 * @var     \WC_Email   $email
 */
defined( 'ABSPATH' ) || exit;

$button = 'display:inline-block;margin:0 8px 8px 0;padding:12px 22px;border-radius:4px;color:#ffffff;font-weight:bold;text-decoration:none;';

do_action( 'woocommerce_email_header', $email_heading, $email ); ?>

<p>
<?php if( $summary ) : ?>
    <strong><?php esc_html_e( 'MightyShield is holding more orders than usual, which can mean your store is under attack.', 'mighty-shield' ); ?></strong>
    <?php esc_html_e( 'To spare your inbox, orders held in the rest of this hour will not get an email each. They are all in the review queue.', 'mighty-shield' ); ?>
<?php elseif( $late ) : ?>
    <strong><?php esc_html_e( 'You may already have a New order email for this order. Do not ship it.', 'mighty-shield' ); ?></strong>
    <?php esc_html_e( 'MightyShield has since put it on hold for suspected fraud.', 'mighty-shield' ); ?>
<?php else : ?>
    <strong><?php esc_html_e( 'Do not ship this order yet.', 'mighty-shield' ); ?></strong>
    <?php esc_html_e( 'MightyShield put it on hold for suspected fraud. Please approve or deny it.', 'mighty-shield' ); ?>
<?php endif; ?>
</p>

<table cellspacing="0" cellpadding="6" border="0" width="100%" style="margin-bottom:16px;">
<?php foreach( $facts as $label => $value ) : ?>
    <tr>
        <th scope="row" align="left" valign="top" style="text-align:left;width:30%;"><?php echo esc_html( $label ); ?></th>
        <td align="left" valign="top"><?php echo esc_html( $value ); ?></td>
    </tr>
<?php endforeach; ?>
</table>

<?php if( $summary ) : ?>
<p>
    <a href="<?php echo esc_url( $url ); ?>" style="<?php echo esc_attr( $button ); ?>background-color:#1a7f37;"><?php esc_html_e( 'Open the review queue', 'mighty-shield' ); ?></a>
</p>
<?php elseif( $url !== '' ) : ?>
<p>
    <a href="<?php echo esc_url( $url ); ?>" style="<?php echo esc_attr( $button ); ?>background-color:#1a7f37;"><?php esc_html_e( 'Approve', 'mighty-shield' ); ?></a>
    <a href="<?php echo esc_url( $url ); ?>" style="<?php echo esc_attr( $button ); ?>background-color:#c62f31;"><?php esc_html_e( 'Deny', 'mighty-shield' ); ?></a>
</p>
<p><?php esc_html_e( 'Approve lets the order go ahead. Deny cancels it and blocks the IP address it came from. Both buttons open the order so you can sign in and confirm, and nothing changes until you do.', 'mighty-shield' ); ?></p>
<?php endif; ?>

<?php
if( $additional_content ) echo wp_kses_post( wpautop( wptexturize( $additional_content ) ) );

do_action( 'woocommerce_email_footer', $email );
