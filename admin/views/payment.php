<?php
/**
 * Payment Intelligence tab.
 *
 * What MightyShield can actually learn from each payment method you accept.
 *
 * Read-only on purpose. There is nothing to configure — capability is decided
 * by what each processor exposes, not by a setting — and the useful thing is
 * knowing which of your methods give you which protections, so you are never
 * surprised by a check that quietly does nothing on one of your stores.
 *
 * @package MightyShield
 * @since   1.9.0
 */

if( ! defined( 'WPINC' ) ) { die; }

use MightyShield\Includes\gateways;
use MightyShield\Includes\settings;

$report    = gateways::capability_report();
$supported = gateways::supported_report();
?>

<div class="mshield-section">

    <div class="mshield-eyebrow"><?php esc_html_e( 'Supported', 'mighty-shield' ); ?></div>

    <h2><?php esc_html_e( 'Processors', 'mighty-shield' ); ?></h2>

    <p class="description">
        <?php esc_html_e( 'MightyShield supports these payment processors specifically, so it can ask for extra card verification, hold an authorization without taking the money, or read back the card checks. Every other processor still gets the full scoring pipeline and the full response ladder.', 'mighty-shield' ); ?>
    </p>

    <?php /* Said once here rather than on every tile. Most of these
             processors have several WooCommerce plugins and they register
             different gateway IDs; the codes on each tile are the ones
             MightyShield reads. */ ?>
    <p class="description">
        <?php esc_html_e( 'Most of these have more than one WooCommerce plugin, and MightyShield reads card results from the ones listed on each tile. Detected means WooCommerce has that plugin loaded; it does not mean you have finished setting it up.', 'mighty-shield' ); ?>
    </p>

    <?php
    // Real brand marks, served as <img> rather than inlined. authorize.svg
    // carries its own <style> block using generic class names (.st0 and
    // friends); inlined, those would leak into the page and collide with
    // anything else that happens to use them. An <img> renders the file in its
    // own document, so its styles stay inside it.
    //
    // Braintree and PayPal share a mark on purpose: Braintree is PayPal's
    // enterprise product and is branded as such.
    $logos = [
        'stripe'        => 'stripe.svg',
        'woopayments'   => 'woo.svg',
        'square'        => 'square.svg',
        'authorize_net' => 'authorize.svg',
        'braintree'     => 'paypal.svg',
        'paypal'        => 'paypal.svg',
    ];
    ?>

    <div class="mshield-supported">
        <?php
        /* What is actually switched on for each processor, which is usually
           more than one thing. See gateways::plugins_by_brand(). */
        $mshield_installed  = \MightyShield\Includes\gateways::plugins_by_brand();
        $mshield_registered = \MightyShield\Includes\gateways::registered_ids();
        ?>
        <?php foreach( $supported as $brand => $row ) : ?>
            <div class="mshield-supcard<?php echo $row['active'] ? ' is-active' : ''; ?>">

                <?php if( isset( $logos[ $brand ] ) ) : ?>
                    <?php /* The name is right below it, so the mark is decoration and
                             takes an empty alt rather than repeating the label to a
                             screen reader. */ ?>
                    <span class="ms-logo">
                        <img src="<?php echo esc_url( MSHIELD_URI . 'assets/svgs/' . $logos[ $brand ] ); ?>"
                             alt="" aria-hidden="true" loading="lazy" />
                    </span>
                <?php endif; ?>

                <span class="ms-name"><?php echo esc_html( $row['label'] ); ?></span>

                <?php /* Both states carry a pill so the tiles stay the same height and
                         the capability line below them stays on one baseline. */ ?>
                <?php if( $row['active'] ) : ?>
                    <span class="mshield-pill is-ok"><span class="dot"></span><?php esc_html_e( 'Active', 'mighty-shield' ); ?></span>
                <?php else : ?>
                    <span class="mshield-pill is-muted"><span class="dot"></span><?php esc_html_e( 'Inactive', 'mighty-shield' ); ?></span>
                <?php endif; ?>

                <span class="ms-caps">
                    <?php
                    $caps = [];
                    if( $row['3ds'] )          $caps[] = __( '3-D Secure', 'mighty-shield' );
                    if( $row['auth_only'] )    $caps[] = __( 'Authorize & hold', 'mighty-shield' );
                    if( $row['card_signals'] ) $caps[] = __( 'Card checks', 'mighty-shield' );
                    echo $caps ? esc_html( implode( ' · ', $caps ) ) : esc_html__( 'Partial', 'mighty-shield' );
                    ?>
                </span>

                <?php /* The supported plugins for this processor, each
                         carrying whether WooCommerce has actually loaded its
                         gateway. The gateway IDs used to be printed here as
                         code chips; they are an implementation detail and read
                         as clutter on a tile. The plugin name is the thing a
                         merchant recognises, and the pill is the answer to
                         what they came to find out. */ ?>
                <?php if( ! empty( $row['plugins'] ) ) : ?>
                    <span class="ms-plugins">
                        <?php foreach( $row['plugins'] as $mshield_plugin_name => $mshield_plugin_id ) :
                            $mshield_found = isset( $mshield_registered[ $mshield_plugin_id ] );
                            ?>
                            <span class="ms-plugin">
                                <span class="mshield-pill <?php echo $mshield_found ? 'is-ok' : 'is-muted'; ?>">
                                    <span class="dot"></span>
                                    <?php
                                    echo $mshield_found
                                        ? esc_html__( 'Detected', 'mighty-shield' )
                                        : esc_html__( 'Not detected', 'mighty-shield' );
                                    ?>
                                </span>
                                <?php $mshield_plugin_url = gateways::plugin_page( $mshield_plugin_id ); ?>
                                <?php if( $mshield_plugin_url !== '' ) : ?>
                                    <a class="ms-plugin-name" href="<?php echo esc_url( $mshield_plugin_url ); ?>" target="_blank" rel="noopener noreferrer"><?php
                                        echo esc_html( $mshield_plugin_name );
                                        ?><span class="screen-reader-text"><?php esc_html_e( '(opens in a new tab)', 'mighty-shield' ); ?></span></a>
                                <?php else : ?>
                                    <span class="ms-plugin-name"><?php echo esc_html( $mshield_plugin_name ); ?></span>
                                <?php endif; ?>
                            </span>
                        <?php endforeach; ?>
                    </span>
                <?php endif; ?>

                <?php /* Counted against what was actually DETECTED, not
                         against how many gateways we could read from. If none
                         of the supported plugins is present then every active
                         plugin for this processor is one we are not reading,
                         and saying "2 others" out of three would undercount
                         the thing worth noticing. Two Stripe plugins against
                         two detected Stripe gateways leaves nothing to say. */ ?>
                <?php if( ! empty( $mshield_installed[ $brand ] ) ) :
                    $mshield_these = $mshield_installed[ $brand ];

                    $mshield_found_n = 0;
                    foreach( $row['plugins'] as $mshield_pid ) {
                        if( isset( $mshield_registered[ $mshield_pid ] ) ) $mshield_found_n++;
                    }

                    $mshield_extra = count( $mshield_these ) - $mshield_found_n;

                    if( $mshield_extra > 0 ) : ?>
                        <span class="ms-others">
                            <?php
                            printf(
                                /* translators: %s: a number of plugins. */
                                esc_html( _n(
                                    '%s other plugin for this processor',
                                    '%s other plugins for this processor',
                                    $mshield_extra,
                                    'mighty-shield'
                                ) ),
                                esc_html( number_format_i18n( $mshield_extra ) )
                            );
                            ?>
                            <span class="mshield-tip" tabindex="0" role="note"
                                  aria-label="<?php echo esc_attr( implode( ', ', $mshield_these ) ); ?>"
                                  data-tip="<?php echo esc_attr( implode( ', ', $mshield_these ) ); ?>">?</span>
                        </span>
                    <?php endif; ?>
                <?php endif; ?>

                <?php if( $row['note'] !== '' ) : ?>
                    <span class="mshield-hint"><?php echo esc_html( $row['note'] ); ?></span>
                <?php endif; ?>

            </div>
        <?php endforeach; ?>
    </div>


</div>

<div class="mshield-section">

    <h2><?php esc_html_e( 'Payment Methods', 'mighty-shield' ); ?></h2>

    <p class="description">
        <?php esc_html_e( 'Everything on the Scoring and Shielding tabs works the same on every payment method, because it is judged before the payment is taken. The two things below depend on what the payment provider itself is willing to tell us, so they vary.', 'mighty-shield' ); ?>
    </p>

    <?php if( empty( $report ) ) : ?>

        <p class="description">
            <?php esc_html_e( 'No payment methods are currently enabled at checkout, so there is nothing to report.', 'mighty-shield' ); ?>
        </p>

    <?php else : ?>

        <table class="mshield-table">
            <thead>
                <tr>
                    <th><?php esc_html_e( 'Payment method', 'mighty-shield' ); ?></th>
                    <th style="width:190px;"><?php esc_html_e( '3-D Secure', 'mighty-shield' ); ?></th>
                    <th style="width:190px;"><?php esc_html_e( 'Card checks', 'mighty-shield' ); ?></th>
                    <th style="width:190px;"><?php esc_html_e( 'Authorize without charging', 'mighty-shield' ); ?></th>
                </tr>
            </thead>
            <tbody>

            <?php foreach( $report as $id => $row ) : ?>

                <tr>
                    <td>
                        <span class="mshield-sig-name"><?php echo esc_html( $row['title'] ); ?></span><br />
                        <code class="mshield-sig-key"><?php echo esc_html( $id ); ?></code>
                    </td>

                    <td>
                        <?php if( $row['3ds'] ) : ?>
                            <span class="mshield-pill is-ok"><span class="dot"></span><?php esc_html_e( 'Available', 'mighty-shield' ); ?></span>
                        <?php else : ?>
                            <span class="mshield-pill is-muted"><span class="dot"></span><?php esc_html_e( 'Not available', 'mighty-shield' ); ?></span>
                            <span class="mshield-hint">
                                <?php esc_html_e( 'This provider has no way to ask for it on a single order. Orders that would have been asked for 3-D Secure go through as normal.', 'mighty-shield' ); ?>
                            </span>
                        <?php endif; ?>
                    </td>

                    <td>
                        <?php if( $row['card_signals'] ) : ?>
                            <span class="mshield-pill is-ok"><span class="dot"></span><?php esc_html_e( 'Available', 'mighty-shield' ); ?></span>
                            <span class="mshield-hint">
                                <?php esc_html_e( 'Billing address and security code results are read after payment. This needs webhooks set up in your provider\'s dashboard. Without them the results never arrive and the checks are simply skipped. On Stripe it also needs WooCommerce Stripe Gateway 9.8.0 or newer.', 'mighty-shield' ); ?>
                            </span>
                        <?php else : ?>
                            <span class="mshield-pill is-muted"><span class="dot"></span><?php esc_html_e( 'Not available', 'mighty-shield' ); ?></span>
                        <?php endif; ?>
                    </td>

                    <td>
                        <?php if( $row['auth_only'] ) : ?>
                            <span class="mshield-pill is-ok"><span class="dot"></span><?php esc_html_e( 'Available', 'mighty-shield' ); ?></span>
                            <span class="mshield-hint">
                                <?php esc_html_e( 'Funds can be reserved and released without ever being taken.', 'mighty-shield' ); ?>
                            </span>
                        <?php else : ?>
                            <span class="mshield-pill is-muted"><span class="dot"></span><?php esc_html_e( 'Not available', 'mighty-shield' ); ?></span>
                            <span class="mshield-hint">
                                <?php esc_html_e( 'This provider cannot authorize without charging. Orders set to be authorized and held are held before payment instead, so nothing is taken.', 'mighty-shield' ); ?>
                            </span>
                        <?php endif; ?>
                    </td>
                </tr>

            <?php endforeach; ?>

            </tbody>
        </table>

    <?php endif; ?>

</div>

<?php
/* The question the tiles above could not answer.
   A merchant who has Authorize.Net installed and sees no card checks assumes
   something is broken. Usually their Authorize.Net plugin is one of the
   several that register a different gateway ID. Reading this from the live
   checkout rather than from a list of plugin slugs keeps it true when a
   plugin is renamed. */
$mshield_unsupported = \MightyShield\Includes\gateways::unsupported_active();
?>
<?php if( ! empty( $mshield_unsupported ) ) : ?>

<div class="mshield-section">

    <h2><?php esc_html_e( 'Taking payments without card checks', 'mighty-shield' ); ?></h2>

    <p class="description">
        <?php esc_html_e( 'Live at your checkout, with no adapter here. Every check on the Scoring and Shielding tabs still runs on their orders. What is missing is what the processor saw afterwards: address and security-code results, the card fingerprint, and decline reasons.', 'mighty-shield' ); ?>
    </p>

    <table class="mshield-table">
        <thead>
            <tr>
                <th><?php esc_html_e( 'Payment method', 'mighty-shield' ); ?></th>
                <th style="width:220px;"><?php esc_html_e( 'Gateway ID', 'mighty-shield' ); ?></th>
            </tr>
        </thead>
        <tbody>
            <?php foreach( $mshield_unsupported as $mshield_u_id => $mshield_u_title ) : ?>
                <tr>
                    <td><span class="mshield-sig-name"><?php echo esc_html( $mshield_u_title ); ?></span></td>
                    <td><code class="mshield-sig-key"><?php echo esc_html( $mshield_u_id ); ?></code></td>
                </tr>
            <?php endforeach; ?>
        </tbody>
    </table>

    <p class="mshield-hint">
        <?php esc_html_e( 'If one of these is a processor listed above, compare its ID with the codes on that tile: a different ID means a different plugin. Which payment plugin to run is a decision about your payments, not about this one.', 'mighty-shield' ); ?>
    </p>

</div>

<?php endif; ?>
