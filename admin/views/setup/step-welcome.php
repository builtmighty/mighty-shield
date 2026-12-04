<?php
/**
 * Setup step: how MightyShield works.
 *
 * Explains only. The one page in the plugin that assumes the reader knows none
 * of its vocabulary, so it introduces the three ideas everything else is built
 * from -- signals, a trust rating, and a level with an action attached -- and
 * says plainly that nothing is being acted on yet.
 *
 * @package MightyShield
 * @since   2.0.2
 */

if( ! defined( 'WPINC' ) ) { die; }

use MightyShield\Admin\setup_wizard;
use MightyShield\Includes\risk_levels;

setup_wizard::form_open( 'welcome' );
?>

<h1 class="mshield-setup-title"><?php esc_html_e( 'MightyShield reads and ranks every customer and order for you.', 'mighty-shield' ); ?></h1>

<p class="mshield-setup-lede">
    <?php esc_html_e( 'It only takes about two minutes to set up. All of these settings can be changed later on.', 'mighty-shield' ); ?>
</p>

<div class="mshield-setup-steps">

    <div class="mshield-setup-idea">
        <span class="ms-num">1</span>
        <div>
            <strong><?php esc_html_e( 'Each customer and order is scored', 'mighty-shield' ); ?></strong>
            <p><?php esc_html_e( 'There are more than fifty scoring criteria. Does the billing address exist? Has this card been declined here before? Did the checkout form get filled in faster than a person can type? Each one that trips is called a signal.', 'mighty-shield' ); ?></p>
        </div>
    </div>

    <div class="mshield-setup-idea">
        <span class="ms-num">2</span>
        <div>
            <strong><?php esc_html_e( 'Signals subtract from a trust rating', 'mighty-shield' ); ?></strong>
            <p><?php esc_html_e( 'Every customer and order starts at a score of 100. Each signal either takes points off or adds points on, and you get to decide how many.', 'mighty-shield' ); ?></p>
        </div>
    </div>

    <div class="mshield-setup-idea">
        <span class="ms-num">3</span>
        <div>
            <strong><?php esc_html_e( 'The final rating decides their fate', 'mighty-shield' ); ?></strong>
            <p><?php esc_html_e( 'The final score lands each customer and order into one of six categories. Each category has an action you choose: let the order through, add a note for you, ask a customer for a 3-D Secure card verification, hold the order for review, or just flat out refuse it.', 'mighty-shield' ); ?></p>
        </div>
    </div>

</div>

<?php
/* The six levels, each in its own colour from the level ramp (s-trusted ...
   s-banned) that ratings use everywhere else, so the colours mean the same
   thing here as on an order. The three-tone pills this used before gave each
   colour to two neighbouring levels. */
?>
<div class="mshield-setup-ladder">
    <?php foreach( risk_levels::LADDER as $mshield_key => $mshield_level ) : ?>
        <span class="mshield-pill s-<?php echo esc_attr( $mshield_key ); ?>">
            <span class="dot"></span><?php echo esc_html( risk_levels::label( $mshield_key ) ); ?>
        </span>
    <?php endforeach; ?>
</div>

<div class="mshield-banner">
    <div>
        <strong><?php esc_html_e( "Don't worry! Nothing is being blocked yet.", 'mighty-shield' ); ?></strong>
        <?php esc_html_e( "MightyShield starts in observing mode: it rates and records orders and does not block anything. Instead, it is listening and learning. The last step of this setup is where you decide whether to go further, but we recommend leaving it in observing mode for a week, unless you're currently under attack.", 'mighty-shield' ); ?>
    </div>
</div>

<p class="mshield-hint">
    <?php
    printf(
        /* translators: %s: link to the documentation. */
        esc_html__( 'There is a fuller explanation in the %s.', 'mighty-shield' ),
        '<a href="' . esc_url( admin_url( 'admin.php?page=mighty-shield&tab=documentation#lifecycle' ) ) . '">' . esc_html__( 'documentation', 'mighty-shield' ) . '</a>'
    );
    ?>
</p>

<?php
setup_wizard::render_controls( 'welcome', false );
echo '</form>';
