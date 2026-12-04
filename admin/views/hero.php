<?php
/**
 * The protection-state hero.
 *
 * Off, observing or active, and the control that changes it. Rendered directly
 * under the nav on every MightyShield tab by admin_page::shell_open(), because
 * whether the store is actually enforcing anything is the first thing somebody
 * needs to know on a page where they are about to change a setting -- not
 * something they have to go back to the Dashboard to check.
 *
 * Expects $now, $states, $state_now and $from, which render_hero() sets up.
 *
 * @package MightyShield
 * @since   2.0.1
 */

if( ! defined( 'WPINC' ) ) { die; }
?>

<div class="mshield-hero <?php echo esc_attr( $now['hero'] ); ?>">
    <span class="ms-accent"></span>
    <?php /* Same icon as the selected segment of the control on the right, drawn
             from the same $states map so the two can never drift apart. */ ?>
    <span class="ms-ico">
        <svg width="21" height="21" viewBox="0 0 24 24" fill="none" stroke="currentColor"
             stroke-width="2" stroke-linecap="round" stroke-linejoin="round" aria-hidden="true">
            <?php echo $states[ $state_now ]['icon']; // phpcs:ignore WordPress.Security.EscapeOutput -- static markup from the map above. ?>
        </svg>
    </span>
    <div style="min-width:0">
        <div style="display:flex;align-items:center;gap:9px;flex-wrap:wrap">
            <span class="mshield-hero-title"><?php echo esc_html( $now['title'] ); ?></span>
            <span class="mshield-pill <?php echo esc_attr( $now['pill'] ); ?>"><span class="dot"></span><?php echo esc_html( $now['label'] ); ?></span>
        </div>
        <?php /* No call to action here — the control to the right is the way
                 to change it. */ ?>
        <div class="mshield-hero-meta"><?php echo esc_html( $now['meta'] ); ?></div>
    </div>
    <span class="mshield-spacer"></span>
    <div style="display:flex;align-items:center;gap:11px">
        <span style="font-size:13px;color:var(--fg-2)"><?php esc_html_e( 'Protection', 'mighty-shield' ); ?></span>

        <?php /* Not a switch, and no longer a radiogroup either.
                 The switch part still holds: aria-checked is binary, so a
                 three-state control called a switch is unreadable.
                 But role="radio" on an <a href> was worse than no ARIA at all.
                 It REPLACES the link role, so this announced as "radio button,
                 not checked" while behaving as a link -- Enter navigated,
                 Space did nothing, and the arrow keys a radiogroup promises
                 were never implemented. Adding them in script would contradict
                 the reason these are links at all, which is that they work
                 with none.
                 What this is, is a group of links, one of which is current.
                 order_panel's Clean/Fraud pair and the setup rail already say
                 exactly that with aria-current. */ ?>
        <div class="mshield-tri at-<?php echo esc_attr( $state_now ); ?>"
             role="group" aria-label="<?php esc_attr_e( 'Protection state', 'mighty-shield' ); ?>">
            <span class="ms-knob" aria-hidden="true"></span>
            <?php foreach( $states as $key => $state ) :
                $is_now = $key === $state_now;
                $url    = wp_nonce_url(
                    admin_url( 'admin.php?page=mighty-shield&mshield_set_state=' . $key
                        . ( ! empty( $from ) ? '&tab=' . $from : '' ) ),
                    'mshield_set_state_' . $key
                );
                ?>
                <a href="<?php echo esc_url( $url ); ?>"
                   class="ms-opt<?php echo $is_now ? ' is-now' : ''; ?>"
                   <?php echo $is_now ? 'aria-current="true"' : ''; ?>
                   aria-label="<?php echo esc_attr( $state['hint'] ); ?>"
                   title="<?php echo esc_attr( $state['hint'] ); ?>">
                    <svg width="15" height="15" viewBox="0 0 24 24" fill="none" stroke="currentColor"
                         stroke-width="2" stroke-linecap="round" stroke-linejoin="round" aria-hidden="true">
                        <?php echo $state['icon']; // phpcs:ignore WordPress.Security.EscapeOutput -- static markup from the map above. ?>
                    </svg>
                </a>
            <?php endforeach; ?>
        </div>
    </div>
</div>
