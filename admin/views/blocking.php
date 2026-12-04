<?php
/**
 * Blocking tab.
 *
 * Where the trust rating becomes an action. The headline setting is the
 * observe/enforce switch, because nothing here does anything until it is
 * flipped — deliberately, so thresholds can be tuned against real traffic
 * before they are trusted with revenue.
 *
 * One form spanning several .mshield-section blocks, matching how every other
 * settings tab in the plugin is built.
 *
 * @package MightyShield
 * @since   1.9.0
 */

if( ! defined( 'WPINC' ) ) { die; }

use MightyShield\Includes\risk_levels;
use MightyShield\Includes\settings;
use MightyShield\Includes\db;
use MightyShield\Includes\actions;
use MightyShield\Includes\response;
use MightyShield\Includes\trust_badge;

$level_rows = db::get_risk_level_stats( 30 );

// Roll the level/outcome pairs up into a per-level summary.
$by_level = [];
foreach( $level_rows as $row ) {
    $b = $row['risk_level'];
    if( ! isset( $by_level[ $b ] ) ) $by_level[ $b ] = [ 'total' => 0, 'outcomes' => [] ];
    $by_level[ $b ]['total'] += (int) $row['total'];
    if( $row['outcome'] !== '' ) {
        $by_level[ $b ]['outcomes'][ $row['outcome'] ] = (int) $row['total'];
    }
}

/* What every action does, for the script behind the Action stepper.
   The stepper changes the name on screen; without this the sentence under
   it, what happens to the money, and the "Reaches processor" pill all went
   on describing the action that was SAVED -- so the moment a merchant
   stepped to another action they were reading a contradiction.

   Built here rather than assembled in JavaScript so every string stays a
   PHP string with its translator comment, and so the script only ever sets
   text and a class. */
$mshield_action_detail = [];

foreach( actions::keys() as $mshield_act ) {

    $mshield_fb   = actions::fallback( $mshield_act );
    $mshield_note = '';

    if( $mshield_fb !== '' && ! actions::is_available( $mshield_act ) ) {
        $mshield_note = sprintf(
            /* translators: %s: name of the fallback action. */
            __( 'No active payment method can do this. These orders will be handled as "%s" instead.', 'mighty-shield' ),
            actions::label( $mshield_fb )
        );
    } elseif( $mshield_fb !== '' ) {
        $mshield_note = sprintf(
            /* translators: %s: name of the fallback action. */
            __( 'Payment methods that cannot do this fall back to "%s".', 'mighty-shield' ),
            actions::label( $mshield_fb )
        );
    }

    $mshield_action_detail[ $mshield_act ] = [
        'desc'     => actions::desc( $mshield_act ),
        'money'    => actions::money( $mshield_act ),
        'gateway'  => actions::contacts_gateway( $mshield_act ),
        'fallback' => $mshield_note,
        'allowed'  => __( 'Allowed', 'mighty-shield' ),
        'blocked'  => __( 'Blocked', 'mighty-shield' ),
    ];

}
?>

<form method="post" action="options.php">
    <?php settings_fields( 'mshield_blocking' ); ?>

    <?php /* The Enforcement panel that used to open this page held the
             observe/enforce radios — a second control for what the dashboard's
             protection switch now owns. It is gone, and so is its
             register_setting() call: an option registered to this group but
             absent from the form gets update_option( $option, null ) on save,
             and this one's sanitiser turns null into 'observe', so every save
             of this page would have quietly dropped the store out of enforce. */ ?>

    <div class="mshield-section">

        <h2><?php esc_html_e( 'Risk Levels', 'mighty-shield' ); ?></h2>

        <p class="description">
            <?php esc_html_e( 'An order falls to the most severe risk level whose threshold its rating is at or below, and that level decides what happens to it.', 'mighty-shield' ); ?>
        </p>

        <div class="mshield-tablewrap">
        <table class="mshield-table">
            <thead>
                <tr>
                    <th><?php esc_html_e( 'Risk Level', 'mighty-shield' ); ?></th>
                    <th style="width:110px;"><?php esc_html_e( 'Trust Below', 'mighty-shield' ); ?></th>
                    <?php /* No AI column any more. Which levels go to review is an
                             AI-review setting, so it lives on the AI Review tab as one
                             "Send to review" control -- five pills in a row rather than
                             a checkbox per row here, and one page to look at when the
                             question is "what does the model see". */ ?>
                    <th style="width:230px;"><?php esc_html_e( 'Action', 'mighty-shield' ); ?></th>
                    <th style="width:120px;"><?php esc_html_e( 'Reaches processor', 'mighty-shield' ); ?></th>
                    <th style="width:170px;"><?php esc_html_e( 'Last 30 days', 'mighty-shield' ); ?></th>
                </tr>
            </thead>
            <tbody>

            <?php foreach( risk_levels::LADDER as $key => $level ) :

                $threshold    = risk_levels::threshold( $key );
                $stat         = $by_level[ $key ] ?? null;
                $configurable = in_array( $key, risk_levels::CONFIGURABLE, true );
                $current      = risk_levels::action( $key );
                ?>

                <?php /* The row carries its own rung of the ladder: a coloured
                         edge, a tint and a dot, through the same s-<level>
                         ramp the trust scale, the rating column and the order
                         panel's dial already use. The NAME is not coloured --
                         the lime and amber inks are below 4.5:1 at this size,
                         and the dot says the same thing for nothing. */ ?>
                <tr class="mshield-levelrow <?php echo esc_attr( trust_badge::level_class( $key ) ); ?>">
                    <td>
                        <span class="ms-leveldot" aria-hidden="true"></span>
                        <span class="mshield-sig-name"><?php echo esc_html( risk_levels::label( $key ) ); ?></span>
                        <span class="mshield-tip" tabindex="0" role="note"
                              aria-label="<?php echo esc_attr( risk_levels::description( $key ) ); ?>"
                              data-tip="<?php echo esc_attr( risk_levels::description( $key ) ); ?>">?</span>
                    </td>

                    <td>
                        <?php if( $threshold !== null ) : ?>
                            <input type="number" min="1" max="100"
                                   name="mshield_level_<?php echo esc_attr( $key ); ?>_threshold"
                                   value="<?php echo esc_attr( (int) $threshold ); ?>" />
                        <?php elseif( $key === risk_levels::TRUSTED ) : ?>
                            <?php /* Deliberately unnamed. Trusted has no stored threshold --
                                     it is whatever sits above Low -- so a named field inside
                                     this form would have options.php write a setting that
                                     does not exist on every save. readonly keeps it
                                     uneditable; no name keeps it out of the post entirely. */ ?>
                            <input type="number" value="100" readonly class="mshield-readonly"
                                   aria-label="<?php esc_attr_e( 'Above the Low threshold', 'mighty-shield' ); ?>"
                                   title="<?php esc_attr_e( 'Above the Low threshold', 'mighty-shield' ); ?>" />
                        <?php else : ?>
                            <span class="mshield-hint" role="img"
                                  aria-label="<?php esc_attr_e( 'Reachable only from a signal, never from a rating', 'mighty-shield' ); ?>"
                                  title="<?php esc_attr_e( 'Reachable only from a signal, never from a rating', 'mighty-shield' ); ?>">
                                <?php /* Drawn, not typed. This was the only emoji in a UI whose
                                         every other glyph is an inline SVG, and it rendered in
                                         whatever the OS felt like -- full colour on one machine,
                                         flat on another, and never the row's own ink. */ ?>
                                <svg width="13" height="13" viewBox="0 0 24 24" fill="none" stroke="currentColor"
                                     stroke-width="2" stroke-linecap="round" aria-hidden="true" focusable="false">
                                    <circle cx="12" cy="12" r="9"></circle><line x1="5.6" y1="5.6" x2="18.4" y2="18.4"></line>
                                </svg>
                            </span>
                        <?php endif; ?>

                        <?php /* There used to be a hidden mshield_level_*_ai field here,
                                 carrying the value past a save that did not render the
                                 control -- because the option was registered to THIS
                                 page's group, and options.php nulls anything in a group
                                 the submitted form omits. The option moved to the AI
                                 group with the control, so the compensation is not
                                 needed and would now be the thing causing the bug. */ ?>
                    </td>

                    <td>
                        <?php if( ! $configurable ) : ?>
                            <?php /* Refusing IS the level. There is nothing to choose. */ ?>
                            <span class="mshield-sig-name"><?php echo esc_html( actions::label( $current ) ); ?></span>
                            <span class="mshield-hint"><?php esc_html_e( 'Fixed. This level is defined by what it does.', 'mighty-shield' ); ?></span>
                        <?php else : ?>
                            <?php
                            $choices   = [];
                            $unusable  = [];

                            foreach( actions::keys() as $act ) {

                                if( actions::is_available( $act ) ) {
                                    $choices[ $act ] = actions::label( $act );
                                    continue;
                                }

                                $unusable[] = actions::label( $act );

                                // An action nothing can perform is left OUT of
                                // the cycle rather than shown greyed: the
                                // sanitiser refuses it, so offering it would be
                                // a step you can take, save, and watch revert.
                                // The one exception is a value already stored --
                                // dropping that would misreport what is set.
                                if( $act === $current ) $choices[ $act ] = actions::label( $act );

                            }

                            $ckeys = array_keys( $choices );
                            $at    = array_search( $current, $ckeys, true );
                            if( $at === false ) $at = 0;
                            ?>
                            <?php /* Same control as Scoring's Force level, and coloured
                                     on the same principle: an action IS a severity here,
                                     running from "No action" through the holds to
                                     "Reject", so the value carries the colour of what it
                                     does. data-details tells the script to rewrite the
                                     sentence, the money and the processor pill below as
                                     the value steps. */ ?>
                            <div class="mshield-stepper" role="group" data-details
                                 aria-label="<?php echo esc_attr( sprintf(
                                     /* translators: %s: risk level name. */
                                     __( 'Action for %s', 'mighty-shield' ),
                                     risk_levels::label( $key )
                                 ) ); ?>"
                                 data-choices="<?php echo esc_attr( wp_json_encode( $choices ) ); ?>">

                                <button type="button" class="ms-step is-down"
                                        aria-label="<?php esc_attr_e( 'Previous action', 'mighty-shield' ); ?>"
                                        <?php disabled( $at === 0 ); ?>>
                                    <svg width="12" height="12" viewBox="0 0 24 24" fill="none" stroke="currentColor"
                                         stroke-width="2.4" stroke-linecap="round" stroke-linejoin="round" aria-hidden="true">
                                        <path d="M15 6l-6 6 6 6"></path>
                                    </svg>
                                </button>

                                <span class="ms-value s-<?php echo esc_attr( $current ); ?>" aria-live="polite">
                                    <?php echo esc_html( actions::label( $current ) ); ?>
                                </span>

                                <button type="button" class="ms-step is-up"
                                        aria-label="<?php esc_attr_e( 'Next action', 'mighty-shield' ); ?>"
                                        <?php disabled( $at === count( $ckeys ) - 1 ); ?>>
                                    <svg width="12" height="12" viewBox="0 0 24 24" fill="none" stroke="currentColor"
                                         stroke-width="2.4" stroke-linecap="round" stroke-linejoin="round" aria-hidden="true">
                                        <path d="M9 6l6 6-6 6"></path>
                                    </svg>
                                </button>

                                <input type="hidden" name="mshield_level_<?php echo esc_attr( $key ); ?>_action"
                                       value="<?php echo esc_attr( $current ); ?>" />
                            </div>

                            <?php if( ! empty( $unusable ) ) : ?>
                                <span class="mshield-hint">
                                    <?php printf(
                                        /* translators: %s: comma-separated action names. */
                                        esc_html__( 'Not offered here, because no active payment method can do it: %s.', 'mighty-shield' ),
                                        esc_html( implode( ', ', array_unique( $unusable ) ) )
                                    ); ?>
                                </span>
                            <?php endif; ?>

                            <?php /* Everything from here down describes the action showing
                                     in the stepper above, and the script rewrites it as
                                     that value steps. It used to be rendered from the
                                     SAVED action and left behind. */ ?>
                            <?php $mshield_now = $mshield_action_detail[ $current ] ?? []; ?>
                            <div class="ms-action-detail" data-action-detail>

                                <span class="mshield-hint" data-detail-desc><?php echo esc_html( $mshield_now['desc'] ?? '' ); ?></span>

                                <?php /* What happens to the money is the difference that
                                         actually matters between the three holds, and it is
                                         a fact the plugin reports rather than a thing to
                                         set, so it reads as a readout. */ ?>
                                <span class="mshield-readout" data-detail-money<?php echo ( $mshield_now['money'] ?? '' ) === '' ? ' hidden' : ''; ?>><?php echo esc_html( $mshield_now['money'] ?? '' ); ?></span>

                                <span class="mshield-hint" data-detail-fallback<?php echo ( $mshield_now['fallback'] ?? '' ) === '' ? ' hidden' : ''; ?>><?php echo esc_html( $mshield_now['fallback'] ?? '' ); ?></span>

                            </div>
                        <?php endif; ?>
                    </td>


                    <td>
                        <?php /* Coloured by what happens to the order, not by whether
                                 that is good news: green means it goes through to the
                                 processor, red means it is stopped before it gets there.
                                 Rewritten by the script with the stepper above, because
                                 the answer is a property of the action. */ ?>
                        <span data-detail-gateway>
                            <?php if( actions::contacts_gateway( $current ) ) : ?>
                                <span class="mshield-pill is-ok"><span class="dot"></span><?php esc_html_e( 'Allowed', 'mighty-shield' ); ?></span>
                            <?php else : ?>
                                <span class="mshield-pill is-danger"><span class="dot"></span><?php esc_html_e( 'Blocked', 'mighty-shield' ); ?></span>
                            <?php endif; ?>
                        </span>
                    </td>

                    <td>
                        <?php if( ! $stat ) : ?>
                            <span class="mshield-readout">&mdash;</span>
                        <?php else :
                            $approved = (int) ( $stat['outcomes']['approved'] ?? 0 );
                            $bad      = (int) ( $stat['outcomes']['chargeback'] ?? 0 ) + (int) ( $stat['outcomes']['denied'] ?? 0 );
                            ?>
                            <span class="mshield-readout">
                                <?php
                                printf(
                                    /* translators: %s: number of orders. */
                                    esc_html__( '%s orders', 'mighty-shield' ),
                                    esc_html( number_format_i18n( $stat['total'] ) )
                                );
                                ?>
                            </span>
                            <?php if( $approved || $bad ) : ?>
                                <span class="mshield-hint">
                                    <?php
                                    printf(
                                        /* translators: 1: count that turned out fine, 2: count that turned out bad. */
                                        esc_html__( '%1$d turned out fine, %2$d turned out bad', 'mighty-shield' ),
                                        (int) $approved,
                                        (int) $bad
                                    );
                                    ?>
                                </span>
                            <?php endif; ?>
                        <?php endif; ?>
                    </td>
                </tr>

            <?php endforeach; ?>

            </tbody>
        </table>
        </div>

        <?php /* One island for the page rather than a copy of the catalogue on
                 every row. Same pattern as the Dashboard chart's data block. */ ?>
        <script type="application/json" id="mshield-action-detail"><?php echo wp_json_encode( $mshield_action_detail ); ?></script>

        <?php
        /* What enforcing would have done to orders you have already taken.
           Sits directly under the thresholds because it is the answer to the
           question those thresholds raise, and a merchant should not have to
           go to another screen to find out what a number they just typed
           would cost them. */
        $mshield_fc  = \MightyShield\Includes\forecast::run( 30 );
        $mshield_say = \MightyShield\Includes\forecast::summary( $mshield_fc );
        $mshield_ref = $mshield_fc['actions'][ actions::REJECT ] ?? null;
        ?>

        <div class="mshield-card" style="margin-top:18px;">

            <h2 class="mshield-card-title">
                <?php esc_html_e( 'Enforcement Audit', 'mighty-shield' ); ?>
            </h2>

            <?php if( '' === $mshield_say ) : ?>

                <p class="description">
                    <?php
                    printf(
                        /* translators: %s: number of orders rated so far. */
                        esc_html__( 'Not enough rated orders yet to say anything useful — there are %s, and this needs at least 20. Leave MightyShield observing and come back; a forecast built on a handful of orders is a number pretending to be an answer.', 'mighty-shield' ),
                        esc_html( number_format_i18n( (int) $mshield_fc['rated'] ) )
                    );
                    ?>
                </p>

            <?php else : ?>

                <p class="description"><strong><?php echo esc_html( $mshield_say ); ?></strong></p>

                <?php if( $mshield_ref && $mshield_ref['total'] > 0 ) : ?>
                    <table class="mshield-table">
                        <thead>
                            <tr>
                                <th><?php esc_html_e( 'Orders that would be refused', 'mighty-shield' ); ?></th>
                                <th style="width:150px;"><?php esc_html_e( 'How they turned out', 'mighty-shield' ); ?></th>
                            </tr>
                        </thead>
                        <tbody>
                            <tr>
                                <td><?php esc_html_e( 'Charged back, or you marked them fraud', 'mighty-shield' ); ?></td>
                                <td><strong><?php echo esc_html( number_format_i18n( $mshield_ref['bad'] ) ); ?></strong></td>
                            </tr>
                            <tr>
                                <td><?php esc_html_e( 'Completed normally — real customers you would have lost', 'mighty-shield' ); ?></td>
                                <td><strong><?php echo esc_html( number_format_i18n( $mshield_ref['good'] ) ); ?></strong></td>
                            </tr>
                            <tr>
                                <td><?php esc_html_e( 'Refunded, which is usually ordinary retail rather than fraud', 'mighty-shield' ); ?></td>
                                <td><?php echo esc_html( number_format_i18n( $mshield_ref['refunded'] ) ); ?></td>
                            </tr>
                            <tr>
                                <td><?php esc_html_e( 'No outcome recorded yet', 'mighty-shield' ); ?></td>
                                <td><?php echo esc_html( number_format_i18n( $mshield_ref['unknown'] ) ); ?></td>
                            </tr>
                        </tbody>
                    </table>
                <?php endif; ?>

                <p class="mshield-hint" style="margin-top:10px">
                    <?php esc_html_e( 'Worked out by re-rating the orders you have already taken against the thresholds above. Orders stopped by a check that decides on its own — a filled trap field, a browser announcing itself as software — are counted as refused whatever you set, because no threshold can overrule those.', 'mighty-shield' ); ?>
                </p>

                <?php if( ! empty( $mshield_fc['capped'] ) ) : ?>
                    <p class="mshield-hint">
                        <?php
                        printf(
                            /* translators: %s: number of orders. */
                            esc_html__( 'Based on the most recent %s rated orders.', 'mighty-shield' ),
                            esc_html( number_format_i18n( \MightyShield\Includes\forecast::MAX_ROWS ) )
                        );
                        ?>
                    </p>
                <?php endif; ?>

            <?php endif; ?>

        </div>

    </div>

    <div class="mshield-section">

        <h2><?php esc_html_e( 'Store API Firewall', 'mighty-shield' ); ?></h2>

        <p class="description"><?php esc_html_e( 'Controls access to the WooCommerce Store API cart and checkout endpoints (/wc/store/v1/…). Choose the mode that matches your checkout.', 'mighty-shield' ); ?></p>

        <table class="form-table" role="presentation">
            <tr>
                <th scope="row"><?php esc_html_e( 'Block Store API', 'mighty-shield' ); ?></th>
                <td>
                    <label>
                        <input type="hidden" name="mshield_block_store_api" value="no" />
                        <input type="checkbox" name="mshield_block_store_api" value="yes" <?php checked( settings::get( 'mshield_block_store_api' ), 'yes' ); ?> />
                        <?php esc_html_e( 'Enable Store API access control.', 'mighty-shield' ); ?>
                    </label>
                </td>
            </tr>
            <tr>
                <th scope="row"><?php esc_html_e( 'Firewall mode', 'mighty-shield' ); ?></th>
                <td>
                    <?php \MightyShield\Admin\admin_page::radios( 'mshield_firewall_mode', [
                        'whitelist' => __( 'Classic checkout: block all non-allowlisted IPs', 'mighty-shield' ),
                        'blocklist' => __( 'Block/One-page checkout: allow shoppers, block only blocklisted IPs', 'mighty-shield' ),
                    ], settings::get( 'mshield_firewall_mode' ), [], __( 'Store API firewall mode', 'mighty-shield' ) ); ?>
                    <p class="description"><?php esc_html_e( 'On a block checkout the firewall steps aside for the cart and checkout in either mode.', 'mighty-shield' ); ?></p>
                </td>
            </tr>
            <tr>
                <th scope="row"><?php esc_html_e( 'Block checkout', 'mighty-shield' ); ?></th>
                <td>
                    <label>
                        <input type="hidden" name="mshield_store_api_checks" value="no" />
                        <input type="checkbox" name="mshield_store_api_checks" value="yes" <?php checked( settings::get( 'mshield_store_api_checks' ), 'yes' ); ?> />
                        <?php esc_html_e( 'Run the fraud checks on the block-based checkout too.', 'mighty-shield' ); ?>
                    </label>
                </td>
            </tr>
        </table>

    </div>

    <?php
    $cap_provider = settings::get( 'mshield_captcha_provider' );
    $cap_hide     = function( $key ) use ( $cap_provider ) {
        // Still hidden server-side, so switching provider does not flash the
        // wrong keys on load -- and now also carrying the attribute
        // initReveal() watches, which replaced this view's own copy of a
        // show/hide script. See assets/js/mshield-admin.js.
        return ' data-ms-show-when="mshield_captcha_provider:' . esc_attr( $key ) . '"'
            . ( $cap_provider === $key ? '' : ' hidden' );
    };
    ?>

    <div class="mshield-section">

        <h2><?php esc_html_e( 'Bot Challenge', 'mighty-shield' ); ?></h2>

        <?php
        /* What it has actually been doing. The plugin recommends this control
           above all the others and used to show nothing at all about whether it
           was working -- while AI and address verification each get a Test
           Connection button. Everything here was already being recorded. */
        $mshield_cap = \MightyShield\Protection\captcha::status();
        ?>

        <div class="mshield-banner<?php echo $mshield_cap['ready'] ? '' : ' is-warning'; ?>" style="margin-bottom:16px">
            <div>
                <?php if( ! $mshield_cap['ready'] ) : ?>

                    <strong><?php esc_html_e( 'Inactive', 'mighty-shield' ); ?></strong>

                <?php else : ?>

                    <strong><?php esc_html_e( 'Active', 'mighty-shield' ); ?></strong>
                    <?php
                    printf(
                        /* translators: 1: number refused, 2: number unconfirmed, 3: number of days. */
                        esc_html__( 'In the last %3$d days it turned away %1$d visitors, and %2$d more could not be confirmed either way.', 'mighty-shield' ),
                        (int) $mshield_cap['refused'],
                        (int) $mshield_cap['unconfirmed'],
                        (int) $mshield_cap['days']
                    );
                    ?>

                    <?php if( (int) $mshield_cap['unconfirmed'] > 0 && (int) $mshield_cap['refused'] === 0 ) : ?>
                        <br />
                        <?php esc_html_e( 'Nothing has been turned away, which usually means the widget is not reaching your forms rather than that nobody has tried. Check the Logs tab, filtered to Needs attention.', 'mighty-shield' ); ?>
                    <?php endif; ?>

                    <?php if( ! empty( $mshield_cap['open'] ) ) : ?>
                        <br />
                        <strong><?php esc_html_e( 'Currently letting everybody through on:', 'mighty-shield' ); ?></strong>
                        <?php echo esc_html( implode( ', ', $mshield_cap['open'] ) ); ?>.
                        <?php esc_html_e( 'A run of failures from different networks with none passing means the keys are the likelier fault, so it stopped refusing people there. One success puts it back.', 'mighty-shield' ); ?>
                    <?php endif; ?>

                <?php endif; ?>
            </div>
        </div>

        <p class="description">
            <?php esc_html_e( 'A challenge from Cloudflare or Google, shown to visitors so software can be told apart from people. It guards checkout and, below, the other places spam arrives.', 'mighty-shield' ); ?>
        </p>

        <table class="form-table" role="presentation">
            <tr>
                <th scope="row"><?php esc_html_e( 'Provider', 'mighty-shield' ); ?></th>
                <td>
                    <?php \MightyShield\Admin\admin_page::radios( 'mshield_captcha_provider', [
                        'off'          => __( 'Off', 'mighty-shield' ),
                        'turnstile'    => __( 'Cloudflare Turnstile', 'mighty-shield' ),
                        'recaptcha_v3' => __( 'Google reCAPTCHA v3', 'mighty-shield' ),
                    ], $cap_provider, [], __( 'Bot challenge provider', 'mighty-shield' ) ); ?>
                </td>
            </tr>

            <?php /* ONE key pair, not one per provider. Both providers use the
                     same two option names, so rendering a hidden duplicate of
                     each would post twice -- and the hidden copy, being last in
                     the DOM, would overwrite whatever was typed in the visible
                     one. The AI tab can get away with per-provider rows because
                     each provider there has its own option. */ ?>
            <tr class="mshield-cap-keys" data-ms-show-when="mshield_captcha_provider:!off"<?php echo $cap_provider === 'off' ? ' hidden' : ''; ?>>
                <th scope="row"><?php esc_html_e( 'Site key', 'mighty-shield' ); ?></th>
                <td>
                    <input type="text" name="mshield_captcha_site_key" class="regular-text"
                           value="<?php echo esc_attr( settings::get( 'mshield_captcha_site_key' ) ); ?>" />
                    <p class="description mshield-cap-p-turnstile"<?php echo $cap_hide( 'turnstile' ); // phpcs:ignore WordPress.Security.EscapeOutput.OutputNotEscaped -- escaped in the closure above ?>>
                        <?php esc_html_e( 'From the Cloudflare dashboard, under Turnstile.', 'mighty-shield' ); ?>
                    </p>
                    <p class="description mshield-cap-p-recaptcha_v3"<?php echo $cap_hide( 'recaptcha_v3' ); // phpcs:ignore WordPress.Security.EscapeOutput.OutputNotEscaped -- escaped in the closure above ?>>
                        <?php esc_html_e( 'From the Google reCAPTCHA admin console. Must be a v3 key.', 'mighty-shield' ); ?>
                    </p>
                </td>
            </tr>
            <tr class="mshield-cap-keys" data-ms-show-when="mshield_captcha_provider:!off"<?php echo $cap_provider === 'off' ? ' hidden' : ''; ?>>
                <th scope="row"><?php esc_html_e( 'Secret key', 'mighty-shield' ); ?></th>
                <td>
                    <input type="password" name="mshield_captcha_secret_key" class="regular-text" value="" autocomplete="off"
                           placeholder="<?php echo settings::get( 'mshield_captcha_secret_key' ) !== '' ? esc_attr__( 'saved, leave blank to keep', 'mighty-shield' ) : ''; ?>" />
                </td>
            </tr>

            <tr class="mshield-cap-keys" data-ms-show-when="mshield_captcha_provider:!off"<?php echo $cap_provider === 'off' ? ' hidden' : ''; ?>>
                <th scope="row"><?php esc_html_e( 'Test Challenge', 'mighty-shield' ); ?></th>
                <td>
                    <?php \MightyShield\Admin\admin_page::test_button(
                        'captcha',
                        __( 'Asks your provider whether it accepts the saved secret key. Save first.', 'mighty-shield' ),
                        __( 'Test Challenge', 'mighty-shield' )
                    ); ?>
                </td>
            </tr>

            <tr>
                <th scope="row"><?php esc_html_e( 'Other challenges', 'mighty-shield' ); ?></th>
                <td>
    <?php
    /* Two lists, deliberately kept apart.
       known_conflicts() is a statement of fact: that plugin defines a symbol
       only it defines, and it is challenging the same forms. looks_like_captcha()
       is a prompt to look: it matched a plugin header, which finds the long tail
       no symbol list will cover but will also flag something that merely
       integrates with a captcha elsewhere. Presenting the second as a fault
       would be accusing merchants of problems they do not have. */
    $mshield_cap_certain = \MightyShield\Protection\captcha::known_conflicts();
    $mshield_cap_maybe   = \MightyShield\Protection\captcha::looks_like_captcha();
    ?>

    <?php if( ! empty( $mshield_cap_certain ) ) : ?>
        <div class="mshield-banner is-danger">
            <div>
                <strong><?php esc_html_e( 'Another bot challenge is running', 'mighty-shield' ); ?></strong>
                <p>
                    <?php
                    printf(
                        /* translators: %s: comma-separated plugin names. */
                        esc_html__( '%s also challenges visitors. Two challenges on one form compete for the same token: each issues its own widget, the provider answers one of them, and the loser sees an empty field on a form it believes it rendered. That is indistinguishable from a shopper running an ad blocker, so one of the two will intermittently let through what the other refuses. Run one or the other.', 'mighty-shield' ),
                        esc_html( implode( ', ', $mshield_cap_certain ) )
                    );
                    ?>
                </p>
            </div>
        </div>
    <?php endif; ?>

    <?php if( ! empty( $mshield_cap_maybe ) ) : ?>
        <div class="mshield-banner is-warning">
            <div>
                <strong><?php esc_html_e( 'Worth checking for a second challenge', 'mighty-shield' ); ?></strong>
                <p>
                    <?php
                    printf(
                        /* translators: %s: comma-separated plugin names. */
                        esc_html__( 'These active plugins mention a captcha: %s. That does not mean they clash. It matters only where one of them challenges a form MightyShield also covers, which is the login, registration, password reset, comment and checkout forms below. If one of them does, turn that surface off in one place or the other.', 'mighty-shield' ),
                        esc_html( implode( ', ', $mshield_cap_maybe ) )
                    );
                    ?>
                </p>
            </div>
        </div>
    <?php endif; ?>

    <p class="description">
        <?php esc_html_e( 'A plugin list will not find every challenge. reCAPTCHA and Turnstile are often added by hand, in a theme or a child theme, by a page builder, or at the CDN. Before switching a surface on below, view that page while signed out and look for a challenge widget or a Cloudflare badge in the corner. If one is already there, leave that surface off here: a second challenge on the same form makes both less reliable, not more.', 'mighty-shield' ); ?>
    </p>
                </td>
            </tr>

            <tr>
                <th scope="row"><?php esc_html_e( 'Where it applies (always on)', 'mighty-shield' ); ?></th>
                <td>
                    <?php
                    $cap_surfaces = [
                        'mshield_captcha_on_login'        => __( 'Login', 'mighty-shield' ),
                        'mshield_captcha_on_register'     => __( 'Registration', 'mighty-shield' ),
                        'mshield_captcha_on_lostpassword' => __( 'Lost password', 'mighty-shield' ),
                        'mshield_captcha_on_comments'     => __( 'Comments', 'mighty-shield' ),
                    ];
                    foreach( $cap_surfaces as $opt => $label ) : ?>
                        <label style="display:block;margin-bottom:5px">
                            <input type="hidden" name="<?php echo esc_attr( $opt ); ?>" value="no" />
                            <input type="checkbox" name="<?php echo esc_attr( $opt ); ?>" value="yes"
                                   <?php checked( settings::get( $opt ), 'yes' ); ?> />
                            <?php echo esc_html( $label ); ?>
                        </label>
                    <?php endforeach; ?>
                </td>
            </tr>

        </table>

    </div>

    <?php /* The "Failed Card Checks" section that used to sit here is gone.
             It was one checkbox deciding the fate of five different findings --
             address mismatch, security code mismatch, a prepaid card, the
             processor's own risk rating, the issuing country -- and it held the
             order itself, around the risk levels above rather than through
             them. Each of those is now a row on the Scoring tab with its own
             weight, and what happens to the resulting rating is decided here,
             in one place, like everything else. */ ?>

    <div class="mshield-section">

        <h2><?php esc_html_e( 'Refusals', 'mighty-shield' ); ?></h2>

        <table class="form-table" role="presentation">
            <tr>
                <th scope="row"><?php esc_html_e( 'Slow down refusals', 'mighty-shield' ); ?></th>
                <td>
                    <label>
                        <input type="checkbox" name="mshield_tarpit_enabled" value="yes"
                               <?php checked( settings::get( 'mshield_tarpit_enabled' ) === 'yes' ); ?> />
                        <?php esc_html_e( 'Delay refused checkouts by a random amount', 'mighty-shield' ); ?>
                    </label>
                    <p class="description">
                        <?php esc_html_e( 'Automated card testing depends on getting a fast, consistent answer. Refusing slowly, with a message that varies and reads like an ordinary bank decline, means an attacker cannot tell what tripped or time their way around it.', 'mighty-shield' ); ?>
                    </p>
                    <p>
                        <label>
                            <?php esc_html_e( 'Between', 'mighty-shield' ); ?>
                            <input type="number" min="0" max="30000" class="small-text"
                                   name="mshield_tarpit_min_ms"
                                   value="<?php echo esc_attr( (int) settings::get( 'mshield_tarpit_min_ms' ) ); ?>" />
                        </label>
                        <label>
                            <?php esc_html_e( 'and', 'mighty-shield' ); ?>
                            <input type="number" min="0" max="30000" class="small-text"
                                   name="mshield_tarpit_max_ms"
                                   value="<?php echo esc_attr( (int) settings::get( 'mshield_tarpit_max_ms' ) ); ?>" />
                            <?php esc_html_e( 'milliseconds', 'mighty-shield' ); ?>
                        </label>
                    </p>
                </td>
            </tr>

            <tr>
                <th scope="row"><?php esc_html_e( 'What a refused customer reads', 'mighty-shield' ); ?></th>
                <td>
                    <ul class="mshield-examples">
                        <?php foreach( response::refusal_messages() as $mshield_example ) : ?>
                            <li><?php echo esc_html( $mshield_example ); ?></li>
                        <?php endforeach; ?>
                    </ul>

                    <?php if( trim( (string) settings::get( 'mshield_refusal_note' ) ) === '' ) : ?>
                        <div class="mshield-banner is-warning"><div><?php esc_html_e( 'Add how to reach you. Every refusal asks the customer to contact you, and without this line they have nothing to contact you with. A real customer who is refused will otherwise keep trying, and each attempt counts against them.', 'mighty-shield' ); ?></div></div>
                    <?php endif; ?>

                    <p>
                        <label for="mshield_refusal_note">
                            <strong><?php esc_html_e( 'Add your own line to the end of every refusal', 'mighty-shield' ); ?></strong>
                        </label>
                    </p>

                    <textarea name="mshield_refusal_note" id="mshield_refusal_note" rows="3" class="large-text"
                              placeholder="<?php esc_attr_e( 'Need help with this order? Call us on &lt;a href=&quot;tel:5551234567&quot;&gt;(555) 123-4567&lt;/a&gt;.', 'mighty-shield' ); ?>"><?php
                        echo esc_textarea( settings::get( 'mshield_refusal_note' ) );
                    ?></textarea>
                </td>
            </tr>
        </table>


    </div>

    <?php /* Outside the last section, so the Save is not trapped inside that
             card. The same bar every settings tab ends with. */ ?>
    <?php \MightyShield\Admin\admin_page::save_bar(); ?>

</form>
