<?php
/**
 * Customers tab.
 *
 * "Why can this customer not check out?" -- the first question a merchant asks
 * when a real person is stopped, and until now the answer was spread across
 * the log, the blocklist, a rate-limit table and a hashed identity table with
 * no screen at all. This puts it in one place, in plain words, next to the
 * three things that can be done about it.
 *
 * Identities are stored hashed, so a customer can only be found by typing
 * their email or phone. There is no list to browse, on purpose.
 *
 * @package MightyShield
 * @since   3.1.0
 */

if( ! defined( 'WPINC' ) ) { die; }

use MightyShield\Admin\customer_lookup;
use MightyShield\Includes\customer_standing;
use MightyShield\Includes\entities;
use MightyShield\Includes\risk_levels;
use MightyShield\Includes\settings;

// phpcs:disable WordPress.Security.NonceVerification.Recommended -- a read-only lookup driven by the query string
$mshield_email = isset( $_GET['email'] ) ? sanitize_email( wp_unslash( $_GET['email'] ) ) : '';
$mshield_phone = isset( $_GET['phone'] ) ? sanitize_text_field( wp_unslash( $_GET['phone'] ) ) : '';
// phpcs:enable WordPress.Security.NonceVerification.Recommended

$mshield_looked = $mshield_email !== '' || $mshield_phone !== '';
$mshield_data   = $mshield_looked ? customer_standing::lookup( $mshield_email, $mshield_phone ) : null;

$mshield_date = static function( $utc ) {
    $ts = $utc ? (int) strtotime( $utc . ' UTC' ) : 0;
    return $ts > 0 ? wp_date( get_option( 'date_format' ), $ts ) : '—';
};

$mshield_half_life_days = max( 1, (int) round( entities::refusal_half_life() / DAY_IN_SECONDS ) );
?>

<div class="mshield-section">
    <h2><?php esc_html_e( 'Customers', 'mighty-shield' ); ?></h2>
    <p class="description"><?php esc_html_e( 'Gather more information around why a customer is being stopped at checkout.', 'mighty-shield' ); ?></p>

    <form method="get" class="mshield-filters mshield-lookup">
        <input type="hidden" name="page" value="mighty-shield" />
        <input type="hidden" name="tab" value="customers" />

        <div class="mshield-search">
            <svg width="15" height="15" viewBox="0 0 24 24" fill="none" stroke="var(--fg-3)" stroke-width="2"><circle cx="11" cy="11" r="7"></circle><path d="M20 20l-4-4"></path></svg>
            <label class="screen-reader-text" for="mshield-customer-email"><?php esc_html_e( 'Email address', 'mighty-shield' ); ?></label>
            <input type="email" name="email" id="mshield-customer-email" value="<?php echo esc_attr( $mshield_email ); ?>" class="mshield-input" placeholder="<?php esc_attr_e( 'Email address', 'mighty-shield' ); ?>" />
        </div>

        <label class="screen-reader-text" for="mshield-customer-phone"><?php esc_html_e( 'Phone number', 'mighty-shield' ); ?></label>
        <input type="tel" name="phone" id="mshield-customer-phone" value="<?php echo esc_attr( $mshield_phone ); ?>" class="mshield-input" placeholder="<?php esc_attr_e( 'Phone number (optional)', 'mighty-shield' ); ?>" />

        <button type="submit" class="mshield-btn is-primary"><?php esc_html_e( 'Look up', 'mighty-shield' ); ?></button>
        <?php if( $mshield_looked ) : ?>
            <a href="<?php echo esc_url( customer_lookup::url() ); ?>" class="mshield-btn"><?php esc_html_e( 'Clear', 'mighty-shield' ); ?></a>
        <?php endif; ?>
    </form>
</div>

<?php if( $mshield_looked && empty( $mshield_data['set'] ) ) : ?>

    <div class="mshield-banner is-warning"><div><?php esc_html_e( 'That is not an email address or phone number MightyShield can read. Check it and try again.', 'mighty-shield' ); ?></div></div>

<?php elseif( $mshield_looked ) :

    $mshield_findings = $mshield_data['findings'];
    $mshield_tone     = $mshield_findings[0][0] ?? 'ok';
    $mshield_heads    = [
        'danger' => [ 'is-danger', __( 'Likely to be stopped', 'mighty-shield' ) ],
        'warn'   => [ 'is-warn', __( 'May be held for review', 'mighty-shield' ) ],
        'ok'     => [ 'is-ok', __( 'Nothing holding them back', 'mighty-shield' ) ],
    ];
    $mshield_head  = $mshield_heads[ $mshield_tone ] ?? $mshield_heads['ok'];
    $mshield_pass  = $mshield_data['pass'];
    $mshield_who   = $mshield_email !== '' ? $mshield_email : $mshield_phone;
    $mshield_has_refusals = false;

    foreach( $mshield_data['rows'] as $mshield_row ) {
        if( entities::refusal_penalty( $mshield_row ) > 0 ) $mshield_has_refusals = true;
    }

    $mshield_clearable = $mshield_has_refusals || ! empty( $mshield_data['temp'] ) || (int) $mshield_data['declines'] > 0;
    foreach( $mshield_data['blocks'] as $mshield_block ) {
        if( $mshield_block['reason'] === customer_standing::REVIEW_BLOCK_REASON ) $mshield_clearable = true;
    }
?>

<div class="mshield-stack mshield-customer">

    <div class="mshield-card">
        <div class="mshield-standing">
            <span class="mshield-pill <?php echo esc_attr( $mshield_head[0] ); ?>"><span class="dot"></span><?php echo esc_html( $mshield_head[1] ); ?></span>
            <h3 class="mshield-card-title"><?php echo esc_html( $mshield_who ); ?></h3>
            <?php if( $mshield_data['account'] ) : ?>
                <span class="ms-account"><?php
                    /* translators: %s: account display name. */
                    echo esc_html( sprintf( __( 'Account: %s', 'mighty-shield' ), $mshield_data['account']->display_name ) );
                ?></span>
            <?php endif; ?>
        </div>
        <p class="description"><?php esc_html_e( 'What MightyShield remembers about this customer, and what each thing does to their next checkout. That checkout is also scored on itself, so this is the part a reviewer can change.', 'mighty-shield' ); ?></p>

        <ul class="mshield-findings">
            <?php foreach( $mshield_findings as [ $mshield_ftone, $mshield_title, $mshield_detail, $mshield_cost ] ) : ?>
                <li class="is-<?php echo esc_attr( $mshield_ftone ); ?>">
                    <span class="ms-mark" aria-hidden="true"></span>
                    <span class="ms-body">
                        <span class="ms-what"><?php echo esc_html( $mshield_title ); ?></span>
                        <span class="ms-detail"><?php echo esc_html( $mshield_detail ); ?></span>
                    </span>
                    <?php if( $mshield_cost !== '' ) : ?>
                        <span class="ms-cost"><?php echo esc_html( $mshield_cost ); ?></span>
                    <?php endif; ?>
                </li>
            <?php endforeach; ?>
        </ul>
    </div>

    <div class="mshield-card">
        <h3 class="mshield-card-title"><?php esc_html_e( 'Let them back in', 'mighty-shield' ); ?></h3>
        <p class="description"><?php esc_html_e( 'Each action is recorded in the log with your name.', 'mighty-shield' ); ?></p>

        <div class="mshield-actionrows">

            <div class="mshield-actionrow">
                <div class="ms-body">
                    <span class="ms-what"><?php esc_html_e( 'Clear refused checkouts', 'mighty-shield' ); ?></span>
                    <span class="ms-detail"><?php esc_html_e( 'Forgets the refusals on their email, phone, address and device, the payment declines counted against their mailbox, any temporary block, and any blocklist entry made when one of their orders was blocked in review. A Fraud verdict and a chargeback stay.', 'mighty-shield' ); ?></span>
                </div>
                <form method="post" action="<?php echo esc_url( admin_url( 'admin-post.php' ) ); ?>">
                    <?php wp_nonce_field( 'mshield_customer_action' ); ?>
                    <input type="hidden" name="action" value="mshield_customer_action" />
                    <input type="hidden" name="do" value="forgive" />
                    <input type="hidden" name="email" value="<?php echo esc_attr( $mshield_email ); ?>" />
                    <input type="hidden" name="phone" value="<?php echo esc_attr( $mshield_phone ); ?>" />
                    <button type="submit" class="mshield-btn<?php echo $mshield_clearable ? ' is-primary' : ''; ?>"<?php disabled( ! $mshield_clearable ); ?>><?php esc_html_e( 'Clear', 'mighty-shield' ); ?></button>
                </form>
            </div>

            <div class="mshield-actionrow">
                <div class="ms-body">
                    <span class="ms-what"><?php echo esc_html( $mshield_pass ? __( 'Extend their trusted-customer pass', 'mighty-shield' ) : __( 'Trust this customer', 'mighty-shield' ) ); ?></span>
                    <span class="ms-detail"><?php esc_html_e( 'For as long as you choose, a checkout that would have been refused is held for review instead, before any payment is taken. It never approves an order by itself. Signed in to their own account, they also get the returning-customer credit.', 'mighty-shield' ); ?></span>
                </div>
                <form method="post" action="<?php echo esc_url( admin_url( 'admin-post.php' ) ); ?>">
                    <?php wp_nonce_field( 'mshield_customer_action' ); ?>
                    <input type="hidden" name="action" value="mshield_customer_action" />
                    <input type="hidden" name="do" value="trust" />
                    <input type="hidden" name="email" value="<?php echo esc_attr( $mshield_email ); ?>" />
                    <input type="hidden" name="phone" value="<?php echo esc_attr( $mshield_phone ); ?>" />
                    <label class="screen-reader-text" for="mshield-trust-days"><?php esc_html_e( 'How long to trust them', 'mighty-shield' ); ?></label>
                    <select name="days" id="mshield-trust-days" class="mshield-select">
                        <?php foreach( customer_standing::PASS_CHOICES as $mshield_days ) : ?>
                            <option value="<?php echo esc_attr( $mshield_days ); ?>" <?php selected( $mshield_days, customer_standing::clean_pass_days() ); ?>><?php
                                /* translators: %d: number of days. */
                                echo esc_html( sprintf( _n( '%d day', '%d days', $mshield_days, 'mighty-shield' ), $mshield_days ) );
                            ?></option>
                        <?php endforeach; ?>
                    </select>
                    <button type="submit" class="mshield-btn<?php echo $mshield_pass ? '' : ' is-primary'; ?>"><?php echo esc_html( $mshield_pass ? __( 'Extend', 'mighty-shield' ) : __( 'Trust', 'mighty-shield' ) ); ?></button>
                </form>
            </div>

            <?php if( $mshield_pass ) : ?>
            <div class="mshield-actionrow">
                <div class="ms-body">
                    <span class="ms-what"><?php esc_html_e( 'Stop trusting this customer', 'mighty-shield' ); ?></span>
                    <span class="ms-detail"><?php esc_html_e( 'Their next checkout is scored like anyone else\'s. Marking one of their orders as fraud does this too.', 'mighty-shield' ); ?></span>
                </div>
                <form method="post" action="<?php echo esc_url( admin_url( 'admin-post.php' ) ); ?>">
                    <?php wp_nonce_field( 'mshield_customer_action' ); ?>
                    <input type="hidden" name="action" value="mshield_customer_action" />
                    <input type="hidden" name="do" value="revoke" />
                    <input type="hidden" name="email" value="<?php echo esc_attr( $mshield_email ); ?>" />
                    <input type="hidden" name="phone" value="<?php echo esc_attr( $mshield_phone ); ?>" />
                    <button type="submit" class="mshield-btn" onclick="return confirm('<?php echo esc_js( __( 'Stop trusting this customer?', 'mighty-shield' ) ); ?>');"><?php esc_html_e( 'Stop trusting', 'mighty-shield' ); ?></button>
                </form>
            </div>
            <?php endif; ?>

        </div>
    </div>

    <?php if( ! empty( $mshield_data['rows'] ) ) :
        // The normalised values -- what was actually matched, so "Email root"
        // shows the alias-free mailbox rather than repeating the typed email.
        $mshield_shown = $mshield_data['set'];
    ?>
    <div class="mshield-card is-flush">
        <div class="mshield-card-head">
            <h3 class="mshield-card-title"><?php esc_html_e( 'What is on record', 'mighty-shield' ); ?></h3>
        </div>
        <div class="mshield-tablewrap">
            <table class="mshield-table">
                <thead>
                    <tr>
                        <th scope="col"><?php esc_html_e( 'Identity', 'mighty-shield' ); ?></th>
                        <th scope="col"><?php esc_html_e( 'Refused', 'mighty-shield' ); ?></th>
                        <th scope="col"><?php esc_html_e( 'Refusal cost now', 'mighty-shield' ); ?></th>
                        <th scope="col"><?php esc_html_e( 'Standing', 'mighty-shield' ); ?></th>
                        <th scope="col"><?php esc_html_e( 'Paid orders', 'mighty-shield' ); ?></th>
                        <th scope="col"><?php esc_html_e( 'Fraud verdicts', 'mighty-shield' ); ?></th>
                        <th scope="col"><?php esc_html_e( 'Chargebacks', 'mighty-shield' ); ?></th>
                        <th scope="col"><?php esc_html_e( 'Trusted until', 'mighty-shield' ); ?></th>
                        <th scope="col"><?php esc_html_e( 'Last seen', 'mighty-shield' ); ?></th>
                    </tr>
                </thead>
                <tbody>
                    <?php foreach( [ 'email', 'email_root', 'phone' ] as $mshield_type ) :
                        if( ! isset( $mshield_data['rows'][ $mshield_type ] ) ) continue;
                        $mshield_row     = $mshield_data['rows'][ $mshield_type ];
                        $mshield_penalty = entities::refusal_penalty( $mshield_row );
                        $mshield_rep     = entities::effective_reputation( $mshield_row );
                        $mshield_until   = entities::pass_until( $mshield_row );
                        $mshield_rep_cls = $mshield_rep <= entities::BAD_REPUTATION ? 'is-danger' : ( $mshield_rep >= entities::GOOD_REPUTATION ? 'is-ok' : '' );
                    ?>
                    <tr>
                        <td>
                            <span class="mshield-cell-label"><?php echo esc_html( entities::TYPES[ $mshield_type ] ?? $mshield_type ); ?></span>
                            <code><?php echo esc_html( $mshield_shown[ $mshield_type ] ?? '' ); ?></code>
                        </td>
                        <td><?php echo esc_html( number_format_i18n( (int) $mshield_row['refused_count'] ) ); ?></td>
                        <td><span class="mshield-readout<?php echo $mshield_penalty > 0 ? ' is-warn' : ''; ?>"><?php echo esc_html( $mshield_penalty > 0 ? '−' . number_format_i18n( $mshield_penalty, 1 ) : '0' ); ?></span></td>
                        <td><span class="mshield-readout <?php echo esc_attr( $mshield_rep_cls ); ?>"><?php echo esc_html( number_format_i18n( $mshield_rep, 1 ) ); ?></span></td>
                        <td><?php echo esc_html( number_format_i18n( (int) $mshield_row['order_count'] ) ); ?></td>
                        <td><?php echo esc_html( number_format_i18n( (int) $mshield_row['denied_count'] ) ); ?></td>
                        <td><?php echo esc_html( number_format_i18n( (int) $mshield_row['chargeback_count'] ) ); ?></td>
                        <td><?php echo esc_html( $mshield_until > 0 ? wp_date( get_option( 'date_format' ), $mshield_until ) : '—' ); ?></td>
                        <td><?php echo esc_html( $mshield_date( (string) $mshield_row['last_seen'] ) ); ?></td>
                    </tr>
                    <?php endforeach; ?>
                </tbody>
            </table>
        </div>
        <p class="description mshield-card-foot"><?php
            echo esc_html( sprintf(
                /* translators: 1: the "poor history" line, 2: number of days. */
                __( 'Standing is what people and processors said about their orders, less what refusals cost now. At %1$s or below, every checkout from this identity is marked as having a poor history. Refusal costs halve every %2$d days.', 'mighty-shield' ),
                number_format_i18n( entities::BAD_REPUTATION ),
                $mshield_half_life_days
            ) );
        ?></p>
    </div>
    <?php endif; ?>

    <div class="mshield-card is-flush">
        <div class="mshield-card-head">
            <h3 class="mshield-card-title"><?php esc_html_e( 'Their orders', 'mighty-shield' ); ?></h3>
        </div>
        <?php if( empty( $mshield_data['orders'] ) ) : ?>
            <p class="mshield-empty is-padded"><?php esc_html_e( 'No orders on record. A refused checkout never becomes an order, so a customer who was only ever refused has none.', 'mighty-shield' ); ?></p>
        <?php else : ?>
        <div class="mshield-tablewrap">
            <table class="mshield-table">
                <thead>
                    <tr>
                        <th scope="col"><?php esc_html_e( 'Order', 'mighty-shield' ); ?></th>
                        <th scope="col"><?php esc_html_e( 'Placed', 'mighty-shield' ); ?></th>
                        <th scope="col"><?php esc_html_e( 'Status', 'mighty-shield' ); ?></th>
                        <th scope="col"><?php esc_html_e( 'Rating', 'mighty-shield' ); ?></th>
                        <th scope="col"><?php esc_html_e( 'Your verdict', 'mighty-shield' ); ?></th>
                    </tr>
                </thead>
                <tbody>
                    <?php foreach( $mshield_data['orders'] as $mshield_order ) :
                        $mshield_level   = (string) $mshield_order->get_meta( '_mshield_risk_level' );
                        $mshield_trust   = $mshield_order->get_meta( '_mshield_risk_trust' );
                        $mshield_verdict = \MightyShield\Protection\outcomes::verdict( $mshield_order );
                        $mshield_cleared = '';
                        if( $mshield_level !== '' ) list( $mshield_trust, $mshield_level, $mshield_cleared ) = \MightyShield\Includes\trust_badge::shown( $mshield_order, $mshield_trust, $mshield_level );
                        $mshield_placed  = $mshield_order->get_date_created();
                    ?>
                    <tr>
                        <td><a href="<?php echo esc_url( $mshield_order->get_edit_order_url() ); ?>">#<?php echo esc_html( $mshield_order->get_order_number() ); ?></a></td>
                        <td><?php echo esc_html( $mshield_placed ? wp_date( get_option( 'date_format' ), $mshield_placed->getTimestamp() ) : '—' ); ?></td>
                        <td><?php echo esc_html( wc_get_order_status_name( $mshield_order->get_status() ) ); ?></td>
                        <td<?php echo $mshield_cleared !== '' ? ' title="' . esc_attr( $mshield_cleared ) . '"' : ''; ?>><?php
                            echo esc_html( $mshield_level !== ''
                                ? sprintf( '%s/100 · %s', number_format_i18n( (float) $mshield_trust ), risk_levels::label( $mshield_level ) )
                                : '—' );
                        ?></td>
                        <td>
                            <?php if( $mshield_verdict === 'clean' ) : ?>
                                <span class="mshield-pill is-ok"><span class="dot"></span><?php esc_html_e( 'Clean', 'mighty-shield' ); ?></span>
                            <?php elseif( $mshield_verdict === 'fraud' ) : ?>
                                <span class="mshield-pill is-danger"><span class="dot"></span><?php esc_html_e( 'Fraud', 'mighty-shield' ); ?></span>
                            <?php else : ?>
                                <span class="mshield-pill is-muted"><?php esc_html_e( 'None', 'mighty-shield' ); ?></span>
                            <?php endif; ?>
                        </td>
                    </tr>
                    <?php endforeach; ?>
                </tbody>
            </table>
        </div>
        <?php endif; ?>
    </div>

    <?php if( $mshield_email !== '' ) :
        $mshield_pill = [
            'blocked'      => [ 'is-blocked', __( 'Blocked', 'mighty-shield' ) ],
            'rate_limited' => [ 'is-rate', __( 'Rate-limited', 'mighty-shield' ) ],
            'flagged'      => [ 'is-flag', __( 'Flagged', 'mighty-shield' ) ],
            'exempt'       => [ 'is-exempt', __( 'Exempt', 'mighty-shield' ) ],
            'degraded'     => [ 'is-muted', __( 'Needs attention', 'mighty-shield' ) ],
        ];
        $mshield_logs_url = add_query_arg( [ 'page' => 'mighty-shield', 'tab' => 'logs', 's' => rawurlencode( $mshield_email ) ], admin_url( 'admin.php' ) );
    ?>
    <div class="mshield-card is-flush">
        <div class="mshield-card-head">
            <h3 class="mshield-card-title"><?php esc_html_e( 'Recent checkout attempts', 'mighty-shield' ); ?></h3>
            <span class="mshield-spacer"></span>
            <a class="mshield-card-link" href="<?php echo esc_url( $mshield_logs_url ); ?>"><?php esc_html_e( 'Open in Logs', 'mighty-shield' ); ?></a>
        </div>
        <?php if( empty( $mshield_data['events'] ) ) : ?>
            <p class="mshield-empty is-padded"><?php
                echo esc_html( sprintf(
                    /* translators: %d: number of days the log is kept. */
                    __( 'Nothing logged for this email in the last %d days.', 'mighty-shield' ),
                    (int) settings::get( 'mshield_log_retention_days' )
                ) );
            ?></p>
        <?php else : ?>
        <div class="mshield-tablewrap">
            <table class="mshield-table mshield-attempts">
                <thead>
                    <tr>
                        <th scope="col"><?php esc_html_e( 'When', 'mighty-shield' ); ?></th>
                        <th scope="col"><?php esc_html_e( 'IP', 'mighty-shield' ); ?></th>
                        <th scope="col"><?php esc_html_e( 'Outcome', 'mighty-shield' ); ?></th>
                        <th scope="col"><?php esc_html_e( 'Why', 'mighty-shield' ); ?></th>
                    </tr>
                </thead>
                <tbody>
                    <?php foreach( $mshield_data['events'] as $mshield_event ) :
                        $mshield_p = $mshield_pill[ $mshield_event->action ] ?? [ '', $mshield_event->action ];
                    ?>
                    <tr>
                        <td class="mshield-mono"><?php echo esc_html( wp_date( 'M j, H:i', strtotime( $mshield_event->created_at . ' UTC' ) ) ); ?></td>
                        <td class="mshield-mono"><?php echo esc_html( $mshield_event->ip ); ?></td>
                        <td><span class="mshield-pill <?php echo esc_attr( $mshield_p[0] ); ?>"><span class="dot"></span><?php echo esc_html( $mshield_p[1] ); ?></span></td>
                        <td><?php echo esc_html( $mshield_event->reason ); ?></td>
                    </tr>
                    <?php endforeach; ?>
                </tbody>
            </table>
        </div>
        <?php endif; ?>
    </div>
    <?php endif; ?>

</div>

<?php endif; ?>
