<?php
/**
 * The MightyShield panel on the order screen.
 *
 * Everything the plugin decides about an order used to be invisible on the
 * order itself — written to the risk table and to order meta, and read back by
 * nothing. A merchant looking at a suspicious order could see WooCommerce's own
 * fields and no rating, no reasons and no controls.
 *
 * This is the one place all of it surfaces: the trust badge first, then why,
 * then whatever this particular order needs doing about it. It replaces the
 * old Fraud Review panel, which sat in the main column and rendered only for
 * orders carrying _mshield_ai_flagged — a meta key nothing had written for two
 * versions, so its AI branch was unreachable.
 *
 * Layout constraint worth knowing before editing: WooCommerce renders order
 * metaboxes inside its own <form id="order">, and browsers drop nested forms.
 * A <form> here would silently submit WooCommerce's order update instead of
 * this panel's action. Every control is therefore a link to admin-post.php.
 *
 * @package MightyShield
 * @since   1.9.5
 */
namespace MightyShield\Admin;

defined( 'ABSPATH' ) || exit;

use MightyShield\Includes\ai_capture;
use MightyShield\Includes\ai_client;
use MightyShield\Includes\db;
use MightyShield\Includes\customer_standing;
use MightyShield\Includes\entities;
use MightyShield\Includes\hold;
use MightyShield\Includes\ip_utils;
use MightyShield\Includes\rescore;
use MightyShield\Includes\response;
use MightyShield\Includes\risk_levels;
use MightyShield\Includes\signals;
use MightyShield\Includes\trust_badge;
use MightyShield\Firewall\ip_blocklist;
use MightyShield\Firewall\ip_whitelist;

class order_panel {

    /**
     * The confirmation Block asks for, on both screens.
     *
     * It cancels an order and adds an address to the blocklist, neither of
     * which is undone by a back button.
     *
     * @since   1.9.6
     */
    /**
     * The confirmation before Block, worded for what Block will do to the
     * money on this order. One fixed sentence used to promise a cancellation
     * on the branch where an unconfirmed release leaves the order held.
     *
     * @since   3.0.0
     *
     * @param   \WC_Order   $order
     * @return  string  Translated, unescaped.
     */
    public static function block_confirm( $order ) {

        if( self::never_charged( $order ) ) {
            return __( 'Block this order? It is cancelled and the address is blocked. Nothing was charged.', 'mighty-shield' );
        }

        if( ai_capture::is_authorized( $order ) ) {
            return __( 'Block this order? The reserved payment is released and the address is blocked. If the processor cannot confirm the release, the order stays held for review.', 'mighty-shield' );
        }

        if( self::is_unsure( $order ) ) {
            return __( 'Block this order? It is cancelled and the address is blocked. Check with your payment processor whether a payment was taken or reserved; nothing is refunded or released for you.', 'mighty-shield' );
        }

        if( ! self::has_money( $order ) ) {
            return __( 'Block this order? It is cancelled and the address is blocked. No payment has been recorded.', 'mighty-shield' );
        }

        return __( 'Block this order? It is cancelled and the address is blocked. The payment is not refunded; refund it from the order if you need to.', 'mighty-shield' );

    }

    /**
     * Construct.
     *
     * @since   1.9.5
     */
    public function __construct() {

        // Priority 1 so this registers before WooCommerce's own boxes and sits
        // at the top of the side column. Order within a context follows
        // registration order, so a later priority puts the panel under Order
        // Actions — below the fold on most screens, which defeats the point.
        add_action( 'add_meta_boxes', [ $this, 'register' ], 1, 2 );
        add_action( 'admin_post_mshield_order_action', [ $this, 'handle' ] );
        add_action( 'admin_enqueue_scripts', [ $this, 'enqueue' ] );

    }

    /**
     * Register the metabox on the order edit screen.
     *
     * Registered unconditionally: unlike the panel it replaces, this renders on
     * every order, because "this order has never been rated" is information a
     * merchant needs and an empty right column does not convey it.
     *
     * @since   1.9.5
     *
     * @param   string  $screen_id  Screen ID under HPOS, post type on legacy.
     * @param   mixed   $subject    WC_Order under HPOS, WP_Post on legacy.
     */
    public function register( $screen_id = '', $subject = null ) {

        if( ! self::resolve_order( $subject ) ) return;

        add_meta_box(
            'mshield-order-panel',
            __( 'MightyShield', 'mighty-shield' ),
            [ $this, 'render' ],
            self::screen(),
            'side',
            'high'
        );

    }

    /**
     * The order edit screen ID, correct under HPOS and legacy post storage.
     *
     * @since   1.9.5
     *
     * @return  string
     */
    public static function screen() {

        // get_order_admin_screen() throws outside admin, so guard rather than
        // rely on every caller being inside an admin hook.
        if( is_admin() && class_exists( '\Automattic\WooCommerce\Utilities\OrderUtil' ) ) {
            return \Automattic\WooCommerce\Utilities\OrderUtil::get_order_admin_screen();
        }

        return 'shop_order';

    }

    /**
     * Normalize the metabox subject into a WC_Order.
     *
     * WooCommerce passes a WC_Order under HPOS and a WP_Post on legacy storage
     * — it documents the divergence explicitly.
     *
     * @since   1.9.5
     *
     * @param   mixed   $subject
     * @return  \WC_Order|null
     */
    public static function resolve_order( $subject ) {

        if( $subject instanceof \WC_Order ) return $subject;

        if( $subject instanceof \WP_Post ) {
            $order = wc_get_order( $subject->ID );
            return $order ? $order : null;
        }

        return null;

    }

    /**
     * Load the plugin's stylesheet on the order screen.
     *
     * admin_page::enqueue_styles() gates on the page slug, which the order
     * screen does not carry under either storage. The panel wraps itself in
     * .mshield-app so the design tokens resolve; admin_body_class() does not run
     * here and does not need to, since dark mode keys off the data-theme
     * attribute on that same wrapper.
     *
     * @since   1.9.5
     *
     * @param   string  $hook
     */
    public function enqueue( $hook ) {

        if( ! self::is_order_screen( $hook ) ) return;

        admin_page::enqueue_app_assets();

    }

    /**
     * Whether an admin hook suffix is the single-order screen.
     *
     * HPOS serves it as woocommerce_page_wc-orders; legacy as post.php with a
     * shop_order post type. The list table shares the HPOS hook, so the
     * edit-action check is what separates them.
     *
     * @since   1.9.5
     *
     * @param   string  $hook
     * @return  bool
     */
    public static function is_order_screen( $hook ) {

        if( $hook === 'woocommerce_page_wc-orders' ) {
            // phpcs:ignore WordPress.Security.NonceVerification.Recommended -- read to decide what to display, not to act on
            return isset( $_GET['action'] ) && $_GET['action'] === 'edit';
        }

        if( $hook === 'post.php' || $hook === 'post-new.php' ) {
            $screen = function_exists( 'get_current_screen' ) ? get_current_screen() : null;
            return $screen && $screen->post_type === 'shop_order';
        }

        return false;

    }

    /**
     * Render the panel.
     *
     * @since   1.9.5
     *
     * @param   mixed   $subject    WC_Order under HPOS, WP_Post on legacy.
     */
    public function render( $subject ) {

        $order = self::resolve_order( $subject );
        if( ! $order ) return;

        // No data-theme, like the orders column and the dashboard widget: a
        // panel inside WooCommerce's white metabox follows that page. With
        // Dark chosen this painted near-white text into a white box, and the
        // shared script repainted the whole order screen dark behind it.
        echo '<div class="mshield-app mshield-orderbox">';

        $row = rescore::stored( $order );

        $this->render_badge( $order, $row );

        if( $row ) {
            $this->render_reasons( $row );
        } else {
            $this->render_rate( $order );
        }

        $this->render_attempts( $order );

        $this->render_verdict( $order );
        $this->render_standing( $order );
        $this->render_actions( $order );

        echo '</div>';

    }

    /**
     * The trust badge, always first.
     *
     * @since   1.9.5
     *
     * @param   \WC_Order   $order
     * @param   array|null  $row
     */
    private function render_badge( $order, $row ) {

        $rated = $row !== null;
        $trust = $rated ? (float) $row['trust'] : null;
        $level = $rated ? (string) $row['risk_level'] : '';
        $note  = '';

        if( $rated ) list( $trust, $level, $note ) = trust_badge::shown( $order, $trust, $level );

        printf( '<div class="ms-badge %s">', esc_attr( trust_badge::level_class( $level ) ) );

        // Escaped inside trust_badge.
        echo trust_badge::value( $trust, $level ); // phpcs:ignore WordPress.Security.EscapeOutput

        printf(
            '<span class="ms-level">%s</span>',
            esc_html( $rated && risk_levels::exists( $level )
                ? risk_levels::label( $level )
                : __( 'Unrated', 'mighty-shield' ) )
        );

        if( $note !== '' ) printf( '<span class="mshield-hint">%s</span>', esc_html( $note ) );

        if( $rated && ( $row['rated_by'] ?? '' ) === 'manual' ) {
            printf(
                '<span class="mshield-hint">%s %s</span>',
                esc_html__( 'Rated by hand, so this is a partial rating.', 'mighty-shield' ),
                esc_html( self::skipped_note() )
            );
        }

        echo '</div>';

    }

    /**
     * Which layers a rating done after the fact could not replay.
     *
     * Named on the unrated state, where it sets expectations before the click,
     * and again on a manually rated one, where it is the difference between a
     * number a merchant can trust and one they cannot. A partial rating that
     * stops admitting it the moment it has a number is the failure this guards
     * against.
     *
     * @since   1.9.5
     *
     * @return  string
     */
    private static function skipped_note() {

        return sprintf(
            /* translators: %s: comma-separated list of check names. */
            __( 'These checks cannot be replayed: %s.', 'mighty-shield' ),
            strtolower( implode( ', ', rescore::SKIPPED_GROUPS ) )
        );

    }

    /**
     * Why it scored what it scored.
     *
     * @since   1.9.5
     *
     * @param   array   $row
     */
    private function render_reasons( $row ) {

        $found = rescore::signals_of( $row );

        if( empty( $found ) ) {
            printf(
                '<p class="ms-quiet">%s</p>',
                esc_html__( 'Nothing tripped. This order looked ordinary on every check that ran.', 'mighty-shield' )
            );
            return;
        }

        echo '<ul class="ms-reasons">';

        // Whether to offer the tuning link at all. The panel is visible to
        // anyone who can see the order, and sending a shop manager to a screen
        // they cannot open is worse than showing them nothing.
        $can_tune = current_user_can( 'manage_woocommerce' );

        foreach( $found as $signal ) {

            $key    = (string) ( $signal['key'] ?? '' );
            $reason = (string) ( $signal['reason'] ?? '' );
            $cost   = round( (float) ( $signal['weight'] ?? 0 ) * (float) ( $signal['confidence'] ?? 1 ), 1 );

            printf(
                '<li><span class="ms-detail"><span class="ms-why">%s</span>%s</span><span class="ms-cost">%s</span></li>',
                esc_html( $reason !== '' ? $reason : signals::label( $key ) ),
                // Not escaped: self::tune_link() returns markup it built and
                // escaped itself, and returns '' when there is nothing to link to.
                // phpcs:ignore WordPress.Security.EscapeOutput.OutputNotEscaped -- value is escaped where it is built, or is a literal
                $can_tune ? self::tune_link( $key ) : '',
                // A negative weight is the one signal that ADDS trust, so it
                // gets a plus and reads as credit rather than as a smaller cost.
                esc_html( $cost <= 0 ? '+' . abs( $cost ) : '−' . $cost )
            );

        }

        echo '</ul>';

    }

    /**
     * Earlier checkout attempts on this same order, newest first.
     *
     * WooCommerce reuses a pending order when the shopper tries again, and
     * the rating above is only the latest attempt's. Collapsed, because the
     * latest is what is being decided on; the earlier ones explain how the
     * order got here -- a postcode corrected, a card declined.
     *
     * @since   3.1.0
     *
     * @param   \WC_Order   $order
     */
    private function render_attempts( $order ) {

        $history = $order->get_meta( '_mshield_attempts' );
        if( ! is_array( $history ) || empty( $history ) ) return;

        echo '<details class="ms-attempts">';

        printf(
            '<summary>%s</summary>',
            esc_html( sprintf(
                /* translators: %d: number of earlier attempts. */
                _n( '%d earlier attempt on this order', '%d earlier attempts on this order', count( $history ), 'mighty-shield' ),
                count( $history )
            ) )
        );

        foreach( array_reverse( $history ) as $attempt ) {

            if( ! is_array( $attempt ) ) continue;

            $at    = (string) ( $attempt['at'] ?? '' );
            $level = (string) ( $attempt['level'] ?? '' );

            printf(
                '<p class="ms-attempt-head"><span class="mshield-mono">%s</span> %s</p>',
                esc_html( $at !== '' ? wp_date( 'M j, H:i', (int) strtotime( $at . ' UTC' ) ) : '—' ),
                esc_html( sprintf(
                    /* translators: 1: trust rating, 2: risk level label. */
                    __( '%1$s/100 · %2$s', 'mighty-shield' ),
                    number_format_i18n( (float) ( $attempt['trust'] ?? 0 ) ),
                    $level !== '' ? risk_levels::label( $level ) : __( 'Unrated', 'mighty-shield' )
                ) )
            );

            $reasons = isset( $attempt['reasons'] ) && is_array( $attempt['reasons'] ) ? $attempt['reasons'] : [];

            if( empty( $reasons ) ) {
                printf( '<p class="ms-quiet">%s</p>', esc_html__( 'Nothing tripped.', 'mighty-shield' ) );
                continue;
            }

            echo '<ul class="ms-reasons">';
            foreach( $reasons as $reason ) {
                printf( '<li><span class="ms-detail"><span class="ms-why">%s</span></span></li>', esc_html( (string) $reason ) );
            }
            echo '</ul>';

        }

        echo '</details>';

    }

    /**
     * A link to the Scoring row that governs one signal.
     *
     * Every catalog signal has a row, because on/off, trust cost and force
     * level are registered and rendered for all of them — so this always lands
     * somewhere a merchant can actually change something. Signals that also
     * carry a detector setting, like the address velocity thresholds, render
     * that setting on the same row.
     *
     * Returns escaped markup, or '' when there is no row to point at: an order
     * scored before the risk table existed has reasons but no keys, and a key
     * that has since been retired from the catalog would link to an anchor that
     * is no longer rendered.
     *
     * @since   2.0.0
     *
     * @param   string  $key    Signal key.
     * @return  string  Markup, or '' if there is nothing to link to.
     */
    public static function tune_link( $key ) {

        if( $key === '' || ! isset( signals::CATALOG[ $key ] ) ) return '';

        $url = add_query_arg(
            [ 'page' => 'mighty-shield', 'tab' => 'scoring' ],
            admin_url( 'admin.php' )
        ) . '#mshield-sig-' . rawurlencode( $key );

        return sprintf(
            '<a class="ms-tune" href="%s">%s</a>',
            esc_url( $url ),
            esc_html__( 'Adjust setting', 'mighty-shield' )
        );

    }

    /**
     * The Rate order control, for an order nobody has scored.
     *
     * @since   1.9.5
     *
     * @param   \WC_Order   $order
     */
    private function render_rate( $order ) {

        printf(
            '<p class="ms-quiet">%s</p>',
            esc_html__( 'This order was placed without being rated, either before MightyShield was installed or while it was switched off.', 'mighty-shield' )
        );

        printf(
            '<p class="ms-buttons"><a href="%s" class="button button-primary" data-mshield-rate>%s</a></p>',
            esc_url( self::action_url( $order, 'rate' ) ),
            esc_html__( 'Rate order', 'mighty-shield' )
        );

        // Only offered when a provider is actually configured. An unusable
        // toggle is worse than an absent one.
        if( ai_client::is_ready() ) {
            printf(
                '<label class="ms-aitoggle"><input type="checkbox" id="mshield-use-ai" /> %s</label>',
                esc_html__( 'Use AI to review', 'mighty-shield' )
            );
        }

        printf(
            '<span class="mshield-hint">%s %s</span>',
            esc_html__( 'Rating an order after the fact gives a partial rating.', 'mighty-shield' ),
            esc_html( self::skipped_note() )
        );

    }

    /**
     * The reviewer's Fraud / Clean verdict.
     *
     * Always shown, on every order, in both directions. A chargeback can land
     * months after an order was called clean, and a chargeback can turn out to
     * be a family member using the card — so this is never locked.
     *
     * @since   1.9.5
     *
     * @param   \WC_Order   $order
     */
    private function render_verdict( $order ) {

        $current = \MightyShield\Protection\outcomes::verdict( $order );

        echo '<div class="ms-verdict">';

        printf( '<span class="ms-eyebrow">%s</span>', esc_html__( 'Your verdict', 'mighty-shield' ) );

        echo '<div class="ms-verdict-pair">';

        foreach( [
            'clean' => __( 'Clean', 'mighty-shield' ),
            'fraud' => __( 'Fraud', 'mighty-shield' ),
        ] as $key => $label ) {

            printf(
                '<a href="%s" class="ms-choice is-%s%s"%s>%s</a>',
                esc_url( self::action_url( $order, 'verdict_' . $key ) ),
                esc_attr( $key ),
                $current === $key ? ' is-on' : '',
                $current === $key ? ' aria-current="true"' : '',
                esc_html( $label )
            );

        }

        echo '</div>';

        printf(
            '<span class="mshield-hint">%s</span>',
            esc_html( $current === ''
                ? __( 'Telling MightyShield how this order turned out is what teaches it. It weighs your answer against future orders from the same customer, address, card or network.', 'mighty-shield' )
                : __( 'Change this any time. Switching the verdict takes back whatever the previous one did to this customer\'s standing.', 'mighty-shield' ) )
        );

        echo '</div>';

    }

    /**
     * The customer behind the order: refused, trusted, or neither.
     *
     * The verdict above is about this order. What actually keeps a real
     * customer out is what they carry from attempts that never became an
     * order, and until now nothing on this screen showed it -- a reviewer
     * could mark an order Clean and have no way to see that its customer
     * was still going to be refused.
     *
     * @since   3.1.0
     *
     * @param   \WC_Order   $order
     */
    private function render_standing( $order ) {

        $sets = customer_standing::sets_for_order( $order );
        $set  = $sets[0] ?? [];

        $rows    = empty( $set ) ? [] : entities::get_many( array_intersect_key( $set, array_flip( entities::FORGIVE_TYPES ) ) );
        $pass    = entities::active_pass( $set );
        $refused = 0;
        $bad     = false;

        foreach( $rows as $row ) {
            if( entities::refusal_penalty( $row ) <= 0 ) continue;
            $refused = max( $refused, (int) $row['refused_count'] );
            if( entities::effective_reputation( $row ) <= entities::BAD_REPUTATION ) $bad = true;
        }

        echo '<div class="ms-standing">';

        printf( '<span class="ms-eyebrow">%s</span>', esc_html__( 'Customer', 'mighty-shield' ) );

        echo '<p class="ms-standing-pills">';

        if( $pass ) {
            printf(
                '<span class="mshield-pill is-ok"><span class="dot"></span>%s</span>',
                esc_html( sprintf(
                    /* translators: %s: date. */
                    __( 'Trusted until %s', 'mighty-shield' ),
                    wp_date( get_option( 'date_format' ), (int) $pass['until'] )
                ) )
            );
        }

        if( $refused > 0 ) {
            printf(
                '<span class="mshield-pill %s"><span class="dot"></span>%s</span>',
                $bad ? 'is-danger' : 'is-warn',
                esc_html( sprintf(
                    /* translators: %d: number of refused checkouts. */
                    _n( '%d refused checkout', '%d refused checkouts', $refused, 'mighty-shield' ),
                    $refused
                ) )
            );
        }

        if( ! $pass && $refused === 0 ) {
            printf( '<span class="mshield-pill is-muted">%s</span>', esc_html__( 'No refusals on record', 'mighty-shield' ) );
        }

        echo '</p>';

        echo '<p class="ms-buttons">';

        if( $refused > 0 ) {
            printf(
                '<a href="%s" class="button">%s</a>',
                esc_url( self::action_url( $order, 'forgive' ) ),
                esc_html__( 'Clear refused checkouts', 'mighty-shield' )
            );
        }

        printf(
            '<a href="%s" class="button">%s</a>',
            esc_url( add_query_arg( [
                'page'  => 'mighty-shield',
                'tab'   => 'customers',
                'email' => rawurlencode( (string) $order->get_billing_email() ),
                'phone' => rawurlencode( (string) $order->get_billing_phone() ),
            ], admin_url( 'admin.php' ) ) ),
            esc_html__( 'Look up customer', 'mighty-shield' )
        );

        echo '</p>';

        printf(
            '<span class="mshield-hint">%s</span>',
            esc_html( $bad
                ? __( 'Refused checkouts have given this customer a poor history, which is usually enough to refuse their next attempt. Marking this order Clean clears them and trusts the customer.', 'mighty-shield' )
                : __( 'Marking an order Clean clears the customer\'s refused checkouts and trusts them: a checkout that would be refused is held for review instead.', 'mighty-shield' ) )
        );

        echo '</div>';

    }

    /**
     * Block / Approve, for an order that is being held.
     *
     * Which pair appears is decided by the GATEWAY's captured state, never by
     * MightyShield's own _mshield_hold — that records what was asked for, not
     * what happened, and telling a merchant funds are merely reserved when they
     * were actually taken is the worst failure this screen can produce.
     *
     * @since   1.9.5
     *
     * @param   \WC_Order   $order
     */
    private function render_actions( $order ) {

        if( ! self::needs_decision( $order ) ) return;

        echo '<div class="ms-decide">';

        printf( '<span class="ms-eyebrow">%s</span>', esc_html__( 'This order is held for review', 'mighty-shield' ) );
        printf( '<p class="ms-money">%s</p>', esc_html( self::money_state( $order ) ) );

        echo '<p class="ms-buttons">';

        printf(
            '<a href="%s" class="button button-primary">%s</a>',
            esc_url( self::action_url( $order, 'approve' ) ),
            esc_html( self::approve_label( $order ) )
        );

        printf(
            '<a href="%s" class="button ms-block" onclick="return confirm(\'%s\');">%s</a>',
            esc_url( self::action_url( $order, 'block' ) ),
            esc_js( self::block_confirm( $order ) ),
            esc_html__( 'Block', 'mighty-shield' )
        );

        echo '</p>';

        printf( '<span class="mshield-hint">%s</span>', esc_html( self::decision_hint( $order ) ) );

        echo '</div>';

    }

    /**
     * What happened to the customer's money, in plain words.
     *
     * Read from the GATEWAY's own captured state, never from MightyShield's
     * _mshield_hold — that records what was asked for, not what happened, and
     * telling a merchant funds are merely reserved when they were actually
     * taken is the worst failure either of these screens can produce.
     *
     * Shared with the Fraud Review queue so one held order cannot be described
     * two different ways depending on where you are looking at it.
     *
     * @since   1.9.6
     *
     * @param   \WC_Order   $order
     * @return  string
     */
    public static function money_state( $order ) {

        if( self::cost_nothing( $order ) ) {
            return __( 'The order total is zero, so nothing was charged.', 'mighty-shield' );
        }

        if( self::never_charged( $order ) ) {
            return ai_capture::was_tried( $order )
                ? __( 'Nothing was charged. An earlier try at paying did not go through.', 'mighty-shield' )
                : __( 'Nothing was charged. The order never reached the payment processor.', 'mighty-shield' );
        }

        if( ai_capture::is_authorized( $order ) ) {
            return __( 'The funds are reserved on the card but not taken.', 'mighty-shield' );
        }

        if( self::is_unsure( $order ) ) {
            return __( 'A payment was started, but this order does not show that it finished. Check with your payment processor.', 'mighty-shield' );
        }

        if( ! self::has_money( $order ) ) {
            return __( 'No payment has been recorded for this order yet.', 'mighty-shield' );
        }

        return __( 'The payment has already been captured in full.', 'mighty-shield' );

    }

    /**
     * Whether an order was stopped before payment and is still unpaid.
     *
     * The mark says how it was held, not what has happened since. A payment
     * recorded later wins, or Block would say there is nothing to refund.
     *
     * @since   3.2.0
     *
     * @param   \WC_Order   $order
     * @return  bool
     */
    public static function never_charged( $order ) {

        return response::is_detained( $order ) && ! self::has_money( $order ) && ! self::is_unsure( $order );

    }

    /**
     * The same answer, short enough for a table column.
     *
     * @since   1.9.6
     *
     * @param   \WC_Order   $order
     * @return  string
     */
    public static function money_short( $order ) {

        if( self::cost_nothing( $order ) )           return __( 'Nothing to pay', 'mighty-shield' );
        if( self::never_charged( $order ) )          return __( 'Never charged', 'mighty-shield' );
        if( ai_capture::is_authorized( $order ) )    return __( 'Reserved, not taken', 'mighty-shield' );
        if( self::is_unsure( $order ) )              return __( 'Check with processor', 'mighty-shield' );
        if( ! self::has_money( $order ) )              return __( 'No payment yet', 'mighty-shield' );

        return __( 'Taken in full', 'mighty-shield' );

    }

    /**
     * Why MightyShield is holding this order.
     *
     * Most specific first. _mshield_flagged records whichever layer noticed
     * first and is never overwritten, so it is the fallback rather than the
     * lead: an order that was detained AND flagged should read as detained.
     *
     * @since   1.9.6
     *
     * @param   \WC_Order   $order
     * @return  string  '' when MightyShield is not holding it at all.
     */
    public static function hold_reason( $order ) {

        if( ! is_a( $order, 'WC_Order' ) ) return '';

        if( self::never_charged( $order ) ) {
            return __( 'Stopped before payment', 'mighty-shield' );
        }

        switch( (string) $order->get_meta( '_mshield_hold' ) ) {
            case 'authorized':
                return __( 'Held on an authorization', 'mighty-shield' );
            case 'paid':
            case 'unavailable':
                // 'unavailable': hold_authorized() asked the gateway to authorize
                // without charging and it could not, so it was held anyway.
                // Either way the money may still be to come, as it is for cash
                // on delivery and a bank transfer.
                return self::has_money( $order )
                    ? __( 'Held after payment', 'mighty-shield' )
                    : __( 'Held after checkout', 'mighty-shield' );
        }

        // No hold of ours is open and it is held all the same: somebody chose
        // the status, on an order we never marked or had already let go.
        if( hold::is_held( $order ) && ( (string) $order->get_meta( '_mshield_flagged' ) === '' || (string) $order->get_meta( '_mshield_review' ) !== '' ) ) {
            return __( 'Set by hand', 'mighty-shield' );
        }

        if( (string) $order->get_meta( '_mshield_card_flagged' ) === 'yes' ) {
            return __( 'Failed card checks', 'mighty-shield' );
        }

        $flagged = (string) $order->get_meta( '_mshield_flagged' );

        if( $flagged !== '' ) {
            return self::flag_label( $flagged );
        }

        return '';

    }

    /**
     * A layer slug turned into something a shop owner would say.
     *
     * Unknown slugs are humanised rather than dropped — the Store API path
     * writes `token_<layer>` with a dynamic layer name, so this list can never
     * be exhaustive and must degrade to something readable.
     *
     * @since   1.9.6
     *
     * @param   string  $slug
     * @return  string
     */
    public static function flag_label( $slug ) {

        $known = [
            'detained'              => __( 'Stopped before payment', 'mighty-shield' ),
            'risk_hold'             => __( 'Held by its rating', 'mighty-shield' ),
            'risk_engine'           => __( 'Flagged by its rating', 'mighty-shield' ),
            'card_signals'          => __( 'Failed card checks', 'mighty-shield' ),
            'honeypot'              => __( 'Filled a hidden trap field', 'mighty-shield' ),
            'smarty_address_invalid'=> __( 'Address could not be verified', 'mighty-shield' ),
            'zip_state_mismatch'    => __( 'Postcode does not match the state', 'mighty-shield' ),
            'checkout_timing'       => __( 'Checkout completed implausibly fast', 'mighty-shield' ),
            'device_fingerprint'    => __( 'Browser looked automated', 'mighty-shield' ),
            'suspicious_amount'     => __( 'Unusually small order', 'mighty-shield' ),
        ];

        if( isset( $known[ $slug ] ) ) return $known[ $slug ];

        if( strpos( $slug, 'token_' ) === 0 ) {
            return sprintf(
                /* translators: %s: name of the check that flagged the order. */
                __( 'Flagged at checkout by %s', 'mighty-shield' ),
                str_replace( '_', ' ', substr( $slug, 6 ) )
            );
        }

        return ucfirst( str_replace( '_', ' ', $slug ) );

    }

    /**
     * The Approve button's label, which follows the money.
     *
     * @since   1.9.6
     *
     * @param   \WC_Order   $order
     * @return  string
     */
    public static function approve_label( $order ) {

        return ai_capture::is_authorized( $order )
            ? __( 'Approve and capture', 'mighty-shield' )
            : __( 'Approve', 'mighty-shield' );

    }

    /**
     * What the two buttons will actually do to this order.
     *
     * @since   1.9.6
     *
     * @param   \WC_Order   $order
     * @return  string
     */
    public static function decision_hint( $order ) {

        if( ai_capture::is_authorized( $order ) ) {
            return __( 'Approve takes the money and moves the order to Processing. Block releases the authorization, cancels the order and blocks the IP, leaving nothing to refund.', 'mighty-shield' );
        }

        if( hold::is_held( $order ) ) {

            $to = hold::destination( $order );

            $approve = $to === 'pending'
                ? __( 'Approve sends the customer back to pay.', 'mighty-shield' )
                : sprintf(
                    /* translators: %s: order status, e.g. Processing. */
                    __( 'Approve moves the order to %s.', 'mighty-shield' ),
                    wc_get_order_status_name( $to )
                );

            if( self::is_unsure( $order ) ) {

                $first = $to === 'pending'
                    ? __( 'Check with your payment processor first. If an earlier payment went through, do not send the customer back to pay.', 'mighty-shield' )
                    : __( 'Check with your payment processor first, in case an earlier payment went through.', 'mighty-shield' );

                return $first . ' ' . $approve . ' ' . __( 'Block cancels the order and blocks the IP. Check with your payment processor whether there is anything to refund or release.', 'mighty-shield' );
            }

            return $approve . ' ' . ( self::has_money( $order )
                ? __( 'Block cancels the order and blocks the IP, then tells you how to refund. It will not refund automatically.', 'mighty-shield' )
                : __( 'Block cancels the order and blocks the IP. There is nothing to refund.', 'mighty-shield' ) );

        }

        return __( 'Approve moves the order to Processing. Block cancels the order and blocks the IP, then tells you how to refund. It will not refund automatically.', 'mighty-shield' );

    }

    /**
     * Whether this order is waiting on a hold decision.
     *
     * @since   1.9.5
     *
     * @param   \WC_Order   $order
     * @return  bool
     */
    public static function needs_decision( $order ) {

        // The status, and nothing else. A flag is a note to a reviewer: a
        // flagged order waiting for a bank transfer is not ours to release.
        return hold::is_held( $order );

    }

    /**
     * Whether money has actually arrived for this order.
     *
     * WooCommerce's is_paid() is a status test, and would say no to exactly
     * the orders Approve exists for. The paid date records that the charge
     * happened; an authorization is money reserved.
     *
     * @since   3.0.0
     *
     * @param   \WC_Order   $order
     * @return  bool
     */
    private static function has_money( $order ) {

        // WooCommerce records a free order as paid.
        if( self::cost_nothing( $order ) ) return false;

        if( ai_capture::is_authorized( $order ) ) return true;

        // Not _mshield_hold. 'paid' there is how the order was meant to be
        // held, and on cash on delivery nothing has been paid by then.
        if( $order->get_date_paid() ) return true;

        // Stripe charges a payment it wants to review itself, and records no
        // paid date until that is over.
        if( $order->get_payment_method() === 'stripe' && $order->get_meta( '_stripe_charge_captured' ) === 'yes' ) return true;

        return $order->is_paid();

    }

    /**
     * Whether an order was free, rather than paid and then edited down to zero.
     *
     * @since   3.2.0
     *
     * @param   \WC_Order   $order
     * @return  bool
     */
    private static function cost_nothing( $order ) {

        return (float) $order->get_total() <= 0 && (string) $order->get_transaction_id() === '';

    }

    /**
     * Whether the processor has heard of this order, but nothing here says how
     * that ended: a bank debit still clearing, a gateway we cannot read, or an
     * earlier try that could not be cancelled.
     *
     * @since   3.2.0
     *
     * @param   \WC_Order   $order
     * @return  bool
     */
    public static function is_unsure( $order ) {

        if( self::has_money( $order ) ) return false;
        if( (string) $order->get_transaction_id() !== '' || $order->get_meta( '_mshield_unsettled' ) === 'yes' ) return true;

        // Asked every time, not only as it was held: another request can have
        // started a payment at that moment.
        return response::is_detained( $order ) && ai_capture::has_open( $order );

    }

    /**
     * Build a nonced URL for one panel action.
     *
     * @since   1.9.5
     *
     * @param   \WC_Order   $order
     * @param   string      $do
     * @return  string
     */
    public static function action_url( $order, $do, $return = '', $paged = 0 ) {

        $args = [
            'action'   => 'mshield_order_action',
            'order_id' => $order->get_id(),
            'do'       => $do,
        ];

        // Where to land afterwards. Acting from the review queue and being
        // dropped on the single order screen loses the merchant's place and
        // their page — the opposite of what a queue is for.
        if( $return !== '' ) $args['ms_return'] = $return;

        // Its own argument. The queue used to fold the page into $return as
        // "queue&paged=2", which add_query_arg then encoded to "queue%26paged%3D2"
        // -- and the check on the way back is an exact match against "queue".
        // So from page two onward the merchant was dropped on the single-order
        // screen, and the result message went to a transient only that screen
        // drains, where they would not see it until they navigated back.
        if( (int) $paged > 1 ) $args['ms_paged'] = (int) $paged;

        return wp_nonce_url(
            add_query_arg( $args, admin_url( 'admin-post.php' ) ),
            'mshield_order_action_' . $order->get_id()
        );

    }

    /**
     * Handle a panel action.
     *
     * @since   1.9.5
     */
    public function handle() {

        if( ! current_user_can( 'manage_woocommerce' ) ) {
            wp_die( esc_html__( 'You do not have permission to review orders.', 'mighty-shield' ), '', [ 'response' => 403 ] );
        }

        // $_REQUEST so the handler works whether it arrives by link or form;
        // check_admin_referer() reads the nonce from either.
        $order_id = isset( $_REQUEST['order_id'] ) ? absint( wp_unslash( $_REQUEST['order_id'] ) ) : 0;
        $do       = isset( $_REQUEST['do'] ) ? sanitize_text_field( wp_unslash( $_REQUEST['do'] ) ) : '';
        $use_ai   = isset( $_REQUEST['use_ai'] ) && $_REQUEST['use_ai'] === '1';

        check_admin_referer( 'mshield_order_action_' . $order_id );

        // Before the order is read, so what is read is what the last decision
        // left behind.
        $deciding = \in_array( $do, [ 'approve', 'block' ], true );
        $claimed  = ! $deciding || self::claim( $order_id );

        $order = wc_get_order( $order_id );

        $allowed = [ 'rate', 'verdict_clean', 'verdict_fraud', 'approve', 'block', 'forgive' ];

        // instanceof, not truthiness: wc_get_order() hands back a
        // WC_Order_Refund for a refund id, which has no billing email, no
        // payment method and no edit URL, and white-screened here.
        if( ! $order instanceof \WC_Order || ! \in_array( $do, $allowed, true ) ) {
            wp_die( esc_html__( 'Invalid MightyShield order request.', 'mighty-shield' ), '', [ 'response' => 400 ] );
        }

        if( ! $claimed ) {
            $this->finish( $order, [ __( 'Nothing was changed. Somebody else is deciding this order right now. Look again in a moment.', 'mighty-shield' ), 'warning' ] );
        }

        // Decided since the page was opened. A review email reaches several
        // people, and a second Approve on an order somebody else has denied
        // would take it out of Cancelled and ship it.
        if( $deciding && ! self::needs_decision( $order ) ) {
            $this->finish( $order, [ __( 'Nothing was changed. This order is no longer waiting for a decision.', 'mighty-shield' ), 'warning' ] );
        }

        // Approve and Block move money before they move the status, and the
        // hold hook runs at priority 999 inside both of those transitions --
        // and inside the gateway's own payment_complete during a capture. It
        // stands aside for the length of a reviewer's decision rather than
        // each path having to clear the right piece of meta at the right
        // moment, which is how Approve once undid itself.
        // Only the two that move money and then move the status. rate and
        // verdict_* change neither, so suppressing the hold for their whole
        // request bought nothing and would have swallowed a transition some
        // other plugin made during set_manual()'s save.
        if( $deciding ) response::deciding( true );

        try {

            switch( $do ) {

                case 'rate':
                    $notice = $this->rate( $order, $use_ai );
                    break;

                case 'verdict_clean':
                case 'verdict_fraud':
                    $notice = $this->verdict( $order, substr( $do, 8 ) );
                    break;

                case 'approve':
                    $notice = $this->approve( $order );
                    break;

                case 'forgive':
                    $notice = $this->forgive( $order );
                    break;

                default:
                    $notice = $this->block( $order );
                    break;

            }

        } finally {

            if( $deciding ) {
                response::deciding( false );
                self::unclaim( $order_id );
            }

        }

        fraud_review::flush_count();

        $this->finish( $order, $notice );

    }

    /**
     * Claim an order for one decision, waiting for any other to finish.
     *
     * A double click sends two requests, and both find the order held. Each
     * would approve it, and the customer would be emailed twice; an Approve and
     * a Block together could charge a card on an order being cancelled.
     *
     * A lock in the database rather than an option or a transient: it goes when
     * the request does, however the request ends, so none is ever left behind.
     *
     * @since   3.2.0
     *
     * @param   int     $order_id
     * @param   int     $wait       Seconds. Taking a payment can be slow.
     * @return  bool    False when somebody else still has it.
     */
    public static function claim( $order_id, $wait = 20 ) {

        global $wpdb;

        // Null is a database that cannot lock. Refusing then would mean no
        // order could ever be approved there.
        return $wpdb->get_var( $wpdb->prepare( 'SELECT GET_LOCK( %s, %d )', self::lock_name( $order_id ), $wait ) ) !== '0'; // phpcs:ignore WordPress.DB.DirectDatabaseQuery

    }

    /**
     * Let go of an order claimed with claim().
     *
     * @since   3.2.0
     *
     * @param   int     $order_id
     */
    public static function unclaim( $order_id ) {

        global $wpdb;

        $wpdb->get_var( $wpdb->prepare( 'SELECT RELEASE_LOCK( %s )', self::lock_name( $order_id ) ) ); // phpcs:ignore WordPress.DB.DirectDatabaseQuery

    }

    /**
     * What an order's lock is called. The name is shared by every site on the
     * database server, and cannot be longer than 64 characters.
     *
     * @since   3.2.0
     *
     * @param   int     $order_id
     * @return  string
     */
    public static function lock_name( $order_id ) {

        global $wpdb;

        return 'mshield_' . md5( DB_NAME . '|' . $wpdb->prefix . '|' . (int) $order_id );

    }

    /**
     * Say what happened, on the screen the click came from.
     *
     * @since   3.2.0
     *
     * @param   \WC_Order   $order
     * @param   array       $notice     [ message, type ]
     */
    private function finish( $order, $notice ) {

        // phpcs:disable WordPress.Security.NonceVerification.Recommended -- handle() has checked the nonce

        // Back to the queue, if that is where the click came from. The queue
        // renders inside the app chrome, where suppress_notices() has stripped
        // admin_notices — so the result goes in the transient the shell reads,
        // not the order-screen one that render_notice() drains.
        $return = isset( $_REQUEST['ms_return'] ) ? sanitize_text_field( wp_unslash( $_REQUEST['ms_return'] ) ) : '';

        if( $return === 'queue' || $return === 'order' ) {

            set_transient( 'mshield_admin_notice', [ 'order_action', $notice[0], $notice[1] ], 60 );

            $url = admin_url( 'admin.php?page=mshield-fraud-review' );

            $paged = isset( $_REQUEST['ms_paged'] ) ? absint( wp_unslash( $_REQUEST['ms_paged'] ) ) : 0;
            if( $paged > 1 ) $url = add_query_arg( 'paged', $paged, $url );

            if( $return === 'order' ) $url = fraud_review::order_url( $order );

            wp_safe_redirect( $url );
            exit;

        }

        // phpcs:enable WordPress.Security.NonceVerification.Recommended

        set_transient( 'mshield_order_notice_' . $order->get_id(), $notice, 60 );

        wp_safe_redirect( $order->get_edit_order_url() );
        exit;

    }

    /**
     * Rate an order that was never scored.
     *
     * @since   1.9.5
     *
     * @param   \WC_Order   $order
     * @param   bool        $use_ai
     * @return  array   [ message, type ]
     */
    private function rate( $order, $use_ai ) {

        $verdict = rescore::run( $order, $use_ai );

        if( is_wp_error( $verdict ) ) {
            return [ $verdict->get_error_message(), 'error' ];
        }

        return [ sprintf(
            /* translators: 1: trust rating, 2: risk level name. */
            __( 'Rated %1$s/100: %2$s. Nothing was done to the order. This is a rating, not an action.', 'mighty-shield' ),
            $verdict['trust'],
            risk_levels::label( $verdict['risk_level'] )
        ), 'success' ];

    }

    /**
     * Record the reviewer's verdict.
     *
     * @since   1.9.5
     *
     * @param   \WC_Order   $order
     * @param   string      $verdict    'clean' or 'fraud'.
     * @return  array   [ message, type ]
     */
    private function verdict( $order, $verdict ) {

        $changed = \MightyShield\Protection\outcomes::set_manual( $order, $verdict );

        // Clean a second time still means something. The verdict is already
        // recorded, so its reputation is not given twice -- but the customer
        // may have been refused again since, and a reviewer clicking Clean on
        // an order they have already cleared is asking for exactly this.
        if( ! $changed && $verdict === 'clean' ) {

            $standing = customer_standing::clear_order( $order );
            $until    = customer_standing::trust_order( $order );

            $order->add_order_note( 'MightyShield: ' . \MightyShield\Protection\outcomes::clean_note( $standing, $until ) );

            return [ __( 'Already marked clean. Cleared the customer\'s refused checkouts again and renewed their trusted-customer pass.', 'mighty-shield' ), 'success' ];

        }

        if( ! $changed ) {
            return [ __( 'That was already the recorded verdict.', 'mighty-shield' ), 'success' ];
        }

        return [ $verdict === 'fraud'
            ? __( 'Marked as fraud. MightyShield will weigh this against future orders from the same customer, address, card or network, and any trusted-customer pass has ended.', 'mighty-shield' )
            : __( 'Marked as clean. The customer\'s refused checkouts were cleared and they are trusted: a checkout that would be refused is held for review instead.', 'mighty-shield' ),
            'success' ];

    }

    /**
     * Clear the refusals held against this order's customer.
     *
     * The verdict and the pass are left as they are: this is for a customer a
     * reviewer has not decided about yet, or one already trusted who has been
     * refused again.
     *
     * @since   3.1.0
     *
     * @param   \WC_Order   $order
     * @return  array   [ message, type ]
     */
    private function forgive( $order ) {

        $standing = customer_standing::clear_order( $order );

        $msg = $standing['identities'] > 0
            ? __( 'Cleared this customer\'s refused checkouts. Their next checkout is scored on its own.', 'mighty-shield' )
            : __( 'There were no refused checkouts to clear.', 'mighty-shield' );

        if( ! empty( $standing['unblocked'] ) ) {
            $msg .= ' ' . sprintf(
                /* translators: %s: blocked values, e.g. an IP address. */
                __( 'Removed from the blocklist: %s.', 'mighty-shield' ),
                implode( ', ', $standing['unblocked'] )
            );
        }

        $order->add_order_note( 'MightyShield: ' . $msg . ' (' . \MightyShield\Protection\outcomes::acting_user() . ')' );

        db::log_event(
            ip_utils::order_ip( $order ),
            'outcome',
            'flagged',
            sprintf( 'Order #%d: customer\'s refused checkouts cleared by a reviewer', $order->get_id() ),
            '',
            (int) $order->get_id()
        );

        return [ $msg, 'success' ];

    }

    /**
     * Approve a held order.
     *
     * @since   1.9.5
     *
     * @param   \WC_Order   $order
     * @return  array   [ message, type ]
     */
    private function approve( $order ) {

        // Take reserved money first. An order must never move on the strength
        // of money that did not actually move.
        $captured = ai_capture::is_authorized( $order );

        if( $captured ) {

            $result = ai_capture::capture( $order );

            // The gateway saves its own copy of the order.
            $order = wc_get_order( $order->get_id() );

            if( is_wp_error( $result ) ) {

                $order->add_order_note( 'MightyShield: ' . sprintf(
                    /* translators: %s: gateway error. */
                    __( 'Approve failed. The authorization could not be captured: %s. The order is still held for review.', 'mighty-shield' ),
                    $result->get_error_message()
                ) );

                return [ sprintf(
                    /* translators: %s: gateway error. */
                    __( 'Capture failed: %s. The order is still held for review.', 'mighty-shield' ),
                    $result->get_error_message()
                ), 'error' ];

            }

        }

        // Before the release, which may settle it.
        $unsure = self::is_unsure( $order );

        // The verdict before the status. Moving to Completed asks who reviewed
        // the order, and it has to find an answer.
        \MightyShield\Protection\outcomes::set_manual( $order, 'clean' );

        // WooCommerce's own emails go out as the order moves.
        $to = hold::release( $order, $captured );

        db::log_event( ip_utils::order_ip( $order ), 'risk_engine', 'flagged', 'Order #' . $order->get_id() . ' approved in review, now ' . $to );

        if( $to === 'pending' ) {

            // WooCommerce sends it when the customer pays, but only once per
            // order, and staff who had one have been told to stop since.
            $order->set_new_order_email_sent( false );
            $order->save();

            if( $unsure ) {
                return [ sprintf(
                    /* translators: %s: checkout payment URL. */
                    __( 'Order released. Check with your payment processor first: an earlier payment may have gone through. If it did, do not send this link. If it did not, send it to the customer to pay: %s', 'mighty-shield' ),
                    esc_url_raw( $order->get_checkout_payment_url() )
                ), 'success' ];
            }

            return [ sprintf(
                /* translators: %s: checkout payment URL. */
                __( 'Order released. It has not been paid for, so send the customer this link to pay: %s', 'mighty-shield' ),
                esc_url_raw( $order->get_checkout_payment_url() )
            ), 'success' ];

        }

        return [ sprintf(
            /* translators: %s: order status, e.g. Processing. */
            __( 'Order approved. It is now %s.', 'mighty-shield' ),
            wc_get_order_status_name( $to )
        ), 'success' ];

    }

    /**
     * Block a held order.
     *
     * @since   1.9.5
     *
     * @param   \WC_Order   $order
     * @return  array   [ message, type ]
     */
    private function block( $order ) {

        $blocked = $this->blocklist_ip( $order );

        // A detained order never reached the gateway, so there is no
        // authorization to void and nothing to refund. Without this branch it
        // would fall through to the captured-payment path and tell the merchant
        // their money was taken and needs refunding, which is simply untrue.
        if( self::never_charged( $order ) ) {

            $order->add_order_note( 'MightyShield: ' . __( 'Blocked in review. No payment was ever taken, so there is nothing to refund.', 'mighty-shield' ) );
            $order->save();

            if( ! $order->has_status( 'cancelled' ) ) {
                $order->update_status( 'cancelled', __( 'MightyShield: blocked in review.', 'mighty-shield' ) );
            }

            \MightyShield\Protection\outcomes::set_manual( $order, 'fraud' );

            db::log_event( ip_utils::order_ip( $order ), 'risk_engine', 'blocked', 'Held order #' . $order->get_id() . ' blocked in review' );

            return [ $blocked
                ? __( 'Order blocked and cancelled, and the IP added to the blocklist. No payment was taken, so there is nothing to refund.', 'mighty-shield' )
                : __( 'Order blocked and cancelled. No payment was taken, so there is nothing to refund.', 'mighty-shield' ),
                'success' ];

        }

        if( ai_capture::is_authorized( $order ) ) {

            $result = ai_capture::void( $order );

            if( is_wp_error( $result ) ) {

                $order->add_order_note( 'MightyShield: ' . sprintf(
                    /* translators: %s: gateway error. */
                    __( 'Block failed. The authorization could not be released: %s. The order is still held for review.', 'mighty-shield' ),
                    $result->get_error_message()
                ) );
                $order->save();

                return [ sprintf(
                    /* translators: %s: gateway error. */
                    __( 'Could not release the authorization: %s. The order is still held for review.', 'mighty-shield' ),
                    $result->get_error_message()
                ), 'error' ];

            }

            // Some processors tell us the release landed and some return
            // nothing at all. Saying "nothing was taken, so there is nothing to
            // refund" is a claim about the customer's money, and it is only
            // made when the processor actually confirmed it.
            $confirmed = ( $result !== ai_capture::UNCONFIRMED );

            // Unconfirmed is not a refusal, but it is not a release either, so
            // the order stays where it is. Cancelling an order whose funds may
            // still be reserved helps nobody: it reads as finished, the money is
            // not back with the customer, and nothing on the screen says to go
            // and look. Leaving it held keeps it in the queue until somebody has
            // checked the processor.
            if( ! $confirmed ) {

                $order->add_order_note( 'MightyShield: ' . __( 'Block attempted. The release was sent to the payment processor, which did not report back whether it completed, so the order is still held for review. Check the authorization in your processor dashboard, then block it again or cancel it by hand.', 'mighty-shield' ) );
                $order->save();

                db::log_event(
                    ip_utils::order_ip( $order ),
                    'risk_engine',
                    'flagged',
                    'Order #' . $order->get_id() . ' block attempted, authorization release UNCONFIRMED by the processor — still held'
                );

                return [ __( 'The release was sent to your payment processor, but it did not confirm the authorization was cancelled. The order is still held for review, so it stays in your queue. Check it in your processor dashboard.', 'mighty-shield' ), 'warning' ];

            }

            $refunded = ( $result === ai_capture::REFUNDED );

            $order->add_order_note( 'MightyShield: ' . ( $refunded
                ? __( 'Blocked in review. The payment had already been captured, so the payment gateway refunded it in full.', 'mighty-shield' )
                : __( 'Blocked in review. The authorization was released.', 'mighty-shield' ) ) );
            $order->save();

            // Some gateways cancel the order themselves once the void lands.
            $order = wc_get_order( $order->get_id() );
            if( ! $order->has_status( 'cancelled' ) ) {
                $order->update_status( 'cancelled', __( 'MightyShield: blocked in review.', 'mighty-shield' ) );
            }

            \MightyShield\Protection\outcomes::set_manual( $order, 'fraud' );

            db::log_event(
                ip_utils::order_ip( $order ),
                'risk_engine',
                'blocked',
                'Order #' . $order->get_id() . ' blocked in review, authorization released'
            );

            if( $refunded ) {
                return [ $blocked
                    ? __( 'Order blocked and cancelled, and the IP added to the blocklist. The payment had already been captured, so it was refunded in full.', 'mighty-shield' )
                    : __( 'Order blocked and cancelled. The payment had already been captured, so it was refunded in full.', 'mighty-shield' ),
                    'success' ];
            }

            return [ $blocked
                ? __( 'Order blocked. The authorization was released, the order cancelled, and the IP added to the blocklist. Nothing was taken, so there is nothing to refund.', 'mighty-shield' )
                : __( 'Order blocked. The authorization was released and the order cancelled. Nothing was taken, so there is nothing to refund.', 'mighty-shield' ),
                'success' ];

        }

        // Held before any money arrived: cash on delivery, or a transfer
        // nobody has sent.
        if( ! self::has_money( $order ) ) {

            // Asked first: cancelling can change the answer.
            $unsure = self::is_unsure( $order );

            $order->update_status( 'cancelled', __( 'MightyShield: blocked in review.', 'mighty-shield' ) );

            \MightyShield\Protection\outcomes::set_manual( $order, 'fraud' );

            db::log_event( ip_utils::order_ip( $order ), 'risk_engine', 'blocked', 'Order #' . $order->get_id() . ' blocked in review' );

            if( $unsure ) {
                return [ $blocked
                    ? __( 'Order blocked and cancelled, and the IP added to the blocklist. Check with your payment processor whether a payment was taken or reserved. If so, refund or release it there.', 'mighty-shield' )
                    : __( 'Order blocked and cancelled. Check with your payment processor whether a payment was taken or reserved. If so, refund or release it there.', 'mighty-shield' ),
                    'warning' ];
            }

            return [ $blocked
                ? __( 'Order blocked and cancelled, and the IP added to the blocklist. No payment has been recorded, so there is nothing to refund.', 'mighty-shield' )
                : __( 'Order blocked and cancelled. No payment has been recorded, so there is nothing to refund.', 'mighty-shield' ),
                'success' ];

        }

        // Captured. No automatic refund: a refund is a movement of real money
        // and belongs to a deliberate click in WooCommerce's own refund panel,
        // where the merchant can see the amount.
        $order->add_order_note( 'MightyShield: ' . __( 'Blocked in review. The payment was already captured, so refund it from the order items panel.', 'mighty-shield' ) );
        $order->save();

        if( ! $order->has_status( 'cancelled' ) ) {
            $order->update_status( 'cancelled', __( 'MightyShield: blocked in review.', 'mighty-shield' ) );
        }

        \MightyShield\Protection\outcomes::set_manual( $order, 'fraud' );

        db::log_event( ip_utils::order_ip( $order ), 'risk_engine', 'blocked', 'Order #' . $order->get_id() . ' blocked in review' );

        return [ $blocked
            ? __( 'Order blocked, cancelled, and the IP added to the blocklist. The payment was already captured, so refund it from the order items panel below and the order is settled.', 'mighty-shield' )
            : __( 'Order blocked and cancelled. The payment was already captured, so refund it from the order items panel below and the order is settled.', 'mighty-shield' ),
            'success' ];

    }

    /**
     * Add the order's IP to the blocklist.
     *
     * A duplicate returns false from add_ip(), which means "already blocked" —
     * not a failure, so it is not surfaced as one.
     *
     * @since   1.9.5
     *
     * @param   \WC_Order   $order
     * @return  bool    Whether a new entry was written.
     */
    private function blocklist_ip( $order ) {

        // The address the recorder resolved, never the one WooCommerce copied
        // from X-Forwarded-For: that one is whatever the shopper said it was,
        // and a fraudster who named a CDN edge or the merchant's own office
        // would have had the reviewer's Block lock out everyone behind it
        // while their own address stayed clear.
        $ip = ip_utils::order_ip( $order );

        if( empty( $ip ) || ! filter_var( $ip, FILTER_VALIDATE_IP ) ) return false;

        // Never the store's own perimeter, and never an address the merchant
        // has allowlisted: the blocklist would win, and the row would read as
        // a deliberate decision.
        if( ip_utils::is_private( $ip ) ) return false;

        // Nor a relay exit. Blocking an iCloud Private Relay or WARP address
        // locks out every unrelated shopper behind it, for good, while the
        // fraudster just gets a new exit on the next request.
        if( ip_utils::is_shared_egress( $ip ) ) {
            $order->add_order_note( 'MightyShield: ' . __( 'The IP on this order was not added to the blocklist because it is a shared relay address (such as iCloud Private Relay or Cloudflare WARP) used by many other shoppers.', 'mighty-shield' ) );
            return false;
        }

        if( class_exists( '\MightyShield\Firewall\ip_whitelist' ) && ip_whitelist::is_whitelisted( $ip, 'firewall' ) ) return false;

        return (bool) ip_blocklist::add_ip(
            $ip,
            sprintf( 'Order #%d', $order->get_id() ),
            'Blocked in MightyShield order review'
        );

    }

    /**
     * Show the result of a panel action on the order screen.
     *
     * @since   1.9.5
     */
    public static function render_notice() {

        $screen = get_current_screen();
        if( ! $screen ) return;

        // HPOS serves the order at ?page=wc-orders&action=edit&id=N; legacy at
        // post.php?post=N&action=edit.
        // phpcs:ignore WordPress.Security.NonceVerification.Recommended -- read to decide what to display, not to act on
        $order_id = isset( $_GET['id'] ) ? absint( wp_unslash( $_GET['id'] ) ) : ( isset( $_GET['post'] ) ? absint( wp_unslash( $_GET['post'] ) ) : 0 );
        if( ! $order_id ) return;

        $notice = get_transient( 'mshield_order_notice_' . $order_id );
        if( ! $notice || ! is_array( $notice ) || count( $notice ) !== 2 ) return;

        delete_transient( 'mshield_order_notice_' . $order_id );

        // Three tones, not two. An action that half-worked -- a release the
        // processor never confirmed -- must not be painted the same green as
        // one that did, which is the whole reason the caller can return
        // 'warning'.
        $tone = \in_array( $notice[1], [ 'error', 'warning' ], true ) ? $notice[1] : 'success';

        printf(
            '<div class="notice notice-%s is-dismissible"><p><strong>%s</strong> %s</p></div>',
            esc_attr( $tone ),
            esc_html__( 'MightyShield:', 'mighty-shield' ),
            esc_html( $notice[0] )
        );

    }

}
