<?php
/**
 * Outcome learning.
 *
 * Closes the loop. Every verdict this plugin makes is eventually judged by
 * reality — the order ships fine, or it gets refunded, or the bank claws the
 * money back — and until now none of that came back to inform the next
 * decision. Approve/Deny in the review queue blocklisted an IP and nothing more.
 *
 * This records what actually happened against every identity on the order, so
 * Phase 1 scores the next order from the same buyer, device, address or card
 * with the benefit of hindsight.
 *
 * Two design rules:
 *
 * 1. Outcomes are recorded ONCE per order. A refund that fires several status
 *    transitions, or a webhook redelivered by the gateway, must not stack
 *    penalties onto an identity that only did one bad thing.
 * 2. Severity is ordered. A chargeback outranks a manual fraud report, which
 *    outranks a refund, which outranks a clean completion — so a later, worse
 *    outcome can overwrite an earlier, milder one, but never the reverse.
 *
 * @package MightyShield
 * @since   1.9.0
 */
namespace MightyShield\Protection;

defined( 'ABSPATH' ) || exit;

use MightyShield\Includes\db;
use MightyShield\Includes\entities;
use MightyShield\Includes\customer_standing;

class outcomes {

    /**
     * Outcome severity, low to high.
     *
     * An outcome may only be replaced by one further down this list.
     *
     * @since   1.9.0
     */
    /**
     * How long an order sits in Processing before it counts as settled, in
     * seconds. Fourteen days: the common card-refund window.
     *
     * @since   3.0.0
     */
    const SETTLED_AFTER = 1209600;

    const SEVERITY = [
        'approved'   => 0,
        'refunded'   => 1,
        'denied'     => 2,
        'chargeback' => 3,
    ];

    /**
     * Construct.
     *
     * @since   1.9.0
     */
    public function __construct() {

        // Gateway-agnostic, from WooCommerce core. These work on every store
        // regardless of processor.
        add_action( 'woocommerce_order_status_refunded',  [ $this, 'on_refunded' ], 10, 1 );
        add_action( 'woocommerce_order_status_completed', [ $this, 'on_completed' ], 10, 1 );

        // Stripe exposes no dispute-specific action, but its webhook handler
        // does pass the event type and the resolved order, which is enough.
        add_action( 'wc_stripe_webhook_received', [ $this, 'on_stripe_webhook' ], 10, 3 );

        // Merchant-driven, and the only source that works on every gateway:
        // someone looked at the order and called it fraud.
        add_filter( 'bulk_actions-woocommerce_page_wc-orders', [ $this, 'add_bulk_action' ] );
        add_filter( 'bulk_actions-edit-shop_order',            [ $this, 'add_bulk_action' ] );
        add_filter( 'handle_bulk_actions-woocommerce_page_wc-orders', [ $this, 'handle_bulk_action' ], 10, 3 );
        add_filter( 'handle_bulk_actions-edit-shop_order',            [ $this, 'handle_bulk_action' ], 10, 3 );
        add_action( 'admin_notices', [ $this, 'bulk_action_notice' ] );

    }

    /**
     * Record an outcome against every identity on an order.
     *
     * @since   1.9.0
     *
     * @param   int|\WC_Order   $order      Order or order ID.
     * @param   string          $outcome    approved | refunded | denied | chargeback.
     * @return  bool    True when the outcome was recorded.
     */
    public static function record( $order, $outcome ) {

        if( ! isset( self::SEVERITY[ $outcome ] ) ) return false;

        $order = is_object( $order ) ? $order : wc_get_order( $order );
        if( ! $order ) return false;

        $existing = (string) $order->get_meta( '_mshield_outcome' );

        // Already recorded something at least this bad — leave it alone. This
        // is what stops a redelivered webhook or a multi-step refund from
        // penalising an identity several times for one event.
        //
        // This guard used to sit behind another one: any order carrying a
        // human verdict returned false right here, before the ladder. It was
        // written against redelivered webhooks and it rejected first-time ones
        // identically -- and order_panel::approve() writes _mshield_review on
        // every one of its exit paths. So every order a reviewer RELEASED from
        // the queue could never afterwards record a chargeback, a refund or
        // anything else. That is precisely the population where being wrong
        // matters: the orders the engine flagged and a human overruled, which
        // is also the only population the tuning report exists to measure.
        //
        // What the human verdict actually protects is their own -25 or +1, and
        // reversing that is what the ladder below already does correctly.
        if( $existing !== '' && isset( self::SEVERITY[ $existing ] )
            && self::SEVERITY[ $existing ] >= self::SEVERITY[ $outcome ] ) {
            return false;
        }

        // An identity set is normally written at checkout by the risk recorder.
        // Orders that predate this version have none, so derive and link them
        // now — otherwise the whole back catalogue is unusable as training data.
        self::ensure_linked( $order );

        // Take the previous outcome back off before applying the worse one.
        //
        // Only set_manual() used to do this, so the AUTOMATIC ladder stacked:
        // an order that completed and was then charged back left
        // approved_count = 1 AND chargeback_count = 1 on every identity, with
        // reputation at +1-100 rather than -100. The two most severe signals
        // branch on those counters rather than on reputation, so the stale
        // approved_count was being read as evidence of good standing on an
        // identity that had just cost the merchant a dispute.
        if( $existing !== '' && isset( self::SEVERITY[ $existing ] ) ) {
            entities::reverse_outcome( $order->get_id(), $existing, self::applied_weight( $order ) );
        }

        entities::record_outcome( $order->get_id(), $outcome );

        $order->update_meta_data( '_mshield_outcome', $outcome );
        $order->update_meta_data( '_mshield_outcome_weight', '' );

        // A reviewer's Clean is superseded by a denial or a chargeback that
        // arrives afterwards. Left in place, the panel kept "Clean" lit as
        // the current verdict on an order the bank had just taken back, and
        // the reviewer who came to correct it clicked Fraud -- which reversed
        // the chargeback. See set_manual().
        if( (string) $order->get_meta( '_mshield_review' ) === 'clean' && self::SEVERITY[ $outcome ] >= self::SEVERITY['denied'] ) {
            $order->update_meta_data( '_mshield_review', '' );
        }

        $order->save();

        db::set_risk_outcome( $order->get_id(), $outcome );

        db::log_event(
            \MightyShield\Includes\ip_utils::order_ip( $order ),
            'outcome',
            'flagged',
            sprintf( 'Order #%d recorded as %s — identity reputation updated', $order->get_id(), $outcome ),
            '',
            (int) $order->get_id(),
            db::log_trust( $order )
        );

        return true;

    }

    /**
     * A human verdict on one order, changeable in both directions.
     *
     * The automatic path is a ratchet — an outcome may only ever get worse —
     * because a redelivered webhook or a multi-step refund must not stack
     * penalties onto an identity that did one thing. A reviewer is the opposite
     * case: they are the authority, they are allowed to be wrong, and a
     * chargeback that turns out to be a family member using the card has to be
     * takeable back.
     *
     * So this reverses whatever was recorded before applying the new verdict.
     * Without that step "Fraud" then "Clean" would leave the identity carrying
     * both a -25 and a +1 — relabelled, but still condemned.
     *
     * @since   1.9.5
     *
     * @param   int|\WC_Order   $order
     * @param   string          $verdict    'fraud' or 'clean'.
     * @return  bool    True when the verdict was recorded or changed.
     */
    public static function set_manual( $order, $verdict ) {

        // Deliberately NOT 'chargeback' for fraud: a chargeback floors the
        // identity straight to banned, and a reviewer's judgement should not be
        // indistinguishable from the bank actually taking the money back.
        $map = [ 'fraud' => 'denied', 'clean' => 'approved' ];

        if( ! isset( $map[ $verdict ] ) ) return false;

        $order = is_object( $order ) ? $order : wc_get_order( $order );
        if( ! $order ) return false;

        $outcome  = $map[ $verdict ];
        $existing = (string) $order->get_meta( '_mshield_outcome' );

        // Same verdict twice is a no-op, not a second helping of reputation.
        if( (string) $order->get_meta( '_mshield_review' ) === $verdict && $existing === $outcome ) {
            return false;
        }

        // Identities first: an order placed before the identity graph existed
        // has nothing to reverse or credit until it is linked.
        self::ensure_linked( $order );

        // A chargeback is the bank's finding and outranks a reviewer's Fraud,
        // which says the same thing less severely. Confirming it must not
        // reverse it: this used to take the -100 back off every identity and
        // write -25 in its place, so the next order from that card scored a
        // hold instead of the Banned floor. The verdict is recorded on the
        // order; the outcome stands.
        if( $existing === 'chargeback' && $outcome === 'denied' ) {

            customer_standing::revoke_order( $order );

            $order->update_meta_data( '_mshield_review', $verdict );
            $order->add_order_note( 'MightyShield: ' . __( 'Marked as fraud by a reviewer. The chargeback already recorded against this order stands.', 'mighty-shield' ) );
            $order->save();

            return true;

        }

        if( $existing !== '' && isset( self::SEVERITY[ $existing ] ) ) {
            entities::reverse_outcome( $order->get_id(), $existing, self::applied_weight( $order ) );
        }

        // A reviewer's word is worth more than a status change. An automatic
        // completion is +1 and it takes three of them to make a regular; a
        // human who looked at the order and cleared it has done the work those
        // three were standing in for, so their verdict carries GOOD_REPUTATION
        // outright. The weight is kept on the order so a later reversal takes
        // back exactly what was given.
        $weight = $verdict === 'clean' ? entities::GOOD_REPUTATION : null;

        entities::record_outcome( $order->get_id(), $outcome, $weight );

        // The customer, not just the order.
        //
        // The +3 above reaches only the identities linked to THIS order, and a
        // refusal is never linked to an order -- it happens before one exists.
        // So a customer refused a dozen times before a reviewer released one
        // of their orders came out of Clean with eleven refusals still on
        // them, refused again at their next checkout, after a note saying
        // every penalty had been taken back. Clean now clears those refusals,
        // the counters and blocks that came with them, and vouches for the
        // customer for a while: see customer_standing.
        //
        // Fraud ends any pass. The pass was a judgement about this customer,
        // and the judgement just changed.
        $standing = null;
        $until    = 0;

        if( $verdict === 'clean' ) {
            $standing = customer_standing::clear_order( $order );
            $until    = customer_standing::trust_order( $order );
        } else {
            customer_standing::revoke_order( $order );
        }

        $order->update_meta_data( '_mshield_review', $verdict );
        $order->update_meta_data( '_mshield_outcome', $outcome );
        $order->update_meta_data( '_mshield_outcome_weight', $weight === null ? '' : (string) $weight );

        // Who and when. A verdict is the thing that takes an order out of the
        // queue, and until now the record of it named nobody -- so an order
        // that turned out to be a chargeback could be traced to a decision but
        // not to a decider.
        $order->update_meta_data( '_mshield_review_by', (int) get_current_user_id() );
        $order->update_meta_data( '_mshield_review_at', gmdate( 'Y-m-d H:i:s' ) );

        $order->add_order_note( 'MightyShield: ' . sprintf(
            /* translators: 1: what the reviewer decided. 2: who they are. */
            __( '%1$s (%2$s)', 'mighty-shield' ),
            $verdict === 'fraud'
                ? __( 'Marked as fraud by a reviewer. Future orders from this customer, address, card or network will be scored accordingly, and any trusted-customer pass has ended.', 'mighty-shield' )
                : self::clean_note( $standing, $until ),
            self::acting_user()
        ) );
        $order->save();

        db::set_risk_outcome( $order->get_id(), $outcome );

        db::log_event(
            \MightyShield\Includes\ip_utils::order_ip( $order ),
            'outcome',
            $verdict === 'fraud' ? 'blocked' : 'flagged',
            sprintf( 'Order #%d marked %s by a reviewer — identity reputation updated', $order->get_id(), $verdict ),
            '',
            (int) $order->get_id(),
            db::log_trust( $order )
        );

        return true;

    }

    /**
     * What Mark as Clean did, in the words the order note uses.
     *
     * Says what actually happened rather than what was attempted: "has been
     * taken back" was written on every Clean while the refusals that were
     * keeping the customer out stayed exactly where they were.
     *
     * @since   3.1.0
     *
     * @param   array|null  $standing   customer_standing::clear_order()'s result.
     * @param   int         $until      When the pass ends, 0 when none was given.
     * @return  string
     */
    public static function clean_note( $standing, $until ) {

        $parts = [ __( 'Marked as clean by a reviewer.', 'mighty-shield' ) ];

        if( is_array( $standing ) && $standing['identities'] > 0 ) {
            $parts[] = __( 'The customer\'s refused checkouts were cleared.', 'mighty-shield' );
        }

        if( is_array( $standing ) && ! empty( $standing['unblocked'] ) ) {
            $parts[] = sprintf(
                /* translators: %s: blocked values, e.g. an IP address. */
                __( 'Removed from the blocklist: %s.', 'mighty-shield' ),
                implode( ', ', $standing['unblocked'] )
            );
        }

        if( $until > 0 ) {
            $parts[] = sprintf(
                /* translators: %s: date. */
                __( 'Trusted customer until %s: a checkout that would be refused is held for review instead.', 'mighty-shield' ),
                wp_date( get_option( 'date_format' ), $until )
            );
        }

        return implode( ' ', $parts );

    }

    /**
     * The reviewer's verdict on an order, if one has been given.
     *
     * @since   1.9.5
     *
     * @param   \WC_Order   $order
     * @return  string  'fraud', 'clean', or '' when nobody has ruled.
     */
    public static function verdict( $order ) {

        if( ! is_a( $order, 'WC_Order' ) ) return '';

        $verdict = (string) $order->get_meta( '_mshield_review' );

        return \in_array( $verdict, [ 'fraud', 'clean' ], true ) ? $verdict : '';

    }

    /**
     * The weight the outcome currently on an order was recorded with, when a
     * caller chose one; null means "whatever OUTCOME_WEIGHTS says".
     *
     * @since   3.0.0
     *
     * @param   \WC_Order   $order
     * @return  float|null
     */
    private static function applied_weight( $order ) {

        $stored = (string) $order->get_meta( '_mshield_outcome_weight' );

        return $stored === '' || ! is_numeric( $stored ) ? null : (float) $stored;

    }

    /**
     * Make sure the order's identities exist and are linked to it.
     *
     * @since   1.9.0
     *
     * @param   \WC_Order   $order
     */
    private static function ensure_linked( $order ) {

        global $wpdb;

        // phpcs:ignore WordPress.DB.DirectDatabaseQuery.DirectQuery,WordPress.DB.DirectDatabaseQuery.NoCaching -- plugin-owned table
        $linked = (int) $wpdb->get_var( $wpdb->prepare(
            "SELECT COUNT(*) FROM {$wpdb->prefix}mshield_entity_links WHERE order_id = %d",
            $order->get_id()
        ) );

        if( $linked > 0 ) return;

        $identities = entities::for_order( $order );
        if( empty( $identities ) ) return;

        // As of when the order was placed, not when its outcome arrived.
        $placed = $order->get_date_created();
        $seen   = $placed ? gmdate( 'Y-m-d H:i:s', $placed->getTimestamp() ) : null;

        entities::record( $identities, $order->get_id(), $seen );

        if( entities::order_is_paid( $order ) ) entities::count_paid( $order );

    }

    /**
     * Payment confirmed: count the order against its identities.
     *
     * Hooked to payment_complete and to the Processing and Completed
     * transitions, because a store taking payment on delivery or by transfer
     * never fires the first. count_paid() marks the order, so whichever
     * arrives first counts and the rest add nothing.
     *
     * @since   3.0.0
     *
     * @param   int     $order_id
     */
    public static function on_paid( $order_id ) {

        $order = wc_get_order( $order_id );
        if( ! $order ) return;

        if( (string) $order->get_meta( '_mshield_paid_counted' ) === 'yes' ) return;

        // Processing means money for a card, not for cash on delivery.
        if( ! entities::order_is_paid( $order ) ) return;

        self::ensure_linked( $order );

        entities::count_paid( $order );

    }

    /**
     * A refund is weak evidence — most refunds are ordinary retail returns.
     *
     * @since   1.9.0
     *
     * @param   int     $order_id
     */
    public function on_refunded( $order_id ) {

        self::record( $order_id, 'refunded' );

    }

    /**
     * A completed order is a positive signal, and it is what lets a genuine
     * repeat customer earn their way into the trusted risk level.
     *
     * Recorded even though a chargeback can still arrive months later: the
     * severity ordering means that later chargeback overwrites this, and its
     * far heavier penalty swamps the small credit given here. What the credit
     * cannot do is mint trust quickly -- entity_trusted also needs the identity
     * to have been known for entities::TRUST_MIN_AGE, so three auto-completed
     * downloads on a stolen card in five minutes earn nothing by the fourth.
     *
     * @since   1.9.0
     *
     * @param   int     $order_id
     */
    public function on_completed( $order_id ) {

        self::note_undecided_exit( $order_id );

        self::record( $order_id, 'approved' );

    }

    /**
     * Name whoever completed an order MightyShield had flagged.
     *
     * The queue is built from order status as well as meta, so completing a
     * flagged order takes it off the list whether or not anybody used the
     * panel. That was the whole of the record: an outcome of 'approved' and no
     * indication that a person was involved, let alone which one. Orders that
     * were actually *held* are put back On hold by response::hold_after_payment
     * instead; this covers the rest.
     *
     * @since   3.0.0
     *
     * @param   int     $order_id
     */
    private static function note_undecided_exit( $order_id ) {

        $order = wc_get_order( $order_id );
        if( ! $order ) return;

        // A reviewer already went through the panel, which records itself.
        if( (string) $order->get_meta( '_mshield_review' ) !== '' ) return;

        // Nothing to account for on an order MightyShield never marked.
        if( (string) $order->get_meta( '_mshield_flagged' ) === ''
            && (string) $order->get_meta( '_mshield_card_flagged' ) === '' ) return;

        // And nothing to say about an order that is being HELD rather than
        // released. hold_paid(), hold_authorized() and mark_detained() all set
        // _mshield_flagged, so every genuinely held order sailed through the
        // test above -- and response::hold_after_payment() then dragged it
        // back to On hold at priority 999 on this very hook. The order was
        // left carrying a note saying it had been completed without review, a
        // reviewer's name against a review nobody did, an approved outcome
        // credited to all its identities, and a status of On hold.
        //
        // The same keys set_manual() uses for a real verdict, so anything
        // reading them could not tell the two apart.
        $hold = (string) $order->get_meta( '_mshield_hold' );

        if( $hold === 'paid' || $hold === 'authorized' ) return;
        if( (string) $order->get_meta( '_mshield_detained' ) === 'yes' ) return;

        $user = (int) get_current_user_id();
        if( ! $user ) return;

        $order->update_meta_data( '_mshield_review_by', $user );
        $order->update_meta_data( '_mshield_review_at', gmdate( 'Y-m-d H:i:s' ) );
        $order->add_order_note( 'MightyShield: ' . sprintf(
            /* translators: %s: the user who completed the order. */
            __( 'Completed by %s without going through the review panel, so no verdict was recorded against it.', 'mighty-shield' ),
            self::acting_user()
        ) );
        $order->save();

    }

    /**
     * Who is acting, for an order note.
     *
     * @since   3.0.0
     *
     * @return  string
     */
    public static function acting_user() {

        $user = wp_get_current_user();

        if( ! $user || ! $user->exists() ) return __( 'automatically', 'mighty-shield' );

        return $user->display_name !== '' ? $user->display_name : $user->user_login;

    }

    /**
     * Credit orders that settled without anyone clicking Complete.
     *
     * Plenty of stores ship from Processing and never move an order on, so
     * the only automatic positive never fired for them and none of their
     * regulars could earn trust. A paid order that has sat in Processing for
     * the length of a refund window with no outcome recorded against it has
     * settled as surely as a completed one. Daily, a batch at a time; an
     * order stops matching the moment it has an outcome, so this converges.
     *
     * @since   3.0.0
     */
    public static function credit_settled_orders() {

        if( ! function_exists( 'wc_get_orders' ) ) return;

        // Orders with an outcome are excluded in the query, not skipped in
        // PHP. Skipping left them in the batch: on posts storage a meta-only
        // save never moves date_modified, and on any storage every order
        // approved in review and shipped from Processing stayed at the head
        // of the list -- until two hundred of them filled the batch and the
        // pass credited nothing, ever again.
        $orders = wc_get_orders( [
            'limit'         => 200,
            'status'        => [ 'wc-processing' ],
            'date_modified' => '<' . ( time() - self::SETTLED_AFTER ),
            // 'modified', not 'date_modified': both stores accept 'modified',
            // but the posts store hands 'date_modified' to WP_Query, which
            // drops it and silently sorts by creation date instead.
            'orderby'       => 'modified',
            'order'         => 'ASC',
            'meta_query'    => [ [ 'key' => '_mshield_outcome', 'compare' => 'NOT EXISTS' ] ], // phpcs:ignore WordPress.DB.SlowDBQuery.slow_db_query_meta_query -- a daily batch of 200, not a request
        ] );

        foreach( (array) $orders as $order ) {

            if( ! is_a( $order, 'WC_Order' ) ) continue;
            if( (string) $order->get_meta( '_mshield_outcome' ) !== '' ) continue;

            // Processing is not settled for cash on delivery or a bank
            // transfer nobody has confirmed. See entities::order_is_paid().
            if( ! entities::order_is_paid( $order ) ) continue;

            self::record( $order, 'approved' );

        }

    }

    /**
     * Catch disputes from the Stripe webhook stream.
     *
     * @since   1.9.0
     *
     * @param   string          $type           Webhook event type.
     * @param   object          $notification   Raw event.
     * @param   \WC_Order|null  $order          Resolved order, if any.
     */
    public function on_stripe_webhook( $type, $notification, $order ) {

        if( $type !== 'charge.dispute.created' ) return;
        if( ! $order ) return;

        self::record( $order, 'chargeback' );

    }

    /**
     * Add the manual fraud report to the orders list.
     *
     * @since   1.9.0
     *
     * @param   array   $actions
     * @return  array
     */
    public function add_bulk_action( $actions ) {

        $actions['mshield_report_fraud'] = __( 'Report as fraud (MightyShield)', 'mighty-shield' );

        return $actions;

    }

    /**
     * Handle the manual fraud report.
     *
     * Recorded as "denied" rather than "chargeback": a chargeback floors the
     * identity straight to the banned risk level, and a misclick on a bulk action
     * should not permanently bar a real customer. Denied still weighs heavily
     * enough to detain the next order from that identity.
     *
     * @since   1.9.0
     *
     * @param   string  $redirect
     * @param   string  $action
     * @param   array   $ids
     * @return  string
     */
    public function handle_bulk_action( $redirect, $action, $ids ) {

        if( $action !== 'mshield_report_fraud' ) return $redirect;

        if( ! current_user_can( 'manage_woocommerce' ) ) return $redirect;

        $count = 0;

        foreach( (array) $ids as $id ) {
            if( self::record( (int) $id, 'denied' ) ) $count++;
        }

        return add_query_arg( 'mshield_reported', $count, $redirect );

    }

    /**
     * Confirm the manual report.
     *
     * @since   1.9.0
     */
    public function bulk_action_notice() {

        // phpcs:ignore WordPress.Security.NonceVerification.Recommended -- read to decide what to display, not to act on
        if( ! isset( $_GET['mshield_reported'] ) ) return;

        // phpcs:ignore WordPress.Security.NonceVerification.Recommended -- read to decide what to display, not to act on
        $count = (int) $_GET['mshield_reported'];

        printf(
            '<div class="notice notice-success is-dismissible"><p>%s</p></div>',
            esc_html( sprintf(
                /* translators: %d: number of orders. */
                _n(
                    '%d order reported as fraud. MightyShield will weigh this against future orders from the same customer, address, card or network.',
                    '%d orders reported as fraud. MightyShield will weigh these against future orders from the same customers, devices, addresses or networks.',
                    $count,
                    'mighty-shield'
                ),
                $count
            ) )
        );

    }

}
