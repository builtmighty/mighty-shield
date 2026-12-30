<?php
/**
 * Response ladder — Phase 2 enforcement.
 *
 * Turns a risk level into an action, and does it without letting a detained or
 * refused order reach the payment processor. That last part is the whole point:
 * every spam order a gateway sees counts against the merchant account's decline
 * and fraud ratios, so "reject before the processor" is a business requirement,
 * not an optimization.
 *
 * ---------------------------------------------------------------------------
 * THE FREE-ORDER TRAP — read before changing anything here.
 *
 * Both checkout paths call $order->payment_complete() on their no-payment
 * branch (WC_Checkout::process_order_without_payment, and Store API
 * CheckoutTrait::process_without_payment). payment_complete() marks the order
 * PAID and reduces stock.
 *
 * So the obvious implementation — make needs_payment() return false, by setting
 * the order on-hold or filtering woocommerce_cart_needs_payment — hands out free
 * goods. An attacker who could reliably trigger a detain would get merchandise
 * for nothing, which is far worse than the fraud being prevented.
 *
 * Neither branch is usable: one charges, the other gives the goods away. So
 * enforcement never lets the dispatch be reached, using a different mechanism
 * per path. See detain_classic() and detain_store_api().
 * ---------------------------------------------------------------------------
 *
 * @package MightyShield
 * @since   1.9.0
 */
namespace MightyShield\Includes;

defined( 'ABSPATH' ) || exit;

class response {

    /**
     * Whether a check is allowed to turn a customer away right now.
     *
     * Observe mode is supposed to mean the store watches and records and changes
     * nothing. It did not: the scoring ladder honoured it, and a dozen older
     * checks refused people directly without ever asking -- so a merchant told
     * "ratings are being recorded, not enforced" was losing orders to layers
     * that had never heard of the setting.
     *
     * Each of those layers still records its signal and its log row in observe
     * mode. Only the refusal waits. That is what makes observing worth doing:
     * the merchant sees exactly what would have happened before it happens to
     * anybody.
     *
     * Two layers deliberately do NOT consult this, and both are documented where
     * they live: the IP blocklist, because a merchant curating a list is giving
     * an instruction rather than asking for a rating; and the account-form
     * challenge on login, registration and password reset, because those are not
     * orders and observe mode is defined in terms of orders.
     *
     * @since   2.1.1
     *
     * @return  bool
     */
    public static function may_refuse() {

        return self::is_enforcing();

    }

    /**
     * Enforcement is opt-in.
     *
     * A store upgrading into this version must not silently change how its
     * checkout behaves. Until the merchant switches to "enforce", every risk level is
     * recorded and nothing is acted on — which is also how the risk level thresholds
     * get tuned against real traffic before they are trusted with revenue.
     *
     * @since   1.9.0
     *
     * @return  bool
     */
    public static function is_enforcing() {

        return settings::get( 'mshield_enforcement_mode' ) === 'enforce';

    }

    /**
     * Whether a risk level should be refused outright, before an order exists.
     *
     * @since   1.9.0
     *
     * @param   string  $level
     * @return  bool
     */
    public static function refuses( $level ) {

        // Both halves matter. A terminal level always refuses whatever is
        // stored against it, and a configurable level refuses when its chosen
        // action says so.
        if( ! risk_levels::creates_order( $level ) ) return true;

        return risk_levels::action( $level ) === actions::REJECT;

    }

    /**
     * Whether a risk level should be held without contacting the processor.
     *
     * @since   1.9.0
     *
     * @param   string  $level
     * @return  bool
     */
    public static function detains( $level ) {

        return risk_levels::action( $level ) === actions::HOLD_UNPAID;

    }

    /**
     * The customer-facing message for a refusal.
     *
     * Deliberately generic and rotating. The old fixed string was an oracle: a
     * scripted attacker submits variations, times the response, reads the exact
     * error, and binary-searches until something passes. Making refusals look
     * like an ordinary issuer decline — and vary — does not stop a determined
     * attacker, but it destroys their iteration rate, which is what actually
     * makes an attack unprofitable.
     *
     * @since   1.9.0
     *
     * @return  string
     */
    public static function refusal_message() {

        $messages = self::refusal_messages();

        return self::with_note( $messages[ array_rand( $messages ) ] );

    }

    /**
     * Every refusal message, in order.
     *
     * Split out so the Blocking tab can show a merchant exactly what a refused
     * customer reads, which is the only way to write a useful note to append
     * to it.
     *
     * @since   2.0.0
     *
     * @return  string[]
     */
    public static function refusal_messages() {

        // 3.1.0. These used to send the customer off to try another card,
        // check their details and try again, or ring their bank. A real
        // customer did exactly that, and each attempt was refused and counted
        // against them, so the advice dug the hole deeper -- and the bank had
        // declined nothing. They still vary and still say nothing about why;
        // what changed is where they point: at the store, which is the only
        // party that can actually help.
        return [
            __( 'We were unable to complete your order. Please contact us and we will help you finish it.', 'mighty-shield' ),
            __( 'Your order could not be placed online. Please get in touch with us before trying again, and we will sort it out with you.', 'mighty-shield' ),
            __( 'This order could not be completed. Please contact us so we can help you place it.', 'mighty-shield' ),
        ];

    }

    /**
     * Append the merchant's own note to a customer-facing refusal.
     *
     * Refusals are deliberately vague, because a specific one is an oracle an
     * attacker can iterate against. The cost of that vagueness is paid by the
     * occasional real customer who gets caught and has no idea who to talk to.
     * This is where the merchant puts the phone number.
     *
     * Every refusal goes through here, so the note is either on all of them or
     * none. A contact line that appeared on one refusal out of eleven would
     * read as a bug to the one customer who saw it and to the one who did not.
     *
     * The note is stored already sanitised to the tags both checkouts render
     * (see admin_page::sanitize_refusal_note), so it is concatenated as-is.
     *
     * @since   2.0.0
     *
     * @param   string  $message    The refusal message.
     * @return  string
     */
    public static function with_note( $message ) {

        $note = trim( (string) settings::get( 'mshield_refusal_note' ) );

        if( $note === '' ) return $message;

        // Sanitized again on the way out, not just on the way in.
        //
        // admin_page::sanitize_refusal_note() runs wp_kses() when the setting
        // is saved, which is the real control. This is the second one, and it
        // exists because the option can be written without ever passing
        // through that form -- WP-CLI, a migration, an importer, another
        // plugin -- and what lands here goes straight into a message shown to
        // a shopper. Escaping at the point of output is the rule; sanitizing
        // at the point of input is the optimisation.
        //
        // Deliberately the same tag list as the form, so a note that saved
        // cleanly renders identically and a merchant never sees their own
        // markup silently stripped.
        $note = wp_kses( $note, self::refusal_note_tags() );

        if( trim( $note ) === '' ) return $message;

        return $message . ' ' . $note;

    }

    /**
     * What a merchant may put in the refusal note.
     *
     * Not wp_kses_post, and the difference matters. This note is shown to the
     * customer by two different renderers: the classic checkout runs it
     * through wc_kses_notice(), which is wp_kses_post, while the block
     * checkout runs it through WooCommerce's own sanitizeHTML(), whose
     * default allowlist is exactly the list below. Allowing anything wider
     * would mean a merchant pasting a list, seeing it work on one checkout,
     * and never learning it silently vanished on the other.
     *
     * Lives here rather than on the admin page, which owned it until 3.0.0.
     * The list is a fact about the two renderers, and with_note() -- the thing
     * that actually renders -- runs on the front end, where admin classes are
     * not loaded. Naming it across that boundary was a fatal error waiting for
     * the first store to set a note.
     *
     * @since   2.0.0
     *
     * @return  array   wp_kses allowed-HTML array.
     */
    public static function refusal_note_tags() {

        $link = [ 'href' => true, 'title' => true, 'target' => true, 'rel' => true, 'name' => true, 'download' => true ];

        return [
            'a'      => $link,
            'b'      => [],
            'strong' => [],
            'i'      => [],
            'em'     => [],
            'p'      => [],
            'br'     => [],
            'abbr'   => [ 'title' => true ],
        ];

    }

    /**
     * How long an address stops being worth stalling for, in seconds.
     *
     * A fact about PHP-FPM, not a store policy, so it is a constant and not a
     * setting. See tarpit().
     *
     * @since   3.1.0
     */
    const TARPIT_SHED_SECONDS = 60;

    /**
     * Stall before refusing.
     *
     * Card-testing scripts are throughput machines; a fast, constant-time
     * failure is what makes them cheap to run. The delay is randomized so the
     * response time itself cannot be used to distinguish a MightyShield refusal
     * from a genuine gateway decline.
     *
     * That last sentence is the whole design, and the shipped range of
     * 3000-8000ms defeated it. A real gateway decline comes back in roughly
     * 400ms to 2s; a three-to-eight second stall is outside that band in every
     * sample, so the delay WAS the tell. Any script that timed its responses
     * learned "over three seconds means MightyShield, under two means a real
     * decline" -- a better oracle than no delay at all. The range now tracks
     * what a decline actually costs, which is the only range that hides
     * anything.
     *
     * The second problem was the cost. This holds a PHP worker for its whole
     * duration, and at a 5.5s mean a twenty-worker pool saturates at about
     * 3.6 refusals a second -- at which point the entire site, not just
     * checkout, queues behind it. account_guard reached exactly this
     * conclusion about wp-login and wrote it down:
     *
     *     "A tarpit holds a PHP worker for 3-8 seconds per attempt, which at
     *      the observed 1.7 attempts/second would hold most of a small host's
     *      workers and finish the job the attacker started."
     *
     * The flood is worse here than there, so the same reasoning applies with
     * more force. Hence the shed below: the delay is worth paying against a
     * script that is still working out whether this store is defended, and
     * worth nothing against one that already knows. Once an address has been
     * refused inside the last minute it has its answer, and stalling it again
     * is the attack borrowing our workers.
     *
     * Skipped entirely when the store has tarpitting switched off.
     *
     * @since   1.9.0
     */
    public static function tarpit() {

        if( settings::get( 'mshield_tarpit_enabled' ) !== 'yes' ) return;

        $min = (int) settings::get( 'mshield_tarpit_min_ms' );
        $max = (int) settings::get( 'mshield_tarpit_max_ms' );

        // Typed the wrong way round is still a range, not a request for no
        // delay at all.
        if( $max < $min ) [ $min, $max ] = [ $max, $min ];

        if( $max <= 0 ) return;

        // One address, one stall per minute. A transient read, and a write
        // only on the first refusal in the window -- a refusal already writes
        // a log row, so this adds no new class of write.
        $ip = ip_utils::get_client_ip();

        if( $ip !== '' ) {

            $key = 'mshield_tarpit_' . md5( ip_utils::rate_key( $ip ) );

            if( get_transient( $key ) ) return;

            set_transient( $key, 1, self::TARPIT_SHED_SECONDS );

        }

        usleep( random_int( max( 0, $min ), $max ) * 1000 );

    }

    /**
     * Whether a risk level should be challenged rather than allowed or held.
     *
     * @since   1.9.0
     *
     * @param   string  $level
     * @return  bool
     */
    public static function challenges( $level ) {

        return risk_levels::action( $level ) === actions::VERIFY_3DS;

    }

    /**
     * Apply the step-up challenge to an ambiguous order.
     *
     * The challenged risk level exists for orders that are suspicious but plausible —
     * the ones where blocking loses real revenue and allowing loses real money.
     * Forcing 3-D Secure resolves that without a human: a genuine cardholder
     * completes their bank's prompt, someone using a stolen card cannot, and
     * liability for the chargeback moves to the issuer either way.
     *
     * Gateway-capability-gated, and additive. When the processor cannot do it
     * the order proceeds exactly as it would have — the challenge is a bonus
     * where available, never a requirement, because across a fleet of stores on
     * different processors it has to degrade to "no challenge" and never to
     * "broken checkout".
     *
     * @since   1.9.0
     *
     * @param   \WC_Order   $order
     * @param   string      $reason
     * @return  bool    True when a challenge was actually arranged.
     */
    public static function challenge( $order, $reason = '' ) {

        // No separate on/off switch any more: choosing this action for a level
        // IS the switch.
        $applied = gateways::request_3ds( $order );

        $order->update_meta_data( '_mshield_challenged', $applied ? '3ds' : 'unavailable' );

        if( $applied ) {

            $order->add_order_note( 'MightyShield: ' . __( 'Additional card verification (3-D Secure) was required for this order.', 'mighty-shield' ) . ( $reason !== '' ? ' ' . $reason : '' ) );

            db::log_event(
                ip_utils::get_client_ip(),
                'risk_engine',
                'flagged',
                'Step-up 3-D Secure requested: ' . $reason,
                '',
                (int) $order->get_id(),
                db::log_trust( $order )
            );

        } else {

            // Say so plainly rather than implying a check happened. A merchant
            // must never believe an order was verified when it was not.
            $order->add_order_note( 'MightyShield: ' . __( 'This order was rated suspicious, but the payment method does not support additional card verification, so it proceeded without it.', 'mighty-shield' ) . ( $reason !== '' ? ' ' . $reason : '' ) );

        }

        $order->save();

        return $applied;

    }

    /**
     * Hold an order on classic checkout without contacting the processor.
     *
     * Runs on woocommerce_checkout_order_processed, which fires before the
     * payment branch, and terminates the request itself — so WooCommerce never
     * reaches either dispatch.
     *
     * Falling through instead is not an option. Removing the gateway from
     * get_available_payment_gateways() does make process_order_payment() return
     * early without contacting anything, but execution then lands in
     * send_ajax_failure_response(), which unconditionally responds
     * result => failure. The shopper would see a bare failure on an order that
     * was in fact accepted for review.
     *
     * @since   1.9.0
     *
     * @param   \WC_Order   $order
     * @param   string      $reason
     */
    public static function detain_classic( $order, $reason = '' ) {

        self::mark_detained( $order, $reason );

        if( function_exists( 'wc_empty_cart' ) ) wc_empty_cart();

        $url = $order->get_checkout_order_received_url();

        /**
         * Filter the URL a detained shopper is sent to.
         *
         * @since 1.9.0
         *
         * @param string    $url    Order-received URL.
         * @param \WC_Order $order  The detained order.
         */
        $url = apply_filters( 'mshield_detained_redirect', $url, $order );

        if( wp_doing_ajax() ) {
            // wp_send_json() ends the request itself.
            wp_send_json( [ 'result' => 'success', 'redirect' => $url ] );
        }

        wp_safe_redirect( $url );
        exit;

    }

    /**
     * Set while a background job, not a checkout, is deciding about an order.
     *
     * @since   3.2.0
     */
    private static $in_background = false;

    /**
     * Bracket a background job that may hold an order.
     *
     * Has to be said by the job. Action Scheduler works its queue over
     * admin-ajax, so from in here a job looks exactly like classic checkout.
     *
     * @since   3.2.0
     *
     * @param   bool    $in_background
     */
    public static function in_background( $in_background ) {

        self::$in_background = (bool) $in_background;

    }

    /**
     * Hold an order before payment, whichever way this request allows.
     *
     * @since   3.2.0
     *
     * @param   \WC_Order   $order
     * @param   string      $reason
     */
    private static function detain( $order, $reason ) {

        // No shopper to redirect and no payment about to run, so the hold is
        // all there is to do. detain_classic() ends the request, which here
        // killed the job before it could take the order out of its queue, and
        // every other job in the same batch with it.
        if( self::$in_background ) {
            self::mark_detained( $order, $reason );
            return;
        }

        if( defined( 'REST_REQUEST' ) && REST_REQUEST ) {
            self::detain_store_api( $order, $reason );
        } else {
            self::detain_classic( $order, $reason );
        }

    }

    /**
     * Hold an order on the Store API (block checkout) without contacting the
     * processor.
     *
     * A REST request cannot exit — the Blocks client needs a well-formed
     * response — so instead of terminating, this replaces the single action the
     * route dispatches payment through. Every gateway registers on that action,
     * so clearing it and substituting our own handler is gateway-agnostic.
     *
     * IMPORTANT: the order stays "pending" here on purpose. The route chooses
     * its branch with `if ( $this->order->needs_payment() )`, and an on-hold
     * order reports needs_payment() === false, which routes into
     * process_without_payment() → payment_complete() → a free order. The status
     * change happens inside our payment handler, after the branch is chosen.
     *
     * @since   1.9.0
     *
     * @param   \WC_Order   $order
     * @param   string      $reason
     */
    public static function detain_store_api( $order, $reason = '' ) {

        // Remember why, so the substituted handler can write the note.
        $order->update_meta_data( '_mshield_detain_reason', $reason );
        $order->save();

        remove_all_actions( 'woocommerce_rest_checkout_process_payment_with_context' );

        add_action(
            'woocommerce_rest_checkout_process_payment_with_context',
            [ __CLASS__, 'store_api_payment_result' ],
            10,
            2
        );

    }

    /**
     * Stand in for the payment gateway on a detained Store API checkout.
     *
     * Reports success without any outbound request, and moves the order to
     * on-hold now that the route has already committed to the payment branch.
     *
     * @since   1.9.0
     *
     * @param   object  $context        PaymentContext.
     * @param   object  $result         PaymentResult, passed by reference.
     */
    public static function store_api_payment_result( $context, &$result ) {

        // PaymentContext exposes its order through __get() only — there is no
        // get_order() method, and it defines no __isset(), so both
        // method_exists() and isset() report false for it. Read the property
        // directly; __get() returns null for anything it does not recognise.
        $order = is_object( $context ) ? $context->order : null;

        // Without the order there is nothing to hold. Reporting success here
        // would tell the shopper the order went through while it silently
        // stayed pending and unreviewed — so fail the payment instead. A
        // shopper seeing an error on a suspicious order is recoverable; a
        // detain that quietly does not detain is not.
        if( ! $order instanceof \WC_Order ) {

            db::log_event(
                ip_utils::get_client_ip(),
                'risk_engine',
                'blocked',
                'Detain could not resolve the order from the payment context — failed the payment rather than letting it through unheld.'
            );

            if( is_object( $result ) && method_exists( $result, 'set_status' ) ) {
                $result->set_status( 'failure' );
            }

            return;

        }

        self::mark_detained( $order, (string) $order->get_meta( '_mshield_detain_reason' ) );

        if( is_object( $result ) && method_exists( $result, 'set_redirect_url' ) ) {
            $result->set_redirect_url(
                apply_filters( 'mshield_detained_redirect', $order->get_checkout_order_received_url(), $order )
            );
        }

        if( is_object( $result ) && method_exists( $result, 'set_status' ) ) {
            $result->set_status( 'success' );
        }

    }

    /**
     * Record the detain on the order.
     *
     * Never sets date_paid and never calls payment_complete() — the order is
     * genuinely unpaid, and recording otherwise would corrupt reporting and
     * reconciliation.
     *
     * @since   1.9.0
     *
     * @param   \WC_Order   $order
     * @param   string      $reason
     */
    private static function mark_detained( $order, $reason ) {

        $note = __( 'MightyShield: held for review before payment. No charge has been attempted and the payment processor was never contacted.', 'mighty-shield' );

        if( $reason !== '' ) {
            $note .= ' ' . $reason;
        }

        $order->update_meta_data( '_mshield_detained', 'yes' );
        $order->update_meta_data( '_mshield_flagged', 'detained' );
        $order->add_order_note( $note );

        $was_on_hold = $order->has_status( 'on-hold' );

        // update_status() saves, so no separate save() call is needed.
        $order->update_status( 'on-hold', __( 'MightyShield: detained for review.', 'mighty-shield' ) );

        // A bank transfer order is On hold already, so nothing changed and
        // the hook that asks staff to review it did not fire.
        if( $was_on_hold ) review_email::request( $order->get_id() );

        delete_transient( 'mshield_ai_pending_count' );

        db::log_event(
            ip_utils::get_client_ip(),
            'risk_engine',
            'blocked',
            'Order detained before payment: ' . $reason,
            '',
            (int) $order->get_id(),
            db::log_trust( $order )
        );

    }

    /**
     * Whether an order was detained by this engine.
     *
     * @since   1.9.0
     *
     * @param   \WC_Order   $order
     * @return  bool
     */
    public static function is_detained( $order ) {

        return is_object( $order ) && $order->get_meta( '_mshield_detained' ) === 'yes';

    }

    /**
     * Release a detained order so the customer can pay for it.
     *
     * Used when a merchant approves a detained order. Nothing is charged here —
     * no card details were ever captured — so the customer is sent a link to pay
     * through the real gateway.
     *
     * @since   1.9.0
     *
     * @param   \WC_Order   $order
     * @return  string      The payment URL to send the customer.
     */
    public static function release( $order ) {

        $order->update_meta_data( '_mshield_detained', 'released' );
        $order->add_order_note( __( 'MightyShield: released from review. The customer can now pay for this order.', 'mighty-shield' ) );
        $order->update_status( 'pending', __( 'MightyShield: released for payment.', 'mighty-shield' ) );

        delete_transient( 'mshield_ai_pending_count' );

        return $order->get_checkout_payment_url();

    }

    /**
     * Mark an order for a human to look at, without changing anything else.
     *
     * The order goes through, the customer notices nothing, and the merchant
     * gets a note plus a row in the review queue.
     *
     * This is the one implementation. It was open-coded in nine places —
     * store_api plus each classic layer — which is why the note wording, the
     * log source, and whether the order was saved all differed slightly
     * depending on which check happened to fire.
     *
     * @since   1.9.1
     *
     * @param   \WC_Order   $order
     * @param   string      $slug       What flagged it.
     * @param   string      $reason     Human-readable, goes on the order note.
     * @param   bool        $notify     Also email the admin.
     * @param   string      $source     Log source column.
     * @return  bool
     */
    public static function flag( $order, $slug, $reason = '', $notify = false, $source = 'risk_engine' ) {

        if( ! is_a( $order, 'WC_Order' ) ) return false;

        if( $reason === '' ) $reason = __( 'Flagged for review.', 'mighty-shield' );

        db::log_event( ip_utils::get_client_ip(), $source, 'flagged', $reason, '', $order->get_id(), db::log_trust( $order ) );

        $order->add_order_note( 'MightyShield: ' . $reason );

        // Never overwrite an existing flag: the first thing to notice is the
        // more specific answer to "why is this here".
        if( $order->get_meta( '_mshield_flagged' ) === '' ) {
            $order->update_meta_data( '_mshield_flagged', $slug );
        }

        $order->save();

        delete_transient( 'mshield_ai_pending_count' );

        if( $notify ) self::notify_admin( $order, $reason );

        return true;

    }

    /**
     * Email the store admin about a flagged order.
     *
     * @since   1.9.1
     *
     * @param   \WC_Order   $order
     * @param   string      $reason
     */
    private static function notify_admin( $order, $reason ) {

        wp_mail(
            get_option( 'admin_email' ),
            sprintf(
                /* translators: 1: why the order was flagged, 2: order number. */
                __( '[MightyShield] %1$s on order #%2$d', 'mighty-shield' ),
                $reason,
                $order->get_id()
            ),
            sprintf(
                /* translators: 1: order number, 2: why it was flagged, 3: customer name, 4: customer email, 5: IP address, 6: link to the order. */
                __( "MightyShield flagged an order.\n\nOrder: #%1\$d\nReason: %2\$s\nCustomer: %3\$s (%4\$s)\nIP: %5\$s\n\nReview this order: %6\$s", 'mighty-shield' ),
                $order->get_id(),
                $reason,
                $order->get_formatted_billing_full_name(),
                $order->get_billing_email(),
                ip_utils::order_ip( $order ),
                $order->get_edit_order_url()
            )
        );

    }

    /**
     * Tell the merchant when an order rates badly enough to be worth their
     * attention, whatever was done about it.
     *
     * Deliberately keyed on the RATING rather than on the action taken. The
     * two answer different questions: an action says what MightyShield did,
     * and in Observe mode the answer is "nothing" -- which is exactly the mode
     * a merchant most needs telling, because they are trying to find out
     * whether enforcement would be safe.
     *
     * Throttled per hour, not per order, and for a reason worth stating: a
     * card-testing run is a hundred orders in ten minutes, each of them
     * rating terribly. Mailing on every one turns the merchant's inbox into
     * the attack's second payload, and buries the one message they needed
     * under ninety-nine copies of it. The count since the last message is
     * carried in the next one, so nothing is hidden -- only batched.
     *
     * Governed by the one notification switch, like every other alert, and
     * keyed to the store's own High threshold: an order rated where it would
     * be held or refused is one the merchant asked to hear about. There is
     * no separate figure to set; the thresholds already say what "bad" means
     * on this store.
     *
     * @since   3.0.0
     *
     * @param   \WC_Order   $order
     * @param   array       $verdict    From risk_context::evaluate().
     */
    public static function maybe_alert( $order, $verdict ) {

        if( ! settings::alerts_enabled( 'order_rated' ) ) return;

        $threshold = (float) risk_levels::threshold( 'high' );

        if( $threshold <= 0 ) return;

        $trust = isset( $verdict['trust'] ) ? (float) $verdict['trust'] : 100.0;

        if( $trust > $threshold ) return;

        // Count every qualifying order, including the ones inside the quiet
        // hour, so the next message can say how many there were.
        $pending = (int) get_transient( 'mshield_alert_pending' ) + 1;

        if( get_transient( 'mshield_alert_sent' ) ) {
            set_transient( 'mshield_alert_pending', $pending, 2 * HOUR_IN_SECONDS );
            return;
        }

        $others = $pending - 1;

        $body = sprintf(
            /* translators: 1: the order's trust rating, 2: the High threshold, 3: order number, 4: risk level, 5: what MightyShield did, 6: customer name, 7: customer email, 8: a note about other low-rated orders, or nothing, 9: link to the order. */
            __( "An order rated %1\$s out of 100, at or below %2\$s, the point where your settings hold an order.\n\nOrder: #%3\$d\nRating: %1\$s (%4\$s)\nWhat MightyShield did: %5\$s\nCustomer: %6\$s (%7\$s)\n\n%8\$s\n\nReview this order: %9\$s", 'mighty-shield' ),
            number_format( $trust, 0 ),
            number_format( $threshold, 0 ),
            $order->get_id(),
            risk_levels::label( $verdict['risk_level'] ?? '' ),
            self::is_enforcing() ? __( 'Acted on it', 'mighty-shield' ) : __( 'Nothing — MightyShield is in Observe mode', 'mighty-shield' ),
            $order->get_formatted_billing_full_name(),
            $order->get_billing_email(),
            $others > 0
                ? sprintf(
                    /* translators: %d: number of additional low-rated orders. */
                    _n(
                        'There was also %d other order rated this low in the last hour.',
                        'There were also %d other orders rated this low in the last hour.',
                        $others,
                        'mighty-shield'
                    ),
                    $others
                )
                : '',
            $order->get_edit_order_url()
        );

        wp_mail(
            settings::notification_recipients( 'order_rated' ),
            sprintf(
                /* translators: 1: trust rating, 2: order number. */
                __( '[MightyShield] Order #%2$d rated %1$s/100', 'mighty-shield' ),
                number_format( $trust, 0 ),
                $order->get_id()
            ),
            $body
        );

        set_transient( 'mshield_alert_sent', 1, HOUR_IN_SECONDS );
        delete_transient( 'mshield_alert_pending' );

    }

    /**
     * Reserve the funds without taking them, then hold the order.
     *
     * The gateway is asked to authorize rather than charge, and it sets the
     * order On-hold itself once it does. MightyShield must NOT set On-hold
     * here: woocommerce_valid_order_statuses_for_payment is [pending, failed],
     * so an order already On-hold gets neither a capture nor an authorization —
     * it simply never pays.
     *
     * Approving later captures; refusing voids, with nothing to refund.
     *
     * @since   1.9.1
     *
     * @param   \WC_Order   $order
     * @param   string      $reason
     * @return  bool    True when the authorization was actually arranged.
     */
    public static function hold_authorized( $order, $reason = '' ) {

        if( ! is_a( $order, 'WC_Order' ) ) return false;

        $applied = ai_capture::force_auth_only( $order );

        $order->update_meta_data( '_mshield_hold', $applied ? 'authorized' : 'unavailable' );
        $order->update_meta_data( '_mshield_flagged', 'risk_hold' );
        $order->add_order_note( 'MightyShield: ' . (
            $applied
                ? __( 'Held for review. The card was authorized but not charged. Approving captures the payment; refusing voids it with nothing to refund.', 'mighty-shield' )
                : __( 'Held for review. This payment method cannot authorize without charging, so it was handled as a hold before payment instead.', 'mighty-shield' )
        ) . ( $reason !== '' ? ' ' . $reason : '' ) );
        $order->save();

        delete_transient( 'mshield_ai_pending_count' );

        db::log_event(
            ip_utils::get_client_ip(),
            'risk_engine',
            'flagged',
            'Order authorized and held for review: ' . $reason,
            '',
            $order->get_id(),
            db::log_trust( $order )
        );

        return $applied;

    }

    /**
     * Take the payment in full, then hold the order before fulfilment.
     *
     * The status change has to wait for woocommerce_payment_complete — setting
     * On-hold any earlier stops the payment happening at all, for the same
     * reason as hold_authorized(). So this registers the hold and lets the
     * charge run first.
     *
     * @since   1.9.1
     *
     * @param   \WC_Order   $order
     * @param   string      $reason
     * @return  bool
     */
    public static function hold_paid( $order, $reason = '' ) {

        if( ! is_a( $order, 'WC_Order' ) ) return false;

        $order->update_meta_data( '_mshield_hold', 'paid' );
        $order->update_meta_data( '_mshield_flagged', 'risk_hold' );
        $order->add_order_note( 'MightyShield: ' . __( 'Held for review after payment. The money has been taken but the order will not be fulfilled until you release it.', 'mighty-shield' ) . ( $reason !== '' ? ' ' . $reason : '' ) );
        $order->save();

        // No add_action here. It used to register hold_after_payment() for
        // this request only, which worked when the gateway confirmed payment
        // inside the checkout request and silently did nothing when it did
        // not: a Stripe webhook, a 3-D Secure return, a PayPal IPN all arrive
        // in a later request where nothing was listening, so the order went to
        // Processing and shipped with "held for review" written on it. The
        // hook is registered at load, for every request, and reads the meta
        // set above.
        //
        // Unless the payment has ALREADY been confirmed. The card verdict
        // arrives from the processor after payment_complete() has fired the
        // only hooks that hold, so waiting for a transition that has passed
        // left the order in Processing with a note saying it was held. Hold
        // it now; the function guards on status and on a reviewer's decision.
        if( $order->is_paid() || $order->get_date_paid() ) {
            self::hold_after_payment( $order->get_id() );
        }

        db::log_event(
            ip_utils::get_client_ip(),
            'risk_engine',
            'flagged',
            'Order held for review after payment: ' . $reason,
            '',
            $order->get_id(),
            db::log_trust( $order )
        );

        return true;

    }

    /**
     * Set while a reviewer's decision is being carried out.
     *
     * @since   3.0.0
     */
    private static $deciding = false;

    /**
     * Bracket a reviewer's decision so the hold hook stands aside for it.
     *
     * Used by the order panel around Approve and Block. Both of those move
     * money and then move the status, and the hold hook runs at priority 999
     * inside those very transitions.
     *
     * @since   3.0.0
     *
     * @param   bool    $deciding
     */
    public static function deciding( $deciding ) {

        self::$deciding = (bool) $deciding;

    }

    /**
     * Whether a reviewer's decision is being carried out right now.
     *
     * @since   3.2.0
     *
     * @return  bool
     */
    public static function is_deciding() {

        return self::$deciding;

    }

    /**
     * Whether this order is still waiting on a human.
     *
     * The routes that actually HOLD an order, which is a smaller set than the
     * four the Fraud Review queue is built from. An order held at
     * authorization used to escape the queue by being completed by hand; that
     * is what this closes.
     *
     * Deliberately not _mshield_flagged, and — after this bit them — not
     * _mshield_card_flagged either. Both are notes to a reviewer, not holds.
     * card_signals sets its mark whenever ANY card signal fires, including
     * card_country_mismatch at weight 15, which the catalogue's own comment
     * says "cannot reach anything by itself". Counting it here meant a
     * perfectly ordinary order shipping abroad on a domestic card was dragged
     * back to On hold every time the merchant marked it Completed, forever,
     * with no way out except the review panel. Nothing ever clears that mark.
     *
     * @since   3.0.0
     *
     * @param   \WC_Order   $order
     * @return  bool
     */
    private static function awaiting_review( $order ) {

        $hold = (string) $order->get_meta( '_mshield_hold' );

        // 'unavailable' means the hold could not be applied and the order was
        // handled another way; 'released' means a reviewer let it go.
        if( $hold === 'paid' || $hold === 'authorized' ) return true;

        return (string) $order->get_meta( '_mshield_detained' ) === 'yes';

    }

    /**
     * Whether MightyShield is holding this order and nobody has decided yet.
     *
     * The same three questions hold_after_payment() asks before it re-holds.
     *
     * @since   3.2.0
     *
     * @param   \WC_Order   $order
     * @return  bool
     */
    public static function is_held( $order ) {

        if( hold::is_held( $order ) ) return true;

        if( (string) $order->get_meta( '_mshield_review' ) !== '' ) return false;
        if( (string) $order->get_meta( '_mshield_ai_decision' ) !== '' ) return false;

        return self::awaiting_review( $order );

    }

    /**
     * Put an order that is still waiting on a reviewer back On hold.
     *
     * Hooked on payment_complete and on the Processing and Completed
     * transitions. It used to cover only orders held after payment, so an
     * order held at authorization -- or detained before payment, or flagged
     * by the card checks -- could be moved to Completed by hand and would
     * leave the queue silently, with the authorization neither captured nor
     * voided: money reserved on the customer's card, the order marked
     * shipped, and nothing anywhere recording that a reviewer had looked.
     *
     * @since   1.9.1
     *
     * @param   int     $order_id
     */
    public static function hold_after_payment( $order_id, $unused = null, $transition = null ) {

        // A reviewer is carrying out their decision right now. Approve
        // captures the authorization first, and most gateways fire
        // payment_complete from inside that capture -- before the panel has
        // had any chance to record the verdict. Without this the hold would
        // see an order still marked held with nothing decided on it yet and
        // drag the approval straight back to On hold, in the same request
        // that told the merchant it was done.
        if( self::$deciding ) return;

        $order = wc_get_order( $order_id );
        if( ! $order ) return;

        // A reviewer has already decided. The panel's Approve moves the order
        // to Processing and this hook fires inside that very transition; until
        // it checked, the approval was reverted to On hold on the spot, the
        // panel said "approved", the queue dropped the order, and nothing
        // could ever ship it.
        if( (string) $order->get_meta( '_mshield_review' ) !== '' ) return;

        // Its predecessor, honoured for orders decided before 2.0 upgraded.
        if( (string) $order->get_meta( '_mshield_ai_decision' ) !== '' ) return;

        if( ! self::awaiting_review( $order ) ) return;

        if( $order->get_status() === 'on-hold' ) return;

        // A status changed by hand is re-held too, and told why. For a
        // moment this branch released the hold instead, reasoning that a
        // person had looked at the order -- but WooCommerce marks a bulk
        // edit, a REST update and a bookkeeper confirming a bank transfer as
        // manual as well, and none of those is a review. The safe direction
        // is to keep holding and point at the panel, where Approve releases
        // the hold in one click and records the decision.
        $manual = is_array( $transition ) && ! empty( $transition['manual'] );

        // The authorized case gets its own sentence: the money is reserved and
        // not taken, so completing the order by hand does not charge anybody.
        // A merchant who is not told that will ship against a capture that
        // never happened.
        $held_at_auth = (string) $order->get_meta( '_mshield_hold' ) === 'authorized';

        $order->update_status( 'on-hold', $manual
            ? ( $held_at_auth
                ? __( 'MightyShield: held for review. The card was authorized but never charged, so this order has not been paid for; approve it from the MightyShield panel on this order, or from the Fraud Review queue, to capture the payment and release it.', 'mighty-shield' )
                : __( 'MightyShield: held for review. This order has not been reviewed; approve it from the MightyShield panel on this order, or from the Fraud Review queue, to release it.', 'mighty-shield' ) )
            : __( 'MightyShield: held for review.', 'mighty-shield' )
        );

        delete_transient( 'mshield_ai_pending_count' );

    }

    /**
     * Refuse to move a held order on through the WooCommerce API.
     *
     * The WooCommerce app, shipping software and automations all change orders
     * this way. hold_after_payment() would put the order back, but only after
     * the gateway had captured the card, WooCommerce had set a paid date and
     * the customer had been told their order was on its way. Refused here,
     * nothing has been saved, and the message says where to decide.
     *
     * Anything else about the order can still be edited, and it can still be
     * cancelled or refunded.
     *
     * @since   3.2.0
     *
     * @param   \WC_Order|\WP_Error     $order      With the request's changes on it, unsaved.
     * @param   \WP_REST_Request        $request
     * @param   bool                    $creating
     * @return  \WC_Order|\WP_Error
     */
    public static function refuse_held_update( $order, $request, $creating = false ) {

        if( $creating || ! $order instanceof \WC_Order ) return $order;

        // Read again: $order already carries what this request sends, so asking
        // it would let the request clear its own hold.
        $stored = wc_get_order( $order->get_id() );

        if( ! $stored instanceof \WC_Order || ! self::is_held( $stored ) ) return $order;

        $to = (string) $request['status'];

        $moves_on = hold::is_held( $stored )
            ? $to !== '' && $to !== hold::STATUS && ! hold::may_leave( $to )
            : \in_array( $to, [ 'processing', 'completed' ], true );

        if( ! $moves_on && true !== $request['set_paid'] ) return $order;

        return new \WP_Error(
            'mshield_order_held',
            sprintf(
                /* translators: 1: order number, 2: link to the review page. */
                __( 'Order #%1$s is held for review, so its status was not changed. Approve or deny it here first: %2$s', 'mighty-shield' ),
                $stored->get_order_number(),
                \MightyShield\Admin\fraud_review::order_url( $stored )
            ),
            [ 'status' => 409 ]
        );

    }

    /**
     * Whether anything tripped that is worth a human's time.
     *
     * The informational signals -- first_order at 5 -- exist so the rating can
     * tell "new" from "known good", not to summon a reviewer. A flag needs at
     * least one signal that actually cost trust: more than 5 points, which is
     * the ceiling the catalogue keeps its informational signals under.
     *
     * @since   3.0.0
     *
     * @return  bool
     */
    private static function signals_worth_a_look() {

        foreach( risk_context::signals() as $signal ) {
            if( (float) $signal['weight'] * (float) $signal['confidence'] > 5.0 ) return true;
        }

        return false;

    }

    /**
     * Keep a released order out of WooCommerce's unpaid-order sweep.
     *
     * A reviewer who approves a detained order sends the customer a link to
     * pay, and the order waits in Pending until they do. WooCommerce cancels
     * unpaid Pending orders after the stock-hold window -- an hour by default
     * -- which is shorter than it takes most people to read an email. A
     * released order gets a week.
     *
     * @since   3.0.0
     *
     * @param   bool        $cancel
     * @param   \WC_Order   $order
     * @return  bool
     */
    public static function keep_released_order( $cancel, $order ) {

        if( ! $cancel || ! is_a( $order, 'WC_Order' ) ) return $cancel;
        if( $order->get_meta( '_mshield_detained' ) !== 'released' ) return $cancel;

        $modified = $order->get_date_modified();
        if( ! $modified ) return $cancel;

        return ( time() - $modified->getTimestamp() ) > WEEK_IN_SECONDS;

    }

    /**
     * Run the action a risk level resolved to.
     *
     * Called only for orders that exist — rejection happens earlier, at
     * validation, where there is no order to act on. Returns the action that
     * actually ran, which is not always the one asked for: resolve() walks the
     * fallback chain when this order's gateway cannot do what was chosen.
     *
     * @since   1.9.1
     *
     * @param   \WC_Order   $order
     * @param   string      $action     Action key from the level.
     * @param   string      $reason
     * @return  string      The action that ran.
     */
    public static function dispatch( $order, $action, $reason = '' ) {

        // The enforcement boundary. Scoring has already happened and the row is
        // already written by the time anything gets here, so this is the single
        // place an allowlist can be honoured without also erasing the verdict.
        //
        // It is repeated here rather than left to the callers because the
        // post-payment path (card_signals) reaches dispatch() from a gateway
        // webhook, on a request the shopper is not making -- so it cannot rely
        // on the checkout-time check having run at all.
        //
        // Judged on the ORDER, not on whoever is making this request -- see
        // suppresses_action_for_order() for why the two differ and why it
        // matters here.
        if( exempt::suppresses_action_for_order( $order ) ) return actions::NONE;

        $action = actions::resolve( $action, $order );

        switch( $action ) {

            case actions::FLAG:

                // An order that tripped nothing is not worth a note.
                //
                // An unknown customer with a spotless order lands on exactly
                // 94.0 -- the ceiling that stops a first-timer being called
                // Trusted -- and 94 is inside Low, whose default action is to
                // flag. So every first order got "Flagged by the risk rating"
                // with no reasons under it, and a row in the review queue,
                // which is how the genuinely held orders get lost in it.
                //
                // Flagging still happens the moment anything at all trips.
                if( empty( risk_context::signals() ) ) break;

                // Nor is one that tripped only the near-weightless signals.
                // first_order is worth 5 and fires on every new customer; a
                // flag for it alone put every first order in the review queue,
                // where the genuinely held ones then got lost. A signal has to
                // have cost something for a human to be asked to look.
                if( ! self::signals_worth_a_look() ) break;

                self::flag( $order, 'risk_engine', $reason !== '' ? $reason : __( 'Flagged by the risk rating.', 'mighty-shield' ) );
                break;

            case actions::VERIFY_3DS:
                self::challenge( $order, $reason );
                break;

            case actions::HOLD_AUTHORIZED:
                // Already reserved and held: nothing further to arrange.
                if( $order->get_meta( '_mshield_hold' ) === 'authorized' ) break;
                if( self::hold_authorized( $order, $reason ) ) break;

                // The processor could not reserve without charging. The note
                // hold_authorized() just wrote says the order was held before
                // payment instead -- so hold it before payment instead. This
                // used to return here with the order charged in full and on
                // its way, and the note describing a hold that never happened.
                self::detain( $order, $reason );
                break;

            case actions::HOLD_PAID:
                self::hold_paid( $order, $reason );
                break;

            case actions::HOLD_UNPAID:
                // Terminates the request on classic checkout, so it must be
                // last and the caller must have finished persisting.
                self::detain( $order, $reason );
                break;

            case actions::REJECT:

                // Reject means "no order", and by the time dispatch runs there
                // is one. Every path that can resolve to reject asks
                // response::refuses() first, at validation, and turns the
                // checkout away there -- so arriving here means the order was
                // created anyway: enforcement was off when validation ran and
                // on by the time this did, or a third party created the order
                // outside the checkout flow.
                //
                // Holding is the only honest answer. Letting it through ignores
                // the merchant's most severe setting; cancelling it here would
                // leave a customer who may already have been charged with a
                // dead order and no explanation. Held, the money is untouched
                // and a human decides.
                $order->add_order_note( 'MightyShield: ' . __( 'This order was set to be refused before it was created, but it already existed by the time the decision ran. It has been held for review instead, and nothing has been charged.', 'mighty-shield' ) );

                self::detain( $order, $reason );
                break;

            case actions::NONE:
            default:
                break;

        }

        return $action;

    }

}
