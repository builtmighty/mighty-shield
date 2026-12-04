<?php
/**
 * Customer standing.
 *
 * What a reviewer can do about a customer, as opposed to an order: clear the
 * refusals held against them, vouch for them with a pass, and see in one place
 * why they cannot check out.
 *
 * It exists because the answer to "this customer is real, let them in" was
 * spread across five stores of state, and Mark as Clean reached exactly one of
 * them. A customer refused a dozen times carried those refusals on their
 * email, phone and address; the declines on an order a reviewer had released
 * sat in a rate-limit counter and read back as card testing; Block in review
 * had put their home address on the permanent blocklist; and none of it was
 * linked to the order the reviewer was looking at, because a refusal happens
 * before an order exists. The reviewer clicked Clean, was told every penalty
 * had been taken back, and the customer was refused again.
 *
 * Every one of those is cleared here, together, and only the ones that are the
 * plugin's own arithmetic. A reviewer's Fraud verdict on another order and a
 * chargeback are findings, not arithmetic: they are reported with the order
 * they came from, and taken back where they were made.
 *
 * @package MightyShield
 * @since   3.1.0
 */
namespace MightyShield\Includes;

defined( 'ABSPATH' ) || exit;

use MightyShield\Firewall\ip_blocklist;

class customer_standing {

    /**
     * How long Mark as Clean vouches for a customer, in days.
     *
     * Long enough to cover a customer's next order or two; short enough that
     * a pass granted on a judgement call does not outlive the judgement.
     * Filterable as mshield_clean_pass_days.
     *
     * @since   3.1.0
     */
    const CLEAN_PASS_DAYS = 90;

    /**
     * Lengths a reviewer can choose on the Customers screen, in days.
     *
     * @since   3.1.0
     */
    const PASS_CHOICES = [ 7, 30, 90, 180, 365 ];

    /**
     * The blocklist reason order_panel::block() writes.
     *
     * Matched exactly, so clearing a customer only ever removes an entry that
     * Block in review created for one of their orders -- never one the
     * merchant typed in themselves.
     *
     * @since   3.1.0
     */
    const REVIEW_BLOCK_REASON = 'Blocked in MightyShield order review';

    /**
     * Days Mark as Clean vouches for a customer.
     *
     * @since   3.1.0
     *
     * @return  int
     */
    public static function clean_pass_days() {

        return max( 1, (int) apply_filters( 'mshield_clean_pass_days', self::CLEAN_PASS_DAYS ) );

    }

    /**
     * The identity sets that belong to an order's customer.
     *
     * The order's own, and -- when the order belongs to an account whose email
     * is not the billing email -- the account's email as well. A customer who
     * checks out signed in as themselves but types a work address on the form
     * is one customer with two mailboxes.
     *
     * @since   3.1.0
     *
     * @param   \WC_Order   $order
     * @return  array[]     List of type => normalized value sets.
     */
    public static function sets_for_order( $order ) {

        $sets = [];

        $own = entities::for_order( $order );
        if( ! empty( $own ) ) $sets[] = $own;

        $account = entities::proven_email( $order );

        if( $account !== '' && $account !== ( $own['email'] ?? '' ) ) {
            $extra = self::set_for( $account, '' );
            if( ! empty( $extra ) ) $sets[] = $extra;
        }

        return $sets;

    }

    /**
     * The identity set for an email and a phone a reviewer typed.
     *
     * @since   3.1.0
     *
     * @param   string  $email
     * @param   string  $phone
     * @return  array   type => normalized value.
     */
    public static function set_for( $email, $phone ) {

        $set = [];

        foreach( [ 'email' => $email, 'email_root' => $email, 'phone' => $phone ] as $type => $raw ) {
            $value = entities::normalize( $type, (string) $raw );
            if( $value !== '' ) $set[ $type ] = $value;
        }

        return $set;

    }

    /**
     * Clear everything the plugin's own arithmetic holds against an order's
     * customer.
     *
     * @since   3.1.0
     *
     * @param   \WC_Order   $order
     * @return  array   [ identities, unblocked ] -- what was actually cleared.
     */
    public static function clear_order( $order ) {

        $sets = self::sets_for_order( $order );

        $cleared = 0;
        foreach( $sets as $set ) $cleared += entities::forgive( $set );

        $ips = array_filter( [ ip_utils::order_ip( $order ) ] );

        self::clear_counters( $sets, $ips );

        // The blocklist entries this customer's orders put there in review.
        // This order and anything else of theirs, since Block in review on an
        // earlier attempt is the usual way a real customer ends up there.
        $unblocked = self::unblock_review_entries( array_merge( [ (int) $order->get_id() ], self::order_ids_for_sets( $sets ) ) );

        return [ 'identities' => $cleared, 'unblocked' => $unblocked ];

    }

    /**
     * The same, for a customer the reviewer looked up rather than an order.
     *
     * @since   3.1.0
     *
     * @param   string  $email
     * @param   string  $phone
     * @return  array   [ identities, unblocked ]
     */
    public static function clear_identity( $email, $phone ) {

        $set = self::set_for( $email, $phone );
        if( empty( $set ) ) return [ 'identities' => 0, 'unblocked' => [] ];

        $cleared = entities::forgive( $set );

        $order_ids = self::order_ids_for_sets( [ $set ] );

        // The addresses their orders came from, for the decline counters and
        // the temporary blocks. Not the /24: see entities::FORGIVE_TYPES.
        $ips = [];
        foreach( $order_ids as $id ) {
            $o = wc_get_order( $id );
            if( $o ) $ips[] = ip_utils::order_ip( $o );
        }

        self::clear_counters( [ $set ], array_filter( $ips ) );

        return [ 'identities' => $cleared, 'unblocked' => self::unblock_review_entries( $order_ids ) ];

    }

    /**
     * Vouch for an order's customer until a given time.
     *
     * @since   3.1.0
     *
     * @param   \WC_Order   $order
     * @param   int|null    $days   Length of the pass; Mark as Clean's when null.
     * @return  int     Unix time the pass ends, 0 when nothing could carry one.
     */
    public static function trust_order( $order, $days = null ) {

        $until = time() + DAY_IN_SECONDS * ( $days === null ? self::clean_pass_days() : max( 1, (int) $days ) );

        $granted = 0;
        foreach( self::sets_for_order( $order ) as $set ) {
            $granted += entities::grant_pass( $set, $until, get_current_user_id() );
        }

        return $granted > 0 ? $until : 0;

    }

    /**
     * Vouch for a customer the reviewer looked up.
     *
     * @since   3.1.0
     *
     * @param   string  $email
     * @param   string  $phone
     * @param   int     $days
     * @return  int     Unix time the pass ends, 0 when nothing could carry one.
     */
    public static function trust_identity( $email, $phone, $days ) {

        $until = time() + DAY_IN_SECONDS * max( 1, (int) $days );

        return entities::grant_pass( self::set_for( $email, $phone ), $until, get_current_user_id() ) > 0 ? $until : 0;

    }

    /**
     * End any pass on an order's customer.
     *
     * Called when a reviewer marks one of their orders as fraud: the pass was
     * a judgement about this customer and the judgement has changed.
     *
     * @since   3.1.0
     *
     * @param   \WC_Order   $order
     * @return  int     Passes ended.
     */
    public static function revoke_order( $order ) {

        $ended = 0;
        foreach( self::sets_for_order( $order ) as $set ) $ended += entities::revoke_pass( $set );

        return $ended;

    }

    /**
     * End any pass on a customer the reviewer looked up.
     *
     * @since   3.1.0
     *
     * @param   string  $email
     * @param   string  $phone
     * @return  int
     */
    public static function revoke_identity( $email, $phone ) {

        return entities::revoke_pass( self::set_for( $email, $phone ) );

    }

    /**
     * Everything the Customers screen shows about one customer.
     *
     * Read-only. Identities are hashed, so this can only find a customer by
     * the email or phone the reviewer types -- there is no list to browse,
     * which is the point of hashing them.
     *
     * @since   3.1.0
     *
     * @param   string  $email
     * @param   string  $phone
     * @return  array
     */
    public static function lookup( $email, $phone ) {

        $set  = self::set_for( $email, $phone );
        $rows = empty( $set ) ? [] : entities::get_many( $set );

        $order_ids = self::order_ids_for_sets( [ $set ], 25 );
        $orders    = array_values( array_filter( array_map( 'wc_get_order', $order_ids ) ) );

        $events = self::events_for( (string) ( $set['email'] ?? '' ) );

        // Every address this customer has been seen on: their orders and
        // their logged attempts.
        $ips = [];
        foreach( $orders as $o ) $ips[] = ip_utils::order_ip( $o );
        foreach( $events as $e ) $ips[] = (string) $e->ip;
        $ips = array_values( array_unique( array_filter( $ips ) ) );

        $blocks = self::blocklist_entries_for( $order_ids, $ips );

        $temp = [];
        foreach( $ips as $ip ) {
            if( class_exists( '\MightyShield\Protection\rate_limiter' ) && \MightyShield\Protection\rate_limiter::is_temp_blocked( $ip ) ) $temp[] = $ip;
        }

        $declines = isset( $set['email_root'] )
            ? db::check_rate_limit( md5( $set['email_root'] . '|declines' ), 'declines' )
            : 0;

        $data = [
            'set'      => $set,
            'rows'     => $rows,
            'orders'   => $orders,
            'events'   => $events,
            'blocks'   => $blocks,
            'temp'     => $temp,
            'declines' => $declines,
            'pass'     => entities::active_pass( $set ),
            'account'  => isset( $set['email'] ) ? get_user_by( 'email', $set['email'] ) : false,
        ];

        $data['findings'] = self::findings( $data );

        return $data;

    }

    /**
     * Why this customer is or is not getting through, in plain words.
     *
     * Each finding is what one stored fact will do at the customer's next
     * checkout, and what the reviewer can do about it. Ordered worst first.
     * It describes MightyShield's memory of the customer, not a whole score:
     * the next checkout also carries whatever that checkout itself looks like.
     *
     * @since   3.1.0
     *
     * @param   array   $data   From lookup().
     * @return  array[]         [ tone, title, detail, cost ] -- tone is
     *                          danger, warn or ok.
     */
    private static function findings( $data ) {

        $out  = [];
        $rows = $data['rows'];

        // One finding per kind of mark, from the most specific identity that
        // carries it. The email and its root are one mailbox to a customer.
        $precise = $rows['email'] ?? ( $rows['email_root'] ?? null );
        $denied  = [];

        foreach( $data['orders'] as $o ) {
            if( (string) $o->get_meta( '_mshield_outcome' ) === 'denied' ) $denied[] = $o;
        }

        $chargebacks = 0;
        foreach( [ 'email', 'email_root' ] as $t ) {
            if( isset( $rows[ $t ] ) ) $chargebacks = max( $chargebacks, (int) $rows[ $t ]['chargeback_count'] );
        }

        if( $chargebacks > 0 ) {
            $out[] = [
                'danger',
                __( 'A chargeback is on record', 'mighty-shield' ),
                __( 'The bank took a payment back. That bans the customer outright, and neither clearing their history nor a trusted-customer pass overrides it. It is taken back only if the dispute is reversed.', 'mighty-shield' ),
                __( 'Banned', 'mighty-shield' ),
            ];
        }

        if( ! empty( $denied ) ) {
            $out[] = [
                'danger',
                __( 'Marked as fraud in review', 'mighty-shield' ),
                sprintf(
                    /* translators: %s: order numbers, e.g. "#95932, #95933". */
                    __( 'A reviewer marked %s as fraud. If that was wrong, open the order and switch the verdict to Clean: that takes the denial back exactly and makes this customer trusted.', 'mighty-shield' ),
                    implode( ', ', array_map( static function( $o ) { return '#' . $o->get_order_number(); }, $denied ) )
                ),
                '−' . self::weight( 'entity_denied' ),
            ];
        } elseif( $precise && (int) $precise['denied_count'] > 0 ) {
            $out[] = [
                'danger',
                __( 'Marked as fraud in review', 'mighty-shield' ),
                __( 'A reviewer marked one of this customer\'s orders as fraud. Switch that order\'s verdict to Clean to take it back.', 'mighty-shield' ),
                '−' . self::weight( 'entity_denied' ),
            ];
        }

        if( $precise ) {

            $penalty = entities::refusal_penalty( $precise );

            if( $penalty > 0 && entities::effective_reputation( $precise ) <= entities::BAD_REPUTATION ) {

                $clears = entities::refusal_clears_at( $precise );

                $out[] = [
                    'danger',
                    __( 'Refused checkouts have given this email a poor history', 'mighty-shield' ),
                    sprintf(
                        /* translators: 1: number of refusals, 2: date of the last one, 3: what happens next. */
                        __( '%1$d refused checkouts counted against it, the last on %2$s. Every checkout from this email is charged for them, which is usually enough to be refused again. %3$s', 'mighty-shield' ),
                        (int) $precise['refused_count'],
                        self::date( (string) $precise['refused_at'] ),
                        $clears
                            ? sprintf(
                                /* translators: %s: date. */
                                __( 'Left alone it fades below the line around %s. Clear refused checkouts to let them back in now.', 'mighty-shield' ),
                                wp_date( get_option( 'date_format' ), $clears )
                            )
                            : __( 'Clear refused checkouts to let them back in now.', 'mighty-shield' )
                    ),
                    '−' . self::weight( 'entity_linked_bad' ),
                ];

            } elseif( $penalty > 0 ) {

                $out[] = [
                    'warn',
                    __( 'Some refused checkouts are still on record', 'mighty-shield' ),
                    sprintf(
                        /* translators: %d: number of refusals. */
                        __( '%d refused checkouts counted against this email. Not enough to hold it back on its own, and fading every week.', 'mighty-shield' ),
                        (int) $precise['refused_count']
                    ),
                    '',
                ];

            }

        }

        // The shared identities: a phone, an address, a device. Strangers can
        // share these, so they only ever cost half.
        foreach( [ 'phone', 'address', 'device' ] as $t ) {
            if( ! isset( $rows[ $t ] ) ) continue;
            if( entities::effective_reputation( $rows[ $t ] ) > entities::BAD_REPUTATION ) continue;
            $out[] = [
                'warn',
                /* translators: %s: identity, e.g. "phone number". */
                sprintf( __( 'The %s is linked to refused or refunded orders', 'mighty-shield' ), entities::type_label( $t ) ),
                __( 'Shared identities only count for half, because other people can share them. Clearing refused checkouts covers this too.', 'mighty-shield' ),
                '−' . self::weight( 'entity_linked_bad', 0.5 ),
            ];
            break;
        }

        foreach( $data['blocks'] as $entry ) {
            $from_review = $entry['reason'] === self::REVIEW_BLOCK_REASON;
            $out[] = [
                'danger',
                /* translators: %s: IP address or other blocked value. */
                sprintf( __( '%s is on the blocklist', 'mighty-shield' ), $entry['value'] ),
                $from_review
                    ? sprintf(
                        /* translators: %s: the entry's label, e.g. "Order #95932". */
                        __( 'Added when %s was blocked in review. Checkouts from here are refused before they are scored. Clearing refused checkouts removes it.', 'mighty-shield' ),
                        $entry['label']
                    )
                    : __( 'Added by hand on the Access tab. Checkouts from here are refused before they are scored. Clearing this customer leaves it alone; remove it on the Access tab if it should go.', 'mighty-shield' ),
                __( 'Banned', 'mighty-shield' ),
            ];
        }

        foreach( $data['temp'] as $ip ) {
            $out[] = [
                'warn',
                /* translators: %s: IP address. */
                sprintf( __( '%s is temporarily blocked', 'mighty-shield' ), $ip ),
                __( 'A short block from repeated declines or a very fast checkout. It lifts on its own; clearing refused checkouts lifts it now.', 'mighty-shield' ),
                '−' . self::weight( 'ip_temp_blocked' ),
            ];
        }

        if( (int) $data['declines'] >= 3 ) {
            $out[] = [
                'warn',
                sprintf(
                    /* translators: %d: number of declines. */
                    __( '%d payment declines from this mailbox in the last hour', 'mighty-shield' ),
                    (int) $data['declines']
                ),
                __( 'Read as card testing at the next checkout. Clearing refused checkouts resets it.', 'mighty-shield' ),
                '−' . self::weight( 'recent_declines' ),
            ];
        }

        if( $data['pass'] ) {
            $out[] = [
                'ok',
                sprintf(
                    /* translators: %s: date. */
                    __( 'Trusted customer until %s', 'mighty-shield' ),
                    wp_date( get_option( 'date_format' ), (int) $data['pass']['until'] )
                ),
                $data['account']
                    ? __( 'A checkout that would have been refused is held for review instead, before any payment is taken. Signed in to their account, they also get the returning-customer credit.', 'mighty-shield' )
                    : __( 'A checkout that would have been refused is held for review instead, before any payment is taken. They check out as a guest, so the pass never approves an order by itself.', 'mighty-shield' ),
                '',
            ];
        }

        if( empty( $out ) ) {
            $out[] = [
                'ok',
                __( 'Nothing MightyShield remembers is holding this customer back', 'mighty-shield' ),
                __( 'If they are still being stopped, it is something about the checkout itself. Their recent attempts are listed below with the reasons.', 'mighty-shield' ),
                '',
            ];
        }

        // Worst first. Stable within a tone, so related findings stay together.
        $rank = [ 'danger' => 0, 'warn' => 1, 'ok' => 2 ];
        $i    = 0;
        $keyed = [];
        foreach( $out as $f ) $keyed[] = [ $rank[ $f[0] ], $i++, $f ];
        sort( $keyed );

        return array_map( static function( $k ) { return $k[2]; }, $keyed );

    }

    /**
     * Forget the counters an order's customer tripped.
     *
     * The mailbox decline counter, and per address the decline counter and
     * the temporary block. Each is short-lived anyway; clearing them is what
     * lets a reviewer tell a customer "try again now" and mean it.
     *
     * @since   3.1.0
     *
     * @param   array[]     $sets
     * @param   string[]    $ips
     */
    private static function clear_counters( $sets, $ips ) {

        foreach( $sets as $set ) {
            if( isset( $set['email_root'] ) ) db::clear_rate_limit( md5( $set['email_root'] . '|declines' ), 'declines' );
        }

        foreach( array_unique( $ips ) as $ip ) {
            $key = ip_utils::rate_key( $ip );
            db::clear_rate_limit( md5( $key . '|declines' ), 'declines' );
            delete_transient( 'mshield_tempblock_' . md5( $key ) );
        }

    }

    /**
     * Remove the blocklist entries Block in review made for these orders.
     *
     * Only entries this plugin wrote, matched on both the label and the
     * reason it writes. An entry the merchant added by hand is a decision the
     * merchant made, and stays.
     *
     * @since   3.1.0
     *
     * @param   int[]   $order_ids
     * @return  string[]    Values removed.
     */
    private static function unblock_review_entries( $order_ids ) {

        if( ! class_exists( '\MightyShield\Firewall\ip_blocklist' ) ) return [];

        $labels  = self::order_labels( $order_ids );
        $removed = [];

        foreach( ip_blocklist::get_blocklist() as $raw ) {

            $entry = ip_blocklist::normalize_entry( $raw );

            if( $entry['reason'] !== self::REVIEW_BLOCK_REASON ) continue;
            if( ! isset( $labels[ $entry['label'] ] ) ) continue;

            ip_blocklist::remove_entry( $entry['type'], $entry['value'] );
            $removed[] = $entry['value'];

        }

        return $removed;

    }

    /**
     * Blocklist entries that stand between this customer and the checkout.
     *
     * Entries created in review for one of their orders, and any entry for an
     * address they have been seen on, whoever added it.
     *
     * @since   3.1.0
     *
     * @param   int[]       $order_ids
     * @param   string[]    $ips
     * @return  array[]     Normalised entries.
     */
    private static function blocklist_entries_for( $order_ids, $ips ) {

        if( ! class_exists( '\MightyShield\Firewall\ip_blocklist' ) ) return [];

        $labels = self::order_labels( $order_ids );
        $found  = [];

        foreach( ip_blocklist::get_blocklist() as $raw ) {

            $entry = ip_blocklist::normalize_entry( $raw );

            $ours = $entry['reason'] === self::REVIEW_BLOCK_REASON && isset( $labels[ $entry['label'] ] );
            $here = $entry['type'] === 'ip' && \in_array( $entry['value'], $ips, true );

            if( $ours || $here ) $found[] = $entry;

        }

        return $found;

    }

    /**
     * The blocklist labels order_panel::block() writes, for a set of orders.
     *
     * @since   3.1.0
     *
     * @param   int[]   $order_ids
     * @return  array   label => true
     */
    private static function order_labels( $order_ids ) {

        $labels = [];
        foreach( array_unique( array_map( 'intval', $order_ids ) ) as $id ) {
            if( $id > 0 ) $labels[ sprintf( 'Order #%d', $id ) ] = true;
        }

        return $labels;

    }

    /**
     * Orders linked to any identity in these sets, newest first.
     *
     * Through the precise identities and the phone only. An address or a
     * network links strangers, and their orders are not this customer's.
     *
     * @since   3.1.0
     *
     * @param   array[]     $sets
     * @param   int         $limit
     * @return  int[]
     */
    private static function order_ids_for_sets( $sets, $limit = 50 ) {

        global $wpdb;

        $hashes = [];

        foreach( $sets as $set ) {
            foreach( [ 'email', 'email_root', 'phone', 'card_fp' ] as $type ) {
                if( empty( $set[ $type ] ) ) continue;
                $hashes[] = [ $type, entities::hash( $type, $set[ $type ] ) ];
            }
        }

        if( empty( $hashes ) ) return [];

        $where  = [];
        $values = [];

        foreach( $hashes as [ $type, $hash ] ) {
            $where[]  = '( e.entity_type = %s AND e.entity_hash = %s )';
            $values[] = $type;
            $values[] = $hash;
        }

        $values[] = (int) $limit;

        // phpcs:ignore WordPress.DB.DirectDatabaseQuery.DirectQuery,WordPress.DB.DirectDatabaseQuery.NoCaching -- plugin-owned tables
        $ids = $wpdb->get_col( $wpdb->prepare(
            // phpcs:ignore WordPress.DB.PreparedSQL.InterpolatedNotPrepared,WordPress.DB.PreparedSQLPlaceholders.UnfinishedPrepare -- table names from $wpdb->prefix and a list of literal placeholder groups; every value is bound
            "SELECT DISTINCT l.order_id
               FROM {$wpdb->prefix}mshield_entity_links l
               INNER JOIN {$wpdb->prefix}mshield_entities e ON e.id = l.entity_id
              WHERE " . implode( ' OR ', $where ) . '
              ORDER BY l.order_id DESC
              LIMIT %d',
            $values
        ) );

        return array_map( 'intval', $ids );

    }

    /**
     * Logged checkout attempts carrying this email, newest first.
     *
     * The log records the billing email in each row's forensics, which is the
     * only trace a refused checkout leaves -- it never became an order. As
     * far back as the log is kept.
     *
     * @since   3.1.0
     *
     * @param   string  $email  Normalized email.
     * @return  object[]
     */
    private static function events_for( $email ) {

        global $wpdb;

        if( $email === '' ) return [];

        // Quoted as the forensics JSON writes it, so "jo@x.com" does not also
        // match "banjo@x.com". The column's collation is case-insensitive,
        // which is right: the log keeps the email as it was typed.
        $needle = '%' . $wpdb->esc_like( '"email":"' . $email . '"' ) . '%';

        // phpcs:ignore WordPress.DB.DirectDatabaseQuery.DirectQuery,WordPress.DB.DirectDatabaseQuery.NoCaching -- plugin-owned table
        return (array) $wpdb->get_results( $wpdb->prepare(
            "SELECT id, ip, endpoint, action, reason, order_id, trust, created_at
               FROM {$wpdb->prefix}mshield_log
              WHERE request_data LIKE %s
              ORDER BY id DESC
              LIMIT 30",
            $needle
        ) );

    }

    /**
     * A signal's configured cost, formatted for a finding.
     *
     * @since   3.1.0
     *
     * @param   string  $key
     * @param   float   $confidence The share of the weight that applies.
     * @return  string
     */
    private static function weight( $key, $confidence = 1.0 ) {

        $w = class_exists( '\MightyShield\Includes\signals' ) ? signals::weight( $key ) * (float) $confidence : 0;

        return rtrim( rtrim( number_format( (float) $w, 1, '.', '' ), '0' ), '.' );

    }

    /**
     * A stored UTC datetime in the site's date format.
     *
     * @since   3.1.0
     *
     * @param   string  $utc
     * @return  string
     */
    private static function date( $utc ) {

        $ts = $utc !== '' ? (int) strtotime( $utc . ' UTC' ) : 0;

        return $ts > 0 ? wp_date( get_option( 'date_format' ), $ts ) : '—';

    }

}
