<?php
/**
 * Entity memory.
 *
 * The persistent identity graph. Every order is decomposed into the identities
 * behind it — email, phone, address, device, IP block, and later the card — and
 * each is tracked across orders with its own history.
 *
 * This is what catches the patient attacker. Velocity checks built on
 * transients forget everything within the hour, so a fraudster only has to wait.
 * An identity that caused a chargeback in March is still remembered in August.
 *
 * It also catches the one who rotates: fraudsters change attributes between
 * attempts, but never all of them at once, because every rotation costs money
 * or time. Linking orders through shared identities surfaces the overlap.
 *
 * Values are never stored in the clear. Everything is HMAC-hashed with a
 * per-site salt, so the tables carry no readable PII and cannot be correlated
 * across sites — see hash() for why the scope argument matters.
 *
 * @package MightyShield
 * @since   1.9.0
 */
namespace MightyShield\Includes;

defined( 'ABSPATH' ) || exit;

class entities {

    /**
     * Entity types.
     *
     * @since   1.9.0
     */
    const TYPES = [
        'email'      => 'Email address',
        'email_root' => 'Email root (aliases collapsed)',
        'phone'      => 'Phone number',
        'address'    => 'Shipping address',
        'device'     => 'Device signature',
        'ip_block'   => 'IP network',
        'card_fp'    => 'Card fingerprint',
        'bin'        => 'Card BIN',
    ];

    /**
     * Domains that treat dots as insignificant and "+" as a tag separator.
     *
     * @since   1.9.0
     */
    const DOT_INSENSITIVE = [ 'gmail.com', 'googlemail.com' ];

    /**
     * Domains that are aliases of another domain.
     *
     * @since   1.9.0
     */
    const DOMAIN_ALIASES = [
        'googlemail.com' => 'gmail.com',
        'hotmail.co.uk'  => 'hotmail.com',
        'live.co.uk'     => 'live.com',
    ];

    /**
     * Reputation penalty applied per recorded outcome.
     *
     * A chargeback is worth far more than a denial, which is worth far more
     * than a refund — refunds are a normal part of retail and only matter in
     * volume.
     *
     * @since   1.9.0
     */
    const OUTCOME_WEIGHTS = [
        'approved'   => 1.0,
        'refunded'   => -2.0,
        'refused'    => -10.0,
        'denied'     => -25.0,
        'chargeback' => -100.0,
    ];

    /**
     * Reputation cannot run away in either direction.
     *
     * It was unbounded, and both ends were a problem. Three chargebacks on one
     * email reached -300, which is 200 points of penalty nothing can ever read,
     * and it made a later reversal arithmetically meaningless. At the other end
     * a customer with thirteen ordinary retail refunds over five years crossed
     * BAD_REPUTATION and started tripping entity_linked_bad on every order,
     * permanently, with nothing wrong with them.
     *
     * The floor is four times the worst single event and the ceiling is well
     * clear of GOOD_REPUTATION, so nothing here changes what a first, second or
     * third bad outcome means — only how far past the point of decision it can
     * accumulate.
     *
     * @since   2.2.0
     */
    const REPUTATION_FLOOR   = -200.0;
    const REPUTATION_CEILING = 50.0;

    /**
     * Reputation at or below which an identity is treated as known-bad.
     *
     * @since   1.9.0
     */
    const BAD_REPUTATION = -25.0;

    /**
     * Reputation at or above which an identity is treated as known-good, given
     * enough orders to mean anything.
     *
     * @since   1.9.0
     */
    const GOOD_REPUTATION = 3.0;

    /**
     * Orders an identity needs before a positive reputation counts as trusted.
     *
     * One clean order is not a track record, and treating it as one would let
     * an attacker mint trust with a single small purchase. Three would too,
     * on a store that auto-completes paid downloads -- which is why the count
     * is paired with TRUST_MIN_AGE below.
     *
     * @since   1.9.0
     */
    const TRUST_MIN_ORDERS = 3;

    /**
     * How long an identity must have been known before it can be trusted.
     *
     * Fourteen days, in seconds. A count alone has no clock: three $2 e-books
     * on a stolen card auto-complete in five minutes and satisfied it, and the
     * $900 order that followed got forty points of trust the chargeback was
     * weeks away from taking back. A regular has been around for a while by
     * definition; a tester has not.
     *
     * @since   3.0.0
     */
    const TRUST_MIN_AGE = 1209600;

    /**
     * How long a refusal takes to lose half its weight, in seconds.
     *
     * A refusal is the plugin's own arithmetic, not anybody's finding, and it
     * used to be permanent: -10 written into reputation forever, with every
     * retry moving last_seen so the row was never pruned either. A customer
     * refused four times on one bad evening was "poor history" for good, and
     * "poor history" alone is enough to refuse the next attempt -- which
     * costs another -10. That loop is what this breaks.
     *
     * A week. Three refusals (30 points, just past BAD_REPUTATION) are under
     * the line within days; a sustained attack keeps adding faster than this
     * takes away, so it stays refused for as long as it keeps coming.
     * Filterable as mshield_refusal_half_life.
     *
     * @since   3.1.0
     */
    const REFUSAL_HALF_LIFE = 7 * DAY_IN_SECONDS;

    /**
     * Refusals of one identity inside this window count once.
     *
     * A real person refused at checkout tries again -- the message they are
     * shown tells them to -- and five attempts in ten minutes are one
     * customer having one bad experience, not five pieces of evidence. A
     * script trying fifty cards in an hour is still one, which costs nothing:
     * it is refused on the rest of its signals regardless, and the hour after
     * it counts again.
     *
     * @since   3.1.0
     */
    const REFUSAL_WINDOW = HOUR_IN_SECONDS;

    /**
     * The most refusal debt one identity can carry.
     *
     * The same bound as the reputation floor, for the same reason: past it,
     * nothing reads the difference, and a reviewer clearing it should not be
     * clearing a number that implies more than it means.
     *
     * @since   3.1.0
     */
    const REFUSAL_DEBT_CAP = 200.0;

    /**
     * Identities a trusted-customer pass is written to.
     *
     * The ones that name a person and that a shopper types. Never a network
     * or an address: a pass on a /24 or an apartment building would vouch for
     * strangers. The card is not here because it is not known before payment,
     * which is exactly when the pass has to be read.
     *
     * @since   3.1.0
     */
    const PASS_TYPES = [ 'email', 'email_root', 'phone' ];

    /**
     * Identities a reviewer's "clear history" is applied to.
     *
     * Everything that belongs to the customer rather than to their network.
     * The /24 is deliberately missing: one customer behind a carrier NAT or
     * iCloud Private Relay does not get to wipe the refusals of the bots that
     * share it.
     *
     * @since   3.1.0
     */
    const FORGIVE_TYPES = [ 'email', 'email_root', 'phone', 'address', 'device', 'card_fp' ];

    /**
     * Hash a value for storage.
     *
     * The salt is per-site by default, so two MightyShield installs produce
     * different hashes for the same email and the tables cannot be joined
     * across sites. The scope argument exists so a shared-salt variant can be
     * derived later without a schema migration — cross-store intelligence is
     * deliberately not built here, but the door is left open at no cost.
     *
     * @since   1.9.0
     *
     * @param   string  $type   Entity type.
     * @param   string  $value  Normalized value.
     * @param   string  $scope  'site' (default) or 'global'.
     * @return  string  64-character hex digest, or '' for an empty value.
     */
    public static function hash( $type, $value, $scope = 'site' ) {

        $value = (string) $value;
        if( $value === '' ) return '';

        return hash_hmac( 'sha256', $type . '|' . $value, self::salt( $scope ) );

    }

    /**
     * The hashing salt for a scope.
     *
     * @since   1.9.0
     *
     * @param   string  $scope  'site' or 'global'.
     * @return  string
     */
    private static function salt( $scope ) {

        if( $scope === 'global' ) {
            // Reserved. Until cross-store intelligence exists there is nothing
            // to share, so this falls back to the site salt rather than
            // inventing a fixed constant that would leak correlatable hashes.
            return (string) apply_filters( 'mshield_entity_global_salt', self::salt( 'site' ) );
        }

        $salt = get_option( 'mshield_entity_salt', '' );

        if( empty( $salt ) ) {

            // add_option(), which fails when the row already exists, so two
            // first checkouts landing together cannot each mint a salt with
            // the loser's hashes unfindable for good. The loser re-reads.
            $salt = wp_generate_password( 64, true, true );

            if( ! add_option( 'mshield_entity_salt', $salt, '', 'no' ) ) {
                $salt = (string) get_option( 'mshield_entity_salt', $salt );
            }

        }

        return $salt;

    }

    /**
     * Normalize a raw value for its entity type.
     *
     * @since   1.9.0
     *
     * @param   string  $type   Entity type.
     * @param   mixed   $value  Raw value.
     * @return  string  Normalized value, or '' when there is nothing usable.
     */
    public static function normalize( $type, $value ) {

        $value = trim( (string) $value );
        if( $value === '' ) return '';

        switch( $type ) {

            case 'email':
                return strtolower( $value );

            case 'email_root':
                return self::normalize_email_root( $value );

            case 'phone':
                return self::normalize_phone( $value );

            case 'address':
                return strtolower( $value );

            case 'ip_block':
                return self::normalize_ip_block( $value );

            case 'bin':
                $digits = preg_replace( '/\D/', '', $value );
                return strlen( $digits ) >= 6 ? substr( $digits, 0, 6 ) : '';

            case 'device':
            case 'card_fp':
            default:
                return $value;

        }

    }

    /**
     * Collapse an email to its deliverable root.
     *
     * "j.o.h.n+shopping@googlemail.com" and "john@gmail.com" reach the same
     * inbox, so treating them as different identities hands an attacker an
     * unlimited supply of "new" customers for free. This is the cheapest
     * evasion class to close in the whole system.
     *
     * @since   1.9.0
     *
     * @param   string  $email
     * @return  string
     */
    private static function normalize_email_root( $email ) {

        $email = strtolower( trim( $email ) );

        $at = strrpos( $email, '@' );
        if( $at === false ) return '';

        $local  = substr( $email, 0, $at );
        $domain = substr( $email, $at + 1 );

        if( $local === '' || $domain === '' ) return '';

        if( isset( self::DOMAIN_ALIASES[ $domain ] ) ) {
            $domain = self::DOMAIN_ALIASES[ $domain ];
        }

        // "+tag" suffixes are ignored by essentially every major provider.
        $plus = strpos( $local, '+' );
        if( $plus !== false ) {
            $local = substr( $local, 0, $plus );
        }

        if( in_array( $domain, self::DOT_INSENSITIVE, true ) ) {
            $local = str_replace( '.', '', $local );
        }

        if( $local === '' ) return '';

        return $local . '@' . $domain;

    }

    /**
     * Normalize a phone number to comparable digits.
     *
     * Not true E.164 — that needs a full country-prefix table this plugin has
     * no business carrying. This strips formatting and drops a NANP country
     * code so "+1 (555) 123-4567" and "5551234567" compare equal, which covers
     * the overwhelming majority of real traffic. Numbers too short to be a real
     * phone are discarded rather than compared.
     *
     * @since   1.9.0
     *
     * @param   string  $phone
     * @return  string
     */
    private static function normalize_phone( $phone ) {

        $digits = preg_replace( '/\D/', '', $phone );

        if( strlen( $digits ) === 11 && strpos( $digits, '1' ) === 0 ) {
            $digits = substr( $digits, 1 );
        }

        return strlen( $digits ) >= 7 ? $digits : '';

    }

    /**
     * Reduce an IP to its network block.
     *
     * /24 for IPv4 and /48 for IPv6. An attacker rotating within one subnet is
     * still one attacker, and IPv6 in particular hands out enormous ranges to a
     * single subscriber, so tracking individual addresses there is useless.
     *
     * @since   1.9.0
     *
     * @param   string  $ip
     * @return  string
     */
    private static function normalize_ip_block( $ip ) {

        // Already normalized. Idempotence matters more than it looks: every
        // other type round-trips, and an ip_block that silently returned ''
        // when handed its own output would make the identity disappear rather
        // than fail loudly — the worst failure mode for a fraud signal.
        if( preg_match( '#^[0-9a-f.:]+/(24|48)$#i', $ip ) ) return strtolower( $ip );

        if( filter_var( $ip, FILTER_VALIDATE_IP, FILTER_FLAG_IPV4 ) ) {
            $parts = explode( '.', $ip );
            return $parts[0] . '.' . $parts[1] . '.' . $parts[2] . '.0/24';
        }

        if( filter_var( $ip, FILTER_VALIDATE_IP, FILTER_FLAG_IPV6 ) ) {
            $expanded = self::expand_ipv6( $ip );
            if( $expanded === '' ) return '';
            return implode( ':', array_slice( explode( ':', $expanded ), 0, 3 ) ) . '::/48';
        }

        return '';

    }

    /**
     * Expand a compressed IPv6 address to its full eight-group form.
     *
     * @since   1.9.0
     *
     * @param   string  $ip
     * @return  string
     */
    private static function expand_ipv6( $ip ) {

        $packed = @inet_pton( $ip );
        if( $packed === false ) return '';

        $hex = bin2hex( $packed );

        return implode( ':', str_split( $hex, 4 ) );

    }

    /**
     * Build the full identity set for an order.
     *
     * @since   1.9.0
     *
     * @param   \WC_Order   $order
     * @return  array   type => normalized value (empty values omitted).
     */
    public static function for_order( $order ) {

        if( ! is_object( $order ) || ! method_exists( $order, 'get_billing_email' ) ) return [];

        $email = (string) $order->get_billing_email();

        $street = ai_detection::shipping_or_billing( $order, 'address_1' );
        $post   = ai_detection::shipping_or_billing( $order, 'postcode' );
        $ctry   = ai_detection::shipping_or_billing( $order, 'country' );

        $address = trim( ai_detection::normalize_address( $street ) . ' ' . $post . ' ' . $ctry );

        $raw = [
            'email'      => $email,
            'email_root' => $email,
            'phone'      => (string) $order->get_billing_phone(),
            'address'    => $street !== '' ? $address : '',
            // The address the recorder resolved, not the header WooCommerce
            // copied; the latter is whatever the shopper said it was.
            'ip_block'   => self::network_of( ip_utils::order_ip( $order ) ),
            // The laptop. Recorded by the risk recorder from the collector's
            // signature; empty on orders that carried no payload. Inside the
            // checkout request the signature is already known before the
            // recorder writes it, so the Store API's identity assessment at
            // 85 and refusal at 99 see it too.
            'device'     => (string) ( $order->get_meta( '_mshield_device' )
                ?: ( class_exists( '\MightyShield\Protection\device_fingerprint' )
                    ? \MightyShield\Protection\device_fingerprint::current_signature()
                    : '' ) ),

            // The card, when the processor gave us one.
            //
            // card_fp is in PRECISE_IDENTITIES, so a card carrying a chargeback
            // is supposed to raise the banned floor -- but it was absent from
            // here and from for_checkout(), the only two places an identity set
            // is built. So assess() never saw a card: it was written by
            // card_signals and read by nothing, and the effective precise set
            // was email and email_root alone. A fraudster reusing a card behind
            // a fresh email and a fresh address scored clean with that card's
            // chargeback sitting in the table.
            //
            // Empty at checkout time on a new order -- the processor answers
            // after payment -- so this earns its keep on the re-rate, on the
            // outcome links, and in the history the model is shown.
            'card_fp'    => (string) $order->get_meta( '_mshield_card_fingerprint' ),
        ];

        return self::normalize_set( $raw );

    }

    /**
     * Build the identity set available before an order exists.
     *
     * @since   1.9.0
     *
     * @param   array   $data   Checkout data (billing_email, billing_phone, ...).
     * @return  array   type => normalized value.
     */
    public static function for_checkout( $data ) {

        // Fall back on EMPTY, not merely absent. The classic checkout posts
        // every shipping_* key, blank, once "ship to a different address" is
        // ticked, and `??` took the blank -- so the identity refused on before
        // the order existed hashed a different address from the one the
        // recorder linked afterwards. for_order() falls back on empty; so
        // does order_signals::from_checkout(); this now matches both.
        $pick = static function( $field ) use ( $data ) {
            $ship = trim( (string) ( $data[ 'shipping_' . $field ] ?? '' ) );
            return $ship !== '' ? $ship : trim( (string) ( $data[ 'billing_' . $field ] ?? '' ) );
        };

        $street = $pick( 'address_1' );
        $post   = $pick( 'postcode' );
        $ctry   = $pick( 'country' );

        $address = trim( ai_detection::normalize_address( $street ) . ' ' . $post . ' ' . $ctry );

        $email = $data['billing_email'] ?? '';

        $raw = [
            'email'      => $email,
            'email_root' => $email,
            'phone'      => $data['billing_phone'] ?? '',
            'address'    => $street !== '' ? $address : '',
            'ip_block'   => self::network_of( ip_utils::get_client_ip() ),
            // The one identity that survives a fraudster rotating everything
            // else. It was declared, labelled and never once recorded.
            'device'     => class_exists( '\MightyShield\Protection\device_fingerprint' )
                ? \MightyShield\Protection\device_fingerprint::current_signature()
                : '',
        ];

        return self::normalize_set( $raw );

    }

    /**
     * The address to file as the shopper's network, or '' for none.
     *
     * A relay exit (iCloud Private Relay, Cloudflare WARP) is not anyone's
     * network: it is shared with everyone else on the relay. Filing it meant
     * a bot's refusals there were charged to every real shopper who came
     * through it after, and one refusal-heavy /48 marked each of them
     * "shared with a run of refused orders". Leaving it out of the set means
     * nothing is recorded against it and nothing already recorded is read.
     *
     * @since   3.1.0
     *
     * @param   string  $ip
     * @return  string
     */
    private static function network_of( $ip ) {

        return ip_utils::is_shared_egress( $ip ) ? '' : (string) $ip;

    }

    /**
     * Normalize a raw type => value map, dropping anything unusable.
     *
     * @since   1.9.0
     *
     * @param   array   $raw
     * @return  array
     */
    private static function normalize_set( $raw ) {

        $set = [];

        foreach( $raw as $type => $value ) {

            $normalized = self::normalize( $type, $value );
            if( $normalized === '' ) continue;

            $set[ $type ] = $normalized;

        }

        return $set;

    }

    /**
     * Look up the stored record for one identity.
     *
     * @since   1.9.0
     *
     * @param   string  $type   Entity type.
     * @param   string  $value  Normalized value.
     * @return  array|null
     */
    public static function get( $type, $value ) {

        global $wpdb;

        $hash = self::hash( $type, $value );
        if( $hash === '' ) return null;

        // phpcs:ignore WordPress.DB.DirectDatabaseQuery.DirectQuery,WordPress.DB.DirectDatabaseQuery.NoCaching -- plugin-owned table
        $row = $wpdb->get_row( $wpdb->prepare(
            "SELECT * FROM {$wpdb->prefix}mshield_entities WHERE entity_type = %s AND entity_hash = %s",
            $type,
            $hash
        ), ARRAY_A );

        return $row ?: null;

    }

    /**
     * Look up every identity in a set in one query.
     *
     * Batched deliberately: this runs on the checkout request, and one query
     * for six identities is the difference between a usable check and a
     * per-order latency cost nobody will accept.
     *
     * @since   1.9.0
     *
     * @param   array   $set    type => normalized value.
     * @return  array   type => row.
     */
    public static function get_many( $set ) {

        global $wpdb;

        if( empty( $set ) ) return [];

        $hashes   = [];
        $by_hash  = [];

        foreach( $set as $type => $value ) {
            $hash = self::hash( $type, $value );
            if( $hash === '' ) continue;
            $hashes[]         = $hash;
            $by_hash[ $hash ] = $type;
        }

        if( empty( $hashes ) ) return [];

        $placeholders = implode( ',', array_fill( 0, count( $hashes ), '%s' ) );

        // phpcs:ignore WordPress.DB.DirectDatabaseQuery.DirectQuery,WordPress.DB.DirectDatabaseQuery.NoCaching -- plugin-owned table
        $rows = $wpdb->get_results( $wpdb->prepare(
            // phpcs:ignore WordPress.DB.PreparedSQL.InterpolatedNotPrepared,WordPress.DB.PreparedSQLPlaceholders.UnfinishedPrepare -- interpolates a table name from $wpdb->prefix and a literal; every value is bound
            "SELECT * FROM {$wpdb->prefix}mshield_entities WHERE entity_hash IN ({$placeholders})",
            $hashes
        ), ARRAY_A );

        $out = [];

        foreach( $rows as $row ) {
            // Match on type too: the hash already includes it, so a collision
            // across types is not possible, but reading it back this way keeps
            // the result keyed the way callers expect.
            if( ! isset( $by_hash[ $row['entity_hash'] ] ) ) continue;
            $out[ $row['entity_type'] ] = $row;
        }

        return $out;

    }

    /**
     * Record that an identity set was seen on an order.
     *
     * Creates any identity that does not exist yet, moves first_seen and
     * last_seen to cover the sighting, and links each to the order.
     *
     * It does NOT count the order. order_count is the number of orders an
     * identity has PAID for, and it moves in count_paid() when the money
     * arrives. It used to move here, at order-processed, before payment -- so
     * ten declined cards through one mailbox were narrated to the AI as "ten
     * previous orders, all without incident" and switched first_order off for
     * the eleventh, and TRUST_MIN_ORDERS counted attempts the store turned
     * away.
     *
     * @since   1.9.0
     * @since   3.0.0 $seen_at, so a back-catalogue pass records when the order
     *                was placed rather than when it was rated; order_count no
     *                longer moves here.
     *
     * @param   array           $set        type => normalized value.
     * @param   int             $order_id   Order the identities were seen on.
     * @param   string|null     $seen_at    UTC 'Y-m-d H:i:s' the order was placed;
     *                                      now when null.
     */
    public static function record( $set, $order_id = 0, $seen_at = null ) {

        global $wpdb;

        $now = is_string( $seen_at ) && $seen_at !== '' ? $seen_at : gmdate( 'Y-m-d H:i:s' );

        $order_id = (int) $order_id;
        $counted  = null;   // whether the order has already been counted as paid; read once, lazily

        foreach( $set as $type => $value ) {

            $hash = self::hash( $type, $value );
            if( $hash === '' ) continue;

            // Atomic upsert so two concurrent checkouts sharing an identity
            // cannot race to create duplicate rows. first_seen only ever moves
            // earlier and last_seen only later, so a 2024 order rated today
            // makes the identity two years old rather than two seconds -- which
            // is what TRUST_MIN_AGE needs to be true about a real regular.
            // phpcs:ignore WordPress.DB.DirectDatabaseQuery.DirectQuery,WordPress.DB.DirectDatabaseQuery.NoCaching -- plugin-owned table
            $wpdb->query( $wpdb->prepare(
                "INSERT INTO {$wpdb->prefix}mshield_entities
                    (entity_type, entity_hash, first_seen, last_seen, order_count)
                 VALUES (%s, %s, %s, %s, 0)
                 ON DUPLICATE KEY UPDATE
                    first_seen = LEAST( first_seen, VALUES(first_seen) ),
                    last_seen  = GREATEST( last_seen, VALUES(last_seen) )",
                $type,
                $hash,
                $now,
                $now
            ) );

            if( $order_id > 0 ) {

                $inserted = self::link( $type, $hash, $order_id, $now );

                // An identity that joins an order AFTER the order was counted
                // still gets its paid order. Stripe delivers the card after
                // payment_complete(), so card_fp -- the one identity that
                // survives a fraudster rotating everything else -- was linked
                // after count_paid() had stamped the order and never accrued a
                // paid order on any store. The order is loaded once, and only
                // when a new link was actually written.
                if( $inserted ) {

                    if( $counted === null ) {
                        $o       = function_exists( 'wc_get_order' ) ? wc_get_order( $order_id ) : null;
                        $counted = is_object( $o ) && method_exists( $o, 'get_meta' ) && (string) $o->get_meta( '_mshield_paid_counted' ) === 'yes';
                    }

                    if( $counted ) {
                        // phpcs:ignore WordPress.DB.DirectDatabaseQuery.DirectQuery,WordPress.DB.DirectDatabaseQuery.NoCaching -- plugin-owned table
                        $wpdb->query( $wpdb->prepare(
                            "UPDATE {$wpdb->prefix}mshield_entities SET order_count = order_count + 1 WHERE entity_type = %s AND entity_hash = %s",
                            $type,
                            $hash
                        ) );
                    }

                }

            }

        }

    }

    /**
     * Count a paid order against every identity linked to it, once.
     *
     * The write behind order_count, and the only one. Called when payment is
     * confirmed -- payment_complete, or the Processing / Completed transition
     * on a store whose gateway never calls it -- and by the re-rate of an
     * order that was already paid when it was rated. The order carries a
     * marker so the second and third of those hooks, and any later re-rate,
     * add nothing.
     *
     * @since   3.0.0
     *
     * @param   \WC_Order|int   $order
     * @return  bool    Whether this call counted anything.
     */
    public static function count_paid( $order ) {

        global $wpdb;

        $order = is_object( $order ) ? $order : ( function_exists( 'wc_get_order' ) ? wc_get_order( $order ) : null );
        if( ! is_object( $order ) || ! method_exists( $order, 'get_meta' ) ) return false;

        if( (string) $order->get_meta( '_mshield_paid_counted' ) === 'yes' ) return false;

        $order_id = (int) $order->get_id();
        if( $order_id <= 0 ) return false;

        // Orders from before order_count meant paid orders were counted by the
        // old recorder when they were created, and carry no marker. Counting
        // them again as they move to Completed, or as a reviewer re-rates
        // them, would double every regular's history. The upgrade records
        // when the meaning changed; anything placed before that is treated as
        // already counted and marked so.
        $epoch   = (int) get_option( 'mshield_paid_count_epoch', 0 );
        $created = method_exists( $order, 'get_date_created' ) ? $order->get_date_created() : null;

        if( $epoch > 0 && $created && $created->getTimestamp() < $epoch ) {
            $order->update_meta_data( '_mshield_paid_counted', 'yes' );
            $order->save();
            return false;
        }

        // phpcs:ignore WordPress.DB.DirectDatabaseQuery.DirectQuery,WordPress.DB.DirectDatabaseQuery.NoCaching,WordPress.DB.PreparedSQL.InterpolatedNotPrepared -- plugin-owned tables; the only interpolations are $wpdb table names
        $moved = (int) $wpdb->query( $wpdb->prepare(
            "UPDATE {$wpdb->prefix}mshield_entities e
             INNER JOIN {$wpdb->prefix}mshield_entity_links l ON l.entity_id = e.id
             SET e.order_count = e.order_count + 1
             WHERE l.order_id = %d",
            $order_id
        ) );

        $order->update_meta_data( '_mshield_paid_counted', 'yes' );
        $order->save();

        return $moved > 0;

    }

    /**
     * Whether an order counts as paid for the identity graph.
     *
     * is_paid() is WooCommerce's own answer; the statuses cover a store that
     * takes payment on delivery or by transfer and confirms it by moving the
     * order along rather than through a gateway.
     *
     * @since   3.0.0
     *
     * @param   \WC_Order   $order
     * @return  bool
     */
    public static function order_is_paid( $order ) {

        if( ! is_object( $order ) || ! method_exists( $order, 'has_status' ) ) return false;

        // Cash on delivery, cheque and bank transfer reach Processing without
        // any money having moved -- WooCommerce's own is_paid() is a status
        // test and says yes to them too. Three parcels refused at the door and
        // never cancelled would otherwise be three paid orders, fourteen days
        // of age and a Trusted rating. For those, only Completed counts.
        $method = method_exists( $order, 'get_payment_method' ) ? (string) $order->get_payment_method() : '';

        if( \in_array( $method, self::OFFLINE_METHODS, true ) ) {
            return $order->has_status( [ 'completed', 'refunded' ] );
        }

        return ( method_exists( $order, 'is_paid' ) && $order->is_paid() )
            || $order->has_status( [ 'processing', 'completed', 'refunded' ] );

    }

    /**
     * Payment methods where Processing does not mean paid.
     *
     * @since   3.0.0
     */
    const OFFLINE_METHODS = [ 'cod', 'cheque', 'bacs' ];

    /**
     * Whether this identity is already linked to this order.
     *
     * @since   2.2.0
     *
     * @param   string  $type
     * @param   string  $hash
     * @param   int     $order_id
     * @return  bool
     */
    private static function is_linked( $type, $hash, $order_id ) {

        global $wpdb;

        // phpcs:ignore WordPress.DB.DirectDatabaseQuery.DirectQuery,WordPress.DB.DirectDatabaseQuery.NoCaching -- plugin-owned table
        return (bool) $wpdb->get_var( $wpdb->prepare(
            "SELECT 1 FROM {$wpdb->prefix}mshield_entity_links l
             INNER JOIN {$wpdb->prefix}mshield_entities e ON e.id = l.entity_id
             WHERE e.entity_type = %s AND e.entity_hash = %s AND l.order_id = %d
             LIMIT 1",
            $type,
            $hash,
            $order_id
        ) );

    }

    /**
     * Link an identity to an order.
     *
     * @since   1.9.0
     *
     * @param   string  $type
     * @param   string  $hash
     * @param   int     $order_id
     * @param   string  $now
     * @return  bool    Whether a NEW link was written.
     */
    private static function link( $type, $hash, $order_id, $now ) {

        global $wpdb;

        // phpcs:ignore WordPress.DB.DirectDatabaseQuery.DirectQuery,WordPress.DB.DirectDatabaseQuery.NoCaching -- plugin-owned table
        $entity_id = (int) $wpdb->get_var( $wpdb->prepare(
            "SELECT id FROM {$wpdb->prefix}mshield_entities WHERE entity_type = %s AND entity_hash = %s",
            $type,
            $hash
        ) );

        if( $entity_id <= 0 ) return false;

        // phpcs:ignore WordPress.DB.DirectDatabaseQuery.DirectQuery,WordPress.DB.DirectDatabaseQuery.NoCaching -- plugin-owned table
        $wpdb->query( $wpdb->prepare(
            "INSERT IGNORE INTO {$wpdb->prefix}mshield_entity_links (entity_id, order_id, created_at)
             VALUES (%d, %d, %s)",
            $entity_id,
            $order_id,
            $now
        ) );

        return (int) $wpdb->rows_affected > 0;

    }

    /**
     * Record an outcome against every identity on an order.
     *
     * This is the write half of the learning loop: Phase 4 calls it when an
     * order is approved, denied, refunded, or charged back, and Phase 1 reads
     * the result on the next order from the same identity.
     *
     * @since   1.9.0
     *
     * @param   int     $order_id   Order the outcome belongs to.
     * @param   string  $outcome    approved | denied | refunded | chargeback.
     * @return  int     Identities updated.
     */
    public static function record_outcome( $order_id, $outcome, $weight = null ) {

        global $wpdb;

        if( ! isset( self::OUTCOME_WEIGHTS[ $outcome ] ) ) return 0;

        $order_id = (int) $order_id;
        if( $order_id <= 0 ) return 0;

        $column = [
            'approved'   => 'approved_count',
            'denied'     => 'denied_count',
            'refunded'   => 'refund_count',
            'chargeback' => 'chargeback_count',
        ][ $outcome ];

        // A caller may say how much this outcome is worth -- a reviewer's
        // verdict weighs more than a status change -- and must then say the
        // same again when reversing it.
        $delta = $weight === null ? (float) self::OUTCOME_WEIGHTS[ $outcome ] : (float) $weight;

// phpcs:disable WordPress.DB.PreparedSQL.InterpolatedNotPrepared,WordPress.DB.PreparedSQL.NotPrepared,WordPress.DB.DirectDatabaseQuery.DirectQuery,WordPress.DB.DirectDatabaseQuery.NoCaching -- Table names are interpolated from $wpdb->prefix and literals; every value is bound. These are plugin-owned tables and a fraud decision must not read from a stale cache.

        // Update every identity linked to this order in one statement.
        // Clamped in SQL rather than in PHP, because this is a set update
        // across an unknown number of rows and reading them back to clamp
        // them would turn one statement into a loop with a race in it.
        // phpcs:ignore WordPress.DB.DirectDatabaseQuery.DirectQuery,WordPress.DB.DirectDatabaseQuery.NoCaching -- plugin-owned table
        return (int) $wpdb->query( $wpdb->prepare(
            "UPDATE {$wpdb->prefix}mshield_entities e
             INNER JOIN {$wpdb->prefix}mshield_entity_links l ON l.entity_id = e.id
             SET e.{$column} = e.{$column} + 1,
                 e.reputation = GREATEST(%f, LEAST(%f, e.reputation + %f))
             WHERE l.order_id = %d",
            self::REPUTATION_FLOOR,
            self::REPUTATION_CEILING,
            $delta,
            $order_id
        ) );

// phpcs:enable WordPress.DB.PreparedSQL.InterpolatedNotPrepared,WordPress.DB.PreparedSQL.NotPrepared,WordPress.DB.DirectDatabaseQuery.DirectQuery,WordPress.DB.DirectDatabaseQuery.NoCaching

    }

    /**
     * Record that a checkout was refused, against the identities behind it.
     *
     * The other half of the learning loop. Every other write in this class
     * takes an order id, and a refusal happens before an order does -- so
     * without this the graph only ever learned from checkouts it let
     * through, and an attacker refused fifty times arrived at the fifty-first
     * with no history at all.
     *
     * Deliberately its own outcome rather than a `denied`: a denial is a
     * person looking at an order and saying no; a refusal is the plugin's own
     * arithmetic. Keeping them apart means a human's judgement still outranks
     * a heuristic.
     *
     * Since 3.1.0 a refusal no longer touches reputation. It was -10 written
     * there for good, and that made it self-sustaining: three refusals crossed
     * BAD_REPUTATION, "poor history" alone was nearly enough to refuse the
     * fourth attempt, the fourth added another -10, and nothing ever took any
     * of it away. A real customer refused on one bad evening was locked out
     * for as long as they kept trying. Now:
     *
     *   - the penalty is a debt of its own, in refusal_debt, that halves every
     *     REFUSAL_HALF_LIFE (see refusal_penalty());
     *   - refusals of one identity inside REFUSAL_WINDOW count once, so a
     *     shopper doing exactly what the refusal message told them to -- try
     *     again -- is not charged for each attempt;
     *   - reputation means outcomes again, so a reviewer's verdict is no
     *     longer outvoted by the plugin's own refusals.
     *
     * refused_count counts the refusals that were charged, not the attempts.
     * The attempts are in the log.
     *
     * There is no order to link to, so nothing is linked. That leaves these
     * rows unlinked and therefore prunable, which is correct: a bot's
     * throwaway address should not be kept forever.
     *
     * One statement per identity. Every expression in the UPDATE list reads
     * the row's OLD refused_at, because refused_at is assigned last -- which
     * is also what MariaDB's SIMULTANEOUS_ASSIGNMENT mode gives, so the result
     * is the same under either evaluation order.
     *
     * @since   2.2.0
     * @since   3.1.0 A decaying debt rather than a permanent reputation hit,
     *                and one charge per identity per hour.
     *
     * @param   array       $set    type => normalized value, from for_checkout().
     * @param   float|null  $weight Penalty for this refusal; the default when null.
     * @return  int     Identities recorded.
     */
    public static function record_refusal( $set, $weight = null ) {

        global $wpdb;

        if( empty( $set ) ) return 0;

        $now     = gmdate( 'Y-m-d H:i:s' );
        $cutoff  = gmdate( 'Y-m-d H:i:s', time() - self::REFUSAL_WINDOW );
        $charge  = $weight === null ? abs( (float) self::OUTCOME_WEIGHTS['refused'] ) : abs( (float) $weight );
        $charge  = min( self::REFUSAL_DEBT_CAP, $charge );
        $life    = self::refusal_half_life();
        $touched = 0;

        foreach( $set as $type => $value ) {

            $hash = self::hash( $type, $value );
            if( $hash === '' ) continue;

            // order_count is NOT incremented: a refused checkout is not an
            // order, and counting it as one would feed TRUST_MIN_ORDERS with
            // attempts the store turned away.
            // phpcs:ignore WordPress.DB.DirectDatabaseQuery.DirectQuery,WordPress.DB.DirectDatabaseQuery.NoCaching -- plugin-owned table
            $wpdb->query( $wpdb->prepare(
                "INSERT INTO {$wpdb->prefix}mshield_entities
                    (entity_type, entity_hash, first_seen, last_seen, refused_count, refusal_debt, refused_at)
                 VALUES (%s, %s, %s, %s, 1, %f, %s)
                 ON DUPLICATE KEY UPDATE
                    last_seen     = VALUES(last_seen),
                    refused_count = refused_count + IF( refused_at IS NULL OR refused_at <= %s, 1, 0 ),
                    refusal_debt  = IF(
                        refused_at IS NULL OR refused_at <= %s,
                        LEAST( %f,
                            refusal_debt * POW( 0.5, GREATEST( 0, TIMESTAMPDIFF( SECOND, COALESCE( refused_at, %s ), %s ) ) / %d )
                            + %f ),
                        refusal_debt
                    ),
                    refused_at    = IF( refused_at IS NULL OR refused_at <= %s, VALUES(refused_at), refused_at )",
                $type,
                $hash,
                $now,
                $now,
                $charge,
                $now,
                $cutoff,
                $cutoff,
                self::REFUSAL_DEBT_CAP,
                $now,
                $now,
                $life,
                $charge,
                $cutoff
            ) );

            $touched++;

        }

        return $touched;

    }

    /**
     * The refusal half-life in force, in seconds.
     *
     * @since   3.1.0
     *
     * @return  int
     */
    public static function refusal_half_life() {

        // An hour at the least: a half-life shorter than the de-duplication
        // window would forgive a refusal before the next one could count.
        return max( HOUR_IN_SECONDS, (int) apply_filters( 'mshield_refusal_half_life', self::REFUSAL_HALF_LIFE ) );

    }

    /**
     * What an identity's refusals cost it now, after decay.
     *
     * The stored debt is what it was at refused_at; this is what is left of
     * it. Under half a point is nothing, so a debt that has all but decayed
     * stops being shown as a problem rather than lingering as "0.1".
     *
     * @since   3.1.0
     *
     * @param   array       $row    A mshield_entities row.
     * @param   int|null    $now    Unix time; the present when null.
     * @return  float   Positive penalty, 0 when there is none.
     */
    public static function refusal_penalty( $row, $now = null ) {

        $debt = (float) ( $row['refusal_debt'] ?? 0 );
        if( $debt <= 0 ) return 0.0;

        $at  = (string) ( $row['refused_at'] ?? '' );
        $now = $now === null ? time() : (int) $now;
        $age = $at !== '' ? max( 0, $now - (int) strtotime( $at . ' UTC' ) ) : 0;

        $left = $debt * pow( 0.5, $age / self::refusal_half_life() );

        return $left < 0.5 ? 0.0 : $left;

    }

    /**
     * Reputation as it should be read: outcomes, less what refusals cost now.
     *
     * The one place reputation is read for a decision. Reading the column
     * directly gives the outcome half alone and would ignore refusals
     * entirely.
     *
     * @since   3.1.0
     *
     * @param   array   $row    A mshield_entities row.
     * @return  float
     */
    public static function effective_reputation( $row ) {

        $value = (float) ( $row['reputation'] ?? 0 ) - self::refusal_penalty( $row );

        return max( self::REPUTATION_FLOOR, min( self::REPUTATION_CEILING, $value ) );

    }

    /**
     * When an identity's refusal penalty stops making it "poor history".
     *
     * Solves outcomes - debt * 0.5^(t / half-life) > BAD_REPUTATION for t, so
     * a reviewer can be told when a customer will come back on their own and
     * decide whether waiting is good enough.
     *
     * @since   3.1.0
     *
     * @param   array   $row
     * @return  int|null    Unix time it clears; 0 when it is not holding the
     *                      identity back now; null when outcomes alone keep it
     *                      bad, so decay will never clear it.
     */
    public static function refusal_clears_at( $row ) {

        if( self::effective_reputation( $row ) > self::BAD_REPUTATION ) return 0;

        // Headroom the outcomes leave before the line. None means decay
        // cannot help: the identity is bad on what people said about it.
        $room = (float) ( $row['reputation'] ?? 0 ) - self::BAD_REPUTATION;
        if( $room <= 0 ) return null;

        $debt = self::refusal_penalty( $row );
        if( $debt <= 0 ) return null;

        // debt * 0.5^(t/h) < room  =>  t > h * log2(debt / room)
        $seconds = self::refusal_half_life() * log( $debt / $room, 2 );

        return time() + (int) ceil( max( 0, $seconds ) );

    }

    /**
     * The end of an identity's trusted-customer pass, if one is running.
     *
     * @since   3.1.0
     *
     * @param   array   $row
     * @return  int     Unix time it ends; 0 when there is no live pass.
     */
    public static function pass_until( $row ) {

        $until = (string) ( $row['trusted_until'] ?? '' );
        if( $until === '' ) return 0;

        $ts = (int) strtotime( $until . ' UTC' );

        return $ts > time() ? $ts : 0;

    }

    /**
     * The live pass on any identity in a set.
     *
     * Read at the moment of refusal, so it costs one indexed query and only
     * on the path that was about to turn somebody away.
     *
     * @since   3.1.0
     *
     * @param   array   $set    type => normalized value.
     * @return  array|null  [ until, by, types ] for the longest live pass, or null.
     */
    public static function active_pass( $set ) {

        $set = array_intersect_key( (array) $set, array_flip( self::PASS_TYPES ) );
        if( empty( $set ) ) return null;

        $best = null;

        foreach( self::get_many( $set ) as $type => $row ) {

            $until = self::pass_until( $row );
            if( $until <= 0 ) continue;

            if( $best === null ) $best = [ 'until' => $until, 'by' => (int) $row['trusted_by'], 'types' => [] ];

            $best['types'][] = $type;

            if( $until > $best['until'] ) {
                $best['until'] = $until;
                $best['by']    = (int) $row['trusted_by'];
            }

        }

        return $best;

    }

    /**
     * Give an identity set a trusted-customer pass.
     *
     * What a pass does is decided where it is read, not here: it turns a
     * refusal into a hold before payment, for anyone presenting one of these
     * identities, and it earns the returning-customer credit only for a
     * shopper who has proven the email is theirs by signing in. A typed
     * email is a claim, so on its own it can never approve anything.
     *
     * Creates any identity that does not exist yet. A customer who was only
     * ever refused may have no row for the phone they will use next time.
     *
     * @since   3.1.0
     *
     * @param   array   $set        type => normalized value.
     * @param   int     $until      Unix time the pass ends.
     * @param   int     $user_id    The reviewer granting it.
     * @return  int     Identities given a pass.
     */
    public static function grant_pass( $set, $until, $user_id = 0 ) {

        global $wpdb;

        $set = array_intersect_key( (array) $set, array_flip( self::PASS_TYPES ) );
        if( empty( $set ) ) return 0;

        $now     = gmdate( 'Y-m-d H:i:s' );
        $ends    = gmdate( 'Y-m-d H:i:s', (int) $until );
        $touched = 0;

        foreach( $set as $type => $value ) {

            $hash = self::hash( $type, $value );
            if( $hash === '' ) continue;

            // phpcs:ignore WordPress.DB.DirectDatabaseQuery.DirectQuery,WordPress.DB.DirectDatabaseQuery.NoCaching -- plugin-owned table
            $wpdb->query( $wpdb->prepare(
                "INSERT INTO {$wpdb->prefix}mshield_entities
                    (entity_type, entity_hash, first_seen, last_seen, trusted_until, trusted_by)
                 VALUES (%s, %s, %s, %s, %s, %d)
                 ON DUPLICATE KEY UPDATE
                    trusted_until = VALUES(trusted_until),
                    trusted_by    = VALUES(trusted_by)",
                $type,
                $hash,
                $now,
                $now,
                $ends,
                (int) $user_id
            ) );

            $touched++;

        }

        return $touched;

    }

    /**
     * End any pass on an identity set.
     *
     * @since   3.1.0
     *
     * @param   array   $set
     * @return  int     Passes ended.
     */
    public static function revoke_pass( $set ) {

        global $wpdb;

        $set     = array_intersect_key( (array) $set, array_flip( self::PASS_TYPES ) );
        $touched = 0;

        foreach( $set as $type => $value ) {

            $hash = self::hash( $type, $value );
            if( $hash === '' ) continue;

            // phpcs:ignore WordPress.DB.DirectDatabaseQuery.DirectQuery,WordPress.DB.DirectDatabaseQuery.NoCaching -- plugin-owned table
            $touched += (int) $wpdb->query( $wpdb->prepare(
                "UPDATE {$wpdb->prefix}mshield_entities
                    SET trusted_until = NULL, trusted_by = 0
                  WHERE entity_type = %s AND entity_hash = %s AND trusted_until IS NOT NULL",
                $type,
                $hash
            ) );

        }

        return $touched;

    }

    /**
     * Clear the refusals held against an identity set.
     *
     * Refusals only. A denial is a reviewer's verdict on a specific order and
     * is taken back by changing that verdict, which reverses it exactly; a
     * chargeback is the bank's finding and is not the reviewer's to erase.
     * Both stay, and the Customers screen says which order each came from.
     *
     * The network identity is never cleared -- see FORGIVE_TYPES.
     *
     * @since   3.1.0
     *
     * @param   array   $set    type => normalized value.
     * @return  int     Identities that had refusals cleared.
     */
    public static function forgive( $set ) {

        global $wpdb;

        $set     = array_intersect_key( (array) $set, array_flip( self::FORGIVE_TYPES ) );
        $touched = 0;

        foreach( $set as $type => $value ) {

            $hash = self::hash( $type, $value );
            if( $hash === '' ) continue;

            // phpcs:ignore WordPress.DB.DirectDatabaseQuery.DirectQuery,WordPress.DB.DirectDatabaseQuery.NoCaching -- plugin-owned table
            $touched += (int) $wpdb->query( $wpdb->prepare(
                "UPDATE {$wpdb->prefix}mshield_entities
                    SET refused_count = 0, refusal_debt = 0, refused_at = NULL
                  WHERE entity_type = %s AND entity_hash = %s
                    AND ( refused_count > 0 OR refusal_debt > 0 )",
                $type,
                $hash
            ) );

        }

        return $touched;

    }

    /**
     * The email a shopper has proven is theirs, or ''.
     *
     * Proof is an account: the order's customer when there is an order, the
     * signed-in visitor when there is not (the checkout, before the order
     * exists). A billing email typed into a form proves nothing -- the same
     * rule exempt::owns_email() holds the allowlist to.
     *
     * @since   3.1.0
     *
     * @param   \WC_Order|null   $order
     * @return  string  Lower-cased email, or ''.
     */
    public static function proven_email( $order = null ) {

        $user = null;

        if( is_a( $order, 'WC_Order' ) ) {
            $uid  = (int) $order->get_user_id();
            $user = $uid > 0 ? get_userdata( $uid ) : null;
        } elseif( function_exists( 'wp_get_current_user' ) ) {
            $user = wp_get_current_user();
        }

        if( ! $user || empty( $user->ID ) || empty( $user->user_email ) ) return '';

        return strtolower( trim( (string) $user->user_email ) );

    }

    /**
     * Undo a previously recorded outcome.
     *
     * The mirror of record_outcome(). Reputation is cumulative, so a human
     * changing their mind about an order is not a relabelling — the -25 a
     * "denied" put on every identity is still there, and would keep depressing
     * that customer's next order forever unless it is taken back off.
     *
     * The counters are INT UNSIGNED. A plain `col - 1` on a zero column is an
     * out-of-range ERROR under MySQL strict mode, not a clamp to zero, so the
     * decrement is floored. Reputation is a signed FLOAT and needs no such
     * guard.
     *
     * @since   1.9.5
     *
     * @param   int     $order_id
     * @param   string  $outcome    The outcome being taken back.
     * @return  int     Rows affected.
     */
    public static function reverse_outcome( $order_id, $outcome, $weight = null ) {

        global $wpdb;

        if( ! isset( self::OUTCOME_WEIGHTS[ $outcome ] ) ) return 0;

        $order_id = (int) $order_id;
        if( $order_id <= 0 ) return 0;

        $column = [
            'approved'   => 'approved_count',
            'denied'     => 'denied_count',
            'refunded'   => 'refund_count',
            'chargeback' => 'chargeback_count',
        ][ $outcome ];

        $delta = $weight === null ? (float) self::OUTCOME_WEIGHTS[ $outcome ] : (float) $weight;

// phpcs:disable WordPress.DB.PreparedSQL.InterpolatedNotPrepared,WordPress.DB.PreparedSQL.NotPrepared,WordPress.DB.DirectDatabaseQuery.DirectQuery,WordPress.DB.DirectDatabaseQuery.NoCaching -- Table names are interpolated from $wpdb->prefix and literals; every value is bound. These are plugin-owned tables and a fraud decision must not read from a stale cache.

        // Clamped on the way back too, so a reversal cannot push an identity
        // past the ceiling and mint trust out of an undone penalty.
        // phpcs:ignore WordPress.DB.DirectDatabaseQuery.DirectQuery,WordPress.DB.DirectDatabaseQuery.NoCaching -- plugin-owned table
        return (int) $wpdb->query( $wpdb->prepare(
            "UPDATE {$wpdb->prefix}mshield_entities e
             INNER JOIN {$wpdb->prefix}mshield_entity_links l ON l.entity_id = e.id
             SET e.{$column} = GREATEST( e.{$column}, 1 ) - 1,
                 e.reputation = GREATEST(%f, LEAST(%f, e.reputation - %f))
             WHERE l.order_id = %d",
            self::REPUTATION_FLOOR,
            self::REPUTATION_CEILING,
            $delta,
            $order_id
        ) );

// phpcs:enable WordPress.DB.PreparedSQL.InterpolatedNotPrepared,WordPress.DB.PreparedSQL.NotPrepared,WordPress.DB.DirectDatabaseQuery.DirectQuery,WordPress.DB.DirectDatabaseQuery.NoCaching

    }

    /**
     * Identities precise enough to be a person.
     *
     * An identity is only as good as the number of people it covers. An email, a
     * normalised email root and a card fingerprint each name roughly one buyer.
     * A /24 names a few hundred households on a residential ISP or a carrier
     * NAT, and an address names everyone who lives there.
     *
     * That distinction was not being made, and it had teeth in both directions:
     *
     * - One disputed order marked its whole /24. entity_chargeback floors to
     *   BANNED, so the next unrelated shopper on that network was refused
     *   outright AND had their own address written to the permanent blocklist.
     *   Self-amplifying, and cheap to start deliberately against a network
     *   somebody wanted poisoned.
     * - The same breadth granted trust. Three cheap completed orders from one
     *   /24 earned entity_trusted, worth -40, for every later order from those
     *   few hundred households under any email and any card.
     *
     * So the broad identities still carry history -- they are genuinely useful
     * evidence, and entity_linked_bad still costs trust -- but they may no
     * longer decide an order on their own, in either direction.
     *
     * @since   2.1.1
     */
    const PRECISE_IDENTITIES = [ 'email', 'email_root', 'card_fp' ];

    /**
     * Whether an identity names a person rather than a network or a household.
     *
     * @since   2.1.1
     *
     * @param   string  $type
     * @return  bool
     */
    public static function is_precise( $type ) {

        return \in_array( $type, self::PRECISE_IDENTITIES, true );

    }

    /**
     * Re-hash every address identity under the current normalisation.
     *
     * Armed by the schema-10 upgrade, which stores a cursor of 0 in
     * mshield_rehash_addresses. Each call walks a few batches of address
     * identities past the cursor, reads the address back from an order the
     * identity is linked to, and where the hash has changed either renames the
     * row in place -- counters, reputation and links all intact -- or, when
     * another identity already carries the new hash (two spellings of one
     * address, now one), merges into it. The cursor moves as it goes and the
     * option is removed when a batch comes back short.
     *
     * Never on a shopper's request: wp-admin, cron and WP-CLI carry it, and
     * the merchant's first visit to the dashboard after the update does most
     * of the work. Identities with no order behind them -- a refusal's --
     * cannot be re-derived and are left as they are.
     *
     * @since   3.0.0
     *
     * @param   bool    $force  Run regardless of request type (tests, tooling).
     */
    public static function maybe_rehash_addresses( $force = false ) {

        if( false === get_option( 'mshield_rehash_addresses', false ) ) return;

        // is_admin() is true for admin-ajax.php too, which themes call from a
        // shopper's browser for cart fragments and the like -- so the AJAX
        // test is what actually keeps this off a shopper's request.
        if( ! $force && ( ! is_admin() || wp_doing_ajax() ) && ! wp_doing_cron() && ! ( defined( 'WP_CLI' ) && WP_CLI ) ) return;

        if( ! function_exists( 'wc_get_order' ) ) return;

        for( $pass = 0; $pass < 4; $pass++ ) {
            if( self::rehash_batch( 250 ) < 250 ) {
                delete_option( 'mshield_rehash_addresses' );
                return;
            }
        }

    }

    /**
     * One batch of the re-hash. Returns how many identities it looked at.
     *
     * @since   3.0.0
     *
     * @param   int     $limit
     * @return  int
     */
    private static function rehash_batch( $limit ) {

        global $wpdb;

        $ents   = $wpdb->prefix . 'mshield_entities';
        $links  = $wpdb->prefix . 'mshield_entity_links';
        $cursor = (int) get_option( 'mshield_rehash_addresses', 0 );

        // phpcs:ignore WordPress.DB.DirectDatabaseQuery.DirectQuery,WordPress.DB.DirectDatabaseQuery.NoCaching,WordPress.DB.PreparedSQL.InterpolatedNotPrepared -- plugin-owned tables; every value is bound
        $rows = $wpdb->get_results( $wpdb->prepare(
            "SELECT e.id, e.entity_hash, MIN( l.order_id ) AS order_id
             FROM {$ents} e
             LEFT JOIN {$links} l ON l.entity_id = e.id AND l.order_id > 0
             WHERE e.entity_type = 'address' AND e.id > %d
             GROUP BY e.id, e.entity_hash
             ORDER BY e.id ASC
             LIMIT %d",
            $cursor,
            (int) $limit
        ), ARRAY_A );

        foreach( (array) $rows as $row ) {

            $cursor = (int) $row['id'];

            if( empty( $row['order_id'] ) ) continue;

            $order = wc_get_order( (int) $row['order_id'] );
            if( ! $order ) continue;

            $set = self::for_order( $order );
            $new = self::hash( 'address', $set['address'] ?? '' );

            if( $new === '' || $new === $row['entity_hash'] ) continue;

            self::move_identity( (int) $row['id'], $new );

        }

        update_option( 'mshield_rehash_addresses', $cursor, false );

        return count( (array) $rows );

    }

    /**
     * Give an identity a new hash, merging into whichever row already has it.
     *
     * @since   3.0.0
     *
     * @param   int     $id     The identity to move.
     * @param   string  $hash   Its new hash.
     */
    private static function move_identity( $id, $hash ) {

        global $wpdb;

        $ents  = $wpdb->prefix . 'mshield_entities';
        $links = $wpdb->prefix . 'mshield_entity_links';

        // phpcs:ignore WordPress.DB.DirectDatabaseQuery.DirectQuery,WordPress.DB.DirectDatabaseQuery.NoCaching,WordPress.DB.PreparedSQL.InterpolatedNotPrepared -- plugin-owned table; the value is bound
        $target = (int) $wpdb->get_var( $wpdb->prepare(
            "SELECT id FROM {$ents} WHERE entity_type = 'address' AND entity_hash = %s",
            $hash
        ) );

        // Nobody else has the new hash: rename in place, nothing else moves.
        if( ! $target ) {

            // phpcs:ignore WordPress.DB.DirectDatabaseQuery.DirectQuery,WordPress.DB.DirectDatabaseQuery.NoCaching -- plugin-owned table
            $renamed = $wpdb->update( $ents, [ 'entity_hash' => $hash ], [ 'id' => $id ], [ '%s' ], [ '%d' ] );

            if( $renamed !== false ) return;

            // A checkout recorded the same address under the new hash between
            // the SELECT and the UPDATE, so the rename hit the unique index.
            // Ignoring that stranded the old row -- and its chargebacks --
            // under a hash nothing would ever look up again. Read the newcomer
            // and merge into it instead.
            // phpcs:ignore WordPress.DB.DirectDatabaseQuery.DirectQuery,WordPress.DB.DirectDatabaseQuery.NoCaching,WordPress.DB.PreparedSQL.InterpolatedNotPrepared -- plugin-owned table; the value is bound
            $target = (int) $wpdb->get_var( $wpdb->prepare(
                "SELECT id FROM {$ents} WHERE entity_type = 'address' AND entity_hash = %s",
                $hash
            ) );

            if( ! $target ) return;

        }

        if( $target === $id ) return;

        // An order linked to both spellings -- rated once under each -- must
        // not be counted twice when the two rows become one.
        // phpcs:ignore WordPress.DB.DirectDatabaseQuery.DirectQuery,WordPress.DB.DirectDatabaseQuery.NoCaching,WordPress.DB.PreparedSQL.InterpolatedNotPrepared -- plugin-owned table; every value is bound
        $shared = (int) $wpdb->get_var( $wpdb->prepare(
            "SELECT COUNT(*) FROM {$links} a INNER JOIN {$links} b ON b.order_id = a.order_id
             WHERE a.entity_id = %d AND b.entity_id = %d AND a.order_id > 0",
            $id,
            $target
        ) );

        // Two spellings of one address. The survivor takes on everything the
        // other one knew, then its links, then the other row goes. Reputation
        // is clamped like every other write to it: two rows each at the floor
        // must not sum to twice the floor.
        // phpcs:ignore WordPress.DB.DirectDatabaseQuery.DirectQuery,WordPress.DB.DirectDatabaseQuery.NoCaching,WordPress.DB.PreparedSQL.InterpolatedNotPrepared -- plugin-owned table; every value is bound
        $wpdb->query( $wpdb->prepare(
            "UPDATE {$ents} t INNER JOIN {$ents} s ON s.id = %d
             SET t.order_count      = GREATEST( 0, t.order_count + s.order_count - %d ),
                 t.approved_count   = t.approved_count   + s.approved_count,
                 t.denied_count     = t.denied_count     + s.denied_count,
                 t.refund_count     = t.refund_count     + s.refund_count,
                 t.chargeback_count = t.chargeback_count + s.chargeback_count,
                 t.refused_count    = t.refused_count    + s.refused_count,
                 t.reputation       = GREATEST( %f, LEAST( %f, t.reputation + s.reputation ) ),
                 t.first_seen       = LEAST( t.first_seen, s.first_seen ),
                 t.last_seen        = GREATEST( t.last_seen, s.last_seen )
             WHERE t.id = %d",
            $id,
            $shared,
            self::REPUTATION_FLOOR,
            self::REPUTATION_CEILING,
            $target
        ) );

        // IGNORE: an order linked to both spellings would collide on the
        // unique (entity_id, order_id) index; the leftover is deleted below.
        // phpcs:ignore WordPress.DB.DirectDatabaseQuery.DirectQuery,WordPress.DB.DirectDatabaseQuery.NoCaching,WordPress.DB.PreparedSQL.InterpolatedNotPrepared -- plugin-owned table; every value is bound
        $wpdb->query( $wpdb->prepare( "UPDATE IGNORE {$links} SET entity_id = %d WHERE entity_id = %d", $target, $id ) );

        // phpcs:ignore WordPress.DB.DirectDatabaseQuery.DirectQuery,WordPress.DB.DirectDatabaseQuery.NoCaching -- plugin-owned table
        $wpdb->delete( $links, [ 'entity_id' => $id ], [ '%d' ] );
        // phpcs:ignore WordPress.DB.DirectDatabaseQuery.DirectQuery,WordPress.DB.DirectDatabaseQuery.NoCaching -- plugin-owned table
        $wpdb->delete( $ents, [ 'id' => $id ], [ '%d' ] );

    }

    /**
     * How many other orders share one address identity within a window.
     *
     * One indexed count on the link graph: the address entity is found by its
     * unique (type, hash) index and its links by the leading column of theirs.
     * Orders that also carry the excluded email identity -- the same customer
     * ordering to their own house again -- are left out, as is the order being
     * rated and any refusal recorded without an order.
     *
     * @since   3.0.0
     *
     * @param   string  $address_hash   entities::hash( 'address', ... ).
     * @param   int     $since          Unix timestamp; links older than this are ignored.
     * @param   int     $exclude_order  The order being rated, or 0 at validation.
     * @param   string  $email_hash     entities::hash( 'email', ... ) of this customer, or ''.
     * @return  int
     */
    public static function orders_at( $address_hash, $since, $exclude_order = 0, $email_hash = '' ) {

        global $wpdb;

        if( $address_hash === '' ) return 0;

        $links = $wpdb->prefix . 'mshield_entity_links';
        $ents  = $wpdb->prefix . 'mshield_entities';

        $sql = "SELECT COUNT( DISTINCT l.order_id )
                FROM {$links} l
                INNER JOIN {$ents} e ON e.id = l.entity_id AND e.entity_type = 'address' AND e.entity_hash = %s
                WHERE l.created_at >= %s
                  AND l.order_id > 0
                  AND l.order_id <> %d";

        $args = [ $address_hash, gmdate( 'Y-m-d H:i:s', (int) $since ), (int) $exclude_order ];

        if( $email_hash !== '' ) {
            $sql   .= " AND l.order_id NOT IN (
                            SELECT l2.order_id FROM {$links} l2
                            INNER JOIN {$ents} e2 ON e2.id = l2.entity_id AND e2.entity_type = 'email' AND e2.entity_hash = %s
                        )";
            $args[] = $email_hash;
        }

        // phpcs:ignore WordPress.DB.DirectDatabaseQuery.DirectQuery,WordPress.DB.DirectDatabaseQuery.NoCaching,WordPress.DB.PreparedSQL.NotPrepared -- plugin-owned tables; the only interpolations are $wpdb table names, every value is bound
        return (int) $wpdb->get_var( $wpdb->prepare( $sql, $args ) );

    }

    /**
     * Assess an identity set and emit the matching signals.
     *
     * @since   1.9.0
     * @since   3.1.0 $proven, and refusals read through their decay.
     *
     * @param   array   $set     type => normalized value.
     * @param   string  $proven  The email the shopper has proven is theirs by
     *                           signing in (see proven_email()), or ''. A
     *                           reviewer's pass on that email earns the
     *                           returning-customer credit; on anything merely
     *                           typed, it earns nothing here.
     * @return  array   The rows that were found, keyed by type.
     */
    public static function assess( $set, $proven = '' ) {

        $rows = self::get_many( $set );

        // Nobody on this order has bought here before.
        //
        // Emitted before the early return below, which is the whole reason it
        // lives here: an order with no history at all produces no rows, and
        // returning first would make the one case this describes the one case
        // it could not see.
        //
        // "Has bought" means a paid order, not merely a row. A row is also
        // created by record_refusal(), so an attacker refused twelve times
        // has twelve rows and still has never bought anything -- which is
        // exactly the shape this should catch, not exempt.
        //
        // An order that was judged counts as having been here, paid or not.
        // Since order_count became paid orders, an identity whose only order
        // was held before payment and then denied in review had a count of
        // zero, so entity_denied (70) and first_order (5) both fired and the
        // sum sat exactly on the Rejected line -- refused outright where the
        // catalogue says a prior denial is held and looked at.
        //
        // Silent when $set is empty: that is an order with no extractable
        // identity, which is a data problem rather than a new customer.
        if( ! empty( $set ) ) {

            $bought = false;

            foreach( $rows as $row ) {
                if( (int) $row['order_count'] > 0
                    || (int) $row['approved_count'] > 0
                    || (int) $row['denied_count'] > 0
                    || (int) $row['chargeback_count'] > 0
                    || (int) $row['refund_count'] > 0 ) {
                    $bought = true;
                    break;
                }
            }

            if( ! $bought ) {
                risk_context::add( 'first_order', 'No previous order from this email, phone, address, device or card' );
            }

        }

        if( empty( $rows ) ) return [];

        $worst_bad      = null;   // a precise identity with a bad mark
        $shared_bad     = null;   // a network, address, phone or device with one
        $shared_why     = '';
        $has_denial     = false;
        $has_chargeback = false;
        $trusted        = false;

        foreach( $rows as $type => $row ) {

            // Outcomes less what refusals cost NOW. Reading the column would
            // ignore refusals altogether, and reading the old combined
            // number is what kept customers refused forever.
            $reputation = self::effective_reputation( $row );
            $orders     = (int) $row['order_count'];
            $precise    = self::is_precise( $type );

            // Only an identity that names a PERSON -- a mailbox, a card -- can
            // carry a mark that decides the next order on its own. A /24, a
            // street address, a phone, a device are shared by strangers: a
            // carrier NAT is thousands of people and an apartment building is
            // dozens. Their history is worth knowing, so it is scored, at
            // half confidence and never as "this customer was denied" -- it
            // used to be exactly that, and one Fraud verdict held every
            // first-time shopper on the same mobile network for a year.
            if( (int) $row['chargeback_count'] > 0 ) {
                if( $precise ) {
                    $has_chargeback = true;
                    $worst_bad      = $worst_bad ?? $type;
                } elseif( $shared_bad === null ) {
                    $shared_bad = $type;
                    $shared_why = 'a previous chargeback';
                }
            }

            if( (int) $row['denied_count'] > 0 ) {
                if( $precise ) {
                    $has_denial = true;
                    $worst_bad  = $worst_bad ?? $type;
                } elseif( $shared_bad === null ) {
                    $shared_bad = $type;
                    $shared_why = 'an order denied in review';
                }
            }

            if( $reputation <= self::BAD_REPUTATION ) {
                if( $precise ) {
                    $worst_bad = $worst_bad ?? $type;
                } elseif( $shared_bad === null ) {
                    $shared_bad = $type;
                    $shared_why = 'a run of refused or refunded orders';
                }
            }

            // Trust has to be earned by something that names a buyer. A
            // network cannot vouch for the next person on it.
            // ...and by time. A count alone has no clock: three $2 downloads
            // on a stolen card auto-complete in minutes and satisfied it. A
            // regular has been around for a while by definition. An identity
            // whose first_seen is unknown is treated as brand new.
            $first     = (string) ( $row['first_seen'] ?? '' );
            $known_for = $first !== '' ? time() - (int) strtotime( $first ) : 0;

            if( self::is_precise( $type )
                && $reputation >= self::GOOD_REPUTATION
                && $orders >= self::TRUST_MIN_ORDERS
                && $known_for >= self::TRUST_MIN_AGE ) {
                $trusted = true;
            }

        }

        if( $has_chargeback ) {
            risk_context::add(
                'entity_chargeback',
                sprintf( 'The %s on this order is linked to a previous chargeback', self::type_label( $worst_bad ) )
            );
        } elseif( $has_denial ) {
            risk_context::add(
                'entity_denied',
                sprintf( 'The %s on this order was denied in a previous review', self::type_label( $worst_bad ) )
            );
        } elseif( $worst_bad !== null ) {
            risk_context::add(
                'entity_linked_bad',
                sprintf( 'The %s on this order has a poor history', self::type_label( $worst_bad ) )
            );
        } elseif( $shared_bad !== null ) {
            risk_context::add(
                'entity_linked_bad',
                sprintf( 'The %s on this order is shared with %s', self::type_label( $shared_bad ), $shared_why ),
                0.5
            );
        }

        // A reviewer vouched for this customer, and the shopper has proven
        // they are that customer by signing in to the account the email
        // belongs to. That stands in for the three orders and fourteen days a
        // returning customer otherwise has to accumulate: the reviewer has
        // done the work those were a proxy for.
        //
        // Only on proof. A pass read off a typed email is worth a hold
        // instead of a refusal (risk_recorder) and nothing more, so knowing a
        // regular's address cannot buy a stranger any trust.
        $trusted_why = 'Returning customer with a clean order history';

        if( ! $trusted && $proven !== '' && isset( $set['email'] ) && $set['email'] === self::normalize( 'email', $proven ) ) {
            foreach( [ 'email', 'email_root' ] as $type ) {
                if( isset( $rows[ $type ] ) && self::pass_until( $rows[ $type ] ) > 0 ) {
                    $trusted     = true;
                    $trusted_why = 'Signed-in customer a reviewer marked as trusted';
                    break;
                }
            }
        }

        // Trust is only meaningful in the absence of a bad mark. An identity
        // with both a clean streak and a chargeback is not a trusted customer,
        // and a pass does not change that: anything recorded after the
        // reviewer vouched still counts.
        if( $trusted && $worst_bad === null ) {
            risk_context::add( 'entity_trusted', $trusted_why );
        }

        return $rows;

    }

    /**
     * Human-readable label for an entity type.
     *
     * @since   1.9.0
     *
     * @param   string|null $type
     * @return  string
     */
    public static function type_label( $type ) {

        if( $type === null ) return 'identity';

        return isset( self::TYPES[ $type ] ) ? strtolower( self::TYPES[ $type ] ) : $type;

    }

}
