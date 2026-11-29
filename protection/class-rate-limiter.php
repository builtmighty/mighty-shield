<?php
/**
 * Rate Limiter.
 *
 * Per-IP rate limiting for checkout attempts on classic checkout.
 *
 * @package MightyShield
 * @since   1.0.0
 */
namespace MightyShield\Protection;

defined( 'ABSPATH' ) || exit;

use MightyShield\Includes\ip_utils;
use MightyShield\Includes\db;
use MightyShield\Includes\settings;
use MightyShield\Includes\risk_context;
use MightyShield\Includes\response;

class rate_limiter {

    /**
     * Construct.
     *
     * @since   1.0.0
     */
    public function __construct() {

        // Check on classic checkout submission.
        add_action( 'woocommerce_checkout_process', [ $this, 'check_checkout_rate' ], 1 );

    }

    /**
     * Check checkout rate limit.
     *
     * Fires at the very start of checkout processing.
     *
     * @since   1.0.0
     */
    public function check_checkout_rate() {

        self::assess_checkout_rate( ip_utils::get_client_ip(), 'classic_checkout' );

    }

    /**
     * Score one checkout attempt against the per-address cap.
     *
     * One method, two checkouts. This logic was written twice -- once here and
     * once inside store_api::validate() -- and the copies had already drifted:
     * the block checkout charged rate_limited on top of ip_temp_blocked while
     * classic charged only the block. Two thin adapters over one assessor is
     * how cookie_check already handles the same problem.
     *
     * @since   3.1.0
     *
     * @param   string  $ip         Client IP.
     * @param   string  $source     Log label: 'classic_checkout' or 'store_api'.
     */
    public static function assess_checkout_rate( $ip, $source ) {

        // A temporary block costs trust; it does not turn anyone away.
        //
        // It is MightyShield's own inference -- five declined cards in an hour,
        // a browser that declared itself automated -- and it is keyed on an IP
        // address, which behind a carrier NAT, an office or a campus is
        // hundreds of unrelated people. Refusing on it meant one shopper
        // working through three cards locked out everybody sharing their
        // address for a day. At 60 trust it still drops a first-time order
        // into High on its own, which is a hold and a look from a human.
        //
        // The floor came off this signal earlier; the refusal here outlived it
        // and was doing the same job by another route.
        //
        // A blocked address is not ALSO counted against the rate limit: the
        // two are the same evidence.
        if( self::is_temp_blocked( $ip ) ) {

            risk_context::add( 'ip_temp_blocked', 'IP is under a temporary block' );

            db::log_event( $ip, $source, 'flagged', 'Temporarily blocked IP' );

            return;

        }

        $limit  = (int) settings::get( 'mshield_rate_checkout_limit' );
        $window = (int) settings::get( 'mshield_rate_checkout_window' );

        // A cap of zero or less is not a cap of zero attempts.
        if( $limit < 1 ) return;

        $count = db::increment_rate_limit( md5( ip_utils::rate_key( $ip ) . '|checkout' ), 'checkout', $window );

        if( $count <= $limit ) return;

        // Confidence scales with how far PAST the cap the address is, not with
        // the bare fact that it crossed.
        //
        // Twenty-one checkout attempts in an hour from one address is a busy
        // office, a campus or a carrier NAT -- hundreds of unrelated people
        // behind one IPv4. Two hundred is a script. Until now both scored
        // identically, and at the old weight of 80 either one landed inside
        // the rejected band on its own, so on a store that had switched
        // enforcement on the office got turned away with the same
        // "we were unable to process your payment" the card tester got.
        //
        // The key stays the bare address on purpose. Narrowing it to IP+email
        // or IP+user-agent would weaken the counter against the one attack it
        // exists for -- varying exactly those dimensions is the card tester's
        // whole method -- while still catching the NAT that happens to share
        // one of them. So narrow the CLAIM, not the key. address_fake does the
        // same thing for the same reason; see signals::CATALOG.
        $confidence = min( 1.0, ( $count - $limit ) / max( 1, $limit ) );

        risk_context::add( 'rate_limited', "Checkout rate limit exceeded: {$count}/{$limit}", $confidence );

        db::log_event( $ip, $source, 'rate_limited', "Checkout rate limit exceeded: {$count}/{$limit}" );

    }

    /**
     * Check if an IP is temporarily blocked.
     *
     * @since   1.0.0
     *
     * @param   string  $ip     IP address.
     * @return  bool
     */
    public static function is_temp_blocked( $ip ) {

        // Whitelisted IPs are never treated as temp-blocked, even if a
        // transient was set before the IP was whitelisted.
        if( \MightyShield\Firewall\ip_whitelist::is_whitelisted( $ip, 'firewall' ) ) return false;

        $key = 'mshield_tempblock_' . md5( ip_utils::rate_key( $ip ) );
        return (bool) get_transient( $key );

    }

    /**
     * Temporarily block an IP.
     *
     * @since   1.0.0
     *
     * @param   string  $ip         IP address to block.
     * @param   string  $reason     Reason for the block.
     * @param   int     $duration   Seconds; the configured block length when 0.
     */
    public static function temp_block_ip( $ip, $reason = '', $duration = 0 ) {

        $duration = (int) $duration > 0 ? (int) $duration : (int) settings::get( 'mshield_temp_block_duration' );
        // Keyed on the address for IPv4 and the /64 for IPv6, like every
        // per-address counter: see ip_utils::rate_key().
        $key      = 'mshield_tempblock_' . md5( ip_utils::rate_key( $ip ) );

        set_transient( $key, [
            'ip'      => $ip,
            'reason'  => $reason,
            'blocked' => time(),
        ], $duration );

        db::log_event( $ip, 'system', 'blocked', 'Temporary block: ' . $reason );

    }

}
