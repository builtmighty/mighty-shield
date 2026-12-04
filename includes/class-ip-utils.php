<?php
/**
 * IP Utilities.
 *
 * Shared IP detection and validation utility.
 *
 * @package MightyShield
 * @since   1.0.0
 */
namespace MightyShield\Includes;

defined( 'ABSPATH' ) || exit;

class ip_utils {

    /**
     * Cloudflare published edge IP ranges (IPv4 + IPv6).
     *
     * Source: https://www.cloudflare.com/ips/ (retrieved 2026-07-21).
     * Used to decide whether the CF-Connecting-IP header can be trusted.
     * Override via the `mshield_trusted_proxies` filter if the origin sits
     * behind a different CDN/reverse proxy.
     *
     * @since   1.3.0
     */
    const CLOUDFLARE_RANGES = [
        // IPv4.
        '173.245.48.0/20',
        '103.21.244.0/22',
        '103.22.200.0/22',
        '103.31.4.0/22',
        '141.101.64.0/18',
        '108.162.192.0/18',
        '190.93.240.0/20',
        '188.114.96.0/20',
        '197.234.240.0/22',
        '198.41.128.0/17',
        '162.158.0.0/15',
        '104.16.0.0/13',
        '104.24.0.0/14',
        '172.64.0.0/13',
        '131.0.72.0/22',
        // IPv6.
        '2400:cb00::/32',
        '2606:4700::/32',
        '2803:f800::/32',
        '2405:b500::/32',
        '2405:8100::/32',
        '2a06:98c0::/29',
        '2c0f:f248::/32',
    ];

    /**
     * Addresses that can only belong to something inside the perimeter.
     *
     * An attacker on the internet cannot make REMOTE_ADDR read as loopback or
     * RFC1918: those values mean the request genuinely arrived from the same
     * host or the same private network. That is what makes them safe to treat
     * as a proxy without the site owner having to enumerate anything, and it
     * covers the ordinary nginx/HAProxy/Varnish-in-front deployment.
     *
     * @since   2.0.0
     */
    const PRIVATE_RANGES = [
        '127.0.0.0/8',        // loopback
        '10.0.0.0/8',         // RFC1918
        '172.16.0.0/12',      // RFC1918
        '192.168.0.0/16',     // RFC1918
        '169.254.0.0/16',     // link-local
        '::1/128',            // IPv6 loopback
        'fc00::/7',           // IPv6 unique local
        'fe80::/10',          // IPv6 link-local
    ];

    /**
     * Egress ranges of the relays that put many unrelated people on one
     * address: iCloud Private Relay (run by Akamai, Cloudflare and Fastly)
     * and Cloudflare WARP.
     *
     * A refused checkout charges the network it came from, and on a relay
     * that network is everyone else on the relay. A single /48 of WARP egress can
     * collect thousands of refusals, so the next ordinary iPhone
     * shopper to come through it arrived "shared with a run of refused
     * orders". Extend or trim the list with the `mshield_shared_egress_ranges`
     * filter.
     *
     * @since   3.1.0
     */
    const SHARED_EGRESS_RANGES = [
        '104.28.0.0/16',      // Cloudflare: WARP and Private Relay
        '2a09:bac0::/29',     // Cloudflare: WARP and Private Relay
        '172.224.0.0/12',     // Akamai: Private Relay
        '2a02:26f7::/32',     // Akamai: Private Relay
        '2a04:4e41::/32',     // Fastly: Private Relay
    ];

    /**
     * Autonomous systems whose consumer traffic is a relay, for addresses the
     * ranges above miss. Read from the ASN database when one is installed.
     *
     * @since   3.1.0
     */
    const SHARED_EGRESS_ASNS = [
        13335,  // Cloudflare (WARP, Private Relay)
        36183,  // Akamai's network for Private Relay
    ];

    /**
     * Whether an address is a relay exit shared by many unrelated shoppers.
     *
     * Its history says nothing about the next person behind it, so it is not
     * used as an identity (entities::for_checkout(), for_order()) and is never
     * put on the blocklist from a review.
     *
     * @since   3.1.0
     *
     * @param   string  $ip
     * @return  bool
     */
    public static function is_shared_egress( $ip ) {

        static $seen = [];

        $ip = (string) $ip;
        if( ! filter_var( $ip, FILTER_VALIDATE_IP ) ) return false;
        if( isset( $seen[ $ip ] ) ) return $seen[ $ip ];

        $shared = false;

        /**
         * Filter the relay egress ranges whose addresses are not treated as
         * anyone's identity.
         *
         * @since 3.1.0
         * @param array $ranges CIDR ranges.
         */
        foreach( (array) apply_filters( 'mshield_shared_egress_ranges', self::SHARED_EGRESS_RANGES ) as $cidr ) {
            if( self::ip_in_cidr( $ip, (string) $cidr ) ) {
                $shared = true;
                break;
            }
        }

        // The ASN database knows relay exits the ranges do not list, since
        // the providers add new ones. A local read, already cached per
        // address for the order screen.
        if( ! $shared && class_exists( __NAMESPACE__ . '\ip_data' ) ) {

            $row = ip_data::get_or_fetch( $ip );
            $asn = is_array( $row ) ? (int) ltrim( strtoupper( (string) ( $row['asname'] ?? '' ) ), 'AS' ) : 0;

            if( $asn && \in_array( $asn, array_map( 'intval', (array) apply_filters( 'mshield_shared_egress_asns', self::SHARED_EGRESS_ASNS ) ), true ) ) {
                $shared = true;
            }

        }

        /**
         * Filter whether an address is treated as a shared relay exit.
         *
         * @since 3.1.0
         * @param bool   $shared
         * @param string $ip
         */
        $shared = (bool) apply_filters( 'mshield_is_shared_egress', $shared, $ip );

        $seen[ $ip ] = $shared;

        return $shared;

    }

    /**
     * The address a stored order was really placed from.
     *
     * The recorder writes what get_client_ip() resolved onto the order as
     * _mshield_ip. WooCommerce's own customer IP is whatever X-Real-IP or
     * X-Forwarded-For said, which is whatever the shopper said, and every
     * reader that used it -- the network signals, the order panel's Block,
     * the log rows -- could be pointed at an address of the attacker's
     * choosing with one header. The fallback is for orders rated before the
     * meta existed, where the header is all there is.
     *
     * @since   3.0.0
     *
     * @param   \WC_Order   $order
     * @return  string
     */
    public static function order_ip( $order ) {

        if( ! is_object( $order ) || ! method_exists( $order, 'get_meta' ) ) return '';

        $ip = (string) $order->get_meta( '_mshield_ip' );

        if( $ip === '' && method_exists( $order, 'get_customer_ip_address' ) ) {
            $ip = (string) $order->get_customer_ip_address();
        }

        return $ip;

    }

    /**
     * The key a per-address counter or block is kept under.
     *
     * The address itself for IPv4. For IPv6 the /64, because a subscriber is
     * handed at least that much and can put a fresh address on every
     * request without a proxy: keyed on the exact address, the decline
     * counter, the temporary block and the checkout rate limit were all
     * defeated from one home connection. The identity graph already treats
     * IPv6 this way (a /48, coarser still); this is the same idea for the
     * short-lived counters. The log keeps the exact address.
     *
     * @since   3.0.0
     *
     * @param   string  $ip
     * @return  string
     */
    public static function rate_key( $ip ) {

        $ip = (string) $ip;

        if( ! filter_var( $ip, FILTER_VALIDATE_IP, FILTER_FLAG_IPV6 ) ) return $ip;

        $bin = @inet_pton( $ip );
        if( $bin === false || strlen( $bin ) !== 16 ) return $ip;

        return inet_ntop( substr( $bin, 0, 8 ) . str_repeat( "\0", 8 ) ) . '/64';

    }

    /**
     * Whether an address is loopback or private.
     *
     * @since   2.0.0
     *
     * @param   string  $ip
     * @return  bool
     */
    public static function is_private( $ip ) {

        if( ! filter_var( $ip, FILTER_VALIDATE_IP ) ) return false;

        foreach( self::PRIVATE_RANGES as $cidr ) {
            if( self::ip_in_cidr( $ip, $cidr ) ) return true;
        }

        return false;

    }

    /**
     * Get client IP address.
     *
     * Resolution order (most trustworthy first):
     *   1. A custom header named by the MSHIELD_IP_HEADER constant, if defined
     *      — but ONLY when the connection itself came from a trusted proxy or
     *      from inside the perimeter (loopback / RFC1918), and reading the
     *      chain from the right so the attacker-controlled leftmost hop is not
     *      what gets returned.
     *   2. Cloudflare's CF-Connecting-IP header — but ONLY when the connection
     *      actually reached us from a Cloudflare edge IP (REMOTE_ADDR is inside
     *      a trusted-proxy range). This prevents header spoofing.
     *   3. REMOTE_ADDR (the raw TCP peer).
     *
     * The client-suppliable X-Forwarded-For / X-Real-IP headers are NEVER
     * trusted by default: behind Cloudflare the attacker controls the left-most
     * XFF value (Cloudflare appends, it does not replace), which previously let
     * a spoofed header defeat the blocklist / rate limiter and impersonate
     * whitelisted IPs.
     *
     * Every IP-keyed control in the plugin — the blocklist, the rate limiter,
     * the velocity counters, the temporary blocks, the geo signals and the
     * allowlist — rests on this function. A header trusted here is a header
     * that turns all of them off.
     *
     * @since   1.0.0
     * @since   1.3.0 Cloudflare-aware; stopped trusting X-Forwarded-For/X-Real-IP.
     * @since   2.0.0 MSHIELD_IP_HEADER now requires a trusted or internal connection,
     *                and the chain is read right-to-left.
     *
     * @return  string  Client IP address.
     */
    public static function get_client_ip() {

        $remote = isset( $_SERVER['REMOTE_ADDR'] )
            ? sanitize_text_field( wp_unslash( $_SERVER['REMOTE_ADDR'] ) )
            : '';

        // 1. Explicit override header for bespoke proxy setups — but only from
        //    a connection that could legitimately be carrying one.
        if( defined( 'MSHIELD_IP_HEADER' ) && MSHIELD_IP_HEADER ) {

            $key = 'HTTP_' . strtoupper( str_replace( '-', '_', MSHIELD_IP_HEADER ) );

            if( ! empty( $_SERVER[ $key ] ) ) {

                // The gate this branch was missing. Without it the header was
                // honoured whoever sent it, so pointing the constant at a
                // client-suppliable header — X-Forwarded-For being the obvious
                // one — handed every visitor the ability to choose their own
                // IP, and with it the blocklist, the rate limiter, the velocity
                // counters and any allowlisted address.
                if( self::is_trusted_proxy( $remote ) || self::is_private( $remote ) ) {

                    $client = self::client_from_chain( sanitize_text_field( wp_unslash( $_SERVER[ $key ] ) ) );
                    if( $client !== '' ) return $client;

                }

            }

        }

        // 2. Cloudflare connecting IP, trusted only when we sit behind Cloudflare.
        if( ! empty( $_SERVER['HTTP_CF_CONNECTING_IP'] ) && self::is_trusted_proxy( $remote ) ) {
            $cf = sanitize_text_field( wp_unslash( $_SERVER['HTTP_CF_CONNECTING_IP'] ) );
            if( filter_var( $cf, FILTER_VALIDATE_IP ) ) {
                return $cf;
            }
        }

        // 3. Raw connection IP.
        if( filter_var( $remote, FILTER_VALIDATE_IP ) ) {
            return $remote;
        }

        return '0.0.0.0';

    }

    /**
     * Pick the client out of a proxy header's value.
     *
     * Reads RIGHT to left, skipping hops that are themselves a proxy, and
     * returns the first address that is not one. The direction is the whole
     * point: each hop APPENDS to a forwarded-for chain, so the leftmost entry
     * is whatever the original caller sent and is therefore the one value in
     * the header an attacker fully controls. Taking it — which is what this
     * did — is the spoof, even behind a proxy that is genuinely trusted.
     *
     * A single-value header (True-Client-IP, CF-Connecting-IP) has one entry,
     * so the same walk returns it unchanged.
     *
     * If every hop looks like a proxy the leftmost valid address is returned
     * rather than nothing. That case is an entirely internal chain, where the
     * caller has already established the connection came from inside; giving up
     * would collapse every visitor onto the proxy's own address, and a store
     * whose customers all share one IP rate-limits itself shut.
     *
     * @since   2.0.0
     *
     * @param   string  $value  Raw header value.
     * @return  string  Client IP, or '' if the header held none.
     */
    private static function client_from_chain( $value ) {

        $parts = array_map( 'trim', explode( ',', $value ) );
        $valid = [];

        foreach( $parts as $part ) {
            if( filter_var( $part, FILTER_VALIDATE_IP ) ) $valid[] = $part;
        }

        if( empty( $valid ) ) return '';

        foreach( array_reverse( $valid ) as $candidate ) {
            if( self::is_trusted_proxy( $candidate ) ) continue;
            if( self::is_private( $candidate ) ) continue;
            return $candidate;
        }

        return $valid[0];

    }

    /**
     * Determine whether an IP belongs to a trusted upstream proxy (Cloudflare
     * by default). Only requests arriving from these edges may present a
     * trusted CF-Connecting-IP header.
     *
     * @since   1.3.0
     *
     * @param   string  $ip     Connection IP to test (usually REMOTE_ADDR).
     * @return  bool
     */
    public static function is_trusted_proxy( $ip ) {

        if( ! filter_var( $ip, FILTER_VALIDATE_IP ) ) return false;

        /**
         * Filter the list of trusted proxy IP ranges (CIDR or bare IPs).
         *
         * @since 1.3.0
         * @param array $ranges Trusted proxy ranges. Defaults to Cloudflare's.
         */
        $ranges = apply_filters( 'mshield_trusted_proxies', self::CLOUDFLARE_RANGES );

        foreach( (array) $ranges as $cidr ) {

            if( strpos( (string) $cidr, '/' ) === false ) {
                if( $cidr === $ip ) return true;
                continue;
            }

            if( self::ip_in_cidr( $ip, $cidr ) ) return true;

        }

        return false;

    }

    /**
     * Check if an IP is within a CIDR range.
     *
     * @since   1.0.0
     * @since   1.3.0 Address families must match; guard against out-of-range
     *                masks (previously a v4 IP vs a v6 CIDR threw an
     *                ArithmeticError and fatally errored checkout).
     *
     * @param   string  $ip     IP address to check.
     * @param   string  $cidr   CIDR notation (e.g., 192.168.1.0/24).
     * @return  bool
     */
    public static function ip_in_cidr( $ip, $cidr ) {

        // Split CIDR.
        $parts = explode( '/', $cidr );
        if( count( $parts ) !== 2 ) return false;

        list( $subnet, $mask ) = $parts;
        $mask = (int) $mask;

        // Validate.
        if( ! filter_var( $subnet, FILTER_VALIDATE_IP ) ) return false;
        if( ! filter_var( $ip, FILTER_VALIDATE_IP ) ) return false;

        $ip_is_v6     = (bool) filter_var( $ip, FILTER_VALIDATE_IP, FILTER_FLAG_IPV6 );
        $subnet_is_v6 = (bool) filter_var( $subnet, FILTER_VALIDATE_IP, FILTER_FLAG_IPV6 );

        // A v4 address is never inside a v6 range and vice versa.
        if( $ip_is_v6 !== $subnet_is_v6 ) return false;

        // Handle IPv6.
        if( $ip_is_v6 ) {
            if( $mask < 0 || $mask > 128 ) return false;
            return self::ipv6_in_cidr( $ip, $subnet, $mask );
        }

        // IPv4 comparison.
        if( $mask < 0 || $mask > 32 ) return false;

        $ip_long     = ip2long( $ip );
        $subnet_long = ip2long( $subnet );
        if( $ip_long === false || $subnet_long === false ) return false;

        $mask_long = ( 0 === $mask ) ? 0 : ( -1 << ( 32 - $mask ) );

        return ( $ip_long & $mask_long ) === ( $subnet_long & $mask_long );

    }

    /**
     * Check if an IPv6 address is within a CIDR range.
     *
     * @since   1.0.0
     *
     * @param   string  $ip     IPv6 address.
     * @param   string  $subnet IPv6 subnet.
     * @param   int     $mask   Subnet mask bits.
     * @return  bool
     */
    private static function ipv6_in_cidr( $ip, $subnet, $mask ) {

        $ip_bin     = inet_pton( $ip );
        $subnet_bin = inet_pton( $subnet );

        if( $ip_bin === false || $subnet_bin === false ) return false;

        // Build bitmask.
        $mask_bin = str_repeat( 'f', intdiv( $mask, 4 ) );
        $remainder = $mask % 4;
        if( $remainder > 0 ) {
            $mask_bin .= dechex( 0xF << ( 4 - $remainder ) & 0xF );
        }
        $mask_bin = str_pad( $mask_bin, 32, '0' );
        $mask_bin = pack( 'H*', $mask_bin );

        return ( $ip_bin & $mask_bin ) === ( $subnet_bin & $mask_bin );

    }

}
