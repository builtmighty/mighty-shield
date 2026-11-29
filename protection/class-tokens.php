<?php
/**
 * Runtime token endpoint.
 *
 * The timing token and the device marker are both minted per visitor, and both
 * used to be rendered into the checkout HTML. That works right up until the
 * HTML is cached.
 *
 * Behind a full-page cache -- a hand-rolled Varnish tier with no WooCommerce
 * VCL, an aggressive LiteSpeed guest mode, a one-page-checkout plugin that put
 * the block somewhere is_checkout() does not match -- visitor B is served
 * visitor A's token. Removing the session binding would make the SIGNATURE
 * cache-safe and fix nothing, because the timestamp is the other half: a
 * cached page serves a stale one, so the elapsed time the timing check reads
 * is the age of the cache entry. Under a two-hour TTL every visitor silently
 * passes; over it every visitor silently fails. Both are the check not
 * working, and neither is visible to the merchant.
 *
 * Detecting it is not possible either. "This HTML came from a cache" and "this
 * shopper left the tab open for an hour" produce exactly the same elapsed
 * time on the server.
 *
 * So the tokens are minted here instead, on a route that is never cached. The
 * server-rendered values stay exactly where they were as a fallback: a store
 * with no cache in front of it behaves as it always did, a visitor who cannot
 * reach this route behaves as they always did, and only the cached store
 * changes. There is no new failure mode -- which is what makes this safe to
 * ship for a check that is on by default.
 *
 * @package MightyShield
 * @since   3.1.0
 */

namespace MightyShield\Protection;

use MightyShield\Includes\ip_utils;
use MightyShield\Includes\db;

defined( 'ABSPATH' ) || exit;

class tokens {

    /**
     * REST namespace and route.
     *
     * @since   3.1.0
     */
    const NS    = 'mightyshield/v1';
    const ROUTE = '/checkout-token';

    /**
     * How many mints one address may ask for per minute.
     *
     * Generous on purpose. This is a spam brake, not a security control --
     * the tokens it hands out are worth nothing on their own, and a cap tight
     * enough to matter to an attacker would be tight enough to break a busy
     * office's checkout. Compare the checkout cap, which is 20 an hour,
     * and note that a single shopper legitimately mints several of these
     * while editing a block checkout.
     *
     * @since   3.1.0
     */
    const MINTS_PER_MINUTE = 60;

    /**
     * Construct.
     *
     * @since   3.1.0
     */
    public function __construct() {

        add_action( 'rest_api_init', [ $this, 'register' ] );

    }

    /**
     * Register the route.
     *
     * @since   3.1.0
     */
    public function register() {

        register_rest_route(
            self::NS,
            self::ROUTE,
            [
                'methods'             => 'GET',
                'callback'            => [ $this, 'serve' ],
                // Anonymous shoppers are the entire audience. The response
                // contains nothing a visitor could not already read out of
                // the checkout page they are standing on.
                'permission_callback' => '__return_true',
            ]
        );

    }

    /**
     * Mint this visitor's tokens.
     *
     * @since   3.1.0
     *
     * @return  \WP_REST_Response
     */
    public function serve() {

        nocache_headers();

        $ip = ip_utils::get_client_ip();

        if( $ip !== '' ) {

            $count = (int) db::increment_rate_limit( md5( ip_utils::rate_key( $ip ) . '|token' ), 'token', MINUTE_IN_SECONDS );

            if( $count > self::MINTS_PER_MINUTE ) {

                // 429 and nothing else. The caller falls back to whatever the
                // page rendered, which is where it would have been anyway.
                return new \WP_REST_Response( [ 'error' => 'rate_limited' ], 429 );

            }

        }

        // A custom route does not get a WooCommerce session for free, and
        // both tokens bind to one.
        if( function_exists( 'WC' ) && WC()->session && ! WC()->session->has_session() ) {
            WC()->session->set_customer_session_cookie( true );
        }

        self::set_device_cookie();

        return new \WP_REST_Response(
            [
                'ct'  => checkout_timing::generate_token(),
                'dev' => device_fingerprint::marker(),
            ],
            200
        );

    }

    /**
     * Give this browser a first-party id, if it has not got one.
     *
     * Set here and nowhere else. A Set-Cookie on the checkout page would be a
     * cache-correctness bug of its own -- some CDNs strip it, others cache it
     * and hand one visitor's id to everyone -- and this route is the one
     * place guaranteed never to be cached.
     *
     * @since   3.1.0
     */
    private static function set_device_cookie() {

        if( headers_sent() ) return;

        $id = isset( $_COOKIE['mshield_dv'] ) ? (string) $_COOKIE['mshield_dv'] : '';

        if( strlen( $id ) === 32 && ctype_xdigit( $id ) ) return;

        $id = bin2hex( random_bytes( 16 ) );

        setcookie(
            'mshield_dv',
            $id,
            [
                'expires'  => time() + ( 30 * DAY_IN_SECONDS ),
                'path'     => COOKIEPATH ? COOKIEPATH : '/',
                'domain'   => COOKIE_DOMAIN,
                'secure'   => is_ssl(),
                'httponly' => true,
                'samesite' => 'Lax',
            ]
        );

        // So device_key() sees it on this request too.
        $_COOKIE['mshield_dv'] = $id;

    }

    /**
     * Hand the collector the URL to mint from.
     *
     * Called from both enqueue sites -- the classic checkout's and the block
     * checkout's -- so there is one definition of what the front end is told.
     *
     * @since   3.1.0
     *
     * @param   string  $handle     Script handle to attach to.
     */
    public static function localize( $handle ) {

        wp_localize_script( $handle, 'mshieldTokenCfg', [ 'url' => self::url() ] );

    }

    /**
     * The URL the front end fetches.
     *
     * @since   3.1.0
     *
     * @return  string
     */
    public static function url() {

        return rest_url( self::NS . self::ROUTE );

    }

}
