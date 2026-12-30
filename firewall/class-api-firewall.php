<?php
/**
 * API Firewall.
 *
 * Blocks non-whitelisted IPs from accessing WooCommerce Store API
 * cart and checkout endpoints.
 *
 * @package MightyShield
 * @since   1.0.0
 */
namespace MightyShield\Firewall;

defined( 'ABSPATH' ) || exit;

use MightyShield\Includes\ip_utils;
use MightyShield\Includes\db;
use MightyShield\Includes\settings;

class api_firewall {

    /**
     * Protected route patterns.
     *
     * The Store API only, and deliberately so. The legacy WooCommerce REST API
     * (/wc/v1../wc/v3, and /wc-api/ which is not a REST route at all and never
     * reaches this filter) is NOT covered, which is worth stating plainly
     * rather than leaving to be discovered: those routes require a signed key
     * pair, so they are not the anonymous surface this exists to shut, and they
     * are how ShipStation, an ERP or a mobile app talks to the store. Blocking
     * them by IP would break the integrations a merchant cannot see from here
     * while adding nothing against the card testers this was built for, who use
     * the unauthenticated checkout.
     *
     * A store that does want them covered can say so through the filter below;
     * it is not something to decide on a merchant's behalf.
     *
     * @since   1.0.0
     */
    private const PROTECTED_PATTERNS = [
        // In any capitals, because WordPress serves them that way.
        '#^/wc/store(/v\d+)?/cart#i',
        '#^/wc/store(/v\d+)?/checkout#i',
    ];

    /**
     * Construct.
     *
     * @since   1.0.0
     */
    public function __construct() {

        // Check if Store API blocking is enabled.
        if( settings::get( 'mshield_block_store_api' ) !== 'yes' ) return;

        // Hook into REST API dispatch at earliest priority.
        add_filter( 'rest_pre_dispatch', [ $this, 'intercept_request' ], 1, 3 );

    }

    /**
     * Intercept REST API requests.
     *
     * @since   1.0.0
     *
     * @param   mixed            $result     Response to replace the requested version with.
     * @param   \WP_REST_Server  $server     Server instance.
     * @param   \WP_REST_Request $request    Request used to generate the response.
     * @return  mixed|\WP_Error
     */
    public function intercept_request( $result, $server, $request ) {

        // Get the route.
        $route = $request->get_route();

        // Check if this is a protected route.
        if( ! $this->is_protected_route( $route ) ) {
            return $result;
        }

        // Only the "whitelist" mode blanket-blocks the Store API (for classic
        // checkout stores where real customers never use it). In "blocklist"
        // mode, real shoppers are allowed and only blocklisted IPs are stopped
        // (handled by ip_blocklist), so block-based checkout keeps working.
        if( settings::get( 'mshield_firewall_mode' ) !== 'whitelist' ) {
            return $result;
        }

        // Whitelist mode exists for classic-checkout stores, where no real
        // shopper ever touches the Store API. On a store whose checkout IS the
        // block one, the same setting turns every customer away -- and not only
        // at checkout: these patterns cover /cart too, so add-to-cart and the
        // mini-cart break with it.
        //
        // That was the shipped default, and this store's own log recorded 84
        // denials across 8 addresses in a week before anybody noticed. So the
        // mode still means what it says; it simply no longer applies to a
        // checkout the shoppers are using. Everything else -- the blocklist, the
        // scoring ladder, every layer -- still runs.
        if( \MightyShield\Admin\admin_page::uses_block_checkout() ) {
            return $result;
        }

        // Get client IP.
        $ip = ip_utils::get_client_ip();

        // Check if whitelisted.
        if( ip_whitelist::is_whitelisted( $ip, 'firewall' ) ) {
            return $result;
        }

        // Whitelisted WP user or role bypasses the firewall.
        $uid = get_current_user_id();
        if( $uid && ( ip_whitelist::is_user_whitelisted( $uid, 'firewall' ) || ip_whitelist::is_role_whitelisted( $uid, 'firewall' ) ) ) {
            return $result;
        }

        // Allow logged-in admins/shop managers.
        if( is_user_logged_in() && current_user_can( 'manage_woocommerce' ) ) {
            return $result;
        }

        // Block the request.
        db::log_event( $ip, $route, 'blocked', 'Store API access denied — IP not whitelisted' );

        return new \WP_Error(
            'mighty_shield_blocked',
            __( 'Access denied.', 'mighty-shield' ),
            [ 'status' => 403 ]
        );

    }

    /**
     * Check if a route matches protected patterns.
     *
     * @since   1.0.0
     *
     * @param   string  $route  REST API route.
     * @return  bool
     */
    private function is_protected_route( $route ) {

        /**
         * Which REST routes the firewall covers.
         *
         * For stores that do want the legacy REST API behind the same IP rules
         * — see the note on PROTECTED_PATTERNS for why it is not there by
         * default, and check what talks to your store before adding it.
         *
         * @since 3.0.0
         *
         * @param string[] $patterns Array of preg patterns.
         * @param string   $route    The route being dispatched.
         */
        $patterns = apply_filters( 'mshield_protected_rest_routes', self::PROTECTED_PATTERNS, $route );

        foreach( (array) $patterns as $pattern ) {
            if( is_string( $pattern ) && $pattern !== '' && preg_match( $pattern, $route ) ) {
                return true;
            }
        }

        return false;

    }

}
