<?php
/**
 * Gateway capability layer.
 *
 * Phases 1-3 are deliberately processor-agnostic — they run entirely on data
 * available before payment, so they behave identically on every store. This is
 * the one place that knows about specific gateways, and everything it offers is
 * additive: a store on an unsupported processor still gets the full scoring
 * pipeline and the full response ladder, just without the step-up challenge or
 * card signals.
 *
 * That is why the unsupported case is not an afterthought. Across a fleet of
 * stores running different processors, "this gateway cannot do 3-D Secure" has
 * to degrade to "no challenge" and never to "checkout broken".
 *
 * Resolution is by adapter, not by a flat list, so adding a processor means
 * adding one class rather than editing several arrays that can fall out of step
 * with each other.
 *
 * @package MightyShield
 * @since   1.9.0
 */
namespace MightyShield\Includes;

defined( 'ABSPATH' ) || exit;

use MightyShield\Includes\Gateways\adapter_null;

class gateways {

    /**
     * Registered adapters, most specific first.
     *
     * @since   1.9.0
     */
    const ADAPTERS = [
        '\MightyShield\Includes\Gateways\adapter_stripe',
        '\MightyShield\Includes\Gateways\adapter_skyverge',
    ];

    /**
     * Processors MightyShield has specifically been built for.
     *
     * Grouped by brand rather than by gateway ID, because several IDs are the
     * same processor: `stripe` and `stripe_cc` are the official and Payment
     * Plugins builds of Stripe with identical capability, and Braintree ships
     * a card gateway and a PayPal gateway off one framework.
     *
     * Only the NAMES live here. What each one can do is read back from
     * supports(), so this list cannot promise a capability the adapters do not
     * actually implement.
     *
     * It is a floor, not a ceiling: a gateway MightyShield has never heard of
     * can be taught through the mshield_gateway_supports / mshield_request_3ds
     * / mshield_ai_authorize_only filters.
     *
     * @since   1.9.3
     */
    const SUPPORTED = [

        'stripe' => [
            'label'   => 'Stripe',
            'ids'     => [ 'stripe', 'stripe_cc' ],
            'plugins' => [
                'WooCommerce Stripe Gateway'      => 'stripe',
                'Payment Plugins for Stripe'      => 'stripe_cc',
            ],
        ],

        'woopayments' => [
            'label'   => 'WooPayments',
            'ids'     => [ 'woocommerce_payments' ],
            'plugins' => [ 'WooPayments' => 'woocommerce_payments' ],
        ],

        'square' => [
            'label'   => 'Square',
            'ids'     => [ 'square_credit_card' ],
            'plugins' => [ 'WooCommerce Square' => 'square_credit_card' ],
        ],

        // The one that matters is the gateway ID, not the brand on the box.
        // Several different Authorize.Net plugins exist for WooCommerce and
        // they register different gateway IDs; only the one below carries the
        // card results MightyShield reads. A store on any of the others gets
        // every pre-payment check and none of the card ones, which looks like
        // a bug and is not one -- hence naming the plugin on the Payment tab.
        'authorize_net' => [
            'label'   => 'Authorize.Net',
            'ids'     => [ 'authorize_net_cim_credit_card' ],
            'plugins' => [ 'Authorize.Net Gateway (CIM)' => 'authorize_net_cim_credit_card' ],
        ],

        // Braintree is PayPal's enterprise product and is branded as such. The
        // KEY stays 'braintree': it is what the gateway IDs and the stored
        // capability report are keyed on, and renaming it would orphan both.
        'braintree' => [
            'label'   => 'PayPal Enterprise',
            'ids'     => [ 'braintree_credit_card', 'braintree_paypal' ],
            'plugins' => [ 'PayPal Powered by Braintree' => 'braintree_credit_card' ],
        ],

        // Partial on purpose. PayPal fixes the capture decision when it creates
        // its own order, in a request fired by its JS button before the
        // WooCommerce order exists — so there is no moment at which MightyShield
        // could ask it to authorize instead. Approving and denying still work on
        // its orders when the merchant has set PayPal's own intent to Authorize.
        // The caveat the Payment tab shows for it lives in note().
        'paypal' => [
            'label'   => 'PayPal',
            'ids'     => [ 'ppcp-gateway' ],
            'plugins' => [ 'WooCommerce PayPal Payments' => 'ppcp-gateway' ],
        ],
    ];

    /**
     * Where each supported plugin can be found, keyed by the gateway ID the
     * plugin registers (the values of 'plugins' in SUPPORTED). Linked from the
     * plugin's name on the Payment tab.
     *
     * @since   3.1.0
     */
    const PLUGIN_PAGES = [
        'stripe'                        => 'https://wordpress.org/plugins/woocommerce-gateway-stripe/',
        'stripe_cc'                     => 'https://wordpress.org/plugins/woo-stripe-payment/',
        'woocommerce_payments'          => 'https://wordpress.org/plugins/woocommerce-payments/',
        'square_credit_card'            => 'https://wordpress.org/plugins/woocommerce-square/',
        'authorize_net_cim_credit_card' => 'https://woocommerce.com/products/authorize-net/',
        'braintree_credit_card'         => 'https://wordpress.org/plugins/woocommerce-gateway-paypal-powered-by-braintree/',
        'ppcp-gateway'                  => 'https://wordpress.org/plugins/woocommerce-paypal-payments/',
    ];

    /**
     * The page for the plugin that registers a gateway, or '' if unknown.
     *
     * @since   3.1.0
     *
     * @param   string  $gateway_id
     * @return  string
     */
    public static function plugin_page( $gateway_id ) {

        return self::PLUGIN_PAGES[ (string) $gateway_id ] ?? '';

    }

    /**
     * The caveat shown beside a brand on the Payment tab, if it has one.
     *
     * Kept out of SUPPORTED because a const cannot hold a __() call, and this
     * is a sentence a merchant reads.
     *
     * @since   3.0.0
     *
     * @param   string  $brand  Key in SUPPORTED.
     * @return  string          Empty when there is nothing to say.
     */
    private static function note( $brand ) {

        switch( $brand ) {
            case 'paypal':
                return __( 'Held orders can be captured or voided, but only if PayPal\'s own intent is set to Authorize. MightyShield cannot switch it per order.', 'mighty-shield' );
        }

        return '';

    }

    /**
     * The supported list, with what each brand can do and whether you have it.
     *
     * @since   1.9.3
     *
     * @return  array   brand => [ label, 3ds, auth_only, card_signals, declines, active, note ]
     */
    /**
     * Words that identify a processor in a plugin's own header.
     *
     * Order matters: a plugin is attributed to the FIRST brand it matches, so
     * Braintree sits above PayPal. "WooCommerce PayPal Powered by Braintree"
     * mentions both and belongs under Braintree.
     *
     * @since   3.1.0
     */
    const BRAND_WORDS = [
        'braintree'     => [ 'braintree' ],
        'woopayments'   => [ 'woopayments', 'woocommerce payments' ],
        'authorize_net' => [ 'authorize.net', 'authorize net', 'authorizenet', 'authorize-net' ],
        'stripe'        => [ 'stripe' ],
        'square'        => [ 'square' ],
        'paypal'        => [ 'paypal' ],
    ];

    /**
     * Active plugins, grouped by the processor their name mentions.
     *
     * Several plugins exist for most of these processors and they register
     * different gateway IDs. MightyShield reads card results from one ID per
     * processor, so a store can have Authorize.Net installed, taking payments
     * perfectly well, and get no card checks at all -- because the plugin it
     * uses is not the one the adapter matches. From the merchant's side that
     * looks like a fault here.
     *
     * unsupported_active() answers the same question from the live checkout,
     * which is the stronger signal but only speaks once a gateway is
     * configured and available. This one speaks as soon as a plugin is
     * switched on, which is when the merchant is actually choosing.
     *
     * It reports what is installed and does not guess which is "wrong": that
     * is for the merchant to read against the supported gateway ID on the
     * tile. Naming a plugin as incorrect on a header match would be a guess
     * about somebody's payment setup.
     *
     * @since   3.1.0
     *
     * @return  array   brand => [ plugin name, ... ]
     */
    public static function plugins_by_brand() {

        if( ! function_exists( 'get_plugins' ) ) {
            $file = ABSPATH . 'wp-admin/includes/plugin.php';
            if( ! is_readable( $file ) ) return [];
            require_once $file;
        }

        $active = (array) get_option( 'active_plugins', [] );

        if( is_multisite() ) {
            $active = array_merge( $active, array_keys( (array) get_site_option( 'active_sitewide_plugins', [] ) ) );
        }

        $all = get_plugins();
        $out = [];

        foreach( $active as $file ) {

            if( ! isset( $all[ $file ] ) ) continue;

            $name = isset( $all[ $file ]['Name'] ) ? (string) $all[ $file ]['Name'] : '';
            if( $name === '' ) continue;

            // Never report ourselves or WooCommerce core.
            $lower_file = strtolower( $file );
            if( strpos( $lower_file, 'mighty-shield/' ) === 0 ) continue;
            if( strpos( $lower_file, 'woocommerce/' ) === 0 ) continue;

            $haystack = strtolower( $name );

            foreach( self::BRAND_WORDS as $brand => $words ) {

                $hit = false;
                foreach( $words as $w ) {
                    if( strpos( $haystack, $w ) !== false ) { $hit = true; break; }
                }

                if( ! $hit ) continue;

                $out[ $brand ][ $name ] = $name;
                break;

            }

        }

        foreach( $out as $brand => $names ) {
            $list = array_values( $names );
            sort( $list );
            $out[ $brand ] = $list;
        }

        return $out;

    }

    /**
     * Payment methods live at checkout that MightyShield has no adapter for.
     *
     * The Payment tab can say what IS supported from the table above. It could
     * not say what is NOT, and that is the question a merchant actually has:
     * "I have Authorize.Net, so why am I getting no card checks?" The usual
     * answer is that their Authorize.Net plugin is one of the several that
     * register a different gateway ID.
     *
     * Read from the live checkout rather than from a list of plugin slugs. A
     * slug list would be a second thing to maintain and would go stale the
     * first time a plugin was renamed; the gateway ID is what every adapter
     * actually matches on, so it is also what is worth showing.
     *
     * @since   3.1.0
     *
     * @return  array   id => title, for enabled gateways with no adapter.
     */
    public static function unsupported_active() {

        $known = [];
        foreach( self::SUPPORTED as $meta ) {
            foreach( $meta['ids'] as $id ) $known[ $id ] = true;
        }

        $out = [];

        foreach( self::capability_report() as $id => $row ) {
            if( isset( $known[ $id ] ) ) continue;
            $out[ $id ] = isset( $row['title'] ) ? $row['title'] : $id;
        }

        return $out;

    }

    public static function supported_report() {

        $active = self::capability_report();
        $out    = [];

        foreach( self::SUPPORTED as $brand => $meta ) {

            $row = [
                'label'        => $meta['label'],
                'note'         => self::note( $brand ),
                // Which plugin provides each supported gateway ID. The Payment
                // tab names them because "Authorize.Net" on its own is not
                // enough to tell a merchant whether their Authorize.Net is the
                // one this works with.
                'plugins'      => isset( $meta['plugins'] ) ? $meta['plugins'] : [],
                'ids'          => $meta['ids'],
                '3ds'          => false,
                'auth_only'    => false,
                'card_signals' => false,
                'declines'     => false,
                'active'       => false,
            ];

            foreach( $meta['ids'] as $id ) {

                // Derived, never restated. If an adapter drops a capability
                // this row stops claiming it on the next page load.
                foreach( [ '3ds', 'auth_only', 'card_signals', 'declines' ] as $cap ) {
                    if( self::supports( $cap, $id ) ) $row[ $cap ] = true;
                }

                // capability_report() lists only gateways available at
                // checkout, which is the honest test for "you have this" —
                // enabled but unavailable (wrong currency, wrong country)
                // would otherwise read as working.
                if( isset( $active[ $id ] ) ) $row['active'] = true;

            }

            $out[ $brand ] = $row;

        }

        return $out;

    }

    /**
     * Start every adapter listening.
     *
     * @since   1.9.0
     */
    public static function listen() {

        foreach( self::ADAPTERS as $adapter ) {
            if( class_exists( $adapter ) ) $adapter::listen();
        }

    }

    /**
     * The adapter responsible for a gateway.
     *
     * Always returns something. Falling back to the null adapter rather than
     * null means callers never have to guard, and an unknown processor takes
     * the same code path as a known one.
     *
     * @since   1.9.0
     *
     * @param   string  $gateway    Gateway ID.
     * @return  string  Adapter class name.
     */
    public static function adapter_for( $gateway ) {

        foreach( self::ADAPTERS as $adapter ) {

            if( ! class_exists( $adapter ) ) continue;

            if( \in_array( $gateway, $adapter::handles(), true ) ) return $adapter;

        }

        return adapter_null::class;

    }

    /**
     * Whether a gateway can do something.
     *
     * @since   1.9.0
     *
     * @param   string  $capability     3ds | card_signals | auth_only.
     * @param   string  $gateway        Gateway ID.
     * @return  bool
     */
    public static function supports( $capability, $gateway ) {

        // auth_only is answered by ai_capture rather than by an adapter. That
        // class shipped a version earlier with its own gateway lists and its
        // own hook/teardown machinery; routing the question here means callers
        // have one capability API even though there are two implementations
        // behind it. Folding ai_capture into a real adapter is a follow-up.
        if( $capability === 'auth_only' ) {

            return (bool) apply_filters(
                'mshield_gateway_supports',
                ai_capture::supports_auth_only( $gateway ),
                $capability,
                $gateway
            );

        }

        $adapter = self::adapter_for( $gateway );

        /**
         * Add support for a gateway MightyShield does not know.
         *
         * Pair a 3ds claim with the mshield_request_3ds action to do the work.
         *
         * @since 1.9.0
         *
         * @param bool   $supported
         * @param string $capability
         * @param string $gateway
         */
        return (bool) apply_filters(
            'mshield_gateway_supports',
            $adapter::supports( $capability, $gateway ),
            $capability,
            $gateway
        );

    }

    /**
     * Whether a gateway can be asked for 3-D Secure.
     *
     * @since   1.9.0
     *
     * @param   string  $gateway
     * @return  bool
     */
    public static function supports_3ds( $gateway ) {

        return self::supports( '3ds', $gateway );

    }

    /**
     * Whether any gateway available at checkout can do 3-D Secure.
     *
     * Drives the settings UI, so a merchant is never offered a challenge their
     * store cannot deliver.
     *
     * @since   1.9.0
     *
     * @return  bool
     */
    public static function any_supports_3ds() {

        return self::any_supports( '3ds' );

    }

    /**
     * Whether any active gateway can do something.
     *
     * Everything asks capability through here, so the filter that lets a store
     * teach MightyShield about an unknown gateway reaches every consumer. The
     * action layer used to ask ai_capture directly for auth_only, which meant
     * the Payment tab and the Blocking tab could give different answers about
     * the same processor.
     *
     * @since   1.9.4
     *
     * @param   string  $capability     3ds | card_signals | auth_only.
     * @return  bool
     */
    public static function any_supports( $capability ) {

        foreach( self::available() as $id => $title ) {
            if( self::supports( $capability, $id ) ) return true;
        }

        return false;

    }

    /**
     * What each available gateway can do, for the admin.
     *
     * @since   1.9.0
     *
     * @return  array   id => [ title, 3ds, card_signals, auth_only, adapter ]
     */
    public static function capability_report() {

        $out = [];

        foreach( self::available() as $id => $title ) {

            $adapter = self::adapter_for( $id );

            $out[ $id ] = [
                'title'        => $title,
                '3ds'          => self::supports( '3ds', $id ),
                'card_signals' => self::supports( 'card_signals', $id ),
                'auth_only'    => self::supports( 'auth_only', $id ),
                'declines'     => self::supports( 'declines', $id ),
                'adapter'      => substr( strrchr( $adapter, '\\' ), 1 ),
            ];

        }

        return $out;

    }

    /**
     * Gateways currently available at checkout.
     *
     * @since   1.9.0
     *
     * @return  array   id => title
     */
    /**
     * Every gateway ID WooCommerce has loaded, enabled or not.
     *
     * available() answers "can a customer pay with this right now", which is
     * the right test for the capability table. It is the wrong test for "is
     * this plugin here": a gateway that is installed but not yet configured is
     * absent from it, so a merchant setting Authorize.Net up would be told the
     * supported plugin was missing while they were looking at its settings
     * screen.
     *
     * Registered is the honest test for presence, because a plugin registers
     * its gateway on load whether or not the merchant has finished with it.
     *
     * @since   3.1.0
     *
     * @return  array   id => true
     */
    public static function registered_ids() {

        if( ! function_exists( 'WC' ) || ! WC()->payment_gateways() ) return [];

        $out = [];

        foreach( WC()->payment_gateways()->payment_gateways() as $id => $gateway ) {
            $out[ $id ] = true;
        }

        return $out;

    }

    private static function available() {

        if( ! function_exists( 'WC' ) || ! WC()->payment_gateways() ) return [];

        $out = [];

        foreach( WC()->payment_gateways()->get_available_payment_gateways() as $id => $gateway ) {
            $out[ $id ] = $gateway->get_title();
        }

        return $out;

    }

    /**
     * Ask the gateway to require 3-D Secure for one order.
     *
     * This is what gives the "challenged" risk level teeth. A real cardholder taps
     * through their bank's prompt and the sale completes; someone using a
     * stolen card cannot. It turns a false-positive-prone block into a
     * near-zero-cost test, and shifts chargeback liability to the issuer.
     *
     * @since   1.9.0
     *
     * @param   \WC_Order   $order
     * @return  bool    True only when a request was actually arranged.
     */
    public static function request_3ds( $order ) {

        $gateway = $order->get_payment_method();
        if( empty( $gateway ) ) return false;

        /**
         * Arrange 3-D Secure for a gateway MightyShield does not know natively.
         *
         * @since 1.9.0
         *
         * @param bool      $handled
         * @param \WC_Order $order
         * @param string    $gateway
         */
        if( apply_filters( 'mshield_request_3ds', false, $order, $gateway ) === true ) return true;

        $adapter = self::adapter_for( $gateway );

        return (bool) $adapter::request_3ds( $order );

    }

    /**
     * Tear down every adapter's per-order filters.
     *
     * @since   1.9.0
     */
    public static function teardown() {

        foreach( self::ADAPTERS as $adapter ) {
            if( class_exists( $adapter ) && method_exists( $adapter, 'teardown' ) ) $adapter::teardown();
        }

    }

}
