<?php
/**
 * The Needs Review order status, which is what holding an order means.
 *
 * MightyShield used to park suspicious orders On hold. WooCommerce reads that
 * as "waiting for the money", so staff got a New order email, the app
 * announced a sale and gateways acted on it. Needs Review means one thing.
 *
 * Loaded whether or not protection is switched on: WooCommerce leaves orders
 * whose status is not registered out of its lists, so an order held last week
 * would vanish the moment the switch was turned off.
 *
 * @package MightyShield
 * @since   3.2.0
 */
namespace MightyShield\Includes;

defined( 'ABSPATH' ) || exit;

class hold {

    /**
     * The status, as WooCommerce's order methods spell it.
     *
     * @since   3.2.0
     */
    const STATUS = 'needs-review';

    /**
     * Register the hooks.
     *
     * @since   3.2.0
     */
    public static function register() {

        // Beside WooCommerce's own, which register at 9.
        add_action( 'init', [ __CLASS__, 'register_status' ], 9 );
        add_filter( 'wc_order_statuses', [ __CLASS__, 'add_status' ] );

        // WooCommerce does these for On hold and for no status it does not
        // know. Without them the item in a held order could be sold twice.
        // Each one keeps its own record on the order, so none counts twice.
        add_action( 'woocommerce_order_status_' . self::STATUS, 'wc_maybe_reduce_stock_levels' );
        add_action( 'woocommerce_order_status_' . self::STATUS, 'wc_release_stock_for_order', 11 );
        add_action( 'woocommerce_order_status_' . self::STATUS, 'wc_update_coupon_usage_counts' );
        add_action( 'woocommerce_order_status_' . self::STATUS, 'wc_update_total_sales_counts' );
        add_action( 'woocommerce_order_status_' . self::STATUS . '_to_cancelled', 'wc_update_total_sales_counts' );

        // A payment can still be recorded, the order can still be edited, and
        // the sales reports still count it.
        add_filter( 'woocommerce_valid_order_statuses_for_payment_complete', [ __CLASS__, 'beside_on_hold' ] );
        add_filter( 'woocommerce_reports_order_statuses', [ __CLASS__, 'beside_on_hold' ] );
        add_filter( 'wc_order_is_editable', [ __CLASS__, 'editable' ], 10, 2 );

    }

    /**
     * Register the status with WordPress.
     *
     * @since   3.2.0
     */
    public static function register_status() {

        register_post_status( 'wc-' . self::STATUS, [
            'label'                     => _x( 'Needs Review', 'Order status', 'mighty-shield' ),
            'public'                    => false,
            'exclude_from_search'       => false,
            'show_in_admin_all_list'    => true,
            'show_in_admin_status_list' => true,
            /* translators: %s: number of orders. */
            'label_count'               => _n_noop( 'Needs Review <span class="count">(%s)</span>', 'Needs Review <span class="count">(%s)</span>', 'mighty-shield' ),
        ] );

    }

    /**
     * Add the status to WooCommerce's list, which is also the list the
     * WooCommerce app offers.
     *
     * @since   3.2.0
     *
     * @param   array   $statuses
     * @return  array
     */
    public static function add_status( $statuses ) {

        $out = [];

        foreach( (array) $statuses as $key => $label ) {
            $out[ $key ] = $label;
            if( $key === 'wc-on-hold' ) $out[ 'wc-' . self::STATUS ] = _x( 'Needs Review', 'Order status', 'mighty-shield' );
        }

        // Another plugin removed On hold. The status still has to be there.
        if( ! isset( $out[ 'wc-' . self::STATUS ] ) ) $out[ 'wc-' . self::STATUS ] = _x( 'Needs Review', 'Order status', 'mighty-shield' );

        return $out;

    }

    /**
     * Add the status to a list that has On hold in it.
     *
     * The reports use one filter for several lists, and the ones asking for
     * refunded or completed orders alone must be left alone.
     *
     * @since   3.2.0
     *
     * @param   mixed   $statuses
     * @return  mixed
     */
    public static function beside_on_hold( $statuses ) {

        if( is_array( $statuses ) && \in_array( 'on-hold', $statuses, true ) && ! \in_array( self::STATUS, $statuses, true ) ) {
            $statuses[] = self::STATUS;
        }

        return $statuses;

    }

    /**
     * Let staff edit a held order, as they can one that is On hold.
     *
     * @since   3.2.0
     *
     * @param   bool        $editable
     * @param   \WC_Order   $order
     * @return  bool
     */
    public static function editable( $editable, $order ) {

        return $editable || ( $order instanceof \WC_Order && $order->get_status() === self::STATUS );

    }

}
