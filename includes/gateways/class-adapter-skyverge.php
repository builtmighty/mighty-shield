<?php
/**
 * SkyVerge framework adapter — Square, Authorize.Net, Braintree.
 *
 * These three ship the same payment framework, so one adapter covers all of
 * them. That is most of the non-Stripe estate in one place.
 *
 * The framework exposes AVS and CSC results on its response object and fires
 * `wc_payment_gateway_{id}_add_transaction_data` with the order AND that
 * response — the only hook in the framework that carries both. The gateways
 * themselves only ever put those results into an order note, and only when
 * their own fraud filter already flagged the transaction, so reading them here
 * is the difference between having the signal and not.
 *
 * No 3-D Secure. The framework has no per-order way to request it: Square and
 * Braintree decide it at tokenisation time in the browser, and Authorize.Net
 * has no equivalent at all. Claiming otherwise would be worse than not offering
 * it, so this adapter reports the capability honestly and the challenged risk level
 * simply does less on these gateways.
 *
 * @package MightyShield
 * @since   1.9.0
 */
namespace MightyShield\Includes\Gateways;

defined( 'ABSPATH' ) || exit;

use MightyShield\Protection\card_signals;

class adapter_skyverge implements gateway_adapter {

    /**
     * @since 1.9.0
     */
    public static function handles() {

        return [
            'square_credit_card',
            'authorize_net_cim_credit_card',
            'braintree_credit_card',
            'braintree_paypal',
        ];

    }

    /**
     * @since 1.9.0
     */
    public static function supports( $capability, $gateway ) {

        if( ! \in_array( $gateway, self::handles(), true ) ) return false;

        // Card signals yes; 3-D Secure no — see the class note.
        //
        // Declines no, deliberately. The framework hook this adapter listens
        // on, wc_payment_gateway_{id}_add_transaction_data, fires on approved
        // transactions: there is no equivalent carrying a declined
        // authorization and its own id. So these gateways keep counting
        // declines from WooCommerce's failed-status transition, which counts
        // per attempt rather than per authorization and is the weaker of the
        // two. Saying so here rather than claiming a parity that is not there.
        return $capability === 'card_signals';

    }

    /**
     * @since 1.9.0
     */
    public static function request_3ds( $order ) {

        return false;

    }

    /**
     * @since 1.9.0
     */
    public static function listen() {

        foreach( self::handles() as $gateway ) {
            add_action( 'wc_payment_gateway_' . $gateway . '_add_transaction_data', [ __CLASS__, 'on_transaction' ], 10, 3 );
        }

    }

    /**
     * Read AVS and CSC off a completed transaction.
     *
     * @since   1.9.0
     *
     * @param   \WC_Order   $order
     * @param   mixed       $response   Framework response object, may be null.
     * @param   mixed       $gateway    Gateway instance.
     */
    public static function on_transaction( $order, $response = null, $gateway = null ) {

        if( ! $order instanceof \WC_Order ) return;
        if( ! is_object( $response ) ) return;

        $avs = method_exists( $response, 'get_avs_result' ) ? (string) $response->get_avs_result() : '';
        $csc = method_exists( $response, 'get_csc_result' ) ? (string) $response->get_csc_result() : '';

        if( $avs === '' && $csc === '' ) return;

        card_signals::ingest_normalised( $order, [
            'avs_zip'    => self::avs_to_check( $avs ),
            'avs_street' => self::avs_to_street( $avs ),
            'cvc'        => self::csc_to_check( $csc ),
            'raw_avs'    => $avs,
            'raw_csc'    => $csc,
        ] );

    }

    /**
     * Map an AVS code to a postcode verdict.
     *
     * These are the standard single-letter card-network codes, shared across
     * processors. Only codes that definitively say "the postcode did not match"
     * count as a failure — anything meaning unavailable, unsupported or not
     * checked stays unknown, because a bank declining to run the check says
     * nothing about the shopper.
     *
     * @since   1.9.0
     *
     * @param   string  $code
     * @return  string  pass | fail | unavailable
     */
    private static function avs_to_check( $code ) {

        $code = strtoupper( trim( $code ) );
        if( $code === '' ) return 'unavailable';

        // Square reports words, not network letters, and AVS_ACCEPTED would
        // otherwise be read by its first letter as an A.
        $word = self::status_word( $code, 'AVS_' );
        if( $word !== null ) return $word;

        // Y/X/D/M: address and postcode both matched. Z/W: postcode matched.
        if( \in_array( $code[0], [ 'Y', 'X', 'D', 'M', 'Z', 'W' ], true ) ) return 'pass';

        // A: address matched, postcode did NOT. N: neither matched.
        //
        // 3.1.0: B, C and P are no longer here. They do not mean the same
        // thing on every processor, and on none of them do they mean "the
        // postcode was wrong". On Authorize.Net B is "address not provided"
        // and P is "AVS not applicable"; on the Visa scale B, C and P are an
        // international card whose address the issuer could not compare
        // because the formats differ. Read as failures, they charged
        // card_avs_fail to foreign cards -- a Mexican customer's AmEx among
        // them -- for a check that was never run. Unknown is the honest
        // answer, and unknown costs nothing.
        if( \in_array( $code[0], [ 'A', 'N' ], true ) ) return 'fail';

        return 'unavailable';

    }

    /**
     * Map an AVS code to a street verdict.
     *
     * @since   1.9.0
     *
     * @param   string  $code
     * @return  string  pass | fail | unavailable
     */
    private static function avs_to_street( $code ) {

        $code = strtoupper( trim( $code ) );
        if( $code === '' ) return 'unavailable';

        // Square reports words, not network letters, and AVS_ACCEPTED would
        // otherwise be read by its first letter as an A.
        $word = self::status_word( $code, 'AVS_' );
        if( $word !== null ) return $word;

        // A/Y/X/D/M: street matched.
        if( \in_array( $code[0], [ 'A', 'Y', 'X', 'D', 'M' ], true ) ) return 'pass';

        // Z/W: postcode matched but street did not. N: neither. B, C and P
        // are unknown, for the reasons in avs_to_check().
        if( \in_array( $code[0], [ 'Z', 'W', 'N' ], true ) ) return 'fail';

        return 'unavailable';

    }

    /**
     * A Square-style status word -- AVS_ACCEPTED, CVV_REJECTED, AVS_NOT_CHECKED
     * -- as a verdict, or null when the code is not one.
     *
     * @since   3.1.0
     *
     * @param   string  $code   Upper-cased.
     * @param   string  $prefix AVS_ or CVV_.
     * @return  string|null
     */
    private static function status_word( $code, $prefix ) {

        if( strpos( $code, $prefix ) !== 0 ) return null;

        $rest = substr( $code, strlen( $prefix ) );

        if( $rest === 'ACCEPTED' ) return 'pass';
        if( $rest === 'REJECTED' ) return 'fail';

        return 'unavailable';

    }

    /**
     * Map a CSC/CVV code to a verdict.
     *
     * @since   1.9.0
     *
     * @param   string  $code
     * @return  string  pass | fail | unavailable
     */
    private static function csc_to_check( $code ) {

        $code = strtoupper( trim( $code ) );
        if( $code === '' ) return 'unavailable';

        $word = self::status_word( $code, 'CVV_' );
        if( $word !== null ) return $word;

        if( $code[0] === 'M' ) return 'pass';   // Matched.
        if( $code[0] === 'N' ) return 'fail';   // Did not match.

        // P (not processed), S (not present), U (issuer unavailable) — all
        // mean nobody checked, which is not evidence either way.
        return 'unavailable';

    }

}
