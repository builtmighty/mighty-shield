<?php
/**
 * Customers tab: the three things a reviewer can do about one customer.
 *
 * Clear their refused checkouts, vouch for them for a while, or stop
 * vouching. The screen itself is admin/views/customers.php; this is only the
 * handler its forms post to, kept out of admin_page::handle_actions() because
 * that runs on every admin request and these are not settings.
 *
 * @package MightyShield
 * @since   3.1.0
 */
namespace MightyShield\Admin;

defined( 'ABSPATH' ) || exit;

use MightyShield\Includes\customer_standing;
use MightyShield\Includes\db;

class customer_lookup {

    /**
     * Construct.
     *
     * @since   3.1.0
     */
    public function __construct() {

        add_action( 'admin_post_mshield_customer_action', [ $this, 'handle' ] );

    }

    /**
     * The Customers screen's URL for one customer.
     *
     * @since   3.1.0
     *
     * @param   string  $email
     * @param   string  $phone
     * @return  string
     */
    public static function url( $email = '', $phone = '' ) {

        $args = [ 'page' => 'mighty-shield', 'tab' => 'customers' ];

        if( $email !== '' ) $args['email'] = rawurlencode( $email );
        if( $phone !== '' ) $args['phone'] = rawurlencode( $phone );

        return add_query_arg( $args, admin_url( 'admin.php' ) );

    }

    /**
     * Handle a Customers-screen action.
     *
     * POST only, nonce and capability checked, and always back to the same
     * customer with a message saying what was actually done -- including when
     * that was nothing.
     *
     * @since   3.1.0
     */
    public function handle() {

        if( ! current_user_can( 'manage_woocommerce' ) ) {
            wp_die( esc_html__( 'You do not have permission to manage customers.', 'mighty-shield' ), '', [ 'response' => 403 ] );
        }

        check_admin_referer( 'mshield_customer_action' );

        $do    = isset( $_POST['do'] ) ? sanitize_key( wp_unslash( $_POST['do'] ) ) : '';
        $email = isset( $_POST['email'] ) ? sanitize_email( wp_unslash( $_POST['email'] ) ) : '';
        $phone = isset( $_POST['phone'] ) ? sanitize_text_field( wp_unslash( $_POST['phone'] ) ) : '';
        $days  = isset( $_POST['days'] ) ? absint( wp_unslash( $_POST['days'] ) ) : 0;

        if( $email === '' && $phone === '' ) {
            self::back( $email, $phone, __( 'Enter an email address or a phone number first.', 'mighty-shield' ), 'error' );
        }

        // Only the lengths the screen offers. A crafted request cannot vouch
        // for somebody for a decade.
        if( ! \in_array( $days, customer_standing::PASS_CHOICES, true ) ) $days = customer_standing::clean_pass_days();

        $who = $email !== '' ? $email : $phone;

        switch( $do ) {

            case 'forgive':

                $result = customer_standing::clear_identity( $email, $phone );

                $msg = $result['identities'] > 0
                    ? __( 'Cleared this customer\'s refused checkouts. Their next checkout is scored on its own.', 'mighty-shield' )
                    : __( 'There were no refused checkouts to clear.', 'mighty-shield' );

                if( ! empty( $result['unblocked'] ) ) {
                    $msg .= ' ' . sprintf(
                        /* translators: %s: blocked values, e.g. an IP address. */
                        __( 'Removed from the blocklist: %s.', 'mighty-shield' ),
                        implode( ', ', $result['unblocked'] )
                    );
                }

                self::log( sprintf( 'Refused checkouts cleared for %s by a reviewer', $who ) );
                self::back( $email, $phone, $msg, 'success' );
                break;

            case 'trust':

                $until = customer_standing::trust_identity( $email, $phone, $days );

                if( $until <= 0 ) {
                    self::back( $email, $phone, __( 'Nothing to trust: that email or phone could not be read.', 'mighty-shield' ), 'error' );
                }

                self::log( sprintf( 'Trusted-customer pass for %s until %s, granted by a reviewer', $who, gmdate( 'Y-m-d', $until ) ) );
                self::back( $email, $phone, sprintf(
                    /* translators: %s: date. */
                    __( 'Trusted until %s. A checkout that would have been refused is held for review instead.', 'mighty-shield' ),
                    wp_date( get_option( 'date_format' ), $until )
                ), 'success' );
                break;

            case 'revoke':

                $ended = customer_standing::revoke_identity( $email, $phone );

                self::log( sprintf( 'Trusted-customer pass for %s ended by a reviewer', $who ) );
                self::back( $email, $phone, $ended > 0
                    ? __( 'No longer trusted. Their next checkout is scored like anyone else\'s.', 'mighty-shield' )
                    : __( 'This customer had no trusted-customer pass to end.', 'mighty-shield' ), 'success' );
                break;

        }

        self::back( $email, $phone, __( 'Unknown action.', 'mighty-shield' ), 'error' );

    }

    /**
     * Record a reviewer's action in the log, with who did it.
     *
     * The log's forensics capture the reviewer's user id automatically.
     *
     * @since   3.1.0
     *
     * @param   string  $reason
     */
    private static function log( $reason ) {

        db::log_event( \MightyShield\Includes\ip_utils::get_client_ip(), 'outcome', 'flagged', $reason );

    }

    /**
     * Back to the same customer, with a message.
     *
     * The transient the app shell reads, since suppress_notices() strips
     * ordinary admin notices from plugin screens.
     *
     * @since   3.1.0
     *
     * @param   string  $email
     * @param   string  $phone
     * @param   string  $message
     * @param   string  $tone   success, warning or error.
     */
    private static function back( $email, $phone, $message, $tone ) {

        set_transient( 'mshield_admin_notice', [ 'customer_action', $message, $tone ], 60 );

        wp_safe_redirect( self::url( $email, $phone ) );
        exit;

    }

}
