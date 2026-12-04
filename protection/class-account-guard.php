<?php
/**
 * Account, login and coupon guard.
 *
 * Everything else in this plugin watches the checkout. Nothing watched the
 * doors either side of it: registration, login, and coupons had no coverage at
 * all — not a single hook.
 *
 * That matters because the interesting attacks start before checkout. Someone
 * brute-forcing coupon codes, stuffing credentials, or minting accounts is
 * doing reconnaissance, and by the time they reach the checkout form they look
 * like a first-time buyer. Recording it here means the order that follows is
 * judged with that behaviour already known.
 *
 * @package MightyShield
 * @since   1.9.0
 */
namespace MightyShield\Protection;

defined( 'ABSPATH' ) || exit;

use MightyShield\Includes\ip_utils;
use MightyShield\Includes\db;
use MightyShield\Includes\settings;
use MightyShield\Includes\risk_context;

class account_guard {

    /**
     * How long behaviour is remembered for scoring, in seconds.
     *
     * @since   1.9.0
     */
    const WINDOW = HOUR_IN_SECONDS;

    /**
     * How long after an account change an order from that account is noted,
     * in seconds. Seventy-two hours.
     *
     * @since   3.0.0
     */
    const ACCOUNT_CHANGE_WINDOW = 259200;

    /**
     * Construct.
     *
     * @since   1.9.0
     */
    public function __construct() {

        // Registration. user_register alone: WooCommerce's wc_create_new_customer()
        // calls wp_insert_user(), which fires it, and THEN fires
        // woocommerce_created_customer -- so listening to both counted every
        // shop signup twice and tripped the velocity limit at half its setting.
        add_action( 'user_register', [ $this, 'on_registration' ], 10, 1 );

        // Login failures — the precursor to account takeover.
        add_action( 'wp_login_failed', [ $this, 'on_login_failed' ], 10, 1 );

        // Account changes -- the other half of a takeover. Kount, Signifyd and
        // Forter all weight "credentials or address changed shortly before the
        // order"; until now a stolen account could change its email, password
        // and delivery address and check out minutes later at no cost.
        add_action( 'profile_update', [ $this, 'on_profile_update' ], 10, 3 );
        add_action( 'after_password_reset', [ $this, 'on_password_reset' ], 10, 1 );

        // A saved address counts only when it changed. WooCommerce fires the
        // save hook after every successful submit of the address form,
        // including one that changed nothing, and it fires after the write,
        // so the old values are read first: template_redirect at 5 runs
        // before WC_Form_Handler::save_address() on the same hook. The
        // account-details form is covered by profile_update above, which
        // compares the email and the password itself.
        add_action( 'template_redirect', [ $this, 'snapshot_addresses' ], 5 );
        add_action( 'woocommerce_customer_save_address', [ $this, 'on_address_saved' ], 10, 2 );

        // Coupons.
        add_filter( 'woocommerce_coupon_is_valid', [ $this, 'on_coupon_checked' ], 999, 2 );
        add_action( 'woocommerce_applied_coupon', [ $this, 'on_coupon_applied' ], 10, 1 );

        // Contribute what was seen to the checkout that follows.
        add_action( 'woocommerce_after_checkout_validation', [ $this, 'emit' ], 30, 2 );
        add_action( 'woocommerce_store_api_checkout_update_order_from_request', [ $this, 'emit_store_api' ], 30, 2 );

    }

    /**
     * Count an event against this visitor.
     *
     * Uses the rate-limit table rather than transients: an object cache can
     * evict a transient at any moment, which would silently disable exactly the
     * counting this relies on.
     *
     * @since   1.9.0
     *
     * @param   string  $type   Counter name.
     * @return  int     The new count.
     */
    private static function bump( $type ) {

        $ip = ip_utils::get_client_ip();
        if( empty( $ip ) ) return 0;

        return db::increment_rate_limit( md5( $ip . '|' . $type ), $type, self::WINDOW );

    }

    /**
     * Read a counter without incrementing it.
     *
     * @since   1.9.0
     *
     * @param   string  $type
     * @return  int
     */
    private static function count( $type ) {

        $ip = ip_utils::get_client_ip();
        if( empty( $ip ) ) return 0;

        return db::check_rate_limit( md5( $ip . '|' . $type ), $type );

    }

    /**
     * Record a threshold breach without letting the attacker size the log.
     *
     * This used to write one row per attempt for as long as the attempt kept
     * coming, with the running count interpolated into the reason so no two
     * rows ever collapsed. One address produced 34,682 rows across three days
     * and 6,066 distinct reason strings inside a single hour, which is 86% of
     * one store's entire event log: the detection was the largest single
     * consumer of the table it was supposed to make readable, and an
     * unauthenticated visitor decided how big it got.
     *
     * So: one row per order of magnitude. The breach is recorded when the count
     * first passes the limit, again at ten times the limit, again at a hundred,
     * and so on. A flood of 34,682 leaves four rows instead of 34,682, and the
     * four say something the 34,682 did not -- how far past the line it went.
     *
     * The live count is still exact; it lives in the rate-limit table, which is
     * what the signal reads. This only governs how often it is written down.
     *
     * The tier marker is a transient rather than a row in that table, and an
     * object cache evicting one costs a duplicate log row -- unlike the
     * counting in bump(), where eviction would silently disable the detection
     * and so deliberately does not use them.
     *
     * @since   3.0.0
     *
     * @param   string  $type       Counter name, for the transient key.
     * @param   string  $endpoint   Log endpoint.
     * @param   int     $count      Current count.
     * @param   int     $limit      Configured threshold.
     * @param   string  $template   sprintf template taking count then limit.
     * @return  bool                True when this call actually wrote a row.
     */
    private static function log_breach( $type, $endpoint, $count, $limit, $template ) {

        if( $limit < 1 || $count <= $limit ) return false;

        $ip = ip_utils::get_client_ip();
        if( empty( $ip ) ) return false;

        // 0 at the limit, 1 at ten times it, 2 at a hundred.
        $tier = (int) floor( log10( $count / $limit ) );

        $key = 'mshield_breach_' . $type . '_' . $tier . '_' . md5( $ip );

        if( get_transient( $key ) ) return false;

        set_transient( $key, 1, self::WINDOW );

        // $data left empty so log_event() still captures the user agent, which
        // is the most useful thing about a credential-stuffing row.
        db::log_event( $ip, $endpoint, 'flagged', sprintf( $template, $count, $limit ) );

        return true;

    }

    /**
     * A new account was created.
     *
     * @since   1.9.0
     *
     * @param   int     $user_id
     */
    public function on_registration( $user_id ) {

        $count = self::bump( 'registrations' );

        self::log_breach(
            'registrations',
            'registration',
            $count,
            (int) settings::get( 'mshield_registration_threshold' ),
            'Registration velocity: %d accounts created in the last hour (limit %d)'
        );

    }

    /**
     * Something about an account changed: note when.
     *
     * @since   3.0.0
     *
     * @param   int     $user_id
     */
    public function on_account_changed( $user_id ) {

        $user_id = (int) $user_id;
        if( $user_id <= 0 ) return;

        update_user_meta( $user_id, '_mshield_account_changed', time() );

    }

    /**
     * How long after a declined payment an address correction is forgiven.
     *
     * @since   3.1.0
     */
    const DECLINE_FIX_WINDOW = 7 * DAY_IN_SECONDS;

    /**
     * Whether a payment on this account was declined recently.
     *
     * Stamped by failed_payment_tracker::record_decline().
     *
     * @since   3.1.0
     *
     * @param   int     $user_id
     * @return  bool
     */
    public static function recently_declined( $user_id ) {

        $at = (int) get_user_meta( (int) $user_id, '_mshield_last_decline', true );

        return $at > 0 && ( time() - $at ) < self::DECLINE_FIX_WINDOW;

    }

    /**
     * The customer's stored addresses, read before the address form saves.
     *
     * @since   3.0.0
     */
    private static $addresses_before = null;

    /**
     * Remember the addresses on file before WooCommerce overwrites them.
     *
     * @since   3.0.0
     */
    public function snapshot_addresses() {

        // phpcs:ignore WordPress.Security.NonceVerification.Missing -- reading which form this is; WooCommerce verifies its own nonce before saving
        if( ! is_user_logged_in() || ! isset( $_POST['action'] ) || $_POST['action'] !== 'edit_address' ) return;
        if( ! class_exists( 'WC_Customer' ) ) return;

        try {
            $customer = new \WC_Customer( get_current_user_id() );
            self::$addresses_before = [
                'billing'  => (array) $customer->get_billing(),
                'shipping' => (array) $customer->get_shipping(),
            ];
        } catch( \Exception $e ) {
            self::$addresses_before = null;
        }

    }

    /**
     * An address form was saved: stamp the account only if the address moved.
     *
     * @since   3.0.0
     *
     * @param   int     $user_id
     * @param   string  $type       billing | shipping
     */
    public function on_address_saved( $user_id, $type = '' ) {

        $type = $type === 'shipping' ? 'shipping' : 'billing';

        // No snapshot -- an older WooCommerce path, or a save from somewhere
        // other than the form -- errs on the side of noticing.
        if( self::$addresses_before === null || ! class_exists( 'WC_Customer' ) ) {
            if( self::recently_declined( $user_id ) ) return;
            $this->on_account_changed( $user_id );
            return;
        }

        try {
            $customer = new \WC_Customer( (int) $user_id );
            $after    = $type === 'shipping' ? (array) $customer->get_shipping() : (array) $customer->get_billing();
        } catch( \Exception $e ) {
            $this->on_account_changed( $user_id );
            return;
        }

        $before = self::$addresses_before[ $type ] ?? [];

        // Only the fields that describe where a parcel goes; a phone or an
        // email edit on the same form is the other hooks' business.
        foreach( [ 'address_1', 'address_2', 'city', 'state', 'postcode', 'country', 'first_name', 'last_name' ] as $field ) {
            if( trim( (string) ( $before[ $field ] ?? '' ) ) !== trim( (string) ( $after[ $field ] ?? '' ) ) ) {

                // 3.1.0: unless the account's card was declined shortly
                // before. The bank's address check failed, the customer did
                // what the decline told them and corrected their address --
                // and that correction cost them account_changed on the very
                // next attempt. A takeover changes the email or the password
                // as well, and those still count.
                if( self::recently_declined( $user_id ) ) {
                    db::log_event( ip_utils::get_client_ip(), 'account', 'flagged', sprintf( 'Saved %s address changed after a declined payment; not counted as an account change', $type ) );
                    return;
                }

                $this->on_account_changed( $user_id );
                return;
            }
        }

    }

    /**
     * profile_update fires on every wp_update_user(), including WooCommerce
     * saving a first name at checkout -- so only the two changes that matter
     * to a takeover count: the email address and the password.
     *
     * @since   3.0.0
     *
     * @param   int             $user_id
     * @param   \WP_User|null   $old
     * @param   array           $userdata
     */
    public function on_profile_update( $user_id, $old = null, $userdata = [] ) {

        if( ! is_object( $old ) || ! is_array( $userdata ) ) return;

        $email_changed = isset( $userdata['user_email'] ) && (string) $userdata['user_email'] !== (string) $old->user_email;

        // Compared, not merely present. wp_update_user() merges the stored
        // user record into $userdata before this hook fires, so user_pass is
        // ALWAYS set -- to the existing hash -- and "non-empty" meant every
        // profile save, which WooCommerce performs on every checkout by a
        // signed-in customer. That charged returning customers 25 points on
        // their next order for changing nothing. A genuinely new password is
        // hashed before the merge, so the two differ exactly when it changed.
        $pass_changed  = ! empty( $userdata['user_pass'] ) && (string) $userdata['user_pass'] !== (string) $old->user_pass;

        if( $email_changed || $pass_changed ) $this->on_account_changed( $user_id );

    }

    /**
     * A password was reset through the lost-password flow.
     *
     * @since   3.0.0
     *
     * @param   \WP_User    $user
     */
    public function on_password_reset( $user ) {

        if( is_object( $user ) && ! empty( $user->ID ) ) $this->on_account_changed( $user->ID );

    }

    /**
     * A login attempt failed.
     *
     * @since   1.9.0
     *
     * @param   string  $username
     */
    public function on_login_failed( $username ) {

        $count = self::bump( 'login_failures' );

        $breached = self::log_breach(
            'login_failures',
            'login',
            $count,
            (int) settings::get( 'mshield_login_failure_threshold' ),
            'Login failures: %d in the last hour (limit %d) — possible credential stuffing'
        );

        // Carry the finding somewhere it is acted on.
        //
        // The detection named credential stuffing and then did nothing about
        // it: login_failures is worth 35 at CHECKOUT, and an attacker working
        // through wp-login is not checking out. A temporary block is scored
        // (ip_temp_blocked, worth 60), so the address arrives at any later
        // checkout already distrusted, which is the one place this plugin is
        // entitled to act.
        //
        // Deliberately NOT a login refusal or a tarpit on wp-login. Both were
        // considered. A refusal keyed on an IP locks out everyone behind the
        // same office or carrier NAT -- the precise reasoning that took the
        // refusal off the checkout temp block, see class-rate-limiter. A tarpit
        // holds a PHP worker for 3-8 seconds per attempt, which at the observed
        // 1.7 attempts/second would hold most of a small host's workers and
        // finish the job the attacker started.
        //
        // Gated on log_breach() having actually written, because
        // temp_block_ip() logs a row of its own -- calling it per attempt would
        // reintroduce the flood through a second door.
        if( $breached ) {
            rate_limiter::temp_block_ip( ip_utils::get_client_ip(), 'Repeated login failures' );
        }

    }

    /**
     * A coupon was checked for validity.
     *
     * This fires for valid and invalid codes alike, so only the failures are
     * counted — that is what separates someone guessing codes from someone
     * using one they were given.
     *
     * @since   1.9.0
     *
     * @param   bool    $valid
     * @param   object  $coupon
     * @return  bool    Unmodified; this only observes.
     */
    public function on_coupon_checked( $valid, $coupon = null ) {

        if( ! $valid ) self::bump( 'coupon_failures' );

        return $valid;

    }

    /**
     * A coupon was successfully applied.
     *
     * @since   1.9.0
     *
     * @param   string  $code
     */
    public function on_coupon_applied( $code ) {

        self::bump( 'coupon_applied' );

    }

    /**
     * Classic checkout: contribute what was seen before this order.
     *
     * @since   1.9.0
     *
     * @param   array       $data
     * @param   \WP_Error   $errors
     */
    public function emit( $data, $errors ) {

        self::assess( get_current_user_id() );

    }

    /**
     * Store API entry point.
     *
     * @since   1.9.0
     *
     * @param   \WC_Order           $order
     * @param   \WP_REST_Request    $request
     */
    public function emit_store_api( $order, $request ) {

        self::assess( $order->get_user_id() );

    }

    /**
     * Emit the account signals for the current visitor.
     *
     * @since   1.9.0
     *
     * @param   int     $user_id    Customer's user ID, 0 for a guest.
     */
    public static function assess( $user_id = 0 ) {

        // A signed-in customer whose email, password or saved address changed
        // in the last three days. Nothing on its own -- people do change
        // these -- but alongside a new country or a new delivery address it is
        // the shape every takeover has, and it is what caps how much a good
        // history can hand back on this order.
        if( $user_id > 0 ) {

            $changed = (int) get_user_meta( (int) $user_id, '_mshield_account_changed', true );

            if( $changed > 0 && ( time() - $changed ) < self::ACCOUNT_CHANGE_WINDOW ) {
                risk_context::add(
                    'account_changed',
                    sprintf( 'Account email, password or saved address changed %s ago', human_time_diff( $changed ) )
                );
            }

        }

        $coupon_limit = (int) settings::get( 'mshield_coupon_failure_threshold' );
        $coupons      = self::count( 'coupon_failures' );

        if( $coupon_limit > 0 && $coupons > $coupon_limit ) {
            risk_context::add(
                'coupon_bruteforce',
                sprintf( '%d invalid coupon codes tried in the last hour', $coupons )
            );
        }

        $login_limit = (int) settings::get( 'mshield_login_failure_threshold' );
        $logins      = self::count( 'login_failures' );

        if( $login_limit > 0 && $logins > $login_limit ) {
            risk_context::add(
                'login_failures',
                sprintf( '%d failed logins from this address in the last hour', $logins )
            );
        }

        $reg_limit = (int) settings::get( 'mshield_registration_threshold' );
        $regs      = self::count( 'registrations' );

        if( $reg_limit > 0 && $regs > $reg_limit ) {
            risk_context::add(
                'registration_velocity',
                sprintf( '%d accounts created from this address in the last hour', $regs )
            );
        }

        self::assess_account_age( $user_id );

    }

    /**
     * Flag an account created moments before it was used.
     *
     * A brand-new account is completely ordinary on its own — everyone has one
     * once. What makes it worth noting is speed: an account created minutes
     * before it places an order has skipped the part where a real customer
     * browses, hesitates, and comes back.
     *
     * @since   1.9.0
     *
     * @param   int     $user_id
     */
    private static function assess_account_age( $user_id ) {

        $user_id = (int) $user_id;
        if( $user_id <= 0 ) return;

        $minutes = (int) settings::get( 'mshield_new_account_minutes' );
        if( $minutes <= 0 ) return;

        $user = get_userdata( $user_id );
        if( ! $user ) return;

        $registered = strtotime( $user->user_registered );
        if( ! $registered ) return;

        $age = ( time() - $registered ) / MINUTE_IN_SECONDS;

        if( $age > $minutes ) return;

        risk_context::add(
            'account_new',
            sprintf( 'Account was created %d minutes before this order', max( 0, (int) $age ) )
        );

    }

}
