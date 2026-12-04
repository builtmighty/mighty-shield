<?php
/**
 * Device Fingerprint.
 *
 * Collects browser metadata at checkout to detect automated browsers
 * and geographic mismatches with billing address. Also rate-limits by
 * device signature to catch VPN/IP-rotating attackers.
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

class device_fingerprint {

    /**
     * Country-to-timezone prefix mapping.
     *
     * @since   1.0.0
     */
    private const COUNTRY_TZ_PREFIXES = [
        'US' => [ 'America/', 'Pacific/Honolulu' ],
        'CA' => [ 'America/' ],
        'GB' => [ 'Europe/' ],
        'AU' => [ 'Australia/' ],
        'NZ' => [ 'Pacific/Auckland', 'Pacific/Chatham' ],
        'DE' => [ 'Europe/' ],
        'FR' => [ 'Europe/' ],
        'IT' => [ 'Europe/' ],
        'ES' => [ 'Europe/' ],
        'NL' => [ 'Europe/' ],
        'JP' => [ 'Asia/Tokyo' ],
        'BR' => [ 'America/' ],
        'MX' => [ 'America/' ],
    ];

    /**
     * Construct.
     *
     * @since   1.0.0
     */
    public function __construct() {

        if( settings::get( 'mshield_fingerprint_enabled' ) !== 'yes' ) return;

        add_action( 'woocommerce_after_checkout_billing_form', [ $this, 'render_field' ] );
        add_action( 'woocommerce_checkout_process', [ $this, 'record_velocity' ], 0 );
        add_action( 'woocommerce_after_checkout_validation', [ $this, 'assess_checkout' ], 5, 2 );

    }

    /**
     * Render hidden field for fingerprint data.
     *
     * @since   1.0.0
     */
    public function render_field() {

        // Render once per request even if the billing form is re-rendered (some
        // one-page-checkout plugins render it repeatedly), to avoid duplicate IDs.
        static $done = false;
        if( $done ) return;
        $done = true;

        // Enqueue here (not on wp_enqueue_scripts + is_checkout, which misses
        // shortcode / one-page checkouts) so the collector always loads wherever
        // the checkout billing form actually renders.
        $this->enqueue_scripts();

        echo '<input type="hidden" name="mshield_device_data" id="mshield_device_data" value="" />';

        // The server-rendered marker is the fallback. mshield-collect.js
        // replaces it with one minted at runtime, so a cached checkout page
        // does not hand every visitor the same stale value. See
        // MightyShield\Protection	okens.
        echo '<input type="hidden" name="mshield_device_marker" id="mshield_device_marker" value="' . esc_attr( self::marker() ) . '" />';

    }

    /**
     * Enqueue fingerprint collection script (idempotent by handle).
     *
     * @since   1.0.0
     */
    public function enqueue_scripts() {

        wp_enqueue_script(
            'mshield-collect',
            MSHIELD_URI . 'assets/js/mshield-collect.js',
            [],
            MSHIELD_VERSION,
            // Header, not footer: the collector has to start watching for
            // interaction before the customer starts filling the form, or the
            // fields they typed into first look untouched.
            [ 'in_footer' => false ]
        );

        tokens::localize( 'mshield-collect' );

        wp_enqueue_script(
            'mshield-fingerprint',
            MSHIELD_URI . 'assets/js/mshield-fingerprint.js',
            [ 'mshield-collect' ],
            MSHIELD_VERSION,
            [ 'in_footer' => true ]
        );

    }

    /**
     * Whether this request is a WooCommerce order-review refresh (not a real
     * place-order). MightyShield must never interfere with that AJAX cycle,
     * which one-page-checkout plugins lean on heavily.
     *
     * @since   1.7.0
     *
     * @return  bool
     */
    private static function is_review_refresh() {

        return defined( 'DOING_AJAX' ) && DOING_AJAX
            // phpcs:ignore WordPress.Security.NonceVerification.Recommended -- read to decide what to display, not to act on
            && isset( $_GET['wc-ajax'] )
            // phpcs:ignore WordPress.Security.NonceVerification.Recommended -- read to decide what to display, not to act on
            && sanitize_text_field( wp_unslash( $_GET['wc-ajax'] ) ) === 'update_order_review';

    }

    /**
     * Score the device fingerprint. Runs before any order exists.
     *
     * The strongest thing this layer finds — navigator.webdriver — carries a
     * `rejected` floor of its own, so an openly automated browser is still
     * refused, by risk_recorder rather than here. Everything else is a cost:
     * a missing fingerprint is worth a little, because the JS-disabled shopper
     * and the scripted one look identical from the server.
     *
     * @since   1.0.0
     *
     * @param   array    $data   Checkout posted data.
     * @param   object   $errors WP_Error object, unused — this layer does not refuse.
     */
    public function assess_checkout( $data, $errors ) {

        if( self::is_review_refresh() ) return;

        $country = isset( $data['billing_country'] ) ? $data['billing_country'] : '';
        $result  = $this->evaluate( $country );
        $ip      = ip_utils::get_client_ip();

        if( empty( $result['reasons'] ) ) return;

        db::log_event( $ip, 'classic_checkout', 'flagged', implode( '; ', $result['reasons'] ) );

        // Only a genuine detection escalates to an IP-wide temp-block. Missing
        // data never does, so a shopper with JS off is not locked out for hours.
        if( ! empty( $result['temp_block'] ) ) {
            // Through rate_limiter, not by hand. The hand-rolled version
            // stored a bare true with no reason and wrote no log entry, so
            // three of the four ways a shopper gets temporarily blocked left
            // nothing in the Logs at all -- and "why can this customer not
            // check out" is the first question a merchant asks.
            rate_limiter::temp_block_ip( $ip, __( 'Browser reported itself as automated', 'mighty-shield' ) );
        }

    }

    /**
     * Evaluate the submitted device fingerprint.
     *
     * @since   1.0.0
     *
     * @param   string  $country    Billing country code.
     * @return  array   [ 'temp_block' => bool, 'reasons' => string[] ]
     */
    /**
     * A server-issued marker that says this payload came from a browser that
     * completed a round trip to us.
     *
     * READ THIS BEFORE TRUSTING ANYTHING IN THE PAYLOAD.
     *
     * Signing binds the ENVELOPE. It does not make the CONTENTS true, and it
     * cannot. Every field evaluate_device() and evaluate_behaviour() judge --
     * webdriver, moves, keys, scrolls, scripted_fields, webgl_renderer,
     * has_touch, signature -- is still a value the client typed. A real
     * browser driven by an attacker (headless Chrome, Playwright, a hijacked
     * residential node) fetches a perfectly valid marker and then sends
     * whatever it likes.
     *
     * What the marker DOES buy:
     *
     *   - A bare curl that POSTs invented JSON no longer gets it counted. It
     *     has to fetch a marker first, which is a round trip per attempt.
     *   - A marker is bound to the WooCommerce session, so it cannot be
     *     lifted from one visitor and replayed by another.
     *   - device_missing can finally tell "we asked and got nothing" from
     *     "we never asked", which is the distinction captcha::was_shown()
     *     exists for.
     *
     * What it does NOT buy is any reason to put a refusal floor on a signal
     * derived from this data. See the note on device_automated in
     * signals::CATALOG.
     *
     * Deliberately NOT single-use, unlike the timing token. Both checkouts
     * read the device payload more than once in a single submission --
     * record_device() on the way in and evaluate() at validation -- and a
     * spent-marker check would fail the second read. The one-submission-per-
     * page-load cost is the timing token's job and it already charges it.
     *
     * @since   3.1.0
     *
     * @return  string
     */
    public static function marker() {

        $ts = time();

        return $ts . '|' . hash_hmac( 'sha256', $ts . '|' . checkout_timing::session_key() . '|dev', wp_salt( 'auth' ) );

    }

    /**
     * Whether a submitted marker is one of ours, for this session, and fresh.
     *
     * @since   3.1.0
     *
     * @param   mixed   $raw
     * @return  bool
     */
    public static function marker_valid( $raw ) {

        $raw = (string) $raw;

        if( $raw === '' || strpos( $raw, '|' ) === false ) return false;

        list( $ts, $sig ) = explode( '|', $raw, 2 );

        if( ! ctype_digit( $ts ) ) return false;

        $expected = hash_hmac( 'sha256', $ts . '|' . checkout_timing::session_key() . '|dev', wp_salt( 'auth' ) );

        if( ! hash_equals( $expected, $sig ) ) return false;

        // Same two-hour window the timing token allows, and the same reason:
        // a shopper can sit on a checkout page for a long time.
        $age = time() - (int) $ts;

        return $age >= 0 && $age <= 7200;

    }

    /**
     * The key this visitor's device velocity is counted against.
     *
     * get_signature() preferred $device['signature'] -- a string the client
     * chose. A new random value per request therefore defeated device_velocity
     * outright, and worse, poisoned the 'device' entity in the identity graph,
     * which is one of the types the whole learning loop is built on. A counter
     * keyed on a value the attacker picks is not a counter.
     *
     * Two tiers, both derived here rather than submitted:
     *
     *   1. A first-party id cookie, set by the token endpoint (never by a
     *      page render -- a Set-Cookie on a cacheable page is its own bug).
     *   2. No cookie: a coarse profile of things the client sends as headers
     *      rather than as data, plus the network's ASN when we know it.
     *
     * Be honest about tier 2: an attacker who clears cookies per attempt
     * falls to it, and one who also rotates user-agent and proxy ASN defeats
     * it. It is still strictly better than a value the attacker names outright,
     * and the ABSENCE of tier 1 is itself weak evidence that cookie_check is
     * already in the business of noticing.
     *
     * @since   3.1.0
     *
     * @return  string   '' when nothing can be derived, which skips the counter.
     */
    public static function device_key() {

        $id = isset( $_COOKIE['mshield_dv'] ) ? (string) $_COOKIE['mshield_dv'] : '';

        if( strlen( $id ) === 32 && ctype_xdigit( $id ) ) return md5( 'c|' . $id );

        $ua   = isset( $_SERVER['HTTP_USER_AGENT'] ) ? strtolower( sanitize_text_field( wp_unslash( $_SERVER['HTTP_USER_AGENT'] ) ) ) : '';
        $lang = isset( $_SERVER['HTTP_ACCEPT_LANGUAGE'] ) ? sanitize_text_field( wp_unslash( $_SERVER['HTTP_ACCEPT_LANGUAGE'] ) ) : '';
        $enc  = isset( $_SERVER['HTTP_ACCEPT_ENCODING'] ) ? sanitize_text_field( wp_unslash( $_SERVER['HTTP_ACCEPT_ENCODING'] ) ) : '';

        if( $ua === '' && $lang === '' && $enc === '' ) return '';

        $asn = '';
        $ip  = ip_utils::get_client_ip();

        if( $ip !== '' ) {
            $row = db::get_ip_data( $ip );
            if( is_array( $row ) && ! empty( $row['asname'] ) ) $asn = (string) $row['asname'];
        }

        return md5( 'p|' . $ua . '|' . $lang . '|' . $enc . '|' . $asn );

    }

    private function evaluate( $country ) {

        // phpcs:ignore WordPress.Security.NonceVerification.Missing -- checkout form data on a WooCommerce hook; WooCommerce owns the nonce for its own checkout
        $raw = isset( $_POST['mshield_device_data'] ) ? sanitize_text_field( wp_unslash( $_POST['mshield_device_data'] ) ) : '';

        // Missing/malformed fingerprint means the browser never ran our JS — the
        // signature of a non-interactive checkout, and also of the rare shopper
        // with JS off or an extension that ate the field. It costs trust and it
        // never blocks an address, because those two are indistinguishable from
        // here.
        if( empty( $raw ) ) {
            risk_context::add( 'device_missing', 'Device fingerprint missing (JS did not execute)' );
            return [ 'temp_block' => false, 'reasons' => [ 'Device fingerprint missing (JS did not execute)' ] ];
        }

        $device = json_decode( $raw, true );
        if( ! is_array( $device ) ) {
            risk_context::add( 'device_missing', 'Device fingerprint data malformed' );
            return [ 'temp_block' => false, 'reasons' => [ 'Device fingerprint data malformed' ] ];
        }

        // An unmarked payload is treated exactly as an absent one -- not as
        // something worse.
        //
        // The judgements below are only worth making about data that came
        // from a browser that fetched a marker from us first; without one,
        // anybody can hand us "webdriver: false, moves: 84" for free. But a
        // blocked fetch is a real shopper's problem too, which is why this
        // costs the same trust as no fingerprint at all rather than refusing.
        // See marker() for what signing does and does not prove.
        // phpcs:ignore WordPress.Security.NonceVerification.Missing -- checkout form data on a WooCommerce hook; WooCommerce owns the nonce for its own checkout
        $marker = isset( $_POST['mshield_device_marker'] ) ? sanitize_text_field( wp_unslash( $_POST['mshield_device_marker'] ) ) : '';

        if( ! self::marker_valid( $marker ) ) {
            risk_context::add( 'device_missing', 'Device fingerprint arrived without a valid marker' );
            return [ 'temp_block' => false, 'reasons' => [ 'Device fingerprint arrived without a valid marker' ] ];
        }

        return self::evaluate_device( $device, $country );

    }

    /**
     * Evaluate a decoded device fingerprint against the billing country.
     *
     * Reusable by classic checkout and the Store API (block) checkout. Covers
     * automated-browser detection, timezone/country mismatch, and device
     * velocity. Missing/malformed handling stays with the caller.
     *
     * temp_block says whether what was found is unambiguous enough to bar the
     * address for everyone behind it, which on a carrier NAT, an office or a
     * campus is hundreds of unrelated people. Only two things qualify: a
     * browser that declares itself automated, and a device signature seen more
     * times than the merchant allows. A timezone that disagrees with the
     * billing country does NOT -- that is a VPN, a traveller or an expat far
     * more often than a bot, and it used to lock all of them out, because the
     * default for this layer shipped set to refuse.
     *
     * @since   1.8.0
     *
     * @param   array   $device     Decoded fingerprint data.
     * @param   string  $country    Billing country code.
     * @return  array   [ 'temp_block' => bool, 'reasons' => string[] ]
     */
    public static function evaluate_device( $device, $country ) {

        $reasons    = [];
        $temp_block = false;

        // Remember the signature for the identity graph. It was computed here
        // for the velocity counter and thrown away, so the one identity that
        // survives a fraudster rotating email, phone, address and IP -- the
        // laptop -- never accumulated any history at all.
        self::$signature = self::get_signature( $device );

        // Bot detection: navigator.webdriver is true for Selenium/Puppeteer.
        if( isset( $device['webdriver'] ) && $device['webdriver'] === true ) {
            $reasons[]  = 'Automated browser detected (webdriver=true)';
            $temp_block = true;
            risk_context::add( 'device_automated', 'Automated browser detected (webdriver=true)' );
        }

        // Timezone vs. billing country mismatch.
        $timezone = isset( $device['timezone'] ) ? $device['timezone'] : '';

        if( ! empty( $country ) && ! empty( $timezone ) && isset( self::COUNTRY_TZ_PREFIXES[ $country ] ) ) {

            $prefixes = self::COUNTRY_TZ_PREFIXES[ $country ];
            $matches  = false;

            foreach( $prefixes as $prefix ) {
                if( strpos( $timezone, $prefix ) === 0 || $timezone === $prefix ) {
                    $matches = true;
                    break;
                }
            }

            if( ! $matches ) {
                $reason    = sprintf( 'Timezone/country mismatch: browser timezone "%s" does not match billing country %s', $timezone, $country );
                $reasons[] = $reason;
                risk_context::add( 'device_tz_mismatch', $reason );
            }

        }

        // Environment and interaction checks. Both paths run through here, so
        // neither checkout can be used to dodge them.
        $res = self::evaluate_behaviour( $device );
        foreach( $res as $reason ) $reasons[] = $reason;

        // Device velocity — counts checkout attempts per device signature,
        // independent of IP, to catch VPN/IP-rotating attackers.
        $threshold = (int) settings::get( 'mshield_fingerprint_velocity_threshold' );
        if( $threshold > 0 ) {

            $signature = self::get_signature( $device );
            if( $signature !== '' ) {

                $count = db::check_rate_limit( $signature, 'fp_velocity' );

                if( $count > $threshold ) {
                    $reason     = sprintf( 'Device velocity exceeded: %d/%d checkouts from the same device signature', $count, $threshold );
                    $reasons[]  = $reason;
                    $temp_block = true;
                    risk_context::add( 'device_velocity', $reason );
                }

            }

        }

        return [ 'temp_block' => $temp_block, 'reasons' => $reasons ];

    }

    /**
     * Environment consistency and interaction checks.
     *
     * These emit into the risk context rather than returning a blockable
     * verdict. That is deliberate: every one of them has a legitimate
     * explanation on some real customer's device, so they belong in a score
     * that weighs them against everything else, not in a hard block.
     *
     * @since   1.9.0
     *
     * @param   array   $device     Decoded fingerprint data.
     * @return  string[]            Human-readable reasons, for the log.
     */
    public static function evaluate_behaviour( $device ) {

        $reasons = [];

        // A collector that failed to load tells us nothing about the shopper --
        // and that is worth exactly what an absent fingerprint is worth. It used
        // to be worth more: a payload of {"degraded":true}, or one with no
        // interaction counters at all, skipped every check below and cost
        // nothing, so a script that sent that stub did strictly better than one
        // that sent nothing. Now the two are the same.
        if( ! empty( $device['degraded'] ) || ! isset( $device['moves'], $device['keys'], $device['scrolls'] ) ) {

            $reason = ! empty( $device['degraded'] )
                ? 'Device collector reported itself degraded'
                : 'Device data carried no interaction record';

            risk_context::add( 'device_missing', $reason );
            $reasons[] = $reason;

            return $reasons;

        }

        // --- Environment consistency -------------------------------------
        //
        // Any single value here can be spoofed. What is hard is making them
        // agree with each other, so only contradictions count.

        $tells = [];

        // Software rasterisers are what a browser falls back to with no GPU.
        $renderer = strtolower( (string) ( $device['webgl_renderer'] ?? '' ) );

        foreach( [ 'swiftshader', 'llvmpipe', 'mesa offscreen' ] as $needle ) {
            if( $renderer !== '' && strpos( $renderer, $needle ) !== false ) {
                $tells[] = sprintf( 'graphics rendered in software (%s)', $renderer );
                break;
            }
        }

        // A browser claiming to be Chrome should have window.chrome. Only
        // checked when the collector actually reported the field, and never on
        // mobile, where the UA strings are far less predictable.
        $ua = isset( $_SERVER['HTTP_USER_AGENT'] ) ? sanitize_text_field( wp_unslash( $_SERVER['HTTP_USER_AGENT'] ) ) : '';

        if( array_key_exists( 'has_chrome', $device )
            && $device['has_chrome'] === false
            && stripos( $ua, 'Chrome/' ) !== false
            && stripos( $ua, 'Mobile' ) === false
            && empty( $device['has_touch'] ) ) {
            $tells[] = 'claims to be Chrome but is missing what Chrome provides';
        }

        // A desktop reporting no CPU cores and no screen is not a real device.
        if( isset( $device['hardware_concurrency'] ) && (int) $device['hardware_concurrency'] === 0
            && isset( $device['screen_width'] ) && (int) $device['screen_width'] === 0 ) {
            $tells[] = 'reports no processor or screen';
        }

        if( ! empty( $tells ) ) {
            $reason = 'Browser environment is inconsistent with a real device: ' . implode( '; ', $tells );
            risk_context::add( 'device_headless', $reason );
            $reasons[] = $reason;
        }

        // --- Interaction --------------------------------------------------

        // Fields that gained a value with no event of any kind. The collector
        // only reports fields it saw start empty, so a late-loading script
        // cannot produce a false positive here.
        $scripted = array_filter( array_map( 'sanitize_text_field', (array) ( $device['scripted_fields'] ?? [] ) ) );

        if( count( $scripted ) >= 2 ) {

            $reason = sprintf(
                '%d checkout fields were filled without any typing, pasting or autofill (%s)',
                count( $scripted ),
                implode( ', ', array_slice( $scripted, 0, 5 ) )
            );

            risk_context::add( 'input_scripted', $reason );
            $reasons[] = $reason;

        }

        // No interaction of any kind. Skipped on touch devices, where a short
        // tap-and-submit genuinely produces very little.
        if( (int) $device['moves'] === 0
            && (int) $device['keys'] === 0
            && (int) $device['scrolls'] === 0
            && (int) ( $device['pastes'] ?? 0 ) === 0
            && empty( $device['has_touch'] ) ) {

            $reason = 'No mouse, keyboard, scroll or touch activity during checkout';
            risk_context::add( 'interaction_none', $reason );
            $reasons[] = $reason;

        }

        return $reasons;

    }

    /**
     * Record a checkout attempt against the device velocity counter.
     *
     * Called once per checkout submission so the counter reflects real
     * attempts. Kept separate from evaluate() so the read-only evaluation can
     * run on both the block and flag hooks without double-counting.
     *
     * @since   1.0.0
     */
    public function record_velocity() {

        if( self::is_review_refresh() ) return;

        // phpcs:ignore WordPress.Security.NonceVerification.Missing -- checkout form data on a WooCommerce hook; WooCommerce owns the nonce for its own checkout
        $raw = isset( $_POST['mshield_device_data'] ) ? sanitize_text_field( wp_unslash( $_POST['mshield_device_data'] ) ) : '';
        if( empty( $raw ) ) return;

        // An unmarked payload does not get to move a counter. Same gate the
        // Store API side applies, and for the same reason.
        // phpcs:ignore WordPress.Security.NonceVerification.Missing -- checkout form data on a WooCommerce hook; WooCommerce owns the nonce for its own checkout
        $marker = isset( $_POST['mshield_device_marker'] ) ? sanitize_text_field( wp_unslash( $_POST['mshield_device_marker'] ) ) : '';
        if( ! self::marker_valid( $marker ) ) return;

        $device = json_decode( $raw, true );
        if( ! is_array( $device ) ) return;

        self::record_device( $device );

    }

    /**
     * Increment the velocity counter for one decoded fingerprint.
     *
     * The read side of this counter lives in evaluate_device(), which both
     * checkouts already share. The write side was hooked to a classic-only
     * action, so on the block checkout device_velocity compared against a
     * number that never grew and could not fire. This is the shared write.
     *
     * @since   2.0.0
     *
     * @param   array   $device     Decoded fingerprint data.
     */
    public static function record_device( $device ) {

        if( ! is_array( $device ) ) return;

        // Zero switches the check off, so there is nothing worth counting.
        $threshold = (int) settings::get( 'mshield_fingerprint_velocity_threshold' );
        if( $threshold <= 0 ) return;

        $signature = self::get_signature( $device );
        if( $signature === '' ) return;

        $window = (int) settings::get( 'mshield_rate_checkout_window' );
        db::increment_rate_limit( $signature, 'fp_velocity', $window );

    }

    /**
     * The signature of the device on this request, once evaluate_device() has
     * seen the payload. Empty until then, and empty for a request that sent
     * nothing usable.
     *
     * @since   3.0.0
     */
    private static $signature = '';

    /**
     * @since   3.0.0
     *
     * @return  string
     */
    public static function current_signature() {

        return self::$signature;

    }

    /**
     * Build a stable, IP-independent device signature.
     *
     * @since   1.0.0
     *
     * @param   array   $device     Decoded fingerprint data.
     * @return  string  MD5 signature, or '' if insufficient data.
     */
    private static function get_signature( $device ) {

        // Server-derived first. See device_key().
        //
        // This used to prefer $device['signature'] -- a string the client
        // chose -- which made the counter below opt-in for the only visitors
        // it was built to catch: send a fresh random signature per request and
        // device_velocity never fires, while the 'device' entity in the
        // identity graph fills up with one-shot rows. A counter keyed on a
        // value the attacker picks is not a counter.
        //
        // The collector's own signature is still high-entropy and still
        // useful, so it stays in the mix -- but underneath a key the client
        // cannot choose, never above it.
        $key = self::device_key();

        if( $key !== '' ) {

            return ! empty( $device['signature'] )
                ? md5( 'v3|' . $key . '|' . sanitize_text_field( (string) $device['signature'] ) )
                : md5( 'v3|' . $key );

        }

        // The old client-chosen signature, kept only for the case where
        // nothing server-side could be derived at all -- no cookie, no
        // headers. Weak, and better than no counter.
        if( ! empty( $device['signature'] ) ) {
            return md5( 'v2|' . sanitize_text_field( (string) $device['signature'] ) );
        }

        // Fallback for a degraded collector. Kept coarse on purpose — it is
        // better to under-identify than to invent precision that is not there.
        $parts = [
            isset( $device['timezone'] ) ? $device['timezone'] : '',
            isset( $device['language'] ) ? $device['language'] : '',
            isset( $device['platform'] ) ? $device['platform'] : '',
            ( isset( $device['screen_width'] ) ? $device['screen_width'] : '' ) . 'x' . ( isset( $device['screen_height'] ) ? $device['screen_height'] : '' ),
        ];

        $joined = implode( '|', $parts );

        // Require at least some real data to avoid collapsing empty fingerprints
        // into one shared signature.
        if( trim( str_replace( [ '|', 'x' ], '', $joined ) ) === '' ) return '';

        return md5( $joined );

    }

}
