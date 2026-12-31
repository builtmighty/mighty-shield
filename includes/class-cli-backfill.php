<?php
/**
 * wp mighty-shield backfill
 *
 * The Rate Past Orders card on the Logs page, for a terminal. It starts,
 * reads and stops the same run through the same functions, so a run started
 * here shows on that page and the other way round.
 *
 * @package MightyShield
 * @since   3.2.0
 */
namespace MightyShield\Includes;

defined( 'ABSPATH' ) || exit;

/**
 * Rates the orders placed before MightyShield was installed.
 *
 * Only ratings and customer history are recorded. No order is held,
 * cancelled or emailed about, and no paid AI review is used.
 */
class cli_backfill {

    /**
     * Starts rating past orders, in the background.
     *
     * ## OPTIONS
     *
     * [--days=<days>]
     * : How many days back to go. Use 0 for every order. Default: 1095 (3 years).
     *
     * [--restart]
     * : Start again from the first order when a run is already in progress.
     *
     * ## EXAMPLES
     *
     *     # Rate the last three years of orders
     *     $ wp mighty-shield backfill start
     *
     *     # Rate every order the store has
     *     $ wp mighty-shield backfill start --days=0
     *
     * @since   3.2.0
     */
    public function start( $args, $assoc_args ) {

        $days = (string) ( $assoc_args['days'] ?? backfill::DEFAULT_DAYS );

        // Checked rather than cast: a typo would cast to 0, which is every order.
        if( ! ctype_digit( $days ) ) {
            \WP_CLI::error( '--days must be a whole number, 0 or more.' );
        }

        // start() goes back to the first order whatever is already under way.
        if( backfill::state()['status'] === 'running' && empty( $assoc_args['restart'] ) ) {
            \WP_CLI::error( 'A run is already in progress. See it with "wp mighty-shield backfill status", or add --restart to start again.' );
        }

        $state = backfill::start( (int) $days );

        if( is_wp_error( $state ) ) {
            \WP_CLI::error( $state );
        }

        if( (int) $state['total'] === 0 ) {
            \WP_CLI::warning( 'There are no past orders in that window to rate.' );
            return;
        }

        \WP_CLI::success( sprintf( 'Rating %d past orders in the background. Check on it with "wp mighty-shield backfill status".', $state['total'] ) );

    }

    /**
     * Shows how far the run has got.
     *
     * ## OPTIONS
     *
     * [--format=<format>]
     * : How to show it.
     * ---
     * default: table
     * options:
     *   - table
     *   - json
     *   - csv
     *   - yaml
     * ---
     *
     * ## EXAMPLES
     *
     *     $ wp mighty-shield backfill status
     *
     * @since   3.2.0
     */
    public function status( $args, $assoc_args ) {

        $state = backfill::state();

        $row = [
            'status'  => $state['status'],
            'total'   => (int) $state['total'],
            'checked' => (int) $state['seen'],
            'rated'   => (int) $state['done'],
            // Already rated at checkout, which a run never writes over.
            'skipped' => (int) ( $state['skipped'] ?? 0 ),
            'failed'  => (int) $state['failed'],
        ];

        \WP_CLI\Utils\format_items( $assoc_args['format'] ?? 'table', [ $row ], array_keys( $row ) );

    }

    /**
     * Stops the run, keeping what it has already rated.
     *
     * ## EXAMPLES
     *
     *     $ wp mighty-shield backfill stop
     *
     * @since   3.2.0
     */
    public function stop() {

        if( backfill::state()['status'] !== 'running' ) {
            \WP_CLI::warning( 'No run is in progress.' );
            return;
        }

        backfill::cancel();

        \WP_CLI::success( sprintf( 'Stopped. %d orders were rated.', backfill::state()['done'] ) );

    }

}
