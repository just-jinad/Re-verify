<?php
/**
 * RE:Verify — Event Logger
 *
 * Thin wrapper around RE_Verify_DB_Handler's event methods.
 *
 * WHY THIS CLASS EXISTS SEPARATELY FROM DB_Handler:
 *   DB_Handler is the data-access layer — it knows about columns,
 *   tables, and SQL. This class is the domain layer — it knows about
 *   "what counts as a verification outcome" and provides a stable,
 *   readable API for the rest of the plugin (verify.php, generate.php,
 *   future class-code-verifier.php) to log events without needing to
 *   know the underlying table structure.
 *
 *   If we ever change how events are stored (e.g. split into multiple
 *   tables, add a queue, send to an external SIEM), only this class
 *   and DB_Handler change — view files stay untouched.
 *
 * OUTCOME CONSTANTS:
 *   Defined here as the single source of truth for valid outcome
 *   strings. Using constants instead of raw strings prevents typos
 *   like 'authentik' silently creating a new, unfiltered outcome type.
 *
 * @package REVerify
 */

if ( ! defined( 'ABSPATH' ) ) {
    exit;
}

class RE_Verify_Event_Logger {

    // ============================================================
    // OUTCOME CONSTANTS
    // These match the values written to the `outcome` column in
    // wp_re_verify_events. Keep in sync with class-db-handler.php
    // schema comments and the verify.php switch logic.
    // ============================================================

    const OUTCOME_AUTHENTIC      = 'authentic';
    const OUTCOME_FLAGGED        = 'flagged';
    const OUTCOME_INVALID_HASH   = 'invalid_hash';
    const OUTCOME_INVALID_FORMAT = 'invalid_format';
    const OUTCOME_REVOKED        = 'revoked';
    const OUTCOME_RATE_LIMITED   = 'rate_limited';

    /**
     * All valid outcome values. Used for validating filter input
     * on the audit log page — prevents arbitrary strings reaching
     * the SQL WHERE clause.
     *
     * @return string[]
     */
    public static function valid_outcomes(): array {
        return array(
            self::OUTCOME_AUTHENTIC,
            self::OUTCOME_FLAGGED,
            self::OUTCOME_INVALID_HASH,
            self::OUTCOME_INVALID_FORMAT,
            self::OUTCOME_REVOKED,
            self::OUTCOME_RATE_LIMITED,
        );
    }

    /**
     * Human-readable labels for each outcome — used in the audit log UI.
     *
     * @return array<string,string>
     */
    public static function outcome_labels(): array {
        return array(
            self::OUTCOME_AUTHENTIC      => 'Authentic',
            self::OUTCOME_FLAGGED        => 'Flagged (late)',
            self::OUTCOME_INVALID_HASH   => 'Invalid — Not Found',
            self::OUTCOME_INVALID_FORMAT => 'Invalid — Bad Format',
            self::OUTCOME_REVOKED        => 'Revoked',
            self::OUTCOME_RATE_LIMITED   => 'Rate Limited',
        );
    }

    /**
     * CSS class suffix for each outcome — used to colour-code rows
     * in the audit log table. Maps to .re-verify-outcome--{suffix}
     * classes in admin.css.
     *
     * @return array<string,string>
     */
    public static function outcome_styles(): array {
        return array(
            self::OUTCOME_AUTHENTIC      => 'success',
            self::OUTCOME_FLAGGED        => 'warning',
            self::OUTCOME_INVALID_HASH   => 'error',
            self::OUTCOME_INVALID_FORMAT => 'error',
            self::OUTCOME_REVOKED        => 'error',
            self::OUTCOME_RATE_LIMITED   => 'muted',
        );
    }

    // ============================================================
    // LOGGING
    // ============================================================

    /**
     * Logs a verification event.
     *
     * This is a pass-through to DB_Handler::log_event() — kept here
     * so callers (verify.php, code-verifier.php) depend on the
     * domain-layer class, not the data-access layer directly.
     *
     * @param array $data {
     *     @type int|null $code_id     Codes table row ID, or null if hash not found.
     *     @type int      $verified_by WP user ID who attempted verification.
     *     @type string   $outcome     One of the OUTCOME_* constants.
     *     @type string   $input_hash  SHA256 of the raw input (audit fingerprint).
     *     @type string   $ip_address  Client IP address.
     * }
     * @return bool
     */
    public static function log( array $data ): bool {
        // Validate outcome against known set — fail loudly in DB_DEBUG
        // so a typo'd outcome string is caught during development
        // rather than silently polluting the audit log.
        if ( ! in_array( $data['outcome'] ?? '', self::valid_outcomes(), true ) ) {
            if ( defined( 'WP_DEBUG' ) && WP_DEBUG ) {
                trigger_error(
                    sprintf( 'RE:Verify — invalid event outcome "%s" passed to Event_Logger::log()', $data['outcome'] ?? '' ),
                    E_USER_WARNING
                );
            }
            return false;
        }

        // Validate source against whitelist.
        $source = $data['source'] ?? 'admin';
        if ( ! in_array( $source, array( 'admin', 'public' ), true ) ) {
            if ( defined( 'WP_DEBUG' ) && WP_DEBUG ) {
                trigger_error(
                    sprintf( 'RE:Verify — invalid event source "%s" passed to Event_Logger::log()', $source ),
                    E_USER_WARNING
                );
            }
            return false;
        }

        return RE_Verify_DB_Handler::log_event( $data );
    }

    // ============================================================
    // RETRIEVAL
    // ============================================================

    /**
     * Fetches a paginated, optionally filtered list of events for
     * the audit log view.
     *
     * @param array $args {
     *     @type int    $per_page Rows per page. Default 25.
     *     @type int    $page     Current page (1-indexed). Default 1.
     *     @type string $outcome  Optional — filter to a single outcome.
     *                            Must be one of valid_outcomes() or empty for all.
     * }
     * @return array {
     *     @type object[] $rows       Event rows (joined with code metadata).
     *     @type int      $total      Total matching rows (for pagination).
     *     @type int      $page       Current page.
     *     @type int      $per_page   Rows per page.
     *     @type int      $total_pages Total number of pages.
     * }
     */
    public static function get_log( array $args = array() ): array {
        $per_page = max( 1, min( 100, (int) ( $args['per_page'] ?? 25 ) ) );
        $page     = max( 1, (int) ( $args['page'] ?? 1 ) );
        $outcome  = $args['outcome'] ?? '';
        $source   = $args['source'] ?? '';

        // Sanitise outcome filter — only allow known values.
        if ( $outcome && ! in_array( $outcome, self::valid_outcomes(), true ) ) {
            $outcome = '';
        }

        // Sanitise source filter — only allow known values.
        if ( $source && ! in_array( $source, array( 'admin', 'public' ), true ) ) {
            $source = '';
        }

        $result = RE_Verify_DB_Handler::get_events( $per_page, $page, $outcome, $source );

        $total_pages = $per_page > 0 ? (int) ceil( $result['total'] / $per_page ) : 0;

        return array(
            'rows'        => $result['rows'],
            'total'       => $result['total'],
            'page'        => $page,
            'per_page'    => $per_page,
            'total_pages' => max( 1, $total_pages ),
        );
    }

    /**
     * Fetches the full event history for a single code.
     * Pass-through to DB_Handler — used in a future "code detail" view.
     *
     * @param int $code_id
     * @return object[]
     */
    public static function get_log_for_code( int $code_id ): array {
        return RE_Verify_DB_Handler::get_events_for_code( $code_id );
    }
}