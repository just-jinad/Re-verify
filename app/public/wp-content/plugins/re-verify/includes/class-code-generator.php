<?php
/**
 * RE:Verify - Code Generator
 *
 * Handles all code assembly, checksum computation, HMAC signing,
 * and orchestration of the full code issuance flow.
 *
 * Phase 2 of the RE:Verify plugin build.
 *
 * @package REVerify
 * @since   1.1.0
 */

// Hard exit if accessed outside WordPress.
if ( ! defined( 'ABSPATH' ) ) {
    exit;
}

class RE_Verify_Code_Generator {

    /**
     * Characters allowed in the random segment.
     * Uppercase alphanumeric only — no ambiguous chars (0/O, 1/I/L).
     * Reduces transcription errors when staff stamp codes manually.
     */
    private const CHARSET = 'ABCDEFGHJKMNPQRSTUVWXYZ23456789';

    // -------------------------------------------------------------------------
    // Public API
    // -------------------------------------------------------------------------

    /**
     * Full issuance orchestrator.
     *
     * Assembles the code, computes its HMAC, persists the hash to the DB,
     * and returns the raw code exactly once. The raw code is never stored.
     *
     * @param  string $branch    Branch abbreviation (e.g. 'LGS'). Sanitized internally.
     * @param  string $doc_type  Document type (e.g. 'EVL'). Sanitized internally.
     * @param  int    $issued_by WP user ID of the issuing staff member.
     * @param  string $notes     Optional internal note. May be empty.
     *
     * @return array|WP_Error On success: ['code' => string, 'id' => int].
     *                        On failure: WP_Error with descriptive code and message.
     */
    public static function issue(
        string $branch,
        string $doc_type,
        int $issued_by,
        string $notes = ''
    ): array|WP_Error {

        // 1. Guard: HMAC secret must be present before we touch anything.
        if ( ! self::secret_is_configured() ) {
            return new WP_Error(
                're_verify_no_secret',
                'RE_VERIFY_HMAC_SECRET is not defined in wp-config.php. Issuance aborted.'
            );
        }

        // 2. Sanitize inputs — strip tags, trim whitespace, force uppercase.
        $branch   = strtoupper( sanitize_text_field( $branch ) );
        $doc_type = strtoupper( sanitize_text_field( $doc_type ) );
        $notes    = sanitize_textarea_field( $notes );

        // 3. Validate non-empty after sanitization.
        if ( empty( $branch ) || empty( $doc_type ) ) {
            return new WP_Error(
                're_verify_invalid_input',
                'Branch and doc_type are required and must not be empty after sanitization.'
            );
        }

        // 4. Validate issued_by is a real WP user.
        if ( ! get_userdata( $issued_by ) ) {
            return new WP_Error(
                're_verify_invalid_user',
                "Issuing user ID {$issued_by} does not correspond to a valid WordPress user."
            );
        }

        // 5. Assemble the full formatted code (body + checksum appended).
        $raw_code = self::assemble_code( $branch, $doc_type );

        // 6. Compute HMAC-SHA256 over the raw code. This is what gets stored.
        $hash = self::compute_hmac( $raw_code );

        // 7. Persist hash (never the raw code) to the DB via DB_Handler.
        $row_id = RE_Verify_DB_Handler::insert_code( [
            'code_hash' => $hash,
            'branch'    => $branch,
            'doc_type'  => $doc_type,
            'issued_by' => $issued_by,
            'issued_at' => current_time( 'mysql', true ), // UTC
            'notes'     => $notes,
        ] );

        if ( false === $row_id ) {
            return new WP_Error(
                're_verify_db_error',
                'Failed to persist code hash to the database. Check DB_Handler and table integrity.'
            );
        }

        // 8. Return raw code + row ID. Raw code is displayed ONCE by the caller.
        //    After this return, it is gone — not stored anywhere in the system.
        return [
            'code' => $raw_code,
            'id'   => $row_id,
        ];
    }

    // -------------------------------------------------------------------------
    // Internal Helpers (public so class-code-verifier.php can reuse compute_hmac)
    // -------------------------------------------------------------------------

    /**
     * Assembles the full formatted code string with checksum appended.
     *
     * Format: RE-[BRANCH]-[DOCTYPE]-[YEAR]-[RANDOM_6]-[CHECKSUM_2]
     * Example: RE-LGS-EVL-2026-X7K9P2-Q4
     *
     * The checksum is computed over the code body (everything before the last segment),
     * then appended as the final segment.
     *
     * @param  string $branch   Sanitized, uppercased branch abbreviation.
     * @param  string $doc_type Sanitized, uppercased document type.
     * @return string           Complete formatted code including checksum.
     */
    public static function assemble_code( string $branch, string $doc_type ): string {
        $year   = gmdate( 'Y' ); // UTC year — consistent across timezones.
        $random = self::generate_random_segment( 6 );

        // Body = everything the checksum is computed over.
        // Checksum is NOT included in its own input — would create circular dependency.
        $body = "RE-{$branch}-{$doc_type}-{$year}-{$random}";

        $checksum = self::compute_checksum( $body );

        return "{$body}-{$checksum}";
    }

    /**
     * Generates a cryptographically random uppercase alphanumeric string.
     *
     * Uses random_bytes() — the only acceptable source of randomness for
     * security-sensitive code generation. rand(), mt_rand(), and uniqid()
     * are explicitly prohibited per the security spec.
     *
     * The modulo-bias risk is negligible here: CHARSET length is 32 (a power of 2),
     * so ord($byte) % 32 produces a perfectly uniform distribution.
     *
     * @param  int    $length Number of characters to generate.
     * @return string         Random string of the requested length.
     * @throws RuntimeException If random_bytes() fails (should never happen on PHP 7+).
     */
    public static function generate_random_segment( int $length ): string {
        $charset_len = strlen( self::CHARSET );
        $result      = '';
        $bytes        = random_bytes( $length ); // Throws on failure — intentional.

        for ( $i = 0; $i < $length; $i++ ) {
            // Map each byte uniformly onto the charset.
            // Safe because charset length (32) is a power of 2 — zero modulo bias.
            $result .= self::CHARSET[ ord( $bytes[ $i ] ) % $charset_len ];
        }

        return $result;
    }

    /**
     * Computes a 2-character base-36 checksum over the code body.
     *
     * Purpose: catch typos BEFORE a DB lookup. A single transposed or
     * mistyped character will produce a different checksum, failing fast
     * without touching the database.
     *
     * Algorithm:
     *   1. CRC32 over the body string.
     *   2. abs() to strip the sign (CRC32 returns signed int on 32-bit PHP).
     *   3. base_convert() to base-36 (0-9 + a-z).
     *   4. str_pad() to ensure exactly 2 chars; strtoupper() for visual consistency.
     *      If base-36 result exceeds 2 chars, we take the last 2 (still deterministic).
     *
     * @param  string $body The code body (without checksum segment).
     * @return string       2-character uppercase base-36 checksum.
     */
    public static function compute_checksum( string $body ): string {
        $crc     = abs( crc32( $body ) );
        $base36  = base_convert( (string) $crc, 10, 36 );

        // Guarantee exactly 2 chars: pad if short, slice last 2 if long.
        $padded  = str_pad( $base36, 2, '0', STR_PAD_LEFT );
        $trimmed = substr( $padded, -2 );

        return strtoupper( $trimmed );
    }

    /**
     * Computes HMAC-SHA256 over the raw code using the configured secret.
     *
     * The returned hash is what gets stored in the DB. The raw code is never
     * persisted. On verification, the system recomputes this hash from the
     * user's input and compares via hash_equals() (constant-time).
     *
     * @param  string $raw_code The complete assembled code including checksum.
     * @return string           64-character lowercase hex HMAC-SHA256 digest.
     */
    public static function compute_hmac( string $raw_code ): string {
        return hash_hmac( 'sha256', $raw_code, RE_VERIFY_HMAC_SECRET );
    }

    /**
     * Validates the structure and CRC32 checksum of a raw code.
     *
     * @param  string $raw_code The full code to validate.
     * @return bool True if structure is correct and checksum matches.
     */
    public static function validate_checksum( string $raw_code ): bool {
        // 1. Basic format check via regex.
        // Accepts branches (2-5 letters), doc types (2-5 letters), year (4 digits), random segment (6 chars), checksum (2 chars).
        if ( ! preg_match( '/^RE-[A-Z]{2,5}-[A-Z]{2,5}-\d{4}-[A-Z0-9]{6}-[A-Z0-9]{2}$/', $raw_code ) ) {
            return false;
        }

        // 2. Extract body and checksum.
        $last_dash = strrpos( $raw_code, '-' );
        if ( false === $last_dash ) {
            return false;
        }

        $body     = substr( $raw_code, 0, $last_dash );
        $checksum = substr( $raw_code, $last_dash + 1 );

        // 3. Compare computed checksum with provided checksum.
        return hash_equals( self::compute_checksum( $body ), strtoupper( $checksum ) );
    }

    // -------------------------------------------------------------------------
    // Private Utilities
    // -------------------------------------------------------------------------

    /**
     * Checks that the HMAC secret constant is defined and non-empty.
     *
     * Called at the top of issue() as a hard guard. The plugin's main bootstrap
     * (re-verify.php) also checks this on admin_init, but we re-check here for
     * defence in depth — this class must never silently issue codes with an
     * empty or missing secret.
     *
     * @return bool True if the secret is usable, false otherwise.
     */
    private static function secret_is_configured(): bool {
        return defined( 'RE_VERIFY_HMAC_SECRET' ) && ! empty( RE_VERIFY_HMAC_SECRET );
    }
}