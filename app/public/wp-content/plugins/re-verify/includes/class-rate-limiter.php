<?php
/**
 * RE:Verify — Rate Limiter
 *
 * Protects the verification endpoint from brute-force attacks.
 * Uses WordPress transients as the storage backend — no extra
 * infrastructure required, auto-expires natively.
 *
 * STRATEGY:
 *   We track failed attempts under two keys simultaneously:
 *   - Per session (tied to the logged-in WP user ID)
 *   - Per IP address
 *
 *   A lockout triggers if EITHER key exceeds the threshold.
 *   This covers two attack vectors:
 *     1. One attacker from many IPs using the same account
 *     2. Many accounts being tested from one IP
 *
 * THRESHOLDS (defined in re-verify.php):
 *   RE_VERIFY_MAX_ATTEMPTS    = 5 attempts
 *   RE_VERIFY_LOCKOUT_SECONDS = 900 seconds (15 minutes)
 *
 * @package REVerify
 */

if ( ! defined( 'ABSPATH' ) ) {
	exit;
}

class RE_Verify_Rate_Limiter {

	// ============================================================
	// TRANSIENT KEY BUILDERS
	// Keys are namespaced to avoid collision with other plugins.
	// We hash the IP so raw IPs are never stored as option names.
	// ============================================================

	/**
	 * Transient key for tracking failed attempts by WP user ID.
	 *
	 * @param int $user_id
	 * @return string
	 */
	private static function user_key( int $user_id ): string {
		return 're_verify_attempts_user_' . $user_id;
	}

	/**
	 * Transient key for tracking failed attempts by IP address.
	 * We hash the IP — stores the fingerprint, not the raw address.
	 *
	 * @param string $ip
	 * @return string
	 */
	private static function ip_key( string $ip ): string {
		return 're_verify_attempts_ip_' . md5( $ip );
	}

	// ============================================================
	// PUBLIC API
	// ============================================================

	/**
	 * Checks whether the current user/IP is currently locked out.
	 * Call this BEFORE processing any verification attempt.
	 *
	 * @param int    $user_id Current WP user ID.
	 * @param string $ip      Client IP address.
	 * @return bool True if locked out (should block the attempt).
	 */
	public static function is_locked_out( int $user_id, string $ip ): bool {
		$user_attempts = (int) get_transient( self::user_key( $user_id ) );
		$ip_attempts   = (int) get_transient( self::ip_key( $ip ) );

		return $user_attempts >= RE_VERIFY_MAX_ATTEMPTS
			|| $ip_attempts   >= RE_VERIFY_MAX_ATTEMPTS;
	}

	/**
	 * Records a failed verification attempt.
	 * Increments both the user counter and the IP counter.
	 * Transients auto-expire after RE_VERIFY_LOCKOUT_SECONDS.
	 *
	 * WHY we set a fresh transient rather than increment-and-reset:
	 * We use get → increment → set_transient. The TTL is always
	 * RE_VERIFY_LOCKOUT_SECONDS from the LAST failed attempt.
	 * This means repeated attempts keep resetting the lockout window,
	 * which is intentional — an active attacker stays locked out.
	 *
	 * @param int    $user_id Current WP user ID.
	 * @param string $ip      Client IP address.
	 * @return void
	 */
	public static function record_failure( int $user_id, string $ip ): void {
		$user_key = self::user_key( $user_id );
		$ip_key   = self::ip_key( $ip );

		// Increment user counter.
		$user_attempts = (int) get_transient( $user_key );
		set_transient( $user_key, $user_attempts + 1, RE_VERIFY_LOCKOUT_SECONDS );

		// Increment IP counter.
		$ip_attempts = (int) get_transient( $ip_key );
		set_transient( $ip_key, $ip_attempts + 1, RE_VERIFY_LOCKOUT_SECONDS );
	}

	/**
	 * Clears all attempt counters for a user/IP on successful verification.
	 * A successful verify resets the window — legitimate user is unblocked.
	 *
	 * @param int    $user_id Current WP user ID.
	 * @param string $ip      Client IP address.
	 * @return void
	 */
	public static function clear( int $user_id, string $ip ): void {
		delete_transient( self::user_key( $user_id ) );
		delete_transient( self::ip_key( $ip ) );
	}

	/**
	 * Returns remaining attempts before lockout, for display in the UI.
	 * Shows the lower of the two counters (most restrictive).
	 *
	 * @param int    $user_id Current WP user ID.
	 * @param string $ip      Client IP address.
	 * @return int Remaining attempts (0 = already locked out).
	 */
	public static function remaining_attempts( int $user_id, string $ip ): int {
		$user_attempts = (int) get_transient( self::user_key( $user_id ) );
		$ip_attempts   = (int) get_transient( self::ip_key( $ip ) );

		$highest = max( $user_attempts, $ip_attempts );
		$remaining = RE_VERIFY_MAX_ATTEMPTS - $highest;

		return max( 0, $remaining );
	}

	/**
	 * Retrieves the client IP address.
	 * Checks common proxy headers before falling back to REMOTE_ADDR.
	 *
	 * SECURITY NOTE: X-Forwarded-For can be spoofed by clients.
	 * We use it only because this is an admin-only endpoint — the
	 * risk of IP spoofing here is low. For a public endpoint we
	 * would trust only REMOTE_ADDR or a verified proxy header.
	 *
	 * @return string IP address, or '0.0.0.0' if undetectable.
	 */
	public static function get_client_ip(): string {
		$headers = [
			'HTTP_CF_CONNECTING_IP',   // Cloudflare (site uses this if on CF)
			'HTTP_X_FORWARDED_FOR',    // Standard proxy header
			'HTTP_X_REAL_IP',          // Nginx proxy
			'REMOTE_ADDR',             // Direct connection — always available
		];

		foreach ( $headers as $header ) {
			if ( ! empty( $_SERVER[ $header ] ) ) {
				// X-Forwarded-For can contain a chain — take the first (client) IP.
				$ip = trim( explode( ',', $_SERVER[ $header ] )[0] );

				if ( filter_var( $ip, FILTER_VALIDATE_IP ) ) {
					return $ip;
				}
			}
		}

		return '0.0.0.0';
	}
}