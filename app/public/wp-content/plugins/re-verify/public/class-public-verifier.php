<?php
/**
 * RE:Verify — Public Document Verifier
 *
 * Implements the public-facing verification page logic using the shortcode
 * [re_verify_checker].
 *
 * Gated by:
 *   - IP-only rate limiter (3 attempts / 1 hour).
 *   - Honeypot and render timing bot protection.
 *   - Nonce validation for CSRF defense.
 *
 * Limits data disclosure: only outputs Document Type (full name) and Issued
 * Date (Month Year) for verified codes.
 *
 * @package REVerify
 */

if ( ! defined( 'ABSPATH' ) ) {
	exit;
}

class RE_Verify_Public_Verifier {

	/**
	 * Registers hooks and shortcodes.
	 */
	public static function init(): void {
		add_shortcode( 're_verify_checker', array( self::class, 'render_shortcode' ) );
	}

	/**
	 * Renders the shortcode content.
	 *
	 * Uses output buffering to include the frontend view template.
	 *
	 * @param array|string $atts Shortcode attributes.
	 * @return string HTML output.
	 */
	public static function render_shortcode( $atts ): string {
		$state         = 'form'; // Options: 'form', 'authentic', 'flagged', 'invalid', 'rate_limited', 'bot_caught'
		$error_message = '';
		$input_code    = '';
		$payload       = null;

		$ip = RE_Verify_Rate_Limiter::get_client_ip();

		// Handle POST submissions.
		if ( $_SERVER['REQUEST_METHOD'] === 'POST' && isset( $_POST['re_verify_public_submit'] ) ) {

			// 1. Check public rate limit.
			if ( self::is_rate_limited( $ip ) ) {
				$state = 'rate_limited';

				$raw_code = isset( $_POST['re_verify_code'] ) ? sanitize_text_field( wp_unslash( $_POST['re_verify_code'] ) ) : '';
				RE_Verify_Event_Logger::log( array(
					'code_id'     => null,
					'verified_by' => 0, // Public/Anonymous
					'outcome'     => RE_Verify_Event_Logger::OUTCOME_RATE_LIMITED,
					'input_hash'  => hash( 'sha256', strtoupper( trim( $raw_code ) ) ),
					'ip_address'  => $ip,
					'source'      => 'public',
				) );
			}
			// 2. Validate CSRF nonce.
			elseif ( empty( $_POST['re_verify_public_nonce'] ) || ! wp_verify_nonce( $_POST['re_verify_public_nonce'], 're_verify_public_check' ) ) {
				$error_message = 'Security check failed. Please refresh the page and try again.';
			}
			// 3. Check bot honeypot.
			elseif ( ! RE_Verify_Honeypot::is_valid() ) {
				$state = 'bot_caught'; // Infinite spinner mode.
			}
			// 4. Verify code.
			else {
				$raw_input  = isset( $_POST['re_verify_code'] ) ? strtoupper( trim( sanitize_text_field( wp_unslash( $_POST['re_verify_code'] ) ) ) ) : '';
				$input_code = $raw_input;
				$input_sha256 = hash( 'sha256', $raw_input );

				if ( empty( $raw_input ) ) {
					$error_message = 'Please enter a verification code.';
				} else {
					// A. Check format and CRC32 checksum first (cheap check).
					if ( ! RE_Verify_Code_Generator::validate_checksum( $raw_input ) ) {
						self::record_failure( $ip );

						RE_Verify_Event_Logger::log( array(
							'code_id'     => null,
							'verified_by' => 0,
							'outcome'     => RE_Verify_Event_Logger::OUTCOME_INVALID_FORMAT,
							'input_hash'  => $input_sha256,
							'ip_address'  => $ip,
							'source'      => 'public',
						) );

						$state = 'invalid';
					} else {
						// B. Recompute HMAC signature.
						$computed_hash = RE_Verify_Code_Generator::compute_hmac( $raw_input );

						// C. Database lookup.
						$code_row = RE_Verify_DB_Handler::get_code_by_hash( $computed_hash );

						if ( ! $code_row ) {
							self::record_failure( $ip );

							RE_Verify_Event_Logger::log( array(
								'code_id'     => null,
								'verified_by' => 0,
								'outcome'     => RE_Verify_Event_Logger::OUTCOME_INVALID_HASH,
								'input_hash'  => $input_sha256,
								'ip_address'  => $ip,
								'source'      => 'public',
							) );

							$state = 'invalid';
						}
						// D. Check revocation status.
						elseif ( (int) $code_row->revoked === 1 ) {
							self::record_failure( $ip );

							RE_Verify_Event_Logger::log( array(
								'code_id'     => (int) $code_row->id,
								'verified_by' => 0,
								'outcome'     => RE_Verify_Event_Logger::OUTCOME_REVOKED,
								'input_hash'  => $input_sha256,
								'ip_address'  => $ip,
								'source'      => 'public',
							) );

							$state = 'invalid'; // Revoked codes are presented as invalid to the public.
						}
						// E. Valid code.
						else {
							// Determine if code is flagged (explicitly in DB or old/stale).
							$flagged = (int) $code_row->flagged === 1;
							if ( ! $flagged ) {
								$issued_time = strtotime( $code_row->issued_at );
								$now         = current_time( 'timestamp', true );
								$days_old    = ( $now - $issued_time ) / DAY_IN_SECONDS;
								if ( $days_old > RE_VERIFY_FLAG_DAYS ) {
									$flagged = true;
								}
							}

							// Reset public rate limit attempts upon successful verification.
							self::clear_failures( $ip );

							// Format issued date to Month Year only.
							$issued_date = '';
							try {
								$date = new DateTime( $code_row->issued_at, new DateTimeZone( 'UTC' ) );
								$issued_date = $date->format( 'F Y' );
							} catch ( Exception $e ) {
								$issued_date = 'Unknown Date';
							}

							// Resolve Doc Type abbreviation to human label.
							$doc_types = get_option( 're_verify_doc_types', array() );
							$doc_type_label = $doc_types[ $code_row->doc_type ] ?? $code_row->doc_type;

							$payload = array(
								'doc_type'    => $doc_type_label,
								'issued_date' => $issued_date,
							);

							if ( $flagged ) {
								RE_Verify_Event_Logger::log( array(
									'code_id'     => (int) $code_row->id,
									'verified_by' => 0,
									'outcome'     => RE_Verify_Event_Logger::OUTCOME_FLAGGED,
									'input_hash'  => $input_sha256,
									'ip_address'  => $ip,
									'source'      => 'public',
								) );
								$state = 'flagged';
							} else {
								RE_Verify_Event_Logger::log( array(
									'code_id'     => (int) $code_row->id,
									'verified_by' => 0,
									'outcome'     => RE_Verify_Event_Logger::OUTCOME_AUTHENTIC,
									'input_hash'  => $input_sha256,
									'ip_address'  => $ip,
									'source'      => 'public',
								) );
								$state = 'authentic';
							}
						}
					}
				}
			}
		}

		// Render output template.
		ob_start();
		$template_path = RE_VERIFY_PATH . 'public/views/public-verify.php';
		if ( file_exists( $template_path ) ) {
			include $template_path;
		} else {
			echo '<p style="color:#ef4444; font-weight:bold;">Error: Verification view template is missing.</p>';
		}
		return ob_get_clean();
	}

	// -------------------------------------------------------------------------
	// Rate Limiting Internal Helpers
	// -------------------------------------------------------------------------

	/**
	 * Gets the transient key for public IP rate limiting.
	 */
	private static function ip_key( string $ip ): string {
		return 're_verify_public_ip_' . md5( $ip );
	}

	/**
	 * Checks if the client IP has exceeded the public limit (3 attempts / 1 hour).
	 */
	private static function is_rate_limited( string $ip ): bool {
		$attempts = (int) get_transient( self::ip_key( $ip ) );
		return $attempts >= 3;
	}

	/**
	 * Records a failed verification attempt.
	 */
	private static function record_failure( string $ip ): void {
		$key      = self::ip_key( $ip );
		$attempts = (int) get_transient( $key );
		set_transient( $key, $attempts + 1, HOUR_IN_SECONDS );
	}

	/**
	 * Clears the failed attempt counters.
	 */
	private static function clear_failures( string $ip ): void {
		delete_transient( self::ip_key( $ip ) );
	}
}
