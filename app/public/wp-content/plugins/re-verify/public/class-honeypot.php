<?php
/**
 * RE:Verify — Honeypot and Timing Bot Protection
 *
 * Implements two layers of silent bot detection:
 *   1. Honeypot field: A field hidden from human users but visible to simple bots.
 *   2. Form render timing: Signs the render timestamp with an HMAC and verifies
 *      that submissions take at least 2 seconds (catching fast headless bots).
 *
 * Captured bots are silently redirected to a fake loading spinner, avoiding
 * disclosing that they were caught.
 *
 * @package REVerify
 */

if ( ! defined( 'ABSPATH' ) ) {
	exit;
}

class RE_Verify_Honeypot {

	/**
	 * Renders the honeypot HTML fields.
	 *
	 * Outputs:
	 *  - An autocomplete-disabled, visually hidden field (re_verify_confirm).
	 *  - A hidden timestamp field (re_verify_time).
	 *  - A hidden HMAC signature of the timestamp (re_verify_time_sig).
	 *
	 * @return string HTML output.
	 */
	public static function render_fields(): string {
		$time = time();
		// Compute HMAC signature for the timestamp using our configured secret.
		$signature = hash_hmac( 'sha256', (string) $time, RE_VERIFY_HMAC_SECRET );

		// We hide the honeypot field using absolute positioning off-screen.
		// Avoid inline display:none as advanced scraper engines sometimes check display status,
		// but standard CSS position hacking is extremely common and rarely flagged.
		$html = '';
		$html .= '<div class="re-verify-confirm-wrapper" style="position: absolute; left: -9999px; top: -9999px; height: 0; width: 0; opacity: 0; overflow: hidden; pointer-events: none;" aria-hidden="true">';
		$html .= '<label for="re_verify_confirm">Do not fill this field</label>';
		$html .= '<input type="text" name="re_verify_confirm" id="re_verify_confirm" value="" autocomplete="off" tabindex="-1" />';
		$html .= '</div>';

		// Timing verification fields.
		$html .= '<input type="hidden" name="re_verify_time" value="' . esc_attr( $time ) . '" />';
		$html .= '<input type="hidden" name="re_verify_time_sig" value="' . esc_attr( $signature ) . '" />';

		return $html;
	}

	/**
	 * Validates the request against honeypot and timing rules.
	 *
	 * @return bool True if request is valid (human), false if it is a bot.
	 */
	public static function is_valid(): bool {
		// 1. Honeypot check: if the field is filled, it's a bot.
		if ( ! empty( $_POST['re_verify_confirm'] ) ) {
			return false;
		}

		// 2. Timing check: retrieve time and signature.
		if ( empty( $_POST['re_verify_time'] ) || empty( $_POST['re_verify_time_sig'] ) ) {
			return false;
		}

		$time = sanitize_text_field( wp_unslash( $_POST['re_verify_time'] ) );
		$sig  = sanitize_text_field( wp_unslash( $_POST['re_verify_time_sig'] ) );

		// Validate signature to prevent timing spoofing.
		$expected_sig = hash_hmac( 'sha256', $time, RE_VERIFY_HMAC_SECRET );
		if ( ! hash_equals( $expected_sig, $sig ) ) {
			return false;
		}

		// Calculate form submission time difference.
		$diff = time() - (int) $time;

		// If form submitted in under 2 seconds, it's a bot.
		if ( $diff < 2 ) {
			return false;
		}

		return true;
	}
}
