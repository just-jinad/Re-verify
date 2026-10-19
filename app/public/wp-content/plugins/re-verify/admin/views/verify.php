<?php
/**
 * RE:Verify — Verify Code Page
 *
 * This is a VIEW file. It handles both:
 *   - Rendering the verify form (GET)
 *   - Processing the verification and showing results (POST)
 *
 * All heavy logic lives in class-code-verifier.php (Phase 7).
 * For now, the POST handler is wired directly to DB_Handler and
 * Rate_Limiter so the page is fully functional from Phase 4.
 *
 * ACCESS: Users must have the re_verify_codes capability.
 *         This is checked by class-admin-menu.php before this
 *         file is ever loaded — but we double-check here too.
 *
 * @package REVerify
 */

if ( ! defined( 'ABSPATH' ) ) {
	exit;
}

// Defence-in-depth capability check.
// The menu already gates this, but views should never trust that alone.
if ( ! current_user_can( RE_VERIFY_CAP ) ) {
	wp_die(
		__( 'You do not have permission to access this page.', 're-verify' ),
		__( 'Access Denied', 're-verify' ),
		array( 'response' => 403 )
	);
}

// ============================================================
// INITIALISE STATE
// ============================================================
$result        = null;   // Verification result array, set after POST.
$error_message = '';     // Top-level error (lockout, nonce fail, etc.)
$input_code    = '';     // Preserve user input on result display.

$current_user_id = get_current_user_id();
$client_ip       = RE_Verify_Rate_Limiter::get_client_ip();

// ============================================================
// POST HANDLER — Process verification submission
// ============================================================
if ( $_SERVER['REQUEST_METHOD'] === 'POST' && isset( $_POST['re_verify_submit'] ) ) {

	// ── 1. Nonce verification ────────────────────────────────
	// Nonces are one-time tokens WordPress generates per form.
	// If the nonce doesn't match, the request is rejected as
	// potentially forged (CSRF protection).
	if ( ! check_admin_referer( 're_verify_verify_code', 're_verify_nonce' ) ) {
		$error_message = 'Security check failed. Please try again.';
	}

	// ── 2. Rate limit check ──────────────────────────────────
	elseif ( RE_Verify_Rate_Limiter::is_locked_out( $current_user_id, $client_ip ) ) {
		$error_message = sprintf(
			'Too many failed attempts. Please wait %d minutes before trying again.',
			(int) ( RE_VERIFY_LOCKOUT_SECONDS / 60 )
		);

		// Log the blocked attempt to the events table.
		RE_Verify_Event_Logger::log( array(
			'code_id'     => null,
			'verified_by' => $current_user_id,
			'outcome'     => RE_Verify_Event_Logger::OUTCOME_RATE_LIMITED,
			'input_hash'  => hash( 'sha256', sanitize_text_field( $_POST['re_verify_code'] ?? '' ) ),
			'ip_address'  => $client_ip,
			'source'      => 'admin',
		) );
	}

	// ── 3. Process the verification ──────────────────────────
	else {
		$raw_input  = isset( $_POST['re_verify_code'] ) ? strtoupper( trim( $_POST['re_verify_code'] ) ) : '';
		$input_code = $raw_input; // Preserve for display.

		// We store a SHA256 of the input in the event log.
		// This gives auditors a fingerprint of what was typed
		// without storing the actual code attempt.
		$input_sha256 = hash( 'sha256', $raw_input );

		if ( empty( $raw_input ) ) {
			$error_message = 'Please enter a verification code.';
		} else {
			// ── Step 1: Format + checksum validation ──────────
			// Validate the code structure and checksum before any DB hit.
			// This catches typos and malformed inputs cheaply.
			$format_valid = RE_Verify_Code_Generator::validate_checksum( $raw_input );

			if ( ! $format_valid ) {
				// Record failure — format errors count toward lockout.
				RE_Verify_Rate_Limiter::record_failure( $current_user_id, $client_ip );

				RE_Verify_Event_Logger::log( array(
					'code_id'     => null,
					'verified_by' => $current_user_id,
					'outcome'     => RE_Verify_Event_Logger::OUTCOME_INVALID_FORMAT,
					'input_hash'  => $input_sha256,
					'ip_address'  => $client_ip,
					'source'      => 'admin',
				) );

				$result = array(
					'status'  => 'invalid',
					'reason'  => 'invalid_format',
					'message' => 'Code format is invalid. Check for typos and try again.',
				);
			} else {
				// ── Step 2: Recompute HMAC ─────────────────────
				// $computed_hash = RE_Verify_Code_Generator::compute_hmac( $raw_input );
                $computed_hash = hash_hmac( 'sha256', $raw_input, RE_VERIFY_HMAC_SECRET );


				// ── Step 3: DB lookup ──────────────────────────
				$code_row = RE_Verify_DB_Handler::get_code_by_hash( $computed_hash );

				if ( ! $code_row ) {
					// Hash not found — code is not in the system.
					RE_Verify_Rate_Limiter::record_failure( $current_user_id, $client_ip );

					RE_Verify_Event_Logger::log( array(
						'code_id'     => null,
						'verified_by' => $current_user_id,
						'outcome'     => RE_Verify_Event_Logger::OUTCOME_INVALID_HASH,
						'input_hash'  => $input_sha256,
						'ip_address'  => $client_ip,
						'source'      => 'admin',
					) );

					$result = array(
						'status'  => 'invalid',
						'reason'  => 'invalid_hash',
						'message' => 'Code not found in system. It may be fraudulent or mistyped.',
					);
				}

				// ── Step 4: Check revocation ───────────────────
				elseif ( (int) $code_row->revoked === 1 ) {
					RE_Verify_Rate_Limiter::record_failure( $current_user_id, $client_ip );

					RE_Verify_Event_Logger::log( array(
						'code_id'     => (int) $code_row->id,
						'verified_by' => $current_user_id,
						'outcome'     => RE_Verify_Event_Logger::OUTCOME_REVOKED,
						'input_hash'  => $input_sha256,
						'ip_address'  => $client_ip,
						'source'      => 'admin',
					) );

					$result = array(
						'status'     => 'invalid',
						'reason'     => 'revoked',
						'message'    => 'This code has been revoked and is no longer valid.',
						'revoked_at' => $code_row->revoked_at,
					);
				}

				// ── Steps 5–7: Age check, record, return result ─
				else {
					$issued_at    = new DateTime( $code_row->issued_at, new DateTimeZone( 'UTC' ) );
					$now          = new DateTime( 'now', new DateTimeZone( 'UTC' ) );
					$age_days     = (int) $issued_at->diff( $now )->days;
					$threshold    = (int) RE_VERIFY_FLAG_AFTER_DAYS;
					$is_flagged   = $threshold > 0 && $age_days > $threshold;

					// Record the successful verification in codes table.
					RE_Verify_DB_Handler::record_verification(
						(int) $code_row->id,
						$current_user_id,
						$is_flagged
					);

					// Determine outcome string for event log.
					$outcome = $is_flagged ? 'flagged' : 'authentic';

					RE_Verify_Event_Logger::log( array(
						'code_id'     => (int) $code_row->id,
						'verified_by' => $current_user_id,
						'outcome'     => $outcome,
						'input_hash'  => $input_sha256,
						'ip_address'  => $client_ip,
						'source'      => 'admin',
					) );

					// On success, clear rate limit counters.
					RE_Verify_Rate_Limiter::clear( $current_user_id, $client_ip );

					$result = array(
						'status'    => $outcome,     // 'authentic' or 'flagged'
						'code_id'   => (int) $code_row->id,
						'branch'    => esc_html( $code_row->branch ),
						'doc_type'  => esc_html( $code_row->doc_type ),
						'issued_at' => $code_row->issued_at,
						'age_days'  => $age_days,
						'verify_count' => (int) $code_row->verify_count + 1,
						'message'   => $is_flagged
							? sprintf(
								'Document is authentic but was issued %d days ago (over the %d-day threshold). Investigate if unexpected.',
								$age_days,
								$threshold
							)
							: 'Document is AUTHENTIC. Code verified successfully.',
					);
				}
			}
		}
	}
}

// ============================================================
// REMAINING ATTEMPTS — for display below the form
// ============================================================
$remaining = RE_Verify_Rate_Limiter::remaining_attempts( $current_user_id, $client_ip );
$is_locked = RE_Verify_Rate_Limiter::is_locked_out( $current_user_id, $client_ip );

?>
<div class="wrap re-verify-wrap">

	<h1 class="re-verify-page-title">
		<span class="dashicons dashicons-shield-alt"></span>
		RE:Verify — Verify Document Code
	</h1>

	<?php if ( $error_message ) : ?>
		<div class="notice notice-error re-verify-notice">
			<p><strong><?php echo esc_html( $error_message ); ?></strong></p>
		</div>
	<?php endif; ?>

	<?php // ── RESULT DISPLAY ─────────────────────────────── ?>
	<?php if ( $result ) : ?>
		<?php
		$status_class = 'authentic' === $result['status'] ? 'success'
			: ( 'flagged' === $result['status'] ? 'warning' : 'error' );

		$status_icon = 'authentic' === $result['status'] ? 'yes-alt'
			: ( 'flagged' === $result['status'] ? 'warning' : 'dismiss' );

		$status_label = 'authentic' === $result['status'] ? 'AUTHENTIC'
			: ( 'flagged' === $result['status'] ? 'FLAGGED' : 'INVALID' );
		?>

		<div class="re-verify-result re-verify-result--<?php echo $status_class; ?>">
			<div class="re-verify-result__header">
				<span class="dashicons dashicons-<?php echo $status_icon; ?>"></span>
				<span class="re-verify-result__label"><?php echo $status_label; ?></span>
			</div>
			<p class="re-verify-result__message"><?php echo esc_html( $result['message'] ); ?></p>

			<?php if ( in_array( $result['status'], array( 'authentic', 'flagged' ), true ) ) : ?>
				<table class="re-verify-result__meta">
					<tr>
						<th>Code Entered</th>
						<td><code><?php echo esc_html( $input_code ); ?></code></td>
					</tr>
					<tr>
						<th>Branch</th>
						<td><?php echo esc_html( $result['branch'] ); ?></td>
					</tr>
					<tr>
						<th>Document Type</th>
						<td><?php echo esc_html( $result['doc_type'] ); ?></td>
					</tr>
					<tr>
						<th>Issued</th>
						<td>
							<?php
							$issued_dt = new DateTime( $result['issued_at'], new DateTimeZone( 'UTC' ) );
							echo esc_html( $issued_dt->format( 'j F Y, H:i' ) . ' UTC' );
							?>
							<span class="re-verify-age">(<?php echo (int) $result['age_days']; ?> days ago)</span>
						</td>
					</tr>
					<tr>
						<th>Total Verifications</th>
						<td><?php echo (int) $result['verify_count']; ?></td>
					</tr>
					<tr>
						<th>Verified By</th>
						<td><?php echo esc_html( wp_get_current_user()->display_name ); ?></td>
					</tr>
					<tr>
						<th>Verified At</th>
						<td>
							<?php
							$now_dt = new DateTime( 'now', new DateTimeZone( 'UTC' ) );
							echo esc_html( $now_dt->format( 'j F Y, H:i' ) . ' UTC' );
							?>
						</td>
					</tr>
				</table>
			<?php endif; ?>
		</div>

		<p>
			<a href="<?php echo esc_url( admin_url( 'admin.php?page=re-verify-verify' ) ); ?>"
			   class="button button-secondary">
				← Verify Another Code
			</a>
		</p>

	<?php else : ?>
	<?php // ── VERIFY FORM ────────────────────────────────── ?>

		<div class="re-verify-card">
			<p class="re-verify-card__intro">
				Enter the verification code exactly as it appears on the document.
				Codes are not case-sensitive.
			</p>

			<?php if ( $is_locked ) : ?>
				<div class="notice notice-error inline">
					<p>
						<strong>Account temporarily locked.</strong>
						Please wait <?php echo (int) ( RE_VERIFY_LOCKOUT_SECONDS / 60 ); ?> minutes before retrying.
					</p>
				</div>
			<?php else : ?>

				<form method="post" action="" class="re-verify-form" autocomplete="off">
					<?php
					// wp_nonce_field generates a hidden input containing a signed token.
					// WordPress verifies this token on POST to prevent CSRF.
					wp_nonce_field( 're_verify_verify_code', 're_verify_nonce' );
					?>

					<div class="re-verify-form__field">
						<label for="re_verify_code" class="re-verify-label">
							Verification Code
							<span class="re-verify-required">*</span>
						</label>
						<input
							type="text"
							id="re_verify_code"
							name="re_verify_code"
							class="re-verify-code-input"
							value="<?php echo esc_attr( $input_code ); ?>"
							placeholder="e.g. RE-LGS-EVL-2026-X7K9P2-Q4"
							maxlength="30"
							spellcheck="false"
							autocorrect="off"
							autocapitalize="characters"
							required
						/>
						<p class="re-verify-field-hint">
							Format: RE-[BRANCH]-[DOCTYPE]-[YEAR]-[RANDOM]-[CHECKSUM]
						</p>
					</div>

					<?php if ( $remaining < RE_VERIFY_MAX_ATTEMPTS ) : ?>
						<p class="re-verify-attempts-warning">
							<span class="dashicons dashicons-warning"></span>
							<?php echo (int) $remaining; ?> attempt<?php echo $remaining === 1 ? '' : 's'; ?> remaining before temporary lockout.
						</p>
					<?php endif; ?>

					<div class="re-verify-form__actions">
						<button
							type="submit"
							name="re_verify_submit"
							value="1"
							class="button button-primary button-large re-verify-submit"
							<?php disabled( $is_locked ); ?>
						>
							<span class="dashicons dashicons-search"></span>
							Verify Code
						</button>
					</div>
				</form>

			<?php endif; ?>
		</div>

	<?php endif; ?>

</div><!-- .wrap -->