<?php
/**
 * RE:Verify — Public Verification View Template
 *
 * This file is loaded by RE_Verify_Public_Verifier::render_shortcode() and
 * handles all frontend layouts (Form, Success, Flagged/Warning, Invalid,
 * Rate-limited, and Bot-trap Spinner states).
 *
 * @package REVerify
 */

if ( ! defined( 'ABSPATH' ) ) {
	exit;
}
?>

<div class="re-verify-public-container">
	<div class="re-verify-public-card">

		<!-- Header -->
		<div class="re-verify-public-card__header">
			<div class="re-verify-public-logo">
				<span class="dashicons dashicons-shield-alt"></span>
			</div>
			<h2 class="re-verify-public-card__title">Document Authenticity Verifier</h2>
			<p class="re-verify-public-card__subtitle">Verify cryptographically signed codes for RE:Verify documents.</p>
		</div>

		<div class="re-verify-public-card__body">

			<!-- State 1: Form (Default / GET) -->
			<?php if ( 'form' === $state ) : ?>
				<?php if ( ! empty( $error_message ) ) : ?>
					<div class="re-verify-public-alert re-verify-public-alert--error" role="alert">
						<span class="dashicons dashicons-warning"></span>
						<div class="re-verify-public-alert__content">
							<?php echo esc_html( $error_message ); ?>
						</div>
					</div>
				<?php endif; ?>

				<form method="post" action="#re-verify-result" class="re-verify-public-form">
					<?php wp_nonce_field( 're_verify_public_check', 're_verify_public_nonce' ); ?>
					<?php echo RE_Verify_Honeypot::render_fields(); ?>

					<div class="re-verify-public-form-group">
						<label for="re_verify_code" class="re-verify-public-label">Enter Verification Code</label>
						<input
							type="text"
							name="re_verify_code"
							id="re_verify_code"
							class="re-verify-public-input"
							placeholder="e.g. RE-LGS-EVL-2026-X7K9P2-Q4"
							value="<?php echo esc_attr( $input_code ); ?>"
							required
							autocomplete="off"
							spellcheck="false"
						/>
						<p class="re-verify-public-field-desc">Enter the full code as printed or stamped on the document.</p>
					</div>

					<button
						type="submit"
						name="re_verify_public_submit"
						class="re-verify-public-btn"
						data-default-text="Verify Document"
						data-loading-text="Verifying..."
					>
						Verify Document
					</button>
				</form>

				<script>
					(function () {
						var form = document.querySelector('.re-verify-public-form');
						if (!form) {
							return;
						}

						form.addEventListener('submit', function () {
    var button = form.querySelector('.re-verify-public-btn[name="re_verify_public_submit"]');
    if (!button || button.disabled) {
        return;
    }

    var loadingText = button.getAttribute('data-loading-text') || 'Verifying...';

    // Defer disabling to the next tick — lets the browser finish
    // constructing the form data set (which happens synchronously
    // right after this handler returns) before we pull the button
    // out of the serialized fields.
    setTimeout(function () {
        button.disabled = true;
        button.classList.add('is-loading');
        button.setAttribute('aria-disabled', 'true');
        button.setAttribute('aria-busy', 'true');
        button.textContent = loadingText;
    }, 0);
});
					})();
				</script>

			<!-- State 2: Authentic (Success Result) -->
			<?php elseif ( 'authentic' === $state && $payload ) : ?>
				<div id="re-verify-result" class="re-verify-public-result-state re-verify-public-result-state--authentic">
					<div class="re-verify-public-badge re-verify-public-badge--success">
						<span class="dashicons dashicons-yes-alt"></span>
						<span>Authentic Document</span>
					</div>

					<h3 class="re-verify-public-result__heading">Verified Authentic</h3>
					<p class="re-verify-public-result__message">
						This document is registered as authentic in our database. The cryptographic signature matches the records.
					</p>

					<div class="re-verify-public-details">
						<div class="re-verify-public-detail-row">
							<span class="re-verify-public-detail-label">Document Type</span>
							<span class="re-verify-public-detail-val"><?php echo esc_html( $payload['doc_type'] ); ?></span>
						</div>
						<div class="re-verify-public-detail-row">
							<span class="re-verify-public-detail-label">Issued Date</span>
							<span class="re-verify-public-detail-val"><?php echo esc_html( $payload['issued_date'] ); ?></span>
						</div>
					</div>

					<div class="re-verify-public-footer">
						<a href="<?php echo esc_url( remove_query_arg( array() ) ); ?>" class="re-verify-public-btn re-verify-public-btn--secondary">
							Verify Another Code
						</a>
					</div>
				</div>

			<!-- State 3: Flagged (Late/Stale Warning) -->
			<?php elseif ( 'flagged' === $state && $payload ) : ?>
				<div id="re-verify-result" class="re-verify-public-result-state re-verify-public-result-state--flagged">
					<div class="re-verify-public-badge re-verify-public-badge--warning">
						<span class="dashicons dashicons-info"></span>
						<span>Verification Warning</span>
					</div>

					<h3 class="re-verify-public-result__heading">Verification Alert</h3>
					<p class="re-verify-public-result__message">
						This document is authentic, but the code may require re-verification due to its age or other status parameters.
					</p>

					<div class="re-verify-public-details">
						<div class="re-verify-public-detail-row">
							<span class="re-verify-public-detail-label">Document Type</span>
							<span class="re-verify-public-detail-val"><?php echo esc_html( $payload['doc_type'] ); ?></span>
						</div>
						<div class="re-verify-public-detail-row">
							<span class="re-verify-public-detail-label">Issued Date</span>
							<span class="re-verify-public-detail-val"><?php echo esc_html( $payload['issued_date'] ); ?></span>
						</div>
					</div>

					<div class="re-verify-public-alert-box">
						<p><strong>Note:</strong> Old verification codes expire for security reasons. If this document was recently presented, please contact support to verify its current active status.</p>
					</div>

					<div class="re-verify-public-footer">
						<a href="/contact/" class="re-verify-public-btn">Contact Us</a>
						<a href="<?php echo esc_url( remove_query_arg( array() ) ); ?>" class="re-verify-public-btn re-verify-public-btn--secondary" style="margin-left: 10px;">
							Verify Another Code
						</a>
					</div>
				</div>

			<!-- State 4: Invalid (Not Found / Bad Checksum / Revoked) -->
			<?php elseif ( 'invalid' === $state ) : ?>
				<div id="re-verify-result" class="re-verify-public-result-state re-verify-public-result-state--invalid">
					<div class="re-verify-public-badge re-verify-public-badge--danger">
						<span class="dashicons dashicons-dismiss"></span>
						<span>Invalid Document</span>
					</div>

					<h3 class="re-verify-public-result__heading">Invalid Code</h3>
					<p class="re-verify-public-result__message">
						The verification code was not found or is no longer valid. If you believe this is a mistake, please double-check the characters (excluding spaces and hyphens) and try again.
					</p>

					<div class="re-verify-public-footer">
						<a href="<?php echo esc_url( remove_query_arg( array() ) ); ?>" class="re-verify-public-btn">
							Try Again
						</a>
					</div>
				</div>

			<!-- State 5: Rate Limited -->
			<?php elseif ( 'rate_limited' === $state ) : ?>
				<div id="re-verify-result" class="re-verify-public-result-state re-verify-public-result-state--rate-limited">
					<div class="re-verify-public-badge re-verify-public-badge--muted">
						<span class="dashicons dashicons-lock"></span>
						<span>Access Blocked</span>
					</div>

					<h3 class="re-verify-public-result__heading">Rate Limit Exceeded</h3>
					<p class="re-verify-public-result__message">
						Too many failed attempts from your IP address. For security reasons, public verifications from this connection are locked for 1 hour. Please try again later.
					</p>

					<div class="re-verify-public-footer">
						<a href="<?php echo esc_url( remove_query_arg( array() ) ); ?>" class="re-verify-public-btn re-verify-public-btn--secondary">
							Close
						</a>
					</div>
				</div>

			<!-- State 6: Bot Caught (Fake loading spinner) -->
			<?php elseif ( 'bot_caught' === $state ) : ?>
				<div id="re-verify-result" class="re-verify-public-bot-trap">
					<div class="re-verify-public-spinner"></div>
					<p class="re-verify-public-spinner-text">Verifying security signature...</p>
					<p class="re-verify-public-spinner-subtext">This process protects our database against brute-force query attacks.</p>
				</div>
			<?php endif; ?>

		</div><!-- .re-verify-public-card__body -->

	</div><!-- .re-verify-public-card -->
</div><!-- .re-verify-public-container -->
