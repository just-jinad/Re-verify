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

<style>
	/* Subtler placeholder (example code). Typed text keeps its normal size. */
	.re-verify-public-container .re-verify-public-input::placeholder {
		font-size: 13px;
		opacity: 0.45;
	}

	/* Smaller type on tablet (md) and mobile (sm). Inputs stay at 16px to avoid iOS zoom-on-focus. */
	@media (max-width: 1024px) {
		.re-verify-public-container .re-verify-public-card__title { font-size: 26px; line-height: 1.25; }
		.re-verify-public-container .re-verify-public-card__subtitle { font-size: 14px; line-height: 1.5; }
		.re-verify-public-container .re-verify-public-label { font-size: 14px; }
		.re-verify-public-container .re-verify-public-btn { font-size: 14px; }
		.re-verify-public-container .re-verify-public-result__heading { font-size: 20px; }
		.re-verify-public-container .re-verify-public-result__message { font-size: 13px; line-height: 1.55; }
	}

	@media (max-width: 640px) {
		.re-verify-public-container .re-verify-public-input::placeholder { font-size: 12px; }
		.re-verify-public-container .re-verify-public-card__title { font-size: 22px; }
		.re-verify-public-container .re-verify-public-card__subtitle { font-size: 13px; }
		.re-verify-public-container .re-verify-public-label { font-size: 13px; }
		.re-verify-public-container .re-verify-public-btn { font-size: 13px; }
		.re-verify-public-container .re-verify-public-result__heading { font-size: 18px; }
		.re-verify-public-container .re-verify-public-result__message { font-size: 12.5px; }
		.re-verify-public-container .re-verify-public-detail-label,
		.re-verify-public-container .re-verify-public-detail-val { font-size: 12px; }
	}
</style>

<div class="re-verify-public-container">
	<div class="re-verify-public-card">

		<!-- Header -->
		<div class="re-verify-public-card__header">
			<div class="re-verify-public-logo">
				<span class="dashicons dashicons-shield-alt"></span>
			</div>
			<!-- <h2 class="re-verify-public-card__title">Document Authenticity Verifier</h2> -->
			<p class="re-verify-public-card__subtitle">Verify cryptographically signed codes.</p>
		</div>

		<div class="re-verify-public-card__body">

			<!-- State 1: Form (Default / GET) -->
			<?php if ( 'form' === $state ) : ?>
				<?php if ( ! empty( $error_message ) ) : ?>
					<div id="re-verify-result" class="re-verify-public-alert re-verify-public-alert--error" role="alert">
						<span class="dashicons dashicons-warning"></span>
						<div class="re-verify-public-alert__content">
							<?php echo esc_html( $error_message ); ?>
						</div>
					</div>
				<?php endif; ?>

				<form id="re-verify-form" method="post" action="#re-verify-result" class="re-verify-public-form">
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

						// "Try Again" / "Verify Another Code": land on a blank, focused input.
						if (window.location.hash === '#re-verify-form') {
							var codeInput = document.getElementById('re_verify_code');
							var goToForm = function () {
								var top = form.getBoundingClientRect().top + window.pageYOffset - 120;
								window.scrollTo(0, Math.max(top, 0));
							};
							if (codeInput) {
								codeInput.value = '';
							}
							goToForm();
							window.addEventListener('load', function () {
								goToForm();
								setTimeout(goToForm, 300);
								if (codeInput) {
									codeInput.focus({ preventScroll: true });
								}
							});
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
						<a href="<?php echo esc_url( add_query_arg( 're_verify_new', time() ) . '#re-verify-form' ); ?>" class="re-verify-public-btn re-verify-public-btn--secondary">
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
						<a href="<?php echo esc_url( add_query_arg( 're_verify_new', time() ) . '#re-verify-form' ); ?>" class="re-verify-public-btn re-verify-public-btn--secondary" style="margin-left: 10px;">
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
						<a href="<?php echo esc_url( add_query_arg( 're_verify_new', time() ) . '#re-verify-form' ); ?>" class="re-verify-public-btn">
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
						<a href="<?php echo esc_url( add_query_arg( 're_verify_new', time() ) . '#re-verify-form' ); ?>" class="re-verify-public-btn re-verify-public-btn--secondary">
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

<?php if ( 'form' !== $state || ! empty( $error_message ) ) : ?>
	<script>
		// After a submission the page reloads and the browser often stays at
		// the top (hero). Scroll to the result once layout has settled.
		(function () {
			// Give every "Try Again" / "Verify Another Code" click a unique URL so the
			// browser always does a full reload instead of a fragment-only jump.
			var resetLinks = document.querySelectorAll('a[href*="re_verify_new="]');
			Array.prototype.forEach.call(resetLinks, function (link) {
				link.addEventListener('click', function () {
					link.href = link.href.replace(/([?&]re_verify_new=)[^&#]*/, '$1' + Date.now());
				});
			});

			var result = document.getElementById('re-verify-result');
			if (!result) {
				return;
			}

			if ('scrollRestoration' in history) {
				history.scrollRestoration = 'manual';
			}

			var userScrolled = false;
			var markScrolled = function () { userScrolled = true; };
			window.addEventListener('wheel', markScrolled, { passive: true });
			window.addEventListener('touchstart', markScrolled, { passive: true });
			window.addEventListener('keydown', markScrolled);

			var scrollToResult = function () {
				if (userScrolled) {
					return;
				}
				var top = result.getBoundingClientRect().top + window.pageYOffset - 24;
				window.scrollTo(0, Math.max(top, 0));
			};

			scrollToResult();
			document.addEventListener('DOMContentLoaded', scrollToResult);
			window.addEventListener('load', function () {
				scrollToResult();
				// Catch late layout shifts (images, fonts, sliders above).
				setTimeout(scrollToResult, 300);
				setTimeout(scrollToResult, 800);
			});
		})();
	</script>
<?php endif; ?>
