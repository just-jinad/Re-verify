<?php
/**
 * RE:Verify - Issue Code View
 *
 * Renders the code generation form and handles the POST submission
 * within the same request. If issuance succeeds, the raw code is
 * displayed ONCE in this same response and never stored anywhere.
 *
 * Security model:
 * - Capability check before ANY output.
 * - Nonce verified before processing POST.
 * - Raw code shown once — not in session, not in transient, not in DB.
 * - All user input sanitized via RE_Verify_Code_Generator::issue() internals,
 *   but we also sanitize here before passing to keep the view honest.
 *
 * STYLING NOTE:
 * This view uses the shared .re-verify-* design system defined in
 * assets/css/admin.css — the same classes used by verify.php,
 * delegation.php, logs.php, and revocation.php. An earlier draft of
 * this file used a separate .rev-* convention with its own custom
 * header/nav; that has been removed in favour of WordPress's native
 * admin sidebar navigation and the shared stylesheet.
 *
 * @package REVerify
 * @since   1.1.0
 */

if ( ! defined( 'ABSPATH' ) ) {
    exit;
}

// Hard capability check — anyone hitting this URL without the cap gets nothing.
if ( ! current_user_can( RE_VERIFY_CAP ) ) {
    wp_die(
        'You do not have permission to issue verification codes.',
        'Access Denied',
        [ 'response' => 403 ]
    );
}

// -------------------------------------------------------------------------
// POST Handler — runs before any HTML output.
// -------------------------------------------------------------------------

$issued_code = null;  // Raw code string if issuance succeeded.
$issued_id   = null;  // DB row ID for reference.
$issue_error = null;  // WP_Error message string on failure.

if ( 'POST' === $_SERVER['REQUEST_METHOD'] ) {

    // 1. Nonce verification — must pass before we touch any $_POST data.
    if ( ! isset( $_POST['re_verify_issue_nonce'] )
        || ! wp_verify_nonce( $_POST['re_verify_issue_nonce'], 're_verify_issue_code' )
    ) {
        wp_die( 'Security check failed. Go back and try again.', 'Nonce Error', [ 'response' => 403 ] );
    }

    // 2. Collect and sanitize inputs.
    $branch   = isset( $_POST['branch'] )   ? sanitize_text_field( wp_unslash( $_POST['branch'] ) )   : '';
    $doc_type = isset( $_POST['doc_type'] ) ? sanitize_text_field( wp_unslash( $_POST['doc_type'] ) ) : '';
    $notes    = isset( $_POST['notes'] )    ? sanitize_textarea_field( wp_unslash( $_POST['notes'] ) ) : '';

    // 3. Call the generator — it does its own sanitization too (defence in depth).
    $result = RE_Verify_Code_Generator::issue(
        $branch,
        $doc_type,
        get_current_user_id(),
        $notes
    );

    if ( is_wp_error( $result ) ) {
        $issue_error = $result->get_error_message();
    } else {
        // Raw code lives only in this variable for the duration of this request.
        $issued_code = $result['code'];
        $issued_id   = $result['id'];
    }
}

// -------------------------------------------------------------------------
// Branch and doc type options — pulled from wp_options (configurable).
// Fallback to expanded defaults and update DB options if only old defaults exist.
// -------------------------------------------------------------------------
$branches = get_option( 're_verify_branches', array() );
if ( empty( $branches ) || count( $branches ) <= 2 ) {
    $branches = array(
        'ABJ' => 'Abuja (FCT)',
        'ABI' => 'Abia',
        'ADA' => 'Adamawa',
        'AKI' => 'Akwa Ibom',
        'ANA' => 'Anambra',
        'BAU' => 'Bauchi',
        'BAY' => 'Bayelsa',
        'BEN' => 'Benue',
        'BOR' => 'Borno',
        'CRO' => 'Cross River',
        'DEL' => 'Delta',
        'EBO' => 'Ebonyi',
        'EDO' => 'Edo',
        'EKI' => 'Ekiti',
        'ENU' => 'Enugu',
        'GOM' => 'Gombe',
        'IMO' => 'Imo',
        'JIG' => 'Jigawa',
        'KAD' => 'Kaduna',
        'KAN' => 'Kano',
        'KAT' => 'Katsina',
        'KEB' => 'Kebbi',
        'KOG' => 'Kogi',
        'KWA' => 'Kwara',
        'LGS' => 'Lagos',
        'NAS' => 'Nasarawa',
        'NGR' => 'Niger',
        'OGU' => 'Ogun',
        'OND' => 'Ondo',
        'OSN' => 'Osun',
        'OYO' => 'Oyo',
        'PLA' => 'Plateau',
        'RIV' => 'Rivers',
        'SOK' => 'Sokoto',
        'TAR' => 'Taraba',
        'YOB' => 'Yobe',
        'ZAM' => 'Zamfara',
    );
    update_option( 're_verify_branches', $branches );
}

$doc_types = get_option( 're_verify_doc_types', array() );
if ( empty( $doc_types ) || count( $doc_types ) <= 3 ) {
    $doc_types = array(
        'EVL' => 'Evaluation Report',
        'INS' => 'Inspection Report',
        'LTR' => 'Letter',
        'VAL' => 'Valuation Report',
        'AGR' => 'Agreement',
        'DED' => 'Deed',
        'SUR' => 'Survey Plan',
        'REP' => 'Report',
        'CRT' => 'Certificate',
        'REC' => 'Receipt',
        'INV' => 'Invoice',
        'OTH' => 'Other Document',
    );
    update_option( 're_verify_doc_types', $doc_types );
}
?>

<div class="wrap re-verify-wrap">

    <h1 class="re-verify-page-title">
        <span class="dashicons dashicons-shield-alt"></span>
        RE:Verify — Issue Authenticity Code
    </h1>

    <?php if ( $issued_code ) : ?>
        <!-- ============================================================
             SUCCESS STATE — Code issued. Display ONCE. Never retrievable.
             ============================================================ -->
        <div class="re-verify-result re-verify-result--success" role="alert" aria-live="polite">
            <div class="re-verify-result__header">
                <span class="dashicons dashicons-yes-alt"></span>
                <span class="re-verify-result__label">CODE ISSUED</span>
            </div>

            <p class="re-verify-result__message">
                <strong>Stamp this code on the document now.</strong>
                It will not be shown again after you leave this page.
            </p>

            <div class="re-verify-code-display">
                <span class="re-verify-code-display__label">Authenticity Code</span>
                <div class="re-verify-code-display__code" id="rev-issued-code">
                    <?php echo esc_html( $issued_code ); ?>
                </div>
                <button
                    class="button button-secondary re-verify-copy-btn"
                    type="button"
                    data-copy-target="rev-issued-code"
                >
                    <span class="dashicons dashicons-clipboard"></span>
                    Copy
                </button>
            </div>

            <table class="re-verify-result__meta">
                <tr>
                    <th>Record ID</th>
                    <td>#<?php echo esc_html( $issued_id ); ?></td>
                </tr>
                <tr>
                    <th>Issued by</th>
                    <td><?php echo esc_html( wp_get_current_user()->display_name ); ?></td>
                </tr>
                <tr>
                    <th>Issued at</th>
                    <td><?php echo esc_html( gmdate( 'D, d M Y H:i:s' ) . ' UTC' ); ?></td>
                </tr>
            </table>
        </div>

        <p>
            <a href="<?php echo esc_url( admin_url( 'admin.php?page=re-verify' ) ); ?>" class="button button-secondary">
                ← Issue Another Code
            </a>
        </p>

    <?php else : ?>
        <!-- ============================================================
             FORM STATE — Issue new code.
             ============================================================ -->

        <?php if ( $issue_error ) : ?>
            <div class="notice notice-error re-verify-notice">
                <p><strong>Issuance failed:</strong> <?php echo esc_html( $issue_error ); ?></p>
            </div>
        <?php endif; ?>

        <div class="re-verify-card">
            <p class="re-verify-card__intro">
                Generate a cryptographically signed code for a new document.
                The code is shown once — stamp it on the document immediately.
            </p>

            <form method="POST" action="<?php echo esc_url( admin_url( 'admin.php?page=re-verify' ) ); ?>" class="re-verify-form" novalidate>
                <?php wp_nonce_field( 're_verify_issue_code', 're_verify_issue_nonce' ); ?>

                <div class="re-verify-form__field">
                    <label class="re-verify-label" for="rev-branch">
                        Branch <span class="re-verify-required">*</span>
                    </label>
                    <select class="re-verify-select" id="rev-branch" name="branch" required>
                        <option value="">— Select branch —</option>
                        <?php foreach ( $branches as $abbr => $label ) : ?>
                            <option value="<?php echo esc_attr( $abbr ); ?>" <?php selected( $_POST['branch'] ?? '', $abbr ); ?>>
                                <?php echo esc_html( $abbr . ' — ' . $label ); ?>
                            </option>
                        <?php endforeach; ?>
                    </select>
                </div>

                <div class="re-verify-form__field">
                    <label class="re-verify-label" for="rev-doc-type">
                        Document Type <span class="re-verify-required">*</span>
                    </label>
                    <select class="re-verify-select" id="rev-doc-type" name="doc_type" required>
                        <option value="">— Select type —</option>
                        <?php foreach ( $doc_types as $abbr => $label ) : ?>
                            <option value="<?php echo esc_attr( $abbr ); ?>" <?php selected( $_POST['doc_type'] ?? '', $abbr ); ?>>
                                <?php echo esc_html( $abbr . ' — ' . $label ); ?>
                            </option>
                        <?php endforeach; ?>
                    </select>
                </div>

                <div class="re-verify-form__field">
                    <label class="re-verify-label" for="rev-notes">
                        Internal Note <span class="re-verify-field-hint">(optional)</span>
                    </label>
                    <textarea
                        class="re-verify-textarea"
                        id="rev-notes"
                        name="notes"
                        rows="3"
                        placeholder="e.g. Issued for Mr Adeyemi — Plot 22 Lekki Phase 1 evaluation"
                        maxlength="500"
                    ><?php echo esc_textarea( $_POST['notes'] ?? '' ); ?></textarea>
                </div>

                <div class="re-verify-form__actions">
                    <button class="button button-primary button-large re-verify-submit" type="submit">
                        <span class="dashicons dashicons-plus-alt2"></span>
                        Generate Code
                    </button>
                </div>

                <p class="re-verify-field-hint" style="margin-top:10px;">
                    The code is shown once after generation. Have the document ready to stamp.
                </p>
            </form>
        </div>

    <?php endif; ?>

</div><!-- .wrap -->

<script>
// Minimal inline script — copies the issued code to clipboard.
// Scoped to this page only; no external JS file dependency.
document.addEventListener('DOMContentLoaded', function () {
    var btn = document.querySelector('.re-verify-copy-btn');
    if (!btn) return;

    btn.addEventListener('click', function () {
        var targetId = btn.getAttribute('data-copy-target');
        var el = document.getElementById(targetId);
        if (!el) return;

        var text = el.textContent.trim();
        navigator.clipboard.writeText(text).then(function () {
            var original = btn.innerHTML;
            btn.innerHTML = '<span class="dashicons dashicons-yes"></span> Copied!';
            setTimeout(function () { btn.innerHTML = original; }, 1500);
        });
    });
});
</script>