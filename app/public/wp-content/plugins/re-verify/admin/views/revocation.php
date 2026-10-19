<?php
/**
 * RE:Verify — Revocation & Unflag Management
 *
 * Super admin only. Lists flagged and revoked codes and allows:
 *   - Revoking a code (permanent — marks it as no longer valid)
 *   - Unflagging a code (requires a mandatory written note)
 *
 * ACCESS: Menu-gated to 'manage_options' in class-admin-menu.php.
 *         We re-check is_super_admin() here as defence in depth —
 *         both revoke_code() and unflag_code() in DB_Handler also
 *         independently verify is_super_admin() before writing.
 *
 * @package REVerify
 */

if ( ! defined( 'ABSPATH' ) ) {
    exit;
}

// Capability + role gate. This page is stricter than other views —
// re_verify_codes alone is not enough, the user must be super admin.
if ( ! current_user_can( RE_VERIFY_CAP ) || ! is_super_admin() ) {
    wp_die(
        __( 'You do not have permission to access this page. Revocation and unflagging are restricted to super admins.', 're-verify' ),
        __( 'Access Denied', 're-verify' ),
        array( 'response' => 403 )
    );
}

$current_user_id = get_current_user_id();
$feedback         = null; // ['type' => 'success|error', 'message' => '...']

// ============================================================
// POST HANDLER — Revoke or Unflag a code
// ============================================================
if ( $_SERVER['REQUEST_METHOD'] === 'POST' ) {

    // ── REVOKE ────────────────────────────────────────────
    if ( isset( $_POST['re_verify_revoke_code'] ) ) {

        if ( ! check_admin_referer( 're_verify_revoke_code', 're_verify_nonce' ) ) {
            $feedback = array( 'type' => 'error', 'message' => 'Security check failed. Please try again.' );
        } else {
            $code_id = (int) ( $_POST['code_id'] ?? 0 );

            if ( $code_id < 1 ) {
                $feedback = array( 'type' => 'error', 'message' => 'Invalid code reference.' );
            } else {
                $success = RE_Verify_DB_Handler::revoke_code( $code_id, $current_user_id );

                if ( $success ) {
                    // Log the revocation as an audit event for full traceability.
                    RE_Verify_Event_Logger::log( array(
                        'code_id'     => $code_id,
                        'verified_by' => $current_user_id,
                        'outcome'     => RE_Verify_Event_Logger::OUTCOME_REVOKED,
                        'input_hash'  => null,
                        'ip_address'  => RE_Verify_Rate_Limiter::get_client_ip(),
                    ) );

                    $feedback = array(
                        'type'    => 'success',
                        'message' => sprintf( 'Code #%d has been revoked. It will fail all future verifications.', $code_id ),
                    );
                } else {
                    $feedback = array(
                        'type'    => 'error',
                        'message' => sprintf( 'Could not revoke code #%d. It may already be revoked or no longer exist.', $code_id ),
                    );
                }
            }
        }
    }

    // ── UNFLAG ────────────────────────────────────────────
    if ( isset( $_POST['re_verify_unflag_code'] ) ) {

        if ( ! check_admin_referer( 're_verify_unflag_code', 're_verify_nonce' ) ) {
            $feedback = array( 'type' => 'error', 'message' => 'Security check failed. Please try again.' );
        } else {
            $code_id = (int) ( $_POST['code_id'] ?? 0 );
            $note    = isset( $_POST['unflag_note'] ) ? sanitize_textarea_field( wp_unslash( $_POST['unflag_note'] ) ) : '';

            if ( $code_id < 1 ) {
                $feedback = array( 'type' => 'error', 'message' => 'Invalid code reference.' );
            } elseif ( '' === trim( $note ) ) {
                // Mandatory note — enforced here AND at the data layer.
                // Double enforcement: a UI bug or direct POST request
                // cannot bypass the audit-trail requirement.
                $feedback = array( 'type' => 'error', 'message' => 'A written note is required to unflag a code. This preserves the audit trail.' );
            } else {
                $success = RE_Verify_DB_Handler::unflag_code( $code_id, $current_user_id, $note );

                if ( $success ) {
                    $feedback = array(
                        'type'    => 'success',
                        'message' => sprintf( 'Code #%d has been unflagged. Your note has been recorded.', $code_id ),
                    );
                } else {
                    $feedback = array(
                        'type'    => 'error',
                        'message' => sprintf( 'Could not unflag code #%d. It may not currently be flagged.', $code_id ),
                    );
                }
            }
        }
    }
}

// ============================================================
// READ FILTER + PAGINATION
// ============================================================
$valid_filters  = array( 'flagged', 'revoked', 'all' );
$current_filter = isset( $_GET['filter'] ) ? sanitize_text_field( wp_unslash( $_GET['filter'] ) ) : 'flagged';
if ( ! in_array( $current_filter, $valid_filters, true ) ) {
    $current_filter = 'flagged';
}

$current_page = isset( $_GET['paged'] ) ? max( 1, (int) $_GET['paged'] ) : 1;
$per_page     = 20;

$result      = RE_Verify_DB_Handler::get_codes( array(
    'per_page' => $per_page,
    'page'     => $current_page,
    'filter'   => $current_filter,
) );
$codes       = $result['rows'];
$total       = $result['total'];
$total_pages = max( 1, (int) ceil( $total / $per_page ) );

$base_url = admin_url( 'admin.php?page=re-verify-revocation' );

?>
<div class="wrap re-verify-wrap re-verify-wrap--wide">

    <h1 class="re-verify-page-title">
        <span class="dashicons dashicons-warning"></span>
        RE:Verify — Revocation & Flag Review
    </h1>

    <?php if ( $feedback ) : ?>
        <div class="notice notice-<?php echo $feedback['type'] === 'success' ? 'success' : 'error'; ?> is-dismissible re-verify-notice">
            <p><?php echo esc_html( $feedback['message'] ); ?></p>
        </div>
    <?php endif; ?>

    <p class="re-verify-card__intro" style="margin-bottom:16px;">
        Codes verified more than <?php echo (int) RE_VERIFY_FLAG_AFTER_DAYS; ?> days after issuance are
        automatically flagged for review. Revocation is permanent and immediately invalidates a code.
        Unflagging requires a written justification, which is permanently recorded.
    </p>

    <!-- ── FILTER TABS ────────────────────────────────────── -->
    <div class="re-verify-tabs">
        <a href="<?php echo esc_url( add_query_arg( 'filter', 'flagged', $base_url ) ); ?>"
           class="re-verify-tab <?php echo $current_filter === 'flagged' ? 'is-active' : ''; ?>">
            Flagged (Needs Review)
        </a>
        <a href="<?php echo esc_url( add_query_arg( 'filter', 'revoked', $base_url ) ); ?>"
           class="re-verify-tab <?php echo $current_filter === 'revoked' ? 'is-active' : ''; ?>">
            Revoked
        </a>
        <a href="<?php echo esc_url( add_query_arg( 'filter', 'all', $base_url ) ); ?>"
           class="re-verify-tab <?php echo $current_filter === 'all' ? 'is-active' : ''; ?>">
            All Codes
        </a>

        <span class="re-verify-result-count" style="margin-left:auto;">
            <?php
            printf(
                /* translators: %d: number of codes */
                esc_html( _n( '%d code', '%d codes', $total, 're-verify' ) ),
                (int) $total
            );
            ?>
        </span>
    </div>

    <!-- ── CODE TABLE ─────────────────────────────────────── -->
    <?php if ( empty( $codes ) ) : ?>

        <div class="re-verify-card">
            <p style="color:#6b7280; text-align:center; margin: 24px 0;">
                <?php if ( $current_filter === 'flagged' ) : ?>
                    No codes currently require review. Codes appear here when verified more than
                    <?php echo (int) RE_VERIFY_FLAG_AFTER_DAYS; ?> days after issuance.
                <?php elseif ( $current_filter === 'revoked' ) : ?>
                    No codes have been revoked.
                <?php else : ?>
                    No codes have been issued yet.
                <?php endif; ?>
            </p>
        </div>

    <?php else : ?>

        <table class="wp-list-table widefat fixed striped re-verify-revocation-table">
            <thead>
                <tr>
                    <th class="re-col-id">ID</th>
                    <th class="re-col-branch">Branch / Type</th>
                    <th class="re-col-time">Issued (UTC)</th>
                    <th class="re-col-time">Last Verified</th>
                    <th class="re-col-count">Verifications</th>
                    <th class="re-col-status">Status</th>
                    <th class="re-col-actions">Actions</th>
                </tr>
            </thead>
            <tbody>
                <?php foreach ( $codes as $code ) :
                    $issued_dt = new DateTime( $code->issued_at, new DateTimeZone( 'UTC' ) );
                    $last_verified_dt = $code->last_verified_at
                        ? new DateTime( $code->last_verified_at, new DateTimeZone( 'UTC' ) )
                        : null;

                    $issuer = get_userdata( (int) $code->issued_by );
                    $issuer_name = $issuer ? $issuer->display_name : sprintf( 'User #%d', $code->issued_by );
                ?>
                    <tr>
                        <td class="re-col-id">#<?php echo (int) $code->id; ?></td>
                        <td class="re-col-branch">
                            <?php echo esc_html( $code->branch ); ?> / <?php echo esc_html( $code->doc_type ); ?>
                            <div class="re-verify-subtext">by <?php echo esc_html( $issuer_name ); ?></div>
                        </td>
                        <td class="re-col-time"><?php echo esc_html( $issued_dt->format( 'd M Y, H:i' ) ); ?></td>
                        <td class="re-col-time">
                            <?php echo $last_verified_dt ? esc_html( $last_verified_dt->format( 'd M Y, H:i' ) ) : '<span class="re-verify-muted">Never</span>'; ?>
                        </td>
                        <td class="re-col-count"><?php echo (int) $code->verify_count; ?></td>
                        <td class="re-col-status">
                            <?php if ( (int) $code->revoked === 1 ) : ?>
                                <span class="re-verify-outcome re-verify-outcome--error">Revoked</span>
                                <div class="re-verify-subtext">
                                    <?php
                                    $revoked_dt = new DateTime( $code->revoked_at, new DateTimeZone( 'UTC' ) );
                                    echo esc_html( $revoked_dt->format( 'd M Y, H:i' ) );
                                    ?>
                                </div>
                            <?php elseif ( (int) $code->flagged === 1 ) : ?>
                                <span class="re-verify-outcome re-verify-outcome--warning">Flagged</span>
                            <?php else : ?>
                                <span class="re-verify-outcome re-verify-outcome--success">Normal</span>
                            <?php endif; ?>

                            <?php if ( $code->unflagged_at ) : ?>
                                <div class="re-verify-subtext re-verify-subtext--muted">
                                    Previously unflagged
                                </div>
                            <?php endif; ?>
                        </td>
                        <td class="re-col-actions">
                            <?php if ( (int) $code->revoked === 1 ) : ?>
                                <span class="re-verify-muted">No actions available</span>
                            <?php else : ?>
                                <div class="re-verify-action-buttons">
                                    <?php if ( (int) $code->flagged === 1 ) : ?>
                                        <button type="button" class="button button-small"
                                                onclick="document.getElementById('unflag-modal-<?php echo (int) $code->id; ?>').showModal()">
                                            Unflag
                                        </button>
                                    <?php endif; ?>

                                    <button type="button" class="button button-small re-verify-btn-danger"
                                            onclick="document.getElementById('revoke-modal-<?php echo (int) $code->id; ?>').showModal()">
                                        Revoke
                                    </button>
                                </div>

                                <!-- ── REVOKE MODAL ─────────────────────── -->
                                <dialog id="revoke-modal-<?php echo (int) $code->id; ?>" class="re-verify-modal">
                                    <form method="post" action="">
                                        <?php wp_nonce_field( 're_verify_revoke_code', 're_verify_nonce' ); ?>
                                        <input type="hidden" name="code_id" value="<?php echo (int) $code->id; ?>">

                                        <h3>Revoke Code #<?php echo (int) $code->id; ?>?</h3>
                                        <p>
                                            This is <strong>permanent</strong>. The code will fail every future
                                            verification attempt with "This code has been revoked."
                                            This cannot be undone.
                                        </p>

                                        <div class="re-verify-modal-actions">
                                            <button type="button" class="button"
                                                    onclick="this.closest('dialog').close()">
                                                Cancel
                                            </button>
                                            <button type="submit" name="re_verify_revoke_code" value="1"
                                                    class="button button-primary re-verify-btn-danger-solid">
                                                Yes, Revoke Permanently
                                            </button>
                                        </div>
                                    </form>
                                </dialog>

                                <!-- ── UNFLAG MODAL ─────────────────────── -->
                                <?php if ( (int) $code->flagged === 1 ) : ?>
                                <dialog id="unflag-modal-<?php echo (int) $code->id; ?>" class="re-verify-modal">
                                    <form method="post" action="">
                                        <?php wp_nonce_field( 're_verify_unflag_code', 're_verify_nonce' ); ?>
                                        <input type="hidden" name="code_id" value="<?php echo (int) $code->id; ?>">

                                        <h3>Unflag Code #<?php echo (int) $code->id; ?></h3>
                                        <p>
                                            This code was flagged because it was verified more than
                                            <?php echo (int) RE_VERIFY_FLAG_AFTER_DAYS; ?> days after issuance.
                                            Provide a reason for clearing this flag — this note is
                                            permanently recorded.
                                        </p>

                                        <div class="re-verify-form__field">
                                            <label for="unflag-note-<?php echo (int) $code->id; ?>" class="re-verify-label">
                                                Reason <span class="re-verify-required">*</span>
                                            </label>
                                            <textarea
                                                id="unflag-note-<?php echo (int) $code->id; ?>"
                                                name="unflag_note"
                                                class="re-verify-textarea"
                                                rows="3"
                                                required
                                                placeholder="e.g. Verified with legal team — late verification confirmed legitimate due to ongoing litigation."
                                            ></textarea>
                                        </div>

                                        <div class="re-verify-modal-actions">
                                            <button type="button" class="button"
                                                    onclick="this.closest('dialog').close()">
                                                Cancel
                                            </button>
                                            <button type="submit" name="re_verify_unflag_code" value="1"
                                                    class="button button-primary">
                                                Clear Flag
                                            </button>
                                        </div>
                                    </form>
                                </dialog>
                                <?php endif; ?>

                            <?php endif; ?>
                        </td>
                    </tr>

                    <?php if ( $code->unflag_note ) : ?>
                        <tr class="re-verify-note-row">
                            <td></td>
                            <td colspan="6">
                                <div class="re-verify-past-note">
                                    <strong>Previous unflag note:</strong> <?php echo esc_html( $code->unflag_note ); ?>
                                    <?php if ( $code->unflagged_by ) :
                                        $unflagger = get_userdata( (int) $code->unflagged_by );
                                        $unflagged_dt = new DateTime( $code->unflagged_at, new DateTimeZone( 'UTC' ) );
                                    ?>
                                        <span class="re-verify-subtext re-verify-subtext--muted">
                                            — <?php echo esc_html( $unflagger ? $unflagger->display_name : 'Unknown' ); ?>,
                                            <?php echo esc_html( $unflagged_dt->format( 'd M Y, H:i' ) ); ?> UTC
                                        </span>
                                    <?php endif; ?>
                                </div>
                            </td>
                        </tr>
                    <?php endif; ?>

                <?php endforeach; ?>
            </tbody>
        </table>

        <!-- ── PAGINATION ─────────────────────────────────── -->
        <?php if ( $total_pages > 1 ) : ?>
            <div class="re-verify-pagination">
                <?php
                $args = array( 'page' => 're-verify-revocation', 'filter' => $current_filter );

                if ( $current_page > 1 ) {
                    printf(
                        '<a href="%s" class="button">&larr; Previous</a>',
                        esc_url( add_query_arg( $args + array( 'paged' => $current_page - 1 ), admin_url( 'admin.php' ) ) )
                    );
                }
                ?>
                <span class="re-verify-pagination__status">
                    Page <?php echo (int) $current_page; ?> of <?php echo (int) $total_pages; ?>
                </span>
                <?php
                if ( $current_page < $total_pages ) {
                    printf(
                        '<a href="%s" class="button">Next &rarr;</a>',
                        esc_url( add_query_arg( $args + array( 'paged' => $current_page + 1 ), admin_url( 'admin.php' ) ) )
                    );
                }
                ?>
            </div>
        <?php endif; ?>

    <?php endif; ?>

</div><!-- .wrap -->