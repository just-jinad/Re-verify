<?php
/**
 * RE:Verify — Delegation Management Page
 *
 * Allows super admin to assign/revoke the re_verify_codes capability
 * to up to 2 WordPress users.
 *
 * WRITE ACTIONS: Super admin only.
 * READ/VIEW: Any user with re_verify_codes cap can see the page
 *            but write actions are hidden and blocked for non-super-admins.
 *
 * @package REVerify
 */

if ( ! defined( 'ABSPATH' ) ) {
    exit;
}

// Capability gate — defence in depth.
if ( ! current_user_can( RE_VERIFY_CAP ) ) {
    wp_die(
        __( 'You do not have permission to access this page.', 're-verify' ),
        __( 'Access Denied', 're-verify' ),
        array( 'response' => 403 )
    );
}

$is_super_admin  = is_super_admin();
$feedback        = null; // ['type' => 'success|error', 'message' => '...']

// ============================================================
// POST HANDLER — Add or revoke delegate
// Super admin only. All other users see the page read-only.
// ============================================================
if ( $is_super_admin && $_SERVER['REQUEST_METHOD'] === 'POST' ) {

    // ── ADD DELEGATE ─────────────────────────────────────────
    if ( isset( $_POST['re_verify_add_delegate'] ) ) {

        if ( ! check_admin_referer( 're_verify_add_delegate', 're_verify_nonce' ) ) {
            $feedback = array( 'type' => 'error', 'message' => 'Security check failed. Please try again.' );
        } else {
            $new_user_id = (int) ( $_POST['delegate_user_id'] ?? 0 );

            if ( $new_user_id < 1 ) {
                $feedback = array( 'type' => 'error', 'message' => 'Please select a valid user.' );
            } else {
                $result = RE_Verify_Delegator::add_delegate( $new_user_id );

                if ( is_wp_error( $result ) ) {
                    $feedback = array( 'type' => 'error', 'message' => $result->get_error_message() );
                } else {
                    $user     = get_userdata( $new_user_id );
                    $feedback = array(
                        'type'    => 'success',
                        'message' => sprintf(
                            '%s has been granted access to RE:Verify.',
                            esc_html( $user->display_name )
                        ),
                    );
                }
            }
        }
    }

    // ── REVOKE DELEGATE ──────────────────────────────────────
    if ( isset( $_POST['re_verify_revoke_delegate'] ) ) {

        if ( ! check_admin_referer( 're_verify_revoke_delegate', 're_verify_nonce' ) ) {
            $feedback = array( 'type' => 'error', 'message' => 'Security check failed. Please try again.' );
        } else {
            $revoke_user_id = (int) ( $_POST['revoke_user_id'] ?? 0 );
            $result         = RE_Verify_Delegator::remove_delegate( $revoke_user_id );

            if ( is_wp_error( $result ) ) {
                $feedback = array( 'type' => 'error', 'message' => $result->get_error_message() );
            } else {
                $user     = get_userdata( $revoke_user_id );
                $feedback = array(
                    'type'    => 'success',
                    'message' => sprintf(
                        'Access revoked for %s.',
                        esc_html( $user->display_name )
                    ),
                );
            }
        }
    }
}

// ============================================================
// DATA FOR VIEW
// ============================================================
$delegates       = RE_Verify_Delegator::get_delegates();
$delegate_count  = count( $delegates );
$remaining_slots = RE_Verify_Delegator::get_remaining_slots();
$slots_full      = $remaining_slots === 0;

// Build list of all users for the add dropdown.
// Exclude: current super admins, already-delegated users.
// Only show users who could meaningfully be delegated to.
$all_users       = get_users( array( 'fields' => array( 'ID', 'display_name', 'user_email' ) ) );
$eligible_users  = array_filter( $all_users, function( $u ) use ( $delegates ) {
    // Exclude super admins — they always have access.
    if ( RE_Verify_Delegator::user_is_delegate( (int) $u->ID ) ) {
        return false; // Already delegated.
    }
    $user = get_userdata( (int) $u->ID );
    if ( in_array( 'administrator', (array) $user->roles, true ) ) {
        return false; // Super admin — exempt.
    }
    return true;
} );

?>
<div class="wrap re-verify-wrap">

    <h1 class="re-verify-page-title">
        <span class="dashicons dashicons-groups"></span>
        RE:Verify — Delegation Management
    </h1>

    <?php if ( $feedback ) : ?>
        <div class="notice notice-<?php echo $feedback['type'] === 'success' ? 'success' : 'error'; ?> is-dismissible re-verify-notice">
            <p><?php echo esc_html( $feedback['message'] ); ?></p>
        </div>
    <?php endif; ?>

    <?php if ( ! $is_super_admin ) : ?>
        <div class="notice notice-info re-verify-notice">
            <p>You can view delegated users here. Only super admins can add or revoke access.</p>
        </div>
    <?php endif; ?>

    <!-- ── SLOT COUNTER ──────────────────────────────────── -->
    <div class="re-verify-card re-verify-slots">
        <div class="re-verify-slots__counter">
            <span class="re-verify-slots__number"><?php echo $delegate_count; ?></span>
            <span class="re-verify-slots__divider">/</span>
            <span class="re-verify-slots__max"><?php echo RE_VERIFY_MAX_DELEGATES; ?></span>
        </div>
        <div class="re-verify-slots__label">
            Delegation slots used
            <?php if ( $slots_full ) : ?>
                <span class="re-verify-slots__full-badge">FULL</span>
            <?php elseif ( $remaining_slots === 1 ) : ?>
                <span class="re-verify-slots__warning-badge">1 slot remaining</span>
            <?php endif; ?>
        </div>
        <p class="re-verify-slots__note">
            Super admins always have access and do not consume a slot.
            Maximum <?php echo RE_VERIFY_MAX_DELEGATES; ?> additional users can be delegated.
        </p>
    </div>

    <!-- ── CURRENT DELEGATES ─────────────────────────────── -->
    <div class="re-verify-card" style="margin-top:16px;">
        <h2 style="margin-top:0;">Current Delegated Users</h2>

        <?php if ( empty( $delegates ) ) : ?>
            <p style="color:#6b7280;">No delegated users yet. Add up to <?php echo RE_VERIFY_MAX_DELEGATES; ?> users below.</p>
        <?php else : ?>
            <table class="wp-list-table widefat fixed striped re-verify-delegates-table">
                <thead>
                    <tr>
                        <th>Name</th>
                        <th>Email</th>
                        <th>Role</th>
                        <?php if ( $is_super_admin ) : ?>
                            <th style="width:120px;">Action</th>
                        <?php endif; ?>
                    </tr>
                </thead>
                <tbody>
                    <?php foreach ( $delegates as $delegate_id ) :
                        $delegate = get_userdata( $delegate_id );
                        if ( ! $delegate ) continue;
                    ?>
                        <tr>
                            <td>
                                <strong><?php echo esc_html( $delegate->display_name ); ?></strong>
                            </td>
                            <td><?php echo esc_html( $delegate->user_email ); ?></td>
                            <td><?php echo esc_html( implode( ', ', $delegate->roles ) ); ?></td>
                            <?php if ( $is_super_admin ) : ?>
                                <td>
                                    <form method="post" action=""
                                          onsubmit="return confirm('Revoke access for <?php echo esc_js( $delegate->display_name ); ?>?');">
                                        <?php wp_nonce_field( 're_verify_revoke_delegate', 're_verify_nonce' ); ?>
                                        <input type="hidden" name="revoke_user_id" value="<?php echo (int) $delegate_id; ?>">
                                        <button type="submit" name="re_verify_revoke_delegate" value="1"
                                                class="button button-small re-verify-btn-danger">
                                            Revoke Access
                                        </button>
                                    </form>
                                </td>
                            <?php endif; ?>
                        </tr>
                    <?php endforeach; ?>
                </tbody>
            </table>
        <?php endif; ?>
    </div>

    <!-- ── ADD DELEGATE FORM (super admin only) ──────────── -->
    <?php if ( $is_super_admin ) : ?>
        <div class="re-verify-card" style="margin-top:16px;">
            <h2 style="margin-top:0;">Add Delegated User</h2>

            <?php if ( $slots_full ) : ?>
                <div class="notice notice-warning inline" style="margin:0 0 16px;">
                    <p>
                        <strong>All delegation slots are full.</strong>
                        Revoke an existing delegate before adding a new one.
                    </p>
                </div>
            <?php endif; ?>

            <form method="post" action="">
                <?php wp_nonce_field( 're_verify_add_delegate', 're_verify_nonce' ); ?>

                <div class="re-verify-form__field">
                    <label for="delegate_user_id" class="re-verify-label">
                        Select User
                        <span class="re-verify-required">*</span>
                    </label>

                    <?php if ( empty( $eligible_users ) ) : ?>
                        <p style="color:#6b7280;">
                            No eligible users found. All non-admin users have already been delegated,
                            or there are no non-administrator users on this site.
                        </p>
                    <?php else : ?>
                        <select
                            id="delegate_user_id"
                            name="delegate_user_id"
                            class="re-verify-select"
                            <?php disabled( $slots_full ); ?>
                            required
                        >
                            <option value="">— Select a user —</option>
                            <?php foreach ( $eligible_users as $u ) : ?>
                                <option value="<?php echo (int) $u->ID; ?>">
                                    <?php echo esc_html( $u->display_name ); ?>
                                    (<?php echo esc_html( $u->user_email ); ?>)
                                </option>
                            <?php endforeach; ?>
                        </select>
                        <p class="re-verify-field-hint">
                            Only non-administrator users are shown. Super admins always have access.
                        </p>
                    <?php endif; ?>
                </div>

                <div class="re-verify-form__actions">
                    <button
                        type="submit"
                        name="re_verify_add_delegate"
                        value="1"
                        class="button button-primary"
                        <?php disabled( $slots_full || empty( $eligible_users ) ); ?>
                    >
                        <span class="dashicons dashicons-plus-alt2"></span>
                        Grant Access
                    </button>
                    <?php if ( $remaining_slots > 0 ) : ?>
                        <span class="re-verify-slots-remaining">
                            <?php echo $remaining_slots; ?> slot<?php echo $remaining_slots === 1 ? '' : 's'; ?> remaining
                        </span>
                    <?php endif; ?>
                </div>
            </form>
        </div>
    <?php endif; ?>

    <!-- ── EXPLANATION BOX ───────────────────────────────── -->
    <div class="re-verify-info-box" style="margin-top:16px;">
        <h3>How Delegation Works</h3>
        <ul>
            <li>Delegated users can <strong>issue</strong> and <strong>verify</strong> codes.</li>
            <li>Only super admins can <strong>revoke codes</strong> or <strong>unflag</strong> them.</li>
            <li>Only super admins can <strong>add or remove</strong> delegated users.</li>
            <li>A maximum of <strong><?php echo RE_VERIFY_MAX_DELEGATES; ?> users</strong> can be delegated at any time.</li>
            <li>Revoking access takes effect immediately — the user's next page load will be blocked.</li>
        </ul>
    </div>

</div><!-- .wrap -->