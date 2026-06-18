<?php
/**
 * RE:Verify — Delegator
 *
 * Manages assignment and removal of the re_verify_codes capability.
 * This is the ONLY place in the plugin that calls add_cap() or remove_cap().
 *
 * RULES (locked decisions — do not change without project owner sign-off):
 *   - Super admins always have the capability — cannot be removed via this class
 *   - Maximum 2 non-super-admin users can hold the capability at once
 *   - All write methods are super admin only, enforced at the data layer
 *   - assign_super_admin() is called on plugin activation automatically
 *
 * WHY WE USE add_cap() NOT RAW SQL:
 *   WordPress's WP_User::add_cap() handles serialization of the capabilities
 *   array correctly and updates the user object cache. Raw SQL edits to
 *   wp_usermeta bypass the cache and risk corrupting the serialized string
 *   if the byte counts in the serialized format are wrong.
 *
 * @package REVerify
 */

if ( ! defined( 'ABSPATH' ) ) {
    exit;
}

class RE_Verify_Delegator {

    // ============================================================
    // ACTIVATION
    // Called once on plugin activation from re-verify.php.
    // Gives all super admins the capability automatically so they
    // can access the plugin immediately without manual assignment.
    // ============================================================

    /**
     * Assigns re_verify_codes to all super admins on the site.
     * Safe to call multiple times — add_cap() is idempotent.
     *
     * On single-site WordPress, super admin = administrator with
     * the manage_options capability. We target user ID 1 and any
     * other administrators rather than relying on is_super_admin()
     * which requires a logged-in context.
     */
    public static function assign_super_admin(): void {
        // Get all users with the administrator role.
        $admins = get_users( array(
            'role'   => 'administrator',
            'fields' => 'ID',
        ) );

        foreach ( $admins as $user_id ) {
            $user = get_userdata( (int) $user_id );
            if ( $user && ! $user->has_cap( RE_VERIFY_CAP ) ) {
                $user->add_cap( RE_VERIFY_CAP );
            }
        }
    }

    // ============================================================
    // READ METHODS
    // ============================================================

    /**
     * Returns all WP user IDs currently holding re_verify_codes,
     * excluding super admins (they're permanent — not "delegates").
     *
     * @return int[] Array of WP user IDs.
     */
    public static function get_delegates(): array {
        // get_users with a meta_query finds users whose serialized
        // capabilities contain our custom cap.
        $users = get_users( array(
            'capability' => RE_VERIFY_CAP,
            'fields'     => 'ID',
        ) );

        // Filter out super admins — they're not counted as delegates.
        $delegates = array();
        foreach ( $users as $user_id ) {
            if ( ! self::is_super_admin_user( (int) $user_id ) ) {
                $delegates[] = (int) $user_id;
            }
        }

        return $delegates;
    }

    /**
     * Returns the current delegate count (excludes super admins).
     *
     * @return int
     */
    public static function get_delegate_count(): int {
        return count( self::get_delegates() );
    }

    /**
     * Returns remaining delegation slots.
     *
     * @return int 0, 1, or 2.
     */
    public static function get_remaining_slots(): int {
        return max( 0, RE_VERIFY_MAX_DELEGATES - self::get_delegate_count() );
    }

    /**
     * Checks if a specific user currently holds the capability.
     *
     * @param int $user_id WP user ID.
     * @return bool
     */
    public static function user_is_delegate( int $user_id ): bool {
        $user = get_userdata( $user_id );
        if ( ! $user ) {
            return false;
        }
        return $user->has_cap( RE_VERIFY_CAP );
    }

    // ============================================================
    // WRITE METHODS
    // All super admin only — enforced here, not just in the UI.
    // ============================================================

    /**
     * Grants re_verify_codes to a user.
     *
     * @param int $user_id WP user ID to delegate to.
     * @return true|WP_Error True on success. WP_Error with message on failure.
     */
    public static function add_delegate( int $user_id ): true|WP_Error {
        // Gate 1: caller must be super admin.
        if ( ! is_super_admin() ) {
            return new WP_Error(
                're_verify_forbidden',
                'Only super admins can assign the re_verify_codes capability.'
            );
        }

        // Gate 2: target user must exist.
        $user = get_userdata( $user_id );
        if ( ! $user ) {
            return new WP_Error(
                're_verify_invalid_user',
                'User not found.'
            );
        }

        // Gate 3: don't double-assign.
        if ( $user->has_cap( RE_VERIFY_CAP ) ) {
            return new WP_Error(
                're_verify_already_delegate',
                sprintf( '%s already has the re_verify_codes capability.', $user->display_name )
            );
        }

        // Gate 4: super admins are exempt from the delegate cap —
        // they always have the capability regardless of this system.
        if ( self::is_super_admin_user( $user_id ) ) {
            return new WP_Error(
                're_verify_super_admin',
                'Super admins always have access. They do not consume a delegation slot.'
            );
        }

        // Gate 5: enforce the 2-user cap.
        if ( self::get_delegate_count() >= RE_VERIFY_MAX_DELEGATES ) {
            return new WP_Error(
                're_verify_limit_reached',
                sprintf(
                    'Maximum of %d delegated users reached. Revoke an existing delegate before adding a new one.',
                    RE_VERIFY_MAX_DELEGATES
                )
            );
        }

        // All gates passed — assign the capability.
        $user->add_cap( RE_VERIFY_CAP );

        return true;
    }

    /**
     * Revokes re_verify_codes from a user.
     *
     * @param int $user_id WP user ID to revoke from.
     * @return true|WP_Error
     */
    public static function remove_delegate( int $user_id ): true|WP_Error {
        // Gate 1: caller must be super admin.
        if ( ! is_super_admin() ) {
            return new WP_Error(
                're_verify_forbidden',
                'Only super admins can revoke the re_verify_codes capability.'
            );
        }

        // Gate 2: cannot revoke from super admins.
        if ( self::is_super_admin_user( $user_id ) ) {
            return new WP_Error(
                're_verify_super_admin',
                'Cannot revoke re_verify_codes from a super admin.'
            );
        }

        // Gate 3: target user must exist.
        $user = get_userdata( $user_id );
        if ( ! $user ) {
            return new WP_Error(
                're_verify_invalid_user',
                'User not found.'
            );
        }

        // Gate 4: must actually have the cap to revoke it.
        if ( ! $user->has_cap( RE_VERIFY_CAP ) ) {
            return new WP_Error(
                're_verify_not_delegate',
                sprintf( '%s does not have the re_verify_codes capability.', $user->display_name )
            );
        }

        $user->remove_cap( RE_VERIFY_CAP );

        return true;
    }

    // ============================================================
    // HELPERS
    // ============================================================

    /**
     * Checks if a user ID belongs to a super admin.
     * Works correctly on both single-site and multisite.
     *
     * We use get_userdata + administrator role check rather than
     * is_super_admin() because the latter requires a current user
     * context and may not work correctly during activation hooks.
     *
     * @param int $user_id
     * @return bool
     */
    private static function is_super_admin_user( int $user_id ): bool {
        // On multisite, use the native function.
        if ( is_multisite() ) {
            return is_super_admin( $user_id );
        }

        // On single site, administrator role = super admin.
        $user = get_userdata( $user_id );
        if ( ! $user ) {
            return false;
        }

        return in_array( 'administrator', (array) $user->roles, true );
    }
}