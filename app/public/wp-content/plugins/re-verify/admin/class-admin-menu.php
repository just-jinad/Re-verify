<?php
/**
 * RE:Verify - Admin Menu Registration
 *
 * Registers all plugin pages in the WordPress admin sidebar.
 * Enforces capability checks at the menu level (defence in depth —
 * individual views also check before rendering any sensitive output).
 *
 * NOTE ON CAPABILITY STRING:
 * We use the raw string 're_verify_codes' directly in add_menu_page
 * and add_submenu_page calls instead of the RE_VERIFY_CAP constant.
 * WordPress evaluates these capability arguments immediately when
 * register() runs inside the admin_menu hook. Using the raw string
 * eliminates any risk of constant resolution timing issues.
 * RE_VERIFY_CAP is still used everywhere else in the plugin.
 *
 * @package REVerify
 * @since   1.1.0
 */

if ( ! defined( 'ABSPATH' ) ) {
    exit;
}

class RE_Verify_Admin_Menu {

    /**
     * Hook into WP admin_menu to register all plugin pages.
     * Called from re-verify.php on admin_menu action.
     */
    public static function register(): void {

        // Top-level menu item — points to the Generate page as default.
        add_menu_page(
            'RE:Verify',
            'RE:Verify',
            're_verify_codes',            // Raw string — not constant (see file note above)
            're-verify',
            [ self::class, 'render_generate' ],
            'dashicons-shield-alt',
            30
        );

        // Rename the auto-generated first submenu from "RE:Verify" to "Issue Code".
        add_submenu_page(
            're-verify',
            'Issue Code — RE:Verify',
            'Issue Code',
            're_verify_codes',
            're-verify',
            [ self::class, 'render_generate' ]
        );

        // Verify Code page.
        add_submenu_page(
            're-verify',
            'Verify Code — RE:Verify',
            'Verify Code',
            're_verify_codes',
            're-verify-verify',
            [ self::class, 'render_verify' ]
        );

        // Delegation management.
        // View enforces super admin for all write actions.
        add_submenu_page(
            're-verify',
            'Delegation — RE:Verify',
            'Delegation',
            're_verify_codes',
            're-verify-delegation',
            [ self::class, 'render_delegation' ]
        );

        // Audit log — readable by anyone with the cap.
        add_submenu_page(
            're-verify',
            'Audit Log — RE:Verify',
            'Audit Log',
            're_verify_codes',
            're-verify-logs',
            [ self::class, 'render_logs' ]
        );

        // Revocation UI — super admin only.
        // Uses 'manage_options' which is WordPress's standard super admin capability.
        add_submenu_page(
            're-verify',
            'Revocation — RE:Verify',
            'Revocation',
            'manage_options',
            're-verify-revocation',
            [ self::class, 'render_revocation' ]
        );
    }

    /**
     * Enqueue plugin assets only on RE:Verify admin pages.
     * Hooked to admin_enqueue_scripts from re-verify.php.
     *
     * @param string $hook Current admin page hook suffix.
     */
    public static function enqueue_assets( string $hook ): void {
        $our_pages = [
            'toplevel_page_re-verify',
            're-verify_page_re-verify-verify',
            're-verify_page_re-verify-delegation',
            're-verify_page_re-verify-logs',
            're-verify_page_re-verify-revocation',
        ];

        if ( ! in_array( $hook, $our_pages, true ) ) {
            return;
        }

        wp_enqueue_style(
            're-verify-admin',
            RE_VERIFY_URL . 'assets/css/admin.css',
            [],
            RE_VERIFY_VERSION
        );

        wp_enqueue_script(
            're-verify-admin',
            RE_VERIFY_URL . 'assets/js/admin.js',
            [],
            RE_VERIFY_VERSION,
            true
        );
    }

    // -------------------------------------------------------------------------
    // View Renderers
    // Thin dispatchers only — no logic here.
    // Future views use file_exists() guard so missing Phase files
    // show a placeholder instead of a fatal error.
    // -------------------------------------------------------------------------

    public static function render_generate(): void {
        require_once RE_VERIFY_PATH . 'admin/views/generate.php';
    }

    public static function render_verify(): void {
        require_once RE_VERIFY_PATH . 'admin/views/verify.php';
    }

    public static function render_delegation(): void {
        $file = RE_VERIFY_PATH . 'admin/views/delegation.php';
        if ( file_exists( $file ) ) {
            require_once $file;
        } else {
            echo '<div class="wrap"><h1>RE:Verify — Delegation</h1>';
            echo '<p style="color:#6b7280;margin-top:20px;">This page will be available in Phase 5.</p></div>';
        }
    }

    public static function render_logs(): void {
        $file = RE_VERIFY_PATH . 'admin/views/logs.php';
        if ( file_exists( $file ) ) {
            require_once $file;
        } else {
            echo '<div class="wrap"><h1>RE:Verify — Audit Log</h1>';
            echo '<p style="color:#6b7280;margin-top:20px;">This page will be available in Phase 6.</p></div>';
        }
    }

    public static function render_revocation(): void {
        $file = RE_VERIFY_PATH . 'admin/views/revocation.php';
        if ( file_exists( $file ) ) {
            require_once $file;
        } else {
            echo '<div class="wrap"><h1>RE:Verify — Revocation</h1>';
            echo '<p style="color:#6b7280;margin-top:20px;">This page will be available in Phase 7.</p></div>';
        }
    }
}