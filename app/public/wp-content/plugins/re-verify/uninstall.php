<?php
/**
 * RE:Verify — Uninstall Handler
 *
 * WordPress calls this file automatically when an admin clicks
 * "Delete" on the plugin (after deactivation). It runs in a
 * clean WordPress context — no plugin code is loaded.
 *
 * WHAT THIS DOES:
 *   - Drops both custom tables
 *   - Removes any options stored in wp_options
 *
 * WHAT THIS DOES NOT DO:
 *   - Touch wp-config.php (the HMAC secret must be removed manually)
 *   - Run on deactivate — only on full delete
 *
 * @package REVerify
 */

// ============================================================
// GUARD: WordPress sets this constant before calling uninstall.php.
// If it's not set, someone is trying to run this file directly.
// We exit immediately — uninstall logic should never run outside
// of a legitimate WordPress delete action.
// ============================================================
if ( ! defined( 'WP_UNINSTALL_PLUGIN' ) ) {
	exit;
}

global $wpdb;

// ============================================================
// DROP CUSTOM TABLES
// We use $wpdb->prefix so this works regardless of the site's
// configured table prefix (wp_, wpwy_, or anything else).
//
// IF EXISTS prevents an error if tables were never created
// (e.g. plugin was installed but never activated).
//
// CASCADE is not used — our tables have no foreign keys to
// WordPress core tables, so simple DROP is clean and safe.
// ============================================================

$wpdb->query( "DROP TABLE IF EXISTS `{$wpdb->prefix}re_verify_events`" );
$wpdb->query( "DROP TABLE IF EXISTS `{$wpdb->prefix}re_verification_codes`" );

// ============================================================
// CLEAN UP wp_options
// Any options our plugin stored get removed here.
// We'll add option names to this list as we build each phase.
// ============================================================
$options_to_remove = array(
	're_verify_delegate_users',   // Stores delegated user IDs (Phase 5)
	're_verify_branches',         // Configurable branch list (Phase 7)
	're_verify_doc_types',        // Configurable doc type list (Phase 7)
	're_verify_db_version',       // Tracks DB schema version for future migrations
);

foreach ( $options_to_remove as $option ) {
	delete_option( $option );
}