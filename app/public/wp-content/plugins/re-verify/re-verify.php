<?php
/**
 * Plugin Name:       RE:Verify
 * Plugin URI:        https://ayeyeproperties.com
 * Description:       Cryptographically signed, single-use authenticity codes for real estate documents.
 * Version:           1.1.0
 * Author:            justjinad
 * License:           Private — All Rights Reserved
 * Text Domain:       re-verify
 *
 * @package REVerify
 */

// ============================================================
// GUARD: Prevent direct file access.
// If someone navigates directly to this file URL in a browser,
// WordPress won't be loaded, so we block execution entirely.
// This applies to every PHP file we write — non-negotiable.
// ============================================================
if ( ! defined( 'ABSPATH' ) ) {
	exit;
}

// ============================================================
// CONSTANTS
// Defined once here, usable anywhere in the plugin.
// Using constants (not variables) prevents accidental overwrite.
// ============================================================

/** Plugin version — update this with every release */
define( 'RE_VERIFY_VERSION', '1.1.0' );

/** Absolute path to the plugin root directory, with trailing slash */
define( 'RE_VERIFY_PATH', plugin_dir_path( __FILE__ ) );

/** URL to the plugin root directory, with trailing slash */
define( 'RE_VERIFY_URL', plugin_dir_url( __FILE__ ) );

/** The custom capability slug that gates all plugin access */
define( 'RE_VERIFY_CAP', 're_verify_codes' );

/** Maximum number of users that can be delegated access (excluding super admin) */
define( 'RE_VERIFY_MAX_DELEGATES', 2 );

/** Number of days before a verification is flagged as late */
if ( ! defined( 'RE_VERIFY_FLAG_AFTER_DAYS' ) ) {
	define( 'RE_VERIFY_FLAG_AFTER_DAYS', 0 );
}

/** Rate limiter: max failed verification attempts before lockout */
define( 'RE_VERIFY_MAX_ATTEMPTS', 5 );

/** Rate limiter: lockout duration in seconds (15 minutes) */
define( 'RE_VERIFY_LOCKOUT_SECONDS', 900 );

// ============================================================
// HMAC SECRET GUARD
// The plugin cannot function without this constant.
// If it's missing from wp-config.php, we halt early with a
// clear admin notice instead of a cryptic PHP error later.
// ============================================================

if ( ! defined( 'RE_VERIFY_HMAC_SECRET' ) ) {
	add_action(
		'admin_notices',
		function () {
			echo '<div class="notice notice-error"><p>';
			echo '<strong>RE:Verify:</strong> The <code>RE_VERIFY_HMAC_SECRET</code> constant is not defined. ';
			echo 'Add it to your <code>wp-config.php</code> before activating this plugin.';
			echo '</p></div>';
		}
	);
	// Stop loading the rest of the plugin — nothing works without the secret.
	return;
}

// ============================================================
// AUTOLOAD CORE CLASSES
// We load all class files upfront on every request.
// For a plugin of this size this is correct — lazy-loading
// would add complexity with no measurable performance benefit.
// ============================================================
require_once RE_VERIFY_PATH . 'includes/class-db-handler.php';
require_once RE_VERIFY_PATH . 'admin/class-admin-menu.php';
require_once RE_VERIFY_PATH . 'includes/class-rate-limiter.php';
require_once RE_VERIFY_PATH . 'includes/class-code-generator.php';
require_once RE_VERIFY_PATH . 'includes/class-delegator.php';
require_once RE_VERIFY_PATH . 'includes/class-event-logger.php';

add_action( 'admin_menu',             [ 'RE_Verify_Admin_Menu', 'register' ] );
add_action( 'admin_enqueue_scripts', function( $hook ) {
    // Load our CSS on any RE:Verify admin page
    if ( strpos( $hook, 're-verify' ) !== false ) {
        wp_enqueue_style(
            're-verify-admin',
            RE_VERIFY_URL . 'assets/css/admin.css',
            array(),
            RE_VERIFY_VERSION
        );
    }
});
add_action( 'admin_enqueue_scripts',  [ 'RE_Verify_Admin_Menu', 'enqueue_assets' ] );

// ============================================================
// AUTOMATIC DATABASE UPGRADES
// Runs on plugins_loaded to check if the schema needs an upgrade.
// This ensures that if the plugin is updated via Git or file copy
// without manual reactivation, the tables are upgraded automatically.
// ============================================================
add_action( 'plugins_loaded', function() {
	$installed_version = get_option( 're_verify_db_version' );
	if ( version_compare( $installed_version, RE_VERIFY_VERSION, '<' ) ) {
		RE_Verify_DB_Handler::create_tables();
	}
} );

// Additional classes will be required here as we build each phase:
// require_once RE_VERIFY_PATH . 'includes/class-code-verifier.php';
// require_once RE_VERIFY_PATH . 'admin/class-admin-menu.php';

// ============================================================
// FRONTEND / PUBLIC VERIFIER BOOTSTRAP
// Always register — cheap, no side effects, no reason to gate.
// ============================================================
require_once RE_VERIFY_PATH . 'public/class-honeypot.php';
require_once RE_VERIFY_PATH . 'public/class-public-verifier.php';

RE_Verify_Public_Verifier::init();

// Only gate the actual frontend-only cost: asset enqueueing.
add_action(
	'wp_enqueue_scripts',
	function () {
		$public_css_path = RE_VERIFY_PATH . 'assets/css/public.css';
		$public_css_ver  = file_exists( $public_css_path ) ? (string) filemtime( $public_css_path ) : RE_VERIFY_VERSION;

		wp_register_style(
			're-verify-public',
			RE_VERIFY_URL . 'assets/css/public.css',
			array( 'dashicons' ), // Enforce loading of Dashicons on frontend for icons
			$public_css_ver
		);
		wp_enqueue_style( 're-verify-public' );
	}
);

// ============================================================
// ACTIVATION HOOK
// WordPress fires this exactly once when admin clicks "Activate".
// We use it to create our database tables.
//
// IMPORTANT: This must be called on the main plugin file —
// NOT inside a class method — or WordPress won't find it.
// ============================================================
register_activation_hook(
	__FILE__,
	function () {
		RE_Verify_DB_Handler::create_tables();
		RE_Verify_Delegator::assign_super_admin(); // ← add this line

		// Initialize default branches (36 Nigerian States + Abuja FCT)
		$default_branches = array(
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
		update_option( 're_verify_branches', $default_branches );

		// Initialize default document types
		$default_doc_types = array(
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
		update_option( 're_verify_doc_types', $default_doc_types );
	}
);

// ============================================================
// DEACTIVATION HOOK
// Fires when admin clicks "Deactivate".
// We do NOT drop tables here — deactivation is temporary.
// Table removal only happens on full uninstall (uninstall.php).
// ============================================================
register_deactivation_hook(
	__FILE__,
	function () {
		// Reserved for future cleanup (e.g. clearing scheduled cron jobs).
		// Intentionally left minimal — deactivation should be reversible.
	}
);