<?php
/**
 * RE:Verify — Database Handler
 *
 * Single responsibility: all database reads and writes go through
 * this class. No other class touches $wpdb directly.
 *
 * This pattern (repository/data-access layer) means:
 *   - SQL is in one place — easy to audit and update
 *   - Business logic classes stay clean
 *   - If we ever swap storage, only this file changes
 *
 * @package REVerify
 */

if ( ! defined( 'ABSPATH' ) ) {
	exit;
}

class RE_Verify_DB_Handler {

	// ============================================================
	// TABLE NAME HELPERS
	// Always use these methods to get table names — never hardcode.
	// $wpdb->prefix resolves to whatever the site's prefix is.
	// ============================================================

	/**
	 * Returns the full table name for issued codes.
	 * e.g. wp_re_verification_codes or wpwy_re_verification_codes
	 */
	public static function codes_table(): string {
		global $wpdb;
		return $wpdb->prefix . 're_verification_codes';
	}

	/**
	 * Returns the full table name for the verification events log.
	 * e.g. wp_re_verify_events or wpwy_re_verify_events
	 */
	public static function events_table(): string {
		global $wpdb;
		return $wpdb->prefix . 're_verify_events';
	}

	// ============================================================
	// TABLE CREATION
	// Called once on plugin activation via register_activation_hook.
	//
	// WHY dbDelta()?
	// WordPress's dbDelta() is the correct tool for schema management.
	// Unlike a raw CREATE TABLE, dbDelta() is idempotent — run it
	// again on an existing table and it only applies the diff.
	// This means future plugin upgrades can call this same method
	// to add new columns without destroying existing data.
	//
	// dbDelta() is strict about SQL formatting — the comments below
	// explain the non-obvious requirements.
	// ============================================================

	/**
	 * Creates both plugin tables.
	 * Safe to run multiple times — dbDelta handles existing tables.
	 */
	public static function create_tables(): void {
		global $wpdb;

		// Required for dbDelta() to be available outside of upgrade context.
		require_once ABSPATH . 'wp-admin/includes/upgrade.php';

		// MySQL charset and collation from WordPress config.
		// Using the site's configured charset ensures consistency
		// with the rest of the database — never hardcode utf8 here.
		$charset_collate = $wpdb->get_charset_collate();

		// --------------------------------------------------------
		// TABLE 1: wp_re_verification_codes
		// One row per issued code. This is the source of truth for
		// whether a code is authentic, revoked, or flagged.
		//
		// dbDelta() formatting rules (strict — do not reformat):
		//   - Two spaces between column name and data type
		//   - PRIMARY KEY on its own line
		//   - No trailing comma on last index line
		//   - Each KEY definition on its own line
		// --------------------------------------------------------
		$codes_table = self::codes_table();

		$sql_codes = "CREATE TABLE {$codes_table} (
  id bigint(20) UNSIGNED NOT NULL AUTO_INCREMENT,
  code_hash varchar(64) NOT NULL,
  branch varchar(50) NOT NULL,
  doc_type varchar(50) NOT NULL,
  issued_by bigint(20) UNSIGNED NOT NULL,
  issued_at datetime NOT NULL,
  verify_count int(10) UNSIGNED NOT NULL DEFAULT 0,
  first_verified_at datetime DEFAULT NULL,
  last_verified_at datetime DEFAULT NULL,
  verified_by_last bigint(20) UNSIGNED DEFAULT NULL,
  flagged tinyint(1) NOT NULL DEFAULT 0,
  unflagged_at datetime DEFAULT NULL,
  unflagged_by bigint(20) UNSIGNED DEFAULT NULL,
  unflag_note text DEFAULT NULL,
  revoked tinyint(1) NOT NULL DEFAULT 0,
  revoked_at datetime DEFAULT NULL,
  revoked_by bigint(20) UNSIGNED DEFAULT NULL,
  notes text DEFAULT NULL,
  meta json DEFAULT NULL,
  PRIMARY KEY  (id),
  UNIQUE KEY code_hash (code_hash),
  KEY issued_by (issued_by),
  KEY issued_at (issued_at),
  KEY flagged (flagged),
  KEY revoked (revoked)
) {$charset_collate};";

		// --------------------------------------------------------
		// TABLE 2: wp_re_verify_events
		// One row per verification attempt — success or failure.
		// This is the full granular audit log.
		//
		// Relationship: events.code_id → codes.id
		// We store code_id as a soft reference (not a DB foreign key)
		// because WordPress does not use foreign key constraints
		// by convention — it handles relational integrity in PHP.
		//
		// outcome values: 'authentic' | 'flagged' | 'invalid_hash' |
		//                 'invalid_format' | 'revoked' | 'rate_limited'
		// --------------------------------------------------------
		$events_table = self::events_table();

		$sql_events = "CREATE TABLE {$events_table} (
  id bigint(20) UNSIGNED NOT NULL AUTO_INCREMENT,
  code_id bigint(20) UNSIGNED DEFAULT NULL,
  verified_by bigint(20) UNSIGNED NOT NULL,
  verified_at datetime NOT NULL,
  outcome varchar(20) NOT NULL,
  input_hash varchar(64) DEFAULT NULL,
  ip_address varchar(45) DEFAULT NULL,
  source  varchar(10) NOT NULL DEFAULT 'admin',
  PRIMARY KEY  (id),
  KEY code_id (code_id),
  KEY verified_by (verified_by),
  KEY verified_at (verified_at),
  KEY outcome (outcome)
) {$charset_collate};";

		// Run both statements through dbDelta.
		// It returns an array describing what it did — useful for debugging.
		dbDelta( $sql_codes );
		dbDelta( $sql_events );

		// Store the current DB schema version in wp_options.
		// When we release schema updates in future plugin versions,
		// we compare this value to know if a migration is needed.
		update_option( 're_verify_db_version', RE_VERIFY_VERSION );
	}

	// ============================================================
	// WRITE METHODS
	// All return true on success, false on failure.
	// We check $wpdb->last_error after inserts/updates so callers
	// get a meaningful false rather than a silent failure.
	// ============================================================

	/**
	 * Inserts a newly issued code record into the codes table.
	 *
	 * @param array $data {
	 *     @type string $code_hash   HMAC-SHA256 hash of the raw code.
	 *     @type string $branch      Branch abbreviation e.g. LGS.
	 *     @type string $doc_type    Document type e.g. EVL.
	 *     @type int    $issued_by   WP user ID of the issuing staff member.
	 *     @type string $notes       Optional internal note.
	 * }
	 * @return int|false Inserted row ID on success, false on failure.
	 */
	public static function insert_code( array $data ): int|false {
		global $wpdb;

		$inserted = $wpdb->insert(
			self::codes_table(),
			array(
				'code_hash' => $data['code_hash'],
				'branch'    => $data['branch'],
				'doc_type'  => $data['doc_type'],
				'issued_by' => $data['issued_by'],
				'issued_at' => current_time( 'mysql', true ), // UTC
				'notes'     => $data['notes'] ?? null,
			),
			array( '%s', '%s', '%s', '%d', '%s', '%s' )
		);

		if ( ! $inserted ) {
			return false;
		}

		return (int) $wpdb->insert_id;
	}

	/**
	 * Fetches a single code record by its HMAC hash.
	 * Used by the verifier — hash is computed from user input,
	 * then we look it up here.
	 *
	 * @param string $code_hash The HMAC-SHA256 hash to look up.
	 * @return object|null Row as stdClass, or null if not found.
	 */
	public static function get_code_by_hash( string $code_hash ): object|null {
		global $wpdb;

		return $wpdb->get_row(
			$wpdb->prepare(
				'SELECT * FROM `' . self::codes_table() . '` WHERE code_hash = %s LIMIT 1',
				$code_hash
			)
		);
	}

	/**
	 * Records a successful verification against a code row.
	 * Increments verify_count, updates timestamps, sets flagged if needed.
	 *
	 * @param int    $code_id     The codes table row ID.
	 * @param int    $verified_by WP user ID of the staff member verifying.
	 * @param bool   $flag        Whether to set flagged = 1 (configured threshold rule triggered).
	 * @return bool
	 */
	public static function record_verification( int $code_id, int $verified_by, bool $flag = false ): bool {
		global $wpdb;

		$now = current_time( 'mysql', true ); // UTC

		// We need the current verify_count to conditionally set first_verified_at.
		$current = $wpdb->get_row(
			$wpdb->prepare(
				'SELECT verify_count, first_verified_at FROM `' . self::codes_table() . '` WHERE id = %d',
				$code_id
			)
		);

		if ( ! $current ) {
			return false;
		}

		$update_data   = array(
			'verify_count'      => (int) $current->verify_count + 1,
			'last_verified_at'  => $now,
			'verified_by_last'  => $verified_by,
		);
		$update_format = array( '%d', '%s', '%d' );

		// first_verified_at is only set on the very first verification.
		if ( (int) $current->verify_count === 0 ) {
			$update_data['first_verified_at'] = $now;
			$update_format[]                  = '%s';
		}

		// Set flagged when the configured threshold was crossed.
		if ( $flag ) {
			$update_data['flagged'] = 1;
			$update_format[]        = '%d';
		}

		$result = $wpdb->update(
			self::codes_table(),
			$update_data,
			array( 'id' => $code_id ),
			$update_format,
			array( '%d' )
		);

		return $result !== false;
	}

	/**
	 * Revokes a code. Super admin only — enforced at the controller level,
	 * but we also verify here as a defence-in-depth measure.
	 *
	 * @param int $code_id    The codes table row ID.
	 * @param int $revoked_by WP user ID of the super admin revoking.
	 * @return bool False if already revoked, not found, or DB error.
	 */
	public static function revoke_code( int $code_id, int $revoked_by ): bool {
		global $wpdb;

		// Confirm caller is super admin — second check beyond the UI gate.
		if ( ! is_super_admin() ) {
			return false;
		}

		$result = $wpdb->update(
			self::codes_table(),
			array(
				'revoked'    => 1,
				'revoked_at' => current_time( 'mysql', true ),
				'revoked_by' => $revoked_by,
			),
			// WHERE: id matches AND not already revoked.
			// Prevents double-revocation which would update revoked_at silently.
			array( 'id' => $code_id, 'revoked' => 0 ),
			array( '%d', '%s', '%d' ),
			array( '%d', '%d' )
		);

		// $result is number of rows affected. 0 = already revoked or not found.
		return $result === 1;
	}

	/**
	 * Unflags a code. Super admin only.
	 * Requires a mandatory note — cannot be left empty.
	 *
	 * @param int    $code_id      The codes table row ID.
	 * @param int    $unflagged_by WP user ID of the super admin unflagging.
	 * @param string $note         Mandatory reason for unflagging.
	 * @return bool
	 */
	public static function unflag_code( int $code_id, int $unflagged_by, string $note ): bool {
		global $wpdb;

		if ( ! is_super_admin() ) {
			return false;
		}

		// Enforce the mandatory note at the data layer — not just the UI.
		if ( empty( trim( $note ) ) ) {
			return false;
		}

		$result = $wpdb->update(
			self::codes_table(),
			array(
				'flagged'      => 0,
				'unflagged_at' => current_time( 'mysql', true ),
				'unflagged_by' => $unflagged_by,
				'unflag_note'  => sanitize_textarea_field( $note ),
			),
			// WHERE: id matches AND currently flagged.
			// Prevents unflagging something that isn't flagged.
			array( 'id' => $code_id, 'flagged' => 1 ),
			array( '%d', '%s', '%d', '%s' ),
			array( '%d', '%d' )
		);

		return $result === 1;
	}

	// ============================================================
	// CODE LISTING — for revocation/management UI (Phase 7)
	// ============================================================

	/**
	 * Fetches a single code record by its primary key.
	 * Used by the revocation view to load full details for one code
	 * before performing a revoke/unflag action.
	 *
	 * @param int $code_id
	 * @return object|null
	 */
	public static function get_code_by_id( int $code_id ): object|null {
		global $wpdb;

		return $wpdb->get_row(
			$wpdb->prepare(
				'SELECT * FROM `' . self::codes_table() . '` WHERE id = %d LIMIT 1',
				$code_id
			)
		);
	}

	/**
	 * Fetches a paginated, filtered list of issued codes for the
	 * revocation/management view.
	 *
	 * Filters are mutually exclusive — a code is either flagged,
	 * revoked, or neither. The 'all' filter returns every code.
	 *
	 * @param array $args {
	 *     @type int    $per_page Rows per page. Default 25.
	 *     @type int    $page     Current page (1-indexed). Default 1.
	 *     @type string $filter   One of: 'flagged', 'revoked', 'all'. Default 'flagged'.
	 * }
	 * @return array { rows: object[], total: int }
	 */
	public static function get_codes( array $args = array() ): array {
		global $wpdb;

		$per_page = max( 1, min( 100, (int) ( $args['per_page'] ?? 25 ) ) );
		$page     = max( 1, (int) ( $args['page'] ?? 1 ) );
		$filter   = $args['filter'] ?? 'flagged';
		$offset   = ( $page - 1 ) * $per_page;
		$table    = self::codes_table();

		// WHERE clause built from a fixed whitelist — never from raw user input.
		// 'flagged' shows only currently-flagged, non-revoked codes (actionable items).
		// 'revoked' shows only revoked codes (historical record).
		// 'all' shows everything, most recently issued first.
		switch ( $filter ) {
			case 'revoked':
				$where = 'WHERE revoked = 1';
				break;
			case 'all':
				$where = '';
				break;
			case 'flagged':
			default:
				$where = 'WHERE flagged = 1 AND revoked = 0';
				break;
		}

		$rows = $wpdb->get_results(
			$wpdb->prepare(
				"SELECT * FROM `{$table}` {$where} ORDER BY issued_at DESC LIMIT %d OFFSET %d",
				$per_page,
				$offset
			)
		);

		$total = (int) $wpdb->get_var( "SELECT COUNT(*) FROM `{$table}` {$where}" );

		return array(
			'rows'  => $rows ?: array(),
			'total' => $total,
		);
	}

	// ============================================================
	// EVENT LOG METHODS
	// ============================================================

	/**
	 * Logs a single verification attempt to the events table.
	 * Called on every verify attempt — success, failure, or rate limit.
	 *
	 * @param array $data {
	 *     @type int|null $code_id     Codes table row ID. Null if hash lookup failed.
	 *     @type int      $verified_by WP user ID.
	 *     @type string   $outcome     One of: authentic, flagged, invalid_hash,
	 *                                 invalid_format, revoked, rate_limited.
	 *     @type string   $input_hash  SHA256 of the raw input (not the HMAC).
	 *                                 Stored for audit — lets us see what was typed
	 *                                 without storing the actual input.
	 *     @type string   $ip_address  Verifier's IP address.
	 * }
	 * @return bool
	 */
	public static function log_event( array $data ): bool {
		global $wpdb;

		$inserted = $wpdb->insert(
			self::events_table(),
			array(
				'code_id'     => $data['code_id'] ?? null,
				'verified_by' => $data['verified_by'],
				'verified_at' => current_time( 'mysql', true ),
				'outcome'     => $data['outcome'],
				'input_hash'  => $data['input_hash'] ?? null,
				'ip_address'  => $data['ip_address'] ?? null,
				'source'      => $data['source'] ?? 'admin',
			),
			array( '%d', '%d', '%s', '%s', '%s', '%s', '%s' )
		);

		return (bool) $inserted;
	}

	/**
	 * Fetches paginated event log entries for the audit log view.
	 *
	 * @param int    $per_page Number of rows per page.
	 * @param int    $page     Current page number (1-indexed).
	 * @param string $outcome  Optional. Filter to a single outcome value.
	 *                         Empty string = no filter (all outcomes).
	 *                         Caller (Event_Logger) is responsible for
	 *                         validating this against known outcome values
	 *                         before it reaches here.
	 * @return array { rows: object[], total: int }
	 */
	public static function get_events( int $per_page = 25, int $page = 1, string $outcome = '', string $source = '' ): array {
		global $wpdb;

		$offset     = ( $page - 1 ) * $per_page;
		$codes_tbl  = self::codes_table();
		$events_tbl = self::events_table();

		$where_parts    = array();
		$prepare_values = array();

		if ( '' !== $outcome ) {
			$where_parts[]    = 'e.outcome = %s';
			$prepare_values[] = $outcome;
		}

		if ( '' !== $source ) {
			$where_parts[]    = 'e.source = %s';
			$prepare_values[] = $source;
		}

		$where_clause = '';
		if ( ! empty( $where_parts ) ) {
			$where_clause = 'WHERE ' . implode( ' AND ', $where_parts );
		}

		$query = "SELECT e.*, c.branch, c.doc_type, c.issued_at,
		                 SUBSTRING(c.code_hash, 1, 12) AS code_hash_preview
		          FROM `{$events_tbl}` e
		          LEFT JOIN `{$codes_tbl}` c ON e.code_id = c.id
		          {$where_clause}
		          ORDER BY e.verified_at DESC
		          LIMIT %d OFFSET %d";

		$rows_values = $prepare_values;
		$rows_values[] = $per_page;
		$rows_values[] = $offset;

		$rows = $wpdb->get_results(
			$wpdb->prepare( $query, ...$rows_values )
		);

		$total_query = "SELECT COUNT(*) FROM `{$events_tbl}` e {$where_clause}";
		if ( ! empty( $prepare_values ) ) {
			$total = (int) $wpdb->get_var(
				$wpdb->prepare( $total_query, ...$prepare_values )
			);
		} else {
			$total = (int) $wpdb->get_var( $total_query );
		}

		return array(
			'rows'  => $rows ?: array(),
			'total' => $total,
		);
	}

	/**
	 * Fetches all verification events for a specific code.
	 * Used in the detail view of a single code's audit history.
	 *
	 * @param int $code_id The codes table row ID.
	 * @return array Array of event row objects.
	 */
	public static function get_events_for_code( int $code_id ): array {
		global $wpdb;

		return $wpdb->get_results(
			$wpdb->prepare(
				'SELECT * FROM `' . self::events_table() . '` WHERE code_id = %d ORDER BY verified_at DESC',
				$code_id
			)
		) ?: array();
	}
}