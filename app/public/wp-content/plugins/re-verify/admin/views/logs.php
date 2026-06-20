<?php
/**
 * RE:Verify — Audit Log View
 *
 * Displays a paginated, filterable log of every verification attempt
 * recorded in wp_re_verify_events.
 *
 * ACCESS: Any user with re_verify_codes can VIEW this page.
 *         There are no write actions here — read-only by design.
 *         Revocation/unflag actions live in revocation.php (Phase 7).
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

// ============================================================
// READ FILTER + PAGINATION FROM QUERY STRING
//
// SECURITY NOTE: This page is GET-only — no forms submit here,
// no nonce needed. We're reading $_GET for filter/pagination state,
// which is standard WordPress admin list table behaviour (same
// pattern as Posts, Users, etc.). All values are sanitised and
// validated before use; outcome is checked against a known whitelist
// inside Event_Logger::get_log().
// ============================================================

$current_page = isset( $_GET['paged'] ) ? max( 1, (int) $_GET['paged'] ) : 1;
$outcome_filter = isset( $_GET['outcome'] ) ? sanitize_text_field( wp_unslash( $_GET['outcome'] ) ) : '';
$source_filter  = isset( $_GET['source'] ) ? sanitize_text_field( wp_unslash( $_GET['source'] ) ) : '';
$per_page = 25;

$log = RE_Verify_Event_Logger::get_log( array(
    'per_page' => $per_page,
    'page'     => $current_page,
    'outcome'  => $outcome_filter,
    'source'   => $source_filter,
) );

$labels = RE_Verify_Event_Logger::outcome_labels();
$styles = RE_Verify_Event_Logger::outcome_styles();

// Base URL for pagination/filter links — preserves the page slug.
$base_url = admin_url( 'admin.php?page=re-verify-logs' );

?>
<div class="wrap re-verify-wrap re-verify-wrap--wide">

    <h1 class="re-verify-page-title">
        <span class="dashicons dashicons-list-view"></span>
        RE:Verify — Audit Log
    </h1>

    <p class="re-verify-card__intro" style="margin-bottom:16px;">
        A complete record of every verification attempt — successful, flagged, or rejected.
        This log cannot be edited or deleted from the admin panel.
    </p>

    <!-- ── FILTER BAR ─────────────────────────────────────── -->
    <div class="re-verify-filter-bar">
        <form method="get" action="">
            <input type="hidden" name="page" value="re-verify-logs">

            <label for="outcome-filter" class="re-verify-filter-label">Filter by outcome:</label>
            <select name="outcome" id="outcome-filter" class="re-verify-select re-verify-select--small" onchange="this.form.submit()">
                <option value="">All outcomes</option>
                <?php foreach ( $labels as $value => $label ) : ?>
                    <option value="<?php echo esc_attr( $value ); ?>" <?php selected( $outcome_filter, $value ); ?>>
                        <?php echo esc_html( $label ); ?>
                    </option>
                <?php endforeach; ?>
            </select>

            <label for="source-filter" class="re-verify-filter-label" style="margin-left: 15px;">Filter by source:</label>
            <select name="source" id="source-filter" class="re-verify-select re-verify-select--small" onchange="this.form.submit()">
                <option value="">All sources</option>
                <option value="admin" <?php selected( $source_filter, 'admin' ); ?>>Admin</option>
                <option value="public" <?php selected( $source_filter, 'public' ); ?>>Public</option>
            </select>

            <noscript><button type="submit" class="button">Filter</button></noscript>

            <?php if ( $outcome_filter || $source_filter ) : ?>
                <a href="<?php echo esc_url( $base_url ); ?>" class="re-verify-clear-filter" style="margin-left: 10px;">
                    Clear filters
                </a>
            <?php endif; ?>
        </form>

        <span class="re-verify-result-count">
            <?php
            printf(
                /* translators: %d: number of events */
                esc_html( _n( '%d event', '%d events', $log['total'], 're-verify' ) ),
                (int) $log['total']
            );
            ?>
        </span>
    </div>

    <!-- ── LOG TABLE ──────────────────────────────────────── -->
    <?php if ( empty( $log['rows'] ) ) : ?>

        <div class="re-verify-card">
            <p style="color:#6b7280; text-align:center; margin: 24px 0;">
                <?php if ( $outcome_filter ) : ?>
                    No events found for outcome "<?php echo esc_html( $labels[ $outcome_filter ] ?? $outcome_filter ); ?>".
                <?php else : ?>
                    No verification events recorded yet. Events appear here as soon as someone
                    attempts to verify a code.
                <?php endif; ?>
            </p>
        </div>

    <?php else : ?>

        <table class="wp-list-table widefat fixed striped re-verify-log-table">
            <thead>
                <tr>
                    <th class="re-col-time">Time (UTC)</th>
                    <th class="re-col-outcome">Outcome</th>
                    <th class="re-col-source" style="width: 100px;">Source</th>
                    <th class="re-col-code">Code</th>
                    <th class="re-col-branch">Branch / Type</th>
                    <th class="re-col-user">Performed By</th>
                    <th class="re-col-ip">IP Address</th>
                </tr>
            </thead>
            <tbody>
                 <?php foreach ( $log['rows'] as $event ) :
                    $outcome      = $event->outcome;
                    $style_suffix = $styles[ $outcome ] ?? 'muted';
                    $label        = $labels[ $outcome ] ?? ucfirst( str_replace( '_', ' ', $outcome ) );
                    $event_source = $event->source ?? 'admin';

                    $verified_dt = new DateTime( $event->verified_at, new DateTimeZone( 'UTC' ) );

                    $verifier = (int) $event->verified_by > 0 ? get_userdata( (int) $event->verified_by ) : null;
                    $verifier_name = $verifier ? $verifier->display_name : ( 'public' === $event_source ? 'Public Visitor' : sprintf( 'User #%d', $event->verified_by ) );
                ?>
                    <tr>
                        <td class="re-col-time">
                            <?php echo esc_html( $verified_dt->format( 'd M Y, H:i:s' ) ); ?>
                        </td>
                        <td class="re-col-outcome">
                            <span class="re-verify-outcome re-verify-outcome--<?php echo esc_attr( $style_suffix ); ?>">
                                <?php echo esc_html( $label ); ?>
                            </span>
                        </td>
                        <td class="re-col-source">
                            <span class="re-verify-source re-verify-source--<?php echo esc_attr( $event_source ); ?>">
                                <?php echo esc_html( ucfirst( $event_source ) ); ?>
                            </span>
                        </td>
                        <td class="re-col-code">
                            <?php if ( $event->code_hash_preview ) : ?>
                                <code class="re-verify-hash-preview" title="HMAC hash prefix — raw code is never stored">
                                    <?php echo esc_html( $event->code_hash_preview ); ?>…
                                </code>
                            <?php else : ?>
                                <span class="re-verify-muted">—</span>
                            <?php endif; ?>
                        </td>
                        <td class="re-col-branch">
                            <?php if ( $event->branch ) : ?>
                                <?php echo esc_html( $event->branch ); ?> / <?php echo esc_html( $event->doc_type ); ?>
                            <?php else : ?>
                                <span class="re-verify-muted">—</span>
                            <?php endif; ?>
                        </td>
                        <td class="re-col-user">
                            <?php echo esc_html( $verifier_name ); ?>
                        </td>
                        <td class="re-col-ip">
                            <code><?php echo esc_html( $event->ip_address ?: '—' ); ?></code>
                        </td>
                    </tr>
                <?php endforeach; ?>
            </tbody>
        </table>

        <!-- ── PAGINATION ─────────────────────────────────── -->
        <?php if ( $log['total_pages'] > 1 ) : ?>
            <div class="re-verify-pagination">
                <?php
                $query_args = array( 'page' => 're-verify-logs' );
                if ( $outcome_filter ) {
                    $query_args['outcome'] = $outcome_filter;
                }
                if ( $source_filter ) {
                    $query_args['source'] = $source_filter;
                }

                // Previous link.
                if ( $current_page > 1 ) {
                    $prev_args = $query_args + array( 'paged' => $current_page - 1 );
                    printf(
                        '<a href="%s" class="button">&larr; Previous</a>',
                        esc_url( add_query_arg( $prev_args, admin_url( 'admin.php' ) ) )
                    );
                }
                ?>

                <span class="re-verify-pagination__status">
                    Page <?php echo (int) $current_page; ?> of <?php echo (int) $log['total_pages']; ?>
                </span>

                <?php
                // Next link.
                if ( $current_page < $log['total_pages'] ) {
                    $next_args = $query_args + array( 'paged' => $current_page + 1 );
                    printf(
                        '<a href="%s" class="button">Next &rarr;</a>',
                        esc_url( add_query_arg( $next_args, admin_url( 'admin.php' ) ) )
                    );
                }
                ?>
            </div>
        <?php endif; ?>

    <?php endif; ?>

    <!-- ── EXPLANATION BOX ────────────────────────────────── -->
    <div class="re-verify-info-box" style="margin-top:20px;">
        <h3>About This Log</h3>
        <ul>
            <li><strong>Code</strong> shows the first 12 characters of the code's HMAC hash — never the raw code itself.</li>
            <li><strong>Invalid — Not Found</strong> means the code's hash doesn't match anything in the database. It may be forged or mistyped.</li>
            <li><strong>Invalid — Bad Format</strong> means the input failed the format/checksum check before any database lookup occurred.</li>
            <li><strong>Rate Limited</strong> entries indicate the user/IP was temporarily locked out after repeated failed attempts.</li>
            <li>This log is append-only. Entries cannot be edited or deleted through the admin panel.</li>
        </ul>
    </div>

</div><!-- .wrap -->