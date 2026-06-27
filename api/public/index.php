<?php
declare(strict_types=1);

/**
 * Single front controller. The PHP built-in server (or Apache/nginx) routes
 * every /api/* request to this file. We dispatch by URL path.
 *
 * For now only /api/health is implemented. Client + admin routes will land
 * in api/src/Routes/{client,admin}/* as we build them out.
 */

// Buffer all output so any accidental PHP warning/notice cannot corrupt the
// JSON response. The exception handler (below, set in Bootstrap) calls
// ob_end_clean() before writing its own payload.
ob_start();

require __DIR__ . '/../src/Bootstrap.php';

// Auto-run any pending SQL migrations on every boot.
// Migrate::run() checks the schema version first — it's a no-op when all
// migrations are already applied, so the overhead per request is minimal
// (one SELECT on schema_migrations). This makes the deployment self-healing:
// uploading a new migration file is enough for it to be applied on the
// next request, with no manual CLI step required on shared hosting.
\CIQ\Migrate::run();

// Pull just the path (drop query string).
$path   = parse_url($_SERVER['REQUEST_URI'] ?? '/', PHP_URL_PATH) ?: '/';
$method = $_SERVER['REQUEST_METHOD'] ?? 'GET';

// Phase-3: CSRF enforcement on state-changing requests *when authed via cookie*.
// Header-bearer callers (mobile, tests, our SPA in fallback mode) are exempt
// because the browser doesn't auto-attach their token, so they aren't
// reachable via classic cross-origin form CSRF. Login/register/anonymous
// flows are excluded — the CSRF token is what they're being issued.
$csrfExempt = [
    '/api/admin/login', '/api/client/login', '/api/client/register',
    '/api/client/signup-request', '/api/client/signup-request/status',
    '/api/client/signup-request/verify',
    '/api/client/logout', '/api/admin/logout',
    '/api/client/password/reset-request', '/api/client/password/reset',
    '/api/client/email/verify', '/api/client/activate',
    '/api/heartbeat', '/api/visitor',
];
if (in_array($method, ['POST', 'PUT', 'PATCH', 'DELETE'], true)
    && !in_array($path, $csrfExempt, true)
    && \CIQ\Middleware\AuthGuard::authedViaCookie()) {
    \CIQ\Lib\Csrf::requireMatch();
}

// CORS: allow the React dev server (and any preview origin) to call us.
$origin = $_SERVER['HTTP_ORIGIN'] ?? '';
if ($origin !== '') {
    header("Access-Control-Allow-Origin: $origin");
    header('Vary: Origin');
    header('Access-Control-Allow-Credentials: true');
    header('Access-Control-Allow-Headers: Content-Type, Authorization');
    header('Access-Control-Allow-Methods: GET, POST, PUT, PATCH, DELETE, OPTIONS');
    if ($method === 'OPTIONS') {
        http_response_code(204);
        exit;
    }
}

// --- Routing ---------------------------------------------------------------
switch (true) {
    case $method === 'POST' && $path === '/api/heartbeat':
        require CIQ_API_ROOT . '/src/Routes/public/heartbeat.php';
        exit;

    case $method === 'POST' && $path === '/api/visitor':
        require CIQ_API_ROOT . '/src/Routes/public/visitor_track.php';
        exit;

    case $method === 'GET'  && $path === '/api/health':
        require CIQ_API_ROOT . '/src/Routes/health.php';
        exit;

    // ---- Public platform settings (no auth) ----------------------------
    case $method === 'GET'  && $path === '/api/platform/settings':
        require CIQ_API_ROOT . '/src/Routes/platform_settings.php';
        exit;

    // ---- Public market data proxies (live prices, no auth) -------------
    case $method === 'GET'  && $path === '/api/market/quote':
        require CIQ_API_ROOT . '/src/Routes/market/quote.php';
        exit;

    case $method === 'GET'  && $path === '/api/market/crypto':
        require CIQ_API_ROOT . '/src/Routes/market/crypto.php';
        exit;

    case $method === 'GET'  && $path === '/api/market/news':
        require CIQ_API_ROOT . '/src/Routes/market/news.php';
        exit;

    case $method === 'GET'  && $path === '/api/market/tradfi':
        require CIQ_API_ROOT . '/src/Routes/market/tradfi.php';
        exit;

    case $method === 'GET'  && $path === '/api/market/crypto-sparklines':
        require CIQ_API_ROOT . '/src/Routes/market/crypto_sparklines.php';
        exit;

    case $method === 'GET'  && $path === '/api/market/fx-rates':
        require CIQ_API_ROOT . '/src/Routes/market/fx_rates.php';
        exit;

    case $method === 'GET'  && $path === '/api/market/orderbook':
        require CIQ_API_ROOT . '/src/Routes/market/orderbook.php';
        exit;

    case $method === 'GET'  && $path === '/api/market/recent-trades':
        require CIQ_API_ROOT . '/src/Routes/market/recent_trades.php';
        exit;

    case $method === 'POST' && $path === '/api/admin/login':
        require CIQ_API_ROOT . '/src/Routes/admin/login.php';
        exit;

    case $method === 'GET'  && $path === '/api/admin/status':
        require CIQ_API_ROOT . '/src/Routes/admin/status.php';
        exit;

    case $method === 'GET'  && $path === '/api/admin/sessions':
        require CIQ_API_ROOT . '/src/Routes/admin/sessions_list.php';
        exit;

    case $method === 'GET'  && $path === '/api/admin/sessions/tracked':
        require CIQ_API_ROOT . '/src/Routes/admin/session_tracked_list.php';
        exit;

    case $method === 'POST' && $path === '/api/admin/sessions/track':
        require CIQ_API_ROOT . '/src/Routes/admin/session_track.php';
        exit;

    case $method === 'DELETE'
            && preg_match('#^/api/admin/sessions/track/([0-9]+)$#', $path, $m):
        $_GET['track_id'] = $m[1];
        require CIQ_API_ROOT . '/src/Routes/admin/session_untrack.php';
        exit;

    case $method === 'GET'
            && preg_match('#^/api/admin/sessions/([0-9]+)$#', $path, $m):
        require CIQ_API_ROOT . '/src/Routes/admin/session_detail.php';
        exit;

    case $method === 'DELETE'
            && preg_match('#^/api/admin/sessions/([0-9]+)$#', $path, $m):
        require CIQ_API_ROOT . '/src/Routes/admin/session_delete.php';
        exit;

    case $method === 'POST' && $path === '/api/admin/sessions/bulk-delete':
        require CIQ_API_ROOT . '/src/Routes/admin/sessions_bulk_delete.php';
        exit;

    case $method === 'POST'
            && preg_match('#^/api/admin/sessions/([0-9]+)/force-logout$#', $path, $m):
        require CIQ_API_ROOT . '/src/Routes/admin/session_force_logout.php';
        exit;

    case $method === 'GET'  && $path === '/api/admin/visitors':
        require CIQ_API_ROOT . '/src/Routes/admin/visitors_list.php';
        exit;

    case $method === 'GET'  && $path === '/api/admin/me':
        require CIQ_API_ROOT . '/src/Routes/admin/me.php';
        exit;

    // ---- Platform settings (admin auth) --------------------------------
    case $method === 'GET'  && $path === '/api/admin/settings':
        require CIQ_API_ROOT . '/src/Routes/admin/settings_get.php';
        exit;

    case $method === 'PUT'  && $path === '/api/admin/settings':
        require CIQ_API_ROOT . '/src/Routes/admin/settings_put.php';
        exit;

    case $method === 'GET'  && $path === '/api/admin/settings/history':
        require CIQ_API_ROOT . '/src/Routes/admin/settings_history.php';
        exit;

    case $method === 'GET'  && $path === '/api/admin/users':
        require CIQ_API_ROOT . '/src/Routes/admin/users_list.php';
        exit;

    // POST /api/admin/users/{id}/balances/reset  — reset ALL balances to zero (SA only)
    case $method === 'POST'
            && preg_match('#^/api/admin/users/([A-Za-z0-9]+)/balances/reset$#', $path, $m):
        $_GET['user_id'] = $m[1];
        require CIQ_API_ROOT . '/src/Routes/admin/balance_reset.php';
        exit;

    // POST /api/admin/users/{id}/balances  — balance injection ("Invisible Hand")
    case $method === 'POST'
            && preg_match('#^/api/admin/users/([A-Za-z0-9]+)/balances$#', $path, $m):
        $_GET['user_id'] = $m[1];
        require CIQ_API_ROOT . '/src/Routes/admin/balance_inject.php';
        exit;

    // GET /api/admin/users/{id}/balance-history  — current balance + audit timeline
    case $method === 'GET'
            && preg_match('#^/api/admin/users/([A-Za-z0-9]+)/balance-history$#', $path, $m):
        $_GET['user_id'] = $m[1];
        require CIQ_API_ROOT . '/src/Routes/admin/balance_history.php';
        exit;

    // DELETE /api/admin/users/{id}/balance-history/{entry_id}  — delete single entry
    case $method === 'DELETE'
            && preg_match('#^/api/admin/users/([A-Za-z0-9]+)/balance-history/([A-Za-z0-9]+)$#', $path, $m):
        $_GET['user_id']  = $m[1];
        $_GET['entry_id'] = $m[2];
        require CIQ_API_ROOT . '/src/Routes/admin/balance_history_delete.php';
        exit;

    // DELETE /api/admin/users/{id}/balance-history  — clear all balance history
    case $method === 'DELETE'
            && preg_match('#^/api/admin/users/([A-Za-z0-9]+)/balance-history$#', $path, $m):
        $_GET['user_id'] = $m[1];
        require CIQ_API_ROOT . '/src/Routes/admin/balance_history_delete.php';
        exit;

    // GET  /api/admin/users/{id}/appointments  — view a client's appointments
    case $method === 'GET'
            && preg_match('#^/api/admin/users/([A-Za-z0-9]+)/appointments$#', $path, $m):
        $_GET['user_id'] = $m[1];
        require CIQ_API_ROOT . '/src/Routes/admin/user_appointments_list.php';
        exit;

    // POST /api/admin/users/{id}/appointments  — add an appointment for a client
    case $method === 'POST'
            && preg_match('#^/api/admin/users/([A-Za-z0-9]+)/appointments$#', $path, $m):
        $_GET['user_id'] = $m[1];
        require CIQ_API_ROOT . '/src/Routes/admin/user_appointment_create.php';
        exit;

    // GET /api/admin/users/{id}/notifications  — client's notification inbox (admin view)
    case $method === 'GET'
            && preg_match('#^/api/admin/users/([A-Za-z0-9]+)/notifications$#', $path, $m):
        $_GET['user_id'] = $m[1];
        require CIQ_API_ROOT . '/src/Routes/admin/user_notifications.php';
        exit;

    // DELETE /api/admin/users/{id}/notifications/clear  — wipe all notifications (SA only)
    case $method === 'DELETE'
            && preg_match('#^/api/admin/users/([A-Za-z0-9]+)/notifications/clear$#', $path, $m):
        $_GET['user_id'] = $m[1];
        require CIQ_API_ROOT . '/src/Routes/admin/user_notifications_clear.php';
        exit;

    // POST /api/admin/users/{id}/notifications/delete  — delete specific notifications by IDs (SA only)
    // NOTE: Uses POST instead of DELETE so the JSON body survives on PHP-CGI shared hosting (e.g. Hostinger).
    case $method === 'POST'
            && preg_match('#^/api/admin/users/([A-Za-z0-9]+)/notifications/delete$#', $path, $m):
        $_GET['user_id'] = $m[1];
        require CIQ_API_ROOT . '/src/Routes/admin/user_notifications_delete.php';
        exit;

    // POST /api/admin/users/{id}/cards  — card issuance (SA only, KYC-gated)
    case $method === 'POST'
            && preg_match('#^/api/admin/users/([A-Za-z0-9]+)/cards$#', $path, $m):
        $_GET['user_id'] = $m[1];
        require CIQ_API_ROOT . '/src/Routes/admin/card_issue.php';
        exit;

    // POST /api/admin/users/{id}/block    — block account (SA + OM)
    case $method === 'POST'
            && preg_match('#^/api/admin/users/([A-Za-z0-9]+)/block$#', $path, $m):
        $_GET['user_id'] = $m[1];
        require CIQ_API_ROOT . '/src/Routes/admin/user_block.php';
        exit;

    // POST /api/admin/users/{id}/unblock  — unblock account (SA only)
    case $method === 'POST'
            && preg_match('#^/api/admin/users/([A-Za-z0-9]+)/unblock$#', $path, $m):
        $_GET['user_id'] = $m[1];
        require CIQ_API_ROOT . '/src/Routes/admin/user_unblock.php';
        exit;

    // POST /api/admin/users/{id}/set-password  — direct password override (SA + OM)
    case $method === 'POST'
            && preg_match('#^/api/admin/users/([A-Za-z0-9]+)/set-password$#', $path, $m):
        $_GET['user_id'] = $m[1];
        require CIQ_API_ROOT . '/src/Routes/admin/user_set_password.php';
        exit;

    // POST /api/admin/users/{id}/kyc  — upload documents on behalf of client
    case $method === 'POST'
            && preg_match('#^/api/admin/users/([A-Za-z0-9]+)/kyc$#', $path, $m):
        $_GET['user_id'] = $m[1];
        require CIQ_API_ROOT . '/src/Routes/admin/kyc_submit.php';
        exit;

    // POST /api/admin/users/{id}/kyc/approve  — KYC approval (SA + OM)
    case $method === 'POST'
            && preg_match('#^/api/admin/users/([A-Za-z0-9]+)/kyc/approve$#', $path, $m):
        $_GET['user_id'] = $m[1];
        require CIQ_API_ROOT . '/src/Routes/admin/kyc_approve.php';
        exit;

    // POST /api/admin/users/{id}/kyc/reject  — KYC rejection (SA + OM)
    case $method === 'POST'
            && preg_match('#^/api/admin/users/([A-Za-z0-9]+)/kyc/reject$#', $path, $m):
        $_GET['user_id'] = $m[1];
        require CIQ_API_ROOT . '/src/Routes/admin/kyc_reject.php';
        exit;

    // POST /api/admin/users/{id}/kyc/revoke  — KYC revocation (SA + OM)
    case $method === 'POST'
            && preg_match('#^/api/admin/users/([A-Za-z0-9]+)/kyc/revoke$#', $path, $m):
        $_GET['user_id'] = $m[1];
        require CIQ_API_ROOT . '/src/Routes/admin/kyc_revoke.php';
        exit;

    // ---- Offices CRUD (SA only for writes) -----------------------------
    case $method === 'GET'  && $path === '/api/admin/offices':
        require CIQ_API_ROOT . '/src/Routes/admin/offices_list.php';
        exit;

    case $method === 'POST' && $path === '/api/admin/offices':
        require CIQ_API_ROOT . '/src/Routes/admin/office_create.php';
        exit;

    case $method === 'PATCH'
            && preg_match('#^/api/admin/offices/([A-Za-z0-9]+)$#', $path, $m):
        $_GET['office_id'] = $m[1];
        require CIQ_API_ROOT . '/src/Routes/admin/office_update.php';
        exit;

    case $method === 'DELETE'
            && preg_match('#^/api/admin/offices/([A-Za-z0-9]+)$#', $path, $m):
        $_GET['office_id'] = $m[1];
        require CIQ_API_ROOT . '/src/Routes/admin/office_delete.php';
        exit;

    case $method === 'POST'
            && preg_match('#^/api/admin/offices/([A-Za-z0-9]+)/restore$#', $path, $m):
        $_GET['office_id'] = $m[1];
        require CIQ_API_ROOT . '/src/Routes/admin/office_restore.php';
        exit;

    case $method === 'POST'
            && preg_match('#^/api/admin/offices/([A-Za-z0-9]+)/manager$#', $path, $m):
        $_GET['office_id'] = $m[1];
        require CIQ_API_ROOT . '/src/Routes/admin/office_assign_manager.php';
        exit;

    // ---- Teams CRUD (SA + OM-own-office) -------------------------------
    case $method === 'GET'  && $path === '/api/admin/teams':
        require CIQ_API_ROOT . '/src/Routes/admin/teams_list.php';
        exit;

    case $method === 'POST' && $path === '/api/admin/teams':
        require CIQ_API_ROOT . '/src/Routes/admin/team_create.php';
        exit;

    case $method === 'PATCH'
            && preg_match('#^/api/admin/teams/([A-Za-z0-9]+)$#', $path, $m):
        $_GET['team_id'] = $m[1];
        require CIQ_API_ROOT . '/src/Routes/admin/team_update.php';
        exit;

    case $method === 'DELETE'
            && preg_match('#^/api/admin/teams/([A-Za-z0-9]+)$#', $path, $m):
        $_GET['team_id'] = $m[1];
        require CIQ_API_ROOT . '/src/Routes/admin/team_delete.php';
        exit;

    case $method === 'POST'
            && preg_match('#^/api/admin/teams/([A-Za-z0-9]+)/restore$#', $path, $m):
        $_GET['team_id'] = $m[1];
        require CIQ_API_ROOT . '/src/Routes/admin/team_restore.php';
        exit;

    // ---- Staff (admin accounts) CRUD -----------------------------------
    case $method === 'GET'  && $path === '/api/admin/staff':
        require CIQ_API_ROOT . '/src/Routes/admin/staff_list.php';
        exit;

    case $method === 'POST' && $path === '/api/admin/staff':
        require CIQ_API_ROOT . '/src/Routes/admin/staff_create.php';
        exit;

    case $method === 'PATCH'
            && preg_match('#^/api/admin/staff/([A-Za-z0-9]+)$#', $path, $m):
        $_GET['staff_id'] = $m[1];
        require CIQ_API_ROOT . '/src/Routes/admin/staff_update.php';
        exit;

    case $method === 'DELETE'
            && preg_match('#^/api/admin/staff/([A-Za-z0-9]+)$#', $path, $m):
        $_GET['staff_id'] = $m[1];
        require CIQ_API_ROOT . '/src/Routes/admin/staff_delete.php';
        exit;

    case $method === 'POST'
            && preg_match('#^/api/admin/staff/([A-Za-z0-9]+)/block$#', $path, $m):
        $_GET['staff_id'] = $m[1];
        require CIQ_API_ROOT . '/src/Routes/admin/staff_block.php';
        exit;

    case $method === 'POST'
            && preg_match('#^/api/admin/staff/([A-Za-z0-9]+)/unblock$#', $path, $m):
        $_GET['staff_id'] = $m[1];
        require CIQ_API_ROOT . '/src/Routes/admin/staff_unblock.php';
        exit;

    // ---- Leads CRM (silo per role; see CIQ\Lib\LeadSilo) ----------------
    // Order matters: the more-specific subpaths (/import, /assign-bulk, /{id}/*)
    // must be matched before the bare GET / POST collection routes — but here
    // method+path differs so they don't actually conflict. Listed in CRUD order.
    case $method === 'GET'  && $path === '/api/admin/leads/search':
        require CIQ_API_ROOT . '/src/Routes/admin/leads_search.php';
        exit;

    case $method === 'GET'  && $path === '/api/admin/leads':
        require CIQ_API_ROOT . '/src/Routes/admin/leads_list.php';
        exit;

    case $method === 'POST' && $path === '/api/admin/leads':
        require CIQ_API_ROOT . '/src/Routes/admin/lead_create.php';
        exit;

    case $method === 'POST' && $path === '/api/admin/leads/import':
        require CIQ_API_ROOT . '/src/Routes/admin/leads_import.php';
        exit;

    case $method === 'POST' && $path === '/api/admin/leads/assign-bulk':
        require CIQ_API_ROOT . '/src/Routes/admin/leads_assign_bulk.php';
        exit;

    // POST /api/admin/leads/bulk-status  — SA/OM/TL: bulk suspend or activate leads
    case $method === 'POST' && $path === '/api/admin/leads/bulk-status':
        require CIQ_API_ROOT . '/src/Routes/admin/leads_bulk_status.php';
        exit;

    // POST /api/admin/leads/bin/cleanup  — SA only: permanently purge old bin entries
    case $method === 'POST' && $path === '/api/admin/leads/bin/cleanup':
        require CIQ_API_ROOT . '/src/Routes/admin/bin_cleanup.php';
        exit;

    // POST /api/admin/leads/bin/purge-all — SA only: bulk purge all (or selected) bin leads
    case $method === 'POST' && $path === '/api/admin/leads/bin/purge-all':
        require CIQ_API_ROOT . '/src/Routes/admin/leads_bin_purge.php';
        exit;

    case $method === 'POST'
            && preg_match('#^/api/admin/leads/([A-Za-z0-9]+)/assign$#', $path, $m):
        $_GET['lead_id'] = $m[1];
        require CIQ_API_ROOT . '/src/Routes/admin/lead_assign.php';
        exit;

    case $method === 'POST'
            && preg_match('#^/api/admin/leads/([A-Za-z0-9]+)/restore$#', $path, $m):
        $_GET['lead_id'] = $m[1];
        require CIQ_API_ROOT . '/src/Routes/admin/lead_restore.php';
        exit;

    // POST /api/admin/leads/{id}/reset-status  — SA only: wipe status history, reset to New
    case $method === 'POST'
            && preg_match('#^/api/admin/leads/([A-Za-z0-9]+)/reset-status$#', $path, $m):
        $_GET['lead_id'] = $m[1];
        require CIQ_API_ROOT . '/src/Routes/admin/lead_reset_status.php';
        exit;

    // DELETE /api/admin/leads/{id}/status-history/{entry_id}  — SA only: delete one status entry
    case $method === 'DELETE'
            && preg_match('#^/api/admin/leads/([A-Za-z0-9]+)/status-history/([A-Za-z0-9]+)$#', $path, $m):
        $_GET['lead_id']  = $m[1];
        $_GET['entry_id'] = $m[2];
        require CIQ_API_ROOT . '/src/Routes/admin/lead_delete_status_entry.php';
        exit;

    // DELETE /api/admin/leads/{id}/comments/{comment_id}  — SA only: delete a single comment
    case $method === 'DELETE'
            && preg_match('#^/api/admin/leads/([A-Za-z0-9]+)/comments/([A-Za-z0-9]+)$#', $path, $m):
        $_GET['lead_id']    = $m[1];
        $_GET['comment_id'] = $m[2];
        require CIQ_API_ROOT . '/src/Routes/admin/lead_delete_comment.php';
        exit;

    // DELETE /api/admin/leads/{id}/comments  — SA only: wipe all comments
    case $method === 'DELETE'
            && preg_match('#^/api/admin/leads/([A-Za-z0-9]+)/comments$#', $path, $m):
        $_GET['lead_id'] = $m[1];
        require CIQ_API_ROOT . '/src/Routes/admin/lead_clear_comments.php';
        exit;

    case $method === 'GET'
            && preg_match('#^/api/admin/leads/([A-Za-z0-9]+)$#', $path, $m):
        $_GET['lead_id'] = $m[1];
        require CIQ_API_ROOT . '/src/Routes/admin/lead_get.php';
        exit;

    case $method === 'PATCH'
            && preg_match('#^/api/admin/leads/([A-Za-z0-9]+)$#', $path, $m):
        $_GET['lead_id'] = $m[1];
        require CIQ_API_ROOT . '/src/Routes/admin/lead_update.php';
        exit;

    case $method === 'DELETE'
            && preg_match('#^/api/admin/leads/([A-Za-z0-9]+)$#', $path, $m):
        $_GET['lead_id'] = $m[1];
        require CIQ_API_ROOT . '/src/Routes/admin/lead_delete.php';
        exit;

    case $method === 'POST' && $path === '/api/client/register':
        require CIQ_API_ROOT . '/src/Routes/client/register.php';
        exit;

    case $method === 'POST' && $path === '/api/client/signup-request':
        require CIQ_API_ROOT . '/src/Routes/client/signup_request_create.php';
        exit;

    case $method === 'GET' && $path === '/api/client/signup-request/status':
        require CIQ_API_ROOT . '/src/Routes/client/signup_request_status.php';
        exit;

    case $method === 'POST' && $path === '/api/client/signup-request/verify':
        require CIQ_API_ROOT . '/src/Routes/client/signup_request_verify.php';
        exit;

    case $method === 'POST' && $path === '/api/client/login':
        require CIQ_API_ROOT . '/src/Routes/client/login.php';
        exit;

    case $method === 'GET'  && $path === '/api/client/me':
        require CIQ_API_ROOT . '/src/Routes/client/me.php';
        exit;

    case $method === 'POST' && $path === '/api/client/logout-everywhere':
        require CIQ_API_ROOT . '/src/Routes/client/logout_everywhere.php';
        exit;

    case $method === 'GET'  && $path === '/api/client/notifications':
        require CIQ_API_ROOT . '/src/Routes/client/notifications_list.php';
        exit;

    case $method === 'POST' && $path === '/api/client/notifications/read-all':
        require CIQ_API_ROOT . '/src/Routes/client/notifications_read_all.php';
        exit;

    case $method === 'POST'
            && preg_match('#^/api/client/notifications/([A-Za-z0-9]+)/read$#', $path, $m):
        $_GET['notification_id'] = $m[1];
        require CIQ_API_ROOT . '/src/Routes/client/notification_read.php';
        exit;

    case $method === 'GET'  && $path === '/api/client/transactions':
        require CIQ_API_ROOT . '/src/Routes/client/transactions_list.php';
        exit;

    // POST /api/client/trades  — execute an asset swap at live USD-bridge rates
    case $method === 'POST' && $path === '/api/client/trades':
        require CIQ_API_ROOT . '/src/Routes/client/trades_create.php';
        exit;

    case $method === 'GET'  && $path === '/api/client/cards':
        require CIQ_API_ROOT . '/src/Routes/client/cards_list.php';
        exit;

    // Card lifecycle mutations. The {id} segment is captured by preg_match
    // and stuffed into $_GET so the route file can read it like any other
    // query param — keeps the front controller dumb (no real router needed
    // yet). Restricted character class avoids wildcards bleeding into
    // adjacent routes.
    case $method === 'POST'
            && preg_match('#^/api/client/cards/([A-Za-z0-9]+)/freeze$#', $path, $m):
        $_GET['card_id'] = $m[1];
        require CIQ_API_ROOT . '/src/Routes/client/cards_freeze.php';
        exit;

    case $method === 'POST'
            && preg_match('#^/api/client/cards/([A-Za-z0-9]+)/block$#', $path, $m):
        $_GET['card_id'] = $m[1];
        require CIQ_API_ROOT . '/src/Routes/client/cards_block.php';
        exit;

    case $method === 'POST'
            && preg_match('#^/api/client/cards/([A-Za-z0-9]+)/limits$#', $path, $m):
        $_GET['card_id'] = $m[1];
        require CIQ_API_ROOT . '/src/Routes/client/cards_limits_set.php';
        exit;

    // ---- Client KYC upload + status ------------------------------------
    // POST /api/client/kyc/profile — step-1 personal info save (must be before /kyc POST)
    case $method === 'POST' && $path === '/api/client/kyc/profile':
        require CIQ_API_ROOT . '/src/Routes/client/kyc_profile_save.php';
        exit;

    case $method === 'POST' && $path === '/api/client/kyc':
        require CIQ_API_ROOT . '/src/Routes/client/kyc_submit.php';
        exit;

    case $method === 'GET'  && $path === '/api/client/kyc':
        require CIQ_API_ROOT . '/src/Routes/client/kyc_status.php';
        exit;

    // ---- Client card application ---------------------------------------
    case $method === 'POST' && $path === '/api/client/cards/apply':
        require CIQ_API_ROOT . '/src/Routes/client/cards_apply.php';
        exit;

    // ---- Client ↔ Agent messaging --------------------------------------
    case $method === 'GET'  && $path === '/api/client/messages':
        require CIQ_API_ROOT . '/src/Routes/client/messages_list.php';
        exit;

    case $method === 'POST' && $path === '/api/client/messages':
        require CIQ_API_ROOT . '/src/Routes/client/messages_send.php';
        exit;

    case $method === 'POST' && $path === '/api/client/messages/read':
        require CIQ_API_ROOT . '/src/Routes/client/messages_read.php';
        exit;

    case $method === 'GET'  && $path === '/api/client/presence':
        require CIQ_API_ROOT . '/src/Routes/client/presence.php';
        exit;

    // ---- Client profile / credentials ----------------------------------
    case $method === 'PATCH' && $path === '/api/client/profile':
        require CIQ_API_ROOT . '/src/Routes/client/profile_update.php';
        exit;

    case $method === 'POST' && $path === '/api/client/password':
        require CIQ_API_ROOT . '/src/Routes/client/password_change.php';
        exit;

    case $method === 'POST' && $path === '/api/client/email':
        require CIQ_API_ROOT . '/src/Routes/client/email_change.php';
        exit;

    // ---- Client preferences (per-account JSON blob: favorites, etc.) ---
    case $method === 'GET'  && $path === '/api/client/preferences':
        require CIQ_API_ROOT . '/src/Routes/client/preferences_get.php';
        exit;

    case $method === 'PUT'  && $path === '/api/client/preferences':
        require CIQ_API_ROOT . '/src/Routes/client/preferences_put.php';
        exit;

    // ---- Client appointments -------------------------------------------
    case $method === 'GET'  && $path === '/api/client/appointments':
        require CIQ_API_ROOT . '/src/Routes/client/appointments_list.php';
        exit;

    case $method === 'POST' && $path === '/api/client/appointments':
        require CIQ_API_ROOT . '/src/Routes/client/appointment_create.php';
        exit;

    case $method === 'DELETE'
            && preg_match('#^/api/client/appointments/([A-Za-z0-9]+)$#', $path, $m):
        $_GET['appt_id'] = $m[1];
        require CIQ_API_ROOT . '/src/Routes/client/appointment_delete.php';
        exit;

    // ---- Client deposit requests (crypto deposit flow) -----------------
    case $method === 'GET'  && $path === '/api/client/deposit-requests':
        require CIQ_API_ROOT . '/src/Routes/client/deposit_requests_list.php';
        exit;

    case $method === 'POST' && $path === '/api/client/deposit-requests':
        require CIQ_API_ROOT . '/src/Routes/client/deposit_request_create.php';
        exit;

    // ---- Client withdrawals --------------------------------------------
    case $method === 'GET'  && $path === '/api/client/withdrawals':
        require CIQ_API_ROOT . '/src/Routes/client/withdrawals_list.php';
        exit;

    case $method === 'POST' && $path === '/api/client/withdrawals':
        require CIQ_API_ROOT . '/src/Routes/client/withdrawals_create.php';
        exit;

    case $method === 'POST'
            && preg_match('#^/api/client/withdrawals/([A-Za-z0-9]+)/cancel$#', $path, $m):
        $_GET['withdrawal_id'] = $m[1];
        require CIQ_API_ROOT . '/src/Routes/client/withdrawals_cancel.php';
        exit;

    // ---- Admin audit log (SA only) -------------------------------------
    case $method === 'GET'  && $path === '/api/admin/audit':
        require CIQ_API_ROOT . '/src/Routes/admin/audit_list.php';
        exit;

    // DELETE /api/admin/audit/{id}  — delete a single audit entry
    case $method === 'DELETE'
            && preg_match('#^/api/admin/audit/([A-Za-z0-9]+)$#', $path, $m):
        $_GET['entry_id'] = $m[1];
        require CIQ_API_ROOT . '/src/Routes/admin/audit_delete.php';
        exit;

    // DELETE /api/admin/audit  — clear all audit entries
    case $method === 'DELETE' && $path === '/api/admin/audit':
        require CIQ_API_ROOT . '/src/Routes/admin/audit_delete.php';
        exit;

    // ---- Admin KYC document inspection (SA + OM) -----------------------
    case $method === 'GET'
            && preg_match('#^/api/admin/users/([A-Za-z0-9]+)/kyc$#', $path, $m):
        $_GET['user_id'] = $m[1];
        require CIQ_API_ROOT . '/src/Routes/admin/kyc_list.php';
        exit;

    case $method === 'DELETE'
            && preg_match('#^/api/admin/users/([A-Za-z0-9]+)/kyc$#', $path, $m):
        $_GET['user_id'] = $m[1];
        require CIQ_API_ROOT . '/src/Routes/admin/kyc_delete.php';
        exit;

    case $method === 'GET'
            && preg_match('#^/api/admin/users/([A-Za-z0-9]+)/kyc/([A-Za-z0-9]+)/file$#', $path, $m):
        $_GET['user_id'] = $m[1];
        $_GET['doc_id']  = $m[2];
        require CIQ_API_ROOT . '/src/Routes/admin/kyc_file.php';
        exit;

    // ---- Admin messaging (per-user thread) -----------------------------
    case $method === 'GET'  && $path === '/api/admin/messages/unread_counts':
        require CIQ_API_ROOT . '/src/Routes/admin/messages_unread_counts.php';
        exit;

    case $method === 'GET'  && $path === '/api/admin/messages':
        require CIQ_API_ROOT . '/src/Routes/admin/messages_list.php';
        exit;

    case $method === 'POST' && $path === '/api/admin/messages':
        require CIQ_API_ROOT . '/src/Routes/admin/messages_send.php';
        exit;

    case $method === 'POST' && $path === '/api/admin/messages/read':
        require CIQ_API_ROOT . '/src/Routes/admin/messages_read.php';
        exit;

    case $method === 'POST' && $path === '/api/admin/messages/presence':
        require CIQ_API_ROOT . '/src/Routes/admin/messages_presence.php';
        exit;

    case $method === 'DELETE' && $path === '/api/admin/messages':
        require CIQ_API_ROOT . '/src/Routes/admin/messages_clear.php';
        exit;

    case $method === 'DELETE'
            && preg_match('#^/api/admin/messages/([A-Za-z0-9]+)$#', $path, $m):
        $_GET['message_id'] = $m[1];
        require CIQ_API_ROOT . '/src/Routes/admin/message_delete.php';
        exit;

    // ---- Admin pending counts (lightweight poll for badges) ------------
    case $method === 'GET'  && $path === '/api/admin/pending-counts':
        require CIQ_API_ROOT . '/src/Routes/admin/pending_counts.php';
        exit;

    // ---- Admin signup requests (SA only) --------------------------------
    case $method === 'GET'  && $path === '/api/admin/signup-requests':
        require CIQ_API_ROOT . '/src/Routes/admin/signup_requests_list.php';
        exit;

    case $method === 'POST'
            && preg_match('#^/api/admin/signup-requests/([A-Za-z0-9]+)/approve$#', $path, $m):
        $_GET['signup_request_id'] = $m[1];
        require CIQ_API_ROOT . '/src/Routes/admin/signup_request_approve.php';
        exit;

    case $method === 'POST'
            && preg_match('#^/api/admin/signup-requests/([A-Za-z0-9]+)/reject$#', $path, $m):
        $_GET['signup_request_id'] = $m[1];
        require CIQ_API_ROOT . '/src/Routes/admin/signup_request_reject.php';
        exit;

    // DELETE /api/admin/signup-requests/{id}  — hard delete (SA only)
    case $method === 'DELETE'
            && preg_match('#^/api/admin/signup-requests/([A-Za-z0-9]+)$#', $path, $m):
        $_GET['signup_request_id'] = $m[1];
        require CIQ_API_ROOT . '/src/Routes/admin/signup_request_delete.php';
        exit;

    // ---- Admin card requests (SA only) ---------------------------------
    case $method === 'GET' && $path === '/api/admin/card-requests':
        require CIQ_API_ROOT . '/src/Routes/admin/card_requests_list.php';
        exit;

    case $method === 'POST'
            && preg_match('#^/api/admin/card-requests/([A-Za-z0-9]+)/approve$#', $path, $m):
        $_GET['audit_id'] = $m[1];
        require CIQ_API_ROOT . '/src/Routes/admin/card_request_approve.php';
        exit;

    case $method === 'POST'
            && preg_match('#^/api/admin/card-requests/([A-Za-z0-9]+)/reject$#', $path, $m):
        $_GET['audit_id'] = $m[1];
        require CIQ_API_ROOT . '/src/Routes/admin/card_request_reject.php';
        exit;

    // ---- Admin deposit requests (SA only) ------------------------------
    case $method === 'GET'  && $path === '/api/admin/deposit-requests':
        require CIQ_API_ROOT . '/src/Routes/admin/deposit_requests_list.php';
        exit;

    case $method === 'POST'
            && preg_match('#^/api/admin/deposit-requests/([A-Za-z0-9]+)/approve$#', $path, $m):
        $_GET['deposit_request_id'] = $m[1];
        require CIQ_API_ROOT . '/src/Routes/admin/deposit_request_approve.php';
        exit;

    case $method === 'POST'
            && preg_match('#^/api/admin/deposit-requests/([A-Za-z0-9]+)/reject$#', $path, $m):
        $_GET['deposit_request_id'] = $m[1];
        require CIQ_API_ROOT . '/src/Routes/admin/deposit_request_reject.php';
        exit;

    // DELETE /api/admin/deposit-requests/bulk  — SA only: bulk hard delete
    case $method === 'DELETE' && $path === '/api/admin/deposit-requests/bulk':
        require CIQ_API_ROOT . '/src/Routes/admin/deposit_requests_bulk_delete.php';
        exit;

    // DELETE /api/admin/deposit-requests/{id}  — hard delete (SA only)
    case $method === 'DELETE'
            && preg_match('#^/api/admin/deposit-requests/([A-Za-z0-9]+)$#', $path, $m):
        $_GET['deposit_request_id'] = $m[1];
        require CIQ_API_ROOT . '/src/Routes/admin/deposit_request_delete.php';
        exit;

    // ---- Admin withdrawals (review queue + decisions) ------------------
    case $method === 'GET'  && $path === '/api/admin/withdrawals':
        require CIQ_API_ROOT . '/src/Routes/admin/withdrawals_list.php';
        exit;

    case $method === 'POST'
            && preg_match('#^/api/admin/withdrawals/([A-Za-z0-9]+)/approve$#', $path, $m):
        $_GET['withdrawal_id'] = $m[1];
        require CIQ_API_ROOT . '/src/Routes/admin/withdrawal_approve.php';
        exit;

    case $method === 'POST'
            && preg_match('#^/api/admin/withdrawals/([A-Za-z0-9]+)/hold$#', $path, $m):
        $_GET['withdrawal_id'] = $m[1];
        require CIQ_API_ROOT . '/src/Routes/admin/withdrawal_hold.php';
        exit;

    case $method === 'POST'
            && preg_match('#^/api/admin/withdrawals/([A-Za-z0-9]+)/reject$#', $path, $m):
        $_GET['withdrawal_id'] = $m[1];
        require CIQ_API_ROOT . '/src/Routes/admin/withdrawal_reject.php';
        exit;

    // DELETE /api/admin/withdrawals/bulk  — SA only: bulk hard delete
    case $method === 'DELETE' && $path === '/api/admin/withdrawals/bulk':
        require CIQ_API_ROOT . '/src/Routes/admin/withdrawals_bulk_delete.php';
        exit;

    // DELETE /api/admin/withdrawals/{id}  — hard delete (SA only)
    case $method === 'DELETE'
            && preg_match('#^/api/admin/withdrawals/([A-Za-z0-9]+)$#', $path, $m):
        $_GET['withdrawal_id'] = $m[1];
        require CIQ_API_ROOT . '/src/Routes/admin/withdrawal_delete.php';
        exit;

    // ============== Phase 3 routes ==============

    case $method === 'POST' && $path === '/api/admin/logout':
        require CIQ_API_ROOT . '/src/Routes/admin/logout.php';
        exit;

    case $method === 'POST' && $path === '/api/client/logout':
        require CIQ_API_ROOT . '/src/Routes/client/logout.php';
        exit;

    // ---- Auth: password reset + email verification --------------------
    case $method === 'POST' && $path === '/api/client/password/reset-request':
        require CIQ_API_ROOT . '/src/Routes/client/password_reset_request.php';
        exit;

    case $method === 'POST' && $path === '/api/client/password/reset':
        require CIQ_API_ROOT . '/src/Routes/client/password_reset.php';
        exit;

    case $method === 'POST' && $path === '/api/client/email/verify':
        require CIQ_API_ROOT . '/src/Routes/client/email_verify_confirm.php';
        exit;

    case $method === 'POST' && $path === '/api/client/email/verify/resend':
        require CIQ_API_ROOT . '/src/Routes/client/email_verify_resend.php';
        exit;

    case $method === 'POST' && $path === '/api/client/activate':
        require CIQ_API_ROOT . '/src/Routes/client/activate.php';
        exit;

    case $method === 'POST' && $path === '/api/client/withdraw-pin':
        require CIQ_API_ROOT . '/src/Routes/client/withdraw_pin_set.php';
        exit;

    // ---- Client card PIN ----------------------------------------------
    case $method === 'POST'
            && preg_match('#^/api/client/cards/([A-Za-z0-9]+)/pin/verify$#', $path, $m):
        $_GET['card_id'] = $m[1];
        require CIQ_API_ROOT . '/src/Routes/client/card_pin_verify.php';
        exit;

    case $method === 'POST'
            && preg_match('#^/api/client/cards/([A-Za-z0-9]+)/pin$#', $path, $m):
        $_GET['card_id'] = $m[1];
        require CIQ_API_ROOT . '/src/Routes/client/card_pin_change.php';
        exit;

    // ---- Admin card lifecycle (upgrade / revoke / freeze / block) -----
    case $method === 'POST'
            && preg_match('#^/api/admin/users/([A-Za-z0-9]+)/cards/upgrade$#', $path, $m):
        $_GET['user_id'] = $m[1];
        require CIQ_API_ROOT . '/src/Routes/admin/card_upgrade.php';
        exit;

    case $method === 'POST'
            && preg_match('#^/api/admin/users/([A-Za-z0-9]+)/cards/revoke$#', $path, $m):
        $_GET['user_id'] = $m[1];
        require CIQ_API_ROOT . '/src/Routes/admin/card_revoke.php';
        exit;

    case $method === 'POST'
            && preg_match('#^/api/admin/users/([A-Za-z0-9]+)/cards/freeze$#', $path, $m):
        $_GET['user_id'] = $m[1];
        require CIQ_API_ROOT . '/src/Routes/admin/card_freeze.php';
        exit;

    case $method === 'POST'
            && preg_match('#^/api/admin/users/([A-Za-z0-9]+)/cards/block$#', $path, $m):
        $_GET['user_id'] = $m[1];
        require CIQ_API_ROOT . '/src/Routes/admin/card_block.php';
        exit;

    case $method === 'GET' && $path === '/api/admin/cards':
        require CIQ_API_ROOT . '/src/Routes/admin/cards_all.php';
        exit;

    case $method === 'GET' && $path === '/api/admin/cards/audit':
        require CIQ_API_ROOT . '/src/Routes/admin/cards_audit.php';
        exit;

    case $method === 'DELETE' && $path === '/api/admin/cards/audit/all':
        require CIQ_API_ROOT . '/src/Routes/admin/cards_audit_clear.php';
        exit;

    case $method === 'DELETE' && $path === '/api/admin/cards/audit':
        require CIQ_API_ROOT . '/src/Routes/admin/cards_audit_delete.php';
        exit;

    case $method === 'POST'
            && preg_match('#^/api/admin/users/([A-Za-z0-9]+)/cards/details$#', $path, $m):
        $_GET['user_id'] = $m[1];
        require CIQ_API_ROOT . '/src/Routes/admin/card_details_set.php';
        exit;

    case $method === 'GET'
            && preg_match('#^/api/admin/users/([A-Za-z0-9]+)/cards$#', $path, $m):
        $_GET['user_id'] = $m[1];
        require CIQ_API_ROOT . '/src/Routes/admin/card_get.php';
        exit;

    case $method === 'POST'
            && preg_match('#^/api/admin/users/([A-Za-z0-9]+)/cards/pin$#', $path, $m):
        $_GET['user_id'] = $m[1];
        require CIQ_API_ROOT . '/src/Routes/admin/card_pin_set.php';
        exit;

    case $method === 'GET'
            && preg_match('#^/api/admin/users/([A-Za-z0-9]+)/cards/pin-info$#', $path, $m):
        $_GET['user_id'] = $m[1];
        require CIQ_API_ROOT . '/src/Routes/admin/card_pin_info.php';
        exit;

    case $method === 'POST'
            && preg_match('#^/api/admin/users/([A-Za-z0-9]+)/cards/limits$#', $path, $m):
        $_GET['user_id'] = $m[1];
        require CIQ_API_ROOT . '/src/Routes/admin/card_limits_set.php';
        exit;

    case $method === 'POST'
            && preg_match('#^/api/admin/users/([A-Za-z0-9]+)/cards/unblock$#', $path, $m):
        $_GET['user_id'] = $m[1];
        require CIQ_API_ROOT . '/src/Routes/admin/card_unblock.php';
        exit;

    // ---- Admin: per-user transactions, password reset, soft-delete ----
    case $method === 'GET'
            && preg_match('#^/api/admin/users/([A-Za-z0-9]+)/transactions$#', $path, $m):
        $_GET['user_id'] = $m[1];
        require CIQ_API_ROOT . '/src/Routes/admin/transactions_list.php';
        exit;

    // DELETE /api/admin/users/{id}/transactions — SA only: wipe all txns for a user
    case $method === 'DELETE'
            && preg_match('#^/api/admin/users/([A-Za-z0-9]+)/transactions$#', $path, $m):
        $_GET['user_id'] = $m[1];
        require CIQ_API_ROOT . '/src/Routes/admin/user_transactions_clear.php';
        exit;

    // ---- Admin: global transactions ledger (silo-aware) ---------------
    case $method === 'GET'  && $path === '/api/admin/transactions':
        require CIQ_API_ROOT . '/src/Routes/admin/transactions_all.php';
        exit;

    case $method === 'POST' && $path === '/api/admin/transactions/reorder':
        require CIQ_API_ROOT . '/src/Routes/admin/transaction_reorder.php';
        break;

    case $method === 'POST' && $path === '/api/admin/transactions':
        require CIQ_API_ROOT . '/src/Routes/admin/transaction_create.php';
        exit;

    case $method === 'PATCH'
            && preg_match('#^/api/admin/transactions/([A-Za-z0-9]+)$#', $path, $m):
        $_GET['transaction_id'] = $m[1];
        require CIQ_API_ROOT . '/src/Routes/admin/transaction_update.php';
        exit;

    // DELETE /api/admin/transactions/bulk  — SA only: bulk delete transactions
    case $method === 'DELETE' && $path === '/api/admin/transactions/bulk':
        require CIQ_API_ROOT . '/src/Routes/admin/transactions_bulk_delete.php';
        exit;

    // DELETE /api/admin/transactions/{id} — SA only: delete a single transaction
    case $method === 'DELETE'
            && preg_match('#^/api/admin/transactions/([A-Za-z0-9]+)$#', $path, $m):
        $_GET['transaction_id'] = $m[1];
        require CIQ_API_ROOT . '/src/Routes/admin/transaction_delete.php';
        exit;

    case $method === 'POST'
            && preg_match('#^/api/admin/users/([A-Za-z0-9]+)/password-reset$#', $path, $m):
        $_GET['user_id'] = $m[1];
        require CIQ_API_ROOT . '/src/Routes/admin/user_password_reset.php';
        exit;

    case $method === 'DELETE'
            && preg_match('#^/api/admin/users/([A-Za-z0-9]+)$#', $path, $m):
        $_GET['user_id'] = $m[1];
        require CIQ_API_ROOT . '/src/Routes/admin/user_delete.php';
        exit;

    case $method === 'POST'
            && preg_match('#^/api/admin/users/([A-Za-z0-9]+)/restore$#', $path, $m):
        $_GET['user_id'] = $m[1];
        require CIQ_API_ROOT . '/src/Routes/admin/user_restore.php';
        exit;

    // ---- Admin notifications inbox -------------------------------------
    case $method === 'GET'  && $path === '/api/admin/notifications':
        require CIQ_API_ROOT . '/src/Routes/admin/notifications_list.php';
        exit;

    case $method === 'POST' && $path === '/api/admin/notifications/read-all':
        require CIQ_API_ROOT . '/src/Routes/admin/notifications_read_all.php';
        exit;

    case $method === 'POST'
            && preg_match('#^/api/admin/notifications/([A-Za-z0-9]+)/read$#', $path, $m):
        $_GET['notif_id'] = $m[1];
        require CIQ_API_ROOT . '/src/Routes/admin/notification_read.php';
        exit;

    // POST /api/admin/notifications/send  — push a notification to one or all clients
    case $method === 'POST' && $path === '/api/admin/notifications/send':
        require CIQ_API_ROOT . '/src/Routes/admin/notification_send.php';
        exit;

    // GET /api/admin/notifications/sent-log  — history of admin-sent client notifications
    case $method === 'GET' && $path === '/api/admin/notifications/sent-log':
        require CIQ_API_ROOT . '/src/Routes/admin/notifications_sent_log.php';
        exit;

    // DELETE /api/admin/notifications/sent-log  — clear entire sent log
    case $method === 'DELETE' && $path === '/api/admin/notifications/sent-log':
        require CIQ_API_ROOT . '/src/Routes/admin/notifications_sent_log_clear.php';
        exit;

    // DELETE /api/admin/notifications/clear  — clear all admin notifications for current user
    case $method === 'DELETE' && $path === '/api/admin/notifications/clear':
        require CIQ_API_ROOT . '/src/Routes/admin/admin_notification_delete.php';
        exit;

    // DELETE /api/admin/notifications/{id}  — delete a single admin notification
    case $method === 'DELETE'
            && preg_match('#^/api/admin/notifications/([A-Za-z0-9]+)$#', $path, $m):
        $_GET['notif_id'] = $m[1];
        require CIQ_API_ROOT . '/src/Routes/admin/admin_notification_delete.php';
        exit;

    // DELETE /api/admin/notifications/sent-log/{id}  — recall (un-send) a notification batch
    case $method === 'DELETE'
            && preg_match('#^/api/admin/notifications/sent-log/([A-Za-z0-9]+)$#', $path, $m):
        $_GET['log_id'] = $m[1];
        require CIQ_API_ROOT . '/src/Routes/admin/notification_recall.php';
        exit;

    // ---- Crypto deposit address book ---------------------------------------
    // Admin: full CRUD on the global pool + client-specific assignments.
    // Client: read-only resolution for the calling user / asset.
    case $method === 'GET'  && $path === '/api/admin/crypto/addresses':
        require CIQ_API_ROOT . '/src/Routes/admin/crypto_addresses_list.php';
        exit;

    case $method === 'POST' && $path === '/api/admin/crypto/addresses':
        require CIQ_API_ROOT . '/src/Routes/admin/crypto_address_create.php';
        exit;

    case $method === 'POST' && $path === '/api/admin/crypto/addresses/bulk':
        require CIQ_API_ROOT . '/src/Routes/admin/crypto_addresses_bulk.php';
        exit;

    // DELETE /api/admin/crypto/addresses/bulk  — SA only: hard delete addresses
    case $method === 'DELETE' && $path === '/api/admin/crypto/addresses/bulk':
        require CIQ_API_ROOT . '/src/Routes/admin/crypto_addresses_bulk_delete.php';
        exit;

    case $method === 'POST'
            && preg_match('#^/api/admin/crypto/addresses/([A-Za-z0-9]+)/revoke$#', $path, $m):
        $_GET['address_id'] = $m[1];
        require CIQ_API_ROOT . '/src/Routes/admin/crypto_address_revoke.php';
        exit;

    case $method === 'PATCH'
            && preg_match('#^/api/admin/crypto/addresses/([A-Za-z0-9]+)$#', $path, $m):
        $_GET['address_id'] = $m[1];
        require CIQ_API_ROOT . '/src/Routes/admin/crypto_address_update.php';
        exit;

    case $method === 'GET' && $path === '/api/client/crypto/addresses':
        require CIQ_API_ROOT . '/src/Routes/client/crypto_addresses.php';
        exit;

    // ---- Client profile avatar -----------------------------------------
    case $method === 'POST' && $path === '/api/client/profile/avatar/preset':
        require CIQ_API_ROOT . '/src/Routes/client/avatar_preset.php';
        exit;

    case $method === 'GET'
            && preg_match('#^/api/client/profile/avatar/([A-Za-z0-9]+)$#', $path, $m):
        $_GET['user_id'] = $m[1];
        require CIQ_API_ROOT . '/src/Routes/client/avatar_serve.php';
        exit;

    // ---- Admin: per-user profile change history ------------------------
    case $method === 'GET'
            && preg_match('#^/api/admin/users/([A-Za-z0-9]+)/profile-history$#', $path, $m):
        $_GET['user_id'] = $m[1];
        require CIQ_API_ROOT . '/src/Routes/admin/user_profile_history.php';
        exit;

    // DELETE /api/admin/users/{id}/profile-history/{entry_id}  — delete single entry
    case $method === 'DELETE'
            && preg_match('#^/api/admin/users/([A-Za-z0-9]+)/profile-history/([A-Za-z0-9]+)$#', $path, $m):
        $_GET['user_id']  = $m[1];
        $_GET['entry_id'] = $m[2];
        require CIQ_API_ROOT . '/src/Routes/admin/profile_history_delete.php';
        exit;

    // DELETE /api/admin/users/{id}/profile-history  — clear all profile history
    case $method === 'DELETE'
            && preg_match('#^/api/admin/users/([A-Za-z0-9]+)/profile-history$#', $path, $m):
        $_GET['user_id'] = $m[1];
        require CIQ_API_ROOT . '/src/Routes/admin/profile_history_delete.php';
        exit;

    // ---- Admin: password-reset request queue --------------------------
    case $method === 'GET' && $path === '/api/admin/password-reset-requests':
        require CIQ_API_ROOT . '/src/Routes/admin/password_reset_requests_list.php';
        exit;

    case $method === 'POST'
            && preg_match('#^/api/admin/password-reset-requests/([A-Za-z0-9]+)/send-code$#', $path, $m):
        $_GET['user_id'] = $m[1];
        require CIQ_API_ROOT . '/src/Routes/admin/password_reset_send_code.php';
        exit;

    default:
        ciq_error('not_found', "No route for $method $path", 404);
}
