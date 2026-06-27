<?php
declare(strict_types=1);

/**
 * Shared "people" response builder. Used by lead_get / lead_update /
 * lead_assign / etc to return a uniform { lead: {...} } payload.
 *
 * Returns the unified person row from the `users` table — including both
 * the pipeline columns (stage, funnel, agent assignment) and the account
 * columns (KYC, balance, created_at). Frontends can drop the result
 * straight into state and have everything they need to render either the
 * lead row or the account detail panel.
 */

if (!function_exists('ciq_lead_response')) {
    function ciq_lead_response(PDO $pdo, string $userId): never {
        $st = $pdo->prepare("
            SELECT
                u.id, u.first_name, u.last_name, u.name, u.email, u.phone,
                u.country, u.country_code, u.stage, u.funnel, u.affiliate,
                u.client_password, u.assigned_by,
                u.assigned_office_id, u.assigned_team_id, u.agent_id,
                u.kyc_status, u.status, u.trades_enabled, u.cards_enabled,
                u.last_comment_date, u.registered_date, u.appointments,
                u.deleted_at, u.created_at, u.updated_at,
                a.name AS assigned_agent_name,
                b.fiat_minor, b.fiat_currency, b.btc_sat, b.eth_wei_e9,
                b.usdt_minor, b.card_minor
              FROM users u
              LEFT JOIN admins   a ON a.id = u.agent_id
              LEFT JOIN balances b ON b.user_id = u.id
             WHERE u.id = :id
             LIMIT 1
        ");
        $st->execute([':id' => $userId]);
        $row = $st->fetch();
        if (!$row) ciq_error('not_found', 'lead not found after write', 500);

        $cStmt = $pdo->prepare(
            'SELECT id, user_id AS lead_id, text, by_admin_id, by_name, created_at
               FROM user_comments
              WHERE user_id = :uid
              ORDER BY created_at DESC, id DESC
              LIMIT 50'
        );
        $cStmt->execute([':uid' => $userId]);
        $comments = $cStmt->fetchAll();

        $sStmt = $pdo->prepare(
            'SELECT id, user_id AS lead_id, from_stage, to_stage, by_admin_id, by_name, created_at
               FROM user_status_history
              WHERE user_id = :uid
              ORDER BY created_at ASC, id ASC
              LIMIT 50'
        );
        $sStmt->execute([':uid' => $userId]);
        $statuses = $sStmt->fetchAll();

        ciq_json([
            'lead' => [
                'id'                  => $row['id'],
                'first_name'          => $row['first_name'],
                'last_name'           => $row['last_name'],
                'name'                => $row['name'],
                'email'               => $row['email'],
                'phone'               => $row['phone'],
                'country'             => $row['country'],
                'country_code'        => $row['country_code'],
                'stage'               => $row['stage'],
                'funnel'              => $row['funnel'],
                'affiliate'           => $row['affiliate'],
                'client_password'     => $row['client_password'],
                'kyc_status'          => $row['kyc_status'],
                'status'              => $row['status'],
                'trades_enabled'      => (int)($row['trades_enabled'] ?? 1) === 1,
                'cards_enabled'       => (int)($row['cards_enabled']  ?? 1) === 1,
                'assigned_office_id'  => $row['assigned_office_id'],
                'assigned_team_id'    => $row['assigned_team_id'],
                'assigned_agent_id'   => $row['agent_id'],
                'assigned_agent_name' => $row['assigned_agent_name'],
                'assigned_by'         => $row['assigned_by'],
                'last_comment_date'   => $row['last_comment_date'],
                'registered_date'     => $row['registered_date'],
                'deleted_at'          => $row['deleted_at'],
                'created_at'          => $row['created_at'],
                'updated_at'          => $row['updated_at'],
                'balance'             => [
                    'fiat_minor'    => (int)($row['fiat_minor']    ?? 0),
                    'fiat_currency' =>      ($row['fiat_currency'] ?? 'USD'),
                    'btc_sat'       => (int)($row['btc_sat']       ?? 0),
                    'eth_wei_e9'    => (int)($row['eth_wei_e9']    ?? 0),
                    'usdt_minor'    => (int)($row['usdt_minor']    ?? 0),
                    'card_minor'    => (int)($row['card_minor']    ?? 0),
                ],
                'appointments'        => json_decode((string)($row['appointments'] ?? '[]'), true) ?: [],
                'comment_history'     => $comments,
                'status_history'      => $statuses,
            ],
        ]);
    }
}
