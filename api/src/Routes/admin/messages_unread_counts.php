<?php
declare(strict_types=1);

/**
 * GET /api/admin/messages/unread_counts
 *
 * Returns a map of {user_id: <int>} for every client visible to this admin
 * who has at least one unread CLIENT→AGENT message in their thread. Used by
 * the lead list to render a "new message" badge per row in one round-trip
 * instead of one fetch per lead.
 *
 * Visibility uses the same silo rules as users_list.php / UserAcl:
 *   Super Admin    — every user
 *   Office Manager — users whose assigned agent is in this OM's office
 *   Team Leader    — users whose assigned agent is in this TL's team
 *   Agent          — only users where users.agent_id = self
 *
 * 200: { counts: { "<user_id>": <int>, ... }, total: <int> }
 */

use CIQ\Db;
use CIQ\Middleware\AuthGuard;

$actor = AuthGuard::requireAdmin();
$pdo   = Db::pdo();

// Build the silo subquery as a list of user_ids the actor can see, then
// inner-join messages on it. We do the visibility filter in SQL so a TL
// with thousands of leads doesn't pull every row to the PHP layer.
$where  = "m.sender = 'client' AND m.read_at IS NULL";
$params = [];

switch ($actor['role']) {
    case 'Super Admin':
        // No additional filter.
        break;

    case 'Office Manager':
        $officeId = $actor['office_id'] ?? null;
        if (!$officeId) { ciq_json(['counts' => new stdClass(), 'total' => 0]); }
        $where .= ' AND u.agent_id IN (SELECT id FROM admins WHERE office_id = :office_id)';
        $params[':office_id'] = $officeId;
        break;

    case 'Team Leader':
        $teamId = $actor['team_id'] ?? null;
        if (!$teamId) { ciq_json(['counts' => new stdClass(), 'total' => 0]); }
        $where .= ' AND u.agent_id IN (SELECT id FROM admins WHERE team_id = :team_id)';
        $params[':team_id'] = $teamId;
        break;

    case 'Agent':
        $where .= ' AND u.agent_id = :agent_id';
        $params[':agent_id'] = $actor['id'];
        break;

    default:
        ciq_json(['counts' => new stdClass(), 'total' => 0]);
}

$sql = "SELECT m.user_id AS uid, COUNT(*) AS n
          FROM messages m
          JOIN users    u ON u.id = m.user_id
         WHERE $where
         GROUP BY m.user_id";

$stmt = $pdo->prepare($sql);
$stmt->execute($params);

$counts = [];
$total  = 0;
foreach ($stmt->fetchAll() as $row) {
    $n = (int)$row['n'];
    $counts[(string)$row['uid']] = $n;
    $total += $n;
}

// JSON-encode an empty map as {} (object), not [] (array).
ciq_json([
    'counts' => empty($counts) ? new stdClass() : $counts,
    'total'  => $total,
]);
