<?php
declare(strict_types=1);

/**
 * GET /api/client/messages
 *
 * Returns the chat thread between this client and their assigned agent.
 *
 * Query params (all optional):
 *   limit   int  default 100, max 500
 *   before  str  ISO timestamp; return only messages strictly older than this
 *                (used for "load more" infinite scroll)
 *
 * Ordering is `(created_at ASC, id ASC)` so the UI can append to the bottom
 * without re-sorting. When `before` is set the slice is `created_at < before`,
 * still returned in ASC order (caller prepends the page).
 *
 * 200: {
 *   messages:    [{ id, sender, body, created_at, read_at }, ...],
 *   unread_count: <int>          // agent messages this client hasn't read yet
 *   agent: { id, name } | null   // the assigned agent (null if unassigned)
 *   has_more:    <bool>
 * }
 */

use CIQ\Db;
use CIQ\Middleware\AuthGuard;

$user = AuthGuard::requireClient();
$pdo  = Db::pdo();

$limit = isset($_GET['limit']) ? (int)$_GET['limit'] : 100;
if ($limit < 1)   { ciq_error('bad_request', 'limit must be >= 1', 400); }
if ($limit > 500) { $limit = 500; }

$before = trim((string)($_GET['before'] ?? ''));

$where  = ['user_id = :uid'];
$params = [':uid' => $user['id']];
if ($before !== '') {
    $where[] = 'created_at < :before';
    $params[':before'] = $before;
}
$whereSql = implode(' AND ', $where);

$listStmt = $pdo->prepare(
    "SELECT id, sender, body, created_at, read_at
       FROM messages
      WHERE $whereSql
      ORDER BY created_at ASC, id ASC
      LIMIT :limit"
);
foreach ($params as $k => $v) {
    $listStmt->bindValue($k, $v);
}
$listStmt->bindValue(':limit', $limit, PDO::PARAM_INT);
$listStmt->execute();
$messages = $listStmt->fetchAll();

// has_more: peek for an older row beyond this page (only meaningful when
// the page is full).
$hasMore = false;
if (count($messages) === $limit && !empty($messages)) {
    $oldest = $messages[0]['created_at'];
    $peek = $pdo->prepare(
        'SELECT 1 FROM messages WHERE user_id = :uid AND created_at < :ts LIMIT 1'
    );
    $peek->execute([':uid' => $user['id'], ':ts' => $oldest]);
    $hasMore = (bool)$peek->fetchColumn();
}

// unread_count = agent messages NOT yet stamped read by the client
$unread = $pdo->prepare(
    "SELECT COUNT(*) FROM messages
      WHERE user_id = :uid AND sender = 'agent' AND read_at IS NULL"
);
$unread->execute([':uid' => $user['id']]);
$unreadCount = (int)$unread->fetchColumn();

// Surface the assigned agent's display info so the chat header can render
// "Chat with {name}" on first paint (no follow-up call needed).
$agent = null;
if (!empty($user['agent_id'])) {
    $a = $pdo->prepare('SELECT id, name FROM admins WHERE id = :id LIMIT 1');
    $a->execute([':id' => $user['agent_id']]);
    $agent = $a->fetch() ?: null;
}

// Fallback: if the user has no pre-assigned agent but an admin has already
// replied in this thread, surface that admin as the agent so their name
// appears in the chat header and message tags.
if ($agent === null) {
    $fallback = $pdo->prepare(
        "SELECT a.id, a.name
           FROM messages m
           JOIN admins a ON a.id = m.agent_id
          WHERE m.user_id = :uid
            AND m.sender  = 'agent'
            AND m.agent_id IS NOT NULL
          ORDER BY m.created_at DESC, m.id DESC
          LIMIT 1"
    );
    $fallback->execute([':uid' => $user['id']]);
    $agent = $fallback->fetch() ?: null;
}

ciq_json([
    'messages'     => $messages,
    'unread_count' => $unreadCount,
    'agent'        => $agent,
    'has_more'     => $hasMore,
]);
