<?php
declare(strict_types=1);

/**
 * GET /api/admin/messages?user_id={id}
 *
 * Returns the chat thread for a specific client account, scoped by silo.
 *
 * Query params:
 *   user_id  string  required — the client whose thread to load
 *   limit    int     default 100, max 500
 *   before   str     ISO ts; messages strictly older than this (load-more)
 *
 * 200: {
 *   user: { id, name, email },
 *   messages: [{ id, sender, body, created_at, read_at }, ...],
 *   unread_count: <int>     // client messages not yet read by the agent
 *   has_more: <bool>
 * }
 */

use CIQ\Db;
use CIQ\Lib\UserAcl;
use CIQ\Middleware\AuthGuard;

$actor  = AuthGuard::requireAdmin();
$userId = trim((string)($_GET['user_id'] ?? ''));
if ($userId === '') {
    ciq_error('bad_request', 'user_id query param is required', 400);
}

$user = UserAcl::fetchVisibleUser($actor, $userId);
if (!$user) {
    ciq_error('not_found', 'user not found', 404);
}

$limit  = isset($_GET['limit']) ? (int)$_GET['limit'] : 100;
if ($limit < 1)   { ciq_error('bad_request', 'limit must be >= 1', 400); }
if ($limit > 500) { $limit = 500; }
$before = trim((string)($_GET['before'] ?? ''));

$pdo    = Db::pdo();
$where  = ['user_id = :uid'];
$params = [':uid' => $userId];
if ($before !== '') {
    $where[] = 'created_at < :before';
    $params[':before'] = $before;
}
$whereSql = implode(' AND ', $where);

$list = $pdo->prepare(
    "SELECT id, sender, body, created_at, read_at, agent_id
       FROM messages
      WHERE $whereSql
      ORDER BY created_at ASC, id ASC
      LIMIT :limit"
);
foreach ($params as $k => $v) { $list->bindValue($k, $v); }
$list->bindValue(':limit', $limit, PDO::PARAM_INT);
$list->execute();
$messages = $list->fetchAll();

$hasMore = false;
if (count($messages) === $limit && !empty($messages)) {
    $oldest = $messages[0]['created_at'];
    $peek = $pdo->prepare('SELECT 1 FROM messages WHERE user_id = :uid AND created_at < :ts LIMIT 1');
    $peek->execute([':uid' => $userId, ':ts' => $oldest]);
    $hasMore = (bool)$peek->fetchColumn();
}

$unread = $pdo->prepare(
    "SELECT COUNT(*) FROM messages
      WHERE user_id = :uid AND sender = 'client' AND read_at IS NULL"
);
$unread->execute([':uid' => $userId]);
$unreadCount = (int)$unread->fetchColumn();

ciq_json([
    'user' => [
        'id'    => $user['id'],
        'name'  => $user['name'],
        'email' => $user['email'],
    ],
    'messages'     => $messages,
    'unread_count' => $unreadCount,
    'has_more'     => $hasMore,
]);
