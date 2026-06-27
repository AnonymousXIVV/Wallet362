<?php
declare(strict_types=1);

/**
 * GET /api/admin/leads/search?q=<term>&limit=<n>
 *
 * Lightweight autocomplete endpoint for the Balances section lead-picker.
 * Returns only the fields needed to populate a dropdown: id, name, email, phone.
 *
 * Searches: first/last name, full name, email, phone, lead ID (case-insensitive).
 * Respects the caller's silo (SA sees all, OM sees office, TL sees team, Agent sees own).
 *
 * Query params:
 *   q      str  required – search term (min 2 chars enforced client-side, not here)
 *   limit  int  default 50, max 100
 *
 * 200: { leads: [ { id, name, email, phone } ], total: <int> }
 * 400: missing q param
 */

use CIQ\Db;
use CIQ\Lib\LeadSilo;
use CIQ\Middleware\AuthGuard;

$actor = AuthGuard::requireAdmin();
$pdo   = Db::pdo();

$q     = trim((string)($_GET['q'] ?? ''));
$limit = isset($_GET['limit']) ? min((int)$_GET['limit'], 100) : 50;
if ($limit < 1) $limit = 50;

if ($q === '') {
    ciq_json(['leads' => [], 'total' => 0]);
}

$silo   = LeadSilo::whereForList($actor);
$where  = [$silo['sql'], 'l.deleted_at IS NULL'];
$params = $silo['params'];

$where[]      = '(l.first_name LIKE :q COLLATE NOCASE
               OR l.last_name  LIKE :q COLLATE NOCASE
               OR l.email      LIKE :q COLLATE NOCASE
               OR l.phone      LIKE :q COLLATE NOCASE
               OR l.id         LIKE :q COLLATE NOCASE
               OR (l.first_name || \' \' || l.last_name) LIKE :q COLLATE NOCASE)';
$params[':q'] = '%' . $q . '%';

$whereSql = 'WHERE ' . implode(' AND ', $where);

$countStmt = $pdo->prepare("SELECT COUNT(*) FROM users l $whereSql");
$countStmt->execute($params);
$total = (int)$countStmt->fetchColumn();

$stmt = $pdo->prepare("
    SELECT l.id,
           COALESCE(l.name, l.first_name || ' ' || l.last_name, l.first_name, l.email) AS name,
           l.email,
           l.phone
      FROM users l
      $whereSql
     ORDER BY l.created_at DESC, l.id DESC
     LIMIT :limit
");
foreach ($params as $k => $v) $stmt->bindValue($k, $v);
$stmt->bindValue(':limit', $limit, PDO::PARAM_INT);
$stmt->execute();

$leads = array_map(fn(array $r) => [
    'id'    => $r['id'],
    'name'  => $r['name'] ?? '',
    'email' => $r['email'] ?? '',
    'phone' => $r['phone'] ?? '',
], $stmt->fetchAll());

ciq_json(['leads' => $leads, 'total' => $total]);
