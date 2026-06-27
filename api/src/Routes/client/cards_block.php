<?php
declare(strict_types=1);

/**
 * POST /api/client/cards/{id}/block
 *
 * Toggles a card between { Active | Frozen } ↔ Blocked. Empty body.
 *
 * Block is the heavier "lost / stolen / compromised" state. Unlike freeze it
 * can be reached from either Active OR Frozen — i.e. blocking implicitly
 * supersedes a freeze. Calling /block on an already-blocked card unblocks it
 * back to Active (NOT back to whatever it was before, by design: an unblock
 * is an explicit "I'm reactivating this card" gesture, so starting Active is
 * the safest default).
 *
 * The card id comes from the URL path; the front controller stores it in
 * $_GET['card_id'] before requiring this file. Ownership is enforced by the
 * `WHERE user_id = :uid` clause.
 *
 * 200: { ok: true, status: 'Blocked' | 'Active' }
 * 401: missing / invalid / expired token
 * 403: account suspended / blocked
 * 404: no such card for this user
 */

use CIQ\Db;
use CIQ\Middleware\AuthGuard;

$user   = AuthGuard::requireClient();
$cardId = (string)($_GET['card_id'] ?? '');
if ($cardId === '') {
    ciq_error('bad_request', 'card id is required', 400);
}

$pdo = Db::pdo();
$pdo->beginTransaction();
try {
    $sel = $pdo->prepare(
        'SELECT status FROM cards WHERE id = :id AND user_id = :uid'
    );
    $sel->execute([':id' => $cardId, ':uid' => $user['id']]);
    $current = $sel->fetchColumn();
    if ($current === false) {
        $pdo->rollBack();
        ciq_error('not_found', 'card not found', 404);
    }

    // Block is reachable from any non-Blocked state; unblock always lands on
    // Active (see header). No 409 paths here — every starting state has a
    // defined transition.
    $next = ($current === 'Blocked') ? 'Active' : 'Blocked';

    $upd = $pdo->prepare(
        'UPDATE cards SET status = :next WHERE id = :id AND user_id = :uid'
    );
    $upd->execute([':next' => $next, ':id' => $cardId, ':uid' => $user['id']]);
    $pdo->commit();

    ciq_json(['ok' => true, 'status' => $next]);
} catch (\Throwable $e) {
    if ($pdo->inTransaction()) $pdo->rollBack();
    throw $e;
}
