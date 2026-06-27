<?php
declare(strict_types=1);

/**
 * POST /api/client/cards/{id}/freeze
 *
 * Toggles a card between Active ↔ Frozen. Empty body. Idempotent in the sense
 * that calling it twice returns the card to its starting state.
 *
 * Freeze is the user-reversible "temporary lock": the customer flips it on
 * before handing the card to a babysitter, then flips it back. Block (see
 * cards_block.php) is the heavier "lost / stolen" lock — once a card is
 * Blocked, freezing is meaningless and is rejected with 409 so the user
 * unblocks first instead of silently no-op'ing.
 *
 * The card id comes from the URL path; the front controller stores it in
 * $_GET['card_id'] before requiring this file. Ownership is enforced by the
 * `WHERE user_id = :uid` clause — sending another user's card id returns 404,
 * not 403, so the endpoint doesn't leak whether arbitrary card ids exist.
 *
 * 200: { ok: true, status: 'Frozen' | 'Active' }
 * 401: missing / invalid / expired token
 * 403: account suspended / blocked
 * 404: no such card for this user
 * 409: card is Blocked — unblock first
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

    // Compute next state. Anything other than Active/Frozen (i.e. Blocked) is
    // a legal-but-rejected source state — we surface 409 instead of silently
    // no-op'ing so the UI can show a useful message.
    $next = null;
    if ($current === 'Active')  $next = 'Frozen';
    if ($current === 'Frozen')  $next = 'Active';
    if ($next === null) {
        $pdo->rollBack();
        ciq_error('conflict', 'card is blocked; unblock it before freezing', 409);
    }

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
