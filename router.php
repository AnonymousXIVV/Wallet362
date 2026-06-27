<?php
/**
 * PHP built-in server router.
 * Routes /api/* to the PHP front controller, serves static files directly,
 * and falls back to index.html for React SPA client-side routing.
 */

$uri = parse_url($_SERVER['REQUEST_URI'], PHP_URL_PATH) ?: '/';

// Route API requests to the PHP front controller
if (str_starts_with($uri, '/api/') || $uri === '/api') {
    require __DIR__ . '/api/public/index.php';
    return true;
}

// Serve real files (static assets, index.html, favicon, etc.)
$file = __DIR__ . $uri;
if ($uri !== '/' && is_file($file)) {
    return false; // Let PHP built-in server handle it
}

// SPA fallback: serve index.html for all other routes
require __DIR__ . '/index.html';
