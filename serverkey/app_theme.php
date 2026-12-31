<?php
/**
 * Public App Default Background Theme Endpoint for iOS Client Sync & Admin Preview.
 */

require_once __DIR__ . '/config.php';

header('X-Content-Type-Options: nosniff');

if ($_SERVER['REQUEST_METHOD'] !== 'GET') {
    http_response_code(405);
    header('Content-Type: application/json; charset=utf-8');
    echo json_encode(['error' => 'Method not allowed']);
    exit;
}

$action = strtolower(trim((string)($_GET['action'] ?? 'image')));
$settings = getSettings();
$bgInfo = resolveAppDefaultBgInfo($settings);

if ($action === 'meta') {
    header('Content-Type: application/json; charset=utf-8');
    header('Cache-Control: no-store, no-cache, must-revalidate, max-age=0');
    echo json_encode([
        'ok' => true,
        'has_custom_bg' => (bool)$bgInfo['has_custom_bg'],
        'mode' => (string)$bgInfo['mode'],
        'bg_url' => (string)$bgInfo['bg_url'],
        'bg_sha256' => (string)$bgInfo['bg_sha256'],
        'updated_at' => intval($bgInfo['updated_at']),
    ], JSON_UNESCAPED_SLASHES | JSON_UNESCAPED_UNICODE);
    exit;
}

$file = (string)($bgInfo['file'] ?? '');
$fullPath = $file !== '' ? (APP_THEME_DIR . '/' . basename($file)) : '';
if ($bgInfo['mode'] !== 'upload' || $fullPath === '' || !is_file($fullPath) || !is_readable($fullPath)) {
    http_response_code(404);
    header('Content-Type: application/json; charset=utf-8');
    header('Cache-Control: no-store, no-cache, must-revalidate, max-age=0');
    echo json_encode(['error' => 'No custom default background configured']);
    exit;
}

$mime = (string)($bgInfo['mime'] ?? '');
if (!in_array($mime, ['image/jpeg', 'image/png', 'image/webp'], true)) {
    $mime = 'image/jpeg';
}
$sha = (string)($bgInfo['bg_sha256'] ?? '');
$size = @filesize($fullPath);

header('Content-Type: ' . $mime);
if ($size !== false && $size > 0) {
    header('Content-Length: ' . $size);
}
if ($sha !== '') {
    header('ETag: "' . $sha . '"');
}
header('Cache-Control: public, max-age=86400');

readfile($fullPath);
