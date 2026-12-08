<?php
/**
 * Signed Preset (.3105) Binary Download Endpoint for PHUCVN App Sync.
 */

require_once __DIR__ . '/config.php';
require_once __DIR__ . '/lib/CoreEngine.php';

header('Cache-Control: no-store, no-cache, must-revalidate, max-age=0');
header('X-Content-Type-Options: nosniff');

if ($_SERVER['REQUEST_METHOD'] !== 'GET') {
    http_response_code(405);
    header('Content-Type: application/json; charset=utf-8');
    echo json_encode(['error' => 'Method not allowed']);
    exit;
}

$idHex = strtolower(trim((string)($_GET['id'] ?? '')));
$exp = intval($_GET['exp'] ?? 0);
$sig = strtolower(trim((string)($_GET['sig'] ?? '')));

if (!preg_match('/^[0-9a-f]{32}$/', $idHex) || $exp <= 0 || !preg_match('/^[0-9a-f]{64}$/', $sig)) {
    http_response_code(400);
    header('Content-Type: application/json; charset=utf-8');
    echo json_encode(['error' => 'Invalid download parameters']);
    exit;
}

$settings = getSettings();
$customList = $settings['custom_presets'] ?? [];
$record = (isset($customList[$idHex]) && is_array($customList[$idHex])) ? $customList[$idHex] : null;
if ($record === null) {
    http_response_code(404);
    header('Content-Type: application/json; charset=utf-8');
    echo json_encode(['error' => 'Preset not found']);
    exit;
}

$sha = strtolower(trim((string)($record['sha256'] ?? '')));
if (!CoreEngine::verifyPresetDownloadSig($idHex, $sha, $exp, $sig)) {
    http_response_code(403);
    header('Content-Type: application/json; charset=utf-8');
    echo json_encode(['error' => 'Invalid or expired signature']);
    exit;
}

$storedName = basename((string)($record['stored_name'] ?? ''));
$baseDir = realpath(CUSTOM_PRESETS_DIR);
$filePath = ($baseDir !== false && $storedName !== '') ? realpath($baseDir . DIRECTORY_SEPARATOR . $storedName) : false;
if ($filePath === false || $baseDir === false || strpos($filePath, $baseDir . DIRECTORY_SEPARATOR) !== 0 || !is_file($filePath)) {
    http_response_code(404);
    header('Content-Type: application/json; charset=utf-8');
    echo json_encode(['error' => 'Preset binary missing']);
    exit;
}

$actualSha = strtolower((string)@hash_file('sha256', $filePath));
if ($actualSha === '' || !hash_equals($sha, $actualSha)) {
    http_response_code(500);
    header('Content-Type: application/json; charset=utf-8');
    echo json_encode(['error' => 'Preset integrity verification failed']);
    exit;
}

while (ob_get_level() > 0) {
    @ob_end_clean();
}

$safeOutName = preg_replace('/[^A-Za-z0-9._() \-]/', '_', (string)($record['file_name'] ?? 'preset.3105'));
header('Content-Type: application/octet-stream');
header('Content-Length: ' . filesize($filePath));
header('Content-Disposition: attachment; filename="' . $safeOutName . '"');
readfile($filePath);
exit;
