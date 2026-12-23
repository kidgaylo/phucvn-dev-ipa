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
$kh = strtolower(trim((string)($_GET['kh'] ?? '')));
$sig = strtolower(trim((string)($_GET['sig'] ?? '')));

if (!preg_match('/^[0-9a-f]{32}$/', $idHex) || $exp <= 0 || !preg_match('/^[0-9a-f]{64}$/', $sig) || ($kh !== '' && !preg_match('/^[0-9a-f]{16}$/', $kh))) {
    http_response_code(400);
    header('Content-Type: application/json; charset=utf-8');
    echo json_encode(['error' => 'Invalid download parameters']);
    exit;
}

$settings = getSettings();
if (isFileDownloadGloballyBlocked($settings)) {
    http_response_code(403);
    header('Content-Type: application/json; charset=utf-8');
    echo json_encode([
        'error' => getBlockDownloadMessage($settings),
        'code' => 'FILE_DOWNLOAD_BLOCKED',
    ], JSON_UNESCAPED_UNICODE | JSON_UNESCAPED_SLASHES);
    exit;
}

$customList = $settings['custom_presets'] ?? [];
$record = (isset($customList[$idHex]) && is_array($customList[$idHex])) ? $customList[$idHex] : null;
if ($record === null) {
    http_response_code(404);
    header('Content-Type: application/json; charset=utf-8');
    echo json_encode(['error' => 'Preset not found']);
    exit;
}

if (!empty($record['download_blocked'])) {
    http_response_code(403);
    header('Content-Type: application/json; charset=utf-8');
    echo json_encode([
        'error' => 'File này hiện đang bị Admin chặn tải xuống trên ServerKey.',
        'code' => 'PRESET_DOWNLOAD_BLOCKED',
    ], JSON_UNESCAPED_UNICODE | JSON_UNESCAPED_SLASHES);
    exit;
}

$sha = strtolower(trim((string)($record['sha256'] ?? '')));
if (!CoreEngine::verifyPresetDownloadSig($idHex, $sha, $exp, $sig, $kh)) {
    http_response_code(403);
    header('Content-Type: application/json; charset=utf-8');
    echo json_encode(['error' => 'Invalid or expired signature']);
    exit;
}

if ($kh !== '') {
    $keysList = getKeys();
    $keyAllowed = false;
    foreach ($keysList as $kRec) {
        $kHash = substr(hash('sha256', strtoupper(trim((string)($kRec['key'] ?? '')))), 0, 16);
        if (hash_equals($kHash, $kh)) {
            $kStatus = strtolower((string)($kRec['status'] ?? 'active'));
            if (!in_array($kStatus, ['banned', 'disabled', 'revoked'], true) && isKeyDownloadApproved($kRec)) {
                $keyAllowed = true;
            }
            break;
        }
    }
    if (!$keyAllowed) {
        http_response_code(403);
        header('Content-Type: application/json; charset=utf-8');
        echo json_encode(['error' => 'Key pending admin approval or revoked']);
        exit;
    }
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
