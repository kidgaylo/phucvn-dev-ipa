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
$jti = strtolower(trim((string)($_GET['jti'] ?? '')));
$sig = strtolower(trim((string)($_GET['sig'] ?? '')));

if (!preg_match('/^[0-9a-f]{32}$/', $idHex) || $exp <= 0 || !preg_match('/^[0-9a-f]{16}$/', $jti) || !preg_match('/^[0-9a-f]{64}$/', $sig) || ($kh !== '' && !preg_match('/^[0-9a-f]{16}$/', $kh))) {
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
if (!CoreEngine::verifyPresetDownloadSig($idHex, $sha, $exp, $sig, $kh, $jti)) {
    http_response_code(403);
    header('Content-Type: application/json; charset=utf-8');
    echo json_encode([
        'error' => 'Liên kết tải file đã hết hạn. Vui lòng bấm Áp dụng lại trong App!',
        'code' => 'FILE_DOWNLOAD_BLOCKED',
    ], JSON_UNESCAPED_UNICODE | JSON_UNESCAPED_SLASHES);
    exit;
}

$matchedRawKey = '';
$matchedKeyMask = $kh !== '' ? ('kh:' . $kh) : ('ip:' . ($_SERVER['REMOTE_ADDR'] ?? ''));
if ($kh !== '') {
    $keysList = getKeys();
    $keyAllowed = false;
    foreach ($keysList as $kRec) {
        $kHash = substr(hash('sha256', strtoupper(trim((string)($kRec['key'] ?? '')))), 0, 16);
        if (hash_equals($kHash, $kh)) {
            $kStatus = strtolower((string)($kRec['status'] ?? 'active'));
            if (!in_array($kStatus, ['banned', 'disabled', 'revoked'], true) && isKeyDownloadApproved($kRec)) {
                $keyAllowed = true;
                $matchedRawKey = (string)($kRec['key'] ?? '');
                $lenK = strlen($matchedRawKey);
                $matchedKeyMask = $lenK > 8 ? (substr($matchedRawKey, 0, 4) . '****' . substr($matchedRawKey, -4)) : '****';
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

$max10m = max(0, intval($settings['dl_max_unique_10m'] ?? 12));
$max24h = max(0, intval($settings['dl_max_unique_24h'] ?? 35));
$quotaBucket = $kh !== '' ? ('k:' . $kh) : ('ip:' . ($_SERVER['REMOTE_ADDR'] ?? 'unknown'));
$quotaRes = checkAndRecordPresetDownloadQuota($quotaBucket, $idHex, $max10m, $max24h);
if (empty($quotaRes['allowed'])) {
    $clientIp = (string)($_SERVER['REMOTE_ADDR'] ?? '');
    addLog(
        'LEECH_BLOCKED',
        $matchedKeyMask,
        "Blocked bulk download window={$quotaRes['reason']} 10m={$quotaRes['count_10m']} 24h={$quotaRes['count_24h']} id={$idHex}",
        $clientIp,
        $kh
    );
    if (!empty($settings['auto_ban_on_leech']) && $matchedRawKey !== '') {
        banKeysLinkedToCrack($matchedRawKey, '', "Auto-Ban Leech: tải hàng loạt {$quotaRes['count_10m']} file/10p ({$quotaRes['count_24h']}/24h)");
    }
    http_response_code(403);
    header('Content-Type: application/json; charset=utf-8');
    echo json_encode([
        'error' => 'Bạn đã tải quá nhiều file khác nhau liên tiếp. Hệ thống tạm giới hạn tải để bảo vệ dữ liệu!',
        'code' => 'FILE_DOWNLOAD_BLOCKED',
    ], JSON_UNESCAPED_UNICODE | JSON_UNESCAPED_SLASHES);
    exit;
}

if (!consumeOneTimePresetToken($jti, $exp)) {
    http_response_code(403);
    header('Content-Type: application/json; charset=utf-8');
    echo json_encode([
        'error' => 'Liên kết tải file chỉ dùng 1 lần và đã được sử dụng. Vui lòng bấm Áp dụng lại trong App!',
        'code' => 'FILE_DOWNLOAD_BLOCKED',
    ], JSON_UNESCAPED_UNICODE | JSON_UNESCAPED_SLASHES);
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
