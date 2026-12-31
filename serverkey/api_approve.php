<?php
/**
 * PHUCVN IPA DEV — External Key Approval JSON API
 * Cho phép Website bán hàng, Telegram/Discord Bot hoặc hệ thống thanh toán tự động
 * kết nối để duyệt Key (ghi nhận đúng Admin hoặc Seller: <username>).
 */
require_once __DIR__ . '/config.php';

if (PHP_SAPI !== 'cli' && !headers_sent()) {
    header('Content-Type: application/json; charset=utf-8');
    header('Access-Control-Allow-Origin: *');
    header('Access-Control-Allow-Headers: Content-Type, Authorization, X-Api-Key');
    header('Access-Control-Allow-Methods: GET, POST, OPTIONS');
    header('Cache-Control: no-store, no-cache, must-revalidate, max-age=0');
    header('X-Content-Type-Options: nosniff');
}

if (($_SERVER['REQUEST_METHOD'] ?? 'GET') === 'OPTIONS') {
    http_response_code(204);
    exit;
}

function apiApproveRespond(int $httpCode, array $payload): void {
    http_response_code($httpCode);
    echo json_encode($payload, JSON_UNESCAPED_UNICODE | JSON_UNESCAPED_SLASHES);
    exit;
}

function apiApproveExtractInput(): array {
    $raw = file_get_contents('php://input');
    $json = [];
    if (is_string($raw) && trim($raw) !== '') {
        $decoded = json_decode($raw, true);
        if (is_array($decoded)) {
            $json = $decoded;
        }
    }
    $query = $_GET ?? [];
    unset($query['api_key']);
    return array_merge($query, $_POST ?? [], $json);
}

function apiApproveExtractToken(array $input): string {
    if (isset($_GET['api_key']) && trim((string)$_GET['api_key']) !== '') {
        apiApproveRespond(400, [
            'ok' => false,
            'code' => 'QUERY_TOKEN_FORBIDDEN',
            'error' => 'Không truyền api_key qua URL query string; vui lòng gửi qua header X-Api-Key / Bearer hoặc POST JSON.'
        ]);
    }

    $headerKey = trim((string)($_SERVER['HTTP_X_API_KEY'] ?? ''));
    if ($headerKey !== '') {
        return $headerKey;
    }

    $authHeader = (string)($_SERVER['HTTP_AUTHORIZATION'] ?? ($_SERVER['REDIRECT_HTTP_AUTHORIZATION'] ?? ''));
    if ($authHeader === '' && function_exists('getallheaders')) {
        $headers = getallheaders();
        if (is_array($headers)) {
            foreach ($headers as $k => $v) {
                if (strcasecmp((string)$k, 'Authorization') === 0) {
                    $authHeader = (string)$v;
                    break;
                }
                if (strcasecmp((string)$k, 'X-Api-Key') === 0 && trim((string)$v) !== '') {
                    return trim((string)$v);
                }
            }
        }
    }
    if (preg_match('/^\s*Bearer\s+(.+)$/i', $authHeader, $m)) {
        return trim((string)$m[1]);
    }

    return trim((string)($input['api_key'] ?? ''));
}

function apiApproveCheckRateBucket(string $bucket, int $maxCount, int $windowSec, int $blockSec, bool $incrementOnCheck = true): bool {
    $now = time();
    return withLockedJson(RATE_LIMITS_FILE, [], function (&$limits, &$dirty) use ($bucket, $maxCount, $windowSec, $blockSec, $incrementOnCheck, $now) {
        if (!is_array($limits)) {
            $limits = [];
        }
        $rec = is_array($limits[$bucket] ?? null) ? $limits[$bucket] : ['window_start' => $now, 'count' => 0, 'blocked_until' => 0];
        if (intval($rec['blocked_until'] ?? 0) > $now) {
            return false;
        }
        if ($now - intval($rec['window_start'] ?? 0) > $windowSec) {
            $rec = ['window_start' => $now, 'count' => 0, 'blocked_until' => 0];
        }
        if ($incrementOnCheck) {
            $rec['count'] = intval($rec['count'] ?? 0) + 1;
            if ($rec['count'] > $maxCount) {
                $rec['blocked_until'] = $now + $blockSec;
                $limits[$bucket] = $rec;
                $dirty = true;
                return false;
            }
            $limits[$bucket] = $rec;
            $dirty = true;
        }
        return true;
    });
}

function apiApproveIsBucketBlocked(string $bucket): bool {
    $limits = readJsonFile(RATE_LIMITS_FILE, []);
    $rec = is_array($limits[$bucket] ?? null) ? $limits[$bucket] : null;
    return $rec ? (intval($rec['blocked_until'] ?? 0) > time()) : false;
}

function apiApproveAuthenticate(string $token, array $settings): ?array {
    if ($token === '' || strlen($token) < 16) {
        return null;
    }

    $masterTokens = [];
    $envKey = trim((string)envValue('APPROVE_API_KEY', ''));
    if ($envKey !== '') {
        $masterTokens[] = $envKey;
    }
    $settingsKey = trim((string)($settings['approve_api_key'] ?? ''));
    if ($settingsKey !== '') {
        $masterTokens[] = $settingsKey;
    }
    foreach ($masterTokens as $mk) {
        if (hash_equals($mk, $token)) {
            $adminName = trim((string)($settings['admin_user'] ?? 'admin')) ?: 'admin';
            return [
                'role' => 'admin',
                'actor' => $adminName,
                'actor_tag' => $adminName,
                'is_master' => true,
            ];
        }
    }

    foreach (getUsers() as $u) {
        $storedKey = trim((string)($u['api_key'] ?? ''));
        if ($storedKey === '' || !hash_equals($storedKey, $token)) {
            continue;
        }
        $role = strtolower(trim((string)($u['role'] ?? 'member')));
        if (!in_array($role, ['seller', 'admin'], true)) {
            apiApproveRespond(403, ['ok' => false, 'code' => 'NO_PERMISSION', 'message' => 'Tài khoản này không có quyền duyệt Key.']);
        }
        if (empty($u['is_active'])) {
            apiApproveRespond(403, ['ok' => false, 'code' => 'ACCOUNT_LOCKED', 'message' => 'Tài khoản đã bị Admin khóa.']);
        }
        if (!empty($u['expiry_date']) && $u['expiry_date'] !== 'permanent') {
            if (new DateTime() > new DateTime((string)$u['expiry_date'])) {
                apiApproveRespond(403, ['ok' => false, 'code' => 'ACCOUNT_EXPIRED', 'message' => 'Tài khoản đã hết hạn sử dụng.']);
            }
        }
        $boundHwid = trim((string)($u['hwid'] ?? ''));
        if (($boundHwid !== '' && findActiveBannedDevice($boundHwid) !== null) || !empty($u['is_hwid_blocked'])) {
            apiApproveRespond(403, ['ok' => false, 'code' => 'ACCOUNT_BANNED', 'message' => 'Thiết bị của tài khoản này đang bị chặn/ban.']);
        }
        $uname = trim((string)($u['username'] ?? 'seller'));
        return [
            'role' => $role,
            'actor' => $uname,
            'actor_tag' => ($role === 'seller' ? ('seller:' . $uname) : $uname),
            'is_master' => false,
        ];
    }

    return null;
}

$clientIp = (string)($_SERVER['REMOTE_ADDR'] ?? 'unknown');
$authFailBucket = 'api_approve_auth_fail:' . sha1($clientIp);
if (apiApproveIsBucketBlocked($authFailBucket)) {
    apiApproveRespond(429, ['ok' => false, 'code' => 'RATE_LIMITED', 'message' => 'Quá nhiều yêu cầu xác thực sai. Vui lòng thử lại sau 10 phút.']);
}

$settings = getSettings();
$input = apiApproveExtractInput();
$token = apiApproveExtractToken($input);

$caller = apiApproveAuthenticate($token, $settings);
if ($caller === null) {
    apiApproveCheckRateBucket($authFailBucket, 15, 300, 600, true);
    apiApproveRespond(401, [
        'ok' => false,
        'code' => 'UNAUTHORIZED',
        'message' => 'Thiếu hoặc sai API Key (truyền qua Header Authorization: Bearer <token> hoặc X-Api-Key).',
    ]);
}

$action = strtolower(trim((string)($input['action'] ?? ((($_SERVER['REQUEST_METHOD'] ?? 'GET') === 'GET') ? 'ping' : 'approve'))));
$actor = (string)$caller['actor'];
$actorTag = (string)$caller['actor_tag'];
$isAdmin = ($caller['role'] === 'admin');
$missBucket = 'api_approve_miss:' . strtolower($actorTag);

if ($action === 'ping' || $action === 'whoami') {
    $approvedCnt = 0;
    $tagLower = strtolower($actorTag);
    foreach (getKeys() as $k) {
        if (isKeyDownloadApproved($k) && strtolower(trim((string)($k['download_approved_by'] ?? ''))) === $tagLower) {
            $approvedCnt++;
        }
    }
    apiApproveRespond(200, [
        'ok' => true,
        'code' => 'OK',
        'message' => 'Kết nối API Duyệt Key thành công.',
        'actor' => $actor,
        'role' => $caller['role'],
        'actor_tag' => $actorTag,
        'approved_count' => $approvedCnt,
        'server_time' => date('Y-m-d H:i:s'),
    ]);
}

if ($action === 'my_approved') {
    $q = strtolower(trim((string)($input['q'] ?? '')));
    $limit = max(1, min(200, intval($input['limit'] ?? 50)));
    $filterApprover = $isAdmin ? strtolower(trim((string)($input['approver'] ?? ''))) : strtolower($actorTag);

    $items = [];
    foreach (array_reverse(getKeys()) as $k) {
        if (!isKeyDownloadApproved($k)) {
            continue;
        }
        $by = strtolower(trim((string)($k['download_approved_by'] ?? '')));
        if ($filterApprover !== '' && $by !== $filterApprover) {
            continue;
        }
        $keyCode = (string)($k['key'] ?? '');
        $durLabel = formatDurationLabel($k['duration'] ?? ($k['days'] ?? 30));
        $approvedAt = (string)($k['download_approved_at'] ?? '');
        $status = strtolower((string)($k['status'] ?? 'active'));
        if ($q !== '') {
            $hay = strtolower($keyCode . ' ' . $durLabel . ' ' . $by . ' ' . $status . ' ' . $approvedAt);
            if (!str_contains($hay, $q)) {
                continue;
            }
        }
        $items[] = [
            'key' => $keyCode,
            'duration' => (string)($k['duration'] ?? '30d'),
            'duration_label' => $durLabel,
            'role' => strtolower((string)($k['role'] ?? 'vip')),
            'status' => $status,
            'download_approved_at' => $approvedAt,
            'download_approved_by' => (string)($k['download_approved_by'] ?? ''),
        ];
        if (count($items) >= $limit) {
            break;
        }
    }

    apiApproveRespond(200, [
        'ok' => true,
        'code' => 'OK',
        'count' => count($items),
        'items' => $items,
    ]);
}

if ($action === 'live_logs') {
    if (!$isAdmin) {
        apiApproveRespond(403, ['ok' => false, 'code' => 'ADMIN_ONLY', 'error' => 'Chỉ API Key Admin mới được xem nhật ký bảo mật trực tiếp.']);
    }
    $limit = max(1, min(300, intval($input['limit'] ?? 200)));
    $allLogs = readJsonFile(LOGS_FILE, []);
    if (count($allLogs) > 1) {
        $firstTs = intval($allLogs[0]['ts'] ?? strtotime((string)($allLogs[0]['time'] ?? '')));
        $lastRow = $allLogs[count($allLogs) - 1];
        $lastTs = intval($lastRow['ts'] ?? strtotime((string)($lastRow['time'] ?? '')));
        if ($firstTs > 0 && $lastTs > 0 && $firstTs < $lastTs) {
            $allLogs = array_reverse($allLogs);
        }
    }
    $everestAndAlerts = [];
    foreach ($allLogs as $row) {
        $tp = strtoupper((string)($row['type'] ?? ($row['action'] ?? '')));
        if ($tp === 'PROD_AUTH_OK' || $tp === 'PROD_HEARTBEAT_OK') {
            continue;
        }
        $everestAndAlerts[] = $row;
        if (count($everestAndAlerts) >= 100) {
            break;
        }
    }
    $allBans = getBannedDevices();
    $activeBans = 0;
    foreach ($allBans as $bd) {
        if (!empty($bd['active'])) {
            $activeBans++;
        }
    }
    apiApproveRespond(200, [
        'ok' => true,
        'code' => 'OK',
        'server_time' => date('Y-m-d H:i:s'),
        'total_logs' => count($allLogs),
        'active_bans' => $activeBans,
        'logs' => array_slice($allLogs, 0, $limit),
        'everest_logs' => $everestAndAlerts,
    ]);
}

if ($action === 'ban_device' || $action === 'unban_device') {
    if (($_SERVER['REQUEST_METHOD'] ?? 'GET') !== 'POST') {
        apiApproveRespond(405, ['ok' => false, 'code' => 'METHOD_NOT_ALLOWED', 'error' => 'Chỉ chấp nhận POST cho thao tác ban/gỡ ban thiết bị.']);
    }
    if (!$isAdmin) {
        apiApproveRespond(403, ['ok' => false, 'code' => 'ADMIN_ONLY', 'error' => 'Chỉ API Key Admin mới có quyền ban/gỡ ban thiết bị.']);
    }
    $targetHwid = trim((string)($input['hwid'] ?? ''));
    if ($targetHwid === '') {
        apiApproveRespond(400, ['ok' => false, 'code' => 'MISSING_HWID', 'error' => 'Thiếu tham số hwid cần xử lý.']);
    }
    if ($action === 'ban_device') {
        if (!preg_match('/^[0-9a-f]{32,64}$/i', $targetHwid)) {
            apiApproveRespond(400, ['ok' => false, 'code' => 'INVALID_HWID', 'error' => 'HWID không đúng định dạng hex (32-64 ký tự).']);
        }
        $reason = substr(trim((string)($input['reason'] ?? 'Manual Ban via Admin Live Monitor')), 0, 200);
        banDeviceHwid($targetHwid, $reason, $actorTag, '');
        addLog('DEVICE_MANUAL_BANNED', $actorTag, "Ban HWID từ API Admin: {$targetHwid} ({$reason})", $clientIp, $targetHwid);
        apiApproveRespond(200, ['ok' => true, 'code' => 'BANNED', 'message' => 'Đã ban thiết bị thành công.', 'hwid' => strtolower($targetHwid)]);
    } else {
        $res = unbanDeviceHwidByQuery($targetHwid);
        if (empty($res['ok'])) {
            apiApproveRespond(404, ['ok' => false, 'code' => 'NOT_FOUND', 'error' => 'Không tìm thấy thiết bị đang bị ban phù hợp.']);
        }
        addLog('DEVICE_UNBANNED', $actorTag, "Gỡ ban HWID từ API Admin: {$targetHwid}", $clientIp, $targetHwid);
        apiApproveRespond(200, ['ok' => true, 'code' => 'UNBANNED', 'message' => 'Đã gỡ ban thiết bị thành công.', 'removed' => intval($res['count'] ?? 1)]);
    }
}

if ($action === 'ban_seller_keys') {
    if (!$isAdmin) {
        apiApproveRespond(403, ['ok' => false, 'code' => 'ADMIN_ONLY', 'message' => 'Chỉ Admin Master API Key mới được Ban All Key của Seller.']);
    }
    $targetSeller = strtolower(trim((string)($input['username'] ?? '')));
    if ($targetSeller === '') {
        apiApproveRespond(400, ['ok' => false, 'code' => 'MISSING_USERNAME', 'message' => 'Thiếu username của Seller cần ban key.']);
    }
    $sellerTagTarget = 'seller:' . $targetSeller;
    $nowStr = date('Y-m-d H:i:s');
    $stats = withLockedJson(KEYS_FILE, [], function (&$keys, &$dirty) use ($sellerTagTarget, $actor, $nowStr) {
        $matched = 0;
        $changed = 0;
        foreach ($keys as &$k) {
            if (strtolower(trim((string)($k['download_approved_by'] ?? ''))) !== $sellerTagTarget) {
                continue;
            }
            $matched++;
            $st = strtolower((string)($k['status'] ?? 'active'));
            if (!in_array($st, ['banned', 'disabled', 'revoked'], true)) {
                $k['status'] = 'revoked';
                $k['banned_by_seller_purge'] = $actor;
                $k['banned_at'] = $nowStr;
                $changed++;
                $dirty = true;
            }
        }
        unset($k);
        return ['matched' => $matched, 'changed' => $changed];
    });
    addLog('API_BAN_SELLER_KEYS', $actor, "API Ban {$stats['changed']}/{$stats['matched']} key của seller {$targetSeller}", $clientIp);
    apiApproveRespond(200, [
        'ok' => true,
        'code' => 'SELLER_KEYS_BANNED',
        'message' => "Đã khóa {$stats['changed']}/{$stats['matched']} key của Seller {$targetSeller}.",
        'matched' => $stats['matched'],
        'changed' => $stats['changed'],
    ]);
}

if (!in_array($action, ['approve', 'status', 'revoke', 'reset_key', 'reset'], true)) {
    apiApproveRespond(400, ['ok' => false, 'code' => 'UNKNOWN_ACTION', 'message' => 'Action không hợp lệ. Hỗ trợ: ping, approve, status, my_approved, reset_key, revoke, ban_seller_keys.']);
}

$keyCode = strtoupper(trim((string)($input['key'] ?? '')));
if ($keyCode === '' || strlen($keyCode) > 128) {
    apiApproveRespond(400, ['ok' => false, 'code' => 'INVALID_KEY', 'message' => 'Thiếu hoặc sai định dạng mã Key.']);
}

if (apiApproveIsBucketBlocked($missBucket)) {
    apiApproveRespond(429, ['ok' => false, 'code' => 'RATE_LIMITED', 'message' => 'Nhập sai quá nhiều mã Key. Vui lòng thử lại sau 10 phút.']);
}

if ($action === 'status') {
    $foundKey = null;
    foreach (getKeys() as $k) {
        if (strtoupper(trim((string)($k['key'] ?? ''))) === $keyCode) {
            $foundKey = $k;
            break;
        }
    }
    if ($foundKey === null) {
        apiApproveCheckRateBucket($missBucket, 20, 300, 600, true);
        apiApproveRespond(404, ['ok' => false, 'code' => 'KEY_NOT_FOUND', 'message' => "Không tìm thấy mã Key: {$keyCode}"]);
    }
    $approved = isKeyDownloadApproved($foundKey);
    $approvedBy = (string)($foundKey['download_approved_by'] ?? '');
    $payload = [
        'key' => $keyCode,
        'duration' => (string)($foundKey['duration'] ?? '30d'),
        'duration_label' => formatDurationLabel($foundKey['duration'] ?? ($foundKey['days'] ?? 30)),
        'role' => strtolower((string)($foundKey['role'] ?? 'vip')),
        'status' => strtolower((string)($foundKey['status'] ?? 'active')),
        'download_approved' => $approved,
        'download_approved_at' => (string)($foundKey['download_approved_at'] ?? ''),
        'approved_by_me' => ($approved && strtolower(trim($approvedBy)) === strtolower($actorTag)),
    ];
    if ($isAdmin) {
        $payload['download_approved_by'] = $approvedBy;
        $payload['devices_count'] = is_array($foundKey['devices'] ?? null) ? count($foundKey['devices']) : 0;
        $payload['max_devices'] = intval($foundKey['max_devices'] ?? 1);
    }
    apiApproveRespond(200, ['ok' => true, 'code' => 'OK', 'data' => $payload]);
}

if ($action === 'revoke') {
    if (!$isAdmin) {
        apiApproveRespond(403, ['ok' => false, 'code' => 'ADMIN_ONLY', 'message' => 'Chỉ Admin API Key mới được phép hủy duyệt Key.']);
    }
    $revoked = withLockedJson(KEYS_FILE, [], function (&$keys, &$dirty) use ($keyCode) {
        foreach ($keys as &$k) {
            if (strtoupper(trim((string)($k['key'] ?? ''))) !== $keyCode) {
                continue;
            }
            $k['download_approved'] = false;
            $k['download_approved_at'] = null;
            $k['download_approved_by'] = null;
            $dirty = true;
            return ['found' => true];
        }
        unset($k);
        return ['found' => false];
    });
    if (empty($revoked['found'])) {
        apiApproveCheckRateBucket($missBucket, 20, 300, 600, true);
        apiApproveRespond(404, ['ok' => false, 'code' => 'KEY_NOT_FOUND', 'message' => "Không tìm thấy mã Key: {$keyCode}"]);
    }
    addLog('API_REVOKE_KEY', $actor, "API hủy duyệt Key {$keyCode}", $clientIp);
    apiApproveRespond(200, ['ok' => true, 'code' => 'KEY_REVOKED_APPROVAL', 'message' => "Đã khóa quyền tải file của Key {$keyCode}."]);
}

if ($action === 'reset_key' || $action === 'reset') {
    $requestedMode = strtolower(trim((string)($input['mode'] ?? ($isAdmin ? 'full' : 'hwid'))));
    if (!in_array($requestedMode, ['hwid', 'full'], true)) {
        apiApproveRespond(400, ['ok' => false, 'code' => 'INVALID_MODE', 'message' => 'Mode reset không hợp lệ (chỉ hỗ trợ "hwid" hoặc "full").']);
    }
    if (!$isAdmin && $requestedMode === 'full') {
        apiApproveRespond(403, ['ok' => false, 'code' => 'ADMIN_ONLY', 'message' => 'Tài khoản Seller chỉ được reset thiết bị (mode: "hwid"), không được reset lại toàn bộ thời hạn.']);
    }

    $resetRes = withLockedJson(KEYS_FILE, [], function (&$keys, &$dirty) use ($keyCode, $isAdmin, $actorTag, $requestedMode) {
        foreach ($keys as &$k) {
            if (strtoupper(trim((string)($k['key'] ?? ''))) !== $keyCode) {
                continue;
            }
            $approvedByLower = strtolower(trim((string)($k['download_approved_by'] ?? '')));
            if (!$isAdmin && $approvedByLower !== strtolower($actorTag)) {
                return [
                    'ok' => false,
                    'found' => true,
                    'http' => 403,
                    'code' => 'NOT_YOUR_KEY',
                    'message' => "Bạn chỉ được phép Reset các Key do chính tài khoản {$actorTag} đã duyệt!",
                ];
            }
            $status = strtolower((string)($k['status'] ?? 'active'));
            if (!$isAdmin && in_array($status, ['banned', 'disabled', 'revoked'], true)) {
                return [
                    'ok' => false,
                    'found' => true,
                    'http' => 403,
                    'code' => 'KEY_REVOKED',
                    'message' => "Key {$keyCode} đang bị Admin khóa/thu hồi nên không thể Reset!",
                ];
            }

            $clearedDevices = is_array($k['devices'] ?? null) ? count($k['devices']) : 0;
            $k['devices'] = [];
            $k['used_by'] = null;
            $k['is_used'] = false;
            unset($k['pending_attempt']);

            if ($requestedMode === 'full') {
                $k['used_at'] = null;
                $k['activated_at'] = null;
                $k['expiry_date'] = null;
                $k['expiry_ts'] = 0;
                $k['expires_at'] = null;
                $k['bonus_seconds'] = 0;
                $k['status'] = 'active';
                $k['is_banned'] = false;
                unset($k['banned_by_seller_purge'], $k['banned_at']);
            }
            $dirty = true;

            $modeText = ($requestedMode === 'full')
                ? 'toàn bộ về trạng thái mới (xóa thiết bị + làm mới thời hạn)'
                : 'thiết bị HWID (giữ nguyên thời hạn hiện tại)';
            return [
                'ok' => true,
                'found' => true,
                'http' => 200,
                'code' => 'KEY_RESET',
                'message' => "Đã Reset {$modeText} cho Key {$keyCode} (đã gỡ {$clearedDevices} máy)!",
                'data' => [
                    'key' => $keyCode,
                    'reset_mode' => $requestedMode,
                    'devices_cleared' => $clearedDevices,
                    'expiry_preserved' => ($requestedMode === 'hwid'),
                    'status' => strtolower((string)($k['status'] ?? 'active')),
                    'devices_count' => 0,
                    'max_devices' => intval($k['max_devices'] ?? 1),
                    'duration' => (string)($k['duration'] ?? '30d'),
                    'duration_label' => formatDurationLabel($k['duration'] ?? ($k['days'] ?? 30)),
                ],
            ];
        }
        unset($k);
        return ['ok' => false, 'found' => false, 'http' => 404, 'code' => 'KEY_NOT_FOUND', 'message' => "Không tìm thấy mã Key: {$keyCode}"];
    });

    if (empty($resetRes['found'])) {
        apiApproveCheckRateBucket($missBucket, 20, 300, 600, true);
    }
    if (!empty($resetRes['ok'])) {
        addLog('API_RESET_KEY', $actorTag, "Reset Key {$keyCode} qua API (mode={$requestedMode}, cleared={$resetRes['data']['devices_cleared']})", $clientIp);
    }
    apiApproveRespond(intval($resetRes['http'] ?? 200), [
        'ok' => !empty($resetRes['ok']),
        'code' => (string)($resetRes['code'] ?? 'ERROR'),
        'message' => (string)($resetRes['message'] ?? ''),
        'data' => $resetRes['data'] ?? null,
    ]);
}

// action === 'approve'
$res = withLockedJson(KEYS_FILE, [], function (&$keys, &$dirty) use ($keyCode, $actorTag) {
    foreach ($keys as &$k) {
        if (strtoupper(trim((string)($k['key'] ?? ''))) !== $keyCode) {
            continue;
        }
        $status = strtolower((string)($k['status'] ?? 'active'));
        if (in_array($status, ['banned', 'disabled', 'revoked'], true)) {
            return ['ok' => false, 'found' => true, 'http' => 403, 'code' => 'KEY_REVOKED', 'message' => "Key {$keyCode} đang bị Admin khóa/thu hồi nên không thể duyệt!"];
        }
        $durLabel = formatDurationLabel($k['duration'] ?? ($k['days'] ?? 30));
        $devCount = is_array($k['devices'] ?? null) ? count($k['devices']) : 0;
        $maxDev = intval($k['max_devices'] ?? 1);
        if (isKeyDownloadApproved($k)) {
            return [
                'ok' => true,
                'found' => true,
                'already' => true,
                'http' => 200,
                'code' => 'ALREADY_APPROVED',
                'message' => "Key {$keyCode} ({$durLabel}) đã được duyệt trước đó.",
                'data' => [
                    'key' => $keyCode,
                    'duration' => (string)($k['duration'] ?? '30d'),
                    'duration_label' => $durLabel,
                    'role' => strtolower((string)($k['role'] ?? 'vip')),
                    'status' => $status,
                    'max_devices' => $maxDev,
                    'devices_count' => $devCount,
                    'download_approved' => true,
                    'download_approved_at' => (string)($k['download_approved_at'] ?? ''),
                    'download_approved_by' => (string)($k['download_approved_by'] ?? ''),
                ],
            ];
        }
        $nowStr = date('Y-m-d H:i:s');
        $k['download_approved'] = true;
        $k['download_approved_at'] = $nowStr;
        $k['download_approved_by'] = $actorTag;
        unset($k['pending_attempt']);
        $dirty = true;
        return [
            'ok' => true,
            'found' => true,
            'already' => false,
            'http' => 200,
            'code' => 'KEY_APPROVED',
            'message' => "Đã duyệt thành công Key {$keyCode} ({$durLabel})!",
            'data' => [
                'key' => $keyCode,
                'duration' => (string)($k['duration'] ?? '30d'),
                'duration_label' => $durLabel,
                'role' => strtolower((string)($k['role'] ?? 'vip')),
                'status' => $status,
                'max_devices' => $maxDev,
                'devices_count' => $devCount,
                'download_approved' => true,
                'download_approved_at' => $nowStr,
                'download_approved_by' => $actorTag,
            ],
        ];
    }
    unset($k);
    return ['ok' => false, 'found' => false, 'http' => 404, 'code' => 'KEY_NOT_FOUND', 'message' => "Không tìm thấy mã Key: {$keyCode}"];
});

if (empty($res['found'])) {
    apiApproveCheckRateBucket($missBucket, 20, 300, 600, true);
}

if (!empty($res['ok']) && empty($res['already'])) {
    addLog('API_APPROVE_KEY', $actorTag, "Duyệt Key {$keyCode} qua API ({$actorTag})", $clientIp);
}

apiApproveRespond(intval($res['http'] ?? 200), [
    'ok' => !empty($res['ok']),
    'already_approved' => !empty($res['already']),
    'code' => (string)($res['code'] ?? 'ERROR'),
    'message' => (string)($res['message'] ?? ''),
    'data' => $res['data'] ?? null,
]);
