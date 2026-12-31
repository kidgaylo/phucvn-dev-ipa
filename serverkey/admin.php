<?php
/**
 * PHUCVN IPA DEV - Admin Control Panel
 * Quản lý 5 loại key bản quyền: 1 giờ, 1 ngày, 7 ngày, 30 ngày, vĩnh viễn
 */
require_once __DIR__ . '/config.php';
require_once __DIR__ . '/lib/CoreEngine.php';

if (PHP_SAPI !== 'cli' && !headers_sent()) {
    header('Cache-Control: no-store, no-cache, must-revalidate, max-age=0');
    header('Pragma: no-cache');
    header('X-Content-Type-Options: nosniff');
    header('X-Frame-Options: DENY');
    header('Referrer-Policy: no-referrer');
}

$settings = getSettings();
$msg = $_SESSION['flash_msg'] ?? '';
$error = $_SESSION['flash_error'] ?? '';
$newlyCreatedKeys = $_SESSION['newly_created_keys'] ?? [];
$newlyCreatedMeta = $_SESSION['newly_created_meta'] ?? null;
unset($_SESSION['flash_msg'], $_SESSION['flash_error'], $_SESSION['newly_created_keys'], $_SESSION['newly_created_meta']);

function csrfField(): string {
    return '<input type="hidden" name="csrf_token" value="' . htmlspecialchars(getCsrfToken(), ENT_QUOTES, 'UTF-8') . '">';
}

function presetGameLabel(string $gCat): string {
    return match ($gCat) {
        'ffvn' => 'FFVN (com.garena.ffvn)',
        'ffth' => 'FFTH (com.dts.freefireth)',
        'ffmax' => 'FFMAX (com.dts.freefiremax)',
        default => strtoupper($gCat),
    };
}

function detectPresetGamesFromText(string $text): array {
    $games = [];
    if (preg_match('/(?:(?<![a-z])(?:ff[_\s\-]*vn|free[_\s\-]*fire[_\s\-]*vn|com\.garena\.ffvn)(?![a-z])|(?<=[a-z0-9])FFVN(?![A-Za-z]))/iu', $text)) {
        $games[] = 'ffvn';
    }
    if (preg_match('/(?:(?<![a-z])(?:ff[_\s\-]*th(?:uong|ường)?|free[_\s\-]*fire[_\s\-]*th(?:uong|ường)?|com\.dts\.freefireth)(?![a-z])|(?<=[a-z0-9])FFTH(?![A-Za-z]))/iu', $text)) {
        $games[] = 'ffth';
    }
    if (preg_match('/(?:(?<![a-z])(?:ff[_\s\-]*max|free[_\s\-]*fire[_\s\-]*max|com\.dts\.freefiremax)(?![a-z])|(?<=[a-z0-9])FFMAX(?![A-Za-z]))/iu', $text)) {
        $games[] = 'ffmax';
    }
    return $games;
}

function formatPresetGameList(array $games): string {
    $labels = [];
    foreach ($games as $g) {
        $labels[] = presetGameLabel((string)$g);
    }
    return implode(', ', $labels);
}

function parseBinaryPlistData(string $bin, array $skipDictKeys = []) {
    if (substr($bin, 0, 8) !== 'bplist00') {
        return null;
    }
    $len = strlen($bin);
    if ($len < 40) {
        return null;
    }
    $trailer = substr($bin, $len - 32, 32);
    $u = @unpack('C6unused/CoffsetSize/CrefSize/JnumObjects/JtopObject/JoffsetTableOffset', $trailer);
    if (!is_array($u)) {
        return null;
    }
    $offSize = intval($u['offsetSize'] ?? 0);
    $refSize = intval($u['refSize'] ?? 0);
    $numObj = intval($u['numObjects'] ?? 0);
    $topObj = intval($u['topObject'] ?? 0);
    $offTableOffset = intval($u['offsetTableOffset'] ?? 0);
    if ($offSize < 1 || $offSize > 8 || $refSize < 1 || $refSize > 8 || $numObj <= 0 || $numObj > 200000) {
        return null;
    }
    if ($offTableOffset < 8 || ($offTableOffset + $numObj * $offSize) > ($len - 32)) {
        return null;
    }
    if ($topObj < 0 || $topObj >= $numObj) {
        return null;
    }

    $readUint = static function (string &$data, int $pos, int $bytes, int $totalLen): ?int {
        if ($pos < 0 || ($pos + $bytes) > $totalLen) {
            return null;
        }
        $val = 0;
        for ($i = 0; $i < $bytes; $i++) {
            $val = ($val << 8) | ord($data[$pos + $i]);
        }
        return $val;
    };

    $offsets = [];
    for ($i = 0; $i < $numObj; $i++) {
        $off = $readUint($bin, $offTableOffset + $i * $offSize, $offSize, $len);
        if ($off === null || $off < 8 || $off >= $offTableOffset) {
            return null;
        }
        $offsets[$i] = $off;
    }

    $parseObj = static function ($self, string &$data, array &$offsetsArr, int $numObjVal, int $refSizeVal, int $offTableVal, int $totalLen, array &$skipKeys, int $idx, int $depth = 0) use ($readUint) {
        if ($depth > 16 || $idx < 0 || $idx >= $numObjVal) {
            return null;
        }
        $pos = $offsetsArr[$idx];
        $marker = ord($data[$pos]);
        $hi = ($marker >> 4) & 0x0F;
        $lo = $marker & 0x0F;
        $pos++;

        $readLen = static function (int &$p, int $l) use (&$data, $offTableVal, $totalLen, $readUint): ?int {
            if ($l !== 0x0F) {
                return $l;
            }
            if ($p >= $offTableVal) {
                return null;
            }
            $m = ord($data[$p++]);
            if ((($m >> 4) & 0x0F) !== 0x1) {
                return null;
            }
            $intBytes = 1 << ($m & 0x0F);
            $val = $readUint($data, $p, $intBytes, $totalLen);
            $p += $intBytes;
            return $val;
        };

        switch ($hi) {
            case 0x0:
                if ($lo === 0x8) return false;
                if ($lo === 0x9) return true;
                return null;
            case 0x1:
                $bytes = 1 << $lo;
                return $readUint($data, $pos, $bytes, $totalLen);
            case 0x2:
            case 0x3:
                return null;
            case 0x4:
            case 0x5:
                $cnt = $readLen($pos, $lo);
                if ($cnt === null || $cnt < 0 || ($pos + $cnt) > $offTableVal) {
                    return null;
                }
                return substr($data, $pos, $cnt);
            case 0x6:
                $cnt = $readLen($pos, $lo);
                if ($cnt === null || $cnt < 0 || ($pos + $cnt * 2) > $offTableVal) {
                    return null;
                }
                $rawStr = substr($data, $pos, $cnt * 2);
                if (function_exists('mb_convert_encoding')) {
                    return mb_convert_encoding($rawStr, 'UTF-8', 'UTF-16BE');
                }
                if (function_exists('iconv')) {
                    $conv = @iconv('UTF-16BE', 'UTF-8//IGNORE', $rawStr);
                    if ($conv !== false) return $conv;
                }
                return $rawStr;
            case 0xA:
            case 0xB:
            case 0xC:
                $cnt = $readLen($pos, $lo);
                if ($cnt === null || $cnt < 0 || ($pos + $cnt * $refSizeVal) > $offTableVal) {
                    return null;
                }
                $arr = [];
                for ($i = 0; $i < $cnt; $i++) {
                    $ref = $readUint($data, $pos + $i * $refSizeVal, $refSizeVal, $totalLen);
                    if ($ref === null) return null;
                    $arr[] = $self($self, $data, $offsetsArr, $numObjVal, $refSizeVal, $offTableVal, $totalLen, $skipKeys, $ref, $depth + 1);
                }
                return $arr;
            case 0xD:
                $cnt = $readLen($pos, $lo);
                if ($cnt === null || $cnt < 0 || ($pos + $cnt * 2 * $refSizeVal) > $offTableVal) {
                    return null;
                }
                $dict = [];
                for ($i = 0; $i < $cnt; $i++) {
                    $kRef = $readUint($data, $pos + $i * $refSizeVal, $refSizeVal, $totalLen);
                    $vRef = $readUint($data, $pos + ($cnt + $i) * $refSizeVal, $refSizeVal, $totalLen);
                    if ($kRef === null || $vRef === null) return null;
                    $k = (string)$self($self, $data, $offsetsArr, $numObjVal, $refSizeVal, $offTableVal, $totalLen, $skipKeys, $kRef, $depth + 1);
                    if (isset($skipKeys[$k])) {
                        $dict[$k] = null;
                    } else {
                        $dict[$k] = $self($self, $data, $offsetsArr, $numObjVal, $refSizeVal, $offTableVal, $totalLen, $skipKeys, $vRef, $depth + 1);
                    }
                }
                return $dict;
            default:
                return null;
        }
    };

    return $parseObj($parseObj, $bin, $offsets, $numObj, $refSize, $offTableOffset, $len, $skipDictKeys, $topObj, 0);
}

function inspect3105ContainerMetadata(string $filePath): array {
    $res = [
        'readable' => false,
        'password_protected' => false,
        'bundle_ids' => [],
        'bundle_games' => [],
        'project_name' => '',
        'name_games' => [],
    ];
    $raw = @file_get_contents($filePath);
    if (!is_string($raw) || strlen($raw) < 48 || substr($raw, 0, 10) !== "3105PATCH\x00") {
        return $res;
    }
    $env = parseBinaryPlistData(substr($raw, 10));
    unset($raw);
    if (!is_array($env)) {
        return $res;
    }
    if (!empty($env['isPasswordProtected'])) {
        $res['password_protected'] = true;
        return $res;
    }
    $ver = intval($env['schemaVersion'] ?? 0);
    $key = (string)($env['publicContentKey'] ?? '');
    $enc = (string)($env['encryptedPayload'] ?? '');
    $pkgIdVal = $env['packageID'] ?? '';
    unset($env);
    if ($ver <= 0 || strlen($key) !== 32 || strlen($enc) < 29 || !function_exists('openssl_decrypt')) {
        return $res;
    }

    $uuid = '';
    if (is_string($pkgIdVal) && preg_match('/^[0-9a-f\-]{36}$/i', $pkgIdVal)) {
        $uuid = strtoupper($pkgIdVal);
    } elseif (is_string($pkgIdVal) && strlen($pkgIdVal) === 16) {
        $h = bin2hex($pkgIdVal);
        $uuid = strtoupper(substr($h, 0, 8) . '-' . substr($h, 8, 4) . '-' . substr($h, 12, 4) . '-' . substr($h, 16, 4) . '-' . substr($h, 20, 12));
    } elseif (is_array($pkgIdVal) && isset($pkgIdVal['NS.uuidbytes']) && is_string($pkgIdVal['NS.uuidbytes']) && strlen($pkgIdVal['NS.uuidbytes']) === 16) {
        $h = bin2hex($pkgIdVal['NS.uuidbytes']);
        $uuid = strtoupper(substr($h, 0, 8) . '-' . substr($h, 8, 4) . '-' . substr($h, 12, 4) . '-' . substr($h, 16, 4) . '-' . substr($h, 20, 12));
    }
    if ($uuid === '') {
        return $res;
    }

    $iv = substr($enc, 0, 12);
    $tag = substr($enc, -16);
    $ct = substr($enc, 12, -16);
    unset($enc);
    $aad = "3105PATCH/v{$ver}/payload/{$uuid}";
    $pt = @openssl_decrypt($ct, 'aes-256-gcm', $key, OPENSSL_RAW_DATA, $iv, $tag, $aad);
    unset($ct, $iv, $tag, $key);
    if (!is_string($pt) || $pt === '') {
        return $res;
    }
    $payload = parseBinaryPlistData($pt, ['replacementData' => true, 'replacementDigests' => true]);
    unset($pt);
    $project = is_array($payload['project'] ?? null) ? $payload['project'] : null;
    if (!is_array($project)) {
        return $res;
    }

    $res['readable'] = true;
    $bundleSet = [];
    if (is_array($project['bundleIdentifiers'] ?? null)) {
        foreach ($project['bundleIdentifiers'] as $bid) {
            if (is_string($bid) && trim($bid) !== '') {
                $bundleSet[strtolower(trim($bid))] = trim($bid);
            }
        }
    }
    if (is_array($project['rules'] ?? null)) {
        foreach ($project['rules'] as $rule) {
            if (is_array($rule) && !empty($rule['bundleID']) && is_string($rule['bundleID'])) {
                $bid = trim($rule['bundleID']);
                $bundleSet[strtolower($bid)] = $bid;
            }
        }
    }
    if (is_array($project['directories'] ?? null)) {
        foreach ($project['directories'] as $dir) {
            if (is_array($dir) && !empty($dir['bundleID']) && is_string($dir['bundleID'])) {
                $bid = trim($dir['bundleID']);
                $bundleSet[strtolower($bid)] = $bid;
            }
        }
    }

    $res['bundle_ids'] = array_values($bundleSet);
    $gameMap = [];
    foreach ($bundleSet as $lowerBid => $_origBid) {
        if ($lowerBid === 'com.garena.ffvn') $gameMap['ffvn'] = true;
        elseif ($lowerBid === 'com.dts.freefireth') $gameMap['ffth'] = true;
        elseif ($lowerBid === 'com.dts.freefiremax') $gameMap['ffmax'] = true;
    }
    $res['bundle_games'] = array_keys($gameMap);

    $projName = trim((string)($project['name'] ?? ''));
    $res['project_name'] = $projName;
    if ($projName !== '') {
        $res['name_games'] = detectPresetGamesFromText($projName);
    }
    return $res;
}

function validatePresetGamePlacement(string $origName, string $tmpPath, string $targetGame, bool $isDualFfvnFfth): ?string {
    $nameGames = detectPresetGamesFromText($origName);
    $meta = inspect3105ContainerMetadata($tmpPath);
    $bundleGames = $meta['bundle_games'] ?? [];
    $projGames = $meta['name_games'] ?? [];

    if ($isDualFfvnFfth) {
        if (count($nameGames) > 1 && in_array('ffmax', $nameGames, true)) {
            return "{$origName}: Tên file bị trộn lẫn nhiều phiên bản (" . formatPresetGameList($nameGames) . "), không thể up.";
        }
        if (in_array('ffmax', $nameGames, true)
            || in_array('ffmax', $bundleGames, true)
            || in_array('ffmax', $projGames, true)) {
            return "{$origName}: Up sai chỗ! Đây là file dành cho FFMAX (com.dts.freefiremax), không thể dùng cho chế độ Up Cả 2 FF (FFVN + FFTH).";
        }
        if (count($bundleGames) > 1 && !empty(array_diff($bundleGames, ['ffvn', 'ffth']))) {
            return "{$origName}: Nội dung bên trong file .3105 bị trộn lẫn phiên bản không hợp lệ cho FFVN/FFTH.";
        }
        return null;
    }

    if (count($nameGames) > 1) {
        return "{$origName}: Tên file bị trộn lẫn nhiều phiên bản (" . formatPresetGameList($nameGames) . "), không cho phép up để tránh nhầm lẫn.";
    }
    if (!empty($nameGames) && !in_array($targetGame, $nameGames, true)) {
        return "{$origName}: Up sai chỗ! Tên file này dành cho " . formatPresetGameList($nameGames) . ", không thể up vào mục " . strtoupper($targetGame) . '.';
    }

    if (count($bundleGames) > 1) {
        return "{$origName}: File .3105 bên trong bị trộn lẫn nhiều đường dẫn game (" . formatPresetGameList($bundleGames) . "), vui lòng tách riêng đúng 1 game.";
    }
    if (!empty($bundleGames) && !in_array($targetGame, $bundleGames, true)) {
        return "{$origName}: Up sai chỗ! Đọc bên trong file .3105 thấy đường dẫn gốc dành cho " . formatPresetGameList($bundleGames) . ", không thể up vào mục " . strtoupper($targetGame) . '.';
    }

    if (!empty($projGames)) {
        if (count($projGames) > 1 || !in_array($targetGame, $projGames, true)) {
            return "{$origName}: Up sai chỗ! Tên dự án bên trong file .3105 (" . $meta['project_name'] . ") không khớp với mục " . strtoupper($targetGame) . '.';
        }
    }

    return null;
}

function presetTargetBundleForGame(string $gCat): ?string {
    return match ($gCat) {
        'ffvn' => 'com.garena.ffvn',
        'ffth' => 'com.dts.freefireth',
        default => null,
    };
}

function collectLoggedFfthPresetIds(array $logs): array {
    $ids = [];
    foreach ($logs as $entry) {
        $text = (string)($entry['details'] ?? ($entry['message'] ?? ''));
        if ($text === '') continue;
        if (preg_match('/\(ffth\/(?:aim|esp|modskin)\)\s+id=([0-9a-f]{32})/i', $text, $m)) {
            $ids[strtolower($m[1])] = true;
        }
        if (preg_match('/Clone\s+\S+\s*->\s*([0-9a-f]{32})\s*\(ffth\b/i', $text, $m)) {
            $ids[strtolower($m[1])] = true;
        }
        if (preg_match('/ids=[0-9a-f]{32},([0-9a-f]{32})/i', $text, $m)) {
            $ids[strtolower($m[1])] = true;
        }
    }
    return $ids;
}

function isPresetRecoverableToFfth(string $source, string $key, array $record, array $loggedFfthIds): bool {
    if ($source === 'bundled') {
        $inferred = CoreEngine::inferPresetCategories($key);
        return ($inferred['game_category'] ?? 'ffvn') === 'ffth'
            && ($record['game_category'] ?? 'ffvn') !== 'ffth';
    }
    $curGame = (string)($record['game_category'] ?? 'ffvn');
    if ($curGame !== 'ffvn') {
        return false;
    }
    if (!empty($loggedFfthIds[strtolower($key)])) {
        return true;
    }
    if (($record['target_bundle_id'] ?? '') === 'com.dts.freefireth') {
        return true;
    }
    $haystack = (string)($record['label'] ?? '') . ' ' . (string)($record['file_name'] ?? '');
    return in_array('ffth', detectPresetGamesFromText($haystack), true);
}

function derivePresetVariantFileName(string $origName, string $targetGame): string {
    $base = pathinfo($origName, PATHINFO_FILENAME);
    $ext = pathinfo($origName, PATHINFO_EXTENSION);
    $extSuffix = $ext !== '' ? '.' . $ext : '.3105';
    if ($targetGame === 'ffth') {
        $replaced = preg_replace('/ff[_\s-]*vn/i', 'FFTH', $base, -1, $cnt);
        if ($cnt > 0 && is_string($replaced) && trim($replaced) !== '') {
            return $replaced . $extSuffix;
        }
        if (preg_match('/(ff[_\s-]*thuong|ffth)/i', $base)) {
            return $origName;
        }
        return $base . '_FFTH' . $extSuffix;
    }
    if ($targetGame === 'ffvn') {
        $replaced = preg_replace('/(ff[_\s-]*thuong|ffth)/i', 'FFVN', $base, -1, $cnt);
        if ($cnt > 0 && is_string($replaced) && trim($replaced) !== '') {
            return $replaced . $extSuffix;
        }
        if (preg_match('/ff[_\s-]*vn/i', $base)) {
            return $origName;
        }
        return $base . '_FFVN' . $extSuffix;
    }
    return $origName;
}

function findDuplicatePresetInGame(array $settings, string $gameCat, string $sha256, string $fileName): ?string {
    $normFile = strtolower(trim($fileName));
    $normSha = strtolower(trim($sha256));

    $customList = is_array($settings['custom_presets'] ?? null) ? $settings['custom_presets'] : [];
    foreach ($customList as $cp) {
        if (!is_array($cp)) continue;
        $cpGame = in_array(($cp['game_category'] ?? ''), ['ffvn', 'ffth', 'ffmax'], true)
            ? (string)$cp['game_category']
            : 'ffvn';
        if ($cpGame !== $gameCat) {
            continue;
        }
        $cpSha = strtolower(trim((string)($cp['sha256'] ?? '')));
        $cpFile = strtolower(trim((string)($cp['file_name'] ?? '')));
        if (($normSha !== '' && $cpSha !== '' && hash_equals($cpSha, $normSha))
            || ($normFile !== '' && $cpFile === $normFile)) {
            return (string)($cp['label'] ?? $cp['file_name'] ?? 'Đã tồn tại');
        }
    }

    $policies = is_array($settings['preset_policies'] ?? null) ? $settings['preset_policies'] : [];
    foreach (CoreEngine::BUNDLED_PRESETS as $fname) {
        $pol = is_array($policies[$fname] ?? null) ? $policies[$fname] : [];
        if (!empty($pol['deleted'])) {
            continue;
        }
        $inferred = CoreEngine::inferPresetCategories($fname);
        $bGame = in_array(($pol['game_category'] ?? ''), ['ffvn', 'ffth', 'ffmax'], true)
            ? (string)$pol['game_category']
            : (string)$inferred['game_category'];
        if ($bGame === $gameCat && $normFile !== '' && strtolower($fname) === $normFile) {
            $lbl = trim((string)($pol['label'] ?? ''));
            return $lbl !== '' ? $lbl : $fname;
        }
    }
    return null;
}

function normalizeUploadedFilesList($rawMulti, $rawSingle): array {
    $out = [];
    if (is_array($rawMulti) && isset($rawMulti['name'])) {
        if (is_array($rawMulti['name'])) {
            $count = count($rawMulti['name']);
            for ($i = 0; $i < $count; $i++) {
                $err = intval($rawMulti['error'][$i] ?? UPLOAD_ERR_NO_FILE);
                if ($err === UPLOAD_ERR_NO_FILE) {
                    continue;
                }
                $out[] = [
                    'name' => (string)($rawMulti['name'][$i] ?? ''),
                    'tmp_name' => (string)($rawMulti['tmp_name'][$i] ?? ''),
                    'size' => intval($rawMulti['size'][$i] ?? 0),
                    'error' => $err,
                ];
            }
        } elseif (intval($rawMulti['error'] ?? UPLOAD_ERR_NO_FILE) !== UPLOAD_ERR_NO_FILE) {
            $out[] = [
                'name' => (string)($rawMulti['name'] ?? ''),
                'tmp_name' => (string)($rawMulti['tmp_name'] ?? ''),
                'size' => intval($rawMulti['size'] ?? 0),
                'error' => intval($rawMulti['error'] ?? UPLOAD_ERR_NO_FILE),
            ];
        }
    }
    if (empty($out) && is_array($rawSingle) && intval($rawSingle['error'] ?? UPLOAD_ERR_NO_FILE) !== UPLOAD_ERR_NO_FILE) {
        $out[] = [
            'name' => (string)($rawSingle['name'] ?? ''),
            'tmp_name' => (string)($rawSingle['tmp_name'] ?? ''),
            'size' => intval($rawSingle['size'] ?? 0),
            'error' => intval($rawSingle['error'] ?? UPLOAD_ERR_NO_FILE),
        ];
    }
    return $out;
}

function checkAdminLoginRateLimit(string $ip, bool $recordFailure = false): bool {
    return withLockedJson(LOGIN_LIMITS_FILE, [], function (&$map, &$dirty) use ($ip, $recordFailure) {
        $now = time();
        foreach ($map as $k => $v) {
            if (($v['blocked_until'] ?? 0) <= $now && ($v['window_start'] ?? 0) + 600 <= $now) {
                unset($map[$k]);
                $dirty = true;
            }
        }
        $entry = $map[$ip] ?? ['window_start' => $now, 'count' => 0, 'blocked_until' => 0];
        if (($entry['blocked_until'] ?? 0) > $now) {
            return false;
        }
        if ($recordFailure) {
            if (($now - ($entry['window_start'] ?? 0)) >= 600) {
                $entry['window_start'] = $now;
                $entry['count'] = 1;
            } else {
                $entry['count'] = intval($entry['count']) + 1;
                if ($entry['count'] >= 6) {
                    $entry['blocked_until'] = $now + 900;
                }
            }
            $map[$ip] = $entry;
            $dirty = true;
        }
        return true;
    });
}

$clientDevInfo = resolveClientDeviceIdentity(isset($_POST['device_fp']) ? (string)$_POST['device_fp'] : null, true);

// Đăng xuất
if (isset($_GET['action']) && $_GET['action'] === 'logout') {
    logoutAdminSession(
        (string)($_SESSION['admin_current_user'] ?? ''),
        !empty($_SESSION['admin_is_master']),
        (string)($_SESSION['admin_session_token'] ?? '')
    );
    $_SESSION = [];
    if (ini_get('session.use_cookies')) {
        $p = session_get_cookie_params();
        setcookie(session_name(), '', time() - 42000, $p['path'], $p['domain'], $p['secure'], $p['httponly']);
    }
    @session_destroy();
    header('Location: admin.php');
    exit;
}

// Đăng nhập Admin (CSRF + Rate-limit + Argon2/Bcrypt Hash + 1 Tài khoản = 1 Thiết bị HWID)
if ($_SERVER['REQUEST_METHOD'] === 'POST' && isset($_POST['action']) && $_POST['action'] === 'admin_login') {
    $clientIp = $_SERVER['REMOTE_ADDR'] ?? 'unknown';
    $adminUser = trim($_POST['username'] ?? '');
    $adminPass = trim($_POST['password'] ?? '');

    if (!verifyCsrfToken($_POST['csrf_token'] ?? '')) {
        $error = 'Phiên bảo mật CSRF không hợp lệ. Vui lòng tải lại trang!';
    } elseif (!checkAdminLoginRateLimit($clientIp, false)) {
        $error = 'Quá nhiều lần đăng nhập sai. Vui lòng thử lại sau 15 phút!';
    } else {
        $authRes = authenticateAndBindAdminAccount($adminUser, $adminPass, $settings, $clientDevInfo, $clientIp);
        if (!empty($authRes['ok'])) {
            @session_regenerate_id(true);
            $_SESSION['admin_logged_in'] = true;
            $_SESSION['admin_current_user'] = $authRes['username'];
            $_SESSION['admin_is_master'] = !empty($authRes['is_master']);
            $_SESSION['admin_session_token'] = $authRes['session_token'];
            $_SESSION['admin_device_hwid'] = $authRes['hwid'];
            $_SESSION['admin_device_fp_hash'] = $authRes['fp_hash'];
            $_SESSION['admin_ua_hash'] = $authRes['ua_hash'];
            $_SESSION['csrf_token'] = bin2hex(random_bytes(32));
            $bindNote = !empty($authRes['bound_now'])
                ? " (Gắn thiết bị đầu tiên HWID: {$authRes['hwid']} • {$authRes['device_label']})"
                : " (HWID: {$authRes['hwid']})";
            addLog('login_success', $authRes['username'], 'Đăng nhập trang quản trị Server Key thành công' . $bindNote, $clientIp, $authRes['hwid']);
            header('Location: admin.php');
            exit;
        }
        checkAdminLoginRateLimit($clientIp, true);
        $failCode = (string)($authRes['code'] ?? '');
        $logType = in_array($failCode, ['HWID_MISMATCH', 'DEVICE_BANNED', 'HWID_BLOCKED'], true) ? 'ACCOUNT_HWID_DENY' : 'login_fail';
        addLog($logType, $adminUser, (string)($authRes['error'] ?? 'Đăng nhập admin thất bại'), $clientIp, $clientDevInfo['hwid']);
        $error = $authRes['error'] ?: 'Sai tài khoản hoặc mật khẩu quản trị!';
    }
}

$isLoggedIn = !empty($_SESSION['admin_logged_in']);
if ($isLoggedIn) {
    $sessCheck = verifyCurrentAdminSession($settings, $clientDevInfo);
    if (empty($sessCheck['valid'])) {
        $_SESSION = [];
        if (ini_get('session.use_cookies')) {
            $p = session_get_cookie_params();
            setcookie(session_name(), '', time() - 42000, $p['path'], $p['domain'], $p['secure'], $p['httponly']);
        }
        @session_destroy();
        $isLoggedIn = false;
        if (!empty($sessCheck['reason'])) {
            $error = $sessCheck['reason'];
        }
    }
}

// Xử lý các thao tác quản trị khi đã đăng nhập (Bắt buộc CSRF Token)
if ($isLoggedIn && $_SERVER['REQUEST_METHOD'] === 'POST' && isset($_POST['action'])) {
    $act = $_POST['action'];
    $actor = $_SESSION['admin_current_user'] ?? 'admin';
    if (!verifyCsrfToken($_POST['csrf_token'] ?? '')) {
        $_SESSION['flash_error'] = 'Lỗi xác thực CSRF Token! Vui lòng thao tác lại.';
        header('Location: admin.php');
        exit;
    }

    // 1. Thêm tài khoản thủ công (5 loại thời hạn: 1h, 1d, 7d, 30d, permanent)
    if ($act === 'add_user') {
        $uName = strtolower(trim($_POST['username'] ?? ''));
        $uPass = trim($_POST['password'] ?? '');
        $uRole = strtolower(trim((string)($_POST['role'] ?? 'member')));
        if (!in_array($uRole, ['vip', 'member', 'seller', 'admin'], true)) {
            $uRole = 'member';
        }
        $uHwid = trim($_POST['hwid'] ?? '');
        $uDuration = trim($_POST['duration'] ?? '30d');

        if (empty($uName) || empty($uPass)) {
            $error = 'Vui lòng nhập đầy đủ tên tài khoản và mật khẩu!';
        } elseif (findUserByUsername($uName)) {
            $error = 'Tài khoản "' . htmlspecialchars($uName) . '" đã tồn tại!';
        } else {
            $expiry = calculateExpiryDate($uDuration);

            $newApiKey = in_array($uRole, ['seller', 'admin'], true) ? ('SLK_' . bin2hex(random_bytes(20))) : '';
            upsertUser([
                'id' => time() . random_int(100, 999),
                'username' => $uName,
                'password' => hashUserPassword($uPass),
                'role' => $uRole,
                'hwid' => $uHwid,
                'device_fp_hash' => '',
                'device_label' => '',
                'active_session_token' => '',
                'active_ua_hash' => '',
                'is_active' => true,
                'expiry_date' => $expiry,
                'created_at' => date('Y-m-d H:i:s'),
                'api_key' => $newApiKey,
                'last_login' => null,
                'last_ip' => '',
                'is_hwid_blocked' => false
            ]);
            $durLabel = formatDurationLabel($uDuration);
            addLog('admin', $actor, "Thêm tài khoản mới: {$uName} ({$uRole}, Hạn: {$durLabel})");
            $msg = "Đã thêm thành công tài khoản: {$uName} (Hạn: {$durLabel})" . ($newApiKey !== '' ? " · API Key: {$newApiKey}" : '');
        }
    }

    // 2. Xóa tài khoản
    elseif ($act === 'delete_user') {
        $uName = strtolower(trim($_POST['username'] ?? ''));
        withLockedJson(USERS_FILE, [], function (&$users, &$dirty) use ($uName) {
            $newUsers = [];
            foreach ($users as $u) {
                if (strtolower(trim((string)($u['username'] ?? ''))) !== $uName) {
                    $newUsers[] = $u;
                } else {
                    $dirty = true;
                }
            }
            $users = $newUsers;
            return true;
        });
        addLog('admin', $actor, "Đã xóa tài khoản: {$uName}");
        $msg = "Đã xóa tài khoản: {$uName}";
    }

    // 3. Khóa / Mở khóa tài khoản
    elseif ($act === 'toggle_status') {
        $uName = strtolower(trim($_POST['username'] ?? ''));
        $toggled = withLockedJson(USERS_FILE, [], function (&$users, &$dirty) use ($uName) {
            foreach ($users as $i => $u) {
                if (strtolower(trim((string)($u['username'] ?? ''))) === $uName) {
                    $users[$i]['is_active'] = empty($u['is_active']);
                    if (empty($users[$i]['is_active'])) {
                        $users[$i]['active_session_token'] = '';
                    }
                    $dirty = true;
                    return $users[$i]['is_active'] ? 'Kích hoạt' : 'Khóa';
                }
            }
            return null;
        });
        if ($toggled !== null) {
            addLog('admin', $actor, "Thay đổi trạng thái tài khoản {$uName}: {$toggled}");
            $msg = "Đã {$toggled} tài khoản: {$uName}";
        }
    }

    // 4. Đặt lại HWID (mở slot liên kết 1 thiết bị mới & đăng xuất thiết bị cũ ngay lập tức)
    elseif ($act === 'reset_hwid') {
        $uName = strtolower(trim($_POST['username'] ?? ''));
        $found = withLockedJson(USERS_FILE, [], function (&$users, &$dirty) use ($uName) {
            foreach ($users as $i => $u) {
                if (strtolower(trim((string)($u['username'] ?? ''))) === $uName) {
                    $users[$i]['hwid'] = '';
                    $users[$i]['device_fp_hash'] = '';
                    $users[$i]['device_label'] = '';
                    $users[$i]['active_session_token'] = '';
                    $users[$i]['active_ua_hash'] = '';
                    $dirty = true;
                    return true;
                }
            }
            return false;
        });
        if ($found) {
            addLog('admin', $actor, "Reset HWID tài khoản: {$uName}");
            $msg = "Đã reset HWID & thu hồi phiên của tài khoản: {$uName}. Thiết bị mới sẽ tự động liên kết ở lần đăng nhập tiếp theo.";
        }
    }

    // 4b. Đuổi phiên đăng nhập (Kick session nhưng vẫn giữ HWID máy đã gắn)
    elseif ($act === 'kick_user_session') {
        $uName = strtolower(trim($_POST['username'] ?? ''));
        $kicked = withLockedJson(USERS_FILE, [], function (&$users, &$dirty) use ($uName) {
            foreach ($users as $i => $u) {
                if (strtolower(trim((string)($u['username'] ?? ''))) === $uName) {
                    $users[$i]['active_session_token'] = '';
                    $dirty = true;
                    return true;
                }
            }
            return false;
        });
        if ($kicked) {
            addLog('admin', $actor, "Kick phiên đăng nhập tài khoản: {$uName}");
            $msg = "Đã đăng xuất bắt buộc tài khoản {$uName} (vẫn giữ liên kết HWID thiết bị hiện tại).";
        }
    }

    // 4c. Ban / Mở khóa tất cả Key đã được duyệt bởi một Seller cụ thể
    elseif ($act === 'ban_seller_approved_keys' || $act === 'unban_seller_approved_keys') {
        $targetSeller = strtolower(trim((string)($_POST['username'] ?? '')));
        if ($targetSeller === '') {
            $error = 'Thiếu tên tài khoản Seller!';
        } else {
            $isBan = ($act === 'ban_seller_approved_keys');
            $sellerTag = 'seller:' . $targetSeller;
            $nowStr = date('Y-m-d H:i:s');
            $stats = withLockedJson(KEYS_FILE, [], function (&$keys, &$dirty) use ($sellerTag, $isBan, $actor, $nowStr) {
                $matched = 0;
                $changed = 0;
                foreach ($keys as &$k) {
                    $approvedBy = strtolower(trim((string)($k['download_approved_by'] ?? '')));
                    if ($approvedBy !== $sellerTag) {
                        continue;
                    }
                    $matched++;
                    $curSt = strtolower((string)($k['status'] ?? 'active'));
                    if ($isBan) {
                        if (!in_array($curSt, ['banned', 'disabled', 'revoked'], true)) {
                            $k['status'] = 'revoked';
                            $k['banned_by_seller_purge'] = $actor;
                            $k['banned_at'] = $nowStr;
                            $changed++;
                            $dirty = true;
                        }
                    } else {
                        if (in_array($curSt, ['banned', 'disabled', 'revoked'], true)) {
                            $k['status'] = 'active';
                            unset($k['banned_by_seller_purge'], $k['banned_at']);
                            $changed++;
                            $dirty = true;
                        }
                    }
                }
                unset($k);
                return ['matched' => $matched, 'changed' => $changed];
            });

            $matched = intval($stats['matched'] ?? 0);
            $changed = intval($stats['changed'] ?? 0);
            if ($matched === 0) {
                $error = "Seller {$targetSeller} chưa duyệt Key nào trong hệ thống.";
            } elseif ($isBan) {
                addLog('BAN_SELLER_KEYS', $actor, "Ban toàn bộ {$changed}/{$matched} key được duyệt bởi seller {$targetSeller}");
                $msg = "Đã BAN {$changed} key (tổng {$matched} key) do Seller {$targetSeller} duyệt!";
            } else {
                addLog('UNBAN_SELLER_KEYS', $actor, "Mở khóa {$changed}/{$matched} key được duyệt bởi seller {$targetSeller}");
                $msg = "Đã mở khóa lại {$changed} key (tổng {$matched} key) do Seller {$targetSeller} duyệt!";
            }
        }
    }

    // 4d. Tạo / Đổi / Thu hồi API Key duyệt Key cho tài khoản Seller/Admin hoặc Master Admin
    elseif ($act === 'generate_user_api_key' || $act === 'revoke_user_api_key') {
        $uName = strtolower(trim((string)($_POST['username'] ?? '')));
        $isRevoke = ($act === 'revoke_user_api_key');
        $newTok = $isRevoke ? '' : ('SLK_' . bin2hex(random_bytes(20)));
        $updated = withLockedJson(USERS_FILE, [], function (&$users, &$dirty) use ($uName, $newTok) {
            foreach ($users as $i => $u) {
                if (strtolower(trim((string)($u['username'] ?? ''))) === $uName) {
                    $users[$i]['api_key'] = $newTok;
                    $dirty = true;
                    return true;
                }
            }
            return false;
        });
        if ($updated) {
            if ($isRevoke) {
                addLog('API_KEY_REVOKE', $actor, "Thu hồi API Key duyệt Key của tài khoản {$uName}");
                $msg = "Đã thu hồi API Key của tài khoản {$uName}.";
            } else {
                addLog('API_KEY_GENERATE', $actor, "Cấp/đổi API Key duyệt Key mới cho tài khoản {$uName}");
                $msg = "Đã cấp API Key mới cho {$uName}: {$newTok}";
            }
        } else {
            $error = "Không tìm thấy tài khoản {$uName}.";
        }
    }

    elseif ($act === 'generate_master_approve_api_key' || $act === 'revoke_master_approve_api_key') {
        $isRevoke = ($act === 'revoke_master_approve_api_key');
        $newTok = $isRevoke ? '' : ('ADM_' . bin2hex(random_bytes(20)));
        $settings['approve_api_key'] = $newTok;
        saveSettings($settings);
        if ($isRevoke) {
            addLog('API_KEY_REVOKE_MASTER', $actor, 'Thu hồi Master API Key duyệt Key (api_approve.php)');
            $msg = 'Đã thu hồi Master API Key duyệt Key.';
        } else {
            addLog('API_KEY_GENERATE_MASTER', $actor, 'Tạo/đổi Master API Key duyệt Key (api_approve.php)');
            $msg = "Đã tạo Master API Key duyệt Key mới: {$newTok}";
        }
    }

    // 5. Gia hạn thời gian sử dụng
    elseif ($act === 'extend_user') {
        $uName = strtolower(trim($_POST['username'] ?? ''));
        $addDuration = trim($_POST['add_duration'] ?? '30d');
        $updated = withLockedJson(USERS_FILE, [], function (&$users, &$dirty) use ($uName, $addDuration) {
            foreach ($users as $i => $u) {
                if (strtolower(trim((string)($u['username'] ?? ''))) === $uName) {
                    $currentExp = $users[$i]['expiry_date'] ?? 'permanent';
                    $users[$i]['expiry_date'] = calculateExpiryDate($addDuration, $currentExp);
                    $dirty = true;
                    return true;
                }
            }
            return false;
        });
        if ($updated) {
            $label = formatDurationLabel($addDuration);
            addLog('admin', $actor, "Gia hạn tài khoản {$uName}: {$label}");
            $msg = "Đã gia hạn tài khoản {$uName}: {$label}";
        }
    }

    // 6. Tạo 5 loại mã Key bản quyền: 1h, 1d, 7d, 30d, permanent
    elseif ($act === 'create_key') {
        $duration = trim($_POST['key_duration'] ?? '30d');
        $role = strtolower(trim((string)($_POST['key_role'] ?? 'vip')));
        if (!in_array($role, ['vip', 'member'], true)) {
            $role = 'vip';
        }
        $qty = max(1, min(50, intval($_POST['quantity'] ?? 1)));
        $maxDevices = isset($_POST['max_devices']) ? intval($_POST['max_devices']) : 1;
        $modskinMode = strtolower(trim((string)($_POST['modskin_3d_mode'] ?? 'auto')));
        if ($modskinMode === 'allow') {
            $modskin3DAllowed = true;
            $modskinEffective = true;
        } elseif ($modskinMode === 'deny') {
            $modskin3DAllowed = false;
            $modskinEffective = false;
        } else {
            $modskin3DAllowed = null;
            $modskinEffective = defaultKeyModSkin3DAllowed(['duration' => $duration], $settings);
        }

        // Định dạng prefix theo thời hạn
        $prefix = 'VIP-';
        if ($duration === '1h') $prefix = '1H-';
        elseif ($duration === '1d') $prefix = '1D-';
        elseif ($duration === '7d') $prefix = '7D-';
        elseif ($duration === '30d') $prefix = '30D-';
        elseif ($duration === 'permanent') $prefix = 'LIFE-';

        $keys = getKeys();
        $createdKeys = [];
        for ($k = 0; $k < $qty; $k++) {
            $keyCode = 'PHUCVN-' . $prefix . strtoupper(substr(bin2hex(random_bytes(3)), 0, 4) . '-' . substr(bin2hex(random_bytes(3)), 0, 4));
            $keys[] = [
                'key' => $keyCode,
                'duration' => $duration, // 1h, 1d, 7d, 30d, permanent
                'role' => $role,
                'status' => 'active',
                'max_devices' => $maxDevices,
                'devices' => [],
                'expiry_date' => null,
                'expiry_ts' => 0,
                'bonus_seconds' => 0,
                'is_used' => false,
                'used_by' => null,
                'used_at' => null,
                'download_approved' => false,
                'download_approved_at' => null,
                'download_approved_by' => null,
                'modskin_3d_allowed' => $modskin3DAllowed,
                'created_at' => date('Y-m-d H:i:s')
            ];
            $createdKeys[] = $keyCode;
        }
        saveKeys($keys);
        $durName = formatDurationLabel($duration);
        $devName = ($maxDevices === 0) ? 'Không giới hạn thiết bị' : "{$maxDevices} thiết bị";
        $roleLabel = strtoupper($role);
        addLog('admin', $actor, "Tạo {$qty} Key bản quyền mới loại {$durName} (Giới hạn: {$devName} • Chờ duyệt tải file)");
        $msg = "Đã tạo thành công {$qty} Key bản quyền loại {$durName} ({$devName}) — đang ở trạng thái CHỜ DUYỆT. Hãy bấm Duyệt Key khi cấp cho khách để app tải được AIM / Định vị / ModSkin!";
        $_SESSION['newly_created_keys'] = $createdKeys;
        $_SESSION['newly_created_meta'] = [
            'duration' => $durName,
            'devices' => $devName,
            'qty' => $qty,
            'role' => $roleLabel,
            'modskin_3d' => $modskinEffective ? 'Cho phép tạo ModSkin 3D' : 'Khóa tạo ModSkin 3D'
        ];
    }

    // 7. Xóa Key bản quyền
    elseif ($act === 'delete_key') {
        $keyCode = strtoupper(trim($_POST['key'] ?? ''));
        $keys = getKeys();
        $newKeys = [];
        foreach ($keys as $k) {
            if (strtoupper($k['key']) !== $keyCode) {
                $newKeys[] = $k;
            }
        }
        saveKeys($newKeys);
        $msg = "Đã xóa Key: {$keyCode}";
    }

    // 7a. Khóa / Mở khóa Key
    elseif ($act === 'toggle_key_status') {
        $keyCode = strtoupper(trim($_POST['key'] ?? ''));
        $hwidsToUnban = [];
        $resToggle = withLockedJson(KEYS_FILE, [], function (&$keys, &$dirty) use ($keyCode, &$hwidsToUnban) {
            foreach ($keys as &$k) {
                if (strtoupper((string)($k['key'] ?? '')) !== $keyCode) {
                    continue;
                }
                $cur = strtolower(trim((string)($k['status'] ?? 'active')));
                $wasLocked = in_array($cur, ['revoked', 'banned', 'disabled'], true) || !empty($k['is_banned']);
                $next = $wasLocked ? 'active' : 'revoked';
                $k['status'] = $next;
                if ($next === 'active') {
                    $wasAutoBan = ($cur === 'banned')
                        || !empty($k['is_banned'])
                        || (string)($k['banned_by'] ?? '') === 'auto-security'
                        || stripos((string)($k['ban_reason'] ?? ''), 'Auto-Ban') !== false;
                    $k['is_banned'] = false;
                    unset($k['ban_reason'], $k['banned_at'], $k['banned_by'], $k['banned_by_seller_purge']);
                    if ($wasAutoBan && !empty($k['devices']) && is_array($k['devices'])) {
                        foreach ($k['devices'] as $dev) {
                            $h = trim((string)($dev['hwid'] ?? ''));
                            if ($h !== '') {
                                $hwidsToUnban[$h] = true;
                            }
                        }
                    }
                }
                $dirty = true;
                return $next;
            }
            unset($k);
            return null;
        });
        if ($resToggle !== null) {
            $unbannedDevicesCount = 0;
            if ($resToggle === 'active' && !empty($hwidsToUnban)) {
                foreach (array_keys($hwidsToUnban) as $h) {
                    if (unbanDeviceHwid($h)) {
                        $unbannedDevicesCount++;
                    }
                }
            }
            addLog('admin', $actor, "Đổi trạng thái Key {$keyCode} -> {$resToggle}" . ($unbannedDevicesCount > 0 ? " (gỡ ban {$unbannedDevicesCount} HWID)" : ''));
            $msg = "Đã chuyển trạng thái Key {$keyCode} sang: " . ($resToggle === 'active' ? 'HOẠT ĐỘNG' : 'ĐÃ KHÓA')
                . ($unbannedDevicesCount > 0 ? " (đã tự động gỡ ban {$unbannedDevicesCount} thiết bị liên kết)" : '');
        } else {
            $error = "Không tìm thấy Key {$keyCode}.";
        }
    }

    // 7a2. Duyệt / Hủy duyệt cho phép Key tải file AIM / Định vị / ModSkin xuống App
    elseif ($act === 'approve_key_download' || $act === 'revoke_key_download') {
        $keyCode = strtoupper(trim((string)($_POST['key'] ?? '')));
        $approve = ($act === 'approve_key_download');
        $keys = getKeys();
        foreach ($keys as &$k) {
            if (strtoupper((string)($k['key'] ?? '')) === $keyCode) {
                $k['download_approved'] = $approve;
                if ($approve) {
                    $k['download_approved_at'] = date('Y-m-d H:i:s');
                    $k['download_approved_by'] = $actor;
                    unset($k['pending_attempt']);
                    addLog('APPROVE_KEY_DL', $actor, "Đã duyệt Key {$keyCode} tải file AIM / Định vị / ModSkin");
                    $msg = "Đã duyệt Key {$keyCode}! App iOS bây giờ có thể kích hoạt và tải file AIM / Định vị / ModSkin.";
                } else {
                    $k['download_approved_at'] = null;
                    $k['download_approved_by'] = null;
                    addLog('REVOKE_KEY_DL', $actor, "Đã hủy duyệt tải file cho Key {$keyCode}");
                    $msg = "Đã thu hồi quyền tải file của Key {$keyCode} (App sẽ khóa lại về màn hình chờ duyệt).";
                }
                break;
            }
        }
        unset($k);
        saveKeys($keys);
    }

    elseif ($act === 'approve_pending_keys_batch') {
        $targetRaw = trim((string)($_POST['target_keys'] ?? ''));
        $targetSet = [];
        if ($targetRaw !== '') {
            foreach (preg_split('/[\r\n,]+/', $targetRaw) as $line) {
                $u = strtoupper(trim($line));
                if ($u !== '') {
                    $targetSet[$u] = true;
                }
            }
        }
        $keys = getKeys();
        $approvedCount = 0;
        $nowStr = date('Y-m-d H:i:s');
        foreach ($keys as &$k) {
            $uKey = strtoupper(trim((string)($k['key'] ?? '')));
            if (!empty($targetSet) && empty($targetSet[$uKey])) {
                continue;
            }
            if (!isKeyDownloadApproved($k)) {
                $k['download_approved'] = true;
                $k['download_approved_at'] = $nowStr;
                $k['download_approved_by'] = $actor;
                unset($k['pending_attempt']);
                $approvedCount++;
            }
        }
        unset($k);
        saveKeys($keys);
        addLog('APPROVE_KEY_DL_BATCH', $actor, "Đã duyệt hàng loạt {$approvedCount} key tải file AIM / Định vị / ModSkin");
        $msg = "Đã duyệt {$approvedCount} Key! Các máy dùng những key này đã được phép vào App & tải file mod.";
    }

    elseif ($act === 'revoke_approved_keys_batch') {
        $targetRaw = trim((string)($_POST['target_keys'] ?? ''));
        $targetSet = [];
        if ($targetRaw !== '') {
            foreach (preg_split('/[\r\n,]+/', $targetRaw) as $line) {
                $u = strtoupper(trim($line));
                if ($u !== '') {
                    $targetSet[$u] = true;
                }
            }
        }
        $keys = getKeys();
        $revokedCount = 0;
        foreach ($keys as &$k) {
            $uKey = strtoupper(trim((string)($k['key'] ?? '')));
            if (!empty($targetSet) && empty($targetSet[$uKey])) {
                continue;
            }
            if (isKeyDownloadApproved($k)) {
                $k['download_approved'] = false;
                $k['download_approved_at'] = null;
                $k['download_approved_by'] = null;
                $revokedCount++;
            }
        }
        unset($k);
        saveKeys($keys);
        addLog('REVOKE_KEY_DL_BATCH', $actor, "Đã khóa tải hàng loạt {$revokedCount} key (chuyển về chờ duyệt)");
        $msg = "Đã khóa tải {$revokedCount} Key! Tất cả key này đã chuyển về trạng thái Chờ Admin duyệt lại trước khi tải file.";
    }

    // 7a3. Bật / Tắt quyền Tạo Mod Skin 3D cho từng Key (Mặc định chỉ 7d, 30d, Vĩnh viễn)
    elseif ($act === 'approve_key_modskin_3d' || $act === 'revoke_key_modskin_3d') {
        $keyCode = strtoupper(trim((string)($_POST['key'] ?? '')));
        $allowModSkin = ($act === 'approve_key_modskin_3d');
        $keys = getKeys();
        foreach ($keys as &$k) {
            if (strtoupper((string)($k['key'] ?? '')) === $keyCode) {
                $k['modskin_3d_allowed'] = $allowModSkin;
                if ($allowModSkin) {
                    addLog('APPROVE_KEY_MODSKIN_3D', $actor, "Đã BẬT quyền Tạo ModSkin 3D cho Key {$keyCode}");
                    $msg = "Đã BẬT quyền Tạo ModSkin 3D cho Key {$keyCode}!";
                } else {
                    addLog('REVOKE_KEY_MODSKIN_3D', $actor, "Đã TẮT quyền Tạo ModSkin 3D cho Key {$keyCode}");
                    $msg = "Đã TẮT quyền Tạo ModSkin 3D của Key {$keyCode}!";
                }
                break;
            }
        }
        unset($k);
        saveKeys($keys);
    }

    elseif ($act === 'reset_modskin_3d_defaults_batch') {
        $keys = getKeys();
        $allowedCnt = 0;
        $deniedCnt = 0;
        foreach ($keys as &$k) {
            $k['modskin_3d_allowed'] = null;
            if (defaultKeyModSkin3DAllowed($k, $settings)) {
                $allowedCnt++;
            } else {
                $deniedCnt++;
            }
        }
        unset($k);
        saveKeys($keys);
        $allowedLabel = implode(', ', getModSkin3DAllowedDurations($settings));
        addLog('RESET_MODSKIN_3D_DEFAULTS', $actor, "Đặt lại quyền ModSkin 3D theo cấu hình thời hạn ({$allowedLabel}): {$allowedCnt} key bật, {$deniedCnt} key tắt");
        $msg = "Đã áp dụng quy tắc ModSkin 3D theo thời hạn ({$allowedLabel}): {$allowedCnt} key BẬT · {$deniedCnt} key TẮT.";
    }

    elseif ($act === 'save_modskin_3d_durations') {
        $validDurations = ['1h', '1d', '7d', '30d', '90d', '365d', 'permanent'];
        $submitted = $_POST['modskin_durations'] ?? [];
        $clean = [];
        if (is_array($submitted)) {
            foreach ($submitted as $item) {
                $tok = strtolower(trim((string)$item));
                if (in_array($tok, $validDurations, true) && !in_array($tok, $clean, true)) {
                    $clean[] = $tok;
                }
            }
        }
        if (in_array('30d', $clean, true)) {
            if (!in_array('90d', $clean, true)) $clean[] = '90d';
            if (!in_array('365d', $clean, true)) $clean[] = '365d';
        }
        $settings['modskin_3d_allowed_durations'] = $clean;
        saveSettings($settings);

        $syncAll = !empty($_POST['apply_to_all_keys']);
        $allowedCnt = 0;
        $deniedCnt = 0;
        if ($syncAll) {
            $keys = getKeys();
            foreach ($keys as &$k) {
                $k['modskin_3d_allowed'] = null;
                if (defaultKeyModSkin3DAllowed($k, $settings)) {
                    $allowedCnt++;
                } else {
                    $deniedCnt++;
                }
            }
            unset($k);
            saveKeys($keys);
        }

        $labelMap = ['1h' => '1 Giờ', '1d' => '1 Ngày', '7d' => '7 Ngày', '30d' => '30 Ngày', 'permanent' => 'Vĩnh Viễn'];
        $enabledLabels = [];
        foreach ($labelMap as $tok => $lbl) {
            if (in_array($tok, $clean, true)) {
                $enabledLabels[] = $lbl;
            }
        }
        $summaryText = !empty($enabledLabels) ? implode(', ', $enabledLabels) : 'Không cho loại key nào (Trừ key Bật riêng)';
        addLog('SAVE_MODSKIN_3D_DURATIONS', $actor, "Cập nhật loại key được tạo ModSkin 3D: {$summaryText}" . ($syncAll ? " (đồng bộ {$allowedCnt} bật / {$deniedCnt} tắt)" : ''));
        $msg = "Đã lưu cấu hình Key được tạo ModSkin 3D: {$summaryText}." . ($syncAll ? " Đã đồng bộ lại toàn bộ Key ({$allowedCnt} bật · {$deniedCnt} tắt)." : '');
    }

    // 7b. Reset toàn bộ Key (xóa thiết bị, làm mới thời hạn, cho phép đổi máy)
    elseif ($act === 'reset_key' || $act === 'reset_key_hwid') {
        $keyCode = strtoupper(trim($_POST['key'] ?? ''));
        $keys = getKeys();
        foreach ($keys as &$k) {
            if (strtoupper($k['key']) === $keyCode) {
                $k['devices'] = [];
                $k['used_by'] = null;
                $k['is_used'] = false;
                $k['used_at'] = null;
                $k['activated_at'] = null;
                $k['expiry_date'] = null;
                $k['expiry_ts'] = 0;
                $k['expires_at'] = null;
                $k['bonus_seconds'] = 0;
                $k['status'] = 'active';
                $k['is_banned'] = false;
                addLog('admin', $actor, "Reset toàn bộ Key {$keyCode} về trạng thái ban đầu");
                $msg = "Đã Reset thành công Key: {$keyCode}! Key đã trở về trạng thái mới (chưa sử dụng, xóa toàn bộ thiết bị).";
                break;
            }
        }
        unset($k);
        saveKeys($keys);
    }

    // 7b2. Reset toàn bộ thiết bị của TẤT CẢ các Key
    elseif ($act === 'reset_all_keys') {
        $keys = getKeys();
        $count = 0;
        foreach ($keys as &$k) {
            if (!empty($k['devices']) || !empty($k['is_used'])) {
                $k['devices'] = [];
                $k['used_by'] = null;
                $k['is_used'] = false;
                $count++;
            }
        }
        unset($k);
        saveKeys($keys);
        addLog('admin', 'admin', "Reset toàn bộ thiết bị của {$count} key");
        $msg = "Đã Reset thiết bị cho toàn bộ {$count} Key thành công! Khách hàng có thể đổi máy tự do.";
    }

    // 7c. Xóa 1 thiết bị cụ thể khỏi Key (Kick thiết bị để nhường chỗ)
    elseif ($act === 'remove_key_device') {
        $keyCode = strtoupper(trim($_POST['key'] ?? ''));
        $hwidToRemove = trim($_POST['hwid'] ?? '');
        $keys = getKeys();
        foreach ($keys as &$k) {
            if (strtoupper($k['key']) === $keyCode) {
                $newDevs = [];
                $devList = $k['devices'] ?? [];
                foreach ($devList as $dev) {
                    if (strcasecmp(trim($dev['hwid']), $hwidToRemove) !== 0) {
                        $newDevs[] = $dev;
                    }
                }
                $k['devices'] = $newDevs;
                $k['used_by'] = !empty($newDevs) ? implode(', ', array_column($newDevs, 'hwid')) : null;
                if (empty($newDevs)) {
                    $k['is_used'] = false;
                }
                addLog('admin', 'admin', "Đã gỡ thiết bị {$hwidToRemove} khỏi Key {$keyCode}");
                $msg = "Đã gỡ thiết bị ({$hwidToRemove}) khỏi Key: {$keyCode} thành công!";
                break;
            }
        }
        unset($k);
        saveKeys($keys);
    }

    // 7d. Cập nhật số thiết bị tối đa cho Key đã có
    elseif ($act === 'update_key_max_devices') {
        $keyCode = strtoupper(trim($_POST['key'] ?? ''));
        $newMax = max(0, intval($_POST['max_devices'] ?? 1));
        $keys = getKeys();
        foreach ($keys as &$k) {
            if (strtoupper($k['key']) === $keyCode) {
                $k['max_devices'] = $newMax;
                $devName = ($newMax === 0) ? 'Không giới hạn thiết bị' : "{$newMax} thiết bị";
                addLog('admin', 'admin', "Cập nhật giới hạn thiết bị Key {$keyCode} -> {$devName}");
                $msg = "Đã cập nhật giới hạn thiết bị cho Key {$keyCode} thành: {$devName}!";
                break;
            }
        }
        unset($k);
        saveKeys($keys);
    }

    // 7e. Cộng / Trừ giờ cho Key lẻ & Hàng loạt
    elseif ($act === 'extend_key_hours' || $act === 'extend_all_active_keys') {
        $rawHours = str_replace(',', '.', trim((string)($_POST['add_hours'] ?? '0')));
        $hoursVal = is_numeric($rawHours) ? floatval($rawHours) : 0.0;
        $timeOp = strtolower(trim((string)($_POST['time_op'] ?? 'add'))) === 'sub' ? 'sub' : 'add';
        $absSecs = (int)round($hoursVal * 3600);
        $deltaSecs = ($timeOp === 'sub') ? -$absSecs : $absSecs;
        $opLabel = ($timeOp === 'sub') ? 'trừ' : 'cộng';

        if ($hoursVal <= 0 || $hoursVal > 8760 || $absSecs < 60) {
            $error = "Số giờ {$opLabel} không hợp lệ (tối thiểu 0.1 giờ, tối đa 8760 giờ).";
        } elseif ($act === 'extend_key_hours') {
            $keyCode = strtoupper(trim((string)($_POST['key'] ?? '')));
            if ($keyCode === '') {
                $error = "Vui lòng nhập hoặc chọn mã Key cần {$opLabel} giờ!";
            } else {
                $now = time();
                $res = withLockedJson(KEYS_FILE, [], function (&$keys, &$dirty) use ($keyCode, $deltaSecs, $now) {
                    foreach ($keys as &$k) {
                        if (strcasecmp(trim((string)($k['key'] ?? '')), $keyCode) === 0) {
                            $status = applyHoursToKeyRecord($k, $deltaSecs, $now, true, $deltaSecs > 0);
                            if (in_array($status, [
                                'extended_active', 'revived_expired', 'added_unused_bonus',
                                'deducted_active', 'expired_after_deduct', 'deducted_unused_bonus'
                            ], true)) {
                                $dirty = true;
                            }
                            return ['found' => true, 'status' => $status, 'record' => $k];
                        }
                    }
                    unset($k);
                    return ['found' => false, 'status' => 'not_found', 'record' => null];
                });

                $amountText = formatSecondsText($absSecs);
                if (empty($res['found'])) {
                    $error = "Không tìm thấy mã Key: {$keyCode}";
                } else {
                    $rec = $res['record'];
                    $realKey = (string)($rec['key'] ?? $keyCode);
                    switch ($res['status']) {
                        case 'extended_active':
                            addLog('EXTEND_KEY_HOURS', $actor, "Cộng +{$amountText} cho key đang chạy {$realKey} -> {$rec['expiry_date']}");
                            $msg = "Đã cộng +{$amountText} cho Key {$realKey} (Hạn mới: {$rec['expiry_date']}).";
                            break;
                        case 'deducted_active':
                            addLog('DEDUCT_KEY_HOURS', $actor, "Trừ -{$amountText} của key đang chạy {$realKey} -> {$rec['expiry_date']}");
                            $msg = "Đã trừ -{$amountText} của Key {$realKey} (Hạn mới: {$rec['expiry_date']}).";
                            break;
                        case 'expired_after_deduct':
                            addLog('DEDUCT_KEY_HOURS', $actor, "Trừ -{$amountText} làm hết hạn key {$realKey} ({$rec['expiry_date']})");
                            $msg = "Đã trừ -{$amountText} — Key {$realKey} đã chuyển sang Hết Hạn ({$rec['expiry_date']}).";
                            break;
                        case 'revived_expired':
                            addLog('EXTEND_KEY_HOURS', $actor, "Gia hạn key hết hạn {$realKey} +{$amountText} -> {$rec['expiry_date']}");
                            $msg = "Key {$realKey} đã hết hạn trước đó — đã cộng +{$amountText} tính từ hiện tại (Hạn mới: {$rec['expiry_date']}).";
                            break;
                        case 'added_unused_bonus':
                            $bonusVal = intval($rec['bonus_seconds'] ?? $absSecs);
                            $bonusText = ($bonusVal >= 0 ? '+' : '-') . formatSecondsText(abs($bonusVal));
                            addLog('EXTEND_KEY_HOURS', $actor, "Cộng +{$amountText} dự phòng cho key chưa dùng {$realKey} (điều chỉnh: {$bonusText})");
                            $msg = "Key {$realKey} chưa kích hoạt — đã cộng +{$amountText} giờ dự phòng (Tổng điều chỉnh: {$bonusText}).";
                            break;
                        case 'deducted_unused_bonus':
                            $bonusVal = intval($rec['bonus_seconds'] ?? -$absSecs);
                            $bonusText = ($bonusVal >= 0 ? '+' : '-') . formatSecondsText(abs($bonusVal));
                            addLog('DEDUCT_KEY_HOURS', $actor, "Trừ -{$amountText} thời lượng key chưa dùng {$realKey} (điều chỉnh: {$bonusText})");
                            $msg = "Key {$realKey} chưa kích hoạt — đã trừ -{$amountText} thời lượng ban đầu (Tổng điều chỉnh: {$bonusText}).";
                            break;
                        case 'skipped_expired':
                            $error = "Key {$realKey} đã hết hạn từ trước nên không thể trừ thêm giờ.";
                            break;
                        case 'skipped_permanent':
                            $error = "Key {$realKey} là gói Vĩnh Viễn nên không thể {$opLabel} giờ.";
                            break;
                        case 'skipped_revoked':
                            $error = "Key {$realKey} đang bị khóa/thu hồi! Hãy mở khóa Key trước khi {$opLabel} giờ.";
                            break;
                        default:
                            $error = "Không thể {$opLabel} giờ cho Key {$realKey}.";
                            break;
                    }
                }
            }
        } else {
            // 7f. Cộng / Trừ giờ hàng loạt cho TẤT CẢ Key đang hoạt động
            $includeUnused = !empty($_POST['include_unused']);
            $now = time();
            $stats = withLockedJson(KEYS_FILE, [], function (&$keys, &$dirty) use ($deltaSecs, $now, $includeUnused) {
                $counts = [
                    'extended_active' => 0,
                    'added_unused_bonus' => 0,
                    'deducted_active' => 0,
                    'expired_after_deduct' => 0,
                    'deducted_unused_bonus' => 0,
                    'skipped_permanent' => 0,
                    'skipped_expired' => 0,
                    'skipped_revoked' => 0,
                    'skipped_unused' => 0,
                ];
                foreach ($keys as &$k) {
                    $st = applyHoursToKeyRecord($k, $deltaSecs, $now, $includeUnused, false);
                    if (isset($counts[$st])) {
                        $counts[$st]++;
                    }
                }
                unset($k);
                if (
                    $counts['extended_active'] > 0
                    || $counts['added_unused_bonus'] > 0
                    || $counts['deducted_active'] > 0
                    || $counts['expired_after_deduct'] > 0
                    || $counts['deducted_unused_bonus'] > 0
                ) {
                    $dirty = true;
                }
                return $counts;
            });

            $amountText = formatSecondsText($absSecs);
            if ($timeOp === 'sub') {
                $activeTouched = $stats['deducted_active'] + $stats['expired_after_deduct'];
                $updatedTotal = $activeTouched + $stats['deducted_unused_bonus'];
                if ($updatedTotal > 0) {
                    $parts = ["{$activeTouched} key đang hoạt động"];
                    if ($stats['expired_after_deduct'] > 0) {
                        $parts[0] .= " ({$stats['expired_after_deduct']} key hết hạn ngay)";
                    }
                    if ($includeUnused) {
                        $parts[] = "{$stats['deducted_unused_bonus']} key chưa kích hoạt";
                    }
                    $skipParts = [];
                    if (!$includeUnused && $stats['skipped_unused'] > 0) $skipParts[] = "{$stats['skipped_unused']} chưa dùng";
                    if ($stats['skipped_expired'] > 0) $skipParts[] = "{$stats['skipped_expired']} hết hạn";
                    if ($stats['skipped_permanent'] > 0) $skipParts[] = "{$stats['skipped_permanent']} vĩnh viễn";
                    if ($stats['skipped_revoked'] > 0) $skipParts[] = "{$stats['skipped_revoked']} đã khóa";
                    $skipNote = !empty($skipParts) ? ' (Bỏ qua: ' . implode(', ', $skipParts) . ')' : '';

                    addLog('DEDUCT_ALL_KEYS', $actor, "Trừ -{$amountText} cho " . implode(' + ', $parts) . $skipNote);
                    $msg = "Đã trừ -{$amountText} cho " . implode(' và ', $parts) . " thành công!{$skipNote}";
                } else {
                    $error = "Không có Key nào phù hợp để trừ -{$amountText} (Bỏ qua: {$stats['skipped_unused']} chưa dùng, {$stats['skipped_expired']} hết hạn, {$stats['skipped_permanent']} vĩnh viễn, {$stats['skipped_revoked']} đã khóa).";
                }
            } else {
                $updatedTotal = $stats['extended_active'] + $stats['added_unused_bonus'];
                if ($updatedTotal > 0) {
                    $parts = ["{$stats['extended_active']} key đang hoạt động"];
                    if ($includeUnused) {
                        $parts[] = "{$stats['added_unused_bonus']} key chưa kích hoạt (+giờ dự phòng)";
                    }
                    $skipParts = [];
                    if (!$includeUnused && $stats['skipped_unused'] > 0) $skipParts[] = "{$stats['skipped_unused']} chưa dùng";
                    if ($stats['skipped_expired'] > 0) $skipParts[] = "{$stats['skipped_expired']} hết hạn";
                    if ($stats['skipped_permanent'] > 0) $skipParts[] = "{$stats['skipped_permanent']} vĩnh viễn";
                    if ($stats['skipped_revoked'] > 0) $skipParts[] = "{$stats['skipped_revoked']} đã khóa";
                    $skipNote = !empty($skipParts) ? ' (Bỏ qua: ' . implode(', ', $skipParts) . ')' : '';

                    addLog('EXTEND_ALL_KEYS', $actor, "Cộng +{$amountText} cho " . implode(' + ', $parts) . $skipNote);
                    $msg = "Đã cộng +{$amountText} cho " . implode(' và ', $parts) . " thành công!{$skipNote}";
                } else {
                    $error = "Không có Key đang hoạt động nào phù hợp để cộng +{$amountText} (Bỏ qua: {$stats['skipped_unused']} chưa dùng, {$stats['skipped_expired']} hết hạn, {$stats['skipped_permanent']} vĩnh viễn, {$stats['skipped_revoked']} đã khóa).";
                }
            }
        }
    }

    // 8. Cập nhật Cài đặt hệ thống
    elseif ($act === 'update_settings') {
        $settings['app_name'] = trim($_POST['app_name'] ?? 'PHUCVN');
        $settings['admin_user'] = trim($_POST['admin_user'] ?? 'phucvn');
        if (!empty($_POST['admin_pass'])) {
            $settings['admin_pass_hash'] = hashUserPassword(trim($_POST['admin_pass']));
            $settings['admin_credentials_custom'] = true;
        }
        $settings['allow_register'] = !empty($_POST['allow_register']);
        $settings['require_key'] = !empty($_POST['require_key']);
        $settings['auto_activate'] = !empty($_POST['auto_activate']);
        $settings['default_duration'] = trim($_POST['default_duration'] ?? '30d');
        $settings['bind_hwid'] = !empty($_POST['bind_hwid']);
        $settings['lock_master_hwid'] = !empty($_POST['lock_master_hwid']);
        $settings['telegram_support'] = trim($_POST['telegram_support'] ?? '');

        saveSettings($settings);
        addLog('admin', $actor, "Cập nhật cấu hình hệ thống");
        $msg = "Đã lưu cài đặt hệ thống thành công!";
    }

    elseif ($act === 'reset_master_hwid') {
        withLockedJson(MASTER_SESSION_FILE, [], function (&$master, &$dirty) {
            $master['hwid'] = '';
            $master['device_fp_hash'] = '';
            $master['device_label'] = '';
            $dirty = true;
            return true;
        });
        addLog('admin', $actor, "Reset liên kết HWID cho tài khoản Master Admin");
        $msg = "Đã xóa liên kết HWID của Master Admin. Máy tiếp theo đăng nhập sẽ trở thành thiết bị chính thức.";
    }

    elseif ($act === 'upload_app_bg') {
        $extUrl = trim((string)($_POST['app_bg_external_url'] ?? ''));
        $hasUpload = isset($_FILES['app_bg_image']) && intval($_FILES['app_bg_image']['error'] ?? UPLOAD_ERR_NO_FILE) !== UPLOAD_ERR_NO_FILE;

        if ($hasUpload) {
            $up = $_FILES['app_bg_image'];
            $errCode = intval($up['error'] ?? UPLOAD_ERR_NO_FILE);
            $tmpPath = (string)($up['tmp_name'] ?? '');
            $sizeBytes = intval($up['size'] ?? 0);
            if ($errCode !== UPLOAD_ERR_OK || $tmpPath === '' || !is_uploaded_file($tmpPath)) {
                $error = "Tải ảnh nền thất bại (Mã lỗi PHP {$errCode}).";
            } elseif ($sizeBytes < 64 || $sizeBytes > 15 * 1024 * 1024) {
                $error = "Kích thước ảnh phải từ 64 byte đến tối đa 15 MB.";
            } else {
                $imgInfo = @getimagesize($tmpPath);
                $mime = strtolower(trim((string)($imgInfo['mime'] ?? '')));
                $extMap = [
                    'image/jpeg' => 'jpg',
                    'image/png' => 'png',
                    'image/webp' => 'webp',
                ];
                if ($imgInfo === false || !isset($extMap[$mime])) {
                    $error = "Chỉ chấp nhận ảnh thật định dạng JPG, PNG hoặc WEBP.";
                } else {
                    if (!is_dir(APP_THEME_DIR)) {
                        @mkdir(APP_THEME_DIR, 0750, true);
                    }
                    $newExt = $extMap[$mime];
                    $newFilename = 'default_bg_' . bin2hex(random_bytes(6)) . '.' . $newExt;
                    $destPath = APP_THEME_DIR . '/' . $newFilename;
                    if (!@move_uploaded_file($tmpPath, $destPath)) {
                        $error = "Không thể lưu ảnh vào thư mục dữ liệu ServerKey (" . APP_THEME_DIR . ").";
                    } else {
                        $oldFile = basename(trim((string)($settings['app_bg_file'] ?? '')));
                        if ($oldFile !== '' && $oldFile !== $newFilename && is_file(APP_THEME_DIR . '/' . $oldFile)) {
                            @unlink(APP_THEME_DIR . '/' . $oldFile);
                        }
                        $sha = strtolower((string)hash_file('sha256', $destPath));
                        $settings['app_bg_file'] = $newFilename;
                        $settings['app_bg_mime'] = $mime;
                        $settings['app_bg_sha256'] = $sha;
                        $settings['app_bg_external_url'] = '';
                        $settings['app_bg_updated_at'] = time();
                        saveSettings($settings);
                        addLog('admin', $actor, "Cập nhật ảnh nền mặc định của app (upload sha=" . substr($sha, 0, 12) . ")");
                        $msg = "Đã cập nhật ảnh nền mặc định của App thành công! Tất cả máy mở App sẽ tự tải ảnh nền mới này.";
                    }
                }
            }
        } elseif ($extUrl !== '') {
            if (!preg_match('#^https://#i', $extUrl)) {
                $error = "Link ảnh ngoài bắt buộc dùng HTTPS (https://...).";
            } else {
                $oldFile = basename(trim((string)($settings['app_bg_file'] ?? '')));
                if ($oldFile !== '' && is_file(APP_THEME_DIR . '/' . $oldFile)) {
                    @unlink(APP_THEME_DIR . '/' . $oldFile);
                }
                $settings['app_bg_file'] = '';
                $settings['app_bg_mime'] = '';
                $settings['app_bg_sha256'] = strtolower(hash('sha256', 'EXTURL|' . $extUrl));
                $settings['app_bg_external_url'] = $extUrl;
                $settings['app_bg_updated_at'] = time();
                saveSettings($settings);
                addLog('admin', $actor, "Cập nhật ảnh nền mặc định của app bằng URL ngoài");
                $msg = "Đã lưu link ảnh nền mặc định của App thành công!";
            }
        } else {
            $error = "Vui lòng chọn tệp ảnh (JPG/PNG/WEBP) hoặc nhập link ảnh HTTPS.";
        }
    }

    elseif ($act === 'reset_app_bg') {
        $oldFile = basename(trim((string)($settings['app_bg_file'] ?? '')));
        if ($oldFile !== '' && is_file(APP_THEME_DIR . '/' . $oldFile)) {
            @unlink(APP_THEME_DIR . '/' . $oldFile);
        }
        $settings['app_bg_file'] = '';
        $settings['app_bg_mime'] = '';
        $settings['app_bg_sha256'] = '';
        $settings['app_bg_external_url'] = '';
        $settings['app_bg_updated_at'] = time();
        saveSettings($settings);
        addLog('admin', $actor, "Khôi phục ảnh nền mặc định gốc tích hợp sẵn trong App");
        $msg = "Đã khôi phục ảnh nền mặc định gốc của App (Trâu Vàng).";
    }

    // 9. Công tắc Đóng/Mở Server & Ép Cập Nhật (Toàn hệ thống)
    elseif ($act === 'update_security_policy') {
        $isOpen = !empty($_POST['server_open']);
        $settings['server_open'] = $isOpen;
        $settings['system_paused'] = !$isOpen;
        $settings['server_closed_message'] = trim($_POST['server_closed_message'] ?? '');
        $settings['force_update'] = !empty($_POST['force_update']);
        $settings['min_required_version'] = trim($_POST['min_required_version'] ?? '2.1.0');
        $settings['latest_version'] = trim($_POST['latest_version'] ?? '2.1.0');
        $settings['download_url'] = trim($_POST['download_url'] ?? '');
        $settings['update_message'] = trim($_POST['update_message'] ?? '');
        $settings['enforce_binary_hash'] = !empty($_POST['enforce_binary_hash']);
        $settings['auto_ban_on_crack'] = !empty($_POST['auto_ban_on_crack']);
        $settings['auto_ban_on_leech'] = !empty($_POST['auto_ban_on_leech']);
        if (isset($_POST['dl_max_unique_10m'])) {
            $settings['dl_max_unique_10m'] = max(0, min(500, intval($_POST['dl_max_unique_10m'])));
        }
        if (isset($_POST['dl_max_unique_24h'])) {
            $settings['dl_max_unique_24h'] = max(0, min(2000, intval($_POST['dl_max_unique_24h'])));
        }
        if (isset($_POST['modskin_max_10m'])) {
            $settings['modskin_max_10m'] = max(0, min(500, intval($_POST['modskin_max_10m'])));
        }
        if (isset($_POST['modskin_max_24h'])) {
            $settings['modskin_max_24h'] = max(0, min(2000, intval($_POST['modskin_max_24h'])));
        }
        if (isset($_POST['anti_share_max_subnets_15m'])) {
            $settings['anti_share_max_subnets_15m'] = max(0, min(100, intval($_POST['anti_share_max_subnets_15m'])));
        }
        $settings['auto_ban_on_share'] = !empty($_POST['auto_ban_on_share']);
        saveSettings($settings);
        addLog('SECURITY_POLICY', $actor, 'Cập nhật Kill-Switch (' . ($isOpen ? 'OPEN' : 'CLOSED') . '), min_ver=' . $settings['min_required_version']);
        $msg = $isOpen ? 'Đã MỞ Server & lưu chính sách cập nhật thành công!' : 'CẢNH BÁO: Đã ĐÓNG Server toàn hệ thống! App sẽ khóa mọi truy cập ngay lập tức.';
    }

    elseif ($act === 'toggle_block_file_downloads') {
        $blockDownloads = !empty($_POST['block_file_downloads']);
        $blockMsg = trim((string)($_POST['block_download_message'] ?? ''));
        $settings['block_file_downloads'] = $blockDownloads;
        if ($blockMsg !== '') {
            $settings['block_download_message'] = $blockMsg;
        }
        saveSettings($settings);
        addLog('BLOCK_FILE_DOWNLOADS', $actor, $blockDownloads ? 'BẬT chặn tải file xuống toàn ServerKey' : 'TẮT chặn tải file xuống (Mở lại tải file)');
        $msg = $blockDownloads
            ? 'ĐÃ BẬT CHẶN TẢI FILE XUỐNG trên ServerKey! Mọi lượt tải file .3105 và ModSkin 3D từ server đều bị từ chối ngay lập tức.'
            : 'Đã MỞ LẠI cho phép tải file xuống từ ServerKey cho các Key đã duyệt.';
    }

    // 10. Cấu hình Kill-Switch / Force Update theo từng Gói App (Bundle ID)
    elseif ($act === 'update_fakelag_config') {
        $prevCfg = resolveFakeLagConfig($settings);
        $parseCsvInts = static function (string $csv): array {
            $out = [];
            foreach (explode(',', $csv) as $tok) {
                $n = intval(trim($tok));
                if ($n >= 1 && $n <= 65535) {
                    $out[] = $n;
                }
            }
            return array_values(array_unique($out));
        };
        $parseCsvIps = static function (string $csv): array {
            $out = [];
            foreach (explode(',', $csv) as $tok) {
                $s = trim($tok);
                if ($s !== '' && filter_var($s, FILTER_VALIDATE_IP) !== false) {
                    $out[] = $s;
                }
            }
            return array_values(array_unique($out));
        };
        $nextRaw = [
            'config_version' => intval($prevCfg['config_version'] ?? 1) + 1,
            'min_game_port' => intval($_POST['fl_min_game_port'] ?? $prevCfg['min_game_port']),
            'max_game_port' => intval($_POST['fl_max_game_port'] ?? $prevCfg['max_game_port']),
            'bypass_ports' => $parseCsvInts((string)($_POST['fl_bypass_ports'] ?? '')),
            'max_held_packets' => intval($_POST['fl_max_held_packets'] ?? $prevCfg['max_held_packets']),
            'max_udp_peers' => intval($_POST['fl_max_udp_peers'] ?? $prevCfg['max_udp_peers']),
            'freeze_min_out_len' => intval($_POST['fl_freeze_min_out_len'] ?? $prevCfg['freeze_min_out_len']),
            'freeze_hold_inbound' => !empty($_POST['fl_freeze_hold_inbound']),
            'freeze_min_in_len' => intval($_POST['fl_freeze_min_in_len'] ?? $prevCfg['freeze_min_in_len']),
            'tele_min_out_len' => intval($_POST['fl_tele_min_out_len'] ?? $prevCfg['tele_min_out_len']),
            'tele_hold_overflow' => !empty($_POST['fl_tele_hold_overflow']),
            'tele_burst_batch_size' => intval($_POST['fl_tele_burst_batch_size'] ?? $prevCfg['tele_burst_batch_size']),
            'ghost_min_out_len' => intval($_POST['fl_ghost_min_out_len'] ?? $prevCfg['ghost_min_out_len']),
            'ghost_max_out_len' => intval($_POST['fl_ghost_max_out_len'] ?? $prevCfg['ghost_max_out_len']),
            'ghost_pulse_enabled' => !empty($_POST['fl_ghost_pulse_enabled']),
            'ghost_hold_ms' => intval($_POST['fl_ghost_hold_ms'] ?? $prevCfg['ghost_hold_ms']),
            'ghost_release_ms' => intval($_POST['fl_ghost_release_ms'] ?? $prevCfg['ghost_release_ms']),
            'flush_delay_short_ms' => intval($_POST['fl_flush_delay_short_ms'] ?? $prevCfg['flush_delay_short_ms']),
            'flush_delay_long_ms' => intval($_POST['fl_flush_delay_long_ms'] ?? $prevCfg['flush_delay_long_ms']),
            'flush_long_threshold' => intval($_POST['fl_flush_long_threshold'] ?? $prevCfg['flush_long_threshold']),
            'burst_drop_min_in_len' => intval($_POST['fl_burst_drop_min_in_len'] ?? $prevCfg['burst_drop_min_in_len']),
            'burst_drop_max_in_len' => intval($_POST['fl_burst_drop_max_in_len'] ?? $prevCfg['burst_drop_max_in_len']),
            'burst_drop_tail_ms' => intval($_POST['fl_burst_drop_tail_ms'] ?? $prevCfg['burst_drop_tail_ms']),
            'inbound_flush_tail_count' => intval($_POST['fl_inbound_flush_tail_count'] ?? $prevCfg['inbound_flush_tail_count']),
            'tunnel_mtu' => intval($_POST['fl_tunnel_mtu'] ?? $prevCfg['tunnel_mtu']),
            'dns_servers' => $parseCsvIps((string)($_POST['fl_dns_servers'] ?? '')),
            'force_disable_ipv6' => !empty($_POST['fl_force_disable_ipv6']),
            'max_session_count' => intval($_POST['fl_max_session_count'] ?? $prevCfg['max_session_count']),
            'connect_timeout_ms' => intval($_POST['fl_connect_timeout_ms'] ?? $prevCfg['connect_timeout_ms']),
            'rw_timeout_ms' => intval($_POST['fl_rw_timeout_ms'] ?? $prevCfg['rw_timeout_ms']),
            'double_press_window_ms' => intval($_POST['fl_double_press_window_ms'] ?? $prevCfg['double_press_window_ms']),
        ];
        $settings['fakelag_config'] = resolveFakeLagConfig(['fakelag_config' => $nextRaw]);
        saveSettings($settings);
        $verNow = $settings['fakelag_config']['config_version'];
        addLog('FAKELAG_CONFIG_UPDATE', $actor, "Cập nhật cơ chế FakeLag OTA v{$verNow}");
        $msg = "Đã cập nhật cơ chế FakeLag OTA v{$verNow}! Các app đang mở hoặc khởi động lại sẽ tự đồng bộ mà không cần build IPA mới.";
    }

    elseif ($act === 'reset_fakelag_config') {
        $prevVer = intval($settings['fakelag_config']['config_version'] ?? 1);
        $defFl = defaultFakeLagConfig();
        $defFl['config_version'] = $prevVer + 1;
        $settings['fakelag_config'] = $defFl;
        saveSettings($settings);
        addLog('FAKELAG_CONFIG_UPDATE', $actor, "Khôi phục mặc định cơ chế FakeLag OTA v{$defFl['config_version']}");
        $msg = "Đã khôi phục mặc định cơ chế FakeLag (OTA v{$defFl['config_version']}).";
    }

    elseif ($act === 'upsert_package_policy') {
        $pkgId = trim($_POST['package_id'] ?? '');
        if ($pkgId !== '') {
            if (!isset($settings['packages']) || !is_array($settings['packages'])) {
                $settings['packages'] = [];
            }
            $settings['packages'][$pkgId] = [
                'server_open' => !empty($_POST['pkg_server_open']),
                'server_closed_message' => trim($_POST['pkg_closed_message'] ?? ''),
                'force_update' => !empty($_POST['pkg_force_update']),
                'min_required_version' => trim($_POST['pkg_min_version'] ?? ''),
                'latest_version' => trim($_POST['pkg_latest_version'] ?? ''),
                'download_url' => trim($_POST['pkg_download_url'] ?? ''),
                'update_message' => trim($_POST['pkg_update_message'] ?? ''),
                'enforce_binary_hash' => !empty($_POST['pkg_enforce_hash']),
            ];
            saveSettings($settings);
            addLog('PKG_POLICY', $actor, "Cập nhật chính sách gói {$pkgId}");
            $msg = "Đã cập nhật chính sách cho gói {$pkgId}!";
        }
    }

    elseif ($act === 'delete_package_policy') {
        $pkgId = trim($_POST['package_id'] ?? '');
        if (isset($settings['packages'][$pkgId])) {
            unset($settings['packages'][$pkgId]);
            saveSettings($settings);
            $msg = "Đã xóa cấu hình riêng của gói {$pkgId}.";
        }
    }

    // 10b. Quản lý Upload (Hỗ trợ nhiều file cùng lúc), Chỉnh Sửa Danh Mục, Trạng Thái & Xóa File Mod (.3105)
    elseif ($act === 'upload_custom_preset') {
        $isAjax = !empty($_POST['ajax']);
        $label = trim((string)($_POST['custom_label'] ?? ''));
        $uploadMode = trim((string)($_POST['upload_mode'] ?? 'single'));
        $rawGameCat = trim((string)($_POST['custom_game_category'] ?? 'ffvn'));
        $isDualFfvnFfth = ($uploadMode === 'dual_ffvn_ffth' || $rawGameCat === 'ffvn_ffth');
        $gCat = in_array($rawGameCat, ['ffvn', 'ffth', 'ffmax'], true)
            ? $rawGameCat
            : 'ffvn';
        $fCat = in_array(($_POST['custom_feature_category'] ?? ''), ['aim', 'esp', 'modskin'], true)
            ? (string)$_POST['custom_feature_category']
            : 'aim';
        $rawUploadSt = strtolower(trim((string)($_POST['custom_status'] ?? 'stable')));
        $st = in_array($rawUploadSt, ['maintenance', 'risk'], true) ? $rawUploadSt : 'stable';
        $rawUploadLogMode = strtolower(trim((string)($_POST['custom_log_mode'] ?? '')));
        $logModeUpload = in_array($rawUploadLogMode, ['log_thang', 'log_40'], true) ? $rawUploadLogMode : '';
        $pMsg = trim((string)($_POST['custom_message'] ?? ''));
        $totalSelected = max(0, intval($_POST['total_selected_files'] ?? 0));

        $filesToProcess = normalizeUploadedFilesList($_FILES['preset_files'] ?? null, $_FILES['preset_file'] ?? null);
        $uploadedFilesCount = 0;
        $createdEntriesCount = 0;
        $skippedDuplicatesCount = 0;
        $skippedWrongGameCount = 0;
        $fileErrors = [];

        if (empty($filesToProcess)) {
            $fileErrors[] = 'Vui lòng chọn ít nhất 1 file .3105 để tải lên.';
        } else {
            if (!is_dir(CUSTOM_PRESETS_DIR)) {
                @mkdir(CUSTOM_PRESETS_DIR, 0750, true);
            }
            $isMultiSelection = ($totalSelected > 1) || (count($filesToProcess) > 1);
            $nowStr = date('Y-m-d H:i:s');

            foreach ($filesToProcess as $up) {
                $origName = basename((string)($up['name'] ?? ''));
                $tmpPath = (string)($up['tmp_name'] ?? '');
                $sizeBytes = intval($up['size'] ?? 0);
                $errCode = intval($up['error'] ?? UPLOAD_ERR_NO_FILE);

                if ($errCode !== UPLOAD_ERR_OK) {
                    $fileErrors[] = ($origName !== '' ? $origName : 'File') . ': Upload thất bại (Mã lỗi PHP ' . $errCode . ').';
                    continue;
                }
                if (!preg_match('/\.3105$/i', $origName)) {
                    $fileErrors[] = "{$origName}: Chỉ chấp nhận file .3105.";
                    continue;
                }
                if ($sizeBytes < 32 || !is_uploaded_file($tmpPath)) {
                    $fileErrors[] = "{$origName}: File không hợp lệ hoặc bị rỗng.";
                    continue;
                }
                $fh = @fopen($tmpPath, 'rb');
                $magic = $fh ? @fread($fh, 10) : '';
                if ($fh) @fclose($fh);
                if ($magic !== "3105PATCH\x00") {
                    $fileErrors[] = "{$origName}: Không đúng định dạng container 3105PATCH.";
                    continue;
                }

                $placementErr = validatePresetGamePlacement($origName, $tmpPath, $gCat, $isDualFfvnFfth);
                if ($placementErr !== null) {
                    $skippedWrongGameCount++;
                    $fileErrors[] = $placementErr;
                    continue;
                }

                $sha = strtolower((string)hash_file('sha256', $tmpPath));
                $baseName = pathinfo($origName, PATHINFO_FILENAME);
                if ($isMultiSelection) {
                    $finalLabel = $label !== '' ? ($label . ' • ' . $baseName) : $baseName;
                } else {
                    $finalLabel = $label !== '' ? $label : $baseName;
                }

                if ($isDualFfvnFfth) {
                    $vnName = derivePresetVariantFileName($origName, 'ffvn');
                    $thName = derivePresetVariantFileName($origName, 'ffth');
                    $dupVn = findDuplicatePresetInGame($settings, 'ffvn', $sha, $vnName);
                    $dupTh = findDuplicatePresetInGame($settings, 'ffth', $sha, $thName);
                    if ($dupVn !== null && $dupTh !== null) {
                        $skippedDuplicatesCount++;
                        $fileErrors[] = "{$origName}: File đã tồn tại ở cả FFVN ({$dupVn}) và FFTH ({$dupTh}), bỏ qua trùng lặp.";
                        continue;
                    }

                    $needVn = ($dupVn === null);
                    $needTh = ($dupTh === null);
                    $cidVn = bin2hex(substr(hash('sha256', 'CUSTOM|ffvn|' . $origName . '|' . $sha . '|' . microtime(true) . bin2hex(random_bytes(8)), true), 0, 16));
                    $cidTh = bin2hex(substr(hash('sha256', 'CUSTOM|ffth|' . $origName . '|' . $sha . '|' . microtime(true) . bin2hex(random_bytes(8)), true), 0, 16));
                    $storedVn = $cidVn . '.3105';
                    $storedTh = $cidTh . '.3105';
                    $destVn = CUSTOM_PRESETS_DIR . '/' . $storedVn;
                    $destTh = CUSTOM_PRESETS_DIR . '/' . $storedTh;

                    $primaryDest = $needVn ? $destVn : $destTh;
                    if (!@move_uploaded_file($tmpPath, $primaryDest)) {
                        $fileErrors[] = "{$origName}: Không thể lưu vào " . CUSTOM_PRESETS_DIR . '.';
                        continue;
                    }
                    if ($needVn && $needTh && !@copy($destVn, $destTh)) {
                        @unlink($destVn);
                        $fileErrors[] = "{$origName}: Không thể nhân bản sang FFTH.";
                        continue;
                    }
                    if ($needVn) @chmod($destVn, 0640);
                    if ($needTh) @chmod($destTh, 0640);
                    $diskSize = filesize($primaryDest) ?: $sizeBytes;

                    if ($needVn) {
                        $settings['custom_presets'][$cidVn] = [
                            'id' => $cidVn,
                            'file_name' => $vnName,
                            'stored_name' => $storedVn,
                            'label' => $finalLabel,
                            'game_category' => 'ffvn',
                            'feature_category' => $fCat,
                            'target_bundle_id' => 'com.garena.ffvn',
                            'status' => $st,
                            'log_mode' => $logModeUpload,
                            'message' => $pMsg,
                            'sha256' => $sha,
                            'size_bytes' => $diskSize,
                            'uploaded_at' => $nowStr,
                            'uploaded_by' => $actor,
                        ];
                        $createdEntriesCount++;
                    }
                    if ($needTh) {
                        $settings['custom_presets'][$cidTh] = [
                            'id' => $cidTh,
                            'file_name' => $thName,
                            'stored_name' => $storedTh,
                            'label' => $finalLabel,
                            'game_category' => 'ffth',
                            'feature_category' => $fCat,
                            'target_bundle_id' => 'com.dts.freefireth',
                            'status' => $st,
                            'log_mode' => $logModeUpload,
                            'message' => $pMsg,
                            'sha256' => $sha,
                            'size_bytes' => $diskSize,
                            'uploaded_at' => $nowStr,
                            'uploaded_by' => $actor,
                        ];
                        $createdEntriesCount++;
                    }
                    $uploadedFilesCount++;
                    addLog('PRESET_UPLOAD_DUAL', $actor, "Upload dual {$origName} ({$fCat}) vn=" . ($needVn ? $cidVn : 'skip') . " th=" . ($needTh ? $cidTh : 'skip'));
                } else {
                    $dupExisting = findDuplicatePresetInGame($settings, $gCat, $sha, $origName);
                    if ($dupExisting !== null) {
                        $skippedDuplicatesCount++;
                        $fileErrors[] = "{$origName}: File bị trùng với \"{$dupExisting}\" đang có ở " . strtoupper($gCat) . ', không cho phép up trùng.';
                        continue;
                    }
                    $cidHex = bin2hex(substr(hash('sha256', 'CUSTOM|' . $origName . '|' . $sha . '|' . microtime(true) . bin2hex(random_bytes(8)), true), 0, 16));
                    $storedName = $cidHex . '.3105';
                    $destPath = CUSTOM_PRESETS_DIR . '/' . $storedName;
                    if (!@move_uploaded_file($tmpPath, $destPath)) {
                        $fileErrors[] = "{$origName}: Không thể lưu vào " . CUSTOM_PRESETS_DIR . '.';
                        continue;
                    }
                    @chmod($destPath, 0640);
                    $targetBundle = null;
                    $settings['custom_presets'][$cidHex] = [
                        'id' => $cidHex,
                        'file_name' => $origName,
                        'stored_name' => $storedName,
                        'label' => $finalLabel,
                        'game_category' => $gCat,
                        'feature_category' => $fCat,
                        'target_bundle_id' => $targetBundle,
                        'status' => $st,
                        'log_mode' => $logModeUpload,
                        'message' => $pMsg,
                        'sha256' => $sha,
                        'size_bytes' => filesize($destPath) ?: $sizeBytes,
                        'uploaded_at' => $nowStr,
                        'uploaded_by' => $actor,
                    ];
                    $uploadedFilesCount++;
                    $createdEntriesCount++;
                    addLog('PRESET_UPLOAD', $actor, "Upload {$origName} ({$gCat}/{$fCat}) id={$cidHex}" . ($targetBundle ? " bundle={$targetBundle}" : ''));
                }
            }

            if ($uploadedFilesCount > 0) {
                saveSettings($settings);
            }
        }

        if ($uploadedFilesCount > 0) {
            $skipNotes = [];
            if ($skippedDuplicatesCount > 0) $skipNotes[] = "bỏ qua {$skippedDuplicatesCount} file trùng";
            if ($skippedWrongGameCount > 0) $skipNotes[] = "chặn {$skippedWrongGameCount} file up sai chỗ";
            $skipSuffix = !empty($skipNotes) ? ' (' . implode(', ', $skipNotes) . ')' : '';
            if ($isDualFfvnFfth) {
                $msg = "Đã thêm {$uploadedFilesCount} file cho FFVN/FFTH ({$createdEntriesCount} mục mới) vào " . strtoupper($fCat) . ($skipSuffix !== '' ? "{$skipSuffix}." : '.');
            } else {
                $msg = "Đã thêm {$uploadedFilesCount} file vào danh mục " . strtoupper($gCat) . ' • ' . strtoupper($fCat) . ($skipSuffix !== '' ? "{$skipSuffix}." : '. App iOS sẽ tự động đồng bộ!');
            }
        }
        if (!empty($fileErrors)) {
            $error = implode(' | ', array_slice($fileErrors, 0, 5)) . (count($fileErrors) > 5 ? ' (+' . (count($fileErrors) - 5) . ' lỗi/cảnh báo khác)' : '');
        }

        if ($isAjax) {
            header('Content-Type: application/json; charset=utf-8');
            echo json_encode([
                'ok' => empty($fileErrors),
                'uploaded_files' => $uploadedFilesCount,
                'created_entries' => $createdEntriesCount,
                'skipped_duplicates' => $skippedDuplicatesCount,
                'skipped_wrong_game' => $skippedWrongGameCount,
                'errors' => $fileErrors,
                'message' => $msg,
                'error' => $error,
            ], JSON_UNESCAPED_UNICODE | JSON_UNESCAPED_SLASHES);
            exit;
        }
    }

    elseif ($act === 'clone_custom_preset') {
        $srcCid = strtolower(trim((string)($_POST['preset_key'] ?? '')));
        $targetGame = in_array(($_POST['target_game'] ?? ''), ['ffvn', 'ffth'], true)
            ? (string)$_POST['target_game']
            : '';
        if ($srcCid === '' || $targetGame === '' || !isset($settings['custom_presets'][$srcCid])) {
            $error = 'Không tìm thấy file mod nguồn để nhân bản sang FF khác.';
        } else {
            $srcRec = $settings['custom_presets'][$srcCid];
            $srcStored = basename((string)($srcRec['stored_name'] ?? ''));
            $srcPath = CUSTOM_PRESETS_DIR . '/' . $srcStored;
            $newFileName = derivePresetVariantFileName((string)($srcRec['file_name'] ?? 'preset.3105'), $targetGame);
            $dupTarget = findDuplicatePresetInGame($settings, $targetGame, (string)($srcRec['sha256'] ?? ''), $newFileName);
            if ($dupTarget !== null) {
                $error = 'Không thể nhân bản: file "' . $dupTarget . '" đã tồn tại bên ' . strtoupper($targetGame) . ' rồi!';
            } elseif ($srcStored === '' || !is_file($srcPath)) {
                $error = 'Thiếu file .3105 gốc trên ổ đĩa để nhân bản.';
            } else {
                $newCid = bin2hex(substr(hash('sha256', 'CLONE|' . $targetGame . '|' . $srcCid . '|' . microtime(true) . bin2hex(random_bytes(8)), true), 0, 16));
                $newStored = $newCid . '.3105';
                $newDest = CUSTOM_PRESETS_DIR . '/' . $newStored;
                if (!@copy($srcPath, $newDest)) {
                    $error = 'Không thể sao chép file .3105 sang danh mục mới.';
                } else {
                    @chmod($newDest, 0640);
                    $targetBundle = presetTargetBundleForGame($targetGame);
                    $settings['custom_presets'][$newCid] = [
                        'id' => $newCid,
                        'file_name' => $newFileName,
                        'stored_name' => $newStored,
                        'label' => (string)($srcRec['label'] ?? pathinfo($newFileName, PATHINFO_FILENAME)),
                        'game_category' => $targetGame,
                        'feature_category' => (string)($srcRec['feature_category'] ?? 'aim'),
                        'target_bundle_id' => $targetBundle,
                        'status' => (string)($srcRec['status'] ?? 'stable'),
                        'log_mode' => (string)($srcRec['log_mode'] ?? ''),
                        'message' => (string)($srcRec['message'] ?? ''),
                        'sha256' => (string)($srcRec['sha256'] ?? ''),
                        'size_bytes' => filesize($newDest) ?: intval($srcRec['size_bytes'] ?? 0),
                        'uploaded_at' => date('Y-m-d H:i:s'),
                        'uploaded_by' => $actor,
                    ];
                    saveSettings($settings);
                    addLog('PRESET_CLONE', $actor, "Clone {$srcCid} -> {$newCid} ({$targetGame} / {$targetBundle})");
                    $msg = 'Đã nhân bản "' . ($srcRec['label'] ?? $newFileName) . '" sang ' . strtoupper($targetGame) . " (tự đổi đường dẫn đầu → {$targetBundle})!";
                }
            }
        }
    }

    elseif ($act === 'delete_preset') {
        $src = trim((string)($_POST['preset_source'] ?? ''));
        $key = trim((string)($_POST['preset_key'] ?? ''));
        if ($src === 'remote' && $key !== '' && isset($settings['custom_presets'][$key])) {
            $rec = $settings['custom_presets'][$key];
            $stored = basename((string)($rec['stored_name'] ?? ''));
            unset($settings['custom_presets'][$key]);
            $stillUsed = false;
            if ($stored !== '') {
                foreach ($settings['custom_presets'] as $other) {
                    if (is_array($other) && basename((string)($other['stored_name'] ?? '')) === $stored) {
                        $stillUsed = true;
                        break;
                    }
                }
            }
            if (!$stillUsed && $stored !== '' && is_file(CUSTOM_PRESETS_DIR . '/' . $stored)) {
                @unlink(CUSTOM_PRESETS_DIR . '/' . $stored);
            }
            saveSettings($settings);
            addLog('PRESET_DELETE_REMOTE', $actor, 'Xóa file upload ' . ($rec['file_name'] ?? $key));
            $msg = 'Đã xóa file "' . ($rec['label'] ?? $key) . '". App iOS sẽ tự gỡ file này!';
        } elseif ($src === 'bundled' && $key !== '' && in_array($key, CoreEngine::BUNDLED_PRESETS, true)) {
            $cur = is_array($settings['preset_policies'][$key] ?? null) ? $settings['preset_policies'][$key] : [];
            $cur['deleted'] = true;
            $settings['preset_policies'][$key] = $cur;
            saveSettings($settings);
            addLog('PRESET_DELETE_BUNDLED', $actor, "Ẩn/xóa file trong app: {$key}");
            $msg = "Đã xóa file có sẵn \"{$key}\" khỏi App (có thể khôi phục lại ở danh sách bên dưới).";
        } else {
            $error = 'Không tìm thấy file cần xóa.';
        }
    }

    elseif ($act === 'delete_presets_bulk') {
        $scope = trim((string)($_POST['delete_scope'] ?? 'category'));
        $targetGame = trim((string)($_POST['target_game'] ?? 'all'));
        $targetFeat = trim((string)($_POST['target_feat'] ?? 'all'));
        $isDeleteAll = ($scope === 'all');

        $deletedRemoteCount = 0;
        $deletedBundledCount = 0;

        if (!isset($settings['preset_policies']) || !is_array($settings['preset_policies'])) {
            $settings['preset_policies'] = [];
        }
        $oldPolicies = $settings['preset_policies'];
        foreach (CoreEngine::BUNDLED_PRESETS as $fname) {
            $prev = is_array($oldPolicies[$fname] ?? null) ? $oldPolicies[$fname] : [];
            if (!empty($prev['deleted'])) {
                continue;
            }
            $inferred = CoreEngine::inferPresetCategories($fname);
            $gCat = in_array(($prev['game_category'] ?? ''), ['ffvn', 'ffth', 'ffmax'], true)
                ? (string)$prev['game_category']
                : (string)$inferred['game_category'];
            $fCat = in_array(($prev['feature_category'] ?? ''), ['aim', 'esp', 'modskin'], true)
                ? (string)$prev['feature_category']
                : (string)$inferred['feature_category'];

            $matchGame = $isDeleteAll || $targetGame === 'all' || $gCat === $targetGame;
            $matchFeat = $isDeleteAll || $targetFeat === 'all' || $fCat === $targetFeat;
            if ($matchGame && $matchFeat) {
                $prev['deleted'] = true;
                $settings['preset_policies'][$fname] = $prev;
                $deletedBundledCount++;
            }
        }

        if (isset($settings['custom_presets']) && is_array($settings['custom_presets'])) {
            $removedStored = [];
            foreach ($settings['custom_presets'] as $cid => $cp) {
                if (!is_array($cp)) {
                    unset($settings['custom_presets'][$cid]);
                    continue;
                }
                $gCat = in_array(($cp['game_category'] ?? ''), ['ffvn', 'ffth', 'ffmax'], true)
                    ? (string)$cp['game_category']
                    : 'ffvn';
                $fCat = in_array(($cp['feature_category'] ?? ''), ['aim', 'esp', 'modskin'], true)
                    ? (string)$cp['feature_category']
                    : 'aim';
                $matchGame = $isDeleteAll || $targetGame === 'all' || $gCat === $targetGame;
                $matchFeat = $isDeleteAll || $targetFeat === 'all' || $fCat === $targetFeat;
                if ($matchGame && $matchFeat) {
                    $stored = basename((string)($cp['stored_name'] ?? ''));
                    if ($stored !== '') {
                        $removedStored[] = $stored;
                    }
                    unset($settings['custom_presets'][$cid]);
                    $deletedRemoteCount++;
                }
            }
            foreach (array_unique($removedStored) as $stored) {
                $stillUsed = false;
                foreach ($settings['custom_presets'] as $other) {
                    if (is_array($other) && basename((string)($other['stored_name'] ?? '')) === $stored) {
                        $stillUsed = true;
                        break;
                    }
                }
                if (!$stillUsed && is_file(CUSTOM_PRESETS_DIR . '/' . $stored)) {
                    @unlink(CUSTOM_PRESETS_DIR . '/' . $stored);
                }
            }
        }

        $totalDeleted = $deletedRemoteCount + $deletedBundledCount;
        saveSettings($settings);
        $scopeLabel = $isDeleteAll ? 'TẤT CẢ danh mục' : (strtoupper($targetGame) . ($targetFeat !== 'all' ? ' • ' . strtoupper($targetFeat) : ''));
        addLog('PRESET_DELETE_BULK', $actor, "Xóa hàng loạt ({$scopeLabel}): {$deletedRemoteCount} file upload, {$deletedBundledCount} file có sẵn");
        $msg = $totalDeleted > 0
            ? "Đã xóa {$totalDeleted} file mod ({$deletedRemoteCount} file Server Upload + {$deletedBundledCount} file có sẵn trong App) ở {$scopeLabel}!"
            : "Không có file mod nào khớp trong {$scopeLabel} để xóa.";
    }

    elseif ($act === 'restore_bundled_preset') {
        $key = trim((string)($_POST['preset_key'] ?? ''));
        if ($key !== '' && in_array($key, CoreEngine::BUNDLED_PRESETS, true)) {
            $cur = is_array($settings['preset_policies'][$key] ?? null) ? $settings['preset_policies'][$key] : [];
            $cur['deleted'] = false;
            $settings['preset_policies'][$key] = $cur;
            saveSettings($settings);
            addLog('PRESET_RESTORE_BUNDLED', $actor, "Khôi phục file vào app: {$key}");
            $msg = "Đã khôi phục \"{$key}\" vào App iOS!";
        }
    }

    elseif ($act === 'restore_all_bundled_presets') {
        $restoredCount = 0;
        if (isset($settings['preset_policies']) && is_array($settings['preset_policies'])) {
            foreach ($settings['preset_policies'] as $fname => &$pol) {
                if (is_array($pol) && !empty($pol['deleted'])) {
                    $pol['deleted'] = false;
                    $restoredCount++;
                }
            }
            unset($pol);
        }
        saveSettings($settings);
        addLog('PRESET_RESTORE_ALL_BUNDLED', $actor, "Khôi phục toàn bộ {$restoredCount} file có sẵn vào app");
        $msg = "Đã khôi phục toàn bộ {$restoredCount} file có sẵn vào App iOS!";
    }

    elseif ($act === 'restore_ffth_presets') {
        $logsSnapshot = readJsonFile(LOGS_FILE, []);
        $loggedFfthIds = collectLoggedFfthPresetIds(is_array($logsSnapshot) ? $logsSnapshot : []);
        $movedCount = 0;

        if (!isset($settings['preset_policies']) || !is_array($settings['preset_policies'])) {
            $settings['preset_policies'] = [];
        }
        foreach (CoreEngine::BUNDLED_PRESETS as $fname) {
            $prev = is_array($settings['preset_policies'][$fname] ?? null) ? $settings['preset_policies'][$fname] : [];
            if (!empty($prev['deleted'])) continue;
            if (isPresetRecoverableToFfth('bundled', $fname, $prev, $loggedFfthIds)) {
                $prev['game_category'] = 'ffth';
                $settings['preset_policies'][$fname] = $prev;
                $movedCount++;
            }
        }

        if (isset($settings['custom_presets']) && is_array($settings['custom_presets'])) {
            foreach ($settings['custom_presets'] as $cid => &$cp) {
                if (!is_array($cp)) continue;
                if (isPresetRecoverableToFfth('remote', (string)$cid, $cp, $loggedFfthIds)) {
                    $cp['game_category'] = 'ffth';
                    $cp['target_bundle_id'] = 'com.dts.freefireth';
                    $curFile = (string)($cp['file_name'] ?? '');
                    if ($curFile !== '' && preg_match('/ff[_\s-]*vn/i', $curFile)) {
                        $cp['file_name'] = derivePresetVariantFileName($curFile, 'ffth');
                    }
                    $movedCount++;
                }
            }
            unset($cp);
        }

        saveSettings($settings);
        addLog('PRESET_RESTORE_FFTH', $actor, "Khôi phục {$movedCount} file mod FFTH về lại danh mục FFTH");
        $msg = $movedCount > 0
            ? "Đã chuyển lại {$movedCount} file mod về đúng tab FFTH (com.dts.freefireth)!"
            : 'Không phát hiện thêm file FFTH nào bị kẹt bên FFVN.';
    }

    elseif ($act === 'save_preset_policies') {
        $statusesIn = is_array($_POST['preset_status'] ?? null) ? $_POST['preset_status'] : [];
        $logModesIn = is_array($_POST['preset_log_mode'] ?? null) ? $_POST['preset_log_mode'] : [];
        $messagesIn = is_array($_POST['preset_message'] ?? null) ? $_POST['preset_message'] : [];
        $gamesIn = is_array($_POST['preset_game'] ?? null) ? $_POST['preset_game'] : [];
        $featuresIn = is_array($_POST['preset_feature'] ?? null) ? $_POST['preset_feature'] : [];
        $labelsIn = is_array($_POST['preset_label'] ?? null) ? $_POST['preset_label'] : [];
        $dlBlockedIn = is_array($_POST['preset_download_blocked'] ?? null) ? $_POST['preset_download_blocked'] : [];
        $oldPolicies = is_array($settings['preset_policies'] ?? null) ? $settings['preset_policies'] : [];
        $newPolicies = [];
        $maintCount = 0;
        $riskCount = 0;
        $dlBlockedCount = 0;

        foreach (CoreEngine::BUNDLED_PRESETS as $fname) {
            $prev = is_array($oldPolicies[$fname] ?? null) ? $oldPolicies[$fname] : [];
            $isDeleted = !empty($prev['deleted']);
            if ($isDeleted) {
                $newPolicies[$fname] = $prev;
                continue;
            }
            $rawSt = strtolower(trim((string)($statusesIn[$fname] ?? ($prev['status'] ?? 'stable'))));
            $st = in_array($rawSt, ['maintenance', 'risk'], true) ? $rawSt : 'stable';
            if ($st === 'maintenance') {
                $maintCount++;
            } elseif ($st === 'risk') {
                $riskCount++;
            }
            $inferred = CoreEngine::inferPresetCategories($fname);
            $gCat = in_array(($gamesIn[$fname] ?? ''), ['ffvn', 'ffth', 'ffmax'], true)
                ? (string)$gamesIn[$fname]
                : ($prev['game_category'] ?? $inferred['game_category']);
            $fCat = in_array(($featuresIn[$fname] ?? ''), ['aim', 'esp', 'modskin'], true)
                ? (string)$featuresIn[$fname]
                : ($prev['feature_category'] ?? $inferred['feature_category']);
            $customLabel = array_key_exists($fname, $labelsIn)
                ? trim((string)$labelsIn[$fname])
                : trim((string)($prev['label'] ?? ''));
            $defaultLabel = CoreEngine::PRESET_LABELS[$fname] ?? $fname;
            $rawLm = strtolower(trim((string)($logModesIn[$fname] ?? ($prev['log_mode'] ?? ''))));
            $lm = in_array($rawLm, ['log_thang', 'log_40'], true) ? $rawLm : '';
            $newPolicies[$fname] = [
                'status' => $st,
                'log_mode' => $lm,
                'message' => trim((string)($messagesIn[$fname] ?? ($prev['message'] ?? ''))),
                'game_category' => $gCat,
                'feature_category' => $fCat,
                'label' => ($customLabel === $defaultLabel) ? '' : $customLabel,
                'deleted' => false,
                'download_blocked' => !empty($dlBlockedIn[$fname]),
            ];
            if (!empty($newPolicies[$fname]['download_blocked'])) {
                $dlBlockedCount++;
            }
        }
        $settings['preset_policies'] = $newPolicies;

        if (isset($settings['custom_presets']) && is_array($settings['custom_presets'])) {
            foreach ($settings['custom_presets'] as $cid => &$cp) {
                if (!is_array($cp)) continue;
                $formKey = 'custom:' . $cid;
                $rawSt = strtolower(trim((string)($statusesIn[$formKey] ?? ($cp['status'] ?? 'stable'))));
                $st = in_array($rawSt, ['maintenance', 'risk'], true) ? $rawSt : 'stable';
                if ($st === 'maintenance') {
                    $maintCount++;
                } elseif ($st === 'risk') {
                    $riskCount++;
                }
                if (in_array(($gamesIn[$formKey] ?? ''), ['ffvn', 'ffth', 'ffmax'], true)) {
                    $newGame = (string)$gamesIn[$formKey];
                    $oldGame = (string)($cp['game_category'] ?? '');
                    $cp['game_category'] = $newGame;
                    if ($newGame !== $oldGame) {
                        if ($newGame === 'ffth') {
                            $cp['target_bundle_id'] = 'com.dts.freefireth';
                        } elseif ($newGame === 'ffvn') {
                            $cp['target_bundle_id'] = (($cp['target_bundle_id'] ?? '') === 'com.dts.freefireth')
                                ? 'com.garena.ffvn'
                                : ($cp['target_bundle_id'] ?? null);
                        } else {
                            $cp['target_bundle_id'] = null;
                        }
                    }
                }
                if (in_array(($featuresIn[$formKey] ?? ''), ['aim', 'esp', 'modskin'], true)) {
                    $cp['feature_category'] = (string)$featuresIn[$formKey];
                }
                if (array_key_exists($formKey, $labelsIn)) {
                    $lbl = trim((string)$labelsIn[$formKey]);
                    if ($lbl !== '') {
                        $cp['label'] = $lbl;
                    }
                }
                if (array_key_exists($formKey, $messagesIn)) {
                    $cp['message'] = trim((string)$messagesIn[$formKey]);
                }
                if (array_key_exists($formKey, $logModesIn)) {
                    $rawCustomLm = strtolower(trim((string)$logModesIn[$formKey]));
                    $cp['log_mode'] = in_array($rawCustomLm, ['log_thang', 'log_40'], true) ? $rawCustomLm : '';
                }
                $cp['status'] = $st;
                $cp['download_blocked'] = !empty($dlBlockedIn[$formKey]);
                if (!empty($cp['download_blocked'])) {
                    $dlBlockedCount++;
                }
            }
            unset($cp);
        }

        saveSettings($settings);
        addLog('PRESET_POLICY', $actor, 'Cập nhật trạng thái/danh mục ' . (count($newPolicies) + count($settings['custom_presets'] ?? [])) . " file mod (Bảo trì: {$maintCount} · Rủi ro: {$riskCount} · Chặn tải: {$dlBlockedCount})");
        $msgParts = [];
        if ($maintCount > 0) $msgParts[] = "{$maintCount} file Bảo trì";
        if ($riskCount > 0) $msgParts[] = "{$riskCount} file Rủi ro";
        if ($dlBlockedCount > 0) $msgParts[] = "{$dlBlockedCount} file Chặn tải";
        $msg = !empty($msgParts)
            ? 'Đã lưu cấu hình file mod (' . implode(' · ', $msgParts) . ').'
            : 'Đã lưu cấu hình & danh mục toàn bộ file mod!';
    }

    // 11. Quản lý Build Hash Manifests (Anti-Patch / Anti-Re-Sign)
    elseif ($act === 'add_build_manifest') {
        $pkgId = trim($_POST['package_id'] ?? '');
        $ver = trim($_POST['version'] ?? '');
        $bld = trim($_POST['build'] ?? '');
        $appHash = strtolower(trim($_POST['app_hash'] ?? ''));
        $secHash = strtolower(trim($_POST['sec_hash'] ?? ''));
        $note = trim($_POST['note'] ?? 'Manual entry');
        $channel = strtolower(trim($_POST['channel'] ?? 'esign'));
        if (!in_array($channel, ['esign', 'trollstore'], true)) {
            $channel = 'esign';
        }
        $channelLabel = ($channel === 'trollstore') ? 'TrollStore' : 'ESign IPA';
        if ($pkgId === '' || $ver === '' || !preg_match('/^[0-9a-f]{64}$/', $appHash) || !preg_match('/^[0-9a-f]{64}$/', $secHash)) {
            $error = 'Vui lòng nhập đúng Package ID, Version và đủ 64 ký tự hex SHA-256 cho App & Dylib.';
        } else {
            $manifests = getBuildManifests();
            $updated = false;
            foreach ($manifests as &$m) {
                $mChan = strtolower(trim((string)($m['channel'] ?? '')));
                if ($mChan === '') {
                    $mChan = (stripos((string)($m['note'] ?? ''), 'trollstore') !== false) ? 'trollstore' : 'esign';
                }
                if (strtolower($m['app_hash'] ?? '') === $appHash
                    && strtolower($m['sec_hash'] ?? '') === $secHash
                    && $mChan === $channel) {
                    $m['package_id'] = $pkgId;
                    $m['version'] = $ver;
                    $m['build'] = $bld;
                    $m['channel'] = $channel;
                    $m['active'] = true;
                    $m['revoked'] = false;
                    $m['deleted'] = false;
                    unset($m['deleted_at']);
                    $m['registered_at'] = date('Y-m-d H:i:s');
                    $m['note'] = $note;
                    $updated = true;
                    break;
                }
            }
            unset($m);
            if (!$updated) {
                $manifests[] = [
                    'package_id' => $pkgId,
                    'version' => $ver,
                    'build' => $bld,
                    'channel' => $channel,
                    'app_hash' => $appHash,
                    'sec_hash' => $secHash,
                    'active' => true,
                    'revoked' => false,
                    'registered_at' => date('Y-m-d H:i:s'),
                    'note' => $note,
                ];
            }
            saveBuildManifests($manifests);
            addLog('MANIFEST_ADD', $actor, "Thêm Build Hash [{$channelLabel}] {$pkgId} v{$ver}");
            $msg = "Đã đăng ký Build Hash [{$channelLabel}] cho {$pkgId} v{$ver}.";
        }
    }

    elseif ($act === 'toggle_manifest_revoke') {
        $idx = intval($_POST['manifest_idx'] ?? -1);
        $manifests = getBuildManifests();
        if (isset($manifests[$idx])) {
            $rev = !empty($manifests[$idx]['revoked']);
            $mChan = strtolower(trim((string)($manifests[$idx]['channel'] ?? '')));
            if ($mChan === '') {
                $mChan = (stripos((string)($manifests[$idx]['note'] ?? ''), 'trollstore') !== false) ? 'trollstore' : 'esign';
            }
            $chanLabel = ($mChan === 'trollstore') ? 'TrollStore' : 'ESign IPA';
            $manifests[$idx]['revoked'] = !$rev;
            $manifests[$idx]['active'] = $rev;
            saveBuildManifests($manifests);
            addLog('MANIFEST_TOGGLE', $actor, ($rev ? 'Khôi phục' : 'Thu hồi') . " build [{$chanLabel}] " . ($manifests[$idx]['version'] ?? ''));
            $msg = $rev ? "Đã khôi phục bản build [{$chanLabel}]." : "Đã thu hồi bản build [{$chanLabel}]!";
        }
    }

    elseif ($act === 'delete_manifest') {
        $idx = intval($_POST['manifest_idx'] ?? -1);
        $manifests = getBuildManifests();
        if (isset($manifests[$idx])) {
            $mChan = strtolower(trim((string)($manifests[$idx]['channel'] ?? '')));
            if ($mChan === '') {
                $mChan = (stripos((string)($manifests[$idx]['note'] ?? ''), 'trollstore') !== false) ? 'trollstore' : 'esign';
            }
            $chanLabel = ($mChan === 'trollstore') ? 'TrollStore' : 'ESign IPA';
            $verLabel = (string)($manifests[$idx]['version'] ?? '');
            $manifests[$idx]['deleted'] = true;
            $manifests[$idx]['active'] = false;
            $manifests[$idx]['revoked'] = true;
            $manifests[$idx]['deleted_at'] = date('Y-m-d H:i:s');
            saveBuildManifests($manifests);
            addLog('MANIFEST_RETIRE', $actor, "Đã xóa bản build [{$chanLabel}] v{$verLabel}");
            $msg = "Đã xóa bản build [{$chanLabel}] v{$verLabel}.";
        }
    }

    elseif ($act === 'bulk_manifest_action') {
        $bulkOp = trim((string)($_POST['bulk_op'] ?? ''));
        $rawIndices = $_POST['manifest_indices'] ?? [];
        if (!is_array($rawIndices)) {
            $rawIndices = [];
        }
        $uniqueIndices = [];
        foreach ($rawIndices as $ri) {
            if (is_numeric($ri)) {
                $ii = intval($ri);
                if ($ii >= 0) {
                    $uniqueIndices[$ii] = true;
                }
            }
        }
        $manifests = getBuildManifests();
        $affected = 0;
        if (!empty($uniqueIndices) && in_array($bulkOp, ['revoke', 'restore', 'delete'], true)) {
            foreach (array_keys($uniqueIndices) as $idx) {
                if (!isset($manifests[$idx]) || !empty($manifests[$idx]['deleted'])) {
                    continue;
                }
                if ($bulkOp === 'revoke') {
                    $manifests[$idx]['revoked'] = true;
                    $manifests[$idx]['active'] = false;
                } elseif ($bulkOp === 'restore') {
                    $manifests[$idx]['revoked'] = false;
                    $manifests[$idx]['active'] = true;
                } elseif ($bulkOp === 'delete') {
                    $manifests[$idx]['deleted'] = true;
                    $manifests[$idx]['active'] = false;
                    $manifests[$idx]['revoked'] = true;
                    $manifests[$idx]['deleted_at'] = date('Y-m-d H:i:s');
                }
                $affected++;
            }
            if ($affected > 0) {
                saveBuildManifests($manifests);
                if ($bulkOp === 'revoke') {
                    addLog('MANIFEST_BULK_REVOKE', $actor, "Thu hồi hàng loạt {$affected} bản dựng");
                    $msg = "Đã thu hồi {$affected} bản dựng đã chọn!";
                } elseif ($bulkOp === 'restore') {
                    addLog('MANIFEST_BULK_RESTORE', $actor, "Khôi phục hàng loạt {$affected} bản dựng");
                    $msg = "Đã khôi phục {$affected} bản dựng đã chọn.";
                } else {
                    addLog('MANIFEST_BULK_DELETE', $actor, "Xóa hàng loạt {$affected} bản dựng");
                    $msg = "Đã xóa {$affected} bản dựng đã chọn.";
                }
            } else {
                $err = "Không tìm thấy bản dựng hợp lệ để thực hiện thao tác.";
            }
        } else {
            $err = "Vui lòng tích chọn ít nhất 1 bản dựng.";
        }
    }

    elseif ($act === 'unban_hash_deny_devices') {
        $bannedSnapshot = getBannedDevices();
        $unbannedCount = 0;
        $restoredKeysCount = 0;
        foreach ($bannedSnapshot as $bdItem) {
            $reasonStr = (string)($bdItem['reason'] ?? '');
            if (stripos($reasonStr, 'Unrecognized __TEXT hash') !== false
                || stripos($reasonStr, 'Sec dylib hash mismatch') !== false) {
                $h = trim((string)($bdItem['hwid'] ?? ''));
                if ($h !== '' && unbanDeviceHwid($h)) {
                    $unbannedCount++;
                    $restoredKeysCount += count(unbanKeysLinkedToDevice($h));
                }
            }
        }
        if ($unbannedCount > 0) {
            addLog('UNBAN_HASH_FALSE_POSITIVE', $actor, "Mở Ban {$unbannedCount} thiết bị bị Auto-Ban do HASH_DENY / bản cũ (khôi phục {$restoredKeysCount} key)");
            $msg = "Đã Mở Ban {$unbannedCount} thiết bị bị khóa nhầm do HASH_DENY / bản cũ và khôi phục {$restoredKeysCount} Key liên kết!";
        } else {
            $msg = 'Không có thiết bị nào bị khóa bởi HASH_DENY / bản cũ.';
        }
    }

    // 12. Ban / Gỡ Ban thiết bị vĩnh viễn theo HWID máy
    elseif ($act === 'ban_device') {
        $hwidToBan = trim((string)($_POST['hwid'] ?? ''));
        $reason = trim((string)($_POST['reason'] ?? 'Vi phạm điều khoản sử dụng / Can thiệp hệ thống'));
        $sourceKey = trim((string)($_POST['source_key'] ?? ''));
        if ($hwidToBan === '') {
            $error = 'Vui lòng nhập mã HWID thiết bị cần Ban!';
        } else {
            banDeviceHwid($hwidToBan, $reason, $actor, $sourceKey);
            addLog('BAN_HWID', $actor, "Đã BAN thiết bị HWID {$hwidToBan} (Lý do: {$reason})", null, $hwidToBan);
            $msg = "Đã BAN vĩnh viễn thiết bị HWID: {$hwidToBan}!";
        }
    }

    elseif ($act === 'unban_device') {
        $hwidToUnban = trim((string)($_POST['hwid'] ?? ''));
        $restoreLinkedKeys = !empty($_POST['restore_linked_keys']);
        if ($hwidToUnban === '') {
            $error = 'Vui lòng nhập mã HWID thiết bị cần Mở Ban!';
        } else {
            $unbanRes = unbanDeviceHwidByQuery($hwidToUnban);
            if (!empty($unbanRes['ok'])) {
                $resolvedHwid = (string)($unbanRes['hwid'] ?? $hwidToUnban);
                $restoredKeys = $restoreLinkedKeys ? unbanKeysLinkedToDevice($resolvedHwid) : [];
                $extra = !empty($restoredKeys) ? ' · Mở khóa ' . count($restoredKeys) . ' key liên kết: ' . implode(', ', $restoredKeys) : '';
                addLog('UNBAN_HWID', $actor, "Đã gỡ Ban thiết bị HWID {$resolvedHwid}{$extra}", null, $resolvedHwid);
                $msg = "Đã Mở Ban cho thiết bị HWID: {$resolvedHwid}" . ($extra !== '' ? " ({$extra})" : '') . '!';
            } elseif (($unbanRes['reason'] ?? '') === 'ambiguous') {
                $error = 'Tiền tố HWID khớp ' . intval($unbanRes['count'] ?? 0) . ' thiết bị; vui lòng nhập thêm ký tự hoặc bấm Gỡ Ban trực tiếp trên bảng.';
            } else {
                $error = "Không tìm thấy HWID '{$hwidToUnban}' trong danh sách đang bị Ban.";
            }
        }
    }

    elseif ($act === 'unban_all_devices') {
        $bannedSnapshot = getBannedDevices();
        $restoreLinkedKeys = !empty($_POST['restore_linked_keys']);
        $removedCount = unbanAllDeviceHwids();
        $restoredTotal = 0;
        if ($restoreLinkedKeys && $removedCount > 0) {
            foreach ($bannedSnapshot as $bdItem) {
                $h = trim((string)($bdItem['hwid'] ?? ''));
                if ($h !== '') {
                    $restoredTotal += count(unbanKeysLinkedToDevice($h));
                }
            }
        }
        if ($removedCount > 0) {
            $extra = $restoredTotal > 0 ? " và mở khóa {$restoredTotal} key liên kết" : '';
            addLog('UNBAN_ALL_HWID', $actor, "Đã Mở Ban toàn bộ {$removedCount} thiết bị{$extra}");
            $msg = "Đã Mở Ban toàn bộ {$removedCount} thiết bị{$extra}!";
        } else {
            $msg = 'Danh sách thiết bị bị Ban đang trống.';
        }
    }

    // 13. Duyệt / Hủy duyệt miễn quét bảo mật theo HWID máy
    elseif ($act === 'approve_security_device') {
        $hwidToApprove = trim((string)($_POST['hwid'] ?? ''));
        $note = trim((string)($_POST['note'] ?? 'Đã duyệt bảo mật bởi Admin'));
        if ($hwidToApprove === '') {
            $error = 'Vui lòng nhập mã HWID thiết bị cần duyệt bảo mật!';
        } else {
            approveDeviceHwid($hwidToApprove, $note, $actor);
            addLog('APPROVE_SECURITY_HWID', $actor, "Đã duyệt miễn quét bảo mật cho HWID {$hwidToApprove}" . ($note !== '' ? " ({$note})" : ''), null, $hwidToApprove);
            $msg = "Đã duyệt bảo mật cho thiết bị HWID: {$hwidToApprove}! Máy này sẽ không bị quét bảo mật khi vào app.";
        }
    }

    elseif ($act === 'revoke_security_device') {
        $hwidToRevoke = trim((string)($_POST['hwid'] ?? ''));
        if ($hwidToRevoke !== '' && revokeApprovedDeviceHwid($hwidToRevoke)) {
            addLog('REVOKE_SECURITY_HWID', $actor, "Đã hủy duyệt bảo mật cho HWID {$hwidToRevoke}", null, $hwidToRevoke);
            $msg = "Đã hủy duyệt bảo mật cho thiết bị HWID: {$hwidToRevoke}!";
        }
    }

    // 14. Quản lý Sản Phẩm Xác Thực ServerKey (Mỗi sản phẩm = 1 API + Khóa mã hóa + Kho Key riêng)
    elseif ($act === 'create_product_auth') {
        try {
            $newProduct = ProductAuthVault::createProduct([
                'name' => (string)($_POST['product_name'] ?? ''),
                'key_prefix' => (string)($_POST['key_prefix'] ?? ''),
                'platform' => (string)($_POST['platform'] ?? 'all'),
                'bind_hwid' => !empty($_POST['bind_hwid']),
                'default_max_devices' => intval($_POST['default_max_devices'] ?? 1),
                'require_approval' => !empty($_POST['require_approval']),
                'latest_version' => (string)($_POST['latest_version'] ?? '1.0.0'),
                'min_version' => (string)($_POST['min_version'] ?? '1.0.0'),
                'download_url' => (string)($_POST['download_url'] ?? ''),
                'server_open' => true,
            ]);
            $_POST['product_id'] = $newProduct['product_id'];
            addLog('PRODUCT_AUTH_CREATE', $actor, "Tạo sản phẩm xác thực API: {$newProduct['name']} ({$newProduct['product_id']}) [{$newProduct['platform']}]");
            $msg = "Đã tạo sản phẩm \"{$newProduct['name']}\" ({$newProduct['product_id']}) hỗ trợ " . ProductAuthVault::formatPlatformLabel((string)$newProduct['platform']) . " kèm kho Key riêng!";
        } catch (Throwable $e) {
            $error = $e->getMessage();
        }
    }

    elseif ($act === 'update_product_auth') {
        $pid = ProductAuthVault::normalizeProductId((string)($_POST['product_id'] ?? ''));
        $updated = $pid !== '' ? ProductAuthVault::updateProduct($pid, [
            'name' => (string)($_POST['product_name'] ?? ''),
            'key_prefix' => (string)($_POST['key_prefix'] ?? ''),
            'platform' => (string)($_POST['platform'] ?? 'all'),
            'server_open' => !empty($_POST['server_open']),
            'bind_hwid' => !empty($_POST['bind_hwid']),
            'default_max_devices' => intval($_POST['default_max_devices'] ?? 1),
            'require_approval' => !empty($_POST['require_approval']),
            'force_update' => !empty($_POST['force_update']),
            'min_version' => (string)($_POST['min_version'] ?? '1.0.0'),
            'latest_version' => (string)($_POST['latest_version'] ?? '1.0.0'),
            'download_url' => (string)($_POST['download_url'] ?? ''),
            'paused_message' => (string)($_POST['paused_message'] ?? ''),
        ]) : null;
        if ($updated !== null) {
            addLog('PRODUCT_AUTH_UPDATE', $actor, "Cập nhật cấu hình sản phẩm {$updated['name']} ({$pid})");
            $msg = "Đã lưu thay đổi cho sản phẩm \"{$updated['name']}\"!";
        } else {
            $error = 'Không tìm thấy sản phẩm cần cập nhật.';
        }
    }

    elseif ($act === 'rotate_product_keys') {
        $pid = ProductAuthVault::normalizeProductId((string)($_POST['product_id'] ?? ''));
        $rotated = $pid !== '' ? ProductAuthVault::rotateProductCredentials($pid) : null;
        if ($rotated !== null) {
            addLog('PRODUCT_AUTH_ROTATE', $actor, "Xoay khóa mã hóa API sản phẩm {$rotated['name']} ({$pid})");
            $msg = "Đã tạo mới Mã xác thực + Khóa AES-256-GCM + Khóa HMAC cho \"{$rotated['name']}\". Hãy copy Prompt mới cập nhật sang sản phẩm!";
        } else {
            $error = 'Không tìm thấy sản phẩm.';
        }
    }

    elseif ($act === 'delete_product_auth') {
        $pid = ProductAuthVault::normalizeProductId((string)($_POST['product_id'] ?? ''));
        $existingProd = $pid !== '' ? ProductAuthVault::findProduct($pid) : null;
        if ($pid !== '' && ProductAuthVault::deleteProduct($pid)) {
            addLog('PRODUCT_AUTH_DELETE', $actor, "Xóa sản phẩm xác thực {$pid} (" . ($existingProd['name'] ?? '') . ")");
            $msg = "Đã xóa sản phẩm xác thực \"{$existingProd['name']}\" và kho Key riêng của nó.";
            unset($_POST['product_id']);
        } else {
            $error = 'Không thể xóa sản phẩm.';
        }
    }

    elseif ($act === 'create_product_keys') {
        $pid = ProductAuthVault::normalizeProductId((string)($_POST['product_id'] ?? ''));
        $prod = $pid !== '' ? ProductAuthVault::findProduct($pid) : null;
        if ($prod === null) {
            $error = 'Vui lòng chọn sản phẩm hợp lệ trước khi tạo Key.';
        } else {
            $createdList = ProductAuthVault::createKeys($prod, [
                'duration' => (string)($_POST['key_duration'] ?? '30d'),
                'role' => (string)($_POST['key_role'] ?? 'vip'),
                'quantity' => intval($_POST['quantity'] ?? 1),
                'max_devices' => intval($_POST['max_devices'] ?? ($prod['default_max_devices'] ?? 1)),
                'note' => (string)($_POST['key_note'] ?? ''),
            ]);
            $_SESSION['newly_created_product_id'] = $pid;
            $_SESSION['newly_created_product_keys'] = $createdList;
            addLog('PRODUCT_KEY_CREATE', $actor, "Tạo " . count($createdList) . " key cho {$prod['name']} ({$pid})");
            $msg = "Đã tạo " . count($createdList) . " Key mới trong kho riêng của \"{$prod['name']}\"!";
        }
    }

    elseif ($act === 'toggle_product_key_status') {
        $pid = ProductAuthVault::normalizeProductId((string)($_POST['product_id'] ?? ''));
        $keyCode = trim((string)($_POST['key'] ?? ''));
        $nextStatus = $pid !== '' ? ProductAuthVault::mutateKey($pid, $keyCode, function (&$keys, $idx, &$k, &$dirty) {
            $cur = strtolower(trim((string)($k['status'] ?? 'active')));
            $wasLocked = in_array($cur, ['revoked', 'banned', 'disabled'], true) || !empty($k['is_banned']);
            $next = $wasLocked ? 'active' : 'revoked';
            $k['status'] = $next;
            $k['is_banned'] = false;
            $dirty = true;
            return $next;
        }) : null;
        if ($nextStatus !== null) {
            addLog('PRODUCT_KEY_TOGGLE', $actor, "{$pid}: {$keyCode} -> {$nextStatus}");
            $msg = "Đã chuyển Key {$keyCode} sang: " . ($nextStatus === 'active' ? 'HOẠT ĐỘNG' : 'ĐÃ KHÓA');
        }
    }

    elseif ($act === 'toggle_product_key_approval') {
        $pid = ProductAuthVault::normalizeProductId((string)($_POST['product_id'] ?? ''));
        $keyCode = trim((string)($_POST['key'] ?? ''));
        $nextAppr = $pid !== '' ? ProductAuthVault::mutateKey($pid, $keyCode, function (&$keys, $idx, &$k, &$dirty) use ($actor) {
            $cur = isKeyDownloadApproved($k);
            $next = !$cur;
            $k['download_approved'] = $next;
            $k['download_approved_at'] = $next ? date('Y-m-d H:i:s') : null;
            $k['download_approved_by'] = $next ? $actor : null;
            $dirty = true;
            return $next;
        }) : null;
        if ($nextAppr !== null) {
            $msg = $nextAppr ? "Đã duyệt kích hoạt Key {$keyCode}!" : "Đã đưa Key {$keyCode} về chờ duyệt.";
        }
    }

    elseif ($act === 'reset_product_key') {
        $pid = ProductAuthVault::normalizeProductId((string)($_POST['product_id'] ?? ''));
        $keyCode = trim((string)($_POST['key'] ?? ''));
        $resetMode = strtolower(trim((string)($_POST['mode'] ?? 'hwid')));
        $res = $pid !== '' ? ProductAuthVault::mutateKey($pid, $keyCode, function (&$keys, $idx, &$k, &$dirty) use ($resetMode) {
            $k['devices'] = [];
            $k['hwid'] = null;
            if ($resetMode === 'full') {
                $k['is_used'] = false;
                $k['used_by'] = null;
                $k['used_at'] = null;
                $k['expiry_date'] = null;
                $k['expiry_ts'] = 0;
                $k['bonus_seconds'] = 0;
            }
            $dirty = true;
            return true;
        }) : null;
        if ($res) {
            addLog('PRODUCT_KEY_RESET', $actor, "{$pid}: Reset {$resetMode} {$keyCode}");
            $msg = $resetMode === 'full'
                ? "Đã Reset toàn bộ (máy + thời hạn) cho Key {$keyCode}!"
                : "Đã gỡ thiết bị HWID (đổi máy, giữ hạn) cho Key {$keyCode}!";
        }
    }

    elseif ($act === 'remove_product_key_device') {
        $pid = ProductAuthVault::normalizeProductId((string)($_POST['product_id'] ?? ''));
        $keyCode = trim((string)($_POST['key'] ?? ''));
        $hwidToRm = trim((string)($_POST['hwid'] ?? ''));
        $res = ($pid !== '' && $hwidToRm !== '') ? ProductAuthVault::mutateKey($pid, $keyCode, function (&$keys, $idx, &$k, &$dirty) use ($hwidToRm) {
            $nextDevs = [];
            $removed = false;
            foreach (($k['devices'] ?? []) as $dv) {
                if (strcasecmp(trim((string)($dv['hwid'] ?? '')), $hwidToRm) === 0) {
                    $removed = true;
                    continue;
                }
                $nextDevs[] = $dv;
            }
            if ($removed) {
                $k['devices'] = $nextDevs;
                $k['hwid'] = $nextDevs[0]['hwid'] ?? null;
                $dirty = true;
            }
            return $removed;
        }) : null;
        if ($res) {
            $msg = "Đã gỡ thiết bị {$hwidToRm} khỏi Key {$keyCode}.";
        }
    }

    elseif ($act === 'extend_product_key_hours') {
        $pid = ProductAuthVault::normalizeProductId((string)($_POST['product_id'] ?? ''));
        $keyCode = trim((string)($_POST['key'] ?? ''));
        $hours = floatval($_POST['hours'] ?? 24);
        $op = strtolower(trim((string)($_POST['time_op'] ?? 'add')));
        $deltaSecs = intval(round(abs($hours) * 3600)) * ($op === 'sub' ? -1 : 1);
        $res = ($pid !== '' && $deltaSecs !== 0) ? ProductAuthVault::mutateKey($pid, $keyCode, function (&$keys, $idx, &$k, &$dirty) use ($deltaSecs) {
            if (isKeyPermanentRecord($k)) {
                return 'permanent';
            }
            $now = time();
            if (!empty($k['is_used']) || !empty($k['devices'])) {
                $baseTs = max($now, resolveKeyExpiryTs($k));
                $newTs = max($now, $baseTs + $deltaSecs);
                $k['expiry_ts'] = $newTs;
                $k['expiry_date'] = date('Y-m-d H:i:s', $newTs);
            } else {
                $k['bonus_seconds'] = intval($k['bonus_seconds'] ?? 0) + $deltaSecs;
            }
            $dirty = true;
            return 'ok';
        }) : null;
        if ($res === 'ok') {
            $msg = "Đã " . ($op === 'sub' ? 'trừ' : 'cộng') . " " . abs($hours) . " giờ cho Key {$keyCode}.";
        } elseif ($res === 'permanent') {
            $error = "Key {$keyCode} là gói Vĩnh Viễn nên không điều chỉnh giờ.";
        }
    }

    elseif ($act === 'delete_product_key') {
        $pid = ProductAuthVault::normalizeProductId((string)($_POST['product_id'] ?? ''));
        $keyCode = strtoupper(trim((string)($_POST['key'] ?? '')));
        if ($pid !== '' && $keyCode !== '') {
            $vaultPath = ProductAuthVault::vaultFileForProduct($pid);
            $deleted = withLockedJson($vaultPath, [], function (&$keys, &$dirty) use ($keyCode) {
                $next = [];
                $removed = false;
                foreach ($keys as $item) {
                    if (strtoupper(trim((string)($item['key'] ?? ''))) === $keyCode) {
                        $removed = true;
                        continue;
                    }
                    $next[] = $item;
                }
                if ($removed) {
                    $keys = $next;
                    $dirty = true;
                }
                return $removed;
            });
            if ($deleted) {
                $msg = "Đã xóa Key {$keyCode} khỏi kho sản phẩm.";
            }
        }
    }

    // PRG Pattern (Post/Redirect/Get): Chuyển hướng trình duyệt sang GET để F5 không bao giờ bị tạo key lặp lại
    if (!empty($msg)) {
        $_SESSION['flash_msg'] = $msg;
    }
    if (!empty($error)) {
        $_SESSION['flash_error'] = $error;
    }

    $tabParam = 'keysTab';
    $returnTab = trim((string)($_POST['return_tab'] ?? ''));
    if (in_array($returnTab, ['keysTab', 'productsTab', 'securityTab', 'usersTab', 'settingsTab', 'logsTab'], true)) {
        $tabParam = $returnTab;
    } elseif (in_array($act, ['create_product_auth', 'update_product_auth', 'rotate_product_keys', 'delete_product_auth', 'create_product_keys', 'toggle_product_key_status', 'toggle_product_key_approval', 'reset_product_key', 'remove_product_key_device', 'extend_product_key_hours', 'delete_product_key'], true)) {
        $tabParam = 'productsTab';
    } elseif (in_array($act, ['add_user', 'delete_user', 'toggle_status', 'reset_hwid', 'kick_user_session', 'extend_user', 'generate_user_api_key', 'revoke_user_api_key', 'generate_master_approve_api_key', 'revoke_master_approve_api_key'], true)) {
        $tabParam = 'usersTab';
    } elseif (in_array($act, ['update_settings', 'reset_master_hwid', 'upload_app_bg', 'reset_app_bg'], true)) {
        $tabParam = 'settingsTab';
    } elseif (in_array($act, ['update_security_policy', 'toggle_block_file_downloads', 'update_fakelag_config', 'reset_fakelag_config', 'upsert_package_policy', 'delete_package_policy', 'save_preset_policies', 'upload_custom_preset', 'clone_custom_preset', 'restore_ffth_presets', 'delete_preset', 'delete_presets_bulk', 'restore_bundled_preset', 'restore_all_bundled_presets', 'add_build_manifest', 'toggle_manifest_revoke', 'delete_manifest', 'bulk_manifest_action', 'ban_device', 'unban_device', 'unban_all_devices', 'unban_hash_deny_devices', 'approve_security_device', 'revoke_security_device'], true)) {
        $tabParam = 'securityTab';
    }

    $redirectUrl = 'admin.php?tab=' . $tabParam;
    if ($tabParam === 'productsTab') {
        $redirPid = ProductAuthVault::normalizeProductId((string)($_POST['product_id'] ?? ''));
        if ($redirPid !== '') {
            $redirectUrl .= '&product_id=' . urlencode($redirPid);
        }
    }
    header('Location: ' . $redirectUrl);
    exit;
}

$allUsers = [];
$allKeys = [];
$allLogs = [];
$allManifests = [];
$presetPoliciesView = [];
$allBannedDevices = [];
$bannedHwidMap = [];
$allApprovedDevices = [];
$approvedHwidMap = [];
$pendingSecurityHwids = [];
$isServerOpenGlobal = !empty($settings['server_open']) && empty($settings['system_paused']);
$isDownloadGloballyBlocked = isFileDownloadGloballyBlocked($settings);
$blockDownloadMessageVal = getBlockDownloadMessage($settings);
$search = strtolower(trim($_GET['q'] ?? ''));
$keySearch = strtolower(trim($_GET['key_q'] ?? ''));
$filteredUsers = [];
$totalUsers = 0;
$activeUsers = 0;
$totalKeys = 0;
$unusedKeys = 0;
$nowTs = time();
$activeRunningKeysCount = 0;
$pendingApprovalKeysCount = 0;
$approvedDownloadKeysCount = 0;
$enteredPendingApprovalCount = 0;
$totalConnectedDevices = 0;
$sellerKeyStats = [];
$approverStats = [];
$approverKeysMap = [];
$allAuthProducts = [];
$selectedAuthProduct = null;
$selectedProductKeys = [];
$selectedProductStats = ['total_keys' => 0, 'unused_keys' => 0, 'active_keys' => 0, 'connected_devices' => 0, 'pending_approval' => 0];
$newlyCreatedProductId = (string)($_SESSION['newly_created_product_id'] ?? '');
$newlyCreatedProductKeys = $_SESSION['newly_created_product_keys'] ?? [];
unset($_SESSION['newly_created_product_id'], $_SESSION['newly_created_product_keys']);

if ($isLoggedIn) {
    $allAuthProducts = ProductAuthVault::getProducts();
    $requestedProdId = ProductAuthVault::normalizeProductId((string)($_GET['product_id'] ?? ''));
    if ($requestedProdId !== '') {
        foreach ($allAuthProducts as $ap) {
            if (($ap['product_id'] ?? '') === $requestedProdId) {
                $selectedAuthProduct = $ap;
                break;
            }
        }
    }
    if ($selectedAuthProduct === null && !empty($allAuthProducts)) {
        $selectedAuthProduct = $allAuthProducts[0];
    }
    if ($selectedAuthProduct !== null) {
        $selPid = (string)$selectedAuthProduct['product_id'];
        try {
            $selectedProductKeys = ProductAuthVault::getProductKeys($selPid);
            $selectedProductStats = ProductAuthVault::getProductStats($selPid);
        } catch (\Throwable $prodVaultErr) {
            $error = ($error !== '' ? $error . ' | ' : '') . "Lỗi đọc kho Key sản phẩm {$selPid}: " . $prodVaultErr->getMessage();
        }
    }
    $allUsers = getUsers();
    try {
        $allKeys = getKeys();
    } catch (\Throwable $keysErr) {
        $error = ($error !== '' ? $error . ' | ' : '') . 'Lỗi giải mã kho Key (keys.json): ' . $keysErr->getMessage();
        $allKeys = [];
    }
    $allLogs = readJsonFile(LOGS_FILE, []);
    usort($allLogs, static function ($a, $b) {
        $ta = intval($a['ts'] ?? strtotime((string)($a['time'] ?? '')));
        $tb = intval($b['ts'] ?? strtotime((string)($b['time'] ?? '')));
        return $tb <=> $ta;
    });
    $allManifests = getBuildManifests();
    $presetPoliciesView = CoreEngine::resolvePresetPolicies($settings);
    $allBannedDevices = getBannedDevices();

    if (isset($_GET['ajax_logs']) && $_GET['ajax_logs'] === '1') {
        $recentLogs = enrichSecurityLogsForAdmin(array_slice($allLogs, 0, 200), $allKeys);
        $activeBanCount = 0;
        foreach ($allBannedDevices as $bdRow) {
            if (!empty($bdRow['active'])) {
                $activeBanCount++;
            }
        }
        header('Content-Type: application/json; charset=utf-8');
        echo json_encode([
            'ok' => true,
            'server_time' => date('Y-m-d H:i:s'),
            'server_open' => $isServerOpenGlobal,
            'active_bans' => $activeBanCount,
            'total_logs' => count($allLogs),
            'logs' => $recentLogs,
        ], JSON_UNESCAPED_UNICODE | JSON_UNESCAPED_SLASHES);
        exit;
    }
    foreach ($allBannedDevices as $bd) {
        if (!empty($bd['active']) && !empty($bd['hwid'])) {
            $bannedHwidMap[strtolower(trim((string)$bd['hwid']))] = $bd;
        }
    }
    $allApprovedDevices = getApprovedDevices();
    foreach ($allApprovedDevices as $ad) {
        if (!empty($ad['active']) && !empty($ad['hwid'])) {
            $approvedHwidMap[strtolower(trim((string)$ad['hwid']))] = $ad;
        }
    }
    foreach ($allLogs as $lg) {
        $lgAct = strtoupper(trim((string)($lg['action'] ?? $lg['type'] ?? '')));
        if (!in_array($lgAct, ['CLIENT_TAMPER_FLAGS', 'HASH_DENY'], true)) {
            continue;
        }
        $lgHwid = trim((string)($lg['hwid'] ?? ''));
        $lgKey = strtolower($lgHwid);
        if ($lgHwid === '' || isset($approvedHwidMap[$lgKey]) || isset($bannedHwidMap[$lgKey]) || isset($pendingSecurityHwids[$lgKey])) {
            continue;
        }
        $pendingSecurityHwids[$lgKey] = [
            'hwid' => $lgHwid,
            'action' => $lgAct,
            'details' => (string)($lg['details'] ?? $lg['message'] ?? ''),
            'time' => (string)($lg['time'] ?? ''),
            'ip' => (string)($lg['ip'] ?? ''),
        ];
        if (count($pendingSecurityHwids) >= 12) {
            break;
        }
    }

    if (!empty($search)) {
        foreach ($allUsers as $u) {
            if (strpos(strtolower($u['username']), $search) !== false || strpos(strtolower($u['hwid'] ?? ''), $search) !== false) {
                $filteredUsers[] = $u;
            }
        }
    } else {
        $filteredUsers = $allUsers;
    }

    $totalUsers = count($allUsers);
    $activeUsers = count(array_filter($allUsers, function($u) { return !empty($u['is_active']); }));
    $totalKeys = count($allKeys);
    $unusedKeys = count(array_filter($allKeys, function($k) { return empty($k['is_used']); }));
    foreach ($allKeys as $k) {
        if (isKeyActiveNow($k, $nowTs)) {
            $activeRunningKeysCount++;
        }
        $isKeyDlApproved = isKeyDownloadApproved($k);
        $keyDevCount = isset($k['devices']) && is_array($k['devices']) ? count($k['devices']) : 0;
        $hasKeyPendingAttempt = !$isKeyDlApproved && is_array($k['pending_attempt'] ?? null) && !empty($k['pending_attempt']['hwid']);
        if (!$isKeyDlApproved) {
            $pendingApprovalKeysCount++;
            if ($hasKeyPendingAttempt || $keyDevCount > 0) {
                $enteredPendingApprovalCount++;
            }
        } else {
            $approvedDownloadKeysCount++;
        }
        if ($keyDevCount > 0) {
            $totalConnectedDevices += $keyDevCount;
        }
        $approvedByLower = strtolower(trim((string)($k['download_approved_by'] ?? '')));
        if ($approvedByLower !== '') {
            if (!isset($approverStats[$approvedByLower])) {
                $approverStats[$approvedByLower] = 0;
            }
            $approverStats[$approvedByLower]++;
            $expSummary = formatKeyExpiryInfo($k, $nowTs);
            $hwidSummaryList = [];
            if (!empty($k['devices']) && is_array($k['devices'])) {
                foreach ($k['devices'] as $dv) {
                    if (!empty($dv['hwid'])) {
                        $hwidSummaryList[] = (string)$dv['hwid'];
                    }
                }
            }
            if (!empty($k['pending_attempt']['hwid'])) {
                $hwidSummaryList[] = (string)$k['pending_attempt']['hwid'];
            }
            $approverKeysMap[$approvedByLower][] = [
                'key' => (string)($k['key'] ?? ''),
                'duration' => strip_tags(formatDurationLabel($k['duration'] ?? ($k['days'] ?? 30))),
                'role' => strtoupper((string)($k['role'] ?? 'vip')),
                'status' => strtolower((string)($k['status'] ?? 'active')),
                'life_state' => (string)($expSummary['state'] ?? ''),
                'life_label' => (string)($expSummary['label'] ?? ''),
                'approved_at' => (string)($k['download_approved_at'] ?? ''),
                'hwids' => implode(', ', array_unique($hwidSummaryList)),
            ];
        }
        if (str_starts_with($approvedByLower, 'seller:')) {
            $sName = substr($approvedByLower, 7);
            if ($sName !== '') {
                if (!isset($sellerKeyStats[$sName])) {
                    $sellerKeyStats[$sName] = ['total' => 0, 'active' => 0, 'revoked' => 0];
                }
                $sellerKeyStats[$sName]['total']++;
                $kSt = strtolower((string)($k['status'] ?? 'active'));
                if (in_array($kSt, ['banned', 'disabled', 'revoked'], true)) {
                    $sellerKeyStats[$sName]['revoked']++;
                } else {
                    $sellerKeyStats[$sName]['active']++;
                }
            }
        }
    }
    foreach ($allUsers as $uSeed) {
        if (strtolower((string)($uSeed['role'] ?? '')) === 'seller') {
            $sKey = 'seller:' . strtolower(trim((string)($uSeed['username'] ?? '')));
            if ($sKey !== 'seller:' && !isset($approverStats[$sKey])) {
                $approverStats[$sKey] = 0;
            }
        }
    }
    ksort($approverStats);
}
?>
<!DOCTYPE html>
<html lang="vi">
<head>
    <meta charset="UTF-8">
    <meta name="viewport" content="width=device-width, initial-scale=1.0">
    <title>Quản Trị Hệ Thống - <?= htmlspecialchars($settings['app_name']) ?></title>
    <link rel="preconnect" href="https://fonts.googleapis.com">
    <link rel="preconnect" href="https://fonts.gstatic.com" crossorigin>
    <link href="https://fonts.googleapis.com/css2?family=Plus+Jakarta+Sans:wght@300;400;500;600;700;800&display=swap" rel="stylesheet">
    <link rel="stylesheet" href="https://cdnjs.cloudflare.com/ajax/libs/font-awesome/6.5.1/css/all.min.css">
    <style>
        :root {
            --bg-base: #0a0b10;
            --bg-surface: #12141c;
            --bg-card: #181b26;
            --bg-input: #0e1017;
            --border-color: rgba(147, 51, 234, 0.2);
            --border-focus: #a855f7;
            --primary: #9333ea;
            --accent-cyan: #06b6d4;
            --accent-green: #10b981;
            --accent-red: #ef4444;
            --text-main: #f8fafc;
            --text-muted: #94a3b8;
            --radius-md: 10px;
            --radius-lg: 16px;
        }
        * { margin: 0; padding: 0; box-sizing: border-box; font-family: 'Plus Jakarta Sans', sans-serif; }
        body { background: var(--bg-base); color: var(--text-main); min-height: 100vh; font-size: 14px; }
        .login-wrap { min-height: 100vh; display: flex; align-items: center; justify-content: center; padding: 20px; }
        .login-box { width: 100%; max-width: 400px; background: var(--bg-surface); border: 1px solid var(--border-color); border-radius: var(--radius-lg); padding: 32px; box-shadow: 0 20px 40px rgba(0,0,0,0.6); }
        .admin-nav { background: var(--bg-surface); border-bottom: 1px solid var(--border-color); padding: 14px 24px; display: flex; justify-content: space-between; align-items: center; position: sticky; top: 0; z-index: 100; }
        .nav-brand { font-size: 18px; font-weight: 800; display: flex; align-items: center; gap: 10px; color: #fff; }
        .nav-links { display: flex; gap: 12px; align-items: center; }
        .nav-btn { background: rgba(255,255,255,0.06); border: 1px solid rgba(255,255,255,0.1); color: #cbd5e1; padding: 7px 14px; border-radius: var(--radius-md); text-decoration: none; font-size: 13px; font-weight: 600; transition: all 0.2s; }
        .nav-btn:hover { background: rgba(255,255,255,0.12); color: #fff; }
        .nav-btn.logout { color: #fca5a5; border-color: rgba(239,68,68,0.3); }
        .container { max-width: 1460px; margin: 0 auto; padding: 20px 24px; }
        .stats-grid { display: grid; grid-template-columns: repeat(auto-fit, minmax(220px, 1fr)); gap: 16px; margin-bottom: 24px; }
        .stat-card { background: var(--bg-surface); border: 1px solid var(--border-color); border-radius: var(--radius-md); padding: 18px 20px; display: flex; align-items: center; justify-content: space-between; }
        .stat-val { font-size: 26px; font-weight: 800; color: #fff; margin-top: 4px; }
        .stat-lbl { font-size: 12.5px; color: var(--text-muted); font-weight: 500; }
        .stat-icon { width: 44px; height: 44px; border-radius: 10px; display: flex; align-items: center; justify-content: center; font-size: 18px; }
        .icon-purple { background: rgba(147, 51, 234, 0.15); color: #c084fc; }
        .icon-green { background: rgba(16, 185, 129, 0.15); color: #34d399; }
        .icon-cyan { background: rgba(6, 182, 212, 0.15); color: #22d3ee; }
        .tabs { display: flex; gap: 8px; margin-bottom: 20px; border-bottom: 1px solid rgba(255,255,255,0.08); padding-bottom: 12px; overflow-x: auto; }
        .tab-btn { background: none; border: none; color: var(--text-muted); font-size: 14px; font-weight: 600; padding: 8px 16px; border-radius: var(--radius-md); cursor: pointer; transition: all 0.2s; white-space: nowrap; }
        .tab-btn.active { background: var(--primary); color: #fff; }
        .content-card { background: var(--bg-surface); border: 1px solid var(--border-color); border-radius: var(--radius-lg); padding: 22px; margin-bottom: 24px; }
        .card-header { display: flex; justify-content: space-between; align-items: center; margin-bottom: 18px; flex-wrap: wrap; gap: 12px; }
        .card-title { font-size: 16px; font-weight: 700; color: #f1f5f9; display: flex; align-items: center; gap: 8px; }
        .table-responsive { width: 100%; overflow-x: auto; }
        table { width: 100%; border-collapse: collapse; text-align: left; }
        th { background: rgba(255,255,255,0.03); color: var(--text-muted); font-weight: 600; font-size: 12px; padding: 11px 10px; border-bottom: 1px solid rgba(255,255,255,0.08); }
        td { padding: 11px 10px; border-bottom: 1px solid rgba(255,255,255,0.04); font-size: 12.5px; color: #cbd5e1; vertical-align: middle; }
        .keys-table th, .keys-table td { padding: 10px 8px; }
        .keys-table .code-box { padding: 4px 8px; font-size: 11.5px; letter-spacing: 0.2px; }
        tr:hover td { background: rgba(255,255,255,0.02); }
        .badge { display: inline-block; padding: 4px 10px; border-radius: 999px; font-size: 11px; font-weight: 700; }
        .badge-active { background: rgba(16, 185, 129, 0.15); color: #34d399; }
        .badge-blocked { background: rgba(239, 68, 68, 0.15); color: #f87171; }
        .badge-vip { background: rgba(147, 51, 234, 0.2); color: #c084fc; }
        .badge-member { background: rgba(148, 163, 184, 0.15); color: #cbd5e1; }
        .form-row { display: grid; grid-template-columns: repeat(auto-fit, minmax(200px, 1fr)); gap: 14px; margin-bottom: 16px; }
        .form-group { margin-bottom: 14px; }
        .form-label { display: block; font-size: 12.5px; font-weight: 600; color: #cbd5e1; margin-bottom: 6px; }
        .form-input, .form-select { width: 100%; background: var(--bg-input); border: 1px solid rgba(255,255,255,0.1); border-radius: var(--radius-md); padding: 10px 14px; color: #fff; font-size: 13.5px; outline: none; }
        .form-input:focus, .form-select:focus { border-color: var(--border-focus); }
        .btn { padding: 8px 14px; border-radius: var(--radius-md); font-size: 12.5px; font-weight: 600; cursor: pointer; border: none; display: inline-flex; align-items: center; gap: 6px; transition: all 0.2s; text-decoration: none; }
        .btn-primary { background: var(--primary); color: #fff; }
        .btn-primary:hover { background: #a855f7; }
        .btn-danger { background: rgba(239,68,68,0.2); color: #f87171; }
        .btn-danger:hover { background: #ef4444; color: #fff; }
        .btn-success { background: rgba(16,185,129,0.18); color: #34d399; border: 1px solid rgba(16,185,129,0.35); }
        .btn-success:hover { background: #10b981; color: #fff; }
        .btn-warning { background: rgba(245,158,11,0.18); color: #fbbf24; border: 1px solid rgba(245,158,11,0.35); }
        .btn-warning:hover { background: #f59e0b; color: #111827; }
        .btn-sm { padding: 5px 10px; font-size: 11.5px; }
        .hour-chip { background: rgba(6,182,212,0.12); color: #22d3ee; border: 1px solid rgba(6,182,212,0.28); border-radius: 6px; padding: 4px 9px; font-size: 11.5px; font-weight: 700; cursor: pointer; transition: all 0.15s; }
        .hour-chip:hover { background: rgba(6,182,212,0.28); color: #fff; }
        .extend-grid { display: grid; grid-template-columns: repeat(auto-fit, minmax(min(300px, 100%), 1fr)); gap: 16px; }
        .extend-subcard { background: rgba(255,255,255,0.025); border: 1px solid rgba(255,255,255,0.08); border-radius: var(--radius-md); padding: 16px; }
        .alert { padding: 12px 16px; border-radius: var(--radius-md); margin-bottom: 20px; font-size: 13.5px; }
        .alert-success { background: rgba(16,185,129,0.15); border: 1px solid #10b981; color: #6ee7b7; }
        .alert-error { background: rgba(239,68,68,0.15); border: 1px solid #ef4444; color: #fca5a5; }
        .code-box { font-family: ui-monospace, SFMono-Regular, Menlo, Monaco, Consolas, monospace; background: var(--bg-input); padding: 5px 10px; border-radius: 6px; font-size: 12px; color: #22d3ee; white-space: nowrap; display: inline-block; user-select: all; letter-spacing: 0.5px; border: 1px solid rgba(34, 211, 238, 0.2); }
    </style>
</head>
<body>

<?php if (!$isLoggedIn): ?>
    <div class="login-wrap">
        <div class="login-box" style="text-align: center;">
            <div style="margin-bottom: 16px;">
                <img src="assets/logo.png" alt="PHUCVN IPA DEV" style="width: 72px; height: 72px; border-radius: 50%; box-shadow: 0 0 25px rgba(168, 85, 247, 0.45); border: 2px solid rgba(168, 85, 247, 0.5);">
            </div>
            <h2 style="font-size: 22px; font-weight: 800; margin-bottom: 4px; color: #fff; letter-spacing: 0.5px;">PHUCVN IPA DEV</h2>
            <p style="font-size: 11px; font-weight: 700; color: #22d3ee; letter-spacing: 1.5px; text-transform: uppercase; margin-bottom: 22px;">Cổng Quản Trị Server Key iOS</p>

            <?php if (!empty($error)): ?>
                <div class="alert alert-error" style="text-align: left;"><?= htmlspecialchars($error) ?></div>
            <?php endif; ?>

            <form method="POST" id="adminLoginForm" style="text-align: left;">
                <?= csrfField() ?>
                <input type="hidden" name="action" value="admin_login">
                <input type="hidden" name="device_fp" id="adminDeviceFp" value="">
                <div class="form-group">
                    <label class="form-label"><i class="fa-solid fa-user-shield"></i> Tài khoản Quản Trị</label>
                    <input type="text" name="username" class="form-input" required autocomplete="username" placeholder="Nhập tài khoản admin">
                </div>
                <div class="form-group">
                    <label class="form-label"><i class="fa-solid fa-lock"></i> Mật khẩu Quản Trị</label>
                    <input type="password" name="password" class="form-input" required autocomplete="current-password" placeholder="Nhập mật khẩu admin">
                </div>
                <button type="submit" class="btn btn-primary" style="width: 100%; padding: 12px; justify-content: center; font-size: 14px; font-weight: 700; margin-top: 10px;">
                    <i class="fa-solid fa-right-to-bracket"></i> ĐĂNG NHẬP HỆ THỐNG
                </button>
            </form>
            <div style="margin-top: 14px; font-size: 11.5px; color: #94a3b8; background: rgba(6, 182, 212, 0.08); border: 1px solid rgba(6, 182, 212, 0.25); padding: 8px 10px; border-radius: 8px;">
                <i class="fa-solid fa-laptop-code" style="color: #22d3ee;"></i> Bảo mật 1 Thiết Bị: Mỗi tài khoản chỉ được phép đăng nhập cố định trên 1 thiết bị (HWID).
            </div>
            <div style="text-align: center; margin-top: 18px; border-top: 1px solid rgba(255,255,255,0.06); padding-top: 16px;">
                <a href="https://20-10.store/admin.php?tab=keysTab" target="_blank" style="color: #22d3ee; text-decoration: none; font-size: 12.5px; font-weight: 600;">
                    <i class="fa-solid fa-globe"></i> PHUCVN Server Key
                </a>
            </div>
        </div>
    </div>
    <script>
        (function() {
            function computeAdminDeviceFp() {
                var lid = '';
                try {
                    lid = localStorage.getItem('phucvn_srv_local_id') || '';
                    if (!lid) {
                        if (window.crypto && window.crypto.getRandomValues) {
                            var buf = new Uint8Array(16);
                            window.crypto.getRandomValues(buf);
                            lid = Array.from(buf, function(b) { return ('0' + b.toString(16)).slice(-2); }).join('');
                        } else {
                            lid = String(Date.now()) + '-' + Math.random().toString(36).slice(2) + '-' + Math.random().toString(36).slice(2);
                        }
                        localStorage.setItem('phucvn_srv_local_id', lid);
                    }
                } catch (e) {
                    lid = 'nolocal';
                }
                var tz = '';
                try { tz = Intl.DateTimeFormat().resolvedOptions().timeZone || ''; } catch (e) {}
                var fp = [
                    lid,
                    navigator.platform || '',
                    (screen && screen.width ? screen.width : 0) + 'x' + (screen && screen.height ? screen.height : 0),
                    navigator.hardwareConcurrency || 0,
                    tz
                ].join('|');
                var el = document.getElementById('adminDeviceFp');
                if (el) el.value = fp;
            }
            computeAdminDeviceFp();
            var form = document.getElementById('adminLoginForm');
            if (form) {
                form.addEventListener('submit', computeAdminDeviceFp);
            }
        })();
    </script>

<?php else: ?>
    <nav class="admin-nav">
        <div class="nav-brand">
            <i class="fa-solid fa-server" style="color: var(--primary);"></i>
            <span><?= htmlspecialchars($settings['app_name']) ?> <span style="font-size: 11px; color: var(--accent-cyan); font-weight: normal;">Control Center</span></span>
        </div>
        <div class="nav-links">
            <span style="font-size: 12.5px; color: #cbd5e1; display: inline-flex; align-items: center; gap: 6px; margin-right: 6px;">
                <i class="fa-solid fa-user-shield" style="color: #34d399;"></i>
                <strong style="color: #fff;"><?= htmlspecialchars($_SESSION['admin_current_user'] ?? $settings['admin_user']) ?></strong>
            </span>
            <a href="https://20-10.store/admin.php?tab=keysTab" target="_blank" class="nav-btn"><i class="fa-solid fa-globe"></i> PHUCVN</a>
            <a href="admin.php?action=logout" class="nav-btn logout"><i class="fa-solid fa-power-off"></i> Đăng Xuất</a>
        </div>
    </nav>

    <div class="container">
        <?php if (!empty($msg)): ?>
            <div class="alert alert-success"><i class="fa-solid fa-check"></i> <?= htmlspecialchars($msg) ?></div>
        <?php endif; ?>
        <?php if (!empty($error)): ?>
            <div class="alert alert-error"><i class="fa-solid fa-exclamation-triangle"></i> <?= htmlspecialchars($error) ?></div>
        <?php endif; ?>

        <!-- Stats Grid -->
        <div class="stats-grid">
            <div class="stat-card">
                <div>
                    <div class="stat-lbl">Tổng Tài Khoản</div>
                    <div class="stat-val"><?= $totalUsers ?></div>
                </div>
                <div class="stat-icon icon-purple"><i class="fa-solid fa-users"></i></div>
            </div>
            <div class="stat-card">
                <div>
                    <div class="stat-lbl">Kho Key Khả Dụng</div>
                    <div class="stat-val"><?= $unusedKeys ?> <span style="font-size: 13px; color: var(--text-muted); font-weight: normal;">/ <?= $totalKeys ?></span></div>
                </div>
                <div class="stat-icon icon-cyan"><i class="fa-solid fa-key"></i></div>
            </div>
            <div class="stat-card">
                <div>
                    <div class="stat-lbl">Thiết Bị Đang Kết Nối</div>
                    <div class="stat-val"><?= $totalConnectedDevices ?></div>
                </div>
                <div class="stat-icon icon-green"><i class="fa-solid fa-mobile-screen"></i></div>
            </div>
        </div>

        <!-- Navigation Tabs -->
        <div class="tabs">
            <button class="tab-btn active" onclick="switchTab('keysTab', this)">
                <i class="fa-solid fa-key"></i> Tạo & Quản Lý 5 Loại Key
                <?php if ($enteredPendingApprovalCount > 0): ?>
                    <span class="badge" style="background:rgba(249,115,22,0.24);color:#fb923c;border:1px solid rgba(249,115,22,0.55);margin-left:4px;"><?= $enteredPendingApprovalCount ?> đã nhập chờ duyệt</span>
                <?php endif; ?>
                <?php if ($pendingApprovalKeysCount > 0): ?>
                    <span class="badge" style="background:rgba(245,158,11,0.22);color:#fbbf24;border:1px solid rgba(245,158,11,0.45);margin-left:4px;"><?= $pendingApprovalKeysCount ?> chờ duyệt</span>
                <?php endif; ?>
            </button>
            <button class="tab-btn" onclick="switchTab('productsTab', this)">
                <i class="fa-solid fa-cubes"></i> Xác Thực Sản Phẩm (API)
                <?php if (!empty($allAuthProducts)): ?>
                    <span class="badge" style="background:rgba(34,211,238,0.2);color:#67e8f9;border:1px solid rgba(34,211,238,0.4);margin-left:4px;"><?= count($allAuthProducts) ?></span>
                <?php endif; ?>
            </button>
            <button class="tab-btn" onclick="switchTab('securityTab', this)">
                <i class="fa-solid fa-shield-halved"></i> Server & Cập Nhật
                <?php if (!$isServerOpenGlobal): ?>
                    <span class="badge badge-blocked" style="margin-left:4px;">CLOSED</span>
                <?php elseif ($isDownloadGloballyBlocked): ?>
                    <span class="badge badge-blocked" style="margin-left:4px;">CHẶN TẢI</span>
                <?php elseif (!empty($settings['force_update'])): ?>
                    <span class="badge" style="background:rgba(245,158,11,0.2);color:#fbbf24;margin-left:4px;">UPDATE</span>
                <?php endif; ?>
            </button>
            <button class="tab-btn" onclick="switchTab('usersTab', this)"><i class="fa-solid fa-users-gear"></i> Quản Lý Tài Khoản</button>
            <button class="tab-btn" onclick="switchTab('settingsTab', this)"><i class="fa-solid fa-sliders"></i> Cài Đặt Hệ Thống</button>
            <button class="tab-btn" onclick="switchTab('logsTab', this)"><i class="fa-solid fa-clock-rotate-left"></i> Nhật Ký Bảo Mật</button>
        </div>

        <!-- TAB 1: 5 LOẠI KEY -->
        <div id="keysTab" class="tab-pane">
            <?php
                $modskinAllowedDurSet = array_flip(getModSkin3DAllowedDurations($settings));
                $modskinDurChoices = [
                    '1h' => ['label' => '1 Giờ (1h)', 'icon' => '⚡', 'color' => '#94a3b8'],
                    '1d' => ['label' => '1 Ngày (1d)', 'icon' => '⭐', 'color' => '#fbbf24'],
                    '7d' => ['label' => '7 Ngày (7d)', 'icon' => '🔥', 'color' => '#38bdf8'],
                    '30d' => ['label' => '30 Ngày (30d)', 'icon' => '💎', 'color' => '#34d399'],
                    'permanent' => ['label' => 'Vĩnh Viễn (VV)', 'icon' => '👑', 'color' => '#c084fc'],
                ];
                $renderModSkinPolicyCard = static function(string $returnTabName) use ($modskinAllowedDurSet, $modskinDurChoices): void {
            ?>
            <div class="content-card" style="border: 1px solid rgba(168, 85, 247, 0.42); background: linear-gradient(180deg, rgba(168, 85, 247, 0.08) 0%, var(--bg-surface) 100%);">
                <div class="card-header">
                    <span class="card-title" style="color: #e9d5ff;">
                        <i class="fa-solid fa-wand-magic-sparkles" style="color: #c084fc;"></i> Quyền Tạo Mod Skin 3D Theo Số Ngày Key
                    </span>
                    <span class="badge" style="background: rgba(168,85,247,0.18); color: #d8b4fe; border: 1px solid rgba(168,85,247,0.38);">
                        Chỉ loại key được tích mới mở Studio
                    </span>
                </div>
                <form method="POST">
                    <?= csrfField() ?>
                    <input type="hidden" name="action" value="save_modskin_3d_durations">
                    <input type="hidden" name="return_tab" value="<?= htmlspecialchars($returnTabName) ?>">
                    <div style="display: flex; gap: 10px; flex-wrap: wrap; margin-bottom: 14px;">
                        <?php foreach ($modskinDurChoices as $durTok => $durMeta):
                            $isChecked = isset($modskinAllowedDurSet[$durTok]);
                        ?>
                            <label style="display: inline-flex; align-items: center; gap: 8px; padding: 10px 14px; border-radius: 10px; background: <?= $isChecked ? 'rgba(168,85,247,0.18)' : 'var(--bg-input)' ?>; border: 1px solid <?= $isChecked ? 'rgba(168,85,247,0.55)' : 'rgba(255,255,255,0.1)' ?>; cursor: pointer; font-weight: 700; font-size: 13px; color: <?= htmlspecialchars($durMeta['color']) ?>;">
                                <input type="checkbox" name="modskin_durations[]" value="<?= htmlspecialchars($durTok) ?>" <?= $isChecked ? 'checked' : '' ?> style="width: 16px; height: 16px; accent-color: #a855f7;">
                                <span><?= $durMeta['icon'] ?> <?= htmlspecialchars($durMeta['label']) ?></span>
                            </label>
                        <?php endforeach; ?>
                    </div>
                    <div style="display: flex; align-items: center; justify-content: space-between; gap: 12px; flex-wrap: wrap;">
                        <label style="display: inline-flex; align-items: center; gap: 8px; font-size: 12.5px; color: var(--text-muted); cursor: pointer;">
                            <input type="checkbox" name="apply_to_all_keys" value="1" checked style="accent-color: #a855f7;">
                            <span>Áp dụng ngay cho toàn bộ Key hiện có (bỏ ghi đè cũ; vẫn có thể bấm Bật/Tắt riêng từng Key ở bảng dưới)</span>
                        </label>
                        <button type="submit" class="btn btn-primary" style="background: linear-gradient(135deg, #9333ea, #06b6d4); font-weight: 700;">
                            <i class="fa-solid fa-floppy-disk"></i> Lưu Cấu Hình Key Được Tạo Mod 3D
                        </button>
                    </div>
                </form>
            </div>
            <?php
                };
                $renderBlockDownloadCard = static function(string $returnTabName) use ($isDownloadGloballyBlocked, $blockDownloadMessageVal): void {
            ?>
            <div class="content-card" style="border: 1px solid <?= $isDownloadGloballyBlocked ? 'rgba(239, 68, 68, 0.55)' : 'rgba(6, 182, 212, 0.35)' ?>; background: linear-gradient(180deg, <?= $isDownloadGloballyBlocked ? 'rgba(239, 68, 68, 0.11)' : 'rgba(6, 182, 212, 0.07)' ?> 0%, var(--bg-surface) 100%);">
                <div class="card-header">
                    <span class="card-title" style="color: <?= $isDownloadGloballyBlocked ? '#fca5a5' : '#67e8f9' ?>;">
                        <i class="fa-solid fa-cloud-arrow-down"></i> Chặn Tải File Xuống Ngay Trên ServerKey
                    </span>
                    <span class="badge <?= $isDownloadGloballyBlocked ? 'badge-blocked' : 'badge-active' ?>">
                        <?= $isDownloadGloballyBlocked ? 'ĐANG CHẶN TẢI FILE XUỐNG' : 'ĐANG CHO PHÉP TẢI FILE' ?>
                    </span>
                </div>
                <form method="POST" style="display:flex;gap:10px;align-items:flex-end;flex-wrap:wrap;justify-content:space-between;">
                    <?= csrfField() ?>
                    <input type="hidden" name="action" value="toggle_block_file_downloads">
                    <input type="hidden" name="return_tab" value="<?= htmlspecialchars($returnTabName) ?>">
                    <input type="hidden" name="block_file_downloads" value="<?= $isDownloadGloballyBlocked ? '0' : '1' ?>">
                    <div style="flex:1;min-width:260px;">
                        <label class="form-label">Thông báo khi ServerKey chặn tải file (áp dụng cho tải preset `.3105` &amp; xuất/tải ModSkin 3D)</label>
                        <input type="text" name="block_download_message" class="form-input" value="<?= htmlspecialchars($blockDownloadMessageVal) ?>" placeholder="VD: Hệ thống đang khóa tải file tạm thời...">
                    </div>
                    <button type="submit" class="btn <?= $isDownloadGloballyBlocked ? 'btn-success' : 'btn-danger' ?>" style="font-weight:700;height:40px;" onclick="return confirm('<?= $isDownloadGloballyBlocked ? 'MỞ LẠI quyền tải file xuống từ ServerKey cho các Key đã duyệt?' : 'BẬT CHẶN TẢI FILE XUỐNG? Mọi lượt tải file .3105 và ModSkin 3D từ ServerKey sẽ bị chặn ngay lập tức (vẫn giữ nguyên danh sách Key đã duyệt).' ?>');">
                        <i class="fa-solid <?= $isDownloadGloballyBlocked ? 'fa-lock-open' : 'fa-ban' ?>"></i>
                        <?= $isDownloadGloballyBlocked ? 'Mở Lại Cho Tải File' : 'Chặn Tải File Xuống Ngay' ?>
                    </button>
                </form>
            </div>
            <?php
                };
                $renderBlockDownloadCard('keysTab');
                $renderModSkinPolicyCard('keysTab');
            ?>
            <div class="content-card">
                <div class="card-header">
                    <span class="card-title"><i class="fa-solid fa-plus-circle"></i> Tạo Mã Key Bản Quyền (Tùy Chỉnh Giới Hạn Thiết Bị)</span>
                </div>
                <form method="POST">
                    <?= csrfField() ?>
                    <input type="hidden" name="action" value="create_key">
                    <div class="form-row">
                        <div>
                            <label class="form-label">Chọn Loại Thời Hạn</label>
                            <select name="key_duration" class="form-select" style="font-weight: 700; color: #22d3ee;">
                                <option value="1h">⚡ 1 Giờ (Dùng thử ngắn hạn)</option>
                                <option value="1d">⭐ 1 Ngày (24 Giờ)</option>
                                <option value="7d">🔥 7 Ngày (1 Tuần)</option>
                                <option value="30d" selected>💎 30 Ngày (1 Tháng)</option>
                                <option value="permanent">👑 Vĩnh Viễn (Lifetime Trọn Đời)</option>
                            </select>
                        </div>
                        <div>
                            <label class="form-label">Số Thiết Bị Tối Đa (Max Devices)</label>
                            <select name="max_devices" class="form-select" style="font-weight: 700; color: #34d399;">
                                <option value="1" selected>📱 1 Thiết bị (Mặc định)</option>
                                <option value="2">📱📱 2 Thiết bị (Gói 2 máy)</option>
                                <option value="3">📱 3 Thiết bị</option>
                                <option value="5">📱 5 Thiết bị</option>
                                <option value="10">📱 10 Thiết bị</option>
                                <option value="0">🌐 Không giới hạn thiết bị</option>
                            </select>
                        </div>
                        <div>
                            <label class="form-label">Gói Bản Quyền</label>
                            <select name="key_role" class="form-select">
                                <option value="vip">VIP Member (Toàn bộ tính năng)</option>
                                <option value="member">Thành Viên Thường</option>
                            </select>
                        </div>
                        <div>
                            <label class="form-label">Số Lượng Key Cần Tạo</label>
                            <input type="number" name="quantity" class="form-input" value="1" min="1" max="50">
                        </div>
                        <div>
                            <label class="form-label">Quyền Tạo Mod Skin 3D</label>
                            <select name="modskin_3d_mode" class="form-select" style="font-weight: 600; color: #c084fc;">
                                <option value="auto" selected>✨ Tự động theo cấu hình số ngày ở trên</option>
                                <option value="allow">✅ Luôn BẬT Tạo ModSkin 3D (kể cả 1h / 1d)</option>
                                <option value="deny">🚫 TẮT Tạo ModSkin 3D (bất kể thời hạn)</option>
                            </select>
                        </div>
                    </div>
                    <button type="submit" class="btn btn-primary"><i class="fa-solid fa-key"></i> Sinh Mã Key Ngay</button>
                </form>
            </div>

            <?php if (!empty($newlyCreatedKeys)): 
                $allKeysText = implode("\n", $newlyCreatedKeys);
            ?>
                <!-- BẢNG MÃ KEY VỪA TẠO & NÚT SAO CHÉP TẤT CẢ -->
                <div id="newlyCreatedKeysCard" class="content-card" style="border: 2px solid #a855f7; box-shadow: 0 0 30px rgba(168, 85, 247, 0.4); background: linear-gradient(180deg, rgba(168, 85, 247, 0.16) 0%, var(--bg-surface) 100%); margin-bottom: 24px;">
                    <div class="card-header" style="border-bottom: 1px solid rgba(168, 85, 247, 0.3); padding-bottom: 14px; margin-bottom: 16px;">
                        <div>
                            <span class="card-title" style="color: #f3e8ff; font-size: 17px; font-weight: 800;">
                                <i class="fa-solid fa-circle-check" style="color: #34d399; font-size: 20px;"></i>
                                Danh Sách <?= count($newlyCreatedKeys) ?> Mã Key Vừa Tạo Mới
                            </span>
                            <div style="font-size: 12.5px; color: var(--text-muted); margin-top: 5px;">
                                Thời hạn: <strong style="color: #38bdf8;"><?= htmlspecialchars($newlyCreatedMeta['duration'] ?? '') ?></strong> • 
                                Giới hạn: <strong style="color: #34d399;"><?= htmlspecialchars($newlyCreatedMeta['devices'] ?? '') ?></strong> • 
                                Gói: <span class="badge badge-vip"><?= htmlspecialchars($newlyCreatedMeta['role'] ?? 'VIP') ?></span>
                                <?php if (!empty($newlyCreatedMeta['modskin_3d'])): ?>
                                    • <strong style="color: #c084fc;"><?= htmlspecialchars($newlyCreatedMeta['modskin_3d']) ?></strong>
                                <?php endif; ?>
                            </div>
                        </div>

                        <div style="display: flex; gap: 8px; align-items: center; flex-wrap: wrap;">
                            <!-- NÚT DUYỆT NGAY CÁC KEY VỪA TẠO -->
                            <form method="POST" style="margin:0;">
                                <?= csrfField() ?>
                                <input type="hidden" name="action" value="approve_pending_keys_batch">
                                <input type="hidden" name="return_tab" value="keysTab">
                                <input type="hidden" name="target_keys" value="<?= htmlspecialchars($allKeysText) ?>">
                                <button type="submit" class="btn btn-success" style="padding: 9px 16px; font-size: 13px; font-weight: 700;">
                                    <i class="fa-solid fa-circle-check"></i> Duyệt Ngay <?= count($newlyCreatedKeys) ?> Key Này
                                </button>
                            </form>

                            <!-- NÚT SAO CHÉP TẤT CẢ KEY VỪA TẠO -->
                            <button type="button" class="btn btn-primary" id="copyAllKeysBtn" onclick="copyAllCreatedKeys()" style="background: linear-gradient(135deg, #9333ea, #06b6d4); font-weight: 700; padding: 9px 18px; font-size: 13.5px; box-shadow: 0 4px 15px rgba(147, 51, 234, 0.45); cursor: pointer;">
                                <i class="fa-solid fa-copy"></i> Sao Chép Tất Cả Key Vừa Tạo (<?= count($newlyCreatedKeys) ?>)
                            </button>

                            <button type="button" class="btn btn-sm" style="background: rgba(255,255,255,0.08); color: var(--text-muted);" onclick="document.getElementById('newlyCreatedKeysCard').style.display='none'" title="Đóng bảng này">
                                <i class="fa-solid fa-xmark"></i> Đóng
                            </button>
                        </div>
                    </div>

                    <!-- Khung xem nhanh danh sách key (mỗi key 1 dòng) -->
                    <div style="margin-bottom: 16px;">
                        <div style="display: flex; justify-content: space-between; align-items: center; margin-bottom: 6px;">
                            <label class="form-label" style="margin-bottom: 0; font-size: 11.5px; color: #cbd5e1;">
                                <i class="fa-solid fa-list"></i> Danh sách dạng văn bản (Click vào để bôi đen toàn bộ):
                            </label>
                            <span style="font-size: 11px; color: var(--text-muted);"><?= count($newlyCreatedKeys) ?> dòng</span>
                        </div>
                        <textarea id="allCreatedKeysTextarea" readonly style="width: 100%; height: <?= min(200, max(72, count($newlyCreatedKeys) * 26 + 22)) ?>px; background: rgba(0,0,0,0.45); border: 1px solid rgba(168, 85, 247, 0.3); border-radius: var(--radius-md); padding: 10px 14px; color: #22d3ee; font-family: ui-monospace, SFMono-Regular, Consolas, monospace; font-size: 13px; line-height: 1.6; resize: vertical; outline: none;" onclick="this.select();"><?= htmlspecialchars($allKeysText) ?></textarea>
                    </div>

                    <!-- Bảng chi tiết từng key vừa tạo -->
                    <div class="table-responsive" style="max-height: 320px; overflow-y: auto;">
                        <table>
                            <thead>
                                <tr>
                                    <th style="width: 50px;">STT</th>
                                    <th style="min-width: 250px;">MÃ KEY</th>
                                    <th>THỜI HẠN</th>
                                    <th>GIỚI HẠN MÁY</th>
                                    <th>GÓI</th>
                                    <th style="text-align: right;">THAO TÁC</th>
                                </tr>
                            </thead>
                            <tbody>
                                <?php foreach ($newlyCreatedKeys as $i => $nKey): ?>
                                    <tr>
                                        <td style="color: var(--text-muted); font-size: 12px; font-weight: 700;">#<?= $i + 1 ?></td>
                                        <td>
                                            <strong class="code-box" style="font-size: 13px; border-color: rgba(168, 85, 247, 0.45); color: #f3e8ff; background: rgba(147, 51, 234, 0.2);"><?= htmlspecialchars($nKey) ?></strong>
                                        </td>
                                        <td><strong style="color: #38bdf8;"><?= htmlspecialchars($newlyCreatedMeta['duration'] ?? '') ?></strong></td>
                                        <td><span style="color: #34d399; font-weight: 700;"><?= htmlspecialchars($newlyCreatedMeta['devices'] ?? '') ?></span></td>
                                        <td><span class="badge badge-vip"><?= htmlspecialchars($newlyCreatedMeta['role'] ?? 'VIP') ?></span></td>
                                        <td style="text-align: right;">
                                            <button type="button" class="btn btn-sm" style="padding: 5px 12px; background: rgba(255,255,255,0.08); color: #fff;" onclick="navigator.clipboard.writeText('<?= addslashes($nKey) ?>'); const o=this.innerHTML; this.innerHTML='<i class=\'fa-solid fa-check\' style=\'color: #34d399;\'></i> Đã chép'; setTimeout(()=>this.innerHTML=o, 1500);" title="Sao chép riêng key này">
                                                <i class="fa-regular fa-copy"></i> Sao chép
                                            </button>
                                        </td>
                                    </tr>
                                <?php endforeach; ?>
                            </tbody>
                        </table>
                    </div>
                </div>
            <?php endif; ?>

            <!-- CỘNG / TRỪ GIỜ CHO TẤT CẢ KEY ĐANG HOẠT ĐỘNG & KEY LẺ -->
            <div class="content-card" style="border-color: rgba(16, 185, 129, 0.28);">
                <div class="card-header">
                    <span class="card-title">
                        <i class="fa-solid fa-clock-rotate-left" style="color: #34d399;"></i> Điều Chỉnh Thời Gian Key (+ Cộng / - Trừ Hàng Loạt &amp; Key Lẻ)
                    </span>
                    <div style="display: flex; gap: 8px; flex-wrap: wrap;">
                        <span class="badge badge-active">
                            <i class="fa-solid fa-bolt"></i> Đang hoạt động: <?= $activeRunningKeysCount ?> key
                        </span>
                        <span class="badge" style="background: rgba(245,158,11,0.15); color: #fbbf24;">
                            <i class="fa-solid fa-sparkles"></i> Chưa kích hoạt: <?= $unusedKeys ?> key
                        </span>
                    </div>
                </div>

                <div class="extend-grid">
                    <!-- CỘT 1: CỘNG / TRỪ GIỜ TẤT CẢ KEY ĐANG HOẠT ĐỘNG -->
                    <div class="extend-subcard">
                        <div style="font-weight: 700; font-size: 14px; color: #34d399; margin-bottom: 6px; display: flex; align-items: center; gap: 6px;">
                            <i class="fa-solid fa-users-rays"></i> Cộng / Trừ Giờ Tất Cả Key Đang Hoạt Động
                        </div>
                        <p style="font-size: 12px; color: var(--text-muted); margin-bottom: 12px; line-height: 1.5;">
                            Cộng nối tiếp hoặc trừ bớt số giờ vào hạn hiện tại của toàn bộ <strong style="color: #fff;"><?= $activeRunningKeysCount ?> key</strong> đang chạy (còn hạn, không khóa, không vĩnh viễn).
                        </p>

                        <form method="POST" onsubmit="return confirmBulkExtend(this, <?= (int)$activeRunningKeysCount ?>);">
                            <?= csrfField() ?>
                            <input type="hidden" name="action" value="extend_all_active_keys">
                            <input type="hidden" name="return_tab" value="keysTab">

                            <div class="form-group" style="margin-bottom: 10px;">
                                <label class="form-label">Chọn nhanh / nhập số giờ cộng hoặc trừ</label>
                                <div style="display: flex; gap: 6px; flex-wrap: wrap; margin-bottom: 8px;">
                                    <?php foreach ([1, 2, 3, 6, 12, 24, 48, 72] as $presetH): ?>
                                        <button type="button" class="hour-chip" onclick="setQuickHours('bulkAddHoursInput', <?= $presetH ?>)"><?= $presetH ?>h</button>
                                    <?php endforeach; ?>
                                </div>
                                <div style="display: flex; gap: 8px; align-items: center;">
                                    <input type="number" id="bulkAddHoursInput" name="add_hours" class="form-input" value="2" min="0.1" max="8760" step="any" required style="font-weight: 700; color: #34d399;">
                                    <span style="color: var(--text-muted); font-size: 13px; white-space: nowrap;">giờ</span>
                                </div>
                            </div>

                            <label style="display: flex; align-items: center; gap: 8px; font-size: 12px; color: #cbd5e1; margin-bottom: 14px; cursor: pointer;">
                                <input type="checkbox" name="include_unused" value="1">
                                <span>Áp dụng cho cả key chưa kích hoạt (<?= $unusedKeys ?>) vào giờ dự phòng / điều chỉnh</span>
                            </label>

                            <div style="display: flex; gap: 8px;">
                                <button type="submit" name="time_op" value="add" onclick="this.form.dataset.submitOp='add'" class="btn btn-success" style="flex: 1; justify-content: center; padding: 10px 12px; font-weight: 700;">
                                    <i class="fa-solid fa-plus"></i> Cộng Giờ Hàng Loạt
                                </button>
                                <button type="submit" name="time_op" value="sub" onclick="this.form.dataset.submitOp='sub'" class="btn btn-danger" style="flex: 1; justify-content: center; padding: 10px 12px; font-weight: 700;">
                                    <i class="fa-solid fa-minus"></i> Trừ Giờ Hàng Loạt
                                </button>
                            </div>
                        </form>
                    </div>

                    <!-- CỘT 2: CỘNG / TRỪ GIỜ CHO KEY LẺ -->
                    <div class="extend-subcard">
                        <div style="font-weight: 700; font-size: 14px; color: #22d3ee; margin-bottom: 6px; display: flex; align-items: center; gap: 6px;">
                            <i class="fa-solid fa-key"></i> Cộng / Trừ Giờ Cho Key Lẻ
                        </div>
                        <p style="font-size: 12px; color: var(--text-muted); margin-bottom: 12px; line-height: 1.5;">
                            Key đang chạy sẽ cộng/trừ thẳng vào hạn hiện tại; key chưa kích hoạt điều chỉnh thời lượng dự phòng; key hết hạn cộng thêm từ bây giờ.
                        </p>

                        <form method="POST">
                            <?= csrfField() ?>
                            <input type="hidden" name="action" value="extend_key_hours">
                            <input type="hidden" name="return_tab" value="keysTab">

                            <div class="form-group" style="margin-bottom: 10px;">
                                <label class="form-label">Mã Key Lẻ Cần Điều Chỉnh</label>
                                <input type="text" id="singleExtendKeyInput" name="key" list="extendableKeysDatalist" class="form-input" placeholder="Nhập hoặc chọn mã PHUCVN-..." required autocomplete="off" style="font-family: ui-monospace, SFMono-Regular, Consolas, monospace; color: #22d3ee;">
                                <datalist id="extendableKeysDatalist">
                                    <?php foreach (array_reverse($allKeys) as $optK):
                                        if (isKeyPermanentRecord($optK)) continue;
                                        $optInfo = formatKeyExpiryInfo($optK, $nowTs);
                                    ?>
                                        <option value="<?= htmlspecialchars($optK['key']) ?>"><?= htmlspecialchars($optInfo['label']) ?></option>
                                    <?php endforeach; ?>
                                </datalist>
                            </div>

                            <div class="form-group" style="margin-bottom: 14px;">
                                <label class="form-label">Số giờ cộng hoặc trừ cho Key này</label>
                                <div style="display: flex; gap: 6px; flex-wrap: wrap; margin-bottom: 8px;">
                                    <?php foreach ([1, 2, 3, 6, 12, 24, 48, 72] as $presetH): ?>
                                        <button type="button" class="hour-chip" onclick="setQuickHours('singleAddHoursInput', <?= $presetH ?>)"><?= $presetH ?>h</button>
                                    <?php endforeach; ?>
                                </div>
                                <div style="display: flex; gap: 8px; align-items: center;">
                                    <input type="number" id="singleAddHoursInput" name="add_hours" class="form-input" value="2" min="0.1" max="8760" step="any" required style="font-weight: 700; color: #22d3ee;">
                                    <span style="color: var(--text-muted); font-size: 13px; white-space: nowrap;">giờ</span>
                                </div>
                            </div>

                            <div style="display: flex; gap: 8px;">
                                <button type="submit" name="time_op" value="add" class="btn btn-primary" style="flex: 1; justify-content: center; padding: 10px 12px; font-weight: 700;">
                                    <i class="fa-solid fa-plus"></i> Cộng Giờ Key Này
                                </button>
                                <button type="submit" name="time_op" value="sub" class="btn btn-danger" style="flex: 1; justify-content: center; padding: 10px 12px; font-weight: 700;">
                                    <i class="fa-solid fa-minus"></i> Trừ Giờ Key Này
                                </button>
                            </div>
                        </form>
                    </div>
                </div>
            </div>

            <div class="content-card">
                <div class="card-header">
                    <span class="card-title">
                        <i class="fa-solid fa-list-check"></i> Kho Mã Key Đã Tạo & Quản Lý Thiết Bị 
                        <span id="keyCountBadge" class="badge badge-member" style="font-size: 11.5px; margin-left: 8px;">
                            <?= count($allKeys) ?> key
                        </span>
                        <?php if (isKeysVaultEncryptedOnDisk()): ?>
                            <span class="badge badge-active" style="font-size: 10.5px; margin-left: 6px; background: rgba(16,185,129,0.16); color: #34d399; border: 1px solid rgba(16,185,129,0.38);" title="File keys.json trên máy chủ đã được mã hóa XChaCha20-Poly1305 để chống lộ khi bị dump">
                                <i class="fa-solid fa-shield-halved"></i> Mã hóa XChaCha20
                            </span>
                        <?php endif; ?>
                    </span>
                    <div style="display:flex;gap:8px;flex-wrap:wrap;align-items:center;">
                        <?php if ($enteredPendingApprovalCount > 0): ?>
                            <button type="button" class="btn btn-sm" onclick="filterEnteredPendingKeys()" style="background: rgba(249,115,22,0.18); color: #fb923c; border: 1px solid rgba(249,115,22,0.48); font-weight: 700;" title="Lọc ngay các key khách đã nhập trong App và đang chờ Admin duyệt">
                                <i class="fa-solid fa-bell"></i> Đã nhập · Chờ duyệt (<?= (int)$enteredPendingApprovalCount ?>)
                            </button>
                        <?php endif; ?>
                        <?php if ($pendingApprovalKeysCount > 0): ?>
                            <form method="POST" style="display:inline;" onsubmit="return confirm('Duyệt cho phép tải file AIM / Định vị / ModSkin cho toàn bộ <?= (int)$pendingApprovalKeysCount ?> key đang chờ?');">
                                <?= csrfField() ?>
                                <input type="hidden" name="action" value="approve_pending_keys_batch">
                                <input type="hidden" name="return_tab" value="keysTab">
                                <button type="submit" class="btn btn-success btn-sm">
                                    <i class="fa-solid fa-check-double"></i> Duyệt Tất Cả Key Chờ (<?= (int)$pendingApprovalKeysCount ?>)
                                </button>
                            </form>
                        <?php endif; ?>
                        <?php if ($approvedDownloadKeysCount > 0): ?>
                            <form method="POST" style="display:inline;" onsubmit="return confirm('KHÓA TẢI TẤT CẢ: Thu hồi quyền tải file AIM / Định vị / ModSkin của toàn bộ <?= (int)$approvedDownloadKeysCount ?> key đang được duyệt?');">
                                <?= csrfField() ?>
                                <input type="hidden" name="action" value="revoke_approved_keys_batch">
                                <input type="hidden" name="return_tab" value="keysTab">
                                <button type="submit" class="btn btn-sm" style="background: rgba(239,68,68,0.16); color: #f87171; border: 1px solid rgba(239,68,68,0.42); font-weight: 700;" title="Khóa quyền tải file của tất cả key đang được duyệt">
                                    <i class="fa-solid fa-lock"></i> Khóa Tải Tất Cả (<?= (int)$approvedDownloadKeysCount ?>)
                                </button>
                            </form>
                        <?php endif; ?>
                        <form method="POST" style="display:inline;" onsubmit="return confirm('Đặt lại quyền Tạo ModSkin 3D cho toàn bộ key theo mặc định (Chỉ bật 7 ngày, 30 ngày, Vĩnh viễn; Tắt 1 giờ, 1 ngày)?');">
                            <?= csrfField() ?>
                            <input type="hidden" name="action" value="reset_modskin_3d_defaults_batch">
                            <input type="hidden" name="return_tab" value="keysTab">
                            <button type="submit" class="btn btn-sm" style="background: rgba(168,85,247,0.18); color: #d8b4fe; border: 1px solid rgba(168,85,247,0.42); font-weight: 700;" title="Chỉ cho key 7d, 30d, Vĩnh viễn tạo ModSkin 3D">
                                <i class="fa-solid fa-wand-magic-sparkles"></i> Reset Mod3D (7d/30d/VV)
                            </button>
                        </form>
                        <form method="POST" style="display:inline;" onsubmit="return confirm('CẢNH BÁO: Reset toàn bộ thiết bị của TẤT CẢ các key trong hệ thống? Khách hàng sẽ được phép kích hoạt lại trên máy mới.');">
                            <?= csrfField() ?>
                            <input type="hidden" name="action" value="reset_all_keys">
                            <button type="submit" class="btn btn-warning btn-sm" title="Reset tất cả thiết bị của mọi key">
                                <i class="fa-solid fa-arrows-rotate"></i> Reset Tất Cả Thiết Bị
                            </button>
                        </form>
                    </div>
                </div>

                <!-- THANH TÌM KIẾM VÀ BỘ LỌC KEY THÔNG MINH -->
                <div style="background: rgba(255,255,255,0.02); border: 1px solid rgba(255,255,255,0.06); border-radius: var(--radius-md); padding: 12px 14px; margin-bottom: 18px; display: flex; gap: 10px; align-items: center; flex-wrap: wrap; justify-content: space-between;">
                    <div style="display: flex; gap: 10px; align-items: center; flex: 1; min-width: 260px; max-width: 520px; position: relative;">
                        <i class="fa-solid fa-magnifying-glass" style="position: absolute; left: 12px; color: var(--text-muted); font-size: 13px; pointer-events: none;"></i>
                        <input type="text" id="searchKeyInput" class="form-input" placeholder="Tìm theo mã key, HWID, người duyệt (vd: seller:ten)..." style="padding-left: 36px; padding-right: 32px; height: 38px; font-size: 13px;" value="<?= htmlspecialchars($keySearch) ?>" oninput="filterKeys()" autocomplete="off">
                        <button type="button" id="clearSearchKeyBtn" style="position: absolute; right: 10px; background: none; border: none; color: var(--text-muted); cursor: pointer; display: none; padding: 4px;" title="Xóa tìm kiếm" onclick="clearKeySearch()">
                            <i class="fa-solid fa-xmark"></i>
                        </button>
                    </div>

                    <div style="display: flex; gap: 8px; align-items: center; flex-wrap: wrap;">
                        <!-- Lọc trạng thái -->
                        <select id="filterKeyStatus" class="form-select" style="width: auto; height: 38px; font-size: 12.5px; padding: 0 12px;" onchange="filterKeys()">
                            <option value="all">⚡ Tất cả trạng thái</option>
                            <option value="entered_pending_approval">🔔 Đã nhập key · Chờ duyệt<?= $enteredPendingApprovalCount > 0 ? ' (' . (int)$enteredPendingApprovalCount . ')' : '' ?></option>
                            <option value="pending_approval">⏳ Chờ Admin duyệt tải file</option>
                            <option value="download_approved">✅ Đã duyệt tải file</option>
                            <option value="modskin_allowed">🎨 Được tạo ModSkin 3D</option>
                            <option value="modskin_denied">🔒 Khóa tạo ModSkin 3D</option>
                            <option value="running">🟢 Đang hoạt động (còn hạn)</option>
                            <option value="unused">✨ Chưa dùng (0 máy)</option>
                            <option value="in_use">📱 Đang dùng</option>
                            <option value="full">🔒 Đã đủ máy</option>
                            <option value="infinite">♾️ Vô hạn máy</option>
                            <option value="expired">⌛ Đã hết hạn</option>
                            <option value="revoked">🚫 Đã khóa</option>
                        </select>

                        <!-- Lọc gói -->
                        <select id="filterKeyRole" class="form-select" style="width: auto; height: 38px; font-size: 12.5px; padding: 0 12px;" onchange="filterKeys()">
                            <option value="all">🧩 Tất cả gói Key</option>
                            <option value="vip">VIP</option>
                            <option value="member">Member</option>
                        </select>

                        <!-- Lọc thời hạn -->
                        <select id="filterKeyDuration" class="form-select" style="width: auto; height: 38px; font-size: 12.5px; padding: 0 12px;" onchange="filterKeys()">
                            <option value="all">⏱️ Tất cả thời hạn</option>
                            <option value="permanent">Vĩnh Viễn</option>
                            <option value="30d">30 Ngày</option>
                            <option value="7d">7 Ngày</option>
                            <option value="1d">1 Ngày</option>
                            <option value="1h">1 Giờ</option>
                        </select>

                        <!-- Lọc theo người duyệt (Admin / Seller) -->
                        <select id="filterKeyApprover" class="form-select" style="width: auto; height: 38px; font-size: 12.5px; padding: 0 12px;" onchange="filterKeys()">
                            <option value="all">👤 Tất cả người duyệt</option>
                            <?php foreach ($approverStats as $apVal => $apCnt):
                                $apDisplay = str_starts_with($apVal, 'seller:')
                                    ? ('Seller: ' . substr($apVal, 7))
                                    : $apVal;
                            ?>
                                <option value="<?= htmlspecialchars($apVal) ?>">
                                    <?= htmlspecialchars($apDisplay) ?> (<?= (int)$apCnt ?> key)
                                </option>
                            <?php endforeach; ?>
                        </select>

                        <button type="button" class="btn btn-sm" onclick="resetKeyFilters()" style="height: 38px; background: rgba(255,255,255,0.06); color: var(--text-muted);" title="Làm mới bộ lọc">
                            <i class="fa-solid fa-rotate-left"></i>
                        </button>
                    </div>
                </div>

                <div class="table-responsive">
                    <table class="keys-table">
                        <thead>
                            <tr>
                                <th style="white-space: nowrap;">MÃ KEY</th>
                                <th style="white-space: nowrap;">LOẠI THỜI HẠN</th>
                                <th style="white-space: nowrap;">GÓI</th>
                                <th style="white-space: nowrap;">TRẠNG THÁI &amp; GIỚI HẠN</th>
                                <th>THIẾT BỊ ĐÃ KÍCH HOẠT (HWID / MÁY / iOS)</th>
                                <th style="white-space: nowrap;">NGÀY TẠO</th>
                                <th style="white-space: nowrap; text-align: right;">THAO TÁC</th>
                            </tr>
                        </thead>
                        <tbody id="keysTableBody">
                            <?php if (empty($allKeys)): ?>
                                <tr><td colspan="7" style="text-align: center; color: var(--text-muted); padding: 30px;">Chưa có mã key nào. Hãy chọn loại key ở trên để tạo.</td></tr>
                            <?php else: foreach (array_reverse($allKeys) as $k): 
                                $devCount = isset($k['devices']) && is_array($k['devices']) ? count($k['devices']) : 0;
                                $maxDev = isset($k['max_devices']) ? intval($k['max_devices']) : 1;
                                $hwidsJoined = '';
                                if (!empty($k['devices']) && is_array($k['devices'])) {
                                    $hwidsJoined = implode(' ', array_column($k['devices'], 'hwid'));
                                }
                                $statusSlug = 'in_use';
                                if ($maxDev === 0) {
                                    $statusSlug = 'infinite';
                                } elseif ($devCount === 0) {
                                    $statusSlug = 'unused';
                                } elseif ($devCount >= $maxDev) {
                                    $statusSlug = 'full';
                                }
                                $expInfo = formatKeyExpiryInfo($k, $nowTs);
                                $isDownloadApproved = isKeyDownloadApproved($k);
                                $isModSkin3DAllowed = isKeyModSkin3DAllowed($k, $settings);
                                $pendingAttempt = is_array($k['pending_attempt'] ?? null) ? $k['pending_attempt'] : null;
                                $hasPendingAttempt = !$isDownloadApproved && $pendingAttempt && !empty($pendingAttempt['hwid']);
                                $isEnteredPendingApproval = !$isDownloadApproved && ($hasPendingAttempt || $devCount > 0);
                                if ($pendingAttempt && !empty($pendingAttempt['hwid'])) {
                                    $hwidsJoined = trim($hwidsJoined . ' ' . $pendingAttempt['hwid']);
                                }
                                $approvedByRaw = trim((string)($k['download_approved_by'] ?? ''));
                                $approvedByLowerRow = strtolower($approvedByRaw);
                                $approvedAtRaw = trim((string)($k['download_approved_at'] ?? ''));
                                $isSellerApproved = str_starts_with($approvedByLowerRow, 'seller:');
                                $approverDisplayName = $isSellerApproved ? substr($approvedByRaw, 7) : $approvedByRaw;
                            ?>
                                <tr class="key-row" 
                                    data-key="<?= strtolower(htmlspecialchars($k['key'])) ?>"
                                    data-duration="<?= strtolower(htmlspecialchars($k['duration'] ?? ($k['days'] ?? ''))) ?>"
                                    data-role="<?= strtolower(htmlspecialchars($k['role'] ?? 'vip')) ?>"
                                    data-status="<?= $statusSlug ?>"
                                    data-life="<?= htmlspecialchars($expInfo['state']) ?>"
                                    data-approved="<?= $isDownloadApproved ? '1' : '0' ?>"
                                    data-approved-by="<?= strtolower(htmlspecialchars((string)($k['download_approved_by'] ?? ''))) ?>"
                                    data-modskin="<?= $isModSkin3DAllowed ? '1' : '0' ?>"
                                    data-entered-pending="<?= $isEnteredPendingApproval ? '1' : '0' ?>"
                                    data-hwids="<?= strtolower(htmlspecialchars($hwidsJoined)) ?>"
                                >
                                    <td style="white-space: nowrap;">
                                        <div style="display: inline-flex; align-items: center; gap: 6px;">
                                            <strong class="code-box"><?= htmlspecialchars($k['key']) ?></strong>
                                            <button type="button" class="btn btn-sm" style="padding: 4px 7px; background: rgba(255,255,255,0.06); color: var(--text-muted); border-radius: 5px;" title="Sao chép key" onclick="navigator.clipboard.writeText('<?= addslashes($k['key']) ?>'); const orig = this.innerHTML; this.innerHTML='<i class=\'fa-solid fa-check\' style=\'color: #34d399;\'></i>'; setTimeout(() => this.innerHTML = orig, 1500);">
                                                <i class="fa-regular fa-copy"></i>
                                            </button>
                                        </div>
                                        <div style="margin-top: 6px;">
                                            <?php if ($isDownloadApproved): ?>
                                                <?php if ($isSellerApproved): ?>
                                                    <button type="button" onclick="filterByApproverValue('<?= htmlspecialchars($approvedByLowerRow, ENT_QUOTES) ?>')" title="Bấm để lọc tất cả key do tài khoản này duyệt" style="display: inline-flex; align-items: center; gap: 5px; padding: 3px 8px; border-radius: 6px; background: rgba(168,85,247,0.18); border: 1px solid rgba(168,85,247,0.45); color: #e9d5ff; font-size: 11px; font-weight: 700; cursor: pointer;">
                                                        <i class="fa-solid fa-store" style="color: #c084fc;"></i>
                                                        Seller duyệt: <span style="color: #22d3ee;"><?= htmlspecialchars($approverDisplayName) ?></span>
                                                    </button>
                                                <?php elseif ($approverDisplayName !== ''): ?>
                                                    <button type="button" onclick="filterByApproverValue('<?= htmlspecialchars($approvedByLowerRow, ENT_QUOTES) ?>')" title="Bấm để lọc tất cả key do tài khoản này duyệt" style="display: inline-flex; align-items: center; gap: 5px; padding: 3px 8px; border-radius: 6px; background: rgba(56,189,248,0.14); border: 1px solid rgba(56,189,248,0.38); color: #bae6fd; font-size: 11px; font-weight: 700; cursor: pointer;">
                                                        <i class="fa-solid fa-user-shield" style="color: #38bdf8;"></i>
                                                        Admin duyệt: <span style="color: #fff;"><?= htmlspecialchars($approverDisplayName) ?></span>
                                                    </button>
                                                <?php else: ?>
                                                    <span style="display: inline-flex; align-items: center; gap: 5px; padding: 3px 8px; border-radius: 6px; background: rgba(16,185,129,0.12); border: 1px solid rgba(16,185,129,0.3); color: #6ee7b7; font-size: 11px; font-weight: 600;">
                                                        <i class="fa-solid fa-user-check"></i> Đã duyệt (Admin cũ)
                                                    </span>
                                                <?php endif; ?>
                                                <?php if ($approvedAtRaw !== ''): ?>
                                                    <div style="font-size: 10px; color: #64748b; margin-top: 3px;">
                                                        <i class="fa-regular fa-clock"></i> Duyệt lúc: <?= htmlspecialchars($approvedAtRaw) ?>
                                                    </div>
                                                <?php endif; ?>
                                            <?php else: ?>
                                                <span style="display: inline-flex; align-items: center; gap: 5px; padding: 3px 8px; border-radius: 6px; background: rgba(255,255,255,0.04); border: 1px solid rgba(255,255,255,0.08); color: #94a3b8; font-size: 10.5px;">
                                                    <i class="fa-regular fa-hourglass"></i> Chưa ai duyệt
                                                </span>
                                            <?php endif; ?>
                                        </div>
                                    </td>
                                    <td>
                                        <strong style="color: #38bdf8;">
                                            <?= formatDurationLabel($k['duration'] ?? ($k['days'] ?? 30)) ?>
                                        </strong>
                                        <div style="margin-top: 4px; font-size: 11.5px; font-weight: 700; color: <?= $expInfo['state'] === 'running' ? '#34d399' : ($expInfo['state'] === 'expired' || $expInfo['state'] === 'revoked' ? '#f87171' : ($expInfo['state'] === 'permanent' ? '#c084fc' : '#fbbf24')) ?>;">
                                            <?= htmlspecialchars($expInfo['label']) ?>
                                        </div>
                                        <?php if (!empty($expInfo['detail'])): ?>
                                            <div style="font-size: 10.5px; color: var(--text-muted); margin-top: 2px;">
                                                <?= htmlspecialchars($expInfo['detail']) ?>
                                            </div>
                                        <?php endif; ?>
                                        <?php if ($expInfo['state'] !== 'permanent' && $expInfo['state'] !== 'revoked'): ?>
                                            <form method="POST" style="display: inline-flex; align-items: center; gap: 4px; margin-top: 7px;" title="Cộng hoặc trừ giờ cho key lẻ này">
                                                <?= csrfField() ?>
                                                <input type="hidden" name="action" value="extend_key_hours">
                                                <input type="hidden" name="return_tab" value="keysTab">
                                                <input type="hidden" name="key" value="<?= htmlspecialchars($k['key']) ?>">
                                                <input type="number" name="add_hours" value="1" min="0.1" max="8760" step="any" class="form-input" style="width: 56px; height: 26px; padding: 2px 6px; font-size: 11px; text-align: center;">
                                                <button type="submit" name="time_op" value="add" class="btn btn-success btn-sm" style="padding: 3px 7px; font-size: 10.5px;" title="Cộng thêm giờ">
                                                    <i class="fa-solid fa-plus"></i> Giờ
                                                </button>
                                                <button type="submit" name="time_op" value="sub" class="btn btn-danger btn-sm" style="padding: 3px 7px; font-size: 10.5px;" title="Trừ bớt giờ">
                                                    <i class="fa-solid fa-minus"></i> Giờ
                                                </button>
                                            </form>
                                        <?php endif; ?>
                                    </td>
                                    <td>
                                        <span class="badge badge-vip"><?= strtoupper($k['role'] ?? 'VIP') ?></span>
                                    </td>
                                    <td>
                                        <?php if ($maxDev === 0): ?>
                                            <span class="badge" style="background: rgba(168,85,247,0.2); color:#c084fc;">
                                                <i class="fa-solid fa-infinity"></i> Vô hạn (<?= $devCount ?> máy)
                                            </span>
                                        <?php elseif ($devCount === 0): ?>
                                            <span class="badge badge-active"><i class="fa-solid fa-sparkles"></i> Chưa dùng (0/<?= $maxDev ?>)</span>
                                        <?php elseif ($devCount < $maxDev): ?>
                                            <span class="badge" style="background: rgba(6,182,212,0.15); color:#22d3ee;">
                                                <i class="fa-solid fa-mobile-screen"></i> Đang dùng (<?= $devCount ?>/<?= $maxDev ?>)
                                            </span>
                                        <?php else: ?>
                                            <span class="badge" style="background: rgba(239,68,68,0.2); color:#f87171;">
                                                <i class="fa-solid fa-lock"></i> Đã đủ (<?= $devCount ?>/<?= $maxDev ?>)
                                            </span>
                                        <?php endif; ?>

                                        <div style="margin-top: 6px; display: flex; flex-direction: column; gap: 4px; align-items: flex-start;">
                                            <?php if ($isDownloadApproved): ?>
                                                <span class="badge badge-active" style="font-size: 10px; background: rgba(16,185,129,0.16); color: #34d399; border: 1px solid rgba(16,185,129,0.35);">
                                                    <i class="fa-solid fa-cloud-arrow-down"></i> Đã duyệt tải AIM/ESP/ModSkin
                                                </span>
                                                <?php if ($approverDisplayName !== ''): ?>
                                                    <span style="font-size: 10.5px; color: #cbd5e1;">
                                                        Tài khoản duyệt:
                                                        <strong style="color: <?= $isSellerApproved ? '#22d3ee' : '#c084fc' ?>;">
                                                            <?= htmlspecialchars($isSellerApproved ? ('Seller · ' . $approverDisplayName) : ('Admin · ' . $approverDisplayName)) ?>
                                                        </strong>
                                                    </span>
                                                <?php endif; ?>
                                            <?php elseif ($isEnteredPendingApproval): ?>
                                                <span class="badge" style="font-size: 10px; background: rgba(249,115,22,0.20); color: #fb923c; border: 1px solid rgba(249,115,22,0.50); font-weight: 700;">
                                                    <i class="fa-solid fa-bell"></i> Đã nhập key · Chờ duyệt
                                                </span>
                                            <?php else: ?>
                                                <span class="badge" style="font-size: 10px; background: rgba(245,158,11,0.18); color: #fbbf24; border: 1px solid rgba(245,158,11,0.45);">
                                                    <i class="fa-solid fa-hourglass-half"></i> Chờ duyệt mới được tải file
                                                </span>
                                            <?php endif; ?>

                                            <?php if ($isModSkin3DAllowed): ?>
                                                <span class="badge" style="font-size: 10px; background: rgba(168,85,247,0.18); color: #d8b4fe; border: 1px solid rgba(168,85,247,0.40);">
                                                    <i class="fa-solid fa-wand-magic-sparkles"></i> ModSkin 3D: Cho phép
                                                </span>
                                            <?php else: ?>
                                                <span class="badge" style="font-size: 10px; background: rgba(148,163,184,0.12); color: #94a3b8; border: 1px solid rgba(148,163,184,0.28);">
                                                    <i class="fa-solid fa-lock"></i> ModSkin 3D: Chỉ 7d/30d/VV
                                                </span>
                                            <?php endif; ?>
                                        </div>

                                        <!-- Điều chỉnh số thiết bị tối đa trực tiếp -->
                                        <div style="margin-top: 8px;">
                                            <form method="POST" style="display:inline-flex; align-items:center; gap: 4px;" title="Đổi giới hạn thiết bị cho key này">
                                                <?= csrfField() ?>
                                                <input type="hidden" name="action" value="update_key_max_devices">
                                                <input type="hidden" name="key" value="<?= htmlspecialchars($k['key']) ?>">
                                                <select name="max_devices" class="form-select" style="padding: 3px 6px; font-size: 11px; width: auto; height: 26px;">
                                                    <option value="1" <?= $maxDev === 1 ? 'selected' : '' ?>>1 máy</option>
                                                    <option value="2" <?= $maxDev === 2 ? 'selected' : '' ?>>2 máy</option>
                                                    <option value="3" <?= $maxDev === 3 ? 'selected' : '' ?>>3 máy</option>
                                                    <option value="5" <?= $maxDev === 5 ? 'selected' : '' ?>>5 máy</option>
                                                    <option value="10" <?= $maxDev === 10 ? 'selected' : '' ?>>10 máy</option>
                                                    <option value="0" <?= $maxDev === 0 ? 'selected' : '' ?>>Vô hạn</option>
                                                </select>
                                                <button type="submit" class="btn btn-primary btn-sm" style="padding: 3px 7px; font-size: 10px;" title="Lưu số máy"><i class="fa-solid fa-floppy-disk"></i></button>
                                            </form>
                                        </div>
                                    </td>
                                    <td>
                                        <?php if (!$isDownloadApproved && $pendingAttempt && !empty($pendingAttempt['hwid'])): ?>
                                            <div style="background: rgba(245,158,11,0.10); border: 1px dashed rgba(245,158,11,0.45); border-radius: 6px; padding: 6px 8px; margin-bottom: 6px; font-size: 11px;">
                                                <div style="color: #fbbf24; font-weight: 700; margin-bottom: 2px;">
                                                    <i class="fa-solid fa-bell"></i> Máy đang chờ Admin duyệt:
                                                </div>
                                                <div style="font-family: monospace; color: #fde68a; word-break: break-all;">
                                                    <?= htmlspecialchars((string)$pendingAttempt['hwid']) ?>
                                                </div>
                                                <div style="color: var(--text-muted); font-size: 10px; margin-top: 2px;">
                                                    <?= htmlspecialchars(formatDeviceModel((string)($pendingAttempt['model'] ?? ''))) ?>
                                                    <?php if (!empty($pendingAttempt['ios'])): ?> · iOS <?= htmlspecialchars((string)$pendingAttempt['ios']) ?><?php endif; ?>
                                                    <?php if (!empty($pendingAttempt['at'])): ?> · <?= htmlspecialchars((string)$pendingAttempt['at']) ?><?php endif; ?>
                                                </div>
                                            </div>
                                        <?php endif; ?>
                                        <?php if (empty($k['devices'])): ?>
                                            <span style="color:#64748b; font-size: 12px;"><i class="fa-solid fa-circle-minus"></i> Chưa có máy nào</span>
                                        <?php else: ?>
                                            <div style="display: flex; flex-direction: column; gap: 6px; max-width: 380px; min-width: 0;">
                                                <?php foreach ($k['devices'] as $d):
                                                    $devHwid = trim((string)($d['hwid'] ?? ''));
                                                    $devHwidLower = strtolower($devHwid);
                                                    $banInfo = $bannedHwidMap[$devHwidLower] ?? null;
                                                    $approvedInfo = $approvedHwidMap[$devHwidLower] ?? null;
                                                    $devModel = trim((string)($d['model'] ?? ''));
                                                    $devIos = trim((string)($d['ios'] ?? ''));
                                                    $devModelLabel = formatDeviceModel($devModel);
                                                ?>
                                                    <div style="background: <?= $banInfo ? 'rgba(239,68,68,0.1)' : ($approvedInfo ? 'rgba(16,185,129,0.08)' : 'rgba(255,255,255,0.03)') ?>; border: 1px solid <?= $banInfo ? 'rgba(239,68,68,0.45)' : ($approvedInfo ? 'rgba(16,185,129,0.38)' : 'rgba(255,255,255,0.08)') ?>; border-radius: 6px; padding: 6px 8px; display: flex; justify-content: space-between; align-items: center; gap: 6px; min-width: 0;">
                                                        <div style="overflow: hidden; flex: 1; min-width: 0;">
                                                            <div style="font-family: monospace; font-size: 11px; color: <?= $banInfo ? '#f87171' : ($approvedInfo ? '#34d399' : '#38bdf8') ?>; text-overflow: ellipsis; overflow: hidden; white-space: nowrap;" title="<?= htmlspecialchars($devHwid) ?>">
                                                                <i class="fa-solid fa-mobile-screen-button"></i> <?= htmlspecialchars($devHwid) ?>
                                                                <?php if ($banInfo): ?>
                                                                    <span class="badge badge-blocked" style="font-size:9px;padding:2px 6px;margin-left:4px;">ĐÃ BAN</span>
                                                                <?php elseif ($approvedInfo): ?>
                                                                    <span class="badge badge-active" style="font-size:9px;padding:2px 6px;margin-left:4px;">MIỄN QUÉT BM</span>
                                                                <?php endif; ?>
                                                            </div>
                                                            <div style="font-size: 10px; color: #c084fc; margin-top: 2px; white-space: normal; overflow-wrap: anywhere; line-height: 1.35;" title="<?= htmlspecialchars($devModel !== '' ? $devModel : '') ?>">
                                                                <i class="fa-solid fa-mobile-screen"></i>
                                                                <?= htmlspecialchars($devModelLabel !== '' ? $devModelLabel : 'Không rõ máy') ?>
                                                                <?php if ($devIos !== ''): ?> · iOS <?= htmlspecialchars($devIos) ?><?php endif; ?>
                                                            </div>
                                                            <div style="font-size: 10px; color: var(--text-muted); margin-top: 2px;">
                                                                Kích hoạt: <?= htmlspecialchars($d['activated_at'] ?? 'N/A') ?>
                                                                <?php if ($banInfo && !empty($banInfo['reason'])): ?>
                                                                    · Lý do: <?= htmlspecialchars($banInfo['reason']) ?>
                                                                <?php elseif ($approvedInfo && !empty($approvedInfo['note'])): ?>
                                                                    · Duyệt BM: <?= htmlspecialchars($approvedInfo['note']) ?>
                                                                <?php endif; ?>
                                                            </div>
                                                        </div>
                                                        <div style="display:flex;gap:4px;flex-shrink:0;align-items:center;flex-wrap:wrap;justify-content:flex-end;">
                                                            <?php if (!$banInfo): ?>
                                                                <?php if ($approvedInfo): ?>
                                                                    <form method="POST" style="margin: 0;" onsubmit="return confirm('Hủy duyệt miễn quét bảo mật cho HWID này?');">
                                                                        <?= csrfField() ?>
                                                                        <input type="hidden" name="action" value="revoke_security_device">
                                                                        <input type="hidden" name="return_tab" value="keysTab">
                                                                        <input type="hidden" name="hwid" value="<?= htmlspecialchars($devHwid) ?>">
                                                                        <button type="submit" class="btn btn-sm" style="padding: 3px 6px; font-size: 10px; background: rgba(16,185,129,0.16); color: #34d399; border: 1px solid rgba(16,185,129,0.38);" title="Hủy duyệt miễn quét bảo mật"><i class="fa-solid fa-shield-halved"></i> Hủy BM</button>
                                                                    </form>
                                                                <?php else: ?>
                                                                    <form method="POST" style="margin: 0;">
                                                                        <?= csrfField() ?>
                                                                        <input type="hidden" name="action" value="approve_security_device">
                                                                        <input type="hidden" name="return_tab" value="keysTab">
                                                                        <input type="hidden" name="hwid" value="<?= htmlspecialchars($devHwid) ?>">
                                                                        <input type="hidden" name="note" value="Duyệt nhanh từ Key <?= htmlspecialchars($k['key']) ?>">
                                                                        <button type="submit" class="btn btn-sm" style="padding: 3px 6px; font-size: 10px; background: rgba(56,189,248,0.14); color: #38bdf8; border: 1px solid rgba(56,189,248,0.35);" title="Duyệt miễn quét bảo mật cho thiết bị này"><i class="fa-solid fa-shield-check"></i> Duyệt BM</button>
                                                                    </form>
                                                                <?php endif; ?>
                                                            <?php endif; ?>
                                                            <?php if ($banInfo): ?>
                                                                <form method="POST" style="margin: 0;" onsubmit="return confirm('Gỡ Ban cho thiết bị HWID này?');">
                                                                    <?= csrfField() ?>
                                                                    <input type="hidden" name="action" value="unban_device">
                                                                    <input type="hidden" name="return_tab" value="keysTab">
                                                                    <input type="hidden" name="hwid" value="<?= htmlspecialchars($devHwid) ?>">
                                                                    <button type="submit" class="btn btn-primary btn-sm" style="padding: 3px 6px; font-size: 10px;" title="Gỡ Ban HWID này"><i class="fa-solid fa-unlock"></i> Gỡ Ban</button>
                                                                </form>
                                                            <?php else: ?>
                                                                <form method="POST" style="margin: 0;" onsubmit="return promptBanReason(this, '<?= htmlspecialchars($devHwid, ENT_QUOTES) ?>');">
                                                                    <?= csrfField() ?>
                                                                    <input type="hidden" name="action" value="ban_device">
                                                                    <input type="hidden" name="return_tab" value="keysTab">
                                                                    <input type="hidden" name="hwid" value="<?= htmlspecialchars($devHwid) ?>">
                                                                    <input type="hidden" name="source_key" value="<?= htmlspecialchars($k['key']) ?>">
                                                                    <input type="hidden" name="reason" value="">
                                                                    <button type="submit" class="btn btn-sm" style="padding: 3px 6px; font-size: 10px; background: rgba(245,158,11,0.18); color: #fbbf24; border: 1px solid rgba(245,158,11,0.35);" title="Ban vĩnh viễn thiết bị theo HWID này"><i class="fa-solid fa-ban"></i> Ban</button>
                                                                </form>
                                                            <?php endif; ?>
                                                            <form method="POST" style="margin: 0;" onsubmit="return confirm('Ngắt kết nối thiết bị này? Máy này sẽ không còn quyền dùng key.');">
                                                                <?= csrfField() ?>
                                                                <input type="hidden" name="action" value="remove_key_device">
                                                                <input type="hidden" name="key" value="<?= htmlspecialchars($k['key']) ?>">
                                                                <input type="hidden" name="hwid" value="<?= htmlspecialchars($devHwid) ?>">
                                                                <button type="submit" class="btn btn-danger btn-sm" style="padding: 3px 6px; font-size: 10px;" title="Xóa thiết bị này (Kick máy)"><i class="fa-solid fa-xmark"></i> Xóa</button>
                                                            </form>
                                                        </div>
                                                    </div>
                                                <?php endforeach; ?>
                                            </div>
                                        <?php endif; ?>
                                    </td>
                                    <td style="font-size: 11px; color: var(--text-muted); white-space: nowrap;">
                                        <?php $createdTs = !empty($k['created_at']) ? strtotime((string)$k['created_at']) : false; ?>
                                        <?php if ($createdTs !== false): ?>
                                            <div><?= date('d/m/Y', $createdTs) ?></div>
                                            <div style="font-size: 10.5px; color: #64748b;"><?= date('H:i:s', $createdTs) ?></div>
                                        <?php else: ?>
                                            <?= htmlspecialchars($k['created_at'] ?? 'N/A') ?>
                                        <?php endif; ?>
                                    </td>
                                    <td style="white-space: nowrap; text-align: right;">
                                        <div style="display: inline-flex; align-items: center; gap: 4px; flex-wrap: nowrap;">
                                            <form method="POST" style="margin: 0;">
                                                <?= csrfField() ?>
                                                <input type="hidden" name="action" value="<?= $isDownloadApproved ? 'revoke_key_download' : 'approve_key_download' ?>">
                                                <input type="hidden" name="return_tab" value="keysTab">
                                                <input type="hidden" name="key" value="<?= htmlspecialchars($k['key']) ?>">
                                                <?php if ($isDownloadApproved): ?>
                                                    <button type="submit" class="btn btn-sm" style="padding: 5px 8px; background: rgba(148,163,184,0.16); color: #cbd5e1;" title="Hủy duyệt quyền tải file của Key này">
                                                        <i class="fa-solid fa-lock"></i> Khóa tải
                                                    </button>
                                                <?php else: ?>
                                                    <button type="submit" class="btn btn-success btn-sm" style="padding: 5px 10px; font-weight: 700;" title="Duyệt Key này để App được phép tải AIM / Định vị / ModSkin">
                                                        <i class="fa-solid fa-circle-check"></i> Duyệt Key
                                                    </button>
                                                <?php endif; ?>
                                            </form>
                                            <form method="POST" style="margin: 0;">
                                                <?= csrfField() ?>
                                                <input type="hidden" name="action" value="<?= $isModSkin3DAllowed ? 'revoke_key_modskin_3d' : 'approve_key_modskin_3d' ?>">
                                                <input type="hidden" name="return_tab" value="keysTab">
                                                <input type="hidden" name="key" value="<?= htmlspecialchars($k['key']) ?>">
                                                <?php if ($isModSkin3DAllowed): ?>
                                                    <button type="submit" class="btn btn-sm" style="padding: 5px 8px; background: rgba(168,85,247,0.18); color: #d8b4fe; border: 1px solid rgba(168,85,247,0.38);" title="Tắt quyền Tạo ModSkin 3D cho Key này">
                                                        <i class="fa-solid fa-wand-magic-sparkles"></i> Tắt Mod3D
                                                    </button>
                                                <?php else: ?>
                                                    <button type="submit" class="btn btn-sm" style="padding: 5px 8px; background: rgba(148,163,184,0.14); color: #cbd5e1; border: 1px solid rgba(148,163,184,0.30);" title="Bật quyền Tạo ModSkin 3D cho Key này (kể cả key 1h / 1d)">
                                                        <i class="fa-solid fa-wand-magic-sparkles"></i> Bật Mod3D
                                                    </button>
                                                <?php endif; ?>
                                            </form>
                                            <?php $isKeyRevoked = in_array(strtolower(trim((string)($k['status'] ?? 'active'))), ['revoked', 'banned', 'disabled'], true) || !empty($k['is_banned']); ?>
                                            <form method="POST" style="margin: 0;">
                                                <?= csrfField() ?>
                                                <input type="hidden" name="action" value="toggle_key_status">
                                                <input type="hidden" name="return_tab" value="keysTab">
                                                <input type="hidden" name="key" value="<?= htmlspecialchars($k['key']) ?>">
                                                <button type="submit" class="btn btn-sm <?= $isKeyRevoked ? 'btn-success' : 'btn-danger' ?>" style="padding: 5px 8px;" title="<?= $isKeyRevoked ? 'Mở khóa Key' : 'Khóa/Thu hồi Key' ?>">
                                                    <i class="fa-solid <?= $isKeyRevoked ? 'fa-unlock' : 'fa-ban' ?>"></i><?= $isKeyRevoked ? ' Mở khóa' : '' ?>
                                                </button>
                                            </form>
                                            <form method="POST" style="margin: 0;" onsubmit="return confirm('Reset mã key <?= htmlspecialchars($k['key']) ?>? Toàn bộ thiết bị đã liên kết sẽ bị xóa và thời hạn sẽ được làm mới.');">
                                                <?= csrfField() ?>
                                                <input type="hidden" name="action" value="reset_key">
                                                <input type="hidden" name="key" value="<?= htmlspecialchars($k['key']) ?>">
                                                <button type="submit" class="btn btn-warning btn-sm" style="padding: 5px 8px;" title="Reset Key (xóa máy & làm mới)"><i class="fa-solid fa-arrows-rotate"></i> Reset</button>
                                            </form>
                                            <form method="POST" style="margin: 0;" onsubmit="return confirm('Xóa vĩnh viễn key này?');">
                                                <?= csrfField() ?>
                                                <input type="hidden" name="action" value="delete_key">
                                                <input type="hidden" name="key" value="<?= htmlspecialchars($k['key']) ?>">
                                                <button type="submit" class="btn btn-danger btn-sm" style="padding: 5px 8px;" title="Xóa key"><i class="fa-solid fa-trash"></i></button>
                                            </form>
                                        </div>
                                    </td>
                                </tr>
                            <?php endforeach; endif; ?>
                            <tr id="noKeyMatchRow" style="display: none;">
                                <td colspan="7" style="text-align: center; color: var(--text-muted); padding: 32px;">
                                    <i class="fa-solid fa-magnifying-glass" style="font-size: 20px; margin-bottom: 8px; display: block; color: #64748b;"></i>
                                    Không tìm thấy mã key nào phù hợp với điều kiện tìm kiếm.
                                </td>
                            </tr>
                        </tbody>
                    </table>
                </div>
            </div>
        </div>

        <!-- TAB PRODUCTS: MULTI-PRODUCT ENCRYPTED AUTH & ISOLATED KEY VAULTS -->
        <div id="productsTab" class="tab-pane" style="display: none;">
            <?php
                $prodScheme = (!empty($_SERVER['HTTPS']) && $_SERVER['HTTPS'] !== 'off') ? 'https' : 'http';
                $prodHost = trim((string)($_SERVER['HTTP_HOST'] ?? '20-10.store'));
                $prodBasePath = rtrim(str_replace('\\', '/', dirname((string)($_SERVER['SCRIPT_NAME'] ?? '/admin.php'))), '/');
                $productApiEndpoint = $prodScheme . '://' . $prodHost . ($prodBasePath === '' ? '' : $prodBasePath) . '/api_product.php';
            ?>
            <div class="content-card" style="border: 1px solid rgba(34, 211, 238, 0.35);">
                <div class="card-header">
                    <span class="card-title" style="color: #67e8f9;">
                        <i class="fa-solid fa-cube"></i> Tạo Sản Phẩm Xác Thực ServerKey Mới (Mỗi sản phẩm = 1 API + Khóa mã hóa + Kho Key riêng)
                    </span>
                </div>
                <form method="POST">
                    <?= csrfField() ?>
                    <input type="hidden" name="action" value="create_product_auth">
                    <input type="hidden" name="return_tab" value="productsTab">
                    <div class="form-row">
                        <div>
                            <label class="form-label">Tên sản phẩm cần gắn xác thực</label>
                            <input type="text" name="product_name" class="form-input" required placeholder="VD: Tool Auto Reg FF / App Mod PC...">
                        </div>
                        <div>
                            <label class="form-label">Tiền tố Key riêng (để trống tự tạo)</label>
                            <input type="text" name="key_prefix" class="form-input" maxlength="10" placeholder="VD: TOOLFF">
                        </div>
                        <div>
                            <label class="form-label">Nền tảng hỗ trợ (ADR · iOS · PC)</label>
                            <select name="platform" class="form-select">
                                <option value="all" selected>Android + iOS + PC (Tất cả)</option>
                                <option value="pc">PC (Windows / macOS / Linux)</option>
                                <option value="ios">iOS (iPhone / iPad)</option>
                                <option value="android">Android (APK)</option>
                            </select>
                        </div>
                        <div>
                            <label class="form-label">Ghim cứng thiết bị HWID / Key</label>
                            <select name="default_max_devices" class="form-select">
                                <option value="1" selected>1 Thiết bị (Ghim cứng 1 máy)</option>
                                <option value="2">2 Thiết bị / Key</option>
                                <option value="3">3 Thiết bị / Key</option>
                                <option value="5">5 Thiết bị / Key</option>
                                <option value="0">Không giới hạn thiết bị</option>
                            </select>
                        </div>
                    </div>
                    <div class="form-row">
                        <div>
                            <label class="form-label">Phiên bản đầu tiên</label>
                            <input type="text" name="latest_version" class="form-input" value="1.0.0" placeholder="1.0.0">
                        </div>
                        <div style="grid-column: span 2;">
                            <label class="form-label">Link tải xuống sản phẩm (Download URL — gắn ngay khi tạo hoặc sửa sau)</label>
                            <input type="url" name="download_url" class="form-input" placeholder="https://... (VD: link tải file PC / APK / IPA cho app & AI sử dụng)">
                        </div>
                    </div>
                    <div style="display:flex;gap:18px;flex-wrap:wrap;align-items:center;margin-bottom:14px;">
                        <label style="display:inline-flex;align-items:center;gap:8px;font-size:12.5px;color:#cbd5e1;cursor:pointer;">
                            <input type="checkbox" name="bind_hwid" value="1" checked style="accent-color:#22d3ee;">
                            Bật khóa cứng HWID (mỗi máy PC / Android / iOS bị ghim cố định vào Key, máy khác sẽ bị chặn)
                        </label>
                        <label style="display:inline-flex;align-items:center;gap:8px;font-size:12.5px;color:#cbd5e1;cursor:pointer;">
                            <input type="checkbox" name="require_approval" value="1" style="accent-color:#a855f7;">
                            Bắt buộc Admin bấm duyệt Key trước khi dùng
                        </label>
                    </div>
                    <button type="submit" class="btn btn-primary" style="background: linear-gradient(135deg, #06b6d4, #6366f1); font-weight: 700;">
                        <i class="fa-solid fa-plus"></i> Tạo Sản Phẩm &amp; Cấp Mã Xác Thực API
                    </button>
                </form>
            </div>

            <div class="content-card">
                <div class="card-header">
                    <span class="card-title"><i class="fa-solid fa-layer-group"></i> Chọn Sản Phẩm Để Quản Lý &amp; Lấy Mã Cho AI (<?= count($allAuthProducts) ?>)</span>
                </div>
                <?php if (empty($allAuthProducts)): ?>
                    <div style="text-align:center;color:var(--text-muted);padding:28px;">
                        Chưa có sản phẩm xác thực nào. Hãy nhập tên sản phẩm ở khung phía trên để tạo API, mã khóa mã hóa AES-256-GCM + HMAC-SHA256 và kho Key riêng!
                    </div>
                <?php else: ?>
                    <div style="display:grid;grid-template-columns:repeat(auto-fill,minmax(250px,1fr));gap:12px;">
                        <?php foreach ($allAuthProducts as $apItem):
                            $apId = (string)$apItem['product_id'];
                            $isSelectedProd = ($selectedAuthProduct !== null && ($selectedAuthProduct['product_id'] ?? '') === $apId);
                            $apStats = ($isSelectedProd) ? $selectedProductStats : ProductAuthVault::getProductStats($apId);
                            $isProdOpen = !empty($apItem['server_open']);
                            $apPlat = ProductAuthVault::normalizeProductPlatform((string)($apItem['platform'] ?? 'all'));
                            $apPlatBadge = match ($apPlat) {
                                'pc' => 'PC',
                                'ios' => 'iOS',
                                'android' => 'ADR',
                                default => 'ADR · iOS · PC',
                            };
                            $apBind = !empty($apItem['bind_hwid']);
                            $apMaxDev = max(0, intval($apItem['default_max_devices'] ?? 1));
                            $apHasDl = trim((string)($apItem['download_url'] ?? '')) !== '';
                        ?>
                            <a href="admin.php?tab=productsTab&amp;product_id=<?= urlencode($apId) ?>"
                               style="text-decoration:none;display:block;padding:13px 14px;border-radius:12px;border:1px solid <?= $isSelectedProd ? 'rgba(34,211,238,0.75)' : 'rgba(255,255,255,0.1)' ?>;background:<?= $isSelectedProd ? 'rgba(6,182,212,0.14)' : 'rgba(15,23,42,0.55)' ?>;">
                                <div style="display:flex;align-items:center;justify-content:space-between;gap:8px;margin-bottom:6px;">
                                    <strong style="color:#fff;font-size:14px;"><?= htmlspecialchars((string)$apItem['name']) ?></strong>
                                    <span class="badge <?= $isProdOpen ? 'badge-active' : 'badge-blocked' ?>" style="font-size:10px;">
                                        <?= $isProdOpen ? 'MỞ' : 'TẠM DỪNG' ?>
                                    </span>
                                </div>
                                <div style="display:flex;gap:5px;flex-wrap:wrap;margin-bottom:6px;">
                                    <span class="badge" style="font-size:9.5px;background:rgba(56,189,248,0.15);color:#7dd3fc;"><?= $apPlatBadge ?></span>
                                    <span class="badge" style="font-size:9.5px;background:<?= $apBind ? 'rgba(16,185,129,0.16);color:#34d399;' : 'rgba(245,158,11,0.16);color:#fbbf24;' ?>">
                                        <?= $apBind ? ('Ghim ' . ($apMaxDev > 0 ? "{$apMaxDev} máy" : 'HWID')) : 'Không ghim HWID' ?>
                                    </span>
                                    <?php if ($apHasDl): ?>
                                        <span class="badge" style="font-size:9.5px;background:rgba(168,85,247,0.18);color:#e9d5ff;">Có link tải</span>
                                    <?php endif; ?>
                                </div>
                                <div style="font-size:11px;color:#38bdf8;font-family:monospace;margin-bottom:8px;">
                                    <?= htmlspecialchars($apId) ?> · Prefix: <?= htmlspecialchars((string)($apItem['key_prefix'] ?? 'PRD')) ?>-
                                </div>
                                <div style="display:flex;gap:10px;font-size:11.5px;color:var(--text-muted);flex-wrap:wrap;">
                                    <span>Khả dụng: <strong style="color:#34d399;"><?= intval($apStats['unused_keys']) ?></strong>/<?= intval($apStats['total_keys']) ?></span>
                                    <span>Đang chạy: <strong style="color:#fbbf24;"><?= intval($apStats['active_keys']) ?></strong></span>
                                    <span>Máy: <strong style="color:#c084fc;"><?= intval($apStats['connected_devices']) ?></strong></span>
                                </div>
                            </a>
                        <?php endforeach; ?>
                    </div>
                <?php endif; ?>
            </div>

            <?php if ($selectedAuthProduct !== null):
                $spId = (string)$selectedAuthProduct['product_id'];
                $spName = (string)$selectedAuthProduct['name'];
                $spPlatform = ProductAuthVault::normalizeProductPlatform((string)($selectedAuthProduct['platform'] ?? 'all'));
                $spDefaultMaxDev = max(0, intval($selectedAuthProduct['default_max_devices'] ?? 1));
                $spDownloadUrl = trim((string)($selectedAuthProduct['download_url'] ?? ''));
                $spPromptText = ProductAuthVault::buildAiIntegrationPrompt($selectedAuthProduct, $productApiEndpoint);
                $spDirectApiUrl = $productApiEndpoint . '?p=' . urlencode($spId);
            ?>
                <div class="content-card" style="border: 1px solid rgba(168, 85, 247, 0.42);">
                    <div class="card-header" style="flex-wrap:wrap;gap:10px;">
                        <span class="card-title" style="color: #e9d5ff;">
                            <i class="fa-solid fa-shield-halved" style="color: #c084fc;"></i>
                            Thông Tin Xác Thực Mã Hóa &amp; Prompt Liên Kết AI — <strong style="color:#22d3ee;"><?= htmlspecialchars($spName) ?></strong>
                        </span>
                        <div style="display:flex;gap:8px;flex-wrap:wrap;">
                            <form method="POST" style="margin:0;" onsubmit="return confirm('Tạo lại Mã xác thực + Khóa AES + Khóa HMAC mới cho <?= htmlspecialchars($spName, ENT_QUOTES) ?>? Bản build cũ đang dùng khóa cũ sẽ mất kết nối.');">
                                <?= csrfField() ?>
                                <input type="hidden" name="action" value="rotate_product_keys">
                                <input type="hidden" name="return_tab" value="productsTab">
                                <input type="hidden" name="product_id" value="<?= htmlspecialchars($spId) ?>">
                                <button type="submit" class="btn btn-warning btn-sm"><i class="fa-solid fa-rotate"></i> Đổi Khóa Mã Hóa</button>
                            </form>
                            <form method="POST" style="margin:0;" onsubmit="return confirm('Xóa vĩnh viễn sản phẩm <?= htmlspecialchars($spName, ENT_QUOTES) ?> và toàn bộ kho Key của nó?');">
                                <?= csrfField() ?>
                                <input type="hidden" name="action" value="delete_product_auth">
                                <input type="hidden" name="return_tab" value="productsTab">
                                <input type="hidden" name="product_id" value="<?= htmlspecialchars($spId) ?>">
                                <button type="submit" class="btn btn-danger btn-sm"><i class="fa-solid fa-trash"></i> Xóa Sản Phẩm</button>
                            </form>
                        </div>
                    </div>

                    <div style="display:grid;grid-template-columns:repeat(auto-fit,minmax(280px,1fr));gap:10px;margin-bottom:16px;">
                        <div style="background:rgba(0,0,0,0.28);border:1px solid rgba(56,189,248,0.28);border-radius:10px;padding:10px 12px;">
                            <div style="font-size:11px;color:var(--text-muted);margin-bottom:4px;">Mã liên kết API xác thực (Endpoint URL)</div>
                            <div style="display:flex;gap:6px;align-items:center;">
                                <code style="font-size:11.5px;color:#38bdf8;word-break:break-all;flex:1;"><?= htmlspecialchars($spDirectApiUrl) ?></code>
                                <button type="button" class="btn btn-sm" style="background:rgba(56,189,248,0.16);color:#38bdf8;" onclick="copyProdText('<?= htmlspecialchars($spDirectApiUrl, ENT_QUOTES) ?>', this)">Copy</button>
                            </div>
                        </div>
                        <div style="background:rgba(0,0,0,0.28);border:1px solid rgba(168,85,247,0.28);border-radius:10px;padding:10px 12px;">
                            <div style="font-size:11px;color:var(--text-muted);margin-bottom:4px;">Product ID &amp; Mã xác thực (auth_token)</div>
                            <div style="display:flex;gap:6px;align-items:center;margin-bottom:4px;">
                                <code style="font-size:11.5px;color:#e9d5ff;flex:1;"><?= htmlspecialchars($spId) ?></code>
                                <button type="button" class="btn btn-sm" style="background:rgba(168,85,247,0.16);color:#e9d5ff;" onclick="copyProdText('<?= htmlspecialchars($spId, ENT_QUOTES) ?>', this)">Copy</button>
                            </div>
                            <div style="display:flex;gap:6px;align-items:center;">
                                <code style="font-size:11px;color:#fde68a;word-break:break-all;flex:1;"><?= htmlspecialchars((string)$selectedAuthProduct['auth_token']) ?></code>
                                <button type="button" class="btn btn-sm" style="background:rgba(251,191,36,0.16);color:#fde68a;" onclick="copyProdText('<?= htmlspecialchars((string)$selectedAuthProduct['auth_token'], ENT_QUOTES) ?>', this)">Copy</button>
                            </div>
                        </div>
                        <div style="background:rgba(0,0,0,0.28);border:1px solid rgba(16,185,129,0.28);border-radius:10px;padding:10px 12px;">
                            <div style="font-size:11px;color:var(--text-muted);margin-bottom:4px;">Khóa mã hóa AES-256-GCM (enc_key_hex)</div>
                            <div style="display:flex;gap:6px;align-items:center;margin-bottom:6px;">
                                <code style="font-size:10.5px;color:#34d399;word-break:break-all;flex:1;"><?= htmlspecialchars((string)$selectedAuthProduct['enc_key_hex']) ?></code>
                                <button type="button" class="btn btn-sm" style="background:rgba(16,185,129,0.16);color:#34d399;" onclick="copyProdText('<?= htmlspecialchars((string)$selectedAuthProduct['enc_key_hex'], ENT_QUOTES) ?>', this)">Copy</button>
                            </div>
                            <div style="font-size:11px;color:var(--text-muted);margin-bottom:4px;">Khóa ký xác thực HMAC-SHA256 (hmac_key_hex)</div>
                            <div style="display:flex;gap:6px;align-items:center;">
                                <code style="font-size:10.5px;color:#34d399;word-break:break-all;flex:1;"><?= htmlspecialchars((string)$selectedAuthProduct['hmac_key_hex']) ?></code>
                                <button type="button" class="btn btn-sm" style="background:rgba(16,185,129,0.16);color:#34d399;" onclick="copyProdText('<?= htmlspecialchars((string)$selectedAuthProduct['hmac_key_hex'], ENT_QUOTES) ?>', this)">Copy</button>
                            </div>
                        </div>
                    </div>

                    <div style="background:rgba(15,23,42,0.72);border:1px solid rgba(34,211,238,0.35);border-radius:12px;padding:14px;margin-bottom:16px;">
                        <div style="display:flex;align-items:center;justify-content:space-between;gap:10px;flex-wrap:wrap;margin-bottom:8px;">
                            <div>
                                <strong style="color:#22d3ee;font-size:13.5px;"><i class="fa-solid fa-robot"></i> Prompt Liên Kết Cho AI (Copy toàn bộ đưa cho AI gắn vào sản phẩm khác)</strong>
                                <div style="font-size:11.5px;color:var(--text-muted);margin-top:2px;">Chứa đầy đủ Link API, Product ID, Mã xác thực, Khóa AES-256-GCM, Khóa HMAC-SHA256 và quy chuẩn mã hóa gói tin.</div>
                            </div>
                            <button type="button" id="copyProductPromptBtn" class="btn btn-success btn-sm" style="font-weight:700;padding:8px 14px;" onclick="copyProdPromptText()">
                                <i class="fa-regular fa-copy"></i> Copy Prompt Đưa Cho AI
                            </button>
                        </div>
                        <textarea id="productAiPromptTextarea" readonly class="form-input" style="width:100%;min-height:220px;font-family:ui-monospace,SFMono-Regular,Consolas,monospace;font-size:11.5px;line-height:1.45;color:#e2e8f0;" onclick="this.select();"><?= htmlspecialchars($spPromptText) ?></textarea>
                    </div>

                    <div style="background:rgba(15,23,42,0.55);border:1px solid rgba(255,255,255,0.1);border-radius:12px;padding:14px;margin-bottom:14px;">
                        <div style="display:flex;align-items:center;justify-content:space-between;gap:8px;flex-wrap:wrap;margin-bottom:10px;">
                            <strong style="font-size:13px;color:#e2e8f0;"><i class="fa-solid fa-sliders" style="color:#38bdf8;"></i> Cấu Hình Sản Phẩm · Link Tải Xuống · Ghim Thiết Bị HWID (ADR / iOS / PC)</strong>
                            <div style="display:flex;gap:6px;flex-wrap:wrap;">
                                <span class="badge" style="font-size:10.5px;background:rgba(56,189,248,0.16);color:#7dd3fc;">
                                    <?= htmlspecialchars(ProductAuthVault::formatPlatformLabel($spPlatform)) ?>
                                </span>
                                <span class="badge" style="font-size:10.5px;background:<?= !empty($selectedAuthProduct['bind_hwid']) ? 'rgba(16,185,129,0.18);color:#34d399;' : 'rgba(245,158,11,0.18);color:#fbbf24;' ?>">
                                    <?= !empty($selectedAuthProduct['bind_hwid']) ? ('Đang ghim ' . ($spDefaultMaxDev > 0 ? "{$spDefaultMaxDev} máy/Key" : 'HWID')) : 'Chưa bật khóa HWID' ?>
                                </span>
                                <?php if ($spDownloadUrl !== ''): ?>
                                    <a href="<?= htmlspecialchars($spDownloadUrl) ?>" target="_blank" rel="noopener" class="badge" style="font-size:10.5px;background:rgba(168,85,247,0.22);color:#e9d5ff;text-decoration:none;">
                                        <i class="fa-solid fa-download"></i> Mở Link Tải
                                    </a>
                                <?php endif; ?>
                            </div>
                        </div>
                        <form method="POST">
                            <?= csrfField() ?>
                            <input type="hidden" name="action" value="update_product_auth">
                            <input type="hidden" name="return_tab" value="productsTab">
                            <input type="hidden" name="product_id" value="<?= htmlspecialchars($spId) ?>">
                            <div class="form-row">
                                <div>
                                    <label class="form-label">Tên sản phẩm</label>
                                    <input type="text" name="product_name" class="form-input" value="<?= htmlspecialchars($spName) ?>" required>
                                </div>
                                <div>
                                    <label class="form-label">Tiền tố Key</label>
                                    <input type="text" name="key_prefix" class="form-input" maxlength="10" value="<?= htmlspecialchars((string)($selectedAuthProduct['key_prefix'] ?? 'PRD')) ?>">
                                </div>
                                <div>
                                    <label class="form-label">Nền tảng hỗ trợ (ADR · iOS · PC)</label>
                                    <select name="platform" class="form-select">
                                        <option value="all" <?= $spPlatform === 'all' ? 'selected' : '' ?>>Android + iOS + PC (Tất cả)</option>
                                        <option value="pc" <?= $spPlatform === 'pc' ? 'selected' : '' ?>>PC (Windows / macOS / Linux)</option>
                                        <option value="ios" <?= $spPlatform === 'ios' ? 'selected' : '' ?>>iOS (iPhone / iPad)</option>
                                        <option value="android" <?= $spPlatform === 'android' ? 'selected' : '' ?>>Android (APK)</option>
                                    </select>
                                </div>
                                <div>
                                    <label class="form-label">Ghim cứng HWID mặc định / Key</label>
                                    <select name="default_max_devices" class="form-select">
                                        <option value="1" <?= $spDefaultMaxDev === 1 ? 'selected' : '' ?>>1 Thiết bị (Ghim cứng 1 máy)</option>
                                        <option value="2" <?= $spDefaultMaxDev === 2 ? 'selected' : '' ?>>2 Thiết bị / Key</option>
                                        <option value="3" <?= $spDefaultMaxDev === 3 ? 'selected' : '' ?>>3 Thiết bị / Key</option>
                                        <option value="5" <?= $spDefaultMaxDev === 5 ? 'selected' : '' ?>>5 Thiết bị / Key</option>
                                        <option value="0" <?= $spDefaultMaxDev === 0 ? 'selected' : '' ?>>Không giới hạn</option>
                                    </select>
                                </div>
                            </div>
                            <div class="form-row">
                                <div style="grid-column: span 2;">
                                    <label class="form-label">Link tải xuống sản phẩm (Download URL — trả về trong API &amp; Prompt AI)</label>
                                    <div style="display:flex;gap:6px;align-items:center;">
                                        <input type="url" name="download_url" class="form-input" value="<?= htmlspecialchars($spDownloadUrl) ?>" placeholder="https://... (gắn link tải file cho sản phẩm này)" style="flex:1;">
                                        <?php if ($spDownloadUrl !== ''): ?>
                                            <button type="button" class="btn btn-sm" style="background:rgba(56,189,248,0.16);color:#38bdf8;" onclick="copyProdText('<?= htmlspecialchars($spDownloadUrl, ENT_QUOTES) ?>', this)">Copy</button>
                                        <?php endif; ?>
                                    </div>
                                </div>
                                <div>
                                    <label class="form-label">Min Version</label>
                                    <input type="text" name="min_version" class="form-input" value="<?= htmlspecialchars((string)($selectedAuthProduct['min_version'] ?? '1.0.0')) ?>">
                                </div>
                                <div>
                                    <label class="form-label">Latest Version</label>
                                    <input type="text" name="latest_version" class="form-input" value="<?= htmlspecialchars((string)($selectedAuthProduct['latest_version'] ?? '1.0.0')) ?>">
                                </div>
                            </div>
                            <div class="form-row">
                                <div style="grid-column: span 2;">
                                    <label class="form-label">Thông báo khi tạm dừng sản phẩm</label>
                                    <input type="text" name="paused_message" class="form-input" value="<?= htmlspecialchars((string)($selectedAuthProduct['paused_message'] ?? '')) ?>">
                                </div>
                            </div>
                            <div style="display:flex;gap:18px;flex-wrap:wrap;margin-bottom:12px;">
                                <label style="display:inline-flex;align-items:center;gap:8px;font-size:12.5px;cursor:pointer;">
                                    <input type="checkbox" name="server_open" value="1" <?= !empty($selectedAuthProduct['server_open']) ? 'checked' : '' ?>> Mở API xác thực
                                </label>
                                <label style="display:inline-flex;align-items:center;gap:8px;font-size:12.5px;cursor:pointer;">
                                    <input type="checkbox" name="bind_hwid" value="1" <?= !empty($selectedAuthProduct['bind_hwid']) ? 'checked' : '' ?>> Khóa cứng HWID thiết bị (1 máy không dùng chung sang máy khác)
                                </label>
                                <label style="display:inline-flex;align-items:center;gap:8px;font-size:12.5px;cursor:pointer;">
                                    <input type="checkbox" name="require_approval" value="1" <?= !empty($selectedAuthProduct['require_approval']) ? 'checked' : '' ?>> Yêu cầu Admin duyệt Key
                                </label>
                                <label style="display:inline-flex;align-items:center;gap:8px;font-size:12.5px;cursor:pointer;">
                                    <input type="checkbox" name="force_update" value="1" <?= !empty($selectedAuthProduct['force_update']) ? 'checked' : '' ?>> Ép cập nhật bản mới
                                </label>
                            </div>
                            <button type="submit" class="btn btn-primary btn-sm"><i class="fa-solid fa-save"></i> Lưu Cấu Hình Sản Phẩm</button>
                        </form>
                    </div>
                </div>

                <!-- KHO CHỨA KEY RIÊNG CỦA SẢN PHẨM ĐANG CHỌN -->
                <div class="content-card" style="border: 1px solid rgba(16, 185, 129, 0.35);">
                    <div class="card-header" style="flex-wrap:wrap;gap:10px;">
                        <span class="card-title" style="color: #34d399;">
                            <i class="fa-solid fa-vault"></i> Kho Chứa Key Riêng — <?= htmlspecialchars($spName) ?> (<?= count($selectedProductKeys) ?> key)
                        </span>
                        <div style="display:flex;gap:8px;flex-wrap:wrap;">
                            <span class="badge badge-active">Khả dụng: <?= intval($selectedProductStats['unused_keys']) ?></span>
                            <span class="badge" style="background:rgba(251,191,36,0.16);color:#fbbf24;">Đang chạy: <?= intval($selectedProductStats['active_keys']) ?></span>
                            <span class="badge" style="background:rgba(168,85,247,0.18);color:#d8b4fe;">Thiết bị: <?= intval($selectedProductStats['connected_devices']) ?></span>
                        </div>
                    </div>

                    <form method="POST" style="margin-bottom:16px;padding:12px 14px;border-radius:10px;background:rgba(0,0,0,0.22);border:1px solid rgba(255,255,255,0.06);">
                        <?= csrfField() ?>
                        <input type="hidden" name="action" value="create_product_keys">
                        <input type="hidden" name="return_tab" value="productsTab">
                        <input type="hidden" name="product_id" value="<?= htmlspecialchars($spId) ?>">
                        <div class="form-row">
                            <div>
                                <label class="form-label">Thời hạn Key</label>
                                <select name="key_duration" class="form-select">
                                    <option value="1h">1 Giờ</option>
                                    <option value="1d">1 Ngày</option>
                                    <option value="7d">7 Ngày</option>
                                    <option value="30d" selected>30 Ngày</option>
                                    <option value="90d">90 Ngày</option>
                                    <option value="365d">365 Ngày</option>
                                    <option value="permanent">Vĩnh Viễn</option>
                                </select>
                            </div>
                            <div>
                                <label class="form-label">Giới hạn thiết bị HWID</label>
                                <select name="max_devices" class="form-select">
                                    <option value="1" <?= $spDefaultMaxDev === 1 ? 'selected' : '' ?>>1 Thiết bị (Ghim cứng 1 máy)</option>
                                    <option value="2" <?= $spDefaultMaxDev === 2 ? 'selected' : '' ?>>2 Thiết bị</option>
                                    <option value="3" <?= $spDefaultMaxDev === 3 ? 'selected' : '' ?>>3 Thiết bị</option>
                                    <option value="5" <?= $spDefaultMaxDev === 5 ? 'selected' : '' ?>>5 Thiết bị</option>
                                    <option value="0" <?= $spDefaultMaxDev === 0 ? 'selected' : '' ?>>Không giới hạn</option>
                                </select>
                            </div>
                            <div>
                                <label class="form-label">Số lượng Key (1–100)</label>
                                <input type="number" name="quantity" class="form-input" value="1" min="1" max="100">
                            </div>
                            <div>
                                <label class="form-label">Ghi chú</label>
                                <input type="text" name="key_note" class="form-input" placeholder="Tùy chọn...">
                            </div>
                        </div>
                        <button type="submit" class="btn btn-success btn-sm" style="font-weight:700;">
                            <i class="fa-solid fa-plus"></i> Tạo Key Vào Kho <?= htmlspecialchars($spName) ?>
                        </button>
                    </form>

                    <?php if ($newlyCreatedProductId === $spId && !empty($newlyCreatedProductKeys)):
                        $prodKeysTxt = implode("\n", $newlyCreatedProductKeys);
                    ?>
                        <div style="margin-bottom:16px;padding:12px 14px;border-radius:10px;border:1px solid rgba(52,211,153,0.5);background:rgba(6,78,59,0.2);">
                            <div style="display:flex;justify-content:space-between;align-items:center;gap:8px;margin-bottom:6px;flex-wrap:wrap;">
                                <strong style="color:#34d399;font-size:13px;"><i class="fa-solid fa-check-circle"></i> <?= count($newlyCreatedProductKeys) ?> Key vừa tạo cho <?= htmlspecialchars($spName) ?>:</strong>
                                <button type="button" class="btn btn-primary btn-sm" onclick="copyProdText(document.getElementById('newProdKeysTa').value, this)"><i class="fa-regular fa-copy"></i> Copy Tất Cả</button>
                            </div>
                            <textarea id="newProdKeysTa" readonly class="form-input" style="width:100%;height:<?= min(160, max(64, count($newlyCreatedProductKeys) * 24 + 16)) ?>px;font-family:monospace;font-size:12.5px;color:#22d3ee;" onclick="this.select();"><?= htmlspecialchars($prodKeysTxt) ?></textarea>
                        </div>
                    <?php endif; ?>

                    <div style="margin-bottom:12px;display:flex;gap:8px;flex-wrap:wrap;">
                        <input type="text" id="prodKeySearchInput" class="form-input" style="flex:1;min-width:220px;" placeholder="Tìm mã Key hoặc HWID trong kho <?= htmlspecialchars($spName) ?>..." oninput="filterProductKeys()">
                        <select id="prodKeyStatusFilter" class="form-select" style="width:180px;" onchange="filterProductKeys()">
                            <option value="all">Tất cả trạng thái</option>
                            <option value="unused">Chưa kích hoạt</option>
                            <option value="active">Đang chạy</option>
                            <option value="expired">Hết hạn</option>
                            <option value="revoked">Đã khóa</option>
                        </select>
                    </div>

                    <div class="table-responsive">
                        <table id="prodKeysTable">
                            <thead>
                                <tr>
                                    <th>MÃ KEY</th>
                                    <th>TRẠNG THÁI</th>
                                    <th>THỜI HẠN / CÒN LẠI</th>
                                    <th>THIẾT BỊ HWID</th>
                                    <th style="text-align:right;">THAO TÁC</th>
                                </tr>
                            </thead>
                            <tbody>
                                <?php if (empty($selectedProductKeys)): ?>
                                    <tr><td colspan="5" style="text-align:center;color:var(--text-muted);padding:24px;">Kho Key của sản phẩm "<?= htmlspecialchars($spName) ?>" đang trống.</td></tr>
                                <?php else: foreach (array_reverse($selectedProductKeys) as $pk):
                                    $pkCode = (string)($pk['key'] ?? '');
                                    $pkStatus = strtolower(trim((string)($pk['status'] ?? 'active')));
                                    $pkIsLocked = in_array($pkStatus, ['revoked', 'banned', 'disabled'], true) || !empty($pk['is_banned']);
                                    $pkDevices = is_array($pk['devices'] ?? null) ? $pk['devices'] : [];
                                    $pkUsed = !empty($pk['is_used']) || !empty($pkDevices);
                                    $pkExpInfo = formatKeyExpiryInfo($pk, $nowTs);
                                    $pkBucket = $pkIsLocked ? 'revoked' : (!$pkUsed ? 'unused' : ($pkExpInfo['is_expired'] ? 'expired' : 'active'));
                                    $pkSearchStr = strtolower($pkCode . ' ' . implode(' ', array_map(fn($d) => (string)($d['hwid'] ?? ''), $pkDevices)) . ' ' . ($pk['note'] ?? ''));
                                ?>
                                    <tr class="prod-key-row" data-status="<?= htmlspecialchars($pkBucket) ?>" data-search="<?= htmlspecialchars($pkSearchStr) ?>">
                                        <td>
                                            <div style="display:flex;align-items:center;gap:6px;">
                                                <strong class="code-box" style="color:#67e8f9;"><?= htmlspecialchars($pkCode) ?></strong>
                                                <button type="button" class="btn btn-sm" style="padding:3px 7px;font-size:11px;background:rgba(255,255,255,0.08);" onclick="copyProdText('<?= htmlspecialchars($pkCode, ENT_QUOTES) ?>', this)">Copy</button>
                                            </div>
                                            <?php if (!empty($pk['note'])): ?>
                                                <div style="font-size:11px;color:var(--text-muted);margin-top:3px;"><?= htmlspecialchars((string)$pk['note']) ?></div>
                                            <?php endif; ?>
                                        </td>
                                        <td>
                                            <?php if ($pkIsLocked): ?>
                                                <span class="badge badge-blocked">Đã khóa</span>
                                            <?php elseif ($pkBucket === 'unused'): ?>
                                                <span class="badge" style="background:rgba(56,189,248,0.16);color:#38bdf8;">Chưa dùng</span>
                                            <?php elseif ($pkBucket === 'expired'): ?>
                                                <span class="badge badge-blocked">Hết hạn</span>
                                            <?php else: ?>
                                                <span class="badge badge-active">Đang chạy</span>
                                            <?php endif; ?>
                                            <?php if (!empty($selectedAuthProduct['require_approval'])): ?>
                                                <div style="margin-top:4px;">
                                                    <?= isKeyDownloadApproved($pk) ? '<span class="badge badge-active" style="font-size:10px;">Đã duyệt</span>' : '<span class="badge" style="font-size:10px;background:rgba(245,158,11,0.18);color:#fbbf24;">Chờ duyệt</span>' ?>
                                                </div>
                                            <?php endif; ?>
                                        </td>
                                        <td>
                                            <strong style="color:#34d399;"><?= htmlspecialchars(formatDurationLabel((string)($pk['duration'] ?? '30d'))) ?></strong>
                                            <div style="font-size:11px;color:var(--text-muted);"><?= htmlspecialchars($pkExpInfo['label']) ?></div>
                                        </td>
                                        <td>
                                            <div style="font-size:11.5px;color:#cbd5e1;margin-bottom:4px;">
                                                Máy: <strong><?= count($pkDevices) ?></strong> / <?= intval($pk['max_devices'] ?? 1) === 0 ? '∞' : intval($pk['max_devices'] ?? 1) ?>
                                                <?php if (intval($pk['max_devices'] ?? 1) === 1 && !empty($selectedAuthProduct['bind_hwid'])): ?>
                                                    <span class="badge" style="font-size:9.5px;margin-left:4px;background:rgba(16,185,129,0.16);color:#34d399;">Ghim 1 máy</span>
                                                <?php endif; ?>
                                            </div>
                                            <?php foreach ($pkDevices as $pdv):
                                                $pdHwid = (string)($pdv['hwid'] ?? '');
                                                $pdPlat = ProductAuthVault::normalizeClientPlatform((string)($pdv['platform'] ?? ''));
                                                $pdPlatTag = match ($pdPlat) {
                                                    'pc' => 'PC',
                                                    'ios' => 'iOS',
                                                    'android' => 'ADR',
                                                    default => '',
                                                };
                                                $pdDevName = trim((string)($pdv['device_name'] ?? ''));
                                            ?>
                                                <div style="display:flex;align-items:center;gap:4px;margin-top:3px;flex-wrap:wrap;">
                                                    <?php if ($pdPlatTag !== ''): ?>
                                                        <span class="badge" style="font-size:9.5px;padding:2px 5px;background:rgba(56,189,248,0.18);color:#7dd3fc;"><?= $pdPlatTag ?></span>
                                                    <?php endif; ?>
                                                    <span class="code-box" style="font-size:10.5px;" title="<?= htmlspecialchars($pdHwid . ($pdDevName !== '' ? " ({$pdDevName})" : '')) ?>"><?= htmlspecialchars(substr($pdHwid, 0, 18)) ?><?= strlen($pdHwid) > 18 ? '...' : '' ?></span>
                                                    <?php if ($pdDevName !== ''): ?>
                                                        <span style="font-size:10.5px;color:var(--text-muted);"><?= htmlspecialchars($pdDevName) ?></span>
                                                    <?php endif; ?>
                                                    <button type="button" class="btn btn-sm" style="padding:2px 5px;font-size:10px;background:rgba(255,255,255,0.08);" onclick="copyProdText('<?= htmlspecialchars($pdHwid, ENT_QUOTES) ?>', this)" title="Copy đầy đủ HWID">Copy</button>
                                                    <form method="POST" style="margin:0;">
                                                        <?= csrfField() ?>
                                                        <input type="hidden" name="action" value="remove_product_key_device">
                                                        <input type="hidden" name="return_tab" value="productsTab">
                                                        <input type="hidden" name="product_id" value="<?= htmlspecialchars($spId) ?>">
                                                        <input type="hidden" name="key" value="<?= htmlspecialchars($pkCode) ?>">
                                                        <input type="hidden" name="hwid" value="<?= htmlspecialchars($pdHwid) ?>">
                                                        <button type="submit" class="btn btn-danger btn-sm" style="padding:2px 6px;font-size:10px;" title="Gỡ máy này"><i class="fa-solid fa-xmark"></i></button>
                                                    </form>
                                                </div>
                                            <?php endforeach; ?>
                                        </td>
                                        <td style="text-align:right;white-space:nowrap;">
                                            <div style="display:inline-flex;gap:4px;flex-wrap:wrap;justify-content:flex-end;">
                                                <?php if (!empty($selectedAuthProduct['require_approval'])): ?>
                                                    <form method="POST" style="margin:0;">
                                                        <?= csrfField() ?>
                                                        <input type="hidden" name="action" value="toggle_product_key_approval">
                                                        <input type="hidden" name="return_tab" value="productsTab">
                                                        <input type="hidden" name="product_id" value="<?= htmlspecialchars($spId) ?>">
                                                        <input type="hidden" name="key" value="<?= htmlspecialchars($pkCode) ?>">
                                                        <button type="submit" class="btn btn-sm <?= isKeyDownloadApproved($pk) ? 'btn-warning' : 'btn-success' ?>" style="padding:4px 8px;font-size:11px;">
                                                            <?= isKeyDownloadApproved($pk) ? 'Hủy duyệt' : 'Duyệt' ?>
                                                        </button>
                                                    </form>
                                                <?php endif; ?>
                                                <?php if (!isKeyPermanentRecord($pk)): ?>
                                                    <form method="POST" style="margin:0;">
                                                        <?= csrfField() ?>
                                                        <input type="hidden" name="action" value="extend_product_key_hours">
                                                        <input type="hidden" name="return_tab" value="productsTab">
                                                        <input type="hidden" name="product_id" value="<?= htmlspecialchars($spId) ?>">
                                                        <input type="hidden" name="key" value="<?= htmlspecialchars($pkCode) ?>">
                                                        <input type="hidden" name="hours" value="24">
                                                        <input type="hidden" name="time_op" value="add">
                                                        <button type="submit" class="btn btn-sm" style="padding:4px 8px;font-size:11px;background:rgba(16,185,129,0.16);color:#34d399;">+24h</button>
                                                    </form>
                                                <?php endif; ?>
                                                <form method="POST" style="margin:0;" onsubmit="return confirm('Reset thiết bị HWID (giữ thời hạn) cho Key <?= htmlspecialchars($pkCode, ENT_QUOTES) ?>?');">
                                                    <?= csrfField() ?>
                                                    <input type="hidden" name="action" value="reset_product_key">
                                                    <input type="hidden" name="return_tab" value="productsTab">
                                                    <input type="hidden" name="product_id" value="<?= htmlspecialchars($spId) ?>">
                                                    <input type="hidden" name="key" value="<?= htmlspecialchars($pkCode) ?>">
                                                    <input type="hidden" name="mode" value="hwid">
                                                    <button type="submit" class="btn btn-warning btn-sm" style="padding:4px 8px;font-size:11px;">Reset HWID</button>
                                                </form>
                                                <form method="POST" style="margin:0;">
                                                    <?= csrfField() ?>
                                                    <input type="hidden" name="action" value="toggle_product_key_status">
                                                    <input type="hidden" name="return_tab" value="productsTab">
                                                    <input type="hidden" name="product_id" value="<?= htmlspecialchars($spId) ?>">
                                                    <input type="hidden" name="key" value="<?= htmlspecialchars($pkCode) ?>">
                                                    <button type="submit" class="btn btn-sm <?= $pkIsLocked ? 'btn-success' : 'btn-danger' ?>" style="padding:4px 8px;font-size:11px;"><?= $pkIsLocked ? 'Mở' : 'Khóa' ?></button>
                                                </form>
                                                <form method="POST" style="margin:0;" onsubmit="return confirm('Xóa vĩnh viễn Key <?= htmlspecialchars($pkCode, ENT_QUOTES) ?>?');">
                                                    <?= csrfField() ?>
                                                    <input type="hidden" name="action" value="delete_product_key">
                                                    <input type="hidden" name="return_tab" value="productsTab">
                                                    <input type="hidden" name="product_id" value="<?= htmlspecialchars($spId) ?>">
                                                    <input type="hidden" name="key" value="<?= htmlspecialchars($pkCode) ?>">
                                                    <button type="submit" class="btn btn-danger btn-sm" style="padding:4px 8px;font-size:11px;"><i class="fa-solid fa-trash"></i></button>
                                                </form>
                                            </div>
                                        </td>
                                    </tr>
                                <?php endforeach; endif; ?>
                            </tbody>
                        </table>
                    </div>
                </div>
            <?php endif; ?>
        </div>

        <!-- TAB SECURITY: KILL-SWITCH, FORCE UPDATE & BUILD MANIFESTS -->
        <div id="securityTab" class="tab-pane" style="display: none;">
            <div class="content-card" style="border: 1px solid <?= $isServerOpenGlobal ? 'rgba(16,185,129,0.35)' : 'rgba(239,68,68,0.55)' ?>;">
                <div class="card-header">
                    <span class="card-title"><i class="fa-solid fa-power-off"></i> Công Tắc Đóng/Mở Server & Ép Cập Nhật (Toàn Hệ Thống)</span>
                    <span class="badge <?= $isServerOpenGlobal ? 'badge-active' : 'badge-blocked' ?>">
                        <?= $isServerOpenGlobal ? 'SERVER ĐANG MỞ' : 'SERVER ĐANG ĐÓNG KHẨN CẤP' ?>
                    </span>
                </div>
                <form method="POST">
                    <?= csrfField() ?>
                    <input type="hidden" name="action" value="update_security_policy">
                    <div class="form-row">
                        <div>
                            <label class="form-label">Trạng Thái Server (Kill-Switch)</label>
                            <label style="display:flex;align-items:center;gap:10px;padding:10px 14px;background:var(--bg-input);border-radius:var(--radius-md);border:1px solid rgba(255,255,255,0.1);cursor:pointer;">
                                <input type="checkbox" name="server_open" value="1" <?= $isServerOpenGlobal ? 'checked' : '' ?>>
                                <strong>Mở Server cho phép xác thực & cấp khóa phiên</strong>
                            </label>
                        </div>
                        <div>
                            <label class="form-label">Ép Cập Nhật (Force Update)</label>
                            <label style="display:flex;align-items:center;gap:10px;padding:10px 14px;background:var(--bg-input);border-radius:var(--radius-md);border:1px solid rgba(255,255,255,0.1);cursor:pointer;">
                                <input type="checkbox" name="force_update" value="1" <?= !empty($settings['force_update']) ? 'checked' : '' ?>>
                                <strong>Chặn các bản cũ hơn bản mới nhất (Latest Version)</strong>
                            </label>
                        </div>
                        <div>
                            <label class="form-label">Kiểm Tra Chữ Ký Binary</label>
                            <label style="display:flex;align-items:center;gap:10px;padding:10px 14px;background:var(--bg-input);border-radius:var(--radius-md);border:1px solid rgba(255,255,255,0.1);cursor:pointer;">
                                <input type="checkbox" name="enforce_binary_hash" value="1" <?= !empty($settings['enforce_binary_hash']) ? 'checked' : '' ?>>
                                <strong>Từ chối App nếu sai SHA-256 __TEXT (Anti-Patch)</strong>
                            </label>
                        </div>
                        <div>
                            <label class="form-label">Tự Động Ban Crack</label>
                            <label style="display:flex;align-items:center;gap:10px;padding:10px 14px;background:var(--bg-input);border-radius:var(--radius-md);border:1px solid rgba(255,255,255,0.1);cursor:pointer;">
                                <input type="checkbox" name="auto_ban_on_crack" value="1" <?= (!array_key_exists('auto_ban_on_crack', $settings) || !empty($settings['auto_ban_on_crack'])) ? 'checked' : '' ?>>
                                <strong>Tự động Ban HWID + Key ngay khi phát hiện Crack / Hook / Patch</strong>
                            </label>
                        </div>
                    </div>

                    <div class="form-row">
                        <div>
                            <label class="form-label">Anti-Leech: Tối đa số file khác nhau / 10 phút (0 = tắt)</label>
                            <input type="number" name="dl_max_unique_10m" min="0" max="500" class="form-input" value="<?= intval($settings['dl_max_unique_10m'] ?? 12) ?>">
                        </div>
                        <div>
                            <label class="form-label">Anti-Leech: Tối đa số file khác nhau / 24 giờ (0 = tắt)</label>
                            <input type="number" name="dl_max_unique_24h" min="0" max="2000" class="form-input" value="<?= intval($settings['dl_max_unique_24h'] ?? 35) ?>">
                        </div>
                        <div>
                            <label class="form-label">Tự Động Ban Key Hút Kho File</label>
                            <label style="display:flex;align-items:center;gap:10px;padding:10px 14px;background:var(--bg-input);border-radius:var(--radius-md);border:1px solid rgba(255,255,255,0.1);cursor:pointer;">
                                <input type="checkbox" name="auto_ban_on_leech" value="1" <?= !empty($settings['auto_ban_on_leech']) ? 'checked' : '' ?>>
                                <strong>Ban luôn Key nếu tải dồn dập vượt ngưỡng Anti-Leech</strong>
                            </label>
                        </div>
                    </div>

                    <div class="form-row">
                        <div>
                            <label class="form-label">Anti-Leech ModSkin 3D / 10 phút (0 = tắt)</label>
                            <input type="number" name="modskin_max_10m" min="0" max="500" class="form-input" value="<?= intval($settings['modskin_max_10m'] ?? 10) ?>">
                        </div>
                        <div>
                            <label class="form-label">Anti-Leech ModSkin 3D / 24 giờ (0 = tắt)</label>
                            <input type="number" name="modskin_max_24h" min="0" max="2000" class="form-input" value="<?= intval($settings['modskin_max_24h'] ?? 40) ?>">
                        </div>
                        <div>
                            <label class="form-label">Anti-Share: Số dải IP (/24) tối đa / 15 phút (0 = tắt)</label>
                            <input type="number" name="anti_share_max_subnets_15m" min="0" max="100" class="form-input" value="<?= intval($settings['anti_share_max_subnets_15m'] ?? 5) ?>">
                        </div>
                        <div>
                            <label class="form-label">Tự Động Ban Khi Share / Giả HWID Đa IP</label>
                            <label style="display:flex;align-items:center;gap:10px;padding:10px 14px;background:var(--bg-input);border-radius:var(--radius-md);border:1px solid rgba(255,255,255,0.1);cursor:pointer;">
                                <input type="checkbox" name="auto_ban_on_share" value="1" <?= !empty($settings['auto_ban_on_share']) ? 'checked' : '' ?>>
                                <strong>Ban HWID + Key nếu vượt ngưỡng đổi dải IP bất thường</strong>
                            </label>
                        </div>
                    </div>

                    <div class="form-row">
                        <div>
                            <label class="form-label">Phiên bản Tối Thiểu (min_required_version)</label>
                            <input type="text" name="min_required_version" class="form-input" value="<?= htmlspecialchars($settings['min_required_version'] ?? '2.1.0') ?>" placeholder="2.1.0">
                        </div>
                        <div>
                            <label class="form-label">Phiên bản Mới Nhất (latest_version)</label>
                            <input type="text" name="latest_version" class="form-input" value="<?= htmlspecialchars($settings['latest_version'] ?? '2.1.0') ?>" placeholder="2.1.0">
                        </div>
                        <div>
                            <label class="form-label">Link Tải Bản Mới (download_url)</label>
                            <input type="url" name="download_url" class="form-input" value="<?= htmlspecialchars($settings['download_url'] ?? '') ?>" placeholder="https://20-10.store/download">
                        </div>
                    </div>

                    <div class="form-row">
                        <div>
                            <label class="form-label">Thông báo khi ĐÓNG Server</label>
                            <input type="text" name="server_closed_message" class="form-input" value="<?= htmlspecialchars($settings['server_closed_message'] ?? '') ?>">
                        </div>
                        <div>
                            <label class="form-label">Thông báo khi ÉP CẬP NHẬT</label>
                            <input type="text" name="update_message" class="form-input" value="<?= htmlspecialchars($settings['update_message'] ?? '') ?>">
                        </div>
                    </div>
                    <button type="submit" class="btn btn-primary"><i class="fa-solid fa-shield-check"></i> Lưu Chính Sách Kill-Switch & Update</button>
                </form>
            </div>

            <?php $renderBlockDownloadCard('securityTab'); ?>
            <?php $renderModSkinPolicyCard('securityTab'); ?>
            <?php $flCfg = resolveFakeLagConfig($settings); ?>

            <div class="content-card">
                <div class="card-header" style="display:flex;justify-content:space-between;align-items:center;flex-wrap:wrap;gap:10px;">
                    <span class="card-title"><i class="fa-solid fa-sliders"></i> Cấu Hình Cơ Chế & Logic FakeLag OTA (v<?= intval($flCfg['config_version']) ?>)</span>
                    <form method="POST" style="margin:0;">
                        <?= csrfField() ?>
                        <input type="hidden" name="action" value="reset_fakelag_config">
                        <input type="hidden" name="return_tab" value="securityTab">
                        <button type="submit" class="btn btn-secondary btn-sm"><i class="fa-solid fa-rotate-left"></i> Khôi phục mặc định</button>
                    </form>
                </div>
                <p style="font-size:12px;color:var(--text-muted);margin-bottom:14px;">
                    Chỉnh sửa thông số lọc gói tin Freeze / Telekill / Ghost, nhịp pulse Ghost, tốc độ xả burst, cổng game, DNS / MTU / IPv6 rồi lưu — App trên iPhone tự cập nhật qua ServerKey mà <strong>không cần build lại IPA mới</strong>.
                </p>
                <form method="POST">
                    <?= csrfField() ?>
                    <input type="hidden" name="action" value="update_fakelag_config">
                    <input type="hidden" name="return_tab" value="securityTab">

                    <div class="form-row">
                        <div>
                            <label class="form-label">Port Game Min / Max (min..max)</label>
                            <div style="display:flex;gap:6px;">
                                <input type="number" name="fl_min_game_port" class="form-input" value="<?= intval($flCfg['min_game_port']) ?>" min="1" max="65535" title="Min Port">
                                <input type="number" name="fl_max_game_port" class="form-input" value="<?= intval($flCfg['max_game_port']) ?>" min="1" max="65535" title="Max Port (vd 10020 hoặc 65535)">
                            </div>
                        </div>
                        <div>
                            <label class="form-label">Port Miễn Trừ Web/DNS (bypass_ports, cách nhau dấu phẩy)</label>
                            <input type="text" name="fl_bypass_ports" class="form-input" value="<?= htmlspecialchars(implode(', ', $flCfg['bypass_ports'])) ?>">
                        </div>
                        <div>
                            <label class="form-label">Số Gói Giữ Tối Đa (max_held_packets)</label>
                            <input type="number" name="fl_max_held_packets" class="form-input" value="<?= intval($flCfg['max_held_packets']) ?>" min="50" max="4000">
                        </div>
                        <div>
                            <label class="form-label">UDP Peers Tối Đa (max_udp_peers)</label>
                            <input type="number" name="fl_max_udp_peers" class="form-input" value="<?= intval($flCfg['max_udp_peers']) ?>" min="16" max="512">
                        </div>
                    </div>

                    <div class="form-row">
                        <div>
                            <label class="form-label">Freeze Min Outbound (bytes)</label>
                            <input type="number" name="fl_freeze_min_out_len" class="form-input" value="<?= intval($flCfg['freeze_min_out_len']) ?>" min="0" max="1500">
                        </div>
                        <div>
                            <label class="form-label">Freeze Min Inbound (bytes)</label>
                            <input type="number" name="fl_freeze_min_in_len" class="form-input" value="<?= intval($flCfg['freeze_min_in_len']) ?>" min="0" max="1500">
                        </div>
                        <div>
                            <label class="form-label">Freeze Giữ Chiều Về (Inbound)</label>
                            <label style="display:flex;align-items:center;gap:8px;padding:10px 12px;background:var(--bg-input);border-radius:var(--radius-md);border:1px solid rgba(255,255,255,0.1);cursor:pointer;">
                                <input type="checkbox" name="fl_freeze_hold_inbound" value="1" <?= !empty($flCfg['freeze_hold_inbound']) ? 'checked' : '' ?>>
                                <span>Bật giữ gói Inbound khi Freeze</span>
                            </label>
                        </div>
                        <div>
                            <label class="form-label">Telekill Min / Batch (gói/nhịp)</label>
                            <div style="display:flex;gap:6px;">
                                <input type="number" name="fl_tele_min_out_len" class="form-input" value="<?= intval($flCfg['tele_min_out_len']) ?>" min="0" max="1500" title="Tele Min bytes">
                                <input type="number" name="fl_tele_burst_batch_size" class="form-input" value="<?= intval($flCfg['tele_burst_batch_size']) ?>" min="1" max="200" title="Số gói mỗi nhịp xả (vd 4 hoặc 1)">
                            </div>
                        </div>
                    </div>

                    <div class="form-row">
                        <div>
                            <label class="form-label">Ghost Min Outbound (bytes)</label>
                            <input type="number" name="fl_ghost_min_out_len" class="form-input" value="<?= intval($flCfg['ghost_min_out_len']) ?>" min="0" max="1500">
                        </div>
                        <div>
                            <label class="form-label">Ghost Max Outbound (bytes)</label>
                            <input type="number" name="fl_ghost_max_out_len" class="form-input" value="<?= intval($flCfg['ghost_max_out_len']) ?>" min="0" max="1500">
                        </div>
                        <div>
                            <label class="form-label">Ghost Giữ / Thả Nhịp (ms)</label>
                            <div style="display:flex;gap:6px;">
                                <input type="number" name="fl_ghost_hold_ms" class="form-input" value="<?= intval($flCfg['ghost_hold_ms']) ?>" min="50" max="10000" title="Hold ms">
                                <input type="number" name="fl_ghost_release_ms" class="form-input" value="<?= intval($flCfg['ghost_release_ms']) ?>" min="20" max="5000" title="Release ms">
                            </div>
                        </div>
                        <div>
                            <label class="form-label">Chế Độ Nhịp Ghost Pulse</label>
                            <label style="display:flex;align-items:center;gap:8px;padding:10px 12px;background:var(--bg-input);border-radius:var(--radius-md);border:1px solid rgba(255,255,255,0.1);cursor:pointer;">
                                <input type="checkbox" name="fl_ghost_pulse_enabled" value="1" <?= !empty($flCfg['ghost_pulse_enabled']) ? 'checked' : '' ?>>
                                <span>Tự nhả/giữ theo nhịp (tắt = giữ liên tục)</span>
                            </label>
                        </div>
                    </div>

                    <div class="form-row">
                        <div>
                            <label class="form-label">Xả Burst Ngắn / Dài (ms) & Ngưỡng</label>
                            <div style="display:flex;gap:6px;">
                                <input type="number" name="fl_flush_delay_short_ms" class="form-input" value="<?= intval($flCfg['flush_delay_short_ms']) ?>" min="0" max="100" title="Delay ngắn ms">
                                <input type="number" name="fl_flush_delay_long_ms" class="form-input" value="<?= intval($flCfg['flush_delay_long_ms']) ?>" min="0" max="100" title="Delay dài ms">
                                <input type="number" name="fl_flush_long_threshold" class="form-input" value="<?= intval($flCfg['flush_long_threshold']) ?>" min="1" max="1000" title="Ngưỡng gói dài">
                            </div>
                        </div>
                        <div>
                            <label class="form-label">Lọc Bỏ Inbound Sau Burst (min..max bytes / tail ms)</label>
                            <div style="display:flex;gap:6px;">
                                <input type="number" name="fl_burst_drop_min_in_len" class="form-input" value="<?= intval($flCfg['burst_drop_min_in_len']) ?>" min="0" max="1500">
                                <input type="number" name="fl_burst_drop_max_in_len" class="form-input" value="<?= intval($flCfg['burst_drop_max_in_len']) ?>" min="0" max="1500">
                                <input type="number" name="fl_burst_drop_tail_ms" class="form-input" value="<?= intval($flCfg['burst_drop_tail_ms']) ?>" min="0" max="5000">
                            </div>
                        </div>
                        <div>
                            <label class="form-label">Giữ Gói Đuôi Inbound / Nhấn Đúp Phím (ms)</label>
                            <div style="display:flex;gap:6px;">
                                <input type="number" name="fl_inbound_flush_tail_count" class="form-input" value="<?= intval($flCfg['inbound_flush_tail_count']) ?>" min="1" max="200">
                                <input type="number" name="fl_double_press_window_ms" class="form-input" value="<?= intval($flCfg['double_press_window_ms']) ?>" min="120" max="800">
                            </div>
                        </div>
                    </div>

                    <div class="form-row">
                        <div>
                            <label class="form-label">VPN MTU (1280..1500)</label>
                            <input type="number" name="fl_tunnel_mtu" class="form-input" value="<?= intval($flCfg['tunnel_mtu']) ?>" min="1280" max="1500">
                        </div>
                        <div>
                            <label class="form-label">DNS VPN (cách nhau dấu phẩy)</label>
                            <input type="text" name="fl_dns_servers" class="form-input" value="<?= htmlspecialchars(implode(', ', $flCfg['dns_servers'])) ?>">
                        </div>
                        <div>
                            <label class="form-label">Max Session / Connect ms / RW ms</label>
                            <div style="display:flex;gap:6px;">
                                <input type="number" name="fl_max_session_count" class="form-input" value="<?= intval($flCfg['max_session_count']) ?>" min="32" max="1024">
                                <input type="number" name="fl_connect_timeout_ms" class="form-input" value="<?= intval($flCfg['connect_timeout_ms']) ?>" min="2000" max="60000">
                                <input type="number" name="fl_rw_timeout_ms" class="form-input" value="<?= intval($flCfg['rw_timeout_ms']) ?>" min="10000" max="300000">
                            </div>
                        </div>
                        <div>
                            <label class="form-label">Telekill Overflow Khi Đang Xả</label>
                            <label style="display:flex;align-items:center;gap:8px;padding:10px 12px;background:var(--bg-input);border-radius:var(--radius-md);border:1px solid rgba(255,255,255,0.1);cursor:pointer;">
                                <input type="checkbox" name="fl_tele_hold_overflow" value="1" <?= !empty($flCfg['tele_hold_overflow']) ? 'checked' : '' ?>>
                                <span>Giữ thêm gói mới lúc xả (tắt = chuẩn PC)</span>
                            </label>
                        </div>
                        <div>
                            <label class="form-label">Tắt IPv6 Cứng Trên Tunnel (Fix mạng kén)</label>
                            <label style="display:flex;align-items:center;gap:8px;padding:10px 12px;background:var(--bg-input);border-radius:var(--radius-md);border:1px solid rgba(255,255,255,0.1);cursor:pointer;">
                                <input type="checkbox" name="fl_force_disable_ipv6" value="1" <?= !empty($flCfg['force_disable_ipv6']) ? 'checked' : '' ?>>
                                <span>Buộc chỉ dùng IPv4 trên VPN</span>
                            </label>
                        </div>
                    </div>

                    <button type="submit" class="btn btn-primary"><i class="fa-solid fa-cloud-arrow-up"></i> Lưu & Đẩy Cơ Chế FakeLag Xuống App</button>
                </form>
            </div>

            <div class="content-card">
                <div class="card-header">
                    <span class="card-title"><i class="fa-solid fa-cubes"></i> Chính Sách Riêng Theo Từng Gói App (Package ID)</span>
                </div>
                <form method="POST" style="margin-bottom: 18px;">
                    <?= csrfField() ?>
                    <input type="hidden" name="action" value="upsert_package_policy">
                    <div class="form-row">
                        <div>
                            <label class="form-label">Package / Bundle ID</label>
                            <input type="text" name="package_id" class="form-input" value="com.apple.mobile.MobileHouseArrest" required>
                        </div>
                        <div>
                            <label class="form-label">Min Version</label>
                            <input type="text" name="pkg_min_version" class="form-input" placeholder="2.1.0">
                        </div>
                        <div>
                            <label class="form-label">Latest Version</label>
                            <input type="text" name="pkg_latest_version" class="form-input" placeholder="2.1.0">
                        </div>
                        <div>
                            <label class="form-label">Download URL</label>
                            <input type="url" name="pkg_download_url" class="form-input" placeholder="https://...">
                        </div>
                    </div>
                    <div class="form-row">
                        <div>
                            <label class="form-label">Thông báo đóng gói riêng</label>
                            <input type="text" name="pkg_closed_message" class="form-input" placeholder="Gói này đang tạm đóng...">
                        </div>
                        <div>
                            <label class="form-label">Thông báo cập nhật gói</label>
                            <input type="text" name="pkg_update_message" class="form-input" placeholder="Vui lòng cập nhật gói...">
                        </div>
                        <div style="display:flex;flex-direction:column;justify-content:center;gap:6px;">
                            <label><input type="checkbox" name="pkg_server_open" value="1" checked> Mở gói này</label>
                            <label><input type="checkbox" name="pkg_force_update" value="1"> Ép update gói</label>
                            <label><input type="checkbox" name="pkg_enforce_hash" value="1"> Siết Binary Hash</label>
                        </div>
                    </div>
                    <button type="submit" class="btn btn-primary btn-sm"><i class="fa-solid fa-floppy-disk"></i> Lưu Chính Sách Gói</button>
                </form>

                <?php if (!empty($settings['packages'])): ?>
                    <div class="table-responsive">
                        <table>
                            <thead><tr><th>PACKAGE ID</th><th>SERVER</th><th>MIN / LATEST</th><th>HASH</th><th>THAO TÁC</th></tr></thead>
                            <tbody>
                                <?php foreach ($settings['packages'] as $pkgKey => $pkgCfg): ?>
                                    <tr>
                                        <td><span class="code-box"><?= htmlspecialchars($pkgKey) ?></span></td>
                                        <td><?= !empty($pkgCfg['server_open']) ? '<span class="badge badge-active">MỞ</span>' : '<span class="badge badge-blocked">ĐÓNG</span>' ?></td>
                                        <td><?= htmlspecialchars(($pkgCfg['min_required_version'] ?: '-') . ' / ' . ($pkgCfg['latest_version'] ?: '-')) ?></td>
                                        <td><?= !empty($pkgCfg['enforce_binary_hash']) ? 'Strict' : 'Auto' ?></td>
                                        <td>
                                            <form method="POST" style="display:inline;">
                                                <?= csrfField() ?>
                                                <input type="hidden" name="action" value="delete_package_policy">
                                                <input type="hidden" name="package_id" value="<?= htmlspecialchars($pkgKey) ?>">
                                                <button type="submit" class="btn btn-danger btn-sm"><i class="fa-solid fa-trash"></i></button>
                                            </form>
                                        </td>
                                    </tr>
                                <?php endforeach; ?>
                            </tbody>
                        </table>
                    </div>
                <?php endif; ?>
            </div>

            <div class="content-card">
                <div class="card-header">
                    <span class="card-title"><i class="fa-solid fa-cloud-arrow-up"></i> Thêm File Mod Mới (.3105) Lên ServerKey</span>
                </div>
                <p style="font-size:13px;color:var(--text-muted);margin:0 0 14px 0;">
                    Tải file <code>.3105</code> lên ServerKey và chọn danh mục Game (<strong>FFVN / FFTH / FFMAX</strong>) + Tính năng (<strong>AIM / ESP / MODSKIN</strong>). App iOS sẽ tự động tải về đúng mục đã chọn khi đồng bộ.
                    <span style="opacity:0.75;">(Giới hạn PHP hiện tại: upload_max_filesize=<?= htmlspecialchars((string)ini_get('upload_max_filesize')) ?>, post_max_size=<?= htmlspecialchars((string)ini_get('post_max_size')) ?>)</span>
                </p>
                <form method="POST" id="presetUploadForm" enctype="multipart/form-data" style="margin-bottom:22px;padding:14px;background:rgba(168,85,247,0.06);border:1px dashed rgba(168,85,247,0.35);border-radius:var(--radius-md);">
                    <?= csrfField() ?>
                    <input type="hidden" name="action" value="upload_custom_preset">
                    <div class="form-row">
                        <div>
                            <label class="form-label">Chọn 1 Hoặc Nhiều File (.3105) *</label>
                            <input type="file" id="presetFilesInput" name="preset_files[]" accept=".3105" multiple class="form-input" required onchange="updateSelectedPresetsPreview(this)">
                            <div id="presetFilesSummary" style="font-size:11.5px;color:#38bdf8;margin-top:5px;display:none;"></div>
                        </div>
                        <div>
                            <label class="form-label">Tên Hiển Thị (để trống khi up nhiều file để tự lấy tên file)</label>
                            <input type="text" name="custom_label" class="form-input" placeholder="1 file: đặt tên | Nhiều file: để trống hoặc nhập tiền tố">
                        </div>
                        <div>
                            <label class="form-label">Phiên Bản Game *</label>
                            <select name="custom_game_category" class="form-input">
                                <option value="ffvn">FFVN (com.garena.ffvn)</option>
                                <option value="ffth">FFTH (com.dts.freefireth)</option>
                                <option value="ffvn_ffth">Cả 2 FF: FFVN + FFTH (Tự đổi đường dẫn đầu)</option>
                                <option value="ffmax">FFMAX (com.dts.freefiremax)</option>
                            </select>
                        </div>
                        <div>
                            <label class="form-label">Danh Mục Tính Năng *</label>
                            <select name="custom_feature_category" class="form-input">
                                <option value="aim">AIM</option>
                                <option value="esp">ESP</option>
                                <option value="modskin">MODSKIN</option>
                            </select>
                        </div>
                    </div>
                    <div class="form-row" style="margin-top:10px;">
                        <div>
                            <label class="form-label">Trạng Thái Ban Đầu</label>
                            <select name="custom_status" class="form-input">
                                <option value="stable">Đang ổn định (Cho phép bật)</option>
                                <option value="risk">Rủi ro (Cảnh báo · Vẫn bật được)</option>
                                <option value="maintenance">Bảo trì (Tạm khóa)</option>
                            </select>
                        </div>
                        <div>
                            <label class="form-label">Loại Log (Hiện nhãn trên App)</label>
                            <select name="custom_log_mode" class="form-input">
                                <option value="">Mặc định (Không gắn nhãn)</option>
                                <option value="log_thang">LOG THẲNG</option>
                                <option value="log_40">LOG 40%</option>
                            </select>
                        </div>
                        <div>
                            <label class="form-label">Thông Báo Bảo Trì / Rủi Ro (tùy chọn)</label>
                            <input type="text" name="custom_message" class="form-input" placeholder="VD: Đang cập nhật sau bản vá mới...">
                        </div>
                    </div>
                    <div style="margin-top:10px;padding:9px 12px;border-radius:8px;background:rgba(6,182,212,0.08);border:1px solid rgba(6,182,212,0.28);display:flex;align-items:center;gap:10px;">
                        <i class="fa-solid fa-shield-halved" style="color:#22d3ee;"></i>
                        <span style="font-size:12.5px;color:#cffafe;">
                            Kiểm tra chống nhầm mục &amp; chống trùng: Khi bấm <strong>Tải Lên Danh Mục Đã Chọn</strong>, hệ thống tự đọc tên file và dữ liệu bên trong <code>.3105</code> (<code>com.garena.ffvn</code> / <code>com.dts.freefireth</code> / <code>com.dts.freefiremax</code>). File không khớp mục hoặc đã tồn tại sẽ tự báo <strong>Up sai chỗ / Trùng file</strong>.
                        </span>
                    </div>
                    <div id="presetUploadResultAlert" style="display:none;margin-top:10px;padding:10px 12px;border-radius:8px;background:rgba(239,68,68,0.12);border:1px solid rgba(239,68,68,0.4);color:#fecaca;font-size:12.5px;"></div>
                    <div style="margin-top:12px;display:flex;gap:10px;flex-wrap:wrap;align-items:center;">
                        <button type="submit" name="upload_mode" value="single" class="btn btn-primary btn-sm"><i class="fa-solid fa-upload"></i> Tải Lên Danh Mục Đã Chọn</button>
                        <button type="submit" name="upload_mode" value="dual_ffvn_ffth" class="btn btn-sm" style="background:linear-gradient(135deg,#06b6d4,#a855f7);color:#fff;border:none;font-weight:700;"><i class="fa-solid fa-clone"></i> Up Cho Cả 2 FF (FFVN + FFTH • Tự Đổi Đường Dẫn Đầu)</button>
                    </div>
                    <div id="presetUploadProgressBox" style="display:none;margin-top:12px;padding:10px 12px;border-radius:8px;background:rgba(56,189,248,0.08);border:1px solid rgba(56,189,248,0.3);">
                        <div id="presetUploadProgressText" style="font-size:12.5px;color:#e0f2fe;font-weight:600;margin-bottom:6px;">Đang tải lên...</div>
                        <div style="height:8px;background:rgba(255,255,255,0.08);border-radius:99px;overflow:hidden;">
                            <div id="presetUploadProgressBar" style="height:100%;width:0%;background:linear-gradient(90deg,#06b6d4,#a855f7);transition:width 0.2s ease;"></div>
                        </div>
                    </div>
                </form>

                <div class="card-header">
                    <span class="card-title"><i class="fa-solid fa-sliders"></i> Quản Lý Danh Mục, Trạng Thái & Xóa File Mod (.3105)</span>
                </div>
                <p style="font-size:13px;color:var(--text-muted);margin:0 0 14px 0;">
                    Chỉnh danh mục <strong>AIM / ESP / MODSKIN</strong>, game <strong>FFVN / FFTH / FFMAX</strong>, trạng thái <strong>Đang ổn định / Bảo trì</strong>, hoặc bấm <strong>Xóa</strong> bất kỳ file nào (kể cả file cũ có sẵn trong App hoặc file mới tải lên).
                </p>
                <?php
                $presetGroupMeta = [
                    'ffvn'  => ['title' => 'FFVN',  'icon' => 'fa-gamepad',    'color' => '#a855f7'],
                    'ffth'  => ['title' => 'FFTH',  'icon' => 'fa-earth-asia', 'color' => '#06b6d4'],
                    'ffmax' => ['title' => 'FFMAX', 'icon' => 'fa-bolt',       'color' => '#10b981'],
                ];
                $groupedPresets = ['ffvn' => [], 'ffth' => [], 'ffmax' => []];
                $groupedMaintCounts = ['ffvn' => 0, 'ffth' => 0, 'ffmax' => 0];
                $groupedRiskCounts = ['ffvn' => 0, 'ffth' => 0, 'ffmax' => 0];
                $deletedBundledList = [];
                $loggedFfthIds = collectLoggedFfthPresetIds(is_array($allLogs ?? null) ? $allLogs : []);
                $ffthRecoverableCount = 0;
                foreach ($presetPoliciesView as $pItem) {
                    if (!empty($pItem['deleted'])) {
                        $deletedBundledList[] = $pItem;
                        continue;
                    }
                    $gKey = in_array(($pItem['game_category'] ?? ''), ['ffvn', 'ffth', 'ffmax'], true)
                        ? (string)$pItem['game_category']
                        : 'ffvn';
                    $groupedPresets[$gKey][] = $pItem;
                    if (($pItem['status'] ?? 'stable') === 'maintenance') {
                        $groupedMaintCounts[$gKey]++;
                    } elseif (($pItem['status'] ?? 'stable') === 'risk') {
                        $groupedRiskCounts[$gKey]++;
                    }
                    $pSrcTmp = (string)($pItem['source'] ?? 'bundled');
                    $pKeyTmp = ($pSrcTmp === 'remote') ? (string)($pItem['bundle_id'] ?? '') : (string)($pItem['file_name'] ?? '');
                    $pRecTmp = ($pSrcTmp === 'remote')
                        ? ($settings['custom_presets'][$pKeyTmp] ?? $pItem)
                        : ($settings['preset_policies'][$pKeyTmp] ?? $pItem);
                    if (isPresetRecoverableToFfth($pSrcTmp, $pKeyTmp, is_array($pRecTmp) ? $pRecTmp : [], $loggedFfthIds)) {
                        $ffthRecoverableCount++;
                    }
                }
                ?>
                <form method="POST" id="presetPoliciesForm">
                    <?= csrfField() ?>
                    <input type="hidden" name="action" value="save_preset_policies">
                    <div style="display:flex;gap:8px;flex-wrap:wrap;align-items:center;justify-content:space-between;margin-bottom:10px;padding:10px;background:rgba(255,255,255,0.025);border:1px solid rgba(255,255,255,0.08);border-radius:var(--radius-md);">
                        <div style="display:flex;gap:8px;flex-wrap:wrap;">
                            <?php foreach ($presetGroupMeta as $gKey => $gMeta):
                                $gTotal = count($groupedPresets[$gKey]);
                                $gMaint = $groupedMaintCounts[$gKey];
                                $gRisk = $groupedRiskCounts[$gKey];
                            ?>
                                <button type="button"
                                    class="btn btn-sm preset-cat-btn<?= $gKey === 'ffvn' ? ' active' : '' ?>"
                                    data-preset-cat="<?= $gKey ?>"
                                    onclick="switchPresetCategory('<?= $gKey ?>', this)"
                                    style="<?= $gKey === 'ffvn' ? 'background:var(--primary);color:#fff;' : 'background:rgba(255,255,255,0.06);color:#cbd5e1;' ?>padding:7px 14px;">
                                    <i class="fa-solid <?= $gMeta['icon'] ?>"></i>
                                    <strong><?= $gMeta['title'] ?></strong>
                                    <span style="opacity:0.8;font-size:11px;">(<?= $gTotal ?>)</span>
                                    <?php if ($gRisk > 0): ?>
                                        <span class="badge" style="font-size:10px;padding:2px 6px;margin-left:2px;background:rgba(245,158,11,0.22);color:#fbbf24;border:1px solid rgba(245,158,11,0.45);"><?= $gRisk ?> rủi ro</span>
                                    <?php endif; ?>
                                    <?php if ($gMaint > 0): ?>
                                        <span class="badge badge-blocked" style="font-size:10px;padding:2px 6px;margin-left:2px;"><?= $gMaint ?> bảo trì</span>
                                    <?php endif; ?>
                                </button>
                            <?php endforeach; ?>
                        </div>
                        <div style="display:flex;gap:6px;flex-wrap:wrap;align-items:center;">
                            <div style="position:relative;min-width:220px;flex:1 1 220px;max-width:300px;">
                                <i class="fa-solid fa-magnifying-glass" style="position:absolute;left:11px;top:50%;transform:translateY(-50%);color:var(--text-muted);font-size:12px;pointer-events:none;"></i>
                                <input type="text" id="presetSearchInput" class="form-input" placeholder="Tìm tên file .3105 hoặc tên hiển thị..." oninput="applyPresetFilters()" style="padding:6px 28px 6px 30px;font-size:12.5px;height:32px;">
                                <button type="button" id="clearPresetSearchBtn" onclick="clearPresetSearch()" title="Xóa tìm kiếm" style="display:none;position:absolute;right:7px;top:50%;transform:translateY(-50%);background:none;border:none;color:var(--text-muted);cursor:pointer;padding:2px 4px;font-size:12px;">
                                    <i class="fa-solid fa-xmark"></i>
                                </button>
                            </div>
                            <span id="presetMatchCountBadge" style="font-size:11.5px;color:#94a3b8;padding:0 4px;white-space:nowrap;"></span>
                            <button type="button" class="btn btn-sm preset-feat-btn active" data-feat="all" onclick="filterPresetFeature('all', this)" style="background:rgba(168,85,247,0.28);color:#fff;">Tất cả</button>
                            <button type="button" class="btn btn-sm preset-feat-btn" data-feat="aim" onclick="filterPresetFeature('aim', this)" style="background:rgba(255,255,255,0.06);color:#cbd5e1;">AIM</button>
                            <button type="button" class="btn btn-sm preset-feat-btn" data-feat="esp" onclick="filterPresetFeature('esp', this)" style="background:rgba(255,255,255,0.06);color:#cbd5e1;">ESP</button>
                            <button type="button" class="btn btn-sm preset-feat-btn" data-feat="modskin" onclick="filterPresetFeature('modskin', this)" style="background:rgba(255,255,255,0.06);color:#cbd5e1;">MODSKIN</button>
                            <?php if ($ffthRecoverableCount > 0): ?>
                                <button type="button" class="btn btn-sm"
                                    style="background:linear-gradient(135deg,#06b6d4,#0284c7);color:#fff;border:none;font-weight:700;"
                                    title="Chuyển toàn bộ file FFTH / FF_Thuong bị kẹt ở FFVN về đúng tab FFTH"
                                    onclick="if(confirm('Khôi phục <?= $ffthRecoverableCount ?> file FFTH về lại tab FFTH (tự đổi đường dẫn đầu → com.dts.freefireth)?')) document.getElementById('restoreFfthForm').submit();">
                                    <i class="fa-solid fa-rotate-left"></i> Khôi phục về FFTH (<?= $ffthRecoverableCount ?>)
                                </button>
                            <?php endif; ?>
                            <button type="button" class="btn btn-success btn-sm" onclick="bulkSetActivePresetCategory('stable')" title="Đặt toàn bộ file trong danh mục đang xem sang Đang ổn định">
                                <i class="fa-solid fa-check"></i> Ổn định hết
                            </button>
                            <button type="button" class="btn btn-warning btn-sm" onclick="bulkSetActivePresetCategory('risk')" title="Đặt toàn bộ file trong danh mục đang xem sang Rủi ro (vẫn bật được)">
                                <i class="fa-solid fa-triangle-exclamation"></i> Rủi ro hết
                            </button>
                            <button type="button" class="btn btn-danger btn-sm" onclick="bulkSetActivePresetCategory('maintenance')" title="Đặt toàn bộ file trong danh mục đang xem sang Bảo trì">
                                <i class="fa-solid fa-wrench"></i> Bảo trì hết
                            </button>
                            <button type="button" class="btn btn-sm" style="background:rgba(14,165,233,0.2);color:#7dd3fc;border:1px solid rgba(56,189,248,0.45);" onclick="bulkSetActivePresetLogMode('log_thang')" title="Gắn nhãn LOG THẲNG cho toàn bộ file đang xem">
                                <i class="fa-solid fa-bolt"></i> Log thẳng hết
                            </button>
                            <button type="button" class="btn btn-sm" style="background:rgba(168,85,247,0.22);color:#e9d5ff;border:1px solid rgba(168,85,247,0.45);" onclick="bulkSetActivePresetLogMode('log_40')" title="Gắn nhãn LOG 40% cho toàn bộ file đang xem">
                                <i class="fa-solid fa-percent"></i> Log 40% hết
                            </button>
                            <button type="button" class="btn btn-sm" style="background:rgba(148,163,184,0.14);color:#cbd5e1;border:1px solid rgba(148,163,184,0.3);" onclick="bulkSetActivePresetLogMode('')" title="Bỏ nhãn Log cho toàn bộ file đang xem">
                                <i class="fa-solid fa-eraser"></i> Bỏ nhãn Log
                            </button>
                            <button type="button" class="btn btn-danger btn-sm" style="background:rgba(220,38,38,0.22);color:#fca5a5;border:1px solid rgba(239,68,68,0.45);" onclick="submitBulkDeletePresets('category')" title="Xóa toàn bộ file trong tab Game & bộ lọc đang xem">
                                <i class="fa-solid fa-trash"></i> Xóa hết mục này
                            </button>
                            <button type="button" class="btn btn-danger btn-sm" style="background:#dc2626;color:#fff;font-weight:700;" onclick="submitBulkDeletePresets('all')" title="Xóa TOÀN BỘ tất cả file ở cả FFVN, FFTH và FFMAX">
                                <i class="fa-solid fa-trash-can"></i> Xóa tất cả file
                            </button>
                        </div>
                    </div>

                    <?php foreach ($presetGroupMeta as $gKey => $gMeta): ?>
                        <div id="presetPane_<?= $gKey ?>" class="preset-cat-pane" style="display: <?= $gKey === 'ffvn' ? 'block' : 'none' ?>;">
                            <div class="table-responsive">
                                <table>
                                    <thead>
                                        <tr>
                                            <th>TÊN HIỂN THỊ & FILE (<?= $gMeta['title'] ?>)</th>
                                            <th>GAME / DANH MỤC</th>
                                            <th>TRẠNG THÁI</th>
                                            <th>THÔNG BÁO BẢO TRÌ</th>
                                            <th>XÓA</th>
                                        </tr>
                                    </thead>
                                    <tbody>
                                        <?php if (empty($groupedPresets[$gKey])): ?>
                                            <tr><td colspan="5" style="text-align:center;color:var(--text-muted);padding:18px;">Chưa có file mod nào trong mục <?= $gMeta['title'] ?>.</td></tr>
                                        <?php else: foreach ($groupedPresets[$gKey] as $pItem):
                                            $pSrc = (string)($pItem['source'] ?? 'bundled');
                                            $pFile = (string)$pItem['file_name'];
                                            $pBid = (string)$pItem['bundle_id'];
                                            $formKey = ($pSrc === 'remote') ? ('custom:' . $pBid) : $pFile;
                                            $delKey = ($pSrc === 'remote') ? $pBid : $pFile;
                                            $pLabel = (string)$pItem['label'];
                                            $pGame = (string)($pItem['game_category'] ?? $gKey);
                                            $pFeat = (string)($pItem['feature_category'] ?? 'aim');
                                            $pStatus = (string)($pItem['status'] ?? 'stable');
                                            $pLogMode = (string)($pItem['log_mode'] ?? '');
                                            $isMaint = ($pStatus === 'maintenance');
                                            $isRisk = ($pStatus === 'risk');
                                            $isDlBlockedItem = ($pSrc === 'remote')
                                                ? !empty($settings['custom_presets'][$pBid]['download_blocked'])
                                                : !empty($settings['preset_policies'][$pFile]['download_blocked']);
                                            $rawMsg = ($pSrc === 'remote')
                                                ? trim((string)(($settings['custom_presets'][$pBid]['message'] ?? '')))
                                                : trim((string)(($settings['preset_policies'][$pFile]['message'] ?? '')));
                                            $sizeText = ($pSrc === 'remote' && !empty($pItem['size_bytes']))
                                                ? ' · ' . number_format(intval($pItem['size_bytes']) / 1048576, 2) . ' MB'
                                                : '';
                                        ?>
                                            <tr class="preset-row" data-feat="<?= htmlspecialchars($pFeat) ?>" data-search="<?= htmlspecialchars(strtolower($pLabel . ' ' . $pFile . ' ' . $pBid . ' ' . $pFeat . ' ' . $pGame)) ?>">
                                                <td style="min-width:210px;">
                                                    <div style="display:flex;gap:6px;align-items:center;flex-wrap:wrap;margin-bottom:5px;">
                                                        <?php if ($pSrc === 'remote'): ?>
                                                            <span class="badge badge-active" style="font-size:10px;background:rgba(16,185,129,0.2);color:#34d399;border-color:rgba(16,185,129,0.4);">SERVER UPLOAD</span>
                                                            <?php $pTargetBundle = trim((string)($pItem['target_bundle_id'] ?? '')); if ($pTargetBundle !== ''): ?>
                                                                <span class="badge" style="font-size:10px;background:rgba(6,182,212,0.18);color:#67e8f9;border-color:rgba(6,182,212,0.35);">→ <?= htmlspecialchars($pTargetBundle) ?></span>
                                                            <?php endif; ?>
                                                        <?php else: ?>
                                                            <span class="badge" style="font-size:10px;background:rgba(148,163,184,0.16);color:#cbd5e1;">TRONG APP</span>
                                                        <?php endif; ?>
                                                        <span class="badge" style="font-size:10px;background:rgba(168,85,247,0.2);color:#e9d5ff;"><?= strtoupper(htmlspecialchars($pFeat)) ?></span>
                                                        <?php if ($pLogMode === 'log_thang'): ?>
                                                            <span class="badge" style="font-size:10px;background:rgba(14,165,233,0.22);color:#7dd3fc;border:1px solid rgba(56,189,248,0.45);font-weight:800;">LOG THẲNG</span>
                                                        <?php elseif ($pLogMode === 'log_40'): ?>
                                                            <span class="badge" style="font-size:10px;background:rgba(249,115,22,0.22);color:#fdba74;border:1px solid rgba(251,146,60,0.48);font-weight:800;">LOG 40%</span>
                                                        <?php endif; ?>
                                                    </div>
                                                    <input type="text" name="preset_label[<?= htmlspecialchars($formKey) ?>]" class="form-input" value="<?= htmlspecialchars($pLabel) ?>" style="margin-bottom:4px;font-weight:600;">
                                                    <div style="font-size:11px;color:var(--text-muted);word-break:break-all;"><?= htmlspecialchars($pFile . $sizeText) ?></div>
                                                </td>
                                                <td style="min-width:140px;">
                                                    <select name="preset_game[<?= htmlspecialchars($formKey) ?>]" class="form-input" style="margin-bottom:6px;">
                                                        <option value="ffvn" <?= $pGame === 'ffvn' ? 'selected' : '' ?>>FFVN</option>
                                                        <option value="ffth" <?= $pGame === 'ffth' ? 'selected' : '' ?>>FFTH</option>
                                                        <option value="ffmax" <?= $pGame === 'ffmax' ? 'selected' : '' ?>>FFMAX</option>
                                                    </select>
                                                    <select name="preset_feature[<?= htmlspecialchars($formKey) ?>]" class="form-input">
                                                        <option value="aim" <?= $pFeat === 'aim' ? 'selected' : '' ?>>AIM</option>
                                                        <option value="esp" <?= $pFeat === 'esp' ? 'selected' : '' ?>>ESP</option>
                                                        <option value="modskin" <?= $pFeat === 'modskin' ? 'selected' : '' ?>>MODSKIN</option>
                                                    </select>
                                                </td>
                                                <td style="min-width:165px;">
                                                    <div style="margin-bottom:6px;">
                                                        <?php if ($isMaint): ?>
                                                            <span class="badge badge-blocked">Đang bảo trì</span>
                                                        <?php elseif ($isRisk): ?>
                                                            <span class="badge" style="background:rgba(245,158,11,0.22);color:#fbbf24;border:1px solid rgba(245,158,11,0.45);"><i class="fa-solid fa-triangle-exclamation"></i> Rủi ro (Vẫn bật)</span>
                                                        <?php else: ?>
                                                            <span class="badge badge-active">Đang ổn định</span>
                                                        <?php endif; ?>
                                                    </div>
                                                    <select name="preset_status[<?= htmlspecialchars($formKey) ?>]" class="form-input preset-status-select" style="margin-bottom:6px;">
                                                        <option value="stable" <?= (!$isMaint && !$isRisk) ? 'selected' : '' ?>>Đang ổn định</option>
                                                        <option value="risk" <?= $isRisk ? 'selected' : '' ?>>Rủi ro (Vẫn bật được)</option>
                                                        <option value="maintenance" <?= $isMaint ? 'selected' : '' ?>>Bảo trì (Tạm khóa)</option>
                                                    </select>
                                                    <select name="preset_log_mode[<?= htmlspecialchars($formKey) ?>]" class="form-input preset-log-select">
                                                        <option value="" <?= ($pLogMode !== 'log_thang' && $pLogMode !== 'log_40') ? 'selected' : '' ?>>Nhãn Log: Không gắn</option>
                                                        <option value="log_thang" <?= $pLogMode === 'log_thang' ? 'selected' : '' ?>>⚡ LOG THẲNG</option>
                                                        <option value="log_40" <?= $pLogMode === 'log_40' ? 'selected' : '' ?>>📊 LOG 40%</option>
                                                    </select>
                                                    <label style="display:inline-flex;align-items:center;gap:6px;margin-top:6px;font-size:11.5px;color:<?= $isDlBlockedItem ? '#f87171' : '#94a3b8' ?>;cursor:pointer;">
                                                        <input type="checkbox" name="preset_download_blocked[<?= htmlspecialchars($formKey) ?>]" value="1" <?= $isDlBlockedItem ? 'checked' : '' ?> style="accent-color:#ef4444;">
                                                        <span><i class="fa-solid fa-ban"></i> Chặn tải file này</span>
                                                    </label>
                                                </td>
                                                <td style="min-width:190px;">
                                                    <input type="text" name="preset_message[<?= htmlspecialchars($formKey) ?>]" class="form-input" value="<?= htmlspecialchars($rawMsg) ?>" placeholder="VD: Đang bảo trì hoặc cảnh báo rủi ro...">
                                                </td>
                                                <td>
                                                    <div style="display:flex;gap:6px;flex-wrap:wrap;align-items:center;">
                                                        <?php if ($pSrc === 'remote' && in_array($pGame, ['ffvn', 'ffth'], true)):
                                                            $cloneTarget = ($pGame === 'ffvn') ? 'ffth' : 'ffvn';
                                                            $cloneLabelBtn = ($pGame === 'ffvn') ? 'Sang FFTH' : 'Sang FFVN';
                                                        ?>
                                                            <button type="button" class="btn btn-sm"
                                                                style="background:rgba(6,182,212,0.18);color:#67e8f9;border:1px solid rgba(6,182,212,0.38);"
                                                                title="Nhân bản file này sang <?= strtoupper($cloneTarget) ?> và tự đổi đường dẫn đầu"
                                                                onclick="submitClonePreset('<?= htmlspecialchars($delKey, ENT_QUOTES) ?>', '<?= $cloneTarget ?>', '<?= htmlspecialchars($pLabel, ENT_QUOTES) ?>')">
                                                                <i class="fa-solid fa-clone"></i> <?= $cloneLabelBtn ?>
                                                            </button>
                                                        <?php endif; ?>
                                                        <button type="button" class="btn btn-danger btn-sm"
                                                            onclick="submitDeletePreset('<?= htmlspecialchars($pSrc, ENT_QUOTES) ?>', '<?= htmlspecialchars($delKey, ENT_QUOTES) ?>', '<?= htmlspecialchars($pLabel, ENT_QUOTES) ?>')">
                                                            <i class="fa-solid fa-trash"></i> Xóa
                                                        </button>
                                                    </div>
                                                </td>
                                            </tr>
                                        <?php endforeach; ?>
                                            <tr class="preset-no-match-row" style="display:none;"><td colspan="5" style="text-align:center;color:var(--text-muted);padding:18px;">Không tìm thấy file mod nào khớp với từ khóa tìm kiếm.</td></tr>
                                        <?php endif; ?>
                                    </tbody>
                                </table>
                            </div>
                        </div>
                    <?php endforeach; ?>
                    <div style="margin-top:14px;">
                        <button type="submit" class="btn btn-primary btn-sm"><i class="fa-solid fa-floppy-disk"></i> Lưu Danh Mục & Trạng Thái File Mod</button>
                    </div>
                </form>

                <form method="POST" id="deletePresetForm" style="display:none;">
                    <?= csrfField() ?>
                    <input type="hidden" name="action" value="delete_preset">
                    <input type="hidden" name="preset_source" id="delPresetSource" value="">
                    <input type="hidden" name="preset_key" id="delPresetKey" value="">
                </form>

                <form method="POST" id="clonePresetForm" style="display:none;">
                    <?= csrfField() ?>
                    <input type="hidden" name="action" value="clone_custom_preset">
                    <input type="hidden" name="preset_key" id="clonePresetKey" value="">
                    <input type="hidden" name="target_game" id="cloneTargetGame" value="">
                </form>

                <form method="POST" id="restoreFfthForm" style="display:none;">
                    <?= csrfField() ?>
                    <input type="hidden" name="action" value="restore_ffth_presets">
                </form>

                <form method="POST" id="bulkDeletePresetsForm" style="display:none;">
                    <?= csrfField() ?>
                    <input type="hidden" name="action" value="delete_presets_bulk">
                    <input type="hidden" name="delete_scope" id="bulkDelScope" value="">
                    <input type="hidden" name="target_game" id="bulkDelGame" value="">
                    <input type="hidden" name="target_feat" id="bulkDelFeat" value="">
                </form>

                <?php if (!empty($deletedBundledList)): ?>
                    <div style="margin-top:20px;padding:14px;background:rgba(239,68,68,0.06);border:1px solid rgba(239,68,68,0.25);border-radius:var(--radius-md);">
                        <div style="display:flex;align-items:center;justify-content:space-between;gap:10px;flex-wrap:wrap;margin-bottom:10px;">
                            <div style="font-weight:700;color:#fca5a5;">
                                <i class="fa-solid fa-trash-can-arrow-up"></i> File Có Sẵn Trong App Đã Xóa (<?= count($deletedBundledList) ?>) — App iOS sẽ tự ẩn/xóa các file này
                            </div>
                            <form method="POST" style="margin:0;">
                                <?= csrfField() ?>
                                <input type="hidden" name="action" value="restore_all_bundled_presets">
                                <button type="submit" class="btn btn-success btn-sm"><i class="fa-solid fa-rotate-left"></i> Khôi phục tất cả (<?= count($deletedBundledList) ?>)</button>
                            </form>
                        </div>
                        <div style="display:flex;flex-direction:column;gap:8px;">
                            <?php foreach ($deletedBundledList as $dItem): ?>
                                <form method="POST" style="display:flex;align-items:center;justify-content:space-between;gap:10px;padding:8px 10px;background:rgba(0,0,0,0.25);border-radius:var(--radius-sm);">
                                    <?= csrfField() ?>
                                    <input type="hidden" name="action" value="restore_bundled_preset">
                                    <input type="hidden" name="preset_key" value="<?= htmlspecialchars($dItem['file_name']) ?>">
                                    <div>
                                        <strong><?= htmlspecialchars($dItem['label']) ?></strong>
                                        <span style="font-size:11px;color:var(--text-muted);margin-left:8px;"><?= htmlspecialchars($dItem['file_name']) ?></span>
                                    </div>
                                    <button type="submit" class="btn btn-success btn-sm"><i class="fa-solid fa-rotate-left"></i> Khôi phục vào App</button>
                                </form>
                            <?php endforeach; ?>
                        </div>
                    </div>
                <?php endif; ?>
            </div>

            <div class="content-card">
                <div class="card-header" style="display:flex;align-items:center;justify-content:space-between;gap:10px;flex-wrap:wrap;">
                    <span class="card-title"><i class="fa-solid fa-fingerprint"></i> Quản Lý &amp; Thu Hồi Bản Build (Tự chia ESign / TrollStore)</span>
                </div>

                <?php
                    $esignManifests = [];
                    $trollstoreManifests = [];
                    foreach ($allManifests as $mIdx => $m) {
                        if (!empty($m['deleted'])) {
                            continue;
                        }
                        $mChan = strtolower(trim((string)($m['channel'] ?? '')));
                        if ($mChan === '') {
                            $mChan = (stripos((string)($m['note'] ?? ''), 'trollstore') !== false) ? 'trollstore' : 'esign';
                        }
                        if ($mChan === 'trollstore') {
                            $trollstoreManifests[$mIdx] = $m;
                        } else {
                            $esignManifests[$mIdx] = $m;
                        }
                    }
                    $manifestGroups = [
                        [
                            'key' => 'esign',
                            'title' => 'ESign / IPA Thường',
                            'icon' => 'fa-file-zipper',
                            'accent' => '#60a5fa',
                            'border' => 'rgba(96,165,250,0.32)',
                            'empty' => 'Chưa có bản ESign / IPA thường nào.',
                            'rows' => $esignManifests,
                        ],
                        [
                            'key' => 'trollstore',
                            'title' => 'TrollStore IPA',
                            'icon' => 'fa-bolt',
                            'accent' => '#fbbf24',
                            'border' => 'rgba(251,191,36,0.32)',
                            'empty' => 'Chưa có bản TrollStore IPA nào.',
                            'rows' => $trollstoreManifests,
                        ],
                    ];
                ?>
                <form method="POST" id="bulkManifestForm" style="display:none;">
                    <?= csrfField() ?>
                    <input type="hidden" name="action" value="bulk_manifest_action">
                    <input type="hidden" name="bulk_op" id="bulkManifestOp" value="">
                    <div id="bulkManifestInputs"></div>
                </form>
                <div style="display:flex;align-items:center;justify-content:space-between;gap:10px;flex-wrap:wrap;margin-bottom:12px;padding:10px 12px;background:rgba(15,23,42,0.55);border:1px solid rgba(255,255,255,0.08);border-radius:10px;">
                    <span style="font-size:12px;color:var(--text-muted);">
                        Đã tích chọn: <strong id="manifestSelCount" style="color:#f8fafc;">0</strong> bản dựng
                    </span>
                    <div style="display:flex;gap:8px;flex-wrap:wrap;">
                        <button type="button" class="btn btn-sm btn-danger" onclick="submitManifestBulk('revoke', null)">
                            <i class="fa-solid fa-ban"></i> Thu hồi đã chọn
                        </button>
                        <button type="button" class="btn btn-sm btn-primary" onclick="submitManifestBulk('restore', null)">
                            <i class="fa-solid fa-rotate-left"></i> Khôi phục đã chọn
                        </button>
                        <button type="button" class="btn btn-sm btn-danger" onclick="submitManifestBulk('delete', null)">
                            <i class="fa-solid fa-trash"></i> Xóa đã chọn
                        </button>
                    </div>
                </div>
                <div style="display:grid;grid-template-columns:repeat(auto-fit,minmax(460px,1fr));gap:16px;align-items:start;">
                    <?php foreach ($manifestGroups as $grp): ?>
                        <?php
                            $grpValidCount = 0;
                            foreach ($grp['rows'] as $rowItem) {
                                if (empty($rowItem['revoked'])) { $grpValidCount++; }
                            }
                            $gKey = $grp['key'];
                        ?>
                        <div style="border:1px solid <?= $grp['border'] ?>;border-radius:12px;padding:14px;background:rgba(15,23,42,0.45);">
                            <div style="display:flex;align-items:center;justify-content:space-between;gap:8px;margin-bottom:12px;">
                                <span style="font-weight:700;font-size:14px;color:<?= $grp['accent'] ?>;">
                                    <i class="fa-solid <?= $grp['icon'] ?>"></i> <?= htmlspecialchars($grp['title']) ?>
                                </span>
                                <span style="font-size:12px;color:var(--text-muted);">
                                    Hợp lệ: <strong><?= $grpValidCount ?></strong> / <?= count($grp['rows']) ?>
                                </span>
                            </div>
                            <div class="table-responsive">
                                <table>
                                    <thead>
                                        <tr>
                                            <th style="width:32px;text-align:center;">
                                                <input type="checkbox" title="Chọn tất cả <?= htmlspecialchars($grp['title']) ?>" onchange="toggleManifestGroupAll('<?= $gKey ?>', this.checked)">
                                            </th>
                                            <th>PACKAGE / VER</th>
                                            <th>HASH (APP / SEC)</th>
                                            <th>TRẠNG THÁI</th>
                                            <th>THAO TÁC</th>
                                        </tr>
                                    </thead>
                                    <tbody>
                                        <?php if (empty($grp['rows'])): ?>
                                            <tr><td colspan="5" style="text-align:center;color:var(--text-muted);padding:18px;"><?= htmlspecialchars($grp['empty']) ?></td></tr>
                                        <?php else: foreach ($grp['rows'] as $mIdx => $m): ?>
                                            <tr>
                                                <td style="text-align:center;">
                                                    <input type="checkbox" class="manifest-cb manifest-cb-<?= $gKey ?>" value="<?= $mIdx ?>" onchange="updateManifestSelCount()">
                                                </td>
                                                <td>
                                                    <strong><?= htmlspecialchars($m['version']) ?></strong> (<?= htmlspecialchars($m['build'] ?? '') ?>)
                                                    <div style="font-size:11px;color:var(--text-muted);"><?= htmlspecialchars($m['package_id']) ?> · <?= htmlspecialchars($m['registered_at'] ?? '') ?></div>
                                                </td>
                                                <td>
                                                    <div style="display:flex;flex-direction:column;gap:4px;">
                                                        <span class="code-box" title="App __TEXT"><?= htmlspecialchars(substr($m['app_hash'], 0, 14)) ?>...</span>
                                                        <span class="code-box" title="libsec_core __TEXT"><?= htmlspecialchars(substr($m['sec_hash'], 0, 14)) ?>...</span>
                                                    </div>
                                                </td>
                                                <td><?= empty($m['revoked']) ? '<span class="badge badge-active">Hợp lệ</span>' : '<span class="badge badge-blocked">Đã thu hồi</span>' ?></td>
                                                <td>
                                                    <form method="POST" style="display:inline;">
                                                        <?= csrfField() ?>
                                                        <input type="hidden" name="action" value="toggle_manifest_revoke">
                                                        <input type="hidden" name="manifest_idx" value="<?= $mIdx ?>">
                                                        <button type="submit" class="btn btn-sm <?= empty($m['revoked']) ? 'btn-danger' : 'btn-primary' ?>"><?= empty($m['revoked']) ? 'Thu hồi' : 'Khôi phục' ?></button>
                                                    </form>
                                                    <form method="POST" style="display:inline;">
                                                        <?= csrfField() ?>
                                                        <input type="hidden" name="action" value="delete_manifest">
                                                        <input type="hidden" name="manifest_idx" value="<?= $mIdx ?>">
                                                        <button type="submit" class="btn btn-danger btn-sm"><i class="fa-solid fa-trash"></i></button>
                                                    </form>
                                                </td>
                                            </tr>
                                        <?php endforeach; endif; ?>
                                    </tbody>
                                </table>
                            </div>
                        </div>
                    <?php endforeach; ?>
                </div>
                <script>
                function updateManifestSelCount() {
                    const c = document.querySelectorAll('.manifest-cb:checked').length;
                    const el = document.getElementById('manifestSelCount');
                    if (el) el.textContent = String(c);
                }
                function toggleManifestGroupAll(grpKey, checked) {
                    document.querySelectorAll('.manifest-cb-' + grpKey).forEach(cb => {
                        cb.checked = checked;
                    });
                    updateManifestSelCount();
                }
                function submitManifestBulk(op, grpKey) {
                    const selector = grpKey ? ('.manifest-cb-' + grpKey + ':checked') : '.manifest-cb:checked';
                    const checked = Array.from(document.querySelectorAll(selector));
                    if (checked.length === 0) {
                        alert('Vui lòng tích chọn ít nhất 1 bản dựng trước.');
                        return;
                    }
                    const labels = {
                        revoke: 'thu hồi',
                        restore: 'khôi phục',
                        delete: 'xóa'
                    };
                    if (op === 'delete' && !confirm('Xác nhận xóa ' + checked.length + ' bản dựng đã chọn?')) {
                        return;
                    }
                    if (op === 'revoke' && !confirm('Xác nhận ' + (labels[op] || op) + ' ' + checked.length + ' bản dựng đã chọn?')) {
                        return;
                    }
                    const box = document.getElementById('bulkManifestInputs');
                    box.innerHTML = '';
                    checked.forEach(cb => {
                        const inp = document.createElement('input');
                        inp.type = 'hidden';
                        inp.name = 'manifest_indices[]';
                        inp.value = cb.value;
                        box.appendChild(inp);
                    });
                    document.getElementById('bulkManifestOp').value = op;
                    document.getElementById('bulkManifestForm').submit();
                }
                </script>

                <details style="margin-top:14px;">
                    <summary style="cursor:pointer;font-size:12px;color:var(--text-muted);font-weight:600;">
                        <i class="fa-solid fa-plus"></i> Đăng ký Build Hash thủ công (CI GitHub Actions đã tự động đăng ký)
                    </summary>
                    <form method="POST" style="margin-top:12px;">
                        <?= csrfField() ?>
                        <input type="hidden" name="action" value="add_build_manifest">
                        <div class="form-row">
                            <div>
                                <label class="form-label">Kênh cài đặt</label>
                                <select name="channel" class="form-input">
                                    <option value="esign">ESign / IPA Thường</option>
                                    <option value="trollstore">TrollStore IPA</option>
                                </select>
                            </div>
                            <div><label class="form-label">Package ID</label><input type="text" name="package_id" class="form-input" value="com.apple.mobile.MobileHouseArrest" required></div>
                            <div><label class="form-label">Version</label><input type="text" name="version" class="form-input" placeholder="2.1.0" required></div>
                            <div><label class="form-label">Build</label><input type="text" name="build" class="form-input" placeholder="9"></div>
                        </div>
                        <div class="form-row">
                            <div><label class="form-label">App __TEXT SHA-256 (64 hex)</label><input type="text" name="app_hash" class="form-input" required></div>
                            <div><label class="form-label">libsec_core __TEXT SHA-256 (64 hex)</label><input type="text" name="sec_hash" class="form-input" required></div>
                            <div><label class="form-label">Ghi chú</label><input type="text" name="note" class="form-input" placeholder="CI Release"></div>
                        </div>
                        <button type="submit" class="btn btn-primary btn-sm"><i class="fa-solid fa-plus"></i> Đăng Ký Build Hash</button>
                    </form>
                </details>
            </div>

            <div class="content-card" style="border: 1px solid rgba(16,185,129,0.4); margin-bottom: 20px;">
                <div class="card-header">
                    <span class="card-title" style="color:#34d399;"><i class="fa-solid fa-shield-halved"></i> Duyệt Bảo Mật Theo HWID — Miễn Quét Bảo Mật (<?= count($approvedHwidMap) ?>)</span>
                </div>
                <p style="font-size: 12.5px; color: var(--text-muted); margin: 0 0 14px 0; line-height: 1.5;">
                    Khi duyệt một mã <strong>HWID / Device Fingerprint</strong> tại đây, thiết bị đó sẽ nhận phản hồi ký số <code>security_bypass=true</code> từ ServerKey:
                    <strong>tự động bỏ qua toàn bộ quét Anti-Tamper, Anti-Debug, Anti-Hook &amp; kiểm tra chữ ký binary</strong> để vào app thành công (trừ khi thiết bị bị Ban).
                </p>

                <form method="POST" style="margin-bottom: 18px;">
                    <?= csrfField() ?>
                    <input type="hidden" name="action" value="approve_security_device">
                    <input type="hidden" name="return_tab" value="securityTab">
                    <div class="form-row">
                        <div>
                            <label class="form-label">Mã HWID / Device Fingerprint cần duyệt</label>
                            <input type="text" name="hwid" class="form-input" required placeholder="Dán mã HWID 64 ký tự từ màn hình App...">
                        </div>
                        <div>
                            <label class="form-label">Ghi chú (Tên khách / Lý do duyệt)</label>
                            <input type="text" name="note" class="form-input" placeholder="Ví dụ: Khách VIP / Máy Jailbreak / Ký chứng chỉ riêng">
                        </div>
                    </div>
                    <button type="submit" class="btn btn-sm" style="background: linear-gradient(135deg, #10b981, #059669); color: #fff; border: none;"><i class="fa-solid fa-check-double"></i> Duyệt Bảo Mật HWID Này</button>
                </form>

                <?php if (!empty($pendingSecurityHwids)): ?>
                    <div style="margin-bottom: 18px; padding: 12px 14px; border-radius: 10px; background: rgba(245,158,11,0.08); border: 1px solid rgba(245,158,11,0.32);">
                        <div style="font-size: 12px; font-weight: 700; color: #fbbf24; margin-bottom: 10px;">
                            <i class="fa-solid fa-clock-rotate-left"></i> Thiết Bị Vừa Bị Chặn Bảo Mật Gần Đây (Chờ Duyệt: <?= count($pendingSecurityHwids) ?>)
                        </div>
                        <div class="table-responsive">
                            <table>
                                <thead><tr><th>HWID THIẾT BỊ</th><th>LOẠI CHẶN / CHI TIẾT</th><th>IP / THỜI GIAN</th><th>DUYỆT NHANH</th></tr></thead>
                                <tbody>
                                    <?php foreach ($pendingSecurityHwids as $ph): ?>
                                        <tr>
                                            <td><span class="code-box" style="color:#fbbf24;border-color:rgba(245,158,11,0.4);"><?= htmlspecialchars($ph['hwid']) ?></span></td>
                                            <td style="font-size:12px;">
                                                <span class="badge badge-blocked" style="font-size:10px;margin-right:6px;"><?= htmlspecialchars($ph['action']) ?></span>
                                                <span style="color:var(--text-muted);"><?= htmlspecialchars($ph['details']) ?></span>
                                            </td>
                                            <td style="font-size:11.5px;color:var(--text-muted);"><?= htmlspecialchars($ph['ip']) ?> · <?= htmlspecialchars($ph['time']) ?></td>
                                            <td>
                                                <form method="POST" style="display:inline;">
                                                    <?= csrfField() ?>
                                                    <input type="hidden" name="action" value="approve_security_device">
                                                    <input type="hidden" name="return_tab" value="securityTab">
                                                    <input type="hidden" name="hwid" value="<?= htmlspecialchars($ph['hwid']) ?>">
                                                    <input type="hidden" name="note" value="Duyệt nhanh từ log <?= htmlspecialchars($ph['action']) ?>">
                                                    <button type="submit" class="btn btn-sm" style="background: rgba(16,185,129,0.2); color: #34d399; border: 1px solid rgba(16,185,129,0.45);"><i class="fa-solid fa-check"></i> Duyệt Ngay</button>
                                                </form>
                                            </td>
                                        </tr>
                                    <?php endforeach; ?>
                                </tbody>
                            </table>
                        </div>
                    </div>
                <?php endif; ?>

                <div class="table-responsive">
                    <table>
                        <thead><tr><th>HWID ĐÃ DUYỆT BẢO MẬT</th><th>GHI CHÚ</th><th>NGƯỜI DUYỆT / THỜI GIAN</th><th>TRẠNG THÁI</th><th>THAO TÁC</th></tr></thead>
                        <tbody>
                            <?php if (empty($approvedHwidMap)): ?>
                                <tr><td colspan="5" style="text-align:center;color:var(--text-muted);padding:20px;">Chưa có thiết bị nào được duyệt miễn quét bảo mật.</td></tr>
                            <?php else: foreach ($approvedHwidMap as $ad):
                                $adHwid = (string)$ad['hwid'];
                                $adAlsoBanned = !empty($bannedHwidMap[strtolower(trim($adHwid))]);
                            ?>
                                <tr>
                                    <td><span class="code-box" style="color:#34d399;border-color:rgba(16,185,129,0.45);"><?= htmlspecialchars($adHwid) ?></span></td>
                                    <td><?= htmlspecialchars((string)($ad['note'] ?: 'Miễn quét bảo mật')) ?></td>
                                    <td style="font-size:11.5px;color:var(--text-muted);"><?= htmlspecialchars((string)($ad['approved_by'] ?? 'admin')) ?> · <?= htmlspecialchars((string)($ad['approved_at'] ?? '')) ?></td>
                                    <td>
                                        <?php if ($adAlsoBanned): ?>
                                            <span class="badge badge-blocked">ĐANG BỊ BAN (ƯU TIÊN BAN)</span>
                                        <?php else: ?>
                                            <span class="badge badge-active">MIỄN QUÉT BẢO MẬT</span>
                                        <?php endif; ?>
                                    </td>
                                    <td>
                                        <form method="POST" style="display:inline;" onsubmit="return confirm('Hủy duyệt bảo mật cho thiết bị này? Máy sẽ bị quét bảo mật lại như bình thường.');">
                                            <?= csrfField() ?>
                                            <input type="hidden" name="action" value="revoke_security_device">
                                            <input type="hidden" name="return_tab" value="securityTab">
                                            <input type="hidden" name="hwid" value="<?= htmlspecialchars($adHwid) ?>">
                                            <button type="submit" class="btn btn-danger btn-sm"><i class="fa-solid fa-xmark"></i> Hủy Duyệt</button>
                                        </form>
                                    </td>
                                </tr>
                            <?php endforeach; endif; ?>
                        </tbody>
                    </table>
                </div>
            </div>

            <div class="content-card" style="border: 1px solid rgba(239,68,68,0.35);">
                <div class="card-header" style="display:flex;align-items:center;justify-content:space-between;gap:10px;flex-wrap:wrap;">
                    <span class="card-title"><i class="fa-solid fa-ban"></i> Danh Sách Thiết Bị Bị Ban / Mở Ban Theo HWID (<?= count($bannedHwidMap) ?>)</span>
                    <?php if (!empty($bannedHwidMap)): ?>
                        <div style="display:flex;gap:8px;flex-wrap:wrap;">
                            <form method="POST" style="display:inline;" onsubmit="return confirm('Mở Ban các máy bị khóa bởi Unrecognized __TEXT hash / Sec dylib hash mismatch và mở khóa Key liên kết?');">
                                <?= csrfField() ?>
                                <input type="hidden" name="action" value="unban_hash_deny_devices">
                                <input type="hidden" name="return_tab" value="securityTab">
                                <button type="submit" class="btn btn-primary btn-sm"><i class="fa-solid fa-wand-magic-sparkles"></i> Mở Ban Lỗi Bản Cũ (HASH_DENY)</button>
                            </form>
                            <form method="POST" style="display:inline;" onsubmit="return confirm('Xác nhận MỞ BAN toàn bộ <?= count($bannedHwidMap) ?> thiết bị và mở khóa các Key liên kết?');">
                                <?= csrfField() ?>
                                <input type="hidden" name="action" value="unban_all_devices">
                                <input type="hidden" name="return_tab" value="securityTab">
                                <input type="hidden" name="restore_linked_keys" value="1">
                                <button type="submit" class="btn btn-success btn-sm"><i class="fa-solid fa-lock-open"></i> Mở Ban Tất Cả (<?= count($bannedHwidMap) ?>)</button>
                            </form>
                        </div>
                    <?php endif; ?>
                </div>

                <div style="display:grid;grid-template-columns:repeat(auto-fit,minmax(360px,1fr));gap:14px;margin-bottom:18px;">
                    <form method="POST" style="border:1px solid rgba(239,68,68,0.3);border-radius:10px;padding:14px;background:rgba(127,29,29,0.12);">
                        <?= csrfField() ?>
                        <input type="hidden" name="action" value="ban_device">
                        <input type="hidden" name="return_tab" value="securityTab">
                        <div style="font-weight:700;font-size:13px;color:#f87171;margin-bottom:10px;"><i class="fa-solid fa-ban"></i> Ban Thiết Bị Theo HWID</div>
                        <div class="form-row">
                            <div>
                                <label class="form-label">Mã HWID / Device Fingerprint cần Ban</label>
                                <input type="text" name="hwid" class="form-input" required placeholder="Nhập UUID hoặc SHA-256 HWID của máy...">
                            </div>
                            <div>
                                <label class="form-label">Lý do khóa (Hiển thị trên App)</label>
                                <input type="text" name="reason" class="form-input" placeholder="Ví dụ: Crack / Can thiệp hệ thống / Share Key">
                            </div>
                        </div>
                        <button type="submit" class="btn btn-danger btn-sm"><i class="fa-solid fa-ban"></i> Ban Thiết Bị Này</button>
                    </form>

                    <form method="POST" style="border:1px solid rgba(16,185,129,0.35);border-radius:10px;padding:14px;background:rgba(6,78,59,0.14);">
                        <?= csrfField() ?>
                        <input type="hidden" name="action" value="unban_device">
                        <input type="hidden" name="return_tab" value="securityTab">
                        <div style="font-weight:700;font-size:13px;color:#34d399;margin-bottom:10px;"><i class="fa-solid fa-unlock"></i> Mở Ban Thiết Bị Theo HWID</div>
                        <div class="form-row">
                            <div>
                                <label class="form-label">Mã HWID cần Mở Ban (hỗ trợ nhập tiền tố từ 6 ký tự)</label>
                                <input type="text" name="hwid" class="form-input" required placeholder="Dán HWID đầy đủ hoặc đoạn đầu (vd: DEV-C3CD)...">
                            </div>
                        </div>
                        <label style="display:flex;align-items:center;gap:8px;font-size:12px;color:var(--text-muted);margin:6px 0 10px 0;cursor:pointer;">
                            <input type="checkbox" name="restore_linked_keys" value="1" checked>
                            Mở khóa lại luôn Key bị Auto-Ban gắn với HWID này
                        </label>
                        <button type="submit" class="btn btn-success btn-sm"><i class="fa-solid fa-unlock"></i> Mở Ban Thiết Bị Này</button>
                    </form>
                </div>

                <?php if (!empty($bannedHwidMap)): ?>
                    <div style="margin-bottom:12px;">
                        <input type="text" id="bannedHwidFilter" class="form-input" placeholder="Tìm nhanh theo HWID, lý do khóa hoặc key liên quan..." oninput="var q=this.value.toLowerCase().trim();document.querySelectorAll('#bannedHwidTable tbody tr').forEach(function(tr){tr.style.display=!q||tr.textContent.toLowerCase().indexOf(q)!==-1?'':'none';});">
                    </div>
                <?php endif; ?>

                <div class="table-responsive">
                    <table id="bannedHwidTable">
                        <thead><tr><th>HWID THIẾT BỊ</th><th>LÝ DO KHÓA</th><th>KEY LIÊN QUAN</th><th>NGƯỜI BAN / THỜI GIAN</th><th>THAO TÁC</th></tr></thead>
                        <tbody>
                            <?php if (empty($bannedHwidMap)): ?>
                                <tr><td colspan="5" style="text-align:center;color:var(--text-muted);padding:20px;">Chưa có thiết bị nào bị Ban.</td></tr>
                            <?php else: foreach ($bannedHwidMap as $bd): ?>
                                <tr>
                                    <td><span class="code-box" style="color:#f87171;border-color:rgba(239,68,68,0.4);"><?= htmlspecialchars((string)$bd['hwid']) ?></span></td>
                                    <td><?= htmlspecialchars((string)($bd['reason'] ?: 'Không ghi rõ')) ?></td>
                                    <td><?= !empty($bd['source_key']) ? '<span class="code-box">' . htmlspecialchars((string)$bd['source_key']) . '</span>' : '-' ?></td>
                                    <td style="font-size:11.5px;color:var(--text-muted);"><?= htmlspecialchars((string)($bd['banned_by'] ?? 'admin')) ?> · <?= htmlspecialchars((string)($bd['banned_at'] ?? '')) ?></td>
                                    <td>
                                        <form method="POST" style="display:inline;" onsubmit="return confirm('Mở Ban thiết bị này và mở khóa Key liên kết (nếu có)?');">
                                            <?= csrfField() ?>
                                            <input type="hidden" name="action" value="unban_device">
                                            <input type="hidden" name="return_tab" value="securityTab">
                                            <input type="hidden" name="restore_linked_keys" value="1">
                                            <input type="hidden" name="hwid" value="<?= htmlspecialchars((string)$bd['hwid']) ?>">
                                            <button type="submit" class="btn btn-success btn-sm"><i class="fa-solid fa-unlock"></i> Mở Ban</button>
                                        </form>
                                    </td>
                                </tr>
                            <?php endforeach; endif; ?>
                        </tbody>
                    </table>
                </div>
            </div>
        </div>

        <!-- TAB 2: USERS -->
        <div id="usersTab" class="tab-pane" style="display: none;">
            <div class="content-card">
                <div class="card-header">
                    <span class="card-title"><i class="fa-solid fa-user-plus"></i> Thêm Tài Khoản Mới Trực Tiếp</span>
                </div>
                <form method="POST">
                    <?= csrfField() ?>
                    <input type="hidden" name="action" value="add_user">
                    <div class="form-row">
                        <div>
                            <label class="form-label">Tên tài khoản</label>
                            <input type="text" name="username" class="form-input" required placeholder="Tên đăng nhập">
                        </div>
                        <div>
                            <label class="form-label">Mật khẩu</label>
                            <input type="text" name="password" class="form-input" required placeholder="Mật khẩu">
                        </div>
                        <div>
                            <label class="form-label">Hạng thành viên</label>
                            <select name="role" class="form-select">
                                <option value="vip">VIP Member</option>
                                <option value="member">Thành Viên Thường</option>
                                <option value="seller">Seller (Chỉ duyệt Key — seller.php)</option>
                                <option value="admin">Quản Trị Viên (Admin)</option>
                            </select>
                        </div>
                        <div>
                            <label class="form-label">Thời hạn sử dụng</label>
                            <select name="duration" class="form-select" style="color: #22d3ee; font-weight: 700;">
                                <option value="1h">1 Giờ</option>
                                <option value="1d">1 Ngày</option>
                                <option value="7d">7 Ngày</option>
                                <option value="30d" selected>30 Ngày</option>
                                <option value="permanent">Vĩnh Viễn</option>
                            </select>
                        </div>
                    </div>
                    <button type="submit" class="btn btn-primary"><i class="fa-solid fa-plus"></i> Tạo Tài Khoản</button>
                </form>
            </div>

            <div class="content-card">
                <div class="card-header">
                    <span class="card-title"><i class="fa-solid fa-table-list"></i> Danh Sách Tài Khoản (<?= count($filteredUsers) ?>)</span>
                    <form method="GET" style="display: flex; gap: 8px;">
                        <input type="text" name="q" class="form-input" style="width: 250px; padding: 7px 12px; font-size: 12.5px;" placeholder="Tìm username hoặc HWID..." value="<?= htmlspecialchars($_GET['q'] ?? '') ?>">
                        <button type="submit" class="btn btn-primary btn-sm"><i class="fa-solid fa-search"></i> Tìm</button>
                    </form>
                </div>
                <div style="font-size: 12px; color: #94a3b8; margin-bottom: 10px; background: rgba(6, 182, 212, 0.08); border: 1px solid rgba(6, 182, 212, 0.2); border-radius: 8px; padding: 9px 12px;">
                    <i class="fa-solid fa-shield-halved" style="color: #22d3ee;"></i> <strong>Chế độ 1 Tài Khoản = 1 Thiết Bị:</strong> Khi tài khoản đăng nhập lần đầu sẽ tự động khóa chặt vào HWID thiết bị đó. Mọi máy khác đăng nhập cùng tài khoản sẽ bị chặn ngay lập tức cho đến khi bạn bấm nút <strong>Reset HWID</strong> (<i class="fa-solid fa-arrows-rotate"></i>).
                </div>
                <div style="font-size: 12px; color: #e9d5ff; margin-bottom: 14px; background: rgba(168, 85, 247, 0.1); border: 1px solid rgba(168, 85, 247, 0.3); border-radius: 8px; padding: 9px 12px; display: flex; justify-content: space-between; align-items: center; gap: 8px; flex-wrap: wrap;">
                    <span><i class="fa-solid fa-store" style="color: #c084fc;"></i> <strong>Trang duyệt Key riêng cho Seller:</strong> Tài khoản hạng <code style="color:#38bdf8;">Seller</code> đăng nhập tại <code style="color:#38bdf8;">seller.php</code> (chỉ có quyền bấm <strong>Duyệt Key</strong>, không vào được Admin).</span>
                    <a href="seller.php" target="_blank" class="btn btn-sm" style="background: rgba(168,85,247,0.22); color: #e9d5ff; border: 1px solid rgba(168,85,247,0.45);"><i class="fa-solid fa-arrow-up-right-from-square"></i> Mở seller.php</a>
                </div>

                <?php
                    $masterApproveApiKey = trim((string)($settings['approve_api_key'] ?? ''));
                    $apiScheme = (!empty($_SERVER['HTTPS']) && $_SERVER['HTTPS'] !== 'off') ? 'https' : 'http';
                    $apiHost = trim((string)($_SERVER['HTTP_HOST'] ?? '20-10.store'));
                    $apiBasePath = rtrim(str_replace('\\', '/', dirname((string)($_SERVER['SCRIPT_NAME'] ?? '/admin.php'))), '/');
                    $approveApiEndpoint = $apiScheme . '://' . $apiHost . ($apiBasePath === '' ? '' : $apiBasePath) . '/api_approve.php';
                ?>
                <div style="background: rgba(15, 23, 42, 0.65); border: 1px solid rgba(34, 211, 238, 0.32); border-radius: 10px; padding: 12px 14px; margin-bottom: 14px;">
                    <div style="display: flex; justify-content: space-between; align-items: center; gap: 10px; flex-wrap: wrap;">
                        <div style="font-size: 12.5px; color: #e2e8f0;">
                            <i class="fa-solid fa-plug" style="color: #22d3ee;"></i>
                            <strong>API Duyệt Key Từ Xa &amp; Prompt Kết Nối:</strong>
                            <code style="color: #38bdf8; margin-left: 4px;"><?= htmlspecialchars($approveApiEndpoint) ?></code>
                        </div>
                        <div style="display: flex; gap: 6px; flex-wrap: wrap; align-items: center;">
                            <?php if ($masterApproveApiKey !== ''): ?>
                                <span class="code-box" style="font-size: 11px; color: #fde68a; border-color: rgba(251,191,36,0.4);"><?= htmlspecialchars($masterApproveApiKey) ?></span>
                                <button type="button" class="btn btn-sm" style="background: rgba(34,211,238,0.16); color: #22d3ee; border: 1px solid rgba(34,211,238,0.35);" onclick="navigator.clipboard.writeText('<?= htmlspecialchars($masterApproveApiKey, ENT_QUOTES) ?>'); this.innerHTML='<i class=\'fa-solid fa-check\'></i> Đã Copy Key'; setTimeout(() => this.innerHTML='<i class=\'fa-regular fa-copy\'></i> Copy Master Key', 1500);">
                                    <i class="fa-regular fa-copy"></i> Copy Master Key
                                </button>
                                <form method="POST" style="display:inline;" onsubmit="return confirm('Thu hồi Master API Key hiện tại? Hệ thống đang dùng key này sẽ ngừng kết nối.');">
                                    <?= csrfField() ?>
                                    <input type="hidden" name="action" value="revoke_master_approve_api_key">
                                    <input type="hidden" name="return_tab" value="usersTab">
                                    <button type="submit" class="btn btn-danger btn-sm" title="Thu hồi Master API Key"><i class="fa-solid fa-ban"></i></button>
                                </form>
                            <?php endif; ?>
                            <form method="POST" style="display:inline;">
                                <?= csrfField() ?>
                                <input type="hidden" name="action" value="generate_master_approve_api_key">
                                <input type="hidden" name="return_tab" value="usersTab">
                                <button type="submit" class="btn btn-primary btn-sm">
                                    <i class="fa-solid fa-key"></i> <?= $masterApproveApiKey !== '' ? 'Đổi Master API Key' : 'Tạo Master API Key' ?>
                                </button>
                            </form>
                            <button type="button" class="btn btn-sm" style="background: rgba(168,85,247,0.2); color: #e9d5ff; border: 1px solid rgba(168,85,247,0.45);" onclick="var p = document.getElementById('approveApiPromptBox'); p.style.display = (p.style.display === 'none' ? 'block' : 'none');">
                                <i class="fa-solid fa-terminal"></i> Xem Prompt Kết Nối
                            </button>
                        </div>
                    </div>
                    <div id="approveApiPromptBox" style="display: none; margin-top: 12px; border-top: 1px solid rgba(255,255,255,0.08); padding-top: 10px;">
                        <div style="display: flex; justify-content: space-between; align-items: center; margin-bottom: 6px; gap: 8px; flex-wrap: wrap;">
                            <span style="font-size: 11.5px; color: #94a3b8;">Copy Prompt dưới đây gửi cho AI hoặc Dev để kết nối web/bot với API duyệt Key (gửi cho Seller thì thay token bằng <code style="color:#c084fc;">SLK_...</code> của Seller đó):</span>
                            <button type="button" id="copyApprovePromptBtn" class="btn btn-success btn-sm" onclick="copyApproveApiPrompt()">
                                <i class="fa-regular fa-copy"></i> Copy Prompt Kết Nối
                            </button>
                        </div>
                        <textarea id="approveApiPromptTextarea" readonly class="form-input" style="width: 100%; min-height: 170px; font-family: monospace; font-size: 11.5px; line-height: 1.45; color: #cbd5e1;"><?php
                            $promptApiKeyPlaceholder = $masterApproveApiKey !== '' ? $masterApproveApiKey : 'SLK_HOAC_ADM_API_KEY_CUA_BAN';
                            echo htmlspecialchars(
"Hãy kết nối hệ thống/website/bot của tôi tới API Duyệt Key PHUCVN:
- Endpoint: {$approveApiEndpoint}
- Header xác thực: X-Api-Key: {$promptApiKeyPlaceholder} (hoặc Authorization: Bearer {$promptApiKeyPlaceholder})
- Content-Type: application/json

Các API cần gọi:
1. Kiểm tra kết nối:
   GET {$approveApiEndpoint}?action=ping
2. Duyệt Key khách đưa:
   POST {$approveApiEndpoint}
   Body JSON: {\"action\": \"approve\", \"key\": \"<MA_KEY>\"}
3. Kiểm tra trạng thái 1 Key:
   POST {$approveApiEndpoint}
   Body JSON: {\"action\": \"status\", \"key\": \"<MA_KEY>\"}
4. Lấy danh sách Key tài khoản này đã duyệt (kèm tìm kiếm q):
   GET {$approveApiEndpoint}?action=my_approved&q=&limit=50
5. Reset thiết bị / Reset Key (khách đổi máy):
   POST {$approveApiEndpoint}
   Body JSON: {\"action\": \"reset_key\", \"key\": \"<MA_KEY>\", \"mode\": \"hwid\"}
   (Seller chỉ reset được key do chính mình duyệt ở mode \"hwid\" — gỡ máy, giữ hạn; Admin Master API Key dùng được cả \"full\" để reset cả thời hạn).

Lưu API Key ở biến môi trường backend (không lộ ra frontend JS). Xử lý ok=true -> hiện thông tin key (duration_label, download_approved_at, download_approved_by); ok=false -> hiển thị message lỗi từ server."
                            );
                        ?></textarea>
                    </div>
                </div>

                <div class="table-responsive">
                    <table>
                        <thead>
                            <tr>
                                <th>TÀI KHOẢN</th>
                                <th>VAI TRÒ</th>
                                <th>TRẠNG THÁI</th>
                                <th>THỜI GIAN CÒN LẠI (HIỆN TRONG APP)</th>
                                <th>THIẾT BỊ (HWID)</th>
                                <th>ĐĂNG NHẬP CUỐI</th>
                                <th>THAO TÁC</th>
                            </tr>
                        </thead>
                        <tbody>
                            <?php if (empty($filteredUsers)): ?>
                                <tr><td colspan="7" style="text-align: center; color: var(--text-muted); padding: 30px;">Chưa có tài khoản nào trong hệ thống.</td></tr>
                            <?php else: foreach ($filteredUsers as $u): ?>
                                <tr>
                                    <td>
                                        <strong style="color: #fff; font-size: 14px;"><?= htmlspecialchars($u['username']) ?></strong>
                                        <div style="font-size: 11px; color: var(--text-muted); margin-top: 2px;">Tạo: <?= htmlspecialchars($u['created_at'] ?? 'N/A') ?></div>
                                    </td>
                                    <td>
                                        <?php
                                            $uLower = strtolower(trim((string)($u['username'] ?? '')));
                                            $uSellerStats = $sellerKeyStats[$uLower] ?? ['total' => 0, 'active' => 0, 'revoked' => 0];
                                            $isSellerRole = strtolower((string)($u['role'] ?? '')) === 'seller';
                                        ?>
                                        <?php if (($u['role'] ?? '') === 'admin'): ?>
                                            <span class="badge" style="background: rgba(239,68,68,0.2); color: #f87171;">ADMIN</span>
                                        <?php elseif ($isSellerRole): ?>
                                            <span class="badge" style="background: rgba(168,85,247,0.22); color: #c084fc; border: 1px solid rgba(168,85,247,0.4);">SELLER · DUYỆT KEY</span>
                                        <?php elseif (($u['role'] ?? '') === 'vip'): ?>
                                            <span class="badge badge-vip">VIP</span>
                                        <?php else: ?>
                                            <span class="badge badge-member">MEMBER</span>
                                        <?php endif; ?>
                                        <?php if ($isSellerRole || $uSellerStats['total'] > 0): ?>
                                            <div style="font-size: 11px; color: var(--text-muted); margin-top: 5px;">
                                                <button type="button" onclick="openSellerKeysModal('<?= htmlspecialchars($u['username'], ENT_QUOTES) ?>')" style="background: none; border: none; padding: 0; color: #cbd5e1; cursor: pointer; font-size: 11px; text-decoration: underline dotted;" title="Bấm để xem & tìm key tài khoản này đã duyệt">
                                                    Đã duyệt: <strong style="color: #22d3ee;"><?= (int)$uSellerStats['total'] ?></strong> key
                                                </button>
                                                <?php if ($uSellerStats['revoked'] > 0): ?>
                                                    · <span style="color: #f87171;"><?= (int)$uSellerStats['revoked'] ?> đã ban</span>
                                                <?php endif; ?>
                                            </div>
                                        <?php endif; ?>
                                        <?php $uApiKey = trim((string)($u['api_key'] ?? '')); ?>
                                        <?php if ($uApiKey !== ''): ?>
                                            <div style="margin-top: 5px; display: inline-flex; align-items: center; gap: 4px; flex-wrap: wrap;">
                                                <span class="code-box" style="font-size: 10px; color: #fde68a; border-color: rgba(251,191,36,0.35);" title="<?= htmlspecialchars($uApiKey) ?>">API: <?= htmlspecialchars(substr($uApiKey, 0, 12)) ?>...</span>
                                                <button type="button" class="btn btn-sm" style="padding: 2px 6px; font-size: 10px; background: rgba(251,191,36,0.16); color: #fde68a;" onclick="navigator.clipboard.writeText('<?= htmlspecialchars($uApiKey, ENT_QUOTES) ?>'); this.innerHTML='<i class=\'fa-solid fa-check\'></i>'; setTimeout(() => this.innerHTML='<i class=\'fa-regular fa-copy\'></i>', 1200);" title="Copy API Key riêng của tài khoản này">
                                                    <i class="fa-regular fa-copy"></i>
                                                </button>
                                                <button type="button" class="btn btn-sm" style="padding: 2px 6px; font-size: 10px; background: rgba(168,85,247,0.18); color: #e9d5ff;" onclick="copySellerPromptWithKey('<?= htmlspecialchars($uApiKey, ENT_QUOTES) ?>', '<?= htmlspecialchars($u['username'], ENT_QUOTES) ?>')" title="Copy Prompt kết nối API dùng sẵn API Key của Seller này">
                                                    Prompt
                                                </button>
                                            </div>
                                        <?php endif; ?>
                                    </td>
                                    <td>
                                        <?php if (!empty($u['is_active'])): ?>
                                            <span class="badge badge-active"><i class="fa-solid fa-check"></i> Hoạt động</span>
                                        <?php else: ?>
                                            <span class="badge badge-blocked"><i class="fa-solid fa-ban"></i> Đã khóa</span>
                                        <?php endif; ?>
                                    </td>
                                    <td>
                                        <div style="font-weight: 700; color: #34d399; font-size: 13.5px;">
                                            <i class="fa-solid fa-clock"></i> <?= formatRemainingTime($u['expiry_date'] ?? 'permanent') ?>
                                        </div>
                                        <div style="font-size: 11px; color: var(--text-muted); margin-top: 2px;">
                                            <?= empty($u['expiry_date']) || $u['expiry_date'] === 'permanent' ? 'Vĩnh viễn' : date('d/m/Y H:i', strtotime($u['expiry_date'])) ?>
                                        </div>
                                    </td>
                                    <td>
                                        <?php if (!empty($u['hwid'])):
                                            $uHwid = trim((string)$u['hwid']);
                                            $uBanned = !empty($bannedHwidMap[strtolower($uHwid)]);
                                            $uLabel = trim((string)($u['device_label'] ?? ''));
                                            $uOnline = !empty($u['active_session_token']);
                                        ?>
                                            <div style="display:flex;align-items:center;gap:6px;flex-wrap:wrap;">
                                                <span class="code-box" style="<?= $uBanned ? 'color:#f87171;border-color:rgba(239,68,68,0.45);' : '' ?>" title="<?= htmlspecialchars($uHwid) ?>"><?= htmlspecialchars(substr($uHwid, 0, 18)) ?><?= strlen($uHwid) > 18 ? '...' : '' ?></span>
                                                <?php if ($uOnline): ?>
                                                    <span class="badge badge-active" style="font-size:10px;padding:2px 6px;">Đang online</span>
                                                <?php endif; ?>
                                                <?php if ($uBanned): ?>
                                                    <form method="POST" style="display:inline;">
                                                        <?= csrfField() ?>
                                                        <input type="hidden" name="action" value="unban_device">
                                                        <input type="hidden" name="return_tab" value="usersTab">
                                                        <input type="hidden" name="hwid" value="<?= htmlspecialchars($uHwid) ?>">
                                                        <button type="submit" class="btn btn-primary btn-sm" style="padding:2px 6px;font-size:10px;">Gỡ Ban</button>
                                                    </form>
                                                <?php else: ?>
                                                    <form method="POST" style="display:inline;" onsubmit="return promptBanReason(this, '<?= htmlspecialchars($uHwid, ENT_QUOTES) ?>');">
                                                        <?= csrfField() ?>
                                                        <input type="hidden" name="action" value="ban_device">
                                                        <input type="hidden" name="return_tab" value="usersTab">
                                                        <input type="hidden" name="hwid" value="<?= htmlspecialchars($uHwid) ?>">
                                                        <input type="hidden" name="reason" value="">
                                                        <button type="submit" class="btn btn-danger btn-sm" style="padding:2px 6px;font-size:10px;"><i class="fa-solid fa-ban"></i> Ban</button>
                                                    </form>
                                                <?php endif; ?>
                                            </div>
                                            <?php if ($uLabel !== ''): ?>
                                                <div style="font-size: 11px; color: #94a3b8; margin-top: 3px;"><i class="fa-solid fa-desktop"></i> <?= htmlspecialchars($uLabel) ?></div>
                                            <?php endif; ?>
                                        <?php else: ?>
                                            <span style="color: #64748b; font-size: 11.5px;">(Chưa liên kết)</span>
                                        <?php endif; ?>
                                    </td>
                                    <td style="font-size: 11.5px; color: var(--text-muted);">
                                        <?= htmlspecialchars($u['last_login'] ?? 'Chưa đăng nhập') ?>
                                        <?php if (!empty($u['last_ip'])): ?>
                                            <div style="font-size: 10.5px; color: #64748b; margin-top: 2px;">IP: <?= htmlspecialchars((string)$u['last_ip']) ?></div>
                                        <?php endif; ?>
                                    </td>
                                    <td>
                                        <div style="display: flex; gap: 5px; flex-wrap: wrap;">
                                            <?php if ($isSellerRole || $uSellerStats['total'] > 0): ?>
                                                <button type="button" class="btn btn-sm" style="background: rgba(6,182,212,0.16); color: #22d3ee; border: 1px solid rgba(6,182,212,0.35); white-space: nowrap;" onclick="openSellerKeysModal('<?= htmlspecialchars($u['username'], ENT_QUOTES) ?>')" title="Xem & tìm kiếm danh sách Key do tài khoản này duyệt">
                                                    <i class="fa-solid fa-magnifying-glass"></i> Xem Key (<?= (int)$uSellerStats['total'] ?>)
                                                </button>
                                                <?php if ($uSellerStats['active'] > 0 || $isSellerRole): ?>
                                                    <form method="POST" style="display:inline;" onsubmit="return confirm('BAN ALL KEY: Khóa toàn bộ <?= (int)$uSellerStats['active'] ?> key đang hoạt động do seller <?= htmlspecialchars($u['username'], ENT_QUOTES) ?> duyệt? Tất cả máy dùng các key đó sẽ bị chặn ngay.');">
                                                        <?= csrfField() ?>
                                                        <input type="hidden" name="action" value="ban_seller_approved_keys">
                                                        <input type="hidden" name="return_tab" value="usersTab">
                                                        <input type="hidden" name="username" value="<?= htmlspecialchars($u['username']) ?>">
                                                        <button type="submit" class="btn btn-danger btn-sm" style="white-space: nowrap;" title="Ban tất cả Key đã được duyệt bởi seller này">
                                                            <i class="fa-solid fa-gavel"></i> Ban All Key (<?= (int)$uSellerStats['active'] ?>)
                                                        </button>
                                                    </form>
                                                <?php endif; ?>
                                                <?php if ($uSellerStats['revoked'] > 0): ?>
                                                    <form method="POST" style="display:inline;" onsubmit="return confirm('Mở khóa lại <?= (int)$uSellerStats['revoked'] ?> key đã bị ban của seller <?= htmlspecialchars($u['username'], ENT_QUOTES) ?>?');">
                                                        <?= csrfField() ?>
                                                        <input type="hidden" name="action" value="unban_seller_approved_keys">
                                                        <input type="hidden" name="return_tab" value="usersTab">
                                                        <input type="hidden" name="username" value="<?= htmlspecialchars($u['username']) ?>">
                                                        <button type="submit" class="btn btn-success btn-sm" style="white-space: nowrap;" title="Mở khóa lại toàn bộ Key của seller này">
                                                            <i class="fa-solid fa-unlock-keyhole"></i> Mở Key (<?= (int)$uSellerStats['revoked'] ?>)
                                                        </button>
                                                    </form>
                                                <?php endif; ?>
                                            <?php endif; ?>
                                            <?php if ($isSellerRole || strtolower((string)($u['role'] ?? '')) === 'admin'): ?>
                                                <form method="POST" style="display:inline;" onsubmit="return confirm('<?= $uApiKey !== '' ? 'Đổi' : 'Tạo' ?> API Key duyệt Key mới cho <?= htmlspecialchars($u['username'], ENT_QUOTES) ?>?');">
                                                    <?= csrfField() ?>
                                                    <input type="hidden" name="action" value="generate_user_api_key">
                                                    <input type="hidden" name="return_tab" value="usersTab">
                                                    <input type="hidden" name="username" value="<?= htmlspecialchars($u['username']) ?>">
                                                    <button type="submit" class="btn btn-sm" style="background: rgba(251,191,36,0.16); color: #fde68a; border: 1px solid rgba(251,191,36,0.35); white-space: nowrap;" title="<?= $uApiKey !== '' ? 'Đổi API Key mới' : 'Tạo API Key riêng để kết nối API duyệt Key' ?>">
                                                        <i class="fa-solid fa-key"></i> <?= $uApiKey !== '' ? 'Đổi API' : 'Tạo API' ?>
                                                    </button>
                                                </form>
                                                <?php if ($uApiKey !== ''): ?>
                                                    <form method="POST" style="display:inline;" onsubmit="return confirm('Thu hồi API Key của <?= htmlspecialchars($u['username'], ENT_QUOTES) ?>?');">
                                                        <?= csrfField() ?>
                                                        <input type="hidden" name="action" value="revoke_user_api_key">
                                                        <input type="hidden" name="return_tab" value="usersTab">
                                                        <input type="hidden" name="username" value="<?= htmlspecialchars($u['username']) ?>">
                                                        <button type="submit" class="btn btn-sm" style="background: rgba(239,68,68,0.14); color: #fca5a5; border: 1px solid rgba(239,68,68,0.3);" title="Thu hồi API Key này">
                                                            <i class="fa-solid fa-link-slash"></i>
                                                        </button>
                                                    </form>
                                                <?php endif; ?>
                                            <?php endif; ?>
                                            <!-- Khóa / Mở -->
                                            <form method="POST" style="display:inline;">
                                                <?= csrfField() ?>
                                                <input type="hidden" name="action" value="toggle_status">
                                                <input type="hidden" name="username" value="<?= htmlspecialchars($u['username']) ?>">
                                                <button type="submit" class="btn btn-sm <?= empty($u['is_active']) ? 'btn-primary' : 'btn-danger' ?>" title="Đổi trạng thái Khóa/Mở">
                                                    <?= empty($u['is_active']) ? '<i class="fa-solid fa-unlock"></i>' : '<i class="fa-solid fa-lock"></i>' ?>
                                                </button>
                                            </form>

                                            <?php if (!empty($u['active_session_token'])): ?>
                                            <!-- Kick phiên đang online (giữ nguyên HWID) -->
                                            <form method="POST" style="display:inline;" onsubmit="return confirm('Đăng xuất phiên hiện tại của <?= htmlspecialchars($u['username']) ?>?');">
                                                <?= csrfField() ?>
                                                <input type="hidden" name="action" value="kick_user_session">
                                                <input type="hidden" name="username" value="<?= htmlspecialchars($u['username']) ?>">
                                                <button type="submit" class="btn btn-sm" style="background: rgba(245,158,11,0.18); color: #fbbf24;" title="Đăng xuất phiên hiện tại (giữ HWID)">
                                                    <i class="fa-solid fa-right-from-bracket"></i>
                                                </button>
                                            </form>
                                            <?php endif; ?>

                                            <!-- Reset HWID -->
                                            <form method="POST" style="display:inline;" onsubmit="return confirm('Reset HWID tài khoản <?= htmlspecialchars($u['username']) ?> để liên kết 1 thiết bị mới?');">
                                                <?= csrfField() ?>
                                                <input type="hidden" name="action" value="reset_hwid">
                                                <input type="hidden" name="username" value="<?= htmlspecialchars($u['username']) ?>">
                                                <button type="submit" class="btn btn-sm" style="background: rgba(6,182,212,0.15); color: #22d3ee;" title="Reset HWID (cho phép đổi sang 1 máy mới)">
                                                    <i class="fa-solid fa-arrows-rotate"></i>
                                                </button>
                                            </form>

                                            <!-- Xóa User -->
                                            <form method="POST" style="display:inline;" onsubmit="return confirm('Xóa vĩnh viễn tài khoản <?= htmlspecialchars($u['username']) ?>?');">
                                                <?= csrfField() ?>
                                                <input type="hidden" name="action" value="delete_user">
                                                <input type="hidden" name="username" value="<?= htmlspecialchars($u['username']) ?>">
                                                <button type="submit" class="btn btn-sm btn-danger" title="Xóa tài khoản">
                                                    <i class="fa-solid fa-trash"></i>
                                                </button>
                                            </form>
                                        </div>
                                    </td>
                                </tr>
                            <?php endforeach; endif; ?>
                        </tbody>
                    </table>
                </div>
            </div>
        </div>

        <!-- TAB 3: SETTINGS -->
        <div id="settingsTab" class="tab-pane" style="display: none;">
            <div class="content-card">
                <div class="card-header">
                    <span class="card-title"><i class="fa-solid fa-gears"></i> Cấu Hình Cổng Đăng Ký & Bảo Mật</span>
                </div>
                <form method="POST">
                    <?= csrfField() ?>
                    <input type="hidden" name="action" value="update_settings">
                    <div class="form-row">
                        <div>
                            <label class="form-label">Tên Ứng Dụng</label>
                            <input type="text" name="app_name" class="form-input" value="<?= htmlspecialchars($settings['app_name']) ?>" required>
                        </div>
                        <div>
                            <label class="form-label">Tài Khoản Admin</label>
                            <input type="text" name="admin_user" class="form-input" value="<?= htmlspecialchars($settings['admin_user']) ?>" required>
                        </div>
                        <div>
                            <label class="form-label">Mật Khẩu Admin Mới <span style="font-weight:normal; color:var(--text-muted);">(Để trống nếu không đổi)</span></label>
                            <input type="password" name="admin_pass" class="form-input" placeholder="Nhập nếu muốn đổi">
                        </div>
                    </div>

                    <div class="form-row">
                        <div>
                            <label class="form-label">Thời hạn mặc định khi đăng ký tự do</label>
                            <select name="default_duration" class="form-select">
                                <option value="1h" <?= ($settings['default_duration'] ?? '') === '1h' ? 'selected' : '' ?>>1 Giờ</option>
                                <option value="1d" <?= ($settings['default_duration'] ?? '') === '1d' ? 'selected' : '' ?>>1 Ngày</option>
                                <option value="7d" <?= ($settings['default_duration'] ?? '') === '7d' ? 'selected' : '' ?>>7 Ngày</option>
                                <option value="30d" <?= ($settings['default_duration'] ?? '') === '30d' || empty($settings['default_duration']) ? 'selected' : '' ?>>30 Ngày</option>
                                <option value="permanent" <?= ($settings['default_duration'] ?? '') === 'permanent' ? 'selected' : '' ?>>Vĩnh Viễn</option>
                            </select>
                        </div>
                        <div>
                            <label class="form-label">Link Hỗ Trợ Telegram</label>
                            <input type="text" name="telegram_support" class="form-input" value="<?= htmlspecialchars($settings['telegram_support'] ?? '') ?>" placeholder="https://t.me/...">
                        </div>
                    </div>

                    <div style="margin: 20px 0; border-top: 1px solid rgba(255,255,255,0.06); padding-top: 16px;">
                        <label style="display: flex; align-items: center; gap: 10px; margin-bottom: 12px; cursor: pointer;">
                            <input type="checkbox" name="allow_register" value="1" <?= !empty($settings['allow_register']) ? 'checked' : '' ?>>
                            <span><strong>Mở cổng đăng ký tài khoản tự do:</strong> Cho phép thành viên tự đăng ký trên website</span>
                        </label>

                        <label style="display: flex; align-items: center; gap: 10px; margin-bottom: 12px; cursor: pointer;">
                            <input type="checkbox" name="require_key" value="1" <?= !empty($settings['require_key']) ? 'checked' : '' ?>>
                            <span><strong>Bắt buộc có License Key khi đăng ký:</strong> Chỉ người có mã Key bạn cấp mới đăng ký được</span>
                        </label>

                        <label style="display: flex; align-items: center; gap: 10px; margin-bottom: 12px; cursor: pointer;">
                            <input type="checkbox" name="bind_hwid" value="1" <?= (!array_key_exists('bind_hwid', $settings) || !empty($settings['bind_hwid'])) ? 'checked' : '' ?>>
                            <span><strong>Khóa 1 tài khoản = 1 thiết bị (HWID):</strong> Tự động gắn cứng HWID ở lần đăng nhập đầu tiên cho mọi tài khoản Server Key (Chống share tài khoản)</span>
                        </label>

                        <label style="display: flex; align-items: center; gap: 10px; margin-bottom: 12px; cursor: pointer;">
                            <input type="checkbox" name="lock_master_hwid" value="1" <?= !empty($settings['lock_master_hwid']) ? 'checked' : '' ?>>
                            <span><strong>Khóa cứng HWID cho tài khoản Master Admin gốc:</strong> Mặc định Master Admin luôn chỉ cho phép 1 phiên đăng nhập đồng thời; bật mục này để khóa cứng luôn vào 1 máy cố định</span>
                        </label>
                    </div>

                    <button type="submit" class="btn btn-primary"><i class="fa-solid fa-save"></i> Lưu Cài Đặt</button>
                </form>
                <?php $masterInfo = readJsonFile(MASTER_SESSION_FILE, []); if (!empty($masterInfo['hwid'])): ?>
                <div style="margin-top: 16px; padding-top: 14px; border-top: 1px solid rgba(255,255,255,0.06); display:flex; align-items:center; justify-content:space-between; flex-wrap:wrap; gap:10px;">
                    <div style="font-size: 12.5px; color: #cbd5e1;">
                        <strong>Thiết bị Master Admin gần nhất:</strong>
                        <span class="code-box"><?= htmlspecialchars((string)$masterInfo['hwid']) ?></span>
                        <span style="color:var(--text-muted); margin-left:6px;"><?= htmlspecialchars((string)($masterInfo['device_label'] ?? '')) ?> • <?= htmlspecialchars((string)($masterInfo['last_login'] ?? '')) ?></span>
                    </div>
                    <form method="POST" style="display:inline;" onsubmit="return confirm('Xóa liên kết HWID của Master Admin gốc?');">
                        <?= csrfField() ?>
                        <input type="hidden" name="action" value="reset_master_hwid">
                        <button type="submit" class="btn btn-sm" style="background: rgba(6,182,212,0.15); color: #22d3ee;"><i class="fa-solid fa-arrows-rotate"></i> Reset HWID Master</button>
                    </form>
                </div>
                <?php endif; ?>
            </div>

            <?php $curAppBg = resolveAppDefaultBgInfo($settings); ?>
            <div class="content-card" style="margin-top: 18px;">
                <div class="card-header">
                    <span class="card-title"><i class="fa-solid fa-image"></i> Ảnh Nền Mặc Định Của App (Đồng Bộ Từ Xa)</span>
                    <?php if (!empty($curAppBg['has_custom_bg'])): ?>
                        <span class="badge badge-active">Đang dùng ảnh ServerKey (<?= htmlspecialchars(strtoupper((string)$curAppBg['mode'])) ?>)</span>
                    <?php else: ?>
                        <span class="badge" style="background:rgba(148,163,184,0.16); color:#cbd5e1;">Đang dùng ảnh Trâu Vàng tích hợp sẵn</span>
                    <?php endif; ?>
                </div>
                <p style="font-size: 13px; color: var(--text-muted); margin-bottom: 16px;">
                    Ảnh tải lên tại đây sẽ tự động trở thành <strong>ảnh nền mặc định cho toàn bộ máy iPhone</strong> khi mở App (kể cả màn hình nhập Key), nếu người dùng chưa tự chọn ảnh/video riêng trong máy.
                </p>

                <div style="display: flex; gap: 18px; align-items: flex-start; flex-wrap: wrap;">
                    <div style="width: 130px; flex-shrink: 0;">
                        <div style="font-size: 11.5px; color: var(--text-muted); margin-bottom: 6px; font-weight: 600;">Xem Trước Hiện Tại</div>
                        <div style="width: 130px; height: 220px; border-radius: 14px; overflow: hidden; border: 1px solid rgba(255,255,255,0.14); background: rgba(0,0,0,0.45); display:flex; align-items:center; justify-content:center; text-align:center;">
                            <?php if (!empty($curAppBg['has_custom_bg']) && !empty($curAppBg['bg_url'])): ?>
                                <img src="<?= htmlspecialchars(($curAppBg['mode'] === 'upload') ? ('app_theme.php?action=image&v=' . urlencode((string)($curAppBg['bg_sha256'] ?: $curAppBg['updated_at']))) : (string)$curAppBg['bg_url']) ?>" alt="App Default Background" style="width:100%; height:100%; object-fit:cover;">
                            <?php else: ?>
                                <div style="padding: 12px; font-size: 11.5px; color: #94a3b8; line-height: 1.45;">
                                    <i class="fa-solid fa-panorama" style="font-size: 26px; color: #f59e0b; display: block; margin-bottom: 8px;"></i>
                                    Ảnh gốc Trâu Vàng (mặc định trong IPA)
                                </div>
                            <?php endif; ?>
                        </div>
                    </div>

                    <div style="flex: 1; min-width: 260px;">
                        <form method="POST" enctype="multipart/form-data">
                            <?= csrfField() ?>
                            <input type="hidden" name="action" value="upload_app_bg">
                            <div class="form-row">
                                <div>
                                    <label class="form-label">Chọn Ảnh Nền Từ Máy (JPG, PNG, WEBP — tối đa 15MB)</label>
                                    <input type="file" name="app_bg_image" accept="image/jpeg,image/png,image/webp,.jpg,.jpeg,.png,.webp" class="form-input">
                                </div>
                            </div>
                            <div class="form-row">
                                <div>
                                    <label class="form-label">Hoặc Dán Link Ảnh Trực Tiếp (HTTPS) <span style="font-weight:normal;color:var(--text-muted);">(Bỏ trống nếu tải file lên)</span></label>
                                    <input type="url" name="app_bg_external_url" class="form-input" value="<?= htmlspecialchars((string)($settings['app_bg_external_url'] ?? '')) ?>" placeholder="https://example.com/background.jpg">
                                </div>
                            </div>
                            <?php if (!empty($curAppBg['has_custom_bg'])): ?>
                            <div style="font-size: 12px; color: #94a3b8; margin-bottom: 12px;">
                                Cập nhật lúc: <strong><?= date('d/m/Y H:i:s', intval($curAppBg['updated_at'])) ?></strong>
                                <?php if (!empty($curAppBg['bg_sha256'])): ?>
                                    • SHA-256: <span class="code-box"><?= htmlspecialchars(substr((string)$curAppBg['bg_sha256'], 0, 16)) ?>...</span>
                                <?php endif; ?>
                            </div>
                            <?php endif; ?>
                            <div style="display:flex; gap:10px; flex-wrap:wrap;">
                                <button type="submit" class="btn btn-primary"><i class="fa-solid fa-cloud-arrow-up"></i> Lưu & Cập Nhật Ảnh Nền App</button>
                            </div>
                        </form>
                        <?php if (!empty($curAppBg['has_custom_bg'])): ?>
                        <form method="POST" style="margin-top: 10px;" onsubmit="return confirm('Khôi phục lại ảnh nền gốc Trâu Vàng cho App?');">
                            <?= csrfField() ?>
                            <input type="hidden" name="action" value="reset_app_bg">
                            <button type="submit" class="btn btn-sm" style="background: rgba(239,68,68,0.16); color: #fca5a5; border: 1px solid rgba(239,68,68,0.35);"><i class="fa-solid fa-rotate-left"></i> Xóa Ảnh Này & Khôi Phục Ảnh Gốc</button>
                        </form>
                        <?php endif; ?>
                    </div>
                </div>
            </div>
        </div>

        <!-- MODAL XEM & TÌM KEY CỦA SELLER ĐÃ DUYỆT -->
        <div id="sellerKeysModal" style="display: none; position: fixed; inset: 0; background: rgba(5, 7, 12, 0.78); backdrop-filter: blur(6px); z-index: 9999; align-items: center; justify-content: center; padding: 18px;">
            <div style="background: var(--bg-card); border: 1px solid rgba(168,85,247,0.35); border-radius: var(--radius-lg); width: 100%; max-width: 860px; max-height: 86vh; display: flex; flex-direction: column; overflow: hidden; box-shadow: 0 24px 60px rgba(0,0,0,0.6);">
                <div style="padding: 16px 20px; border-bottom: 1px solid rgba(255,255,255,0.08); display: flex; align-items: center; justify-content: space-between; gap: 12px; flex-wrap: wrap;">
                    <div>
                        <div style="font-size: 15.5px; font-weight: 800; color: #fff; display: flex; align-items: center; gap: 8px;">
                            <i class="fa-solid fa-key" style="color: #c084fc;"></i>
                            Key đã duyệt bởi: <span id="sellerModalUsername" style="color: #22d3ee;"></span>
                        </div>
                        <div id="sellerModalStats" style="font-size: 12px; color: var(--text-muted); margin-top: 4px;"></div>
                    </div>
                    <div style="display: flex; gap: 8px; align-items: center;">
                        <button type="button" id="sellerModalJumpBtn" class="btn btn-sm" style="background: rgba(168,85,247,0.2); color: #d8b4fe; border: 1px solid rgba(168,85,247,0.4);" onclick="jumpToSellerKeysTab()">
                            <i class="fa-solid fa-filter"></i> Lọc ngoài Tab Key
                        </button>
                        <button type="button" class="btn btn-sm" style="background: rgba(255,255,255,0.08); color: #cbd5e1;" onclick="closeSellerKeysModal()">
                            <i class="fa-solid fa-xmark"></i> Đóng
                        </button>
                    </div>
                </div>
                <div style="padding: 12px 20px; border-bottom: 1px solid rgba(255,255,255,0.06); background: rgba(255,255,255,0.02);">
                    <div style="position: relative;">
                        <i class="fa-solid fa-magnifying-glass" style="position: absolute; left: 12px; top: 50%; transform: translateY(-50%); color: var(--text-muted); font-size: 13px;"></i>
                        <input type="text" id="sellerModalSearchInput" class="form-input" placeholder="Tìm mã key, HWID, trạng thái hoặc ngày duyệt của tài khoản này..." style="padding-left: 36px; height: 38px; font-size: 13px;" oninput="renderSellerKeysModal()">
                    </div>
                </div>
                <div style="overflow: auto; padding: 0 20px 18px; flex: 1;">
                    <table style="width: 100%; border-collapse: collapse; margin-top: 10px;">
                        <thead>
                            <tr>
                                <th style="text-align: left; padding: 10px 8px; font-size: 11px; color: var(--text-muted); border-bottom: 1px solid rgba(255,255,255,0.08);">MÃ KEY</th>
                                <th style="text-align: left; padding: 10px 8px; font-size: 11px; color: var(--text-muted); border-bottom: 1px solid rgba(255,255,255,0.08);">THỜI HẠN</th>
                                <th style="text-align: left; padding: 10px 8px; font-size: 11px; color: var(--text-muted); border-bottom: 1px solid rgba(255,255,255,0.08);">TRẠNG THÁI</th>
                                <th style="text-align: left; padding: 10px 8px; font-size: 11px; color: var(--text-muted); border-bottom: 1px solid rgba(255,255,255,0.08);">THIẾT BỊ (HWID)</th>
                                <th style="text-align: left; padding: 10px 8px; font-size: 11px; color: var(--text-muted); border-bottom: 1px solid rgba(255,255,255,0.08);">THỜI GIAN DUYỆT</th>
                            </tr>
                        </thead>
                        <tbody id="sellerModalTableBody"></tbody>
                    </table>
                </div>
            </div>
        </div>

        <!-- TAB 4: LOGS -->
        <div id="logsTab" class="tab-pane" style="display: none;">
            <div class="content-card">
                <div class="card-header" style="display: flex; flex-wrap: wrap; gap: 10px; align-items: center; justify-content: space-between;">
                    <span class="card-title"><i class="fa-solid fa-history"></i> Nhật Ký Bảo Mật & Chống Crack 24/7</span>
                    <div style="display: flex; flex-wrap: wrap; gap: 8px; align-items: center;">
                        <span id="liveLogsStatusBadge" class="badge badge-active" style="font-size: 11px;">● ĐANG GIÁM SÁT LIVE (5s)</span>
                        <select id="logsFilterMode" onchange="setLogsFilterMode(this.value)" style="background: rgba(255,255,255,0.06); color: #fff; border: 1px solid rgba(255,255,255,0.16); border-radius: 8px; padding: 6px 10px; font-size: 12px;">
                            <option value="all">Tất cả log (Mới nhất trên cùng)</option>
                            <option value="everest">Chỉ EVEREST TECH + Cảnh báo (Ẩn PROD_AUTH_OK)</option>
                            <option value="security">Chỉ Crack / Dump / Tiêm Dylib / Ban</option>
                        </select>
                        <button type="button" id="toggleLiveLogsBtn" class="btn-primary" style="padding: 6px 12px; font-size: 12px;" onclick="toggleLiveLogs()">Tạm dừng Live</button>
                        <button type="button" id="toggleSoundAlertBtn" class="btn-secondary" style="padding: 6px 12px; font-size: 12px;" onclick="toggleCrackSoundAlert()">🔔 Chuông báo: TẮT</button>
                        <button type="button" class="btn-secondary" style="padding: 6px 12px; font-size: 12px;" onclick="pollLiveLogsNow(true)">Làm mới</button>
                    </div>
                </div>
                <div class="table-responsive">
                    <table>
                        <thead>
                            <tr>
                                <th>THỜI GIAN</th>
                                <th>LOẠI</th>
                                <th>TÀI KHOẢN</th>
                                <th>NỘI DUNG</th>
                                <th>IP TRUY CẬP</th>
                            </tr>
                        </thead>
                        <tbody id="liveLogsTbody">
                            <?php if (empty($allLogs)): ?>
                                <tr><td colspan="5" style="text-align: center; color: var(--text-muted); padding: 30px;">Chưa có nhật ký nào.</td></tr>
                            <?php else: foreach (enrichSecurityLogsForAdmin(array_slice($allLogs, 0, 80), $allKeys) as $l):
                                $logType = (string)($l['type'] ?? ($l['action'] ?? 'event'));
                                $logUser = (string)($l['full_key'] ?? ($l['username'] ?? ($l['key'] ?? '')));
                                $logHw = (string)($l['hwid'] ?? '');
                                $logModel = (string)($l['device_model'] ?? '');
                                $logIos = (string)($l['ios_version'] ?? '');
                                $logMsg = (string)($l['message'] ?? ($l['details'] ?? ''));
                                $isDangerLog = str_contains($logType, 'FAIL')
                                    || str_contains($logType, 'DENY')
                                    || str_contains($logType, 'TAMPER')
                                    || str_contains($logType, 'REPLAY')
                                    || str_contains($logType, 'CRACK')
                                    || str_contains($logType, 'BANNED');
                            ?>
                                <tr data-log-type="<?= htmlspecialchars($logType) ?>">
                                    <td style="font-size: 11.5px; color: var(--text-muted);"><?= htmlspecialchars((string)($l['time'] ?? '')) ?></td>
                                    <td>
                                        <?php if ($logType === 'login_success' || $logType === 'KEY_ACTIVATED' || str_starts_with($logType, 'EXTEND_')): ?>
                                            <span class="badge badge-active"><?= htmlspecialchars($logType) ?></span>
                                        <?php elseif ($isDangerLog): ?>
                                            <span class="badge badge-blocked"><?= htmlspecialchars($logType) ?></span>
                                        <?php else: ?>
                                            <span class="badge badge-member"><?= htmlspecialchars($logType) ?></span>
                                        <?php endif; ?>
                                    </td>
                                    <td>
                                        <strong><?= htmlspecialchars($logUser) ?></strong>
                                        <?php if ($logHw !== ''): ?>
                                            <div style="font-size: 10.5px; color: #94a3b8; font-family: monospace; word-break: break-all;"><?= htmlspecialchars($logHw) ?></div>
                                        <?php endif; ?>
                                        <?php if ($logModel !== '' || $logIos !== ''): ?>
                                            <div style="font-size: 11px; color: #38bdf8;"><?= htmlspecialchars(trim($logModel . ($logIos !== '' ? " · iOS {$logIos}" : ''))) ?></div>
                                        <?php endif; ?>
                                    </td>
                                    <td><?= htmlspecialchars($logMsg) ?></td>
                                    <td><span class="code-box"><?= htmlspecialchars((string)($l['ip'] ?? 'Unknown')) ?></span></td>
                                </tr>
                            <?php endforeach; endif; ?>
                        </tbody>
                    </table>
                </div>
            </div>
        </div>
    </div>

    <script>
        function copyProdText(textVal, btn) {
            navigator.clipboard.writeText(textVal).then(function() {
                if (btn) {
                    var orig = btn.innerHTML;
                    btn.innerHTML = 'Đã Copy!';
                    setTimeout(function() { btn.innerHTML = orig; }, 1400);
                }
            });
        }

        function copyProdPromptText() {
            var ta = document.getElementById('productAiPromptTextarea');
            var btn = document.getElementById('copyProductPromptBtn');
            if (!ta) return;
            navigator.clipboard.writeText(ta.value).then(function() {
                if (btn) {
                    var orig = btn.innerHTML;
                    btn.innerHTML = '<i class="fa-solid fa-check"></i> ĐÃ COPY PROMPT CHO AI!';
                    setTimeout(function() { btn.innerHTML = orig; }, 1600);
                }
            });
        }

        function filterProductKeys() {
            var q = (document.getElementById('prodKeySearchInput')?.value || '').trim().toLowerCase();
            var st = (document.getElementById('prodKeyStatusFilter')?.value || 'all').toLowerCase();
            document.querySelectorAll('#prodKeysTable tr.prod-key-row').forEach(function(row) {
                var rSt = (row.getAttribute('data-status') || '').toLowerCase();
                var rSearch = (row.getAttribute('data-search') || '').toLowerCase();
                var okSt = (st === 'all' || rSt === st);
                var okQ = (!q || rSearch.indexOf(q) !== -1);
                row.style.display = (okSt && okQ) ? '' : 'none';
            });
        }

        function copyApproveApiPrompt() {
            var ta = document.getElementById('approveApiPromptTextarea');
            var btn = document.getElementById('copyApprovePromptBtn');
            if (!ta) return;
            navigator.clipboard.writeText(ta.value).then(function() {
                if (btn) {
                    var orig = btn.innerHTML;
                    btn.innerHTML = '<i class="fa-solid fa-check"></i> ĐÃ COPY PROMPT!';
                    setTimeout(function() { btn.innerHTML = orig; }, 1600);
                }
            });
        }

        function copySellerPromptWithKey(apiKeyVal, sellerName) {
            var endpoint = <?= json_encode($approveApiEndpoint ?? 'https://20-10.store/api_approve.php', JSON_HEX_TAG | JSON_HEX_AMP | JSON_HEX_APOS | JSON_HEX_QUOT | JSON_UNESCAPED_SLASHES) ?>;
            var promptText = "Hãy kết nối hệ thống/website/bot của tôi tới API Duyệt Key PHUCVN (tài khoản Seller: " + sellerName + "):\n"
                + "- Endpoint: " + endpoint + "\n"
                + "- Header xác thực: X-Api-Key: " + apiKeyVal + " (hoặc Authorization: Bearer " + apiKeyVal + ")\n"
                + "- Content-Type: application/json\n\n"
                + "Các API cần gọi:\n"
                + "1. Kiểm tra kết nối: GET " + endpoint + "?action=ping\n"
                + "2. Duyệt Key khách đưa: POST " + endpoint + " với JSON {\"action\": \"approve\", \"key\": \"<MA_KEY>\"}\n"
                + "3. Kiểm tra trạng thái 1 Key: POST " + endpoint + " với JSON {\"action\": \"status\", \"key\": \"<MA_KEY>\"}\n"
                + "4. Xem danh sách Key tài khoản này đã duyệt: GET " + endpoint + "?action=my_approved&q=&limit=50\n"
                + "5. Reset thiết bị Key (đổi máy cho key do seller này duyệt): POST " + endpoint + " với JSON {\"action\": \"reset_key\", \"key\": \"<MA_KEY>\", \"mode\": \"hwid\"}\n\n"
                + "Lưu API Key ở biến môi trường backend (không lộ ra frontend JS).";
            navigator.clipboard.writeText(promptText).then(function() {
                alert('Đã copy Prompt kết nối API (kèm sẵn API Key của ' + sellerName + ')!');
            });
        }

        var SELLER_KEYS_MAP = <?= json_encode($approverKeysMap, JSON_HEX_TAG | JSON_HEX_AMP | JSON_HEX_APOS | JSON_HEX_QUOT | JSON_UNESCAPED_UNICODE | JSON_UNESCAPED_SLASHES) ?>;
        var currentSellerModalKey = '';

        function escapeHtmlClient(str) {
            return String(str || '').replace(/&/g, '&amp;').replace(/</g, '&lt;').replace(/>/g, '&gt;').replace(/"/g, '&quot;');
        }

        function openSellerKeysModal(username) {
            var uLower = String(username || '').trim().toLowerCase();
            currentSellerModalKey = 'seller:' + uLower;
            var modal = document.getElementById('sellerKeysModal');
            var titleEl = document.getElementById('sellerModalUsername');
            var searchEl = document.getElementById('sellerModalSearchInput');
            if (titleEl) titleEl.textContent = username;
            if (searchEl) searchEl.value = '';
            renderSellerKeysModal();
            if (modal) modal.style.display = 'flex';
            if (searchEl) setTimeout(function() { searchEl.focus(); }, 50);
        }

        function closeSellerKeysModal() {
            var modal = document.getElementById('sellerKeysModal');
            if (modal) modal.style.display = 'none';
        }

        function renderSellerKeysModal() {
            var list = (SELLER_KEYS_MAP && SELLER_KEYS_MAP[currentSellerModalKey]) ? SELLER_KEYS_MAP[currentSellerModalKey] : [];
            var q = (document.getElementById('sellerModalSearchInput')?.value || '').trim().toLowerCase();
            var tbody = document.getElementById('sellerModalTableBody');
            var statsEl = document.getElementById('sellerModalStats');
            if (!tbody) return;

            var activeCnt = 0;
            var revokedCnt = 0;
            list.forEach(function(item) {
                if (item.status === 'revoked' || item.status === 'banned' || item.status === 'disabled') revokedCnt++;
                else activeCnt++;
            });
            var filtered = list.filter(function(item) {
                if (!q) return true;
                var hay = [item.key, item.duration, item.role, item.status, item.life_label, item.hwids, item.approved_at].join(' ').toLowerCase();
                return hay.indexOf(q) !== -1;
            });

            if (statsEl) {
                statsEl.innerHTML = 'Tổng: <strong style="color:#fff;">' + list.length + '</strong> key · Hoạt động: <strong style="color:#34d399;">' + activeCnt + '</strong> · Đã ban: <strong style="color:#f87171;">' + revokedCnt + '</strong>' + (q ? (' · Đang lọc: <strong style="color:#fbbf24;">' + filtered.length + '</strong>') : '');
            }

            if (filtered.length === 0) {
                tbody.innerHTML = '<tr><td colspan="5" style="text-align:center; padding: 28px; color: var(--text-muted);">' + (list.length === 0 ? 'Tài khoản này chưa duyệt mã key nào.' : 'Không tìm thấy key nào khớp với "' + escapeHtmlClient(q) + '".') + '</td></tr>';
                return;
            }

            var html = '';
            filtered.slice().reverse().forEach(function(item) {
                var isRevoked = (item.status === 'revoked' || item.status === 'banned' || item.status === 'disabled');
                var statusBadge = isRevoked
                    ? '<span class="badge badge-blocked" style="font-size:10.5px;">Đã Ban / Khóa</span>'
                    : '<span class="badge badge-active" style="font-size:10.5px;">' + escapeHtmlClient(item.life_label || 'Hoạt động') + '</span>';
                html += '<tr>'
                    + '<td style="padding:10px 8px; white-space:nowrap;">'
                    + '<span class="code-box">' + escapeHtmlClient(item.key) + '</span> '
                    + '<button type="button" class="btn btn-sm" style="padding:3px 6px;background:rgba(255,255,255,0.06);color:#cbd5e1;" data-copy-key="' + escapeHtmlClient(item.key) + '" onclick="navigator.clipboard.writeText(this.getAttribute(\'data-copy-key\'))" title="Sao chép key"><i class="fa-regular fa-copy"></i></button>'
                    + '</td>'
                    + '<td style="padding:10px 8px; font-size:12px; color:#38bdf8; font-weight:700;">' + escapeHtmlClient(item.duration) + ' <span style="color:#94a3b8;font-weight:500;">(' + escapeHtmlClient(item.role) + ')</span></td>'
                    + '<td style="padding:10px 8px;">' + statusBadge + '</td>'
                    + '<td style="padding:10px 8px; font-size:11.5px; color:#cbd5e1; max-width:220px; word-break:break-all;">' + (item.hwids ? '<span class="code-box">' + escapeHtmlClient(item.hwids) + '</span>' : '<span style="color:#64748b;">Chưa gắn máy</span>') + '</td>'
                    + '<td style="padding:10px 8px; font-size:11.5px; color:var(--text-muted); white-space:nowrap;">' + escapeHtmlClient(item.approved_at || 'N/A') + '</td>'
                    + '</tr>';
            });
            tbody.innerHTML = html;
        }

        function jumpToSellerKeysTab() {
            var targetApprover = currentSellerModalKey;
            closeSellerKeysModal();
            var keysBtn = document.querySelector('.tab-btn[onclick*="keysTab"]');
            switchTab('keysTab', keysBtn);
            var approverSelect = document.getElementById('filterKeyApprover');
            var searchInput = document.getElementById('searchKeyInput');
            if (approverSelect) approverSelect.value = targetApprover;
            if (searchInput) searchInput.value = '';
            filterKeys();
            if (approverSelect && approverSelect.scrollIntoView) {
                approverSelect.scrollIntoView({ behavior: 'smooth', block: 'center' });
            }
        }

        function filterByApproverValue(approverVal) {
            var approverSelect = document.getElementById('filterKeyApprover');
            if (approverSelect) {
                approverSelect.value = approverVal || 'all';
            }
            var searchInput = document.getElementById('searchKeyInput');
            if (searchInput) searchInput.value = '';
            filterKeys();
            if (approverSelect && approverSelect.scrollIntoView) {
                approverSelect.scrollIntoView({ behavior: 'smooth', block: 'center' });
            }
        }

        function filterKeys() {
            var query = (document.getElementById('searchKeyInput')?.value || '').trim().toLowerCase();
            var statusFilter = document.getElementById('filterKeyStatus')?.value || 'all';
            var roleFilter = document.getElementById('filterKeyRole')?.value || 'all';
            var durationFilter = document.getElementById('filterKeyDuration')?.value || 'all';
            var approverFilter = document.getElementById('filterKeyApprover')?.value || 'all';
            var clearBtn = document.getElementById('clearSearchKeyBtn');

            if (clearBtn) {
                clearBtn.style.display = query ? 'block' : 'none';
            }

            var rows = document.querySelectorAll('#keysTableBody tr.key-row');
            var visibleCount = 0;

            rows.forEach(function(row) {
                var key = row.getAttribute('data-key') || '';
                var hwids = row.getAttribute('data-hwids') || '';
                var duration = row.getAttribute('data-duration') || '';
                var role = row.getAttribute('data-role') || '';
                var status = row.getAttribute('data-status') || '';
                var life = row.getAttribute('data-life') || '';
                var approved = row.getAttribute('data-approved') || '1';
                var approvedBy = row.getAttribute('data-approved-by') || '';
                var modskin = row.getAttribute('data-modskin') || '0';
                var enteredPending = row.getAttribute('data-entered-pending') || '0';
                var textContent = row.textContent.toLowerCase();

                var matchesQuery = !query || key.includes(query) || hwids.includes(query) || approvedBy.includes(query) || textContent.includes(query);
                var matchesStatus = (statusFilter === 'all')
                    || (statusFilter === 'entered_pending_approval' && enteredPending === '1')
                    || (statusFilter === 'pending_approval' && approved === '0')
                    || (statusFilter === 'download_approved' && approved === '1')
                    || (statusFilter === 'modskin_allowed' && modskin === '1')
                    || (statusFilter === 'modskin_denied' && modskin === '0')
                    || ((statusFilter === 'running' || statusFilter === 'expired' || statusFilter === 'revoked')
                        ? (life === statusFilter)
                        : (status === statusFilter));
                var matchesRole = (roleFilter === 'all') || (role === roleFilter);
                var matchesApprover = (approverFilter === 'all') || (approvedBy === approverFilter);

                var matchesDuration = true;
                if (durationFilter !== 'all') {
                    if (durationFilter === 'permanent') {
                        matchesDuration = duration.includes('permanent') || duration.includes('vĩnh viễn') || key.includes('life');
                    } else if (durationFilter === '30d') {
                        matchesDuration = duration.includes('30') || key.includes('30d');
                    } else if (durationFilter === '7d') {
                        matchesDuration = duration.includes('7') || key.includes('7d');
                    } else if (durationFilter === '1d') {
                        matchesDuration = duration.includes('1d') || duration === '1' || key.includes('1d');
                    } else if (durationFilter === '1h') {
                        matchesDuration = duration.includes('1h') || key.includes('1h');
                    }
                }

                if (matchesQuery && matchesStatus && matchesRole && matchesDuration && matchesApprover) {
                    row.style.display = '';
                    visibleCount++;
                } else {
                    row.style.display = 'none';
                }
            });

            var badge = document.getElementById('keyCountBadge');
            if (badge) {
                badge.textContent = visibleCount + ' / ' + rows.length + ' key';
            }

            var noMatchRow = document.getElementById('noKeyMatchRow');
            if (noMatchRow) {
                noMatchRow.style.display = (visibleCount === 0 && rows.length > 0) ? '' : 'none';
            }
        }

        function clearKeySearch() {
            var input = document.getElementById('searchKeyInput');
            if (input) {
                input.value = '';
                filterKeys();
                input.focus();
            }
        }

        function copyAllCreatedKeys() {
            var textarea = document.getElementById('allCreatedKeysTextarea');
            var btn = document.getElementById('copyAllKeysBtn');
            if (!textarea) return;

            textarea.select();
            if (navigator.clipboard && navigator.clipboard.writeText) {
                navigator.clipboard.writeText(textarea.value).then(function() {
                    showCopiedFeedback(btn);
                }).catch(function() {
                    document.execCommand('copy');
                    showCopiedFeedback(btn);
                });
            } else {
                document.execCommand('copy');
                showCopiedFeedback(btn);
            }
        }

        function showCopiedFeedback(btn) {
            if (!btn) return;
            var origHtml = btn.innerHTML;
            btn.innerHTML = '<i class="fa-solid fa-check" style="color: #34d399;"></i> ĐÃ SAO CHÉP TẤT CẢ KEY!';
            btn.style.background = '#059669';
            setTimeout(function() {
                btn.innerHTML = origHtml;
                btn.style.background = 'linear-gradient(135deg, #9333ea, #06b6d4)';
            }, 2500);
        }

        function resetKeyFilters() {
            var searchInput = document.getElementById('searchKeyInput');
            var statusSelect = document.getElementById('filterKeyStatus');
            var roleSelect = document.getElementById('filterKeyRole');
            var durationSelect = document.getElementById('filterKeyDuration');
            var approverSelect = document.getElementById('filterKeyApprover');
            if (searchInput) searchInput.value = '';
            if (statusSelect) statusSelect.value = 'all';
            if (roleSelect) roleSelect.value = 'all';
            if (durationSelect) durationSelect.value = 'all';
            if (approverSelect) approverSelect.value = 'all';
            filterKeys();
        }

        function filterEnteredPendingKeys() {
            var searchInput = document.getElementById('searchKeyInput');
            var statusSelect = document.getElementById('filterKeyStatus');
            var roleSelect = document.getElementById('filterKeyRole');
            var durationSelect = document.getElementById('filterKeyDuration');
            var approverSelect = document.getElementById('filterKeyApprover');
            if (searchInput) searchInput.value = '';
            if (statusSelect) statusSelect.value = 'entered_pending_approval';
            if (roleSelect) roleSelect.value = 'all';
            if (durationSelect) durationSelect.value = 'all';
            if (approverSelect) approverSelect.value = 'all';
            filterKeys();
            if (statusSelect && statusSelect.scrollIntoView) {
                statusSelect.scrollIntoView({ behavior: 'smooth', block: 'center' });
            }
        }

        function setQuickHours(inputId, hrs) {
            var el = document.getElementById(inputId);
            if (el) {
                el.value = hrs;
                el.focus();
            }
        }

        function confirmBulkExtend(form, activeCount) {
            var hoursInput = form.querySelector('input[name="add_hours"]');
            var includeUnused = form.querySelector('input[name="include_unused"]')?.checked;
            var hrs = hoursInput ? hoursInput.value : '1';
            var op = (form.dataset.submitOp === 'sub') ? 'sub' : 'add';
            var msg = (op === 'sub')
                ? ('Trừ đi -' + hrs + ' giờ cho toàn bộ ' + activeCount + ' Key đang hoạt động? (Key bị trừ về 0 sẽ hết hạn ngay)')
                : ('Cộng thêm +' + hrs + ' giờ cho toàn bộ ' + activeCount + ' Key đang hoạt động?');
            if (includeUnused) {
                msg += (op === 'sub')
                    ? '\n(Bao gồm cả trừ thời lượng đối với key chưa kích hoạt)'
                    : '\n(Bao gồm cả cộng giờ dự phòng cho key chưa kích hoạt)';
            }
            return confirm(msg);
        }

        function promptBanReason(form, hwid) {
            var reason = prompt('BAN vĩnh viễn thiết bị HWID:\\n' + hwid + '\\n\\nNhập lý do khóa (để trống sẽ dùng mặc định):', 'Vi phạm điều khoản sử dụng');
            if (reason === null) {
                return false;
            }
            var input = form.querySelector('input[name="reason"]');
            if (input) {
                input.value = reason.trim();
            }
            return true;
        }

        function submitDeletePreset(src, key, label) {
            var warn = src === 'remote'
                ? 'Xóa vĩnh viễn file "' + label + '" khỏi ServerKey và tự gỡ khỏi tất cả App iOS?'
                : 'Xóa file có sẵn "' + label + '" khỏi danh sách App iOS? (Bạn vẫn có thể khôi phục lại bên dưới)';
            if (!confirm(warn)) return;
            document.getElementById('delPresetSource').value = src;
            document.getElementById('delPresetKey').value = key;
            document.getElementById('deletePresetForm').submit();
        }

        function submitBulkDeletePresets(scope) {
            var activeCatBtn = document.querySelector('.preset-cat-btn.active');
            var activeFeatBtn = document.querySelector('.preset-feat-btn.active');
            var gameCat = activeCatBtn ? (activeCatBtn.getAttribute('data-preset-cat') || 'ffvn') : 'ffvn';
            var featCat = activeFeatBtn ? (activeFeatBtn.getAttribute('data-feat') || 'all') : 'all';

            if (scope === 'all') {
                if (!confirm('CẢNH BÁO: Xóa TẤT CẢ file mod ở cả 3 mục FFVN, FFTH và FFMAX?\n\n- Toàn bộ file SERVER UPLOAD sẽ bị xóa vĩnh viễn khỏi hosting.\n- Toàn bộ file có sẵn TRONG APP sẽ bị ẩn/gỡ khỏi App iOS (có thể khôi phục lại bên dưới).')) {
                    return;
                }
            } else {
                var targetDesc = gameCat.toUpperCase() + (featCat !== 'all' ? ' • ' + featCat.toUpperCase() : ' (Tất cả AIM/ESP/MODSKIN)');
                if (!confirm('Xóa toàn bộ file mod trong mục ' + targetDesc + '?')) {
                    return;
                }
            }
            document.getElementById('bulkDelScope').value = scope;
            document.getElementById('bulkDelGame').value = gameCat;
            document.getElementById('bulkDelFeat').value = featCat;
            document.getElementById('bulkDeletePresetsForm').submit();
        }

        function submitClonePreset(key, targetGame, label) {
            var targetBundle = targetGame === 'ffth' ? 'com.dts.freefireth' : 'com.garena.ffvn';
            var warn = 'Nhân bản "' + label + '" sang ' + targetGame.toUpperCase() + ' (tự đổi đường dẫn đầu → ' + targetBundle + ')?';
            if (!confirm(warn)) return;
            document.getElementById('clonePresetKey').value = key;
            document.getElementById('cloneTargetGame').value = targetGame;
            document.getElementById('clonePresetForm').submit();
        }

        function updateSelectedPresetsPreview(input) {
            var box = document.getElementById('presetFilesSummary');
            if (!box || !input || !input.files || input.files.length === 0) {
                if (box) box.style.display = 'none';
                return;
            }
            var totalBytes = 0;
            for (var i = 0; i < input.files.length; i++) {
                totalBytes += input.files[i].size || 0;
            }
            var mb = (totalBytes / 1048576).toFixed(2);
            box.textContent = 'Đã chọn ' + input.files.length + ' file (' + mb + ' MB) — sẵn sàng tải lên hàng loạt.';
            box.style.display = 'block';
        }

        (function initMultiPresetUploader() {
            var form = document.getElementById('presetUploadForm');
            var input = document.getElementById('presetFilesInput');
            if (!form || !input) return;

            var clickedMode = 'single';
            form.querySelectorAll('button[type="submit"][name="upload_mode"]').forEach(function(btn) {
                btn.addEventListener('click', function() {
                    clickedMode = btn.value || 'single';
                });
            });

            form.addEventListener('submit', async function(e) {
                var files = Array.from(input.files || []);
                if (files.length <= 1) {
                    return; // 1 file uploads cleanly via normal form POST
                }
                e.preventDefault();

                var progressBox = document.getElementById('presetUploadProgressBox');
                var progressText = document.getElementById('presetUploadProgressText');
                var progressBar = document.getElementById('presetUploadProgressBar');
                var buttons = form.querySelectorAll('button[type="submit"]');
                buttons.forEach(function(b) { b.disabled = true; });
                if (progressBox) progressBox.style.display = 'block';

                var batches = [];
                var currentBatch = [];
                var currentBytes = 0;
                var maxBatchFiles = 4;
                var maxBatchBytes = 24 * 1024 * 1024;
                for (var i = 0; i < files.length; i++) {
                    var f = files[i];
                    if (currentBatch.length > 0 && (currentBatch.length >= maxBatchFiles || currentBytes + f.size > maxBatchBytes)) {
                        batches.push(currentBatch);
                        currentBatch = [];
                        currentBytes = 0;
                    }
                    currentBatch.push(f);
                    currentBytes += (f.size || 0);
                }
                if (currentBatch.length > 0) batches.push(currentBatch);

                var baseFields = new FormData(form);
                baseFields.delete('preset_files[]');
                baseFields.set('upload_mode', clickedMode);
                baseFields.set('total_selected_files', String(files.length));
                baseFields.set('ajax', '1');

                var doneFiles = 0;
                var totalUploaded = 0;
                var totalEntries = 0;
                var totalSkippedDup = 0;
                var totalSkippedWrong = 0;
                var allErrors = [];

                for (var bIdx = 0; bIdx < batches.length; bIdx++) {
                    var batch = batches[bIdx];
                    if (progressText) {
                        progressText.textContent = 'Đang tải lên đợt ' + (bIdx + 1) + '/' + batches.length + ' (' + doneFiles + '/' + files.length + ' file)...';
                    }
                    var fd = new FormData();
                    baseFields.forEach(function(v, k) { fd.append(k, v); });
                    batch.forEach(function(fileObj) { fd.append('preset_files[]', fileObj, fileObj.name); });

                    try {
                        var resp = await fetch(form.getAttribute('action') || window.location.pathname, {
                            method: 'POST',
                            body: fd,
                            credentials: 'same-origin'
                        });
                        var data = await resp.json();
                        totalUploaded += (data.uploaded_files || 0);
                        totalEntries += (data.created_entries || 0);
                        totalSkippedDup += (data.skipped_duplicates || 0);
                        totalSkippedWrong += (data.skipped_wrong_game || 0);
                        if (Array.isArray(data.errors) && data.errors.length > 0) {
                            allErrors = allErrors.concat(data.errors);
                        }
                    } catch (err) {
                        allErrors.push('Đợt ' + (bIdx + 1) + ' gặp lỗi mạng/server.');
                    }

                    doneFiles += batch.length;
                    if (progressBar) {
                        progressBar.style.width = Math.round((doneFiles / files.length) * 100) + '%';
                    }
                }

                if (progressText) {
                    var summaryMsg = 'Hoàn tất: đã thêm ' + totalUploaded + '/' + files.length + ' file (' + totalEntries + ' mục trên App).';
                    if (totalSkippedWrong > 0) {
                        summaryMsg += ' Chặn ' + totalSkippedWrong + ' file up sai chỗ.';
                    }
                    if (totalSkippedDup > 0) {
                        summaryMsg += ' Bỏ qua ' + totalSkippedDup + ' file trùng.';
                    }
                    if (allErrors.length > 0) {
                        summaryMsg += ' Chi tiết (' + allErrors.length + '): ' + allErrors.slice(0, 3).join(' | ');
                    }
                    progressText.textContent = summaryMsg;
                }
                if (allErrors.length > 0) {
                    try {
                        sessionStorage.setItem('phucvn_upload_errors', JSON.stringify(allErrors.slice(0, 12)));
                    } catch (e) {}
                } else {
                    try { sessionStorage.removeItem('phucvn_upload_errors'); } catch (e) {}
                }
                if (totalUploaded === 0 && allErrors.length > 0) {
                    buttons.forEach(function(b) { b.disabled = false; });
                    var alertBox = document.getElementById('presetUploadResultAlert');
                    if (alertBox) {
                        alertBox.textContent = allErrors.slice(0, 8).join(' | ');
                        alertBox.style.display = 'block';
                    }
                    return;
                }
                setTimeout(function() {
                    window.location.href = 'admin.php?tab=securityTab';
                }, allErrors.length > 0 ? 1500 : 700);
            });
            try {
                var savedErrRaw = sessionStorage.getItem('phucvn_upload_errors');
                if (savedErrRaw) {
                    sessionStorage.removeItem('phucvn_upload_errors');
                    var savedErrs = JSON.parse(savedErrRaw);
                    var alertBox = document.getElementById('presetUploadResultAlert');
                    if (alertBox && Array.isArray(savedErrs) && savedErrs.length > 0) {
                        alertBox.textContent = 'Một số file đã bị chặn/bỏ qua: ' + savedErrs.join(' | ');
                        alertBox.style.display = 'block';
                    }
                }
            } catch (e) {}
        })();

        var currentPresetFeatureFilter = 'all';

        function applyPresetFilters() {
            var q = (document.getElementById('presetSearchInput')?.value || '').trim().toLowerCase();
            var clearBtn = document.getElementById('clearPresetSearchBtn');
            if (clearBtn) {
                clearBtn.style.display = q ? 'block' : 'none';
            }

            var activeBtn = document.querySelector('.preset-cat-btn.active');
            var activeCat = activeBtn ? activeBtn.getAttribute('data-preset-cat') : 'ffvn';
            var activeVisible = 0;
            var activeTotal = 0;

            document.querySelectorAll('.preset-cat-pane').forEach(function(pane) {
                var isActivePane = (pane.id === 'presetPane_' + activeCat);
                var rows = pane.querySelectorAll('tr.preset-row');
                var paneVisible = 0;
                rows.forEach(function(row) {
                    var rFeat = row.getAttribute('data-feat') || 'aim';
                    var matchesFeat = (currentPresetFeatureFilter === 'all' || rFeat === currentPresetFeatureFilter);
                    var rSearch = row.getAttribute('data-search') || '';
                    var labelInput = row.querySelector('input[name^="preset_label["]');
                    var liveLabel = labelInput ? (labelInput.value || '').toLowerCase() : '';
                    var matchesQuery = !q || rSearch.indexOf(q) !== -1 || liveLabel.indexOf(q) !== -1;

                    if (matchesFeat && matchesQuery) {
                        row.style.display = '';
                        paneVisible++;
                    } else {
                        row.style.display = 'none';
                    }
                });
                var noMatchRow = pane.querySelector('tr.preset-no-match-row');
                if (noMatchRow) {
                    noMatchRow.style.display = (paneVisible === 0 && rows.length > 0) ? '' : 'none';
                }
                if (isActivePane) {
                    activeVisible = paneVisible;
                    activeTotal = rows.length;
                }
            });

            var badge = document.getElementById('presetMatchCountBadge');
            if (badge) {
                badge.textContent = activeVisible + '/' + activeTotal + ' file';
            }
        }

        function clearPresetSearch() {
            var input = document.getElementById('presetSearchInput');
            if (input) {
                input.value = '';
                input.focus();
            }
            applyPresetFilters();
        }

        function filterPresetFeature(feat, btn) {
            currentPresetFeatureFilter = feat || 'all';
            document.querySelectorAll('.preset-feat-btn').forEach(function(el) {
                el.classList.remove('active');
                el.style.background = 'rgba(255,255,255,0.06)';
                el.style.color = '#cbd5e1';
            });
            if (btn) {
                btn.classList.add('active');
                btn.style.background = 'rgba(168,85,247,0.28)';
                btn.style.color = '#fff';
            }
            applyPresetFilters();
            try {
                localStorage.setItem('admin_preset_feat', currentPresetFeatureFilter);
            } catch (e) {}
        }

        function switchPresetCategory(catKey, btn) {
            document.querySelectorAll('.preset-cat-pane').forEach(function(el) {
                el.style.display = 'none';
            });
            document.querySelectorAll('.preset-cat-btn').forEach(function(el) {
                el.classList.remove('active');
                el.style.background = 'rgba(255,255,255,0.06)';
                el.style.color = '#cbd5e1';
            });
            var target = document.getElementById('presetPane_' + catKey);
            if (target) target.style.display = 'block';
            if (btn) {
                btn.classList.add('active');
                btn.style.background = 'var(--primary)';
                btn.style.color = '#fff';
            }
            applyPresetFilters();
            try {
                localStorage.setItem('admin_preset_cat', catKey);
            } catch (e) {}
        }

        function bulkSetActivePresetCategory(targetStatus) {
            var activeBtn = document.querySelector('.preset-cat-btn.active');
            var catKey = activeBtn ? activeBtn.getAttribute('data-preset-cat') : 'ffvn';
            var pane = document.getElementById('presetPane_' + catKey);
            if (!pane) return;
            pane.querySelectorAll('select.preset-status-select').forEach(function(sel) {
                sel.value = targetStatus;
            });
        }

        function bulkSetActivePresetLogMode(targetMode) {
            var activeBtn = document.querySelector('.preset-cat-btn.active');
            var catKey = activeBtn ? activeBtn.getAttribute('data-preset-cat') : 'ffvn';
            var pane = document.getElementById('presetPane_' + catKey);
            if (!pane) return;
            pane.querySelectorAll('tr.preset-row').forEach(function(row) {
                if (row.style.display === 'none') return;
                var sel = row.querySelector('select.preset-log-select');
                if (sel) sel.value = targetMode;
            });
        }

        function switchTab(tabId, btn) {
            document.querySelectorAll('.tab-pane').forEach(el => el.style.display = 'none');
            document.querySelectorAll('.tab-btn').forEach(el => el.classList.remove('active'));
            var target = document.getElementById(tabId);
            if (target) target.style.display = 'block';
            if (btn) btn.classList.add('active');
            try {
                localStorage.setItem('admin_active_tab', tabId);
            } catch (e) {}
        }

        document.addEventListener('DOMContentLoaded', function() {
            // Chống F5 nạp lại dữ liệu form POST của trình duyệt
            if (window.history.replaceState) {
                window.history.replaceState(null, null, window.location.href);
            }

            var params = new URLSearchParams(window.location.search);
            var urlTab = params.get('tab');
            var savedTab = urlTab || localStorage.getItem('admin_active_tab') || 'keysTab';
            var tabBtn = document.querySelector('.tab-btn[onclick*="' + savedTab + '"]');
            if (tabBtn) {
                switchTab(savedTab, tabBtn);
            }

            var savedPresetCat = 'ffvn';
            try {
                savedPresetCat = localStorage.getItem('admin_preset_cat') || 'ffvn';
                if (savedPresetCat === 'ffm') savedPresetCat = 'ffmax';
            } catch (e) {}
            var presetBtn = document.querySelector('.preset-cat-btn[data-preset-cat="' + savedPresetCat + '"]');
            if (presetBtn) {
                switchPresetCategory(savedPresetCat, presetBtn);
            }
            var savedFeat = 'all';
            try {
                savedFeat = localStorage.getItem('admin_preset_feat') || 'all';
            } catch (e) {}
            var featBtn = document.querySelector('.preset-feat-btn[data-feat="' + savedFeat + '"]');
            if (featBtn) {
                filterPresetFeature(savedFeat, featBtn);
            }

            var urlApprover = (params.get('approver') || '').trim().toLowerCase();
            if (urlApprover) {
                var apEl = document.getElementById('filterKeyApprover');
                if (apEl) apEl.value = urlApprover;
            }
            // Kích hoạt bộ lọc tìm kiếm key nếu có sẵn query hoặc approver
            if (document.getElementById('searchKeyInput')?.value || urlApprover) {
                filterKeys();
            }

            var sellerModalEl = document.getElementById('sellerKeysModal');
            if (sellerModalEl) {
                sellerModalEl.addEventListener('click', function(e) {
                    if (e.target === sellerModalEl) closeSellerKeysModal();
                });
            }

            startLiveLogsPolling();
        });

        var _liveLogsEnabled = true;
        var _liveLogsTimer = null;
        var _logsFilterMode = 'all';
        var _crackSoundEnabled = false;
        var _lastObservedTotalLogs = <?= count($allLogs) ?>;
        var _lastObservedActiveBans = <?= count(array_filter($allBannedDevices, fn($b) => !empty($b['active']))) ?>;

        function escHtmlLog(s) {
            return String(s || '').replace(/&/g, '&amp;').replace(/</g, '&lt;').replace(/>/g, '&gt;').replace(/"/g, '&quot;');
        }

        function isSecurityAlertLogType(t) {
            var u = String(t || '').toUpperCase();
            return u.indexOf('CRACK') !== -1 || u.indexOf('TAMPER') !== -1 || u.indexOf('BANNED') !== -1 || u.indexOf('DENY') !== -1 || u.indexOf('FAIL') !== -1 || u.indexOf('REPLAY') !== -1 || u.indexOf('GATE_BYPASS') !== -1;
        }

        function setLogsFilterMode(mode) {
            _logsFilterMode = mode || 'all';
            pollLiveLogsNow(false);
        }

        function toggleLiveLogs() {
            _liveLogsEnabled = !_liveLogsEnabled;
            var btn = document.getElementById('toggleLiveLogsBtn');
            var badge = document.getElementById('liveLogsStatusBadge');
            if (btn) btn.textContent = _liveLogsEnabled ? 'Tạm dừng Live' : 'Bật Live 24/7';
            if (badge) {
                badge.textContent = _liveLogsEnabled ? '● ĐANG GIÁM SÁT LIVE (5s)' : '○ ĐÃ TẠM DỪNG';
                badge.className = _liveLogsEnabled ? 'badge badge-active' : 'badge badge-member';
            }
            if (_liveLogsEnabled) pollLiveLogsNow(true);
        }

        function toggleCrackSoundAlert() {
            _crackSoundEnabled = !_crackSoundEnabled;
            var btn = document.getElementById('toggleSoundAlertBtn');
            if (btn) btn.textContent = _crackSoundEnabled ? '🔔 Chuông báo: BẬT' : '🔔 Chuông báo: TẮT';
            if (_crackSoundEnabled) playAlertTone();
        }

        function playAlertTone() {
            try {
                var Ctx = window.AudioContext || window.webkitAudioContext;
                if (!Ctx) return;
                var ctx = new Ctx();
                var osc = ctx.createOscillator();
                var gain = ctx.createGain();
                osc.type = 'triangle';
                osc.frequency.value = 880;
                gain.gain.setValueAtTime(0.15, ctx.currentTime);
                gain.gain.exponentialRampToValueAtTime(0.001, ctx.currentTime + 0.35);
                osc.connect(gain);
                gain.connect(ctx.destination);
                osc.start();
                osc.stop(ctx.currentTime + 0.35);
            } catch (e) {}
        }

        function pollLiveLogsNow(forceEvenHidden) {
            var tabEl = document.getElementById('logsTab');
            if (!forceEvenHidden && (!tabEl || tabEl.style.display === 'none')) return;
            fetch('admin.php?ajax_logs=1&_=' + Date.now(), { credentials: 'same-origin' })
                .then(function(r) { return r.json(); })
                .then(function(data) {
                    if (!data || !data.ok || !Array.isArray(data.logs)) return;
                    if (_crackSoundEnabled && (data.active_bans > _lastObservedActiveBans)) {
                        playAlertTone();
                    } else if (_crackSoundEnabled && data.total_logs > _lastObservedTotalLogs) {
                        var newest = data.logs[0] || {};
                        var nt = newest.type || newest.action || '';
                        if (isSecurityAlertLogType(nt)) playAlertTone();
                    }
                    _lastObservedTotalLogs = data.total_logs || _lastObservedTotalLogs;
                    _lastObservedActiveBans = (typeof data.active_bans === 'number') ? data.active_bans : _lastObservedActiveBans;

                    var tbody = document.getElementById('liveLogsTbody');
                    if (!tbody) return;
                    var rows = [];
                    for (var i = 0; i < data.logs.length; i++) {
                        var l = data.logs[i] || {};
                        var logType = String(l.type || l.action || 'event');
                        if (_logsFilterMode === 'security' && !isSecurityAlertLogType(logType)) continue;
                        if (_logsFilterMode === 'everest' && (logType === 'PROD_AUTH_OK' || logType === 'PROD_HEARTBEAT_OK')) continue;
                        var logUser = String(l.full_key || l.username || l.key || '');
                        var logHw = String(l.hwid || '');
                        var logModel = String(l.device_model || '');
                        var logIos = String(l.ios_version || '');
                        var logMsg = String(l.message || l.details || '');
                        var logTime = String(l.time || '');
                        var logIp = String(l.ip || 'Unknown');
                        var badgeCls = 'badge-member';
                        if (logType === 'login_success' || logType === 'KEY_ACTIVATED' || logType.indexOf('EXTEND_') === 0) {
                            badgeCls = 'badge-active';
                        } else if (isSecurityAlertLogType(logType)) {
                            badgeCls = 'badge-blocked';
                        }
                        var userHtml = '<strong>' + escHtmlLog(logUser) + '</strong>';
                        if (logHw) {
                            userHtml += '<div style="font-size: 10.5px; color: #94a3b8; font-family: monospace; word-break: break-all;">' + escHtmlLog(logHw) + '</div>';
                        }
                        if (logModel || logIos) {
                            userHtml += '<div style="font-size: 11px; color: #38bdf8;">' + escHtmlLog((logModel + (logIos ? ' · iOS ' + logIos : '')).trim()) + '</div>';
                        }
                        rows.push(
                            '<tr>'
                            + '<td style="font-size: 11.5px; color: var(--text-muted);">' + escHtmlLog(logTime) + '</td>'
                            + '<td><span class="badge ' + badgeCls + '">' + escHtmlLog(logType) + '</span></td>'
                            + '<td>' + userHtml + '</td>'
                            + '<td>' + escHtmlLog(logMsg) + '</td>'
                            + '<td><span class="code-box">' + escHtmlLog(logIp) + '</span></td>'
                            + '</tr>'
                        );
                    }
                    if (!rows.length) {
                        rows.push('<tr><td colspan="5" style="text-align: center; color: var(--text-muted); padding: 30px;">Chưa có nhật ký phù hợp bộ lọc.</td></tr>');
                    }
                    tbody.innerHTML = rows.join('');
                })
                .catch(function() {});
        }

        function startLiveLogsPolling() {
            if (_liveLogsTimer) clearInterval(_liveLogsTimer);
            _liveLogsTimer = setInterval(function() {
                if (_liveLogsEnabled) pollLiveLogsNow(false);
            }, 5000);
        }
    </script>
<?php endif; ?>

</body>
</html>
