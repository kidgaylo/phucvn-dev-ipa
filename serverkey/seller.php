<?php
/**
 * PHUCVN IPA DEV - Seller Key Approval Portal
 * Trang web riêng cho Seller: CHỈ nhập đúng mã Key để duyệt (không hiển thị danh sách Key hệ thống).
 */
require_once __DIR__ . '/config.php';

if (PHP_SAPI !== 'cli' && !headers_sent()) {
    header('Cache-Control: no-store, no-cache, must-revalidate, max-age=0');
    header('Pragma: no-cache');
    header('X-Content-Type-Options: nosniff');
    header('X-Frame-Options: DENY');
    header('Referrer-Policy: no-referrer');
}

$settings = getSettings();
$msg = $_SESSION['seller_flash_msg'] ?? '';
$error = $_SESSION['seller_flash_error'] ?? '';
$lastApprovedInfo = $_SESSION['seller_last_approved'] ?? null;
unset($_SESSION['seller_flash_msg'], $_SESSION['seller_flash_error'], $_SESSION['seller_last_approved']);

function sellerCsrfField(): string {
    return '<input type="hidden" name="csrf_token" value="' . htmlspecialchars(getCsrfToken(), ENT_QUOTES, 'UTF-8') . '">';
}

function recordAndCheckSellerMissRate(string $actor): bool {
    $bucket = 'seller_miss:' . strtolower($actor);
    $now = time();
    return withLockedJson(RATE_LIMITS_FILE, [], function (&$limits, &$dirty) use ($bucket, $now) {
        if (!is_array($limits)) {
            $limits = [];
        }
        $rec = is_array($limits[$bucket] ?? null) ? $limits[$bucket] : ['window_start' => $now, 'count' => 0, 'blocked_until' => 0];
        if (intval($rec['blocked_until'] ?? 0) > $now) {
            return false;
        }
        if ($now - intval($rec['window_start'] ?? 0) > 300) {
            $rec = ['window_start' => $now, 'count' => 0, 'blocked_until' => 0];
        }
        $rec['count'] = intval($rec['count'] ?? 0) + 1;
        if ($rec['count'] > 20) {
            $rec['blocked_until'] = $now + 600;
            $limits[$bucket] = $rec;
            $dirty = true;
            return false;
        }
        $limits[$bucket] = $rec;
        $dirty = true;
        return true;
    });
}

function isSellerMissBlocked(string $actor): bool {
    $bucket = 'seller_miss:' . strtolower($actor);
    $limits = readJsonFile(RATE_LIMITS_FILE, []);
    $rec = is_array($limits[$bucket] ?? null) ? $limits[$bucket] : null;
    if (!$rec) {
        return false;
    }
    return intval($rec['blocked_until'] ?? 0) > time();
}

if ($_SERVER['REQUEST_METHOD'] === 'POST' && isset($_POST['action']) && $_POST['action'] === 'seller_login') {
    if (!verifyCsrfToken($_POST['csrf_token'] ?? '')) {
        $error = 'Lỗi xác thực CSRF Token! Vui lòng tải lại trang và thử lại.';
    } else {
        $user = trim((string)($_POST['username'] ?? ''));
        $pass = (string)($_POST['password'] ?? '');
        $clientFp = trim((string)($_POST['device_fp'] ?? ''));
        $clientIp = $_SERVER['REMOTE_ADDR'] ?? 'unknown';
        $devInfo = resolveClientDeviceIdentity($clientFp, true);
        $authRes = authenticateAndBindSellerAccount($user, $pass, $settings, $devInfo, $clientIp);
        if (!empty($authRes['ok'])) {
            session_regenerate_id(true);
            $_SESSION['seller_logged_in'] = true;
            $_SESSION['seller_current_user'] = $authRes['username'];
            $_SESSION['seller_role'] = $authRes['role'];
            $_SESSION['seller_is_master'] = !empty($authRes['is_master']);
            $_SESSION['seller_session_token'] = $authRes['session_token'];
            $_SESSION['seller_device_hwid'] = $authRes['hwid'];
            $_SESSION['seller_device_fp_hash'] = $authRes['fp_hash'];
            $_SESSION['seller_ua_hash'] = $authRes['ua_hash'];
            addLog('SELLER_LOGIN', $authRes['username'], "Đăng nhập cổng duyệt Key Seller ({$authRes['device_label']})", $clientIp, $authRes['hwid']);
            header('Location: seller.php');
            exit;
        } else {
            addLog('SELLER_LOGIN_FAIL', $user ?: 'unknown', (string)($authRes['error'] ?? 'Failed'), $clientIp, (string)($devInfo['hwid'] ?? ''));
            $error = (string)($authRes['error'] ?? 'Sai tài khoản hoặc mật khẩu!');
        }
    }
}

if (isset($_GET['action']) && $_GET['action'] === 'logout') {
    if (!empty($_SESSION['seller_logged_in'])) {
        logoutSellerSession(
            (string)($_SESSION['seller_current_user'] ?? ''),
            !empty($_SESSION['seller_is_master']),
            (string)($_SESSION['seller_session_token'] ?? '')
        );
    }
    unset(
        $_SESSION['seller_logged_in'],
        $_SESSION['seller_current_user'],
        $_SESSION['seller_role'],
        $_SESSION['seller_is_master'],
        $_SESSION['seller_session_token'],
        $_SESSION['seller_device_hwid'],
        $_SESSION['seller_device_fp_hash'],
        $_SESSION['seller_ua_hash']
    );
    header('Location: seller.php');
    exit;
}

$isLoggedIn = !empty($_SESSION['seller_logged_in']);
if ($isLoggedIn) {
    $devInfo = resolveClientDeviceIdentity(null, false);
    $sessCheck = verifyCurrentSellerSession($settings, $devInfo);
    if (empty($sessCheck['valid'])) {
        unset(
            $_SESSION['seller_logged_in'],
            $_SESSION['seller_current_user'],
            $_SESSION['seller_role'],
            $_SESSION['seller_is_master'],
            $_SESSION['seller_session_token'],
            $_SESSION['seller_device_hwid'],
            $_SESSION['seller_device_fp_hash'],
            $_SESSION['seller_ua_hash']
        );
        $isLoggedIn = false;
        if (!empty($sessCheck['reason'])) {
            $error = $sessCheck['reason'];
        }
    }
}

// CHỈ CHO PHÉP NHẬP KEY ĐỂ DUYỆT (không hiển thị danh sách key hệ thống, không tạo/xóa/khóa)
if ($isLoggedIn && $_SERVER['REQUEST_METHOD'] === 'POST' && isset($_POST['action'])) {
    if (!verifyCsrfToken($_POST['csrf_token'] ?? '')) {
        $_SESSION['seller_flash_error'] = 'Lỗi xác thực CSRF Token! Vui lòng thử lại.';
        header('Location: seller.php');
        exit;
    }

    $act = (string)$_POST['action'];
    $actor = (string)($_SESSION['seller_current_user'] ?? 'seller');

    if ($act === 'approve_key_download') {
        $keyCode = strtoupper(trim((string)($_POST['key'] ?? '')));
        if ($keyCode === '' || strlen($keyCode) > 128) {
            $_SESSION['seller_flash_error'] = 'Vui lòng nhập mã Key hợp lệ để duyệt!';
            header('Location: seller.php');
            exit;
        }
        if (isSellerMissBlocked($actor)) {
            $_SESSION['seller_flash_error'] = 'Bạn đã nhập sai quá nhiều lần. Vui lòng thử lại sau 10 phút.';
            header('Location: seller.php');
            exit;
        }

        $res = withLockedJson(KEYS_FILE, [], function (&$keys, &$dirty) use ($keyCode, $actor) {
            foreach ($keys as &$k) {
                if (strtoupper(trim((string)($k['key'] ?? ''))) !== $keyCode) {
                    continue;
                }
                $status = strtolower((string)($k['status'] ?? 'active'));
                if (in_array($status, ['banned', 'disabled', 'revoked'], true)) {
                    return ['ok' => false, 'found' => true, 'msg' => "Key {$keyCode} đang bị Admin khóa/thu hồi nên không thể duyệt!"];
                }
                $durText = formatDurationLabel($k['duration'] ?? '30d');
                if (isKeyDownloadApproved($k)) {
                    return [
                        'ok' => true,
                        'found' => true,
                        'already' => true,
                        'duration' => $durText,
                        'approved_at' => (string)($k['download_approved_at'] ?? ''),
                        'msg' => "Key {$keyCode} ({$durText}) đã được duyệt trước đó.",
                    ];
                }
                $nowStr = date('Y-m-d H:i:s');
                $k['download_approved'] = true;
                $k['download_approved_at'] = $nowStr;
                $k['download_approved_by'] = 'seller:' . $actor;
                unset($k['pending_attempt']);
                $dirty = true;
                return [
                    'ok' => true,
                    'found' => true,
                    'already' => false,
                    'duration' => $durText,
                    'approved_at' => $nowStr,
                    'msg' => "Đã duyệt thành công Key {$keyCode} ({$durText})!",
                ];
            }
            unset($k);
            return ['ok' => false, 'found' => false, 'msg' => "Không tìm thấy mã Key: {$keyCode}"];
        });

        if (empty($res['found'])) {
            recordAndCheckSellerMissRate($actor);
        }

        if (!empty($res['ok'])) {
            if (empty($res['already'])) {
                addLog('SELLER_APPROVE_KEY', 'seller:' . $actor, "Seller {$actor} đã duyệt Key {$keyCode}");
            }
            $_SESSION['seller_flash_msg'] = (string)$res['msg'];
            $_SESSION['seller_last_approved'] = [
                'key' => $keyCode,
                'duration' => (string)($res['duration'] ?? ''),
                'approved_at' => (string)($res['approved_at'] ?? date('Y-m-d H:i:s')),
                'already' => !empty($res['already']),
            ];
        } else {
            $_SESSION['seller_flash_error'] = (string)$res['msg'];
        }
        header('Location: seller.php');
        exit;
    }

    $_SESSION['seller_flash_error'] = 'Trang Seller chỉ hỗ trợ duy nhất thao tác nhập và duyệt Key.';
    header('Location: seller.php');
    exit;
}

// Chỉ thống kê/hiển thị các Key do CHÍNH seller này đã tự nhập và duyệt (tuyệt đối không lộ key chưa duyệt của hệ thống)
$myApprovedKeys = [];
if ($isLoggedIn) {
    $actorTag = 'seller:' . strtolower(trim((string)($_SESSION['seller_current_user'] ?? '')));
    foreach (array_reverse(getKeys()) as $k) {
        if (!isKeyDownloadApproved($k)) {
            continue;
        }
        $approvedBy = strtolower(trim((string)($k['download_approved_by'] ?? '')));
        if ($approvedBy === $actorTag) {
            $myApprovedKeys[] = [
                'key' => (string)($k['key'] ?? ''),
                'duration' => formatDurationLabel($k['duration'] ?? '30d'),
                'approved_at' => (string)($k['download_approved_at'] ?? ''),
            ];
        }
    }
}
?>
<!DOCTYPE html>
<html lang="vi">
<head>
    <meta charset="UTF-8">
    <meta name="viewport" content="width=device-width, initial-scale=1.0">
    <title>Seller Duyệt Key — <?= htmlspecialchars($settings['app_name'] ?? 'PHUCVN') ?></title>
    <link href="https://cdnjs.cloudflare.com/ajax/libs/font-awesome/6.5.1/css/all.min.css" rel="stylesheet">
    <style>
        :root {
            --bg-body: #090b12;
            --bg-surface: #111524;
            --bg-input: #0a0d17;
            --border: rgba(255, 255, 255, 0.08);
            --text-main: #f1f5f9;
            --text-muted: #94a3b8;
            --primary: #a855f7;
            --cyan: #22d3ee;
            --success: #10b981;
            --warning: #f59e0b;
            --danger: #ef4444;
        }
        * { box-sizing: border-box; }
        body {
            margin: 0;
            font-family: system-ui, -apple-system, BlinkMacSystemFont, "Segoe UI", Roboto, sans-serif;
            background: radial-gradient(circle at top right, rgba(168, 85, 247, 0.14), transparent 36%), var(--bg-body);
            color: var(--text-main);
            min-height: 100vh;
        }
        .login-wrap {
            min-height: 100vh;
            display: flex;
            align-items: center;
            justify-content: center;
            padding: 20px;
        }
        .login-box, .approve-card {
            width: 100%;
            background: var(--bg-surface);
            border: 1px solid rgba(168, 85, 247, 0.35);
            border-radius: 18px;
            padding: 26px 22px;
            box-shadow: 0 20px 60px rgba(0, 0, 0, 0.55);
        }
        .login-box { max-width: 400px; }
        .topbar {
            background: rgba(17, 21, 36, 0.92);
            backdrop-filter: blur(12px);
            border-bottom: 1px solid var(--border);
            padding: 14px 20px;
            display: flex;
            align-items: center;
            justify-content: space-between;
            gap: 12px;
            position: sticky;
            top: 0;
            z-index: 20;
        }
        .brand {
            display: flex;
            align-items: center;
            gap: 10px;
            font-weight: 800;
            font-size: 16px;
        }
        .container {
            max-width: 640px;
            margin: 0 auto;
            padding: 26px 16px 44px;
        }
        .form-label { display: block; font-size: 12.5px; font-weight: 600; color: var(--text-muted); margin-bottom: 6px; }
        .form-input {
            width: 100%;
            background: var(--bg-input);
            border: 1px solid rgba(255, 255, 255, 0.14);
            border-radius: 12px;
            padding: 12px 14px;
            color: #fff;
            font-size: 14px;
            outline: none;
        }
        .form-input:focus { border-color: var(--primary); }
        .btn {
            display: inline-flex;
            align-items: center;
            gap: 7px;
            border: none;
            border-radius: 12px;
            padding: 11px 16px;
            font-size: 13.5px;
            font-weight: 700;
            cursor: pointer;
            text-decoration: none;
            transition: opacity .15s, transform .12s;
        }
        .btn:hover { opacity: .92; }
        .btn-primary { background: linear-gradient(135deg, #9333ea, #06b6d4); color: #fff; }
        .btn-approve { background: linear-gradient(135deg, #10b981, #059669); color: #fff; box-shadow: 0 6px 20px rgba(16, 185, 129, 0.35); }
        .btn-ghost { background: rgba(255, 255, 255, 0.08); color: var(--text-main); }
        .alert {
            padding: 12px 14px;
            border-radius: 12px;
            margin-bottom: 16px;
            font-size: 13.5px;
            font-weight: 600;
        }
        .alert-success { background: rgba(16, 185, 129, 0.14); border: 1px solid rgba(16, 185, 129, 0.45); color: #6ee7b7; }
        .alert-error { background: rgba(239, 68, 68, 0.14); border: 1px solid rgba(239, 68, 68, 0.45); color: #fca5a5; }
        .code-box {
            font-family: ui-monospace, SFMono-Regular, Menlo, monospace;
            font-size: 13px;
            background: var(--bg-input);
            padding: 5px 10px;
            border-radius: 8px;
            border: 1px solid rgba(34, 211, 238, 0.25);
            color: var(--cyan);
            user-select: all;
        }
        .badge {
            display: inline-flex;
            align-items: center;
            gap: 5px;
            padding: 3px 9px;
            border-radius: 999px;
            font-size: 11px;
            font-weight: 700;
        }
        .history-card {
            margin-top: 20px;
            background: var(--bg-surface);
            border: 1px solid var(--border);
            border-radius: 16px;
            padding: 18px;
        }
        .history-item {
            display: flex;
            align-items: center;
            justify-content: space-between;
            gap: 10px;
            padding: 10px 0;
            border-bottom: 1px solid rgba(255, 255, 255, 0.05);
            flex-wrap: wrap;
        }
        .history-item:last-child { border-bottom: none; padding-bottom: 0; }
    </style>
</head>
<body>
<?php if (!$isLoggedIn): ?>
    <div class="login-wrap">
        <div class="login-box">
            <div style="text-align: center; margin-bottom: 20px;">
                <div style="width: 56px; height: 56px; margin: 0 auto 12px; border-radius: 16px; background: rgba(168, 85, 247, 0.16); border: 1px solid rgba(168, 85, 247, 0.45); display: grid; place-items: center; color: #c084fc; font-size: 24px;">
                    <i class="fa-solid fa-user-check"></i>
                </div>
                <h2 style="margin: 0; font-size: 20px;">Cổng Seller Duyệt Key</h2>
                <p style="margin: 6px 0 0; font-size: 12px; color: var(--text-muted);">Nhập mã Key của khách để xác nhận kích hoạt</p>
            </div>

            <?php if ($error !== ''): ?>
                <div class="alert alert-error"><i class="fa-solid fa-triangle-exclamation"></i> <?= htmlspecialchars($error) ?></div>
            <?php endif; ?>

            <form method="POST" id="sellerLoginForm">
                <?= sellerCsrfField() ?>
                <input type="hidden" name="action" value="seller_login">
                <input type="hidden" name="device_fp" id="sellerDeviceFp" value="">
                <div style="margin-bottom: 14px;">
                    <label class="form-label">Tài khoản Seller</label>
                    <input type="text" name="username" class="form-input" required autocomplete="username" placeholder="Nhập username seller">
                </div>
                <div style="margin-bottom: 18px;">
                    <label class="form-label">Mật khẩu</label>
                    <input type="password" name="password" class="form-input" required autocomplete="current-password" placeholder="Nhập mật khẩu">
                </div>
                <button type="submit" class="btn btn-primary" style="width: 100%; justify-content: center; padding: 12px;">
                    <i class="fa-solid fa-right-to-bracket"></i> Đăng Nhập Seller
                </button>
            </form>
        </div>
    </div>
    <script>
        (function() {
            var lid = '';
            try {
                lid = localStorage.getItem('phucvn_srv_local_id') || '';
                if (!lid) {
                    lid = String(Date.now()) + '-' + Math.random().toString(36).slice(2);
                    localStorage.setItem('phucvn_srv_local_id', lid);
                }
            } catch (e) { lid = 'nolocal'; }
            var fp = [lid, navigator.platform || '', (screen.width || 0) + 'x' + (screen.height || 0), navigator.hardwareConcurrency || 0].join('|');
            var el = document.getElementById('sellerDeviceFp');
            if (el) el.value = fp;
        })();
    </script>
<?php else: ?>
    <header class="topbar">
        <div class="brand">
            <i class="fa-solid fa-circle-check" style="color: #34d399; font-size: 20px;"></i>
            <span><?= htmlspecialchars($settings['app_name'] ?? 'PHUCVN') ?></span>
            <span class="badge" style="background: rgba(168,85,247,0.2); color: #d8b4fe; border: 1px solid rgba(168,85,247,0.4);">SELLER · DUYỆT KEY</span>
        </div>
        <div style="display: flex; align-items: center; gap: 10px;">
            <span style="font-size: 13px; color: var(--text-muted);">
                <i class="fa-solid fa-user" style="color: var(--cyan);"></i>
                <strong style="color: #fff;"><?= htmlspecialchars((string)($_SESSION['seller_current_user'] ?? '')) ?></strong>
            </span>
            <a href="seller.php?action=logout" class="btn btn-ghost" style="padding: 7px 12px; font-size: 12px;">
                <i class="fa-solid fa-power-off"></i> Đăng xuất
            </a>
        </div>
    </header>

    <main class="container">
        <?php if ($msg !== ''): ?>
            <div class="alert alert-success"><i class="fa-solid fa-circle-check"></i> <?= htmlspecialchars($msg) ?></div>
        <?php endif; ?>
        <?php if ($error !== ''): ?>
            <div class="alert alert-error"><i class="fa-solid fa-triangle-exclamation"></i> <?= htmlspecialchars($error) ?></div>
        <?php endif; ?>

        <section class="approve-card">
            <div style="display: flex; align-items: center; gap: 12px; margin-bottom: 16px;">
                <div style="width: 44px; height: 44px; border-radius: 12px; background: rgba(16, 185, 129, 0.16); border: 1px solid rgba(16, 185, 129, 0.4); display: grid; place-items: center; color: #34d399; font-size: 18px; flex-shrink: 0;">
                    <i class="fa-solid fa-key"></i>
                </div>
                <div>
                    <h2 style="margin: 0; font-size: 18px;">Nhập Mã Key Cần Duyệt</h2>
                    <p style="margin: 3px 0 0; font-size: 12.5px; color: var(--text-muted);">Dán chính xác mã Key của khách vào ô bên dưới rồi bấm <strong>Duyệt Key</strong>.</p>
                </div>
            </div>

            <form method="POST">
                <?= sellerCsrfField() ?>
                <input type="hidden" name="action" value="approve_key_download">
                <div style="margin-bottom: 14px;">
                    <label class="form-label" for="sellerKeyInput">Mã Key bản quyền</label>
                    <div style="display: flex; gap: 8px;">
                        <input
                            type="text"
                            id="sellerKeyInput"
                            name="key"
                            class="form-input"
                            style="font-family: ui-monospace, SFMono-Regular, Menlo, monospace; text-transform: uppercase; letter-spacing: 0.6px; color: #22d3ee; font-weight: 700;"
                            placeholder="VD: PHUCVN-30D-XXXX-XXXX"
                            required
                            autofocus
                            autocomplete="off"
                        >
                        <button type="button" class="btn btn-ghost" onclick="pasteSellerKey()" title="Dán từ bộ nhớ tạm" style="white-space: nowrap;">
                            <i class="fa-regular fa-clipboard"></i> Dán
                        </button>
                    </div>
                </div>
                <button type="submit" class="btn btn-approve" style="width: 100%; justify-content: center; padding: 13px; font-size: 14.5px;">
                    <i class="fa-solid fa-circle-check"></i> Duyệt Key Ngay
                </button>
            </form>

            <?php if (is_array($lastApprovedInfo) && !empty($lastApprovedInfo['key'])): ?>
                <div style="margin-top: 18px; padding: 14px; border-radius: 12px; background: rgba(16, 185, 129, 0.08); border: 1px solid rgba(16, 185, 129, 0.3);">
                    <div style="font-size: 12px; color: #34d399; font-weight: 700; margin-bottom: 6px;">
                        <i class="fa-solid fa-check-double"></i> <?= !empty($lastApprovedInfo['already']) ? 'Thông tin Key đã duyệt trước đó:' : 'Key vừa được duyệt:' ?>
                    </div>
                    <div style="display: flex; align-items: center; justify-content: space-between; gap: 8px; flex-wrap: wrap;">
                        <span class="code-box"><?= htmlspecialchars((string)$lastApprovedInfo['key']) ?></span>
                        <span style="font-size: 12.5px; color: var(--text-main);">
                            Loại: <strong style="color: var(--cyan);"><?= htmlspecialchars((string)$lastApprovedInfo['duration']) ?></strong>
                            <?php if (!empty($lastApprovedInfo['approved_at'])): ?> · <?= htmlspecialchars((string)$lastApprovedInfo['approved_at']) ?><?php endif; ?>
                        </span>
                    </div>
                </div>
            <?php endif; ?>
        </section>

        <?php if (!empty($myApprovedKeys)): ?>
            <section class="history-card">
                <div style="display: flex; align-items: center; justify-content: space-between; margin-bottom: 10px;">
                    <strong style="font-size: 14px;"><i class="fa-solid fa-clock-rotate-left" style="color: #c084fc;"></i> Các Key bạn đã duyệt (<?= count($myApprovedKeys) ?>)</strong>
                </div>
                <?php foreach (array_slice($myApprovedKeys, 0, 20) as $row): ?>
                    <div class="history-item">
                        <span class="code-box"><?= htmlspecialchars($row['key']) ?></span>
                        <div style="font-size: 12px; color: var(--text-muted);">
                            <strong style="color: var(--cyan);"><?= htmlspecialchars($row['duration']) ?></strong>
                            <?php if ($row['approved_at'] !== ''): ?> · <?= htmlspecialchars($row['approved_at']) ?><?php endif; ?>
                        </div>
                    </div>
                <?php endforeach; ?>
            </section>
        <?php endif; ?>
    </main>

    <script>
        async function pasteSellerKey() {
            var input = document.getElementById('sellerKeyInput');
            if (!input || !navigator.clipboard || !navigator.clipboard.readText) return;
            try {
                var txt = await navigator.clipboard.readText();
                if (txt) {
                    input.value = txt.trim().toUpperCase();
                    input.focus();
                }
            } catch (e) {}
        }
    </script>
<?php endif; ?>
</body>
</html>
