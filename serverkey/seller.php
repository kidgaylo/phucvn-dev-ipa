<?php
/**
 * PHUCVN IPA DEV - Seller Key Approval Portal
 * Trang web riêng cho Seller: CHỈ có tác dụng duyệt Key chờ duyệt.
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
unset($_SESSION['seller_flash_msg'], $_SESSION['seller_flash_error']);

function sellerCsrfField(): string {
    return '<input type="hidden" name="csrf_token" value="' . htmlspecialchars(getCsrfToken(), ENT_QUOTES, 'UTF-8') . '">';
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

// CHỈ CHO PHÉP DUYỆT KEY (không có bất kỳ action nào khác: không tạo, không xóa, không khóa, không chỉnh giờ)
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
        if ($keyCode === '') {
            $_SESSION['seller_flash_error'] = 'Thiếu mã Key cần duyệt!';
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
                    return ['ok' => false, 'msg' => "Key {$keyCode} đang bị Admin khóa/thu hồi nên không thể duyệt!"];
                }
                if (isKeyDownloadApproved($k)) {
                    return ['ok' => true, 'already' => true, 'msg' => "Key {$keyCode} đã được duyệt trước đó."];
                }
                $k['download_approved'] = true;
                $k['download_approved_at'] = date('Y-m-d H:i:s');
                $k['download_approved_by'] = 'seller:' . $actor;
                unset($k['pending_attempt']);
                $dirty = true;
                return ['ok' => true, 'already' => false, 'msg' => "Đã duyệt thành công Key {$keyCode}!"];
            }
            unset($k);
            return ['ok' => false, 'msg' => "Không tìm thấy mã Key: {$keyCode}"];
        });

        if (!empty($res['ok'])) {
            if (empty($res['already'])) {
                addLog('SELLER_APPROVE_KEY', 'seller:' . $actor, "Seller {$actor} đã duyệt Key {$keyCode}");
            }
            $_SESSION['seller_flash_msg'] = (string)$res['msg'];
        } else {
            $_SESSION['seller_flash_error'] = (string)$res['msg'];
        }
        header('Location: seller.php');
        exit;
    }

    $_SESSION['seller_flash_error'] = 'Trang Seller chỉ hỗ trợ duy nhất thao tác Duyệt Key.';
    header('Location: seller.php');
    exit;
}

$allKeys = [];
$pendingCount = 0;
$enteredPendingCount = 0;
$approvedCount = 0;
$nowTs = time();

if ($isLoggedIn) {
    $allKeys = getKeys();
    foreach ($allKeys as $k) {
        $isApproved = isKeyDownloadApproved($k);
        $devCount = isset($k['devices']) && is_array($k['devices']) ? count($k['devices']) : 0;
        $hasPendingAttempt = !$isApproved && is_array($k['pending_attempt'] ?? null) && !empty($k['pending_attempt']['hwid']);
        if (!$isApproved) {
            $pendingCount++;
            if ($hasPendingAttempt || $devCount > 0) {
                $enteredPendingCount++;
            }
        } else {
            $approvedCount++;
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
            background: radial-gradient(circle at top right, rgba(168, 85, 247, 0.12), transparent 36%), var(--bg-body);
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
        .login-box {
            width: 100%;
            max-width: 400px;
            background: var(--bg-surface);
            border: 1px solid rgba(168, 85, 247, 0.35);
            border-radius: 18px;
            padding: 28px 24px;
            box-shadow: 0 20px 60px rgba(0, 0, 0, 0.55);
        }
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
            max-width: 1120px;
            margin: 0 auto;
            padding: 20px 16px 40px;
        }
        .stats {
            display: grid;
            grid-template-columns: repeat(auto-fit, minmax(180px, 1fr));
            gap: 12px;
            margin-bottom: 18px;
        }
        .stat {
            background: var(--bg-surface);
            border: 1px solid var(--border);
            border-radius: 14px;
            padding: 14px 16px;
            cursor: pointer;
            transition: border-color .18s, transform .15s;
        }
        .stat:hover { border-color: rgba(168, 85, 247, 0.45); transform: translateY(-1px); }
        .stat-label { font-size: 12px; color: var(--text-muted); font-weight: 600; }
        .stat-val { font-size: 24px; font-weight: 800; margin-top: 4px; }
        .card {
            background: var(--bg-surface);
            border: 1px solid var(--border);
            border-radius: 16px;
            padding: 16px;
        }
        .controls {
            display: flex;
            gap: 10px;
            flex-wrap: wrap;
            margin-bottom: 14px;
            align-items: center;
            justify-content: space-between;
        }
        .form-label { display: block; font-size: 12.5px; font-weight: 600; color: var(--text-muted); margin-bottom: 6px; }
        .form-input, .form-select {
            width: 100%;
            background: var(--bg-input);
            border: 1px solid rgba(255, 255, 255, 0.12);
            border-radius: 10px;
            padding: 10px 12px;
            color: #fff;
            font-size: 13.5px;
            outline: none;
        }
        .form-input:focus, .form-select:focus { border-color: var(--primary); }
        .btn {
            display: inline-flex;
            align-items: center;
            gap: 6px;
            border: none;
            border-radius: 10px;
            padding: 9px 14px;
            font-size: 13px;
            font-weight: 700;
            cursor: pointer;
            text-decoration: none;
            transition: opacity .15s, transform .12s;
        }
        .btn:hover { opacity: .92; }
        .btn-primary { background: linear-gradient(135deg, #9333ea, #06b6d4); color: #fff; }
        .btn-approve { background: linear-gradient(135deg, #10b981, #059669); color: #fff; box-shadow: 0 4px 14px rgba(16, 185, 129, 0.3); }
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
        .table-wrap { overflow-x: auto; }
        table { width: 100%; border-collapse: collapse; min-width: 720px; }
        th {
            text-align: left;
            font-size: 11px;
            letter-spacing: 0.6px;
            color: var(--text-muted);
            padding: 10px 12px;
            border-bottom: 1px solid var(--border);
        }
        td {
            padding: 12px;
            border-bottom: 1px solid rgba(255, 255, 255, 0.05);
            vertical-align: middle;
            font-size: 13px;
        }
        .code-box {
            font-family: ui-monospace, SFMono-Regular, Menlo, monospace;
            font-size: 12px;
            background: var(--bg-input);
            padding: 5px 9px;
            border-radius: 7px;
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
                <p style="margin: 6px 0 0; font-size: 12px; color: var(--text-muted);">Chỉ dành cho Seller xác nhận duyệt Key khách hàng</p>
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
                <button type="submit" class="btn btn-primary" style="width: 100%; justify-content: center; padding: 11px;">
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
            <span class="badge" style="background: rgba(168,85,247,0.2); color: #d8b4fe; border: 1px solid rgba(168,85,247,0.4);">SELLER · CHỈ DUYỆT KEY</span>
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
            <div class="alert alert-success"><i class="fa-solid fa-check"></i> <?= htmlspecialchars($msg) ?></div>
        <?php endif; ?>
        <?php if ($error !== ''): ?>
            <div class="alert alert-error"><i class="fa-solid fa-triangle-exclamation"></i> <?= htmlspecialchars($error) ?></div>
        <?php endif; ?>

        <section class="stats">
            <div class="stat" onclick="quickSellerFilter('entered_pending')">
                <div class="stat-label">🔔 Khách vừa nhập · Chờ duyệt</div>
                <div class="stat-val" style="color: #fb923c;"><?= (int)$enteredPendingCount ?></div>
            </div>
            <div class="stat" onclick="quickSellerFilter('pending')">
                <div class="stat-label">⏳ Tổng Key chưa duyệt</div>
                <div class="stat-val" style="color: #fbbf24;"><?= (int)$pendingCount ?></div>
            </div>
            <div class="stat" onclick="quickSellerFilter('approved')">
                <div class="stat-label">✅ Key đã duyệt</div>
                <div class="stat-val" style="color: #34d399;"><?= (int)$approvedCount ?></div>
            </div>
        </section>

        <section class="card">
            <div class="controls">
                <div style="flex: 1; min-width: 240px; max-width: 440px;">
                    <input type="text" id="sellerSearch" class="form-input" placeholder="Tìm theo mã Key, HWID hoặc tên máy khách..." oninput="filterSellerKeys()">
                </div>
                <div style="display: flex; gap: 8px; align-items: center; flex-wrap: wrap;">
                    <select id="sellerStatusFilter" class="form-select" style="width: auto;" onchange="filterSellerKeys()">
                        <option value="pending_all">⏳ Tất cả Key chờ duyệt</option>
                        <option value="entered_pending">🔔 Khách đã nhập · Chờ duyệt</option>
                        <option value="approved">✅ Đã duyệt</option>
                        <option value="all">⚡ Toàn bộ Key</option>
                    </select>
                    <button type="button" class="btn btn-ghost" onclick="location.reload()">
                        <i class="fa-solid fa-rotate"></i> Tải lại
                    </button>
                </div>
            </div>

            <div class="table-wrap">
                <table>
                    <thead>
                        <tr>
                            <th>MÃ KEY</th>
                            <th>LOẠI THỜI HẠN</th>
                            <th>MÁY KHÁCH / TRẠNG THÁI</th>
                            <th>NGÀY TẠO</th>
                            <th style="text-align: right;">DUYỆT KEY</th>
                        </tr>
                    </thead>
                    <tbody id="sellerKeysBody">
                        <?php if (empty($allKeys)): ?>
                            <tr><td colspan="5" style="text-align: center; color: var(--text-muted); padding: 30px;">Chưa có Key nào trong hệ thống.</td></tr>
                        <?php else: foreach (array_reverse($allKeys) as $k):
                            $isApproved = isKeyDownloadApproved($k);
                            $pendingAttempt = is_array($k['pending_attempt'] ?? null) ? $k['pending_attempt'] : null;
                            $devCount = isset($k['devices']) && is_array($k['devices']) ? count($k['devices']) : 0;
                            $hasPending = !$isApproved && $pendingAttempt && !empty($pendingAttempt['hwid']);
                            $isEnteredPending = !$isApproved && ($hasPending || $devCount > 0);
                            $expInfo = formatKeyExpiryInfo($k, $nowTs);
                            $keyStatus = strtolower((string)($k['status'] ?? 'active'));
                            $isRevoked = in_array($keyStatus, ['banned', 'disabled', 'revoked'], true);
                            $searchParts = [(string)($k['key'] ?? '')];
                            if ($pendingAttempt) {
                                $searchParts[] = (string)($pendingAttempt['hwid'] ?? '');
                                $searchParts[] = (string)($pendingAttempt['model'] ?? '');
                            }
                            if (!empty($k['devices']) && is_array($k['devices'])) {
                                foreach ($k['devices'] as $d) {
                                    $searchParts[] = (string)($d['hwid'] ?? '');
                                    $searchParts[] = (string)($d['model'] ?? '');
                                }
                            }
                        ?>
                            <tr class="seller-row"
                                data-approved="<?= $isApproved ? '1' : '0' ?>"
                                data-entered="<?= $isEnteredPending ? '1' : '0' ?>"
                                data-search="<?= strtolower(htmlspecialchars(implode(' ', $searchParts))) ?>">
                                <td>
                                    <div style="display: inline-flex; align-items: center; gap: 6px;">
                                        <span class="code-box"><?= htmlspecialchars((string)$k['key']) ?></span>
                                        <button type="button" class="btn btn-ghost" style="padding: 4px 7px; font-size: 11px;" onclick="navigator.clipboard.writeText('<?= addslashes((string)$k['key']) ?>')">
                                            <i class="fa-regular fa-copy"></i>
                                        </button>
                                    </div>
                                </td>
                                <td>
                                    <strong style="color: var(--cyan);"><?= htmlspecialchars(formatDurationLabel($k['duration'] ?? '30d')) ?></strong>
                                    <div style="font-size: 11px; color: var(--text-muted); margin-top: 2px;"><?= htmlspecialchars($expInfo['label']) ?></div>
                                </td>
                                <td>
                                    <?php if ($isApproved): ?>
                                        <span class="badge" style="background: rgba(16,185,129,0.16); color: #34d399; border: 1px solid rgba(16,185,129,0.35);">
                                            <i class="fa-solid fa-check"></i> Đã duyệt
                                        </span>
                                        <?php if (!empty($k['download_approved_by'])): ?>
                                            <div style="font-size: 11px; color: var(--text-muted); margin-top: 4px;">
                                                Bởi: <?= htmlspecialchars((string)$k['download_approved_by']) ?>
                                                <?php if (!empty($k['download_approved_at'])): ?> · <?= htmlspecialchars((string)$k['download_approved_at']) ?><?php endif; ?>
                                            </div>
                                        <?php endif; ?>
                                    <?php elseif ($hasPending): ?>
                                        <span class="badge" style="background: rgba(249,115,22,0.2); color: #fb923c; border: 1px solid rgba(249,115,22,0.45);">
                                            <i class="fa-solid fa-bell"></i> Khách đã nhập · Chờ duyệt
                                        </span>
                                        <div style="font-size: 11.5px; color: #fde68a; margin-top: 4px;">
                                            <?= htmlspecialchars(formatDeviceModel((string)($pendingAttempt['model'] ?? ''))) ?>
                                            <?php if (!empty($pendingAttempt['ios'])): ?> · iOS <?= htmlspecialchars((string)$pendingAttempt['ios']) ?><?php endif; ?>
                                        </div>
                                        <div style="font-family: monospace; font-size: 10.5px; color: var(--text-muted);">
                                            <?= htmlspecialchars(substr((string)$pendingAttempt['hwid'], 0, 22)) ?>...
                                        </div>
                                    <?php else: ?>
                                        <span class="badge" style="background: rgba(245,158,11,0.16); color: #fbbf24; border: 1px solid rgba(245,158,11,0.38);">
                                            <i class="fa-solid fa-hourglass-half"></i> Chờ duyệt
                                        </span>
                                    <?php endif; ?>
                                </td>
                                <td style="font-size: 12px; color: var(--text-muted); white-space: nowrap;">
                                    <?= htmlspecialchars((string)($k['created_at'] ?? 'N/A')) ?>
                                </td>
                                <td style="text-align: right; white-space: nowrap;">
                                    <?php if ($isRevoked): ?>
                                        <span class="badge" style="background: rgba(239,68,68,0.16); color: #f87171;">Đã bị Admin khóa</span>
                                    <?php elseif ($isApproved): ?>
                                        <span style="color: #34d399; font-size: 12.5px; font-weight: 700;">
                                            <i class="fa-solid fa-circle-check"></i> Đã kích hoạt
                                        </span>
                                    <?php else: ?>
                                        <form method="POST" style="margin: 0; display: inline;">
                                            <?= sellerCsrfField() ?>
                                            <input type="hidden" name="action" value="approve_key_download">
                                            <input type="hidden" name="key" value="<?= htmlspecialchars((string)$k['key']) ?>">
                                            <button type="submit" class="btn btn-approve">
                                                <i class="fa-solid fa-circle-check"></i> Duyệt Key
                                            </button>
                                        </form>
                                    <?php endif; ?>
                                </td>
                            </tr>
                        <?php endforeach; endif; ?>
                        <tr id="sellerNoMatch" style="display: none;">
                            <td colspan="5" style="text-align: center; color: var(--text-muted); padding: 28px;">
                                Không có Key nào phù hợp bộ lọc.
                            </td>
                        </tr>
                    </tbody>
                </table>
            </div>
        </section>
    </main>

    <script>
        function filterSellerKeys() {
            var q = (document.getElementById('sellerSearch')?.value || '').trim().toLowerCase();
            var mode = document.getElementById('sellerStatusFilter')?.value || 'pending_all';
            var rows = document.querySelectorAll('#sellerKeysBody tr.seller-row');
            var shown = 0;

            rows.forEach(function(row) {
                var approved = row.getAttribute('data-approved') === '1';
                var entered = row.getAttribute('data-entered') === '1';
                var text = row.getAttribute('data-search') || '';

                var okQ = !q || text.includes(q);
                var okMode = (mode === 'all')
                    || (mode === 'pending_all' && !approved)
                    || (mode === 'entered_pending' && !approved && entered)
                    || (mode === 'approved' && approved);

                if (okQ && okMode) {
                    row.style.display = '';
                    shown++;
                } else {
                    row.style.display = 'none';
                }
            });

            var emptyRow = document.getElementById('sellerNoMatch');
            if (emptyRow) {
                emptyRow.style.display = (shown === 0 && rows.length > 0) ? '' : 'none';
            }
        }

        function quickSellerFilter(kind) {
            var sel = document.getElementById('sellerStatusFilter');
            if (!sel) return;
            sel.value = (kind === 'pending') ? 'pending_all' : kind;
            filterSellerKeys();
        }

        filterSellerKeys();
    </script>
<?php endif; ?>
</body>
</html>
