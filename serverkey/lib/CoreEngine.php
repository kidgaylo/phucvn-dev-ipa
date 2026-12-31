<?php
/**
 * PHUCVN IPA DEV - V3 Cryptographic Auth Engine (PHP ext-sodium fallback matching serverkey_core Rust)
 */

final class CoreEngine {
    public const BUNDLED_PRESETS = [
        // FFVN
        'AIM BODY FFVN (1).3105',
        'Aim_Head_Antena_PhucVN_FFVN (2).3105',
        'Aim_Head_PhucVN_FFVN (1).3105',
        'Aim_Neck_PhucVN_FFVN.3105',
        'Can_Check_R8_PhucVN_FFVN.3105',
        'Can_Check_R8_Antena_PhucVN_FFVN.3105',
        'AimDrag_85_Antena_PhucVN_FFVN.3105',
        'AimDrag_85_PhucVN_FFVN.3105',
        'AimNeck_Antena_PhucVN_FFVN.3105',
        'Antena_PhucVN_FFVN.3105',
        'BauTroi_Bang_ESP_PhucVN_FFVN.3105',
        'DinhVi_Chams_PhucVN_FFVN (4).3105',
        'DinhVi_QuanAo_PhucVN_FFVN.3105',
        'DinhVi_Sung_PhucVN_FFVN.3105',
        'MODSKIN FFVN PHUCVN (1).3105',
        'MODSKIN FFVN PHUCVN (2).3105',
        'MODSKIN FFVN PHUCVN (3).3105',
        'MODSKIN FFVN PHUCVN (4).3105',
        'MODSKIN FFVN PHUCVN (5).3105',
        'ModSkin_Alok_FFVN_PhucVN (8).3105',
        'ModSkin_Alok_FFVN_PhucVN (9).3105',
        'ModSkin_Alok_FFVN_PhucVN (10).3105',
        'ModSkin_Alok_FFVN_PhucVN (11).3105',
        'ModSkin_Alok_FFVN_PhucVN (12).3105',
        'ModSkin_Alok_FFVN_PhucVN (13).3105',
        'ModSkin_Alok_FFVN_PhucVN (14).3105',
        'ModSkin_Alok_FFVN_PhucVN (15).3105',
        'ModSkin_Alok_FFVN_PhucVN (16).3105',
        'ModSkin_Alok_FFVN_PhucVN (17).3105',
        'ModSkin_Alok_FFVN_PhucVN (18).3105',
        'ModSkin_Alok_FFVN_PhucVN (19).3105',
        // FFTH (không có AIM BODY)
        'Aim_Head_Antena_PhucVN_FF_Thuong.3105',
        'Aim_Head_PhucVN_FF_Thuong.3105',
        'Aim_Neck_PhucVN_FF_Thuong.3105',
        'Can_Check_R8_PhucVN_FF_Thuong.3105',
        'Can_Check_R8_Antena_PhucVN_FF_Thuong.3105',
        'AimDrag_85_Antena_PhucVN_FF_Thuong.3105',
        'AimDrag_85_PhucVN_FF_Thuong.3105',
        'AimNeck_Antena_PhucVN_FF_Thuong.3105',
        'Antena_PhucVN_FF_Thuong.3105',
        'DinhVi_Chams_PhucVN_FF_Thuong.3105',
        'DinhVi_QuanAo_PhucVN_FF_Thuong.3105',
        'DinhVi_Sung_PhucVN_FF_Thuong.3105',
        'MODSKIN FFTH PHUCVN (1).3105',
        'MODSKIN FFTH PHUCVN (2).3105',
        'MODSKIN FFTH PHUCVN (3).3105',
        'MODSKIN FFTH PHUCVN (4).3105',
        'MODSKIN FFTH PHUCVN (5).3105',
        'ModSkin_Alok_FFTH_PhucVN (8).3105',
        'ModSkin_Alok_FFTH_PhucVN (9).3105',
        'ModSkin_Alok_FFTH_PhucVN (10).3105',
        'ModSkin_Alok_FFTH_PhucVN (11).3105',
        'ModSkin_Alok_FFTH_PhucVN (12).3105',
        'ModSkin_Alok_FFTH_PhucVN (13).3105',
        'ModSkin_Alok_FFTH_PhucVN (14).3105',
        'ModSkin_Alok_FFTH_PhucVN (15).3105',
        'ModSkin_Alok_FFTH_PhucVN (16).3105',
        'ModSkin_Alok_FFTH_PhucVN (17).3105',
        'ModSkin_Alok_FFTH_PhucVN (18).3105',
        'ModSkin_Alok_FFTH_PhucVN (19).3105',
        // FFMAX (không có AIM BODY)
        'Aim_Head_Antena_PhucVN_FF_MAX.3105',
        'Aim_Head_PhucVN_FF_MAX.3105',
        'Aim_Neck_PhucVN_FF_MAX.3105',
        'Can_Check_R8_PhucVN_FF_MAX.3105',
        'Can_Check_R8_Antena_PhucVN_FF_MAX.3105',
        'AimDrag_85_Antena_PhucVN_FF_MAX.3105',
        'AimDrag_85_PhucVN_FF_MAX.3105',
        'AimNeck_Antena_PhucVN_FF_MAX.3105',
        'Antena_PhucVN_FF_MAX.3105',
        'DinhVi_Chams_PhucVN_FF_MAX.3105',
        'DinhVi_QuanAo_PhucVN_FF_MAX.3105',
        'DinhVi_Sung_PhucVN_FF_MAX.3105',
        'ModSkin_Alok_FF_MAX_PhucVN.3105',
        'ModSkin_Alok_FF_MAX_PhucVN (1).3105',
        'ModSkin_Alok_FF_MAX_PhucVN (2).3105',
        'ModSkin_Alok_FF_MAX_PhucVN (3).3105',
        'ModSkin_Alok_FF_MAX_PhucVN (4).3105',
        'ModSkin_Alok_FF_MAX_PhucVN (5).3105',
        'ModSkin_Alok_FF_MAX_PhucVN (6).3105',
        'ModSkin_Alok_FF_MAX_PhucVN (7).3105',
        'ModSkin_Alok_FF_MAX_PhucVN (8).3105',
        'ModSkin_Alok_FF_MAX_PhucVN (9).3105',
        'ModSkin_Alok_FF_MAX_PhucVN (10).3105',
        'ModSkin_Alok_FF_MAX_PhucVN (11).3105',
        'ModSkin_Alok_FF_MAX_PhucVN (12).3105',
        'ModSkin_Alok_FF_MAX_PhucVN (13).3105',
    ];

    public const PRESET_LABELS = [
        // FFVN
        'AIM BODY FFVN (1).3105' => 'FFVN • AIM BODY',
        'Aim_Head_Antena_PhucVN_FFVN (2).3105' => 'FFVN • AIM HEAD ANTENA',
        'Aim_Head_PhucVN_FFVN (1).3105' => 'FFVN • AIM HEAD',
        'Aim_Neck_PhucVN_FFVN.3105' => 'FFVN • AIM NECK',
        'Can_Check_R8_PhucVN_FFVN.3105' => 'FFVN • CÂN CHECK R8',
        'Can_Check_R8_Antena_PhucVN_FFVN.3105' => 'FFVN • CÂN CHECK R8 ANTENA',
        'AimDrag_85_Antena_PhucVN_FFVN.3105' => 'FFVN • AIM DRAG ANTENA',
        'AimDrag_85_PhucVN_FFVN.3105' => 'FFVN • DRAG 85%',
        'AimNeck_Antena_PhucVN_FFVN.3105' => 'FFVN • AIM NECK ANTENA',
        'Antena_PhucVN_FFVN.3105' => 'FFVN • ANTENA',
        'BauTroi_Bang_ESP_PhucVN_FFVN.3105' => 'FFVN • BẦU TRỜI & BẢNG',
        'DinhVi_Chams_PhucVN_FFVN (4).3105' => 'FFVN • CHAMS',
        'DinhVi_QuanAo_PhucVN_FFVN.3105' => 'FFVN • ĐỊNH VỊ QUẦN ÁO',
        'DinhVi_Sung_PhucVN_FFVN.3105' => 'FFVN • DINHVI SUNG KEO',
        'MODSKIN FFVN PHUCVN (1).3105' => 'FFVN • MODSKIN 1',
        'MODSKIN FFVN PHUCVN (2).3105' => 'FFVN • MODSKIN 2',
        'MODSKIN FFVN PHUCVN (3).3105' => 'FFVN • MODSKIN 3',
        'MODSKIN FFVN PHUCVN (4).3105' => 'FFVN • MODSKIN 4',
        'MODSKIN FFVN PHUCVN (5).3105' => 'FFVN • MODSKIN 5',
        'ModSkin_Alok_FFVN_PhucVN (8).3105' => 'FFVN • MODSKIN 6',
        'ModSkin_Alok_FFVN_PhucVN (9).3105' => 'FFVN • MODSKIN 7',
        'ModSkin_Alok_FFVN_PhucVN (10).3105' => 'FFVN • MODSKIN 8',
        'ModSkin_Alok_FFVN_PhucVN (11).3105' => 'FFVN • MODSKIN 9',
        'ModSkin_Alok_FFVN_PhucVN (12).3105' => 'FFVN • MODSKIN 10',
        'ModSkin_Alok_FFVN_PhucVN (13).3105' => 'FFVN • MODSKIN 11',
        'ModSkin_Alok_FFVN_PhucVN (14).3105' => 'FFVN • MODSKIN 12',
        'ModSkin_Alok_FFVN_PhucVN (15).3105' => 'FFVN • MODSKIN 13',
        'ModSkin_Alok_FFVN_PhucVN (16).3105' => 'FFVN • MODSKIN 14',
        'ModSkin_Alok_FFVN_PhucVN (17).3105' => 'FFVN • MODSKIN 15',
        'ModSkin_Alok_FFVN_PhucVN (18).3105' => 'FFVN • MODSKIN 16',
        'ModSkin_Alok_FFVN_PhucVN (19).3105' => 'FFVN • MODSKIN 17',
        // FFTH
        'Aim_Head_Antena_PhucVN_FF_Thuong.3105' => 'FFTH • AIM HEAD ANTENA',
        'Aim_Head_PhucVN_FF_Thuong.3105' => 'FFTH • AIM HEAD',
        'Aim_Neck_PhucVN_FF_Thuong.3105' => 'FFTH • AIM NECK',
        'Can_Check_R8_PhucVN_FF_Thuong.3105' => 'FFTH • CÂN CHECK R8',
        'Can_Check_R8_Antena_PhucVN_FF_Thuong.3105' => 'FFTH • CÂN CHECK R8 ANTENA',
        'AimDrag_85_Antena_PhucVN_FF_Thuong.3105' => 'FFTH • AIM DRAG ANTENA',
        'AimDrag_85_PhucVN_FF_Thuong.3105' => 'FFTH • DRAG 85%',
        'AimNeck_Antena_PhucVN_FF_Thuong.3105' => 'FFTH • AIM NECK ANTENA',
        'Antena_PhucVN_FF_Thuong.3105' => 'FFTH • ANTENA',
        'DinhVi_Chams_PhucVN_FF_Thuong.3105' => 'FFTH • CHAMS',
        'DinhVi_QuanAo_PhucVN_FF_Thuong.3105' => 'FFTH • ĐỊNH VỊ QUẦN ÁO',
        'DinhVi_Sung_PhucVN_FF_Thuong.3105' => 'FFTH • DINHVI SUNG KEO',
        'MODSKIN FFTH PHUCVN (1).3105' => 'FFTH • MODSKIN 1',
        'MODSKIN FFTH PHUCVN (2).3105' => 'FFTH • MODSKIN 2',
        'MODSKIN FFTH PHUCVN (3).3105' => 'FFTH • MODSKIN 3',
        'MODSKIN FFTH PHUCVN (4).3105' => 'FFTH • MODSKIN 4',
        'MODSKIN FFTH PHUCVN (5).3105' => 'FFTH • MODSKIN 5',
        'ModSkin_Alok_FFTH_PhucVN (8).3105' => 'FFTH • MODSKIN ALOK (8)',
        'ModSkin_Alok_FFTH_PhucVN (9).3105' => 'FFTH • MODSKIN ALOK (9)',
        'ModSkin_Alok_FFTH_PhucVN (10).3105' => 'FFTH • MODSKIN ALOK (10)',
        'ModSkin_Alok_FFTH_PhucVN (11).3105' => 'FFTH • MODSKIN ALOK (11)',
        'ModSkin_Alok_FFTH_PhucVN (12).3105' => 'FFTH • MODSKIN ALOK (12)',
        'ModSkin_Alok_FFTH_PhucVN (13).3105' => 'FFTH • MODSKIN ALOK (13)',
        'ModSkin_Alok_FFTH_PhucVN (14).3105' => 'FFTH • MODSKIN ALOK (14)',
        'ModSkin_Alok_FFTH_PhucVN (15).3105' => 'FFTH • MODSKIN ALOK (15)',
        'ModSkin_Alok_FFTH_PhucVN (16).3105' => 'FFTH • MODSKIN ALOK (16)',
        'ModSkin_Alok_FFTH_PhucVN (17).3105' => 'FFTH • MODSKIN ALOK (17)',
        'ModSkin_Alok_FFTH_PhucVN (18).3105' => 'FFTH • MODSKIN ALOK (18)',
        'ModSkin_Alok_FFTH_PhucVN (19).3105' => 'FFTH • MODSKIN ALOK (19)',
        // FFMAX
        'Aim_Head_Antena_PhucVN_FF_MAX.3105' => 'FFMAX • AIM HEAD ANTENA',
        'Aim_Head_PhucVN_FF_MAX.3105' => 'FFMAX • AIM HEAD',
        'Aim_Neck_PhucVN_FF_MAX.3105' => 'FFMAX • AIM NECK',
        'Can_Check_R8_PhucVN_FF_MAX.3105' => 'FFMAX • CÂN CHECK R8',
        'Can_Check_R8_Antena_PhucVN_FF_MAX.3105' => 'FFMAX • CÂN CHECK R8 ANTENA',
        'AimDrag_85_Antena_PhucVN_FF_MAX.3105' => 'FFMAX • AIM DRAG ANTENA',
        'AimDrag_85_PhucVN_FF_MAX.3105' => 'FFMAX • DRAG 85%',
        'AimNeck_Antena_PhucVN_FF_MAX.3105' => 'FFMAX • AIM NECK ANTENA',
        'Antena_PhucVN_FF_MAX.3105' => 'FFMAX • ANTENA',
        'DinhVi_Chams_PhucVN_FF_MAX.3105' => 'FFMAX • CHAMS',
        'DinhVi_QuanAo_PhucVN_FF_MAX.3105' => 'FFMAX • ĐỊNH VỊ QUẦN ÁO',
        'DinhVi_Sung_PhucVN_FF_MAX.3105' => 'FFMAX • DINHVI SUNG KEO',
        'ModSkin_Alok_FF_MAX_PhucVN.3105' => 'FFMAX • MODSKIN ALOK',
        'ModSkin_Alok_FF_MAX_PhucVN (1).3105' => 'FFMAX • MODSKIN ALOK (1)',
        'ModSkin_Alok_FF_MAX_PhucVN (2).3105' => 'FFMAX • MODSKIN ALOK (2)',
        'ModSkin_Alok_FF_MAX_PhucVN (3).3105' => 'FFMAX • MODSKIN ALOK (3)',
        'ModSkin_Alok_FF_MAX_PhucVN (4).3105' => 'FFMAX • MODSKIN ALOK (4)',
        'ModSkin_Alok_FF_MAX_PhucVN (5).3105' => 'FFMAX • MODSKIN ALOK (5)',
        'ModSkin_Alok_FF_MAX_PhucVN (6).3105' => 'FFMAX • MODSKIN ALOK (6)',
        'ModSkin_Alok_FF_MAX_PhucVN (7).3105' => 'FFMAX • MODSKIN ALOK (7)',
        'ModSkin_Alok_FF_MAX_PhucVN (8).3105' => 'FFMAX • MODSKIN ALOK (8)',
        'ModSkin_Alok_FF_MAX_PhucVN (9).3105' => 'FFMAX • MODSKIN ALOK (9)',
        'ModSkin_Alok_FF_MAX_PhucVN (10).3105' => 'FFMAX • MODSKIN ALOK (10)',
        'ModSkin_Alok_FF_MAX_PhucVN (11).3105' => 'FFMAX • MODSKIN ALOK (11)',
        'ModSkin_Alok_FF_MAX_PhucVN (12).3105' => 'FFMAX • MODSKIN ALOK (12)',
        'ModSkin_Alok_FF_MAX_PhucVN (13).3105' => 'FFMAX • MODSKIN ALOK (13)',
    ];

    public static function inferPresetCategories(string $fname): array {
        $lower = strtolower($fname);
        if (preg_match('/(?:(?<![a-z])(?:ff[_\s\-]*th(?:uong|ường)?|free[_\s\-]*fire[_\s\-]*th(?:uong|ường)?|com\.dts\.freefireth)(?![a-z])|(?<=[a-z0-9])FFTH(?![A-Za-z]))/iu', $fname)) {
            $game = 'ffth';
        } elseif (preg_match('/(?:(?<![a-z])(?:ff[_\s\-]*max|free[_\s\-]*fire[_\s\-]*max|com\.dts\.freefiremax)(?![a-z])|(?<=[a-z0-9])FFMAX(?![A-Za-z]))/iu', $fname)) {
            $game = 'ffmax';
        } else {
            $game = 'ffvn';
        }

        if (str_contains($lower, 'modskin')) {
            $feat = 'modskin';
        } elseif (
            str_contains($lower, 'dinhvi')
            || str_contains($lower, 'chams')
            || str_contains($lower, 'antena')
            || str_contains($lower, 'esp')
            || str_contains($lower, 'bautroi')
        ) {
            // Note: combo Aim_*_Antena / Can_Check_R8_Antena are classified under AIM in BundledPatchCatalog.
            if (str_contains($lower, 'aim') || str_contains($lower, 'can_check')) {
                $feat = 'aim';
            } else {
                $feat = 'esp';
            }
        } else {
            $feat = 'aim';
        }

        return ['game_category' => $game, 'feature_category' => $feat];
    }

    private static function downloadHmacKey(): string {
        $rawHex = trim(envValue('BUNDLE_PATCH_MASTER_KEY_HEX', ''));
        if (strlen($rawHex) === 64 && ctype_xdigit($rawHex)) {
            $bin = @hex2bin($rawHex);
            if (is_string($bin) && $bin !== '') {
                return hash('sha256', '3105-PRESET-DL|' . $bin, true);
            }
        }
        $pep = envValue('PRE_SHARED_PEPPER', '');
        if ($pep !== '') {
            return hash('sha256', '3105-PRESET-DL-PEPPER|' . $pep, true);
        }
        $fallback = envValue('ADMIN_PASS_HASH', 'phucvn-default-dl');
        return hash('sha256', '3105-PRESET-DL-FB|' . $fallback, true);
    }

    public static function signPresetDownloadPath(string $idHex, string $sha256, int $exp, string $keyHash = ''): string {
        $kh = strtolower(trim($keyHash));
        $jti = bin2hex(random_bytes(8));
        $payload = $kh !== ''
            ? "PDL|{$idHex}|{$sha256}|{$exp}|{$kh}|{$jti}"
            : "PDL|{$idHex}|{$sha256}|{$exp}|{$jti}";
        $sig = hash_hmac('sha256', $payload, self::downloadHmacKey());
        $url = '/preset_dl.php?id=' . rawurlencode($idHex) . '&exp=' . $exp . '&jti=' . rawurlencode($jti);
        if ($kh !== '') {
            $url .= '&kh=' . rawurlencode($kh);
        }
        return $url . '&sig=' . $sig;
    }

    public static function verifyPresetDownloadSig(string $idHex, string $sha256, int $exp, string $sig, string $keyHash = '', string $jti = ''): bool {
        $kh = strtolower(trim($keyHash));
        $cleanJti = strtolower(trim($jti));
        if ($exp < time()
            || !preg_match('/^[0-9a-f]{32}$/i', $idHex)
            || !preg_match('/^[0-9a-f]{64}$/i', $sha256)
            || !preg_match('/^[0-9a-f]{64}$/i', $sig)
            || !preg_match('/^[0-9a-f]{16}$/', $cleanJti)) {
            return false;
        }
        if ($kh !== '' && !preg_match('/^[0-9a-f]{16}$/', $kh)) {
            return false;
        }
        $payload = $kh !== ''
            ? 'PDL|' . strtolower($idHex) . '|' . strtolower($sha256) . '|' . $exp . '|' . $kh . '|' . $cleanJti
            : 'PDL|' . strtolower($idHex) . '|' . strtolower($sha256) . '|' . $exp . '|' . $cleanJti;
        $expected = hash_hmac('sha256', $payload, self::downloadHmacKey());
        return hash_equals($expected, strtolower($sig));
    }

    public static function resolvePresetPolicies(array $settings, bool $includeDownloadUrls = false, string $keyHash = ''): array {
        $raw = (isset($settings['preset_policies']) && is_array($settings['preset_policies']))
            ? $settings['preset_policies']
            : [];
        $globalDownloadBlocked = isFileDownloadGloballyBlocked($settings);
        $out = [];
        foreach (self::BUNDLED_PRESETS as $fname) {
            $bidHex = bin2hex(substr(hash('sha256', 'BUNDLE|' . $fname, true), 0, 16));
            $cfg = (isset($raw[$fname]) && is_array($raw[$fname])) ? $raw[$fname] : [];
            $deleted = !empty($cfg['deleted']);
            if ($deleted) {
                $status = 'deleted';
            } else {
                $rawSt = strtolower(trim((string)($cfg['status'] ?? 'stable')));
                $status = in_array($rawSt, ['maintenance', 'risk'], true) ? $rawSt : 'stable';
            }
            $msg = trim((string)($cfg['message'] ?? ''));
            if ($status === 'maintenance' && $msg === '') {
                $msg = 'File mod này đang được bảo trì để cập nhật. Vui lòng dùng tính năng khác hoặc quay lại sau.';
            } elseif ($status === 'risk' && $msg === '') {
                $msg = 'File mod này đang có cảnh báo rủi ro nhưng vẫn cho phép bật.';
            }
            $inferred = self::inferPresetCategories($fname);
            $gCat = in_array(($cfg['game_category'] ?? ''), ['ffvn', 'ffth', 'ffmax'], true)
                ? (string)$cfg['game_category']
                : $inferred['game_category'];
            $fCat = in_array(($cfg['feature_category'] ?? ''), ['aim', 'esp', 'modskin'], true)
                ? (string)$cfg['feature_category']
                : $inferred['feature_category'];
            $customLabel = trim((string)($cfg['label'] ?? ''));
            $rawLogMode = strtolower(trim((string)($cfg['log_mode'] ?? '')));
            $logMode = in_array($rawLogMode, ['log_thang', 'log_40'], true) ? $rawLogMode : '';
            $out[$bidHex] = [
                'bundle_id' => $bidHex,
                'file_name' => $fname,
                'label' => $customLabel !== '' ? $customLabel : (self::PRESET_LABELS[$fname] ?? $fname),
                'status' => $status,
                'log_mode' => $logMode,
                'message' => $msg,
                'source' => 'bundled',
                'deleted' => $deleted,
                'download_blocked' => ($globalDownloadBlocked || !empty($cfg['download_blocked'])),
                'game_category' => $gCat,
                'feature_category' => $fCat,
            ];
        }

        $customList = (isset($settings['custom_presets']) && is_array($settings['custom_presets']))
            ? $settings['custom_presets']
            : [];
        $expTs = time() + 180;
        foreach ($customList as $cid => $cp) {
            if (!is_array($cp)) {
                continue;
            }
            $cidHex = strtolower(trim((string)($cp['id'] ?? $cid)));
            if (!preg_match('/^[0-9a-f]{32}$/', $cidHex)) {
                continue;
            }
            $fname = trim((string)($cp['file_name'] ?? ''));
            $sha = strtolower(trim((string)($cp['sha256'] ?? '')));
            if ($fname === '' || !preg_match('/^[0-9a-f]{64}$/', $sha)) {
                continue;
            }
            $rawCustomSt = strtolower(trim((string)($cp['status'] ?? 'stable')));
            $st = in_array($rawCustomSt, ['maintenance', 'risk'], true) ? $rawCustomSt : 'stable';
            $msg = trim((string)($cp['message'] ?? ''));
            if ($st === 'maintenance' && $msg === '') {
                $msg = 'File mod này đang được bảo trì để cập nhật. Vui lòng dùng tính năng khác hoặc quay lại sau.';
            } elseif ($st === 'risk' && $msg === '') {
                $msg = 'File mod này đang có cảnh báo rủi ro nhưng vẫn cho phép bật.';
            }
            $gCat = in_array(($cp['game_category'] ?? ''), ['ffvn', 'ffth', 'ffmax'], true)
                ? (string)$cp['game_category']
                : 'ffvn';
            $fCat = in_array(($cp['feature_category'] ?? ''), ['aim', 'esp', 'modskin'], true)
                ? (string)$cp['feature_category']
                : 'aim';
            $label = trim((string)($cp['label'] ?? ''));
            if ($label === '') {
                $label = pathinfo($fname, PATHINFO_FILENAME);
            }
            $entryDlBlocked = ($globalDownloadBlocked || !empty($cp['download_blocked']));
            $rawCustomLogMode = strtolower(trim((string)($cp['log_mode'] ?? '')));
            $customLogMode = in_array($rawCustomLogMode, ['log_thang', 'log_40'], true) ? $rawCustomLogMode : '';
            $entry = [
                'bundle_id' => $cidHex,
                'file_name' => $fname,
                'label' => $label,
                'status' => $st,
                'log_mode' => $customLogMode,
                'message' => $msg,
                'source' => 'remote',
                'deleted' => false,
                'download_blocked' => $entryDlBlocked,
                'game_category' => $gCat,
                'feature_category' => $fCat,
                'target_bundle_id' => !empty($cp['target_bundle_id']) ? trim((string)$cp['target_bundle_id']) : null,
                'sha256' => $sha,
                'size_bytes' => max(0, intval($cp['size_bytes'] ?? 0)),
            ];
            if ($includeDownloadUrls && !$entryDlBlocked) {
                $entry['download_path'] = self::signPresetDownloadPath($cidHex, $sha, $expTs, $keyHash);
            }
            $out[$cidHex] = $entry;
        }
        return $out;
    }

    private const MAX_CLOCK_SKEW = 300;

    private string $x25519Priv;
    private string $ed25519Seed;
    private string $pepper;
    private string $bundleMasterKey;
    private string $ciSyncSecret;

    public function __construct() {
        $xHex = envValue('SERVER_X25519_PRIV_HEX');
        $eHex = envValue('SERVER_ED25519_PRIV_HEX');
        $bHex = envValue('BUNDLE_PATCH_MASTER_KEY_HEX');
        $this->pepper = envValue('PRE_SHARED_PEPPER');
        $this->ciSyncSecret = envValue('CI_SYNC_SECRET');

        if (strlen($xHex) !== 64 || strlen($eHex) !== 64 || strlen($bHex) !== 64 || $this->pepper === '') {
            throw new RuntimeException('Server cryptographic configuration missing');
        }
        $this->x25519Priv = hex2bin($xHex);
        $this->ed25519Seed = hex2bin($eHex);
        $this->bundleMasterKey = hex2bin($bHex);
    }

    public function __destruct() {
        foreach (['x25519Priv', 'ed25519Seed', 'bundleMasterKey', 'pepper', 'ciSyncSecret'] as $prop) {
            if (isset($this->{$prop}) && is_string($this->{$prop}) && $this->{$prop} !== '') {
                @sodium_memzero($this->{$prop});
            }
        }
    }

    public static function compareSemver(string $a, string $b): int {
        $norm = static function (string $s): array {
            $clean = preg_replace('/^[vV]/', '', trim($s));
            $base = explode('-', explode('+', $clean)[0])[0];
            $parts = array_map(static fn($p) => intval(preg_replace('/\D.*$/', '', $p)), explode('.', $base));
            while (count($parts) < 3) {
                $parts[] = 0;
            }
            return $parts;
        };
        $pa = $norm($a);
        $pb = $norm($b);
        $max = max(count($pa), count($pb));
        for ($i = 0; $i < $max; $i++) {
            $va = $pa[$i] ?? 0;
            $vb = $pb[$i] ?? 0;
            if ($va < $vb) return -1;
            if ($va > $vb) return 1;
        }
        return 0;
    }

    private static function checkRateLimit(string $bucket, int $windowSecs, int $maxHits, int $blockSecs, int $now): bool {
        return withLockedJson(RATE_LIMITS_FILE, [], function (&$map, &$dirty) use ($bucket, $windowSecs, $maxHits, $blockSecs, $now) {
            foreach ($map as $k => $b) {
                if ((($b['window_start'] ?? 0) + $windowSecs) <= $now && ($b['blocked_until'] ?? 0) <= $now) {
                    unset($map[$k]);
                    $dirty = true;
                }
            }
            $entry = $map[$bucket] ?? ['window_start' => $now, 'count' => 0, 'blocked_until' => 0];
            if (($entry['blocked_until'] ?? 0) > $now) {
                return false;
            }
            if (($now - ($entry['window_start'] ?? 0)) >= $windowSecs) {
                $entry['window_start'] = $now;
                $entry['count'] = 1;
            } else {
                $entry['count'] = intval($entry['count']) + 1;
                if ($entry['count'] > $maxHits) {
                    $entry['blocked_until'] = $now + $blockSecs;
                    $map[$bucket] = $entry;
                    $dirty = true;
                    return false;
                }
            }
            $map[$bucket] = $entry;
            $dirty = true;
            return true;
        });
    }

    private static function isRateLimited(string $bucket, int $now): bool {
        $map = readJsonFile(RATE_LIMITS_FILE, []);
        return isset($map[$bucket]) && intval($map[$bucket]['blocked_until'] ?? 0) > $now;
    }

    private static function checkAndRecordNonce(string $nonceHex, int $now): bool {
        return withLockedJson(NONCES_FILE, [], function (&$nonces, &$dirty) use ($nonceHex, $now) {
            foreach ($nonces as $k => $exp) {
                if ($exp < ($now - 600)) {
                    unset($nonces[$k]);
                    $dirty = true;
                }
            }
            if (isset($nonces[$nonceHex])) {
                return false;
            }
            $nonces[$nonceHex] = $now + 600;
            $dirty = true;
            return true;
        });
    }

    private function deriveBundleKeys(array $presetStatuses = []): array {
        $out = [];
        foreach (self::BUNDLED_PRESETS as $fname) {
            $idBytes = substr(hash('sha256', 'BUNDLE|' . $fname, true), 0, 16);
            $idHex = bin2hex($idBytes);
            $st = $presetStatuses[$idHex]['status'] ?? 'stable';
            if ($st === 'maintenance' || $st === 'deleted') {
                continue;
            }
            $keyBytes = hash_hkdf('sha256', $this->bundleMasterKey, 32, $idBytes, '3105-V4-BUNDLE');
            $out[$idHex] = bin2hex($keyBytes);
        }
        return $out;
    }

    private static function maskKey(string $key): string {
        $len = strlen($key);
        if ($len <= 8) return '****';
        return substr($key, 0, 4) . '****' . substr($key, -4);
    }

    private static function durationSeconds(string $dur): ?int {
        $d = strtolower(trim($dur));
        return match ($d) {
            'permanent', 'lifetime', 'vv', 'forever' => null,
            '1h', '1hour' => 3600,
            '1d', '1day' => 86400,
            '7d', '1w' => 7 * 86400,
            '30d', '1m' => 30 * 86400,
            '90d', '3m' => 90 * 86400,
            '365d', '1y' => 365 * 86400,
            default => 30 * 86400,
        };
    }

    public function handleV3(array $req, string $clientIp): array {
        $now = time();
        $v = intval($req['v'] ?? 0);
        $op = (string)($req['op'] ?? '');
        $pkg = (string)($req['pkg'] ?? '');
        $ver = (string)($req['ver'] ?? '');
        $bld = (string)($req['bld'] ?? '');
        $nonceHex = strtolower(trim((string)($req['nonce'] ?? '')));
        $ts = intval($req['ts'] ?? 0);
        $cPubHex = strtolower(trim((string)($req['c_pub'] ?? '')));
        $fpHex = strtolower(trim((string)($req['fp'] ?? '')));
        $ctB64 = (string)($req['ct'] ?? '');

        if ($v !== 3 || !in_array($op, ['preflight', 'activate', 'heartbeat', 'authorize_action', 'modskin_api', 'tamper_report'], true)) {
            return [400, ['error' => 'Unsupported protocol or operation']];
        }
        if (abs($now - $ts) > self::MAX_CLOCK_SKEW) {
            return [403, ['error' => 'Timestamp outside permitted skew']];
        }
        if (!preg_match('/^[0-9a-f]{48}$/', $nonceHex) || !preg_match('/^[0-9a-f]{64}$/', $cPubHex) || !preg_match('/^[0-9a-f]{64}$/', $fpHex)) {
            return [400, ['error' => 'Malformed cryptographic header fields']];
        }

        if (!self::checkRateLimit("ip:$clientIp", 60, 240, 60, $now) || !self::checkRateLimit("fp:$fpHex", 60, 120, 90, $now)) {
            addLog('RATE_LIMIT', '', $op, $clientIp, $fpHex);
            return [429, ['error' => 'Too many requests']];
        }

        if (!self::checkAndRecordNonce($nonceHex, $now)) {
            addLog('REPLAY_REJECTED', '', $nonceHex, $clientIp, $fpHex);
            return [403, ['error' => 'Replay nonce detected']];
        }

        $nonce24 = hex2bin($nonceHex);
        $cPub = hex2bin($cPubHex);
        $shared = sodium_crypto_scalarmult($this->x25519Priv, $cPub);
        if (hash_equals(str_repeat("\x00", 32), $shared)) {
            return [403, ['error' => 'Weak ECDH key']];
        }

        $reqKey = hash_hkdf('sha256', $shared, 32, '3105-V3-REQ', $this->pepper);
        $reqAad = "V3REQ|{$v}|{$op}|{$pkg}|{$ver}|{$bld}|{$fpHex}|{$nonceHex}|{$ts}";
        $ctRaw = base64_decode($ctB64, true);
        if ($ctRaw === false) {
            return [400, ['error' => 'Malformed base64 ciphertext']];
        }
        $pt = sodium_crypto_aead_xchacha20poly1305_ietf_decrypt($ctRaw, $reqAad, $nonce24, $reqKey);
        @sodium_memzero($reqKey);
        if ($pt === false) {
            @sodium_memzero($shared);
            addLog('AEAD_FAIL', '', $pkg, $clientIp, $fpHex);
            return [403, ['error' => 'Cryptographic verification failed']];
        }

        $inner = json_decode($pt, true);
        @sodium_memzero($pt);
        if (!is_array($inner) || ($inner['op'] ?? '') !== $op || ($inner['pkg'] ?? '') !== $pkg || ($inner['ver'] ?? '') !== $ver || intval($inner['ts'] ?? 0) !== $ts) {
            @sodium_memzero($shared);
            return [403, ['error' => 'Envelope mismatch']];
        }

        $innerKey = (string)($inner['key'] ?? '');
        $proofHex = strtolower(trim((string)($inner['client_proof'] ?? '')));
        $expectedProof = hash_hmac('sha256', $reqAad . '|' . $innerKey, $this->pepper);
        if (!hash_equals($expectedProof, $proofHex)) {
            @sodium_memzero($shared);
            addLog('PROOF_FAIL', '', $pkg, $clientIp, $fpHex);
            return [403, ['error' => 'Client authentication proof invalid']];
        }

        $securityApproved = false;
        $appBgInfo = ['bg_url' => '', 'bg_sha256' => ''];
        $fakeLagConfig = defaultFakeLagConfig();
        $sendV3 = function (
            string $status,
            string $code,
            bool $serverOpen,
            bool $forceUpdate,
            array $policy,
            string $message,
            ?string $ephKey = null,
            ?string $sessToken = null,
            array $bundleKeys = [],
            ?array $license = null,
            array $presetStatuses = [],
            array $extraFields = []
        ) use ($op, $pkg, $ver, $fpHex, $nonceHex, $nonce24, &$shared, &$securityApproved, &$appBgInfo, &$fakeLagConfig): array {
            $sTs = time();
            $sNonce24 = random_bytes(24);
            $sNonceHex = bin2hex($sNonce24);
            $resAad = "V3RES|3|{$op}|{$pkg}|{$ver}|{$fpHex}|{$nonceHex}|{$sNonceHex}|{$sTs}|{$code}";
            $payload = array_merge([
                'status' => $status,
                'code' => $code,
                'op' => $op,
                'server_open' => $serverOpen,
                'force_update' => $forceUpdate,
                'security_bypass' => $securityApproved,
                'min_version' => $policy['min_required_version'],
                'latest_version' => $policy['latest_version'],
                'download_url' => $policy['download_url'],
                'app_bg_url' => (string)($appBgInfo['bg_url'] ?? ''),
                'app_bg_sha256' => (string)($appBgInfo['bg_sha256'] ?? ''),
                'message' => $message,
                'req_nonce' => $nonceHex,
                's_nonce' => $sNonceHex,
                's_ts' => $sTs,
                'ephemeral_session_key' => $ephKey,
                'session_token' => $sessToken,
                'bundle_keys' => (object)$bundleKeys,
                'preset_statuses' => (object)$presetStatuses,
                'fakelag_config' => $fakeLagConfig,
                'action_authorized' => false,
                'action_scope' => '',
                'action_permit' => '',
                'modskin_studio_url' => '',
                'modskin_response' => null,
                'license' => $license ?? [
                    'valid' => false,
                    'key_masked' => '',
                    'expiry' => '',
                    'expiry_ts' => 0,
                    'remaining_seconds' => 0,
                    'is_permanent' => false,
                    'role' => '',
                    'used_devices' => 0,
                    'max_devices' => 0,
                    'modskin_3d_allowed' => false,
                ],
            ], $extraFields);
            $ptBytes = json_encode($payload, JSON_UNESCAPED_SLASHES | JSON_UNESCAPED_UNICODE);
            $resKey = hash_hkdf('sha256', $shared, 32, '3105-V3-RES|' . $nonce24, $this->pepper);
            @sodium_memzero($shared);
            $resCt = sodium_crypto_aead_xchacha20poly1305_ietf_encrypt($ptBytes, $resAad, $sNonce24, $resKey);
            @sodium_memzero($resKey);
            @sodium_memzero($ptBytes);
            $ctHash = hash('sha256', $resCt, true);
            $sigMsg = '3105-V3-SIG|' . $resAad . '|' . $ctHash;
            $kp = sodium_crypto_sign_seed_keypair($this->ed25519Seed);
            $sk = sodium_crypto_sign_secretkey($kp);
            $sig = sodium_crypto_sign_detached($sigMsg, $sk);
            @sodium_memzero($sk);
            @sodium_memzero($kp);

            return [200, [
                'v' => 3,
                'op' => $op,
                'pkg' => $pkg,
                'ver' => $ver,
                'fp' => $fpHex,
                'req_nonce' => $nonceHex,
                's_nonce' => $sNonceHex,
                's_ts' => $sTs,
                'code' => $code,
                'ct' => base64_encode($resCt),
                'sig' => bin2hex($sig),
            ]];
        };

        $settings = getSettings();
        $policy = resolvePackagePolicy($settings, $pkg);
        $presetStatuses = self::resolvePresetPolicies($settings);
        $appBgInfo = resolveAppDefaultBgInfo($settings);
        $fakeLagConfig = resolveFakeLagConfig($settings);

        // 1. Kill-Switch
        if (!$policy['server_open']) {
            addLog('SERVER_CLOSED_DENY', self::maskKey($innerKey), $pkg, $clientIp, $fpHex);
            return $sendV3('server_closed', 'SERVER_CLOSED', false, false, $policy, $policy['closed_message']);
        }

        // 1b. Device HWID Ban Check
        $banRec = findActiveBannedDevice($fpHex);
        if ($banRec !== null) {
            $banReason = trim((string)($banRec['reason'] ?? ''));
            $banMsg = $banReason !== ''
                ? "Thiết bị này đã bị khóa vĩnh viễn. Lý do: {$banReason}"
                : 'Thiết bị này đã bị Admin cấm truy cập vĩnh viễn khỏi hệ thống.';
            addLog('DEVICE_BANNED_DENY', self::maskKey($innerKey), $banMsg, $clientIp, $fpHex);
            return $sendV3('device_banned', 'DEVICE_BANNED', true, false, $policy, $banMsg);
        }

        // 1c. Device HWID Security Approval Check (Admin-whitelisted HWID skips anti-tamper & hash scans)
        $approvedRec = findActiveApprovedDevice($fpHex);
        $securityApproved = ($approvedRec !== null);

        // 2. Client Anti-Tamper, Gate Bypass & Manifest Hash Check
        $tamperFlags = intval($inner['tamper_flags'] ?? 0);
        $tamperDetail = preg_replace('/[^\x20-\x7E]/', '', substr(trim((string)($inner['tamper_detail'] ?? '')), 0, 220));
        $gateBypassSeen = !empty($inner['gate_bypass']);
        $cleanKeyForBan = trim($innerKey);
        $maskedKeyForBan = $cleanKeyForBan !== '' ? self::maskKey($cleanKeyForBan) : '';
        $appHash = strtolower(trim((string)($inner['app_hash'] ?? '')));
        $secHash = strtolower(trim((string)($inner['sec_hash'] ?? '')));
        $deviceModel = preg_replace('/[^\x20-\x7E]/', '', substr(trim((string)($inner['device_model'] ?? '')), 0, 64));
        $iosVersion = preg_replace('/[^\x20-\x7E]/', '', substr(trim((string)($inner['ios_version'] ?? '')), 0, 32));
        $autoBanOnCrack = !array_key_exists('auto_ban_on_crack', $settings) || !empty($settings['auto_ban_on_crack']);

        $triggerCrackBlock = static function (string $logType, string $reasonDetail, string $userMsg) use (
            &$sendV3,
            &$policy,
            $cleanKeyForBan,
            $maskedKeyForBan,
            $clientIp,
            $fpHex,
            $autoBanOnCrack,
            $op,
            $tamperFlags,
            $tamperDetail,
            $appHash,
            $secHash,
            $deviceModel,
            $iosVersion
        ): array {
            $detailLine = "{$reasonDetail} op={$op} flags=0x" . dechex($tamperFlags)
                . ($tamperDetail !== '' ? " detail={$tamperDetail}" : '')
                . ($deviceModel !== '' ? " model={$deviceModel}" : '')
                . ($iosVersion !== '' ? " ios={$iosVersion}" : '')
                . " app=" . substr($appHash, 0, 12)
                . " sec=" . substr($secHash, 0, 12);
            addLog($logType, $maskedKeyForBan, $detailLine, $clientIp, $fpHex);
            if ($autoBanOnCrack && ($fpHex !== '' || $cleanKeyForBan !== '')) {
                $banReason = "Auto-Ban Crack/Tamper: {$reasonDetail}" . ($tamperDetail !== '' ? " ({$tamperDetail})" : '');
                if ($fpHex !== '') {
                    banDeviceHwid($fpHex, $banReason, 'auto-security', $maskedKeyForBan);
                    addLog('DEVICE_AUTO_BANNED', $maskedKeyForBan, $banReason, $clientIp, $fpHex);
                }
                $revokedKeys = banKeysLinkedToCrack($cleanKeyForBan, $fpHex, $banReason);
                if (!empty($revokedKeys)) {
                    addLog('KEY_AUTO_BANNED', implode(', ', $revokedKeys), $banReason, $clientIp, $fpHex);
                }
                return $sendV3(
                    'device_banned',
                    'DEVICE_BANNED',
                    true,
                    false,
                    $policy,
                    'Thiết bị và Key liên kết đã bị hệ thống tự động khóa vĩnh viễn do phát hiện can thiệp / crack ứng dụng!'
                );
            }
            return $sendV3('denied', 'TAMPER_DETECTED', true, false, $policy, $userMsg);
        };

        $nonGateFlags = ($tamperFlags & ~0x400);
        $isPassiveCtx1RaceOnly = ($nonGateFlags === 0)
            && $gateBypassSeen
            && (strpos($tamperDetail, 'ctx_2') === false)
            && ($tamperDetail === '' || preg_match('/^(?:gate_bypass|gate_bypass_ctx_1)(?:,(?:gate_bypass|gate_bypass_ctx_1))*$/', $tamperDetail) === 1);

        if ($tamperFlags !== 0 || $gateBypassSeen || ($op === 'tamper_report' && $tamperDetail !== '')) {
            if ($securityApproved) {
                addLog('SECURITY_BYPASS_APPROVED', self::maskKey($innerKey), "op={$op} flags={$tamperFlags} detail={$tamperDetail}", $clientIp, $fpHex);
            } elseif ($isPassiveCtx1RaceOnly) {
                $ctx1Allowed = self::checkRateLimit("ctx1_strike:$fpHex", 600, 2, 600, $now);
                if (!$ctx1Allowed) {
                    return $triggerCrackBlock(
                        'CRACK_DETECTED',
                        'Lạm dụng Gate Bypass (ctx_1 lặp lại)',
                        'Phát hiện vượt màn hình khóa lặp lại nhiều lần. Thiết bị đã bị chặn!'
                    );
                }
                // Passive UI checkpoint race (ctx_1 with clean binary/hook scan): allow max 2 transient retries / 10m before crack block.
                addLog('GATE_BYPASS_CTX1_WARN', self::maskKey($innerKey), "op={$op} flags=0x" . dechex($tamperFlags) . " detail={$tamperDetail}", $clientIp, $fpHex);
                if ($op === 'tamper_report') {
                    return $sendV3('denied', 'NO_SESSION', true, false, $policy, 'Phiên xác thực đã hết hạn hoặc bị gián đoạn. Vui lòng kích hoạt lại key.');
                }
            } else {
                $label = $gateBypassSeen ? 'Vượt màn hình khóa / Gate Bypass' : 'Can thiệp môi trường thực thi / Hook / Tweak';
                return $triggerCrackBlock(
                    'CRACK_DETECTED',
                    $label,
                    'Phát hiện can thiệp môi trường thực thi hoặc dấu hiệu crack ứng dụng. Thiết bị đã bị chặn!'
                );
            }
        }

        // Check __TEXT.__text SHA-256 across all registered CI builds regardless of re-signed Bundle ID,
        // respecting independent channel revocation (esign vs trollstore) and distinguishing retired/deleted
        // official builds from actual binary/hook tampering.
        $allManifests = getBuildManifests();
        $reqChannel = strtolower(trim((string)($inner['dist_channel'] ?? '')));
        if (!in_array($reqChannel, ['esign', 'trollstore'], true)) {
            $reqChannel = '';
        }
        $authVer = $ver;

        if (!empty($allManifests) || !empty($policy['enforce_binary_hash'])) {
            if (!preg_match('/^[0-9a-f]{64}$/', $appHash) || !preg_match('/^[0-9a-f]{64}$/', $secHash)) {
                if (!$securityApproved) {
                    return $triggerCrackBlock(
                        'HASH_DENY',
                        'Thiếu hoặc sai chữ ký toàn vẹn ứng dụng',
                        'Thiếu hoặc sai chữ ký toàn vẹn ứng dụng.'
                    );
                }
            } else {
                $matchedByChannel = null;
                $matchedLegacy = null;
                $matchedFallback = null;
                $matchedByHashAny = null;
                foreach ($allManifests as $m) {
                    $mApp = strtolower($m['app_hash'] ?? '');
                    $mSec = strtolower($m['sec_hash'] ?? '');
                    if ($mApp === $appHash && $mSec === $secHash) {
                        if ($matchedByHashAny === null) {
                            $matchedByHashAny = $m;
                        }
                        $mChan = strtolower(trim((string)($m['channel'] ?? '')));
                        if ($mChan === '' && stripos((string)($m['note'] ?? ''), 'trollstore') !== false) {
                            $mChan = 'trollstore';
                        }
                        if ($reqChannel !== '' && $mChan === $reqChannel) {
                            $matchedByChannel = $m;
                            break;
                        }
                        if ($mChan === '' && $matchedLegacy === null) {
                            $matchedLegacy = $m;
                        }
                        if ($reqChannel === '' && $mChan === 'esign' && $matchedFallback === null) {
                            $matchedFallback = $m;
                        }
                    }
                }
                $matched = $matchedByChannel ?? $matchedLegacy ?? $matchedFallback;
                if ($matched !== null) {
                    $chanLabel = ($reqChannel === 'trollstore') ? 'TrollStore' : 'ESign IPA';
                    if (!empty($matched['deleted'])) {
                        if (!$securityApproved) {
                            addLog('RETIRED_BUILD_DENY', self::maskKey($innerKey), "Deleted old build ({$chanLabel}) ver={$ver}", $clientIp, $fpHex);
                            return $sendV3(
                                'force_update',
                                'FORCE_UPDATE',
                                true,
                                true,
                                $policy,
                                "Phiên bản IPA cũ ({$chanLabel} v{$ver}) đã bị Admin gỡ bỏ khỏi hệ thống. Vui lòng tải bản cập nhật mới nhất!"
                            );
                        }
                    } elseif (!empty($matched['revoked']) || empty($matched['active'])) {
                        if (!$securityApproved) {
                            addLog('REVOKED_BUILD_DENY', self::maskKey($innerKey), "Build revoked ({$chanLabel}) ver={$ver}", $clientIp, $fpHex);
                            return $sendV3(
                                'force_update',
                                'FORCE_UPDATE',
                                true,
                                true,
                                $policy,
                                "Phiên bản build ({$chanLabel} v{$ver}) đã bị thu hồi. Vui lòng tải bản cập nhật mới nhất!"
                            );
                        }
                    } elseif (self::compareSemver($ver, (string)$matched['version']) !== 0) {
                        if (!$securityApproved) {
                            return $triggerCrackBlock(
                                'HASH_DENY',
                                'Giả mạo phiên bản ứng dụng (Version spoof)',
                                'Phát hiện sửa đổi thông tin phiên bản.'
                            );
                        }
                    } else {
                        $authVer = (string)$matched['version'];
                    }
                } elseif (!$securityApproved) {
                    // Valid 64-hex digests with tamper_flags == 0 and no gate bypass:
                    // Could be an old official IPA deleted earlier or a build not yet synced to manifests.json.
                    // Never auto-ban HWID or linked Keys here — block cleanly with update prompt and separate log tag.
                    $reasonTag = ($matchedByHashAny !== null && $reqChannel !== '')
                        ? "Channel build retired/unavailable ({$reqChannel})"
                        : 'Unregistered or retired build __TEXT hash';
                    addLog(
                        'UNRECOGNIZED_BUILD',
                        self::maskKey($innerKey),
                        "{$reasonTag} ver={$ver} app=" . substr($appHash, 0, 12) . " sec=" . substr($secHash, 0, 12),
                        $clientIp,
                        $fpHex
                    );
                    return $sendV3(
                        'force_update',
                        'FORCE_UPDATE',
                        true,
                        true,
                        $policy,
                        'Phiên bản IPA này đã cũ, đã bị xóa hoặc chưa được cấp phép trên ServerKey. Vui lòng tải bản IPA chính thức mới nhất!'
                    );
                }
            }
        }

        // 3. Force Update check
        $outdated = self::compareSemver($authVer, $policy['min_required_version']) < 0;
        $forceNow = $outdated || (!empty($policy['force_update']) && self::compareSemver($authVer, $policy['latest_version']) < 0);
        if ($forceNow) {
            addLog('FORCE_UPDATE_DENY', self::maskKey($innerKey), "ver={$authVer} min={$policy['min_required_version']}", $clientIp, $fpHex);
            return $sendV3('force_update', 'FORCE_UPDATE', true, true, $policy, $policy['update_message']);
        }

        if ($op === 'preflight' || $op === 'tamper_report') {
            $okMsg = ($op === 'tamper_report')
                ? 'Kiểm tra bảo mật định kỳ hoàn tất: An toàn.'
                : 'Máy chủ đang hoạt động. Sẵn sàng xác thực key.';
            return $sendV3('ok', 'OK', true, false, $policy, $okMsg, null, null, [], null, $presetStatuses);
        }

        // 4. License Validation & Atomic Device Binding
        $cleanKey = trim($innerKey);
        $keyBucket = 'kf:' . substr(hash('sha256', $cleanKey), 0, 16);
        if (self::isRateLimited("ip_kf:$clientIp", $now) || self::isRateLimited($keyBucket, $now)) {
            @sodium_memzero($shared);
            addLog('KEY_BRUTE_BLOCK', self::maskKey($cleanKey), $pkg, $clientIp, $fpHex);
            return [429, ['error' => 'Too many failed license attempts']];
        }
        if ($cleanKey === '' || strlen($cleanKey) > 128) {
            return $sendV3('denied', 'INVALID_KEY', true, false, $policy, 'Vui lòng nhập mã Key hợp lệ.');
        }

        $actionScope = strtolower(trim((string)($inner['scope'] ?? 'app')));
        $outcome = withLockedJson(KEYS_FILE, [], function (&$keysList, &$dirty) use ($cleanKey, $op, $actionScope, $pkg, $fpHex, $clientIp, $now, $deviceModel, $iosVersion, $settings) {
            foreach ($keysList as $idx => &$rec) {
                if (strcasecmp(trim((string)($rec['key'] ?? '')), $cleanKey) !== 0) {
                    continue;
                }
                normalizeKey($rec);
                $status = strtolower((string)($rec['status'] ?? 'active'));
                if (in_array($status, ['banned', 'disabled', 'revoked'], true)) {
                    return ['ok' => false, 'code' => 'KEY_REVOKED', 'msg' => 'Mã Key này đã bị khóa hoặc thu hồi!'];
                }
                $boundPkgs = $rec['bound_packages'] ?? [];
                if (!empty($boundPkgs) && !in_array($pkg, $boundPkgs, true)) {
                    return ['ok' => false, 'code' => 'PACKAGE_DENIED', 'msg' => 'Mã Key không hợp lệ cho gói ứng dụng này.'];
                }

                if (!isKeyDownloadApproved($rec)) {
                    $rec['pending_attempt'] = [
                        'hwid' => $fpHex,
                        'model' => $deviceModel,
                        'ios' => $iosVersion,
                        'ip' => $clientIp,
                        'at' => date('Y-m-d H:i:s', $now),
                    ];
                    $dirty = true;
                    return [
                        'ok' => false,
                        'status' => 'pending_approval',
                        'code' => 'KEY_PENDING_APPROVAL',
                        'msg' => 'Key vừa tạo đang chờ Admin duyệt trên ServerKey. Sau khi Admin duyệt, bấm Thử lại để vào App và tải file AIM / Định vị / ModSkin.',
                    ];
                }
                if (isset($rec['pending_attempt'])) {
                    unset($rec['pending_attempt']);
                    $dirty = true;
                }

                $requiresModSkin3D = ($op === 'modskin_api')
                    || ($op === 'authorize_action' && $actionScope === 'create_modskin');
                if ($requiresModSkin3D && !isKeyModSkin3DAllowed($rec, $settings)) {
                    return [
                        'ok' => false,
                        'code' => 'MODSKIN_3D_DENIED',
                        'msg' => 'Key của bạn chưa được cấp quyền Tạo Mod Skin 3D trên ServerKey (chỉ dành cho key được phép).',
                    ];
                }

                $durSecs = self::durationSeconds((string)($rec['duration'] ?? '30d'));
                $isPerm = ($durSecs === null);
                $bonusSecs = intval($rec['bonus_seconds'] ?? 0);
                $expTs = isset($rec['expiry_ts']) ? intval($rec['expiry_ts']) : 0;
                if ($expTs === 0 && !empty($rec['expiry_date']) && $rec['expiry_date'] !== 'permanent') {
                    $parsed = strtotime((string)$rec['expiry_date']);
                    if ($parsed !== false) $expTs = $parsed;
                }
                if (empty($rec['is_used']) && $expTs === 0 && !$isPerm) {
                    $expTs = max($now + 60, $now + $durSecs + $bonusSecs);
                    $rec['expiry_ts'] = $expTs;
                    $rec['expiry_date'] = date('Y-m-d H:i:s', $expTs);
                    $rec['expires_at'] = $rec['expiry_date'];
                    if ($bonusSecs !== 0) {
                        $rec['bonus_seconds'] = 0;
                    }
                } elseif ($expTs > 0) {
                    if ($bonusSecs !== 0 && !$isPerm) {
                        $expTs = max(1, $expTs + $bonusSecs);
                        $rec['expiry_date'] = date('Y-m-d H:i:s', $expTs);
                        $rec['expires_at'] = $rec['expiry_date'];
                        $rec['bonus_seconds'] = 0;
                    }
                    $rec['expiry_ts'] = $expTs;
                }
                if ($expTs > 0 && $now >= $expTs) {
                    return ['ok' => false, 'code' => 'KEY_EXPIRED', 'msg' => 'Key đã hết hạn lúc ' . ($rec['expiry_date'] ?? '') . '!'];
                }

                $foundDevIdx = null;
                foreach ($rec['devices'] as $dIdx => $dev) {
                    if (strcasecmp((string)($dev['hwid'] ?? ''), $fpHex) === 0) {
                        $foundDevIdx = $dIdx;
                        break;
                    }
                }
                $maxDev = intval($rec['max_devices'] ?? 1);
                $nowStr = date('Y-m-d H:i:s', $now);
                if ($foundDevIdx !== null) {
                    $rec['devices'][$foundDevIdx]['last_seen'] = $nowStr;
                    $rec['devices'][$foundDevIdx]['ip'] = $clientIp;
                    if ($deviceModel !== '') {
                        $rec['devices'][$foundDevIdx]['model'] = $deviceModel;
                    }
                    if ($iosVersion !== '') {
                        $rec['devices'][$foundDevIdx]['ios'] = $iosVersion;
                    }
                } else {
                    if (in_array($op, ['heartbeat', 'authorize_action', 'modskin_api'], true)) {
                        return ['ok' => false, 'code' => 'DEVICE_MISMATCH', 'msg' => 'Thiết bị chưa kích hoạt hoặc đã bị gỡ khỏi Key trên ServerKey.'];
                    }
                    if ($maxDev > 0 && count($rec['devices']) >= $maxDev) {
                        return ['ok' => false, 'code' => 'DEVICE_LIMIT', 'msg' => 'Key đã đạt giới hạn thiết bị (' . count($rec['devices']) . "/{$maxDev})."];
                    }
                    $rec['devices'][] = [
                        'hwid' => $fpHex,
                        'model' => $deviceModel,
                        'ios' => $iosVersion,
                        'activated_at' => $nowStr,
                        'last_seen' => $nowStr,
                        'ip' => $clientIp,
                    ];
                }
                $rec['used_by'] = implode(', ', array_column($rec['devices'], 'hwid'));
                $rec['used_at'] = $rec['used_at'] ?? $nowStr;
                $rec['is_used'] = true;
                $dirty = true;

                $remSecs = $isPerm ? PHP_INT_MAX : max(0, $expTs - $now);
                return [
                    'ok' => true,
                    'key_hash' => substr(hash('sha256', strtoupper(trim((string)$rec['key']))), 0, 16),
                    'summary' => [
                        'valid' => true,
                        'key_masked' => self::maskKey((string)$rec['key']),
                        'expiry' => $isPerm ? 'Vĩnh viễn' : ($rec['expiry_date'] ?? date('Y-m-d H:i:s', $expTs)),
                        'expiry_ts' => $expTs,
                        'remaining_seconds' => $remSecs,
                        'is_permanent' => $isPerm,
                        'role' => (string)($rec['role'] ?? 'member'),
                        'used_devices' => count($rec['devices']),
                        'max_devices' => $maxDev,
                        'modskin_3d_allowed' => isKeyModSkin3DAllowed($rec, $settings),
                    ],
                ];
            }
            return ['ok' => false, 'code' => 'INVALID_KEY', 'msg' => 'Mã Key không tồn tại trên hệ thống!'];
        });

        if (empty($outcome['ok'])) {
            $denialStatus = (string)($outcome['status'] ?? 'denied');
            if ($outcome['code'] !== 'KEY_PENDING_APPROVAL') {
                self::checkRateLimit($keyBucket, 300, 12, 600, $now);
                self::checkRateLimit("ip_kf:$clientIp", 300, 25, 600, $now);
            }
            if ($outcome['code'] !== 'KEY_PENDING_APPROVAL' || $op === 'activate') {
                $devSuffix = ($deviceModel !== '' || $iosVersion !== '') ? " model={$deviceModel} ios={$iosVersion}" : '';
                addLog($outcome['code'], self::maskKey($cleanKey), $outcome['msg'] . $devSuffix, $clientIp, $fpHex);
            }
            return $sendV3($denialStatus, $outcome['code'], true, false, $policy, $outcome['msg']);
        }

        if (!$securityApproved) {
            $shareBaseMax = intval($settings['anti_share_max_subnets_15m'] ?? 5);
            if ($shareBaseMax > 0) {
                $keyHash = (string)($outcome['key_hash'] ?? '');
                $maxDevCfg = max(1, intval($outcome['summary']['max_devices'] ?? 1));
                $keyShareLimit = max($shareBaseMax, $maxDevCfg * 4);
                $hwidShare = checkAndRecordMultiIpShare('h:' . $fpHex, $clientIp, $shareBaseMax);
                $keyShare = $keyHash !== ''
                    ? checkAndRecordMultiIpShare('k:' . $keyHash, $clientIp, $keyShareLimit)
                    : ['allowed' => true, 'subnets' => 0];
                if (empty($hwidShare['allowed']) || empty($keyShare['allowed'])) {
                    $subCount = max(intval($hwidShare['subnets'] ?? 0), intval($keyShare['subnets'] ?? 0));
                    $shareMsg = "Phát hiện nghi vấn chia sẻ / dùng chung Key hoặc giả mạo HWID qua nhiều IP ({$subCount} dải mạng / 15 phút).";
                    addLog('MULTI_IP_SHARE_DETECTED', $outcome['summary']['key_masked'], $shareMsg, $clientIp, $fpHex);
                    if (!empty($settings['auto_ban_on_share'])) {
                        $banReason = "Auto-Ban Anti-Share: {$subCount} dải IP khác nhau / 15 phút";
                        banDeviceHwid($fpHex, $banReason, 'auto-security', $outcome['summary']['key_masked']);
                        banKeysLinkedToCrack($cleanKey, $fpHex, $banReason);
                        return $sendV3('device_banned', 'DEVICE_BANNED', true, false, $policy, $shareMsg . ' Thiết bị & Key đã bị khóa!');
                    }
                    return $sendV3('denied', 'ANTI_SHARE_DENIED', true, false, $policy, $shareMsg);
                }
            }
        }

        $ephKey = bin2hex(random_bytes(32));
        $presetStatusesSigned = self::resolvePresetPolicies($settings, true, (string)($outcome['key_hash'] ?? ''));
        $bundleKeys = $this->deriveBundleKeys($presetStatusesSigned);
        $sessionToken = hash('sha256', "{$ephKey}|{$fpHex}|{$pkg}|{$now}");
        $globalDownloadBlocked = isFileDownloadGloballyBlocked($settings);

        if ($op === 'authorize_action') {
            if ($globalDownloadBlocked) {
                $blkMsg = getBlockDownloadMessage($settings);
                addLog('FILE_DOWNLOAD_BLOCKED', $outcome['summary']['key_masked'], "Blocked authorize_action scope={$actionScope}", $clientIp, $fpHex);
                return $sendV3(
                    'denied',
                    'FILE_DOWNLOAD_BLOCKED',
                    true,
                    false,
                    $policy,
                    $blkMsg,
                    null,
                    null,
                    [],
                    $outcome['summary'],
                    $presetStatusesSigned,
                    ['action_authorized' => false, 'action_scope' => $actionScope]
                );
            }
            $permitMac = hash_hmac(
                'sha256',
                "PERMIT|{$actionScope}|{$fpHex}|{$pkg}|{$now}|{$outcome['key_hash']}",
                $this->pepper
            );
            $extraFields = [
                'action_authorized' => true,
                'action_scope' => $actionScope,
                'action_permit' => $now . '.' . $permitMac,
                'modskin_studio_url' => ($actionScope === 'create_modskin')
                    ? 'https://phucvnauth.shop/modskin/index.php?app=1&callback=threeoneosfive'
                    : '',
            ];
            addLog('ACTION_AUTHORIZED', $outcome['summary']['key_masked'], "scope={$actionScope} ver={$authVer} model={$deviceModel} ios={$iosVersion}", $clientIp, $fpHex);
            return $sendV3(
                'ok',
                'OK',
                true,
                false,
                $policy,
                'Đã xác thực quyền thực thi từ ServerKey!',
                $ephKey,
                $sessionToken,
                $bundleKeys,
                $outcome['summary'],
                $presetStatusesSigned,
                $extraFields
            );
        }

        if ($op === 'modskin_api') {
            $msAct = strtolower(trim((string)($inner['modskin_action'] ?? '')));
            if ($globalDownloadBlocked && in_array($msAct, ['export', 'download'], true)) {
                $blkMsg = getBlockDownloadMessage($settings);
                addLog('FILE_DOWNLOAD_BLOCKED', $outcome['summary']['key_masked'], "Blocked modskin_api action={$msAct}", $clientIp, $fpHex);
                return $sendV3(
                    'denied',
                    'FILE_DOWNLOAD_BLOCKED',
                    true,
                    false,
                    $policy,
                    $blkMsg,
                    null,
                    null,
                    [],
                    $outcome['summary'],
                    $presetStatusesSigned,
                    ['action_authorized' => false, 'action_scope' => 'create_modskin']
                );
            }
            if (in_array($msAct, ['export', 'download'], true)) {
                $base10m = max(0, intval($settings['modskin_max_10m'] ?? 10));
                $base24h = max(0, intval($settings['modskin_max_24h'] ?? 40));
                $eff10m = ($msAct === 'download' && $base10m > 0) ? max($base10m * 2, 20) : $base10m;
                $eff24h = ($msAct === 'download' && $base24h > 0) ? max($base24h * 2, 80) : $base24h;
                $msQuota = checkAndRecordModSkinQuota((string)($outcome['key_hash'] ?? ''), $msAct, $eff10m, $eff24h);
                if (empty($msQuota['allowed'])) {
                    addLog(
                        'MODSKIN_LEECH_BLOCKED',
                        $outcome['summary']['key_masked'],
                        "Blocked modskin {$msAct} window={$msQuota['reason']} 10m={$msQuota['count_10m']} 24h={$msQuota['count_24h']}",
                        $clientIp,
                        $fpHex
                    );
                    return $sendV3(
                        'denied',
                        'FILE_DOWNLOAD_BLOCKED',
                        true,
                        false,
                        $policy,
                        'Bạn đã tạo/tải quá nhiều gói Mod Skin 3D liên tiếp. Hệ thống tạm giới hạn để chống cào dữ liệu!',
                        null,
                        null,
                        [],
                        $outcome['summary'],
                        $presetStatusesSigned,
                        ['action_authorized' => false, 'action_scope' => 'create_modskin']
                    );
                }
            }
            $msResult = self::forwardModSkinApiRequest($inner);
            if (empty($msResult['ok'])) {
                $errMsg = (string)($msResult['msg'] ?? 'Không thể kết nối máy chủ Mod Skin 3D.');
                addLog('MODSKIN_API_FAIL', $outcome['summary']['key_masked'], $errMsg, $clientIp, $fpHex);
                return $sendV3(
                    'denied',
                    (string)($msResult['code'] ?? 'MODSKIN_API_ERROR'),
                    true,
                    false,
                    $policy,
                    $errMsg,
                    null,
                    null,
                    [],
                    $outcome['summary'],
                    $presetStatusesSigned,
                    ['action_authorized' => false, 'action_scope' => 'create_modskin']
                );
            }
            addLog(
                'MODSKIN_API_OK',
                $outcome['summary']['key_masked'],
                'action=' . strtolower(trim((string)($inner['modskin_action'] ?? ''))),
                $clientIp,
                $fpHex
            );
            return $sendV3(
                'ok',
                'OK',
                true,
                false,
                $policy,
                'Xác thực Mod Skin 3D thành công!',
                $ephKey,
                $sessionToken,
                $bundleKeys,
                $outcome['summary'],
                $presetStatusesSigned,
                [
                    'action_authorized' => true,
                    'action_scope' => 'create_modskin',
                    'modskin_response' => $msResult['data'],
                ]
            );
        }

        addLog('KEY_ACTIVATED', $outcome['summary']['key_masked'], "ver={$authVer} model={$deviceModel} ios={$iosVersion}", $clientIp, $fpHex);

        return $sendV3(
            'ok',
            'OK',
            true,
            false,
            $policy,
            'Xác thực thành công!',
            $ephKey,
            $sessionToken,
            $bundleKeys,
            $outcome['summary'],
            $presetStatusesSigned
        );
    }

    private static function forwardModSkinApiRequest(array $inner): array {
        $action = strtolower(trim((string)($inner['modskin_action'] ?? '')));
        if (!in_array($action, ['ping', 'manifest', 'catalog', 'export', 'download'], true)) {
            return ['ok' => false, 'code' => 'INVALID_MODSKIN_ACTION', 'msg' => 'Thao tác Mod Skin API không hợp lệ.'];
        }
        $payload = is_array($inner['modskin_payload'] ?? null) ? $inner['modskin_payload'] : [];
        $baseUrl = 'https://phucvnauth.shop/api/modskin.php';
        $method = 'GET';
        $postJson = null;

        if ($action === 'ping') {
            $targetUrl = $baseUrl . '?action=ping';
        } elseif ($action === 'manifest') {
            $targetUrl = $baseUrl . '?action=manifest';
        } elseif ($action === 'catalog') {
            $qs = http_build_query([
                'action' => 'catalog',
                'slot' => trim((string)($payload['slot'] ?? 'top')),
                'version' => trim((string)($payload['version'] ?? 'ios-vn')),
                'q' => trim((string)($payload['q'] ?? '')),
                'offset' => intval($payload['offset'] ?? 0),
                'limit' => max(1, min(100, intval($payload['limit'] ?? 60))),
            ]);
            $targetUrl = $baseUrl . '?' . $qs;
        } elseif ($action === 'export') {
            $method = 'POST';
            $targetUrl = $baseUrl . '?action=export';
            $body = [
                'version' => trim((string)($payload['version'] ?? 'ios-vn')),
                'hair' => trim((string)($payload['hair'] ?? 'hair-default')),
                'top' => trim((string)($payload['top'] ?? 'top-default')),
                'bottom' => trim((string)($payload['bottom'] ?? 'bottom-default')),
                'shoes' => trim((string)($payload['shoes'] ?? 'shoes-default')),
                'mask' => trim((string)($payload['mask'] ?? 'mask-default')),
                'face' => trim((string)($payload['face'] ?? 'face-default')),
                'action' => trim((string)($payload['action'] ?? 'action-default')),
                'format' => '3105',
                'autoRules' => true,
                'callbackScheme' => 'threeoneosfive',
                'includeBase64' => false,
            ];
            $postJson = json_encode($body, JSON_UNESCAPED_SLASHES | JSON_UNESCAPED_UNICODE);
        } else {
            $id = trim((string)($payload['id'] ?? ''));
            if ($id === '' || !preg_match('/^[A-Za-z0-9_-]{4,96}$/', $id)) {
                return ['ok' => false, 'code' => 'MISSING_MODSKIN_ID', 'msg' => 'Thiếu ID gói Mod Skin để tải về.'];
            }
            $qs = http_build_query([
                'action' => 'download',
                'id' => $id,
                'format' => '3105',
            ]);
            $targetUrl = $baseUrl . '?' . $qs;
        }

        $statusCode = 0;
        $respBody = false;
        $dispFilename = '';
        if (function_exists('curl_init')) {
            $ch = @curl_init($targetUrl);
            if ($ch) {
                $opts = [
                    CURLOPT_RETURNTRANSFER => true,
                    CURLOPT_FOLLOWLOCATION => false,
                    CURLOPT_CONNECTTIMEOUT => 10,
                    CURLOPT_TIMEOUT => 35,
                    CURLOPT_SSL_VERIFYPEER => true,
                    CURLOPT_SSL_VERIFYHOST => 2,
                    CURLOPT_USERAGENT => '3105ServerKeyRelay/3.0',
                    CURLOPT_HEADERFUNCTION => static function ($curl, $hdrLine) use (&$dispFilename) {
                        if (stripos($hdrLine, 'content-disposition:') === 0) {
                            if (preg_match('/filename\*?=(?:UTF-8\'\')?"?([^";\r\n]+)"?/i', $hdrLine, $m)) {
                                $dispFilename = basename(trim($m[1]));
                            }
                        }
                        return strlen($hdrLine);
                    },
                ];
                if ($method === 'POST') {
                    $opts[CURLOPT_POST] = true;
                    $opts[CURLOPT_POSTFIELDS] = (string)$postJson;
                    $opts[CURLOPT_HTTPHEADER] = ['Content-Type: application/json'];
                }
                curl_setopt_array($ch, $opts);
                $respBody = curl_exec($ch);
                $statusCode = intval(curl_getinfo($ch, CURLINFO_HTTP_CODE));
                curl_close($ch);
            }
        } else {
            $httpCfg = [
                'method' => $method,
                'timeout' => 30,
                'ignore_errors' => true,
                'header' => $method === 'POST'
                    ? "Content-Type: application/json\r\nUser-Agent: 3105ServerKeyRelay/3.0\r\n"
                    : "User-Agent: 3105ServerKeyRelay/3.0\r\n",
            ];
            if ($method === 'POST') {
                $httpCfg['content'] = (string)$postJson;
            }
            $ctx = stream_context_create(['http' => $httpCfg]);
            $respBody = @file_get_contents($targetUrl, false, $ctx);
            if ($respBody !== false) {
                $statusCode = 200;
            }
        }

        if ($respBody === false || $statusCode < 200 || $statusCode >= 300) {
            $upstreamMsg = '';
            if (is_string($respBody) && $respBody !== '') {
                $errJson = json_decode($respBody, true);
                if (is_array($errJson)) {
                    $upstreamMsg = trim((string)($errJson['error'] ?? ($errJson['message'] ?? '')));
                }
            }
            $msgOut = $upstreamMsg !== '' ? $upstreamMsg : "Máy chủ Mod Skin phản hồi lỗi (HTTP {$statusCode}).";
            return ['ok' => false, 'code' => 'MODSKIN_UPSTREAM_HTTP', 'msg' => $msgOut];
        }

        if ($action === 'download') {
            if ($respBody === '') {
                return ['ok' => false, 'code' => 'MODSKIN_EMPTY_FILE', 'msg' => 'Tệp .3105 tải về bị trống.'];
            }
            $fname = ($dispFilename !== '') ? $dispFilename : trim((string)($payload['filename'] ?? 'ModSkin_3D_PhucVN.3105'));
            if (!str_ends_with(strtolower($fname), '.3105')) {
                $fname .= '.3105';
            }
            return [
                'ok' => true,
                'data' => [
                    'ok' => true,
                    'filename' => $fname,
                    'size' => strlen($respBody),
                    'b64' => base64_encode($respBody),
                ],
            ];
        }

        $decoded = json_decode($respBody, true);
        if (!is_array($decoded)) {
            return ['ok' => false, 'code' => 'MODSKIN_BAD_JSON', 'msg' => 'Dữ liệu Mod Skin trả về không hợp lệ.'];
        }
        if (!empty($decoded['aimIncluded'])) {
            return ['ok' => false, 'code' => 'MODSKIN_POLICY_BLOCKED', 'msg' => 'Gói Mod Skin chứa thành phần bị cấm.'];
        }
        return ['ok' => true, 'data' => $decoded];
    }

    public function handleCiRegisterBuild(array $req): array {
        $now = time();
        $ts = intval($req['ts'] ?? 0);
        if (abs($now - $ts) > self::MAX_CLOCK_SKEW) {
            return [403, ['error' => 'Timestamp expired']];
        }
        $pkg = (string)($req['package_id'] ?? '');
        $ver = (string)($req['version'] ?? '');
        $bld = (string)($req['build'] ?? '');
        $appHash = strtolower(trim((string)($req['app_hash'] ?? '')));
        $secHash = strtolower(trim((string)($req['sec_hash'] ?? '')));
        $nonce = (string)($req['nonce'] ?? '');
        $sig = strtolower(trim((string)($req['sig'] ?? '')));
        $note = (string)($req['note'] ?? '');
        $channel = strtolower(trim((string)($req['channel'] ?? '')));
        if (!in_array($channel, ['esign', 'trollstore'], true)) {
            $channel = (stripos($note, 'trollstore') !== false) ? 'trollstore' : 'esign';
        }
        $autoLatest = !empty($req['auto_update_latest']);

        if ($this->ciSyncSecret === '' || !preg_match('/^[0-9a-f]{64}$/', $appHash) || !preg_match('/^[0-9a-f]{64}$/', $secHash)) {
            return [400, ['error' => 'Invalid CI configuration or hashes']];
        }
        $signInput = "CIREG|{$pkg}|{$ver}|{$bld}|{$appHash}|{$secHash}|{$nonce}|{$ts}";
        $expectedSig = hash_hmac('sha256', $signInput, $this->ciSyncSecret);
        if (!hash_equals($expectedSig, $sig)) {
            return [403, ['error' => 'Invalid CI signature']];
        }
        if (!self::checkAndRecordNonce('ci:' . $nonce, $now)) {
            return [403, ['error' => 'Duplicate CI nonce']];
        }

        withLockedJson(MANIFESTS_FILE, [], function (&$list, &$dirty) use ($pkg, $ver, $bld, $appHash, $secHash, $note, $channel, $now) {
            $updated = false;
            foreach ($list as &$m) {
                $existingChannel = strtolower(trim((string)($m['channel'] ?? '')));
                if ($existingChannel === '') {
                    $existingChannel = (stripos((string)($m['note'] ?? ''), 'trollstore') !== false) ? 'trollstore' : 'esign';
                }
                if (($m['package_id'] ?? '') === $pkg
                    && strtolower($m['app_hash'] ?? '') === $appHash
                    && strtolower($m['sec_hash'] ?? '') === $secHash
                    && $existingChannel === $channel) {
                    $m['version'] = $ver;
                    $m['build'] = $bld;
                    $m['channel'] = $channel;
                    $m['active'] = true;
                    $m['revoked'] = false;
                    $m['deleted'] = false;
                    unset($m['deleted_at']);
                    $m['registered_at'] = date('Y-m-d H:i:s', $now);
                    $m['note'] = $note;
                    $updated = true;
                    break;
                }
            }
            unset($m);
            if (!$updated) {
                $list[] = [
                    'package_id' => $pkg,
                    'version' => $ver,
                    'build' => $bld,
                    'channel' => $channel,
                    'app_hash' => $appHash,
                    'sec_hash' => $secHash,
                    'active' => true,
                    'revoked' => false,
                    'registered_at' => date('Y-m-d H:i:s', $now),
                    'note' => $note,
                ];
            }
            $dirty = true;
            return true;
        });

        if ($autoLatest) {
            $settings = getSettings();
            $pkgCfg = $settings['packages'][$pkg] ?? [];
            $pkgCfg['latest_version'] = $ver;
            $settings['packages'][$pkg] = $pkgCfg;
            if (self::compareSemver((string)($settings['latest_version'] ?? '0.0.0'), $ver) < 0) {
                $settings['latest_version'] = $ver;
            }
            saveSettings($settings);
        }

        addLog('CI_BUILD_SYNC', 'CI', "pkg={$pkg} ver={$ver} app=" . substr($appHash, 0, 12), 'github-actions', $appHash);
        return [200, ['ok' => true, 'package_id' => $pkg, 'version' => $ver, 'app_hash' => $appHash, 'sec_hash' => $secHash]];
    }
}
