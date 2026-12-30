<?php
/**
 * PHUCVN ServerKey — Multi-Product Encrypted Auth & Isolated Per-Product Key Vaults
 * Protocol PKV1: AES-256-GCM + HMAC-SHA256 + Anti-Replay Nonce + Client Challenge Binding
 */

final class ProductAuthVault {
    public const MAX_CLOCK_SKEW = 300;

    public static function normalizeProductId(string $raw): string {
        $clean = strtoupper(trim($raw));
        if (!preg_match('/^PRD_[A-Z0-9]{6,24}$/', $clean)) {
            return '';
        }
        return $clean;
    }

    public static function normalizeKeyPrefix(string $raw, string $fallbackName = 'KEY'): string {
        $clean = strtoupper(preg_replace('/[^A-Za-z0-9]/', '', $raw));
        if ($clean === '') {
            $clean = strtoupper(preg_replace('/[^A-Za-z0-9]/', '', $fallbackName));
        }
        $clean = substr($clean, 0, 10);
        return $clean !== '' ? $clean : 'PRD';
    }

    public static function normalizeProductPlatform(string $raw): string {
        $clean = strtolower(trim($raw));
        if (in_array($clean, ['pc', 'ios', 'android', 'all'], true)) {
            return $clean;
        }
        return 'all';
    }

    public static function normalizeClientPlatform(string $raw): string {
        $clean = strtolower(trim($raw));
        if (in_array($clean, ['pc', 'win', 'windows', 'mac', 'macos', 'darwin', 'linux'], true)) {
            return 'pc';
        }
        if (in_array($clean, ['ios', 'iphone', 'ipad', 'ipados'], true)) {
            return 'ios';
        }
        if (in_array($clean, ['android', 'adr'], true)) {
            return 'android';
        }
        return '';
    }

    public static function formatPlatformLabel(string $platform): string {
        return match (self::normalizeProductPlatform($platform)) {
            'pc' => 'PC (Windows / macOS / Linux)',
            'ios' => 'iOS (iPhone / iPad)',
            'android' => 'Android (APK)',
            default => 'Android + iOS + PC',
        };
    }

    public static function isValidHardwareId(string $hwid): bool {
        $clean = trim($hwid);
        $len = strlen($clean);
        if ($len < 8 || $len > 128) {
            return false;
        }
        $lower = strtolower($clean);
        if (in_array($lower, ['unknown', 'none', 'null', 'undefined', 'default', 'localhost', '00000000', '12345678', 'empty', 'n/a', 'test'], true)) {
            return false;
        }
        return (bool)preg_match('/[A-Za-z0-9]/', $clean);
    }

    public static function vaultFileForProduct(string $productId): string {
        $pid = self::normalizeProductId($productId);
        if ($pid === '') {
            throw new InvalidArgumentException('Invalid product ID');
        }
        return PRODUCTS_VAULTS_DIR . '/' . $pid . '/keys.json';
    }

    public static function getProducts(): array {
        $list = readJsonFile(PRODUCTS_CATALOG_FILE, []);
        return is_array($list) ? array_values($list) : [];
    }

    public static function findProduct(string $productId): ?array {
        $pid = self::normalizeProductId($productId);
        if ($pid === '') {
            return null;
        }
        foreach (self::getProducts() as $p) {
            if (self::normalizeProductId((string)($p['product_id'] ?? '')) === $pid) {
                return $p;
            }
        }
        return null;
    }

    public static function createProduct(array $params): array {
        $name = trim((string)($params['name'] ?? ''));
        if ($name === '') {
            throw new InvalidArgumentException('Vui lòng nhập tên sản phẩm!');
        }
        $pid = 'PRD_' . strtoupper(bin2hex(random_bytes(5)));
        $prefix = self::normalizeKeyPrefix((string)($params['key_prefix'] ?? ''), $name);
        $nowStr = date('Y-m-d H:i:s');
        $product = [
            'product_id' => $pid,
            'name' => $name,
            'key_prefix' => $prefix,
            'platform' => self::normalizeProductPlatform((string)($params['platform'] ?? 'all')),
            'auth_token' => 'PKA_' . bin2hex(random_bytes(20)),
            'enc_key_hex' => bin2hex(random_bytes(32)),
            'hmac_key_hex' => bin2hex(random_bytes(32)),
            'server_open' => !array_key_exists('server_open', $params) || !empty($params['server_open']),
            'bind_hwid' => !array_key_exists('bind_hwid', $params) || !empty($params['bind_hwid']),
            'default_max_devices' => max(0, min(100, intval($params['default_max_devices'] ?? 1))),
            'require_approval' => !empty($params['require_approval']),
            'force_update' => !empty($params['force_update']),
            'min_version' => trim((string)($params['min_version'] ?? '1.0.0')) ?: '1.0.0',
            'latest_version' => trim((string)($params['latest_version'] ?? '1.0.0')) ?: '1.0.0',
            'download_url' => trim((string)($params['download_url'] ?? '')),
            'paused_message' => trim((string)($params['paused_message'] ?? 'Sản phẩm này hiện đang tạm bảo trì. Vui lòng quay lại sau.')),
            'created_at' => $nowStr,
            'updated_at' => $nowStr,
            'last_auth_at' => '',
            'total_auth_requests' => 0,
        ];

        withLockedJson(PRODUCTS_CATALOG_FILE, [], function (&$list, &$dirty) use ($product) {
            if (!is_array($list)) {
                $list = [];
            }
            $list[] = $product;
            $dirty = true;
            return true;
        });

        // Initialize dedicated encrypted key vault directory for this product
        $vaultPath = self::vaultFileForProduct($pid);
        withLockedJson($vaultPath, [], function (&$keys, &$dirty) {
            if (!is_array($keys)) {
                $keys = [];
            }
            $dirty = true;
            return true;
        });
        $htaccess = dirname($vaultPath) . '/.htaccess';
        if (!@is_file($htaccess)) {
            @file_put_contents($htaccess, "Deny from all\n");
        }

        return $product;
    }

    public static function updateProduct(string $productId, array $params): ?array {
        $pid = self::normalizeProductId($productId);
        if ($pid === '') {
            return null;
        }
        return withLockedJson(PRODUCTS_CATALOG_FILE, [], function (&$list, &$dirty) use ($pid, $params) {
            foreach ($list as &$p) {
                if (self::normalizeProductId((string)($p['product_id'] ?? '')) !== $pid) {
                    continue;
                }
                if (isset($params['name']) && trim((string)$params['name']) !== '') {
                    $p['name'] = trim((string)$params['name']);
                }
                if (isset($params['key_prefix'])) {
                    $p['key_prefix'] = self::normalizeKeyPrefix((string)$params['key_prefix'], (string)$p['name']);
                }
                if (isset($params['platform'])) {
                    $p['platform'] = self::normalizeProductPlatform((string)$params['platform']);
                }
                if (array_key_exists('server_open', $params)) {
                    $p['server_open'] = !empty($params['server_open']);
                }
                if (array_key_exists('bind_hwid', $params)) {
                    $p['bind_hwid'] = !empty($params['bind_hwid']);
                }
                if (array_key_exists('default_max_devices', $params)) {
                    $p['default_max_devices'] = max(0, min(100, intval($params['default_max_devices'])));
                }
                if (array_key_exists('require_approval', $params)) {
                    $p['require_approval'] = !empty($params['require_approval']);
                }
                if (array_key_exists('force_update', $params)) {
                    $p['force_update'] = !empty($params['force_update']);
                }
                if (isset($params['min_version'])) {
                    $mv = trim((string)$params['min_version']);
                    if ($mv !== '') {
                        $p['min_version'] = $mv;
                    }
                }
                if (isset($params['latest_version'])) {
                    $lv = trim((string)$params['latest_version']);
                    if ($lv !== '') {
                        $p['latest_version'] = $lv;
                    }
                }
                if (isset($params['download_url'])) {
                    $p['download_url'] = trim((string)$params['download_url']);
                }
                if (isset($params['paused_message'])) {
                    $p['paused_message'] = trim((string)$params['paused_message']);
                }
                $p['updated_at'] = date('Y-m-d H:i:s');
                $dirty = true;
                return $p;
            }
            unset($p);
            return null;
        });
    }

    public static function rotateProductCredentials(string $productId): ?array {
        $pid = self::normalizeProductId($productId);
        if ($pid === '') {
            return null;
        }
        return withLockedJson(PRODUCTS_CATALOG_FILE, [], function (&$list, &$dirty) use ($pid) {
            foreach ($list as &$p) {
                if (self::normalizeProductId((string)($p['product_id'] ?? '')) !== $pid) {
                    continue;
                }
                $p['auth_token'] = 'PKA_' . bin2hex(random_bytes(20));
                $p['enc_key_hex'] = bin2hex(random_bytes(32));
                $p['hmac_key_hex'] = bin2hex(random_bytes(32));
                $p['updated_at'] = date('Y-m-d H:i:s');
                $dirty = true;
                return $p;
            }
            unset($p);
            return null;
        });
    }

    public static function deleteProduct(string $productId): bool {
        $pid = self::normalizeProductId($productId);
        if ($pid === '') {
            return false;
        }
        $removed = withLockedJson(PRODUCTS_CATALOG_FILE, [], function (&$list, &$dirty) use ($pid) {
            $next = [];
            $found = false;
            foreach ($list as $p) {
                if (self::normalizeProductId((string)($p['product_id'] ?? '')) === $pid) {
                    $found = true;
                    continue;
                }
                $next[] = $p;
            }
            if ($found) {
                $list = $next;
                $dirty = true;
            }
            return $found;
        });
        if ($removed) {
            $dir = PRODUCTS_VAULTS_DIR . '/' . $pid;
            if (@is_dir($dir)) {
                foreach (['keys.json', '.keys.json.lock', '.htaccess'] as $fn) {
                    if (@is_file($dir . '/' . $fn)) {
                        @unlink($dir . '/' . $fn);
                    }
                }
                @rmdir($dir);
            }
        }
        return $removed;
    }

    public static function getProductKeys(string $productId): array {
        $vaultPath = self::vaultFileForProduct($productId);
        $keys = readJsonFile($vaultPath, []);
        if (!is_array($keys)) {
            return [];
        }
        foreach ($keys as &$k) {
            normalizeKey($k);
        }
        unset($k);
        return $keys;
    }

    public static function getProductStats(string $productId): array {
        $keys = self::getProductKeys($productId);
        $now = time();
        $total = count($keys);
        $unused = 0;
        $active = 0;
        $devices = 0;
        $pending = 0;
        foreach ($keys as $k) {
            $used = !empty($k['is_used']) || !empty($k['devices']);
            if (!$used && strtolower((string)($k['status'] ?? 'active')) === 'active') {
                $unused++;
            }
            if (isKeyActiveNow($k, $now) || (isKeyPermanentRecord($k) && $used && strtolower((string)($k['status'] ?? 'active')) === 'active')) {
                $active++;
            }
            if (!isKeyDownloadApproved($k)) {
                $pending++;
            }
            $devices += is_array($k['devices'] ?? null) ? count($k['devices']) : 0;
        }
        return [
            'total_keys' => $total,
            'unused_keys' => $unused,
            'active_keys' => $active,
            'connected_devices' => $devices,
            'pending_approval' => $pending,
        ];
    }

    public static function createKeys(array $product, array $params): array {
        $pid = self::normalizeProductId((string)($product['product_id'] ?? ''));
        $vaultPath = self::vaultFileForProduct($pid);
        $duration = trim((string)($params['duration'] ?? '30d'));
        if (!in_array($duration, ['1h', '1d', '7d', '30d', '90d', '365d', 'permanent'], true)) {
            $duration = '30d';
        }
        $role = strtolower(trim((string)($params['role'] ?? 'vip')));
        if (!in_array($role, ['vip', 'member'], true)) {
            $role = 'vip';
        }
        $qty = max(1, min(100, intval($params['quantity'] ?? 1)));
        $defaultMaxDev = max(0, min(100, intval($product['default_max_devices'] ?? 1)));
        $maxDevices = max(0, min(100, intval(array_key_exists('max_devices', $params) ? $params['max_devices'] : $defaultMaxDev)));
        $note = trim((string)($params['note'] ?? ''));
        $approvedDefault = array_key_exists('approved', $params)
            ? !empty($params['approved'])
            : empty($product['require_approval']);

        $prefix = self::normalizeKeyPrefix((string)($product['key_prefix'] ?? ''), (string)($product['name'] ?? 'PRD'));
        $durTok = match ($duration) {
            '1h' => '1H',
            '1d' => '1D',
            '7d' => '7D',
            '30d' => '30D',
            '90d' => '90D',
            '365d' => '1Y',
            'permanent' => 'LIFE',
            default => 'VIP',
        };

        $created = [];
        withLockedJson($vaultPath, [], function (&$keys, &$dirty) use (
            $qty,
            $duration,
            $role,
            $maxDevices,
            $note,
            $approvedDefault,
            $prefix,
            $durTok,
            &$created
        ) {
            if (!is_array($keys)) {
                $keys = [];
            }
            $existingSet = [];
            foreach ($keys as $ex) {
                $existingSet[strtoupper((string)($ex['key'] ?? ''))] = true;
            }
            $nowStr = date('Y-m-d H:i:s');
            for ($i = 0; $i < $qty; $i++) {
                do {
                    $code = $prefix . '-' . $durTok . '-' . strtoupper(bin2hex(random_bytes(2))) . '-' . strtoupper(bin2hex(random_bytes(2)));
                } while (isset($existingSet[$code]));
                $existingSet[$code] = true;
                $keys[] = [
                    'key' => $code,
                    'duration' => $duration,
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
                    'download_approved' => $approvedDefault,
                    'download_approved_at' => $approvedDefault ? $nowStr : null,
                    'download_approved_by' => $approvedDefault ? 'auto' : null,
                    'note' => $note,
                    'created_at' => $nowStr,
                ];
                $created[] = $code;
            }
            $dirty = true;
            return true;
        });

        return $created;
    }

    public static function mutateKey(string $productId, string $keyCode, callable $callback) {
        $vaultPath = self::vaultFileForProduct($productId);
        $needle = strtoupper(trim($keyCode));
        return withLockedJson($vaultPath, [], function (&$keys, &$dirty) use ($needle, $callback) {
            foreach ($keys as $idx => &$k) {
                normalizeKey($k);
                if (strtoupper((string)($k['key'] ?? '')) === $needle) {
                    return $callback($keys, $idx, $k, $dirty);
                }
            }
            unset($k);
            return null;
        });
    }

    public static function buildAiIntegrationPrompt(array $product, string $endpointUrl): string {
        $name = (string)($product['name'] ?? 'Custom Product');
        $pid = (string)($product['product_id'] ?? '');
        $authToken = (string)($product['auth_token'] ?? '');
        $encHex = (string)($product['enc_key_hex'] ?? '');
        $hmacHex = (string)($product['hmac_key_hex'] ?? '');
        $latestVer = (string)($product['latest_version'] ?? '1.0.0');
        $prodPlatform = self::normalizeProductPlatform((string)($product['platform'] ?? 'all'));
        $platformLabel = self::formatPlatformLabel($prodPlatform);
        $defaultMaxDev = max(0, intval($product['default_max_devices'] ?? 1));
        $hwidModeLabel = !empty($product['bind_hwid'])
            ? ('Bật — Ghim cứng ' . ($defaultMaxDev > 0 ? "{$defaultMaxDev} thiết bị/Key" : 'theo giới hạn Key'))
            : 'Tắt';
        $dlUrl = trim((string)($product['download_url'] ?? ''));
        $dlUrlDisplay = $dlUrl !== '' ? $dlUrl : '(Chưa gắn — đọc động từ field download_url trong JSON giải mã)';

        return <<<PROMPT
Hãy tích hợp hệ thống xác thực bản quyền mã hóa PHUCVN ServerKey (Giao thức PKV1: AES-256-GCM + HMAC-SHA256 + Anti-Replay) vào sản phẩm "{$name}".

=== THÔNG TIN KẾT NỐI CỦA SẢN PHẨM ===
- Tên sản phẩm: {$name}
- Nền tảng hỗ trợ: {$platformLabel} (API hỗ trợ đầy đủ Android / iOS / PC)
- Endpoint URL (Mã liên kết API xác thực mã hóa): {$endpointUrl}
- Product ID (product_id): {$pid}
- Mã xác thực (auth_token): {$authToken}
- Khóa mã hóa AES-256-GCM (enc_key_hex, 64 hex = 32 bytes): {$encHex}
- Khóa ký xác thực HMAC-SHA256 (hmac_key_hex, 64 hex = 32 bytes): {$hmacHex}
- Phiên bản mới nhất cấu hình: {$latestVer}
- Chế độ Ghim Thiết Bị (HWID): {$hwidModeLabel}
- Link tải xuống sản phẩm (download_url): {$dlUrlDisplay}

=== QUY TRÌNH MÃ HÓA & XÁC THỰC (PKV1) ===
Mọi request gửi POST JSON (Content-Type: application/json) tới {$endpointUrl}. Không gửi plaintext key/hwid trực tiếp, mà phải mã hóa toàn bộ theo quy tắc dưới đây:

1. Dữ liệu bên trong (Inner Plaintext JSON) trước khi mã hóa:
   - nonce: 12 byte ngẫu nhiên (encode thành 24 ký tự hex thường)
   - ts: Unix timestamp hiện tại (số nguyên giây)
   - challenge: 16 byte ngẫu nhiên (encode thành 32 ký tự hex thường) để chống giả mạo phản hồi
   - Inner JSON:
     {
       "op": "activate",          // "activate" (kích hoạt/mở app), "heartbeat" (kiểm tra định kỳ), hoặc "ping" (check trạng thái server/version/download_url)
       "auth_token": "{$authToken}",
       "key": "<MA_KEY_KHACH_NHAP>",
       "hwid": "<MA_HWID_PHAN_CUNG_CO_DINH_SHA256>",
       "platform": "<pc | android | ios>",
       "version": "{$latestVer}",
       "device_name": "<TEN_MAY_HOAC_MODEL>",
       "challenge": "<32_hex_challenge>"
     }

2. QUY TẮC TẠO HWID CỐ ĐỊNH ĐỂ GHIM CHẶT 1 THIẾT BỊ (BẮT BUỘC CHO ANDROID / iOS / PC):
   Server yêu cầu `hwid` dài >= 8 ký tự (khuyến nghị SHA-256 dạng `PC-<32hex>` / `ADR-<32hex>` / `IOS-<32hex>`). TUYỆT ĐỐI KHÔNG dùng UUID ngẫu nhiên mỗi lần mở app hay xóa file config là đổi HWID:
   - PC Windows: Kết hợp Registry `HKLM\\SOFTWARE\\Microsoft\\Cryptography\\MachineGuid` + CPU `ProcessorId` + `Win32_BaseBoard.SerialNumber` / `Win32_ComputerSystemProduct.UUID` -> SHA-256 -> `"PC-" + sha256[:32]`.
   - PC macOS: Kết hợp `IOPlatformUUID` + `IOPlatformSerialNumber` (`ioreg -rd1 -c IOPlatformExpertDevice`) -> SHA-256 -> `"MAC-" + sha256[:32]`.
   - PC Linux: Kết hợp `/etc/machine-id` + `/sys/class/dmi/id/product_uuid` -> SHA-256 -> `"LNX-" + sha256[:32]`.
   - Android: Kết hợp `Settings.Secure.ANDROID_ID` (SSAID) + `MediaDrm(WIDEVINE_UUID).DEVICE_UNIQUE_ID` (nếu có) + `Build.BRAND/DEVICE/HARDWARE` -> SHA-256 -> `"ADR-" + sha256[:32]`.
   - iOS: Tạo UUID cố định lưu vào Keychain (`kSecAttrAccessibleAfterFirstUnlockThisDeviceOnly`, giữ nguyên cả khi xóa app cài lại) + model máy (`utsname.machine`) -> SHA-256 -> `"IOS-" + sha256[:32]`.
   - Khi 1 Key (mặc định giới hạn 1 thiết bị) đã kích hoạt trên 1 máy PC hoặc điện thoại, mọi máy khác gửi HWID khác lên sẽ bị server chặn (`DEVICE_MISMATCH`) cho tới khi Admin bấm Reset HWID.

3. Mã hóa Request:
   - Key AES = hex2bin("{$encHex}") (32 bytes)
   - Key HMAC = hex2bin("{$hmacHex}") (32 bytes)
   - IV = hex2bin(nonce) (12 bytes)
   - AAD (chuỗi ASCII) = "PKV1|REQ|{$pid}|" + str(ts) + "|" + nonce
   - Mã hóa Inner JSON UTF-8 bằng AES-256-GCM(Key AES, IV, AAD) -> thu được ciphertext bytes (base64 -> ct) và tag 16 bytes (hex thường 32 ký tự -> tag)
   - Chuỗi ký HMAC (ASCII) = AAD + "|" + ct + "|" + tag
   - sig = HMAC-SHA256(Key HMAC, Chuỗi ký HMAC) (hex thường 64 ký tự)
   - Outer Request JSON gửi lên server:
     {
       "v": 1,
       "product_id": "{$pid}",
       "ts": <ts>,
       "nonce": "<24_hex>",
       "ct": "<base64_ciphertext>",
       "tag": "<32_hex_tag>",
       "sig": "<64_hex_hmac>"
     }

3. Giải mã & Xác minh Phản Hồi từ Server (BẮT BUỘC):
   Server trả về JSON:
   { "v": 1, "ok": true/false, "product_id": "{$pid}", "code": "<MA_TRANG_THAI>", "req_nonce": "<24_hex>", "s_nonce": "<24_hex>", "s_ts": <unix_ts>, "ct": "<base64>", "tag": "<32_hex>", "sig": "<64_hex>" }
   Client BẮT BUỘC thực hiện đủ các bước sau mới được tin kết quả:
   - Kiểm tra product_id == "{$pid}", req_nonce == nonce đã gửi, và abs(now - s_ts) <= 300.
   - Tạo res_aad = "PKV1|RES|{$pid}|" + req_nonce + "|" + s_nonce + "|" + str(s_ts) + "|" + code
   - Kiểm tra chữ ký (constant-time): HMAC-SHA256(Key HMAC, res_aad + "|" + ct + "|" + tag) == sig. Nếu sai -> TỪ CHỐI.
   - Giải mã ct bằng AES-256-GCM(Key AES, hex2bin(s_nonce), hex2bin(tag), res_aad) -> JSON nội dung `res`.
   - Kiểm tra `res.challenge == challenge` đã tạo ở bước 1 và `res.req_nonce == nonce`.
   - Chỉ cho phép sử dụng sản phẩm khi `res.valid === true` && `res.code === "OK"` && `res.force_update !== true`.

4. Các trường trong JSON đã giải mã (`res`) và mã `code` cần xử lý UI:
   - `valid` (bool), `status`, `code`, `message` (tiếng Việt mô tả lý do để hiện thẳng lên UI)
   - `duration_label`, `expiry`, `expiry_ts`, `remaining_seconds`, `is_permanent`, `used_devices`, `max_devices`, `bind_hwid`, `supported_platform`
   - `force_update` (bool), `min_version`, `latest_version`, `download_url` (Link tải xuống/cập nhật — hiện nút Tải về/Mở trình duyệt nếu không rỗng)
   - Mã lỗi phổ biến:
     - `OK`: Hợp lệ (hiển thị hạn sử dụng, mở khóa tính năng).
     - `KEY_NOT_FOUND`: Key không tồn tại trong kho riêng của sản phẩm này.
     - `KEY_REVOKED` / `KEY_BANNED`: Key đã bị khóa.
     - `KEY_EXPIRED`: Key đã hết hạn.
     - `KEY_PENDING_APPROVAL`: Key đang chờ Admin duyệt.
     - `DEVICE_MISMATCH`: Key đã ghim cố định cho thiết bị HWID khác (không cho phép dùng trên máy này).
     - `INVALID_HWID` / `MISSING_HWID`: Client gửi thiếu hoặc HWID không hợp lệ.
     - `PLATFORM_NOT_ALLOWED`: Sản phẩm chỉ hỗ trợ nền tảng riêng khác với nền tảng client gửi lên.
     - `PRODUCT_PAUSED`: Sản phẩm đang tạm đóng bảo trì.
     - `FORCE_UPDATE`: Yêu cầu cập nhật phiên bản mới (mở `download_url`).

5. Yêu cầu triển khai trong sản phẩm "{$name}":
   - Ẩn/obfuscate `auth_token`, `enc_key_hex`, `hmac_key_hex` trong code trước khi build bản phát hành.
   - Lưu key đã kích hoạt cục bộ an toàn (Keychain trên iOS, EncryptedSharedPreferences/Keystore trên Android, DPAPI/Credential trên PC) để mở app sau tự xác thực lại bằng chính HWID phần cứng máy đó.
   - Hiện màn hình nhập Key nếu chưa xác thực hoặc Key hết hạn/bị khóa/`DEVICE_MISMATCH`; khi đang chạy định kỳ gọi `op: "heartbeat"` kiểm tra lại trạng thái. Nếu có `download_url` và `force_update` (hoặc người dùng cần tải bản mới), hiển thị nút mở `download_url`.
PROMPT;
    }

    public static function handleHttpRequest(?string $rawInput = null): array {
        $now = time();
        $clientIp = (string)($_SERVER['REMOTE_ADDR'] ?? 'unknown');

        if ($rawInput === null && ($_SERVER['REQUEST_METHOD'] ?? 'GET') !== 'POST') {
            return [405, ['v' => 1, 'ok' => false, 'code' => 'METHOD_NOT_ALLOWED', 'error' => 'Only POST JSON requests are accepted']];
        }

        $raw = $rawInput ?? file_get_contents('php://input');
        if (!is_string($raw) || trim($raw) === '' || strlen($raw) > 65536) {
            return [400, ['v' => 1, 'ok' => false, 'code' => 'BAD_REQUEST', 'error' => 'Empty or oversized JSON payload']];
        }
        $req = json_decode($raw, true);
        if (!is_array($req)) {
            return [400, ['v' => 1, 'ok' => false, 'code' => 'MALFORMED_JSON', 'error' => 'Malformed JSON payload']];
        }

        $v = intval($req['v'] ?? 0);
        $productId = self::normalizeProductId((string)($req['product_id'] ?? ($_GET['p'] ?? '')));
        $ts = intval($req['ts'] ?? 0);
        $nonceHex = strtolower(trim((string)($req['nonce'] ?? '')));
        $ctB64 = trim((string)($req['ct'] ?? ''));
        $tagHex = strtolower(trim((string)($req['tag'] ?? '')));
        $sigHex = strtolower(trim((string)($req['sig'] ?? '')));

        if ($v !== 1 || $productId === '' || $ts <= 0 || !preg_match('/^[0-9a-f]{24}$/', $nonceHex)
            || $ctB64 === '' || !preg_match('/^[0-9a-f]{32}$/', $tagHex) || !preg_match('/^[0-9a-f]{64}$/', $sigHex)) {
            return [400, ['v' => 1, 'ok' => false, 'code' => 'INVALID_ENVELOPE', 'error' => 'Invalid PKV1 encrypted envelope']];
        }

        if (abs($now - $ts) > self::MAX_CLOCK_SKEW) {
            return [403, ['v' => 1, 'ok' => false, 'code' => 'TIMESTAMP_SKEW', 'error' => 'Clock skew or expired request timestamp']];
        }

        if (!self::checkRateLimit("prod_ip:{$clientIp}", 60, 240, 60, $now)) {
            return [429, ['v' => 1, 'ok' => false, 'code' => 'RATE_LIMITED', 'error' => 'Too many requests']];
        }

        $product = self::findProduct($productId);
        if ($product === null) {
            return [404, ['v' => 1, 'ok' => false, 'code' => 'PRODUCT_NOT_FOUND', 'error' => 'Unknown product_id']];
        }

        $encKey = @hex2bin((string)($product['enc_key_hex'] ?? ''));
        $hmacKey = @hex2bin((string)($product['hmac_key_hex'] ?? ''));
        if (!is_string($encKey) || strlen($encKey) !== 32 || !is_string($hmacKey) || strlen($hmacKey) !== 32) {
            return [500, ['v' => 1, 'ok' => false, 'code' => 'PRODUCT_CONFIG_ERROR', 'error' => 'Invalid product cipher config']];
        }

        $reqAad = "PKV1|REQ|{$productId}|{$ts}|{$nonceHex}";
        $expectedSig = hash_hmac('sha256', "{$reqAad}|{$ctB64}|{$tagHex}", $hmacKey);
        if (!hash_equals($expectedSig, $sigHex)) {
            addLog('PROD_SIG_FAIL', $productId, 'Invalid PKV1 HMAC signature', $clientIp);
            return [403, ['v' => 1, 'ok' => false, 'code' => 'SIGNATURE_INVALID', 'error' => 'Invalid request signature']];
        }

        if (!self::checkAndRecordNonce("prod:{$productId}:{$nonceHex}", $now)) {
            addLog('PROD_REPLAY', $productId, 'Replay nonce rejected', $clientIp);
            return [403, ['v' => 1, 'ok' => false, 'code' => 'REPLAY_REJECTED', 'error' => 'Replay nonce detected']];
        }

        $ctRaw = base64_decode($ctB64, true);
        if ($ctRaw === false || $ctRaw === '') {
            return [400, ['v' => 1, 'ok' => false, 'code' => 'BAD_CIPHERTEXT', 'error' => 'Invalid base64 ciphertext']];
        }
        $pt = openssl_decrypt($ctRaw, 'aes-256-gcm', $encKey, OPENSSL_RAW_DATA, hex2bin($nonceHex), hex2bin($tagHex), $reqAad);
        if (!is_string($pt)) {
            addLog('PROD_DECRYPT_FAIL', $productId, 'AES-GCM decrypt failed', $clientIp);
            return [403, ['v' => 1, 'ok' => false, 'code' => 'DECRYPT_FAILED', 'error' => 'Ciphertext authentication failed']];
        }
        $inner = json_decode($pt, true);
        if (!is_array($inner)) {
            return [400, ['v' => 1, 'ok' => false, 'code' => 'BAD_INNER_JSON', 'error' => 'Malformed decrypted JSON']];
        }

        $providedToken = trim((string)($inner['auth_token'] ?? ''));
        if ($providedToken === '' || !hash_equals((string)($product['auth_token'] ?? ''), $providedToken)) {
            addLog('PROD_TOKEN_FAIL', $productId, 'Invalid product auth_token', $clientIp);
            return [403, ['v' => 1, 'ok' => false, 'code' => 'AUTH_TOKEN_INVALID', 'error' => 'Invalid product auth_token']];
        }

        $op = strtolower(trim((string)($inner['op'] ?? 'activate')));
        $rawKey = strtoupper(trim((string)($inner['key'] ?? '')));
        $hwid = preg_replace('/[\r\n\t]/', '', trim((string)($inner['hwid'] ?? '')));
        $clientPlatform = self::normalizeClientPlatform((string)($inner['platform'] ?? ''));
        $clientVer = trim((string)($inner['version'] ?? '1.0.0'));
        $deviceName = preg_replace('/[^\x20-\x7E]/', '', substr(trim((string)($inner['device_name'] ?? '')), 0, 80));
        $challenge = trim((string)($inner['challenge'] ?? ''));
        $prodPlatform = self::normalizeProductPlatform((string)($product['platform'] ?? 'all'));
        $bindHwid = !empty($product['bind_hwid']);

        $sendEncrypted = static function (int $httpStatus, bool $valid, string $statusStr, string $code, string $message, array $extra = []) use (
            $product,
            $productId,
            $nonceHex,
            $challenge,
            $encKey,
            $hmacKey,
            $bindHwid,
            $prodPlatform
        ): array {
            $sTs = time();
            $sNonce = random_bytes(12);
            $sNonceHex = bin2hex($sNonce);
            $resAad = "PKV1|RES|{$productId}|{$nonceHex}|{$sNonceHex}|{$sTs}|{$code}";
            $payload = array_merge([
                'valid' => $valid,
                'status' => $statusStr,
                'code' => $code,
                'message' => $message,
                'product_id' => $productId,
                'product_name' => (string)($product['name'] ?? ''),
                'supported_platform' => $prodPlatform,
                'bind_hwid' => $bindHwid,
                'challenge' => $challenge,
                'req_nonce' => $nonceHex,
                'key_masked' => '',
                'duration' => '',
                'duration_label' => '',
                'expiry' => '',
                'expiry_ts' => 0,
                'remaining_seconds' => 0,
                'is_permanent' => false,
                'used_devices' => 0,
                'max_devices' => 0,
                'force_update' => false,
                'min_version' => (string)($product['min_version'] ?? '1.0.0'),
                'latest_version' => (string)($product['latest_version'] ?? '1.0.0'),
                'download_url' => (string)($product['download_url'] ?? ''),
                'server_ts' => $sTs,
            ], $extra);

            $ptOut = json_encode($payload, JSON_UNESCAPED_SLASHES | JSON_UNESCAPED_UNICODE);
            $tagOut = '';
            $ctOut = openssl_encrypt($ptOut, 'aes-256-gcm', $encKey, OPENSSL_RAW_DATA, $sNonce, $tagOut, $resAad, 16);
            $ctOutB64 = base64_encode((string)$ctOut);
            $tagOutHex = bin2hex($tagOut);
            $sigOut = hash_hmac('sha256', "{$resAad}|{$ctOutB64}|{$tagOutHex}", $hmacKey);

            return [$httpStatus, [
                'v' => 1,
                'ok' => $valid,
                'product_id' => $productId,
                'code' => $code,
                'req_nonce' => $nonceHex,
                's_nonce' => $sNonceHex,
                's_ts' => $sTs,
                'ct' => $ctOutB64,
                'tag' => $tagOutHex,
                'sig' => $sigOut,
            ]];
        };

        // 1. Product kill-switch check
        if (empty($product['server_open'])) {
            $pausedMsg = trim((string)($product['paused_message'] ?? '')) ?: 'Sản phẩm hiện đang tạm bảo trì.';
            return $sendEncrypted(200, false, 'paused', 'PRODUCT_PAUSED', $pausedMsg);
        }

        // 2. Per-product force update check
        $minVer = trim((string)($product['min_version'] ?? '1.0.0'));
        $latestVer = trim((string)($product['latest_version'] ?? '1.0.0'));
        $outdated = ($minVer !== '' && self::compareSemver($clientVer, $minVer) < 0);
        $forceNow = $outdated || (!empty($product['force_update']) && $latestVer !== '' && self::compareSemver($clientVer, $latestVer) < 0);
        if ($forceNow) {
            return $sendEncrypted(
                200,
                false,
                'force_update',
                'FORCE_UPDATE',
                "Phiên bản {$clientVer} đã cũ. Vui lòng cập nhật lên bản {$latestVer}.",
                ['force_update' => true]
            );
        }

        if ($op === 'ping' || $op === 'info') {
            self::touchProductUsage($productId);
            return $sendEncrypted(200, true, 'open', 'OK', 'Kết nối ServerKey sản phẩm thành công.');
        }

        if ($prodPlatform !== 'all' && $clientPlatform !== '' && $clientPlatform !== $prodPlatform) {
            return $sendEncrypted(
                200,
                false,
                'platform_blocked',
                'PLATFORM_NOT_ALLOWED',
                'Sản phẩm này chỉ hỗ trợ nền tảng ' . self::formatPlatformLabel($prodPlatform) . '.'
            );
        }

        if ($rawKey === '') {
            return $sendEncrypted(200, false, 'invalid', 'MISSING_KEY', 'Vui lòng nhập mã Key bản quyền.');
        }
        if ($bindHwid && $hwid === '') {
            return $sendEncrypted(200, false, 'invalid', 'MISSING_HWID', 'Thiếu mã thiết bị (HWID).');
        }
        if ($bindHwid && !self::isValidHardwareId($hwid)) {
            return $sendEncrypted(200, false, 'invalid', 'INVALID_HWID', 'Mã thiết bị HWID không hợp lệ (cần mã phần cứng cố định >= 8 ký tự).');
        }

        // 3. Verify Key inside THIS product's isolated vault
        $vaultPath = self::vaultFileForProduct($productId);
        $nowStr = date('Y-m-d H:i:s', $now);
        $verifyRes = withLockedJson($vaultPath, [], function (&$keys, &$dirty) use (
            $rawKey,
            $hwid,
            $clientPlatform,
            $deviceName,
            $clientIp,
            $bindHwid,
            $now,
            $nowStr,
            $product
        ) {
            foreach ($keys as &$k) {
                normalizeKey($k);
                if (strtoupper((string)($k['key'] ?? '')) !== $rawKey) {
                    continue;
                }

                $status = strtolower(trim((string)($k['status'] ?? 'active')));
                if (in_array($status, ['revoked', 'banned', 'disabled'], true) || !empty($k['is_banned'])) {
                    return ['valid' => false, 'code' => 'KEY_REVOKED', 'msg' => 'Mã Key này đã bị khóa hoặc thu hồi.', 'key' => $k];
                }

                if (!empty($product['require_approval']) && !isKeyDownloadApproved($k)) {
                    return ['valid' => false, 'code' => 'KEY_PENDING_APPROVAL', 'msg' => 'Key đang chờ Admin duyệt kích hoạt.', 'key' => $k];
                }

                $isPermanent = isKeyPermanentRecord($k);
                $bonusSecs = intval($k['bonus_seconds'] ?? 0);
                $expiryTs = resolveKeyExpiryTs($k);

                if (!$isPermanent && (!empty($k['is_used']) || !empty($k['devices'])) && $expiryTs > 0 && $now > $expiryTs) {
                    return ['valid' => false, 'code' => 'KEY_EXPIRED', 'msg' => 'Mã Key đã hết hạn sử dụng.', 'key' => $k];
                }

                // HWID Check & Activation
                $devices = is_array($k['devices'] ?? null) ? $k['devices'] : [];
                $defaultProdMax = max(0, intval($product['default_max_devices'] ?? 1));
                $maxDevices = max(0, intval($k['max_devices'] ?? $defaultProdMax));
                if ($bindHwid && $maxDevices === 0 && $defaultProdMax > 0) {
                    $maxDevices = $defaultProdMax;
                    $k['max_devices'] = $maxDevices;
                    $dirty = true;
                }
                $matchedIdx = null;
                if ($hwid !== '') {
                    foreach ($devices as $idx => $dev) {
                        if (strcasecmp(trim((string)($dev['hwid'] ?? '')), $hwid) === 0) {
                            $matchedIdx = $idx;
                            break;
                        }
                    }
                }

                if ($bindHwid && $matchedIdx === null && $maxDevices > 0 && count($devices) >= $maxDevices) {
                    return [
                        'valid' => false,
                        'code' => 'DEVICE_MISMATCH',
                        'msg' => "Key đã ghim cố định cho {$maxDevices} thiết bị HWID khác.",
                        'key' => $k,
                    ];
                }

                $isFirstUse = empty($k['is_used']) && empty($devices);
                if ($isFirstUse) {
                    $k['is_used'] = true;
                    $k['used_at'] = $nowStr;
                    $k['used_by'] = $hwid !== '' ? $hwid : 'product-client';
                    if ($isPermanent) {
                        $k['expiry_date'] = 'permanent';
                        $k['expiry_ts'] = 0;
                    } else {
                        $durSecs = keyDurationSeconds((string)($k['duration'] ?? '30d')) ?? (30 * 86400);
                        $newExp = max($now + 60, $now + $durSecs + $bonusSecs);
                        $k['expiry_ts'] = $newExp;
                        $k['expiry_date'] = date('Y-m-d H:i:s', $newExp);
                    }
                    $dirty = true;
                }

                if ($hwid !== '') {
                    if ($matchedIdx !== null) {
                        $devices[$matchedIdx]['last_seen'] = $nowStr;
                        $devices[$matchedIdx]['ip'] = $clientIp;
                        if ($clientPlatform !== '') {
                            $devices[$matchedIdx]['platform'] = $clientPlatform;
                        }
                        if ($deviceName !== '') {
                            $devices[$matchedIdx]['device_name'] = $deviceName;
                        }
                    } elseif (!$bindHwid || $maxDevices === 0 || count($devices) < $maxDevices) {
                        $devices[] = [
                            'hwid' => $hwid,
                            'platform' => $clientPlatform,
                            'device_name' => $deviceName,
                            'activated_at' => $nowStr,
                            'last_seen' => $nowStr,
                            'ip' => $clientIp,
                        ];
                    }
                    $k['devices'] = $devices;
                    $k['hwid'] = $devices[0]['hwid'] ?? $hwid;
                    $dirty = true;
                }

                $finalExpTs = $isPermanent ? 0 : resolveKeyExpiryTs($k);
                if (!$isPermanent && $finalExpTs > 0 && $now > $finalExpTs) {
                    return ['valid' => false, 'code' => 'KEY_EXPIRED', 'msg' => 'Mã Key đã hết hạn sử dụng.', 'key' => $k];
                }

                return ['valid' => true, 'code' => 'OK', 'msg' => 'Xác thực bản quyền thành công!', 'key' => $k];
            }
            unset($k);
            return ['valid' => false, 'code' => 'KEY_NOT_FOUND', 'msg' => 'Mã Key không tồn tại trong kho sản phẩm này.', 'key' => null];
        });

        self::touchProductUsage($productId);

        $keyRec = is_array($verifyRes['key'] ?? null) ? $verifyRes['key'] : [];
        $masked = self::maskKeyCode($rawKey);
        $durStr = (string)($keyRec['duration'] ?? '');
        $durLabel = $durStr !== '' ? formatDurationLabel($durStr) : '';
        $isPerm = !empty($keyRec) && isKeyPermanentRecord($keyRec);
        $expTs = (!empty($keyRec) && !$isPerm) ? resolveKeyExpiryTs($keyRec) : 0;
        $remSecs = ($expTs > $now) ? ($expTs - $now) : 0;
        $expText = $isPerm ? 'Vĩnh Viễn' : ($expTs > 0 ? date('Y-m-d H:i:s', $expTs) : '');
        $usedDevCnt = is_array($keyRec['devices'] ?? null) ? count($keyRec['devices']) : 0;
        $maxDev = intval($keyRec['max_devices'] ?? 0);

        if (empty($verifyRes['valid'])) {
            addLog('PROD_AUTH_FAIL', $masked ?: $productId, "{$productId}: {$verifyRes['code']}", $clientIp, $hwid);
            return $sendEncrypted(200, false, strtolower((string)$verifyRes['code']), (string)$verifyRes['code'], (string)$verifyRes['msg'], [
                'key_masked' => $masked,
                'duration' => $durStr,
                'duration_label' => $durLabel,
                'expiry' => $expText,
                'expiry_ts' => $expTs,
                'remaining_seconds' => $remSecs,
                'is_permanent' => $isPerm,
                'used_devices' => $usedDevCnt,
                'max_devices' => $maxDev,
            ]);
        }

        addLog('PROD_AUTH_OK', $masked, "{$productId} ({$product['name']})", $clientIp, $hwid);
        return $sendEncrypted(200, true, 'active', 'OK', (string)$verifyRes['msg'], [
            'key_masked' => $masked,
            'duration' => $durStr,
            'duration_label' => $durLabel,
            'expiry' => $expText,
            'expiry_ts' => $expTs,
            'remaining_seconds' => $remSecs,
            'is_permanent' => $isPerm,
            'used_devices' => $usedDevCnt,
            'max_devices' => $maxDev,
        ]);
    }

    private static function compareSemver(string $a, string $b): int {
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

    private static function touchProductUsage(string $productId): void {
        withLockedJson(PRODUCTS_CATALOG_FILE, [], function (&$list, &$dirty) use ($productId) {
            foreach ($list as &$p) {
                if (self::normalizeProductId((string)($p['product_id'] ?? '')) === $productId) {
                    $p['last_auth_at'] = date('Y-m-d H:i:s');
                    $p['total_auth_requests'] = intval($p['total_auth_requests'] ?? 0) + 1;
                    $dirty = true;
                    break;
                }
            }
            unset($p);
            return true;
        });
    }

    private static function maskKeyCode(string $raw): string {
        $len = strlen($raw);
        if ($len === 0) return '';
        if ($len <= 8) return str_repeat('*', $len);
        return substr($raw, 0, 4) . '****' . substr($raw, -4);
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

    private static function checkAndRecordNonce(string $nonceKey, int $now): bool {
        return withLockedJson(NONCES_FILE, [], function (&$nonces, &$dirty) use ($nonceKey, $now) {
            foreach ($nonces as $k => $exp) {
                if (intval($exp) <= $now) {
                    unset($nonces[$k]);
                    $dirty = true;
                }
            }
            if (isset($nonces[$nonceKey])) {
                return false;
            }
            $nonces[$nonceKey] = $now + self::MAX_CLOCK_SKEW + 120;
            $dirty = true;
            return true;
        });
    }
}
