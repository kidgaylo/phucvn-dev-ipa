<?php
/**
 * PHUCVN IPA DEV - Hardened Core Configuration, Env Loader & Atomic Storage Layer
 */

if (session_status() === PHP_SESSION_NONE && PHP_SAPI !== 'cli') {
    $isHttps = (!empty($_SERVER['HTTPS']) && $_SERVER['HTTPS'] !== 'off')
        || (($_SERVER['SERVER_PORT'] ?? '') == 443);
    @session_set_cookie_params([
        'lifetime' => 0,
        'path' => '/',
        'httponly' => true,
        'secure' => $isHttps,
        'samesite' => 'Strict',
    ]);
    @session_start();
}

date_default_timezone_set('Asia/Ho_Chi_Minh');

/**
 * Loads key=value pairs from .env outside web root first, without overriding OS environment.
 */
function loadServerEnv(): array {
    static $cache = null;
    if ($cache !== null) {
        return $cache;
    }
    $vars = [];
    $candidates = array_filter([
        getenv('SERVERKEY_ENV_FILE') ?: null,
        dirname(__DIR__) . '/.env',
        dirname(__DIR__, 2) . '/.env',
        '/etc/phucvn3105/.env',
        __DIR__ . '/.env',
    ]);
    foreach ($candidates as $path) {
        if ($path && @is_file($path) && @is_readable($path)) {
            $lines = @file($path, FILE_IGNORE_NEW_LINES | FILE_SKIP_EMPTY_LINES);
            if (is_array($lines)) {
                foreach ($lines as $line) {
                    $line = trim($line);
                    if ($line === '' || str_starts_with($line, '#') || !str_contains($line, '=')) {
                        continue;
                    }
                    [$k, $v] = explode('=', $line, 2);
                    $k = trim($k);
                    $v = trim($v);
                    if (strlen($v) >= 2 && (($v[0] === '"' && $v[-1] === '"') || ($v[0] === "'" && $v[-1] === "'"))) {
                        $v = substr($v, 1, -1);
                    }
                    $vars[$k] = $v;
                }
            }
            break;
        }
    }
    foreach ($_ENV as $k => $v) {
        if (is_string($v)) {
            $vars[$k] = $v;
        }
    }
    foreach ($vars as $k => $v) {
        $ev = getenv($k);
        if ($ev !== false) {
            $vars[$k] = $ev;
        }
    }
    $cache = $vars;
    return $cache;
}

function envValue(string $key, string $default = ''): string {
    $ev = getenv($key);
    if ($ev !== false) {
        return (string)$ev;
    }
    $env = loadServerEnv();
    return isset($env[$key]) ? (string)$env[$key] : $default;
}

$configuredDataDir = envValue('SERVERKEY_DATA_DIR', '');
if ($configuredDataDir === '') {
    $outsideDefault = dirname(__DIR__) . '/phucvn_data';
    $configuredDataDir = @is_dir($outsideDefault) ? $outsideDefault : (__DIR__ . '/data');
}

define('DATA_DIR', rtrim($configuredDataDir, '/\\'));
define('USERS_FILE', DATA_DIR . '/users.json');
define('KEYS_FILE', DATA_DIR . '/keys.json');
define('SETTINGS_FILE', DATA_DIR . '/settings.json');
define('LOGS_FILE', DATA_DIR . '/logs.json');
define('MANIFESTS_FILE', DATA_DIR . '/build_manifests.json');
define('UNRECOGNIZED_BUILDS_FILE', DATA_DIR . '/unrecognized_builds.json');
define('NONCES_FILE', DATA_DIR . '/api_nonces.json');
define('RATE_LIMITS_FILE', DATA_DIR . '/rate_limits.json');
define('LOGIN_LIMITS_FILE', DATA_DIR . '/login_limits.json');
define('BANNED_DEVICES_FILE', DATA_DIR . '/banned_devices.json');
define('APPROVED_DEVICES_FILE', DATA_DIR . '/approved_devices.json');
define('MASTER_SESSION_FILE', DATA_DIR . '/master_session.json');
define('CUSTOM_PRESETS_DIR', DATA_DIR . '/custom_presets');
define('PRODUCTS_CATALOG_FILE', DATA_DIR . '/products_catalog.json');
define('PRODUCTS_VAULTS_DIR', DATA_DIR . '/products');
define('APP_THEME_DIR', DATA_DIR . '/app_theme');

if (!file_exists(DATA_DIR)) {
    @mkdir(DATA_DIR, 0750, true);
}
if (!file_exists(DATA_DIR . '/.htaccess')) {
    @file_put_contents(
        DATA_DIR . '/.htaccess',
        "<IfModule mod_authz_core.c>\n    Require all denied\n</IfModule>\n<IfModule !mod_authz_core.c>\n    Order allow,deny\n    Deny from all\n</IfModule>\n"
    );
}
if (!file_exists(CUSTOM_PRESETS_DIR)) {
    @mkdir(CUSTOM_PRESETS_DIR, 0750, true);
    @file_put_contents(CUSTOM_PRESETS_DIR . '/.htaccess', "Deny from all\n");
}
if (!file_exists(PRODUCTS_VAULTS_DIR)) {
    @mkdir(PRODUCTS_VAULTS_DIR, 0750, true);
    @file_put_contents(PRODUCTS_VAULTS_DIR . '/.htaccess', "Deny from all\n");
}
if (!file_exists(APP_THEME_DIR)) {
    @mkdir(APP_THEME_DIR, 0750, true);
    @file_put_contents(APP_THEME_DIR . '/.htaccess', "Deny from all\n");
}

/**
 * Derives the 32-byte key used to encrypt keys.json at rest in PHP RAM/disk.
 * Never depends on mutable admin passwords and never writes plaintext keys into data/keys.json.
 */
function resolveKeysVaultCipherKey(): string {
    static $cached = null;
    if (is_string($cached) && strlen($cached) === 32) {
        return $cached;
    }
    $explicitHex = strtolower(trim(envValue('KEYS_VAULT_KEY_HEX', '')));
    if (preg_match('/^[0-9a-f]{64}$/', $explicitHex)) {
        $bin = @hex2bin($explicitHex);
        if (is_string($bin) && strlen($bin) === 32) {
            $cached = $bin;
            return $cached;
        }
    }
    $parts = [];
    foreach (['SERVER_X25519_PRIV_HEX', 'SERVER_ED25519_PRIV_HEX', 'BUNDLE_PATCH_MASTER_KEY_HEX', 'PRE_SHARED_PEPPER', 'CI_SYNC_SECRET'] as $envName) {
        $v = trim(envValue($envName, ''));
        if ($v !== '' && !str_starts_with($v, 'REPLACE_WITH_')) {
            $parts[] = $envName . '=' . $v;
        }
    }
    if (!empty($parts)) {
        $cached = hash('sha256', '3105-KEYS-VAULT-V1|' . implode('|', $parts), true);
        return $cached;
    }
    $keyFile = DATA_DIR . '/.keys_vault.key';
    if (@is_file($keyFile)) {
        $rawHex = strtolower(trim((string)@file_get_contents($keyFile)));
        if (preg_match('/^[0-9a-f]{64}$/', $rawHex)) {
            $bin = @hex2bin($rawHex);
            if (is_string($bin) && strlen($bin) === 32) {
                $cached = $bin;
                return $cached;
            }
        }
    }
    if (!file_exists(DATA_DIR)) {
        @mkdir(DATA_DIR, 0750, true);
    }
    $newHex = bin2hex(random_bytes(32));
    @file_put_contents($keyFile, $newHex, LOCK_EX);
    @chmod($keyFile, 0600);
    $cached = hex2bin($newHex);
    return $cached;
}

function isEncryptedKeysVaultEnvelope($decoded): bool {
    return is_array($decoded)
        && isset($decoded['enc_v'], $decoded['ct'])
        && intval($decoded['enc_v']) === 1
        && is_string($decoded['ct']);
}

function encryptKeysVaultPayload(array $keysList): string {
    $plainJson = json_encode(array_values($keysList), JSON_UNESCAPED_UNICODE | JSON_UNESCAPED_SLASHES);
    if (!is_string($plainJson)) {
        $plainJson = '[]';
    }
    $key32 = resolveKeysVaultCipherKey();
    $aad = '3105-KEYS-VAULT-V1';

    if (function_exists('sodium_crypto_aead_xchacha20poly1305_ietf_encrypt')) {
        $nonce = random_bytes(24);
        $ct = sodium_crypto_aead_xchacha20poly1305_ietf_encrypt($plainJson, $aad, $nonce, $key32);
        $envelope = [
            'enc_v' => 1,
            'alg' => 'xchacha20poly1305',
            'nonce' => bin2hex($nonce),
            'ct' => base64_encode($ct),
        ];
        return json_encode($envelope, JSON_PRETTY_PRINT | JSON_UNESCAPED_SLASHES);
    }

    if (function_exists('openssl_encrypt')) {
        $iv = random_bytes(12);
        $tag = '';
        $ct = openssl_encrypt($plainJson, 'aes-256-gcm', $key32, OPENSSL_RAW_DATA, $iv, $tag, $aad);
        if (is_string($ct)) {
            $envelope = [
                'enc_v' => 1,
                'alg' => 'aes-256-gcm',
                'nonce' => bin2hex($iv),
                'tag' => bin2hex($tag),
                'ct' => base64_encode($ct),
            ];
            return json_encode($envelope, JSON_PRETTY_PRINT | JSON_UNESCAPED_SLASHES);
        }
    }

    throw new RuntimeException('No authenticated cipher (sodium/openssl) available to encrypt keys vault.');
}

function resolveKeysVaultCandidateKeys(): array {
    $candidates = [];
    $primary = resolveKeysVaultCipherKey();
    $candidates[] = $primary;

    $keyFile = DATA_DIR . '/.keys_vault.key';
    if (@is_file($keyFile)) {
        $rawHex = strtolower(trim((string)@file_get_contents($keyFile)));
        if (preg_match('/^[0-9a-f]{64}$/', $rawHex)) {
            $bin = @hex2bin($rawHex);
            if (is_string($bin) && strlen($bin) === 32 && !hash_equals($primary, $bin)) {
                $candidates[] = $bin;
            }
        }
    }
    return $candidates;
}

function decryptKeysVaultEnvelope(array $envelope, ?bool &$usedFallback = null): array {
    $usedFallback = false;
    $alg = strtolower(trim((string)($envelope['alg'] ?? 'xchacha20poly1305')));
    $nonceHex = strtolower(trim((string)($envelope['nonce'] ?? '')));
    $ctB64 = (string)($envelope['ct'] ?? '');
    $ctRaw = base64_decode($ctB64, true);
    if ($ctRaw === false || $ctRaw === '') {
        throw new RuntimeException('Corrupted encrypted keys vault ciphertext.');
    }
    $aad = '3105-KEYS-VAULT-V1';

    foreach (resolveKeysVaultCandidateKeys() as $idx => $key32) {
        $pt = false;
        if ($alg === 'xchacha20poly1305' && function_exists('sodium_crypto_aead_xchacha20poly1305_ietf_decrypt')) {
            if (!preg_match('/^[0-9a-f]{48}$/', $nonceHex)) {
                throw new RuntimeException('Invalid keys vault nonce.');
            }
            $pt = sodium_crypto_aead_xchacha20poly1305_ietf_decrypt($ctRaw, $aad, hex2bin($nonceHex), $key32);
        } elseif ($alg === 'aes-256-gcm' && function_exists('openssl_decrypt')) {
            $tagHex = strtolower(trim((string)($envelope['tag'] ?? '')));
            if (!preg_match('/^[0-9a-f]{24}$/', $nonceHex) || !preg_match('/^[0-9a-f]{32}$/', $tagHex)) {
                throw new RuntimeException('Invalid keys vault GCM parameters.');
            }
            $pt = openssl_decrypt($ctRaw, 'aes-256-gcm', $key32, OPENSSL_RAW_DATA, hex2bin($nonceHex), hex2bin($tagHex), $aad);
        } else {
            throw new RuntimeException('Unsupported keys vault encryption algorithm: ' . $alg);
        }

        if (is_string($pt)) {
            $parsed = json_decode($pt, true);
            if (!is_array($parsed)) {
                throw new RuntimeException('Decrypted keys vault JSON is invalid.');
            }
            $usedFallback = ($idx > 0);
            return $parsed;
        }
    }

    throw new RuntimeException('Failed to decrypt keys vault with current server key.');
}

function isKeysVaultEncryptedOnDisk(): bool {
    if (!@is_file(KEYS_FILE)) {
        return false;
    }
    $raw = @file_get_contents(KEYS_FILE);
    if (!is_string($raw) || trim($raw) === '') {
        return false;
    }
    $decoded = json_decode($raw, true);
    return isEncryptedKeysVaultEnvelope($decoded);
}

/**
 * Identifies whether a JSON path holds an encrypted license key vault.
 */
function isEncryptedVaultPath(string $path): bool {
    if ($path === KEYS_FILE) {
        return true;
    }
    $normPath = str_replace('\\', '/', $path);
    $normBase = rtrim(str_replace('\\', '/', PRODUCTS_VAULTS_DIR), '/') . '/';
    return str_starts_with($normPath, $normBase) && str_ends_with($normPath, '/keys.json');
}

/**
 * Executes an atomic read-modify-write callback guarded by an exclusive flock.
 */
function withLockedJson(string $path, $default, callable $mutator) {
    $dir = dirname($path);
    if (!file_exists($dir)) {
        @mkdir($dir, 0750, true);
    }
    $isKeysVault = isEncryptedVaultPath($path);
    $lockPath = $dir . '/.' . basename($path) . '.lock';
    $lockFp = @fopen($lockPath, 'c+');
    if ($lockFp) {
        @flock($lockFp, LOCK_EX);
    }
    try {
        $current = $default;
        $needsPlaintextUpgrade = false;
        if (@is_file($path)) {
            $raw = @file_get_contents($path);
            if ($raw !== false && trim($raw) !== '') {
                $decoded = json_decode($raw, true);
                if (is_array($decoded)) {
                    if ($isKeysVault) {
                        if (isEncryptedKeysVaultEnvelope($decoded)) {
                            $usedFallback = false;
                            $current = decryptKeysVaultEnvelope($decoded, $usedFallback);
                            if ($usedFallback) {
                                $needsPlaintextUpgrade = true;
                            }
                        } else {
                            $current = $decoded;
                            $needsPlaintextUpgrade = true;
                        }
                    } else {
                        $current = $decoded;
                    }
                }
            }
        }
        $dirty = false;
        $result = $mutator($current, $dirty);
        if ($dirty || ($isKeysVault && $needsPlaintextUpgrade)) {
            $tmp = $path . '.tmp.' . getmypid();
            $json = $isKeysVault
                ? encryptKeysVaultPayload(is_array($current) ? $current : [])
                : json_encode($current, JSON_PRETTY_PRINT | JSON_UNESCAPED_UNICODE | JSON_UNESCAPED_SLASHES);
            if (@file_put_contents($tmp, $json, LOCK_EX) !== false) {
                @chmod($tmp, 0640);
                @rename($tmp, $path);
            }
        }
        return $result;
    } finally {
        if ($lockFp) {
            @flock($lockFp, LOCK_UN);
            @fclose($lockFp);
        }
    }
}

function readJsonFile($path, $default = []) {
    return withLockedJson((string)$path, $default, function ($cur) {
        return $cur;
    });
}

function writeJsonFile($path, $data) {
    return withLockedJson((string)$path, $data, function (&$cur, &$dirty) use ($data) {
        $cur = $data;
        $dirty = true;
        return true;
    });
}

function defaultFakeLagConfig(): array {
    return [
        'config_version' => 4,
        'min_game_port' => 10000,
        'max_game_port' => 65535,
        'bypass_ports' => [53, 80, 123, 443, 853, 1900, 5353, 8080, 8443],
        'max_held_packets' => 1800,
        'max_udp_peers' => 96,
        'freeze_min_out_len' => 24,
        'freeze_hold_inbound' => true,
        'freeze_min_in_len' => 24,
        'tele_min_out_len' => 40,
        'tele_hold_overflow' => true,
        'tele_burst_batch_size' => 4,
        'ghost_min_out_len' => 45,
        'ghost_max_out_len' => 300,
        'ghost_pulse_enabled' => false,
        'ghost_hold_ms' => 650,
        'ghost_release_ms' => 180,
        'flush_delay_short_ms' => 5,
        'flush_delay_long_ms' => 4,
        'flush_long_threshold' => 60,
        'burst_drop_min_in_len' => 24,
        'burst_drop_max_in_len' => 180,
        'burst_drop_tail_ms' => 250,
        'inbound_flush_tail_count' => 24,
        'tunnel_mtu' => 1500,
        'dns_servers' => ['8.8.8.8', '1.1.1.1'],
        'force_disable_ipv6' => false,
        'max_session_count' => 128,
        'connect_timeout_ms' => 10000,
        'rw_timeout_ms' => 60000,
        'double_press_window_ms' => 280,
    ];
}

function resolveFakeLagConfig(array $settings): array {
    $def = defaultFakeLagConfig();
    $raw = (isset($settings['fakelag_config']) && is_array($settings['fakelag_config']))
        ? $settings['fakelag_config']
        : [];
    $clamp = static fn($v, int $min, int $max, int $fallback): int =>
        max($min, min($max, is_numeric($v) ? intval($v) : $fallback));

    $bypassPorts = $def['bypass_ports'];
    if (isset($raw['bypass_ports']) && is_array($raw['bypass_ports'])) {
        $parsed = [];
        foreach ($raw['bypass_ports'] as $p) {
            $pi = intval($p);
            if ($pi >= 1 && $pi <= 65535) {
                $parsed[] = $pi;
            }
        }
        $bypassPorts = array_values(array_unique($parsed));
    }

    $dnsServers = $def['dns_servers'];
    if (isset($raw['dns_servers']) && is_array($raw['dns_servers'])) {
        $parsedDns = [];
        foreach ($raw['dns_servers'] as $d) {
            $ds = trim((string)$d);
            if ($ds !== '' && filter_var($ds, FILTER_VALIDATE_IP) !== false) {
                $parsedDns[] = $ds;
            }
        }
        if (!empty($parsedDns)) {
            $dnsServers = array_values(array_unique($parsedDns));
        }
    }

    $minGamePort = $clamp($raw['min_game_port'] ?? $def['min_game_port'], 1, 65535, $def['min_game_port']);
    $maxGamePort = $clamp($raw['max_game_port'] ?? $def['max_game_port'], $minGamePort, 65535, max($minGamePort, $def['max_game_port']));
    $ghostMin = $clamp($raw['ghost_min_out_len'] ?? $def['ghost_min_out_len'], 0, 1500, $def['ghost_min_out_len']);
    $ghostMax = $clamp($raw['ghost_max_out_len'] ?? $def['ghost_max_out_len'], $ghostMin, 1500, max($ghostMin, $def['ghost_max_out_len']));
    $burstMin = $clamp($raw['burst_drop_min_in_len'] ?? $def['burst_drop_min_in_len'], 0, 1500, $def['burst_drop_min_in_len']);
    $burstMax = $clamp($raw['burst_drop_max_in_len'] ?? $def['burst_drop_max_in_len'], $burstMin, 1500, max($burstMin, $def['burst_drop_max_in_len']));

    return [
        'config_version' => $clamp($raw['config_version'] ?? $def['config_version'], 1, 999999, 2),
        'min_game_port' => $minGamePort,
        'max_game_port' => $maxGamePort,
        'bypass_ports' => $bypassPorts,
        'max_held_packets' => $clamp($raw['max_held_packets'] ?? $def['max_held_packets'], 50, 4000, $def['max_held_packets']),
        'max_udp_peers' => $clamp($raw['max_udp_peers'] ?? $def['max_udp_peers'], 16, 512, $def['max_udp_peers']),
        'freeze_min_out_len' => $clamp($raw['freeze_min_out_len'] ?? $def['freeze_min_out_len'], 0, 1500, $def['freeze_min_out_len']),
        'freeze_hold_inbound' => array_key_exists('freeze_hold_inbound', $raw) ? !empty($raw['freeze_hold_inbound']) : $def['freeze_hold_inbound'],
        'freeze_min_in_len' => $clamp($raw['freeze_min_in_len'] ?? $def['freeze_min_in_len'], 0, 1500, $def['freeze_min_in_len']),
        'tele_min_out_len' => $clamp($raw['tele_min_out_len'] ?? $def['tele_min_out_len'], 0, 1500, $def['tele_min_out_len']),
        'tele_hold_overflow' => array_key_exists('tele_hold_overflow', $raw) ? !empty($raw['tele_hold_overflow']) : $def['tele_hold_overflow'],
        'tele_burst_batch_size' => $clamp($raw['tele_burst_batch_size'] ?? $def['tele_burst_batch_size'], 1, 200, $def['tele_burst_batch_size']),
        'ghost_min_out_len' => $ghostMin,
        'ghost_max_out_len' => $ghostMax,
        'ghost_pulse_enabled' => array_key_exists('ghost_pulse_enabled', $raw) ? !empty($raw['ghost_pulse_enabled']) : $def['ghost_pulse_enabled'],
        'ghost_hold_ms' => $clamp($raw['ghost_hold_ms'] ?? $def['ghost_hold_ms'], 50, 10000, $def['ghost_hold_ms']),
        'ghost_release_ms' => $clamp($raw['ghost_release_ms'] ?? $def['ghost_release_ms'], 20, 5000, $def['ghost_release_ms']),
        'flush_delay_short_ms' => $clamp($raw['flush_delay_short_ms'] ?? $def['flush_delay_short_ms'], 0, 100, $def['flush_delay_short_ms']),
        'flush_delay_long_ms' => $clamp($raw['flush_delay_long_ms'] ?? $def['flush_delay_long_ms'], 0, 100, $def['flush_delay_long_ms']),
        'flush_long_threshold' => $clamp($raw['flush_long_threshold'] ?? $def['flush_long_threshold'], 1, 1000, $def['flush_long_threshold']),
        'burst_drop_min_in_len' => $burstMin,
        'burst_drop_max_in_len' => $burstMax,
        'burst_drop_tail_ms' => $clamp($raw['burst_drop_tail_ms'] ?? $def['burst_drop_tail_ms'], 0, 5000, $def['burst_drop_tail_ms']),
        'inbound_flush_tail_count' => $clamp($raw['inbound_flush_tail_count'] ?? $def['inbound_flush_tail_count'], 1, 200, $def['inbound_flush_tail_count']),
        'tunnel_mtu' => $clamp($raw['tunnel_mtu'] ?? $def['tunnel_mtu'], 1280, 1500, $def['tunnel_mtu']),
        'dns_servers' => $dnsServers,
        'force_disable_ipv6' => !empty($raw['force_disable_ipv6']),
        'max_session_count' => $clamp($raw['max_session_count'] ?? $def['max_session_count'], 32, 1024, $def['max_session_count']),
        'connect_timeout_ms' => $clamp($raw['connect_timeout_ms'] ?? $def['connect_timeout_ms'], 2000, 60000, $def['connect_timeout_ms']),
        'rw_timeout_ms' => $clamp($raw['rw_timeout_ms'] ?? $def['rw_timeout_ms'], 10000, 300000, $def['rw_timeout_ms']),
        'double_press_window_ms' => $clamp($raw['double_press_window_ms'] ?? $def['double_press_window_ms'], 120, 800, $def['double_press_window_ms']),
    ];
}

function getSettings(): array {
    $defaults = [
        'app_name' => 'PHUCVN',
        'admin_user' => envValue('ADMIN_USERNAME', 'phucvn'),
        'admin_pass_hash' => envValue('ADMIN_PASS_HASH', ''),
        'allow_register' => false,
        'require_key' => true,
        'auto_activate' => true,
        'default_duration' => '30d',
        'bind_hwid' => true,
        'lock_master_hwid' => false,
        'telegram_support' => '',
        // Kill-Switch & Force Update policies
        'server_open' => true,
        'system_paused' => false,
        'server_closed_message' => 'Hệ thống máy chủ đang tạm đóng để bảo trì. Vui lòng quay lại sau.',
        'force_update' => false,
        'min_required_version' => '2.1.0',
        'latest_version' => '2.1.0',
        'download_url' => '',
        'update_message' => 'Phiên bản hiện tại đã cũ. Vui lòng cập nhật bản mới nhất để tiếp tục sử dụng.',
        'enforce_binary_hash' => false,
        'auto_ban_on_crack' => true,
        'auto_ban_on_leech' => false,
        'dl_max_unique_10m' => 12,
        'dl_max_unique_24h' => 35,
        'modskin_max_10m' => 10,
        'modskin_max_24h' => 40,
        'anti_share_max_subnets_15m' => 5,
        'auto_ban_on_share' => false,
        'block_file_downloads' => false,
        'block_download_message' => 'Admin đã bật chặn tải file xuống trên ServerKey. Vui lòng thử lại sau!',
        'modskin_3d_allowed_durations' => ['7d', '30d', '90d', '365d', 'permanent'],
        'preset_policies' => [],
        'custom_presets' => [],
        'packages' => [],
        'app_bg_file' => '',
        'app_bg_mime' => '',
        'app_bg_sha256' => '',
        'app_bg_external_url' => '',
        'app_bg_updated_at' => 0,
        'fakelag_config' => defaultFakeLagConfig(),
    ];
    $current = readJsonFile(SETTINGS_FILE, []);
    $merged = array_merge($defaults, $current);
    $merged['fakelag_config'] = resolveFakeLagConfig($merged);
    if (!isset($merged['preset_policies']) || !is_array($merged['preset_policies'])) {
        $merged['preset_policies'] = [];
    }
    if (!isset($merged['custom_presets']) || !is_array($merged['custom_presets'])) {
        $merged['custom_presets'] = [];
    }
    if (!isset($merged['packages']) || !is_array($merged['packages'])) {
        $merged['packages'] = [];
    }
    if (!array_key_exists('modskin_3d_allowed_durations', $current) || !is_array($merged['modskin_3d_allowed_durations'])) {
        $merged['modskin_3d_allowed_durations'] = $defaults['modskin_3d_allowed_durations'];
    } else {
        $merged['modskin_3d_allowed_durations'] = array_values(array_unique(array_filter(array_map(
            static fn($v) => strtolower(trim((string)$v)),
            $merged['modskin_3d_allowed_durations']
        ), static fn($v) => $v !== '')));
    }
    return $merged;
}

function saveSettings($settings) {
    unset($settings['admin_pass']);
    return writeJsonFile(SETTINGS_FILE, $settings);
}

/**
 * Resolves metadata and public download URL for the ServerKey-configured default iOS app background.
 */
function resolveAppDefaultBgInfo(array $settings): array {
    $scheme = (!empty($_SERVER['HTTPS']) && $_SERVER['HTTPS'] !== 'off')
        || (($_SERVER['SERVER_PORT'] ?? '') == 443)
        || (strtolower((string)($_SERVER['HTTP_X_FORWARDED_PROTO'] ?? '')) === 'https')
        ? 'https'
        : 'http';
    $host = trim((string)($_SERVER['HTTP_HOST'] ?? envValue('SEC_API_HOST', '20-10.store')));
    if ($host === '' || !preg_match('/^[A-Za-z0-9.\-:]+$/', $host)) {
        $host = '20-10.store';
    }
    $scriptDir = rtrim(str_replace('\\', '/', dirname((string)($_SERVER['SCRIPT_NAME'] ?? '/'))), '/');
    if ($scriptDir === '/api') {
        $scriptDir = '';
    }
    $baseOrigin = $scheme . '://' . $host . ($scriptDir !== '' && $scriptDir !== '.' ? $scriptDir : '');

    $file = basename(trim((string)($settings['app_bg_file'] ?? '')));
    $sha = strtolower(trim((string)($settings['app_bg_sha256'] ?? '')));
    $mime = trim((string)($settings['app_bg_mime'] ?? 'image/jpeg'));
    $extUrl = trim((string)($settings['app_bg_external_url'] ?? ''));
    $updatedAt = intval($settings['app_bg_updated_at'] ?? 0);

    if ($file !== '' && is_file(APP_THEME_DIR . '/' . $file)) {
        $v = $sha !== '' ? $sha : (string)$updatedAt;
        return [
            'has_custom_bg' => true,
            'mode' => 'upload',
            'bg_url' => $baseOrigin . '/app_theme.php?action=image&v=' . urlencode($v),
            'bg_sha256' => $sha,
            'mime' => $mime,
            'file' => $file,
            'updated_at' => $updatedAt,
        ];
    }

    if ($extUrl !== '' && preg_match('#^https?://#i', $extUrl)) {
        return [
            'has_custom_bg' => true,
            'mode' => 'url',
            'bg_url' => $extUrl,
            'bg_sha256' => $sha,
            'mime' => $mime,
            'file' => '',
            'updated_at' => $updatedAt,
        ];
    }

    return [
        'has_custom_bg' => false,
        'mode' => 'default',
        'bg_url' => '',
        'bg_sha256' => '',
        'mime' => '',
        'file' => '',
        'updated_at' => $updatedAt,
    ];
}

function resolvePackagePolicy(array $settings, string $packageId): array {
    $globalOpen = !empty($settings['server_open']) && empty($settings['system_paused']);
    $pkg = $settings['packages'][$packageId] ?? [];
    $pkgOpen = array_key_exists('server_open', $pkg) && $pkg['server_open'] !== null
        ? (bool)$pkg['server_open']
        : true;
    $serverOpen = $globalOpen && $pkgOpen;

    $closedMsg = !$globalOpen
        ? trim((string)($settings['server_closed_message'] ?: ($settings['notice_text'] ?? '')))
        : trim((string)($pkg['server_closed_message'] ?? $settings['server_closed_message'] ?? ''));
    if ($closedMsg === '') {
        $closedMsg = 'Hệ thống máy chủ đang tạm đóng để bảo trì. Vui lòng quay lại sau.';
    }

    return [
        'server_open' => $serverOpen,
        'closed_message' => $closedMsg,
        'force_update' => array_key_exists('force_update', $pkg) && $pkg['force_update'] !== null
            ? (bool)$pkg['force_update']
            : !empty($settings['force_update']),
        'min_required_version' => trim((string)($pkg['min_required_version'] ?? '')) !== ''
            ? trim((string)$pkg['min_required_version'])
            : (string)($settings['min_required_version'] ?? '2.1.0'),
        'latest_version' => trim((string)($pkg['latest_version'] ?? '')) !== ''
            ? trim((string)$pkg['latest_version'])
            : (string)($settings['latest_version'] ?? '2.1.0'),
        'download_url' => trim((string)($pkg['download_url'] ?? '')) !== ''
            ? trim((string)$pkg['download_url'])
            : (string)($settings['download_url'] ?? ''),
        'update_message' => trim((string)($pkg['update_message'] ?? '')) !== ''
            ? trim((string)$pkg['update_message'])
            : (string)($settings['update_message'] ?? 'Vui lòng cập nhật phiên bản mới nhất.'),
        'enforce_binary_hash' => array_key_exists('enforce_binary_hash', $pkg) && $pkg['enforce_binary_hash'] !== null
            ? (bool)$pkg['enforce_binary_hash']
            : !empty($settings['enforce_binary_hash']),
    ];
}

function calculateExpiryDate($duration, $baseDate = null) {
    $d = strtolower(trim((string)$duration));
    if ($d === 'permanent' || $d === '0' || $d === '') {
        return 'permanent';
    }
    $now = new DateTime();
    $dt = clone $now;
    if (!empty($baseDate) && $baseDate !== 'permanent') {
        try {
            $parsed = new DateTime($baseDate);
            if ($parsed > $now) {
                $dt = $parsed;
            }
        } catch (Exception $e) {}
    }
    switch ($d) {
        case '1h':
        case '1hour':
            $dt->modify('+1 hour');
            break;
        case '1d':
        case '1day':
            $dt->modify('+1 day');
            break;
        case '7d':
        case '1w':
            $dt->modify('+7 days');
            break;
        case '30d':
        case '1m':
            $dt->modify('+30 days');
            break;
        default:
            $dt->modify('+30 days');
            break;
    }
    return $dt->format('Y-m-d H:i:s');
}

function getDurationLabel($duration) {
    switch (strtolower(trim((string)$duration))) {
        case '1h': return '1 Giờ';
        case '1d': return '1 Ngày';
        case '7d': return '7 Ngày';
        case '30d': return '30 Ngày';
        case 'permanent': return 'Vĩnh Viễn';
        default: return (string)$duration;
    }
}

function formatDurationLabel($duration) {
    return getDurationLabel($duration);
}

function getRemainingTimeText($expiryDate) {
    if (empty($expiryDate) || $expiryDate === 'permanent') {
        return 'Vĩnh viễn';
    }
    try {
        $now = new DateTime();
        $exp = new DateTime($expiryDate);
        if ($now > $exp) {
            return 'Đã hết hạn';
        }
        $diff = $now->diff($exp);
        if ($diff->days > 0) return "Còn {$diff->days} ngày {$diff->h}h";
        if ($diff->h > 0) return "Còn {$diff->h} giờ {$diff->i}p";
        return "Còn {$diff->i} phút";
    } catch (Exception $e) {
        return 'Không xác định';
    }
}

function formatRemainingTime($expiryDate) {
    return getRemainingTimeText($expiryDate);
}

function getUsers() {
    return readJsonFile(USERS_FILE, []);
}

function saveUsers($users) {
    return writeJsonFile(USERS_FILE, $users);
}

function findUserByUsername($username) {
    $users = getUsers();
    $target = strtolower(trim((string)$username));
    foreach ($users as $u) {
        if (strtolower(trim((string)($u['username'] ?? ''))) === $target) {
            return $u;
        }
    }
    return null;
}

function upsertUser($userData) {
    return withLockedJson(USERS_FILE, [], function (&$users, &$dirty) use ($userData) {
        $target = strtolower(trim((string)$userData['username']));
        $found = false;
        foreach ($users as $i => $u) {
            if (strtolower(trim((string)($u['username'] ?? ''))) === $target) {
                $users[$i] = array_merge($u, $userData);
                $found = true;
                break;
            }
        }
        if (!$found) {
            if (empty($userData['id'])) {
                $userData['id'] = time() . random_int(100, 999);
            }
            $users[] = $userData;
        }
        $dirty = true;
        return true;
    });
}

/**
 * Verifies password strictly via salted hash (plaintext password comparisons forbidden).
 */
function verifyUserPassword($inputPassword, $storedHash): bool {
    $hash = trim((string)$storedHash);
    if (str_starts_with($hash, 'pbkdf2_sha256:')) {
        $parts = explode(':', $hash, 4);
        if (count($parts) !== 4) {
            return false;
        }
        $iters = intval($parts[1]);
        $salt = @hex2bin($parts[2]);
        $expected = @hex2bin($parts[3]);
        if ($iters < 100000 || $salt === false || $expected === false || strlen($expected) !== 32) {
            return false;
        }
        $derived = hash_pbkdf2('sha256', (string)$inputPassword, $salt, $iters, 32, true);
        return hash_equals($expected, $derived);
    }
    if ($hash === '' || !str_starts_with($hash, '$')) {
        return false;
    }
    return password_verify((string)$inputPassword, $hash);
}

function hashUserPassword($password): string {
    $algo = defined('PASSWORD_ARGON2ID') ? PASSWORD_ARGON2ID : PASSWORD_BCRYPT;
    return password_hash((string)$password, $algo);
}

function getServerDeviceCookieSecret(): string {
    foreach (['PRE_SHARED_PEPPER', 'CI_SYNC_SECRET', 'SERVER_X25519_PRIV_HEX'] as $k) {
        $v = trim(envValue($k, ''));
        if ($v !== '' && !str_starts_with($v, 'REPLACE_WITH_')) {
            return hash('sha256', 'PHUCVN-DEV-COOKIE|' . $v, true);
        }
    }
    $keyFile = DATA_DIR . '/.device_hmac_key';
    if (@is_file($keyFile)) {
        $raw = trim((string)@file_get_contents($keyFile));
        if (strlen($raw) >= 64) {
            return hash('sha256', 'PHUCVN-DEV-COOKIE|' . $raw, true);
        }
    }
    if (!file_exists(DATA_DIR)) {
        @mkdir(DATA_DIR, 0750, true);
    }
    $randHex = bin2hex(random_bytes(32));
    @file_put_contents($keyFile, $randHex, LOCK_EX);
    @chmod($keyFile, 0600);
    return hash('sha256', 'PHUCVN-DEV-COOKIE|' . $randHex, true);
}

function parseBrowserDeviceInfo(string $ua): array {
    $u = strtolower($ua);
    $os = 'UnknownOS';
    if (str_contains($u, 'iphone')) $os = 'iPhone';
    elseif (str_contains($u, 'ipad')) $os = 'iPad';
    elseif (str_contains($u, 'android')) $os = 'Android';
    elseif (str_contains($u, 'windows')) $os = 'Windows';
    elseif (str_contains($u, 'macintosh') || str_contains($u, 'mac os x')) $os = 'macOS';
    elseif (str_contains($u, 'linux')) $os = 'Linux';
    elseif (str_contains($u, 'curl') || str_contains($u, 'python') || $u === '') $os = 'CLI';

    $browser = 'Browser';
    if (str_contains($u, 'edg/')) $browser = 'Edge';
    elseif (str_contains($u, 'opr/') || str_contains($u, 'opera')) $browser = 'Opera';
    elseif (str_contains($u, 'crios/') || str_contains($u, 'chrome/')) $browser = 'Chrome';
    elseif (str_contains($u, 'fxios/') || str_contains($u, 'firefox/')) $browser = 'Firefox';
    elseif (str_contains($u, 'safari/')) $browser = 'Safari';
    elseif (str_contains($u, 'curl') || str_contains($u, 'python')) $browser = 'HTTPClient';

    return [
        'family' => $os . '|' . $browser,
        'label' => $os . ' • ' . $browser,
    ];
}

function deriveAccountHwidFromParts(string $devId, string $fpHash): string {
    return 'DEV-' . strtoupper(substr(hash('sha256', "ACCT-HWID-V1|{$devId}|{$fpHash}"), 0, 28));
}

function resolveClientDeviceIdentity(?string $submittedFp = null, bool $issueCookie = true): array {
    $ua = (string)($_SERVER['HTTP_USER_AGENT'] ?? '');
    $parsedUa = parseBrowserDeviceInfo($ua);
    $uaFamily = $parsedUa['family'];
    $secret = getServerDeviceCookieSecret();

    $rawCookie = (string)($_COOKIE['phucvn_srv_dev'] ?? '');
    $devId = '';
    $hasValidCookie = false;
    if (str_contains($rawCookie, '.')) {
        [$candId, $candSig] = explode('.', $rawCookie, 2);
        if (preg_match('/^[0-9a-f]{32}$/', $candId) && preg_match('/^[0-9a-f]{64}$/', $candSig)) {
            $expectedSig = hash_hmac('sha256', "DEVCOOKIE|{$candId}|{$uaFamily}", $secret);
            if (hash_equals($expectedSig, $candSig)) {
                $devId = $candId;
                $hasValidCookie = true;
            }
        }
    }

    if ($devId === '') {
        $devId = bin2hex(random_bytes(16));
        $sig = hash_hmac('sha256', "DEVCOOKIE|{$devId}|{$uaFamily}", $secret);
        $cookieVal = $devId . '.' . $sig;
        $_COOKIE['phucvn_srv_dev'] = $cookieVal;
        if ($issueCookie && PHP_SAPI !== 'cli' && !headers_sent()) {
            $isHttps = (!empty($_SERVER['HTTPS']) && $_SERVER['HTTPS'] !== 'off')
                || (($_SERVER['SERVER_PORT'] ?? '') == 443);
            @setcookie('phucvn_srv_dev', $cookieVal, [
                'expires' => time() + 86400 * 1825,
                'path' => '/',
                'httponly' => true,
                'secure' => $isHttps,
                'samesite' => 'Strict',
            ]);
        }
    }

    $fpNorm = trim((string)$submittedFp);
    $fpHash = $fpNorm !== ''
        ? hash('sha256', 'FP|' . $fpNorm . '|' . $uaFamily)
        : hash('sha256', 'UA|' . $uaFamily);

    return [
        'hwid' => deriveAccountHwidFromParts($devId, $fpHash),
        'dev_id' => $devId,
        'fp_hash' => $fpHash,
        'ua_family' => $uaFamily,
        'ua_hash' => hash('sha256', $uaFamily),
        'label' => $parsedUa['label'],
        'has_valid_cookie' => $hasValidCookie,
    ];
}

function authenticateAndBindAdminAccount(string $username, string $password, array $settings, array $devInfo, string $clientIp): array {
    $envUser = envValue('ADMIN_USERNAME', '');
    $envHash = envValue('ADMIN_PASS_HASH', '');
    $useCustomUi = !empty($settings['admin_credentials_custom']) && trim((string)($settings['admin_pass_hash'] ?? '')) !== '';
    $targetUser = $useCustomUi
        ? (string)($settings['admin_user'] ?? '')
        : ($envUser !== '' ? $envUser : (string)($settings['admin_user'] ?? ''));
    $targetHash = $useCustomUi
        ? (string)($settings['admin_pass_hash'] ?? '')
        : ($envHash !== '' ? $envHash : (string)($settings['admin_pass_hash'] ?? ''));

    $devHwid = (string)($devInfo['hwid'] ?? '');
    if ($devHwid === '' || findActiveBannedDevice($devHwid) !== null) {
        return ['ok' => false, 'code' => 'DEVICE_BANNED', 'username' => $username, 'error' => 'Thiết bị này đã bị Admin cấm vĩnh viễn khỏi hệ thống!'];
    }

    if ($targetUser !== '' && hash_equals($targetUser, $username) && verifyUserPassword($password, $targetHash)) {
        $res = withLockedJson(MASTER_SESSION_FILE, [], function (&$master, &$dirty) use ($devInfo, $clientIp, $settings, $targetUser) {
            $lockHwid = !empty($settings['lock_master_hwid']);
            $existingHwid = trim((string)($master['hwid'] ?? ''));
            if ($lockHwid && $existingHwid !== '' && !hash_equals(strtolower($existingHwid), strtolower($devInfo['hwid']))) {
                return [
                    'ok' => false,
                    'code' => 'HWID_MISMATCH',
                    'username' => $targetUser,
                    'bound_hwid' => $existingHwid,
                    'error' => "Tài khoản Master Admin đã khóa cứng cho 1 thiết bị duy nhất ({$existingHwid}). Thiết bị khác không thể đăng nhập!",
                ];
            }
            $sessToken = bin2hex(random_bytes(32));
            $master['hwid'] = ($lockHwid && $existingHwid !== '') ? $existingHwid : $devInfo['hwid'];
            $master['device_fp_hash'] = $devInfo['fp_hash'];
            $master['device_label'] = $devInfo['label'];
            $master['last_login'] = date('Y-m-d H:i:s');
            $master['last_ip'] = $clientIp;
            $master['active_session_token'] = $sessToken;
            $master['active_ua_hash'] = $devInfo['ua_hash'];
            $dirty = true;
            return [
                'ok' => true,
                'code' => 'OK',
                'username' => $targetUser,
                'is_master' => true,
                'session_token' => $sessToken,
                'hwid' => $master['hwid'],
                'fp_hash' => $devInfo['fp_hash'],
                'ua_hash' => $devInfo['ua_hash'],
                'device_label' => $devInfo['label'],
                'bound_now' => ($existingHwid === ''),
                'error' => '',
            ];
        });
        return $res;
    }

    $enforceHwid = !array_key_exists('bind_hwid', $settings) || !empty($settings['bind_hwid']);
    $targetLower = strtolower(trim($username));

    return withLockedJson(USERS_FILE, [], function (&$users, &$dirty) use ($targetLower, $password, $devInfo, $clientIp, $enforceHwid) {
        foreach ($users as $i => $u) {
            if (strtolower(trim((string)($u['username'] ?? ''))) !== $targetLower) {
                continue;
            }
            if (empty($u['is_active'])) {
                return ['ok' => false, 'code' => 'ACCOUNT_LOCKED', 'username' => (string)$u['username'], 'error' => 'Tài khoản này đã bị khóa!'];
            }
            if (!verifyUserPassword($password, (string)($u['password'] ?? ''))) {
                return ['ok' => false, 'code' => 'BAD_CREDENTIALS', 'username' => (string)$u['username'], 'error' => 'Sai tài khoản hoặc mật khẩu quản trị!'];
            }
            if (strtolower((string)($u['role'] ?? '')) !== 'admin') {
                return ['ok' => false, 'code' => 'NO_ADMIN_ROLE', 'username' => (string)$u['username'], 'error' => 'Tài khoản không có quyền Quản trị Admin!'];
            }
            if (!empty($u['expiry_date']) && $u['expiry_date'] !== 'permanent') {
                if (new DateTime() > new DateTime((string)$u['expiry_date'])) {
                    return ['ok' => false, 'code' => 'EXPIRED', 'username' => (string)$u['username'], 'error' => 'Tài khoản Quản trị này đã hết hạn!'];
                }
            }

            $boundHwid = trim((string)($u['hwid'] ?? ''));
            if ($boundHwid !== '' && findActiveBannedDevice($boundHwid) !== null) {
                return ['ok' => false, 'code' => 'DEVICE_BANNED', 'username' => (string)$u['username'], 'error' => 'Thiết bị liên kết với tài khoản này đang bị Ban vĩnh viễn!'];
            }
            if (!empty($u['is_hwid_blocked'])) {
                return ['ok' => false, 'code' => 'HWID_BLOCKED', 'username' => (string)$u['username'], 'error' => 'Thiết bị của tài khoản này đang bị chặn truy cập!'];
            }

            if ($enforceHwid && $boundHwid !== '' && !hash_equals(strtolower($boundHwid), strtolower($devInfo['hwid']))) {
                return [
                    'ok' => false,
                    'code' => 'HWID_MISMATCH',
                    'username' => (string)$u['username'],
                    'bound_hwid' => $boundHwid,
                    'device_label' => (string)($u['device_label'] ?? ''),
                    'error' => "Tài khoản chỉ được phép đăng nhập trên 1 thiết bị duy nhất! Đã liên kết với HWID: {$boundHwid}"
                        . (!empty($u['device_label']) ? " ({$u['device_label']})" : '')
                        . '. Liên hệ Admin bấm Reset HWID nếu muốn đổi máy.',
                ];
            }

            $boundNow = ($boundHwid === '');
            $sessToken = bin2hex(random_bytes(32));
            $effectiveHwid = ($enforceHwid && $boundHwid !== '') ? $boundHwid : $devInfo['hwid'];
            $users[$i]['hwid'] = $effectiveHwid;
            $users[$i]['device_fp_hash'] = $devInfo['fp_hash'];
            $users[$i]['device_label'] = $devInfo['label'];
            $users[$i]['last_login'] = date('Y-m-d H:i:s');
            $users[$i]['last_ip'] = $clientIp;
            $users[$i]['active_session_token'] = $sessToken;
            $users[$i]['active_ua_hash'] = $devInfo['ua_hash'];
            $dirty = true;

            return [
                'ok' => true,
                'code' => 'OK',
                'username' => (string)$u['username'],
                'is_master' => false,
                'session_token' => $sessToken,
                'hwid' => $effectiveHwid,
                'fp_hash' => $devInfo['fp_hash'],
                'ua_hash' => $devInfo['ua_hash'],
                'device_label' => $devInfo['label'],
                'bound_now' => $boundNow,
                'error' => '',
            ];
        }
        return ['ok' => false, 'code' => 'BAD_CREDENTIALS', 'username' => $username, 'error' => 'Sai tài khoản hoặc mật khẩu quản trị!'];
    });
}

function verifyCurrentAdminSession(array $settings, array $devInfo): array {
    if (empty($_SESSION['admin_logged_in'])) {
        return ['valid' => false, 'reason' => ''];
    }
    $username = (string)($_SESSION['admin_current_user'] ?? '');
    $sessToken = (string)($_SESSION['admin_session_token'] ?? '');
    $sessHwid = (string)($_SESSION['admin_device_hwid'] ?? '');
    $sessFpHash = (string)($_SESSION['admin_device_fp_hash'] ?? '');
    $sessUaHash = (string)($_SESSION['admin_ua_hash'] ?? '');
    $isMaster = !empty($_SESSION['admin_is_master']);

    if ($username === '' || $sessToken === '' || $sessHwid === '' || $sessUaHash === '') {
        return ['valid' => false, 'reason' => 'Phiên đăng nhập không hợp lệ. Vui lòng đăng nhập lại!'];
    }
    if (!hash_equals($sessUaHash, (string)($devInfo['ua_hash'] ?? ''))) {
        return ['valid' => false, 'reason' => 'Phát hiện đổi trình duyệt/thiết bị. Phiên đã bị đăng xuất!'];
    }
    if (empty($devInfo['has_valid_cookie'])) {
        return ['valid' => false, 'reason' => 'Cookie xác thực thiết bị bị mất hoặc sai chữ ký. Vui lòng đăng nhập lại!'];
    }
    $recomputedHwid = deriveAccountHwidFromParts((string)$devInfo['dev_id'], $sessFpHash);
    if (!hash_equals(strtolower($sessHwid), strtolower($recomputedHwid))) {
        return ['valid' => false, 'reason' => 'Định danh thiết bị không khớp với phiên làm việc!'];
    }
    if (findActiveBannedDevice($sessHwid) !== null) {
        return ['valid' => false, 'reason' => 'Thiết bị này đã bị Ban khỏi hệ thống!'];
    }

    if ($isMaster) {
        $master = readJsonFile(MASTER_SESSION_FILE, []);
        $storedToken = (string)($master['active_session_token'] ?? '');
        if ($storedToken === '' || !hash_equals($storedToken, $sessToken)) {
            return ['valid' => false, 'reason' => 'Phiên Master Admin đã bị đăng xuất do đăng nhập từ thiết bị khác hoặc đã bị reset!'];
        }
        if (!empty($settings['lock_master_hwid']) && !empty($master['hwid'])) {
            if (!hash_equals(strtolower((string)$master['hwid']), strtolower($sessHwid))) {
                return ['valid' => false, 'reason' => 'Thiết bị hiện tại không khớp với HWID Master Admin đã khóa!'];
            }
        }
        return ['valid' => true, 'reason' => ''];
    }

    $user = findUserByUsername($username);
    if (!$user || empty($user['is_active']) || strtolower((string)($user['role'] ?? '')) !== 'admin') {
        return ['valid' => false, 'reason' => 'Tài khoản đã bị khóa hoặc xóa quyền quản trị!'];
    }
    if (!empty($user['expiry_date']) && $user['expiry_date'] !== 'permanent') {
        if (new DateTime() > new DateTime((string)$user['expiry_date'])) {
            return ['valid' => false, 'reason' => 'Tài khoản quản trị đã hết hạn!'];
        }
    }
    $storedToken = (string)($user['active_session_token'] ?? '');
    if ($storedToken === '' || !hash_equals($storedToken, $sessToken)) {
        return ['valid' => false, 'reason' => 'Phiên đăng nhập đã bị thu hồi (Admin vừa Reset HWID / Kick phiên hoặc có đăng nhập mới)!'];
    }
    $boundHwid = trim((string)($user['hwid'] ?? ''));
    if ($boundHwid === '' || !hash_equals(strtolower($boundHwid), strtolower($sessHwid))) {
        return ['valid' => false, 'reason' => 'Liên kết thiết bị HWID của tài khoản đã thay đổi!'];
    }
    return ['valid' => true, 'reason' => ''];
}

function logoutAdminSession(string $username, bool $isMaster, string $sessionToken): void {
    if ($sessionToken === '') {
        return;
    }
    if ($isMaster) {
        withLockedJson(MASTER_SESSION_FILE, [], function (&$master, &$dirty) use ($sessionToken) {
            if (hash_equals((string)($master['active_session_token'] ?? ''), $sessionToken)) {
                $master['active_session_token'] = '';
                $dirty = true;
            }
            return true;
        });
        return;
    }
    $targetLower = strtolower(trim($username));
    if ($targetLower === '') {
        return;
    }
    withLockedJson(USERS_FILE, [], function (&$users, &$dirty) use ($targetLower, $sessionToken) {
        foreach ($users as $i => $u) {
            if (strtolower(trim((string)($u['username'] ?? ''))) === $targetLower) {
                if (hash_equals((string)($u['active_session_token'] ?? ''), $sessionToken)) {
                    $users[$i]['active_session_token'] = '';
                    $dirty = true;
                }
                break;
            }
        }
        return true;
    });
}

function verifyAdminCredentials(string $username, string $password, array $settings): array {
    $devInfo = resolveClientDeviceIdentity(null, false);
    $clientIp = $_SERVER['REMOTE_ADDR'] ?? 'cli';
    return authenticateAndBindAdminAccount($username, $password, $settings, $devInfo, $clientIp);
}

function authenticateAndBindSellerAccount(string $username, string $password, array $settings, array $devInfo, string $clientIp): array {
    $envUser = envValue('ADMIN_USERNAME', '');
    $envHash = envValue('ADMIN_PASS_HASH', '');
    $useCustomUi = !empty($settings['admin_credentials_custom']) && trim((string)($settings['admin_pass_hash'] ?? '')) !== '';
    $targetUser = $useCustomUi
        ? (string)($settings['admin_user'] ?? '')
        : ($envUser !== '' ? $envUser : (string)($settings['admin_user'] ?? ''));
    $targetHash = $useCustomUi
        ? (string)($settings['admin_pass_hash'] ?? '')
        : ($envHash !== '' ? $envHash : (string)($settings['admin_pass_hash'] ?? ''));

    $devHwid = (string)($devInfo['hwid'] ?? '');
    if ($devHwid === '' || findActiveBannedDevice($devHwid) !== null) {
        return ['ok' => false, 'code' => 'DEVICE_BANNED', 'username' => $username, 'error' => 'Thiết bị này đã bị Admin cấm vĩnh viễn khỏi hệ thống!'];
    }

    if ($targetUser !== '' && hash_equals($targetUser, $username) && verifyUserPassword($password, $targetHash)) {
        return withLockedJson(MASTER_SESSION_FILE, [], function (&$master, &$dirty) use ($devInfo, $clientIp, $targetUser) {
            $sessToken = bin2hex(random_bytes(32));
            $master['seller_session_token'] = $sessToken;
            $master['seller_ua_hash'] = $devInfo['ua_hash'];
            $master['seller_last_login'] = date('Y-m-d H:i:s');
            $master['seller_last_ip'] = $clientIp;
            $dirty = true;
            return [
                'ok' => true,
                'code' => 'OK',
                'username' => $targetUser,
                'role' => 'admin',
                'is_master' => true,
                'session_token' => $sessToken,
                'hwid' => $devInfo['hwid'],
                'fp_hash' => $devInfo['fp_hash'],
                'ua_hash' => $devInfo['ua_hash'],
                'device_label' => $devInfo['label'],
                'error' => '',
            ];
        });
    }

    $enforceHwid = !array_key_exists('bind_hwid', $settings) || !empty($settings['bind_hwid']);
    $targetLower = strtolower(trim($username));

    return withLockedJson(USERS_FILE, [], function (&$users, &$dirty) use ($targetLower, $password, $devInfo, $clientIp, $enforceHwid) {
        foreach ($users as $i => $u) {
            if (strtolower(trim((string)($u['username'] ?? ''))) !== $targetLower) {
                continue;
            }
            if (empty($u['is_active'])) {
                return ['ok' => false, 'code' => 'ACCOUNT_LOCKED', 'username' => (string)$u['username'], 'error' => 'Tài khoản Seller này đã bị khóa!'];
            }
            if (!verifyUserPassword($password, (string)($u['password'] ?? ''))) {
                return ['ok' => false, 'code' => 'BAD_CREDENTIALS', 'username' => (string)$u['username'], 'error' => 'Sai tài khoản hoặc mật khẩu!'];
            }
            $role = strtolower(trim((string)($u['role'] ?? 'member')));
            if (!in_array($role, ['seller', 'admin'], true)) {
                return ['ok' => false, 'code' => 'NO_SELLER_ROLE', 'username' => (string)$u['username'], 'error' => 'Tài khoản này chưa được cấp quyền Seller duyệt Key!'];
            }
            if (!empty($u['expiry_date']) && $u['expiry_date'] !== 'permanent') {
                if (new DateTime() > new DateTime((string)$u['expiry_date'])) {
                    return ['ok' => false, 'code' => 'EXPIRED', 'username' => (string)$u['username'], 'error' => 'Tài khoản Seller này đã hết hạn!'];
                }
            }

            $boundHwid = trim((string)($u['hwid'] ?? ''));
            if ($boundHwid !== '' && findActiveBannedDevice($boundHwid) !== null) {
                return ['ok' => false, 'code' => 'DEVICE_BANNED', 'username' => (string)$u['username'], 'error' => 'Thiết bị liên kết với tài khoản này đang bị Ban vĩnh viễn!'];
            }
            if (!empty($u['is_hwid_blocked'])) {
                return ['ok' => false, 'code' => 'HWID_BLOCKED', 'username' => (string)$u['username'], 'error' => 'Thiết bị của tài khoản này đang bị chặn truy cập!'];
            }

            if ($enforceHwid && $boundHwid !== '' && !hash_equals(strtolower($boundHwid), strtolower($devInfo['hwid']))) {
                return [
                    'ok' => false,
                    'code' => 'HWID_MISMATCH',
                    'username' => (string)$u['username'],
                    'error' => "Tài khoản Seller chỉ đăng nhập được trên 1 thiết bị đã gắn ({$boundHwid}). Liên hệ Admin bấm Reset HWID nếu muốn đổi máy.",
                ];
            }

            $sessToken = bin2hex(random_bytes(32));
            $effectiveHwid = ($enforceHwid && $boundHwid !== '') ? $boundHwid : $devInfo['hwid'];
            $users[$i]['hwid'] = $effectiveHwid;
            $users[$i]['device_fp_hash'] = $devInfo['fp_hash'];
            $users[$i]['device_label'] = $devInfo['label'];
            $users[$i]['last_login'] = date('Y-m-d H:i:s');
            $users[$i]['last_ip'] = $clientIp;
            $users[$i]['active_session_token'] = $sessToken;
            $users[$i]['active_ua_hash'] = $devInfo['ua_hash'];
            $dirty = true;

            return [
                'ok' => true,
                'code' => 'OK',
                'username' => (string)$u['username'],
                'role' => $role,
                'is_master' => false,
                'session_token' => $sessToken,
                'hwid' => $effectiveHwid,
                'fp_hash' => $devInfo['fp_hash'],
                'ua_hash' => $devInfo['ua_hash'],
                'device_label' => $devInfo['label'],
                'error' => '',
            ];
        }
        return ['ok' => false, 'code' => 'BAD_CREDENTIALS', 'username' => $username, 'error' => 'Sai tài khoản hoặc mật khẩu!'];
    });
}

function verifyCurrentSellerSession(array $settings, array $devInfo): array {
    if (empty($_SESSION['seller_logged_in'])) {
        return ['valid' => false, 'reason' => ''];
    }
    $username = (string)($_SESSION['seller_current_user'] ?? '');
    $sessToken = (string)($_SESSION['seller_session_token'] ?? '');
    $sessHwid = (string)($_SESSION['seller_device_hwid'] ?? '');
    $sessFpHash = (string)($_SESSION['seller_device_fp_hash'] ?? '');
    $sessUaHash = (string)($_SESSION['seller_ua_hash'] ?? '');
    $isMaster = !empty($_SESSION['seller_is_master']);

    if ($username === '' || $sessToken === '' || $sessHwid === '' || $sessUaHash === '') {
        return ['valid' => false, 'reason' => 'Phiên đăng nhập không hợp lệ. Vui lòng đăng nhập lại!'];
    }
    if (!hash_equals($sessUaHash, (string)($devInfo['ua_hash'] ?? ''))) {
        return ['valid' => false, 'reason' => 'Phát hiện đổi trình duyệt/thiết bị. Phiên đã bị đăng xuất!'];
    }
    if (empty($devInfo['has_valid_cookie'])) {
        return ['valid' => false, 'reason' => 'Cookie xác thực thiết bị bị mất hoặc sai chữ ký. Vui lòng đăng nhập lại!'];
    }
    $recomputedHwid = deriveAccountHwidFromParts((string)$devInfo['dev_id'], $sessFpHash);
    if (!hash_equals(strtolower($sessHwid), strtolower($recomputedHwid))) {
        return ['valid' => false, 'reason' => 'Định danh thiết bị không khớp với phiên làm việc!'];
    }
    if (findActiveBannedDevice($sessHwid) !== null) {
        return ['valid' => false, 'reason' => 'Thiết bị này đã bị Ban khỏi hệ thống!'];
    }

    if ($isMaster) {
        $master = readJsonFile(MASTER_SESSION_FILE, []);
        $storedToken = (string)($master['seller_session_token'] ?? '');
        if ($storedToken === '' || !hash_equals($storedToken, $sessToken)) {
            return ['valid' => false, 'reason' => 'Phiên Seller đã hết hạn. Vui lòng đăng nhập lại!'];
        }
        return ['valid' => true, 'reason' => ''];
    }

    $user = findUserByUsername($username);
    $role = strtolower(trim((string)($user['role'] ?? '')));
    if (!$user || empty($user['is_active']) || !in_array($role, ['seller', 'admin'], true)) {
        return ['valid' => false, 'reason' => 'Tài khoản Seller đã bị khóa hoặc thu hồi quyền!'];
    }
    if (!empty($user['expiry_date']) && $user['expiry_date'] !== 'permanent') {
        if (new DateTime() > new DateTime((string)$user['expiry_date'])) {
            return ['valid' => false, 'reason' => 'Tài khoản Seller đã hết hạn!'];
        }
    }
    $storedToken = (string)($user['active_session_token'] ?? '');
    if ($storedToken === '' || !hash_equals($storedToken, $sessToken)) {
        return ['valid' => false, 'reason' => 'Phiên đăng nhập đã bị thu hồi hoặc vừa đăng nhập ở máy khác!'];
    }
    $boundHwid = trim((string)($user['hwid'] ?? ''));
    if ($boundHwid === '' || !hash_equals(strtolower($boundHwid), strtolower($sessHwid))) {
        return ['valid' => false, 'reason' => 'Liên kết thiết bị HWID của tài khoản Seller đã thay đổi!'];
    }
    return ['valid' => true, 'reason' => ''];
}

function logoutSellerSession(string $username, bool $isMaster, string $sessionToken): void {
    if ($sessionToken === '') {
        return;
    }
    if ($isMaster) {
        withLockedJson(MASTER_SESSION_FILE, [], function (&$master, &$dirty) use ($sessionToken) {
            if (hash_equals((string)($master['seller_session_token'] ?? ''), $sessionToken)) {
                $master['seller_session_token'] = '';
                $dirty = true;
            }
            return true;
        });
        return;
    }
    logoutAdminSession($username, false, $sessionToken);
}

function normalizeKey(&$k) {
    if (!isset($k['max_devices'])) {
        $k['max_devices'] = 1;
    } else {
        $k['max_devices'] = intval($k['max_devices']);
    }
    if (!isset($k['status']) || $k['status'] === '') {
        $k['status'] = 'active';
    }
    if (!array_key_exists('download_approved', $k)) {
        $k['download_approved'] = true;
    } else {
        $k['download_approved'] = !empty($k['download_approved']);
    }
    if (array_key_exists('modskin_3d_allowed', $k) && $k['modskin_3d_allowed'] !== null) {
        $k['modskin_3d_allowed'] = !empty($k['modskin_3d_allowed']);
    }
    $k['bonus_seconds'] = intval($k['bonus_seconds'] ?? 0);
    if (!isset($k['devices']) || !is_array($k['devices'])) {
        $k['devices'] = [];
        if (!empty($k['used_by']) && is_string($k['used_by'])) {
            foreach (array_map('trim', explode(',', $k['used_by'])) as $h) {
                if ($h !== '') {
                    $k['devices'][] = [
                        'hwid' => $h,
                        'activated_at' => $k['used_at'] ?? ($k['created_at'] ?? date('Y-m-d H:i:s')),
                        'last_seen' => $k['used_at'] ?? date('Y-m-d H:i:s'),
                        'ip' => 'Unknown',
                    ];
                }
            }
        }
    }
    return $k;
}

function isKeyDownloadApproved(array $k): bool {
    if (!array_key_exists('download_approved', $k)) {
        return true;
    }
    return !empty($k['download_approved']);
}

function isFileDownloadGloballyBlocked(?array $settings = null): bool {
    $s = $settings ?? getSettings();
    return !empty($s['block_file_downloads']);
}

function getBlockDownloadMessage(?array $settings = null): string {
    $s = $settings ?? getSettings();
    $msg = trim((string)($s['block_download_message'] ?? ''));
    return $msg !== '' ? $msg : 'Admin đã bật chặn tải file xuống trên ServerKey. Vui lòng thử lại sau!';
}

function normalizedKeyDurationToken(array $k): string {
    if (isKeyPermanentRecord($k)) {
        return 'permanent';
    }
    $durRaw = $k['duration'] ?? ($k['days'] ?? '30d');
    if (is_numeric($durRaw)) {
        $d = intval($durRaw);
        return match (true) {
            $d <= 1 => '1d',
            $d <= 7 => '7d',
            $d <= 30 => '30d',
            $d <= 90 => '90d',
            default => '365d',
        };
    }
    $secs = keyDurationSeconds($durRaw);
    if ($secs === null) {
        return 'permanent';
    }
    if ($secs <= 3600) return '1h';
    if ($secs <= 86400) return '1d';
    if ($secs <= 7 * 86400) return '7d';
    if ($secs <= 30 * 86400) return '30d';
    if ($secs <= 90 * 86400) return '90d';
    return '365d';
}

function getModSkin3DAllowedDurations(?array $settings = null): array {
    $s = $settings ?? getSettings();
    if (!array_key_exists('modskin_3d_allowed_durations', $s) || !is_array($s['modskin_3d_allowed_durations'])) {
        return ['7d', '30d', '90d', '365d', 'permanent'];
    }
    $clean = [];
    foreach ($s['modskin_3d_allowed_durations'] as $item) {
        $tok = strtolower(trim((string)$item));
        if ($tok !== '') {
            $clean[$tok] = true;
        }
    }
    return array_keys($clean);
}

function defaultKeyModSkin3DAllowed(array $k, ?array $settings = null): bool {
    $allowed = getModSkin3DAllowedDurations($settings);
    $tok = normalizedKeyDurationToken($k);
    if (in_array($tok, $allowed, true)) {
        return true;
    }
    if ($tok === '90d' || $tok === '365d') {
        return in_array('30d', $allowed, true);
    }
    return false;
}

function isKeyModSkin3DAllowed(array $k, ?array $settings = null): bool {
    if (array_key_exists('modskin_3d_allowed', $k) && $k['modskin_3d_allowed'] !== null) {
        return !empty($k['modskin_3d_allowed']);
    }
    return defaultKeyModSkin3DAllowed($k, $settings);
}

function keyDurationSeconds($dur): ?int {
    $d = strtolower(trim((string)$dur));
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

function isKeyPermanentRecord(array $k): bool {
    if (keyDurationSeconds((string)($k['duration'] ?? '30d')) === null) {
        return true;
    }
    $expDate = strtolower(trim((string)($k['expiry_date'] ?? '')));
    $expAt = strtolower(trim((string)($k['expires_at'] ?? '')));
    return $expDate === 'permanent' || $expAt === 'permanent';
}

function resolveKeyExpiryTs(array $k): int {
    if (isKeyPermanentRecord($k)) {
        return 0;
    }
    $expTs = isset($k['expiry_ts']) ? intval($k['expiry_ts']) : 0;
    if ($expTs <= 0 && !empty($k['expiry_date']) && strtolower(trim((string)$k['expiry_date'])) !== 'permanent') {
        $parsed = strtotime((string)$k['expiry_date']);
        if ($parsed !== false) {
            $expTs = $parsed;
        }
    }
    if ($expTs <= 0 && !empty($k['expires_at']) && strtolower(trim((string)$k['expires_at'])) !== 'permanent') {
        $parsed = strtotime((string)$k['expires_at']);
        if ($parsed !== false) {
            $expTs = $parsed;
        }
    }
    if ($expTs <= 0 && (!empty($k['is_used']) || !empty($k['devices']))) {
        $durSecs = keyDurationSeconds((string)($k['duration'] ?? '30d'));
        $startStr = (string)($k['used_at'] ?? ($k['activated_at'] ?? ($k['devices'][0]['activated_at'] ?? '')));
        if ($durSecs !== null && $startStr !== '') {
            $startTs = strtotime($startStr);
            if ($startTs !== false) {
                $expTs = max(1, $startTs + $durSecs + intval($k['bonus_seconds'] ?? 0));
            }
        }
    }
    return max(0, $expTs);
}

function isKeyActiveNow(array $k, ?int $now = null): bool {
    $now = $now ?? time();
    $status = strtolower(trim((string)($k['status'] ?? 'active')));
    if (in_array($status, ['revoked', 'banned', 'disabled'], true) || !empty($k['is_banned'])) {
        return false;
    }
    if (isKeyPermanentRecord($k)) {
        return false;
    }
    return resolveKeyExpiryTs($k) > $now;
}

function formatSecondsText(int $seconds): string {
    $seconds = max(0, $seconds);
    if ($seconds === 0) {
        return '0 phút';
    }
    $days = intdiv($seconds, 86400);
    $rem = $seconds % 86400;
    $hours = intdiv($rem, 3600);
    $mins = intdiv($rem % 3600, 60);
    if ($days > 0) {
        return $hours > 0 ? "{$days} ngày {$hours} giờ" : "{$days} ngày";
    }
    if ($hours > 0) {
        return $mins > 0 ? "{$hours} giờ {$mins} phút" : "{$hours} giờ";
    }
    $mins = max(1, $mins);
    return "{$mins} phút";
}

function formatKeyExpiryInfo(array $k, ?int $now = null): array {
    $now = $now ?? time();
    $status = strtolower(trim((string)($k['status'] ?? 'active')));
    $bonusSecs = intval($k['bonus_seconds'] ?? 0);
    if (in_array($status, ['revoked', 'banned', 'disabled'], true) || !empty($k['is_banned'])) {
        return [
            'state' => 'revoked',
            'label' => 'Đã khóa / thu hồi',
            'detail' => '',
            'bonus_seconds' => $bonusSecs,
            'expiry_ts' => resolveKeyExpiryTs($k),
        ];
    }
    if (isKeyPermanentRecord($k)) {
        return [
            'state' => 'permanent',
            'label' => 'Vĩnh viễn',
            'detail' => 'Không giới hạn giờ',
            'bonus_seconds' => 0,
            'expiry_ts' => 0,
        ];
    }
    $expTs = resolveKeyExpiryTs($k);
    if ($expTs > $now) {
        return [
            'state' => 'running',
            'label' => 'Còn ' . formatSecondsText($expTs - $now),
            'detail' => 'Hết hạn: ' . date('d/m/Y H:i', $expTs),
            'bonus_seconds' => $bonusSecs,
            'expiry_ts' => $expTs,
        ];
    }
    if ($expTs > 0) {
        return [
            'state' => 'expired',
            'label' => 'Đã hết hạn',
            'detail' => 'Hết lúc: ' . date('d/m/Y H:i', $expTs),
            'bonus_seconds' => $bonusSecs,
            'expiry_ts' => $expTs,
        ];
    }
    return [
        'state' => 'unused',
        'label' => 'Chưa kích hoạt',
        'detail' => $bonusSecs > 0
            ? ('+' . formatSecondsText($bonusSecs) . ' dự phòng')
            : ($bonusSecs < 0 ? ('-' . formatSecondsText(-$bonusSecs) . ' thời lượng') : 'Chờ nhập lần đầu'),
        'bonus_seconds' => $bonusSecs,
        'expiry_ts' => 0,
    ];
}

function applyHoursToKeyRecord(
    array &$k,
    int $deltaSecs,
    int $now,
    bool $allowUnusedBonus = true,
    bool $reviveExpired = false
): string {
    normalizeKey($k);
    if ($deltaSecs === 0) {
        return 'invalid_amount';
    }
    $status = strtolower(trim((string)($k['status'] ?? 'active')));
    if (in_array($status, ['revoked', 'banned', 'disabled'], true) || !empty($k['is_banned'])) {
        return 'skipped_revoked';
    }
    if (isKeyPermanentRecord($k)) {
        return 'skipped_permanent';
    }

    $expTs = resolveKeyExpiryTs($k);
    $bonusSecs = intval($k['bonus_seconds'] ?? 0);

    if ($deltaSecs < 0) {
        $subSecs = -$deltaSecs;
        if ($expTs > $now) {
            $newTs = max(1, $expTs + $bonusSecs - $subSecs);
            $k['expiry_ts'] = $newTs;
            $k['expiry_date'] = date('Y-m-d H:i:s', $newTs);
            $k['expires_at'] = $k['expiry_date'];
            $k['bonus_seconds'] = 0;
            return ($newTs <= $now) ? 'expired_after_deduct' : 'deducted_active';
        }
        if ($expTs > 0 && $expTs <= $now) {
            return 'skipped_expired';
        }
        if (!$allowUnusedBonus) {
            return 'skipped_unused';
        }
        $durSecs = keyDurationSeconds((string)($k['duration'] ?? '30d'));
        $newBonus = $bonusSecs - $subSecs;
        if ($durSecs !== null) {
            $minBonus = -max(0, $durSecs - 60);
            if ($newBonus < $minBonus) {
                $newBonus = $minBonus;
            }
        }
        $k['bonus_seconds'] = $newBonus;
        return 'deducted_unused_bonus';
    }

    $addSecs = $deltaSecs;
    if ($expTs > $now) {
        $newTs = max(1, $expTs + $addSecs + $bonusSecs);
        $k['expiry_ts'] = $newTs;
        $k['expiry_date'] = date('Y-m-d H:i:s', $newTs);
        $k['expires_at'] = $k['expiry_date'];
        $k['bonus_seconds'] = 0;
        return 'extended_active';
    }

    if ($expTs > 0 && $expTs <= $now) {
        if (!$reviveExpired) {
            return 'skipped_expired';
        }
        $newTs = $now + $addSecs;
        $k['expiry_ts'] = $newTs;
        $k['expiry_date'] = date('Y-m-d H:i:s', $newTs);
        $k['expires_at'] = $k['expiry_date'];
        $k['bonus_seconds'] = 0;
        return 'revived_expired';
    }

    if (!$allowUnusedBonus) {
        return 'skipped_unused';
    }
    $k['bonus_seconds'] = $bonusSecs + $addSecs;
    return 'added_unused_bonus';
}

function formatKeyDevicesLabel($k) {
    $devCount = isset($k['devices']) && is_array($k['devices']) ? count($k['devices']) : 0;
    $max = isset($k['max_devices']) ? intval($k['max_devices']) : 1;
    if ($max === 0) {
        return "{$devCount} / Vô hạn";
    }
    return "{$devCount} / {$max} máy";
}

/**
 * Maps an iOS hardware identifier (e.g. "iPhone10,3") to a friendly model name.
 * Unknown identifiers are returned unchanged so the admin can still see them.
 */
function formatDeviceModel(string $machine): string {
    $machine = trim($machine);
    if ($machine === '' || $machine === 'unknown' || $machine === 'unknown-apple') {
        return '';
    }
    static $map = [
        'iPhone8,1' => 'iPhone 6s',
        'iPhone8,2' => 'iPhone 6s Plus',
        'iPhone8,4' => 'iPhone SE (1st)',
        'iPhone9,1' => 'iPhone 7',
        'iPhone9,2' => 'iPhone 7 Plus',
        'iPhone9,3' => 'iPhone 7',
        'iPhone9,4' => 'iPhone 7 Plus',
        'iPhone10,1' => 'iPhone 8',
        'iPhone10,2' => 'iPhone 8 Plus',
        'iPhone10,3' => 'iPhone X',
        'iPhone10,4' => 'iPhone 8',
        'iPhone10,5' => 'iPhone 8 Plus',
        'iPhone10,6' => 'iPhone X',
        'iPhone11,2' => 'iPhone XS',
        'iPhone11,4' => 'iPhone XS Max',
        'iPhone11,6' => 'iPhone XS Max',
        'iPhone11,8' => 'iPhone XR',
        'iPhone12,1' => 'iPhone 11',
        'iPhone12,3' => 'iPhone 11 Pro',
        'iPhone12,5' => 'iPhone 11 Pro Max',
        'iPhone12,8' => 'iPhone SE (2nd)',
        'iPhone13,1' => 'iPhone 12 mini',
        'iPhone13,2' => 'iPhone 12',
        'iPhone13,3' => 'iPhone 12 Pro',
        'iPhone13,4' => 'iPhone 12 Pro Max',
        'iPhone14,2' => 'iPhone 13 Pro',
        'iPhone14,3' => 'iPhone 13 Pro Max',
        'iPhone14,4' => 'iPhone 13 mini',
        'iPhone14,5' => 'iPhone 13',
        'iPhone14,6' => 'iPhone SE (3rd)',
        'iPhone14,7' => 'iPhone 14',
        'iPhone14,8' => 'iPhone 14 Plus',
        'iPhone15,2' => 'iPhone 14 Pro',
        'iPhone15,3' => 'iPhone 14 Pro Max',
        'iPhone15,4' => 'iPhone 15',
        'iPhone15,5' => 'iPhone 15 Plus',
        'iPhone16,1' => 'iPhone 15 Pro',
        'iPhone16,2' => 'iPhone 15 Pro Max',
        'iPhone17,1' => 'iPhone 16 Pro',
        'iPhone17,2' => 'iPhone 16 Pro Max',
        'iPhone17,3' => 'iPhone 16',
        'iPhone17,4' => 'iPhone 16 Plus',
        'iPhone17,5' => 'iPhone 16e',
    ];
    return $map[$machine] ?? $machine;
}

function getKeys() {
    $keys = readJsonFile(KEYS_FILE, []);
    foreach ($keys as &$k) {
        normalizeKey($k);
    }
    unset($k);
    return $keys;
}

function saveKeys($keys) {
    return writeJsonFile(KEYS_FILE, $keys);
}

function getBuildManifests(): array {
    return readJsonFile(MANIFESTS_FILE, []);
}

function saveBuildManifests(array $manifests): bool {
    return writeJsonFile(MANIFESTS_FILE, array_values($manifests));
}

function getUnrecognizedBuilds(): array {
    return readJsonFile(UNRECOGNIZED_BUILDS_FILE, []);
}

function recordUnrecognizedBuild(string $pkg, string $ver, string $bld, string $channel, string $appHash, string $secHash, string $fpHex): void {
    $appHash = strtolower(trim($appHash));
    $secHash = strtolower(trim($secHash));
    if (!preg_match('/^[0-9a-f]{64}$/', $appHash) || !preg_match('/^[0-9a-f]{64}$/', $secHash)) {
        return;
    }
    $chan = in_array($channel, ['esign', 'trollstore'], true) ? $channel : '';
    withLockedJson(UNRECOGNIZED_BUILDS_FILE, [], function (&$list, &$dirty) use ($pkg, $ver, $bld, $chan, $appHash, $secHash, $fpHex) {
        $nowStr = date('Y-m-d H:i:s');
        $found = false;
        foreach ($list as &$item) {
            if (strtolower($item['app_hash'] ?? '') === $appHash
                && strtolower($item['sec_hash'] ?? '') === $secHash
                && ($item['channel'] ?? '') === $chan) {
                $item['package_id'] = $pkg;
                $item['version'] = $ver;
                $item['build'] = $bld;
                $item['last_seen'] = $nowStr;
                $item['last_fp'] = $fpHex;
                $item['hits'] = intval($item['hits'] ?? 0) + 1;
                $found = true;
                break;
            }
        }
        unset($item);
        if (!$found) {
            array_unshift($list, [
                'package_id' => $pkg,
                'version' => $ver,
                'build' => $bld,
                'channel' => $chan,
                'app_hash' => $appHash,
                'sec_hash' => $secHash,
                'last_seen' => $nowStr,
                'last_fp' => $fpHex,
                'hits' => 1,
            ]);
            if (count($list) > 25) {
                $list = array_slice($list, 0, 25);
            }
        }
        $dirty = true;
        return true;
    });
}

function removeUnrecognizedBuild(string $appHash, string $secHash): void {
    $appHash = strtolower(trim($appHash));
    $secHash = strtolower(trim($secHash));
    withLockedJson(UNRECOGNIZED_BUILDS_FILE, [], function (&$list, &$dirty) use ($appHash, $secHash) {
        $next = [];
        foreach ($list as $item) {
            if (strtolower($item['app_hash'] ?? '') === $appHash
                && strtolower($item['sec_hash'] ?? '') === $secHash) {
                $dirty = true;
                continue;
            }
            $next[] = $item;
        }
        if ($dirty) {
            $list = $next;
        }
        return true;
    });
}

function getBannedDevices(): array {
    return readJsonFile(BANNED_DEVICES_FILE, []);
}

function findActiveBannedDevice(string $hwid): ?array {
    $needle = trim($hwid);
    if ($needle === '') {
        return null;
    }
    foreach (getBannedDevices() as $b) {
        if (!empty($b['active']) && strcasecmp(trim((string)($b['hwid'] ?? '')), $needle) === 0) {
            return $b;
        }
    }
    return null;
}

function banDeviceHwid(string $hwid, string $reason = '', string $bannedBy = 'admin', string $sourceKey = ''): bool {
    $clean = trim($hwid);
    if ($clean === '') {
        return false;
    }
    return withLockedJson(BANNED_DEVICES_FILE, [], function (&$list, &$dirty) use ($clean, $reason, $bannedBy, $sourceKey) {
        $nowStr = date('Y-m-d H:i:s');
        $updated = false;
        foreach ($list as &$item) {
            if (strcasecmp(trim((string)($item['hwid'] ?? '')), $clean) === 0) {
                $item['active'] = true;
                $item['reason'] = trim($reason);
                $item['banned_by'] = $bannedBy;
                $item['banned_at'] = $nowStr;
                if ($sourceKey !== '') {
                    $item['source_key'] = $sourceKey;
                }
                $updated = true;
                break;
            }
        }
        unset($item);
        if (!$updated) {
            $list[] = [
                'hwid' => $clean,
                'reason' => trim($reason),
                'banned_by' => $bannedBy,
                'banned_at' => $nowStr,
                'active' => true,
                'source_key' => $sourceKey,
            ];
        }
        $dirty = true;
        return true;
    });
}

function banKeysLinkedToCrack(string $rawKey, string $hwid, string $reason): array {
    $cleanKey = trim($rawKey);
    $cleanHwid = trim($hwid);
    if ($cleanKey === '' && $cleanHwid === '') {
        return [];
    }
    $revokedMasked = [];
    withLockedJson(KEYS_FILE, [], function (&$keys, &$dirty) use ($cleanKey, $cleanHwid, $reason, &$revokedMasked) {
        $nowStr = date('Y-m-d H:i:s');
        foreach ($keys as &$k) {
            normalizeKey($k);
            $matched = ($cleanKey !== '' && strcasecmp(trim((string)($k['key'] ?? '')), $cleanKey) === 0);
            if (!$matched && $cleanHwid !== '' && !empty($k['devices']) && is_array($k['devices'])) {
                foreach ($k['devices'] as $dev) {
                    if (strcasecmp(trim((string)($dev['hwid'] ?? '')), $cleanHwid) === 0) {
                        $matched = true;
                        break;
                    }
                }
            }
            if (!$matched) {
                continue;
            }
            if (strtolower((string)($k['status'] ?? 'active')) !== 'banned') {
                $k['status'] = 'banned';
                $k['ban_reason'] = trim($reason);
                $k['banned_at'] = $nowStr;
                $k['banned_by'] = 'auto-security';
                $dirty = true;
                $rawK = (string)($k['key'] ?? '');
                $len = strlen($rawK);
                $revokedMasked[] = $len > 8 ? (substr($rawK, 0, 4) . '****' . substr($rawK, -4)) : '****';
            }
        }
        unset($k);
        return true;
    });
    return $revokedMasked;
}

function checkAndRecordPresetDownloadQuota(string $bucketKey, string $presetIdHex, int $max10m, int $max24h): array {
    $quotaFile = DATA_DIR . '/dl_quota.json';
    $now = time();
    return withLockedJson($quotaFile, [], function (&$data, &$dirty) use ($bucketKey, $presetIdHex, $max10m, $max24h, $now) {
        foreach ($data as $k => $row) {
            $recent24 = $row['u24'] ?? [];
            if (!is_array($recent24) || empty($recent24)) {
                unset($data[$k]);
                $dirty = true;
            }
        }
        $entry = $data[$bucketKey] ?? ['u10' => [], 'u24' => []];
        $u10 = [];
        foreach (($entry['u10'] ?? []) as $pid => $ts) {
            if (($now - intval($ts)) < 600) {
                $u10[(string)$pid] = intval($ts);
            }
        }
        $u24 = [];
        foreach (($entry['u24'] ?? []) as $pid => $ts) {
            if (($now - intval($ts)) < 86400) {
                $u24[(string)$pid] = intval($ts);
            }
        }

        if ($max10m > 0 && !isset($u10[$presetIdHex]) && count($u10) >= $max10m) {
            $data[$bucketKey] = ['u10' => $u10, 'u24' => $u24];
            $dirty = true;
            return ['allowed' => false, 'reason' => '10m', 'count_10m' => count($u10), 'count_24h' => count($u24)];
        }
        if ($max24h > 0 && !isset($u24[$presetIdHex]) && count($u24) >= $max24h) {
            $data[$bucketKey] = ['u10' => $u10, 'u24' => $u24];
            $dirty = true;
            return ['allowed' => false, 'reason' => '24h', 'count_10m' => count($u10), 'count_24h' => count($u24)];
        }

        $u10[$presetIdHex] = $now;
        $u24[$presetIdHex] = $now;
        $data[$bucketKey] = ['u10' => $u10, 'u24' => $u24];
        $dirty = true;
        return ['allowed' => true, 'reason' => '', 'count_10m' => count($u10), 'count_24h' => count($u24)];
    });
}

function consumeOneTimePresetToken(string $jti, int $exp): bool {
    if (!preg_match('/^[0-9a-f]{16}$/i', $jti)) {
        return false;
    }
    $cleanJti = strtolower($jti);
    $tokenFile = DATA_DIR . '/dl_tokens.json';
    $now = time();
    return withLockedJson($tokenFile, [], function (&$used, &$dirty) use ($cleanJti, $exp, $now) {
        foreach ($used as $k => $ts) {
            if (intval($ts) < $now) {
                unset($used[$k]);
                $dirty = true;
            }
        }
        if (isset($used[$cleanJti])) {
            return false;
        }
        $used[$cleanJti] = max($now + 60, $exp);
        $dirty = true;
        return true;
    });
}

function checkAndRecordModSkinQuota(string $keyHash, string $act, int $max10m, int $max24h): array {
    if ($max10m <= 0 && $max24h <= 0) {
        return ['allowed' => true, 'count_10m' => 0, 'count_24h' => 0];
    }
    $quotaFile = DATA_DIR . '/modskin_quota.json';
    $now = time();
    $bucket = strtolower(trim($act)) . ':' . $keyHash;
    return withLockedJson($quotaFile, [], function (&$data, &$dirty) use ($bucket, $max10m, $max24h, $now) {
        foreach ($data as $k => $list) {
            if (!is_array($list) || empty($list)) {
                unset($data[$k]);
                $dirty = true;
            }
        }
        $rawList = is_array($data[$bucket] ?? null) ? $data[$bucket] : [];
        $list24 = array_values(array_filter(array_map('intval', $rawList), static fn($ts) => ($now - $ts) < 86400));
        $list10 = array_values(array_filter($list24, static fn($ts) => ($now - $ts) < 600));
        if ($max10m > 0 && count($list10) >= $max10m) {
            $data[$bucket] = $list24;
            $dirty = true;
            return ['allowed' => false, 'reason' => '10m', 'count_10m' => count($list10), 'count_24h' => count($list24)];
        }
        if ($max24h > 0 && count($list24) >= $max24h) {
            $data[$bucket] = $list24;
            $dirty = true;
            return ['allowed' => false, 'reason' => '24h', 'count_10m' => count($list10), 'count_24h' => count($list24)];
        }
        $list24[] = $now;
        $data[$bucket] = $list24;
        $dirty = true;
        return ['allowed' => true, 'reason' => '', 'count_10m' => count($list10) + 1, 'count_24h' => count($list24)];
    });
}

function clientIpSubnetPrefix(string $ip): string {
    $clean = trim($ip);
    if ($clean === '') {
        return 'unknown';
    }
    $packed = @inet_pton($clean);
    if ($packed === false) {
        return $clean;
    }
    if (strlen($packed) === 4) {
        return bin2hex(substr($packed, 0, 3)); // /24 IPv4
    }
    if (strlen($packed) === 16) {
        return bin2hex(substr($packed, 0, 6)); // /48 IPv6
    }
    return $clean;
}

function checkAndRecordMultiIpShare(string $bucketKey, string $ip, int $maxSubnets15m): array {
    if ($maxSubnets15m <= 0 || $bucketKey === '') {
        return ['allowed' => true, 'subnets' => 0];
    }
    $subnet = clientIpSubnetPrefix($ip);
    $shareFile = DATA_DIR . '/share_guard.json';
    $now = time();
    return withLockedJson($shareFile, [], function (&$data, &$dirty) use ($bucketKey, $subnet, $maxSubnets15m, $now) {
        foreach ($data as $k => $map) {
            if (!is_array($map) || empty($map)) {
                unset($data[$k]);
                $dirty = true;
            }
        }
        $rawMap = is_array($data[$bucketKey] ?? null) ? $data[$bucketKey] : [];
        $active = [];
        foreach ($rawMap as $sub => $ts) {
            if (($now - intval($ts)) < 900) {
                $active[(string)$sub] = intval($ts);
            }
        }
        if (!isset($active[$subnet]) && count($active) >= $maxSubnets15m) {
            $data[$bucketKey] = $active;
            $dirty = true;
            return ['allowed' => false, 'subnets' => count($active)];
        }
        $active[$subnet] = $now;
        $data[$bucketKey] = $active;
        $dirty = true;
        return ['allowed' => true, 'subnets' => count($active)];
    });
}

function unbanDeviceHwid(string $hwid): bool {
    $clean = trim($hwid);
    if ($clean === '') {
        return false;
    }
    return withLockedJson(BANNED_DEVICES_FILE, [], function (&$list, &$dirty) use ($clean) {
        $next = [];
        $removed = false;
        foreach ($list as $item) {
            if (strcasecmp(trim((string)($item['hwid'] ?? '')), $clean) === 0) {
                $removed = true;
                continue;
            }
            $next[] = $item;
        }
        if ($removed) {
            $list = $next;
            $dirty = true;
        }
        return $removed;
    });
}

function unbanDeviceHwidByQuery(string $input): array {
    $clean = trim($input);
    if ($clean === '') {
        return ['ok' => false, 'reason' => 'empty'];
    }
    return withLockedJson(BANNED_DEVICES_FILE, [], function (&$list, &$dirty) use ($clean) {
        $exactIdx = null;
        $prefixIndices = [];
        foreach ($list as $idx => $item) {
            $itemHwid = trim((string)($item['hwid'] ?? ''));
            if ($itemHwid === '') {
                continue;
            }
            if (strcasecmp($itemHwid, $clean) === 0) {
                $exactIdx = $idx;
                break;
            }
            if (strlen($clean) >= 6 && stripos($itemHwid, $clean) === 0) {
                $prefixIndices[] = $idx;
            }
        }
        if ($exactIdx === null) {
            if (count($prefixIndices) > 1) {
                return ['ok' => false, 'reason' => 'ambiguous', 'count' => count($prefixIndices)];
            }
            if (count($prefixIndices) === 1) {
                $exactIdx = $prefixIndices[0];
            }
        }
        if ($exactIdx === null) {
            return ['ok' => false, 'reason' => 'not_found'];
        }
        $removedItem = $list[$exactIdx];
        array_splice($list, $exactIdx, 1);
        $dirty = true;
        return [
            'ok' => true,
            'hwid' => trim((string)($removedItem['hwid'] ?? '')),
            'source_key' => trim((string)($removedItem['source_key'] ?? '')),
        ];
    });
}

function unbanAllDeviceHwids(): int {
    return withLockedJson(BANNED_DEVICES_FILE, [], function (&$list, &$dirty) {
        $count = count($list);
        if ($count > 0) {
            $list = [];
            $dirty = true;
        }
        return $count;
    });
}

function unbanKeysLinkedToDevice(string $hwid): array {
    $cleanHwid = trim($hwid);
    if ($cleanHwid === '') {
        return [];
    }
    $restoredMasked = [];
    withLockedJson(KEYS_FILE, [], function (&$keys, &$dirty) use ($cleanHwid, &$restoredMasked) {
        foreach ($keys as &$k) {
            normalizeKey($k);
            if (strtolower((string)($k['status'] ?? 'active')) !== 'banned') {
                continue;
            }
            $matched = false;
            if (!empty($k['devices']) && is_array($k['devices'])) {
                foreach ($k['devices'] as $dev) {
                    if (strcasecmp(trim((string)($dev['hwid'] ?? '')), $cleanHwid) === 0) {
                        $matched = true;
                        break;
                    }
                }
            }
            if (!$matched) {
                continue;
            }
            $k['status'] = 'active';
            unset($k['ban_reason'], $k['banned_at'], $k['banned_by']);
            $dirty = true;
            $rawK = (string)($k['key'] ?? '');
            $len = strlen($rawK);
            $restoredMasked[] = $len > 8 ? (substr($rawK, 0, 4) . '****' . substr($rawK, -4)) : '****';
        }
        unset($k);
        return true;
    });
    return $restoredMasked;
}

function getApprovedDevices(): array {
    return readJsonFile(APPROVED_DEVICES_FILE, []);
}

function findActiveApprovedDevice(string $hwid): ?array {
    $needle = trim($hwid);
    if ($needle === '') {
        return null;
    }
    foreach (getApprovedDevices() as $d) {
        if (!empty($d['active']) && strcasecmp(trim((string)($d['hwid'] ?? '')), $needle) === 0) {
            return $d;
        }
    }
    return null;
}

function approveDeviceHwid(string $hwid, string $note = '', string $approvedBy = 'admin'): bool {
    $clean = trim($hwid);
    if ($clean === '') {
        return false;
    }
    return withLockedJson(APPROVED_DEVICES_FILE, [], function (&$list, &$dirty) use ($clean, $note, $approvedBy) {
        $nowStr = date('Y-m-d H:i:s');
        $updated = false;
        foreach ($list as &$item) {
            if (strcasecmp(trim((string)($item['hwid'] ?? '')), $clean) === 0) {
                $item['active'] = true;
                $item['note'] = trim($note);
                $item['approved_by'] = $approvedBy;
                $item['approved_at'] = $nowStr;
                $updated = true;
                break;
            }
        }
        unset($item);
        if (!$updated) {
            $list[] = [
                'hwid' => $clean,
                'note' => trim($note),
                'approved_by' => $approvedBy,
                'approved_at' => $nowStr,
                'active' => true,
            ];
        }
        $dirty = true;
        return true;
    });
}

function revokeApprovedDeviceHwid(string $hwid): bool {
    $clean = trim($hwid);
    if ($clean === '') {
        return false;
    }
    return withLockedJson(APPROVED_DEVICES_FILE, [], function (&$list, &$dirty) use ($clean) {
        $next = [];
        $removed = false;
        foreach ($list as $item) {
            if (strcasecmp(trim((string)($item['hwid'] ?? '')), $clean) === 0) {
                $removed = true;
                continue;
            }
            $next[] = $item;
        }
        if ($removed) {
            $list = $next;
            $dirty = true;
        }
        return $removed;
    });
}

function addLog($type, $username, $message, $ip = null, $hwid = null) {
    $ip = $ip ?: ($_SERVER['REMOTE_ADDR'] ?? 'Unknown');
    $entry = [
        'id' => bin2hex(random_bytes(6)),
        'time' => date('Y-m-d H:i:s'),
        'ts' => time(),
        'type' => (string)$type,
        'action' => (string)$type,
        'username' => (string)$username,
        'message' => (string)$message,
        'details' => (string)$message,
        'ip' => (string)$ip,
        'hwid' => $hwid,
    ];
    withLockedJson(LOGS_FILE, [], function (&$logs, &$dirty) use ($entry) {
        array_unshift($logs, $entry);
        if (count($logs) > 2000) {
            $logs = array_slice($logs, 0, 2000);
        }
        $dirty = true;
        return true;
    });
}

/**
 * Resolves masked keys, full HWIDs, and iOS model/version metadata for authenticated Admin log views.
 */
function enrichSecurityLogsForAdmin(array $logs, array $allKeys = null): array {
    if ($allKeys === null) {
        try {
            $allKeys = getKeys();
        } catch (\Throwable $e) {
            $allKeys = [];
        }
    }
    $maskedToFull = [];
    $hwidToInfo = [];
    foreach ($allKeys as $k) {
        $full = trim((string)($k['key'] ?? ''));
        if ($full === '') {
            continue;
        }
        if (strlen($full) > 8) {
            $masked = substr($full, 0, 4) . '****' . substr($full, -4);
            $maskedToFull[$masked] = $full;
        }
        $devs = is_array($k['devices'] ?? null) ? $k['devices'] : [];
        foreach ($devs as $d) {
            $hw = strtolower(trim((string)($d['hwid'] ?? '')));
            if ($hw === '') {
                continue;
            }
            $hwidToInfo[$hw] = [
                'key' => $full,
                'model' => trim((string)($d['model'] ?? '')),
                'ios' => trim((string)($d['ios'] ?? '')),
            ];
        }
    }

    $out = [];
    foreach ($logs as $row) {
        $usr = trim((string)($row['username'] ?? ($row['key'] ?? '')));
        $hw = strtolower(trim((string)($row['hwid'] ?? '')));
        $msg = (string)($row['message'] ?? ($row['details'] ?? ''));

        $fullKey = $usr;
        if ($usr !== '' && isset($maskedToFull[$usr])) {
            $fullKey = $maskedToFull[$usr];
        } elseif ($usr !== '' && str_contains($usr, '****') && str_contains($usr, ',')) {
            $parts = array_map('trim', explode(',', $usr));
            $resolvedParts = [];
            foreach ($parts as $p) {
                $resolvedParts[] = $maskedToFull[$p] ?? $p;
            }
            $fullKey = implode(', ', $resolvedParts);
        } elseif (($usr === '' || str_contains($usr, '****')) && $hw !== '' && !empty($hwidToInfo[$hw]['key'])) {
            $fullKey = $hwidToInfo[$hw]['key'];
        }

        if ($msg !== '' && str_contains($msg, '****')) {
            $msg = preg_replace_callback('/[A-Z0-9]{4}\*\*\*\*[A-Z0-9]{4}/i', function ($m) use ($maskedToFull) {
                $tok = $m[0];
                return $maskedToFull[$tok] ?? $tok;
            }, $msg);
        }

        $devModel = '';
        if (preg_match('/\bmodel=([^\s|]+)/', $msg, $mm)) {
            $devModel = trim((string)$mm[1]);
        } elseif ($hw !== '' && !empty($hwidToInfo[$hw]['model'])) {
            $devModel = $hwidToInfo[$hw]['model'];
        }

        $iosVer = '';
        if (preg_match('/\bios=([^\s|]+)/', $msg, $im)) {
            $iosVer = trim((string)$im[1]);
        } elseif ($hw !== '' && !empty($hwidToInfo[$hw]['ios'])) {
            $iosVer = $hwidToInfo[$hw]['ios'];
        }

        $row['full_key'] = $fullKey;
        $row['device_model'] = $devModel;
        $row['ios_version'] = $iosVer;
        $row['message'] = $msg;
        $row['details'] = $msg;
        $out[] = $row;
    }
    return $out;
}

function getCsrfToken(): string {
    if (empty($_SESSION['csrf_token'])) {
        $_SESSION['csrf_token'] = bin2hex(random_bytes(32));
    }
    return $_SESSION['csrf_token'];
}

function verifyCsrfToken(?string $token): bool {
    $expected = $_SESSION['csrf_token'] ?? '';
    return $expected !== '' && is_string($token) && hash_equals($expected, $token);
}

/**
 * Optional PDO connection when DB_DSN is configured in .env.
 */
function getOptionalPdo(): ?PDO {
    static $pdo = null;
    static $attempted = false;
    if ($attempted) {
        return $pdo;
    }
    $attempted = true;
    $dsn = envValue('DB_DSN', '');
    if ($dsn === '' || !class_exists('PDO')) {
        return null;
    }
    try {
        $pdo = new PDO($dsn, envValue('DB_USER', ''), envValue('DB_PASS', ''), [
            PDO::ATTR_ERRMODE => PDO::ERRMODE_EXCEPTION,
            PDO::ATTR_DEFAULT_FETCH_MODE => PDO::FETCH_ASSOC,
        ]);
    } catch (Throwable $e) {
        error_log('Optional PDO init failed: ' . $e->getMessage());
        $pdo = null;
    }
    return $pdo;
}

require_once __DIR__ . '/lib/ProductAuthVault.php';

