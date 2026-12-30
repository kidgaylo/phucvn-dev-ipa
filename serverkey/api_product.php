<?php
/**
 * PHUCVN ServerKey — Multi-Product Encrypted Auth Endpoint (PKV1: AES-256-GCM + HMAC-SHA256)
 */

require_once __DIR__ . '/config.php';

if (PHP_SAPI !== 'cli' && !headers_sent()) {
    header('Content-Type: application/json; charset=utf-8');
    header('Access-Control-Allow-Origin: *');
    header('Access-Control-Allow-Headers: Content-Type, Authorization');
    header('Access-Control-Allow-Methods: POST, OPTIONS');
    header('Cache-Control: no-store, no-cache, must-revalidate, max-age=0');
    header('X-Content-Type-Options: nosniff');
}

if (($_SERVER['REQUEST_METHOD'] ?? 'GET') === 'OPTIONS') {
    http_response_code(204);
    exit;
}

try {
    [$statusCode, $body] = ProductAuthVault::handleHttpRequest();
    http_response_code($statusCode);
    echo json_encode($body, JSON_UNESCAPED_UNICODE | JSON_UNESCAPED_SLASHES);
} catch (Throwable $e) {
    error_log('api_product failure: ' . $e->getMessage());
    http_response_code(500);
    echo json_encode([
        'v' => 1,
        'ok' => false,
        'code' => 'INTERNAL_ERROR',
        'error' => 'Internal server error',
    ], JSON_UNESCAPED_UNICODE | JSON_UNESCAPED_SLASHES);
}
