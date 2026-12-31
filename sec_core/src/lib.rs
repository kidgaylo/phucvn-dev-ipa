//! 3105 Zero-Trust Security Core (libsec_core.dylib)
//! Implements Control-Flow Flattened V3 Crypto Auth, Anti-Tamper, Self-Integrity & In-RAM V4 Decryptor.

pub mod anti_debug;
pub mod anti_hook;
pub mod crypto;
pub mod device;
pub mod integrity;
pub mod ios_ui;
pub mod localdev;
pub mod network;
pub mod sabotage;
pub mod secrets;
pub mod syscall_arm64;

use obfstr::obfstr;
use serde_json::json;
use std::ffi::{c_char, CStr, CString};
use std::sync::atomic::{AtomicBool, Ordering};
use std::sync::{Mutex, OnceLock};
use std::time::{Duration, Instant};
use zeroize::{Zeroize, Zeroizing};

pub use localdev::ffi::*;

static WATCHDOG_STARTED: AtomicBool = AtomicBool::new(false);
static GATE_BYPASS_LATCHED: AtomicBool = AtomicBool::new(false);
static BRAND_TAMPER_LATCHED: AtomicBool = AtomicBool::new(false);
static SERVER_HARD_BLOCKED: AtomicBool = AtomicBool::new(false);
static DENY_ATTACH_APPLIED: AtomicBool = AtomicBool::new(false);
static LAST_SERVER_BLOCK_INFO: OnceLock<Mutex<Option<(String, String)>>> = OnceLock::new();
static LAST_CLIENT_TAMPER_DETAIL: OnceLock<Mutex<String>> = OnceLock::new();

const TICKET_VALID_MAGIC: i32 = 0x3105_5A17;

fn record_server_block(code: &str, message: &str) {
    SERVER_HARD_BLOCKED.store(true, Ordering::SeqCst);
    let slot = LAST_SERVER_BLOCK_INFO.get_or_init(|| Mutex::new(None));
    if let Ok(mut guard) = slot.lock() {
        *guard = Some((code.to_string(), message.to_string()));
    }
}

fn clear_server_block() {
    SERVER_HARD_BLOCKED.store(false, Ordering::SeqCst);
    let slot = LAST_SERVER_BLOCK_INFO.get_or_init(|| Mutex::new(None));
    if let Ok(mut guard) = slot.lock() {
        *guard = None;
    }
}

fn record_client_tamper_detail(detail: &str) {
    let trimmed = detail.trim();
    if trimmed.is_empty() {
        return;
    }
    let slot = LAST_CLIENT_TAMPER_DETAIL.get_or_init(|| Mutex::new(String::new()));
    if let Ok(mut guard) = slot.lock() {
        if guard.is_empty() {
            *guard = trimmed.chars().take(200).collect();
        } else if !guard.contains(trimmed) && guard.len() < 180 {
            guard.push(';');
            guard.push_str(trimmed);
        }
    }
}

fn gather_tamper_detail(include_network_ports: bool) -> String {
    let mut parts: Vec<String> = Vec::new();
    let hook_ev = anti_hook::collect_hook_evidence(include_port_scan_val(include_network_ports));
    if !hook_ev.is_empty() {
        parts.push(hook_ev);
    }
    if anti_debug::anti_debug_bitmask() != 0 {
        parts.push("debugger".to_string());
    }
    if !integrity::verify_self_text_hash() {
        parts.push("sec_core_seal_mismatch".to_string());
    }
    if GATE_BYPASS_LATCHED.load(Ordering::SeqCst) {
        parts.push("gate_bypass".to_string());
    }
    if BRAND_TAMPER_LATCHED.load(Ordering::SeqCst) {
        parts.push("brand_tampered".to_string());
    }
    let slot = LAST_CLIENT_TAMPER_DETAIL.get_or_init(|| Mutex::new(String::new()));
    if let Ok(guard) = slot.lock() {
        if !guard.is_empty() {
            parts.push(guard.clone());
        }
    }
    parts.join(",")
}

#[inline(always)]
fn include_port_scan_val(v: bool) -> bool {
    v
}

/// Sends an encrypted V3 `tamper_report` telemetry/check-in packet directly to ServerKey.
fn send_tamper_report_beacon(tamper_flags: u32, detail: &str, gate_bypass: bool) {
    let saved_key = sabotage::get_cached_license_key_in(sabotage::VaultSlot::App)
        .map(|z| z.to_string())
        .unwrap_or_default();
    let (pkg, ver, bld) = integrity::read_bundle_identity();
    let fp = device::get_device_fingerprint();
    let app_h = integrity::compute_app_binary_hash();
    let sec_h = integrity::compute_sec_core_hash();
    let device_model = device::get_hardware_machine();
    let ios_version = device::get_os_version();

    let Ok(pkt) = crypto::build_v3_request_full(
        obfstr!("tamper_report"),
        obfstr!("security_monitor"),
        &pkg,
        &ver,
        &bld,
        &fp,
        &app_h,
        &sec_h,
        tamper_flags,
        if detail.is_empty() { None } else { Some(detail) },
        gate_bypass,
        &device_model,
        &ios_version,
        &saved_key,
        None,
        None,
    ) else {
        return;
    };

    let host = secrets::api_host();
    let path = secrets::api_path();
    let Ok(resp_raw) = network::post_encrypted_json_with_timeout(
        &host,
        &path,
        &pkt.outer_json,
        secrets::primary_spki_pin(),
        secrets::backup_spki_pin(),
        secrets::gen::REQUIRE_SPKI_PIN,
        8,
        6,
    ) else {
        return;
    };

    let Ok((decoded, _)) = crypto::verify_and_decrypt_v3_response(&pkt, &resp_raw) else {
        return;
    };

    sabotage::set_security_bypass(decoded.security_bypass);
    if decoded.security_bypass {
        GATE_BYPASS_LATCHED.store(false, Ordering::SeqCst);
        BRAND_TAMPER_LATCHED.store(false, Ordering::SeqCst);
        clear_server_block();
        return;
    }

    if !decoded.server_open
        || decoded.force_update
        || decoded.code == obfstr!("DEVICE_BANNED")
        || decoded.code == obfstr!("TAMPER_DETECTED")
        || decoded.code == obfstr!("KEY_REVOKED")
    {
        sabotage::wipe_vault(true);
        sabotage::wipe_vault_slot(sabotage::VaultSlot::Menu, true);
        record_server_block(&decoded.code, &decoded.message);
    }
}

/// Keep dylib static initializer side-effect free so iOS 16 dyld4 never hits thread/ptrace crashes before main().
#[no_mangle]
pub extern "C" fn init_sec_core() {
    start_watchdog_if_needed();
}

fn start_watchdog_if_needed() {
    if WATCHDOG_STARTED
        .compare_exchange(false, true, Ordering::SeqCst, Ordering::SeqCst)
        .is_ok()
    {
        std::thread::spawn(|| {
            let mut last_beacon_sent = Instant::now() - Duration::from_secs(60);
            let mut last_tamper_report = Instant::now() - Duration::from_secs(60);
            loop {
                std::thread::sleep(Duration::from_secs(5));
                if sabotage::is_security_bypass_approved() {
                    continue;
                }
                let gate_bypass = GATE_BYPASS_LATCHED.load(Ordering::SeqCst);
                let brand_tamper = BRAND_TAMPER_LATCHED.load(Ordering::SeqCst);
                let scan_flags = perform_flattened_tamper_scan(true);
                let combined_flags = scan_flags
                    | (if gate_bypass { 0x400 } else { 0 })
                    | (if brand_tamper { 0x800 } else { 0 });

                if combined_flags != 0 || sabotage::is_runtime_tamper_latched() {
                    sabotage::wipe_vault(true);
                    sabotage::wipe_vault_slot(sabotage::VaultSlot::Menu, true);
                    let detail = gather_tamper_detail(true);
                    if !detail.is_empty() {
                        record_client_tamper_detail(&detail);
                    }
                    if last_tamper_report.elapsed() >= Duration::from_secs(8) {
                        last_tamper_report = Instant::now();
                        last_beacon_sent = Instant::now();
                        send_tamper_report_beacon(combined_flags, &detail, gate_bypass);
                    }
                } else if !sabotage::is_security_bypass_pending()
                    && !SERVER_HARD_BLOCKED.load(Ordering::SeqCst)
                    && last_beacon_sent.elapsed() >= Duration::from_secs(25)
                {
                    last_beacon_sent = Instant::now();
                    send_tamper_report_beacon(0, "", false);
                }
            }
        });
    }
}

/// Control-flow flattened + opaque-predicate tamper evaluation across debug, hooks, and Mach-O integrity.
#[inline(never)]
fn perform_flattened_tamper_scan(include_network_ports: bool) -> u32 {
    if sabotage::is_security_bypass_approved() {
        return 0;
    }
    let seed = secrets::gen::OPAQUE_SEED;
    // Opaque predicate always true modulo arithmetic invariant: (x * x + x) is always even
    let opaque_even = ((seed.wrapping_mul(seed)).wrapping_add(seed)) & 1;

    let mut state: u32 = if opaque_even == 0 { 0x1A } else { 0x9F };
    let mut acc_flags: u32 = 0;

    loop {
        match state {
            0x1A => {
                acc_flags |= anti_debug::anti_debug_bitmask();
                state = if (seed ^ 0xFF) != 0 { 0x3C } else { 0x7E };
            }
            0x3C => {
                acc_flags |= anti_hook::anti_hook_bitmask(include_network_ports);
                state = 0x5E;
            }
            0x5E => {
                if !integrity::verify_self_text_hash() {
                    acc_flags |= 0x100;
                }
                state = 0x7E;
            }
            0x7E => {
                if integrity::compute_app_binary_hash_bytes().is_none() && cfg!(target_vendor = "apple") {
                    acc_flags |= 0x200;
                }
                break;
            }
            _ => {
                acc_flags |= 0x400;
                break;
            }
        }
    }

    acc_flags
}

fn to_c_string(s: String) -> *mut c_char {
    CString::new(s)
        .map(|c| c.into_raw())
        .unwrap_or(core::ptr::null_mut())
}

enum ExchangeFailure {
    Network(String),
    Crypto(String),
    Tampered(String),
}

impl ExchangeFailure {
    fn into_error_json(self, include_ticket: bool) -> String {
        let (status, code, msg) = match self {
            ExchangeFailure::Network(msg) => ("network_error", "NETWORK_ERROR", msg),
            ExchangeFailure::Crypto(msg) => ("crypto_error", "CRYPTO_ERROR", msg),
            ExchangeFailure::Tampered(msg) => ("tampered", "TAMPER_DETECTED", msg),
        };
        let mut obj = json!({
            "ok": false,
            "status": status,
            "code": code,
            "server_open": true,
            "force_update": false,
            "message": msg,
        });
        if include_ticket {
            obj["ticket"] = json!("");
        }
        obj.to_string()
    }
}

fn execute_v3_exchange_flattened(
    slot: sabotage::VaultSlot,
    op: &str,
    license_key: &str,
) -> Result<String, ExchangeFailure> {
    let default_scope = match slot {
        sabotage::VaultSlot::App => "app",
        sabotage::VaultSlot::Menu => "menu",
    };
    execute_v3_exchange_flattened_ex(slot, op, default_scope, license_key, None, None)
}

fn execute_v3_exchange_flattened_ex(
    slot: sabotage::VaultSlot,
    op: &str,
    scope: &str,
    license_key: &str,
    modskin_action: Option<&str>,
    modskin_payload: Option<&serde_json::Value>,
) -> Result<String, ExchangeFailure> {
    let seed = secrets::gen::OPAQUE_SEED;
    let opaque_even = ((seed.wrapping_mul(seed)).wrapping_add(seed)) & 1;
    let mut step: u32 = if opaque_even == 0 { 11 } else { 99 };
    let mut tamper: u32 = 0;
    let mut pkt_opt: Option<crypto::EncryptedExchangePacket> = None;
    let mut resp_raw = Zeroizing::new(String::new());
    let mut result_json = Zeroizing::new(String::new());

    loop {
        match step {
            11 => {
                let bypass_approved = sabotage::is_security_bypass_approved();
                let gate_bypass = GATE_BYPASS_LATCHED.load(Ordering::SeqCst);
                let brand_tamper = BRAND_TAMPER_LATCHED.load(Ordering::SeqCst);
                let scan_flags = if bypass_approved {
                    0
                } else {
                    perform_flattened_tamper_scan(false)
                };
                tamper = scan_flags
                    | (if gate_bypass { 0x400 } else { 0 })
                    | (if brand_tamper { 0x800 } else { 0 });
                // On preflight/tamper_report, always report tamper_flags to ServerKey so admin-approved HWIDs
                // can receive a signed security_bypass=true verdict and cracked/patched HWIDs are auto-blocked.
                if op != obfstr!("preflight")
                    && op != obfstr!("tamper_report")
                    && !bypass_approved
                    && (tamper != 0 || sabotage::is_runtime_tamper_latched() || SERVER_HARD_BLOCKED.load(Ordering::SeqCst))
                {
                    sabotage::wipe_vault(true);
                    let detail = gather_tamper_detail(false);
                    std::thread::spawn(move || {
                        send_tamper_report_beacon(tamper, &detail, gate_bypass);
                    });
                    return Err(ExchangeFailure::Tampered(format!(
                        "Phát hiện bất thường môi trường thực thi [mã 0x{tamper:x}]."
                    )));
                }
                step = 22;
            }
            22 => {
                let (pkg, ver, bld) = integrity::read_bundle_identity();
                let fp = device::get_device_fingerprint();
                let app_h = integrity::compute_app_binary_hash();
                let sec_h = integrity::compute_sec_core_hash();
                let device_model = device::get_hardware_machine();
                let ios_version = device::get_os_version();
                let detail = if tamper != 0 {
                    gather_tamper_detail(false)
                } else {
                    String::new()
                };
                let gate_bypass = GATE_BYPASS_LATCHED.load(Ordering::SeqCst);
                pkt_opt = Some(
                    crypto::build_v3_request_full(
                        op,
                        scope,
                        &pkg,
                        &ver,
                        &bld,
                        &fp,
                        &app_h,
                        &sec_h,
                        tamper,
                        if detail.is_empty() { None } else { Some(detail.as_str()) },
                        gate_bypass,
                        &device_model,
                        &ios_version,
                        license_key,
                        modskin_action,
                        modskin_payload,
                    )
                    .map_err(ExchangeFailure::Crypto)?,
                );
                step = 33;
            }
            33 => {
                let pkt = pkt_opt
                    .as_ref()
                    .ok_or_else(|| ExchangeFailure::Crypto("Missing packet".to_string()))?;
                let host = secrets::api_host();
                let path = secrets::api_path();
                let is_modskin_relay = op == obfstr!("modskin_api");
                let (overall_s, read_s) = if is_modskin_relay { (45, 35) } else { (8, 6) };
                *resp_raw = network::post_encrypted_json_with_timeout(
                    &host,
                    &path,
                    &pkt.outer_json,
                    secrets::primary_spki_pin(),
                    secrets::backup_spki_pin(),
                    secrets::gen::REQUIRE_SPKI_PIN,
                    overall_s,
                    read_s,
                )
                .map_err(ExchangeFailure::Network)?;
                step = 44;
            }
            44 => {
                let pkt = pkt_opt
                    .as_ref()
                    .ok_or_else(|| ExchangeFailure::Crypto("Missing packet".to_string()))?;
                let (decoded, raw_env) = crypto::verify_and_decrypt_v3_response(pkt, &resp_raw)
                    .map_err(|e| {
                        sabotage::wipe_vault_slot(slot, false);
                        ExchangeFailure::Crypto(e)
                    })?;
                *resp_raw = String::new();

                // Apply server-signed HWID security bypass verdict immediately after Ed25519 + AEAD verification.
                sabotage::set_security_bypass(decoded.security_bypass);
                if decoded.security_bypass {
                    GATE_BYPASS_LATCHED.store(false, Ordering::SeqCst);
                    BRAND_TAMPER_LATCHED.store(false, Ordering::SeqCst);
                    clear_server_block();
                } else if !DENY_ATTACH_APPLIED.swap(true, Ordering::SeqCst) {
                    anti_debug::enforce_deny_attach();
                }

                if !decoded.security_bypass {
                    if !decoded.server_open
                        || decoded.force_update
                        || decoded.code == obfstr!("DEVICE_BANNED")
                        || decoded.code == obfstr!("TAMPER_DETECTED")
                    {
                        record_server_block(&decoded.code, &decoded.message);
                    } else if decoded.status == obfstr!("ok") {
                        clear_server_block();
                    }
                    let post_tamper = perform_flattened_tamper_scan(false);
                    if post_tamper != 0 || sabotage::is_runtime_tamper_latched() {
                        sabotage::wipe_vault(true);
                        if decoded.code != "TAMPER_DETECTED" && decoded.code != "DEVICE_BANNED" {
                            return Err(ExchangeFailure::Tampered(format!(
                                "Phát hiện bất thường môi trường thực thi [mã 0x{post_tamper:x}]."
                            )));
                        }
                    }
                }

                let mut ticket = Zeroizing::new(String::new());
                if op == obfstr!("activate") || op == obfstr!("heartbeat") {
                    if decoded.server_open && !decoded.force_update && decoded.license.valid {
                        *ticket = sabotage::activate_vault_session_in(slot, license_key, &decoded)
                            .map_err(|e| {
                                sabotage::wipe_vault_slot(slot, false);
                                ExchangeFailure::Crypto(e)
                            })?;
                    } else {
                        sabotage::wipe_vault_slot(slot, false);
                    }
                } else if op == obfstr!("authorize_action") || op == obfstr!("modskin_api") {
                    let modskin_scope_ok = if op == obfstr!("modskin_api") || scope == obfstr!("create_modskin") {
                        decoded.license.modskin_3d_allowed
                    } else {
                        true
                    };
                    let granted = decoded.server_open
                        && !decoded.force_update
                        && decoded.status == obfstr!("ok")
                        && decoded.code == obfstr!("OK")
                        && decoded.license.valid
                        && decoded.action_authorized
                        && modskin_scope_ok;
                    if !decoded.server_open
                        || decoded.force_update
                        || decoded.code == obfstr!("TAMPER_DETECTED")
                        || decoded.code == obfstr!("DEVICE_BANNED")
                        || decoded.code == obfstr!("KEY_REVOKED")
                        || decoded.code == obfstr!("KEY_EXPIRED")
                        || decoded.code == obfstr!("INVALID_KEY")
                        || decoded.code == obfstr!("DEVICE_MISMATCH")
                    {
                        sabotage::wipe_vault_slot(slot, false);
                    }
                    if !granted {
                        let out = json!({
                            "ok": false,
                            "authorized": false,
                            "status": decoded.status,
                            "code": decoded.code,
                            "server_open": decoded.server_open,
                            "force_update": decoded.force_update,
                            "security_bypass": decoded.security_bypass,
                            "min_version": decoded.min_version,
                            "latest_version": decoded.latest_version,
                            "download_url": decoded.download_url,
                            "app_bg_url": decoded.app_bg_url,
                            "app_bg_sha256": decoded.app_bg_sha256,
                            "message": decoded.message,
                            "license": decoded.license,
                            "fakelag_config": decoded.fakelag_config,
                            "action_authorized": false,
                            "action_scope": decoded.action_scope,
                            "pkg": pkt.pkg,
                            "ver": pkt.ver,
                            "fp": pkt.fp,
                            "req_nonce": pkt.req_nonce_hex,
                            "raw_envelope": raw_env,
                        });
                        *result_json = out.to_string();
                        step = 55;
                        continue;
                    }
                } else if !decoded.server_open || decoded.force_update || decoded.code == "TAMPER_DETECTED" {
                    sabotage::wipe_vault_slot(slot, false);
                }

                let out = json!({
                    "ok": true,
                    "authorized": decoded.action_authorized,
                    "status": decoded.status,
                    "code": decoded.code,
                    "server_open": decoded.server_open,
                    "force_update": decoded.force_update,
                    "security_bypass": decoded.security_bypass,
                    "min_version": decoded.min_version,
                    "latest_version": decoded.latest_version,
                    "download_url": decoded.download_url,
                    "app_bg_url": decoded.app_bg_url,
                    "app_bg_sha256": decoded.app_bg_sha256,
                    "message": decoded.message,
                    "license": decoded.license,
                    "preset_statuses": decoded.preset_statuses,
                    "fakelag_config": decoded.fakelag_config,
                    "action_authorized": decoded.action_authorized,
                    "action_scope": decoded.action_scope,
                    "action_permit": decoded.action_permit,
                    "modskin_studio_url": decoded.modskin_studio_url,
                    "modskin_response": decoded.modskin_response,
                    "ticket": ticket.as_str(),
                    "pkg": pkt.pkg,
                    "ver": pkt.ver,
                    "fp": pkt.fp,
                    "req_nonce": pkt.req_nonce_hex,
                    "raw_envelope": raw_env,
                });
                *result_json = out.to_string();
                step = 55;
            }
            55 => return Ok(core::mem::take(&mut *result_json)),
            _ => return Err(ExchangeFailure::Crypto(obfstr!("Control flow integrity error").to_string())),
        }
    }
}

unsafe fn activate_for_slot(slot: sabotage::VaultSlot, key_cstr: *const c_char) -> *mut c_char {
    let mut key_owned = if key_cstr.is_null() {
        String::new()
    } else {
        CStr::from_ptr(key_cstr)
            .to_string_lossy()
            .trim()
            .to_string()
    };
    let res = match execute_v3_exchange_flattened(slot, obfstr!("activate"), &key_owned) {
        Ok(json_s) => to_c_string(json_s),
        Err(e) => {
            if !matches!(e, ExchangeFailure::Network(_)) {
                sabotage::wipe_vault_slot(slot, false);
            }
            to_c_string(e.into_error_json(true))
        }
    };
    key_owned.zeroize();
    res
}

fn heartbeat_for_slot(slot: sabotage::VaultSlot) -> *mut c_char {
    let Some(saved_key) = sabotage::get_cached_license_key_in(slot) else {
        return to_c_string(
            json!({
                "ok": false,
                "status": "denied",
                "code": "NO_SESSION",
                "message": "No active license key in RAM vault"
            })
            .to_string(),
        );
    };
    match execute_v3_exchange_flattened(slot, obfstr!("heartbeat"), &saved_key) {
        Ok(json_s) => to_c_string(json_s),
        Err(e) => to_c_string(e.into_error_json(false)),
    }
}

unsafe fn verify_ticket_for_slot(slot: sabotage::VaultSlot, ticket_cstr: *const c_char) -> i32 {
    if perform_flattened_tamper_scan(false) != 0 {
        sabotage::wipe_vault_slot(slot, true);
        return 0;
    }
    if ticket_cstr.is_null() {
        return 0;
    }
    let ticket = CStr::from_ptr(ticket_cstr).to_string_lossy();
    if sabotage::verify_ticket_valid_in(slot, &ticket) {
        TICKET_VALID_MAGIC
    } else {
        0
    }
}

unsafe fn decrypt_v4_for_slot(
    slot: sabotage::VaultSlot,
    asset_ptr: *const u8,
    asset_len: usize,
    ticket_cstr: *const c_char,
    out_len: *mut usize,
) -> *mut u8 {
    if !out_len.is_null() {
        *out_len = 0;
    }
    if perform_flattened_tamper_scan(false) != 0 {
        sabotage::mark_tampered_and_terminate();
    }
    if asset_ptr.is_null() || asset_len == 0 || ticket_cstr.is_null() || out_len.is_null() {
        return core::ptr::null_mut();
    }
    let ticket = CStr::from_ptr(ticket_cstr).to_string_lossy();
    let asset_slice = core::slice::from_raw_parts(asset_ptr, asset_len);

    match sabotage::decrypt_v4_asset_in_ram_in(slot, asset_slice, &ticket) {
        Ok(pt_zero) => {
            let mut boxed = pt_zero.to_vec().into_boxed_slice();
            let ptr = boxed.as_mut_ptr();
            let len = boxed.len();
            core::mem::forget(boxed);
            *out_len = len;
            ptr
        }
        Err(_) => core::ptr::null_mut(),
    }
}

/// Checks server open/closed status & mandatory force update using encrypted + Ed25519-signed V3 preflight.
#[no_mangle]
pub extern "C" fn sec_core_preflight() -> *mut c_char {
    start_watchdog_if_needed();
    match execute_v3_exchange_flattened(sabotage::VaultSlot::App, obfstr!("preflight"), "") {
        Ok(json_s) => to_c_string(json_s),
        Err(e) => {
            sabotage::wipe_vault(false);
            to_c_string(e.into_error_json(false))
        }
    }
}

/// Authenticates license key against server V3 API, populating masked RAM session + V4 bundle keys.
#[no_mangle]
pub unsafe extern "C" fn sec_core_activate(key_cstr: *const c_char) -> *mut c_char {
    activate_for_slot(sabotage::VaultSlot::App, key_cstr)
}

/// Periodic heartbeat re-verifying kill-switch, force-update, and key expiry.
#[no_mangle]
pub extern "C" fn sec_core_heartbeat() -> *mut c_char {
    heartbeat_for_slot(sabotage::VaultSlot::App)
}

/// Verifies ticket and runtime tamper state, returning magic marker on valid unlocked session.
#[no_mangle]
pub unsafe extern "C" fn sec_core_verify_ticket(ticket_cstr: *const c_char) -> i32 {
    verify_ticket_for_slot(sabotage::VaultSlot::App, ticket_cstr)
}

/// Stream-decrypts a V4 `.3105` container directly in RAM. Returns NULL unless ticket & server keys are valid.
#[no_mangle]
pub unsafe extern "C" fn sec_core_decrypt_v4(
    asset_ptr: *const u8,
    asset_len: usize,
    ticket_cstr: *const c_char,
    out_len: *mut usize,
) -> *mut u8 {
    decrypt_v4_for_slot(sabotage::VaultSlot::App, asset_ptr, asset_len, ticket_cstr, out_len)
}

/// Authenticates dedicated Menu PHUCVN EXE key against server V3 API into isolated MENU_VAULT.
#[no_mangle]
pub unsafe extern "C" fn sec_core_menu_activate(key_cstr: *const c_char) -> *mut c_char {
    activate_for_slot(sabotage::VaultSlot::Menu, key_cstr)
}

#[no_mangle]
pub extern "C" fn sec_core_menu_heartbeat() -> *mut c_char {
    heartbeat_for_slot(sabotage::VaultSlot::Menu)
}

#[no_mangle]
pub unsafe extern "C" fn sec_core_menu_verify_ticket(ticket_cstr: *const c_char) -> i32 {
    verify_ticket_for_slot(sabotage::VaultSlot::Menu, ticket_cstr)
}

#[no_mangle]
pub unsafe extern "C" fn sec_core_menu_decrypt_v4(
    asset_ptr: *const u8,
    asset_len: usize,
    ticket_cstr: *const c_char,
    out_len: *mut usize,
) -> *mut u8 {
    decrypt_v4_for_slot(sabotage::VaultSlot::Menu, asset_ptr, asset_len, ticket_cstr, out_len)
}

#[no_mangle]
pub extern "C" fn sec_core_menu_wipe_session() {
    sabotage::wipe_vault_slot(sabotage::VaultSlot::Menu, false);
}

#[no_mangle]
pub extern "C" fn sec_core_device_fp() -> *mut c_char {
    start_watchdog_if_needed();
    to_c_string(device::get_device_fingerprint())
}

#[no_mangle]
pub extern "C" fn sec_core_wipe_session() {
    sabotage::wipe_vault(false);
}

/// Live-authorizes creating AIM / ModSkin actions against ServerKey V3 before permitting creation or apply.
#[no_mangle]
pub unsafe extern "C" fn sec_core_authorize_action(scope_cstr: *const c_char) -> *mut c_char {
    let scope = if scope_cstr.is_null() {
        obfstr!("create_aim").to_string()
    } else {
        let s = CStr::from_ptr(scope_cstr).to_string_lossy().trim().to_string();
        if s.is_empty() {
            obfstr!("create_aim").to_string()
        } else {
            s
        }
    };
    let Some(saved_key) = sabotage::get_cached_license_key_in(sabotage::VaultSlot::App) else {
        return to_c_string(
            json!({
                "ok": false,
                "authorized": false,
                "action_authorized": false,
                "status": "denied",
                "code": "NO_SESSION",
                "message": "Chưa xác thực Key hợp lệ trên ServerKey (phát hiện bỏ qua bước xác thực)."
            })
            .to_string(),
        );
    };
    match execute_v3_exchange_flattened_ex(
        sabotage::VaultSlot::App,
        obfstr!("authorize_action"),
        &scope,
        &saved_key,
        None,
        None,
    ) {
        Ok(json_s) => to_c_string(json_s),
        Err(e) => to_c_string(e.into_error_json(false)),
    }
}

/// Proxies ModSkin API (`manifest`, `catalog`, `export`, `download`) inside encrypted+signed V3 ServerKey channel.
#[no_mangle]
pub unsafe extern "C" fn sec_core_modskin_api(
    action_cstr: *const c_char,
    payload_json_cstr: *const c_char,
) -> *mut c_char {
    if action_cstr.is_null() {
        return to_c_string(
            json!({
                "ok": false,
                "authorized": false,
                "code": "INVALID_MODSKIN_ACTION",
                "message": "Thiếu thao tác Mod Skin API."
            })
            .to_string(),
        );
    }
    let ms_action = CStr::from_ptr(action_cstr).to_string_lossy().trim().to_string();
    let payload_val: serde_json::Value = if payload_json_cstr.is_null() {
        json!({})
    } else {
        let raw = CStr::from_ptr(payload_json_cstr).to_string_lossy();
        serde_json::from_str(&raw).unwrap_or_else(|_| json!({}))
    };

    let Some(saved_key) = sabotage::get_cached_license_key_in(sabotage::VaultSlot::App) else {
        return to_c_string(
            json!({
                "ok": false,
                "authorized": false,
                "action_authorized": false,
                "status": "denied",
                "code": "NO_SESSION",
                "message": "Chưa xác thực Key hợp lệ trên ServerKey (phát hiện bỏ qua bước xác thực)."
            })
            .to_string(),
        );
    };
    match execute_v3_exchange_flattened_ex(
        sabotage::VaultSlot::App,
        obfstr!("modskin_api"),
        obfstr!("create_modskin"),
        &saved_key,
        Some(&ms_action),
        Some(&payload_val),
    ) {
        Ok(json_s) => to_c_string(json_s),
        Err(e) => to_c_string(e.into_error_json(false)),
    }
}

#[no_mangle]
pub extern "C" fn sec_core_tamper_detected() -> bool {
    sabotage::is_runtime_tamper_latched() || perform_flattened_tamper_scan(false) != 0
}

#[no_mangle]
pub unsafe extern "C" fn sec_core_download_preset(
    rel_path_cstr: *const c_char,
    expected_sha256_cstr: *const c_char,
    out_len: *mut usize,
) -> *mut u8 {
    if !out_len.is_null() {
        *out_len = 0;
    }
    if rel_path_cstr.is_null() {
        return core::ptr::null_mut();
    }
    if perform_flattened_tamper_scan(false) != 0 || sabotage::is_runtime_tamper_latched() {
        return core::ptr::null_mut();
    }
    let rel_path = match CStr::from_ptr(rel_path_cstr).to_str() {
        Ok(s) => s.trim(),
        Err(_) => return core::ptr::null_mut(),
    };
    let expected_sha = if expected_sha256_cstr.is_null() {
        ""
    } else {
        CStr::from_ptr(expected_sha256_cstr)
            .to_str()
            .unwrap_or("")
            .trim()
    };

    let host = secrets::api_host();
    let api_path = secrets::api_path();
    let prefix = if let Some(idx) = api_path.find("/api/v3") {
        api_path[..idx].trim_end_matches('/')
    } else if let Some(idx) = api_path.find("/api_v2.php") {
        api_path[..idx].trim_end_matches('/')
    } else {
        ""
    };
    let resolved_path = if !prefix.is_empty() && !rel_path.starts_with(prefix) {
        format!("{prefix}{rel_path}")
    } else {
        rel_path.to_string()
    };

    let bytes = match network::get_pinned_bytes(
        &host,
        &resolved_path,
        secrets::primary_spki_pin(),
        secrets::backup_spki_pin(),
        secrets::gen::REQUIRE_SPKI_PIN,
    ) {
        Ok(b) => b,
        Err(err_msg) => {
            let (code, message) = if let Some(rest) = err_msg.strip_prefix("HTTP_ERR|") {
                let mut parts = rest.splitn(2, '|');
                let status = parts.next().unwrap_or("0");
                let body = parts.next().unwrap_or("");
                if let Ok(val) = serde_json::from_str::<serde_json::Value>(body) {
                    let c = val
                        .get("code")
                        .and_then(|v| v.as_str())
                        .unwrap_or(if status == "403" { "HTTP_403" } else { "HTTP_ERROR" })
                        .to_string();
                    let m = val
                        .get("error")
                        .or_else(|| val.get("message"))
                        .and_then(|v| v.as_str())
                        .unwrap_or("")
                        .to_string();
                    (c, m)
                } else {
                    (format!("HTTP_{status}"), err_msg.clone())
                }
            } else {
                ("NETWORK_ERROR".to_string(), err_msg)
            };
            let sentinel = serde_json::json!({
                "__3105_dl_err__": true,
                "code": code,
                "message": message,
            })
            .to_string();
            let mut boxed = sentinel.into_bytes().into_boxed_slice();
            let len = boxed.len();
            let ptr = boxed.as_mut_ptr();
            core::mem::forget(boxed);
            if !out_len.is_null() {
                *out_len = len;
            }
            return ptr;
        }
    };
    if !expected_sha.is_empty() {
        use sha2::{Digest, Sha256};
        let actual_hex = hex::encode(Sha256::digest(&bytes));
        if !actual_hex.eq_ignore_ascii_case(expected_sha) {
            return core::ptr::null_mut();
        }
    }
    let mut boxed = bytes.into_boxed_slice();
    let len = boxed.len();
    let ptr = boxed.as_mut_ptr();
    core::mem::forget(boxed);
    if !out_len.is_null() {
        *out_len = len;
    }
    ptr
}

#[no_mangle]
pub unsafe extern "C" fn sec_core_free_string(ptr: *mut c_char) {
    if !ptr.is_null() {
        let c = CString::from_raw(ptr);
        let mut z = c.into_bytes();
        z.zeroize();
    }
}

#[no_mangle]
pub unsafe extern "C" fn sec_core_free_bytes(ptr: *mut u8, len: usize) {
    if !ptr.is_null() && len > 0 {
        let mut slice = Box::from_raw(core::ptr::slice_from_raw_parts_mut(ptr, len));
        (*slice).zeroize();
    }
}

/// Verifies at critical UI / Apply / ModSkin checkpoints that the session was legitimately
/// unlocked via ServerKey (`VAULT.active`) and runtime environment is untampered.
/// If UI/Apply is entered while vault is inactive, flags `gate_bypass` and immediately reports to ServerKey.
#[no_mangle]
pub extern "C" fn sec_core_guard_checkpoint(ctx_code: u32) -> i32 {
    start_watchdog_if_needed();
    if sabotage::is_security_bypass_approved() {
        return TICKET_VALID_MAGIC;
    }
    if SERVER_HARD_BLOCKED.load(Ordering::SeqCst) {
        sabotage::wipe_vault(true);
        sabotage::wipe_vault_slot(sabotage::VaultSlot::Menu, true);
        return 0;
    }
    let scan = perform_flattened_tamper_scan(false);
    let vault_inactive = !sabotage::is_any_vault_active();
    // Only classify inactive vault as a crack Gate Bypass if either:
    // - ctx_code >= 2 (privileged Apply/ModSkin action entered with inactive vault), or
    // - ctx_code == 1 (UI root checkpoint) and no verified ServerKey unlock EVER occurred in this process.
    // Passive ctx_code == 1 checks racing with normal expiry/network/logout vault wipes return 0 cleanly.
    let gate_bypass = if ctx_code >= 2 {
        vault_inactive
    } else if ctx_code == 1 {
        vault_inactive && !sabotage::has_ever_unlocked_in_process()
    } else {
        false
    };
    if gate_bypass {
        GATE_BYPASS_LATCHED.store(true, Ordering::SeqCst);
        record_client_tamper_detail(&format!("gate_bypass_ctx_{ctx_code}"));
    }
    if scan != 0 || gate_bypass || BRAND_TAMPER_LATCHED.load(Ordering::SeqCst) || sabotage::is_runtime_tamper_latched() {
        sabotage::wipe_vault(true);
        sabotage::wipe_vault_slot(sabotage::VaultSlot::Menu, true);
        let flags = scan
            | (if gate_bypass { 0x400 } else { 0 })
            | (if BRAND_TAMPER_LATCHED.load(Ordering::SeqCst) { 0x800 } else { 0 });
        let detail = gather_tamper_detail(false);
        std::thread::spawn(move || {
            send_tamper_report_beacon(flags, &detail, gate_bypass);
        });
        return 0;
    }
    if vault_inactive && ctx_code >= 1 {
        return 0;
    }
    TICKET_VALID_MAGIC
}

/// Immediately latches and reports client-side crack/rebrand/hook evidence to ServerKey.
#[no_mangle]
pub unsafe extern "C" fn sec_core_report_client_tamper(
    reason_cstr: *const c_char,
    tamper_code: u32,
) -> *mut c_char {
    let reason = if reason_cstr.is_null() {
        "client_tamper".to_string()
    } else {
        CStr::from_ptr(reason_cstr).to_string_lossy().trim().to_string()
    };
    if reason.contains("brand") {
        BRAND_TAMPER_LATCHED.store(true, Ordering::SeqCst);
    }
    if reason.contains("gate") {
        GATE_BYPASS_LATCHED.store(true, Ordering::SeqCst);
    }
    record_client_tamper_detail(&reason);
    if !sabotage::is_security_bypass_approved() {
        sabotage::wipe_vault(true);
        sabotage::wipe_vault_slot(sabotage::VaultSlot::Menu, true);
        send_tamper_report_beacon(tamper_code | 0x800, &reason, reason.contains("gate"));
    }
    sec_core_last_block_reason()
}

/// Returns JSON describing any active ServerKey crack/ban/lock verdict observed by the background beacon.
#[no_mangle]
pub extern "C" fn sec_core_last_block_reason() -> *mut c_char {
    if sabotage::is_security_bypass_approved() {
        return to_c_string(json!({ "blocked": false }).to_string());
    }
    let blocked_server = SERVER_HARD_BLOCKED.load(Ordering::SeqCst);
    let slot = LAST_SERVER_BLOCK_INFO.get_or_init(|| Mutex::new(None));
    let (code, message) = slot
        .lock()
        .ok()
        .and_then(|g| g.clone())
        .unwrap_or_else(|| (String::new(), String::new()));
    if blocked_server {
        return to_c_string(
            json!({
                "blocked": true,
                "code": if code.is_empty() { "TAMPER_DETECTED" } else { code.as_str() },
                "message": message,
            })
            .to_string(),
        );
    }
    to_c_string(json!({ "blocked": false }).to_string())
}

/// Computes HMAC-SHA256 attestation proving this dylib matches 3105's exact ServerKey host & public keys.
#[no_mangle]
pub unsafe extern "C" fn sec_core_attest_challenge(nonce_hex_cstr: *const c_char) -> *mut c_char {
    if nonce_hex_cstr.is_null() {
        return to_c_string(String::new());
    }
    if !secrets::verify_secrets_binding() {
        return to_c_string(String::new());
    }
    let nonce_hex = CStr::from_ptr(nonce_hex_cstr).to_string_lossy().trim().to_string();
    if nonce_hex.len() < 16 || nonce_hex.len() > 128 {
        return to_c_string(String::new());
    }
    let bind_hex = hex::encode(secrets::compute_runtime_secrets_bind());
    let key = secrets::attest_key();
    let mac = crypto::hmac_sha256(key.as_ref(), &[nonce_hex.as_bytes(), b"|", bind_hex.as_bytes()]);
    to_c_string(hex::encode(mac))
}
