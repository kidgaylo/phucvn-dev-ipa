#[cfg(target_vendor = "apple")]
use crate::integrity::apple_sys::{_dyld_get_image_name, _dyld_image_count};
use obfstr::obfstr;
#[cfg(target_vendor = "apple")]
use std::ffi::{CStr, CString};

/// Detects injected dylibs/frameworks (ESign, Feather, TrollFools, Substrate, Frida, Dump tools, etc.).
pub fn find_suspicious_dylib_name() -> Option<String> {
    #[cfg(target_vendor = "apple")]
    unsafe {
        let normalize_apple_path = |raw: &str| -> String {
            let lower = raw.to_ascii_lowercase();
            if let Some(rest) = lower.strip_prefix(obfstr!("/private/")) {
                format!("/{rest}")
            } else {
                lower
            }
        };

        let count = _dyld_image_count();
        let main_exec_norm = if count > 0 {
            let p0 = _dyld_get_image_name(0);
            if !p0.is_null() {
                CStr::from_ptr(p0)
                    .to_str()
                    .map(normalize_apple_path)
                    .unwrap_or_default()
            } else {
                String::new()
            }
        } else {
            String::new()
        };

        let app_bundle_prefix: String = if let Some(pos) = main_exec_norm.find(obfstr!(".app/")) {
            main_exec_norm[..pos + 5].to_string()
        } else if let Some(pos) = main_exec_norm.rfind('/') {
            main_exec_norm[..=pos].to_string()
        } else {
            String::new()
        };

        for i in 0..count {
            if i == 0 {
                continue;
            }
            let ptr = _dyld_get_image_name(i);
            if ptr.is_null() {
                continue;
            }
            if let Ok(raw) = CStr::from_ptr(ptr).to_str() {
                let norm = normalize_apple_path(raw);
                if !main_exec_norm.is_empty() && norm == main_exec_norm {
                    continue;
                }
                let filename = norm.rsplit('/').next().unwrap_or(norm.as_str());

                // Strict allowlist inside the app's own .app bundle:
                // catches any ESign / Feather / Sideloadly / TrollFools injected .dylib or .framework regardless of name/subfolder.
                if !app_bundle_prefix.is_empty() && norm.starts_with(app_bundle_prefix.as_str()) {
                    let rel = &norm[app_bundle_prefix.len()..];
                    let allowed_in_bundle = rel == obfstr!("frameworks/libsec_core.dylib")
                        || (rel.starts_with(obfstr!("frameworks/libswift")) && rel.ends_with(obfstr!(".dylib")))
                        || rel.starts_with(obfstr!("plugins/"));
                    if !allowed_in_bundle {
                        return Some(format!("injected_bundle:{filename}"));
                    }
                    continue;
                }

                // High-confidence dump / Frida / tweak-injector signatures checked even under /usr/lib/
                let in_core_apple_runtime = norm.starts_with(obfstr!("/system/"))
                    || norm.starts_with(obfstr!("/usr/lib/system/"))
                    || norm.starts_with(obfstr!("/usr/lib/swift/"))
                    || norm.contains(obfstr!("/cryptexes/os/system/"))
                    || norm.contains(obfstr!("/cryptexes/os/usr/lib/system/"))
                    || norm.contains(obfstr!("/cryptexes/os/usr/lib/swift/"));
                if !in_core_apple_runtime
                    && (norm.contains(obfstr!("frida"))
                        || norm.contains(obfstr!("substrate"))
                        || norm.contains(obfstr!("substitute"))
                        || norm.contains(obfstr!("ellekit"))
                        || norm.contains(obfstr!("tweakinject"))
                        || norm.contains(obfstr!("libhooker"))
                        || norm.contains(obfstr!("sslkillswitch"))
                        || norm.contains(obfstr!("cycript"))
                        || norm.contains(obfstr!("objection"))
                        || norm.contains(obfstr!("mobileloader"))
                        || norm.contains(obfstr!("trolldecrypt"))
                        || norm.contains(obfstr!("fouldecrypt"))
                        || norm.contains(obfstr!("crackerxi"))
                        || norm.contains(obfstr!("dumpdecrypted"))
                        || norm.contains(obfstr!("bagbak"))
                        || norm.contains(obfstr!("r2frida"))
                        || norm.contains(obfstr!("roothide"))
                        || norm.contains(obfstr!("trollfools"))
                        || norm.contains(obfstr!("bfinject"))
                        || norm.contains(obfstr!("bfdecrypt"))
                        || norm.contains(obfstr!("flexdecrypt"))
                        || norm.contains(obfstr!("rocketbootstrap"))
                        || norm.contains(obfstr!("cephei"))
                        || norm.contains(obfstr!("libkrw"))
                        || norm.contains(obfstr!("satella"))
                        || norm.contains(obfstr!("localiap"))
                        || norm.contains(obfstr!("h5gg"))
                        || norm.contains(obfstr!("igamegod"))
                        || norm.contains(obfstr!("dobby"))
                        || norm.contains(obfstr!("fishhook"))
                        || norm.contains(obfstr!("modmenu"))
                        || norm.contains(obfstr!("/var/jb/"))
                        || norm.contains(obfstr!("/library/mobilesubstrate/"))
                        || norm.contains(obfstr!("/procursus/")))
                {
                    return Some(filename.to_string());
                }

                // Skip genuine Apple system frameworks/libraries inside dyld shared cache & Cryptexes
                if norm.starts_with(obfstr!("/system/"))
                    || norm.starts_with(obfstr!("/usr/lib/"))
                    || norm.starts_with(obfstr!("/developer/"))
                    || norm.starts_with(obfstr!("/library/apple/"))
                    || norm.contains(obfstr!("/cryptexes/os/system/"))
                    || norm.contains(obfstr!("/cryptexes/os/usr/lib/"))
                    || norm.contains(obfstr!("/cryptexes/os/developer/"))
                {
                    continue;
                }

                if filename.contains(obfstr!("reveal"))
                    || filename.contains(obfstr!("shadow"))
                    || filename.contains(obfstr!("choicy"))
                    || filename.contains(obfstr!("liberty"))
                    || filename.contains(obfstr!("flyjb"))
                    || filename.contains(obfstr!("abypass"))
                    || filename.contains(obfstr!("vnodebypass"))
                    || filename.contains(obfstr!("dopamine"))
                    || filename.contains(obfstr!("palera1n"))
                    || filename.contains(obfstr!("clutch"))
                    || filename.contains(obfstr!("crack"))
                    || filename.contains(obfstr!("bypass"))
                    || filename.starts_with(obfstr!("flex"))
                    || filename.contains(obfstr!("libflex"))
                {
                    return Some(filename.to_string());
                }

                if (filename.ends_with(obfstr!(".dylib")) || norm.contains(obfstr!(".framework/")))
                    && !norm.contains(obfstr!("/livecontainer.app/frameworks/livecontainer"))
                {
                    return Some(format!("unexpected:{filename}"));
                }
            }
        }
    }
    None
}

pub fn scan_injected_dylibs() -> bool {
    find_suspicious_dylib_name().is_some()
}

/// Rejects any DYLD_INSERT_LIBRARIES environment injection (normal app uses LC_LOAD_DYLIB).
pub fn check_dyld_insert_env() -> bool {
    #[cfg(target_vendor = "apple")]
    unsafe {
        if let Ok(key) = CString::new(obfstr!("DYLD_INSERT_LIBRARIES")) {
            let val = libc::getenv(key.as_ptr());
            if !val.is_null() {
                if let Ok(s) = CStr::from_ptr(val).to_str() {
                    if !s.trim().is_empty() {
                        return true;
                    }
                }
            }
        }
    }
    false
}

/// Checks ARM64 first two instructions at target pointer for common inline hook trampolines (`LDR X16/X17 + BR`).
/// Uses `vm_read_overwrite` so PAC-tagged pointers or unmapped stubs on iOS 16 arm64/arm64e never cause `EXC_BAD_ACCESS`.
///
/// # Safety
/// Safe against invalid/PAC-tagged pointers when running on Darwin ARM64.
#[inline(always)]
pub unsafe fn is_trampoline_hooked(fn_ptr: *const u8) -> bool {
    if fn_ptr.is_null() {
        return false;
    }
    #[cfg(all(target_arch = "aarch64", target_vendor = "apple"))]
    {
        extern "C" {
            static mach_task_self_: u32;
            fn vm_read_overwrite(
                target_task: u32,
                address: usize,
                size: usize,
                data: usize,
                outsize: *mut usize,
            ) -> i32;
        }
        let ptr_val = fn_ptr as usize;
        let candidates = [
            ptr_val & 0x0000_FFFF_FFFF_FFFFusize,
            ptr_val & 0x0000_007F_FFFF_FFFFusize,
        ];
        for raw_addr in candidates {
            if raw_addr < 0x1_0000_0000usize || (raw_addr & 3) != 0 {
                continue;
            }
            let mut insns = [0u32; 4];
            let mut out_size: usize = 0;
            let kr = vm_read_overwrite(
                mach_task_self_,
                raw_addr,
                core::mem::size_of::<[u32; 4]>(),
                insns.as_mut_ptr() as usize,
                &mut out_size,
            );
            if kr == 0 && out_size >= 8 {
                let start = if insns[0] == 0xD503_237F || insns[0] == 0xD503_233F || (insns[0] & 0xFFFF_FF3F) == 0xD503_241F {
                    1usize
                } else {
                    0usize
                };
                for i in start..3usize {
                    let insn0 = insns[i];
                    let insn1 = insns[i + 1];
                    let is_ldr_scratch = (insn0 & 0xFF00_001E) == 0x5800_0010;
                    let is_br_scratch = insn1 == 0xD61F_0200 || insn1 == 0xD61F_0220;
                    if is_ldr_scratch && is_br_scratch {
                        return true;
                    }
                }
                return false;
            }
        }
    }
    false
}

/// Inspects critical runtime symbols for inline hook trampolines.
pub fn scan_critical_trampolines() -> bool {
    #[cfg(target_vendor = "apple")]
    unsafe {
        let targets = [
            obfstr!("objc_msgSend").to_string(),
            obfstr!("dlsym").to_string(),
            obfstr!("dlopen").to_string(),
            obfstr!("sysctl").to_string(),
            obfstr!("ptrace").to_string(),
            obfstr!("task_get_exception_ports").to_string(),
            obfstr!("SecItemCopyMatching").to_string(),
        ];
        for sym in &targets {
            if let Ok(c_sym) = CString::new(sym.as_str()) {
                let ptr = libc::dlsym(libc::RTLD_DEFAULT, c_sym.as_ptr());
                if is_trampoline_hooked(ptr as *const u8) {
                    return true;
                }
            }
        }
    }
    false
}

/// Checks local Frida Gadget/Server TCP ports quickly without blocking long.
pub fn scan_frida_ports() -> bool {
    use std::net::{SocketAddr, TcpStream};
    use std::time::Duration;
    for port in [27042u16, 27043u16] {
        let addr: SocketAddr = ([127, 0, 0, 1], port).into();
        if TcpStream::connect_timeout(&addr, Duration::from_millis(12)).is_ok() {
            return true;
        }
    }
    false
}

/// Collects human-readable diagnostic reasons when anti-hook checks fire.
pub fn collect_hook_evidence(include_port_scan: bool) -> String {
    let mut parts: Vec<String> = Vec::new();
    if let Some(name) = find_suspicious_dylib_name() {
        parts.push(format!("dylib:{name}"));
    }
    if check_dyld_insert_env() {
        parts.push("dyld_insert".to_string());
    }
    if scan_critical_trampolines() {
        parts.push("trampoline_hook".to_string());
    }
    if include_port_scan && scan_frida_ports() {
        parts.push("frida_port".to_string());
    }
    parts.join(",")
}

/// Aggregate anti-hook bitmask (0 = clean).
pub fn anti_hook_bitmask(include_port_scan: bool) -> u32 {
    let mut mask = 0u32;
    if scan_injected_dylibs() {
        mask |= 0x10;
    }
    if check_dyld_insert_env() {
        mask |= 0x20;
    }
    if scan_critical_trampolines() {
        mask |= 0x40;
    }
    if include_port_scan && scan_frida_ports() {
        mask |= 0x80;
    }
    mask
}
