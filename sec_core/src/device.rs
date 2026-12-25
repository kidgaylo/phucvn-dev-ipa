#[cfg(target_vendor = "apple")]
use crate::integrity::apple_sys::{kCFAllocatorDefault, CFRelease, CFStringCreateWithCString};
use obfstr::obfstr;
use sha2::{Digest, Sha256};
#[cfg(target_vendor = "apple")]
use std::ffi::{c_void, CString};

#[cfg(target_vendor = "apple")]
#[link(name = "CoreFoundation", kind = "framework")]
extern "C" {
    static kCFBooleanTrue: *const c_void;
    static kCFTypeDictionaryKeyCallBacks: u8;
    static kCFTypeDictionaryValueCallBacks: u8;

    fn CFDictionaryCreateMutable(
        allocator: *const c_void,
        capacity: isize,
        key_callbacks: *const c_void,
        value_callbacks: *const c_void,
    ) -> *mut c_void;
    fn CFDictionaryAddValue(the_dict: *mut c_void, key: *const c_void, value: *const c_void);
    fn CFDataCreate(alloc: *const c_void, bytes: *const u8, length: isize) -> *const c_void;
    fn CFDataGetLength(the_data: *const c_void) -> isize;
    fn CFDataGetBytePtr(the_data: *const c_void) -> *const u8;
    fn CFGetTypeID(cf: *const c_void) -> usize;
    fn CFBooleanGetTypeID() -> usize;
    fn CFBooleanGetValue(boolean: *const c_void) -> u8;
}

#[cfg(target_vendor = "apple")]
#[link(name = "Security", kind = "framework")]
extern "C" {
    static kSecClass: *const c_void;
    static kSecClassGenericPassword: *const c_void;
    static kSecAttrService: *const c_void;
    static kSecAttrAccount: *const c_void;
    static kSecAttrAccessible: *const c_void;
    static kSecAttrAccessibleAfterFirstUnlockThisDeviceOnly: *const c_void;
    static kSecValueData: *const c_void;
    static kSecReturnData: *const c_void;
    static kSecMatchLimit: *const c_void;
    static kSecMatchLimitOne: *const c_void;

    fn SecItemCopyMatching(query: *const c_void, result: *mut *const c_void) -> i32;
    fn SecItemAdd(attributes: *const c_void, result: *mut *const c_void) -> i32;
}

const K_CF_STRING_ENCODING_UTF8: u32 = 0x0800_0100;

/// Retrieves device hardware model (e.g. "iPhone16,2").
pub fn get_hardware_machine() -> String {
    #[cfg(target_vendor = "apple")]
    {
        if let Ok(name) = CString::new(obfstr!("hw.machine")) {
            let mut size: usize = 0;
            unsafe {
                libc::sysctlbyname(
                    name.as_ptr(),
                    core::ptr::null_mut(),
                    &mut size,
                    core::ptr::null_mut(),
                    0,
                );
                if size > 0 && size < 128 {
                    let mut buf = vec![0u8; size];
                    if libc::sysctlbyname(
                        name.as_ptr(),
                        buf.as_mut_ptr() as *mut c_void,
                        &mut size,
                        core::ptr::null_mut(),
                        0,
                    ) == 0
                    {
                        if let Some(end) = buf.iter().position(|&b| b == 0) {
                            buf.truncate(end);
                        }
                        if let Ok(s) = String::from_utf8(buf) {
                            return s;
                        }
                    }
                }
            }
        }
    }
    obfstr!("unknown-apple").to_string()
}

/// Retrieves the running iOS version (e.g. "16.7.16").
pub fn get_os_version() -> String {
    #[cfg(target_vendor = "apple")]
    {
        for key in [obfstr!("kern.osproductversion"), obfstr!("kern.osversion")] {
            if let Ok(name) = CString::new(key) {
                let mut size: usize = 0;
                unsafe {
                    libc::sysctlbyname(
                        name.as_ptr(),
                        core::ptr::null_mut(),
                        &mut size,
                        core::ptr::null_mut(),
                        0,
                    );
                    if size > 0 && size < 128 {
                        let mut buf = vec![0u8; size];
                        if libc::sysctlbyname(
                            name.as_ptr(),
                            buf.as_mut_ptr() as *mut c_void,
                            &mut size,
                            core::ptr::null_mut(),
                            0,
                        ) == 0
                        {
                            if let Some(end) = buf.iter().position(|&b| b == 0) {
                                buf.truncate(end);
                            }
                            if let Ok(s) = String::from_utf8(buf) {
                                let trimmed = s.trim();
                                if !trimmed.is_empty() {
                                    return trimmed.to_string();
                                }
                            }
                        }
                    }
                }
            }
        }
    }
    obfstr!("unknown").to_string()
}

/// Reads persistent device salt string from iOS Keychain.
#[cfg(target_vendor = "apple")]
fn keychain_read_string(service: &str, account: &str) -> Option<String> {
    let svc_c = CString::new(service).ok()?;
    let acc_c = CString::new(account).ok()?;
    unsafe {
        let cf_svc = CFStringCreateWithCString(kCFAllocatorDefault, svc_c.as_ptr(), K_CF_STRING_ENCODING_UTF8);
        let cf_acc = CFStringCreateWithCString(kCFAllocatorDefault, acc_c.as_ptr(), K_CF_STRING_ENCODING_UTF8);
        let dict = CFDictionaryCreateMutable(
            kCFAllocatorDefault,
            6,
            &kCFTypeDictionaryKeyCallBacks as *const u8 as *const c_void,
            &kCFTypeDictionaryValueCallBacks as *const u8 as *const c_void,
        );
        if dict.is_null() || cf_svc.is_null() || cf_acc.is_null() {
            if !cf_svc.is_null() { CFRelease(cf_svc); }
            if !cf_acc.is_null() { CFRelease(cf_acc); }
            if !dict.is_null() { CFRelease(dict); }
            return None;
        }
        CFDictionaryAddValue(dict, kSecClass, kSecClassGenericPassword);
        CFDictionaryAddValue(dict, kSecAttrService, cf_svc);
        CFDictionaryAddValue(dict, kSecAttrAccount, cf_acc);
        CFDictionaryAddValue(dict, kSecReturnData, kCFBooleanTrue);
        CFDictionaryAddValue(dict, kSecMatchLimit, kSecMatchLimitOne);

        let mut out_ref: *const c_void = core::ptr::null();
        let status = SecItemCopyMatching(dict, &mut out_ref);
        CFRelease(dict);
        CFRelease(cf_svc);
        CFRelease(cf_acc);

        if status == 0 && !out_ref.is_null() {
            let len = CFDataGetLength(out_ref);
            let ptr = CFDataGetBytePtr(out_ref);
            let res = if len > 0 && !ptr.is_null() {
                let slice = core::slice::from_raw_parts(ptr, len as usize);
                String::from_utf8(slice.to_vec()).ok()
            } else {
                None
            };
            CFRelease(out_ref);
            return res;
        }
    }
    None
}

#[cfg(target_vendor = "apple")]
fn keychain_write_string(service: &str, account: &str, val: &str) -> bool {
    let (Ok(svc_c), Ok(acc_c)) = (CString::new(service), CString::new(account)) else {
        return false;
    };
    unsafe {
        let cf_svc = CFStringCreateWithCString(kCFAllocatorDefault, svc_c.as_ptr(), K_CF_STRING_ENCODING_UTF8);
        let cf_acc = CFStringCreateWithCString(kCFAllocatorDefault, acc_c.as_ptr(), K_CF_STRING_ENCODING_UTF8);
        let cf_data = CFDataCreate(kCFAllocatorDefault, val.as_ptr(), val.len() as isize);
        let dict = CFDictionaryCreateMutable(
            kCFAllocatorDefault,
            6,
            &kCFTypeDictionaryKeyCallBacks as *const u8 as *const c_void,
            &kCFTypeDictionaryValueCallBacks as *const u8 as *const c_void,
        );
        if dict.is_null() || cf_svc.is_null() || cf_acc.is_null() || cf_data.is_null() {
            if !cf_svc.is_null() { CFRelease(cf_svc); }
            if !cf_acc.is_null() { CFRelease(cf_acc); }
            if !cf_data.is_null() { CFRelease(cf_data); }
            if !dict.is_null() { CFRelease(dict); }
            return false;
        }
        CFDictionaryAddValue(dict, kSecClass, kSecClassGenericPassword);
        CFDictionaryAddValue(dict, kSecAttrService, cf_svc);
        CFDictionaryAddValue(dict, kSecAttrAccount, cf_acc);
        CFDictionaryAddValue(dict, kSecAttrAccessible, kSecAttrAccessibleAfterFirstUnlockThisDeviceOnly);
        CFDictionaryAddValue(dict, kSecValueData, cf_data);

        let status = SecItemAdd(dict, core::ptr::null_mut());
        CFRelease(dict);
        CFRelease(cf_svc);
        CFRelease(cf_acc);
        CFRelease(cf_data);
        status == 0
    }
}

#[cfg(not(target_vendor = "apple"))]
fn keychain_read_string(_service: &str, _account: &str) -> Option<String> {
    None
}

#[cfg(not(target_vendor = "apple"))]
fn keychain_write_string(_service: &str, _account: &str, _val: &str) -> bool {
    false
}

/// Reads or writes persistent fallback device secret ID inside the app sandbox when Keychain is unavailable.
fn sandbox_fp_path() -> Option<std::path::PathBuf> {
    let home = std::env::var_os("HOME")?;
    let mut path = std::path::PathBuf::from(home);
    path.push("Library");
    path.push("Application Support");
    let _ = std::fs::create_dir_all(&path);
    path.push(".3105_devfp");
    Some(path)
}

fn read_sandbox_fp() -> Option<String> {
    let path = sandbox_fp_path()?;
    let raw = std::fs::read_to_string(path).ok()?;
    let trimmed = raw.trim().to_string();
    if trimmed.is_empty() {
        None
    } else {
        Some(trimmed)
    }
}

fn write_sandbox_fp(value: &str) {
    if let Some(path) = sandbox_fp_path() {
        let _ = std::fs::write(path, value.as_bytes());
    }
}

/// Computes persistent hardware-bound SHA-256 device fingerprint (64 hex chars).
pub fn get_device_fingerprint() -> String {
    let hw = get_hardware_machine();
    let svc = obfstr!("com.phucvn.3105.devfp").to_string();
    let acc = obfstr!("device_secret_id").to_string();

    let persistent_id = match keychain_read_string(&svc, &acc) {
        Some(existing) if !existing.trim().is_empty() => {
            if read_sandbox_fp().is_none() {
                write_sandbox_fp(&existing);
            }
            existing
        }
        _ => match read_sandbox_fp() {
            Some(existing) => {
                let _ = keychain_write_string(&svc, &acc, &existing);
                existing
            }
            None => {
                let mut rnd = [0u8; 16];
                rand::RngCore::fill_bytes(&mut rand::rngs::OsRng, &mut rnd);
                let generated = hex::encode(rnd);
                let _ = keychain_write_string(&svc, &acc, &generated);
                write_sandbox_fp(&generated);
                keychain_read_string(&svc, &acc).unwrap_or(generated)
            }
        }
    };

    let hwid_tag = obfstr!("PHUCVN3105-HWID-V3|").to_string();
    let mut hasher = Sha256::new();
    hasher.update(hwid_tag.as_bytes());
    hasher.update(hw.as_bytes());
    hasher.update(b"|");
    hasher.update(persistent_id.as_bytes());
    hex::encode(hasher.finalize())
}

#[cfg(target_vendor = "apple")]
fn has_boolean_entitlement(key: &str) -> bool {
    let Ok(c_key) = CString::new(key) else {
        return false;
    };
    unsafe {
        type SecTaskCreateFromSelfFn = unsafe extern "C" fn(*const c_void) -> *const c_void;
        type SecTaskCopyValueForEntitlementFn =
            unsafe extern "C" fn(*const c_void, *const c_void, *mut *const c_void) -> *const c_void;

        let create_sym = CString::new("SecTaskCreateFromSelf").unwrap();
        let copy_sym = CString::new("SecTaskCopyValueForEntitlement").unwrap();
        let mut create_ptr = libc::dlsym(libc::RTLD_DEFAULT, create_sym.as_ptr());
        let mut copy_ptr = libc::dlsym(libc::RTLD_DEFAULT, copy_sym.as_ptr());
        if create_ptr.is_null() || copy_ptr.is_null() {
            let sec_path = CString::new("/System/Library/Frameworks/Security.framework/Security").unwrap();
            let handle = libc::dlopen(sec_path.as_ptr(), libc::RTLD_LAZY);
            if !handle.is_null() {
                if create_ptr.is_null() {
                    create_ptr = libc::dlsym(handle, create_sym.as_ptr());
                }
                if copy_ptr.is_null() {
                    copy_ptr = libc::dlsym(handle, copy_sym.as_ptr());
                }
            }
        }
        if create_ptr.is_null() || copy_ptr.is_null() {
            return false;
        }

        let create_self: SecTaskCreateFromSelfFn = core::mem::transmute(create_ptr);
        let copy_ent: SecTaskCopyValueForEntitlementFn = core::mem::transmute(copy_ptr);
        let task = create_self(kCFAllocatorDefault);
        if task.is_null() {
            return false;
        }
        let cf_key = CFStringCreateWithCString(kCFAllocatorDefault, c_key.as_ptr(), K_CF_STRING_ENCODING_UTF8);
        if cf_key.is_null() {
            CFRelease(task);
            return false;
        }
        let val = copy_ent(task, cf_key, core::ptr::null_mut());
        CFRelease(cf_key);
        CFRelease(task);
        if val.is_null() {
            return false;
        }
        let is_true = CFGetTypeID(val) == CFBooleanGetTypeID() && CFBooleanGetValue(val) != 0;
        CFRelease(val);
        is_true
    }
}

/// Identifies whether the running IPA carries TrollStore unsandboxed entitlements ("trollstore")
/// or standard provisioning/ESign sideload entitlements ("esign").
pub fn get_distribution_channel() -> &'static str {
    #[cfg(target_vendor = "apple")]
    {
        if has_boolean_entitlement(obfstr!("com.apple.private.security.no-sandbox"))
            || has_boolean_entitlement(obfstr!("com.apple.private.security.storage.AppDataContainers"))
        {
            return "trollstore";
        }
    }
    "esign"
}
