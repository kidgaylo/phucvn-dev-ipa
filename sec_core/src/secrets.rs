use sha2::{Digest, Sha256};
use subtle::ConstantTimeEq;
use zeroize::Zeroizing;

#[path = "generated_secrets.rs"]
pub mod gen;

/// Reconstructs a 32-byte secret onto stack from two XOR-split shares.
#[inline(always)]
pub fn unsplit_32(a: &[u8; 32], b: &[u8; 32]) -> Zeroizing<[u8; 32]> {
    let mut out = Zeroizing::new([0u8; 32]);
    for (o, (&x, &y)) in out.iter_mut().zip(a.iter().zip(b.iter())) {
        *o = x ^ y;
    }
    out
}

pub fn server_x25519_pub() -> Zeroizing<[u8; 32]> {
    unsplit_32(&gen::X25519_SHARE_A, &gen::X25519_SHARE_B)
}

pub fn server_ed25519_pub() -> Zeroizing<[u8; 32]> {
    unsplit_32(&gen::ED25519_SHARE_A, &gen::ED25519_SHARE_B)
}

pub fn pre_shared_pepper() -> Zeroizing<Vec<u8>> {
    let len = gen::PEPPER_LEN.min(64);
    let mut out = Zeroizing::new(vec![0u8; len]);
    for (o, (&a, &b)) in out
        .iter_mut()
        .zip(gen::PEPPER_SHARE_A[..len].iter().zip(gen::PEPPER_SHARE_B[..len].iter()))
    {
        *o = a ^ b;
    }
    out
}

pub fn primary_spki_pin() -> [u8; 32] {
    *unsplit_32(&gen::SPKI_PRIMARY_A, &gen::SPKI_PRIMARY_B)
}

pub fn backup_spki_pin() -> [u8; 32] {
    *unsplit_32(&gen::SPKI_BACKUP_A, &gen::SPKI_BACKUP_B)
}

pub fn api_host() -> Zeroizing<String> {
    let bytes: Vec<u8> = gen::API_HOST_ENC
        .iter()
        .map(|&b| b ^ gen::API_HOST_MASK)
        .collect();
    let decoded = Zeroizing::new(bytes);
    if let Ok(s) = std::str::from_utf8(&decoded) {
        return Zeroizing::new(s.to_string());
    }
    Zeroizing::new(String::new())
}

pub fn api_path() -> Zeroizing<String> {
    let decoded = Zeroizing::new(
        gen::API_PATH_ENC
            .iter()
            .map(|&b| b ^ gen::API_PATH_MASK)
            .collect::<Vec<u8>>(),
    );
    if let Ok(s) = std::str::from_utf8(&decoded) {
        return Zeroizing::new(s.to_string());
    }
    Zeroizing::new(String::new())
}

pub fn attest_key() -> Zeroizing<[u8; 32]> {
    unsplit_32(&gen::ATTEST_KEY_A, &gen::ATTEST_KEY_B)
}

pub fn compute_runtime_secrets_bind() -> [u8; 32] {
    let host = api_host();
    let path = api_path();
    let ed = hex::encode(server_ed25519_pub().as_ref());
    let x25 = hex::encode(server_x25519_pub().as_ref());
    let p_spki = hex::encode(primary_spki_pin());
    let b_spki = hex::encode(backup_spki_pin());
    let msg = format!("SEC-BIND|{}|{}|{}|{}|{}|{}", &*host, &*path, ed, x25, p_spki, b_spki);
    let digest = Sha256::digest(msg.as_bytes());
    let mut out = [0u8; 32];
    out.copy_from_slice(&digest);
    out
}

pub fn verify_secrets_binding() -> bool {
    if !gen::SEAL_REQUIRED {
        return true;
    }
    let expected = unsplit_32(&gen::SECRETS_BIND_A, &gen::SECRETS_BIND_B);
    let actual = compute_runtime_secrets_bind();
    bool::from(actual.ct_eq(expected.as_ref()))
}

/// Reads SEC_SELF_SEAL via volatile loads so compiler never constant-folds the sentinel.
pub fn read_self_seal() -> Zeroizing<[u8; 80]> {
    let mut out = Zeroizing::new([0u8; 80]);
    unsafe {
        let ptr = core::ptr::addr_of!(gen::SEC_SELF_SEAL) as *const u8;
        for i in 0..80 {
            out[i] = core::ptr::read_volatile(ptr.add(i));
        }
    }
    out
}
