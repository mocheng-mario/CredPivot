use crate::error::{CoreError, Result};
use aes_gcm::aead::{Aead, AeadInPlace, KeyInit, Payload};
use aes_gcm::{Aes256Gcm, Nonce};
use argon2::{Algorithm, Argon2, Params, Version};
use hkdf::Hkdf;
use hmac::{Hmac, Mac};
use sha2::Sha256;
use zeroize::Zeroizing;

type HmacSha256 = Hmac<Sha256>;

pub const VMK_LEN: usize = 32;
pub const NONCE_LEN: usize = 12;
pub const SALT_LEN: usize = 32;

pub fn random_bytes(len: usize) -> Vec<u8> {
    let mut buf = vec![0u8; len];
    rand::RngCore::fill_bytes(&mut rand::thread_rng(), &mut buf);
    buf
}

pub fn derive_master_kek(password: &[u8], salt: &[u8], memory_kib: u32, iterations: u32, parallelism: u32) -> Result<Zeroizing<[u8; 32]>> {
    if memory_kib > crate::limits::MAX_ARGON2_MEMORY_KIB {
        return Err(CoreError::limit("argon2 memory too large"));
    }
    // 控制文件/归档在认证前提供 KDF 参数；只限制内存仍可被超大迭代数阻塞。
    if iterations == 0 || iterations > 10 || parallelism == 0 || parallelism > 16 {
        return Err(CoreError::limit("argon2 iterations or parallelism out of range"));
    }
    let params = Params::new(memory_kib, iterations, parallelism, Some(32))
        .map_err(|e| CoreError::format(e.to_string()))?;
    let argon = Argon2::new(Algorithm::Argon2id, Version::V0x13, params);
    let mut out = Zeroizing::new([0u8; 32]);
    argon
        .hash_password_into(password, salt, out.as_mut())
        .map_err(|_| CoreError::BadSecret)?;
    Ok(out)
}

/// Fill secret storage directly rather than leaving an unprotected Vec/array copy.
pub fn random_secret() -> Zeroizing<[u8; VMK_LEN]> {
    let mut secret = Zeroizing::new([0u8; VMK_LEN]);
    rand::RngCore::fill_bytes(&mut rand::thread_rng(), secret.as_mut());
    secret
}

fn expand_hkdf<const N: usize>(hk: &Hkdf<Sha256>, info: &[u8]) -> Result<Zeroizing<[u8; N]>> {
    let mut okm = Zeroizing::new([0u8; N]);
    hk.expand(info, okm.as_mut())
        .map_err(|_| CoreError::format("hkdf expand failed"))?;
    Ok(okm)
}

pub fn hkdf_sha256(salt: &[u8], ikm: &[u8], info: &[u8]) -> Result<Zeroizing<[u8; 32]>> {
    expand_hkdf(&Hkdf::<Sha256>::new(Some(salt), ikm), info)
}

pub fn derive_sqlcipher_key(vmk: &[u8; 32], vault_id_bytes: &[u8]) -> Result<Zeroizing<[u8; 32]>> {
    hkdf_sha256(vault_id_bytes, vmk, b"credpivot/local-db/v1")
}

pub fn derive_config_mac_key(vmk: &[u8; 32], vault_id_bytes: &[u8]) -> Result<Zeroizing<[u8; 32]>> {
    hkdf_sha256(vault_id_bytes, vmk, b"credpivot/config-mac/v1")
}

pub fn derive_ovb_snapshot_key(vmk: &[u8; 32], vault_id_bytes: &[u8], archive_id: &[u8; 32]) -> Result<Zeroizing<[u8; 32]>> {
    let mut info = Vec::from(b"credpivot/ovb-snapshot/v1");
    info.extend_from_slice(archive_id);
    hkdf_sha256(vault_id_bytes, vmk, &info)
}

pub fn derive_recovery_kek(recovery_secret: &[u8; 32], salt: &[u8], vault_id_bytes: &[u8]) -> Result<Zeroizing<[u8; 32]>> {
    let mut info = Vec::from(b"credpivot/recovery-kek/v1");
    info.extend_from_slice(vault_id_bytes);
    hkdf_sha256(salt, recovery_secret, &info)
}

pub fn hmac_sha256(key: &[u8], msg: &[u8]) -> [u8; 32] {
    let mut mac = <HmacSha256 as Mac>::new_from_slice(key).expect("hmac key");
    mac.update(msg);
    mac.finalize().into_bytes().into()
}

pub fn aes_gcm_encrypt(key: &[u8; 32], nonce: &[u8; NONCE_LEN], aad: &[u8], plaintext: &[u8]) -> Result<Vec<u8>> {
    let cipher = Aes256Gcm::new_from_slice(key).map_err(|_| CoreError::format("bad aes key"))?;
    let nonce = Nonce::from_slice(nonce);
    cipher
        .encrypt(nonce, Payload { msg: plaintext, aad })
        .map_err(|_| CoreError::Auth)
}

/// The caller owns a zeroizing output buffer until encryption succeeds.
pub(crate) fn aes_gcm_encrypt_in_place_detached(
    key: &[u8; 32], nonce: &[u8; NONCE_LEN], aad: &[u8], plaintext: &mut [u8],
) -> Result<[u8; 16]> {
    let cipher = Aes256Gcm::new_from_slice(key).map_err(|_| CoreError::format("bad aes key"))?;
    cipher.encrypt_in_place_detached(Nonce::from_slice(nonce), aad, plaintext)
        .map(Into::into).map_err(|_| CoreError::Auth)
}

pub fn aes_gcm_decrypt(key: &[u8; 32], nonce: &[u8; NONCE_LEN], aad: &[u8], ciphertext: &[u8]) -> Result<Vec<u8>> {
    let cipher = Aes256Gcm::new_from_slice(key).map_err(|_| CoreError::format("bad aes key"))?;
    let nonce = Nonce::from_slice(nonce);
    cipher
        .decrypt(nonce, Payload { msg: ciphertext, aad })
        .map_err(|_| CoreError::Auth)
}

pub fn wrap_vmk_slot_aad(prefix: &str, vault_id: &str, slot_id: &str, slot_type: &str, format_major: u8) -> Vec<u8> {
    let mut aad = Vec::new();
    aad.extend_from_slice(prefix.as_bytes());
    aad.extend_from_slice(vault_id.as_bytes());
    aad.extend_from_slice(slot_id.as_bytes());
    aad.extend_from_slice(slot_type.as_bytes());
    aad.push(format_major);
    aad
}

#[cfg(test)]
mod tests {
    use super::*;

    #[test]
    fn hkdf_matches_rfc5869_case_one_prefix() {
        let salt: Vec<u8> = (0x00..=0x0c).collect();
        let info: Vec<u8> = (0xf0..=0xf9).collect();
        let key = hkdf_sha256(&salt, &[0x0b; 22], &info).unwrap();
        assert_eq!(hex::encode(key.as_ref()),
            "3cb25f25faacd57a90434f64d0362f2a2d2d0a90cf1a5a4c5db02d56ecc4c5bf");
    }

    #[test]
    fn hkdf_failure_is_an_error_not_a_zero_key() {
        let hk = Hkdf::<Sha256>::new(None, b"synthetic input");
        assert!(expand_hkdf::<{ 255 * 32 + 1 }>(&hk, b"test").is_err());
    }

    #[test]
    fn derivation_domains_and_input_order_remain_compatible() {
        let vmk = [0x42; 32];
        let vault_id = [0x21; 16];
        let archive_id = [0x63; 32];
        let salt = [0x84; 32];
        let cases = [
            (derive_sqlcipher_key(&vmk, &vault_id).unwrap(), vault_id.as_slice(), b"credpivot/local-db/v1".to_vec()),
            (derive_config_mac_key(&vmk, &vault_id).unwrap(), vault_id.as_slice(), b"credpivot/config-mac/v1".to_vec()),
            (derive_ovb_snapshot_key(&vmk, &vault_id, &archive_id).unwrap(), vault_id.as_slice(),
                [b"credpivot/ovb-snapshot/v1".as_slice(), &archive_id].concat()),
            (derive_recovery_kek(&vmk, &salt, &vault_id).unwrap(), salt.as_slice(),
                [b"credpivot/recovery-kek/v1".as_slice(), &vault_id].concat()),
        ];
        for (key, salt, info) in &cases {
            let mut reference = Zeroizing::new([0u8; 32]);
            Hkdf::<Sha256>::new(Some(salt), &vmk).expand(info, reference.as_mut()).unwrap();
            assert_eq!(key.as_ref(), reference.as_ref());
        }
        for (index, (key, _, _)) in cases.iter().enumerate() {
            for (other, _, _) in &cases[index + 1..] { assert_ne!(key.as_ref(), other.as_ref()); }
        }
    }
}
