use crate::crypto::{
    aes_gcm_decrypt, aes_gcm_encrypt_in_place_detached, derive_ovb_snapshot_key, random_bytes, VMK_LEN,
};
use crate::error::{CoreError, Result};
use crate::key_slot::KeySlot;
use crate::limits::{MAX_HEADER_SLOTS_BYTES, MAX_OVB_FILE_BYTES};
use std::io::Read;
use std::path::Path;
use uuid::Uuid;
use zeroize::Zeroizing;

pub const OVB_MAGIC: &[u8; 4] = b"OVB1";

/// 文件读取阶段即限制大小，不能等整文件载入内存后才检查归档上限。
pub fn read_ovb_file(path: &Path) -> Result<Vec<u8>> {
    let file = std::fs::File::open(path).map_err(|e| CoreError::io(e.to_string()))?;
    read_ovb_handle(file)
}

/// Same regular-file and byte limits for an already-owned, read-only Android rehearsal input.
pub fn read_ovb_handle(file: std::fs::File) -> Result<Vec<u8>> {
    if !file.metadata().map_err(|e| CoreError::io(e.to_string()))?.is_file() {
        return Err(CoreError::format("请选择普通 OVB 文件"));
    }
    let mut bytes = Vec::new();
    file.take(MAX_OVB_FILE_BYTES + 1).read_to_end(&mut bytes)
        .map_err(|e| CoreError::io(e.to_string()))?;
    if bytes.len() as u64 > MAX_OVB_FILE_BYTES { return Err(CoreError::limit("ovb file")); }
    Ok(bytes)
}

pub struct OvbHeader {
    pub vault_id: Uuid,
    pub archive_id: [u8; 32],
    pub nonce: [u8; 12],
    pub slots: Vec<KeySlot>,
    pub ciphertext_len: u32,
}

pub fn build_ovb_file(
    vmk: &[u8; VMK_LEN],
    vault_id: &Uuid,
    slots: Vec<KeySlot>,
    snapshot_plaintext: &[u8],
) -> Result<Vec<u8>> {
    build_ovb_file_with(vmk, vault_id, slots, snapshot_plaintext.len(), |output| {
        output.write_all(snapshot_plaintext)?;
        Ok(())
    })
}

pub(crate) fn build_ovb_file_with(
    vmk: &[u8; VMK_LEN], vault_id: &Uuid, slots: Vec<KeySlot>, plaintext_len: usize,
    write_plaintext: impl FnOnce(&mut dyn std::io::Write) -> Result<()>,
) -> Result<Vec<u8>> {
    if slots.len() > crate::limits::MAX_KEY_SLOTS {
        return Err(CoreError::limit("slots"));
    }
    let archive_id: [u8; 32] = random_bytes(32).try_into().unwrap();
    let nonce: [u8; 12] = random_bytes(12).try_into().unwrap();
    let slots_bytes = encode_slots(&slots)?;
    if slots_bytes.len() > MAX_HEADER_SLOTS_BYTES {
        return Err(CoreError::limit("header slots"));
    }

    let ciphertext_len = plaintext_len.checked_add(16)
        .and_then(|len| u32::try_from(len).ok())
        .ok_or_else(|| CoreError::limit("ovb file"))?;
    let total_len = (71 + slots_bytes.len() + 4).checked_add(ciphertext_len as usize)
        .filter(|&len| len as u64 <= MAX_OVB_FILE_BYTES)
        .ok_or_else(|| CoreError::limit("ovb file"))?;
    // Encrypt directly in the final OVB buffer. Keep it zeroizing while it can
    // contain plaintext, including any failure before the authentication tag exists.
    let mut output = Zeroizing::new(Vec::with_capacity(total_len));
    output.extend_from_slice(OVB_MAGIC);
    output.push(1); // major
    output.push(0); // minor
    output.extend_from_slice(vault_id.as_bytes());
    output.extend_from_slice(&archive_id);
    output.push(1); // cipher aes-256-gcm
    output.extend_from_slice(&nonce);
    output.extend_from_slice(&(slots_bytes.len() as u32).to_be_bytes());
    output.extend_from_slice(&slots_bytes);
    let aad_len = output.len();
    output.extend_from_slice(&ciphertext_len.to_be_bytes());
    let plaintext_start = output.len();
    write_plaintext(&mut *output)?;
    if output.len() - plaintext_start != plaintext_len {
        return Err(CoreError::format("snapshot length mismatch"));
    }
    let key = derive_ovb_snapshot_key(vmk, vault_id.as_bytes(), &archive_id)?;
    let tag = {
        let (prefix, plaintext) = output.split_at_mut(plaintext_start);
        aes_gcm_encrypt_in_place_detached(&key, &nonce, &prefix[..aad_len], plaintext)?
    };
    output.extend_from_slice(&tag);
    Ok(std::mem::take(&mut *output))
}

pub fn parse_ovb_file(data: &[u8]) -> Result<(OvbHeader, Vec<u8>)> {
    let (header, ciphertext) = parse_ovb_parts(data)?;
    Ok((header, ciphertext.to_vec()))
}

pub fn parse_ovb_header(data: &[u8]) -> Result<OvbHeader> {
    parse_ovb_parts(data).map(|(header, _)| header)
}

fn parse_ovb_parts(data: &[u8]) -> Result<(OvbHeader, &[u8])> {
    if data.len() as u64 > MAX_OVB_FILE_BYTES {
        return Err(CoreError::limit("ovb file"));
    }
    if data.len() < 71 {
        return Err(CoreError::format("ovb short"));
    }
    if &data[0..4] != OVB_MAGIC {
        return Err(CoreError::format("ovb magic"));
    }
    if data[4] != 1 || data[5] != 0 {
        return Err(CoreError::format("ovb version"));
    }
    if data[54] != 1 {
        return Err(CoreError::format("ovb cipher"));
    }
    let vault_id = Uuid::from_bytes(data[6..22].try_into().unwrap());
    let archive_id: [u8; 32] = data[22..54].try_into().unwrap();
    let nonce: [u8; 12] = data[55..67].try_into().unwrap();
    let slots_len = u32::from_be_bytes(data[67..71].try_into().unwrap()) as usize;
    if slots_len > MAX_HEADER_SLOTS_BYTES {
        return Err(CoreError::limit("header slots"));
    }
    let slots_end = 71 + slots_len;
    if data.len() < slots_end + 4 {
        return Err(CoreError::format("ovb truncated"));
    }
    let slots = decode_slots(&data[71..slots_end])?;
    let ct_len = u32::from_be_bytes(data[slots_end..slots_end + 4].try_into().unwrap());
    let ct_start = slots_end + 4;
    if ct_len < 16 || data.len() != ct_start + ct_len as usize {
        return Err(CoreError::format("ciphertext length mismatch"));
    }
    let ciphertext = &data[ct_start..];
    Ok((
        OvbHeader {
            vault_id,
            archive_id,
            nonce,
            slots,
            ciphertext_len: ct_len,
        },
        ciphertext,
    ))
}

pub fn decrypt_snapshot(
    vmk: &[u8; VMK_LEN],
    header: &OvbHeader,
    header_bytes: &[u8],
    ciphertext: &[u8],
) -> Result<Vec<u8>> {
    let key = derive_ovb_snapshot_key(vmk, header.vault_id.as_bytes(), &header.archive_id)?;
    aes_gcm_decrypt(&key, &header.nonce, header_bytes, ciphertext)
}

fn encode_slots(slots: &[KeySlot]) -> Result<Vec<u8>> {
    let json = serde_json::to_vec(slots).map_err(|e| CoreError::format(e.to_string()))?;
    Ok(json)
}

fn decode_slots(bytes: &[u8]) -> Result<Vec<KeySlot>> {
    let slots: Vec<KeySlot> = serde_json::from_slice(bytes).map_err(|e| CoreError::format(e.to_string()))?;
    if slots.is_empty() || slots.len() > crate::limits::MAX_KEY_SLOTS {
        return Err(CoreError::limit("invalid slot count"));
    }
    Ok(slots)
}

/// 解析时重建 AAD（至 slots 结束）。
pub fn header_aad(data: &[u8], slots_end: usize) -> Result<Vec<u8>> {
    if slots_end > data.len() {
        return Err(CoreError::format("aad"));
    }
    Ok(data[..slots_end].to_vec())
}

pub fn parse_ovb_with_aad(data: &[u8]) -> Result<(OvbHeader, Vec<u8>, Vec<u8>)> {
    let (header, ciphertext) = parse_ovb_file(data)?;
    let slots_len = u32::from_be_bytes(data[67..71].try_into().unwrap()) as usize;
    let slots_end = 71 + slots_len;
    let aad = header_aad(data, slots_end)?;
    Ok((header, aad, ciphertext))
}

// Sync already owns the complete OVB while decrypting; another ciphertext copy is unnecessary.
pub(crate) fn parse_ovb_with_aad_ref(data: &[u8]) -> Result<(OvbHeader, &[u8], &[u8])> {
    let (header, ciphertext) = parse_ovb_parts(data)?;
    let slots_len = u32::from_be_bytes(data[67..71].try_into().unwrap()) as usize;
    let slots_end = 71 + slots_len;
    Ok((header, &data[..slots_end], ciphertext))
}

#[cfg(test)]
mod tests {
    use super::*;

    #[test]
    fn ovb_writer_requires_exact_length_and_propagates_failure() {
        let material = crate::create_vault_config("ovb-writer-fixture").unwrap();
        let id = Uuid::parse_str(&material.config.vault_id).unwrap();
        for size in [2, 4] {
            assert!(build_ovb_file_with(&material.vmk, &id, material.config.key_slots.clone(), 3,
                |out| { out.write_all(&vec![7; size])?; Ok(()) }).is_err());
        }
        assert!(build_ovb_file_with(&material.vmk, &id, material.config.key_slots.clone(), 3,
            |out| { out.write_all(b"abc")?; Err(CoreError::Auth) }).is_err());
        let bytes = build_ovb_file_with(&material.vmk, &id, material.config.key_slots.clone(), 3,
            |out| { out.write_all(b"a")?; out.write_all(b"bc")?; Ok(()) }).unwrap();
        assert_eq!(bytes.len(), bytes.capacity());
        let (header, aad, ciphertext) = parse_ovb_with_aad_ref(&bytes).unwrap();
        assert_eq!(decrypt_snapshot(&material.vmk, &header, aad, ciphertext).unwrap(), b"abc");
    }

    #[test]
    fn single_buffer_ovb_matches_existing_aead_and_rejects_tampering() {
        let material = crate::create_vault_config("ovb-buffer-fixture").unwrap();
        let id = Uuid::parse_str(&material.config.vault_id).unwrap();
        for len in [0, 1, 15, 16, 17, 65535, 65536, 65537] {
            let plaintext: Vec<u8> = (0..len).map(|i| (i % 251) as u8).collect();
            let mut bytes = build_ovb_file(&material.vmk, &id, material.config.key_slots.clone(), &plaintext).unwrap();
            assert_eq!(bytes.capacity(), bytes.len(), "output should not grow with the final tag");
            let (header, aad, ciphertext) = parse_ovb_with_aad_ref(&bytes).unwrap();
            let key = derive_ovb_snapshot_key(&material.vmk, id.as_bytes(), &header.archive_id).unwrap();
            let expected = crate::crypto::aes_gcm_encrypt(&key, &header.nonce, aad, &plaintext).unwrap();
            assert_eq!(ciphertext, expected, "existing AEAD wire bytes at length {len}");
            assert_eq!(decrypt_snapshot(&material.vmk, &header, aad, ciphertext).unwrap(), plaintext);
            let mut wrong_key = *material.vmk;
            wrong_key[0] ^= 1;
            assert!(decrypt_snapshot(&wrong_key, &header, aad, ciphertext).is_err());
            *bytes.last_mut().unwrap() ^= 1;
            let (header, aad, ciphertext) = parse_ovb_with_aad_ref(&bytes).unwrap();
            assert!(decrypt_snapshot(&material.vmk, &header, aad, ciphertext).is_err());
        }
    }
}
