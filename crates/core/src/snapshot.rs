use crate::error::{CoreError, Result};
use crate::local_db;
use base64::{engine::general_purpose::STANDARD, write::EncoderWriter, Engine};
use serde::{Deserialize, Serialize};
use std::fs;
use std::io::{Read, Seek, SeekFrom, Write};
use std::path::Path;
use zeroize::Zeroizing;

pub const SNAPSHOT_FORMAT: &str = "credpivot-snapshot-m1";
pub const SNAPSHOT_VERSION: u32 = 1;

#[derive(Debug, Serialize, Deserialize)]
struct M1Snapshot {
    format: String,
    version: u32,
    vault_json: String,
    #[serde(skip_serializing_if = "Option::is_none")]
    database_b64: Option<String>,
}

// Both encryption and byte-for-byte verification read this same private SQLCipher
// snapshot, never the live DB again. No plaintext snapshot is written to disk.
pub(crate) struct PreparedSnapshot {
    database: tempfile::NamedTempFile,
    metadata: Zeroizing<Vec<u8>>,
    database_len: u64,
    len: usize,
}

impl PreparedSnapshot {
    pub(crate) fn from_dir(vault_dir: &Path, vmk: &Zeroizing<[u8; 32]>) -> Result<Self> {
        let vault_json = fs::read_to_string(vault_dir.join("vault.json"))
            .map_err(|e| CoreError::io(e.to_string()))?;
        Self::new(vault_json, local_db::export_database_file(vault_dir, &**vmk)?)
    }

    fn new(vault_json: String, database: tempfile::NamedTempFile) -> Result<Self> {
        let metadata = Zeroizing::new(serde_json::to_vec(&M1Snapshot {
            format: SNAPSHOT_FORMAT.into(), version: SNAPSHOT_VERSION,
            vault_json, database_b64: Some(String::new()),
        }).map_err(|e| CoreError::format(e.to_string()))?);
        let database_len = database.as_file().metadata()?.len();
        let len = usize::try_from(database_len).ok()
            .and_then(|n| base64::encoded_len(n, true))
            .and_then(|n| n.checked_add(metadata.len()))
            .filter(|&n| n as u64 <= crate::limits::MAX_OVB_FILE_BYTES)
            .ok_or_else(|| CoreError::limit("snapshot"))?;
        if !metadata.ends_with(b"\"}") { return Err(CoreError::format("snapshot")); }
        Ok(Self { database, metadata, database_len, len })
    }

    pub(crate) fn len(&self) -> usize { self.len }

    pub(crate) fn write_to(&mut self, output: &mut dyn Write) -> Result<()> {
        let file = self.database.as_file_mut();
        file.seek(SeekFrom::Start(0))?;
        output.write_all(&self.metadata[..self.metadata.len() - 2])?;
        {
            // The standard base64 alphabet cannot contain JSON escapes. Only the
            // small metadata goes through serde; the DB needs neither a Vec nor a String.
            let mut encoder = EncoderWriter::new(&mut *output, &STANDARD);
            let mut buffer = vec![0u8; 64 * 1024];
            let mut left = self.database_len;
            while left > 0 {
                let want = left.min(buffer.len() as u64) as usize;
                let n = file.read(&mut buffer[..want])?;
                if n == 0 { return Err(CoreError::Auth); }
                encoder.write_all(&buffer[..n])?;
                left -= n as u64;
            }
            if file.read(&mut buffer[..1])? != 0 { return Err(CoreError::Auth); }
            encoder.finish()?;
        }
        output.write_all(b"\"}")?;
        Ok(())
    }

    pub(crate) fn matches(&mut self, plaintext: &[u8]) -> Result<bool> {
        struct Compare<'a> { remaining: &'a [u8], equal: bool }
        impl Write for Compare<'_> {
            fn write(&mut self, bytes: &[u8]) -> std::io::Result<usize> {
                if self.remaining.starts_with(bytes) {
                    self.remaining = &self.remaining[bytes.len()..];
                } else { self.equal = false; }
                Ok(bytes.len())
            }
            fn flush(&mut self) -> std::io::Result<()> { Ok(()) }
        }
        let mut output = Compare { remaining: plaintext, equal: true };
        self.write_to(&mut output)?;
        Ok(output.equal && output.remaining.is_empty())
    }
}

pub fn pack_snapshot_from_dir(vault_dir: &Path, vmk: &Zeroizing<[u8; 32]>) -> Result<Vec<u8>> {
    let mut snapshot = PreparedSnapshot::from_dir(vault_dir, vmk)?;
    let mut bytes = Zeroizing::new(Vec::with_capacity(snapshot.len()));
    snapshot.write_to(&mut *bytes)?;
    Ok(std::mem::take(&mut *bytes))
}

pub fn unpack_snapshot_to_dir(snapshot: &[u8], vault_dir: &Path, vmk: &Zeroizing<[u8; 32]>) -> Result<()> {
    let format: serde_json::Value = serde_json::from_slice(snapshot)
        .map_err(|_| CoreError::format("snapshot format"))?;
    let is_sync = format["format"] == "credpivot-sync";
    // Keep the original strict format probe, but do not retain its full document
    // while decoding the selected snapshot representation a second time.
    drop(format);
    if is_sync {
        return crate::sync::unpack_sync_snapshot(snapshot, vault_dir, vmk);
    }
    let snap: M1Snapshot =
        serde_json::from_slice(snapshot).map_err(|e| CoreError::format(e.to_string()))?;
    if snap.format != SNAPSHOT_FORMAT || snap.version != SNAPSHOT_VERSION {
        return Err(CoreError::format("snapshot version"));
    }
    fs::create_dir_all(vault_dir).map_err(|e| CoreError::io(e.to_string()))?;
    fs::write(vault_dir.join("vault.json"), snap.vault_json.as_bytes())
        .map_err(|e| CoreError::io(e.to_string()))?;
    if let Some(b64) = snap.database_b64 {
        let bytes = STANDARD
            .decode(b64)
            .map_err(|_| CoreError::format("database b64"))?;
        local_db::import_database_bytes(vault_dir, &**vmk, &bytes)?;
        let conn = local_db::open_database(vault_dir, vmk)?;
        crate::sync::disconnect(&conn)?;
    }
    Ok(())
}

#[cfg(test)]
mod tests {
    use super::*;

    #[test]
    fn prepared_snapshot_rejects_changed_file_length_and_write_failure() {
        for size in [2, 4] {
            let mut file = tempfile::NamedTempFile::new().unwrap();
            file.write_all(b"abc").unwrap();
            let mut snapshot = PreparedSnapshot::new("{}".into(), file).unwrap();
            snapshot.database.as_file().set_len(size).unwrap();
            assert!(snapshot.write_to(&mut Vec::new()).is_err());
        }
        struct Reject;
        impl Write for Reject {
            fn write(&mut self, _: &[u8]) -> std::io::Result<usize> {
                Err(std::io::Error::other("test writer failure"))
            }
            fn flush(&mut self) -> std::io::Result<()> { Ok(()) }
        }
        let file = tempfile::NamedTempFile::new().unwrap();
        let mut snapshot = PreparedSnapshot::new("{}".into(), file).unwrap();
        assert!(snapshot.write_to(&mut Reject).is_err());
    }

    #[test]
    fn streamed_database_keeps_exact_snapshot_json_and_bounded_capacity() {
        // Padding, formatter chunk boundaries and escaped metadata must match the old wire bytes.
        let vault_json = "{\"label\":\"中文\\n\\\"\\\\\",\"version\":1}";
        for len in [0, 1, 2, 3, 1023, 1024, 1025, 65535, 65536, 65537] {
            let database: Vec<u8> = (0..len).map(|i| (i % 256) as u8).collect();
            let old = M1Snapshot {
                format: SNAPSHOT_FORMAT.into(), version: SNAPSHOT_VERSION,
                vault_json: vault_json.into(), database_b64: Some(STANDARD.encode(&database)),
            };
            let expected = serde_json::to_vec(&old).unwrap();
            let mut file = tempfile::NamedTempFile::new().unwrap();
            file.write_all(&database).unwrap();
            let mut snapshot = PreparedSnapshot::new(vault_json.into(), file).unwrap();
            let mut actual = Vec::with_capacity(snapshot.len());
            snapshot.write_to(&mut actual).unwrap();
            assert!(snapshot.matches(&actual).unwrap());
            let mut changed = actual.clone();
            changed[0] ^= 1;
            assert!(!snapshot.matches(&changed).unwrap());
            assert!(!snapshot.matches(&actual[..actual.len() - 1]).unwrap());
            changed.clone_from(&actual); changed.push(0);
            assert!(!snapshot.matches(&changed).unwrap());
            assert_eq!(actual, expected, "wire bytes at database length {len}");
            assert_eq!(actual.capacity(), actual.len(), "closing JSON must not grow the buffer");
            let decoded: M1Snapshot = serde_json::from_slice(&actual).unwrap();
            assert_eq!(STANDARD.decode(decoded.database_b64.unwrap()).unwrap(), database);
        }
    }
}
