//! Retention only for locally generated, verified sync snapshots.
use serde::Serialize;
use std::fs;
use std::io;
use std::path::Path;
use uuid::Uuid;

const MAX_FILES: usize = 10;
const MAX_BYTES: u64 = 512 * 1024 * 1024;

#[derive(Debug, Serialize)]
pub struct BackupUsage {
    pub count: usize,
    pub bytes: u64,
    pub cleanup_pending: bool,
}

fn managed(name: &str) -> bool {
    let Some((stamp, id)) = name
        .strip_prefix("credpivot_")
        .and_then(|s| s.strip_suffix(".ovb"))
        .and_then(|s| s.split_once('_'))
    else { return false };
    let b = stamp.as_bytes();
    let valid_stamp = b.len() == 16 && b.iter().enumerate().all(|(i, c)| match i {
        8 => *c == b'T', 15 => *c == b'Z', _ => c.is_ascii_digit(),
    });
    valid_stamp && Uuid::parse_str(id).is_ok_and(|uuid| uuid.to_string() == id)
}

pub(crate) fn retain_verified(current: &Path) -> io::Result<BackupUsage> {
    retain(current, MAX_FILES, MAX_BYTES)
}

fn retain(current: &Path, max_count: usize, max_bytes: u64) -> io::Result<BackupUsage> {
    let dir = current.parent().ok_or(io::ErrorKind::InvalidInput)?;
    if !fs::symlink_metadata(dir)?.is_dir() || !fs::symlink_metadata(current)?.is_file() {
        return Err(io::ErrorKind::InvalidInput.into());
    }
    // Finish inventory before deleting anything. Never recurse or follow links.
    let mut files = Vec::new();
    let mut bytes = 0u64;
    for entry in fs::read_dir(dir)? {
        let entry = entry?;
        if !entry.file_name().to_str().is_some_and(managed) || !entry.file_type()?.is_file() {
            continue;
        }
        let path = entry.path();
        let meta = fs::symlink_metadata(&path)?;
        if !meta.is_file() { continue; }
        bytes = bytes.saturating_add(meta.len());
        files.push((meta.modified()?, path, meta.len()));
    }
    if !files.iter().any(|(_, path, _)| path == current) {
        return Err(io::ErrorKind::NotFound.into());
    }
    files.sort_unstable();
    let mut count = files.len();
    let mut cleanup_pending = false;
    for (_, path, len) in files {
        if count <= max_count && bytes <= max_bytes { break; }
        if path == current { continue; } // Keep the known-good snapshot even after a clock change.
        match fs::remove_file(&path) {
            Ok(()) => { count -= 1; bytes -= len; }
            Err(_) => cleanup_pending = true,
        }
    }
    Ok(BackupUsage { count, bytes, cleanup_pending })
}

#[cfg(test)]
mod tests {
    use super::*;
    use tempfile::tempdir;

    fn write(dir: &Path, seq: u8) -> std::path::PathBuf {
        let path = dir.join(format!("credpivot_20261210T0101{seq:02}Z_{}.ovb", Uuid::new_v4()));
        fs::write(&path, [0u8; 8]).unwrap();
        path
    }

    #[test]
    fn keeps_verified_snapshot_and_respects_count_and_bytes() {
        for (count, bytes, expected) in [(2, 1000, 2), (10, 9, 1), (10, 1, 1)] {
            let dir = tempdir().unwrap();
            let current = write(dir.path(), 0);
            for n in 1..5 { write(dir.path(), n); }
            let manual = dir.path().join("my-export.ovb");
            fs::write(&manual, [9; 80]).unwrap();
            let usage = retain(&current, count, bytes).unwrap();
            assert_eq!((usage.count, usage.bytes, usage.cleanup_pending), (expected, expected as u64 * 8, false));
            assert!(current.is_file() && manual.is_file());
        }
    }

    #[test]
    fn no_verified_file_means_no_pruning() {
        let dir = tempdir().unwrap();
        let original = write(dir.path(), 1);
        assert!(retain(&dir.path().join("missing.ovb"), 1, 1).is_err());
        assert!(original.is_file());
    }
}
