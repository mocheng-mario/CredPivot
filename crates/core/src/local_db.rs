//! M1-5：SQLCipher 本地库（固定 bundled 版本、原始密钥模式）。

use crate::crypto::derive_sqlcipher_key;
use crate::error::{CoreError, Result};
use crate::schema::{ensure_runtime_extras, initialize_schema, validate_schema_version};
use crate::limits::MAX_OVB_FILE_BYTES;
use hex::encode;
use rusqlite::{backup::Backup, Connection, OpenFlags};
use std::fs;
use std::path::{Path, PathBuf};
use std::time::Duration;
use uuid::Uuid;

pub const DB_FILENAME: &str = "vault.db";
/// 与 rusqlite `bundled-sqlcipher` 绑定的发行版本（M1 冻结，升级须回归）。
pub const SQLCIPHER_M1_LABEL: &str = "sqlcipher-bundled-m1";

fn db_path(dir: &Path) -> PathBuf {
    dir.join(DB_FILENAME)
}

fn apply_cipher_key(conn: &Connection, key: &[u8; 32]) -> Result<()> {
    let encoded = zeroize::Zeroizing::new(encode(key));
    let pragma = zeroize::Zeroizing::new(format!("PRAGMA key = \"x'{}'\";", encoded.as_str()));
    conn.execute_batch(&pragma)
        .map_err(|e| CoreError::format(e.to_string()))?;
    conn.execute_batch(
        "PRAGMA cipher_page_size = 4096;
         PRAGMA kdf_iter = 256000;
         PRAGMA cipher_hmac_algorithm = HMAC_SHA512;
         PRAGMA cipher_kdf_algorithm = PBKDF2_HMAC_SHA512;",
    )
    .map_err(|e| CoreError::format(e.to_string()))?;
    Ok(())
}

fn open_connection(path: &Path, key: &[u8; 32], create: bool) -> Result<Connection> {
    if create {
        if let Some(parent) = path.parent() {
            fs::create_dir_all(parent).map_err(|e| CoreError::io(e.to_string()))?;
        }
    }
    let flags = if create {
        OpenFlags::SQLITE_OPEN_READ_WRITE | OpenFlags::SQLITE_OPEN_CREATE
    } else {
        OpenFlags::SQLITE_OPEN_READ_WRITE
    };
    let conn = Connection::open_with_flags(path, flags)
        .map_err(|e| CoreError::io(e.to_string()))?;
    apply_cipher_key(&conn, key)?;
    if !create {
        // 先探测密钥，避免把解密失败误报成结构版本错误。
        let probe = conn
            .prepare("SELECT 1 FROM sqlite_master LIMIT 1")
            .map_err(|_| CoreError::Auth)?;
        drop(probe);
        validate_schema_version(&conn)?;
    } else {
        initialize_schema(&conn)?;
    }
    ensure_runtime_extras(&conn)?;
    crate::sync_revision::install(&conn)?;
    Ok(conn)
}

/// 解锁后持有连接，供 M2 事务读写。
pub fn open_database(vault_dir: &Path, vmk: &[u8; 32]) -> Result<Connection> {
    open_database_with_id(vault_dir, vmk).map(|(conn, _)| conn)
}

pub(crate) fn open_database_with_id(vault_dir: &Path, vmk: &[u8; 32]) -> Result<(Connection, Uuid)> {
    let path = db_path(vault_dir);
    if !path.exists() {
        return Err(CoreError::format("missing vault.db"));
    }
    let vault_id = read_vault_uuid_from_dir(vault_dir)?;
    let key = derive_sqlcipher_key(vmk, vault_id.as_bytes())?;
    Ok((open_connection(&path, &key, false)?, vault_id))
}

pub fn init_database(vault_dir: &Path, vmk: &[u8; 32], vault_id: &Uuid) -> Result<()> {
    let path = db_path(vault_dir);
    if path.exists() {
        return Err(CoreError::format("vault.db already exists"));
    }
    let key = derive_sqlcipher_key(vmk, vault_id.as_bytes())?;
    let _conn = open_connection(&path, &key, true)?;
    Ok(())
}

/// 用新 VMK 派生的 SQLCipher 密钥 rekey 现有库（vault_id 不变）。
pub fn rekey_database(
    vault_dir: &Path,
    old_vmk: &[u8; 32],
    new_vmk: &[u8; 32],
    vault_id: &Uuid,
) -> Result<()> {
    let path = db_path(vault_dir);
    let old_key = derive_sqlcipher_key(old_vmk, vault_id.as_bytes())?;
    let new_key = derive_sqlcipher_key(new_vmk, vault_id.as_bytes())?;
    let conn = open_connection(&path, &old_key, false)?;
    let encoded = zeroize::Zeroizing::new(encode(new_key.as_ref()));
    let pragma = zeroize::Zeroizing::new(format!("PRAGMA rekey = \"x'{}'\";", encoded.as_str()));
    conn.execute_batch(&pragma)
        .map_err(|e| CoreError::format(e.to_string()))?;
    let conn2 = open_connection(&path, &new_key, false)?;
    let check: String = conn2
        .query_row("PRAGMA integrity_check", [], |row| row.get(0))
        .map_err(|e| CoreError::format(e.to_string()))?;
    if check != "ok" {
        return Err(CoreError::format("integrity_check after rekey"));
    }
    Ok(())
}

pub fn verify_database(vault_dir: &Path, vmk: &[u8; 32]) -> Result<()> {
    let path = db_path(vault_dir);
    if !path.exists() {
        return Err(CoreError::format("missing vault.db"));
    }
    let vault_id = read_vault_uuid_from_dir(vault_dir)?;
    let key = derive_sqlcipher_key(vmk, vault_id.as_bytes())?;
    let conn = open_connection(&path, &key, false)?;
    check_database_integrity(&conn)
}

pub fn verify_restore_point_database(dir: &Path, vault_id: &Uuid, vmk: &[u8; 32]) -> Result<()> {
    let path = db_path(dir);
    let metadata = fs::symlink_metadata(&path).map_err(|e| CoreError::io(e.to_string()))?;
    if !metadata.is_file() {
        return Err(CoreError::format("invalid restore point database"));
    }
    // 恢复点只发布已落盘的独立库。不能忽略含数据的日志后将主文件判为通过。
    for suffix in ["wal", "journal"] {
        match fs::symlink_metadata(dir.join(format!("{DB_FILENAME}-{suffix}"))) {
            Ok(metadata) if metadata.is_file() && metadata.len() == 0 => {}
            Err(error) if error.kind() == std::io::ErrorKind::NotFound => {}
            Ok(_) => return Err(CoreError::format("restore point database uses a journal")),
            Err(error) => return Err(CoreError::io(error.to_string())),
        }
    }
    let absolute_path = path.canonicalize().map_err(|e| CoreError::io(e.to_string()))?;
    let mut uri = url::Url::from_file_path(absolute_path)
        .map_err(|_| CoreError::format("invalid restore point path"))?;
    // 避免只读打开时创建 WAL 共享内存文件，也不走工作库的结构补齐流程。
    uri.query_pairs_mut().append_pair("immutable", "1");
    let conn = Connection::open_with_flags(
        uri.as_str(),
        OpenFlags::SQLITE_OPEN_READ_ONLY | OpenFlags::SQLITE_OPEN_URI,
    )?;
    let key = derive_sqlcipher_key(vmk, vault_id.as_bytes())?;
    apply_cipher_key(&conn, &key)?;
    conn.execute_batch("PRAGMA temp_store=MEMORY;")?;
    validate_schema_version(&conn)?;
    check_database_integrity(&conn)
}

fn check_database_integrity(conn: &Connection) -> Result<()> {
    let check: String = conn
        .query_row("PRAGMA integrity_check", [], |row| row.get(0))
        .map_err(|e| CoreError::format(e.to_string()))?;
    if check != "ok" {
        return Err(CoreError::format("integrity_check failed"));
    }
    Ok(())
}

fn read_vault_uuid_from_dir(vault_dir: &Path) -> Result<Uuid> {
    let body = fs::read_to_string(vault_dir.join("vault.json"))
        .map_err(|e| CoreError::io(e.to_string()))?;
    let v: serde_json::Value =
        serde_json::from_str(&body).map_err(|e| CoreError::format(e.to_string()))?;
    let id = v
        .get("vault_id")
        .and_then(|x| x.as_str())
        .ok_or_else(|| CoreError::format("vault_id"))?;
    Uuid::parse_str(id).map_err(|_| CoreError::format("vault_id uuid"))
}

/// 通过 SQLite backup API 复制库，包含已提交到 WAL 的数据。
fn backup_database(vault_dir: &Path, vmk: &[u8; 32], target: &Path) -> Result<Connection> {
    let path = db_path(vault_dir);
    let vault_id = read_vault_uuid_from_dir(vault_dir)?;
    let key = derive_sqlcipher_key(vmk, vault_id.as_bytes())?;
    let src = open_connection(&path, &key, false)?;
    src.execute_batch("PRAGMA wal_checkpoint(FULL);")
        .map_err(|e| CoreError::io(e.to_string()))?;

    backup_connection(&src, &key, target)
}

fn backup_connection(src: &Connection, key: &[u8; 32], target: &Path) -> Result<Connection> {
    let mut dest = Connection::open(target).map_err(|e| CoreError::io(e.to_string()))?;
    apply_cipher_key(&mut dest, &key)?;
    let backup = Backup::new(&src, &mut dest).map_err(|e| CoreError::io(e.to_string()))?;
    loop {
        match backup.step(100).map_err(|e| CoreError::io(e.to_string()))? {
            rusqlite::backup::StepResult::Done => break,
            // 每批仍释放 SQLite 的锁并让出执行机会；正常推进不固定休眠。
            rusqlite::backup::StepResult::More => std::thread::yield_now(),
            rusqlite::backup::StepResult::Busy | rusqlite::backup::StepResult::Locked => {
                std::thread::sleep(Duration::from_millis(50));
            }
            _ => return Err(CoreError::io("unexpected SQLite backup result")),
        }
    }

    drop(backup);
    Ok(dest)
}

pub(crate) fn copy_database_for_migration(
    source: &Path,
    target: &Path,
    vmk: &[u8; 32],
) -> Result<()> {
    let dest = backup_database(source, vmk, &db_path(target))?;
    dest.execute_batch("PRAGMA wal_checkpoint(TRUNCATE);")?;
    Ok(())
}

/// 一致性副本，用于不包含本机状态的导出和恢复点。
pub(crate) fn export_database_file(vault_dir: &Path, vmk: &[u8; 32]) -> Result<tempfile::NamedTempFile> {
    let tmp = tempfile::NamedTempFile::new().map_err(|e| CoreError::io(e.to_string()))?;
    let (src, id) = open_database_with_id(vault_dir, vmk)?;
    copy_sanitized_database(&src, vmk, &id, tmp.path())?;
    Ok(tmp)
}

/// Destination is a new file in a caller-owned private staging directory. The SQLite backup
/// includes committed WAL pages without checkpointing or otherwise changing the active DB.
pub(crate) fn copy_sanitized_database(
    src: &Connection, vmk: &[u8; 32], id: &Uuid, target: &Path,
) -> Result<()> {
    let key = derive_sqlcipher_key(vmk, id.as_bytes())?;
    let dest = backup_connection(src, &key, target)?;
    // 删除后重写副本，避免本机使用痕迹残留在导出数据库的空闲页中。
    dest.execute_batch("PRAGMA secure_delete=ON;")?;
    dest.execute("DELETE FROM local_usage", [])?;
    // 同步绑定、共同基线和临时远端解密材料属于本机状态；恢复副本须明确重新接入。
    dest.execute("DELETE FROM sync_state", [])?;
    dest.execute("DELETE FROM vault_settings WHERE key=?1", [crate::restore_point::SETTINGS_RESTORE_PRUNE_PENDING])?;
    dest.execute_batch("VACUUM; PRAGMA wal_checkpoint(TRUNCATE);")?;
    drop(dest);
    let size = fs::metadata(target)?.len();
    if size == 0 || size > MAX_OVB_FILE_BYTES { return Err(CoreError::limit("database export")); }
    Ok(())
}

pub fn import_database_bytes(vault_dir: &Path, vmk: &[u8; 32], bytes: &[u8]) -> Result<()> {
    if bytes.len() as u64 > MAX_OVB_FILE_BYTES {
        return Err(CoreError::limit("database import"));
    }
    let path = db_path(vault_dir);
    if path.exists() {
        return Err(CoreError::format("vault.db exists"));
    }
    let vault_id = read_vault_uuid_from_dir(vault_dir)?;
    let key = derive_sqlcipher_key(vmk, vault_id.as_bytes())?;
    fs::write(&path, bytes).map_err(|e| CoreError::io(e.to_string()))?;
    let _conn = open_connection(&path, &key, false)?;
    verify_database(vault_dir, vmk)?;
    Ok(())
}

/// M1-5 审计：列出 SQLCipher 可能产生的旁路文件（须与 vault.db 同目录）。
pub fn sqlcipher_sidecar_paths(vault_dir: &Path) -> Vec<PathBuf> {
    let base = db_path(vault_dir);
    [
        PathBuf::from(format!("{}-wal", base.display())),
        PathBuf::from(format!("{}-shm", base.display())),
        PathBuf::from(format!("{}-journal", base.display())),
    ]
    .into_iter()
    .collect()
}

#[cfg(test)]
mod backup_tests {
    use super::*;

    #[test]
    fn chunked_backup_waits_for_writer_and_keeps_committed_data() {
        // Force transient contention, then copy more than one 100-page batch.
        // The faster More branch must not remove Busy/Locked handling or consistency.
        let dir = tempfile::tempdir().unwrap();
        let source = dir.path().join("source.db");
        let key = [7u8; 32];
        let mut src = Connection::open(&source).unwrap();
        apply_cipher_key(&mut src, &key).unwrap();
        src.execute_batch("CREATE TABLE sample(revision INTEGER NOT NULL, body BLOB NOT NULL);
            WITH RECURSIVE n(x) AS (VALUES(1) UNION ALL SELECT x+1 FROM n WHERE x<300)
            INSERT INTO sample SELECT 1,zeroblob(4096) FROM n;").unwrap();
        src.busy_timeout(Duration::ZERO).unwrap();
        let (ready, wait) = std::sync::mpsc::channel();
        let writer = std::thread::spawn(move || {
            let mut conn = Connection::open(source).unwrap();
            apply_cipher_key(&mut conn, &key).unwrap();
            conn.execute_batch("BEGIN EXCLUSIVE; UPDATE sample SET revision=2;").unwrap();
            ready.send(()).unwrap();
            std::thread::sleep(Duration::from_millis(150));
            conn.execute_batch("COMMIT;").unwrap();
        });
        wait.recv_timeout(Duration::from_secs(5)).unwrap();
        let dest = backup_connection(&src, &key, &dir.path().join("copy.db")).unwrap();
        writer.join().unwrap();
        let state: (i64, i64, i64) = dest.query_row(
            "SELECT count(*),min(revision),max(revision) FROM sample", [],
            |r| Ok((r.get(0)?, r.get(1)?, r.get(2)?)),
        ).unwrap();
        assert_eq!(state, (300, 2, 2));
        check_database_integrity(&dest).unwrap();
    }
}
