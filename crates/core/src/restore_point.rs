//! M3-1：自动本地恢复点（`restore-points/` 目录，非 OVB）。

use crate::error::{CoreError, Result};
use crate::local_db::{copy_sanitized_database, verify_restore_point_database, DB_FILENAME};
use rusqlite::{params, Connection};
use std::fs;
use std::path::{Path, PathBuf};
use std::time::{SystemTime, UNIX_EPOCH};

pub const SETTINGS_RESTORE_DIRTY: &str = "restore_dirty";
pub const SETTINGS_LAST_RESTORE_MS: &str = "restore_last_created_ms";
pub(crate) const SETTINGS_RESTORE_PRUNE_PENDING: &str = "restore_prune_pending";
pub const RESTORE_POINTS_DIR: &str = "restore-points";
pub const MAX_RESTORE_POINTS: usize = 10;
/// An optional display label only; never evidence that an artifact can protect a write.
pub const PRE_SYNC_MARKER: &str = "pre-sync.tag";

pub fn checkpoint_versions(conn: &Connection) -> Result<(i64, i64)> {
    Ok(conn.query_row("SELECT (SELECT data_version FROM pragma_data_version),total_changes()", [],
        |r| Ok((r.get(0)?, r.get(1)?)))?)
}

pub struct CapturedPoint<T> {
    pub path: PathBuf,
    pub seal: T,
    pub versions: (i64, i64),
    pub control_hash: String,
}

fn now_ms() -> i64 {
    SystemTime::now()
        .duration_since(UNIX_EPOCH)
        .map(|d| d.as_millis() as i64)
        .unwrap_or(0)
}

fn get_setting(conn: &Connection, key: &str) -> Result<Option<String>> {
    let row = conn.query_row(
        "SELECT value FROM vault_settings WHERE key = ?1",
        params![key],
        |r| r.get::<_, String>(0),
    );
    match row {
        Ok(v) => Ok(Some(v)),
        Err(rusqlite::Error::QueryReturnedNoRows) => Ok(None),
        Err(e) => Err(CoreError::format(e.to_string())),
    }
}

fn set_setting(conn: &Connection, key: &str, value: &str) -> Result<()> {
    conn.execute(
        "INSERT INTO vault_settings(key, value) VALUES (?1, ?2)
         ON CONFLICT(key) DO UPDATE SET value = excluded.value",
        params![key, value],
    )
    .map_err(|e| CoreError::format(e.to_string()))?;
    Ok(())
}

/// 业务写入后标记「尚未纳入恢复点」。
pub fn mark_restore_dirty(conn: &Connection) -> Result<()> {
    set_setting(conn, SETTINGS_RESTORE_DIRTY, "1")
}

fn last_restore_ms(conn: &Connection) -> i64 {
    get_setting(conn, SETTINGS_LAST_RESTORE_MS)
        .ok()
        .flatten()
        .and_then(|s| s.parse().ok())
        .unwrap_or(0)
}

/// 仅在有变更、已解锁且达到用户配置的间隔时创建自动恢复点。
pub fn should_create_restore_point(conn: &Connection) -> bool {
    let dirty = get_setting(conn, SETTINGS_RESTORE_DIRTY)
        .ok()
        .flatten()
        .map(|v| v == "1")
        .unwrap_or(false);
    if !dirty {
        return false;
    }
    let last = last_restore_ms(conn);
    let interval_ms = crate::effective_app_settings().restore_interval_hours as i64 * 3_600_000;
    now_ms() - last >= interval_ms
}

/// 创建一份恢复点并裁剪旧副本；成功则清除 dirty 并更新 last 时间。
pub fn create_restore_point_if_due(
    vault_dir: &Path,
    vmk: &[u8; 32],
    conn: &Connection,
) -> Result<Option<PathBuf>> {
    if !should_create_restore_point(conn) {
        return Ok(None);
    }
    let created = create_restore_point(vault_dir, vmk, conn)?;
    Ok(Some(created))
}

pub fn create_restore_point(
    vault_dir: &Path,
    vmk: &[u8; 32],
    conn: &Connection,
) -> Result<PathBuf> {
    Ok(create_verified_point(vault_dir, vmk, conn, checkpoint_versions(conn)?, false, |_| Ok(()))?.path)
}

/// Capture from the active SQLCipher connection directly into a private directory. The optional
/// seal sees the already-verified staged files. Publish/dirty accounting only for the same source.
pub fn create_verified_point<T>(
    vault_dir: &Path, vmk: &[u8; 32], conn: &Connection, before: (i64, i64), pre_sync: bool,
    seal: impl FnOnce(&Path) -> Result<T>,
) -> Result<CapturedPoint<T>> {
    let expected_db=vault_dir.join(DB_FILENAME);
    let connected=conn.path().ok_or_else(||CoreError::format("checkpoint requires the active file database"))?;
    if !fs::symlink_metadata(&expected_db)?.is_file() ||
        fs::canonicalize(connected)? != fs::canonicalize(&expected_db)? {return Err(CoreError::Conflict);}
    let root = vault_dir.join(RESTORE_POINTS_DIR);
    #[cfg(unix)] use std::os::unix::fs::DirBuilderExt;
    let mut builder=fs::DirBuilder::new();
    #[cfg(unix)] builder.mode(0o700);
    match builder.create(&root) {
        Ok(()) => (),
        Err(e) if e.kind() == std::io::ErrorKind::AlreadyExists => (),
        Err(e) => return Err(CoreError::io(e.to_string())),
    }
    if !fs::symlink_metadata(&root)?.is_dir() { return Err(CoreError::format("invalid restore root")); }
    let staging = tempfile::Builder::new().prefix(".pending-").tempdir_in(&root)?;
    let source = crate::read_vault_json(vault_dir)?;
    source.verify_mac(vmk)?;
    let id = uuid::Uuid::parse_str(&source.vault_id).map_err(|_| CoreError::format("vault_id"))?;
    let control_hash = crate::sync::control_hash(&source)?;
    copy_sanitized_database(conn, vmk, &id, &staging.path().join(DB_FILENAME))?;
    let vault_json = vault_dir.join("vault.json");
    fs::copy(&vault_json, staging.path().join("vault.json"))
        .map_err(|e| CoreError::io(e.to_string()))?;

    // 校验独立副本，确认落盘后才允许更新状态或裁剪旧副本。
    let config = crate::read_vault_json(staging.path())?;
    config.verify_mac(vmk)?;
    let vault_id = uuid::Uuid::parse_str(&config.vault_id).map_err(|_| CoreError::format("vault_id"))?;
    verify_restore_point_database(staging.path(), &vault_id, vmk)?;
    if crate::sync::control_hash(&config)? != control_hash { return Err(CoreError::Conflict); }
    if pre_sync { fs::File::create_new(staging.path().join(PRE_SYNC_MARKER))?.sync_all()?; }
    let seal = seal(staging.path())?;
    crate::vault_pipeline::sync_vault_directory(staging.path())?;
    let tx = crate::sync::guarded_write(conn, Some(before))?;
    let active = crate::read_vault_json(vault_dir)?;
    active.verify_mac(vmk)?;
    if crate::sync::control_hash(&active)? != control_hash { return Err(CoreError::Conflict); }
    let mut ts = now_ms();
    loop {
        match fs::symlink_metadata(root.join(ts.to_string())) {
            Err(e) if e.kind()==std::io::ErrorKind::NotFound => break,
            Ok(_) => ts = ts.checked_add(1).ok_or(CoreError::Conflict)?,
            Err(e) => return Err(e.into()),
        }
    }
    let point_dir = root.join(ts.to_string());
    fs::rename(staging.path(), &point_dir).map_err(|e| CoreError::io(e.to_string()))?;
    for directory in [root.as_path(), vault_dir] {
        fs::File::open(directory).and_then(|file| file.sync_all())
            .map_err(|e| CoreError::io(e.to_string()))?;
    }

    let timestamp = ts.to_string();
    set_setting(&tx, SETTINGS_LAST_RESTORE_MS, &timestamp)?;
    set_setting(&tx, SETTINGS_RESTORE_DIRTY, "0")?;
    set_setting(&tx, SETTINGS_RESTORE_PRUNE_PENDING, &timestamp)?;
    tx.commit()?;
    // 裁剪失败时保留待处理标记，由 Agent 的恢复点维护任务重试。
    let _ = retry_restore_point_pruning(vault_dir, conn);
    let versions = checkpoint_versions(conn)?;
    // Only this connection's local housekeeping may have advanced total_changes; an
    // intervening commit from any other connection makes this point ineligible as a receipt.
    if versions.0 != before.0 { return Err(CoreError::Conflict); }
    Ok(CapturedPoint { path: point_dir, seal, versions, control_hash })
}

#[derive(Debug, Clone, serde::Serialize)]
pub struct RestorePointInfo {
    pub created_at_ms: i64,
    pub pre_sync: bool,
    pub path: PathBuf,
}

pub fn list_restore_points(vault_dir: &Path) -> Result<Vec<RestorePointInfo>> {
    let root = vault_dir.join(RESTORE_POINTS_DIR);
    match fs::symlink_metadata(&root) {
        Ok(m) if m.is_dir() => (),
        Ok(_) => return Err(CoreError::format("invalid restore root")),
        Err(e) if e.kind()==std::io::ErrorKind::NotFound => return Ok(Vec::new()),
        Err(e) => return Err(e.into()),
    }
    let entries = match fs::read_dir(&root) {
        Ok(entries) => entries,
        Err(error) if error.kind() == std::io::ErrorKind::NotFound => return Ok(Vec::new()),
        Err(error) => return Err(CoreError::io(error.to_string())),
    };
    let mut out = Vec::new();
    for ent in entries {
        let ent = ent.map_err(|e| CoreError::io(e.to_string()))?;
        if !ent.file_type().map_err(|e| CoreError::io(e.to_string()))?.is_dir() {
            continue;
        }
        let name = ent.file_name().to_string_lossy().to_string();
        if let Ok(ts) = name.parse::<i64>() {
            if ts <= 0 || ts.to_string() != name { continue; }
            out.push(RestorePointInfo {
                created_at_ms: ts,
                pre_sync: fs::symlink_metadata(ent.path().join(PRE_SYNC_MARKER)).is_ok_and(|m|m.is_file() && m.len()==0),
                path: ent.path(),
            });
        }
    }
    out.sort_by(|a, b| b.created_at_ms.cmp(&a.created_at_ms));
    Ok(out)
}

/// 高风险操作前强制创建恢复点，不受自动恢复点间隔影响。
pub fn create_restore_point_for_risky_op(
    vault_dir: &Path,
    vmk: &[u8; 32],
    conn: &Connection,
) -> Result<PathBuf> {
    create_restore_point(vault_dir, vmk, conn)
}

pub fn retry_restore_point_pruning(vault_dir: &Path, conn: &Connection) -> Result<()> {
    let Some(pending) = get_setting(conn, SETTINGS_RESTORE_PRUNE_PENDING)? else {
        return Ok(());
    };
    let timestamp = pending.parse::<i64>().map_err(|_| CoreError::format("restore point timestamp"))?;
    let root = vault_dir.join(RESTORE_POINTS_DIR);
    let protected = root.join(timestamp.to_string());
    let mut points = list_restore_points(vault_dir)?;
    let index = points.iter().position(|point| point.path == protected)
        .ok_or_else(|| CoreError::format("restore point required for pruning is missing"))?;
    for name in ["vault.json", DB_FILENAME] {
        let metadata = fs::symlink_metadata(protected.join(name)).map_err(|e| CoreError::io(e.to_string()))?;
        if !metadata.is_file() {
            return Err(CoreError::format("restore point required for pruning is incomplete"));
        }
    }
    // 系统时钟回拨时，刚写入的恢复点也必须占一个保留名额。
    points.remove(index);
    let keep = crate::effective_app_settings().restore_keep_count.saturating_sub(1);
    for point in points.into_iter().skip(keep) {
        fs::remove_dir_all(&point.path).map_err(|e| CoreError::io(e.to_string()))?;
    }
    fs::File::open(&root).and_then(|file| file.sync_all())
        .map_err(|e| CoreError::io(e.to_string()))?;
    conn.execute("DELETE FROM vault_settings WHERE key=?1 AND value=?2",
        params![SETTINGS_RESTORE_PRUNE_PENDING, pending])?;
    Ok(())
}
