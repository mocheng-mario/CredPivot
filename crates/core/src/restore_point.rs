//! M3-1：自动本地恢复点（`restore-points/` 目录，非 OVB）。

use crate::error::{CoreError, Result};
use crate::local_db::{export_database_bytes, verify_restore_point_database, DB_FILENAME};
use rusqlite::{params, Connection};
use std::fs;
use std::path::{Path, PathBuf};
use std::time::{SystemTime, UNIX_EPOCH};

pub const SETTINGS_RESTORE_DIRTY: &str = "restore_dirty";
pub const SETTINGS_LAST_RESTORE_MS: &str = "restore_last_created_ms";
pub(crate) const SETTINGS_RESTORE_PRUNE_PENDING: &str = "restore_prune_pending";
pub const RESTORE_POINTS_DIR: &str = "restore-points";
pub const MAX_RESTORE_POINTS: usize = 10;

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
    let root = vault_dir.join(RESTORE_POINTS_DIR);
    fs::create_dir_all(&root).map_err(|e| CoreError::io(e.to_string()))?;
    let mut ts = now_ms();
    while root.join(ts.to_string()).exists() { ts += 1; }
    let point_dir = root.join(ts.to_string());
    // 未写完或校验失败的副本不应出现在列表中，也不能覆盖同毫秒创建的恢复点。
    let staging = tempfile::Builder::new().prefix(".pending-").tempdir_in(&root)
        .map_err(|e| CoreError::io(e.to_string()))?;

    let db_bytes = export_database_bytes(vault_dir, vmk)?;
    fs::write(staging.path().join(DB_FILENAME), &db_bytes)
        .map_err(|e| CoreError::io(e.to_string()))?;

    let vault_json = vault_dir.join("vault.json");
    fs::copy(&vault_json, staging.path().join("vault.json"))
        .map_err(|e| CoreError::io(e.to_string()))?;

    // 校验独立副本，确认落盘后才允许更新状态或裁剪旧副本。
    let config = crate::read_vault_json(staging.path())?;
    config.verify_mac(vmk)?;
    let vault_id = uuid::Uuid::parse_str(&config.vault_id).map_err(|_| CoreError::format("vault_id"))?;
    verify_restore_point_database(staging.path(), &vault_id, vmk)?;
    crate::vault_pipeline::sync_vault_directory(staging.path())?;
    fs::rename(staging.path(), &point_dir).map_err(|e| CoreError::io(e.to_string()))?;
    for directory in [root.as_path(), vault_dir] {
        fs::File::open(directory).and_then(|file| file.sync_all())
            .map_err(|e| CoreError::io(e.to_string()))?;
    }

    let tx = conn.unchecked_transaction()?;
    let timestamp = ts.to_string();
    set_setting(&tx, SETTINGS_LAST_RESTORE_MS, &timestamp)?;
    set_setting(&tx, SETTINGS_RESTORE_DIRTY, "0")?;
    set_setting(&tx, SETTINGS_RESTORE_PRUNE_PENDING, &timestamp)?;
    tx.commit()?;
    // 裁剪失败时保留待处理标记，由 Agent 的恢复点维护任务重试。
    let _ = retry_restore_point_pruning(vault_dir, conn);
    Ok(point_dir)
}

#[derive(Debug, Clone, serde::Serialize)]
pub struct RestorePointInfo {
    pub created_at_ms: i64,
    pub path: PathBuf,
}

pub fn list_restore_points(vault_dir: &Path) -> Result<Vec<RestorePointInfo>> {
    let root = vault_dir.join(RESTORE_POINTS_DIR);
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
            out.push(RestorePointInfo {
                created_at_ms: ts,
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
