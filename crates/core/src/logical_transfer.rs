use crate::{CoreError, Result};
use crate::credential_management::LOGICAL_TABLES;
use base64::{engine::general_purpose::STANDARD, Engine};
use rusqlite::{params_from_iter, types::Value as SqlValue};
use serde_json::Value;
use std::{fs, path::Path};

// 早期格式 1、模式版本 14 的导出未包含这些表。
const LATER_LOGICAL_TABLES: &[&str] = &["server_stale_auth", "credential_links", "trashed_credential_links"];

/// 只创建独立新库；输入表名和列名都必须来自本地模式白名单。
pub fn import_logical_json_to_dir(json: &str, target: &Path, password: &str) -> Result<String> {
    crate::validate_new_master_password(password)?;
    let invalid = || CoreError::format("明文文件格式、版本或记录不正确");
    let doc: Value = serde_json::from_str(json).map_err(|_| invalid())?;
    if doc["format"] != "credpivot-logical" || doc["version"] != 1
        || doc["schema_version"] != crate::SCHEMA_USER_VERSION { return Err(invalid()); }
    let tables = doc["tables"].as_object().ok_or_else(invalid)?;
    let legacy = LATER_LOGICAL_TABLES.iter().all(|table| !tables.contains_key(*table));
    if tables.iter().any(|(table, rows)| !LOGICAL_TABLES.contains(&table.as_str()) || !rows.is_array())
        || LOGICAL_TABLES.iter().any(|table| !tables.contains_key(*table) && !(legacy && LATER_LOGICAL_TABLES.contains(table)))
    {
        return Err(invalid());
    }
    crate::ensure_empty_target(target)?;
    let parent = target.parent().ok_or_else(invalid)?;
    let staging = parent.join(format!(".credpivot-import-{}", uuid::Uuid::new_v4()));
    // 原子占有临时目录，失败清理只涉及本次创建的目录。
    fs::create_dir(&staging).map_err(|e| CoreError::io(e.to_string()))?;
    let result = (|| {
        let material = crate::bootstrap_vault_dir(&staging, password)?;
        let conn = crate::local_db::open_database(&staging, &material.vmk)?;
        let tx = conn.unchecked_transaction()?;
        tx.execute_batch("PRAGMA defer_foreign_keys=ON; INSERT INTO sync_state(key,value) VALUES ('applying','true');")?;
        for table in LOGICAL_TABLES.iter().rev() { tx.execute(&format!("DELETE FROM {table}"), [])?; }
        for &table in LOGICAL_TABLES {
            let Some(rows) = tables.get(table).and_then(Value::as_array) else { continue };
            let mut stmt = tx.prepare(&format!("PRAGMA table_info({table})"))?;
            let columns = stmt.query_map([], |r| r.get::<_, String>(1))?.collect::<std::result::Result<Vec<_>, _>>()?;
            let names = columns.iter().map(|c| format!("\"{c}\"")).collect::<Vec<_>>().join(",");
            let sql = format!("INSERT INTO {table} ({names}) VALUES ({})", vec!["?"; columns.len()].join(","));
            let mut insert = tx.prepare(&sql)?;
            for row in rows {
                let row = row.as_object().ok_or_else(invalid)?;
                if row.keys().any(|column| !columns.contains(column)) { return Err(invalid()); }
                let values = columns.iter().map(|c| {
                    Ok(match row.get(c) {
                        None if legacy && table == "recovery_code_items" && c == "mfa_item_id" => SqlValue::Null,
                        None if legacy && table == "server_login_profiles" && c == "manual_secret" => SqlValue::Text(String::new()),
                        None if table == "passkey_credentials" && c == "prf_key" => SqlValue::Null,
                        Some(Value::Null) => SqlValue::Null,
                        Some(Value::String(s)) => SqlValue::Text(s.clone()),
                        Some(Value::Number(n)) if n.is_i64() => SqlValue::Integer(n.as_i64().ok_or_else(invalid)?),
                        Some(Value::Number(n)) if n.is_f64() => SqlValue::Real(n.as_f64().ok_or_else(invalid)?),
                        Some(Value::Object(o)) if o.len() == 1 => SqlValue::Blob(STANDARD.decode(o.get("base64").and_then(Value::as_str).ok_or_else(invalid)?).map_err(|_| invalid())?),
                        _ => return Err(invalid()),
                    })
                }).collect::<Result<Vec<_>>>()?;
                insert.execute(params_from_iter(values)).map_err(|_| invalid())?;
            }
        }
        crate::partitions::validate(&tx)?;
        if tx.prepare("PRAGMA foreign_key_check")?.query([])?.next()?.is_some() { return Err(invalid()); }
        if legacy {
            // 旧导出缺少账户和 MFA/SSH 的授权关系。保留原引用供重新配置，避免推断授权。
            let mut profiles = tx.prepare(
                "SELECT id FROM server_login_profiles WHERE COALESCE(linked_login_id, '') <> ''
                 AND (COALESCE(linked_totp_id, '') <> '' OR COALESCE(linked_ssh_key_id, '') <> '')",
            )?;
            let ids = profiles.query_map([], |row| row.get::<_, String>(0))?
                .collect::<std::result::Result<Vec<_>, _>>()?;
            for id in ids {
                crate::associations::disable_profile(&tx, &id, "旧明文备份缺少账户关联，请重新配置连接")?;
            }
        }
        tx.execute("DELETE FROM sync_state WHERE key='applying'", [])?;
        crate::mark_restore_dirty(&tx)?;
        tx.commit()?;
        crate::sync::validate_document(&crate::sync::capture(&conn)?)?;
        drop(conn);
        crate::local_db::verify_database(&staging, &material.vmk)?;
        crate::ensure_empty_target(target)?;
        fs::File::open(&staging).and_then(|file| file.sync_all()).map_err(|e| CoreError::io(e.to_string()))?;
        fs::rename(&staging, target).map_err(|e| CoreError::io(e.to_string()))?;
        // 目录已激活后不再返回错误，确保新恢复码始终交付给调用方。
        let _ = fs::File::open(parent).and_then(|file| file.sync_all());
        Ok(material.recovery_display)
    })();
    if result.is_err() { let _ = fs::remove_dir_all(&staging); }
    result
}
