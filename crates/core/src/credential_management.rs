use crate::repo::{new_revision, now_ms};
use crate::{CoreError, Result};
use rand::{rngs::OsRng, seq::SliceRandom, Rng};
use rusqlite::{params, Connection, OptionalExtension};
use serde::{Deserialize, Serialize};
use serde_json::{json, Value};
use std::collections::HashMap;
use uuid::Uuid;

/// 仅通过 App 身份验证后的通道调用；浏览器不能访问历史、回收站或批量秘密。
impl std::fmt::Debug for VaultAction {
    fn fmt(&self, f: &mut std::fmt::Formatter<'_>) -> std::fmt::Result {
        f.write_str("VaultAction([REDACTED])")
    }
}

#[derive(Serialize, Deserialize)]
#[serde(tag = "action", rename_all = "snake_case")]
pub enum VaultAction {
    PartitionList,
    PartitionCreate { name: String },
    PartitionRename { id: String, expected_revision: String, name: String },
    PartitionDelete { id: String, expected_revision: String },
    PartitionReorder { ids: Vec<String>, expected: std::collections::BTreeMap<String,String> },
    ItemsBatch {
        operation: String,
        partition_id: String,
        expected: std::collections::BTreeMap<String, String>,
        #[serde(default)] group_id: Option<String>,
    },
    ListSort { partition_id: String, scope: String, #[serde(default)] order: Option<String> },
    DuplicateLogins { partition_id: String },
    LoginMergePreview { keeper: String, sources: Vec<String> },
    LoginMergeApply { keeper: String, sources: Vec<String>, fingerprint: String },
    PartitionMovePreview { item_ids: Vec<String>, target_partition_id: String, #[serde(default)] target_group_name: Option<String>, #[serde(default)] target_group_id: Option<String> },
    PartitionMoveApply { item_ids: Vec<String>, target_partition_id: String, fingerprint: String, #[serde(default)] target_group_name: Option<String>, #[serde(default)] target_group_id: Option<String> },
    GroupRename { id: String, name: String, expected_updated_at_ms: i64, #[serde(default)] scope: Option<String> },
    SshGitRulesTest { rules: Vec<String>, #[serde(default)] target: Option<String> },
    SshGitTrustCandidates,
    SshGitTrustNormalize { repositories: Vec<String> },
    SshGitBindings,
    SshGitIdentityPreview { directory: String },
    SshGitIdentityBind {
        directory: String,
        remote: String,
        key_id: String,
        config_revision: String,
        expected_identity: Option<crate::ssh_git::GitCommitIdentity>,
    },
    SshGitForget { scope: String },
    SshGitRechoose { scope: String },
    GeneratePassword {
        length: usize,
        symbols: bool,
        exclude_ambiguous: bool,
    },
    PasswordVersions {
        credential_id: String,
    },
    PasswordVersionGet {
        credential_id: String,
        version_id: String,
        candidate: bool,
    },
    CandidateCreate {
        credential_id: String,
        expected_revision: String,
        password: String,
    },
    CandidateActivate {
        credential_id: String,
        expected_revision: String,
        candidate_id: String,
    },
    CandidateDiscard {
        credential_id: String,
        candidate_id: String,
    },
    HistoryRestore {
        credential_id: String,
        expected_revision: String,
        history_id: String,
    },
    TrashList,
    TrashRestore {
        item_id: String,
        expected_revision: String,
    },
    TrashPurge {
        item_id: String,
        expected_revision: String,
    },
    ItemDetails {
        item_id: String,
    },
    LoginWebsiteRules {
        credential_id: String,
    },
    TotpParse { input: String },
    #[serde(alias = "website_settings_test")]
    WebsiteRulesTest {
        rules: Vec<UriRule>,
        #[serde(default)]
        target: Option<String>,
        #[serde(default)]
        website_matching_enabled: Option<bool>,
    },
    ItemDetailsSave {
        item_id: String,
        expected_revision: String,
        details: ItemDetails,
        #[serde(default)]
        title: Option<String>,
        #[serde(default)]
        ssh_public_comment: Option<String>,
        #[serde(default)]
        password_active_since_ms: Option<i64>,
        // 缺省保留原分组；空字符串表示移出分组，避免旧客户端保存资料时清空归属。
        #[serde(default)]
        group_id: Option<String>,
    },
    NoteCreate {
        title: String,
        text: String,
    },
    ItemSearch {
        query: String,
    },
    SecurityReport,
    SshAuthLog,
    #[serde(alias = "totp_update_website")]
    TotpUpdate {
        #[serde(default)]
        website_matching_enabled: Option<bool>,
        #[serde(default)]
        resolve_pending_rules: bool,
        #[serde(default)]
        website_rules: Option<Vec<UriRule>>,
        id: String,
        expected_revision: String,
        issuer: String,
        account: String,
        secret: String,
        /// 缺省保留原分组；空字符串表示移出分组。
        #[serde(default)]
        group_id: Option<String>,
    },
    TotpStatus {
        id: String,
        min_valid_seconds: u64,
        #[serde(default)]
        passive: bool,
    },
    RecoveryEntries {
        id: String,
    },
    RecoveryEntryUse {
        id: String,
        expected_revision: String,
        entry_id: String,
        used: bool,
    },
    MfaRecoveryStatus { item_id: String },
    MfaRecoverySave { item_id: String, codes: Vec<String> },
    LoginDeletePreview { item_id: String },
    LoginDeleteApply { item_id: String, #[serde(default)] also: Vec<String> },
    ServerProfilePassword { id: String },
    SshImport {
        label: String,
        pem: String,
        passphrase: String,
    },
    SshExport {
        id: String,
        passphrase: String,
    },
    BitwardenPreview {
        path: String,
        password: String,
        namespace: String,
        #[serde(default = "default_import_partition")]
        partition_id: String,
    },
    BitwardenImport {
        path: String,
        password: String,
        namespace: String,
        #[serde(default = "default_import_partition")]
        partition_id: String,
        choices: HashMap<String, String>,
        preview_token: String,
    },
    GooglePreview {
        path: String,
        partition_id: String,
        group_id: Option<String>,
        new_group_name: String,
    },
    GoogleImport {
        path: String,
        partition_id: String,
        group_id: Option<String>,
        new_group_name: String,
        selected_rows: Vec<usize>,
        preview_token: String,
    },
}

fn default_import_partition() -> String { crate::partitions::PERSONAL.into() }

impl VaultAction {
    pub fn requires_sensitive_auth(&self) -> bool {
        !matches!(
            self,
            Self::GeneratePassword { .. }
                | Self::PartitionList | Self::PartitionMovePreview { .. }
                | Self::ListSort { .. }
                | Self::DuplicateLogins { .. } | Self::LoginMergePreview { .. }
                | Self::PartitionCreate { .. } | Self::PartitionRename { .. } | Self::PartitionReorder { .. }
                | Self::GroupRename { .. }
                | Self::SshGitRulesTest { .. } | Self::SshGitBindings | Self::SshGitIdentityPreview { .. }
                | Self::SshGitTrustCandidates | Self::SshGitTrustNormalize { .. }
                | Self::LoginWebsiteRules { .. }
                | Self::WebsiteRulesTest { .. }
                | Self::TotpParse { .. }
                | Self::TotpStatus { .. }
                | Self::ItemSearch { .. }
                | Self::SecurityReport
                | Self::SshAuthLog
                | Self::TrashList
                | Self::NoteCreate { .. }
                | Self::MfaRecoveryStatus { .. }
                | Self::LoginDeletePreview { .. }
        )
    }
    pub fn is_passive(&self) -> bool {
        matches!(self, Self::TotpStatus { passive: true, .. }
            | Self::SshGitTrustCandidates | Self::SshGitTrustNormalize { .. })
    }
}

impl std::fmt::Debug for ItemDetails {
    fn fmt(&self, f: &mut std::fmt::Formatter<'_>) -> std::fmt::Result {
        f.write_str("ItemDetails([REDACTED])")
    }
}

#[derive(Clone, Default, Serialize, Deserialize)]
#[serde(default, deny_unknown_fields)]
pub struct ItemDetails {
    pub notes: String,
    pub tags: Vec<String>,
    pub favorite: bool,
    pub category: String,
    pub custom_fields: Vec<CustomField>,
    pub related_item_ids: Vec<String>,
    // 导入规则原样保留；只启用已支持的匹配模式，其他模式须用户确认后修改。
    pub uris: Vec<UriRule>,
    // None preserves legacy semantics; explicit state gates matching before any origin fallback.
    // Older readers deny unknown fields, and sync snapshots with this field require protocol 4.
    #[serde(skip_serializing_if = "Option::is_none")]
    pub website_matching_enabled: Option<bool>,
    pub linked_mfa_ids: Vec<String>,
    // 旧关联范围须用户确认后才能成为 MFA 自身的浏览器填充规则。
    pub pending_mfa_uris: Vec<UriRule>,
    pub otp_extra_parameters: std::collections::BTreeMap<String, String>,
    pub history_limit: Option<usize>,
    pub reminder_days: Option<u32>,
    pub mfa_state: String,
    // 空值继承本机默认策略，随凭据加密保存。
    pub ssh_sign_policy: String,
    #[serde(skip_serializing_if = "Vec::is_empty")]
    pub ssh_git_rules: Vec<String>,
    #[serde(skip_serializing_if = "Option::is_none")]
    pub ssh_git_identity: Option<crate::ssh_git::GitCommitIdentity>,
    #[serde(skip_serializing_if = "std::ops::Not::not")]
    pub ssh_public_comment_default: bool,
}
impl std::fmt::Debug for CustomField {
    fn fmt(&self, f: &mut std::fmt::Formatter<'_>) -> std::fmt::Result {
        f.write_str("CustomField([REDACTED])")
    }
}

#[derive(Clone, Serialize, Deserialize)]
pub struct CustomField {
    pub name: String,
    pub value: String,
    #[serde(default)]
    pub secret: bool,
}
#[derive(Debug, Clone, Serialize, Deserialize)]
pub struct UriRule {
    #[serde(default = "id")]
    pub id: String,
    pub uri: String,
    pub match_mode: String,
}

fn id() -> String {
    Uuid::new_v4().to_string()
}
fn parse<T: serde::de::DeserializeOwned>(s: &str) -> Result<T> {
    serde_json::from_str(s).map_err(|_| CoreError::format("数据格式无效"))
}
fn encode(value: &impl Serialize) -> Result<String> {
    serde_json::to_string(value).map_err(|_| CoreError::format("数据无法序列化"))
}

const SSH_GIT_FIELD: &str = "credpivot.ssh.git.v1";

#[derive(Serialize, Deserialize)]
#[serde(deny_unknown_fields)]
struct StoredSshGit {
    identity: Option<crate::ssh_git::GitCommitIdentity>,
    comment_default: bool,
}

fn ssh_git_field(field: &CustomField) -> Option<StoredSshGit> {
    (field.name == SSH_GIT_FIELD && field.secret)
        .then(|| serde_json::from_str(&field.value).ok())
        .flatten()
}

// 两个字段只用于新版界面。磁盘格式沿用旧版可识别的自定义字段。
pub(crate) fn decode_ssh_details(text: &str) -> Result<ItemDetails> {
    let mut details: ItemDetails = parse(text)?;
    if let Some(index) = details.custom_fields.iter().position(|field| ssh_git_field(field).is_some()) {
        if let Some(stored) = ssh_git_field(&details.custom_fields.remove(index)) {
            details.ssh_git_identity = details.ssh_git_identity.or(stored.identity);
            details.ssh_public_comment_default |= stored.comment_default;
        }
    }
    Ok(details)
}

pub(crate) fn encode_ssh_details(mut details: ItemDetails) -> Result<String> {
    let stored = StoredSshGit {
        identity: details.ssh_git_identity.take(),
        comment_default: std::mem::take(&mut details.ssh_public_comment_default),
    };
    if stored.identity.is_some() || stored.comment_default {
        details.custom_fields.push(CustomField {
            name: SSH_GIT_FIELD.into(),
            value: encode(&stored)?,
            secret: true,
        });
    }
    encode(&details)
}
pub(crate) fn rows(conn: &Connection, sql: &str, args: impl rusqlite::Params) -> Result<Vec<Value>> {
    let mut stmt = conn.prepare(sql)?;
    let names: Vec<String> = stmt.column_names().iter().map(|s| s.to_string()).collect();
    let mut cursor = stmt.query(args)?;
    let mut result = Vec::new();
    while let Some(row) = cursor.next()? {
        result.push(row_value(row, &names)?);
    }
    Ok(result)
}
pub(crate) fn row_value(row: &rusqlite::Row<'_>, names: &[String]) -> Result<Value> {
    let mut item = serde_json::Map::new();
    for (n, name) in names.iter().enumerate() {
        use rusqlite::types::ValueRef;
        let value = match row.get_ref(n)? {
            ValueRef::Null => Value::Null,
            ValueRef::Integer(n) => json!(n),
            ValueRef::Real(n) => json!(n),
            ValueRef::Text(s) => json!(String::from_utf8_lossy(s)),
            ValueRef::Blob(b) => {
                use base64::Engine;
                json!({"base64": base64::engine::general_purpose::STANDARD.encode(b)})
            }
        };
        item.insert(name.clone(), value);
    }
    Ok(Value::Object(item))
}
fn active_item(conn: &Connection, item_id: &str) -> Result<String> {
    conn.query_row(
        "SELECT current_revision FROM items WHERE id=?1 AND trashed=0",
        [item_id],
        |r| r.get(0),
    )
    .map_err(|_| CoreError::format("记录不存在或已删除"))
}
fn check_revision(actual: &str, expected: &str) -> Result<()> {
    if actual != expected {
        Err(CoreError::Conflict)
    } else {
        Ok(())
    }
}
pub(crate) fn details_for(conn: &Connection, item: &str) -> Result<ItemDetails> {
    let (kind, text): (String, String) = conn.query_row(
        "SELECT kind,details_json FROM items WHERE id=?1", [item], |row| Ok((row.get(0)?, row.get(1)?)),
    )?;
    if kind == "ssh_key" { decode_ssh_details(&text) } else { parse(&text) }
}

pub(crate) fn history_limit(conn: &Connection, credential: &str) -> Result<usize> {
    let item: String = conn.query_row(
        "SELECT item_id FROM login_credentials WHERE id=?1",
        [credential],
        |r| r.get(0),
    )?;
    Ok(details_for(conn, &item)?
        .history_limit
        .unwrap_or(crate::effective_app_settings().password_history_limit))
}
pub(crate) fn trim_history(conn: &Connection, credential: &str) -> Result<()> {
    conn.execute("DELETE FROM password_history WHERE credential_id=?1 AND id NOT IN
        (SELECT id FROM password_history WHERE credential_id=?1 ORDER BY retired_at_ms DESC, id DESC LIMIT ?2)",
        params![credential, history_limit(conn, credential)? as i64])?;
    Ok(())
}
pub(crate) fn create_candidate(
    conn: &Connection,
    credential: &str,
    expected: &str,
    password: &str,
) -> Result<String> {
    if password.is_empty() || password.len() > 16384 {
        return Err(CoreError::limit("密码长度无效"));
    }
    let row = crate::get_login_secret(conn, credential)?;
    check_revision(&row.current_revision, expected)?;
    if row.password == password {
        return Err(CoreError::format("候选密码与当前密码相同"));
    }
    let count: i64 = conn.query_row(
        "SELECT COUNT(*) FROM password_candidates WHERE credential_id=?1",
        [credential],
        |r| r.get(0),
    )?;
    if count >= 10 {
        return Err(CoreError::limit("最多保留 10 个候选密码，请先处理已有候选"));
    }
    let active: String = conn.query_row(
        "SELECT active_password_revision FROM login_credentials WHERE id=?1",
        [credential],
        |r| r.get(0),
    )?;
    let candidate = id();
    conn.execute(
        "INSERT INTO password_candidates VALUES (?1,?2,?3,?4,?5)",
        params![candidate, credential, active, password, now_ms()],
    )?;
    Ok(candidate)
}
fn activate(conn: &Connection, credential: &str, expected: &str, candidate: &str) -> Result<()> {
    let row = crate::get_login_secret(conn, credential)?;
    check_revision(&row.current_revision, expected)?;
    let (secret, base): (String, String) = conn.query_row(
        "SELECT secret, base_active_revision FROM password_candidates WHERE id=?1 AND credential_id=?2",
        params![candidate, credential], |r| Ok((r.get(0)?, r.get(1)?)))?;
    let (active, since): (String, i64) = conn.query_row(
        "SELECT active_password_revision, password_active_since_ms FROM login_credentials WHERE id=?1", [credential], |r| Ok((r.get(0)?,r.get(1)?)))?;
    // 防止候选基于旧密码创建后覆盖另一端已启用的新密码。
    check_revision(&active, &base)?;
    let rev = new_revision();
    let ts = now_ms();
    conn.execute(
        "INSERT INTO password_history VALUES (?1,?2,?3,?4,?5)",
        params![id(), credential, row.password, since, ts],
    )?;
    conn.execute(
        "UPDATE login_credentials SET secret=?1, current_revision=?2, active_password_revision=?2,
        password_active_since_ms=?3, updated_at_ms=?3 WHERE id=?4",
        params![secret, rev, ts, credential],
    )?;
    conn.execute(
        "UPDATE items SET current_revision=?1, updated_at_ms=?2 WHERE id=?3",
        params![rev, ts, row.item_id],
    )?;
    conn.execute("DELETE FROM password_candidates WHERE id=?1", [candidate])?;
    trim_history(conn, credential)
}

/// 更新恢复码组时按码值保留稳定 ID 和使用状态，不能把旧码重新变成未使用。
pub(crate) fn sync_recovery_entries(
    conn: &Connection,
    recovery: &str,
    codes: &[String],
) -> Result<()> {
    let old = rows(
        conn,
        "SELECT id, code FROM recovery_code_entries WHERE recovery_id=?1",
        [recovery],
    )?;
    let mut retained = Vec::new();
    for (position, code) in codes.iter().enumerate() {
        if codes[..position].contains(code) {
            continue;
        }
        let entry = old
            .iter()
            .find(|v| v["code"].as_str() == Some(code.as_str()))
            .and_then(|v| v["id"].as_str())
            .map(String::from)
            .unwrap_or_else(id);
        conn.execute(
            "INSERT INTO recovery_code_entries(id,recovery_id,code,position) VALUES (?1,?2,?3,?4)
            ON CONFLICT(id) DO UPDATE SET position=excluded.position",
            params![entry, recovery, code, position as i64],
        )?;
        retained.push(entry);
    }
    for entry in old {
        let entry_id = entry["id"].as_str().unwrap_or_default();
        if !retained.iter().any(|s| s == entry_id) {
            conn.execute("DELETE FROM recovery_code_entries WHERE id=?1", [entry_id])?;
        }
    }
    Ok(())
}

fn restore_item_row(conn: &Connection, item: &str, expected: &str) -> Result<()> {
    let revision: String = conn.query_row(
        "SELECT current_revision FROM items WHERE id=?1 AND trashed=1",
        [item],
        |row| row.get(0),
    )?;
    check_revision(&revision, expected)?;
    let revision = new_revision();
    let ts = now_ms();
    conn.execute("UPDATE items SET trashed=0,trashed_at_ms=NULL,current_revision=?1,updated_at_ms=?2 WHERE id=?3", params![revision, ts, item])?;
    for table in ["login_credentials", "totp_credentials", "ssh_keys", "recovery_code_items", "server_login_profiles"] {
        conn.execute(
            &format!("UPDATE {table} SET current_revision=?1,updated_at_ms=?2 WHERE item_id=?3"),
            params![revision, ts, item],
        )?;
    }
    Ok(())
}

fn trash_change(conn: &Connection, item: &str, expected: &str, purge: bool) -> Result<()> {
    let revision: String = conn.query_row(
        "SELECT current_revision FROM items WHERE id=?1 AND trashed=1",
        [item],
        |r| r.get(0),
    )?;
    check_revision(&revision, expected)?;
    if !purge {
        restore_item_row(conn, item, expected)?;
        crate::associations::restore_links(conn, item)?;
        let kind: String = conn.query_row("SELECT kind FROM items WHERE id=?1", [item], |row| row.get(0))?;
        if kind == "totp" {
            crate::repo_m2::restore_mfa_recovery(conn, item)?;
        }
        return Ok(());
    }
    crate::website_rules::detach_mfa_references(conn,item)?;
    crate::associations::delete_links_for_item(conn, item)?;
    crate::schema::ensure_runtime_extras(conn)?;
    conn.execute("DELETE FROM trashed_credential_links WHERE owner_item_id=?1 OR account_item_id=?1 OR target_item_id=?1", [item])?;
    let revision = new_revision();
    let timestamp = now_ms();
    conn.execute("UPDATE items SET current_revision=?1,updated_at_ms=?2 WHERE id IN (SELECT item_id FROM login_credentials WHERE linked_totp_id IN (SELECT id FROM totp_credentials WHERE item_id=?3))", params![revision,timestamp,item])?;
    conn.execute("UPDATE login_credentials SET linked_totp_id=NULL,current_revision=?1,updated_at_ms=?2 WHERE linked_totp_id IN (SELECT id FROM totp_credentials WHERE item_id=?3)", params![revision,timestamp,item])?;
    for row in rows(
        conn,
        "SELECT id,details_json FROM items WHERE id<>?1",
        [item],
    )? {
        let mut details: ItemDetails = parse(row["details_json"].as_str().unwrap_or("{}"))?;
        if details.related_item_ids.iter().any(|id| id == item) {
            details.related_item_ids.retain(|id| id != item);
            let revision = new_revision();
            conn.execute("UPDATE login_credentials SET current_revision=?1,updated_at_ms=?2 WHERE item_id=?3",params![revision,now_ms(),row["id"].as_str().unwrap_or_default()])?;
            conn.execute(
                "UPDATE items SET details_json=?1,current_revision=?2,updated_at_ms=?3 WHERE id=?4",
                params![
                    encode(&details)?,
                    revision,
                    now_ms(),
                    row["id"].as_str().unwrap_or_default()
                ],
            )?;
        }
    }
    for (column, table) in [
        ("linked_login_id", "login_credentials"),
        ("linked_totp_id", "totp_credentials"),
        ("linked_ssh_key_id", "ssh_keys"),
    ] {
        let revision = new_revision();
        let timestamp = now_ms();
        conn.execute(&format!("UPDATE items SET current_revision=?1,updated_at_ms=?2 WHERE id IN (SELECT item_id FROM server_login_profiles WHERE {column} IN (SELECT id FROM {table} WHERE item_id=?3))"), params![revision,timestamp,item])?;
        conn.execute(&format!("UPDATE server_login_profiles SET {column}=NULL, current_revision=?1, updated_at_ms=?2 WHERE {column} IN (SELECT id FROM {table} WHERE item_id=?3)"), params![revision,timestamp,item])?;
    }
    conn.execute("DELETE FROM password_history WHERE credential_id IN (SELECT id FROM login_credentials WHERE item_id=?1)",[item])?;
    conn.execute("DELETE FROM password_candidates WHERE credential_id IN (SELECT id FROM login_credentials WHERE item_id=?1)",[item])?;
    conn.execute("DELETE FROM recovery_code_entries WHERE recovery_id IN (SELECT id FROM recovery_code_items WHERE item_id=?1)",[item])?;
    for table in [
        "server_login_profiles",
        "login_credentials",
        "totp_credentials",
        "ssh_keys",
        "recovery_code_items",
        "passkey_credentials",
    ] {
        conn.execute(&format!("DELETE FROM {table} WHERE item_id=?1"), [item])?;
    }
    conn.execute("DELETE FROM local_usage WHERE item_id=?1", [item])?;
    conn.execute("DELETE FROM import_mappings WHERE local_item_id=?1", [item])?;
    conn.execute("UPDATE recovery_code_items SET mfa_item_id=NULL WHERE mfa_item_id=?1", [item])?;
    conn.execute("DELETE FROM items WHERE id=?1", [item])?;
    Ok(())
}
fn security_report(conn: &Connection) -> Result<Value> {
    let all = rows(conn,"SELECT c.id,c.item_id,i.title,c.secret,c.linked_totp_id,c.password_active_since_ms,i.created_at_ms,i.details_json,(SELECT last_used_at_ms FROM local_usage u WHERE u.item_id=i.id) AS last_used_at_ms FROM login_credentials c JOIN items i ON i.id=c.item_id WHERE i.trashed=0",[])?;
    let mut frequencies = HashMap::<&str, usize>::new();
    for v in &all {
        *frequencies
            .entry(v["secret"].as_str().unwrap_or_default())
            .or_default() += 1;
    }
    let mut findings = Vec::new();
    for v in &all {
        let secret = v["secret"].as_str().unwrap_or_default();
        let since = v["password_active_since_ms"].as_i64().unwrap_or(0);
        let details: ItemDetails = parse(v["details_json"].as_str().unwrap_or("{}"))?;
        let days = details
            .reminder_days
            .unwrap_or(crate::effective_app_settings().password_reminder_days);
        let mut reasons = Vec::new();
        let common = [
            "password",
            "password123",
            "123456",
            "123456789",
            "qwerty",
            "admin",
            "12345678",
        ];
        if secret.chars().count() < 12 || common.contains(&secret.to_ascii_lowercase().as_str()) {
            reasons.push("weak");
        }
        if frequencies.get(secret).copied().unwrap_or(0) > 1 {
            reasons.push("reused");
        }
        if since <= 0 {
            reasons.push("activation_unknown");
        } else if days > 0 && now_ms() - since >= i64::from(days) * 86_400_000 {
            reasons.push("reminder_due");
        }
        if !crate::associations::mfa_enabled(conn, v["item_id"].as_str().unwrap_or_default())? {
            reasons.push("mfa_disabled");
        }
        let last_use = v["last_used_at_ms"]
            .as_i64()
            .unwrap_or_else(|| v["created_at_ms"].as_i64().unwrap_or(0));
        if last_use > 0 && now_ms() - last_use > 180 * 86_400_000 {
            reasons.push("unused");
        }
        if !reasons.is_empty() {
            findings.push(json!({"id":v["id"],"item_id":v["item_id"],"title":v["title"],"last_used_at_ms":v["last_used_at_ms"],"reasons":reasons}));
        }
    }
    Ok(
        json!({"items":findings,"total":all.len(),"weak_rule":"少于 12 字符或命中常见密码；为本地启发式检查，未联网查询泄露库"}),
    )
}

fn items_batch(conn: &Connection, operation: &str, partition: &str,
    expected: &std::collections::BTreeMap<String, String>, group: Option<&str>) -> Result<Value> {
    if !matches!(operation, "trash" | "group" | "restore") || expected.is_empty() || expected.len() > 10000 {
        return Err(CoreError::format("批量操作或所选记录无效"));
    }
    let tx = conn.unchecked_transaction()?;
    // 先检查整批修订，再写入；任一记录改变或仍被引用时整批回滚。
    let mut items = Vec::new();
    for (id, revision) in expected {
        let (current, item_partition, kind): (String, String, String) = tx.query_row(
            "SELECT current_revision,partition_id,kind FROM items WHERE id=?1 AND trashed=?2", params![id, operation == "restore"],
            |r| Ok((r.get(0)?, r.get(1)?, r.get(2)?)))
            .optional()?.ok_or(CoreError::Conflict)?;
        if current != *revision || item_partition != partition { return Err(CoreError::Conflict); }
        items.push((id, kind));
    }
    // 恢复码先于 MFA，避免被 MFA 级联删除后再次删除；SSH 密钥仍放在引用方之后。
    items.sort_by_key(|(_, kind)| match kind.as_str() { "totp" => 1, "ssh_key" => 2, _ => 0 });
    if operation == "restore" {
        for (id, _) in &items {
            restore_item_row(&tx, id, &expected[*id])?;
        }
        for (id, kind) in &items {
            if kind == "totp" {
                crate::repo_m2::restore_mfa_recovery(&tx, id)?;
            }
        }
        for (id, _) in &items {
            crate::associations::restore_links(&tx, id)?;
        }
    } else {
        for (id, _) in items {
            if operation == "trash" { crate::repo_m2::trash_item_in_tx(&tx, id)?; }
            else { crate::credential_groups::set_item_group_in_tx(&tx, id, group)?; }
        }
    }
    crate::mark_restore_dirty(&tx)?;
    tx.commit()?;
    Ok(json!({"count":expected.len()}))
}

pub fn manage_credentials(conn: &Connection, action: VaultAction) -> Result<Value> {
    use VaultAction::*;
    // 这些操作内部已有事务，避免嵌套 BEGIN。
    match action {
        PartitionList => crate::partitions::list(conn),
        PartitionCreate {name} => crate::partitions::create(conn,&name),
        PartitionRename {id,expected_revision,name} => crate::partitions::rename(conn,&id,&expected_revision,&name),
        PartitionDelete {id,expected_revision} => crate::partitions::delete(conn,&id,&expected_revision),
        PartitionReorder {ids,expected} => crate::partitions::reorder(conn,&ids,&expected),
        ItemsBatch {operation,partition_id,expected,group_id} => items_batch(conn,&operation,&partition_id,&expected,group_id.as_deref()),
        DuplicateLogins {partition_id} => crate::login_duplicates::list(conn,&partition_id),
        LoginMergePreview {keeper,sources} => crate::login_duplicates::preview(conn,&keeper,&sources),
        LoginMergeApply {keeper,sources,fingerprint} => crate::login_duplicates::apply(conn,&keeper,&sources,&fingerprint),
        ListSort {partition_id,scope,order} => {
            crate::partitions::require(conn,&partition_id)?;
            if !matches!(scope.as_str(),"login"|"totp"|"ssh"|"server"|"passkey"|"shared"|"trash") {
                return Err(CoreError::format("列表类型无效"));
            }
            let key=format!("ui-sort:{partition_id}:{scope}");
            if let Some(order)=order {
                if !matches!(order.as_str(),"updated"|"used"|"name") { return Err(CoreError::format("排序方式无效")); }
                conn.execute("INSERT OR REPLACE INTO sync_state(key,value) VALUES (?1,?2)",params![key,order])?;
                Ok(json!({"order":order}))
            } else {
                let order:Option<String>=conn.query_row("SELECT value FROM sync_state WHERE key=?1",[key],|r|r.get(0)).optional()?;
                Ok(json!({"order":order.unwrap_or_else(||"updated".into())}))
            }
        }
        PartitionMovePreview {item_ids,target_partition_id,target_group_name,target_group_id} => crate::partitions::preview_with_group(conn,&item_ids,&target_partition_id,target_group_name.as_deref(),target_group_id.as_deref()),
        PartitionMoveApply {item_ids,target_partition_id,fingerprint,target_group_name,target_group_id} => crate::partitions::migrate_with_group(conn,&item_ids,&target_partition_id,&fingerprint,target_group_name.as_deref(),target_group_id.as_deref()),
        GroupRename {id,name,expected_updated_at_ms,scope} => {
            crate::credential_groups::update_credential_group_checked(conn,&id,&name,scope.as_deref(),Some(expected_updated_at_ms))?;
            Ok(json!({"renamed":true}))
        }
        SshGitRulesTest {rules,target} => {
            let normalized=crate::ssh_git::normalize_rules(&rules)?;
            let target=target.as_deref().filter(|s|!s.trim().is_empty()).map(crate::ssh_git::normalize_rule).transpose()?;
            Ok(json!({"rules":normalized,"target":target,"matches":target.as_ref().map(|target|normalized.iter().any(|r|crate::ssh_git::match_score(r,target)>0))}))
        }
        SshGitTrustCandidates => {
            let mut candidates=std::collections::BTreeMap::<String,Vec<String>>::new();
            for key in crate::list_ssh_keys(conn)? {
                for rule in details_for(conn,&key.item_id)?.ssh_git_rules {
                    let rule=crate::ssh_git::normalize_rule(&rule)?;
                    let labels=candidates.entry(rule).or_default();
                    if !labels.contains(&key.label) { labels.push(key.label.clone()); }
                }
            }
            Ok(json!({"items":candidates.into_iter().map(|(rule,labels)|json!({"rule":rule,"labels":labels})).collect::<Vec<_>>()}))
        }
        SshGitTrustNormalize {repositories} => {
            let repositories=crate::ssh_git::normalize_trusted_repositories(&repositories)?;
            let rules=repositories.iter().filter(|value|!value.contains('@'))
                .map(|value|crate::ssh_git::normalize_rule(value)).collect::<Result<Vec<_>>>()?;
            Ok(json!({"repositories":repositories,"rules":rules}))
        }
        SshGitBindings => {
            let entries=rows(conn,"SELECT key,value FROM sync_state WHERE key LIKE 'git-ssh:%' ORDER BY key",[])?;
            let mut result=Vec::new();
            for entry in entries {
                let mut value:Value=serde_json::from_str(entry["value"].as_str().unwrap_or("{}")).map_err(|_|CoreError::format("ssh.git.invalidBinding"))?;
                let id=value["key_id"].as_str().unwrap_or("");
                let label:Option<String>=conn.query_row("SELECT label FROM ssh_keys s JOIN items i ON i.id=s.item_id WHERE s.id=?1 AND i.trashed=0",[id],|r|r.get(0)).optional()?;
                value["label"]=json!(label); value["scope"]=entry["key"].clone(); result.push(value);
            }
            Ok(json!({"items":result}))
        }
        SshGitIdentityPreview { .. } | SshGitIdentityBind { .. } => Err(CoreError::format("ssh.git.identity.failed")),
        SshGitForget {scope} => {
            if !scope.starts_with("git-ssh:") || scope.len()>160 { return Err(CoreError::format("ssh.git.invalidBinding")); }
            conn.execute("DELETE FROM sync_state WHERE key=?1",[scope])?;
            Ok(json!({"forgotten":true}))
        }
        SshGitRechoose {scope} => {
            if !scope.starts_with("git-ssh:") || scope.len()>160 { return Err(CoreError::format("ssh.git.invalidBinding")); }
            let raw:String=conn.query_row("SELECT value FROM sync_state WHERE key=?1",[&scope],|r|r.get(0))?;
            let mut value:Value=serde_json::from_str(&raw).map_err(|_|CoreError::format("ssh.git.invalidBinding"))?;
            value["reselect"]=json!(true);
            conn.execute("UPDATE sync_state SET value=?1 WHERE key=?2",params![value.to_string(),scope])?;
            Ok(json!({"reselect":true}))
        }
        SshImport {
            label,
            pem,
            passphrase,
        } => {
            let result = crate::ssh_transfer::import_key(conn, &label, &pem, &passphrase)?;
            crate::mark_restore_dirty(conn)?;
            return Ok(result);
        }
        SshExport { id, passphrase } => {
            return crate::ssh_transfer::export_key(conn, &id, &passphrase)
        }
        BitwardenPreview {
            path,
            password,
            namespace,
            partition_id,
        } => {
            let json = read_import_file(&path, "JSON")?;
            return crate::bitwarden_import::preview_in_partition(conn, &json, &password, &namespace, &partition_id);
        }
        BitwardenImport {
            path,
            password,
            namespace,
            partition_id,
            choices,
            preview_token,
        } => {
            let json = read_import_file(&path, "JSON")?;
            return crate::bitwarden_import::import_with_choices_in_partition(
                conn,
                &json,
                &password,
                &namespace,
                &choices,
                &preview_token,
                &partition_id,
            );
        }
        GooglePreview { path, partition_id, group_id, new_group_name } => {
            let csv = read_import_file(&path, "CSV")?;
            return crate::google_import::preview(conn, &csv, &partition_id, group_id.as_deref(), &new_group_name);
        }
        GoogleImport { path, partition_id, group_id, new_group_name, selected_rows, preview_token } => {
            let csv = read_import_file(&path, "CSV")?;
            return crate::google_import::apply(conn, &csv, &partition_id, group_id.as_deref(), &new_group_name,
                &selected_rows, &preview_token);
        }
        other => return manage_local(conn, other),
    }
}

fn read_import_file(path: &str, format: &str) -> Result<zeroize::Zeroizing<String>> {
    use std::io::Read;
    // App-only 操作在验证后直接读取文件，避免把整份导出在 4MB IPC 请求中再次编码。
    let file = std::fs::File::open(path).map_err(|_| CoreError::io("无法读取导入文件"))?;
    if !file
        .metadata()
        .map_err(|_| CoreError::io("无法读取导入文件"))?
        .is_file()
    {
        return Err(CoreError::format(format!("请选择普通 {format} 文件")));
    }
    let mut input = zeroize::Zeroizing::new(String::new());
    file.take(32 * 1024 * 1024 + 1)
        .read_to_string(&mut input)
        .map_err(|_| CoreError::format(format!("导入文件须为 UTF-8 {format}")))?;
    if input.len() > 32 * 1024 * 1024 {
        return Err(CoreError::limit("导入文件不能超过 32MB"));
    }
    Ok(input)
}
fn manage_local(conn: &Connection, action: VaultAction) -> Result<Value> {
    use VaultAction::*;
    let tx = conn.unchecked_transaction()?;
    let mut changed = true;
    let value = match action {
        LoginWebsiteRules { credential_id } => {
            changed = false;
            let settings = crate::website_rules::credential_website_settings(&tx, &credential_id)?;
            json!({"rules":settings.rules,"website_matching_enabled":settings.enabled,"linked_mfa_ids":crate::associations::mfa_credential_ids(&tx,&crate::repo_m2::get_login_row(&tx,&credential_id)?.item_id)?,"linked_ssh_key_ids":crate::associations::ssh_key_ids(&tx,&crate::repo_m2::get_login_row(&tx,&credential_id)?.item_id)?})
        }
        WebsiteRulesTest { rules, target, website_matching_enabled } => {
            changed = false;
            let enabled = website_matching_enabled.unwrap_or(true);
            if let Some(target) = target {
                crate::website_rules::test_website_settings(&rules,&target,enabled)?
            } else {
                crate::website_rules::validate_website_settings(&rules,enabled)?;
                json!({"valid":true})
            }
        }
        GeneratePassword {
            length,
            symbols,
            exclude_ambiguous,
        } => {
            changed = false;
            if !(12..=128).contains(&length) {
                return Err(CoreError::limit("密码长度应为 12–128"));
            }
            let mut groups = vec![
                b"abcdefghijkmnpqrstuvwxyz".to_vec(),
                b"ABCDEFGHJKLMNPQRSTUVWXYZ".to_vec(),
                b"23456789".to_vec(),
            ];
            if !exclude_ambiguous {
                groups[0].extend(b"lo");
                groups[1].extend(b"IO");
                groups[2].extend(b"01");
            }
            if symbols {
                groups.push(b"!@#$%^&*_-+=?".to_vec());
            }
            let pool: Vec<u8> = groups.iter().flatten().copied().collect();
            let mut rng = OsRng;
            let mut password: Vec<u8> = groups
                .iter()
                .map(|g| g[rng.gen_range(0..g.len())])
                .collect();
            while password.len() < length {
                password.push(pool[rng.gen_range(0..pool.len())]);
            }
            password.shuffle(&mut rng);
            json!({"password":String::from_utf8(password).map_err(|_| CoreError::format("密码生成失败"))?})
        }
        PasswordVersions { credential_id } => {
            changed = false;
            let (current_revision, active_password_revision): (String, String) = tx.query_row(
                "SELECT c.current_revision, c.active_password_revision FROM login_credentials c
                 JOIN items i ON i.id=c.item_id WHERE c.id=?1 AND i.trashed=0",
                [&credential_id],
                |r| Ok((r.get(0)?, r.get(1)?)),
            ).optional()?.ok_or_else(|| CoreError::format("credential not found"))?;
            json!({"current_revision":current_revision,"active_password_revision":active_password_revision,
                "candidates":rows(&tx,"SELECT id,created_at_ms,base_active_revision FROM password_candidates WHERE credential_id=?1 ORDER BY created_at_ms DESC",[&credential_id])?,
                "history":rows(&tx,"SELECT id,activated_at_ms,retired_at_ms FROM password_history WHERE credential_id=?1 ORDER BY retired_at_ms DESC,id DESC",[&credential_id])?})
        }
        PasswordVersionGet { credential_id, version_id, candidate } => {
            changed = false;
            let table = if candidate { "password_candidates" } else { "password_history" };
            let secret: String = tx.query_row(
                &format!("SELECT v.secret FROM {table} v JOIN login_credentials c ON c.id=v.credential_id
                          JOIN items i ON i.id=c.item_id WHERE v.id=?1 AND c.id=?2 AND i.trashed=0"),
                params![version_id, credential_id],
                |r| r.get(0),
            ).optional()?.ok_or(CoreError::Conflict)?;
            json!({"secret":secret})
        }
        CandidateCreate {
            credential_id,
            expected_revision,
            password,
        } => json!({"id":create_candidate(&tx,&credential_id,&expected_revision,&password)?}),
        CandidateActivate {
            credential_id,
            expected_revision,
            candidate_id,
        } => {
            activate(&tx, &credential_id, &expected_revision, &candidate_id)?;
            json!({"activated":true})
        }
        CandidateDiscard {
            credential_id,
            candidate_id,
        } => {
            crate::get_login_secret(&tx, &credential_id)?;
            if tx.execute(
                "DELETE FROM password_candidates WHERE id=?1 AND credential_id=?2",
                params![candidate_id, credential_id],
            )? != 1
            {
                return Err(CoreError::Conflict);
            }
            json!({"discarded":true})
        }
        HistoryRestore {
            credential_id,
            expected_revision,
            history_id,
        } => {
            let secret: String = tx.query_row(
                "SELECT secret FROM password_history WHERE id=?1 AND credential_id=?2",
                params![history_id, credential_id],
                |r| r.get(0),
            )?;
            json!({"id":create_candidate(&tx,&credential_id,&expected_revision,&secret)?})
        }
        TrashList => {
            changed = false;
            json!({"items":rows(&tx,"SELECT i.id,i.kind,i.title,i.current_revision,i.trashed_at_ms,
                COALESCE((SELECT account FROM totp_credentials WHERE item_id=i.id LIMIT 1),
                    (SELECT username FROM login_credentials WHERE item_id=i.id LIMIT 1),'') AS account
                FROM items i WHERE i.trashed=1 ORDER BY i.trashed_at_ms DESC",[]) ?})
        }
        TrashRestore {
            item_id,
            expected_revision,
        } => {
            trash_change(&tx, &item_id, &expected_revision, false)?;
            json!({"restored":true})
        }
        TrashPurge {
            item_id,
            expected_revision,
        } => {
            trash_change(&tx, &item_id, &expected_revision, true)?;
            json!({"purged":true})
        }
        TotpParse { input } => {
            changed = false;
            serde_json::to_value(crate::totp::parse_totp_input(&input)?)
                .map_err(|_| CoreError::format("TOTP 参数无法编码"))?
        }
        ItemDetails { item_id } => {
            changed = false;
            let rev = active_item(&tx, &item_id)?;
            let mut details = details_for(&tx, &item_id)?;
            if details.website_matching_enabled.is_none() && details.uris.is_empty() {
                let origin: Option<String> = tx.query_row("SELECT origin FROM login_credentials WHERE item_id=?1", [&item_id], |row| row.get(0)).optional()?;
                if let Some(uri) = origin.filter(|uri| !uri.trim().is_empty()) {
                    details.uris.push(UriRule { id: id(), uri, match_mode: "exact_origin".into() });
                }
            }
            let since: Option<i64> = tx.query_row("SELECT password_active_since_ms FROM login_credentials WHERE item_id=?1", [&item_id], |r|r.get(0)).optional()?;
            let (group, kind, partition, title): (Option<String>, String, String, String) = tx.query_row(
                "SELECT group_id,kind,partition_id,title FROM items WHERE id=?1",
                [&item_id],
                |r| Ok((r.get(0)?, r.get(1)?, r.get(2)?, r.get(3)?)),
            )?;
            let mut result = json!({"item_id":item_id,"details":details,"current_revision":rev,"password_active_since_ms":since,"group_id":group,"kind":kind,"partition_id":partition,"title":title});
            if kind == "ssh_key" {
                let public: String = tx.query_row(
                    "SELECT public_openssh FROM ssh_keys WHERE item_id=?1",
                    [&item_id],
                    |r| r.get(0),
                )?;
                result["ssh_public_comment"] = json!(public.splitn(3, ' ').nth(2).unwrap_or(""));
            }
            result
        }
        ItemDetailsSave {
            item_id,
            expected_revision,
            mut details,
            title,
            ssh_public_comment,
            password_active_since_ms,
            group_id,
        } => {
            check_revision(&active_item(&tx, &item_id)?, &expected_revision)?;
            crate::website_rules::validate_linked_mfas(&tx, &details.linked_mfa_ids)?;
            // 填充范围与 MFA 关联只能在对应编辑器修改。资料里不再保存任意记录关联。
            let stored = details_for(&tx, &item_id)?;
            details.uris = stored.uris;
            details.website_matching_enabled = stored.website_matching_enabled;
            crate::website_rules::validate_website_settings(&details.uris, details.website_matching_enabled.unwrap_or(true))?;
            details.linked_mfa_ids = stored.linked_mfa_ids;
            details.related_item_ids.clear();
            let kind: String = tx.query_row("SELECT kind FROM items WHERE id=?1", [&item_id], |r| r.get(0))?;
            if kind == "login" {
                details.mfa_state = if crate::associations::mfa_enabled(&tx, &item_id)? { "enabled" } else { "disabled" }.into();
                details.linked_mfa_ids.clear();
            }
            details.pending_mfa_uris = stored.pending_mfa_uris;
            details.ssh_git_rules = crate::ssh_git::normalize_rules(&details.ssh_git_rules)?;
            details.ssh_git_identity = if kind == "ssh_key" {
                match details.ssh_git_identity.take() {
                    Some(identity) => Some(identity.normalized()?),
                    None => stored.ssh_git_identity.clone(),
                }
            } else {
                None
            };
            details.ssh_public_comment_default = kind == "ssh_key"
                && stored.ssh_public_comment_default && ssh_public_comment.is_none();
            if details.custom_fields.len() >= 100
                && (details.ssh_git_identity.is_some() || details.ssh_public_comment_default)
            {
                return Err(CoreError::format("ssh.git.identity.fieldsFull"));
            }
            if !matches!(details.ssh_sign_policy.as_str(), "" | "session" | "confirm" | "biometric")
                || details.notes.len() > 1_000_000
                || details.otp_extra_parameters.len() > 32
                || details.otp_extra_parameters.iter().any(|(k,v)| k.len()>100 || v.len()>4096 || matches!(k.to_ascii_lowercase().as_str(),"secret"|"issuer"|"algorithm"|"digits"|"period"|"counter"|"encoder"|"encoding") || (k.eq_ignore_ascii_case("t0") && v!="0"))
                || details.tags.len() > 100
                || details.custom_fields.len() > 100
                || details.uris.len() > 100
                || details.tags.iter().any(|s| s.len() > 200)
                || details.category.len() > 200
                || details
                    .custom_fields
                    .iter()
                    .any(|f| f.name.len() > 200 || f.value.len() > 65536)
                || details
                    .uris
                    .iter()
                    .any(|u| u.uri.len() > 4096 || u.match_mode.len() > 100)
                || details.history_limit.is_some_and(|n| n > 50)
                || details.reminder_days.is_some_and(|n| n > 3650)
            {
                return Err(CoreError::limit("详情超出限制"));
            }
            details
                .tags
                .iter_mut()
                .for_each(|s| *s = s.trim().to_string());
            details.tags.retain(|s| !s.is_empty());
            details.tags.sort();
            details.tags.dedup();
            if let Some(title) = title {
                if kind == "ssh_key" {
                    let label = title.trim();
                    if label.is_empty() || label.len() > 200 || label.chars().any(char::is_control) {
                        return Err(CoreError::format("ssh.errors.name"));
                    }
                    if tx.execute("UPDATE ssh_keys SET label=?1 WHERE item_id=?2", params![label, item_id])? != 1 {
                        return Err(CoreError::format("SSH 密钥不存在"));
                    }
                } else if kind != "secure_note" || title.trim().is_empty() || title.len() > 500 {
                    return Err(CoreError::format("笔记标题无效"));
                }
                tx.execute(
                    "UPDATE items SET title=?1 WHERE id=?2",
                    params![title.trim(), item_id],
                )?;
            }
            let mut result = json!({"updated":true});
            if kind == "ssh_key" && details.ssh_git_identity != stored.ssh_git_identity {
                let key_id: String = tx.query_row(
                    "SELECT id FROM ssh_keys WHERE item_id=?1", [&item_id], |row| row.get(0),
                )?;
                result["git_identity_changed_for"] = json!(key_id);
            }
            if ssh_public_comment.is_some() && kind != "ssh_key" {
                return Err(CoreError::format("ssh.errors.comment"));
            }
            // 编辑资料只保存用户这次提交的备注。Git 邮箱和密钥名称不能回头改已保存的公钥备注。
            if let Some(comment) = ssh_public_comment {
                let comment = crate::repo_m2::validate_ssh_public_comment(&comment)?;
                let key_id = crate::repo_m2::update_ssh_public_comment(&tx, &item_id, comment)?;
                result["ssh_key_id"] = json!(key_id);
                result["ssh_public_comment"] = json!(comment);
            }
            if let Some(since) = password_active_since_ms {
                validate_password_active_since(since)?;
                if tx.execute("UPDATE login_credentials SET password_active_since_ms=?1 WHERE item_id=?2", params![since,item_id])? != 1 {
                    return Err(CoreError::format("仅登录密码支持启用日期"));
                }
            }
            let revision = new_revision();
            let encoded = if kind == "ssh_key" { encode_ssh_details(details)? } else { encode(&details)? };
            tx.execute(
                "UPDATE items SET details_json=?1,current_revision=?2,updated_at_ms=?3 WHERE id=?4",
                params![encoded, revision, now_ms(), item_id],
            )?;
            if let Some(group) = group_id {
                let group=group.trim();
                tx.execute("UPDATE items SET group_id=?1 WHERE id=?2",params![if group.is_empty() { None } else { Some(group) },item_id])?;
            }
            // 详情与各类基本信息共用 revision，旧弹窗不能覆盖详情保存后的新状态。
            for table in ["login_credentials", "totp_credentials", "ssh_keys", "recovery_code_items", "server_login_profiles"] {
                tx.execute(&format!("UPDATE {table} SET current_revision=?1,updated_at_ms=?2 WHERE item_id=?3"), params![revision,now_ms(),item_id])?;
            }
            result
        }
        NoteCreate { title, text } => {
            if title.trim().is_empty() || title.len() > 500 || text.len() > 1_000_000 {
                return Err(CoreError::format(
                    "请输入标题（不超过 500 字节），正文不超过 1MB",
                ));
            }
            let item = id();
            let details = self::ItemDetails {
                notes: text,
                ..Default::default()
            };
            tx.execute("INSERT INTO items(id,kind,title,current_revision,created_at_ms,updated_at_ms,details_json) VALUES (?1,'secure_note',?2,?3,?4,?4,?5)",params![item,title.trim(),new_revision(),now_ms(),encode(&details)?])?;
            json!({"item_id":item})
        }
        ItemSearch { query } => {
            changed = false;
            // 在内存搜索非秘密元数据，隐藏字段、备注和安全笔记正文不进入列表响应。
            let mut found = Vec::new();
            let q = query.to_lowercase();
            for mut row in rows(&tx, "SELECT i.id,i.kind,i.title,i.current_revision,i.details_json,i.group_id,
                (SELECT last_used_at_ms FROM local_usage u WHERE u.item_id=i.id) AS last_used_at_ms,
                COALESCE(c.origin,'') || ' ' || COALESCE(c.username,'') || ' ' || COALESCE(c.connection_host,'') || ' ' ||
                COALESCE(t.issuer,'') || ' ' || COALESCE(t.account,'') || ' ' ||
                COALESCE(s.host,'') || ' ' || COALESCE(s.manual_username,'') || ' ' ||
                COALESCE(k.label,'') || ' ' || COALESCE(k.public_openssh,'') || ' ' || COALESCE(r.service_name,'') AS search_metadata
                FROM items i
                LEFT JOIN login_credentials c ON c.item_id=i.id
                LEFT JOIN totp_credentials t ON t.item_id=i.id
                LEFT JOIN server_login_profiles s ON s.item_id=i.id
                LEFT JOIN ssh_keys k ON k.item_id=i.id
                LEFT JOIN recovery_code_items r ON r.item_id=i.id
                WHERE i.trashed=0 ORDER BY i.updated_at_ms DESC", [])? {
                let d: self::ItemDetails = parse(row["details_json"].as_str().unwrap_or("{}"))?;
                // 所有类型的网站规则都可搜索，但搜索用元数据与秘密字段不进入列表响应。
                let metadata_match = row["search_metadata"].as_str().unwrap_or_default().to_lowercase().contains(&q)
                    || d.uris.iter().any(|rule| rule.uri.to_lowercase().contains(&q));
                if q.is_empty() || metadata_match || row["title"].as_str().unwrap_or_default().to_lowercase().contains(&q)
                    || d.tags.iter().any(|t| t.to_lowercase().contains(&q)) || d.category.to_lowercase().contains(&q)
                    || d.notes.to_lowercase().contains(&q)
                    || d.custom_fields.iter().any(|f| !f.secret && (f.name.to_lowercase().contains(&q) || f.value.to_lowercase().contains(&q))) {
                    let object = row.as_object_mut().unwrap();
                    object.remove("details_json");
                    object.remove("search_metadata");
                    row["tags"] = json!(d.tags);
                    row["favorite"] = json!(d.favorite);
                    row["category"] = json!(d.category);
                    found.push(row);
                }
            }
            json!({"items":found})
        }
        SecurityReport => {
            changed = false;
            security_report(&tx)?
        }
        SshAuthLog => return Err(CoreError::format("ssh.auth.unavailable")),
        TotpUpdate {
            id,
            expected_revision,
            issuer,
            account,
            secret,
            website_rules,
            website_matching_enabled,
            resolve_pending_rules,
            group_id,
        } => {
            let (item,rev):(String,String)=tx.query_row("SELECT t.item_id,t.current_revision FROM totp_credentials t JOIN items i ON i.id=t.item_id WHERE t.id=?1 AND i.trashed=0",[&id],|r|Ok((r.get(0)?,r.get(1)?)))?;
            check_revision(&rev, &expected_revision)?;
            let parsed = crate::totp::parse_totp_input(&secret)?;
            let p = crate::totp::totp_params_for_storage(&secret)?;
            let issuer = if issuer.trim().is_empty() { parsed.issuer } else { issuer.trim().into() };
            let account = if account.trim().is_empty() { parsed.account } else { account.trim().into() };
            let mut details = details_for(&tx, &item)?;
            if let Some(enabled) = website_matching_enabled {
                details.website_matching_enabled = Some(enabled);
            }
            if let Some(rules) = website_rules { details.uris = rules; }
            crate::website_rules::validate_website_settings(&details.uris, details.website_matching_enabled.unwrap_or(true))?;
            if resolve_pending_rules { details.pending_mfa_uris.clear(); }
            details.otp_extra_parameters = parsed.extra_parameters;
            tx.execute("UPDATE items SET details_json=?1 WHERE id=?2",params![encode(&details)?,item])?;
            let rev = new_revision();
            tx.execute("UPDATE totp_credentials SET issuer=?1,account=?2,secret_base32=?3,totp_algorithm=?4,totp_digits=?5,totp_period=?6,current_revision=?7,updated_at_ms=?8 WHERE id=?9",params![issuer,account,p.secret_base32,crate::totp::algorithm_name(p.algorithm),p.digits as i64,p.period as i64,rev,now_ms(),id])?;
            tx.execute(
                "UPDATE items SET title=?1,current_revision=?2,updated_at_ms=?3 WHERE id=?4",
                params![format!("{issuer} ({account})"), rev, now_ms(), item],
            )?;
            if let Some(group) = group_id {
                let group = group.trim();
                tx.execute("UPDATE items SET group_id=?1 WHERE id=?2", params![if group.is_empty() { None } else { Some(group) }, item])?;
            }
            json!({"updated":true})
        }
        TotpStatus {
            id,
            min_valid_seconds,
            passive: _,
        } => {
            changed = false;
            let p = crate::repo_m2::totp_params_for_id(&tx, &id)?;
            let seconds = now_ms().max(0) as u64 / 1000;
            let remaining = p.period - seconds % p.period;
            // 自定义的短周期不能要求整周期有效，否则每次刷新都只会继续等待。
            let minimum = min_valid_seconds.min((p.period / 2).max(1));
            if remaining < minimum {
                json!({"wait_seconds":remaining,"period":p.period})
            } else {
                json!({"code":crate::totp::totp_code_at(&p,seconds)?,"remaining_seconds":remaining,"period":p.period,"expires_at_ms":(seconds+remaining)*1000})
            }
        }
        RecoveryEntries { id } => {
            changed = false;
            let rev:String=tx.query_row("SELECT r.current_revision FROM recovery_code_items r JOIN items i ON i.id=r.item_id WHERE r.id=?1 AND i.trashed=0",[&id],|r|r.get(0))?;
            json!({"current_revision":rev,"items":rows(&tx,"SELECT id,code,used_at_ms FROM recovery_code_entries WHERE recovery_id=?1 ORDER BY position",[id])?})
        }
        RecoveryEntryUse {
            id,
            expected_revision,
            entry_id,
            used,
        } => {
            let (rev,item):(String,String)=tx.query_row("SELECT r.current_revision,r.item_id FROM recovery_code_items r JOIN items i ON i.id=r.item_id WHERE r.id=?1 AND i.trashed=0",[&id],|r|Ok((r.get(0)?,r.get(1)?)))?;
            check_revision(&rev, &expected_revision)?;
            if tx.execute(
                "UPDATE recovery_code_entries SET used_at_ms=?1 WHERE id=?2 AND recovery_id=?3",
                params![if used { Some(now_ms()) } else { None }, entry_id, id],
            )? != 1
            {
                return Err(CoreError::Conflict);
            }
            let next = new_revision();
            tx.execute(
                "UPDATE recovery_code_items SET current_revision=?1,updated_at_ms=?2 WHERE id=?3",
                params![next, now_ms(), id],
            )?;
            tx.execute(
                "UPDATE items SET current_revision=?1,updated_at_ms=?2 WHERE id=?3",
                params![next, now_ms(), item],
            )?;
            json!({"current_revision":next})
        }
        MfaRecoveryStatus { item_id } => {
            changed = false;
            crate::repo_m2::mfa_recovery_status(&tx, &item_id)?
        }
        MfaRecoverySave { item_id, codes } => crate::repo_m2::save_mfa_recovery(&tx, &item_id, &codes)?,
        ServerProfilePassword { id } => {
            changed = false;
            json!({"password":crate::server_profiles::connection_password(&tx, &id)?})
        }
        LoginDeletePreview { item_id } => {
            changed = false;
            crate::associations::login_delete_preview(&tx, &item_id)?
        }
        LoginDeleteApply { item_id, also } => {
            crate::associations::login_delete_apply(&tx, &item_id, &also)?;
            json!({"deleted": true})
        }
        _ => return Err(CoreError::format("不支持的操作")),
    };
    if changed {
        crate::mark_restore_dirty(&tx)?;
    }
    tx.commit()?;
    Ok(value)
}

pub(crate) const LOGICAL_TABLES: &[&str] = &[
    "partitions",
    "items",
    "login_credentials",
    "password_history",
    "password_candidates",
    "totp_credentials",
    "ssh_keys",
    "recovery_code_items",
    "recovery_code_entries",
    "server_login_profiles",
    "server_stale_auth",
    "passkey_credentials",
    "credential_links",
    "trashed_credential_links",
    "credential_groups",
    "import_mappings",
];

/// 可迁移的逻辑导出，显式列出业务表；不导出 VMK、钥匙串和本机配置。
pub fn export_logical_json(conn: &Connection) -> Result<String> {
    let tx = conn.unchecked_transaction()?;
    let mut tables = serde_json::Map::new();
    for &table in LOGICAL_TABLES {
        let mut values = rows(&tx, &format!("SELECT * FROM {table}"), [])?;
        if table == "passkey_credentials" {
            crate::passkey::omit_absent_prf_keys(&mut values);
        }
        tables.insert(table.into(), json!(values));
    }
    let output=serde_json::to_string_pretty(&json!({"format":"credpivot-logical","version":1,"schema_version":crate::SCHEMA_USER_VERSION,"exported_at_ms":now_ms(),"tables":tables}))
        .map_err(|_| CoreError::format("导出失败"))?;
    tx.commit()?;
    Ok(output)
}

/// 只回答提交的密码是否和当前网站已有账号相同，不返回任何已存密码。
pub fn browser_password_check(conn: &Connection, origin: &str, username: &str, password: &str) -> Result<Value> {
    if origin.len() > 4096 || username.len() > 500 || password.is_empty() || password.len() > 16384 {
        return Err(CoreError::format("invalid"));
    }
    let mut changed: Option<(String, String)> = None;
    for row in browser_login_candidates(conn)? {
        if row.username != username || !crate::credential_matches_origin(conn, &row.id, origin)? {
            continue;
        }
        let mut secret = crate::get_login_secret(conn, &row.id)?;
        let same = secret.password == password;
        secret.password.clear();
        if same {
            return Ok(json!({"result":"unchanged"}));
        }
        if changed.is_none() {
            changed = Some((row.id, secret.current_revision));
        }
    }
    Ok(match changed {
        Some((id, revision)) => json!({"result":"update","credential_id":id,"current_revision":revision}),
        None => json!({"result":"save"}),
    })
}

pub fn update_login_from_browser(
    conn: &Connection,
    credential: &str,
    expected: &str,
    username: &str,
    password: &str,
) -> Result<()> {
    update_login_password(conn, None, credential, expected, username, password)
}

pub fn update_login_password_in_partition(
    conn: &Connection,
    partition: &str,
    credential: &str,
    expected: &str,
    username: &str,
    password: &str,
) -> Result<()> {
    update_login_password(conn, Some(partition), credential, expected, username, password)
}

fn update_login_password(
    conn: &Connection,
    partition: Option<&str>,
    credential: &str,
    expected: &str,
    username: &str,
    password: &str,
) -> Result<()> {
    let tx = conn.unchecked_transaction()?;
    let row = crate::get_login_secret(&tx, credential)?;
    if let Some(partition) = partition {
        if crate::partitions::item_partition(&tx, &row.item_id)? != partition {
            return Err(CoreError::Conflict);
        }
    }
    check_revision(&row.current_revision, expected)?;
    if row.password != password {
        let candidate = create_candidate(&tx, credential, expected, password)?;
        activate(&tx, credential, expected, &candidate)?;
    }
    let revision = new_revision();
    tx.execute(
        "UPDATE login_credentials SET username=?1,current_revision=?2,updated_at_ms=?3 WHERE id=?4",
        params![username, revision, now_ms(), credential],
    )?;
    tx.execute(
        "UPDATE items SET current_revision=?1,updated_at_ms=?2 WHERE id=?3",
        params![revision, now_ms(), row.item_id],
    )?;
    crate::mark_restore_dirty(&tx)?;
    tx.commit()?;
    Ok(())
}

/// 只向调用方提供可用于匹配的来源；不返回隐藏字段和备注。
pub fn credential_origins(conn: &Connection, credential: &str) -> Result<Vec<String>> {
    let row = crate::repo_m2::get_login_row(conn, credential)?;
    let details = details_for(conn, &row.item_id)?;
    if details.uris.is_empty() {
        return Ok(vec![row.origin]);
    }
    Ok(details
        .uris
        .iter()
        .filter(|u| matches!(u.match_mode.as_str(), "exact_origin" | "bitwarden_default"))
        .map(|u| crate::bitwarden_import::normalize_login_origin(&u.uri))
        .collect())
}

/// 浏览器候选按站点筛选，不能先套用 App 列表的分页上限，否则较旧账号会漏选。
pub fn browser_login_candidates(conn: &Connection) -> Result<Vec<crate::LoginListRow>> {
    let mut statement = conn.prepare("SELECT c.id FROM login_credentials c JOIN items i ON i.id=c.item_id WHERE i.trashed=0 ORDER BY c.updated_at_ms DESC")?;
    let ids = statement
        .query_map([], |row| row.get::<_, String>(0))?
        .collect::<std::result::Result<Vec<_>, _>>()?;
    ids.iter()
        .map(|id| crate::repo_m2::get_login_row(conn, id))
        .collect()
}

/// 本机使用痕迹不参与业务 revision，也不进入任何导出或恢复点。
pub fn record_credential_use(conn: &Connection, credential: &str) -> Result<()> {
    conn.execute("INSERT INTO local_usage(item_id,last_used_at_ms,use_count) SELECT item_id,?1,1 FROM login_credentials WHERE id=?2 ON CONFLICT(item_id) DO UPDATE SET last_used_at_ms=excluded.last_used_at_ms,use_count=use_count+1",params![now_ms(),credential])?;
    Ok(())
}

/// 0 表示未知，日期只描述当前密码，不能填写未来时间。
pub(crate) fn validate_password_active_since(since: i64) -> Result<()> {
    if since < 0 || since > now_ms() { return Err(CoreError::format("密码启用时间不能为未来日期")); }
    Ok(())
}
