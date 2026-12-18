//! 全量逻辑快照的三方合并。WebDAV 仅传递 OVB 密文，业务状态及共同基线留在 SQLCipher 内。
use crate::credential_management::rows;
use crate::error::{CoreError, Result};
use crate::{CpvcConfig, SlotType};
use base64::{engine::general_purpose::STANDARD, Engine};
use hmac::{Hmac, Mac};
use rusqlite::{params, types::{ToSqlOutput, Value as SqlValue, ValueRef}, Connection, OptionalExtension};
use serde::{Deserialize, Serialize};
use serde_json::{json, Value};
use sha2::{Digest, Sha256};
use std::borrow::Cow;
use std::collections::{BTreeMap, BTreeSet};
use std::path::Path;
use std::sync::Arc;
use uuid::Uuid;
use zeroize::Zeroizing;

const FORMAT: &str = "credpivot-sync";
const PRF_VERSION: u32 = 3;
const WEBSITE_MATCHING_VERSION: u32 = 4;
const MAX_VERSION: u32 = WEBSITE_MATCHING_VERSION;
pub const MAX_SYNC_BYTES: usize = 64 * 1024 * 1024;

#[derive(Debug, Clone, PartialEq, Eq, Serialize, Deserialize)]
#[serde(deny_unknown_fields)]
pub struct GoogleDriveSettings {
    pub folder_id: String,
    pub root_id: String,
    pub account_id: String,
    pub account_email: String,
    pub label: String,
    pub location: String,
    pub automatic: bool,
    pub interval_seconds: u64,
}

impl GoogleDriveSettings {
    pub fn valid(&self) -> bool {
        let valid_id = |id: &str| !id.is_empty() && id.len() <= 128
            && id.bytes().all(|c| c.is_ascii_alphanumeric() || c == b'-' || c == b'_');
        valid_id(&self.folder_id) && valid_id(&self.root_id) && valid_id(&self.account_id)
            && self.folder_id != self.root_id
            && !self.account_email.is_empty() && self.account_email.len() <= 320
            && !self.account_email.chars().any(char::is_control)
            && !self.label.is_empty() && self.label.len() <= 512 && !self.label.chars().any(char::is_control)
            && self.location == hex::encode(Sha256::digest(format!(
                "google-drive:{}:{}:{}", self.account_id, self.folder_id, self.root_id
            )))
            && (60..=3600).contains(&self.interval_seconds)
    }
}

#[derive(Debug, Clone, PartialEq, Eq, Serialize, Deserialize)]
#[serde(deny_unknown_fields)]
pub struct WebDavSettings {
    pub root: String,
    // root 用于最终请求地址和连接标识；server_url、directory 用于配置展示。
    pub provider: String,
    pub server_url: String,
    pub directory: String,
    pub username: String,
    pub location: String,
    pub automatic: bool,
    pub interval_seconds: u64,
    #[serde(default = "default_daily_history_count")]
    pub daily_history_count: usize,
}
fn default_daily_history_count() -> usize { 5 }
impl WebDavSettings {
    pub fn valid(&self) -> bool {
        let Ok(url) = url::Url::parse(&self.root) else {
            return false;
        };
        url.scheme() == "https"
            && url.host_str().is_some()
            && url.username().is_empty()
            && url.password().is_none()
            && url.query().is_none()
            && url.fragment().is_none()
            && self.root.ends_with('/')
            && self.root.len() <= 4096
            && !self.root.chars().any(char::is_control)
            && matches!(
                self.provider.as_str(),
                "custom" | "nutstore" | "nextcloud" | "owncloud"
            )
            && self.valid_directory()
            && !self.username.is_empty()
            && self.username.len() <= 1024
            && !self.username.contains(':')
            && !self.username.chars().any(char::is_control)
            && self.location.len() == 64
            && hex::decode(&self.location).is_ok()
            && (60..=3600).contains(&self.interval_seconds)
            && (3..=99).contains(&self.daily_history_count)
    }

    fn valid_directory(&self) -> bool {
        let Ok(mut server) = url::Url::parse(&self.server_url) else {
            return false;
        };
        if server.scheme() != "https"
            || server.host_str().is_none()
            || !server.username().is_empty()
            || server.password().is_some()
            || server.query().is_some()
            || server.fragment().is_some()
            || !self.server_url.ends_with('/')
            || self.server_url.len() > 4096
            || self.server_url.chars().any(char::is_control)
            || self.directory.len() > 2048
            || self.directory.contains('\\')
            || self.directory.chars().any(char::is_control)
            || self.directory.split('/').any(|s| matches!(s, "." | ".."))
        {
            return false;
        }
        {
            let Ok(mut segments) = server.path_segments_mut() else {
                return false;
            };
            segments.pop_if_empty();
            for segment in self.directory.split('/').filter(|s| !s.is_empty()) {
                segments.push(segment);
            }
            segments.push("");
        }
        // 用同一个 URL 解析器比较，允许 Foundation 与 url 对默认端口的规范化差异。
        url::Url::parse(&self.root).is_ok_and(|root| root == server)
    }
}
pub(crate) const TABLES: &[&str] = &[
    "partitions",
    "credential_groups",
    "items",
    "login_credentials",
    "totp_credentials",
    "ssh_keys",
    "recovery_code_items",
    "server_login_profiles",
    "server_stale_auth",
    "passkey_credentials",
    "credential_links",
    "trashed_credential_links",
    "password_history",
    "password_candidates",
    "recovery_code_entries",
    "import_mappings",
];

#[derive(Clone, Serialize, Deserialize, PartialEq)]
#[serde(deny_unknown_fields)]
pub struct Record {
    // Plans share unchanged records; every mutation must detach through Arc::make_mut.
    // Serde's rc support preserves the existing on-disk and wire representation.
    pub tables: Arc<BTreeMap<String, Vec<Value>>>,
}

#[derive(Clone, Default, Serialize, Deserialize, PartialEq)]
#[serde(deny_unknown_fields)]
pub struct Document {
    pub records: BTreeMap<String, Record>,
    pub tombstones: BTreeMap<String, i64>,
}

// Project only the fields a reader needs, while retaining Value's full syntax,
// numeric-range and recursion checks (IgnoredAny alone would relax the last two).
fn json_fields(text: &str, names: &[&str]) -> serde_json::Result<serde_json::Map<String, Value>> {
    use serde::de::{Deserializer, MapAccess, SeqAccess, Visitor};
    struct Fields<'a>(&'a [&'a str]);
    struct Skipped;
    impl<'de> Deserialize<'de> for Skipped {
        fn deserialize<D: serde::Deserializer<'de>>(d: D) -> std::result::Result<Self, D::Error> {
            d.deserialize_any(Fields(&[])).map(|_| Skipped)
        }
    }
    impl<'de> Visitor<'de> for Fields<'_> {
        type Value = serde_json::Map<String, Value>;
        fn expecting(&self, f: &mut std::fmt::Formatter) -> std::fmt::Result { f.write_str("JSON value") }
        fn visit_map<A: MapAccess<'de>>(self, mut map: A) -> std::result::Result<Self::Value, A::Error> {
            let mut fields = serde_json::Map::new();
            while let Some(key) = map.next_key::<String>()? {
                if self.0.contains(&key.as_str()) {
                    fields.insert(key, map.next_value()?);
                } else { map.next_value::<Skipped>()?; }
            }
            Ok(fields)
        }
        fn visit_seq<A: SeqAccess<'de>>(self, mut seq: A) -> std::result::Result<Self::Value, A::Error> {
            while seq.next_element::<Skipped>()?.is_some() {}
            Ok(serde_json::Map::new())
        }
        fn visit_unit<E: serde::de::Error>(self) -> std::result::Result<Self::Value, E> { Ok(serde_json::Map::new()) }
        fn visit_bool<E: serde::de::Error>(self, _: bool) -> std::result::Result<Self::Value, E> { Ok(serde_json::Map::new()) }
        fn visit_i64<E: serde::de::Error>(self, _: i64) -> std::result::Result<Self::Value, E> { Ok(serde_json::Map::new()) }
        fn visit_u64<E: serde::de::Error>(self, _: u64) -> std::result::Result<Self::Value, E> { Ok(serde_json::Map::new()) }
        fn visit_f64<E: serde::de::Error>(self, _: f64) -> std::result::Result<Self::Value, E> { Ok(serde_json::Map::new()) }
        fn visit_str<E: serde::de::Error>(self, _: &str) -> std::result::Result<Self::Value, E> { Ok(serde_json::Map::new()) }
    }
    let mut deserializer = serde_json::Deserializer::from_str(text);
    let fields = deserializer.deserialize_any(Fields(names))?;
    deserializer.end()?;
    Ok(fields)
}

fn has_website_matching_state(document: &Document) -> bool {
    document.records.values().filter_map(|record| record.tables.get("items")).flatten()
        .filter_map(|row| row["details_json"].as_str())
        .filter_map(|text| json_fields(text, &["website_matching_enabled"]).ok())
        .any(|details| details.get("website_matching_enabled").is_some())
}

fn document_version(document: &Document) -> u32 {
    if has_website_matching_state(document) { WEBSITE_MATCHING_VERSION }
    else if has_prf_keys(document) { PRF_VERSION } else { 2 }
}

fn has_prf_keys(document: &Document) -> bool {
    document.records.values()
        .filter_map(|record| record.tables.get("passkey_credentials"))
        .flatten()
        .any(|row| !row["prf_key"].is_null())
}

#[derive(Debug, Clone, Serialize, Deserialize, PartialEq)]
#[serde(deny_unknown_fields)]
pub struct Head {
    pub format: String,
    pub version: u32,
    pub vault_id: String,
    pub generation: String,
    pub revision: String,
    pub parent: Option<String>,
    #[serde(default, skip_serializing_if = "Option::is_none")]
    pub lineage: Option<HeadLineage>,
    pub snapshot: String,
    pub sha256: String,
    pub mac: String,
}

const RECENT_REVISIONS: usize = 32;
const MAX_SYNC_SEQUENCE: u64 = 9_007_199_254_740_991;

#[derive(Debug, Clone, Serialize, Deserialize, PartialEq)]
#[serde(deny_unknown_fields)]
pub struct HeadLineage {
    pub sequence: u64,
    recent: Vec<RecentRevision>,
}

#[derive(Debug, Clone, Serialize, Deserialize, PartialEq)]
#[serde(deny_unknown_fields)]
struct RecentRevision {
    sequence: u64,
    revision: String,
}

#[derive(Serialize, Deserialize)]
#[serde(deny_unknown_fields)]
struct Envelope<D = Document> {
    format: String,
    version: u32,
    schema_version: i32,
    generation: String,
    revision: String,
    parent: Option<String>,
    vault_json: String,
    document: D,
    // 来源名称随快照加密，不放进远端明文 head.json，也不写入诊断日志。
    #[serde(default, skip_serializing_if = "String::is_empty")]
    host_name: String,
}

#[derive(Clone, Serialize, Deserialize)]
pub struct Binding<D = Document> {
    pub location: String,
    pub head: Option<Head>,
    pub baseline: D,
    pub control_hash: String,
    pub remote_control_hash: Option<String>,
    pub last_synced_ms: i64,
    #[serde(default)]
    pub host_name: String,
    /// 首次合并独立保险库、尚未发布成功时，用于重新读取旧远端。仅存于加密数据库。
    pub previous_remote_vmk: Option<String>,
    #[serde(default)]
    pub control_config: Option<CpvcConfig>,
    #[serde(default)]
    pub remote_control_config: Option<CpvcConfig>,
}

#[derive(Serialize, Deserialize)]
struct PasswordChange {
    base: CpvcConfig,
    target: CpvcConfig,
}

#[derive(Serialize, Deserialize)]
struct RemotePasswordChange {
    target: CpvcConfig,
    host_name: String,
    conflict: bool,
}

/// 首次接入没有本地数据库；预览期间只持有密文和已验证的密钥，不创建临时空库。
pub struct BootstrapPlan {
    pub id: String,
    location: String,
    head: Head,
    bytes: Zeroizing<Vec<u8>>,
    vmk: Zeroizing<[u8; 32]>,
    created: std::time::Instant,
    summary: Value,
}

impl std::fmt::Debug for BootstrapPlan {
    fn fmt(&self, f: &mut std::fmt::Formatter<'_>) -> std::fmt::Result { f.write_str("BootstrapPlan([REDACTED])") }
}

impl BootstrapPlan {
    pub fn expired(&self) -> bool { self.created.elapsed() >= std::time::Duration::from_secs(300) }
    pub fn preview(&self) -> Value { self.summary.clone() }
    pub fn restore(&self, dir: &Path) -> Result<()> {
        if self.expired() { return Err(CoreError::format("sync.errors.previewExpired")); }
        let (envelope, config, _) = decode_remote(&self.bytes, &self.head, &self.vmk, "", None)?;
        crate::ensure_empty_target(dir)?;
        // Reuse this restore's authenticated document instead of decrypting and parsing
        // the same immutable ciphertext again. Keep all restore validation below.
        unpack_sync_envelope(&envelope, dir, &self.vmk)?;
        crate::verify_database(dir, &self.vmk)?;
        let db = crate::open_database(dir, &self.vmk)?;
        let tx = db.unchecked_transaction()?;
        let state = Binding { location:self.location.clone(), head:Some(self.head.clone()), baseline:envelope.document,
            control_hash:control_hash(&config)?, remote_control_hash:Some(control_hash(&config)?),
            last_synced_ms:now_ms(), host_name:envelope.host_name, previous_remote_vmk:None,
            control_config:Some(config.clone()), remote_control_config:Some(config) };
        write_state(&tx, "binding", &state)?;
        remember_head(&tx, &self.head)?;
        // 完成服务器写入能力检查之前禁止自动同步，即使设备上残留同地址的旧配置。
        write_state(&tx, "bootstrap_pending", &true)?;
        tx.commit()?;
        Ok(())
    }
}

pub fn bootstrap_prepare(location: &str, head: Head, bytes: Vec<u8>, password: &str) -> Result<BootstrapPlan> {
    if password.is_empty() { return Err(CoreError::format("sync.errors.remotePassword")); }
    if location.len() != 64 || hex::decode(location).is_err() { return Err(invalid()); }
    let bytes = Zeroizing::new(bytes);
    let (envelope, config, vmk) = decode_remote(&bytes, &head, &[0;32], password, None)?;
    let mut counts = BTreeMap::<String, usize>::new();
    for record in envelope.document.records.values() {
        for item in record.tables.get("items").into_iter().flatten() {
            let kind = if item["trashed"].as_i64() == Some(1) { "trash" } else { item["kind"].as_str().unwrap_or("other") };
            *counts.entry(kind.into()).or_default() += 1;
        }
    }
    let id = Uuid::new_v4().to_string();
    let summary = json!({"plan_id":id,"vault_id":config.vault_id,"counts":counts,"host_name":envelope.host_name});
    Ok(BootstrapPlan { id,location:location.into(),head,bytes,vmk,created:std::time::Instant::now(),summary })
}

pub fn verify_bootstrap_context(conn: &Connection, config: &CpvcConfig, vmk: &[u8;32], location: &str, head: &Head) -> Result<()> {
    let state = binding(conn)?.ok_or_else(invalid)?;
    if read_state::<bool>(conn,"bootstrap_pending")? != Some(true) || state.location != location || state.head.as_ref() != Some(head)
        || head.vault_id != config.vault_id || state.control_hash != control_hash(config)? { return Err(invalid()); }
    verify_head(head, vmk)
}

pub fn bootstrap_finish(conn: &Connection, config: &CpvcConfig, vmk: &[u8;32], location: &str, head: &Head) -> Result<()> {
    verify_bootstrap_context(conn, config, vmk, location, head)?;
    conn.execute("DELETE FROM sync_state WHERE key='bootstrap_pending'", [])?;
    Ok(())
}

#[derive(Serialize, Deserialize)]
struct Pending<D = Document> {
    head: Head,
    document: D,
    #[serde(default)]
    host_name: String,
    #[serde(default)]
    preserve_previous: bool,
    // Written only after the Agent verified the archived parent using its own HTTPS connection.
    #[serde(default, skip_serializing_if = "Option::is_none")]
    s3_protected_parent: Option<String>,
    #[serde(default, skip_serializing_if = "Option::is_none")]
    drive_upload: Option<DriveUpload>,
}

#[derive(Debug, Clone, PartialEq, Eq, Serialize, Deserialize)]
#[serde(deny_unknown_fields)]
pub struct DriveUpload {
    pub slot: String,
    pub snapshot_id: String,
    pub next_id: String,
    #[serde(default, skip_serializing_if = "Option::is_none")]
    pub metadata_id: Option<String>,
}

pub struct Plan {
    pub id: String,
    pub location: String,
    pub initial: bool,
    pub strategy: String,
    pub local_fingerprint: String,
    pub local_control_hash: String,
    pub remote_control_hash: Option<String>,
    pub remote_control_config: Option<CpvcConfig>,
    pub local: Document,
    pub remote: Document,
    pub result: Document,
    pub conflicts: Vec<String>,
    pub remote_head: Option<Head>,
    pub target_config: CpvcConfig,
    pub target_vmk: Zeroizing<[u8; 32]>,
    pub previous_remote_vmk: Option<String>,
    pub decisions: BTreeMap<String, String>,
    pub no_upload: bool,
    pub download_only: bool,
    pub host_name: String,
    pub remote_host_name: String,
    pub preserve_previous: bool,
    pub s3_preview_etag: Option<String>,
    pub idle_preview_version: Option<(String, [u8; 32])>,
    pub s3_preflight_ready: bool,
    pub s3_protected_parent: Option<String>,
    pub password_updated: bool,
    pub independent_password_confirmed: bool,
    pub lineage_confirmation_required: bool,
    pub legacy_empty_head: bool,
    discarded_bitwarden_rules: BTreeMap<String, usize>,
    local_sequence: Option<u64>,
    generation: String,
}

impl std::fmt::Debug for Plan {
    fn fmt(&self, f: &mut std::fmt::Formatter<'_>) -> std::fmt::Result {
        f.write_str("SyncPlan([REDACTED])")
    }
}

impl Plan {
    pub fn changes_git_ssh_rules(&self) -> Result<bool> {
        fn active_rules(document: &Document) -> Result<BTreeMap<&str, BTreeSet<String>>> {
            let mut by_key = BTreeMap::new();
            for record in document.records.values() {
                let Some(key) = record.tables.get("ssh_keys").and_then(|rows| rows.first()) else { continue; };
                let Some(item) = record.tables.get("items").and_then(|rows| rows.first()) else { continue; };
                if item["trashed"].as_i64() != Some(0) { continue; }
                let text = item["details_json"].as_str().ok_or_else(invalid)?;
                let rules = crate::credential_management::decode_ssh_details(text)?.ssh_git_rules;
                if !rules.is_empty() {
                    by_key.insert(key["id"].as_str().ok_or_else(invalid)?, rules.into_iter().collect());
                }
            }
            Ok(by_key)
        }

        Ok(active_rules(&self.local)? != active_rules(&self.result)?)
    }

    pub fn changed_git_commit_identities(&self) -> Result<Vec<(String, Option<crate::ssh_git::GitCommitIdentity>)>> {
        use crate::ssh_git::GitCommitIdentity;

        fn identities(document: &Document) -> Result<BTreeMap<String, GitCommitIdentity>> {
            let mut identities = BTreeMap::new();
            for record in document.records.values() {
                let Some(key) = record.tables.get("ssh_keys").and_then(|rows| rows.first()) else { continue; };
                let Some(item) = record.tables.get("items").and_then(|rows| rows.first()) else { continue; };
                if item["trashed"].as_i64() != Some(0) { continue; }
                let text = item["details_json"].as_str().ok_or_else(invalid)?;
                let identity = crate::credential_management::decode_ssh_details(text)?.ssh_git_identity
                    .map(GitCommitIdentity::normalized).transpose()?;
                if let Some(identity) = identity.filter(|value| value.parts().is_some()) {
                    identities.insert(key["id"].as_str().ok_or_else(invalid)?.into(), identity);
                }
            }
            Ok(identities)
        }

        let previous = identities(&self.local)?;
        let current = identities(&self.result)?;
        let ids = previous.keys().chain(current.keys()).collect::<BTreeSet<_>>();
        Ok(ids.into_iter().filter_map(|id| {
            let identity = current.get(id);
            (previous.get(id) != identity).then(|| ((*id).clone(), identity.cloned()))
        }).collect())
    }
}

pub fn copy_local_git_routes(from: &Connection, to: &Connection) -> Result<()> {
    let entries = rows(
        from,
        "SELECT key,value FROM sync_state WHERE key GLOB 'git-ssh:local:*'
         OR key GLOB 'git-ssh:remote:*' OR key GLOB 'git-ssh-trust:*' OR key GLOB 'git-ssh-unowned:*' ORDER BY key",
        [],
    )?;
    let tx = to.unchecked_transaction()?;
    for entry in entries {
        let key = entry["key"].as_str().ok_or_else(invalid)?;
        let value = entry["value"].as_str().ok_or_else(invalid)?;
        tx.execute("INSERT OR REPLACE INTO sync_state(key,value) VALUES (?1,?2)", [key, value])?;
    }
    tx.commit()?;
    Ok(())
}

fn invalid() -> CoreError {
    CoreError::format("sync.errors.format")
}
pub fn now_ms() -> i64 {
    crate::repo::now_ms()
}
pub fn valid_host_name(name: &str) -> bool {
    name.chars().count() <= 128 && !name.chars().any(char::is_control)
}
fn archive_time() -> String {
    chrono::DateTime::<chrono::Utc>::from_timestamp_millis(now_ms())
        .map(|date| date.format("%Y%m%dT%H%M%SZ").to_string())
        .unwrap_or_else(|| now_ms().to_string())
}
pub fn digest(bytes: &[u8]) -> String {
    hex::encode(Sha256::digest(bytes))
}
fn encoded<T: Serialize>(value: &T) -> Result<Vec<u8>> {
    serde_json::to_vec(value).map_err(|_| invalid())
}
pub fn control_hash(config: &CpvcConfig) -> Result<String> {
    Ok(digest(&encoded(config)?))
}

fn same_password_family(left: &CpvcConfig, right: &CpvcConfig) -> Result<bool> {
    if left.magic != right.magic || left.format_major != right.format_major
        || left.vault_id != right.vault_id
        || [left, right].iter().any(|config| config.key_slots.len() != 2
            || config.key_slots.iter().filter(|slot| slot.slot_type == SlotType::MasterPassword).count() != 1)
    {
        return Ok(false);
    }
    match (left.key_slots.iter().find(|slot| slot.slot_type == SlotType::RecoveryKey),
        right.key_slots.iter().find(|slot| slot.slot_type == SlotType::RecoveryKey)) {
        (Some(left), Some(right)) => Ok(encoded(left)? == encoded(right)?),
        _ => Ok(false),
    }
}

/// 只保存已加密的密钥槽，不保存旧密码或新密码。配置替换前提交意图，供崩溃后重试。
pub fn stage_password_change(conn: &Connection, current: &CpvcConfig, next: &CpvcConfig, vmk: &[u8; 32]) -> Result<()> {
    let Some(state) = binding(conn)? else { return Ok(()); };
    let independent = state.previous_remote_vmk.is_some();
    if !independent && read_state::<RemotePasswordChange>(conn, "password_remote")?.is_some() {
        return Err(CoreError::format("sync.errors.passwordChanged"));
    }
    let current_hash = control_hash(current)?;
    let pending: Option<PasswordChange> = read_state(conn, "password_local")?;
    let base = if independent && state.control_hash == current_hash {
        current.clone()
    } else if let Some(pending) = pending.filter(|pending| {
        control_hash(&pending.target).ok().as_deref() == Some(current_hash.as_str())
    }) {
        pending.base
    } else if state.control_hash == current_hash
        && state.remote_control_hash.as_deref().unwrap_or(&state.control_hash) == current_hash
    {
        current.clone()
    } else {
        return Err(CoreError::format("sync.errors.localControlChanged"));
    };
    base.verify_mac(vmk)?;
    next.verify_mac(vmk)?;
    if !same_password_family(&base, next)? || next.control_revision <= base.control_revision {
        return Err(CoreError::format("sync.errors.localControlChanged"));
    }
    let tx = conn.unchecked_transaction()?;
    write_state(&tx, "password_local", &PasswordChange { base, target: next.clone() })?;
    // 改密前的预览/密文不得继续发布。业务基线留在 binding 中，下一次重新合并。
    tx.execute("DELETE FROM sync_state WHERE key='pending'", [])?;
    tx.commit()?;
    Ok(())
}

pub fn password_status(conn: &Connection, config: &CpvcConfig) -> Result<Value> {
    let current_hash = control_hash(config)?;
    let local: Option<PasswordChange> = read_state(conn, "password_local")?;
    let local_pending = local.as_ref().is_some_and(|pending| {
        control_hash(&pending.target).ok().as_deref() == Some(current_hash.as_str())
    });
    let remote: Option<RemotePasswordChange> = read_state(conn, "password_remote")?;
    let independent = remote.is_some() && binding(conn)?.is_some_and(|state| state.previous_remote_vmk.is_some());
    Ok(json!({
        "control_revision":config.control_revision,
        "password_state":if remote.is_some() { "awaiting_confirmation" } else if local_pending { "pending_publish" } else { "current" },
        "password_conflict":remote.as_ref().is_some_and(|remote| remote.conflict),
        "password_remote_independent":independent,
        "password_remote_revision":remote.as_ref().map(|remote| remote.target.control_revision),
        "password_remote_host":remote.as_ref().map(|remote| &remote.host_name),
    }))
}

fn clear_password_changes(conn: &Connection) -> Result<()> {
    conn.execute("DELETE FROM sync_state WHERE key IN ('password_local','password_remote')", [])?;
    Ok(())
}
pub fn fingerprint(doc: &Document) -> Result<String> {
    fingerprint_with(|writer| serde_json::to_writer(writer, doc).map_err(|_| invalid()))
}

fn fingerprint_with(write: impl FnOnce(&mut dyn std::io::Write) -> Result<()>) -> Result<String> {
    use std::io::{BufWriter, Write};
    struct HashWriter(Sha256);
    impl Write for HashWriter {
        fn write(&mut self, bytes: &[u8]) -> std::io::Result<usize> {
            self.0.update(bytes);
            Ok(bytes.len())
        }
        fn flush(&mut self) -> std::io::Result<()> { Ok(()) }
    }
    // Batch small serializer writes without retaining a complete JSON snapshot.
    let mut writer = BufWriter::with_capacity(64 * 1024, HashWriter(Sha256::new()));
    write(&mut writer)?;
    let hash = writer.into_inner().map_err(|_| invalid())?.0;
    Ok(hex::encode(hash.finalize()))
}

fn read_state<T: serde::de::DeserializeOwned>(conn: &Connection, key: &str) -> Result<Option<T>> {
    conn.query_row("SELECT value FROM sync_state WHERE key=?1", [key], |r| {
        Ok(match r.get_ref(0)? {
            rusqlite::types::ValueRef::Text(text) => serde_json::from_slice(text).map_err(|_| invalid()),
            _ => Err(invalid()),
        })
    }).optional()?.transpose()
}
// Ignore document fields while reading controls; SQLite JSON functions would build
// their own full-size intermediate representation before we could discard it.
fn read_state_metadata<T: serde::de::DeserializeOwned>(conn: &Connection, key: &str) -> Result<Option<(String,T)>> {
    conn.query_row("SELECT value FROM sync_state WHERE key=?1", [key], |r| {
        Ok(match r.get_ref(0)? {
            rusqlite::types::ValueRef::Text(text) => serde_json::from_slice(text)
                .map(|state| (digest(text),state)).map_err(|_| invalid()),
            _ => Err(invalid()),
        })
    }).optional()?.transpose()
}
fn read_state_document<T: serde::de::DeserializeOwned>(conn: &Connection, key: &str, expected: &str) -> Result<T> {
    conn.query_row("SELECT value FROM sync_state WHERE key=?1", [key], |r| {
        Ok(match r.get_ref(0)? {
            // Bind the selected document to the exact state from which controls were read.
            rusqlite::types::ValueRef::Text(text) if digest(text) == expected =>
                serde_json::from_slice(text).map_err(|_| invalid()),
            _ => Err(CoreError::Conflict),
        })
    }).optional()?.ok_or(CoreError::Conflict)?
}
fn write_state(conn: &Connection, key: &str, value: &impl Serialize) -> Result<()> {
    conn.execute(
        "INSERT OR REPLACE INTO sync_state(key,value) VALUES (?1,?2)",
        params![
            key,
            String::from_utf8(encoded(value)?).map_err(|_| invalid())?
        ],
    )?;
    if key == "binding" { conn.execute("DELETE FROM sync_state WHERE key='bootstrap_pending'", [])?; }
    Ok(())
}

fn remember_head(conn: &Connection, head: &Head) -> Result<()> {
    // 只记入已采用/已确认的版本和它声明的父版本；观察预览不算提交。
    // 留在本机加密状态表，不上传、不改远端格式，也不因断开连接而删除防回退记录。
    for revision in std::iter::once(head.revision.as_str()).chain(head.parent.as_deref()) {
        write_state(conn, &format!("seen:{revision}"), &true)?;
    }
    Ok(())
}
pub fn binding(conn: &Connection) -> Result<Option<Binding>> {
    read_state(conn, "binding")
}

pub fn copy_seen_versions(source: &Connection, target: &Connection) -> Result<()> {
    let mut statement = source.prepare("SELECT key,value FROM sync_state WHERE key LIKE 'seen:%'")?;
    let versions = statement.query_map([], |row| Ok((row.get::<_, String>(0)?, row.get::<_, String>(1)?)))?;
    let tx = target.unchecked_transaction()?;
    for version in versions {
        let (key, value) = version?;
        tx.execute("INSERT OR IGNORE INTO sync_state(key,value) VALUES (?1,?2)", params![key, value])?;
    }
    tx.commit()?;
    Ok(())
}
// Deserialize just the status fields straight from SQLite's borrowed TEXT. A status refresh
// must not allocate baseline/pending Documents, even when a previous publication is large.
fn status_row<T: serde::de::DeserializeOwned>(conn: &Connection, key: &str) -> Result<Option<T>> {
    let mut stmt = conn.prepare("SELECT value FROM sync_state WHERE key=?1")?;
    let mut rows = stmt.query([key])?;
    let Some(row) = rows.next()? else { return Ok(None); };
    let text = row.get_ref(0)?.as_str().map_err(|_| invalid())?;
    serde_json::from_str(text).map(Some).map_err(|_| invalid())
}
pub fn status(conn: &Connection) -> Result<Value> {
    #[derive(Deserialize)]
    struct BindingInfo { location: String, head: Option<Head>, last_synced_ms: i64, #[serde(default)] host_name: String }
    #[derive(Deserialize)]
    struct PendingInfo { head: Head, #[serde(default)] drive_upload: Option<DriveUpload> }
    let state: Option<BindingInfo> = status_row(conn,"binding")?;
    let pending: Option<PendingInfo> = status_row(conn,"pending")?;
    Ok(
        json!({"connected":state.is_some() && read_state::<bool>(conn,"bootstrap_pending")? != Some(true),"location":state.as_ref().map(|s|&s.location),
        "last_synced_ms":state.as_ref().map(|s|s.last_synced_ms),"pending_upload":pending.is_some(),
        "pending_head":pending.as_ref().map(|p| &p.head),
        "known_head":state.as_ref().and_then(|s| s.head.as_ref()),
        "pending_drive_upload":pending.as_ref().and_then(|p| p.drive_upload.as_ref()),
        "local_changes_retained":read_state::<bool>(conn,"download_local_changes")?.unwrap_or(false),
        "generation":state.as_ref().and_then(|s|s.head.as_ref()).map(|h|&h.generation),
        "remote_host_name":state.as_ref().map(|s|&s.host_name)}),
    )
}
/// 应用连接跨库保留。断开时只清理当前库中属于该位置的同步记录。
pub fn disconnect_location(conn: &Connection, location: &str, verified_cloud: bool) -> Result<()> {
    #[derive(Deserialize)]
    struct Target { location: String }
    let target = status_row::<Target>(conn, "binding")?;
    // 切库后只解除应用配置，另一位置的待发布记录须原样保留，也不能阻止重新连接它。
    if target.as_ref().is_some_and(|target| target.location != location) {
        return Ok(());
    }
    if verified_cloud {
        let pending: bool = conn.query_row("SELECT EXISTS(SELECT 1 FROM sync_state WHERE key='pending')", [], |r| r.get(0))?;
        if pending { return Err(CoreError::format("sync.s3.confirmPending")); }
    }
    if target.is_none() { return Ok(()); }
    disconnect(conn)
}

pub fn disconnect(conn: &Connection) -> Result<()> {
    conn.execute(
        "DELETE FROM sync_state WHERE key IN ('binding','pending','bootstrap_pending','download_local_changes')",
        [],
    )?;
    clear_password_changes(conn)?;
    Ok(())
}

fn normalized_legacy_ssh_item(row: &Value) -> Result<Option<String>> {
    if row["kind"] != "ssh_key" { return Ok(None); }
    let text = row["details_json"].as_str().ok_or_else(invalid)?;
    let raw = json_fields(text, &["ssh_git_identity", "ssh_public_comment_default"]).map_err(|_| invalid())?;
    // 转换开发版保存的顶层字段，发布时沿用旧客户端可读取的格式。
    if raw.get("ssh_git_identity").is_some() || raw.get("ssh_public_comment_default").is_some() {
        let details = crate::credential_management::decode_ssh_details(text)?;
        return crate::credential_management::encode_ssh_details(details).map(Some);
    }
    Ok(None)
}

fn normalize_legacy_ssh_details(document: &mut Document) -> Result<()> {
    for record in document.records.values_mut() {
        let count = record.tables.get("items").map_or(0, Vec::len);
        for index in 0..count {
            if let Some(text) = normalized_legacy_ssh_item(&record.tables["items"][index])? {
                Arc::make_mut(&mut record.tables).get_mut("items").ok_or_else(invalid)?[index]["details_json"] = json!(text);
            }
        }
    }
    Ok(())
}

fn visit_rows(conn: &Connection, sql: &str, args: impl rusqlite::Params,
    mut visit: impl FnMut(Value) -> Result<()>) -> Result<()> {
    let mut stmt = conn.prepare_cached(sql)?;
    let names: Vec<String> = stmt.column_names().iter().map(|s| s.to_string()).collect();
    let mut cursor = stmt.query(args)?;
    while let Some(row) = cursor.next()? {
        visit(crate::credential_management::row_value(row, &names)?)?;
    }
    Ok(())
}

/// 固定白名单表和关系；采集和指纹共用同一读取事务及规范化规则。
fn visit_document(conn: &Connection, mut visit: impl FnMut(String, Record) -> Result<()>)
    -> Result<BTreeMap<String, i64>> {
    let tx = conn.unchecked_transaction()?;
    let mut keys = BTreeSet::new();
    let mut emit = |key: String, record| {
        keys.insert(key.clone());
        visit(key, record)
    };
    // Match Document.records' BTreeMap ordering, independently of column collations.
    visit_rows(&tx, "SELECT * FROM credential_groups ORDER BY id COLLATE BINARY", [], |group| {
        let id = group["id"].as_str().ok_or_else(invalid)?;
        emit(format!("group:{id}"), Record {
            tables: Arc::new(BTreeMap::from([("credential_groups".into(), vec![group])])),
        })
    })?;
    let queries: Vec<(&str, String)> = TABLES[3..].iter().map(|table| {
        let sql = match *table {
            "password_history" | "password_candidates" => format!("SELECT * FROM {table} WHERE credential_id IN (SELECT id FROM login_credentials WHERE item_id=?1) ORDER BY id"),
            "recovery_code_entries" => format!("SELECT * FROM {table} WHERE recovery_id IN (SELECT id FROM recovery_code_items WHERE item_id=?1) ORDER BY id"),
            "import_mappings" => "SELECT * FROM import_mappings WHERE local_item_id=?1 ORDER BY source_namespace,source_item_id".into(),
            "passkey_credentials" => format!("SELECT * FROM {table} WHERE item_id=?1 ORDER BY credential_id"),
            "credential_links" => "SELECT * FROM credential_links WHERE account_item_id=?1 ORDER BY target_item_id, kind".into(),
            "trashed_credential_links" => "SELECT * FROM trashed_credential_links WHERE owner_item_id=?1 ORDER BY account_item_id, target_item_id, kind".into(),
            "server_stale_auth" => "SELECT * FROM server_stale_auth WHERE profile_id IN (SELECT id FROM server_login_profiles WHERE item_id=?1) ORDER BY profile_id".into(),
            _ => format!("SELECT * FROM {table} WHERE item_id=?1 ORDER BY id"),
        };
        (*table, sql)
    }).collect();
    visit_rows(&tx, "SELECT * FROM items ORDER BY id COLLATE BINARY", [], |mut item| {
        let id = item["id"].as_str().ok_or_else(invalid)?.to_string();
        if let Some(text) = normalized_legacy_ssh_item(&item)? { item["details_json"] = json!(text); }
        let mut tables = BTreeMap::from([("items".into(), vec![item])]);
        for (table, sql) in &queries {
            let mut values = Vec::new();
            visit_rows(&tx, sql, [&id], |row| { values.push(row); Ok(()) })?;
            if *table == "ssh_keys" {
                // 默认 SSH 身份是本机选择，不覆盖其他设备的活动身份。
                for row in &mut values { row.as_object_mut().ok_or_else(invalid)?.remove("is_default"); }
            }
            if *table == "passkey_credentials" { crate::passkey::omit_absent_prf_keys(&mut values); }
            if !values.is_empty() { tables.insert(table.to_string(), values); }
        }
        emit(format!("item:{id}"), Record { tables: Arc::new(tables) })
    })?;
    visit_rows(&tx, "SELECT * FROM partitions ORDER BY id COLLATE BINARY", [], |partition| {
        let id = partition["id"].as_str().ok_or_else(invalid)?;
        emit(format!("partition:{id}"), Record {
            tables: Arc::new(BTreeMap::from([("partitions".into(), vec![partition])])),
        })
    })?;
    let mut tombstones = BTreeMap::new();
    visit_rows(&tx, "SELECT record_key,deleted_at_ms FROM sync_tombstones ORDER BY record_key", [], |row| {
        let key = row["record_key"].as_str().ok_or_else(invalid)?;
        if !keys.contains(key) {
            tombstones.insert(key.to_string(), row["deleted_at_ms"].as_i64().ok_or_else(invalid)?);
        }
        Ok(())
    })?;
    tx.commit()?;
    Ok(tombstones)
}

pub fn capture(conn: &Connection) -> Result<Document> {
    capture_shared(conn, None)
}

fn capture_shared(conn: &Connection, shared: Option<&Document>) -> Result<Document> {
    let mut records = BTreeMap::new();
    let tombstones = visit_document(conn, |key, mut record| {
        // Reuse exact contents immediately, before the next large record is read.
        if let Some(other) = shared.and_then(|doc| doc.records.get(&key)).filter(|other| **other == record) {
            record.tables = other.tables.clone();
        }
        records.insert(key, record);
        Ok(())
    })?;
    Ok(Document { records, tombstones })
}

fn write_captured_document(conn: &Connection, writer: &mut dyn std::io::Write) -> Result<()> {
    writer.write_all(b"{\"records\":{").map_err(|_| invalid())?;
    let mut previous: Option<String> = None;
    let tombstones = visit_document(conn, |key, record| {
        if let Some(previous) = &previous {
            // Never hash noncanonical/duplicate keys if a damaged database violates ordering.
            if previous >= &key { return Err(invalid()); }
            writer.write_all(b",").map_err(|_| invalid())?;
        }
        serde_json::to_writer(&mut *writer, &key).map_err(|_| invalid())?;
        writer.write_all(b":").map_err(|_| invalid())?;
        serde_json::to_writer(&mut *writer, &record).map_err(|_| invalid())?;
        previous = Some(key);
        Ok(())
    })?;
    writer.write_all(b"},\"tombstones\":").map_err(|_| invalid())?;
    serde_json::to_writer(&mut *writer, &tombstones).map_err(|_| invalid())?;
    writer.write_all(b"}").map_err(|_| invalid())
}

/// Same fingerprint as capture + fingerprint, without retaining a second full document.
pub fn fingerprint_connection(conn: &Connection) -> Result<String> {
    fingerprint_with(|writer| write_captured_document(conn, writer))
}

// Keep the previous allocation-heavy comparison as an independent test oracle.
#[cfg(test)]
fn semantic_record(record: &Record) -> Value {
    let mut value = serde_json::to_value(record).unwrap_or(Value::Null);
    if let Some(tables) = value.get_mut("tables").and_then(Value::as_object_mut) {
        for rows in tables.values_mut().filter_map(Value::as_array_mut) {
            for row in rows {
                if let Some(row) = row.as_object_mut() {
                    for name in ["current_revision", "created_at_ms", "updated_at_ms"] {
                        row.remove(name);
                    }
                    // JSON 对象的字段顺序不代表业务差异。
                    for name in ["details_json", "codes_json"] {
                        if let Some(parsed) = row
                            .get(name)
                            .and_then(Value::as_str)
                            .and_then(|s| serde_json::from_str::<Value>(s).ok())
                        {
                            row.insert(name.into(), parsed);
                        }
                    }
                }
            }
        }
    }
    value
}
fn same_row(a: &Value, b: &Value) -> bool {
    if a == b { return true; }
    let (Some(a), Some(b)) = (a.as_object(), b.as_object()) else { return false; };
    let ignored = |name: &str| matches!(name, "current_revision" | "created_at_ms" | "updated_at_ms");
    if a.keys().filter(|name| !ignored(name)).count() != b.keys().filter(|name| !ignored(name)).count() {
        return false;
    }
    a.iter().filter(|(name, _)| !ignored(name)).all(|(name, a)| {
        let Some(b) = b.get(name) else { return false; };
        if a == b { return true; }
        if !matches!(name.as_str(), "details_json" | "codes_json") { return false; }
        // Equal strings need no parsing; different JSON spellings retain the old semantics.
        let parsed_a = a.as_str().and_then(|text| serde_json::from_str::<Value>(text).ok());
        let parsed_b = b.as_str().and_then(|text| serde_json::from_str::<Value>(text).ok());
        parsed_a.as_ref().unwrap_or(a) == parsed_b.as_ref().unwrap_or(b)
    })
}
fn same(a: Option<&Record>, b: Option<&Record>) -> bool {
    match (a, b) {
        (None, None) => true,
        (Some(a), Some(b)) => Arc::ptr_eq(&a.tables, &b.tables) || (
            a.tables.len() == b.tables.len() && a.tables.iter().all(|(table, a)| {
                b.tables.get(table).is_some_and(|b| a.len() == b.len()
                    && a.iter().zip(b).all(|(a, b)| same_row(a, b)))
            })
        ),
        _ => false,
    }
}
fn same_document(a: &Document, b: &Document) -> bool {
    a.records.len() == b.records.len()
        && a.records
            .iter()
            .all(|(key, r)| same(Some(r), b.records.get(key)))
        && a.tombstones.keys().eq(b.tombstones.keys())
}

fn metadata(record: Option<&Record>, deleted_at: Option<i64>) -> Value {
    let Some(record) = record else {
        return json!({"deleted":true,"updated_at_ms":deleted_at});
    };
    let row = record
        .tables
        .get("items")
        .or_else(|| record.tables.get("credential_groups"))
        .or_else(|| record.tables.get("partitions"))
        .and_then(|r| r.first());
    let updated = record
        .tables
        .values()
        .flatten()
        .filter_map(|r| r["updated_at_ms"].as_i64())
        .filter(|ts| *ts > 0)
        .max()
        .or_else(|| row.and_then(|r| r["created_at_ms"].as_i64()));
    // 预览只投影用于辨认记录的字段；绝不能把原始行、资料 JSON、密码或密钥送到对比界面。
    let first = |table: &str| record.tables.get(table).and_then(|rows| rows.first());
    let username = first("login_credentials").and_then(|r| r["username"].as_str())
        .or_else(|| first("totp_credentials").and_then(|r| r["account"].as_str()))
        .or_else(|| first("server_login_profiles").and_then(|r| r["manual_username"].as_str()))
        .or_else(|| first("passkey_credentials").and_then(|r| r["username"].as_str()));
    let primary_website = first("login_credentials").and_then(|r| r["origin"].as_str())
        .or_else(|| first("totp_credentials").and_then(|r| r["issuer"].as_str()))
        .or_else(|| first("server_login_profiles").and_then(|r| r["host"].as_str()))
        .or_else(|| first("passkey_credentials").and_then(|r| r["rp_id"].as_str()));
    let websites: Vec<String> = row.and_then(|r| r["details_json"].as_str())
        .and_then(|text| json_fields(text, &["uris"]).ok())
        .map(|details| details.get("uris").and_then(Value::as_array).into_iter().flatten()
            .filter_map(|rule| rule["uri"].as_str().map(str::to_owned)).collect())
        .unwrap_or_default();
    let website = if websites.is_empty() { primary_website.map(str::to_owned) } else { Some(websites.join("\n")) };
    json!({"deleted":false,"title":row.and_then(|r|r.get("title").or_else(||r.get("name"))).and_then(Value::as_str),
        "kind":if record.tables.contains_key("partitions") { Some("partition") } else { row.and_then(|r|r.get("kind").or_else(||r.get("scope"))).and_then(Value::as_str) },
        "partition_id":row.and_then(|r|r["partition_id"].as_str()),
        "username":username,"website":website,"trashed":row.is_some_and(|r| r["trashed"] == 1),
        "created_at_ms":row.and_then(|r|r["created_at_ms"].as_i64()),"updated_at_ms":updated})
}

fn record_change(before: Option<&Record>, after: Option<&Record>) -> &'static str {
    if same(before, after) { return "unchanged"; }
    match (before, after) {
        (None, Some(_)) => "added",
        (Some(_), None) => "deleted",
        _ => "modified",
    }
}

fn document_metadata(doc: &Document, key: &str) -> Value {
    let mut info = metadata(doc.records.get(key), doc.tombstones.get(key).copied());
    if let Some(partition) = info["partition_id"].as_str() {
        let name = doc.records.get(&format!("partition:{partition}"))
            .and_then(|record| record.tables.get("partitions"))
            .and_then(|rows| rows.first()).and_then(|row| row["name"].as_str())
            .map(str::to_owned);
        info["partition_name"] = json!(name);
    }
    info
}

fn record_error(key: &str, record: Option<&Record>, source: CoreError) -> CoreError {
    let info = metadata(record, None);
    CoreError::RecordValidation {
        // 只携带定位所需信息，不附带网站、原始行、资料正文或 MFA 种子。
        record: json!({"id":key,"kind":if key.starts_with("group:") { json!("group") } else if key.starts_with("partition:") {json!("partition")} else { info["kind"].clone() },
            "title":info["title"],"account":info["username"],"trashed":info["trashed"]}),
        source: Box::new(source),
    }
}
fn changed_fields(a: Option<&Record>, b: Option<&Record>) -> Vec<String> {
    let mut fields = BTreeSet::new();
    if let (Some(a), Some(b)) = (a, b) {
        for table in TABLES {
            let ar = a.tables.get(*table);
            let br = b.tables.get(*table);
            if ar == br {
                continue;
            }
            if let (Some(ar), Some(br)) = (ar, br) {
                if ar.len() == 1 && br.len() == 1 {
                    if let (Some(ao), Some(bo)) = (ar[0].as_object(), br[0].as_object()) {
                        for key in ao.keys().chain(bo.keys()) {
                            if !["current_revision", "updated_at_ms", "created_at_ms"]
                                .contains(&key.as_str())
                                && ao.get(key) != bo.get(key)
                            {
                                if key == "details_json" {
                                    let a = ao.get(key).and_then(Value::as_str).and_then(|v| serde_json::from_str::<Value>(v).ok());
                                    let b = bo.get(key).and_then(Value::as_str).and_then(|v| serde_json::from_str::<Value>(v).ok());
                                    if let (Some(Value::Object(a)), Some(Value::Object(b))) = (a, b) {
                                        if a == b { continue; }
                                        let mut known = false;
                                        // 只返回固定字段名，备注、自定义字段及 MFA 参数的实际值不进入预览。
                                        for field in ["notes", "tags", "favorite", "category", "custom_fields", "related_item_ids",
                                            "uris", "website_matching_enabled", "linked_mfa_ids", "history_limit", "reminder_days", "mfa_state",
                                            "ssh_sign_policy", "pending_mfa_uris", "otp_extra_parameters"] {
                                            if a.get(field) != b.get(field) {
                                                fields.insert(format!("{table}.details_json.{field}"));
                                                known = true;
                                            }
                                        }
                                        if known { continue; }
                                    }
                                }
                                fields.insert(format!("{table}.{key}"));
                            }
                        }
                        continue;
                    }
                }
            }
            fields.insert(table.to_string());
        }
    } else {
        fields.insert("deletion".into());
    }
    fields.into_iter().collect()
}

fn merge(base: Option<&Document>, local: &Document, remote: &Document) -> (Document, Vec<String>) {
    let mut result = Document::default();
    let mut conflicts = Vec::new();
    let keys: BTreeSet<_> = local
        .records
        .keys()
        .chain(remote.records.keys())
        .chain(local.tombstones.keys())
        .chain(remote.tombstones.keys())
        .chain(base.into_iter().flat_map(|b| b.records.keys()))
        .cloned()
        .collect();
    for key in keys {
        let l = local.records.get(&key);
        let r = remote.records.get(&key);
        let b = base.and_then(|b| b.records.get(&key));
        let selected = if same(l, r) {
            r.or(l)
        } else if base.is_some() && same(l, b) {
            r
        } else if base.is_some() && same(r, b) {
            l
        } else if base.is_none() && l.is_none() && !local.tombstones.contains_key(&key) {
            r
        } else if base.is_none() && r.is_none() && !remote.tombstones.contains_key(&key) {
            l
        } else {
            conflicts.push(key.clone());
            l
        };
        if let Some(record) = selected {
            result.records.insert(key, record.clone());
        } else {
            let ts = local
                .tombstones
                .get(&key)
                .into_iter()
                .chain(remote.tombstones.get(&key))
                .copied()
                .max()
                .unwrap_or_else(now_ms);
            result.tombstones.insert(key, ts);
        }
    }
    (result, conflicts)
}

fn related_conflicts(
    local: &Document,
    remote: &Document,
    result: &Document,
    conflicts: &mut Vec<String>,
) {
    let mut owners = BTreeMap::new();
    for doc in [local, remote] {
        for (key, record) in &doc.records {
            for (table, rows) in record.tables.iter() {
                if ["login_credentials", "totp_credentials", "ssh_keys"].contains(&table.as_str()) {
                    for row in rows {
                        if let Some(id) = row["id"].as_str() {
                            owners.insert(id.to_string(), key.clone());
                        }
                    }
                }
            }
        }
    }
    for (key, record) in &result.records {
        let mut targets = Vec::new();
        for link in record.tables.get("credential_links").into_iter().flatten() {
            if let Some(target) = link["target_item_id"].as_str() {
                targets.push(format!("item:{target}"));
            }
        }
        for (table, rows) in record.tables.iter() {
            // 停用连接的旧引用只供查看，允许目标缺失或已迁到其他分区。
            if table == "server_stale_auth" { continue; }
            for row in rows {
                if let Some(target) = row["mfa_item_id"].as_str().filter(|id| !id.is_empty()) {
                    targets.push(format!("item:{target}"));
                }
                if let Some(partition)=row["partition_id"].as_str() { targets.push(format!("partition:{partition}")); }
                if let Some(group) = row["group_id"].as_str().filter(|g| !g.is_empty()) {
                    targets.push(format!("group:{group}"));
                }
                for field in ["linked_login_id", "linked_totp_id", "linked_ssh_key_id"] {
                    if let Some(target) = row[field].as_str().and_then(|id| owners.get(id)) {
                        targets.push(target.clone());
                    }
                }
                if let Some(details) = row["details_json"]
                    .as_str()
                    .and_then(|s| json_fields(s, &["linked_mfa_ids"]).ok())
                {
                    for id in details.get("linked_mfa_ids")
                        .and_then(Value::as_array)
                        .into_iter()
                        .flatten()
                        .filter_map(Value::as_str)
                    {
                        if let Some(target) = owners.get(id) {
                            targets.push(target.clone());
                        }
                    }
                }
            }
        }
        for target in targets {
            let partition_of=|key:&str| result.records.get(key).and_then(|record|
                record.tables.get("items").or_else(||record.tables.get("credential_groups")))
                .and_then(|rows|rows.first()).and_then(|row|row["partition_id"].as_str());
            let cross_partition = !target.starts_with("partition:") && partition_of(key).is_some()
                && partition_of(key)!=partition_of(&target);
            if !result.records.contains_key(&target) || cross_partition {
                // 选择保留旧关联时，也必须能选择恢复其目标记录，而不是产生无法解决的错误。
                for candidate in [key, &target] {
                    if (local.records.contains_key(candidate)
                        || remote.records.contains_key(candidate))
                        && !conflicts.contains(candidate)
                    {
                        conflicts.push(candidate.clone());
                    }
                }
            }
        }
    }
    // 关联随账户合并；恢复码独立保存，这些独占目标都可能被两端同时占用。
    let mut link_owners = BTreeMap::<String, BTreeSet<String>>::new();
    for (key, record) in &result.records {
        for link in record.tables.get("credential_links").into_iter().flatten() {
            if matches!(link["kind"].as_str(), Some("mfa" | "passkey")) {
                if let Some(target) = link["target_item_id"].as_str() {
                    link_owners.entry(target.into()).or_default().insert(key.clone());
                }
            }
        }
        for recovery in record.tables.get("recovery_code_items").into_iter().flatten() {
            if let Some(target) = recovery["mfa_item_id"].as_str().filter(|id| !id.is_empty()) {
                link_owners.entry(format!("recovery:{target}")).or_default().insert(key.clone());
            }
        }
    }
    for keys in link_owners.values().filter(|keys| keys.len() > 1) {
        for key in keys {
            if !conflicts.contains(key) { conflicts.push(key.clone()); }
        }
    }
    // 两端分别解除账户关联和新增连接时，单条记录都合法，合并后仍需检查认证关系。
    for (key, record) in &result.records {
        if record.tables.get("items").and_then(|rows| rows.first()).is_some_and(|row| row["trashed"].as_i64() != Some(0)) {
            continue;
        }
        for profile in record.tables.get("server_login_profiles").into_iter().flatten() {
            let account_key = profile["linked_login_id"].as_str().and_then(|id| owners.get(id));
            let account = account_key.and_then(|key| result.records.get(key));
            let active = account.and_then(|record| record.tables.get("items")).and_then(|rows| rows.first())
                .is_some_and(|row| row["trashed"].as_i64() == Some(0));
            let mut invalid_targets = Vec::new();
            if let Some(account_key) = account_key.filter(|_| !active) { invalid_targets.push(account_key.clone()); }
            for (field, kind) in [("linked_totp_id", "mfa"), ("linked_ssh_key_id", "ssh_key")] {
                let Some(target) = profile[field].as_str().and_then(|id| owners.get(id)) else { continue; };
                let linked = account_key.is_none() || account.into_iter().flat_map(|record| record.tables.get("credential_links")).flatten()
                    .any(|link| link["kind"].as_str() == Some(kind)
                        && link["target_item_id"].as_str().is_some_and(|id| target == &format!("item:{id}")));
                let target_active = result.records.get(target).and_then(|record| record.tables.get("items"))
                    .and_then(|rows| rows.first()).is_some_and(|row| row["trashed"].as_i64() == Some(0));
                if !linked || !target_active { invalid_targets.push(target.clone()); }
            }
            if !invalid_targets.is_empty() {
                for candidate in std::iter::once(key).chain(account_key).chain(invalid_targets.iter()) {
                    if (local.records.contains_key(candidate) || remote.records.contains_key(candidate)) && !conflicts.contains(candidate) {
                        conflicts.push(candidate.clone());
                    }
                }
            }
        }
    }
    // 两台设备各自创建同名分区时，必须先选择保留哪一份，不能生成无法分辨的入口。
    let mut names = BTreeMap::<String, Vec<String>>::new();
    for (key, record) in &result.records {
        if let Some(row) = record.tables.get("partitions").and_then(|rows| rows.first()) {
            if let Some(name) = row["name"].as_str() {
                names.entry(name.trim().to_ascii_lowercase()).or_default().push(key.clone());
            }
        }
    }
    for keys in names.values().filter(|keys| keys.len() > 1) {
        for key in keys {
            if !conflicts.contains(key) { conflicts.push(key.clone()); }
        }
        // 一并提供这些分区内记录的来源选择，避免删除同名入口后留下无法在界面解决的悬空引用。
        for doc in [local, remote] {
            for (key, record) in &doc.records {
                let partition = record.tables.get("items").or_else(|| record.tables.get("credential_groups"))
                    .and_then(|rows| rows.first()).and_then(|row| row["partition_id"].as_str());
                if partition.is_some_and(|id| keys.contains(&format!("partition:{id}"))) && !conflicts.contains(key) {
                    conflicts.push(key.clone());
                }
            }
        }
    }
    conflicts.sort();
}

fn possible_duplicates(doc: &Document) -> usize {
    let mut seen = BTreeMap::<String, usize>::new();
    for record in doc.records.values() {
        for row in record.tables.get("login_credentials").into_iter().flatten() {
            let signature = json!([row["origin"], row["username"]]).to_string();
            *seen.entry(signature).or_default() += 1;
        }
    }
    seen.values().filter(|n| **n > 1).count()
}

fn normalize_import_mappings(doc: &mut Document, local: &Document) {
    // 同一来源可能被两个独立保险库分别导入。保留两条业务记录，导入去重入口优先指向本地已有记录。
    let mut chosen = BTreeMap::<(String, String), String>::new();
    let mut keys: Vec<_> = doc.records.keys().cloned().collect();
    keys.sort_by(|a, b| (!local.records.contains_key(a), a).cmp(&(!local.records.contains_key(b), b)));
    for key in &keys {
        for row in doc.records[key]
            .tables
            .get("import_mappings")
            .into_iter()
            .flatten()
        {
            if let (Some(namespace), Some(id)) = (
                row["source_namespace"].as_str(),
                row["source_item_id"].as_str(),
            ) {
                chosen
                    .entry((namespace.into(), id.into()))
                    .or_insert_with(|| key.clone());
            }
        }
    }
    for (key, record) in &mut doc.records {
        let keep = |row: &Value| row["source_namespace"].as_str()
            .zip(row["source_item_id"].as_str())
            .and_then(|(ns, id)| chosen.get(&(ns.into(), id.into())))
            .is_some_and(|owner| owner.as_str() == key.as_str());
        if !record.tables.values().any(Vec::is_empty)
            && record.tables.get("import_mappings").into_iter().flatten().all(keep) { continue; }
        let tables = Arc::make_mut(&mut record.tables);
        if let Some(rows) = tables.get_mut("import_mappings") { rows.retain(keep); }
        tables.retain(|_, rows| !rows.is_empty());
    }
}

fn sign_head(head: &Head, vmk: &[u8; 32]) -> Result<String> {
    let mut unsigned = head.clone();
    unsigned.mac.clear();
    let mut mac = <Hmac<Sha256> as Mac>::new_from_slice(vmk).map_err(|_| invalid())?;
    mac.update(b"CredPivot WebDAV head v1\0");
    mac.update(&encoded(&unsigned)?);
    Ok(hex::encode(mac.finalize().into_bytes()))
}
/// Idle receipts only cover Heads signed by the current key of this vault.
pub fn verify_idle_head(head: &Head, vmk: &[u8; 32], vault_id: Uuid) -> Result<()> {
    validate_head(head)?;
    if head.vault_id != vault_id.to_string() { return Err(invalid()); }
    verify_head(head, vmk)
}

fn verify_head(head: &Head, vmk: &[u8; 32]) -> Result<()> {
    let expected = hex::decode(&head.mac).map_err(|_| invalid())?;
    let mut unsigned = head.clone();
    unsigned.mac.clear();
    let mut mac = <Hmac<Sha256> as Mac>::new_from_slice(vmk).map_err(|_| invalid())?;
    mac.update(b"CredPivot WebDAV head v1\0");
    mac.update(&encoded(&unsigned)?);
    mac.verify_slice(&expected).map_err(|_| CoreError::Auth)
}

pub fn verify_history_heads(conn: &Connection, vmk: &[u8; 32], location: &str, heads: &[Head]) -> Result<bool> {
    let state = binding(conn)?.filter(|state| state.location == location).ok_or_else(invalid)?;
    let previous = state.previous_remote_vmk.as_deref()
        .and_then(|value| STANDARD.decode(value).ok())
        .map(Zeroizing::new);
    Ok(heads.iter().all(|head| {
        validate_head(head).is_ok() && (verify_head(head, vmk).is_ok()
            || previous.as_ref().and_then(|key| <&[u8; 32]>::try_from(key.as_slice()).ok())
                .is_some_and(|key| verify_head(head, key).is_ok()))
    }))
}

pub fn validate_head(head: &Head) -> Result<()> {
    if !(1..=MAX_VERSION).contains(&head.version) {
        return Err(CoreError::format("sync.errors.clientUpgrade"));
    }
    if head.format != FORMAT
        || Uuid::parse_str(&head.vault_id).is_err()
        || Uuid::parse_str(&head.generation).is_err()
        || Uuid::parse_str(&head.revision).is_err()
        || head
            .parent
            .as_ref()
            .is_some_and(|p| Uuid::parse_str(p).is_err())
        || head.sha256.len() != 64
        || hex::decode(&head.sha256).is_err()
        || head.mac.len() != 64
        || hex::decode(&head.mac).is_err()
        || !head.snapshot.starts_with("snapshots/credpivot_")
        || !head.snapshot.ends_with(".ovb")
        || head.snapshot.len() > 180
        || !head
            .snapshot
            .bytes()
            .all(|b| b.is_ascii_alphanumeric() || b"/_-.".contains(&b))
        || head.snapshot[10..].contains('/')
        || head.snapshot.contains("..")
    {
        return Err(invalid());
    }
    if let Some(lineage) = &head.lineage {
        let sequence = lineage.sequence;
        if sequence == 0 || sequence > MAX_SYNC_SEQUENCE
            || lineage.recent.len() as u64 != (sequence - 1).min(RECENT_REVISIONS as u64)
            || lineage.recent.last().map(|entry| &entry.revision) != head.parent.as_ref()
        {
            return Err(invalid());
        }
        let first = sequence - lineage.recent.len() as u64;
        let mut revisions = BTreeSet::from([head.revision.as_str()]);
        for (index, entry) in lineage.recent.iter().enumerate() {
            if entry.sequence != first + index as u64 || Uuid::parse_str(&entry.revision).is_err()
                || !revisions.insert(entry.revision.as_str())
            {
                return Err(invalid());
            }
        }
    }
    Ok(())
}

fn decode_remote(
    bytes: &[u8],
    head: &Head,
    current_vmk: &[u8; 32],
    password: &str,
    previous: Option<&str>,
) -> Result<(Envelope, CpvcConfig, Zeroizing<[u8; 32]>)> {
    decode_remote_input(Cow::Borrowed(bytes), head, current_vmk, password, previous)
}

fn decode_remote_input(
    bytes: Cow<'_, [u8]>,
    head: &Head,
    current_vmk: &[u8; 32],
    password: &str,
    previous: Option<&str>,
) -> Result<(Envelope, CpvcConfig, Zeroizing<[u8; 32]>)> {
    if bytes.len() > MAX_SYNC_BYTES {
        return Err(CoreError::limit("sync snapshot"));
    }
    validate_head(head)?;
    if digest(&bytes) != head.sha256 {
        return Err(CoreError::format("sync.errors.integrity"));
    }
    let (header, aad, ciphertext) = crate::ovb1::parse_ovb_with_aad_ref(&bytes)?;
    let mut vmk = Zeroizing::new(*current_vmk);
    let decrypt = |key: &[u8; 32]| crate::decrypt_snapshot(key, &header, aad, ciphertext);
    let plain = Zeroizing::new(if !password.is_empty() {
        let slot = header
            .slots
            .iter()
            .find(|s| s.slot_type == SlotType::MasterPassword)
            .ok_or_else(invalid)?;
        vmk = slot.unwrap_vmk(
            &header.vault_id.to_string(),
            crate::FORMAT_MAJOR,
            password.as_bytes(),
        ).map_err(|error| match error {
            CoreError::Auth => CoreError::format("sync.errors.remotePasswordRejected"),
            other => other,
        })?;
        decrypt(&vmk).map_err(|error| match error {
            CoreError::Auth => CoreError::format("sync.errors.integrity"),
            other => other,
        })?
    } else if let Ok(plain) = decrypt(&vmk) {
        plain
    } else if let Some(previous) = previous {
        let decoded = Zeroizing::new(STANDARD.decode(previous).map_err(|_| invalid())?);
        if decoded.len() != 32 {
            return Err(invalid());
        }
        vmk.copy_from_slice(decoded.as_slice());
        decrypt(&vmk)?
    } else {
        return Err(CoreError::format("sync.errors.remotePassword"));
    });
    verify_head(head, &vmk).map_err(|_| CoreError::format("sync.errors.integrity"))?;
    // Authentication and key fallback are complete. Owned ciphertext is no longer
    // needed while parsing plaintext or constructing the validation database.
    drop(bytes);
    let envelope = match serde_json::from_slice::<Envelope>(&plain) {
        Ok(envelope) if envelope.schema_version == crate::SCHEMA_USER_VERSION => envelope,
        _ => {
            // 同一同步协议中的新版快照可能已更改 document 的结构。
            // 仅从已认证、与入口匹配的外层字段判断 Schema，兼容时仍要求完整解析。
            #[derive(Deserialize)]
            struct Metadata<'a> {
                format: &'a str,
                version: u32,
                schema_version: i32,
                generation: &'a str,
                revision: &'a str,
                parent: Option<&'a str>,
                #[serde(rename = "vault_json")]
                _vault_json: serde::de::IgnoredAny,
                #[serde(rename = "document")]
                _document: serde::de::IgnoredAny,
            }
            let metadata: Metadata<'_> = serde_json::from_slice(&plain).map_err(|_| invalid())?;
            if metadata.schema_version > 0
                && metadata.schema_version != crate::SCHEMA_USER_VERSION
                && metadata.format == FORMAT
                && metadata.version == head.version
                && metadata.generation == head.generation
                && metadata.revision == head.revision
                && metadata.parent == head.parent.as_deref()
                && header.vault_id.to_string() == head.vault_id
            {
                return Err(CoreError::SyncSchemaMismatch {
                    local: crate::SCHEMA_USER_VERSION,
                    remote: metadata.schema_version,
                });
            }
            return Err(invalid());
        }
    };
    // Envelope owns its fields; release and zeroize the JSON before database validation.
    drop(plain);
    let config = crate::parse_config(&envelope.vault_json)?;
    config.verify_mac(&vmk).map_err(|_| CoreError::format("sync.errors.integrity"))?;
    if encoded(&config.key_slots)? != encoded(&header.slots)? {
        return Err(invalid());
    }
    if envelope.format != FORMAT
        || envelope.version != head.version
        || !valid_host_name(&envelope.host_name)
        || envelope.generation != head.generation
        || envelope.revision != head.revision
        || envelope.parent != head.parent
        || config.vault_id != head.vault_id
        || config.vault_id != header.vault_id.to_string()
        || (envelope.version < PRF_VERSION && has_prf_keys(&envelope.document))
        || (envelope.version < WEBSITE_MATCHING_VERSION && has_website_matching_state(&envelope.document))
    {
        return Err(invalid());
    }
    validate_document(&envelope.document)?;
    Ok((envelope, config, vmk))
}

pub fn has_pending_upload(conn: &Connection, location: &str) -> Result<bool> {
    Ok(conn.query_row(
        "SELECT EXISTS(SELECT 1 FROM sync_state WHERE key='pending')
            AND EXISTS(SELECT 1 FROM sync_state WHERE key='binding' AND json_extract(value,'$.location')=?1)",
        [location],
        |row| row.get(0),
    )?)
}

/// 返回远端 Schema 和待发布版本比对结果。没有本地待发布记录时比对结果为空。
pub fn check_compatibility(
    conn: &Connection,
    location: &str,
    head: &Head,
    bytes: &[u8],
    vmk: &[u8; 32],
    current: bool,
) -> Result<(i32, Option<bool>)> {
    let state = binding(conn)?.filter(|state| state.location == location)
        .ok_or_else(|| CoreError::format("sync.errors.initialRequired"))?;
    if read_state::<bool>(conn, "bootstrap_pending")? == Some(true) {
        return Err(CoreError::format("sync.errors.initialRequired"));
    }
    let schema_version = decode_remote(bytes, head, vmk, "", state.previous_remote_vmk.as_deref())?.0.schema_version;
    // 与正式确认使用相同的完整入口比较，只读取待发布入口，避免反序列化整份待发布文档。
    let pending_head: Option<String> = conn.query_row(
        "SELECT json_extract(value,'$.head') FROM sync_state WHERE key='pending'",
        [],
        |row| row.get(0),
    ).optional()?;
    let pending = pending_head
        .map(|value| serde_json::from_str::<Head>(&value))
        .transpose()
        .map_err(|_| invalid())?;
    if current {
        check_remote_head_progress(conn, state.head.as_ref(), head, pending.as_ref())?;
    }
    Ok((schema_version, pending.map(|pending| pending == *head)))
}

fn check_remote_head_progress(conn: &Connection, previous: Option<&Head>, remote: &Head, pending: Option<&Head>) -> Result<()> {
    if previous.is_none_or(|known| known.revision != remote.revision)
        && read_state::<bool>(conn, &format!("seen:{}", remote.revision))? == Some(true) {
        return Err(CoreError::format("sync.errors.knownOldVersion"));
    }
    if let Some(previous) = previous {
        if previous.revision == remote.revision && previous != remote {
            return Err(CoreError::format("sync.errors.integrity"));
        }
        if previous.lineage.is_some() && remote.lineage.is_none() {
            return Err(CoreError::format("sync.errors.knownOldVersion"));
        }
        if let (Some(previous), Some(remote)) = (&previous.lineage, &remote.lineage) {
            if remote.sequence < previous.sequence {
                return Err(CoreError::format("sync.errors.knownOldVersion"));
            }
        }
        if remote.revision != previous.revision && previous.parent.as_ref() == Some(&remote.revision) {
            return Err(CoreError::format("sync.errors.knownOldVersion"));
        }
        if remote.generation != previous.generation && !pending.is_some_and(|head| head.generation == remote.generation) {
            return Err(CoreError::format("sync.errors.generationChanged"));
        }
    }
    Ok(())
}

#[derive(PartialEq, Eq)]
enum LineageRelation {
    Confirmed,
    Diverged,
    Unconfirmed,
}

fn compare_lineage(known: &Head, remote: &Head) -> LineageRelation {
    if known.revision == remote.revision {
        return if known == remote { LineageRelation::Confirmed } else { LineageRelation::Diverged };
    }
    let (Some(known_lineage), Some(remote_lineage)) = (&known.lineage, &remote.lineage) else {
        // 已存在的旧入口沿用原格式，经认证的直接父版本仍可作为合并基准。
        return if remote.parent.as_ref() == Some(&known.revision) {
            LineageRelation::Confirmed
        } else {
            LineageRelation::Unconfirmed
        };
    };
    if known_lineage.sequence >= remote_lineage.sequence {
        return LineageRelation::Diverged;
    }
    match remote_lineage.recent.iter().find(|entry| entry.sequence == known_lineage.sequence) {
        Some(entry) if entry.revision == known.revision => LineageRelation::Confirmed,
        Some(_) => LineageRelation::Diverged,
        None => LineageRelation::Unconfirmed,
    }
}

// Repair only records selected from local data, without modifying the source snapshot.
// Old "keep copy" imports have no source mapping, so provenance cannot be a prerequisite.
fn preserve_legacy_website_rules(record: &mut Record) -> Result<usize> {
    let Some(item) = record.tables.get("items").and_then(|rows| rows.first()) else { return Ok(0); };
    if item["kind"] != "login" && item["kind"] != "totp" { return Ok(0); }
    let Some(text) = item["details_json"].as_str() else { return Ok(0); };
    let Ok(mut details) = serde_json::from_str::<crate::credential_management::ItemDetails>(text) else { return Ok(0); };
    let changed = crate::website_rules::preserve_invalid_import_rules(&mut details)?;
    if changed != 0 {
        let tables = Arc::make_mut(&mut record.tables);
        tables.get_mut("items").and_then(|rows| rows.first_mut()).ok_or_else(invalid)?["details_json"] =
            Value::String(serde_json::to_string(&details).map_err(|_| invalid())?);
        if let Some(login) = tables.get_mut("login_credentials").and_then(|rows| rows.first_mut()) {
            // Never re-enable matching through the legacy origin fallback after archiving rules.
            login["origin"] = json!(details.uris.iter().find(|r|
                matches!(r.match_mode.as_str(), "exact_origin" | "bitwarden_default"))
                .map(|r| crate::bitwarden_import::normalize_login_origin(&r.uri)).unwrap_or_default());
        }
    }
    Ok(changed)
}

pub fn prepare(
    conn: &Connection,
    config: &CpvcConfig,
    vmk: &[u8; 32],
    location: &str,
    head: Option<Head>,
    remote_bytes: Option<&[u8]>,
    strategy: Option<&str>,
    remote_password: &str,
) -> Result<Plan> {
    prepare_input(conn, config, vmk, location, head, remote_bytes.map(Cow::Borrowed), strategy, remote_password)
}

/// File-based callers transfer the ciphertext so it can be released before local capture/merge.
pub fn prepare_owned(
    conn: &Connection,
    config: &CpvcConfig,
    vmk: &[u8; 32],
    location: &str,
    head: Option<Head>,
    remote_bytes: Option<Vec<u8>>,
    strategy: Option<&str>,
    remote_password: &str,
) -> Result<Plan> {
    prepare_input(conn, config, vmk, location, head, remote_bytes.map(Cow::Owned), strategy, remote_password)
}

fn prepare_input(
    conn: &Connection,
    config: &CpvcConfig,
    vmk: &[u8; 32],
    location: &str,
    head: Option<Head>,
    remote_bytes: Option<Cow<'_, [u8]>>,
    strategy: Option<&str>,
    remote_password: &str,
) -> Result<Plan> {
    if location.len() != 64 || hex::decode(location).is_err() {
        return Err(invalid());
    }
    let (state_digest,state): (Option<String>,Option<Binding<serde::de::IgnoredAny>>) =
        read_state_metadata(conn,"binding")?.unzip();
    let (pending_digest,pending): (Option<String>,Option<Pending<serde::de::IgnoredAny>>) =
        read_state_metadata(conn,"pending")?.unzip();
    let initial = strategy.is_some();
    if !initial && state.as_ref().is_none_or(|s| s.location != location) {
        return Err(CoreError::format("sync.errors.initialRequired"));
    }
    let strategy = strategy.unwrap_or("merge");
    if !["local", "remote", "merge", "merge_remote"].contains(&strategy) {
        return Err(invalid());
    }
    let use_remote_control = matches!(strategy, "remote" | "merge_remote");
    let previous = state
        .as_ref()
        .and_then(|s| s.previous_remote_vmk.as_deref());
    let mut remote = match (&head, remote_bytes) {
        (Some(head), Some(bytes)) => {
            Some(decode_remote_input(bytes, head, vmk, remote_password, previous)?)
        }
        (None, None) => None,
        _ => return Err(invalid()),
    };
    // Do not hold full local copies alongside remote decoding or already-identical records.
    let local = capture_shared(conn, remote.as_ref().map(|(envelope, _, _)| &envelope.document))?;
    let remote_host_name = remote.as_ref().map(|(envelope, _, _)| envelope.host_name.clone())
        .unwrap_or_default();
    config.verify_mac(vmk)?;
    let current_hash = control_hash(config)?;
    let local_change: Option<PasswordChange> = read_state(conn, "password_local")?;
    let local_change = local_change.filter(|change| {
        control_hash(&change.target).ok().as_deref() == Some(current_hash.as_str())
    });
    let mut password_updated = false;
    let mut independent_password_confirmed = false;
    if initial {
        if let Some((_, remote_config, key)) = &remote {
            if let Some(known) = state.as_ref().filter(|state| state.location == location)
                .and_then(|state| state.remote_control_config.as_ref())
            {
                if same_password_family(known, remote_config)? && remote_config.control_revision < known.control_revision {
                    return Err(CoreError::format("sync.errors.controlRollback"));
                }
            }
            if &**key == vmk && same_password_family(config, remote_config)?
                && control_hash(remote_config)? != current_hash
            {
                if state.as_ref().is_some_and(|state| state.location == location && state.head.is_some()) {
                    return Err(CoreError::format("sync.errors.passwordUseNormalSync"));
                }
                if !use_remote_control && config.control_revision <= remote_config.control_revision {
                    return Err(CoreError::format(if config.control_revision < remote_config.control_revision {
                        "sync.errors.controlRollback"
                    } else { "sync.errors.controlConflict" }));
                }
            }
        }
    }
    if !initial {
        let state = state.as_ref().ok_or_else(invalid)?;
        let expected = state.remote_control_hash.as_deref().unwrap_or(&state.control_hash);
        let independent = state.previous_remote_vmk.is_some();
        if state.control_hash != current_hash {
            let change = local_change.as_ref().ok_or_else(|| CoreError::format("sync.errors.localControlChanged"))?;
            change.base.verify_mac(vmk)?;
            let local_base = if independent { state.control_hash.as_str() } else { expected };
            if control_hash(&change.base)? != local_base || !same_password_family(&change.base, config)?
                || config.control_revision <= change.base.control_revision
            {
                return Err(CoreError::format("sync.errors.localControlChanged"));
            }
        }
        if head.is_none() && (state.head.is_some() || pending.is_none()) {
            return Err(CoreError::format("sync.errors.remoteMissing"));
        }
        if let Some(remote_head) = &head {
            check_remote_head_progress(conn, state.head.as_ref(), remote_head, pending.as_ref().map(|p| &p.head))?;
        }
        if let Some((_, remote_config, key)) = &remote {
            let observed = control_hash(remote_config)?;
            if let Some(known) = read_state::<RemotePasswordChange>(conn, "password_remote")? {
                if same_password_family(&known.target, remote_config)? {
                    if remote_config.control_revision < known.target.control_revision {
                        return Err(CoreError::format("sync.errors.controlRollback"));
                    }
                    if remote_config.control_revision == known.target.control_revision
                        && observed != control_hash(&known.target)?
                    {
                        return Err(CoreError::format("sync.errors.controlConflict"));
                    }
                }
            }
            let base = local_change.as_ref().map(|change| &change.base)
                .filter(|base| control_hash(base).ok().as_deref() == Some(expected))
                .or_else(|| state.remote_control_config.as_ref()
                    .filter(|base| control_hash(base).ok().as_deref() == Some(expected)))
                .or_else(|| state.control_config.as_ref()
                    .filter(|base| control_hash(base).ok().as_deref() == Some(expected)))
                .or_else(|| if current_hash == expected { Some(config) } else { None });
            if let Some(base) = base {
                if same_password_family(base, remote_config)? && remote_config.control_revision < base.control_revision {
                    return Err(CoreError::format("sync.errors.controlRollback"));
                }
            }
            if observed != expected && observed != current_hash {
                let base = base.ok_or_else(|| CoreError::format("sync.errors.remoteControlChanged"))?;
                base.verify_mac(if independent { &**key } else { vmk })?;
                if !same_password_family(base, remote_config)?
                    || (!independent && (&**key != vmk || !same_password_family(config, remote_config)?))
                {
                    return Err(CoreError::format("sync.errors.remoteControlChanged"));
                }
                if remote_config.control_revision <= base.control_revision {
                    return Err(CoreError::format("sync.errors.controlConflict"));
                }
                // 同一基准产生的两个新版也不能互相覆盖；只有验证已发布密码后才采用远端配置。
                let conflict = !independent && local_change.is_some();
                write_state(conn, "password_remote", &RemotePasswordChange {
                    target: remote_config.clone(), host_name: remote_host_name.clone(), conflict,
                })?;
                if remote_password.is_empty() {
                    return Err(CoreError::format(if conflict { "sync.errors.passwordConflict" } else { "sync.errors.passwordChanged" }));
                }
                // 独立保险库只确认远端密钥槽，继续用本机原有保险库解锁。
                independent_password_confirmed = independent;
                password_updated = !independent;
            }
        }
    }
    // The remaining envelope is used only for control metadata and the verified key.
    let remote_doc = remote
        .as_mut()
        .map(|(e, _, _)| std::mem::take(&mut e.document))
        .unwrap_or_default();
    // 发布确认丢失后，只有经认证的后继记录证明待发布版本已生效，才能把它当作合并基准。
    let observed_pending = pending.as_ref().filter(|pending| {
        !initial && head.as_ref().is_some_and(|remote| {
            pending.head.generation == remote.generation
                && compare_lineage(&pending.head, remote) == LineageRelation::Confirmed
        })
    });
    let baseline = if !initial && matches!(strategy,"merge"|"merge_remote") {
        if observed_pending.is_some() {
            Some(read_state_document::<Pending>(conn,"pending",pending_digest.as_deref().ok_or_else(invalid)?)?.document)
        } else if let Some(expected)=state_digest.as_deref() {
            Some(read_state_document::<Binding>(conn,"binding",expected)?.baseline)
        } else {None}
    } else {None};
    let (mut result, mut conflicts) = match strategy {
        "remote" if remote.is_none() => return Err(CoreError::format("sync.errors.remoteEmpty")),
        "remote" => (remote_doc.clone(), vec![]),
        "local" => (local.clone(), vec![]),
        _ => merge(baseline.as_ref(), &local, &remote_doc),
    };
    drop(baseline);
    let known = observed_pending.map(|pending| &pending.head)
        .or_else(|| state.as_ref().and_then(|state| state.head.as_ref()));
    let local_sequence = known.and_then(|head| head.lineage.as_ref()).map(|lineage| lineage.sequence);
    let mut lineage_confirmation_required = false;
    if !initial {
        if let (Some(known), Some(remote)) = (known, head.as_ref()) {
            let relation = compare_lineage(known, remote);
            lineage_confirmation_required = relation == LineageRelation::Diverged;
            if relation != LineageRelation::Confirmed {
                let mut needs_choice: BTreeSet<_> = conflicts.into_iter().collect();
                for (key, record) in local.records.iter().chain(remote_doc.records.iter()) {
                    if !same(Some(record), result.records.get(key)) {
                        needs_choice.insert(key.clone());
                    }
                }
                conflicts = needs_choice.into_iter().collect();
                lineage_confirmation_required |= !conflicts.is_empty()
                    || pending.as_ref().is_some_and(|pending| pending.head != *remote);
            }
        }
    }
    // The merge and lineage checks have consumed the baseline; don't keep it through preview preparation.
    drop(state);
    if matches!(strategy, "merge" | "merge_remote") {
        related_conflicts(&local, &remote_doc, &result, &mut conflicts);
    }
    let (target_config, target_vmk) = if use_remote_control || password_updated {
        let (_, remote_config, key) = remote.as_ref()
            .ok_or_else(|| CoreError::format("sync.errors.remoteEmpty"))?;
        if control_hash(remote_config)? != control_hash(config)? {
            if remote_password.is_empty() {
                return Err(CoreError::format("sync.errors.remotePassword"));
            }
            // decode_remote 已用输入密码验证了与该配置一致的 OVB 密钥槽，不重复执行 Argon2。
        }
        (remote_config.clone(), Zeroizing::new(**key))
    } else {
        (config.clone(), Zeroizing::new(*vmk))
    };
    let previous_remote_vmk = remote
        .as_ref()
        .filter(|(_, _, key)| key.as_ref() != target_vmk.as_ref())
        .map(|(_, _, key)| STANDARD.encode(key.as_ref()));
    let remote_control_hash = remote
        .as_ref()
        .map(|(_, cfg, _)| control_hash(cfg))
        .transpose()?;
    let remote_control_config = remote.as_ref().map(|(_, config, _)| config.clone());
    // 重试发布时也要保留首次接入/冲突处理的保护标记，不能因本地已应用而丢失。
    let preserve_previous = initial || lineage_confirmation_required || !conflicts.is_empty()
        || control_hash(&target_config)? != control_hash(config)?
        || remote_control_hash.as_deref() != Some(control_hash(&target_config)?.as_str())
        || pending.as_ref().is_some_and(|p| p.preserve_previous);
    let generation = if initial {
        if use_remote_control || remote.as_ref().is_some_and(|(_, remote_config, key)| {
            &**key == vmk && remote_config.vault_id == config.vault_id
                && control_hash(remote_config).ok().as_deref() == Some(current_hash.as_str())
        }) {
            // 重新接入采用所选远端的代际，不能继承上一次未完成发布的任务。
            head.as_ref().ok_or_else(invalid)?.generation.clone()
        } else {
            Uuid::new_v4().to_string()
        }
    } else {
        pending
            .map(|p| p.head.generation)
            .or_else(|| head.as_ref().map(|h| h.generation.clone()))
            .unwrap_or_else(|| Uuid::new_v4().to_string())
    };
    let mut discarded_bitwarden_rules = BTreeMap::new();
    for (key, record) in &mut result.records {
        if strategy != "remote" && local.records.get(key) == Some(&*record) {
            let count = preserve_legacy_website_rules(record)?;
            if count > 0 { discarded_bitwarden_rules.insert(key.clone(), count); }
        }
    }
    Ok(Plan {
        discarded_bitwarden_rules,
        id: Uuid::new_v4().to_string(),
        location: location.into(),
        initial,
        strategy: strategy.into(),
        generation,
        local_fingerprint: fingerprint(&local)?,
        local_control_hash: control_hash(config)?,
        remote_control_hash,
        remote_control_config,
        local,
        remote: remote_doc,
        result,
        conflicts,
        remote_head: head,
        target_config,
        target_vmk,
        previous_remote_vmk,
        decisions: BTreeMap::new(),
        no_upload: false,
        download_only: false,
        host_name: String::new(),
        remote_host_name,
        preserve_previous,
        s3_preview_etag: None,
        idle_preview_version: None,
        s3_preflight_ready: false,
        s3_protected_parent: None,
        password_updated,
        independent_password_confirmed,
        lineage_confirmation_required,
        legacy_empty_head: false,
        local_sequence,
    })
}

impl Plan {
    pub fn preview_changes(&self, offset: usize, limit: usize) -> Value {
        let limit = limit.clamp(1, 100);
        let conflict_keys: BTreeSet<_> = self.conflicts.iter().collect();
        let keys: BTreeSet<_> = self.local.records.keys().chain(self.remote.records.keys())
            .chain(self.result.records.keys()).chain(self.conflicts.iter()).collect();
        let changed: Vec<_> = keys.into_iter().filter(|key| {
            let local = self.local.records.get(*key);
            conflict_keys.contains(key) || !same(local, self.remote.records.get(*key))
                || !same(local, self.result.records.get(*key))
        }).collect();
        let count = changed.len();
        let offset = offset.min(count.saturating_sub(1) / limit * limit);
        // 只为当前页构造可见元数据，不把整库对比内容一次发送给界面。
        let changes: Vec<_> = changed.into_iter().skip(offset).take(limit).map(|key| {
            let local = self.local.records.get(key);
            let remote = self.remote.records.get(key);
            let result = self.result.records.get(key);
            let conflict = conflict_keys.contains(&key);
            let pending = conflict && !self.decisions.contains_key(key);
            let mut fields: BTreeSet<_> = changed_fields(local, remote).into_iter().collect();
            if !pending {
                fields.extend(changed_fields(local, result));
                fields.extend(changed_fields(remote, result));
            }
            // 两端都不存在并不是“删除”；记录的存在变化由增删标签表达。
            fields.remove("deletion");
            json!({"key":key,"pending":pending,"conflict":conflict,
                "discarded_bitwarden_rules":if pending { None } else { self.discarded_bitwarden_rules.get(key) },
                "local":document_metadata(&self.local,key),
                "remote":document_metadata(&self.remote,key),
                "result":if pending { Value::Null } else { document_metadata(&self.result,key) },
                "local_action":if pending { "pending" } else { record_change(local,result) },
                "remote_action":if pending { "pending" } else { record_change(remote,result) },
                "changed_fields":fields})
        }).collect();
        json!({"plan_id":self.id,"changes":changes,"changes_total":count,"changes_offset":offset})
    }

    pub fn preview(&self) -> Value {
        let conflicts: Vec<_> = self.conflicts.iter().map(|key| {
            let l=self.local.records.get(key); let r=self.remote.records.get(key);
            json!({"key":key,"local":document_metadata(&self.local,key),
                "remote":document_metadata(&self.remote,key),"changed_fields":changed_fields(l,r),
                "local_has_password":self.conflict_password(key, false).is_some(),
                "remote_has_password":self.conflict_password(key, true).is_some(),
                "password_compare":self.password_compare(key)})
        }).collect();
        let page = self.preview_changes(0, 20);
        json!({"plan_id":self.id,"initial":self.initial,"strategy":self.strategy,"local_count":self.local.records.len(),
            "bitwarden_cleanup_count":self.discarded_bitwarden_rules.len(),
            "remote_credentials_changed":self.initial && self.remote_head.is_some()
                && !matches!(self.strategy.as_str(), "remote" | "merge_remote")
                && control_hash(&self.target_config).ok().as_deref() != self.remote_control_hash.as_deref(),
            "password_updated":self.password_updated,"control_revision":self.target_config.control_revision,
            "independent_password_confirmed":self.independent_password_confirmed,
            "lineage_confirmation_required":self.lineage_confirmation_required,
            "local_sequence":self.local_sequence,
            "remote_sequence":self.remote_head.as_ref().and_then(|head| head.lineage.as_ref()).map(|lineage| lineage.sequence),
            "remote_host_name":self.remote_host_name,
            "download_only":self.download_only,
            "remote_count":self.remote.records.len(),"result_count":self.result.records.len(),"conflicts":conflicts,
            "remote_present":self.remote_head.is_some(),"decisions":self.decisions,
            "changes":page["changes"],"changes_total":page["changes_total"],"changes_offset":page["changes_offset"],
            "possible_duplicates":possible_duplicates(&self.result),
            "local_only":self.local.records.keys().filter(|k|!self.remote.records.contains_key(*k)).count(),
            "remote_only":self.remote.records.keys().filter(|k|!self.local.records.contains_key(*k)).count()})
    }

    /// 只告诉界面两端密码是否相同。不保存 hash，也不把密码放进预览。
    fn password_compare(&self, key: &str) -> Option<&'static str> {
        match (self.conflict_password(key, false), self.conflict_password(key, true)) {
            (None, None) => None,
            (Some(_), None) => Some("local_only"),
            (None, Some(_)) => Some("remote_only"),
            (Some(local), Some(remote)) => Some(if local == remote { "same" } else { "different" }),
        }
    }

    pub fn conflict_password(&self, key: &str, remote: bool) -> Option<&str> {
        let document = if remote { &self.remote } else { &self.local };
        let record = document.records.get(key)?;
        let password = if let Some(login) = record.tables.get("login_credentials").and_then(|rows| rows.first()) {
            login["secret"].as_str()
        } else {
            let profile = record.tables.get("server_login_profiles")?.first()?;
            profile["manual_secret"].as_str()
        }?;
        (!password.is_empty()).then_some(password)
    }
    pub fn resolve(&mut self, decisions: BTreeMap<String, String>) -> Result<()> {
        self.s3_preflight_ready = false;
        if decisions.keys().any(|k| !self.conflicts.contains(k))
            || decisions.values().any(|v| v != "local" && v != "remote")
        {
            return Err(invalid());
        }
        self.decisions = decisions;
        for (key, side) in &self.decisions {
            self.discarded_bitwarden_rules.remove(key);
            let source = if side == "local" {
                &self.local
            } else {
                &self.remote
            };
            if let Some(record) = source.records.get(key) {
                let mut selected = record.clone();
                if side == "local" {
                    let count = preserve_legacy_website_rules(&mut selected)?;
                    if count > 0 { self.discarded_bitwarden_rules.insert(key.clone(), count); }
                }
                self.result.records.insert(key.clone(), selected);
                self.result.tombstones.remove(key);
            } else {
                self.result.records.remove(key);
                self.result.tombstones.insert(
                    key.clone(),
                    source.tombstones.get(key).copied().unwrap_or_else(now_ms),
                );
            }
        }
        if matches!(self.strategy.as_str(), "merge" | "merge_remote") {
            // 用户选择的另一端版本可能引入新的依赖；把缺失目标加入下一轮确认。
            related_conflicts(&self.local, &self.remote, &self.result, &mut self.conflicts);
        }
        Ok(())
    }
    pub fn finish(&mut self) -> Result<()> {
        for key in &self.conflicts {
            let side = self
                .decisions
                .get(key)
                .ok_or_else(|| CoreError::format("sync.errors.unresolved"))?;
            // 选择本地后沿用预览里已清理的版本，避免原始记录重新带入无效规则。
            if side == "local" && self.discarded_bitwarden_rules.contains_key(key) {
                continue;
            }
            let source = if side == "local" {
                &self.local
            } else {
                &self.remote
            };
            if let Some(record) = source.records.get(key) {
                self.result.records.insert(key.clone(), record.clone());
                self.result.tombstones.remove(key);
            } else {
                self.result.records.remove(key);
                self.result.tombstones.insert(
                    key.clone(),
                    source.tombstones.get(key).copied().unwrap_or_else(now_ms),
                );
            }
        }
        // 已使用恢复码不能因为选择了旧版本而重新变为可用。
        let mut used = BTreeMap::<(String, String), i64>::new();
        for doc in [&self.local, &self.remote] {
            for (record_key, record) in &doc.records {
                for entry in record
                    .tables
                    .get("recovery_code_entries")
                    .into_iter()
                    .flatten()
                {
                    if let (Some(code), Some(ts)) =
                        (entry["code"].as_str(), entry["used_at_ms"].as_i64())
                    {
                        used.entry((record_key.clone(), code.into()))
                            .and_modify(|v| *v = (*v).max(ts))
                            .or_insert(ts);
                    }
                }
            }
        }
        for (record_key, record) in &mut self.result.records {
            if !record.tables.contains_key("recovery_code_entries") { continue; }
            for index in 0..record.tables["recovery_code_entries"].len() {
                let entry = &record.tables["recovery_code_entries"][index];
                if let Some(ts) = entry["code"]
                    .as_str()
                    .and_then(|c| used.get(&(record_key.clone(), c.into())))
                    .copied()
                {
                    let timestamp = json!(ts);
                    if entry["used_at_ms"] != timestamp {
                        Arc::make_mut(&mut record.tables).get_mut("recovery_code_entries").ok_or_else(invalid)?[index]["used_at_ms"] = timestamp;
                    }
                }
            }
            let last_used = record
                .tables
                .get("recovery_code_entries")
                .into_iter()
                .flatten()
                .filter_map(|entry| entry["used_at_ms"].as_i64())
                .max();
            if let Some(timestamp) = last_used {
                for table in ["items", "recovery_code_items"] {
                    for index in 0..record.tables.get(table).map_or(0, Vec::len) {
                        let row = &record.tables[table][index];
                        let modified = json!(row["updated_at_ms"].as_i64().unwrap_or(0).max(timestamp));
                        if row["updated_at_ms"] != modified {
                            Arc::make_mut(&mut record.tables).get_mut(table).ok_or_else(invalid)?[index]["updated_at_ms"] = modified;
                        }
                    }
                }
            }
        }
        normalize_import_mappings(&mut self.result, &self.local);
        // 远端的历史/恢复码变更未必改变旧版记录修订；为实际变更的本地记录使旧编辑窗口失效。
        // 保留内容原有时间，不把下载时间伪装成用户修改时间。
        for (key, record) in &mut self.result.records {
            if self.local.records.contains_key(key)
                && !same(Some(record), self.local.records.get(key))
            {
                let revision = Uuid::new_v4().to_string();
                for row in Arc::make_mut(&mut record.tables).values_mut().flatten() {
                    if let Some(object) = row.as_object_mut() {
                        if object.contains_key("current_revision") {
                            object.insert("current_revision".into(), json!(revision));
                        }
                    }
                }
            }
        }
        normalize_legacy_ssh_details(&mut self.result)?;
        validate_document(&self.result)?;
        self.no_upload = self.download_only || (self.remote_head.is_some()
            && same_document(&self.result, &self.remote)
            && self
                .remote_head
                .as_ref()
                .is_some_and(|h| h.vault_id == self.target_config.vault_id)
            && self.previous_remote_vmk.is_none()
            && self.remote_control_hash.as_deref() == Some(control_hash(&self.target_config)?.as_str())
            && (!self.initial || matches!(self.strategy.as_str(), "remote" | "merge_remote" | "merge")));
        Ok(())
    }
    pub fn changes_local(&self) -> bool {
        !same_document(&self.local, &self.result)
    }
    pub fn archive(&self) -> Result<(Head, Vec<u8>)> {
        if !valid_host_name(&self.host_name) { return Err(invalid()); }
        let generation = self.generation.clone();
        let revision = Uuid::new_v4().to_string();
        let parent = self.remote_head.as_ref().map(|h| h.revision.clone());
        let lineage = if let Some(previous) = &self.remote_head {
            previous.lineage.as_ref().map(|previous_lineage| {
                let sequence = previous_lineage.sequence + 1;
                if sequence > MAX_SYNC_SEQUENCE {
                    return Err(CoreError::limit("sync revision"));
                }
                let mut recent = previous_lineage.recent.clone();
                if recent.len() == RECENT_REVISIONS {
                    recent.remove(0);
                }
                recent.push(RecentRevision { sequence: previous_lineage.sequence, revision: previous.revision.clone() });
                Ok(HeadLineage { sequence, recent })
            }).transpose()?
        } else {
            (!self.legacy_empty_head).then_some(HeadLineage { sequence: 1, recent: Vec::new() })
        };
        // Plan.result is public: preserve normalization for callers that changed it,
        // but borrow the already-normalized document on the normal prepare/resolve path.
        let mut document = Cow::Borrowed(&self.result);
        for (key,record) in &self.result.records {
            for (index,item) in record.tables.get("items").into_iter().flatten().enumerate() {
                if let Some(text)=normalized_legacy_ssh_item(item)? {
                    let record=document.to_mut().records.get_mut(key).ok_or_else(invalid)?;
                    Arc::make_mut(&mut record.tables).get_mut("items").ok_or_else(invalid)?[index]["details_json"]=json!(text);
                }
            }
        }
        // Feature-version gates prevent older clients from reading or overwriting state they cannot honor.
        let version = document_version(&document);
        let envelope = Envelope {
            format: FORMAT.into(),
            version,
            schema_version: crate::SCHEMA_USER_VERSION,
            generation: generation.clone(),
            revision: revision.clone(),
            parent: parent.clone(),
            vault_json: crate::serialize_config(&self.target_config)?,
            document: document.as_ref(),
            host_name: self.host_name.clone(),
        };
        let plain = Zeroizing::new(encoded(&envelope)?);
        let vault_id = Uuid::parse_str(&self.target_config.vault_id).map_err(|_| invalid())?;
        let archive = crate::build_ovb_file(
            &self.target_vmk,
            &vault_id,
            self.target_config.key_slots.clone(),
            &plain,
        )?;
        drop(plain);
        drop(envelope);
        drop(document);
        if archive.len() > MAX_SYNC_BYTES {
            return Err(CoreError::limit("sync snapshot"));
        }
        let mut head = Head {
            format: FORMAT.into(),
            version,
            vault_id: vault_id.to_string(),
            generation,
            revision,
            parent,
            lineage,
            snapshot: format!(
                "snapshots/credpivot_{}_{}.ovb",
                archive_time(),
                Uuid::new_v4()
            ),
            sha256: digest(&archive),
            mac: String::new(),
        };
        head.mac = sign_head(&head, &self.target_vmk)?;
        Ok((head, archive))
    }
}

fn insert_row(
    conn: &Connection, table: &str, value: &Value,
    columns: &mut Option<BTreeMap<String, String>>,
) -> Result<()> {
    if !TABLES.contains(&table) {
        return Err(invalid());
    }
    let object = value.as_object().ok_or_else(invalid)?;
    let columns = match columns {
        Some(columns) => columns,
        None => {
            let mut stmt = conn.prepare(&format!("PRAGMA table_info({table})"))
                .map_err(|_| CoreError::format("sync.errors.recordSchema"))?;
            let loaded = stmt
                .query_map([], |r| Ok((r.get(1)?, r.get(2)?)))?
                .collect::<std::result::Result<_, _>>()?;
            columns.insert(loaded)
        }
    };
    if object.is_empty() || object.keys().any(|k| !columns.contains_key(k)) {
        return Err(CoreError::format("sync.errors.recordSchema"));
    }
    let mut names = Vec::with_capacity(object.len());
    let mut values = Vec::with_capacity(object.len());
    for (key, value) in object {
        names.push(key.as_str());
        values.push(match value {
            Value::Null => ToSqlOutput::Borrowed(ValueRef::Null),
            Value::Number(n) => ToSqlOutput::Borrowed(ValueRef::Integer(
                n.as_i64().ok_or_else(|| CoreError::format("sync.errors.recordSchema"))?,
            )),
            Value::String(s) => ToSqlOutput::Borrowed(ValueRef::Text(s.as_bytes())),
            Value::Object(o) if o.len() == 1 && o.contains_key("base64") => ToSqlOutput::Owned(SqlValue::Blob(
                STANDARD
                    .decode(o["base64"].as_str().ok_or_else(invalid)?)
                    .map_err(|_| invalid())?,
            )),
            _ => return Err(CoreError::format("sync.errors.recordSchema")),
        });
        let valid_type = matches!(
            (columns[key].as_str(), values.last()),
            (_, Some(ToSqlOutput::Borrowed(ValueRef::Null)))
                | ("TEXT", Some(ToSqlOutput::Borrowed(ValueRef::Text(_))))
                | ("INTEGER", Some(ToSqlOutput::Borrowed(ValueRef::Integer(_))))
                | ("BLOB", Some(ToSqlOutput::Owned(SqlValue::Blob(_))))
        );
        if !valid_type {
            return Err(CoreError::format("sync.errors.recordSchema"));
        }
    }
    let placeholders = vec!["?"; names.len()].join(",");
    // 复用编译后的 SQL；CachedStatement 归还缓存时会清除绑定参数。
    conn.prepare_cached(&format!(
        "INSERT INTO {table} ({}) VALUES ({placeholders})",
        names.join(",")
    )).and_then(|mut stmt| stmt.execute(rusqlite::params_from_iter(values))).map_err(|error| {
        // SQLite 正文可能带字段值；只返回固定分类，不暴露 SQL 或具体数据。
        let key = match error {
            rusqlite::Error::SqliteFailure(code, _) if code.code == rusqlite::ErrorCode::ConstraintViolation => "sync.errors.recordConstraint",
            _ => "sync.errors.recordSchema",
        };
        CoreError::format(key)
    })?;
    Ok(())
}

fn load_rows(conn: &Connection, doc: &Document) -> Result<()> {
    for table in TABLES {
        // 表结构只在本次装载内复用，不跨连接或 Schema 变更缓存。
        let mut columns = None;
        for (key, record) in &doc.records {
            for row in record.tables.get(*table).into_iter().flatten() {
                insert_row(conn, table, row, &mut columns)
                    .map_err(|source| record_error(key, Some(record), source))?;
            }
        }
    }
    Ok(())
}

fn validate_relations(conn: &Connection, doc: &Document) -> Result<()> {
    crate::partitions::validate(conn)?;
    let invalid_group: Option<String> = conn.query_row("SELECT i.id FROM items i WHERE group_id IS NOT NULL AND NOT EXISTS(SELECT 1 FROM credential_groups g WHERE g.id=i.group_id) LIMIT 1",[],|r|r.get(0)).optional()?;
    if let Some(id) = invalid_group {
        let key = format!("item:{id}");
        return Err(record_error(&key, doc.records.get(&key), CoreError::format("sync.errors.relatedGroup")));
    }
    let invalid_auth: Option<String> = conn.query_row(
        "SELECT s.item_id FROM server_login_profiles s JOIN items i ON i.id=s.item_id
         WHERE i.trashed=0 AND (
           (s.linked_login_id IS NOT NULL AND s.linked_login_id<>'' AND
             NOT EXISTS(SELECT 1 FROM login_credentials l JOIN items a ON a.id=l.item_id WHERE l.id=s.linked_login_id AND a.trashed=0))
           OR (s.linked_totp_id IS NOT NULL AND s.linked_totp_id<>'' AND NOT EXISTS(
             SELECT 1 FROM totp_credentials t JOIN items m ON m.id=t.item_id
             WHERE t.id=s.linked_totp_id AND m.trashed=0 AND (s.linked_login_id IS NULL OR s.linked_login_id=''
               OR EXISTS(SELECT 1 FROM credential_links k JOIN login_credentials l ON l.item_id=k.account_item_id
                 WHERE l.id=s.linked_login_id AND k.target_item_id=t.item_id AND k.kind='mfa'))))
           OR (s.linked_ssh_key_id IS NOT NULL AND s.linked_ssh_key_id<>'' AND NOT EXISTS(
             SELECT 1 FROM ssh_keys t JOIN items m ON m.id=t.item_id
             WHERE t.id=s.linked_ssh_key_id AND m.trashed=0 AND (s.linked_login_id IS NULL OR s.linked_login_id=''
               OR EXISTS(SELECT 1 FROM credential_links k JOIN login_credentials l ON l.item_id=k.account_item_id
                 WHERE l.id=s.linked_login_id AND k.target_item_id=t.item_id AND k.kind='ssh_key'))))) LIMIT 1",
        [], |row| row.get(0),
    ).optional()?;
    if let Some(id) = invalid_auth {
        let key = format!("item:{id}");
        return Err(record_error(&key, doc.records.get(&key), CoreError::format("sync.errors.relatedCredential")));
    }
    for (table, columns) in [
        (
            "login_credentials",
            vec![("linked_totp_id", "totp_credentials")],
        ),
        (
            "server_login_profiles",
            vec![
                ("linked_login_id", "login_credentials"),
                ("linked_totp_id", "totp_credentials"),
                ("linked_ssh_key_id", "ssh_keys"),
            ],
        ),
    ] {
        for (column, target) in columns {
            let invalid_link:Option<String>=conn.query_row(&format!("SELECT s.item_id FROM {table} s WHERE {column} IS NOT NULL AND {column}!='' AND NOT EXISTS(SELECT 1 FROM {target} t WHERE t.id=s.{column}) LIMIT 1"),[],|r|r.get(0)).optional()?;
            if let Some(id) = invalid_link {
                let key = format!("item:{id}");
                return Err(record_error(&key, doc.records.get(&key), CoreError::format("sync.errors.relatedCredential")));
            }
        }
    }
    // 新版多 MFA 关联保存在资料 JSON 中，也需要检查引用完整性。
    let ids: BTreeSet<String> = rows(conn, "SELECT id FROM totp_credentials", [])?
        .into_iter()
        .filter_map(|v| v["id"].as_str().map(str::to_string))
        .collect();
    visit_rows(conn, "SELECT id,details_json FROM items", [], |row| {
        let key = format!("item:{}", row["id"].as_str().ok_or_else(invalid)?);
        let details = json_fields(row["details_json"].as_str().ok_or_else(invalid)?, &["linked_mfa_ids"])
            .map_err(|_| invalid())?;
        if let Some(links) = details.get("linked_mfa_ids").and_then(Value::as_array) {
            if links
                .iter()
                .any(|id| id.as_str().is_none_or(|id| !ids.contains(id)))
            {
                return Err(record_error(&key, doc.records.get(&key), CoreError::format("sync.errors.relatedMfa")));
            }
        }
        Ok(())
    })?;
    let mut stmt = conn.prepare("PRAGMA foreign_key_check")?;
    if stmt.query([])?.next()?.is_some() {
        return Err(invalid());
    }
    Ok(())
}

pub fn validate_document(doc: &Document) -> Result<()> {
    if doc.records.len() + doc.tombstones.len() > 100_000 {
        return Err(CoreError::limit("sync records"));
    }
    for (key, record) in &doc.records {
        let checked: Result<()> = (|| {
            let (prefix, id) = key.split_once(':').ok_or_else(invalid)?;
            if Uuid::parse_str(id).is_err() || doc.tombstones.contains_key(key) {
                return Err(invalid());
            }
            let primary = match prefix {
                "item" => "items",
                "group" => "credential_groups",
                "partition" => "partitions",
                _ => return Err(invalid()),
            };
            let root = record
                .tables
                .get(primary)
                .filter(|rows| rows.len() == 1)
                .and_then(|r| r.first())
                .ok_or_else(invalid)?;
            if root["id"].as_str() != Some(id) {
                return Err(invalid());
            }
            for (table, rows) in record.tables.iter() {
                if !TABLES.contains(&table.as_str())
                    || (prefix != "item" && table != primary)
                    || (prefix == "item" && ["credential_groups","partitions"].contains(&table.as_str()))
                {
                    return Err(invalid());
                }
                for row in rows {
                    if table == "items" && row["id"].as_str() != Some(id) {
                        return Err(invalid());
                    }
                    if [
                        "login_credentials",
                        "totp_credentials",
                        "ssh_keys",
                        "recovery_code_items",
                        "server_login_profiles",
                        "passkey_credentials",
                    ]
                    .contains(&table.as_str())
                        && row["item_id"].as_str() != Some(id)
                    {
                        return Err(invalid());
                    }
                    if table == "import_mappings" && row["local_item_id"].as_str() != Some(id) {
                        return Err(invalid());
                    }
                    if table == "credential_links" && row["account_item_id"].as_str() != Some(id) {
                        return Err(invalid());
                    }
                    if table == "trashed_credential_links" && row["owner_item_id"].as_str() != Some(id) {
                        return Err(invalid());
                    }
                    if table == "server_stale_auth" && !record.tables.get("server_login_profiles").into_iter().flatten()
                        .any(|profile| profile["id"].as_str() == row["profile_id"].as_str()) {
                        return Err(invalid());
                    }
                    if [
                        "password_history",
                        "password_candidates",
                        "recovery_code_entries",
                    ]
                    .contains(&table.as_str())
                    {
                        let (parent, column) = if table == "recovery_code_entries" {
                            ("recovery_code_items", "recovery_id")
                        } else {
                            ("login_credentials", "credential_id")
                        };
                        if !record
                            .tables
                            .get(parent)
                            .into_iter()
                            .flatten()
                            .any(|p| p["id"] == row[column])
                        {
                            return Err(invalid());
                        }
                    }
                    if table == "items" {
                        let text = row["details_json"].as_str().ok_or_else(invalid)?;
                        let details: crate::credential_management::ItemDetails = if row["kind"] == "ssh_key" {
                            crate::credential_management::decode_ssh_details(text)
                        } else {
                            serde_json::from_str(text).map_err(|_| invalid())
                        }.map_err(|_| CoreError::format("sync.errors.invalidDetails"))?;
                        crate::ssh_git::normalize_rules(&details.ssh_git_rules)?;
                        if let Some(identity) = details.ssh_git_identity { identity.normalized()?; }
                        crate::website_rules::validate_website_settings(&details.uris, details.website_matching_enabled.unwrap_or(true))
                            .map_err(|_| CoreError::format("sync.errors.invalidWebsiteRules"))?;
                    }
                    if table == "totp_credentials" {
                        // 校验已入库参数，不把种子重新当作待添加的 URI 解析；与实际生成验证码共用规则。
                        let secret = row["secret_base32"].as_str()
                            .ok_or_else(|| CoreError::format("sync.errors.invalidMfaSecret"))?;
                        crate::totp::validate_base32_secret(secret)
                            .map_err(|_| CoreError::format("sync.errors.invalidMfaSecret"))?;
                        let algorithm = row["totp_algorithm"].as_str()
                            .and_then(|v| crate::totp::algorithm_from_name(v).ok())
                            .ok_or_else(|| CoreError::format("sync.errors.invalidMfaAlgorithm"))?;
                        let digits = row["totp_digits"].as_u64().and_then(|v| usize::try_from(v).ok())
                            .ok_or_else(|| CoreError::format("sync.errors.invalidMfaParameters"))?;
                        let period = row["totp_period"].as_u64()
                            .ok_or_else(|| CoreError::format("sync.errors.invalidMfaParameters"))?;
                        crate::totp::validate_totp_stored_params(&crate::totp::TotpStoredParams {
                            secret_base32: secret.into(), algorithm, digits, period,
                        }).map_err(|_| CoreError::format("sync.errors.invalidMfaParameters"))?;
                    }
                    if table == "ssh_keys" || table == "passkey_credentials" {
                        let field = if table == "ssh_keys" {
                            "private_key_seed"
                        } else {
                            "private_key"
                        };
                        let key = Zeroizing::new(
                            STANDARD
                                .decode(row[field]["base64"].as_str().ok_or_else(invalid)?)
                                .map_err(|_| CoreError::format("sync.errors.invalidKey"))?,
                        );
                        if key.len() != 32 || (table == "ssh_keys" && row.get("is_default").is_some()) {
                            return Err(CoreError::format("sync.errors.invalidKey"));
                        }
                        if table == "passkey_credentials"
                            && p256::ecdsa::SigningKey::from_slice(&key).is_err()
                        {
                            return Err(CoreError::format("sync.errors.invalidKey"));
                        }
                    }
                }
            }
            Ok(())
        })();
        checked.map_err(|source| record_error(key, Some(record), source))?;
    }
    // 只用内存库校验结构和约束，任何失败都不能影响正在使用的保险库。
    let conn = Connection::open_in_memory()?;
    conn.execute_batch("PRAGMA temp_store=MEMORY;")?;
    crate::initialize_schema(&conn)?;
    conn.execute("INSERT INTO sync_state VALUES ('applying','1')", [])?;
    conn.execute("DELETE FROM partitions",[])?;
    load_rows(&conn, doc)?;
    validate_relations(&conn, doc)
}

fn apply_contents(tx: &Connection, doc: &Document) -> Result<()> {
    tx.execute(
        "INSERT OR REPLACE INTO sync_state VALUES ('applying','1')",
        [],
    )?;
    let selected: Option<String> = tx
        .query_row(
            "SELECT id FROM ssh_keys WHERE is_default=1 LIMIT 1",
            [],
            |r| r.get(0),
        )
        .optional()?;
    for table in TABLES.iter().rev() {
        tx.execute(&format!("DELETE FROM {table}"), [])?;
    }
    load_rows(&tx, doc)?;
    if let Some(id) = selected {
        tx.execute("UPDATE ssh_keys SET is_default=1 WHERE id=?1", [id])?;
    }
    tx.execute(
        "DELETE FROM local_usage WHERE item_id NOT IN (SELECT id FROM items)",
        [],
    )?;
    tx.execute("DELETE FROM sync_tombstones", [])?;
    for (key, ts) in &doc.tombstones {
        tx.execute(
            "INSERT INTO sync_tombstones VALUES (?1,?2)",
            params![key, ts],
        )?;
    }
    validate_relations(&tx, doc)?;
    crate::mark_restore_dirty(&tx)?;
    tx.execute("DELETE FROM sync_state WHERE key='applying'", [])?;
    Ok(())
}

pub fn apply_document(conn: &Connection, doc: &Document) -> Result<()> {
    validate_document(doc)?;
    let tx = conn.unchecked_transaction()?;
    apply_contents(&tx, doc)?;
    tx.commit()?;
    Ok(())
}

pub fn guarded_write(conn:&Connection, versions:Option<(i64,i64)>) -> Result<rusqlite::Transaction<'_>> {
    let Some(expected)=versions else {return Ok(conn.unchecked_transaction()?)};
    let tx=rusqlite::Transaction::new_unchecked(conn,rusqlite::TransactionBehavior::Immediate)?;
    let actual=tx.query_row("SELECT (SELECT data_version FROM pragma_data_version),total_changes()",[],
        |row|Ok((row.get::<_,i64>(0)?,row.get::<_,i64>(1)?)))?;
    if actual!=expected {return Err(CoreError::format("sync.errors.localChanged"));}
    Ok(tx)
}
pub fn apply_plan(conn: &Connection, plan: &Plan, head: &Head) -> Result<()> {
    apply_plan_guarded(conn,plan,head,None)
}
pub fn apply_plan_guarded(conn:&Connection,plan:&Plan,head:&Head,versions:Option<(i64,i64)>)->Result<()> {
    validate_document(&plan.result)?;
    let tx = guarded_write(conn,versions)?;
    apply_contents(&tx, &plan.result)?;
    store_applied(&tx, plan, head)?;
    tx.commit()?;
    Ok(())
}

/// Same-vault no-upload application needs no newly encrypted snapshot or pending publication.
pub fn apply_current_guarded(conn:&Connection,plan:&Plan,versions:Option<(i64,i64)>)->Result<()> {
    if !plan.no_upload {return Err(invalid());}
    validate_document(&plan.result)?;
    let tx=guarded_write(conn,versions)?;
    apply_contents(&tx,&plan.result)?;
    store_current_contents(&tx,plan)?;
    tx.commit()?;
    Ok(())
}

pub fn store_applied(conn: &Connection, plan: &Plan, published_head: &Head) -> Result<()> {
    if plan.download_only { return store_current_contents(conn, plan); }
    let old: Option<Binding<serde::de::IgnoredAny>> = read_state(conn,"binding")?;
    if let Some(head) = old.as_ref().and_then(|state| state.head.as_ref()) {
        remember_head(conn, head)?;
    }
    if let Some(head) = &plan.remote_head {
        remember_head(conn, head)?;
    }
    let state = Binding {
        location: plan.location.clone(),
        head: plan.remote_head.clone(),
        baseline: &plan.remote,
        control_hash: control_hash(&plan.target_config)?,
        remote_control_hash: plan.remote_control_hash.clone(),
        control_config: Some(plan.target_config.clone()),
        remote_control_config: plan.remote_control_config.clone(),
        last_synced_ms: old.map(|s| s.last_synced_ms).unwrap_or(0),
        previous_remote_vmk: plan.previous_remote_vmk.clone(),
        host_name: plan.remote_host_name.clone(),
    };
    write_state(conn, "binding", &state)?;
    if plan.independent_password_confirmed {
        conn.execute("DELETE FROM sync_state WHERE key='password_remote'", [])?;
    }
    write_state(
        conn,
        "pending",
        &Pending {
            head: published_head.clone(),
            document: &plan.result,
            host_name: plan.host_name.clone(),
            preserve_previous: plan.preserve_previous,
            s3_protected_parent: plan.s3_protected_parent.clone(),
            drive_upload: None,
        },
    )
}
pub fn store_pending(conn: &Connection, plan: &Plan, head: &Head) -> Result<()> {
    store_pending_guarded(conn,plan,head,None)
}
pub fn store_pending_guarded(conn:&Connection,plan:&Plan,head:&Head,versions:Option<(i64,i64)>)->Result<()> {
    let tx = guarded_write(conn,versions)?;
    store_applied(&tx, plan, head)?;
    tx.commit()?;
    Ok(())
}
/// 发布和确认都绑定当前控制配置及待上传任务，不能继续使用改密/安全重建前的快照。
/// 返回待上传任务的历史保护标记，不能仅由界面参数决定是否保留旧远端版本。
pub fn authorize_publish(conn: &Connection, config: &CpvcConfig, location: &str, head: &Head) -> Result<bool> {
    let awaiting: bool = conn.query_row(
        "SELECT EXISTS(SELECT 1 FROM sync_state WHERE key='password_remote')", [], |row| row.get(0),
    )?;
    if awaiting { return Err(CoreError::format("sync.errors.passwordChanged")); }
    // 每个网络步骤都会检查；只取控制字段，避免反复反序列化整库基线和待上传文档。
    let state: Option<(String, String)> = conn.query_row(
        "SELECT json_extract(value,'$.location'),json_extract(value,'$.control_hash') FROM sync_state WHERE key='binding'",
        [], |row| Ok((row.get(0)?, row.get(1)?)),
    ).optional()?;
    let (bound_location, expected_control) = state.ok_or_else(invalid)?;
    if bound_location != location {
        return Err(CoreError::Conflict);
    }
    if expected_control != control_hash(config)? {
        return Err(CoreError::format("sync.errors.localControlChanged"));
    }
    let pending: Option<(String, bool)> = conn.query_row(
        "SELECT json_extract(value,'$.head'),COALESCE(json_extract(value,'$.preserve_previous'),0) FROM sync_state WHERE key='pending'",
        [], |row| Ok((row.get(0)?, row.get(1)?)),
    ).optional()?;
    let (pending, preserve_previous) = pending.ok_or_else(invalid)?;
    let pending: Head = serde_json::from_str(&pending).map_err(|_| invalid())?;
    if pending != *head {
        return Err(CoreError::Conflict);
    }
    Ok(preserve_previous)
}

/// Only control fields from the encrypted pending row; never deserialize its whole document.
pub fn s3_pending(conn: &Connection, location: &str) -> Result<Option<(Head, Option<Head>, Option<String>)>> {
    let fields: Option<(String, Option<String>, Option<String>)> = conn.query_row(
        "SELECT json_extract(p.value,'$.head'), json_extract(b.value,'$.head'),
                json_extract(p.value,'$.s3_protected_parent')
         FROM sync_state p JOIN sync_state b ON b.key='binding'
         WHERE p.key='pending' AND json_extract(b.value,'$.location')=?1", [location],
        |r| Ok((r.get(0)?, r.get(1)?, r.get(2)?))).optional()?;
    fields.map(|(head, previous, marker)| Ok((serde_json::from_str(&head).map_err(|_| invalid())?,
        previous.map(|h| serde_json::from_str(&h).map_err(|_| invalid())).transpose()?, marker))).transpose()
}

pub fn remember_drive_upload(conn: &Connection, upload: &DriveUpload) -> Result<()> {
    let valid_id = |id: &str| !id.is_empty() && id.len() <= 128
        && id.bytes().all(|c| c.is_ascii_alphanumeric() || c == b'-' || c == b'_');
    let ids = [Some(upload.slot.as_str()), Some(upload.snapshot_id.as_str()), Some(upload.next_id.as_str()), upload.metadata_id.as_deref()];
    let ids: Vec<_> = ids.into_iter().flatten().collect();
    if ids.iter().any(|id| !valid_id(id)) || ids.iter().collect::<BTreeSet<_>>().len() != ids.len() {
        return Err(invalid());
    }
    // 发布授权与这个写入由 Agent 在同一个保险库锁内处理。一个 head 始终对应同一次上传。
    let updated = conn.execute(
        "UPDATE sync_state SET value=json_set(value,'$.drive_upload',json(?1))
         WHERE key='pending' AND (json_extract(value,'$.drive_upload') IS NULL
           OR json_extract(value,'$.drive_upload')=json(?1))
           AND (json_type(value,'$.head.lineage') IS NULL OR json_extract(?1,'$.metadata_id') IS NOT NULL)",
        [serde_json::to_string(upload).map_err(|_| invalid())?],
    )?;
    if updated != 1 { return Err(CoreError::Conflict); }
    Ok(())
}
pub fn acknowledge(conn: &Connection, config: &CpvcConfig, location: &str, head: &Head) -> Result<()> {
    let tx = conn.unchecked_transaction()?;
    authorize_publish(&tx, config, location, head)?;
    let mut state = binding(&tx)?.ok_or_else(invalid)?;
    if state.location != location {
        return Err(CoreError::Conflict);
    }
    let pending: Pending = read_state(&tx, "pending")?.ok_or_else(invalid)?;
    if pending.head != *head {
        return Err(CoreError::Conflict);
    }
    if let Some(previous) = &state.head {
        remember_head(&tx, previous)?;
    }
    remember_head(&tx, head)?;
    state.head = Some(head.clone());
    state.baseline = pending.document;
    write_state(&tx, "download_local_changes", &false)?;
    state.host_name = pending.host_name;
    state.last_synced_ms = now_ms();
    state.previous_remote_vmk = None;
    state.remote_control_hash = Some(state.control_hash.clone());
    state.control_config = Some(config.clone());
    state.remote_control_config = Some(config.clone());
    write_state(&tx, "binding", &state)?;
    tx.execute("DELETE FROM sync_state WHERE key='pending'", [])?;
    clear_password_changes(&tx)?;
    tx.commit()?;
    Ok(())
}
pub fn acknowledge_observed(conn: &Connection, config: &CpvcConfig, location: &str, head: &Head) -> Result<bool> {
    let pending: Option<Pending> = read_state(conn, "pending")?;
    if pending.as_ref().is_some_and(|p| p.head == *head) {
        acknowledge(conn, config, location, head)?;
        return Ok(true);
    }
    Ok(false)
}
pub fn store_current(conn: &Connection, plan: &Plan) -> Result<()> {
    store_current_guarded(conn,plan,None)
}
pub fn store_current_guarded(conn:&Connection,plan:&Plan,versions:Option<(i64,i64)>)->Result<()> {
    store_current_guarded_with(conn, plan, versions, |_| Ok(()))
}

pub fn store_current_guarded_with(
    conn: &Connection,
    plan: &Plan,
    versions: Option<(i64, i64)>,
    after_store: impl FnOnce(&Connection) -> Result<()>,
) -> Result<()> {
    let tx = guarded_write(conn, versions)?;
    store_current_contents(&tx, plan)?;
    after_store(&tx)?;
    tx.commit()?;
    Ok(())
}

fn store_current_contents(conn: &Connection, plan: &Plan) -> Result<()> {
    let state = Binding {
        location: plan.location.clone(),
        head: plan.remote_head.clone(),
        baseline: &plan.remote,
        control_hash: control_hash(&plan.target_config)?,
        remote_control_hash: plan.remote_control_hash.clone(),
        control_config: Some(plan.target_config.clone()),
        remote_control_config: plan.remote_control_config.clone(),
        last_synced_ms: now_ms(),
        // 仅下载合并独立保险库后，下次仍需能够解密尚未被本机重发的远端快照。
        previous_remote_vmk: if plan.download_only { plan.previous_remote_vmk.clone() } else { None },
        host_name: plan.remote_host_name.clone(),
    };
    if let Some(previous) = read_state::<Binding<serde::de::IgnoredAny>>(conn,"binding")?.and_then(|state|state.head) {
        remember_head(conn, &previous)?;
    }
    if let Some(head) = &plan.remote_head {
        remember_head(conn, head)?;
    }
    write_state(conn, "binding", &state)?;
    let retained = plan.download_only && (!same_document(&plan.result, &plan.remote)
        || state.remote_control_hash.as_deref() != Some(state.control_hash.as_str()));
    write_state(conn, "download_local_changes", &retained)?;
    conn.execute("DELETE FROM sync_state WHERE key='pending'", [])?;
    if plan.download_only {
        if plan.password_updated || plan.independent_password_confirmed {
            conn.execute("DELETE FROM sync_state WHERE key='password_remote'", [])?;
        }
    } else { clear_password_changes(conn)?; }
    Ok(())
}

pub use crate::sync_backup_retention::BackupUsage;

#[derive(Debug)]
pub struct LocalSyncBackup {
    pub path: String,
    pub sha256: String,
    pub bytes: u64,
    /// None means the archive was verified but usage could not be measured.
    pub usage: Option<BackupUsage>,
}

/// 本地替换前的独立归档；保留既有数据库快照格式，现有 CLI 也能恢复。
pub fn backup(dir: &Path, vmk: &Zeroizing<[u8; 32]>) -> Result<String> {
    backup_with_retention(dir, vmk).map(|backup| backup.path)
}

pub fn backup_with_retention(dir: &Path, vmk: &Zeroizing<[u8; 32]>) -> Result<LocalSyncBackup> {
    backup_with_observer(dir, vmk, || {})
}

/// Passive local diagnostics: observers receive no data, keys, identifiers or paths.
pub fn backup_with_observer(
    dir: &Path, vmk: &Zeroizing<[u8; 32]>, mut sample: impl FnMut(),
) -> Result<LocalSyncBackup> {
    let config = crate::read_vault_json(dir)?;
    config.verify_mac(vmk)?;
    let mut snapshot = crate::snapshot::PreparedSnapshot::from_dir(dir, vmk)?;
    sample();
    let id = Uuid::parse_str(&config.vault_id).map_err(|_| invalid())?;
    let bytes = crate::ovb1::build_ovb_file_with(vmk, &id, config.key_slots.clone(),
        snapshot.len(), |output| snapshot.write_to(output))?;
    let (header, aad, cipher) = crate::ovb1::parse_ovb_with_aad_ref(&bytes)?;
    let verified = Zeroizing::new(crate::decrypt_snapshot(vmk, &header, aad, cipher)?);
    sample();
    if !snapshot.matches(&verified)? {
        return Err(CoreError::Auth);
    }
    drop(verified); drop(snapshot);
    let backup_dir = dir.join("sync-backups");
    match std::fs::symlink_metadata(&backup_dir) {
        Ok(meta) if meta.is_dir() => (),
        Err(e) if e.kind() == std::io::ErrorKind::NotFound => (),
        _ => return Err(CoreError::io("sync.errors.backup")),
    }
    let path = backup_dir.join(format!(
        "credpivot_{}_{}.ovb",
        archive_time(),
        Uuid::new_v4()
    ));
    crate::write_file_atomic(&path, &bytes)?;
    let on_disk_digest = {
        use std::io::Read;
        let mut file=std::fs::File::open(&path).map_err(|_|CoreError::io("sync.errors.backup"))?;
        // Keep the verification buffer off the thread stack, including in Debug builds.
        let mut hash=Sha256::new(); let mut buf=vec![0u8;64*1024]; let mut left=bytes.len();
        sample();
        while left>0 {
            let want=left.min(buf.len());
            let n=file.read(&mut buf[..want]).map_err(|_|CoreError::io("sync.errors.backup"))?;
            if n==0 {return Err(CoreError::Auth);} hash.update(&buf[..n]); left-=n;
        }
        if file.read(&mut buf[..1]).map_err(|_|CoreError::io("sync.errors.backup"))?!=0 {return Err(CoreError::Auth);}
        hex::encode(hash.finalize())
    };
    if on_disk_digest != digest(&bytes) {
        return Err(CoreError::Auth);
    }
    // Never rotate history before the replacement has passed on-disk verification.
    let usage = crate::sync_backup_retention::retain_verified(&path).ok();
    Ok(LocalSyncBackup { path: path.to_string_lossy().into_owned(), sha256: on_disk_digest,
        bytes: bytes.len() as u64, usage })
}

/// WebDAV OVB 同样支持独立恢复；不可将同步对象当作数据库文件直接覆盖。
pub(crate) fn unpack_sync_snapshot(
    plain: &[u8],
    dir: &Path,
    vmk: &Zeroizing<[u8; 32]>,
) -> Result<()> {
    let envelope: Envelope = serde_json::from_slice(plain).map_err(|_| invalid())?;
    unpack_sync_envelope(&envelope, dir, vmk)
}

fn unpack_sync_envelope(envelope: &Envelope, dir: &Path, vmk: &Zeroizing<[u8; 32]>) -> Result<()> {
    if envelope.format != FORMAT
        || !(1..=MAX_VERSION).contains(&envelope.version)
        || envelope.schema_version != crate::SCHEMA_USER_VERSION
        || !valid_host_name(&envelope.host_name)
        || (envelope.version < PRF_VERSION && has_prf_keys(&envelope.document))
        || (envelope.version < WEBSITE_MATCHING_VERSION && has_website_matching_state(&envelope.document))
    {
        return Err(invalid());
    }
    let config = crate::parse_config(&envelope.vault_json)?;
    config.verify_mac(vmk)?;
    validate_document(&envelope.document)?;
    crate::write_vault_json_atomic(dir, &config)?;
    let id = Uuid::parse_str(&config.vault_id).map_err(|_| invalid())?;
    crate::local_db::init_database(dir, vmk, &id)?;
    let db = crate::open_database(dir, vmk)?;
    apply_document(&db, &envelope.document)
}

pub fn restore_with_vmk(bytes: &[u8], dir: &Path, vmk: &Zeroizing<[u8; 32]>) -> Result<()> {
    crate::ensure_empty_target(dir)?;
    let (head, aad, cipher) = crate::ovb1::parse_ovb_with_aad_ref(bytes)?;
    let plain = Zeroizing::new(crate::decrypt_snapshot(vmk, &head, aad, cipher)?);
    unpack_sync_snapshot(&plain, dir, vmk)?;
    crate::verify_database(dir, vmk)
}

#[cfg(test)]
mod data_flow_tests {
    use super::*;

    // Preserve the pre-streaming reader as an independent ordering/normalization oracle.
    fn legacy_capture(conn: &Connection) -> Result<Document> {
        let tx = conn.unchecked_transaction()?;
        let mut doc = Document::default();
        for (table, prefix) in [("partitions", "partition"), ("credential_groups", "group")] {
            for row in rows(&tx, &format!("SELECT * FROM {table} ORDER BY id"), [])? {
                let id = row["id"].as_str().ok_or_else(invalid)?;
                doc.records.insert(format!("{prefix}:{id}"), Record {
                    tables: Arc::new(BTreeMap::from([(table.into(), vec![row])])),
                });
            }
        }
        for mut item in rows(&tx, "SELECT * FROM items ORDER BY id", [])? {
            let id = item["id"].as_str().ok_or_else(invalid)?.to_string();
            if let Some(text) = normalized_legacy_ssh_item(&item)? { item["details_json"] = json!(text); }
            let mut tables = BTreeMap::from([("items".into(), vec![item])]);
            for table in &TABLES[3..] {
                let sql = match *table {
                    "password_history" | "password_candidates" => format!("SELECT * FROM {table} WHERE credential_id IN (SELECT id FROM login_credentials WHERE item_id=?1) ORDER BY id"),
                    "recovery_code_entries" => format!("SELECT * FROM {table} WHERE recovery_id IN (SELECT id FROM recovery_code_items WHERE item_id=?1) ORDER BY id"),
                    "import_mappings" => "SELECT * FROM import_mappings WHERE local_item_id=?1 ORDER BY source_namespace,source_item_id".into(),
                    "passkey_credentials" => format!("SELECT * FROM {table} WHERE item_id=?1 ORDER BY credential_id"),
                    "credential_links" => "SELECT * FROM credential_links WHERE account_item_id=?1 ORDER BY target_item_id, kind".into(),
                    "trashed_credential_links" => "SELECT * FROM trashed_credential_links WHERE owner_item_id=?1 ORDER BY account_item_id, target_item_id, kind".into(),
                    "server_stale_auth" => "SELECT * FROM server_stale_auth WHERE profile_id IN (SELECT id FROM server_login_profiles WHERE item_id=?1) ORDER BY profile_id".into(),
                    _ => format!("SELECT * FROM {table} WHERE item_id=?1 ORDER BY id"),
                };
                let mut values = rows(&tx, &sql, [&id])?;
                if *table == "ssh_keys" {
                    for row in &mut values { row.as_object_mut().ok_or_else(invalid)?.remove("is_default"); }
                }
                if *table == "passkey_credentials" { crate::passkey::omit_absent_prf_keys(&mut values); }
                if !values.is_empty() { tables.insert(table.to_string(), values); }
            }
            doc.records.insert(format!("item:{id}"), Record { tables: Arc::new(tables) });
        }
        for row in rows(&tx, "SELECT record_key,deleted_at_ms FROM sync_tombstones ORDER BY record_key", [])? {
            let key = row["record_key"].as_str().ok_or_else(invalid)?;
            if !doc.records.contains_key(key) {
                doc.tombstones.insert(key.into(), row["deleted_at_ms"].as_i64().ok_or_else(invalid)?);
            }
        }
        tx.commit()?;
        Ok(doc)
    }

    fn populate(conn: &Connection) {
        crate::initialize_schema(conn).unwrap();
        for name in ["z", "a", "中文\n\"quoted\""] {
            crate::insert_login_credential(conn, "https://example.invalid", name, "synthetic").unwrap();
        }
        conn.execute("INSERT INTO credential_groups(id,name,scope,created_at_ms) VALUES (?1,'group','login',1)",
            [Uuid::new_v4().to_string()]).unwrap();
    }

    #[test]
    fn streamed_document_matches_legacy_bytes_and_tracks_changes() {
        let conn = Connection::open_in_memory().unwrap();
        populate(&conn);
        // Exercise escaping/buffer boundaries and a stale tombstone shadowed by a live row.
        conn.execute("UPDATE items SET details_json=?1", [json!({"notes":format!("{}中文\n\u{0}\\\"", "x".repeat(65537))}).to_string()]).unwrap();
        let id: String = conn.query_row("SELECT id FROM items ORDER BY id LIMIT 1", [], |r| r.get(0)).unwrap();
        for key in [format!("item:{id}"), "item:deleted".into(), "partition:deleted".into()] {
            conn.execute("INSERT INTO sync_tombstones(record_key,deleted_at_ms) VALUES (?1,7)", [key]).unwrap();
        }
        let reference = legacy_capture(&conn).unwrap();
        let expected = serde_json::to_vec(&reference).unwrap();
        let mut streamed = Vec::new();
        write_captured_document(&conn, &mut streamed).unwrap();
        assert_eq!(streamed, expected);
        assert_eq!(serde_json::to_vec(&capture(&conn).unwrap()).unwrap(), expected);
        assert_eq!(fingerprint_connection(&conn).unwrap(), digest(&expected));
        let shared = capture_shared(&conn, Some(&reference)).unwrap();
        for (key, record) in &shared.records {
            assert!(Arc::ptr_eq(&record.tables, &reference.records[key].tables));
        }
        conn.execute("UPDATE items SET updated_at_ms=updated_at_ms+1 WHERE id=?1", [&id]).unwrap();
        let changed = capture_shared(&conn, Some(&reference)).unwrap();
        let key = format!("item:{id}");
        assert!(same(changed.records.get(&key), reference.records.get(&key)));
        assert!(!Arc::ptr_eq(&changed.records[&key].tables, &reference.records[&key].tables));
        assert_ne!(fingerprint_connection(&conn).unwrap(), digest(&expected));
    }

    #[test]
    fn streamed_reader_keeps_one_snapshot_and_releases_failed_reads() {
        // Synthetic WAL database only: a second writer changes data mid-read.
        let dir = tempfile::tempdir().unwrap();
        let path = dir.path().join("synthetic.db");
        let conn = Connection::open(&path).unwrap();
        populate(&conn);
        conn.execute_batch("PRAGMA journal_mode=WAL;").unwrap();
        let writer = Connection::open(&path).unwrap();
        let expected = legacy_capture(&conn).unwrap();
        let mut changed = false;
        let mut observed = Document::default();
        observed.tombstones = visit_document(&conn, |key, record| {
            if !changed {
                writer.execute_batch("BEGIN; UPDATE items SET title='concurrent'; INSERT INTO sync_tombstones VALUES ('item:concurrent',1); COMMIT;").unwrap();
                changed = true;
            }
            observed.records.insert(key, record);
            Ok(())
        }).unwrap();
        assert!(observed == expected);
        assert_ne!(fingerprint_connection(&conn).unwrap(), fingerprint(&expected).unwrap());
        assert!(visit_document(&conn, |_, _| Err(CoreError::Conflict)).is_err());
        assert!(conn.is_autocommit());
        assert!(fingerprint_connection(&conn).is_ok());
    }

    #[test]
    fn borrowed_comparison_matches_original_semantics() {
        let mut values = vec![Value::Null, json!(true), json!(1), json!([1,2]), json!("text"), json!({}),
            json!({"title":"one"}), json!({"title":"one","current_revision":"a","created_at_ms":1}),
            json!({"title":"one","updated_at_ms":9}), json!({"details_json":"{\"a\":1,\"b\":2}"}),
            json!({"details_json":" { \"b\":2, \"a\":1 } "}), json!({"details_json":"not-json"}),
            json!({"details_json":"null"}), json!({"details_json":null}), json!({"details_json":"\"text\""}),
            json!({"details_json":"text"}), json!({"codes_json":"[1,2]"}), json!({"codes_json":"[2,1]"})];
        values.push(json!({"details_json":json!({"notes":"x".repeat(65537)}).to_string(),"updated_at_ms":1}));
        values.push(json!({"details_json":json!({"notes":"x".repeat(65537)}).to_string(),"updated_at_ms":2}));
        let record = |row: &Value| Record { tables: Arc::new(BTreeMap::from([("items".into(), vec![row.clone()])])) };
        for a in &values { for b in &values {
            let (a, b) = (record(a), record(b));
            assert_eq!(same(Some(&a), Some(&b)), semantic_record(&a) == semantic_record(&b));
        }}
        let a = record(&json!({}));
        assert!(same(None, None));
        assert!(!same(Some(&a), None));
        let mut b = a.clone();
        Arc::make_mut(&mut b.tables).insert("other".into(), vec![]);
        assert!(!same(Some(&a), Some(&b)));
    }

    #[test]
    fn recovery_usage_only_detaches_when_values_change_and_never_reenables_codes() {
        let conn = Connection::open_in_memory().unwrap();
        crate::initialize_schema(&conn).unwrap();
        let item = Uuid::new_v4().to_string();
        let recovery = Uuid::new_v4().to_string();
        conn.execute("INSERT INTO items(id,kind,title,current_revision,created_at_ms,updated_at_ms) VALUES (?1,'recovery_codes','synthetic',?2,1,10)", params![item,Uuid::new_v4().to_string()]).unwrap();
        conn.execute("INSERT INTO recovery_code_items(id,item_id,service_name,codes_json,current_revision,created_at_ms,updated_at_ms) VALUES (?1,?2,'synthetic','[]',?3,1,10)", params![recovery,item,Uuid::new_v4().to_string()]).unwrap();
        conn.execute("INSERT INTO recovery_code_entries(id,recovery_id,code,used_at_ms,position) VALUES (?1,?2,'synthetic-code',10,0)", params![Uuid::new_v4().to_string(),recovery]).unwrap();
        let material = crate::create_vault_config("synthetic").unwrap();
        let mut plan = prepare(&conn,&material.config,&material.vmk,&"a".repeat(64),None,None,Some("local"),"").unwrap();
        let key = format!("item:{item}");
        plan.finish().unwrap();
        assert!(Arc::ptr_eq(&plan.local.records[&key].tables, &plan.result.records[&key].tables));
        // Selecting an older remote state must not undo the known used timestamp.
        plan.remote = plan.local.clone();
        Arc::make_mut(&mut plan.remote.records.get_mut(&key).unwrap().tables)
            .get_mut("recovery_code_entries").unwrap()[0]["used_at_ms"] = Value::Null;
        plan.result = plan.remote.clone();
        let remote_before = fingerprint(&plan.remote).unwrap();
        plan.finish().unwrap();
        assert_eq!(plan.result.records[&key].tables["recovery_code_entries"][0]["used_at_ms"], json!(10));
        assert_eq!(fingerprint(&plan.remote).unwrap(), remote_before);
        assert!(!Arc::ptr_eq(&plan.remote.records[&key].tables, &plan.result.records[&key].tables));
    }

    #[test]
    fn owned_decoder_keeps_password_previous_key_and_authentication_behavior() {
        let conn = Connection::open_in_memory().unwrap();
        populate(&conn);
        let material = crate::create_vault_config("synthetic").unwrap();
        let plan = prepare(&conn,&material.config,&material.vmk,&"a".repeat(64),None,None,Some("local"),"").unwrap();
        let (head, bytes) = plan.archive().unwrap();
        let previous = STANDARD.encode(material.vmk.as_ref());
        for (password, previous) in [("synthetic", None), ("", Some(previous.as_str()))] {
            let borrowed = decode_remote(&bytes,&head,&[9;32],password,previous).unwrap();
            let owned = decode_remote_input(Cow::Owned(bytes.clone()),&head,&[9;32],password,previous).unwrap();
            assert!(borrowed.0.document == owned.0.document && borrowed.2 == owned.2);
            assert!(encoded(&borrowed.1).unwrap() == encoded(&owned.1).unwrap());
        }
        let old = decode_remote(&bytes,&head,&material.vmk,"wrong-password",None).err().unwrap();
        let new = decode_remote_input(Cow::Owned(bytes.clone()),&head,&material.vmk,"wrong-password",None).err().unwrap();
        assert_eq!(old.to_string(), new.to_string());
        let mut wrong_head = head.clone();
        wrong_head.revision = Uuid::new_v4().to_string();
        let old = decode_remote(&bytes,&wrong_head,&material.vmk,"",None).err().unwrap();
        let new = decode_remote_input(Cow::Owned(bytes),&wrong_head,&material.vmk,"",None).err().unwrap();
        assert_eq!(old.to_string(), new.to_string());
    }

    #[test]
    fn field_projection_does_not_replace_full_details_validation() {
        let conn = Connection::open_in_memory().unwrap();
        populate(&conn);
        conn.execute("UPDATE items SET details_json=?1", [r#"{"notes":7,"linked_mfa_ids":[]}"#]).unwrap();
        // Projection alone can read the links, but malformed business fields must still fail.
        assert!(json_fields(r#"{"notes":7,"linked_mfa_ids":[]}"#, &["linked_mfa_ids"]).is_ok());
        assert!(crate::partitions::validate(&conn).is_err());
        assert!(validate_document(&capture(&conn).unwrap()).is_err());
    }

    #[test]
    fn projected_json_matches_value_including_rejections() {
        let mut samples = vec!["null".into(), "true".into(), "123".into(), "1.5".into(), "\"text\"".into(),
            "[]".into(), "{}".into(), "{\"uris\":null}".into(),
            r#"{"uris":[1],"notes":{"uris":[9]},"uris":[2],"\u0075ris":[3]}"#.into(),
            r#"{"notes":"\uD800","uris":[]}"#.into(), r#"{"notes":1e999,"uris":[]}"#.into(),
            "{\"uris\":[]} trailing".into(), "{\"uris\":[],\"notes\":[}".into(),
            json!({"notes":"x".repeat(65537),"uris":[{"uri":"https://example.invalid"}],"linked_mfa_ids":[]}).to_string()];
        for depth in [125,126,127,128,129,300] {
            samples.push(format!("{{\"notes\":{}0{},\"uris\":[]}}", "[".repeat(depth), "]".repeat(depth)));
        }
        let names = ["uris", "linked_mfa_ids", "website_matching_enabled"];
        for text in samples {
            let reference = serde_json::from_str::<Value>(&text).map(|value| names.iter()
                .filter_map(|name| value.get(*name).map(|value| (name.to_string(), value.clone())))
                .collect::<serde_json::Map<_, _>>());
            let projected = json_fields(&text, &names);
            assert_eq!(reference.is_ok(), projected.is_ok(), "projection changed JSON acceptance");
            if let (Ok(reference), Ok(projected)) = (reference, projected) { assert_eq!(reference, projected); }
        }
    }
}

#[cfg(test)]
mod state_read_tests {
    use super::*;

    #[derive(Deserialize)]
    struct State<D> { marker: u8, document: D }

    #[test]
    fn borrowed_state_checks_document_changes_not_only_controls() {
        let conn = Connection::open_in_memory().unwrap();
        conn.execute_batch("CREATE TABLE sync_state(key TEXT PRIMARY KEY,value TEXT NOT NULL)").unwrap();
        write_state(&conn,"fixture",&json!({"marker":1,"document":{"text":"before"}})).unwrap();
        let (expected,controls) = read_state_metadata::<State<serde::de::IgnoredAny>>(&conn,"fixture").unwrap().unwrap();
        assert_eq!(controls.marker,1);
        let state = read_state_document::<State<Value>>(&conn,"fixture",&expected).unwrap();
        assert_eq!(state.document["text"],"before");
        // Unchanged controls must not allow a different document to use the old receipt.
        write_state(&conn,"fixture",&json!({"marker":1,"document":{"text":"after"}})).unwrap();
        assert!(matches!(read_state_document::<State<Value>>(&conn,"fixture",&expected),Err(CoreError::Conflict)));
        conn.execute("DELETE FROM sync_state",[]).unwrap();
        assert!(matches!(read_state_document::<State<Value>>(&conn,"fixture",&expected),Err(CoreError::Conflict)));
    }

    #[test]
    fn ignored_state_documents_still_require_valid_json() {
        let conn = Connection::open_in_memory().unwrap();
        conn.execute_batch("CREATE TABLE sync_state(key TEXT PRIMARY KEY,value TEXT NOT NULL)").unwrap();
        conn.execute("INSERT INTO sync_state VALUES ('fixture',?1)",[r#"{"marker":1,"document":{"text":"unterminated}}"#]).unwrap();
        assert!(read_state_metadata::<State<serde::de::IgnoredAny>>(&conn,"fixture").is_err());
        assert!(read_state::<State<serde::de::IgnoredAny>>(&conn,"fixture").is_err());
    }
}
