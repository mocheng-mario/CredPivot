use crate::{error::{AgentError,Result}, ssh_agent::{self,GitContext,PendingAuthorization}, vault_session::VaultSession};
use crate::git_identity::{ConfirmedFallback, ManagedRoute, SshBinding};
use crate::git_checkout::{self, CloneReceipt, GitInvocation};
use credpivot_core::ssh_git::GitTarget;
use base64::Engine;
use serde::{Deserialize, Serialize};
use serde_json::{json,Value};
use sha2::{Digest,Sha256};
use std::os::unix::fs::MetadataExt;
use std::{collections::{BTreeMap, BTreeSet}, ffi::OsString, path::{Path, PathBuf}};
use std::{process::{Command, Stdio},sync::Arc,time::{Duration,Instant,SystemTime}};
use tokio::{io::{AsyncReadExt,AsyncWriteExt},net::UnixStream,sync::{Mutex,oneshot}};

pub(crate) const SELECT_PREFIX: &[u8]=b"\x1bcredpivot-git-select\0";
const KEY_MISSING: &str = "key_missing";
const AUTHORIZATION_FAILED: &str = "authorization_failed";
const HELPER_OUTDATED: &str = "helper_outdated";
const ROUTE_CHANGED: &str = "route_changed";
const ROUTE_DETACHED: &str = "route_detached";
const ROUTE_UNATTRIBUTED: &str = "route_unattributed";
const RULE_CHANGED: &str = "rule_changed";
// 索引格式升级后，用当前保险库的记忆记录重建。
const ROUTE_INDEX_VERSION: u8 = 6;
const SYSTEM_SSH_ENV: &str = "CREDPIVOT_GIT_SYSTEM_SSH";
const JUMP_HELPER_ENV: &str = "CREDPIVOT_GIT_JUMP_HELPER";
fn failure() -> AgentError { AgentError::Protocol("ssh.git.failed".into()) }
pub(crate) fn fingerprint(public: &str) -> Result<String> {
    Ok(blob_fingerprint(&ssh_agent::public_blob(public)?))
}

fn ssh_git_rules(details: &Value) -> impl Iterator<Item = &str> {
    details["ssh_git_rules"].as_array().into_iter().flatten().filter_map(Value::as_str)
}

fn best_matching_rule<'a>(details: &'a Value, remote: &str) -> Option<(&'a str, usize)> {
    ssh_git_rules(details)
        .map(|rule| (rule, credpivot_core::ssh_git::match_score(rule, remote)))
        .filter(|(_, score)| *score > 0).max_by_key(|(_, score)| *score)
}

fn best_rule_keys(vault: &VaultSession, remote: &str) -> Result<Vec<String>> {
    let db = vault.db.as_ref().ok_or(AgentError::Locked)?;
    let mut best = 0;
    let mut winners = Vec::new();
    for key in db.list_ssh().map_err(|_| failure())? {
        let data = credpivot_core::manage_credentials(
            db.conn(), credpivot_core::VaultAction::ItemDetails { item_id: key.item_id },
        ).map_err(|_| failure())?;
        if let Some((_, score)) = best_matching_rule(&data["details"], remote) {
            if score > best {
                best = score;
                winners.clear();
            }
            if score == best {
                winners.push(key.id);
            }
        }
    }
    Ok(winners)
}

pub(crate) fn unique_rule_key(vault: &VaultSession, remote: &str) -> Result<Option<String>> {
    let mut winners = best_rule_keys(vault, remote)?;
    Ok(if winners.len() == 1 { winners.pop() } else { None })
}

pub(crate) fn rule_selection_is_current(vault: &VaultSession, git: &GitContext, key_id: &str) -> Result<bool> {
    if !git.initial_rule {
        return Ok(true);
    }
    let winners = best_rule_keys(vault, &git.repository)?;
    Ok((git.selection_source == "manual" || winners.len() == 1)
        && winners.iter().any(|winner| winner == key_id))
}
pub(crate) fn blob_fingerprint(blob: &[u8]) -> String {
    format!("SHA256:{}",base64::engine::general_purpose::STANDARD_NO_PAD.encode(Sha256::digest(blob)))
}
fn scopes(target: &GitTarget) -> Result<(String,String)> {
    let remote=target.identity().map_err(|_|failure())?;
    let managed = crate::git_identity::managed_workspace(target)?;
    Ok((local_scope(managed.as_ref().map(|item| item.workspace.as_str()).unwrap_or(&target.workspace), &remote),
        remote_scope(&remote)))
}
pub(crate) fn local_scope(workspace: &str, remote: &str) -> String {
    format!("git-ssh:local:{}", hex_digest(format!("{workspace}\0{remote}").as_bytes()))
}
fn remote_scope(remote: &str) -> String {
    format!("git-ssh:remote:{}", hex_digest(remote.as_bytes()))
}
fn trust_scope(remote: &str) -> String {
    format!("git-ssh-trust:{}", hex_digest(remote.as_bytes()))
}
pub(crate) fn hex_digest(data: &[u8]) -> String { Sha256::digest(data).iter().map(|b|format!("{b:02x}")).collect() }
pub(crate) fn vault_route_owner(vault_id: uuid::Uuid) -> String { hex_digest(vault_id.as_bytes()) }

#[derive(Deserialize, Serialize)]
struct RememberedRoutes {
    version: u8,
    database: (u64, u64),
    vault_directory: String,
    #[serde(default, skip_serializing_if = "Option::is_none")]
    vault_owner: Option<String>,
    entries: RouteEntries,
    #[serde(default, skip_serializing_if = "BTreeSet::is_empty")]
    rule_scopes: BTreeSet<String>,
    #[serde(default, skip_serializing_if = "Option::is_none")]
    unowned_entries: Option<RouteEntries>,
    #[serde(default, skip_serializing_if = "Option::is_none")]
    deferred_unowned: Option<RouteEntries>,
}

#[derive(Default, Deserialize, Serialize)]
struct RouteEntries {
    scopes: BTreeSet<String>,
    aliases: BTreeMap<String, BTreeSet<String>>,
    legacy_paths: BTreeMap<String, BTreeSet<String>>,
    #[serde(default, skip_serializing_if = "BTreeMap::is_empty")]
    paths: BTreeMap<String, String>,
    #[serde(default, skip_serializing_if = "BTreeMap::is_empty")]
    trust_rules: BTreeMap<String, BTreeSet<String>>,
    #[serde(default, skip_serializing_if = "BTreeMap::is_empty")]
    remote_names: BTreeMap<String, BTreeMap<String, BTreeSet<String>>>,
    #[serde(default, skip_serializing_if = "BTreeMap::is_empty")]
    legacy_workspaces: BTreeMap<String, BTreeSet<String>>,
    #[serde(default, skip_serializing_if = "BTreeMap::is_empty")]
    workspaces: BTreeMap<String, BTreeSet<String>>,
    #[serde(default, skip_serializing_if = "BTreeSet::is_empty")]
    formal_bindings: BTreeSet<String>,
    #[serde(default, skip_serializing_if = "BTreeSet::is_empty")]
    conflicting_paths: BTreeSet<String>,
    #[serde(default, skip_serializing_if = "BTreeMap::is_empty")]
    binding_paths: BTreeMap<String, BTreeSet<String>>,
    #[serde(default, skip_serializing_if = "BTreeMap::is_empty")]
    upgraded_workspaces: BTreeMap<String, BTreeSet<String>>,
    #[serde(default, skip_serializing_if = "BTreeMap::is_empty")]
    released_paths: BTreeMap<String, BTreeSet<String>>,
}

impl RouteEntries {
    fn merge(&mut self, other: Self) {
        for (scope, paths) in other.binding_paths {
            let entry = self.binding_paths.entry(scope.clone()).or_default();
            entry.extend(paths);
            if let Some(existing) = self.paths.remove(&scope) {
                if let Some(paths) = self.binding_paths.get_mut(&scope) { paths.insert(existing); }
            }
            self.conflicting_paths.remove(&scope);
        }
        for (workspace, scopes) in other.upgraded_workspaces {
            self.upgraded_workspaces.entry(workspace).or_default().extend(scopes);
        }
        for (scope, paths) in other.released_paths {
            self.released_paths.entry(scope).or_default().extend(paths);
        }
        self.scopes.extend(other.scopes);
        self.formal_bindings.extend(other.formal_bindings);
        for (scope, path) in other.paths {
            self.record_path(scope, path);
        }
        // 两边都已记下哈希时不再整段封死。只剩一个哈希的旧冲突继续禁止整段释放。
        for scope in other.conflicting_paths {
            if !self.binding_paths.contains_key(&scope) {
                self.conflicting_paths.insert(scope);
            }
        }
        self.trust_rules.extend(other.trust_rules);
        for (alias, scopes) in other.aliases {
            self.aliases.entry(alias).or_default().extend(scopes);
        }
        for (path, scopes) in other.legacy_paths {
            self.legacy_paths.entry(path).or_default().extend(scopes);
        }
        for (workspace, names) in other.remote_names {
            let entry = self.remote_names.entry(workspace).or_default();
            for (name, scopes) in names { entry.entry(name).or_default().extend(scopes); }
        }
        for (workspace, scopes) in other.legacy_workspaces {
            self.legacy_workspaces.entry(workspace).or_default().extend(scopes);
        }
        for (workspace, scopes) in other.workspaces {
            self.workspaces.entry(workspace).or_default().extend(scopes);
        }
    }

    fn guard_legacy_remote_names(&mut self) {
        // 旧快照没有记录名称来源。先恢复仓库级保护，再允许按归属合并或释放。
        for (workspace, names) in &self.remote_names {
            self.workspaces.entry(workspace.clone()).or_default().extend(names.values().flatten().cloned());
        }
        // 同一范围可能合并过正式绑定和旧记忆，正式标记不能覆盖旧别名和路径。
        let remembered: BTreeSet<&str> = self.aliases.values().chain(self.legacy_paths.values())
            .chain(self.remote_names.values().flat_map(|names| names.values())).flatten().map(String::as_str).collect();
        for (workspace, scopes) in &self.workspaces {
            for scope in scopes {
                if !self.formal_bindings.contains(scope) || remembered.contains(scope.as_str()) {
                    if self.legacy_workspaces.entry(workspace.clone()).or_default().insert(scope.clone()) {
                        self.upgraded_workspaces.entry(workspace.clone()).or_default().insert(scope.clone());
                    }
                }
            }
        }
    }

    fn record_path(&mut self, scope: String, path: String) {
        if let Some(paths) = self.binding_paths.get_mut(&scope) {
            paths.insert(path);
            self.paths.remove(&scope);
            self.conflicting_paths.remove(&scope);
            return;
        }
        match self.paths.get(&scope).cloned() {
            Some(existing) if existing != path => {
                self.binding_paths.entry(scope.clone()).or_default().extend([existing, path]);
                self.paths.remove(&scope);
                self.conflicting_paths.remove(&scope);
            }
            Some(_) => {}
            None => {
                self.paths.insert(scope, path);
            }
        }
    }

    /// 本次路径已经核对时，只从当前判断里拿掉这个范围。
    /// 磁盘上的其他哈希还在，下一次不同路径仍会拦截。
    /// 旧冲突只保存了一个哈希，不能据此放开整段范围。
    fn release_matching_path(&mut self, scope: &str, path_hash: &str) -> bool {
        if self.conflicting_paths.contains(scope) {
            return false;
        }
        let matches = self.paths.get(scope).is_some_and(|path| path == path_hash)
            || self.binding_paths.get(scope).is_some_and(|paths| paths.contains(path_hash));
        if matches {
            self.remove(scope);
        }
        matches
    }

    fn has_unattributed_local_routes(&self, active: &Self) -> bool {
        let attributed = self.workspaces.values().chain(active.workspaces.values())
            .flatten().map(String::as_str).collect::<BTreeSet<_>>();
        self.scopes.iter().any(|scope| scope.starts_with("git-ssh:local:") && !attributed.contains(scope.as_str()))
    }

    fn remove(&mut self, scope: &str) -> bool {
        let removed = self.scopes.remove(scope);
        self.formal_bindings.remove(scope);
        self.conflicting_paths.remove(scope);
        self.paths.remove(scope);
        self.binding_paths.remove(scope);
        self.released_paths.remove(scope);
        self.upgraded_workspaces.retain(|_, scopes| { scopes.remove(scope); !scopes.is_empty() });
        self.trust_rules.remove(scope);
        self.aliases.retain(|_, scopes| {
            scopes.remove(scope);
            !scopes.is_empty()
        });
        self.legacy_paths.retain(|_, scopes| {
            scopes.remove(scope);
            !scopes.is_empty()
        });
        self.remote_names.retain(|_, names| {
            names.retain(|_, scopes| { scopes.remove(scope); !scopes.is_empty() });
            !names.is_empty()
        });
        self.legacy_workspaces.retain(|_, scopes| { scopes.remove(scope); !scopes.is_empty() });
        self.workspaces.retain(|_, scopes| { scopes.remove(scope); !scopes.is_empty() });
        removed
    }
}

#[derive(Deserialize, Serialize)]
struct RememberedRouteIndex {
    routes: RememberedRoutes,
    checksum: String,
}

#[derive(Default, Deserialize, Serialize)]
struct DetachedRoutes {
    #[serde(default, skip_serializing_if = "Option::is_none")]
    version: Option<u8>,
    // 旧合并索引无法确认来源，继续保留，不能随本库改绑自动清理。
    entries: RouteEntries,
    #[serde(default, skip_serializing_if = "BTreeMap::is_empty")]
    by_vault: BTreeMap<String, RouteEntries>,
}

impl DetachedRoutes {
    fn checksum(&self) -> Result<String> {
        if self.version.is_none() && self.by_vault.is_empty() {
            routes_checksum(&self.entries)
        } else {
            routes_checksum(self)
        }
    }

    fn reconcile_upgraded_workspaces(&mut self, current: &RememberedRoutes) {
        // 仅以原库当前的完整快照收回升级时额外增加的保护。
        let Some(owned) = current.vault_owner.as_ref().and_then(|owner| self.by_vault.get_mut(owner)) else { return; };
        let unowned = current.unowned_entries.as_ref();
        let mut upgraded = std::mem::take(&mut owned.upgraded_workspaces);
        upgraded.retain(|workspace, scopes| {
            scopes.retain(|scope| {
                let confirmed = current.entries.workspaces.get(workspace).is_some_and(|scopes| scopes.contains(scope))
                    && !current.entries.legacy_workspaces.get(workspace).is_some_and(|scopes| scopes.contains(scope))
                    && !unowned.is_some_and(|entries| entries.scopes.contains(scope))
                    && !owned.conflicting_paths.contains(scope)
                    && owned.paths.get(scope) == current.entries.paths.get(scope)
                    && owned.binding_paths.get(scope) == current.entries.binding_paths.get(scope);
                if confirmed {
                    if let Some(legacy) = owned.legacy_workspaces.get_mut(workspace) { legacy.remove(scope); }
                }
                !confirmed
            });
            !scopes.is_empty()
        });
        owned.upgraded_workspaces = upgraded;
        owned.legacy_workspaces.retain(|_, scopes| !scopes.is_empty());
    }

    fn combined(self) -> RouteEntries {
        let mut entries = self.entries;
        for owned in self.by_vault.into_values() {
            entries.merge(owned);
        }
        for (workspace, names) in &entries.remote_names {
            entries.workspaces.entry(workspace.clone()).or_default()
                .extend(names.values().flatten().cloned());
        }
        for (workspace, scopes) in &entries.legacy_workspaces {
            entries.workspaces.entry(workspace.clone()).or_default().extend(scopes.iter().cloned());
        }
        entries
    }
}

#[derive(Deserialize, Serialize)]
struct DetachedRouteIndex {
    #[serde(flatten)]
    routes: DetachedRoutes,
    checksum: String,
}

enum RememberedRoute {
    Local((u64, u64), String),
    Remote((u64, u64), String),
    Rule((u64, u64)),
    None,
}

fn remembered_routes_path(runtime: &Path) -> PathBuf {
    runtime.join("git-ssh-routes.json")
}

fn remembered_routes_pending_path(runtime: &Path) -> PathBuf {
    remembered_routes_path(runtime).with_extension("json.pending")
}

fn detached_routes_path(runtime: &Path) -> PathBuf {
    runtime.join("git-ssh-detached-routes.json")
}

fn detached_routes(runtime: &Path, recover_pending: bool) -> Result<DetachedRoutes> {
    use std::io::Read;

    let path = detached_routes_path(runtime);
    let pending = path.with_extension("json.next");
    if !recover_pending && pending.try_exists()? { return Err(failure()); }
    let routes = match std::fs::File::open(&path) {
        Ok(mut index) => {
            let mut body = Vec::new();
            index.read_to_end(&mut body)?;
            let DetachedRouteIndex { mut routes, checksum } = serde_json::from_slice(&body).map_err(|_| failure())?;
            if routes.checksum()? != checksum || (!recover_pending && pending.try_exists()?) { return Err(failure()); }
            let opened = index.metadata()?;
            let current = std::fs::metadata(&path)?;
            if (opened.dev(), opened.ino()) != (current.dev(), current.ino()) { return Err(failure()); }
            match routes.version {
                None => {
                    routes.entries.guard_legacy_remote_names();
                    for entries in routes.by_vault.values_mut() { entries.guard_legacy_remote_names(); }
                }
                Some(ROUTE_INDEX_VERSION) => {}
                Some(_) => return Err(failure()),
            }
            routes
        }
        Err(error) if error.kind() == std::io::ErrorKind::NotFound
            && !path.with_extension("json.bak").try_exists()? && !path.try_exists()? => DetachedRoutes::default(),
        Err(error) => return Err(error.into()),
    };
    if recover_pending {
        // 只有持有保险库锁的写入方能丢弃未提交的副本。正式索引损坏时保留现场并拦截。
        match std::fs::remove_file(&pending) {
            Ok(()) => std::fs::File::open(runtime)?.sync_all()?,
            Err(error) if error.kind() == std::io::ErrorKind::NotFound => {}
            Err(error) => return Err(error.into()),
        }
    } else if pending.try_exists()? {
        return Err(failure());
    }
    Ok(routes)
}

fn alias_hash(endpoint: &str, path: &str, options: &[String]) -> String {
    let (user, host) = endpoint.rsplit_once('@').unwrap_or(("", endpoint));
    let port = options.windows(2).filter(|pair| pair[0] == "-p").last()
        .map_or("", |pair| pair[1].as_str());
    let host = host.trim_matches(['[', ']']).to_ascii_lowercase();
    hex_digest(format!("{user}\0{host}\0{port}\0{path}").as_bytes())
}

fn alias_scope(workspace: &str, alias: &str) -> String {
    hex_digest(format!("{workspace}\0{alias}").as_bytes())
}

fn legacy_path_scope(workspace: &str, path: &str) -> String {
    let path = path.trim_matches('/');
    let path = path.strip_suffix(".git").unwrap_or(path).to_ascii_lowercase();
    alias_scope(workspace, &path)
}

fn trust_prefix_hash(prefix: &str) -> String {
    hex_digest(format!("git-ssh-trust-prefix\0{prefix}").as_bytes())
}

fn rule_scope_hash(scope: &str) -> String {
    hex_digest(format!("git-ssh-rule-scope\0{scope}").as_bytes())
}

fn matches_rule_scope(scopes: &BTreeSet<String>, remote: &str) -> bool {
    std::iter::successors(Some(remote), |&path| path.rsplit_once('/').map(|(parent, _)| parent))
        .any(|scope| scopes.contains(&rule_scope_hash(scope)))
}

fn trust_rule_hash(rule: &str) -> Option<String> {
    credpivot_core::ssh_git::normalize_trusted_repository(rule).map(|remote| trust_scope(&remote))
        .or_else(|_| credpivot_core::ssh_git::normalize_rule(rule).map(|prefix| trust_prefix_hash(&prefix)))
        .ok()
}

fn route_database(vault_dir: &Path) -> Result<Option<(u64, u64)>> {
    match std::fs::metadata(vault_dir.join(credpivot_core::DB_FILENAME)) {
        Ok(metadata) => Ok(Some((metadata.dev(), metadata.ino()))),
        Err(error) if error.kind() == std::io::ErrorKind::NotFound
            && !vault_dir.join("vault.json").try_exists()? => Ok(None),
        Err(error) => Err(error.into()),
    }
}

pub(crate) fn preserve_unowned_before_reset(vault: &VaultSession) -> Result<()> {
    let runtime = crate::paths::runtime_dir();
    let mut unowned = RouteEntries::default();
    if let Some(db) = &vault.db {
        let mut query = db.conn().prepare(
            "SELECT key,value FROM sync_state WHERE key GLOB 'git-ssh-unowned:*'
             OR key GLOB 'git-ssh:local:*' OR key GLOB 'git-ssh:remote:*' OR key GLOB 'git-ssh-trust:*'",
        ).map_err(|_| failure())?;
        let mut rows = query.query([]).map_err(|_| failure())?;
        while let Some(row) = rows.next().map_err(|_| failure())? {
            let key: String = row.get(0).map_err(|_| failure())?;
            let body: String = row.get(1).map_err(|_| failure())?;
            let record: Value = serde_json::from_str(&body).map_err(|_| failure())?;
            if crate::git_identity::is_legacy_synced_route(&record) {
                let scope = pending_unowned_scope(&key).unwrap_or(&key);
                add_index_entry(&mut unowned, scope.to_owned(), &record)?;
            }
        }
    } else if let Some(routes) = read_remembered_routes(&runtime, &vault.vault_dir, true)? {
        if !routes.entries.scopes.is_empty() {
            if routes.vault_owner.is_none() {
                unowned.merge(routes.entries);
            } else {
                unowned.merge(routes.unowned_entries.ok_or_else(failure)?);
            }
        }
        if let Some(deferred) = routes.deferred_unowned { unowned.merge(deferred); }
    }
    if !unowned.scopes.is_empty() {
        let mut detached = detached_routes(&runtime, true)?;
        detached.entries.merge(unowned);
        write_detached_routes(detached)?;
    }
    Ok(())
}

fn pending_unowned_scope(key: &str) -> Option<&str> {
    key.strip_prefix("git-ssh-unowned:")?.split_once(':').map(|(_, scope)| scope)
}

pub(crate) fn clear_remembered_routes(owner: Option<&str>) {
    let runtime = crate::paths::runtime_dir();
    let path = remembered_routes_path(&runtime);
    for path in [path.with_extension("json.bak"), path.with_extension("json.next"), path, remembered_routes_pending_path(&runtime)] {
        if let Err(error) = std::fs::remove_file(path) {
            if error.kind() != std::io::ErrorKind::NotFound {
                crate::diagnostics::warn("git_ssh", "could not clear remembered Git routes");
            }
        }
    }
    // 切库索引按库分开。重置当前库时只拿掉这一库，其他库的拦截还要留着。
    let Some(owner) = owner else { return };
    if remove_detached_owner(&runtime, owner).is_err() {
        crate::diagnostics::warn("git_ssh", "could not clear remembered Git routes");
    }
}

fn remove_detached_owner(runtime: &Path, owner: &str) -> Result<()> {
    let mut detached = detached_routes(runtime, true)?;
    if detached.by_vault.remove(owner).is_none() { return Ok(()); }
    write_detached_routes(detached)
}

fn mark_remembered_routes_pending(runtime: &Path) -> Result<()> {
    crate::paths::ensure_runtime_dir()?;
    std::fs::File::create(remembered_routes_pending_path(runtime))?.sync_all()?;
    std::fs::File::open(runtime)?.sync_all()?;
    Ok(())
}

pub(crate) fn update_remembered_routes<T>(vault: &VaultSession, update: impl FnOnce() -> Result<T>) -> Result<T> {
    // 先持久化标记，再提交会改变路由归属的 SQLite 写入。
    mark_remembered_routes_pending(&crate::paths::runtime_dir())?;
    let result = update();
    let _ = refresh_remembered_routes(vault);
    result
}

fn routes_checksum(routes: &impl Serialize) -> Result<String> {
    let bytes = serde_json::to_vec(routes).map_err(|_| failure())?;
    Ok(hex_digest(&bytes))
}

fn confirmed_remote_names(row: &Value) -> bool {
    // 早期记忆只有 key、remote 和 workspace。旧回填只增添名称；
    // 随后首次记录别名时 ssh_legacy_path 为 true，并在以后写入时沿用。
    row["git_remote_names_confirmed"].as_bool().unwrap_or_else(|| {
        row["ssh_legacy_path"] == false && row["key_id"].as_str().is_some_and(|id| !id.is_empty())
            && row["ssh_aliases"].is_array() && row["ssh_path"].is_string() && row["git_remote_names"].is_array()
    })
}

fn add_index_entry(entries: &mut RouteEntries, scope: String, row: &Value) -> Result<()> {
    let workspace = row["workspace"].as_str().unwrap_or_default();
    let remote = row["remote"].as_str().ok_or_else(failure)?;
    let (_, normalized) = remote.split_once('@').ok_or_else(failure)?;
    let formal = row["formal_binding"] == true;
    let retired = row["retired_binding"] == true;
    let pathless_binding = formal && !retired && !row["ssh_path"].is_string()
        && row["ssh_paths"].as_array().is_none_or(Vec::is_empty);
    if retired {
        if let Some(paths) = row["released_ssh_paths"].as_array() {
            for path in paths {
                entries.released_paths.entry(scope.clone()).or_default()
                    .insert(path.as_str().ok_or_else(failure)?.into());
            }
        }
    }
    if let Some(paths) = row["ssh_paths"].as_array() {
        for path in paths {
            entries.binding_paths.entry(scope.clone()).or_default().insert(path.as_str().ok_or_else(failure)?.into());
        }
    }
    if let Some(path) = row["ssh_path"].as_str() {
        entries.paths.insert(scope.clone(), path.into());
    }
    if scope.starts_with("git-ssh-trust:") {
        let mut rules = BTreeSet::from([scope.clone()]);
        let mut prefix = normalized;
        while let Some((parent, _)) = prefix.rsplit_once('/') {
            rules.insert(trust_prefix_hash(prefix));
            prefix = parent;
        }
        entries.trust_rules.insert(scope.clone(), rules);
    }
    let aliases = row["ssh_aliases"].as_array().filter(|aliases| !aliases.is_empty());
    if let Some(aliases) = aliases {
        for alias in aliases {
            let alias = alias.as_str().ok_or_else(failure)?;
            entries.aliases.entry(alias_scope(workspace, alias)).or_default().insert(scope.clone());
        }
    }
    if scope.starts_with("git-ssh:local:") {
        if workspace.is_empty() { return Err(failure()); }
        if formal && !retired
            && row["key_id"].as_str().is_some_and(|id| !id.is_empty())
        {
            entries.formal_bindings.insert(scope.clone());
        }
        let workspace_hash = hex_digest(workspace.as_bytes());
        entries.workspaces.entry(workspace_hash.clone()).or_default().insert(scope.clone());
        if let Some(names) = row["git_remote_names"].as_array().filter(|names| !names.is_empty()
            && (formal || confirmed_remote_names(row))) {
            let entry = entries.remote_names.entry(workspace_hash).or_default();
            for name in names {
                entry.entry(name.as_str().ok_or_else(failure)?.into()).or_default().insert(scope.clone());
            }
        } else if !formal || pathless_binding {
            // 没有可靠远端名称时继续拦截整个仓库。URL 推导不可靠，不能用来取消拦截。
            entries.legacy_workspaces.entry(workspace_hash).or_default().insert(scope.clone());
        }
    }
    if (aliases.is_none() || row["ssh_legacy_path"] == true)
        && (!formal || retired || pathless_binding)
    {
        // 旧记忆没有保存原始别名，只能按仓库路径保守判断歧义。
        let (_, path) = normalized.strip_prefix("ssh://").unwrap_or(normalized)
            .split_once('/').ok_or_else(failure)?;
        entries.legacy_paths.entry(legacy_path_scope(workspace, path)).or_default().insert(scope.clone());
    }
    entries.scopes.insert(scope);
    Ok(())
}

// 库外只存路由哈希。选钥、解锁和签名授权仍由 Agent 校验。
pub(crate) fn refresh_remembered_routes(vault: &VaultSession) -> Result<()> {
    let runtime = crate::paths::runtime_dir();
    let path = remembered_routes_path(&runtime);
    let result = (|| -> Result<()> {
        let db = vault.db.as_ref().ok_or(AgentError::Locked)?;
        let database = route_database(&vault.vault_dir)?.ok_or_else(failure)?;
        let mut query = db.conn().prepare(
            "SELECT key,value FROM sync_state WHERE key GLOB 'git-ssh:local:*'
             OR key GLOB 'git-ssh:remote:*' OR key GLOB 'git-ssh-trust:*' OR key GLOB 'git-ssh-unowned:*' ORDER BY key",
        ).map_err(|_| failure())?;
        let mut rows = query.query([]).map_err(|_| failure())?;
        let mut stored = Vec::new();
        while let Some(row) = rows.next().map_err(|_| failure())? {
            stored.push((row.get::<_, String>(0).map_err(|_| failure())?, row.get::<_, String>(1).map_err(|_| failure())?));
        }
        drop(rows);
        drop(query);
        let mut entries = RouteEntries::default();
        let mut unowned_entries = RouteEntries::default();
        let mut deferred = RouteEntries::default();
        for (scope, body) in stored {
            let value: Value = serde_json::from_str(&body).map_err(|_| failure())?;
            if let Some(original) = pending_unowned_scope(&scope) {
                if preserve_unowned_route(original, &value).is_ok() {
                    db.conn().execute("DELETE FROM sync_state WHERE key=?1 AND value=?2", [&scope, &body])
                        .map_err(|_| failure())?;
                } else {
                    add_index_entry(&mut deferred, original.to_owned(), &value)?;
                }
                continue;
            }
            if crate::git_identity::is_legacy_synced_route(&value) {
                add_index_entry(&mut unowned_entries, scope.clone(), &value)?;
            }
            add_index_entry(&mut entries, scope, &value)?;
        }
        let mut rule_scopes = BTreeSet::new();
        for key in db.list_ssh().map_err(|_| failure())? {
            let data = credpivot_core::manage_credentials(db.conn(), credpivot_core::VaultAction::ItemDetails {
                item_id: key.item_id,
            }).map_err(|_| failure())?;
            rule_scopes.extend(ssh_git_rules(&data["details"]).map(rule_scope_hash));
        }
        let routes = RememberedRoutes {
            version: ROUTE_INDEX_VERSION,
            database,
            vault_directory: hex_digest(vault.vault_dir.as_os_str().as_encoded_bytes()),
            vault_owner: Some(vault_route_owner(db.vault_id())),
            entries,
            rule_scopes,
            unowned_entries: Some(unowned_entries),
            deferred_unowned: (!deferred.scopes.is_empty()).then_some(deferred),
        };
        let checksum = routes_checksum(&routes)?;
        let body = serde_json::to_vec(&RememberedRouteIndex { routes, checksum }).map_err(|_| failure())?;
        if path.with_extension("json.next").try_exists()?
            || !std::fs::read(&path).is_ok_and(|previous| previous == body)
        {
            crate::paths::ensure_runtime_dir()?;
            credpivot_core::write_file_atomic(&path, &body).map_err(|_| failure())?;
        }
        match std::fs::remove_file(remembered_routes_pending_path(&runtime)) {
            Ok(()) => std::fs::File::open(&runtime)?.sync_all()?,
            Err(error) if error.kind() == std::io::ErrorKind::NotFound => {}
            Err(error) => return Err(error.into()),
        }
        Ok(())
    })();
    if result.is_err() {
        // 解锁重建等入口可能没有预先写标记，刷新失败也不能继续使用旧快照。
        if !remembered_routes_pending_path(&runtime).try_exists().unwrap_or(false)
            && mark_remembered_routes_pending(&runtime).is_err()
        {
            let _ = std::fs::remove_file(&path);
        }
        crate::diagnostics::warn("git_ssh", "could not refresh remembered Git routes");
    }
    result
}

fn read_remembered_routes(runtime: &Path, vault_dir: &Path, allow_empty: bool) -> Result<Option<RememberedRoutes>> {
    use std::io::Read;

    let pending = remembered_routes_pending_path(runtime);
    if pending.try_exists()? { return Err(failure()); }
    let database = route_database(vault_dir)?;
    let path = remembered_routes_path(runtime);
    let mut index = match std::fs::File::open(&path) {
        Ok(index) => index,
        Err(error) if error.kind() == std::io::ErrorKind::NotFound
            && database.is_none() && allow_empty
            && !pending.try_exists()? && !path.try_exists()?
            && !path.with_extension("json.bak").try_exists()?
            && !path.with_extension("json.next").try_exists()? => return Ok(None),
        Err(error) => return Err(error.into()),
    };
    let mut body = Vec::new();
    index.read_to_end(&mut body)?;
    let RememberedRouteIndex { mut routes, checksum } = serde_json::from_slice(&body).map_err(|_| failure())?;
    // 目录暂未挂载时沿用该目录的完整索引。数据库仍可见时必须核对文件身份。
    let same_vault = match database {
        Some(database) => database == routes.database,
        None => routes.vault_directory == hex_digest(vault_dir.as_os_str().as_encoded_bytes()),
    };
    if !matches!(routes.version, 5 | ROUTE_INDEX_VERSION) || !same_vault || routes_checksum(&routes)? != checksum
        || pending.try_exists()? || path.with_extension("json.next").try_exists()?
    {
        return Err(failure());
    }
    // 更新可能在读取旧 inode 时已完成，不能只检查 pending 是否还在。
    let opened = index.metadata()?;
    let current = std::fs::metadata(&path)?;
    if (opened.dev(), opened.ino()) != (current.dev(), current.ino())
        || route_database(vault_dir)? != database
    {
        return Err(failure());
    }
    if routes.version == 5 {
        routes.entries.guard_legacy_remote_names();
        if let Some(unowned) = &mut routes.unowned_entries { unowned.guard_legacy_remote_names(); }
    }
    Ok(Some(routes))
}

pub(crate) fn preserve_routes_before_vault_switch(vault: &VaultSession, next: &Path) -> Result<()> {
    if route_database(&vault.vault_dir)? == route_database(next)? { return Ok(()); }
    if vault.db.is_some() {
        refresh_remembered_routes(vault)?;
    }
    let allow_empty = credpivot_core::read_app_settings()?.vault_directory.is_none()
        && crate::paths::vault_dir_override().is_none();
    let runtime = crate::paths::runtime_dir();
    let Some(mut routes) = read_remembered_routes(&runtime, &vault.vault_dir, allow_empty)? else { return Ok(()); };
    if routes.entries.scopes.is_empty() && routes.deferred_unowned.is_none() { return Ok(()); }
    let mut detached = detached_routes(&runtime, true)?;
    detached.reconcile_upgraded_workspaces(&routes);
    if let Some(deferred) = routes.deferred_unowned { detached.entries.merge(deferred); }
    if let Some(owner) = routes.vault_owner {
        // 解锁重建旧索引后，才能区分本库的绑定和旧版同步留下的占位记录。
        let unowned = routes.unowned_entries.ok_or_else(failure)?;
        for scope in &unowned.scopes {
            routes.entries.remove(scope);
        }
        detached.entries.merge(unowned);
        detached.by_vault.entry(owner).or_default().merge(routes.entries);
    } else {
        detached.entries.merge(routes.entries);
    }
    write_detached_routes(detached)
}

fn write_detached_routes(mut detached: DetachedRoutes) -> Result<()> {
    detached.version = Some(ROUTE_INDEX_VERSION);
    detached.by_vault.retain(|_, entries| !entries.scopes.is_empty());
    let checksum = detached.checksum()?;
    let body = serde_json::to_vec(&DetachedRouteIndex { routes: detached, checksum }).map_err(|_| failure())?;
    credpivot_core::write_file_atomic(&detached_routes_path(&crate::paths::runtime_dir()), &body).map_err(|_| failure())
}

pub(crate) fn preserve_unowned_route(scope: &str, binding: &Value) -> Result<()> {
    let mut detached = detached_routes(&crate::paths::runtime_dir(), true)?;
    let mut unowned = RouteEntries::default();
    add_index_entry(&mut unowned, scope.to_owned(), binding)?;
    detached.entries.merge(unowned);
    write_detached_routes(detached)
}

pub(crate) fn backfill_detached_paths(vault_id: uuid::Uuid, scope: &str, paths: &BTreeSet<String>) -> Result<()> {
    let mut detached = detached_routes(&crate::paths::runtime_dir(), true)?;
    let Some(entries) = detached.by_vault.get_mut(&vault_route_owner(vault_id)) else { return Ok(()); };
    if !entries.scopes.contains(scope) { return Ok(()); }
    if paths.is_empty() { return Err(failure()); }
    // 改绑核对过的哈希写回原记录，并清掉冲突标记，旧端点才能按条放行。
    // 合并时丢掉、这里也没出现的另一条路径对不上哈希，仍然拦截。
    let mut known = paths.clone();
    if let Some(existing) = entries.paths.remove(scope) { known.insert(existing); }
    if let Some(existing) = entries.binding_paths.remove(scope) { known.extend(existing); }
    entries.conflicting_paths.remove(scope);
    if known.len() == 1 {
        entries.paths.insert(scope.to_owned(), known.into_iter().next().ok_or_else(failure)?);
    } else {
        entries.binding_paths.insert(scope.to_owned(), known);
    }
    write_detached_routes(detached)
}

pub(crate) fn forget_detached_route(vault_id: uuid::Uuid, scope: &str, remote: Option<&str>) -> Result<()> {
    let mut detached = detached_routes(&crate::paths::runtime_dir(), true)?;
    let Some(entries) = detached.by_vault.get_mut(&vault_route_owner(vault_id)) else { return Ok(()); };
    let mut removed = entries.remove(scope);
    if let Some(remote) = remote {
        removed |= entries.remove(&trust_scope(remote));
    }
    if removed {
        write_detached_routes(detached)?;
    }
    Ok(())
}

fn remembered_route(
    runtime: &Path, target: Option<&GitTarget>, workspace: &str, endpoint: &str, path: &str, alias: &str,
    options: &[String], remote_override: bool, fallback: Option<&ConfirmedFallback>, allow_rule: bool,
) -> Result<RememberedRoute> {
    let settings = credpivot_core::read_app_settings_at(&runtime.join("settings.json"))?;
    let configured = crate::paths::vault_dir_override().or_else(|| settings.vault_directory.as_ref().map(PathBuf::from));
    let vault_dir = configured.clone().unwrap_or_else(|| runtime.join("vault"));
    // 导出先写切库索引、再发布活跃快照。先读活跃快照，避免两边都错过正在交接的占位。
    let mut routes = read_remembered_routes(runtime, &vault_dir, fallback.is_none() && configured.is_none())?;
    let mut detached = detached_routes(runtime, false)?;
    if let Some(current) = &routes { detached.reconcile_upgraded_workspaces(current); }
    let empty = RouteEntries::default();
    if let Some(deferred) = routes.as_mut().and_then(|routes| routes.deferred_unowned.take()) {
        detached.entries.merge(deferred);
    }
    let path_hash = hex_digest(path.as_bytes());
    let changed = || AgentError::Protocol(ROUTE_CHANGED.into());
    let missing = || AgentError::Protocol(ROUTE_DETACHED.into());
    if let Some(fallback) = fallback {
        let routes = routes.as_mut().ok_or_else(changed)?;
        if fallback.vault_owner.as_ref().is_some_and(|owner| routes.vault_owner.as_ref() != Some(owner))
            || !routes.entries.formal_bindings.contains(&fallback.binding_scope)
            || (routes.entries.paths.get(&fallback.binding_scope) != Some(&fallback.binding_path)
                && !routes.entries.binding_paths.get(&fallback.binding_scope).is_some_and(|paths| paths.contains(&fallback.binding_path)))
        {
            return Err(changed());
        }
        for scope in &fallback.scopes {
            // 每条请求只释放本库、原范围和本次路径，其他路径仍保留原来的拦截。
            if routes.entries.released_paths.get(scope).is_some_and(|paths| paths.contains(&path_hash)) {
                routes.entries.remove(scope);
            }
            if let Some(owned) = routes.vault_owner.as_ref().and_then(|owner| detached.by_vault.get_mut(owner)) {
                owned.release_matching_path(scope, &path_hash);
            }
        }
    }
    let active = routes.as_ref().map_or(&empty, |routes| &routes.entries);
    let detached = detached.combined();
    if routes.is_none() && detached.scopes.is_empty() { return Ok(RememberedRoute::None); }
    let remote = target.map(GitTarget::identity).transpose().map_err(|_| failure())?;
    let allowed_trust = settings.git_ssh_trusted_repositories.iter()
        .filter_map(|rule| trust_rule_hash(rule)).collect::<BTreeSet<_>>();
    let current_trust = remote.as_ref().filter(|remote| settings.trusts_git_repository(remote))
        .map(|remote| trust_scope(remote));
    let current_remote = remote.as_ref().map(|remote| remote_scope(remote));
    let workspace_hash = hex_digest(workspace.as_bytes());
    let mut claim_workspaces = crate::git_identity::claim_workspaces(workspace)?;
    claim_workspaces.extend(fallback.into_iter().flat_map(|fallback| fallback.claim_workspaces.iter().cloned()));
    claim_workspaces.sort();
    claim_workspaces.dedup();
    let shared_workspaces = claim_workspaces.iter().map(String::as_str)
        .filter(|shared| *shared != workspace).collect::<Vec<_>>();
    let shared_workspace_hashes = shared_workspaces.iter()
        .map(|shared| hex_digest(shared.as_bytes())).collect::<Vec<_>>();
    let has_workspace = |entries: &RouteEntries| {
        entries.workspaces.contains_key(&workspace_hash)
            || shared_workspace_hashes.iter().any(|hash| entries.workspaces.contains_key(hash))
    };
    if !workspace.is_empty() && remote_override {
        if has_workspace(active) { return Err(changed()); }
        if has_workspace(&detached) { return Err(missing()); }
    }
    let names = if !workspace.is_empty() && (has_workspace(active) || has_workspace(&detached))
    {
        crate::git_identity::matching_remote_names(workspace, endpoint, path, options)?
    } else { Vec::new() };
    let check = |workspace: &str, candidates: &[&str]| -> Result<Option<String>> {
        let workspace_hash = hex_digest(workspace.as_bytes());
        let raw = alias_scope(workspace, alias);
        let legacy = legacy_path_scope(workspace, path);
        let enabled = |entries: &RouteEntries, scope: &str| {
            !scope.starts_with("git-ssh-trust:") || current_trust.as_deref() == Some(scope)
                || entries.trust_rules.get(scope).is_some_and(|rules| !rules.is_disjoint(&allowed_trust))
        };
        let claims = |entries: &RouteEntries, conflict_only: bool| {
            let remote_names = entries.remote_names.get(&workspace_hash);
            let named = names.iter().filter_map(|name| {
                if workspace.is_empty() { return None; }
                remote_names.and_then(|remotes| remotes.get(name))
            });
            if !workspace.is_empty() && entries.legacy_workspaces.get(&workspace_hash).is_some_and(|scopes| {
                scopes.iter().any(|scope| !conflict_only || !candidates.contains(&scope.as_str()))
            }) { return true; }
            [entries.aliases.get(&raw), entries.legacy_paths.get(&legacy)].into_iter().flatten().chain(named).any(|scopes| {
                scopes.iter().any(|scope| enabled(entries, scope)
                    && (!conflict_only || !candidates.contains(&scope.as_str())))
            })
        };
        if fallback.is_some() && (claims(&detached, false)
            || candidates.iter().any(|scope| detached.scopes.contains(*scope)))
        {
            return Err(missing());
        }
        let Some(scope) = candidates.iter().copied().find(|scope| active.scopes.contains(*scope)) else {
            if claims(&detached, false) || candidates.iter().any(|scope| detached.scopes.contains(*scope)) {
                return Err(missing());
            }
            if claims(active, false) { return Err(changed()); }
            return Ok(None);
        };
        if claims(active, true) || claims(&detached, true) { return Err(changed()); }
        let exact = match active.paths.get(scope) {
            Some(expected) => *expected == path_hash,
            // 没有路径哈希时，别名或旧记录里的仓库路径必须和本次请求一致。
            None if active.binding_paths.contains_key(scope) => active.binding_paths[scope].contains(&path_hash),
            None => active.aliases.get(&raw).is_some_and(|scopes| scopes.contains(scope))
                || active.legacy_paths.get(&legacy).is_some_and(|scopes| scopes.contains(scope)),
        };
        if !exact { return Err(changed()); }
        Ok(Some(scope.into()))
    };
    if !workspace.is_empty() {
        for shared in shared_workspaces {
            // 用当前 worktree 实际使用的远端名称检查共享目录，只识别冲突，不从中选钥。
            if let Some(remote) = remote.as_deref() {
                let scope = local_scope(shared, remote);
                if detached.scopes.contains(&scope) { return Err(missing()); }
                if active.scopes.contains(&scope) { return Err(changed()); }
            }
            check(shared, &[])?;
        }
        let local = remote.as_ref().map(|remote| local_scope(workspace, remote));
        let candidates = local.as_deref().into_iter().collect::<Vec<_>>();
        if let Some(scope) = check(workspace, &candidates)? {
            return Ok(RememberedRoute::Local(routes.as_ref().ok_or_else(failure)?.database, scope));
        }
        if names.is_empty() {
            if has_workspace(active) { return Err(changed()); }
            if has_workspace(&detached) { return Err(missing()); }
        }
        // 旧换库索引只有合并哈希，无法由新地址反推出原来的仓库或 remote。
        if detached.has_unattributed_local_routes(active) {
            return Err(AgentError::Protocol(ROUTE_UNATTRIBUTED.into()));
        }
    }
    let candidates = [current_remote.as_deref(), current_trust.as_deref()].into_iter().flatten().collect::<Vec<_>>();
    if let Some(scope) = check("", &candidates)? {
        return Ok(RememberedRoute::Remote(routes.as_ref().ok_or_else(failure)?.database, scope));
    }
    // 保留已确认的系统 SSH 路由，只有新仓库可以按使用范围选钥。
    if allow_rule && fallback.is_none() && !remote_override
        && !has_workspace(active) && !has_workspace(&detached)
    {
        if let (Some(routes), Some(target)) = (&routes, target) {
            if matches_rule_scope(&routes.rule_scopes, &target.normalized().map_err(|_| failure())?) {
                return Ok(RememberedRoute::Rule(routes.database));
            }
        }
    }
    Ok(RememberedRoute::None)
}

fn remember_selection(
    vault: &VaultSession,
    scope: &str,
    workspace: &str,
    remote: &str,
    key_id: &str,
    path_hash: &str,
    alias: Option<&str>,
    names: &[String],
    existing_only: bool,
) -> Result<()> {
    let db = vault.db.as_ref().ok_or(AgentError::Locked)?;
    let stored: Option<String> = db.conn().query_row(
        "SELECT (SELECT value FROM sync_state WHERE key=?1)", [scope], |row| row.get(0),
    ).map_err(|_| failure())?;
    let row: Value = stored.as_deref().map(serde_json::from_str).transpose()
        .map_err(|_| failure())?.unwrap_or_default();
    if existing_only && (row["key_id"].as_str() != Some(key_id)
        || !stored_path_matches(&row, path_hash, alias))
    { return Ok(()); }
    let mut aliases = row["ssh_aliases"].as_array().cloned().unwrap_or_default();
    // 一次用钥只能确认本次远端，不能证明旧记录的其他名称已全部找回。
    let names_confirmed = stored.is_none() || confirmed_remote_names(&row);
    let mut stored_names = row["git_remote_names"].as_array().cloned().unwrap_or_default();
    for name in names {
        if !stored_names.iter().any(|prior| prior.as_str() == Some(name.as_str())) {
            stored_names.push(json!(name));
        }
    }
    // 新发现的别名并不包含此旧记录此前使用过的全部地址。
    let legacy_path = row["ssh_legacy_path"] == true || (stored.is_some() && aliases.is_empty());
    if let Some(alias) = alias {
        if !aliases.iter().any(|prior| prior.as_str() == Some(alias)) {
            aliases.push(json!(alias));
        }
    }
    if row["key_id"].as_str() == Some(key_id) && row["ssh_aliases"] == json!(aliases)
        && row["ssh_path"].as_str() == Some(path_hash) && row["reselect"] != true
        && row["git_remote_names"] == json!(stored_names)
    {
        return Ok(());
    }
    let value = json!({"key_id":key_id,"remote":remote,"workspace":workspace,
        "ssh_aliases":aliases,"ssh_path":path_hash,"ssh_legacy_path":legacy_path,
        "git_remote_names":stored_names,"git_remote_names_confirmed":names_confirmed}).to_string();
    update_remembered_routes(vault, || {
        db.conn().execute("INSERT OR REPLACE INTO sync_state(key,value) VALUES (?1,?2)", [scope, &value])
            .map_err(|_| failure())?;
        Ok(())
    })
}

fn stored_path_matches(row: &Value, path_hash: &str, alias: Option<&str>) -> bool {
    match row["ssh_path"].as_str() {
        Some(expected) => expected == path_hash,
        None => alias.is_some_and(|alias| row["ssh_aliases"].as_array()
            .is_some_and(|aliases| aliases.iter().any(|value| value.as_str() == Some(alias)))),
    }
}

fn legacy_record_path_matches(remote: &str, request_path: &str) -> bool {
    let Some((_, normalized)) = remote.split_once('@') else { return false };
    let Some((_, stored)) = normalized.strip_prefix("ssh://").unwrap_or(normalized).split_once('/') else {
        return false;
    };
    legacy_path_scope("", stored) == legacy_path_scope("", request_path)
}

fn legacy_unhashed_path(row: &Value, request_path: &str) -> bool {
    // 升级前没有路径哈希，也没有别名。remote 里的规范化路径就是当时确认的仓库。
    row["ssh_aliases"].as_array().map(|aliases| aliases.is_empty()).unwrap_or(true)
        && row["remote"].as_str().is_some_and(|remote| legacy_record_path_matches(remote, request_path))
}

fn missing_path_allowed(
    current_config: bool, row: &Value, path_hash: &str, alias: Option<&str>, request_path: &str,
) -> bool {
    if current_config { return true; }
    stored_path_matches(row, path_hash, alias) || legacy_unhashed_path(row, request_path)
}

pub(crate) fn trust_path(v: &VaultSession, identity: &str) -> Result<std::path::PathBuf> {
    let config=credpivot_core::read_vault_json(&v.vault_dir).map_err(|_|failure())?;
    Ok(crate::paths::runtime_dir().join("git-trust").join(hex_digest(format!("{}\0{identity}",config.vault_id).as_bytes())))
}

// 库外文件只用于锁库时省去解锁确认；自动签名必须读取加密库内的首次授权记录。
pub(crate) fn trusted_key(v: &VaultSession, identity: &str, path_hash: &str, alias: Option<&str>) -> Option<(String,String)> {
    if !credpivot_core::effective_app_settings().trusts_git_repository(identity) { return None; }
    let data=if v.unlocked {
        v.db.as_ref()?.conn().query_row("SELECT value FROM sync_state WHERE key=?1",
            [trust_scope(identity)],|r|r.get::<_,String>(0)).ok()?.into_bytes()
    } else { std::fs::read(trust_path(v,identity).ok()?).ok()? };
    if data.len()>16384 { return None; }
    let value:Value=serde_json::from_slice(&data).ok()?;
    if value["remote"].as_str()!=Some(identity) { return None; }
    // remote 已经等于本次仓库身份。没有存过路径时不再把缺字段当成路径变化。
    let unhashed = value["ssh_path"].is_null()
        && value["ssh_aliases"].as_array().map(|aliases| aliases.is_empty()).unwrap_or(true);
    if !unhashed && !stored_path_matches(&value, path_hash, alias) { return None; }
    Some((value["key_id"].as_str()?.into(),value["fingerprint"].as_str()?.into()))
}

pub(crate) fn forget_trust(v: &VaultSession, scope: &str) -> Result<()> {
    if !scope.starts_with("git-ssh:") || scope.len()>160 { return Err(failure()); }
    let db=v.db.as_ref().ok_or(AgentError::Locked)?;
    let value=db.conn().query_row("SELECT (SELECT value FROM sync_state WHERE key=?1)",
        [scope],|r|r.get::<_,Option<String>>(0)).map_err(|_|failure())?;
    if let Some(value)=value {
        let value:Value=serde_json::from_str(&value).map_err(|_|failure())?;
        let remote=value["remote"].as_str().ok_or_else(failure)?;
        let path = trust_path(v, remote)?;
        update_remembered_routes(v, || {
            match std::fs::remove_file(path) {
                Ok(()) => {},
                Err(error) if error.kind() == std::io::ErrorKind::NotFound => {},
                Err(error) => return Err(error.into()),
            }
            db.conn().execute("DELETE FROM sync_state WHERE key=?1",
                [trust_scope(remote)]).map_err(|_| failure())?;
            Ok(())
        })?;
    }
    Ok(())
}

async fn choose(stream: &mut UnixStream, vault: &Arc<Mutex<VaultSession>>, target: &GitTarget,
    remembered_database: Option<(u64, u64)>, remembered_scope: Option<&str>, require_local: bool, alias: Option<&str>,
    routing_workspace: Option<&str>, initial_rule: bool,
) -> Result<(String,Option<String>,bool,GitContext)> {
    let remote=target.normalized().map_err(|_|failure())?;
    let authorization_scope=target.identity().map_err(|_|failure())?;
    let routing_target = routing_workspace.filter(|path| !path.is_empty()).map(|path| GitTarget {
        workspace: path.into(), ..target.clone()
    });
    let routing_target = routing_target.as_ref().unwrap_or(target);
    let managed = crate::git_identity::managed_workspace(routing_target)?;
    let workspace = managed.as_ref().map(|item| item.workspace.clone());
    let local = local_scope(workspace.as_deref().unwrap_or(&routing_target.workspace), &authorization_scope);
    let remote_memory = remote_scope(&authorization_scope);
    let path_hash = hex_digest(target.path.as_bytes());
    let missing = || AgentError::Protocol(KEY_MISSING.into());
    if require_local && target.workspace.is_empty() { return Err(missing()); }
    let (id,receiver,candidates,generation,from_rule)={
        let mut v=vault.lock().await;
        if !v.unlocked { return Err(AgentError::Locked); }
        if let Some(database) = remembered_database {
            if route_database(&v.vault_dir)? != Some(database) { return Err(missing()); }
        }
        let db=v.db.as_ref().ok_or(AgentError::Locked)?;
        let owner = vault_route_owner(db.vault_id());
        let config_owner = managed.as_ref().and_then(|item| item.vault_owner.as_deref());
        if config_owner.is_some_and(|configured| configured != owner.as_str()) {
            return Err(missing());
        }
        let current_config = config_owner == Some(owner.as_str());
        if !routing_target.workspace.is_empty() && remembered_scope.is_some_and(|scope| scope != local.as_str()) {
            let local_exists: bool = db.conn().query_row(
                "SELECT EXISTS(SELECT 1 FROM sync_state WHERE key=?1)", [&local], |row| row.get(0),
            ).map_err(|_| failure())?;
            if workspace.is_some() || local_exists { return Err(missing()); }
        }
        let keys=db.list_ssh().map_err(|_|failure())?;
        // 本地副本选择优先；clone 尚无本地仓库时才建立可供后续 pull 使用的远端记忆。
        let mut reselect=false;
        for (scope, source) in [(&local, "local_memory"), (&remote_memory, "remote_memory")] {
            if scope == &local && target.workspace.is_empty() { continue; }
            if remembered_scope.is_some_and(|expected| expected != scope.as_str()) { continue; }
            let stored: Option<String> = db.conn().query_row(
                "SELECT (SELECT value FROM sync_state WHERE key=?1)", [scope], |row| row.get(0),
            ).map_err(|_| failure())?;
            let Some(stored) = stored else {
                if remembered_scope.is_some() || (scope == &local && (workspace.is_some() || require_local)) {
                    return Err(missing());
                }
                continue;
            };
            let value: Value = serde_json::from_str(&stored).map_err(|_| failure())?;
            if value["retired_binding"] == true || (value["formal_binding"] == true && workspace.is_none()) {
                return Err(missing());
            }
            match &value["ssh_path"] {
                Value::String(expected) if expected == &path_hash => {}
                // 本库配置沿用已核对路径。无归属旧记录只看自己保存的路径。
                Value::Null if value["ssh_paths"].as_array().is_some_and(|paths| paths.iter().any(|path| path.as_str() == Some(path_hash.as_str()))) => {}
                Value::Null if value.get("ssh_paths").is_none() && missing_path_allowed(current_config, &value, &path_hash, alias, &target.path) => {}
                _ => return Err(missing()),
            }
            if value["reselect"] == true { reselect = true; break; }
            let key = keys.iter().find(|key| Some(key.id.as_str()) == value["key_id"].as_str())
                .ok_or_else(missing)?;
            return Ok((key.id.clone(), None, false, GitContext {
                repository: remote, authorization_scope, authorization_generation: v.ssh_authorization.generation,
                ssh_path: path_hash, ssh_alias: alias.map(str::to_owned),
                trusted_repository: false, manually_signed: Default::default(), signed: Default::default(), audit: None,
                selection_source: source, matched_rule: None, initial_rule: false,
            }));
        }
        let from_rule = initial_rule && !reselect && workspace.is_none() && !require_local && remembered_scope.is_none();
        if !reselect && !from_rule {
            if require_local || remembered_scope.is_some_and(|scope| scope != trust_scope(&authorization_scope)) {
                return Err(missing());
            }
            let (id, expected) = trusted_key(&v, &authorization_scope, &path_hash, alias).ok_or_else(missing)?;
            let key = keys.iter().find(|key| key.id == id).ok_or_else(missing)?;
            if fingerprint(&key.public_openssh)? != expected { return Err(missing()); }
            return Ok((key.id.clone(), None, false, GitContext {
                repository: remote, authorization_scope, authorization_generation: v.ssh_authorization.generation,
                ssh_path: path_hash, ssh_alias: alias.map(str::to_owned),
                trusted_repository: false, manually_signed: Default::default(), signed: Default::default(), audit: None,
                selection_source: "remote_memory", matched_rule: None, initial_rule: false,
            }));
        }
        let mut candidates = Vec::new();
        for key in &keys {
            let data=credpivot_core::manage_credentials(db.conn(),credpivot_core::VaultAction::ItemDetails {item_id:key.item_id.clone()}).map_err(|_|failure())?;
            let matched_rule=best_matching_rule(&data["details"], &remote);
            let score=matched_rule.map_or(0,|(_,score)|score);
            let policy=data["details"]["ssh_sign_policy"].as_str().filter(|s|!s.is_empty()).map(str::to_owned)
                .unwrap_or_else(||credpivot_core::effective_app_settings().ssh_sign_policy);
            let partition:String=db.conn().query_row("SELECT p.name FROM partitions p JOIN items i ON i.partition_id=p.id WHERE i.id=?1",[&key.item_id],|r|r.get(0)).map_err(|_|failure())?;
            candidates.push(json!({"id":key.id,"label":key.label,"fingerprint":fingerprint(&key.public_openssh)?,"partition":partition,"policy":policy,"score":score,"rule":matched_rule.map(|(rule,_)|rule),
                "commit_identity": data["details"]["ssh_git_identity"]}));
        }
        if from_rule {
            let best = candidates.iter().filter_map(|candidate| candidate["score"].as_u64()).max().unwrap_or(0);
            if best == 0 { return Err(AgentError::Protocol(RULE_CHANGED.into())); }
            candidates.retain(|candidate| candidate["score"].as_u64() == Some(best));
            if let [candidate] = candidates.as_slice() {
                let key_id = candidate["id"].as_str().ok_or_else(failure)?.to_owned();
                return Ok((key_id, None, false, GitContext {
                    repository: remote, authorization_scope, authorization_generation: v.ssh_authorization.generation,
                    ssh_path: path_hash, ssh_alias: alias.map(str::to_owned),
                    trusted_repository: false, manually_signed: Default::default(), signed: Default::default(), audit: None,
                    selection_source: "rule", matched_rule: candidate["rule"].as_str().map(str::to_owned), initial_rule: true,
                }));
            }
        }
        if candidates.is_empty() { return Err(missing()); }
        if candidates.len()>500 || v.ssh_authorization.pending.len()>=8 { return Err(failure()); }
        let generation=v.ssh_authorization.generation;
        let (reply,receiver)=oneshot::channel(); let id=uuid::Uuid::new_v4().to_string();
        v.ssh_authorization.pending.insert(id.clone(),PendingAuthorization {
            id:id.clone(),key_label:String::new(),fingerprint:String::new(),caller:"Git SSH".into(),policy:"git_select".into(),
            git:Some(GitContext {repository:remote.clone(),authorization_scope:authorization_scope.clone(),authorization_generation:generation,
                ssh_path:path_hash.clone(),ssh_alias:alias.map(str::to_owned),
                trusted_repository:false,manually_signed:Default::default(),signed:Default::default(),audit:None,
                selection_source:if from_rule { "multiple_rules" } else { "reselect" },matched_rule:None,initial_rule:from_rule}),
            candidates:candidates.clone(),created:Instant::now(),reply,
            reuse_seconds:Some(credpivot_core::effective_app_settings().git_ssh_auth_seconds),
        });
        (id,receiver,candidates,generation,from_rule)
    };
    let mut disconnected=[0];
    let decision=tokio::select! {
        value=tokio::time::timeout(Duration::from_secs(90),receiver)=>value.ok().and_then(|v|v.ok()),
        _=stream.read(&mut disconnected)=>None,
    };
    let mut v=vault.lock().await; v.ssh_authorization.pending.remove(&id);
    let denied = || AgentError::Protocol(AUTHORIZATION_FAILED.into());
    if v.ssh_authorization.generation!=generation { return Err(denied()); }
    let selected=decision.filter(|d|d.approved && (from_rule || d.remember)).ok_or_else(denied)?;
    let candidate=candidates.iter().find(|c|c["id"].as_str()==Some(selected.key_id.as_str())).ok_or_else(failure)?;
    if !v.unlocked { return Err(AgentError::Locked); }
    let db=v.db.as_ref().ok_or(AgentError::Locked)?;
    let key=db.list_ssh().map_err(|_|failure())?.into_iter().find(|k|k.id==selected.key_id).ok_or_else(missing)?;
    if candidate["fingerprint"].as_str()!=Some(fingerprint(&key.public_openssh)?.as_str()) { return Err(failure()); }
    v.touch_activity();
    Ok((key.id,Some(candidate["policy"].as_str().ok_or_else(failure)?.into()),selected.remember,GitContext {
        repository:remote,authorization_scope,authorization_generation:generation,selection_source:"manual",matched_rule:candidate["rule"].as_str().map(str::to_owned),
        ssh_path:path_hash,ssh_alias:alias.map(str::to_owned),
        trusted_repository:false,manually_signed:Default::default(),signed:Default::default(),audit:None,initial_rule:from_rule,
    }))
}

async fn selection_reply(stream: &mut UnixStream, payload: Value) -> Result<()> {
    let reply = serde_json::to_vec(&payload).map_err(|_| failure())?;
    let write = async {
        stream.write_all(&(reply.len() as u32).to_be_bytes()).await?;
        stream.write_all(&reply).await?;
        Ok::<(), AgentError>(())
    };
    match tokio::time::timeout(Duration::from_secs(10), write).await {
        Ok(result) => result,
        Err(_) => Err(failure()),
    }
}

pub(crate) async fn helper_outdated_reply(stream: &mut UnixStream) -> Result<()> {
    selection_reply(stream, json!({"error": HELPER_OUTDATED})).await
}

pub(crate) async fn serve_selection(stream: &mut UnixStream, vault: Arc<Mutex<VaultSession>>, peer: crate::peer_auth::AuthenticatedGitHelper, body: &[u8]) -> Result<()> {
    let pid = peer.pid();
    if body.len()>16384 { return Err(failure()); }
    let request: Value = serde_json::from_slice(body).map_err(|_|failure())?;
    let auto = request["allow_automatic_identity"] == true && git_checkout::enabled();
    let signature_ack = request["signature_ack"] == true;
    let origin_directory = request["origin_directory"].as_str().unwrap_or("").to_owned();
    let operation = request["operation"].as_str().unwrap_or("").to_owned();
    let remembered_database: Option<(u64, u64)> = serde_json::from_value(request["remembered_database"].clone())
        .map_err(|_| failure())?;
    let remembered_scope = request["remembered_scope"].as_str().map(str::to_owned);
    let initial_rule = request["initial_rule"] == true && operation == "fetch"
        && remembered_database.is_some() && remembered_scope.is_none();
    let routing_workspace = request["routing_workspace"].as_str().map(str::to_owned);
    let remote_names: Vec<String> = request["git_remote_names"].as_array().into_iter().flatten()
        .filter_map(Value::as_str)
        .filter(|name| name.len() == 64 && name.bytes().all(|byte| byte.is_ascii_hexdigit()))
        .map(str::to_owned).collect();
    let require_local = request["remembered_local"] == true;
    let alias = request["ssh_alias"].as_str().filter(|alias| {
        alias.len() == 64 && alias.bytes().all(|byte| byte.is_ascii_hexdigit())
    }).map(str::to_owned);
    let invocation = auto.then(|| git_checkout::git_invocation(pid)).flatten();
    let mut target:GitTarget=serde_json::from_value(request).map_err(|_|failure())?;
    if matches!(&invocation, Some(GitInvocation::Clone { .. })) { target.workspace.clear(); }
    target.normalized().map_err(|_|failure())?;
    let path_hash = hex_digest(target.path.as_bytes());
    let trusted_repository={
        let mut v=vault.lock().await;
        if v.idle_expired() { v.lock(); }
        trusted_key(&v,&target.identity().map_err(|_|failure())?,&path_hash,alias.as_deref()).is_some()
    };
    if !vault.lock().await.unlocked {
        let git=GitContext {repository:target.normalized().map_err(|_|failure())?,authorization_scope:target.identity().map_err(|_|failure())?,
            ssh_path:path_hash,ssh_alias:alias.clone(),
            trusted_repository,manually_signed:Default::default(),signed:Default::default(),audit:None,
            authorization_generation:0,selection_source:"pending",matched_rule:None,initial_rule};
        if ssh_agent::authorize_unlock(stream, &vault, "CredPivot Git SSH", Some(&git)).await.is_none() {
            return selection_reply(stream, json!({"error": AUTHORIZATION_FAILED})).await;
        }
    }
    let (key_id, confirmed_policy, remember, mut git) = match choose(
        stream, &vault, &target, remembered_database, remembered_scope.as_deref(), require_local, alias.as_deref(),
        routing_workspace.as_deref(), initial_rule,
    ).await {
        Ok(selection) => selection,
        Err(AgentError::Protocol(code)) if matches!(code.as_str(), KEY_MISSING | AUTHORIZATION_FAILED | RULE_CHANGED) => {
            return selection_reply(stream, json!({"error": code})).await;
        }
        Err(error) => return Err(error),
    };
    git.audit = Some(ssh_agent::GitAudit { origin_directory, operation });
    let directory=crate::paths::runtime_dir().join("git-sockets"); std::fs::create_dir_all(&directory)?;
    #[cfg(unix)] { use std::os::unix::fs::PermissionsExt; std::fs::set_permissions(&directory,std::fs::Permissions::from_mode(0o700))?; }
    let nonce=uuid::Uuid::new_v4().simple().to_string();
    let path=directory.join(&nonce[..12]);
    if path.as_os_str().len()>=104 { return Err(failure()); }
    #[cfg(not(target_os = "macos"))]
    let listener=tokio::net::UnixListener::bind(&path)?;
    let result=async {
        let (public, binding, enforced)={
            let mut v=vault.lock().await;
            if !v.unlocked { return Err(AgentError::Locked); }
            // 锁库或撤销记忆可能发生在选择完成后；不能重新建立已被撤销的授权。
            if v.ssh_authorization.generation!=git.authorization_generation { return Err(failure()); }
            let keys = v.db.as_ref().ok_or(AgentError::Locked)?.list_ssh().map_err(|_| failure())?;
            let Some(key) = keys.into_iter().find(|key| key.id == key_id) else {
                return selection_reply(stream, json!({"error": KEY_MISSING})).await;
            };
            if !rule_selection_is_current(&v, &git, &key_id)? {
                return selection_reply(stream, json!({"error": RULE_CHANGED})).await;
            }
            let binding = match crate::git_identity::prepare_ssh_binding(&v, &target, &key_id) {
                Ok(binding) => binding,
                Err(error) => {
                    selection_reply(stream, json!({"error": "commit_identity"})).await?;
                    return Err(error);
                }
            };
            if require_local && remembered_scope.is_none() && matches!(&binding, SshBinding::Unmanaged) {
                return selection_reply(stream, json!({"error": KEY_MISSING})).await;
            }
            if let Some(policy)=confirmed_policy { v.ssh_authorization.approve_once(key_id.clone(),nonce.clone(),policy); }
            let enforced = if matches!(&binding, SshBinding::Unmanaged) {
                None
            } else {
                crate::git_identity::commit_identity(&v, &key_id)?
            };
            (key.public_openssh, binding, enforced)
        };
        let mut identity_managed = !matches!(&binding, SshBinding::Unmanaged);
        let binding_ack = matches!(&binding, SshBinding::Pending(_));
        let automatic_ack = !identity_managed && git.selection_source != "manual" && match &invocation {
            Some(GitInvocation::Clone { automatic, .. }) => *automatic,
            Some(GitInvocation::ExistingRepository { automatic, .. } | GitInvocation::ExplicitRepository { automatic, .. }) => {
                *automatic && !target.workspace.is_empty()
            }
            _ => false,
        };
        let mut reply_body = json!({"key_id":key_id,"public":public,"socket":path.to_string_lossy(),
            "binding_ack":binding_ack,"automatic_ack":automatic_ack,"signature_ack":signature_ack});
        if let Some((name, email)) = enforced.as_ref().and_then(|identity| identity.parts()) {
            reply_body["commit_name"] = json!(name);
            reply_body["commit_email"] = json!(email);
        }
        selection_reply(stream, reply_body).await?;
        // 适配器启动 SSH 后回传子进程 PID；同用户的其他进程也不能抢用本次授权。
        let mut child=[0;4];
        tokio::time::timeout(Duration::from_secs(10),stream.read_exact(&mut child)).await.map_err(|_|failure())??;
        let child=u32::from_be_bytes(child);
        if child==0 { return Err(failure()); }
        #[cfg(target_os = "macos")]
        let lease = {
            let mut started = [0; 8];
            tokio::time::timeout(Duration::from_secs(10), stream.read_exact(&mut started)).await.map_err(|_|failure())??;
            let lease = crate::git_child::Lease::bind(&path, child, u64::from_be_bytes(started))?;
            tokio::time::timeout(Duration::from_secs(10), stream.write_all(&[1])).await.map_err(|_|failure())??;
            lease
        };
        #[cfg(target_os = "macos")]
        let listener = &lease.listener;
        let mut connections=tokio::task::JoinSet::new();
        let succeeded = {
            let completion = async {
                let mut closed = [0; 4];
                stream.read_exact(&mut closed).await.map(|_| u32::from_be_bytes(closed) == 0)
            };
            tokio::pin!(completion);
            loop { tokio::select! {
                completed=&mut completion=>break completed.unwrap_or(false),
                accepted=listener.accept()=>{ let (socket,_)=accepted?;
                    #[cfg(target_os = "macos")]
                    let same_child = lease.accepts(&socket);
                    #[cfg(not(target_os = "macos"))]
                    let same_child = socket.peer_cred().is_ok_and(|cred|
                        cred.uid() == unsafe { libc::getuid() } && cred.pid().map(|pid| pid as u32) == Some(child));
                    if !same_child { continue; }
                    let vault=vault.clone(); let key=key_id.clone(); let scope=nonce.clone(); let git=git.clone();
                    connections.spawn(async move { let _=ssh_agent::selected_connection(socket,vault,key,scope,git).await; }); },
                _=connections.join_next(), if !connections.is_empty()=>{},
            }}
        };
        connections.abort_all();
        if succeeded && signature_ack {
            let signed = git.signed.load(std::sync::atomic::Ordering::Acquire);
            stream.write_all(&[u8::from(!signed)]).await?;
            if !signed { return Err(failure()); }
        }
        if succeeded {
            let mut v=vault.lock().await;
            // 传输期间的“忘记/重新选择”仍须生效，旧任务不能在结束时写回已撤销的记忆。
            let mut still_authorized = v.unlocked && v.ssh_authorization.generation==git.authorization_generation
                && rule_selection_is_current(&v, &git, &key_id).unwrap_or(false);
            if let SshBinding::Pending(pending) = binding {
                let result = if still_authorized { pending.finish(&v, &key_id) } else { Err(failure()) };
                if result.is_ok() { v.ssh_authorization.clear(); }
                stream.write_all(&[u8::from(result.is_err())]).await?;
                result?;
            }
            if automatic_ack {
                let result = if still_authorized && git.signed.load(std::sync::atomic::Ordering::Acquire)
                    && git_checkout::enabled()
                {
                    match invocation {
                        Some(GitInvocation::ExistingRepository { .. } | GitInvocation::ExplicitRepository { automatic: true, .. }) => match fingerprint(&public) {
                            Ok(fingerprint) => {
                                let workspace = target.workspace.clone();
                                let target = target.clone();
                                let key_id = key_id.clone();
                                drop(v);
                                let result = crate::git_identity::bind_automatically(
                                    &vault, &workspace, &target, &key_id, &fingerprint,
                                    git.authorization_generation,
                                ).await;
                                v = vault.lock().await;
                                still_authorized = v.unlocked
                                    && v.ssh_authorization.generation == git.authorization_generation
                                    && rule_selection_is_current(&v, &git, &key_id).unwrap_or(false);
                                result
                            }
                            Err(error) => Err(error),
                        },
                        Some(GitInvocation::Clone { process, .. }) => fingerprint(&public).and_then(|fingerprint| {
                            let receipts = &mut v.ssh_authorization.clone_receipts;
                            receipts.retain(|_, receipt| receipt.live());
                            if receipts.len() < 128 || receipts.contains_key(&process) {
                                drop(receipts.remove(&process));
                                let receipt = CloneReceipt::publish(
                                    process, target.clone(), key_id.clone(), fingerprint, git.authorization_generation,
                                )?;
                                receipts.insert(process, receipt);
                            }
                            Ok(false)
                        }),
                        _ => Ok(false),
                    }
                } else { Ok(false) };
                let failed = result.is_err();
                match result {
                    Ok(applied) => identity_managed = applied,
                    Err(_) => crate::diagnostics::warn("git_ssh", "automatic commit identity was not saved"),
                }
                stream.write_all(&[u8::from(failed)]).await?;
            }
            if still_authorized {
                let session = &mut *v;
                if let Some(db) = session.db.as_ref() {
                    let establish_trust=git.manually_signed.load(std::sync::atomic::Ordering::Relaxed)
                        && (git.selection_source!="manual" || remember)
                        && credpivot_core::effective_app_settings().trusts_git_repository(&git.authorization_scope)
                        && ssh_agent::signing_policy(session,&key_id)?.1=="session";
                    if (remember || establish_trust || git.selection_source == "remote_memory"
                        || (git.selection_source == "local_memory" && alias.is_some()))
                        && db.list_ssh().map_err(|_|failure())?.iter().any(|k|k.id==key_id && k.public_openssh==public)
                    {
                        if !identity_managed {
                            let (local, remote) = scopes(&target)?;
                            let scope = if target.workspace.is_empty() { &remote } else { &local };
                            remember_selection(session, scope, &target.workspace, &git.authorization_scope,
                                &key_id, &git.ssh_path, alias.as_deref(), &remote_names, false)?;
                            if !target.workspace.is_empty() && git.selection_source == "remote_memory" && alias.is_some() {
                                remember_selection(session, &remote, "", &git.authorization_scope,
                                    &key_id, &git.ssh_path, alias.as_deref(), &[], true)?;
                            }
                            if remember { session.ssh_authorization.clear(); }
                        }
                        if establish_trust {
                            let path=trust_path(session,&git.authorization_scope)?;
                            let directory=path.parent().ok_or_else(failure)?;
                            std::fs::create_dir_all(directory)?;
                            #[cfg(unix)] { use std::os::unix::fs::PermissionsExt; std::fs::set_permissions(directory,std::fs::Permissions::from_mode(0o700))?; }
                            let trust = trust_scope(&git.authorization_scope);
                            let stored: Option<String> = db.conn().query_row(
                                "SELECT (SELECT value FROM sync_state WHERE key=?1)", [&trust], |row| row.get(0),
                            ).map_err(|_| failure())?;
                            let old: Value = stored.as_deref().map(serde_json::from_str).transpose()
                                .map_err(|_| failure())?.unwrap_or_default();
                            let mut aliases = if old["ssh_path"].as_str() == Some(git.ssh_path.as_str()) {
                                old["ssh_aliases"].as_array().cloned().unwrap_or_default()
                            } else { Vec::new() };
                            if let Some(alias) = &alias {
                                if !aliases.iter().any(|value| value.as_str() == Some(alias.as_str())) {
                                    aliases.push(json!(alias));
                                }
                            }
                            let record=serde_json::to_vec(&json!({"remote":git.authorization_scope,"key_id":key_id,
                                "fingerprint":fingerprint(&public)?,"ssh_path":git.ssh_path,"ssh_aliases":aliases,
                                "ssh_legacy_path":old["ssh_legacy_path"] == true || (stored.is_some() && old["ssh_path"].is_null())
                            })).map_err(|_|failure())?;
                            let record_text=std::str::from_utf8(&record).map_err(|_|failure())?;
                            update_remembered_routes(session, || {
                                db.conn().execute("INSERT OR REPLACE INTO sync_state(key,value) VALUES (?1,?2)",
                                    [trust.as_str(), record_text]).map_err(|_| failure())?;
                                Ok(())
                            })?;
                            credpivot_core::write_file_atomic(&path,&record).map_err(|_|failure())?;
                        }
                    }
                }
            }
        }
        Ok(())
    }.await;
    #[cfg(not(target_os = "macos"))]
    { drop(listener); let _=std::fs::remove_file(path); }
    result
}

/// 独立的 Git SSH 适配程序入口；只转交参数与公钥引用，不导出私钥。
pub fn run_adapter() -> std::result::Result<i32,String> {
    #[cfg(target_os = "macos")]
    if let Some(result) = crate::git_child::run_if_requested() {
        return result.map(|_| 0).map_err(|_| "CredPivot SSH 启动未获确认或已取消。".into());
    }
    if std::env::args_os().nth(1).is_some_and(|argument| argument == "--post-checkout") {
        git_checkout::run_checkout_hook();
        return Ok(0);
    }
    #[cfg(target_os = "macos")]
    if std::env::args_os().nth(1).is_some_and(|argument| argument == "--exec-system-ssh") {
        return Ok(exec_system_ssh(std::env::args_os().skip(2)));
    }
    let isolated_jump = std::env::args_os().nth(1).is_some_and(|arg| arg == "--system-ssh-jump");
    let inherited_sandbox = !isolated_jump && std::env::var_os(SYSTEM_SSH_ENV).is_some()
        && std::env::var_os(JUMP_HELPER_ENV).is_some()
        && std::env::args_os().skip(1).any(|arg| arg == "-W");
    if isolated_jump || inherited_sandbox {
        let args: Vec<OsString> = std::env::args_os().skip(if isolated_jump { 2 } else { 1 }).collect();
        let config = read_ssh_config(system_ssh_probe(inherited_sandbox).arg("-G").args(&args))
            .map_err(|_| "无法读取系统 SSH 跳板配置".to_owned())?;
        return Ok(system_ssh(&args, &config, inherited_sandbox));
    }
    adapter().map_err(|_| "CredPivot Git SSH 连接失败或已取消。请确认 App 已启动、保险库可解锁，以及 Git 接入与密钥使用范围配置正确。".into())
}

fn origin_directory() -> String {
    std::env::current_dir()
        .ok()
        .filter(|path| path.is_absolute())
        .and_then(|path| path.to_str().map(str::to_owned))
        .filter(|path| path.len() <= 4096 && !path.chars().any(char::is_control))
        .unwrap_or_default()
}

fn git_remote_command(input: &str) -> Option<(&str, String)> {
    // Git 在远端程序后追加一个 sq_quote_buf 编码的路径参数。
    for (offset, separator) in input.rmatch_indices(" '") {
        let mut rest = &input[offset + separator.len()..];
        let mut path = String::new();
        while let Some((segment, tail)) = rest.split_once('\'') {
            path.push_str(segment);
            if tail.is_empty() {
                return Some((&input[..offset], path));
            }
            if let Some(next) = tail.strip_prefix("\\''") {
                path.push('\'');
                rest = next;
            } else if let Some(next) = tail.strip_prefix("\\!'") {
                path.push('!');
                rest = next;
            } else {
                break;
            }
        }
    }
    None
}

fn is_credpivot_socket(path: &Path) -> bool {
    #[cfg(target_os = "macos")]
    {
        let path = match path.strip_prefix("~") {
            Ok(relative) => crate::paths::dirs_home().join(relative),
            Err(_) => path.to_owned(),
        };
        let resolved = path.canonicalize().ok();
        return credpivot_runtime_roots().iter().any(|root| {
            let socket = root.join("ssh.sock");
            path == socket || resolved.as_ref().is_some_and(|resolved| *resolved == socket)
        });
    }
    #[cfg(not(target_os = "macos"))]
    {
    let socket = crate::paths::ssh_agent_socket_path();
    path == socket.as_path() || path.strip_prefix("~").is_ok_and(|relative| {
        crate::paths::dirs_home().join(relative) == socket
    }) || path.canonicalize().ok().zip(socket.canonicalize().ok()).is_some_and(|(path, socket)| path == socket)
    }
}

fn system_ssh_probe(inherited_sandbox: bool) -> Command {
    let mut command = ssh_config_command(inherited_sandbox);
    command.env(SYSTEM_SSH_ENV, "1");
    command
}

#[cfg(target_os = "macos")]
fn credpivot_runtime_roots() -> BTreeSet<PathBuf> {
    let mut homes = BTreeSet::from([crate::paths::dirs_home()]);
    if let Ok(runtime) = crate::paths::git_helper_runtime_dir() {
        if let Some(home) = runtime.parent() { homes.insert(home.into()); }
    }
    homes.into_iter().flat_map(|home| [home.join(".credpivot"), home.join(".credpivot-debug")])
        .flat_map(|path| [path.canonicalize().ok(), Some(path)]).flatten().collect()
}

#[cfg(target_os = "macos")]
fn sandboxed_command(program: &Path, allowed_leases: &[&Path]) -> Command {
    let mut profile = String::from("(version 1) (allow default)");
    for root in credpivot_runtime_roots() {
        for socket in [root.join("ssh.sock"), root.join("agent.sock")] {
            let path = json!(socket.to_string_lossy());
            profile.push_str(&format!(" (deny network-outbound (remote unix-socket (path-literal {path})))"));
            profile.push_str(&format!(" (deny file-write-data (literal {path}))"));
        }
        let leases = json!(root.join("git-sockets").to_string_lossy());
        let mut network_filter = format!("(remote unix-socket (subpath {leases}))");
        let mut write_filter = format!("(subpath {leases})");
        for lease in allowed_leases {
            let path = json!(lease.to_string_lossy());
            network_filter = format!("(require-all {network_filter} (require-not (remote unix-socket (path-literal {path}))))");
            write_filter = format!("(require-all {write_filter} (require-not (literal {path})))");
        }
        profile.push_str(&format!(" (deny network-outbound {network_filter})"));
        profile.push_str(&format!(" (deny file-write-data {write_filter})"));
    }
    let mut command = Command::new("/usr/bin/sandbox-exec");
    command.args(["-p", &profile]).arg(program);
    command
}

fn ssh_config_command(inherited_sandbox: bool) -> Command {
    #[cfg(target_os = "macos")]
    if !inherited_sandbox { return sandboxed_command(Path::new("/usr/bin/ssh"), &[]); }
    let _ = inherited_sandbox;
    Command::new("/usr/bin/ssh")
}

fn native_system_ssh(jump_helper: Option<&Path>) -> Command {
    use std::os::unix::process::CommandExt;
    let mut ssh = Command::new("/usr/bin/ssh");
    // An existing master has its own identity and forwarding settings, outside this sandbox.
    ssh.args(["-o", "ControlPath=none", "-o", "ControlMaster=no"]);
    if let Some(helper) = jump_helper {
        // OpenSSH 用 argv[0] 构造 ProxyJump 子命令。保留原生参数并让子进程继承沙箱。
        ssh.arg0(format!("\"${JUMP_HELPER_ENV}\""))
            .env(JUMP_HELPER_ENV, helper);
    }
    ssh
}

#[cfg(target_os = "macos")]
fn exec_system_ssh(args: impl Iterator<Item = OsString>) -> i32 {
    use std::os::unix::process::CommandExt;
    let jump_helper = std::env::var_os(JUMP_HELPER_ENV).map(PathBuf::from);
    let error = native_system_ssh(jump_helper.as_deref()).args(args).exec();
    eprintln!("无法执行系统 SSH：{error}");
    1
}

fn system_ssh(args: &[OsString], config: &str, inherited_sandbox: bool) -> i32 {
    use std::os::unix::process::CommandExt;
    let agent = ssh_value(config, "identityagent");
    let default_socket = std::env::var_os("SSH_AUTH_SOCK");
    let has_credpivot_default = default_socket.as_deref()
        .is_some_and(|path| is_credpivot_socket(Path::new(path)));
    let uses_credpivot = match agent {
        None | Some("SSH_AUTH_SOCK" | "$SSH_AUTH_SOCK") => has_credpivot_default,
        Some(name) if name.starts_with('$') => std::env::var_os(&name[1..])
            .is_some_and(|path| is_credpivot_socket(Path::new(&path))),
        Some(path) => is_credpivot_socket(Path::new(path)),
    };
    let Ok(helper) = std::env::current_exe() else {
        eprintln!("无法定位系统 SSH 跳板入口");
        return 1;
    };
    let jump_helper = Some(helper.as_path());
    // 实际配置会重读，不能用第一次 -G 的 ProxyCommand 结果决定是否隔离。
    #[cfg(target_os = "macos")]
    let mut ssh = if inherited_sandbox { native_system_ssh(jump_helper) } else {
        let mut command = sandboxed_command(&helper, &[]);
        command.arg("--exec-system-ssh").env_remove(JUMP_HELPER_ENV);
        if let Some(helper) = jump_helper { command.env(JUMP_HELPER_ENV, helper); }
        command
    };
    #[cfg(not(target_os = "macos"))]
    let mut ssh = { let _ = inherited_sandbox; native_system_ssh(jump_helper) };
    ssh.env(SYSTEM_SSH_ENV, "1");
    if has_credpivot_default {
        // 跳板的 IdentityAgent 仍可能展开 ${SSH_AUTH_SOCK}。空值可展开，但不会连接 Agent。
        ssh.env("SSH_AUTH_SOCK", "");
    }
    if uses_credpivot {
        let identity_agent = if default_socket.is_some() && !has_credpivot_default {
            "IdentityAgent=SSH_AUTH_SOCK"
        } else {
            "IdentityAgent=none"
        };
        ssh.args(["-o", identity_agent]);
    }
    let error = ssh.args(args).exec();
    eprintln!("无法执行系统 SSH：{error}");
    1
}

fn jump_proxy(jumps: &str, options: &[String]) -> Result<String> {
    let (previous, last) = jumps.rsplit_once(',').map_or((None, jumps), |(previous, last)| (Some(previous), last));
    let last = last.strip_prefix("ssh://").unwrap_or(last);
    let (user, endpoint) = last.rsplit_once('@').map_or((None, last), |(user, endpoint)| (Some(user), endpoint));
    let (host, port) = if let Some(ipv6) = endpoint.strip_prefix('[') {
        let (host, tail) = ipv6.split_once(']').ok_or_else(failure)?;
        let port = if tail.is_empty() { None } else { Some(tail.strip_prefix(':').ok_or_else(failure)?) };
        (host, port)
    } else {
        endpoint.split_once(':').map_or((endpoint, None), |(host, port)| (host, Some(port)))
    };
    if host.is_empty() || host.starts_with('-') || host.chars().any(char::is_whitespace) {
        return Err(failure());
    }
    let quote = |value: &str| -> Result<String> {
        if value.is_empty() || value.chars().any(char::is_control) { return Err(failure()); }
        Ok(format!("'{}'", value.replace('%', "%%").replace('\'', "'\\''")))
    };
    let helper = std::env::current_exe()?;
    let mut command = quote(helper.to_str().ok_or_else(failure)?)?;
    command.push_str(" --system-ssh-jump");
    let mut index = 0;
    let mut config = None;
    while let Some(option) = options.get(index) {
        match option.as_str() {
            "-F" => { config = options.get(index + 1); index += 2; }
            "-p" | "-l" | "-o" | "-i" | "-J" => index += 2,
            "-v" | "-vv" | "-vvv" => { command.push(' '); command.push_str(option); index += 1; }
            _ => index += 1,
        }
    }
    for (flag, value) in [(" -F ", config.map(String::as_str)), (" -J ", previous), (" -l ", user)] {
        if let Some(value) = value { command.push_str(flag); command.push_str(&quote(value)?); }
    }
    if let Some(port) = port {
        if port.parse::<u16>().ok().is_none_or(|port| port == 0) { return Err(failure()); }
        command.push_str(" -p ");
        command.push_str(&quote(port)?);
    }
    command.push_str(" -W '[%h]:%p' -- ");
    command.push_str(&quote(host)?);
    Ok(command)
}

fn ssh_config_words(value: &str, comments: bool) -> Result<Vec<String>> {
    let mut words = Vec::new();
    let mut chars = value.chars().peekable();
    while let Some(first) = chars.peek().copied() {
        if matches!(first, ' ' | '\t') { chars.next(); continue; }
        if comments && first == '#' { break; }
        let mut quote = None;
        let mut word = String::new();
        while let Some(ch) = chars.next() {
            if ch == '\\' {
                if let Some(next) = chars.next_if(|next| matches!(*next, '\\' | '\'' | '"') || (quote.is_none() && *next == ' ')) {
                    word.push(next);
                } else {
                    word.push(ch);
                }
                continue;
            }
            match quote {
                Some(delimiter) if ch == delimiter => quote = None,
                None if matches!(ch, '\'' | '"') => quote = Some(ch),
                None if matches!(ch, ' ' | '\t') => break,
                _ => word.push(ch),
            }
        }
        if quote.is_some() { return Err(failure()); }
        words.push(word);
    }
    Ok(words)
}

fn ssh_config_argument<'a>(line: &'a str, keyword: &str) -> Option<&'a str> {
    let line = line.trim_start_matches([' ', '\t']);
    let end = line.find([' ', '\t', '='])?;
    let value = line[end..].trim_start_matches([' ', '\t']);
    line[..end].eq_ignore_ascii_case(keyword).then(|| value.strip_prefix('=').unwrap_or(value))
}

fn ssh_config_sources(trace: &str, probe_started: SystemTime) -> Result<Vec<String>> {
    let sources = trace.lines().filter_map(|line| line.strip_prefix("debug1: Reading configuration data "))
        .collect::<BTreeSet<_>>();
    let mut configs = Vec::new();
    for path in sources {
        let before = std::fs::metadata(path)?;
        if (!before.is_file() && path != "/dev/null") || before.modified()? > probe_started {
            return Err(failure());
        }
        let contents = std::fs::read_to_string(path)?;
        let after = std::fs::metadata(path)?;
        if (before.dev(), before.ino(), before.ctime(), before.ctime_nsec())
            != (after.dev(), after.ino(), after.ctime(), after.ctime_nsec())
        {
            return Err(failure());
        }
        configs.push(contents);
    }
    Ok(configs)
}

fn host_key_algorithms(resolved: &str, configs: &[String], options: &[String]) -> Result<Option<String>> {
    let expected = ssh_value(resolved, "hostkeyalgorithms").ok_or_else(failure)?;
    let command_value = options.windows(2).filter(|pair| pair[0] == "-o")
        .find_map(|pair| ssh_config_argument(&pair[1], "hostkeyalgorithms"));
    let mut candidates = BTreeSet::new();
    if let Some(value) = command_value {
        let words = ssh_config_words(value, true)?;
        if words.len() != 1 { return Err(failure()); }
        candidates.insert(words.into_iter().next());
    } else {
        candidates.insert(None);
        for line in configs.iter().flat_map(|config| config.lines()) {
            if let Some(value) = ssh_config_argument(line, "hostkeyalgorithms") {
                let words = ssh_config_words(value, true)?;
                if words.len() != 1 { return Err(failure()); }
                candidates.insert(words.into_iter().next());
            }
        }
    }
    let mut selected = None;
    let mut reorder = None;
    for candidate in candidates {
        let mut probe = ssh_config_command(false);
        probe.args(["-G", "-F", "/dev/null"]);
        if let Some(value) = &candidate {
            probe.arg("-o").arg(format!("HostKeyAlgorithms={value}"));
        }
        let output = read_ssh_config(probe.arg("localhost"))?;
        if ssh_value(&output, "hostkeyalgorithms") != Some(expected) { continue; }
        let known_hosts_order = candidate.as_deref().is_none_or(|value| value.starts_with(['+', '-']));
        // 展开列表相同而协商模式不同的配置无法由 -G 区分，不能静默改变行为。
        if reorder.is_some_and(|previous| previous != known_hosts_order) { return Err(failure()); }
        reorder = Some(known_hosts_order);
        selected = Some(candidate);
    }
    selected.ok_or_else(failure)
}

fn known_hosts_files(resolved: &str, trace: &str, configs: &[String], options: &[String])
    -> Result<[(&'static str, Vec<String>); 2]>
{
    let command_options = options.windows(2).filter_map(|pair| (pair[0] == "-o").then_some(pair[1].as_str()));
    let expansions = trace.lines().filter_map(|line| line.strip_prefix("debug3: expanded UserKnownHostsFile "))
        .collect::<Vec<_>>();
    let resolve = |keyword: &'static str, defaults: [&str; 2], expand: bool| -> Result<(&'static str, Vec<String>)> {
        let expected = ssh_value(resolved, keyword).ok_or_else(failure)?;
        let mut matches = BTreeSet::new();
        // ssh -G prints these lists without quoting. Recover the original argument boundaries
        // from OpenSSH's config sources and reject displays with more than one interpretation.
        let mut candidates = vec![defaults.map(str::to_owned).to_vec(), vec!["none".into()]];
        for line in configs.iter().flat_map(|config| config.lines()).chain(command_options.clone()) {
            if let Some(value) = ssh_config_argument(line, keyword) {
                candidates.push(ssh_config_words(value, true)?);
            }
        }
        for mut files in candidates {
            if files.len() == 1 && files[0].eq_ignore_ascii_case("none") {
                if expected == "none" { matches.insert(Vec::new()); }
                continue;
            }
            if expand {
                for file in &mut files {
                    let prefix = format!("'{file}' -> '");
                    if let Some(expanded) = expansions.iter().find_map(|line| line.strip_prefix(prefix.as_str())?.strip_suffix('\'')) {
                        *file = expanded.into();
                    } else if file.starts_with('~') || file.contains('%') || file.contains("${") {
                        // An inactive directive may contain tokens not expanded by this invocation.
                        file.clear();
                    }
                }
            }
            if files.iter().all(|path| !path.is_empty() && !path.chars().any(|ch| ch.is_control() && ch != '\t'))
                && files.join(" ") == expected
            {
                matches.insert(files);
            }
        }
        if matches.len() != 1 { return Err(failure()); }
        Ok((keyword, matches.into_iter().next().ok_or_else(failure)?))
    };
    Ok([
        resolve("globalknownhostsfile", ["/etc/ssh/ssh_known_hosts", "/etc/ssh/ssh_known_hosts2"], false)?,
        resolve("userknownhostsfile", ["~/.ssh/known_hosts", "~/.ssh/known_hosts2"], true)?,
    ])
}

fn quoted_ssh_value(value: &str) -> String {
    format!("\"{}\"", value.replace('\\', "\\\\").replace('"', "\\\""))
}

fn frozen_ssh_path(value: &str) -> Result<String> {
    // ssh -G has already expanded these paths. A second expansion must not change them.
    if value.starts_with('~') || value.contains("${") { return Err(failure()); }
    Ok(quoted_ssh_value(&value.replace('%', "%%")))
}

fn map_ssh_tokens<'a>(word: &str, mut replace: impl FnMut(char) -> Result<Option<&'a str>>) -> Result<String> {
    let mut mapped = String::new();
    let mut rest = word;
    while let Some(index) = rest.find(['%', '$']) {
        mapped.push_str(&rest[..index]);
        rest = &rest[index..];
        if rest.starts_with("${") {
            let end = rest.find('}').ok_or_else(failure)? + 1;
            mapped.push_str(&rest[..end]);
            rest = &rest[end..];
        } else if rest.starts_with('%') {
            let token = rest[1..].chars().next().ok_or_else(failure)?;
            match replace(token)? {
                Some(value) => mapped.push_str(value),
                None => { mapped.push('%'); mapped.push(token); }
            }
            rest = &rest[1 + token.len_utf8()..];
        } else {
            mapped.push('$');
            rest = &rest[1..];
        }
    }
    mapped.push_str(rest);
    Ok(mapped)
}

fn jump_host_key_command(config: &str) -> Result<Option<(Vec<String>, bool)>> {
    let Some(command) = ssh_value(config, "knownhostscommand") else { return Ok(None); };
    if ssh_value(config, "proxyjump").is_none_or(|jump| jump.eq_ignore_ascii_case("none"))
        || !(command.contains("%C") || command.contains("%j"))
    {
        return Ok(None);
    }
    let words = ssh_config_words(command, false)?;
    let mut uses_hash = false;
    let mut uses_jump = false;
    for word in words.iter().skip(1) {
        map_ssh_tokens(word, |token| {
            uses_hash |= token == 'C';
            uses_jump |= token == 'j';
            Ok(None)
        })?;
    }
    Ok((uses_hash || uses_jump).then_some((words, uses_jump)))
}

const HOST_KEY_CONTEXT_PREFIX: &str = "/credpivot-git-host-key/";

fn freeze_jump_host_key_command(words: &[String], resolved: &str) -> Result<String> {
    let (hash, jump) = ssh_value(resolved, "controlpath")
        .and_then(|path| path.strip_prefix(HOST_KEY_CONTEXT_PREFIX))
        .and_then(|path| path.split_once('/')).ok_or_else(failure)?;
    if hash.len() != 40 || !hash.bytes().all(|ch| ch.is_ascii_hexdigit())
        || jump.contains(['$', '{', '}']) || jump.chars().any(char::is_control)
    {
        return Err(failure());
    }
    // OpenSSH expands the arguments to KnownHostsCommand, never the executable name.
    let mut command = quoted_ssh_value(words.first().ok_or_else(failure)?);
    let jump = jump.replace('%', "%%");
    for word in &words[1..] {
        let expanded = map_ssh_tokens(word, |token| match token {
            'C' => Ok(Some(hash)),
            'j' if !jump.is_empty() => Ok(Some(jump.as_str())),
            'j' => Err(failure()),
            _ => Ok(None),
        })?;
        command.push(' ');
        command.push_str(&quoted_ssh_value(&expanded));
    }
    Ok(command)
}

fn managed_ssh_config(
    resolved: &str, trace: &str, target: &GitTarget, options: &[String], log_level: Option<&str>,
    probe_started: SystemTime, frozen_host_key_command: Option<&str>,
) -> Result<String> {
    let mut config = format!("Host *\n    HostName {}\n    User {}\n    Port {}\n    CanonicalizeHostname no\n",
        target.host, target.user, target.port);
    let sources = ssh_config_sources(trace, probe_started)?;
    if let Some(algorithms) = host_key_algorithms(resolved, &sources, options)? {
        config.push_str(&format!("    HostKeyAlgorithms {}\n", quoted_ssh_value(&algorithms)));
    }
    for (keyword, files) in known_hosts_files(resolved, trace, &sources, options)? {
        config.push_str(&format!("    {keyword}"));
        if files.is_empty() { config.push_str(" none"); }
        for path in files {
            let value = if keyword == "userknownhostsfile" { frozen_ssh_path(&path)? } else { quoted_ssh_value(&path) };
            config.push(' ');
            config.push_str(&value);
        }
        config.push('\n');
    }
    let jumps = ssh_value(resolved, "proxyjump").filter(|value| !value.eq_ignore_ascii_case("none"));
    for line in resolved.lines() {
        let Some((key, value)) = line.split_once(' ') else { continue; };
        // 只复制连接和主机校验选项。真实连接不加载 Include、Match 或其他身份来源。
        if !matches!(key,
            "addressfamily" | "batchmode" | "bindaddress" | "bindinterface" | "casignaturealgorithms"
            | "checkhostip" | "ciphers" | "compression" | "connectionattempts" | "connecttimeout"
            | "fingerprinthash" | "hashknownhosts" | "hostkeyalias"
            | "ipqos" | "kexalgorithms" | "knownhostscommand" | "macs" | "nohostauthenticationforlocalhost"
            | "nohostauthenticationforproxycommand" | "proxycommand" | "proxyusefdpass" | "pubkeyacceptedalgorithms"
            | "rekeylimit" | "requiredrsasize" | "revokedhostkeys" | "sendenv" | "setenv"
            | "serveralivecountmax" | "serveraliveinterval" | "stricthostkeychecking" | "tcpkeepalive"
            | "updatehostkeys" | "verifyhostkeydns"
        ) || (jumps.is_some() && matches!(key, "proxycommand" | "proxyusefdpass")) { continue; }
        if value.is_empty() || value.chars().any(|ch| ch.is_control() && ch != '\t') { return Err(failure()); }
        config.push_str("    ");
        config.push_str(key);
        config.push(' ');
        match key {
            "bindaddress" | "bindinterface" | "hostkeyalias" | "setenv" => config.push_str(&quoted_ssh_value(value)),
            "knownhostscommand" => config.push_str(frozen_host_key_command.unwrap_or(value)),
            "revokedhostkeys" => config.push_str(&frozen_ssh_path(value)?),
            _ => config.push_str(value),
        }
        config.push('\n');
    }
    if let Some(level) = log_level { config.push_str(&format!("    LogLevel {}\n", quoted_ssh_value(level))); }
    if let Some(jumps) = jumps {
        config.push_str("    ProxyCommand ");
        config.push_str(&jump_proxy(jumps, options)?);
        config.push_str("\n    ProxyUseFdpass no\n");
    }
    Ok(config)
}

fn ssh_auth_arguments(agent: &str) -> Result<Vec<OsString>> {
    if agent.chars().any(char::is_control) || agent.contains("${") { return Err(failure()); }
    let agent = agent.replace('%', "%%").replace('\\', "\\\\").replace('"', "\\\"");
    let options = [
        format!("IdentityAgent=\"{agent}\""),
        "IdentitiesOnly=yes".into(),
        "ControlPath=none".into(),
        "ControlMaster=no".into(),
        "ForwardAgent=no".into(),
        "PKCS11Provider=none".into(),
        "SecurityKeyProvider=none".into(),
        "CertificateFile=none".into(),
        "PreferredAuthentications=publickey".into(),
        "PubkeyAuthentication=yes".into(),
    ];
    Ok(options.into_iter().flat_map(|option| [OsString::from("-o"), option.into()]).collect())
}

#[cfg(target_os = "macos")]
type SshChild = crate::git_child::GatedChild;
#[cfg(not(target_os = "macos"))]
type SshChild = std::process::Child;

/// 配置解析、身份来源检查和临时文件校验全部在申请 Agent 授权之前完成。
struct PreparedSshTransport {
    _session: tempfile::TempDir,
    identity_file: PathBuf,
    configured_key: Option<uuid::Uuid>,
    arguments: Vec<OsString>,
}

impl PreparedSshTransport {
    fn prepare(
        original_args: &[OsString], args: &[String], index: usize,
        config: &str, target: &GitTarget, runtime: &Path,
    ) -> std::result::Result<Self, Box<dyn std::error::Error>> {
        use std::io::Write;
        use std::os::unix::fs::{OpenOptionsExt, PermissionsExt};
        let directory = runtime.join("ssh-public");
        std::fs::create_dir_all(&directory)?;
        std::fs::set_permissions(&directory, std::fs::Permissions::from_mode(0o700))?;
        // IdentityFile 是累加配置；存在其他显式身份时拒绝混用，不能悄悄登录到另一账户。
        let mut probe = ssh_config_command(false);
        probe.args(["-G", "-vvv"]);
        let jump_host_key_command = jump_host_key_command(config)?;
        if let Some((_, uses_jump)) = &jump_host_key_command {
            // Ask the original SSH config to expand %C and %j before ProxyJump is translated.
            let jump_token = if *uses_jump { "%j" } else { "" };
            probe.arg("-o").arg(format!("ControlPath={HOST_KEY_CONTEXT_PREFIX}%C/{jump_token}"));
        }
        probe.args(ssh_auth_arguments("none")?).args(["-o", "IdentityFile=none"]);
        let mut option_index = 0;
        while option_index < index {
            let size = if matches!(args[option_index].as_str(), "-p" | "-l" | "-o" | "-F" | "-i" | "-J") { 2 } else { 1 };
            if args[option_index] != "-q" { probe.args(&original_args[option_index..option_index + size]); }
            option_index += size;
        }
        let probe_started = SystemTime::now();
        let resolved = probe.args(&original_args[index..]).stdin(Stdio::null()).output()?;
        if !resolved.status.success() { return Err("SSH identity configuration failed".into()); }
        let trace = String::from_utf8(resolved.stderr)?;
        let resolved = String::from_utf8(resolved.stdout)?;
        let original_host_key_command = ssh_value(config, "knownhostscommand");
        if original_host_key_command != ssh_value(&resolved, "knownhostscommand")
            || ssh_value(config, "proxyjump") != ssh_value(&resolved, "proxyjump")
            || ssh_value(config, "proxycommand") != ssh_value(&resolved, "proxycommand")
        {
            eprintln!("CredPivot: 两次解析得到的 SSH 跳板或主机密钥校验命令不一致。");
            return Err(failure().into());
        }
        let frozen_host_key_command = jump_host_key_command.as_ref()
            .map(|(words, _)| freeze_jump_host_key_command(words, &resolved)).transpose()?;
        let actual_target = resolved_target(&resolved, target.path.clone(), String::new())?;
        if actual_target.identity().map_err(|_| failure())? != target.identity().map_err(|_| failure())? {
            eprintln!("CredPivot: SSH 配置解析出的远端与本次授权的远端不一致。");
            return Err(failure().into());
        }
        let mut configured_key = None;
        for file in resolved.lines().filter_map(|line| line.strip_prefix("identityfile ")).filter(|file| *file != "none") {
            let file = Path::new(file);
            if file.parent() != Some(directory.as_path()) { return Err(failure().into()); }
            let id = file.file_name().and_then(|name| name.to_str()).and_then(|name| name.strip_suffix(".pub"))
                .ok_or_else(failure)?;
            let id = uuid::Uuid::parse_str(id)?;
            if configured_key.replace(id).is_some_and(|previous| previous != id) { return Err(failure().into()); }
        }
        if resolved.lines().filter_map(|line| line.strip_prefix("certificatefile ")).any(|file| file != "none") {
            eprintln!("CredPivot: 当前 SSH 配置包含其他证书，请检查该目标的身份配置。");
            return Err(failure().into());
        }
        let snapshot = match managed_ssh_config(&resolved, &trace, &actual_target, &args[..index],
            ssh_value(config, "loglevel"), probe_started, frozen_host_key_command.as_deref())
        {
            Ok(snapshot) => snapshot,
            Err(_) => {
                eprintln!("CredPivot: 无法完整保留 SSH 主机密钥校验或连接配置。");
                return Err(failure().into());
            }
        };
        let session = tempfile::tempdir_in(&directory)?;
        let config_file = session.path().join("ssh_config");
        let identity_file = session.path().join("identity.pub");
        std::fs::OpenOptions::new().write(true).create_new(true).mode(0o600)
            .open(&config_file)?.write_all(snapshot.as_bytes())?;
        std::fs::OpenOptions::new().write(true).create_new(true).mode(0o600)
            .open(&identity_file)?;
        // 真实连接仅读取本次审查后的配置。原参数只保留无配置副作用的客户端标志和远端命令。
        let mut connection_args = Vec::<OsString>::new();
        connection_args.extend(["-i".into(), identity_file.as_os_str().to_owned(), "-F".into(),
            config_file.as_os_str().to_owned(), "-l".into(), actual_target.user.as_str().into(),
            "-p".into(), actual_target.port.to_string().into()]);
        let mut option_index = 0;
        while option_index < index {
            match args[option_index].as_str() {
                "-p" | "-l" | "-o" | "-F" | "-i" | "-J" => option_index += 2,
                _ => { connection_args.push(original_args[option_index].clone()); option_index += 1; }
            }
        }
        connection_args.push("--".into());
        connection_args.extend_from_slice(&original_args[index..]);
        let frozen = read_ssh_config(ssh_config_command(false).arg("-G").args(ssh_auth_arguments("none")?).args(&connection_args))?;
        let frozen_target = resolved_target(&frozen, target.path.clone(), String::new())?;
        let selected_file = identity_file.to_string_lossy();
        let mut identity_files = frozen.lines().filter_map(|line| line.strip_prefix("identityfile "));
        let preserves_host_keys = ["globalknownhostsfile", "userknownhostsfile", "hostkeyalias", "fingerprinthash",
            "revokedhostkeys", "stricthostkeychecking", "verifyhostkeydns", "checkhostip", "hashknownhosts",
            "hostkeyalgorithms", "casignaturealgorithms", "requiredrsasize", "updatehostkeys", "nohostauthenticationforlocalhost",
            "nohostauthenticationforproxycommand"]
            .iter().all(|key| {
                let original = ssh_value(config, key);
                original == ssh_value(&resolved, key) && original == ssh_value(&frozen, key)
            });
        if frozen_target.host != actual_target.host || frozen_target.user != actual_target.user
            || frozen_target.port != actual_target.port || ssh_value(&frozen, "identityagent") != Some("none")
            || ssh_value(&frozen, "identitiesonly") != Some("yes")
            || identity_files.next() != Some(selected_file.as_ref()) || identity_files.next().is_some()
            || frozen.lines().filter_map(|line| line.strip_prefix("certificatefile ")).any(|file| file != "none")
            || !preserves_host_keys
            || ssh_value(&frozen, "knownhostscommand") != frozen_host_key_command.as_deref().or(original_host_key_command)
        {
            eprintln!("CredPivot: 临时 SSH 配置的目标、认证身份或主机密钥校验与原配置不一致。");
            return Err(failure().into());
        }
        Ok(Self { _session: session, identity_file, configured_key, arguments: connection_args })
    }

    fn spawn(&self, key_id: uuid::Uuid, public: &str, lease: &str) -> std::result::Result<SshChild, Box<dyn std::error::Error>> {
        if self.configured_key.is_some_and(|configured| configured != key_id) { return Err(failure().into()); }
        ssh_agent::public_blob(public)?;
        std::fs::write(&self.identity_file, public)?;
        #[cfg(not(target_os = "macos"))]
        let mut ssh = Command::new("/usr/bin/ssh");
        #[cfg(target_os = "macos")]
        let mut ssh = {
            // sandbox-exec 以 exec 启动 SSH，PID 保持不变；只有该 PID 能使用本次 lease。
            let lease = Path::new(lease);
            // The socket must not exist until this child has registered its lifetime.
            let canonical = lease.parent().ok_or_else(failure)?.canonicalize()?
                .join(lease.file_name().ok_or_else(failure)?);
            let mut ssh = sandboxed_command(Path::new("/usr/bin/ssh"), &[lease, &canonical]);
            ssh.env(SYSTEM_SSH_ENV, "1");
            if std::env::var_os("SSH_AUTH_SOCK").is_some_and(|path| is_credpivot_socket(Path::new(&path))) {
                ssh.env("SSH_AUTH_SOCK", "");
            }
            ssh
        };
        ssh.args(ssh_auth_arguments(lease)?).args(&self.arguments);
        #[cfg(target_os = "macos")]
        let child = crate::git_child::GatedChild::spawn(&ssh)?;
        #[cfg(not(target_os = "macos"))]
        let child = ssh.spawn()?;
        Ok(child)
    }
}

fn adapter() -> std::result::Result<i32,Box<dyn std::error::Error>> {
    use std::io::{Read,Write};
    let original_args: Vec<OsString> = std::env::args_os().skip(1).collect();
    let args: Vec<String> = original_args.iter().map(|arg| arg.to_string_lossy().into_owned()).collect();
    // Git 的 -G 探测不能触发任何解锁或选择窗口。
    if args.iter().any(|s|s=="-G") { return Ok(system_ssh_probe(false).args(&original_args).status()?.code().unwrap_or(1)); }
    let index = ssh_options_len(&args).ok_or("unsupported Git SSH arguments")?;
    if index+2!=args.len() { return Err("invalid Git SSH arguments".into()); }
    let config = read_ssh_config(system_ssh_probe(false).arg("-G").args(&original_args))?;
    let runtime = crate::paths::git_helper_runtime_dir()?;
    // clone 的 SSH 子进程可能仍在父仓库，路由时不能使用父仓库的本地记忆。
    let invocation = git_checkout::git_invocation(std::process::id());
    let remote_override = invocation.as_ref().is_some_and(GitInvocation::has_remote_override);
    let workspace = match &invocation {
        Some(GitInvocation::Clone { .. }) => String::new(),
        Some(GitInvocation::UnknownRepository) => {
            eprintln!("CredPivot: 无法确认 Git 仓库目录，请使用绝对路径指定 --git-dir 后重试。");
            return Ok(1);
        }
        Some(GitInvocation::OverriddenCommonDirectory) => {
            eprintln!("CredPivot: 本次 Git 设置了 GIT_COMMON_DIR，无法确认仓库绑定。请使用 Git worktree 自带的共享目录配置后重试。");
            return Ok(1);
        }
        invocation => {
            let mut git = Command::new("/usr/bin/git");
            let needs_repository = matches!(invocation, Some(GitInvocation::ExistingRepository { .. } | GitInvocation::ExplicitRepository { .. }));
            if let Some(GitInvocation::ExplicitRepository { git_dir, .. }) = invocation {
                git.arg("--git-dir").arg(git_dir);
            }
            let repo = git.args(["rev-parse", "--absolute-git-dir"]).stderr(Stdio::null()).output()?;
            if repo.status.success() {
                String::from_utf8(repo.stdout)?.trim_end_matches('\n').to_owned()
            } else if needs_repository {
                return Err("could not identify Git repository".into());
            } else { String::new() }
        }
    };
    let (command, path) = git_remote_command(&args[index+1]).ok_or("missing Git SSH repository path")?;
    let mut target = resolved_target(&config, path.clone(), String::new()).ok().map(|mut target| {
        target.workspace = workspace.clone();
        target
    });
    let (bound, fallback) = match crate::git_identity::check_managed_route(&workspace, target.as_ref(), &args[index], &path, &args[..index], remote_override) {
        Ok(ManagedRoute::Bound) => (true, None),
        Ok(ManagedRoute::Fallback(fallback)) => (false, Some(fallback)),
        Ok(ManagedRoute::Unmanaged) => (false, None),
        Err(_) => {
            eprintln!("CredPivot: 当前 SSH 远端已不匹配仓库绑定，请重新确认绑定。");
            return Ok(1);
        }
    };
    let alias = alias_hash(&args[index], &path, &args[..index]);
    // clone 等没有本地仓库的请求，遇到从未支持登记的路径时无需查询索引。
    if workspace.is_empty() && target.is_none()
        && credpivot_core::ssh_git::normalize_rule(&format!("ssh://localhost/{path}")).is_err()
    {
        return Ok(system_ssh(&original_args, &config, false));
    }
    let mut remembered_database = None;
    let mut remembered_scope = None;
    let mut remembered_local = bound;
    let mut initial_rule = false;
    if bound {
        let target = target.as_ref().ok_or_else(failure)?;
        if !crate::git_identity::repository_has_target(target, &args[..index])? {
            eprintln!("CredPivot: 当前 SSH 远端已不匹配仓库绑定，请重新确认绑定。");
            return Ok(1);
        }
    } else {
        let allow_rule = command == "git-upload-pack" && matches!(&invocation,
            Some(GitInvocation::Clone { .. }
                | GitInvocation::ExistingRepository { .. }
                | GitInvocation::ExplicitRepository { git_read: true, .. }));
        match remembered_route(&runtime, target.as_ref(), &workspace, &args[index], &path, &alias, &args[..index], remote_override, fallback.as_ref(), allow_rule) {
            Ok(RememberedRoute::None) => return Ok(system_ssh(&original_args, &config, false)),
            Ok(RememberedRoute::Rule(database)) => {
                remembered_database = Some(database);
                initial_rule = true;
                let target = target.as_mut().ok_or_else(failure)?;
                if !target.workspace.is_empty()
                    && !crate::git_identity::repository_has_target(target, &args[..index])?
                {
                    target.workspace.clear();
                }
            }
            // 即使 Git 直接使用 URL，该仓库和远端的本地记忆仍然有效。
            Ok(RememberedRoute::Local(database, scope)) => {
                remembered_database = Some(database);
                remembered_scope = Some(scope);
                remembered_local = true;
            }
            Ok(RememberedRoute::Remote(database, scope)) => {
                remembered_database = Some(database);
                remembered_scope = Some(scope);
                let target = target.as_mut().ok_or_else(failure)?;
                if !target.workspace.is_empty()
                    && !crate::git_identity::repository_has_target(&target, &args[..index])?
                {
                    target.workspace.clear();
                }
            }
            Err(AgentError::Protocol(code)) if code == ROUTE_CHANGED => {
                eprintln!("CredPivot: 当前 SSH 远端已不匹配记住的仓库，请重新确认绑定。");
                return Ok(1);
            }
            Err(AgentError::Protocol(code)) if code == ROUTE_DETACHED => {
                eprintln!("CredPivot: 当前保险库缺少此仓库绑定的密钥，请重新确认绑定。");
                return Ok(1);
            }
            Err(AgentError::Protocol(code)) if code == ROUTE_UNATTRIBUTED => {
                eprintln!("CredPivot: 旧路由索引无法确认仓库归属，请切回原保险库并解锁后重试。");
                return Ok(1);
            }
            Err(_) => {
                // 升级后先解锁一次才能同步旧记录，避免把未知的已记忆仓库交给其他密钥。
                eprintln!("请先打开并解锁 CredPivot，生成 Git SSH 索引后重试。");
                return Ok(1);
            }
        }
    }
    let target = target.ok_or_else(failure)?;
    if ssh_value(&config, "identityagent").is_some_and(|agent| agent.eq_ignore_ascii_case("none")) {
        eprintln!("CredPivot: 当前 SSH 配置禁用了 Agent，请在「Git 自动选择密钥」中检查绑定。");
        return Ok(1);
    }
    let operation = match command {
        "git-upload-pack" => "fetch",
        "git-receive-pack" => "push",
        _ => return Err("unsupported Git operation".into()),
    };
    let transport = PreparedSshTransport::prepare(&original_args, &args, index, &config, &target, &runtime)?;
    #[cfg(target_os = "macos")]
    let connection = crate::trusted_ipc::connect();
    #[cfg(not(target_os = "macos"))]
    let connection = std::os::unix::net::UnixStream::connect(runtime.join("ssh.sock"));
    let Ok(mut control) = connection else {
        eprintln!("请先打开 CredPivot 后重试");
        return Ok(1);
    };
    // 锁库时可能先解锁、再选身份；客户端不能在第二个 90 秒授权窗口中途超时。
    control.set_read_timeout(Some(Duration::from_secs(240)))?;
    let mut selection = serde_json::to_value(&target)?;
    selection["allow_automatic_identity"] = json!(git_checkout::enabled() && git_checkout::can_use_automatic_identity());
    selection["signature_ack"] = json!(true);
    selection["remembered_database"] = json!(remembered_database);
    selection["remembered_scope"] = json!(remembered_scope);
    selection["initial_rule"] = json!(initial_rule);
    if target.workspace.is_empty() && !workspace.is_empty() {
        selection["routing_workspace"] = json!(workspace);
    }
    selection["remembered_local"] = json!(remembered_local);
    selection["ssh_alias"] = json!(alias);
    if !bound && !target.workspace.is_empty() {
        selection["git_remote_names"] = json!(crate::git_identity::matching_remote_names(
            &target.workspace, &args[index], &path, &args[..index],
        )?);
    }
    selection["origin_directory"] = json!(origin_directory());
    selection["operation"] = json!(operation);
    let mut request=SELECT_PREFIX.to_vec(); request.extend(serde_json::to_vec(&selection)?);
    control.write_all(&(request.len() as u32).to_be_bytes())?; control.write_all(&request)?;
    let mut size=[0;4]; control.read_exact(&mut size)?; let size=u32::from_be_bytes(size) as usize;
    if size==0 || size>16384 { return Err("invalid selection response".into()); }
    let mut response=vec![0;size]; control.read_exact(&mut response)?; let response:Value=serde_json::from_slice(&response)?;
    if let Some(error) = response["error"].as_str() {
        let message = match error {
            HELPER_OUTDATED => "请在 CredPivot 中更新 Git SSH 接入后重试。",
            KEY_MISSING => "仓库绑定或记住的 SSH 密钥不存在，请在「Git 自动选择密钥」中检查绑定。",
            AUTHORIZATION_FAILED => "本次 Git SSH 验证未通过或已取消。",
            RULE_CHANGED => "CredPivot 的 Git 使用范围已变化，请重试。",
            "commit_identity" => "当前提交身份与选中的 SSH 密钥不一致，请在「Git 自动选择密钥」中确认绑定。",
            _ => "Git SSH 连接失败，请在 CredPivot 中检查仓库绑定和授权。",
        };
        eprintln!("CredPivot: {message}");
        return Ok(1);
    }
    if response["signature_ack"] != true {
        eprintln!("CredPivot: 请更新 App 和 Git SSH 接入后重试。");
        return Ok(1);
    }
    if let (Some(name), Some(email)) = (response["commit_name"].as_str(), response["commit_email"].as_str()) {
        if !workspace.is_empty() && !commit_identity_applies(&workspace, name, email) {
            eprintln!("CredPivot: 当前提交身份被环境变量或其他 Git 设置覆盖，与选中的 SSH 密钥不一致。");
            let _ = control.write_all(&0u32.to_be_bytes());
            return Ok(1);
        }
    }
    let id=response["key_id"].as_str().ok_or("key missing")?;
    let key_id = uuid::Uuid::parse_str(id)?;
    let public = response["public"].as_str().ok_or("public key missing")?;
    let lease = response["socket"].as_str().ok_or("socket missing")?;
    let mut child = transport.spawn(key_id, public, lease)?;
    let registered = (|| -> std::io::Result<()> {
        control.write_all(&child.id().to_be_bytes())?;
        #[cfg(target_os = "macos")]
        {
            control.write_all(&child.started().to_be_bytes())?;
            let mut ready = [0];
            control.read_exact(&mut ready)?;
            if ready != [1] { return Err(std::io::Error::other("SSH lease rejected")); }
            child.release()?;
        }
        Ok(())
    })();
    if let Err(error) = registered { let _=child.kill(); let _=child.wait(); return Err(error.into()); }
    let status=child.wait()?;
    let code = status.code().unwrap_or(1);
    let sent = control.write_all(&(code as u32).to_be_bytes());
    if code != 0 { return Ok(code); }
    let mut ack = [1];
    if sent.is_err() || control.set_read_timeout(Some(git_checkout::IDENTITY_ACK_TIMEOUT)).is_err()
        || control.read_exact(&mut ack).is_err() || ack != [0]
    {
        eprintln!("CredPivot: 无法确认本次 SSH 使用了仓库绑定的密钥。");
        return Ok(1);
    }
    if response["binding_ack"] == true || response["automatic_ack"] == true {
        let mut ack = [1];
        if control.read_exact(&mut ack).is_err() || ack != [0] {
            eprintln!("CredPivot: SSH 传输已结束，本地提交身份未能确认更新，请检查仓库绑定。");
        }
    }
    Ok(code)
}

fn commit_identity_applies(workspace: &str, name: &str, email: &str) -> bool {
    let expected = format!("{name} <{email}>");
    // 这里继承 Git 传给适配器的环境。Agent 进程看不到终端里的 GIT_AUTHOR_* / GIT_COMMITTER_*。
    ["GIT_AUTHOR_IDENT", "GIT_COMMITTER_IDENT"].into_iter().all(|variable| {
        git_ident(workspace, name, email, variable).as_deref() == Some(expected.as_str())
    })
}

fn git_ident(workspace: &str, name: &str, email: &str, variable: &str) -> Option<String> {
    let output = Command::new("/usr/bin/git")
        .arg("--git-dir").arg(workspace)
        .arg("-c").arg(format!("user.name={name}"))
        .arg("-c").arg(format!("user.email={email}"))
        .args(["var", variable])
        .output().ok()?;
    if !output.status.success() {
        return None;
    }
    let value = String::from_utf8(output.stdout).ok()?;
    let (identity, _) = value.trim_end_matches(['\r', '\n']).rsplit_once("> ")?;
    Some(format!("{identity}>"))
}

pub(crate) fn ssh_options_len(args: &[String]) -> Option<usize> {
    let mut index = 0;
    while let Some(option) = args.get(index).filter(|arg| arg.starts_with('-')) {
        index += match option.as_str() {
            "-p" | "-l" | "-o" | "-F" | "-i" | "-J" if index + 1 < args.len() => 2,
            "-4" | "-6" | "-v" | "-vv" | "-vvv" | "-q" | "-T" => 1,
            _ => return None,
        };
    }
    Some(index)
}

pub(crate) fn ssh_probe(options: &[String], endpoint: &str, check_identity_files: bool) -> Result<String> {
    let mut command = ssh_config_command(false);
    command.arg("-G");
    if check_identity_files {
        // 配置中的 IdentityFile 会累加。显式 none 可排除 OpenSSH 自带的默认路径。
        command.args(["-o", "IdentityFile=none"]);
    }
    read_ssh_config(command.args(options).arg("--").arg(endpoint))
}

fn read_ssh_config(command: &mut Command) -> Result<String> {
    let output = command.stdin(Stdio::null()).output()?;
    if !output.status.success() {
        return Err(failure());
    }
    String::from_utf8(output.stdout).map_err(|_| failure())
}

pub(crate) fn ssh_value<'a>(config: &'a str, key: &str) -> Option<&'a str> {
    config.lines().filter_map(|line| line.split_once(' ')).find_map(|(name, value)| {
        (name == key).then_some(value)
    })
}

pub(crate) fn has_additional_identity_file(config: &str) -> bool {
    config.lines().filter_map(|line| line.strip_prefix("identityfile ")).any(|path| path != "none")
}

pub(crate) fn resolved_target(config: &str, path: String, workspace: String) -> Result<GitTarget> {
    let target = GitTarget {
        host: ssh_value(config, "hostname").ok_or_else(failure)?.into(),
        port: ssh_value(config, "port").and_then(|value| value.parse().ok()).ok_or_else(failure)?,
        user: ssh_value(config, "user").ok_or_else(failure)?.into(),
        path, workspace,
    };
    target.normalized().map_err(|_| failure())?;
    Ok(target)
}

pub(crate) fn shell_words(input: &str) -> std::result::Result<Vec<String>,Box<dyn std::error::Error>> {
    let mut result=Vec::new(); let mut word=String::new(); let mut quoted=false; let mut escape=false;
    for ch in input.chars() {
        if escape { word.push(ch); escape=false; }
        else if ch=='\'' { quoted=!quoted; }
        else if ch=='\\' && !quoted { escape=true; }
        else if ch.is_whitespace() && !quoted { if !word.is_empty() { result.push(std::mem::take(&mut word)); } }
        else if !quoted && "\";$`|&<>".contains(ch) { return Err("unsupported Git command quoting".into()); }
        else { word.push(ch); }
    }
    if quoted || escape { return Err("invalid Git command quoting".into()); }
    if !word.is_empty() { result.push(word); } Ok(result)
}
