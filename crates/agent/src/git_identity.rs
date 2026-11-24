use crate::error::{AgentError, Result};
use crate::git_ssh::{
    has_additional_identity_file, hex_digest, local_scope, resolved_target, shell_words,
    ssh_options_len, ssh_probe, ssh_value, trust_path,
};
use crate::vault_session::VaultSession;
use credpivot_core::ssh_git::{split_ssh_remote, GitCommitIdentity, GitTarget};
use credpivot_core::{manage_credentials, VaultAction};
use serde::{Deserialize, Serialize};
use serde_json::{json, Value};
use std::{
    fs,
    io::{self, Write},
    path::{Path, PathBuf},
    process::{Command, Output},
};

const MANAGED: &str = "credpivot.commitIdentity";

fn error(message: &str) -> AgentError {
    AgentError::Protocol(format!("ssh.git.identity.{message}"))
}

fn git() -> Command {
    let mut command = Command::new("/usr/bin/git");
    for key in [
        "GIT_DIR",
        "GIT_COMMON_DIR",
        "GIT_WORK_TREE",
        "GIT_CONFIG",
        "GIT_CONFIG_PARAMETERS",
        "GIT_CONFIG_COUNT",
    ] {
        command.env_remove(key);
    }
    command
}

fn stdout(output: Output) -> Result<String> {
    if !output.status.success() {
        return Err(error("failed"));
    }
    String::from_utf8(output.stdout).map_err(|_| error("failed"))
}

struct Repository {
    workspace: String,
    binding_workspace: String,
    config: PathBuf,
    shared: bool,
}

impl Repository {
    fn open(directory: &Path) -> Result<Self> {
        if !directory.is_absolute() {
            return Err(error("repository"));
        }
        let workspace = stdout(
            git()
                .arg("-C")
                .arg(directory)
                .args(["rev-parse", "--absolute-git-dir"])
                .output()?,
        )
        .map_err(|_| error("repository"))?
        .trim_end_matches('\n')
        .to_owned();
        Self::from_git_dir(workspace)
    }

    fn from_git_dir(workspace: String) -> Result<Self> {
        if !Path::new(&workspace).is_absolute() || workspace.chars().any(char::is_control) {
            return Err(error("repository"));
        }
        let common = stdout(
            git()
                .arg("--git-dir")
                .arg(&workspace)
                .args(["rev-parse", "--path-format=absolute", "--git-common-dir"])
                .output()?,
        )?;
        let common = Path::new(common.trim_end_matches('\n'));
        let mut repo = Self {
            config: common.join("config"),
            shared: common != Path::new(&workspace) || common.join("worktrees").is_dir(),
            binding_workspace: common.to_str().ok_or_else(|| error("repository"))?.into(),
            workspace,
        };
        let extension = repo
            .command()
            .args([
                "config",
                "--type=bool",
                "--get",
                "extensions.worktreeConfig",
            ])
            .output()?;
        if extension.status.success() && extension.stdout == b"true\n" {
            repo.config = Path::new(&repo.workspace).join("config.worktree");
            repo.binding_workspace = repo.workspace.clone();
            repo.shared = false;
        }
        Ok(repo)
    }

    fn command(&self) -> Command {
        let mut command = git();
        command.arg("--git-dir").arg(&self.workspace);
        command
    }

    fn ssh_options(&self) -> Result<Vec<String>> {
        let configured = if let Some(command) = std::env::var_os("GIT_SSH_COMMAND") {
            command.into_string().map_err(|_| error("integration"))?
        } else {
            stdout(
                self.command()
                    .args(["config", "--get", "core.sshCommand"])
                    .output()?,
            )
            .map_err(|_| error("integration"))?
        };
        let configured = configured.trim_end_matches('\n');
        if configured.contains(['\r', '\n']) {
            return Err(error("integration"));
        }
        let words = shell_words(configured).map_err(|_| error("integration"))?;
        let (helper, options) = words.split_first().ok_or_else(|| error("integration"))?;
        let helper = Path::new(helper);
        if !helper.is_absolute()
            || !crate::peer_auth::current_git_ssh_helper(helper).unwrap_or(false)
            || ssh_options_len(options) != Some(options.len())
        {
            return Err(error("integration"));
        }
        let variant = match std::env::var("GIT_SSH_VARIANT") {
            Ok(variant) => variant,
            Err(_) => {
                let output = self
                    .command()
                    .args(["config", "--get", "ssh.variant"])
                    .output()?;
                if output.status.code() == Some(1) {
                    String::new()
                } else {
                    stdout(output)?
                }
            }
        };
        if !matches!(variant.trim(), "" | "auto" | "ssh") {
            return Err(error("integration"));
        }
        Ok(options.to_vec())
    }

    fn remotes(
        &self,
        options: &[String],
        check_identity_files: bool,
    ) -> Result<Vec<(RemoteRoute, String)>> {
        let mut targets = Vec::new();
        let mut urls_seen = std::collections::HashSet::new();
        for remote in stdout(self.command().arg("remote").output()?)?.lines() {
            for push in [false, true] {
                let mut command = self.command();
                command.args(["remote", "get-url", "--all"]);
                if push {
                    command.arg("--push");
                }
                let output = command.arg("--").arg(remote).output()?;
                if !output.status.success() {
                    continue;
                }
                let urls = stdout(output)?;
                for url in urls.lines() {
                    if !urls_seen.insert(url.to_owned()) {
                        continue;
                    }
                    let Ok((endpoint, port, path)) = split_ssh_remote(url) else {
                        continue;
                    };
                    let mut options = options.to_vec();
                    if let Some(port) = port {
                        options.extend(["-p".into(), port.to_string()]);
                    }
                    let Ok(config) = ssh_probe(&options, &endpoint, check_identity_files) else {
                        continue;
                    };
                    if check_identity_files
                        && (ssh_value(&config, "identityagent")
                            .is_some_and(|value| value.eq_ignore_ascii_case("none"))
                            || has_additional_identity_file(&config))
                    {
                        continue;
                    }
                    if let Ok(target) = resolved_target(&config, path.clone(), String::new())
                        .and_then(|value| value.identity().map_err(|_| error("remote")))
                    {
                        targets.push((
                            RemoteRoute {
                                endpoint,
                                port,
                                path,
                            },
                            target,
                        ));
                    }
                }
            }
        }
        Ok(targets)
    }

    fn managed_remotes(&self) -> Result<Vec<(RemoteRoute, String)>> {
        self.remotes(&self.ssh_options()?, true)
    }

    fn owns(&self, record: &ManagedIdentity, remote: &str) -> bool {
        record.remote == remote && self.owns_workspace(record)
    }

    fn owns_workspace(&self, record: &ManagedIdentity) -> bool {
        record.workspace == self.binding_workspace
            || record.workspace == self.workspace
            || (self.shared
                && Path::new(&record.workspace).parent()
                    == Some(
                        Path::new(&self.binding_workspace)
                            .join("worktrees")
                            .as_path(),
                    ))
    }

    fn identity(&self, variable: &str, candidate: Option<(&str, &str)>) -> Option<String> {
        let mut command = self.command();
        if let Some((name, email)) = candidate {
            command
                .arg("-c")
                .arg(format!("user.name={name}"))
                .arg("-c")
                .arg(format!("user.email={email}"));
        }
        let output = command.args(["var", variable]).output().ok()?;
        let value = stdout(output).ok()?;
        let (identity, _) = value.rsplit_once("> ")?;
        Some(format!("{identity}>"))
    }

    fn status(&self, identity: Option<&GitCommitIdentity>) -> Value {
        let author = self.identity("GIT_AUTHOR_IDENT", None);
        let committer = self.identity("GIT_COMMITTER_IDENT", None);
        let overridden =
            identity
                .and_then(GitCommitIdentity::parts)
                .is_some_and(|(name, email)| {
                    let expected = format!("{name} <{email}>");
                    author.as_ref() != Some(&expected) || committer.as_ref() != Some(&expected)
                });
        json!({ "author": author, "committer": committer, "overridden": overridden })
    }

    fn can_apply_identity(&self, identity: Option<&GitCommitIdentity>) -> bool {
        let Some((name, email)) = identity.and_then(GitCommitIdentity::parts) else {
            return true;
        };
        let expected = format!("{name} <{email}>");
        // 临时 user.* 也可能被 author.*、committer.* 或环境变量覆盖。
        ["GIT_AUTHOR_IDENT", "GIT_COMMITTER_IDENT"]
            .into_iter()
            .all(|variable| {
                self.identity(variable, Some((name, email))).as_deref() == Some(expected.as_str())
            })
    }
}

#[derive(Clone, Deserialize, Serialize, PartialEq, Eq)]
struct RemoteRoute {
    endpoint: String,
    port: Option<u16>,
    path: String,
}

impl RemoteRoute {
    fn matches(&self, endpoint: &str, port: Option<u16>, path: &str) -> bool {
        fn endpoint_parts(value: &str) -> (&str, &str) {
            let (user, host) = value.rsplit_once('@').unwrap_or(("", value));
            (user, host.trim_matches(['[', ']']))
        }
        let (bound_user, bound_host) = endpoint_parts(&self.endpoint);
        let (user, host) = endpoint_parts(endpoint);
        self.path == path
            && bound_user == user
            && bound_host.eq_ignore_ascii_case(host)
            && (self.port.is_none() || self.port == port)
    }
}

#[derive(Deserialize, Serialize, PartialEq, Eq)]
struct ManagedIdentity {
    workspace: String,
    remote: String,
    identity: Option<GitCommitIdentity>,
    previous_name: Vec<String>,
    previous_email: Vec<String>,
    #[serde(default, skip_serializing_if = "Vec::is_empty")]
    routes: Vec<RemoteRoute>,
}

fn read_config(path: &Path) -> Result<Vec<u8>> {
    match fs::symlink_metadata(path) {
        Ok(metadata) if metadata.is_file() => Ok(fs::read(path)?),
        Ok(_) => Err(error("failed")),
        Err(err) if err.kind() == io::ErrorKind::NotFound => Ok(Vec::new()),
        Err(err) => Err(err.into()),
    }
}

fn config_values(path: &Path, key: &str) -> Result<Vec<String>> {
    let output = git()
        .args(["config", "--file"])
        .arg(path)
        .args(["--no-includes", "--null", "--get-all", key])
        .output()?;
    if output.status.code() == Some(1) {
        return Ok(Vec::new());
    }
    Ok(stdout(output)?
        .split_terminator('\0')
        .map(str::to_owned)
        .collect())
}

fn managed_identity(path: &Path) -> Result<Option<ManagedIdentity>> {
    if !path.try_exists()? {
        return Ok(None);
    }
    config_values(path, MANAGED)?
        .last()
        .map(|value| serde_json::from_str(value).map_err(|_| error("failed")))
        .transpose()
}

// 用 Git 的配置锁保留用户的其他设置，姓名和邮箱随同一次 rename 生效。
struct ConfigLock {
    path: PathBuf,
    original: Vec<u8>,
    active: bool,
}

impl ConfigLock {
    fn acquire(config: &Path, expected: Option<&str>) -> Result<Self> {
        let mut path = config.as_os_str().to_os_string();
        path.push(".lock");
        let path = PathBuf::from(path);
        let mut file = fs::OpenOptions::new()
            .write(true)
            .create_new(true)
            .open(&path)?;
        let mut lock = Self {
            path,
            original: Vec::new(),
            active: true,
        };
        lock.original = read_config(config)?;
        if expected.is_some_and(|revision| revision != hex_digest(&lock.original)) {
            return Err(error("changed"));
        }
        if let Ok(metadata) = fs::metadata(config) {
            file.set_permissions(metadata.permissions())?;
        }
        file.write_all(&lock.original)?;
        Ok(lock)
    }

    fn command(&self) -> Command {
        let mut command = git();
        command
            .args(["config", "--file"])
            .arg(&self.path)
            .arg("--no-includes");
        command
    }

    fn values(&self, key: &str) -> Result<Vec<String>> {
        config_values(&self.path, key)
    }

    fn replace(&self, key: &str, values: &[String]) -> Result<()> {
        if !self.values(key)?.is_empty() {
            stdout(self.command().args(["--unset-all", key]).output()?)?;
        }
        for value in values {
            stdout(
                self.command()
                    .args(["--add", "--", key, value.as_str()])
                    .output()?,
            )?;
        }
        Ok(())
    }

    fn managed(&self) -> Result<Option<ManagedIdentity>> {
        managed_identity(&self.path)
    }

    fn current_matches(&self, record: &ManagedIdentity, name: &[String], email: &[String]) -> bool {
        match record.identity.as_ref().and_then(GitCommitIdentity::parts) {
            Some((applied_name, applied_email)) => {
                name.len() == 1
                    && name[0] == applied_name
                    && email.len() == 1
                    && email[0] == applied_email
            }
            None => {
                name == record.previous_name.as_slice() && email == record.previous_email.as_slice()
            }
        }
    }

    fn set_identity(
        &self,
        workspace: &str,
        remote: &str,
        identity: Option<&GitCommitIdentity>,
        routes: Option<Vec<RemoteRoute>>,
    ) -> Result<bool> {
        let explicit = routes.is_some();
        let managed = self.managed()?;
        let owns_config = managed
            .as_ref()
            .is_some_and(|record| record.workspace == workspace && record.remote == remote);
        if !explicit && !owns_config {
            return Ok(false);
        }
        let name = self.values("user.name")?;
        let email = self.values("user.email")?;
        let still_managed = managed
            .as_ref()
            .filter(|record| self.current_matches(record, &name, &email));
        if !explicit && still_managed.is_none() {
            return Err(error("changed"));
        }
        if owns_config
            && still_managed.is_some_and(|record| {
                record.identity.as_ref() == identity
                    && routes
                        .as_ref()
                        .is_none_or(|routes| record.routes == *routes)
            })
        {
            return Ok(false);
        }
        let record = ManagedIdentity {
            workspace: workspace.into(),
            remote: remote.into(),
            identity: identity.cloned(),
            previous_name: still_managed.map_or(name, |value| value.previous_name.clone()),
            previous_email: still_managed.map_or(email, |value| value.previous_email.clone()),
            routes: routes.unwrap_or_else(|| {
                managed
                    .as_ref()
                    .filter(|record| record.remote == remote)
                    .map_or_else(Vec::new, |record| record.routes.clone())
            }),
        };
        if let Some((name, email)) = identity.and_then(GitCommitIdentity::parts) {
            self.replace("user.name", &[name.into()])?;
            self.replace("user.email", &[email.into()])?;
        } else if still_managed.is_some_and(|old| old.identity.is_some()) {
            self.replace("user.name", &record.previous_name)?;
            self.replace("user.email", &record.previous_email)?;
        }
        let serialized = serde_json::to_string(&record).map_err(|_| error("failed"))?;
        self.replace(MANAGED, &[serialized])?;
        Ok(true)
    }

    fn commit(mut self, config: &Path) -> Result<()> {
        fs::File::open(&self.path)?.sync_all()?;
        fs::rename(&self.path, config)?;
        self.active = false;
        Ok(())
    }

    fn commit_with_rollback(self, config: &Path) -> Result<(Vec<u8>, String)> {
        let previous = self.original.clone();
        let revision = hex_digest(&fs::read(&self.path)?);
        self.commit(config)?;
        Ok((previous, revision))
    }
}

impl Drop for ConfigLock {
    fn drop(&mut self) {
        if self.active {
            let _ = fs::remove_file(&self.path);
        }
    }
}

fn rollback_config(config: &Path, (previous, revision): (Vec<u8>, String)) -> Result<()> {
    let lock = ConfigLock::acquire(config, Some(&revision))?;
    fs::write(&lock.path, previous)?;
    lock.commit(config)
}

fn key_identity(vault: &VaultSession, item_id: String) -> Result<Option<GitCommitIdentity>> {
    let db = vault.db.as_ref().ok_or(AgentError::Locked)?;
    let details = manage_credentials(db.conn(), VaultAction::ItemDetails { item_id })
        .map_err(|_| error("failed"))?;
    let identity: Option<GitCommitIdentity> =
        serde_json::from_value(details["details"]["ssh_git_identity"].clone())
            .map_err(|_| error("failed"))?;
    identity
        .map(GitCommitIdentity::normalized)
        .transpose()
        .map_err(|_| error("invalid"))
}

pub(crate) fn preview(vault: &VaultSession, directory: &str) -> Result<Value> {
    let repo = Repository::open(Path::new(directory))?;
    let mut remotes = Vec::new();
    for (_, target) in repo.managed_remotes()? {
        if !remotes.contains(&target) {
            remotes.push(target);
        }
    }
    if remotes.is_empty() {
        return Err(error("remote"));
    }
    let db = vault.db.as_ref().ok_or(AgentError::Locked)?;
    let keys = db
        .list_ssh()
        .map_err(|_| error("failed"))?
        .into_iter()
        .map(|key| {
            let identity = key_identity(vault, key.item_id)?;
            Ok(json!({ "id": key.id, "label": key.label, "identity": identity }))
        })
        .collect::<Result<Vec<_>>>()?;
    let revision = hex_digest(&read_config(&repo.config)?);
    Ok(json!({
        "workspace": repo.workspace, "remotes": remotes, "keys": keys,
        "config_revision": revision, "shared": repo.shared, "current": repo.status(None),
    }))
}

pub(crate) fn bind(
    vault: &VaultSession,
    directory: &str,
    remote: &str,
    key_id: &str,
    revision: &str,
    expected_identity: &Option<GitCommitIdentity>,
) -> Result<Value> {
    let repo = Repository::open(Path::new(directory))?;
    let routes = repo
        .managed_remotes()?
        .into_iter()
        .filter_map(|(route, target)| (target == remote).then_some(route))
        .collect::<Vec<_>>();
    if routes.is_empty() {
        return Err(error("remote"));
    }
    let lock = ConfigLock::acquire(&repo.config, Some(revision))?;
    let db = vault.db.as_ref().ok_or(AgentError::Locked)?;
    let key = db
        .list_ssh()
        .map_err(|_| error("failed"))?
        .into_iter()
        .find(|key| key.id == key_id)
        .ok_or_else(|| error("changed"))?;
    let identity = key_identity(vault, key.item_id)?;
    if &identity != expected_identity {
        return Err(error("changed"));
    }
    let identity = identity.as_ref().filter(|value| value.parts().is_some());
    write_binding(vault, repo, lock, remote, key_id, identity, Some(routes))
}

fn write_binding(
    vault: &VaultSession,
    repo: Repository,
    lock: ConfigLock,
    remote: &str,
    key_id: &str,
    identity: Option<&GitCommitIdentity>,
    routes: Option<Vec<RemoteRoute>>,
) -> Result<Value> {
    let managed = lock.managed()?.filter(|record| repo.owns(record, remote));
    if routes.is_none() && managed.is_none() {
        return Err(error("changed"));
    }
    let workspace = managed
        .as_ref()
        .map_or(repo.binding_workspace.as_str(), |record| {
            record.workspace.as_str()
        });
    let db = vault.db.as_ref().ok_or(AgentError::Locked)?;
    let scope = local_scope(workspace, remote);
    let binding = json!({ "key_id": key_id, "remote": remote, "workspace": workspace }).to_string();
    let tx = db
        .conn()
        .unchecked_transaction()
        .map_err(|_| error("failed"))?;
    tx.execute(
        "INSERT OR REPLACE INTO sync_state(key,value) VALUES (?1,?2)",
        [&scope, &binding],
    )
    .map_err(|_| error("failed"))?;
    let mut rollback = None;
    if lock.set_identity(workspace, remote, identity, routes)? {
        rollback = Some(lock.commit_with_rollback(&repo.config)?);
    }
    let status = repo.status(identity);
    let overridden = status["overridden"] == true;
    if overridden || tx.commit().is_err() {
        if let Some(rollback) = rollback {
            rollback_config(&repo.config, rollback)?;
        }
        return Err(error(if overridden { "overridden" } else { "failed" }));
    }
    Ok(status)
}

pub(crate) fn commit_identity(vault: &VaultSession, key_id: &str) -> Result<Option<GitCommitIdentity>> {
    let db = vault.db.as_ref().ok_or(AgentError::Locked)?;
    let key = db
        .list_ssh()
        .map_err(|_| error("failed"))?
        .into_iter()
        .find(|key| key.id == key_id)
        .ok_or_else(|| error("changed"))?;
    Ok(key_identity(vault, key.item_id)?.filter(|value| value.parts().is_some()))
}

fn update_bound_repository(
    vault: &VaultSession,
    workspace: &str,
    remote: &str,
    key_id: &str,
    identity: Option<&GitCommitIdentity>,
) -> Result<()> {
    let repo = Repository::from_git_dir(workspace.into())?;
    if owns_identity(&repo, remote)?.is_none() {
        return Ok(());
    }
    if !repo
        .managed_remotes()?
        .iter()
        .any(|(_, target)| target == remote)
    {
        return Err(error("remote"));
    }
    let lock = ConfigLock::acquire(&repo.config, None)?;
    write_binding(vault, repo, lock, remote, key_id, identity, None)?;
    Ok(())
}

fn owns_identity(repo: &Repository, remote: &str) -> Result<Option<ManagedIdentity>> {
    Ok(managed_identity(&repo.config)?.filter(|record| repo.owns(record, remote)))
}

pub(crate) fn managed_workspace(target: &GitTarget) -> Result<Option<String>> {
    if target.workspace.is_empty() {
        return Ok(None);
    }
    let repo = Repository::from_git_dir(target.workspace.clone())?;
    let remote = target.identity().map_err(|_| error("remote"))?;
    Ok(owns_identity(&repo, &remote)?.map(|record| record.workspace))
}

pub(crate) enum SshBinding {
    Unmanaged,
    Existing,
    Pending(PendingSshBinding),
}

pub(crate) struct PendingSshBinding {
    repo: Repository,
    record: ManagedIdentity,
    stored: Option<String>,
    identity: Option<GitCommitIdentity>,
}

impl PendingSshBinding {
    pub(crate) fn finish(self, vault: &VaultSession, key_id: &str) -> Result<()> {
        let remote = &self.record.remote;
        if !self
            .repo
            .managed_remotes()?
            .iter()
            .any(|(_, target)| target == remote)
            || commit_identity(vault, key_id)? != self.identity
        {
            return Err(error("changed"));
        }
        let lock = ConfigLock::acquire(&self.repo.config, None)?;
        let current = lock
            .managed()?
            .filter(|record| self.repo.owns(record, remote));
        let stored = binding_value(vault, &self.record.workspace, remote)?;
        if current.as_ref() != Some(&self.record) || stored != self.stored {
            if current.is_some_and(|record| record.identity == self.identity)
                && binding_matches(stored.as_deref(), key_id)
                && self.repo.status(self.identity.as_ref())["overridden"] != true
            {
                return Ok(());
            }
            return Err(error("changed"));
        }
        write_binding(
            vault,
            self.repo,
            lock,
            remote,
            key_id,
            self.identity.as_ref(),
            None,
        )?;
        Ok(())
    }
}

fn binding_matches(stored: Option<&str>, key_id: &str) -> bool {
    stored
        .and_then(|raw| serde_json::from_str::<Value>(raw).ok())
        .is_some_and(|value| value["key_id"].as_str() == Some(key_id) && value["reselect"] != true)
}

fn binding_value(vault: &VaultSession, workspace: &str, remote: &str) -> Result<Option<String>> {
    let db = vault.db.as_ref().ok_or(AgentError::Locked)?;
    db.conn()
        .query_row(
            "SELECT (SELECT value FROM sync_state WHERE key=?1)",
            [local_scope(workspace, remote)],
            |row| row.get(0),
        )
        .map_err(|_| error("failed"))
}

pub(crate) fn prepare_ssh_binding(
    vault: &VaultSession,
    target: &GitTarget,
    key_id: &str,
    temporary: bool,
) -> Result<SshBinding> {
    if target.workspace.is_empty() {
        return Ok(SshBinding::Unmanaged);
    }
    let repo = Repository::from_git_dir(target.workspace.clone())?;
    let remote = target.identity().map_err(|_| error("remote"))?;
    let Some(record) = owns_identity(&repo, &remote)? else {
        return Ok(SshBinding::Unmanaged);
    };
    let identity = commit_identity(vault, key_id)?;
    if temporary {
        if record.identity != identity || repo.status(identity.as_ref())["overridden"] == true {
            return Err(error("changed"));
        }
        return Ok(SshBinding::Existing);
    }
    let stored = binding_value(vault, &record.workspace, &remote)?;
    if record.identity == identity && binding_matches(stored.as_deref(), key_id) {
        return if repo.status(identity.as_ref())["overridden"] == true {
            Err(error("overridden"))
        } else {
            Ok(SshBinding::Existing)
        };
    }
    // 只写入配置锁内的副本来检查写入与本地改动。远端失败时没有配置需要回滚。
    let lock = ConfigLock::acquire(&repo.config, None)?;
    if lock.managed()?.as_ref() != Some(&record)
        || repo.status(record.identity.as_ref())["overridden"] == true
    {
        return Err(error("changed"));
    }
    if !repo.can_apply_identity(identity.as_ref()) {
        return Err(error("overridden"));
    }
    lock.set_identity(&record.workspace, &remote, identity.as_ref(), None)?;
    drop(lock);
    Ok(SshBinding::Pending(PendingSshBinding {
        repo,
        record,
        stored,
        identity,
    }))
}

pub(crate) fn repository_has_target(target: &GitTarget, options: &[String]) -> Result<bool> {
    let repo = Repository::from_git_dir(target.workspace.clone())?;
    let expected = target.identity().map_err(|_| error("remote"))?;
    Ok(repo
        .remotes(options, false)?
        .iter()
        .any(|(_, identity)| *identity == expected))
}

pub(crate) fn check_managed_route(
    workspace: &str,
    target: Option<&GitTarget>,
    endpoint: &str,
    path: &str,
    options: &[String],
) -> Result<bool> {
    if workspace.is_empty() {
        return Ok(false);
    }
    let repo = Repository::from_git_dir(workspace.into())?;
    let Some(record) = managed_identity(&repo.config)?.filter(|record| repo.owns_workspace(record))
    else {
        return Ok(false);
    };
    let identity = target
        .map(GitTarget::identity)
        .transpose()
        .map_err(|_| error("remote"))?;
    if identity.as_deref() == Some(record.remote.as_str()) {
        return Ok(true);
    }

    let port = options
        .windows(2)
        .filter(|pair| pair[0] == "-p")
        .last()
        .and_then(|pair| pair[1].parse().ok());
    if record
        .routes
        .iter()
        .any(|route| route.matches(endpoint, port, path))
    {
        return Err(error("remote"));
    }
    if record.routes.is_empty() {
        // 早期绑定只保存解析结果。原目标消失时，不能放行当前仓库里的新目标。
        let routes = repo.remotes(options, false)?;
        let raw_host = endpoint
            .rsplit_once('@')
            .map_or(endpoint, |(_, host)| host)
            .trim_matches(['[', ']']);
        let alias = target.is_some_and(|target| {
            !raw_host.eq_ignore_ascii_case(target.host.trim_matches(['[', ']']))
        });
        if routes
            .iter()
            .any(|(route, _)| route.matches(endpoint, port, path))
            && (alias || !routes.iter().any(|(_, target)| *target == record.remote))
        {
            return Err(error("remote"));
        }
    }
    Ok(false)
}

pub(crate) fn refresh_bindings(vault: &VaultSession, key_id: &str) -> Result<bool> {
    let identity = commit_identity(vault, key_id)?;
    refresh_binding_identity(vault, key_id, identity.as_ref())
}

pub(crate) fn refresh_binding_identity(
    vault: &VaultSession,
    key_id: &str,
    identity: Option<&GitCommitIdentity>,
) -> Result<bool> {
    let db = vault.db.as_ref().ok_or(AgentError::Locked)?;
    let mut statement = db
        .conn()
        .prepare("SELECT value FROM sync_state WHERE key LIKE 'git-ssh:local:%'")
        .map_err(|_| error("failed"))?;
    let rows = statement
        .query_map([], |row| row.get::<_, String>(0))
        .map_err(|_| error("failed"))?;
    let rows = rows
        .collect::<std::result::Result<Vec<_>, _>>()
        .map_err(|_| error("failed"))?;
    drop(statement);
    let mut pending = false;
    for row in rows {
        let value: Value = serde_json::from_str(&row).map_err(|_| error("failed"))?;
        if value["key_id"].as_str() != Some(key_id) || value["reselect"] == true {
            continue;
        }
        if let (Some(workspace), Some(remote)) =
            (value["workspace"].as_str(), value["remote"].as_str())
        {
            if Path::new(workspace).is_dir()
                && update_bound_repository(vault, workspace, remote, key_id, identity).is_err()
            {
                pending = true;
            }
        }
    }
    Ok(pending)
}

pub(crate) fn forget_binding(vault: &VaultSession, scope: &str) -> Result<Value> {
    if !scope.starts_with("git-ssh:") || scope.len() > 160 {
        return Err(error("failed"));
    }
    let db = vault.db.as_ref().ok_or(AgentError::Locked)?;
    let stored: Option<String> = db
        .conn()
        .query_row(
            "SELECT (SELECT value FROM sync_state WHERE key=?1)",
            [scope],
            |row| row.get(0),
        )
        .map_err(|_| error("failed"))?;
    let Some(stored) = stored else {
        return Ok(json!({"forgotten": true}));
    };
    let binding: Value = serde_json::from_str(&stored).map_err(|_| error("failed"))?;
    let remote = binding["remote"].as_str().ok_or_else(|| error("failed"))?;
    let cache = trust_path(vault, remote)?;
    let release = match binding["workspace"].as_str() {
        Some(workspace) => stage_release(scope, workspace, remote)?,
        None => None,
    };
    let tx = db
        .conn()
        .unchecked_transaction()
        .map_err(|_| error("failed"))?;
    tx.execute(
        "DELETE FROM sync_state WHERE key=?1 OR key=?2",
        [
            scope,
            &format!("git-ssh-trust:{}", hex_digest(remote.as_bytes())),
        ],
    )
    .map_err(|_| error("failed"))?;
    let rollback = if let Some((config, lock)) = release {
        let rollback = lock.commit_with_rollback(&config)?;
        Some((config, rollback))
    } else {
        None
    };
    // 配置、加密信任和缓存一起停用。失败时将缓存放回原位置。
    let staged_cache = cache.with_extension(uuid::Uuid::new_v4().simple().to_string());
    let cache_moved = match fs::rename(&cache, &staged_cache) {
        Ok(()) => true,
        Err(err) if err.kind() == io::ErrorKind::NotFound => false,
        Err(err) => {
            if let Some((config, rollback)) = rollback {
                rollback_config(&config, rollback)?;
            }
            return Err(err.into());
        }
    };
    if tx.commit().is_err() {
        let restored = if cache_moved {
            fs::rename(&staged_cache, &cache)
        } else {
            Ok(())
        };
        if let Some((config, rollback)) = rollback {
            rollback_config(&config, rollback)?;
        }
        restored?;
        return Err(error("failed"));
    }
    if cache_moved && fs::remove_file(staged_cache).is_err() {
        crate::diagnostics::warn("git_ssh", "could not remove obsolete Git trust cache");
    }
    Ok(json!({"forgotten": true}))
}

fn stage_release(
    scope: &str,
    workspace: &str,
    remote: &str,
) -> Result<Option<(PathBuf, ConfigLock)>> {
    if local_scope(workspace, remote) != scope || !Path::new(workspace).is_dir() {
        return Ok(None);
    }
    let repo = Repository::from_git_dir(workspace.into())?;
    if owns_identity(&repo, remote)?.is_none() {
        return Ok(None);
    }
    let lock = ConfigLock::acquire(&repo.config, None)?;
    if let Some(record) = lock
        .managed()?
        .filter(|record| record.workspace == workspace && record.remote == remote)
    {
        if record.identity.is_some()
            && lock.current_matches(
                &record,
                &lock.values("user.name")?,
                &lock.values("user.email")?,
            )
        {
            lock.replace("user.name", &record.previous_name)?;
            lock.replace("user.email", &record.previous_email)?;
        }
        lock.replace(MANAGED, &[])?;
        return Ok(Some((repo.config, lock)));
    }
    Ok(None)
}
