use crate::error::{AgentError, Result};
use crate::git_ssh::{
    has_additional_identity_file, hex_digest, local_scope, resolved_target, shell_words,
    ssh_options_len, ssh_probe, ssh_value, trust_path, vault_route_owner,
};
use crate::vault_session::VaultSession;
use credpivot_core::ssh_git::{split_ssh_remote, GitCommitIdentity, GitTarget};
use credpivot_core::{manage_credentials, VaultAction};
use serde::{Deserialize, Serialize};
use serde_json::{json, Value};
use std::{
    collections::{BTreeMap, BTreeSet},
    fs,
    io::{self, Write},
    path::{Path, PathBuf},
    process::{Command, Output},
    sync::Arc,
};
use tokio::sync::Mutex;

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
    common_config: PathBuf,
    shared: bool,
    inherited_config: Option<PathBuf>,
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
            common_config: common.join("config"),
            shared: common != Path::new(&workspace) || common.join("worktrees").is_dir(),
            binding_workspace: common.to_str().ok_or_else(|| error("repository"))?.into(),
            inherited_config: None,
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
            let worktree_config = Path::new(&repo.workspace).join("config.worktree");
            let shared_binding = managed_identity(&repo.config)?.is_some_and(|record| repo.owns_workspace(&record));
            let worktree_binding = managed_identity(&worktree_config)?.is_some_and(|record| record.workspace == repo.workspace);
            // Git continues to read the common config after worktreeConfig is enabled.
            // Keep an existing shared binding in the layer that owns it.
            if worktree_binding || !shared_binding {
                if shared_binding { repo.inherited_config = Some(repo.config); }
                repo.config = worktree_config;
                repo.binding_workspace = repo.workspace.clone();
                repo.shared = false;
            }
        }
        Ok(repo)
    }

    fn binding_revision(&self, routes: &[(RemoteRoute, String)]) -> Result<String> {
        let options = self.ssh_options()?;
        let all_routes = self.remotes(&options, false)?;
        let snapshot = serde_json::to_vec(&(read_config(&self.config)?, options, routes, all_routes))
            .map_err(|_| error("failed"))?;
        Ok(hex_digest(&snapshot))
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
                    if !urls_seen.insert((remote.to_owned(), url.to_owned())) {
                        continue;
                    }
                    if let Some(route) = resolve_remote(remote, url, options, check_identity_files) {
                        targets.push(route);
                    }
                }
            }
        }
        Ok(targets)
    }

    fn managed_remotes(&self) -> Result<Vec<(RemoteRoute, String)>> {
        self.remotes(&self.ssh_options()?, true)
    }

    fn has_only_https_remotes(&self) -> Result<bool> {
        let names = stdout(self.command().arg("remote").output()?)?;
        let mut remotes = names.lines().peekable();
        if remotes.peek().is_none() {
            return Ok(false);
        }
        for remote in remotes {
            for push in [false, true] {
                let Some(urls) = self.remote_urls(remote, push)? else {
                    return Ok(false);
                };
                if urls.is_empty() || !urls.iter().all(|url| {
                    url.split_once("://")
                        .is_some_and(|(scheme, _)| scheme.eq_ignore_ascii_case("https"))
                }) {
                    return Ok(false);
                }
            }
        }
        Ok(true)
    }

    fn fallback_routes(&self, bound: &[RemoteRoute], identity: &str) -> Result<Vec<FallbackRoute>> {
        let options = self.ssh_options()?;
        let names = bound.iter().map(|route| route.name.as_str()).collect::<BTreeSet<_>>();
        let mut routes = Vec::new();
        for name in names {
            let mut urls = BTreeSet::new();
            for push in [false, true] {
                urls.extend(self.remote_urls(name, push)?.into_iter().flatten());
            }
            for url in urls {
                if let Some((route, other_identity)) = resolve_remote(name, &url, &options, false) {
                    if other_identity != identity {
                        routes.push(FallbackRoute { route, identity: other_identity });
                    }
                }
            }
        }
        Ok(routes)
    }

    fn config_value(&self, key: &str) -> Result<Option<String>> {
        let output = self.command().args(["config", "--get", key]).output()?;
        if output.status.code() == Some(1) {
            return Ok(None);
        }
        Ok(Some(stdout(output)?.trim_end_matches('\n').to_owned()))
    }

    fn default_push_remote(&self) -> Result<Option<String>> {
        let branch = self
            .command()
            .args(["symbolic-ref", "--quiet", "--short", "HEAD"])
            .output()?;
        let branch = if branch.status.success() {
            Some(stdout(branch)?)
        } else {
            None
        };
        let branch = branch.as_deref().map(str::trim_end);
        if let Some(branch) = branch {
            if let Some(remote) = self.config_value(&format!("branch.{branch}.pushRemote"))? {
                return Ok(Some(remote));
            }
        }
        if let Some(remote) = self.config_value("remote.pushDefault")? {
            return Ok(Some(remote));
        }
        if let Some(branch) = branch {
            if let Some(remote) = self.config_value(&format!("branch.{branch}.remote"))? {
                return Ok(Some(remote));
            }
        }
        let names = stdout(self.command().arg("remote").output()?)?;
        let mut names = names.lines();
        Ok(names
            .next()
            .filter(|_| names.next().is_none())
            .map(str::to_owned))
    }

    fn remote_urls(&self, remote: &str, push: bool) -> Result<Option<Vec<String>>> {
        let mut command = self.command();
        command.args(["remote", "get-url", "--all"]);
        if push {
            command.arg("--push");
        }
        let output = command.arg("--").arg(remote).output()?;
        if !output.status.success() {
            return Ok(None);
        }
        Ok(Some(stdout(output)?.lines().map(str::to_owned).collect()))
    }

    fn automatic_routes(&self, expected: &str) -> Result<Vec<RemoteRoute>> {
        let Some(default_remote) = self.default_push_remote()? else {
            return Ok(Vec::new());
        };
        let options = self.ssh_options()?;
        let Some(push_urls) = self.remote_urls(&default_remote, true)? else {
            return Ok(Vec::new());
        };
        if push_urls.is_empty() {
            return Ok(Vec::new());
        }
        let mut routes = Vec::new();
        for url in &push_urls {
            let Some((route, target)) = resolve_remote(&default_remote, url, &options, true) else {
                return Ok(Vec::new());
            };
            if target != expected {
                return Ok(Vec::new());
            }
            if !routes.contains(&route) {
                routes.push(route);
            }
        }
        // 姓名和邮箱写在仓库配置里。有一个远端不能确认就是本次目标时，不自动写入。
        for remote in stdout(self.command().arg("remote").output()?)?.lines() {
            for push in [false, true] {
                let Some(urls) = self.remote_urls(remote, push)? else {
                    return Ok(Vec::new());
                };
                for url in urls {
                    let Some((route, target)) = resolve_remote(remote, &url, &options, true) else {
                        return Ok(Vec::new());
                    };
                    if target != expected {
                        return Ok(Vec::new());
                    }
                    if !routes.contains(&route) {
                        routes.push(route);
                    }
                }
            }
        }
        Ok(routes)
    }

    fn has_local_identity(&self) -> Result<bool> {
        let output = self
            .command()
            .args([
                "config",
                "--show-scope",
                "--get-regexp",
                r"^(user|author|committer)\.(name|email)$",
            ])
            .output()?;
        if output.status.code() == Some(1) {
            return Ok(false);
        }
        Ok(stdout(output)?.lines().any(|line| {
            matches!(
                line.split_whitespace().next(),
                Some("local" | "worktree" | "command")
            )
        }))
    }

    fn owns(&self, record: &ManagedIdentity, remote: &str) -> bool {
        record.remote == remote && self.owns_workspace(record)
    }

    fn owns_workspace(&self, record: &ManagedIdentity) -> bool {
        self.owns_workspace_path(&record.workspace)
    }

    fn owns_workspace_path(&self, workspace: &str) -> bool {
        workspace == self.binding_workspace
            || workspace == self.workspace
            || (self.shared
                && Path::new(workspace).parent()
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
    #[serde(default, skip_serializing_if = "String::is_empty")]
    name: String,
    endpoint: String,
    port: Option<u16>,
    path: String,
}

fn split_transport_remote(url: &str) -> Option<(String, Option<u16>, String)> {
    let Some((scheme, rest)) = url.split_once("://") else { return split_ssh_remote(url).ok(); };
    if !matches!(scheme, "ssh" | "git+ssh" | "ssh+git") { return None; }
    // Git decodes the entire URL before separating the endpoint and repository path.
    let raw = rest.as_bytes();
    let mut decoded = Vec::with_capacity(raw.len());
    let mut index = 0;
    while index < raw.len() {
        let mut byte = [0];
        if raw[index] == b'%' && raw.get(index + 1..index + 3)
            .is_some_and(|pair| hex::decode_to_slice(pair, &mut byte).is_ok())
        {
            decoded.push(byte[0]);
            index += 3;
        } else {
            decoded.push(raw[index]);
            index += 1;
        }
    }
    let decoded = decoded.split(|byte| *byte == 0).next()?;
    let slash = decoded.iter().position(|byte| *byte == b'/')?;
    let authority = std::str::from_utf8(&decoded[..slash]).ok()?;
    let (user, host_port) = authority.rsplit_once('@').map_or((None, authority), |(user, host)| (Some(user), host));
    let (host, port) = if let Some(ipv6) = host_port.strip_prefix('[') {
        let (host, tail) = ipv6.split_once(']')?;
        let port = if tail.is_empty() { None } else { Some(tail.strip_prefix(':')?.parse().ok()?) };
        (host, port)
    } else if let Some((host, port)) = host_port.rsplit_once(':').filter(|(host, _)| !host.contains(':')) {
        (host, Some(port.parse().ok()?))
    } else { (host_port, None) };
    if host.is_empty() { return None; }
    let host = if host.contains(':') { format!("[{host}]") } else { host.to_owned() };
    let endpoint = user.map_or(host.clone(), |user| format!("{user}@{host}"));
    let path = &decoded[slash..];
    let path = if path.starts_with(b"/~") { &path[1..] } else { path };
    Some((endpoint, port, String::from_utf8_lossy(path).into_owned()))
}

fn resolve_remote(
    name: &str,
    url: &str,
    options: &[String],
    check_identity_files: bool,
) -> Option<(RemoteRoute, String)> {
    let (endpoint, port, path) = split_transport_remote(url)?;
    let mut options = options.to_vec();
    if let Some(port) = port {
        options.extend(["-p".into(), port.to_string()]);
    }
    let config = ssh_probe(&options, &endpoint, check_identity_files).ok()?;
    if check_identity_files
        && (ssh_value(&config, "identityagent")
            .is_some_and(|value| value.eq_ignore_ascii_case("none"))
            || has_additional_identity_file(&config))
    {
        return None;
    }
    let target = resolved_target(&config, path.clone(), String::new())
        .ok()?
        .identity()
        .ok()?;
    Some((
        RemoteRoute {
            name: name.into(),
            endpoint,
            port,
            path,
        },
        target,
    ))
}

impl RemoteRoute {
    fn matches_endpoint(&self, endpoint: &str, port: Option<u16>) -> bool {
        fn endpoint_parts(value: &str) -> (&str, &str) {
            let (user, host) = value.rsplit_once('@').unwrap_or(("", value));
            (user, host.trim_matches(['[', ']']))
        }
        let (bound_user, bound_host) = endpoint_parts(&self.endpoint);
        let (user, host) = endpoint_parts(endpoint);
        bound_user == user
            && bound_host.eq_ignore_ascii_case(host)
            && (self.port.is_none() || self.port == port)
    }

    fn matches(&self, endpoint: &str, port: Option<u16>, path: &str) -> bool {
        self.path == path && self.matches_endpoint(endpoint, port)
    }
}

fn routes_match_path(routes: &[RemoteRoute], path: &str) -> bool {
    routes.iter().any(|route| route.path == path)
}

fn stored_route_matches(routes: &[RemoteRoute], path: &str) -> bool {
    // 早期绑定没有 routes。身份已经对上时，空列表仍是原来的连接。
    routes.is_empty() || routes_match_path(routes, path)
}

#[derive(Deserialize, Serialize, PartialEq, Eq)]
struct ManagedIdentity {
    workspace: String,
    remote: String,
    #[serde(default, skip_serializing_if = "Option::is_none")]
    vault_owner: Option<String>,
    identity: Option<GitCommitIdentity>,
    previous_name: Vec<String>,
    previous_email: Vec<String>,
    #[serde(flatten)]
    routes: BindingRoutes,
}

#[derive(Clone, Default, Deserialize, Serialize, PartialEq, Eq)]
struct BindingRoutes {
    #[serde(default, rename = "routes", skip_serializing_if = "Vec::is_empty")]
    bound: Vec<RemoteRoute>,
    #[serde(default, skip_serializing_if = "Vec::is_empty")]
    fallback_routes: Vec<FallbackRoute>,
    #[serde(default, skip_serializing_if = "BTreeSet::is_empty")]
    retired_workspaces: BTreeSet<String>,
}

#[derive(Clone, Deserialize, Serialize, PartialEq, Eq)]
struct FallbackRoute {
    route: RemoteRoute,
    identity: String,
}

impl FallbackRoute {
    fn matches(&self, identity: Option<&str>, endpoint: &str, port: Option<u16>, path: &str) -> bool {
        identity == Some(self.identity.as_str()) && self.route.matches(endpoint, port, path)
    }
}

impl BindingRoutes {
    fn conflicts_with(&self, identity: Option<&str>, endpoint: &str, port: Option<u16>, path: &str, names: &[String]) -> bool {
        self.bound.is_empty() || self.bound.iter().any(|route| {
            route.name.is_empty() || route.matches(endpoint, port, path)
                || (names.contains(&hex_digest(route.name.as_bytes()))
                    && !self.fallback_routes.iter().any(|fallback| {
                        fallback.route.name == route.name
                            && fallback.matches(identity, endpoint, port, path)
                    }))
        })
    }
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
        vault_owner: &str,
        workspace: &str,
        remote: &str,
        identity: Option<&GitCommitIdentity>,
        routes: Option<BindingRoutes>,
    ) -> Result<bool> {
        let explicit = routes.is_some();
        let managed = self.managed()?;
        let owns_config = managed
            .as_ref()
            .is_some_and(|record| record.workspace == workspace && record.remote == remote);
        if !explicit && !owns_config {
            return Err(error("changed"));
        }
        let previous_owner = managed.as_ref().and_then(|record| record.vault_owner.as_deref());
        if !explicit && previous_owner.is_some_and(|owner| owner != vault_owner) {
            return Err(error("changed"));
        }
        let owner = if explicit { Some(vault_owner) } else { previous_owner };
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
                record.vault_owner.as_deref() == owner
                    && record.identity.as_ref() == identity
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
            vault_owner: owner.map(str::to_owned),
            identity: identity.cloned(),
            previous_name: still_managed.map_or(name, |value| value.previous_name.clone()),
            previous_email: still_managed.map_or(email, |value| value.previous_email.clone()),
            routes: routes.unwrap_or_else(|| {
                managed
                    .as_ref()
                    .filter(|record| record.remote == remote)
                    .map_or_else(BindingRoutes::default, |record| record.routes.clone())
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
    if repo.has_only_https_remotes().unwrap_or(false) {
        return Err(error("httpsOnly"));
    }
    let mut remotes = Vec::new();
    let snapshot = repo.managed_remotes()?;
    for (_, target) in &snapshot {
        if !remotes.contains(target) {
            remotes.push(target.clone());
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
    let revision = repo.binding_revision(&snapshot)?;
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
    let snapshot = repo.managed_remotes()?;
    let routes = snapshot.iter().filter_map(|(route, target)| (target == remote).then_some(route.clone()))
        .collect::<Vec<_>>();
    if routes.is_empty() {
        return Err(error("remote"));
    }
    // 同名 remote 原有的另一端可走系统 SSH，但远端地址或解析结果变化后必须重新确认。
    let fallback_routes = repo.fallback_routes(&routes, remote)?;
    let lock = ConfigLock::acquire(&repo.config, None)?;
    if repo.binding_revision(&snapshot)? != revision { return Err(error("changed")); }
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
    if repo.binding_revision(&repo.managed_remotes()?)? != revision
        || repo.fallback_routes(&routes, remote)? != fallback_routes
    {
        return Err(error("changed"));
    }
    write_binding(vault, repo, lock, remote, key_id, identity, Some(BindingRoutes {
        bound: routes,
        fallback_routes,
        retired_workspaces: BTreeSet::new(),
    }))
}

fn accepted_identity(
    vault: &VaultSession,
    normalized: &str,
    key_id: &str,
    fingerprint: &str,
) -> Result<Option<GitCommitIdentity>> {
    if !vault.unlocked {
        return Ok(None);
    }
    let db = vault.db.as_ref().ok_or(AgentError::Locked)?;
    let keys = db.list_ssh().map_err(|_| error("failed"))?;
    let Some(key) = keys.iter().find(|key| key.id == key_id) else {
        return Ok(None);
    };
    if crate::git_ssh::fingerprint(&key.public_openssh)? != fingerprint
        || crate::git_ssh::unique_rule_key(vault, normalized)?.as_deref() != Some(key_id)
    {
        return Ok(None);
    }
    Ok(key_identity(vault, key.item_id.clone())?.filter(|value| value.parts().is_some()))
}

pub(crate) async fn bind_automatically(
    vault: &Arc<Mutex<VaultSession>>,
    workspace: &str,
    target: &GitTarget,
    key_id: &str,
    fingerprint: &str,
    generation: u64,
) -> Result<bool> {
    if workspace.is_empty() {
        return Ok(false);
    }
    let remote = target.identity().map_err(|_| error("remote"))?;
    let normalized = target.normalized().map_err(|_| error("remote"))?;
    let identity = {
        let session = vault.lock().await;
        if session.ssh_authorization.generation != generation {
            return Ok(false);
        }
        let Some(identity) = accepted_identity(&session, &normalized, key_id, fingerprint)? else {
            return Ok(false);
        };
        identity
    };
    let repo = Repository::from_git_dir(workspace.into())?;
    if managed_identity(&repo.config)?.is_some() || repo.has_local_identity()? {
        return Ok(false);
    }
    if !crate::git_checkout::enabled() || !repo.can_apply_identity(Some(&identity)) {
        return Ok(false);
    }
    // worktree 的远端可能来自共享配置，两层都要在解析到提交期间保持稳定。
    let _common_lock = (repo.config != repo.common_config)
        .then(|| ConfigLock::acquire(&repo.common_config, None)).transpose()?;
    let lock = ConfigLock::acquire(&repo.config, None)?;
    let current_repo = Repository::from_git_dir(workspace.into())?;
    if current_repo.config != repo.config || current_repo.common_config != repo.common_config
        || lock.managed()?.is_some() || current_repo.has_local_identity()?
    {
        return Ok(false);
    }
    // ssh -G 可能较慢，不占用保险库锁。
    let routes = current_repo.automatic_routes(&remote)?;
    if !routes_match_path(&routes, &target.path) {
        return Ok(false);
    }
    let session = vault.lock().await;
    // 查询 SSH 路由期间，用户可能已忘记或重新绑定。
    if session.ssh_authorization.generation != generation {
        return Ok(false);
    }
    let Some(identity) = accepted_identity(&session, &normalized, key_id, fingerprint)? else {
        return Ok(false);
    };
    if !crate::git_checkout::enabled()
        || current_repo.has_local_identity()?
        || !current_repo.can_apply_identity(Some(&identity))
    {
        return Ok(false);
    }
    for workspace in [&current_repo.workspace, &current_repo.binding_workspace] {
        let stored = binding_value(&session, workspace, &remote)?;
        if stored.is_some() && !binding_matches(stored.as_deref(), key_id) {
            return Ok(false);
        }
    }
    write_binding(
        &session,
        current_repo,
        lock,
        &remote,
        key_id,
        Some(&identity),
        Some(BindingRoutes { bound: routes, ..BindingRoutes::default() }),
    )?;
    Ok(true)
}

fn write_binding(
    vault: &VaultSession,
    repo: Repository,
    lock: ConfigLock,
    remote: &str,
    key_id: &str,
    identity: Option<&GitCommitIdentity>,
    mut routes: Option<BindingRoutes>,
) -> Result<Value> {
    let current = lock.managed()?.filter(|record| repo.owns_workspace(record));
    let managed = current.as_ref().filter(|record| record.remote == remote);
    let confirmed_routes = routes.as_ref().map(|routes| routes.bound.as_slice())
        .or_else(|| managed.as_ref().map(|record| record.routes.bound.as_slice()))
        .ok_or_else(|| error("changed"))?;
    let workspace = managed
        .as_ref()
        .map_or(repo.binding_workspace.as_str(), |record| {
            record.workspace.as_str()
        });
    let db = vault.db.as_ref().ok_or(AgentError::Locked)?;
    let vault_owner = vault_route_owner(db.vault_id());
    let scope = local_scope(workspace, remote);
    let mut binding = json!({ "key_id": key_id, "remote": remote, "workspace": workspace, "formal_binding": true });
    if routes.is_some() {
        let paths = confirmed_routes.iter().map(|route| hex_digest(route.path.as_bytes())).collect::<BTreeSet<_>>();
        let path_hash = paths.first().ok_or_else(|| error("remote"))?;
        if paths.len() == 1 {
            binding["ssh_path"] = json!(path_hash);
        } else {
            binding["ssh_paths"] = json!(paths);
        }
    } else {
        let stored = binding_value(vault, workspace, remote)?.ok_or_else(|| error("changed"))?;
        let stored: Value = serde_json::from_str(&stored).map_err(|_| error("failed"))?;
        if stored["workspace"].as_str() != Some(workspace) || stored["remote"].as_str() != Some(remote)
            || stored["retired_binding"] == true || !stored["key_id"].as_str().is_some_and(|id| !id.is_empty())
        {
            return Err(error("changed"));
        }
        if let Some(paths) = stored.get("ssh_paths") { binding["ssh_paths"] = paths.clone(); }
        // 身份刷新沿用库内已经确认的路径。旧记录继续使用既有的缺路径兼容分支。
        match stored.get("ssh_path") {
            Some(Value::String(stored_path)) if confirmed_routes.is_empty()
                || confirmed_routes.iter().any(|route| hex_digest(route.path.as_bytes()) == *stored_path) => {
                binding["ssh_path"] = json!(stored_path);
            }
            Some(Value::Null) => binding["ssh_path"] = Value::Null,
            None => {}
            Some(_) => return Err(error("changed")),
        }
    }
    let tx = db
        .conn()
        .unchecked_transaction()
        .map_err(|_| error("failed"))?;
    // 占位和新绑定在同一事务内交接，切库索引暂不可写时仍可重新导出。
    if let Some(stored) = binding_value(vault, workspace, remote)? {
        let existing: Value = serde_json::from_str(&stored).map_err(|_| error("failed"))?;
        if is_legacy_synced_route(&existing) {
            let pending = format!("git-ssh-unowned:{}:{scope}", hex_digest(stored.as_bytes()));
            tx.execute("INSERT OR IGNORE INTO sync_state(key,value) VALUES (?1,?2)", [&pending, &stored])
                .map_err(|_| error("failed"))?;
        }
    }
    let mut fallback_paths = BTreeMap::<_, BTreeSet<_>>::new();
    if let Some(routes) = &routes {
        for fallback in &routes.fallback_routes {
            fallback_paths
                .entry(fallback.identity.clone())
                .or_default()
                .insert(fallback.route.path.clone());
        }
    }
    if let Some(previous) = current.as_ref().filter(|record| record.remote != remote
        && record.vault_owner.as_deref().is_none_or(|owner| owner == vault_owner.as_str()))
    {
        let old_scope = local_scope(&previous.workspace, &previous.remote);
        let mut old = json!({"remote": previous.remote, "workspace": previous.workspace, "formal_binding": true,
            "retired_binding": true});
        let mut configured_paths = previous.routes.bound.iter().map(|route| hex_digest(route.path.as_bytes()))
            .collect::<BTreeSet<_>>();
        let mut retire = true;
        match binding_value(vault, &previous.workspace, &previous.remote)? {
            None => {
                old["ssh_paths"] = json!(configured_paths);
            }
            Some(stored) => {
                let existing: Value = serde_json::from_str(&stored).map_err(|_| error("failed"))?;
                retire = !is_legacy_synced_route(&existing) && existing["forget_pending"] != true;
                if retire {
                    for name in ["ssh_path", "ssh_paths", "released_ssh_paths", "backfill_detached_path"] {
                        if let Some(value) = existing.get(name) { old[name] = value.clone(); }
                    }
                    let stored_paths = binding_path_hashes(&existing)?;
                    let same_binding = existing["retired_binding"] != true
                        && existing["key_id"].as_str().is_some_and(|id| !id.is_empty())
                        && existing["workspace"].as_str() == Some(previous.workspace.as_str())
                        && existing["remote"].as_str() == Some(previous.remote.as_str());
                    if same_binding && configured_paths.is_empty() && stored_paths.is_empty() {
                        // 无路径的旧绑定只能从本次明确确认、身份相同的备用端点补齐。
                        configured_paths.extend(fallback_paths.get(&previous.remote).into_iter().flatten()
                            .map(|path| hex_digest(path.as_bytes())));
                    }
                    if same_binding && ((stored_paths.is_empty() && existing["ssh_path"].is_null()
                            && existing.get("ssh_paths").is_none()) || (!stored_paths.is_empty() && stored_paths.is_subset(&configured_paths)))
                    {
                        // 只有库内记录与旧配置都确认过的路径能在提交后补齐。
                        let paths = if stored_paths.is_empty() { &configured_paths } else { &stored_paths };
                        old["ssh_paths"] = json!(paths);
                    } else if same_binding && stored_paths.len() == 1 && !configured_paths.is_empty() {
                        // 单个旧哈希改成已核对的新写法时，两边都留下，不能把整段范围封死。
                        let mut adopted = stored_paths;
                        adopted.extend(configured_paths);
                        old["ssh_paths"] = json!(adopted);
                    }
                }
            }
        }
        if retire {
            tx.execute("INSERT OR REPLACE INTO sync_state(key,value) VALUES (?1,?2)",
                [&old_scope, &old.to_string()]).map_err(|_| error("failed"))?;
        }
    }
    let mut retired_workspaces = BTreeSet::from([workspace.to_owned()]);
    if let Some(record) = &current {
        retired_workspaces.insert(record.workspace.clone());
        if record.vault_owner.as_deref().is_none_or(|owner| owner == vault_owner.as_str()) {
            retired_workspaces.extend(record.routes.retired_workspaces.iter().cloned());
        }
    }
    // 兼容范围迁移已经发生、配置尚未记录原范围的旧退役记录。
    let mut query = tx.prepare("SELECT value FROM sync_state WHERE key GLOB 'git-ssh:local:*'")
        .map_err(|_| error("failed"))?;
    let mut rows = query.query([]).map_err(|_| error("failed"))?;
    while let Some(row) = rows.next().map_err(|_| error("failed"))? {
        let body: String = row.get(0).map_err(|_| error("failed"))?;
        let Ok(value) = serde_json::from_str::<Value>(&body) else { continue; };
        if value["retired_binding"] == true
            && value["remote"].as_str().is_some_and(|remote| fallback_paths.contains_key(remote))
        {
            if let Some(prior) = value["workspace"].as_str() {
                if repo.owns_workspace_path(prior)
                    && Repository::from_git_dir(prior.into()).is_ok_and(|original| original.config == repo.config)
                {
                    retired_workspaces.insert(prior.into());
                }
            }
        }
    }
    drop(rows);
    drop(query);
    if let Some(routes) = &mut routes { routes.retired_workspaces = retired_workspaces.clone(); }
    tx.execute(
        "INSERT OR REPLACE INTO sync_state(key,value) VALUES (?1,?2)",
        [&scope, &binding.to_string()],
    )
    .map_err(|_| error("failed"))?;
    crate::git_ssh::update_remembered_routes(vault, || {
        let rollback = if lock.set_identity(&vault_owner, workspace, remote, identity, routes)? {
            Some(lock.commit_with_rollback(&repo.config)?)
        } else {
            None
        };
        let status = repo.status(identity);
        let overridden = status["overridden"] == true;
        if overridden || tx.commit().is_err() {
            if let Some(rollback) = rollback {
                rollback_config(&repo.config, rollback)?;
            }
            return Err(error(if overridden { "overridden" } else { "failed" }));
        }
        // 活跃索引在此期间保持 pending。补齐成功前保留库内退役记录。
        for (fallback, paths) in fallback_paths {
            for prior in &retired_workspaces {
                if release_retired_fallback(vault, prior, &fallback, &paths).is_err() {
                    crate::diagnostics::warn("git_ssh", "could not release retired Git fallback route");
                }
            }
        }
        Ok(status)
    })
}

pub(crate) fn is_legacy_synced_route(binding: &Value) -> bool {
    // 旧版跨库同步会复制别名字段并移除 key_id，这些占位记录没有当前库的归属凭据。
    binding.get("key_id").is_none() && binding.get("ssh_aliases").is_some() && binding["forget_pending"] != true
}

fn binding_path_hashes(binding: &Value) -> Result<BTreeSet<String>> {
    let mut paths = BTreeSet::new();
    match &binding["ssh_path"] {
        Value::Null => {}
        Value::String(path) => { paths.insert(path.clone()); }
        _ => return Err(error("failed")),
    }
    if let Some(values) = binding.get("ssh_paths") {
        for path in values.as_array().ok_or_else(|| error("failed"))? {
            paths.insert(path.as_str().ok_or_else(|| error("failed"))?.to_owned());
        }
    }
    Ok(paths)
}

fn release_retired_fallback(vault: &VaultSession, workspace: &str, remote: &str, paths: &BTreeSet<String>) -> Result<()> {
    let Some(stored) = binding_value(vault, workspace, remote)? else { return Ok(()); };
    let mut binding: Value = serde_json::from_str(&stored).map_err(|_| error("failed"))?;
    if is_legacy_synced_route(&binding) || binding["forget_pending"] == true || binding["retired_binding"] != true
        || binding["workspace"].as_str() != Some(workspace) || binding["remote"].as_str() != Some(remote)
    {
        return Ok(());
    }
    let mut known = binding_path_hashes(&binding)?;
    let observed = paths.iter().map(|path| hex_digest(path.as_bytes())).collect::<BTreeSet<_>>();
    // 退役记录只有一个旧哈希时，把这次从仓库读到的路径一并记下，供后续按条释放。
    if known.len() == 1 && !observed.is_empty() {
        known.extend(observed.iter().cloned());
        binding["ssh_paths"] = json!(known.iter().cloned().collect::<Vec<_>>());
    }
    let confirmed = observed.iter().filter(|path| known.contains(*path)).cloned().collect::<BTreeSet<_>>();
    if confirmed.is_empty() { return Ok(()); }
    let db = vault.db.as_ref().ok_or(AgentError::Locked)?;
    let scope = local_scope(workspace, remote);
    // 已保存的原始哈希也覆盖旧版本未写补齐标记的退役记录。
    crate::git_ssh::backfill_detached_paths(db.vault_id(), &scope, &known)?;
    let mut released = binding["released_ssh_paths"].as_array().into_iter().flatten()
        .filter_map(Value::as_str).map(str::to_owned).collect::<BTreeSet<_>>();
    released.extend(confirmed);
    if known.is_subset(&released) {
        db.conn().execute("DELETE FROM sync_state WHERE key=?1 AND value=?2", [&scope, &stored])
            .map_err(|_| error("failed"))?;
    } else {
        binding["released_ssh_paths"] = json!(released);
        db.conn().execute("UPDATE sync_state SET value=?1 WHERE key=?2 AND value=?3",
            [&binding.to_string(), &scope, &stored]).map_err(|_| error("failed"))?;
    }
    Ok(())
}

pub(crate) fn commit_identity(
    vault: &VaultSession,
    key_id: &str,
) -> Result<Option<GitCommitIdentity>> {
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
    let Some(record) = owns_identity(&repo, remote)?.filter(|record| record.workspace == workspace) else {
        return Ok(());
    };
    let lock = ConfigLock::acquire(&repo.config, None)?;
    if lock.managed()?.as_ref() != Some(&record) {
        return Err(error("changed"));
    }
    if !repo
        .managed_remotes()?
        .iter()
        .any(|(route, target)| target == remote && stored_route_matches(&record.routes.bound, &route.path))
    {
        return Err(error("remote"));
    }
    write_binding(vault, repo, lock, remote, key_id, identity, None)?;
    Ok(())
}

fn owns_identity(repo: &Repository, remote: &str) -> Result<Option<ManagedIdentity>> {
    Ok(managed_identity(&repo.config)?.filter(|record| repo.owns(record, remote)))
}

pub(crate) struct ManagedWorkspace {
    pub workspace: String,
    pub vault_owner: Option<String>,
}

pub(crate) fn managed_workspace(target: &GitTarget) -> Result<Option<ManagedWorkspace>> {
    if target.workspace.is_empty() {
        return Ok(None);
    }
    let repo = Repository::from_git_dir(target.workspace.clone())?;
    let remote = target.identity().map_err(|_| error("remote"))?;
    let Some(record) = owns_identity(&repo, &remote)? else { return Ok(None); };
    if !stored_route_matches(&record.routes.bound, &target.path) { return Err(error("remote")); }
    Ok(Some(ManagedWorkspace { workspace: record.workspace, vault_owner: record.vault_owner }))
}

pub(crate) enum SshBinding {
    Unmanaged,
    Existing,
    Pending(PendingSshBinding),
}

pub(crate) struct PendingSshBinding {
    repo: Repository,
    record: ManagedIdentity,
    path: String,
    stored: Option<String>,
    identity: Option<GitCommitIdentity>,
}

impl PendingSshBinding {
    pub(crate) fn finish(self, vault: &VaultSession, key_id: &str) -> Result<()> {
        let remote = &self.record.remote;
        let lock = ConfigLock::acquire(&self.repo.config, None)?;
        if !self
            .repo
            .managed_remotes()?
            .iter()
            .any(|(route, target)| target == remote && route.path == self.path)
            || commit_identity(vault, key_id)? != self.identity
        {
            return Err(error("changed"));
        }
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
) -> Result<SshBinding> {
    if target.workspace.is_empty() {
        return Ok(SshBinding::Unmanaged);
    }
    let repo = Repository::from_git_dir(target.workspace.clone())?;
    let remote = target.identity().map_err(|_| error("remote"))?;
    let Some(record) = owns_identity(&repo, &remote)? else {
        return Ok(SshBinding::Unmanaged);
    };
    if !stored_route_matches(&record.routes.bound, &target.path) { return Err(error("remote")); }
    let db = vault.db.as_ref().ok_or(AgentError::Locked)?;
    let owner = vault_route_owner(db.vault_id());
    if record.vault_owner.as_deref().is_some_and(|configured| configured != owner.as_str()) {
        return Err(error("changed"));
    }
    let identity = commit_identity(vault, key_id)?;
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
    lock.set_identity(&owner, &record.workspace, &remote, identity.as_ref(), None)?;
    drop(lock);
    Ok(SshBinding::Pending(PendingSshBinding {
        repo,
        record,
        path: target.path.clone(),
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
        .any(|(route, identity)| *identity == expected && route.path == target.path))
}

pub(crate) fn matching_remote_names(
    workspace: &str,
    endpoint: &str,
    path: &str,
    options: &[String],
) -> Result<Vec<String>> {
    if workspace.is_empty() { return Ok(Vec::new()); }
    let repo = Repository::from_git_dir(workspace.into())?;
    let port = options.windows(2).filter(|pair| pair[0] == "-p").last()
        .and_then(|pair| pair[1].parse().ok());
    let mut names = Vec::new();
    for name in stdout(repo.command().arg("remote").output()?)?.lines() {
        let mut matched = false;
        for push in [false, true] {
            for url in repo.remote_urls(name, push)?.into_iter().flatten() {
                let Some((endpoint_hint, port_hint, remote_path)) = split_transport_remote(&url) else { continue; };
                let route = RemoteRoute {name: String::new(), endpoint: endpoint_hint, port: port_hint, path: remote_path};
                if route.matches(endpoint, port, path) { matched = true; break; }
            }
            if matched { break; }
        }
        if matched { names.push(hex_digest(name.as_bytes())); }
    }
    Ok(names)
}

pub(crate) fn claim_workspaces(workspace: &str) -> Result<Vec<String>> {
    if workspace.is_empty() { return Ok(Vec::new()); }
    let repo = Repository::from_git_dir(workspace.into())?;
    let mut scopes = vec![workspace.to_owned(), repo.binding_workspace.clone()];
    if let Some(record) = managed_identity(&repo.config)?.filter(|record| repo.owns_workspace(record)) {
        scopes.push(record.workspace);
    }
    let common = stdout(repo.command().args(["rev-parse", "--path-format=absolute", "--git-common-dir"]).output()?)?;
    scopes.push(common.trim_end_matches('\n').to_owned());
    scopes.sort();
    scopes.dedup();
    Ok(scopes)
}

pub(crate) struct ConfirmedFallback {
    pub claim_workspaces: Vec<String>,
    pub vault_owner: Option<String>,
    pub binding_scope: String,
    pub binding_path: String,
    pub scopes: Vec<String>,
}

pub(crate) enum ManagedRoute {
    Bound,
    Fallback(ConfirmedFallback),
    Unmanaged,
}

pub(crate) fn check_managed_route(
    workspace: &str,
    target: Option<&GitTarget>,
    endpoint: &str,
    path: &str,
    options: &[String],
    remote_override: bool,
) -> Result<ManagedRoute> {
    if workspace.is_empty() {
        return Ok(ManagedRoute::Unmanaged);
    }
    let repo = Repository::from_git_dir(workspace.into())?;
    let Some(record) = managed_identity(&repo.config)?.filter(|record| repo.owns_workspace(record))
    else {
        return Ok(ManagedRoute::Unmanaged);
    };
    if remote_override { return Err(error("remote")); }
    let identity = target
        .map(GitTarget::identity)
        .transpose()
        .map_err(|_| error("remote"))?;
    if identity.as_deref() == Some(record.remote.as_str()) {
        return if stored_route_matches(&record.routes.bound, path) {
            Ok(ManagedRoute::Bound)
        } else { Err(error("remote")) };
    }

    let port = options
        .windows(2)
        .filter(|pair| pair[0] == "-p")
        .last()
        .and_then(|pair| pair[1].parse().ok());
    let names = matching_remote_names(workspace, endpoint, path, options)?;
    if names.is_empty() || record.routes.conflicts_with(identity.as_deref(), endpoint, port, path, &names) {
        return Err(error("remote"));
    }
    if let Some(config) = &repo.inherited_config {
        if let Some(inherited) = managed_identity(config)? {
            // A worktree binding takes precedence. A shadowed shared route still cannot use system SSH.
            if identity.as_deref() == Some(inherited.remote.as_str())
                || inherited.routes.conflicts_with(identity.as_deref(), endpoint, port, path, &names)
            {
                return Err(error("remote"));
            }
        }
    }
    if let Some(fallback) = record.routes.fallback_routes.iter().find(|fallback| {
        names.contains(&hex_digest(fallback.route.name.as_bytes()))
            && fallback.matches(identity.as_deref(), endpoint, port, path)
    }) {
        let bound_path = &record.routes.bound.first().ok_or_else(|| error("remote"))?.path;
        let mut claim_workspaces = vec![record.workspace.clone()];
        claim_workspaces.extend(record.routes.retired_workspaces.iter().cloned());
        let shared_config = repo.inherited_config.as_deref()
            .or_else(|| repo.shared.then_some(repo.config.as_path()));
        if let Some(common) = shared_config.and_then(Path::parent).and_then(Path::to_str) {
            if common != record.workspace {
                claim_workspaces.push(common.to_owned());
            }
        }
        let scopes = claim_workspaces.iter().map(|workspace| local_scope(workspace, &fallback.identity)).collect();
        return Ok(ManagedRoute::Fallback(ConfirmedFallback {
            claim_workspaces,
            vault_owner: record.vault_owner.clone(),
            binding_scope: local_scope(&record.workspace, &record.remote),
            binding_path: hex_digest(bound_path.as_bytes()),
            scopes,
        }));
    }
    Ok(ManagedRoute::Unmanaged)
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

pub(crate) fn forget_binding(vault: &mut VaultSession, scope: &str) -> Result<Value> {
    if !scope.starts_with("git-ssh:") || scope.len() > 160 {
        return Err(error("failed"));
    }
    let db = vault.db.as_ref().ok_or(AgentError::Locked)?;
    let vault_id = db.vault_id();
    let stored: Option<String> = db
        .conn()
        .query_row(
            "SELECT (SELECT value FROM sync_state WHERE key=?1)",
            [scope],
            |row| row.get(0),
        )
        .map_err(|_| error("failed"))?;
    let Some(stored) = stored else {
        vault.ssh_authorization.clear();
        crate::git_ssh::forget_detached_route(vault_id, scope, None)?;
        return Ok(json!({"forgotten": true}));
    };
    let mut binding: Value = serde_json::from_str(&stored).map_err(|_| error("failed"))?;
    let remote = binding["remote"].as_str().ok_or_else(|| error("failed"))?.to_owned();
    if unattributed_config_retained(scope, &remote, binding["workspace"].as_str())? {
        vault.ssh_authorization.clear();
        crate::git_ssh::forget_trust(vault, scope)?;
        if binding["reselect"] != true {
            binding["reselect"] = json!(true);
            let updated = binding.to_string();
            let db = vault.db.as_ref().ok_or(AgentError::Locked)?;
            let wrote = db.conn().execute(
                "UPDATE sync_state SET value=?1 WHERE key=?2 AND value=?3",
                [updated.as_str(), scope, stored.as_str()],
            ).map_err(|_| error("failed"))?;
            if wrote != 1 { return Err(error("failed")); }
        }
        return Ok(json!({"forgotten": false, "config_retained": true}));
    }
    vault.ssh_authorization.clear();
    crate::git_ssh::update_remembered_routes(vault, || {
        if binding["forget_pending"] != true {
            mark_forget_pending(vault, scope, &remote, binding)?;
        }
        crate::git_ssh::forget_detached_route(vault_id, scope, Some(&remote))?;
        let db = vault.db.as_ref().ok_or(AgentError::Locked)?;
        db.conn().execute("DELETE FROM sync_state WHERE key=?1", [scope])
            .map_err(|_| error("failed"))?;
        Ok(json!({"forgotten": true}))
    })
}

fn unattributed_config_retained(scope: &str, remote: &str, workspace: Option<&str>) -> Result<bool> {
    let Some(workspace) = workspace.filter(|workspace| !workspace.is_empty()) else { return Ok(false); };
    if local_scope(workspace, remote) != scope || !Path::new(workspace).is_dir() {
        return Ok(false);
    }
    let repo = Repository::from_git_dir(workspace.into())?;
    let Some(record) = owns_identity(&repo, remote)? else { return Ok(false); };
    // 没有归属标记时不能删库内记录，否则下次会当成正式绑定再因缺记录被拒绝。
    Ok(record.vault_owner.is_none())
}

fn mark_forget_pending(vault: &VaultSession, scope: &str, remote: &str, mut binding: Value) -> Result<()> {
    if is_legacy_synced_route(&binding) {
        crate::git_ssh::preserve_unowned_route(scope, &binding)?;
    }
    let db = vault.db.as_ref().ok_or(AgentError::Locked)?;
    let cache = trust_path(vault, remote)?;
    let release = match binding["workspace"].as_str() {
        Some(workspace) => stage_release(scope, workspace, remote, &vault_route_owner(db.vault_id()))?,
        None => None,
    };
    let tx = db
        .conn()
        .unchecked_transaction()
        .map_err(|_| error("failed"))?;
    tx.execute(
        "DELETE FROM sync_state WHERE key=?1",
        [format!("git-ssh-trust:{}", hex_digest(remote.as_bytes()))],
    ).map_err(|_| error("failed"))?;
    // 先撤销授权，保留远端和作用域，直到同库切库索引已清理。
    binding["key_id"] = Value::Null;
    binding["retired_binding"] = json!(true);
    binding["forget_pending"] = json!(true);
    let pending = binding.to_string();
    tx.execute("UPDATE sync_state SET value=?1 WHERE key=?2", [pending.as_str(), scope])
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
    Ok(())
}

fn stage_release(
    scope: &str,
    workspace: &str,
    remote: &str,
    vault_owner: &str,
) -> Result<Option<(PathBuf, ConfigLock)>> {
    if local_scope(workspace, remote) != scope || !Path::new(workspace).is_dir() {
        return Ok(None);
    }
    let repo = Repository::from_git_dir(workspace.into())?;
    if !owns_identity(&repo, remote)?.is_some_and(|record| record.vault_owner.as_deref() == Some(vault_owner)) {
        return Ok(None);
    }
    let lock = ConfigLock::acquire(&repo.config, None)?;
    if let Some(record) = lock
        .managed()?
        .filter(|record| record.workspace == workspace && record.remote == remote
            && record.vault_owner.as_deref() == Some(vault_owner))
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
