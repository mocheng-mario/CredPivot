use std::{path::PathBuf, time::{Duration, Instant}};

use credpivot_core::ssh_git::GitTarget;
use serde::Deserialize;
use std::sync::Arc;
use tokio::{io::AsyncWriteExt, net::UnixStream, sync::Mutex};

use crate::{
    error::{AgentError, Result},
    vault_session::VaultSession,
};

pub(crate) const CHECKOUT_PREFIX: &[u8] = b"\x1bcredpivot-git-checkout\0";
pub(crate) const HOOK_CONFIG: &str = "git-commit-identity-hook.config";
pub(crate) const IDENTITY_ACK_TIMEOUT: Duration = Duration::from_secs(30);

#[derive(Debug, Clone, Copy, PartialEq, Eq, Hash)]
pub(crate) struct GitProcessId {
    pid: u32,
    started: (u64, u64),
}

pub(crate) enum GitInvocation {
    Clone {
        process: GitProcessId,
        automatic: bool,
    },
    ExistingRepository { automatic: bool, remote_override: bool },
    ExplicitRepository { git_dir: PathBuf, remote_override: bool, git_read: bool, automatic: bool },
    Other { remote_override: bool },
    UnknownRepository,
    OverriddenCommonDirectory,
}

impl GitInvocation {
    pub(crate) fn has_remote_override(&self) -> bool {
        match self {
            Self::ExistingRepository { remote_override, .. }
            | Self::ExplicitRepository { remote_override, .. }
            | Self::Other { remote_override } => *remote_override,
            Self::Clone { .. } | Self::UnknownRepository | Self::OverriddenCommonDirectory => false,
        }
    }
}

#[derive(Debug)]
pub(crate) struct CloneReceipt {
    process: GitProcessId,
    pub(crate) target: GitTarget,
    pub(crate) key_id: String,
    pub(crate) fingerprint: String,
    pub(crate) generation: u64,
    at: Instant,
}

impl CloneReceipt {
    pub(crate) fn publish(
        process: GitProcessId,
        target: GitTarget,
        key_id: String,
        fingerprint: String,
        generation: u64,
    ) -> Result<Self> {
        std::fs::create_dir_all(clone_marker_dir())?;
        // 仅标记已通过 CredPivot 验证的 Git 进程，具体授权仍保存在 Agent 内存中。
        std::fs::OpenOptions::new()
            .write(true)
            .create_new(true)
            .open(clone_marker_path(process))?;
        Ok(Self { process, target, key_id, fingerprint, generation, at: Instant::now() })
    }

    pub(crate) fn live(&self) -> bool {
        self.at.elapsed() < Duration::from_secs(30 * 60)
    }
}

impl Drop for CloneReceipt {
    fn drop(&mut self) {
        let _ = std::fs::remove_file(clone_marker_path(self.process));
    }
}

fn clone_marker_dir() -> PathBuf {
    crate::paths::runtime_dir().join("git-clones")
}

fn clone_marker_path(process: GitProcessId) -> PathBuf {
    clone_marker_dir().join(clone_marker_name(process))
}

fn clone_marker_name(process: GitProcessId) -> String {
    let (seconds, micros) = process.started;
    format!("{}-{seconds}-{micros}.ready", process.pid)
}

pub(crate) fn clear_clone_markers() {
    let Ok(entries) = std::fs::read_dir(clone_marker_dir()) else {
        return;
    };
    for entry in entries.flatten() {
        let name = entry.file_name();
        let is_marker = name.to_str().and_then(|name| name.strip_suffix(".ready"))
            .is_some_and(|name| {
                name.split('-').count() == 3
                    && name.split('-').all(|part| {
                        !part.is_empty() && part.bytes().all(|byte| byte.is_ascii_digit())
                    })
            });
        if is_marker && entry.file_type().is_ok_and(|kind| kind.is_file()) {
            let _ = std::fs::remove_file(entry.path());
        }
    }
}

pub(crate) fn enabled() -> bool {
    let path = crate::paths::runtime_dir().join(HOOK_CONFIG);
    path.is_file()
        && std::process::Command::new("/usr/bin/git")
            .args([
                "config",
                "--global",
                "--fixed-value",
                "--get-all",
                "include.path",
            ])
            .arg(path)
            .output()
            .is_ok_and(|result| result.status.success())
}

pub(crate) fn can_use_automatic_identity() -> bool {
    ["GIT_AUTHOR_NAME", "GIT_AUTHOR_EMAIL", "GIT_COMMITTER_NAME", "GIT_COMMITTER_EMAIL", "EMAIL"]
        .iter()
        .all(|name| std::env::var_os(*name).is_none())
        && [
            "GIT_CONFIG",
            "GIT_CONFIG_GLOBAL",
            "GIT_CONFIG_SYSTEM",
            "GIT_CONFIG_NOSYSTEM",
            "GIT_CONFIG_PARAMETERS",
            "GIT_SSH_COMMAND",
        ]
        .iter()
        .all(|name| std::env::var_os(*name).is_none_or(|value| value.is_empty()))
        && std::env::var_os("GIT_CONFIG_COUNT").is_none_or(|count| count.is_empty() || count == "0")
}

pub(crate) async fn serve(
    stream: &mut UnixStream,
    vault: Arc<Mutex<VaultSession>>,
    peer: crate::peer_auth::AuthenticatedGitHelper,
    body: &[u8],
) -> Result<()> {
    let pid = peer.pid();
    if body.len() > 16384 || !enabled() {
        return Ok(());
    }
    let Some(GitInvocation::Clone {
        process,
        automatic: true,
    }) = git_invocation(pid)
    else {
        return Ok(());
    };
    #[derive(Deserialize)]
    struct CheckoutRequest {
        workspace: String,
    }
    let request: CheckoutRequest = serde_json::from_slice(body)
        .map_err(|_| AgentError::Protocol("invalid Git checkout request".into()))?;
    // 上报目录必须就是 hook 进程当前仓库，避免请求体指向另一个仓库。
    if !peer_workspace_matches(pid, &request.workspace) {
        return Ok(());
    }
    let receipt = {
        let mut v = vault.lock().await;
        if !v.unlocked {
            return Ok(());
        }
        let Some(receipt) = v
            .ssh_authorization
            .clone_receipts
            .remove(&process)
            .filter(CloneReceipt::live)
        else {
            return Ok(());
        };
        receipt
    };
    let result = crate::git_identity::bind_automatically(
        &vault,
        &request.workspace,
        &receipt.target,
        &receipt.key_id,
        &receipt.fingerprint,
        receipt.generation,
    )
    .await;
    let status = match &result {
        Ok(applied) => u8::from(*applied),
        Err(_) => 2,
    };
    match tokio::time::timeout(Duration::from_secs(10), stream.write_all(&[status])).await {
        Ok(Ok(())) => {}
        Ok(Err(error)) => return Err(error.into()),
        Err(_) => return Err(AgentError::Protocol("SSH response write timed out".into())),
    }
    if let Err(error) = result {
        return Err(error);
    }
    Ok(())
}

pub(crate) fn run_checkout_hook() {
    use std::{
        io::{Read, Write},
        process::{Command, Stdio},
    };

    let args: Vec<String> = std::env::args().skip(2).collect();
    if args.len() != 3
        || args[0].is_empty()
        || !args[0].bytes().all(|byte| byte == b'0')
        || args[2] != "1"
        || !can_use_automatic_identity()
    {
        return;
    }
    let Some(GitInvocation::Clone { process, automatic: true }) = git_invocation(std::process::id())
    else {
        return;
    };
    let Ok(runtime) = crate::paths::git_helper_runtime_dir() else { return; };
    if !runtime.join("git-clones").join(clone_marker_name(process)).is_file() {
        return;
    }
    let Ok(output) = Command::new("/usr/bin/git")
        .args(["rev-parse", "--absolute-git-dir"])
        .stderr(Stdio::null())
        .output()
    else {
        return;
    };
    if !output.status.success() {
        return;
    }
    let Ok(workspace) = String::from_utf8(output.stdout) else {
        return;
    };
    #[cfg(target_os = "macos")]
    let connection = crate::trusted_ipc::connect();
    #[cfg(not(target_os = "macos"))]
    let connection = std::os::unix::net::UnixStream::connect(runtime.join("ssh.sock"));
    let Ok(mut control) = connection else {
        return;
    };
    let timeout = Some(IDENTITY_ACK_TIMEOUT);
    if control.set_read_timeout(timeout).is_err() || control.set_write_timeout(timeout).is_err() {
        return;
    }
    let request = serde_json::json!({ "workspace": workspace.trim_end_matches('\n') }).to_string();
    let mut message = CHECKOUT_PREFIX.to_vec();
    message.extend_from_slice(request.as_bytes());
    if control
        .write_all(&(message.len() as u32).to_be_bytes())
        .is_err()
        || control.write_all(&message).is_err()
    {
        return;
    }
    let mut ack = [0];
    if control.read_exact(&mut ack).is_ok() && ack == [2] {
        eprintln!("CredPivot: 未能按规则应用 Git 提交身份，请检查仓库绑定。");
    }
}

fn peer_workspace_matches(pid: u32, workspace: &str) -> bool {
    #[cfg(target_os = "macos")]
    {
        let Some(cwd) = peer_cwd(pid) else {
            return false;
        };
        let Ok(output) = std::process::Command::new("/usr/bin/git")
            .arg("-C")
            .arg(&cwd)
            .args(["rev-parse", "--absolute-git-dir"])
            .env_remove("GIT_DIR")
            .env_remove("GIT_WORK_TREE")
            .env_remove("GIT_COMMON_DIR")
            .stderr(std::process::Stdio::null())
            .output()
        else {
            return false;
        };
        if !output.status.success() {
            return false;
        }
        let Ok(found) = String::from_utf8(output.stdout) else {
            return false;
        };
        return same_path(found.trim_end_matches(['\r', '\n']), workspace.trim_end_matches(['\r', '\n']));
    }
    #[cfg(not(target_os = "macos"))]
    {
        let _ = (pid, workspace);
        false
    }
}

#[cfg(target_os = "macos")]
fn same_path(left: &str, right: &str) -> bool {
    match (std::fs::canonicalize(left), std::fs::canonicalize(right)) {
        (Ok(left), Ok(right)) => left == right,
        _ => left == right,
    }
}

#[cfg(target_os = "macos")]
fn pull_worktree_matches(parent: u32, git_dir: &std::path::Path) -> bool {
    if !git_dir.join("commondir").is_file()
        || !crate::peer_auth::peer_executable_path(parent)
            .is_ok_and(|path| path.file_name().is_some_and(|name| name == "git"))
    {
        return false;
    }
    let Some((command, true, None, false, false)) = git_subcommand(parent) else {
        return false;
    };
    command == b"pull" && git_dir.to_str().is_some_and(|path| peer_workspace_matches(parent, path))
}

#[cfg(target_os = "macos")]
fn peer_cwd(pid: u32) -> Option<std::path::PathBuf> {
    use std::mem::{size_of, MaybeUninit};

    let mut info = MaybeUninit::<libc::proc_vnodepathinfo>::uninit();
    let size = size_of::<libc::proc_vnodepathinfo>() as libc::c_int;
    let read = unsafe {
        libc::proc_pidinfo(
            pid as libc::c_int,
            libc::PROC_PIDVNODEPATHINFO,
            0,
            info.as_mut_ptr().cast(),
            size,
        )
    };
    if read != size {
        return None;
    }
    let info = unsafe { info.assume_init() };
    let path = c_path(&info.pvi_cdir.vip_path)?;
    let path = std::path::PathBuf::from(path);
    path.is_absolute().then_some(path)
}

#[cfg(target_os = "macos")]
fn c_path(chunks: &[[libc::c_char; 32]; 32]) -> Option<String> {
    let mut bytes = Vec::new();
    for chunk in chunks {
        for &ch in chunk {
            if ch == 0 {
                return String::from_utf8(bytes).ok().filter(|value| !value.is_empty());
            }
            bytes.push(ch as u8);
        }
    }
    None
}

#[cfg(target_os = "macos")]
pub(crate) fn git_invocation(pid: u32) -> Option<GitInvocation> {
    use std::mem::{size_of, MaybeUninit};

    let mut current = pid;
    for _ in 0..8 {
        let mut info = MaybeUninit::<libc::proc_bsdinfo>::uninit();
        let size = size_of::<libc::proc_bsdinfo>() as libc::c_int;
        // libproc reports how many bytes it initialized in the caller-provided buffer.
        let read = unsafe {
            libc::proc_pidinfo(
                current as libc::c_int,
                libc::PROC_PIDTBSDINFO,
                0,
                info.as_mut_ptr().cast(),
                size,
            )
        };
        if read != size {
            return None;
        }
        let info = unsafe { info.assume_init() };
        if current != pid
            && crate::peer_auth::peer_executable_path(current)
                .is_ok_and(|path| path.file_name().is_some_and(|name| name == "git"))
        {
            let Some((command, automatic, git_dir, remote_override, common_override)) = git_subcommand(current) else {
                return Some(GitInvocation::UnknownRepository);
            };
            return match command.as_slice() {
                b"clone" => Some(GitInvocation::Clone {
                    process: GitProcessId {
                        pid: current,
                        started: (info.pbi_start_tvsec, info.pbi_start_tvusec),
                    },
                    automatic,
                }),
                _ if common_override => Some(GitInvocation::OverriddenCommonDirectory),
                _ if git_dir.is_some() => {
                    let git_dir = git_dir?;
                    // linked worktree 的 pull 会把发现的 GIT_DIR 传给 fetch。
                    let automatic = automatic && command == b"fetch" && pull_worktree_matches(info.pbi_ppid, &git_dir);
                    Some(GitInvocation::ExplicitRepository {
                        git_dir,
                        remote_override,
                        git_read: matches!(command.as_slice(), b"fetch" | b"pull"),
                        automatic,
                    })
                }
                b"fetch" | b"pull" | b"push" => Some(GitInvocation::ExistingRepository { automatic, remote_override }),
                _ => Some(GitInvocation::Other { remote_override }),
            };
        }
        current = info.pbi_ppid;
        if current <= 1 {
            return None;
        }
    }
    None
}

#[cfg(target_os = "macos")]
fn git_subcommand(pid: u32) -> Option<(Vec<u8>, bool, Option<PathBuf>, bool, bool)> {
    use std::os::unix::ffi::OsStrExt;

    let mut name = [libc::CTL_KERN, libc::KERN_PROCARGS2, pid as libc::c_int];
    let mut size = 0usize;
    if unsafe {
        libc::sysctl(
            name.as_mut_ptr(),
            3,
            std::ptr::null_mut(),
            &mut size,
            std::ptr::null_mut(),
            0,
        )
    } != 0
        || !(4..=1024 * 1024).contains(&size)
    {
        return None;
    }
    let mut data = vec![0u8; size];
    if unsafe {
        libc::sysctl(
            name.as_mut_ptr(),
            3,
            data.as_mut_ptr().cast(),
            &mut size,
            std::ptr::null_mut(),
            0,
        )
    } != 0
    {
        return None;
    }
    let data = data.get(..size)?;
    let argc = i32::from_ne_bytes(data.get(..4)?.try_into().ok()?);
    if argc < 2 {
        return None;
    }
    let body = data.get(4..)?;
    let exec_end = body.iter().position(|byte| *byte == 0)?;
    let argv_start = body.get(exec_end..)?.iter().position(|byte| *byte != 0)? + exec_end;
    let mut fields = body[argv_start..].split(|byte| *byte == 0);
    let mut args = fields.by_ref().take(argc as usize);
    args.next()?;
    let mut command = None;
    let mut automatic = true;
    let mut remote_override = false;
    let mut git_dir = None;
    let mut absolute_cwd = None::<PathBuf>;
    while let Some(argument) = args.next() {
        match argument {
            b"-C" if command.is_none() => {
                let path = std::path::Path::new(std::ffi::OsStr::from_bytes(args.next()?));
                if path.is_absolute() {
                    absolute_cwd = Some(path.to_owned());
                } else if !path.as_os_str().is_empty() {
                    if let Some(cwd) = &mut absolute_cwd {
                        *cwd = cwd.canonicalize().ok()?.join(path);
                    }
                }
            }
            b"--git-dir" if command.is_none() => {
                automatic = false;
                git_dir = Some(args.next()?);
            }
            value if command.is_none() && value.starts_with(b"--git-dir=") => {
                automatic = false;
                git_dir = value.strip_prefix(b"--git-dir=");
            }
            b"--work-tree" if command.is_none() => {
                automatic = false;
                args.next()?;
            }
            value if command.is_none() && value.starts_with(b"--work-tree=") => {
                automatic = false;
            }
            b"-c" | b"--config" | b"--config-env" if command.is_none() => {
                automatic = false;
                remote_override |= affects_remote(args.next()?);
            }
            value if command.is_none() && (value.starts_with(b"--config-env=") || value.starts_with(b"--config=")) => {
                automatic = false;
                let prefix_end = value.iter().position(|byte| *byte == b'=')?;
                remote_override |= affects_remote(&value[prefix_end + 1..]);
            }
            b"--namespace" if command.is_none() => {
                automatic = false;
                args.next()?;
            }
            value if command.is_none() && value.starts_with(b"-c") => {
                automatic = false;
                remote_override |= affects_remote(&value[2..]);
            }
            value if value.starts_with(b"--namespace=") || value == b"--bare" => {
                automatic = false;
            }
            value if value.starts_with(b"-") => continue,
            value => {
                if command.is_none() {
                    command = Some(value.to_vec());
                }
            }
        }
    }
    let mut env_git_dir = None;
    let mut common_override = false;
    for entry in fields.take_while(|entry| !entry.is_empty()) {
        if let Some(value) = entry.strip_prefix(b"GIT_DIR=") { env_git_dir = Some(value); }
        automatic &= !entry.starts_with(b"GIT_WORK_TREE=");
        // Git omits GIT_COMMON_DIR from the SSH environment. Re-reading would use another config.
        common_override |= entry.starts_with(b"GIT_COMMON_DIR=");
        // Git 移除这些变量后才启动 SSH，Helper 重读配置时看不到父进程的覆盖。
        if let Some(value) = entry.strip_prefix(b"GIT_CONFIG_PARAMETERS=") {
            remote_override |= !value.is_empty();
        }
        if let Some(value) = entry.strip_prefix(b"GIT_CONFIG_COUNT=") {
            remote_override |= !value.is_empty() && value != b"0";
        }
    }
    let command = command?;
    let git_dir = git_dir.or(env_git_dir);
    automatic &= !remote_override && !common_override;
    if command == b"clone" {
        return Some((command, automatic && git_dir.is_none(), None, remote_override, common_override));
    }
    let git_dir = match git_dir {
        Some(value) => {
            let dir = PathBuf::from(std::ffi::OsStr::from_bytes(value));
            let dir = if dir.is_absolute() {
                dir
            } else if let Some(cwd) = absolute_cwd {
                cwd.join(dir)
            } else {
                // 普通相对路径按 Git 进程当前目录解析，目录有效后才用于绑定判断。
                // core.worktree 已改变目录而原路径失效时，继续拒绝推测仓库。
                let cwd = peer_cwd(pid)?;
                let candidate = cwd.join(dir).canonicalize().ok()?;
                let output = std::process::Command::new("/usr/bin/git")
                    .arg("-C").arg(&cwd)
                    .args(["rev-parse", "--absolute-git-dir"])
                    .env_remove("GIT_DIR").env_remove("GIT_WORK_TREE").env_remove("GIT_COMMON_DIR")
                    .stderr(std::process::Stdio::null()).output().ok()?;
                if !output.status.success() { return None; }
                let found = String::from_utf8(output.stdout).ok()?;
                let found = PathBuf::from(found.trim_end_matches(['\r', '\n'])).canonicalize().ok()?;
                if candidate != found { return None; }
                found
            };
            Some(dir)
        }
        None => None,
    };
    Some((command, automatic, git_dir, remote_override, common_override))
}

#[cfg(target_os = "macos")]
fn affects_remote(argument: &[u8]) -> bool {
    let key = argument.split(|byte| *byte == b'=').next().unwrap_or_default().to_ascii_lowercase();
    matches!(key.as_slice(), b"extensions.worktreeconfig" | b"core.worktree" | b"core.bare")
        || [b"url.".as_slice(), b"remote.", b"include.", b"includeif.", b"branch."]
        .iter().any(|prefix| key.starts_with(prefix))
}

#[cfg(not(target_os = "macos"))]
pub(crate) fn git_invocation(_pid: u32) -> Option<GitInvocation> {
    None
}
