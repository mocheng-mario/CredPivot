#[cfg(not(target_os = "android"))]
use crate::error::{AgentError, Result};
#[cfg(target_os = "macos")]
use crate::paths::{
    materialized_askpass_path, materialized_native_host_path,
};
#[cfg(target_os = "macos")]
use sha2::{Digest, Sha256};
#[cfg(target_os = "macos")]
use std::fs;
#[cfg(target_os = "macos")]
use std::io::Read;
#[cfg(not(target_os = "android"))]
use std::path::Path;
#[cfg(target_os = "macos")]
use std::path::PathBuf;

/// M0 peer checks for Unix socket clients.
#[derive(Debug, Clone)]
pub struct PeerAuthConfig {
    /// Expected basename of native-host binary inside the app bundle.
    pub expected_host_binary_name: String,
    /// When set (dev only), skip signature/path checks.
    pub dev_skip_peer_check: bool,
}

impl Default for PeerAuthConfig {
    fn default() -> Self {
        Self {
            expected_host_binary_name: "credpivot-native-host".into(),
            dev_skip_peer_check: cfg!(debug_assertions) && std::env::var("CREDPIVOT_DEV_SKIP_PEER_CHECK")
                .map(|v| v == "1")
                .unwrap_or(false),
        }
    }
}

#[cfg(not(target_os = "android"))]
pub fn peer_is_askpass_executable(path: &Path) -> bool {
    path.file_name()
        .and_then(|n| n.to_str())
        == Some("credpivot-askpass")
}

/// 套接字对端的一种已确认身份。App 只来自进程内 FFI，不会从套接字认证得到。
#[derive(Debug, Clone, Copy, PartialEq, Eq)]
pub enum PeerKind {
    App,
    NativeHost,
    Askpass,
    GitSsh,
    TerminalConnect,
}

/// 连接开始时固定下来的对端。audit token 用于代码身份，PID 只用于读取可执行路径。
#[cfg(not(target_os = "android"))]
#[derive(Clone, Copy)]
pub(crate) struct ConnectedPeer {
    pub pid: u32,
    pub audit_token: [u8; 32],
}

/// 一次完成路径、摘要和运行中签名校验，并直接返回身份。
/// `audit_token` 必须是接受连接时读到的那一份。运行中代码校验不再按 PID 重新查找进程。
#[cfg(not(target_os = "android"))]
pub(crate) fn authenticate_peer_token(
    pid: u32,
    audit_token: Option<&[u8; 32]>,
    cfg: &PeerAuthConfig,
) -> Result<PeerKind> {
    #[cfg(target_os = "macos")]
    {
        let path = peer_executable_path(pid)?;
        let kind = classify_peer(&path, cfg).ok_or_else(|| {
            AgentError::PeerDenied(format!("peer executable not trusted: {}", path.display()))
        })?;
        // Debug 绕过只保留 Native Host 和 askpass。Git SSH 与终端连接仍走路径、摘要和签名。
        if debug_signature_exempt(kind, cfg) {
            return Ok(kind);
        }
        let audit_token = audit_token.ok_or_else(|| {
            AgentError::PeerDenied("peer audit token unavailable".into())
        })?;
        match kind {
            PeerKind::Askpass => {
                if !path_is_trusted_askpass(&path)? {
                    return Err(AgentError::PeerDenied(format!(
                        "peer executable not trusted: {}",
                        path.display()
                    )));
                }
                verify_peer_codesign_matches_self(&path, audit_token)?;
            }
            PeerKind::NativeHost => {
                if !path_is_trusted_native_host(&path, cfg)? {
                    return Err(AgentError::PeerDenied(format!(
                        "peer executable not trusted: {}",
                        path.display()
                    )));
                }
                verify_peer_codesign_matches_self(&path, audit_token)?;
            }
            PeerKind::GitSsh => {
                if !current_git_ssh_helper(&path)? {
                    return Err(AgentError::PeerDenied(
                        "Git SSH helper is outdated or untrusted".into(),
                    ));
                }
                verify_running_distribution(
                    audit_token,
                    &bundled_resource("credpivot-git-ssh")?,
                    "git-ssh",
                    git_ssh_identities(),
                )
                .map_err(|_| {
                    AgentError::PeerDenied("Git SSH helper is outdated or untrusted".into())
                })?;
            }
            PeerKind::TerminalConnect => verify_terminal_connect(&path, audit_token)?,
            PeerKind::App => {
                return Err(AgentError::PeerDenied(
                    "app identity is not accepted on a socket".into(),
                ));
            }
        }
        Ok(kind)
    }
    #[cfg(not(target_os = "macos"))]
    {
        let _ = (pid, audit_token, cfg);
        Err(AgentError::PeerDenied(
            "peer identity cannot be confirmed on this platform".into(),
        ))
    }
}

/// The broker client validates the App that actually sent this Mach reply.
#[cfg(target_os = "macos")]
pub(crate) fn verify_ssh_broker_app(audit: &[u8;32]) -> Result<()> {
    let team=macos_signed_process::own_team_identifier()
        .ok_or_else(||AgentError::PeerDenied("SSH connection helper requires the App signing identity".into()))?;
    let id=if crate::MACOS_DEBUG_BUILD {"com.credpivot.macos.debug"} else {"com.credpivot.macos"};
    let requirement=format!("anchor apple generic and identifier \"{id}\" and certificate leaf[subject.OU] = \"{team}\"");
    if u32::from_ne_bytes(audit[4..8].try_into().unwrap())!=unsafe {libc::geteuid()}
        || !macos_signed_process::matches_audit(audit,&requirement) {
        return Err(AgentError::PeerDenied("SSH broker App identity mismatch".into()));
    }
    Ok(())
}

#[cfg(target_os = "macos")]
fn signature_checks_skipped(cfg: &PeerAuthConfig) -> bool {
    cfg!(debug_assertions) && cfg.dev_skip_peer_check
}

/// 只有本机调试里的 Native Host 和 askpass 可以跳过签名。Git SSH 与终端连接不在此列。
#[cfg(target_os = "macos")]
fn debug_signature_exempt(kind: PeerKind, cfg: &PeerAuthConfig) -> bool {
    signature_checks_skipped(cfg) && matches!(kind, PeerKind::NativeHost | PeerKind::Askpass)
}

#[cfg(target_os = "macos")]
fn classify_peer(path: &Path, cfg: &PeerAuthConfig) -> Option<PeerKind> {
    let name = path.file_name().and_then(|name| name.to_str())?;
    if name == "credpivot-askpass" {
        Some(PeerKind::Askpass)
    } else if name == cfg.expected_host_binary_name {
        Some(PeerKind::NativeHost)
    } else if name == "credpivot-git-ssh" {
        Some(PeerKind::GitSsh)
    } else if name == "credpivot-connect" {
        Some(PeerKind::TerminalConnect)
    } else {
        None
    }
}

/// 接受连接后立刻确认同一用户，并读取 audit token。
///
/// XNU 的 `LOCAL_PEERTOKEN` 仍会按套接字上的 `last_pid` 查找当前进程，
/// 因此这次读取不能证明内核里的进程复用窗口已经消失。返回的 token 固定的是
/// 这一次查询看到的进程世代；后面的耗时校验必须继续使用它，不能再按 PID 查找。
#[cfg(target_os = "macos")]
pub(crate) fn connected_peer(fd: std::os::unix::io::RawFd) -> Result<ConnectedPeer> {
    let mut uid = 0u32;
    let mut gid = 0u32;
    let rc = unsafe { libc::getpeereid(fd, &mut uid, &mut gid) };
    if rc != 0 {
        return Err(AgentError::PeerDenied("getpeereid failed".into()));
    }
    if uid != unsafe { libc::getuid() } {
        return Err(AgentError::PeerDenied("peer user does not match the agent".into()));
    }
    // audit_token_t 是 8 个 uint32。先取 token，再取只用于路径策略的 PID。
    let mut audit_token = [0u8; 32];
    let mut token_len = audit_token.len() as u32;
    const LOCAL_PEERTOKEN: i32 = 0x006;
    let token_rc = unsafe {
        libc::getsockopt(
            fd,
            libc::SOL_LOCAL,
            LOCAL_PEERTOKEN,
            audit_token.as_mut_ptr().cast(),
            &mut token_len,
        )
    };
    if token_rc != 0 || token_len != audit_token.len() as u32 {
        return Err(AgentError::PeerDenied("could not read peer audit token".into()));
    }
    let mut pid = 0i32;
    let mut len = std::mem::size_of::<i32>() as u32;
    const LOCAL_PEERPID: i32 = 0x002;
    let rc = unsafe {
        libc::getsockopt(
            fd,
            libc::SOL_LOCAL,
            LOCAL_PEERPID,
            &mut pid as *mut _ as *mut _,
            &mut len,
        )
    };
    if rc != 0 || pid <= 0 {
        return Err(AgentError::PeerDenied("could not read peer pid".into()));
    }
    Ok(ConnectedPeer { pid: pid as u32, audit_token })
}

/// 只能由本模块完成认证后构造。Git 控制处理器接收此凭据，不再重复验签。
#[cfg(not(target_os = "android"))]
pub(crate) struct AuthenticatedGitHelper {
    pid: u32,
}

#[cfg(not(target_os = "android"))]
impl AuthenticatedGitHelper {
    pub(crate) fn pid(&self) -> u32 {
        self.pid
    }
}

/// 文件名是 Git 适配程序时，在读取业务消息前完成完整认证。其他进程返回 None。
#[cfg(not(target_os = "android"))]
pub(crate) fn authenticated_git_helper(peer: &ConnectedPeer) -> Result<Option<AuthenticatedGitHelper>> {
    #[cfg(target_os = "macos")]
    {
        let path = match peer_executable_path(peer.pid) {
            Ok(path) => path,
            Err(_) => return Ok(None),
        };
        let cfg = PeerAuthConfig::default();
        if classify_peer(&path, &cfg) != Some(PeerKind::GitSsh) {
            return Ok(None);
        }
        match authenticate_peer_token(peer.pid, Some(&peer.audit_token), &cfg)? {
            PeerKind::GitSsh => Ok(Some(AuthenticatedGitHelper { pid: peer.pid })),
            _ => Err(AgentError::PeerDenied("Git SSH helper is outdated or untrusted".into())),
        }
    }
    #[cfg(not(target_os = "macos"))]
    {
        let _ = peer;
        Ok(None)
    }
}

#[cfg(not(target_os = "android"))]
pub(crate) fn current_git_ssh_helper(path: &Path) -> Result<bool> {
    #[cfg(target_os = "macos")]
    {
        let bundled = bundled_resource("credpivot-git-ssh")?;
        let installed = crate::paths::runtime_dir().join("git-ssh");
        let canonical = fs::canonicalize(path)?;
        let own = canonical.parent().and_then(Path::parent).is_some_and(|p| p == installed.as_path());
        Ok((own || paths_same_file(path, &bundled)?) && sha256_file(path)? == sha256_file(&bundled)?)
    }
    #[cfg(not(target_os = "macos"))]
    { let _ = path; Ok(false) }
}

#[cfg(target_os = "macos")]
fn verify_terminal_connect(path: &Path, audit_token: &[u8; 32]) -> Result<()> {
    let peer = fs::canonicalize(path).map_err(|e| AgentError::PeerDenied(e.to_string()))?;
    let bundled = bundled_resource("credpivot-connect")?;
    let directory = crate::paths::runtime_dir().join("connect");
    let installed = peer.parent().and_then(Path::parent)
        .is_some_and(|parent| fs::canonicalize(&directory).ok().as_deref() == Some(parent));
    let trusted = peer.file_name().and_then(|name| name.to_str()) == Some("credpivot-connect")
        && (installed || paths_same_file(&peer, &bundled)?)
        && sha256_file(&peer)? == sha256_file(&bundled)?;
    if !trusted {
        return Err(terminal_connect_denied());
    }
    verify_running_distribution(audit_token, &bundled, "terminal-connect", terminal_connect_identities())
        .map_err(|_| terminal_connect_denied())
}

#[cfg(target_os = "macos")]
fn terminal_connect_denied() -> AgentError {
    AgentError::PeerDenied("终端连接组件已更新或不受信任，请重新打开 App 后执行命令".into())
}

#[cfg(target_os = "macos")]
fn bundled_resource(name: &str) -> Result<PathBuf> {
    let executable = std::env::current_exe().map_err(|e| AgentError::PeerDenied(e.to_string()))?;
    Ok(executable
        .parent()
        .and_then(Path::parent)
        .ok_or_else(|| AgentError::PeerDenied("App path unavailable".into()))?
        .join("Resources")
        .join(name))
}

#[cfg(all(test, target_os = "macos"))]
mod tests {
    use super::*;

    #[test]
    fn askpass_distribution_copy_matches_current_bundle() {
        let dir = tempfile::tempdir().unwrap();
        let installed = dir.path().join("installed");
        let bundled = dir.path().join("bundled");
        fs::write(&bundled, b"new release").unwrap();
        fs::copy(&bundled, &installed).unwrap();
        assert!(verify_askpass_copy(&installed, &bundled).is_ok());
        fs::write(&bundled, b"next release").unwrap();
        assert!(verify_askpass_copy(&installed, &bundled).is_err());
        fs::remove_file(&bundled).unwrap();
        assert!(verify_askpass_copy(&installed, &bundled).is_err());
    }

    #[test]
    fn current_test_process_matches_its_signed_code_identity() {
        let hashes = signed_cdhashes(&std::env::current_exe().unwrap(), "test").unwrap();
        process_matches_signed_identity(std::process::id(), &hashes, "test").unwrap();
    }

    #[test]
    fn dev_skip_does_not_invent_an_identity() {
        let mut config = PeerAuthConfig::default();
        config.dev_skip_peer_check = true;
        // 跳过签名也不能把不存在或无法归类的进程认成受信辅助程序。
        assert!(authenticate_peer_token(u32::MAX, None, &config).is_err());
        assert!(authenticate_peer_token(std::process::id(), None, &config).is_err());
        config.dev_skip_peer_check = false;
        assert!(authenticate_peer_token(u32::MAX, None, &config).is_err());
    }

    #[test]
    fn signature_skip_is_debug_only() {
        let mut config = PeerAuthConfig::default();
        config.dev_skip_peer_check = true;
        assert_eq!(signature_checks_skipped(&config), cfg!(debug_assertions));
    }

    #[test]
    fn dev_skip_stays_on_native_host_and_askpass() {
        let mut config = PeerAuthConfig::default();
        config.dev_skip_peer_check = true;
        let skipped = cfg!(debug_assertions);
        assert_eq!(debug_signature_exempt(PeerKind::NativeHost, &config), skipped);
        assert_eq!(debug_signature_exempt(PeerKind::Askpass, &config), skipped);
        assert!(!debug_signature_exempt(PeerKind::GitSsh, &config));
        assert!(!debug_signature_exempt(PeerKind::TerminalConnect, &config));
        assert!(!debug_signature_exempt(PeerKind::App, &config));
    }
}

#[cfg(target_os = "macos")]
fn path_is_trusted_native_host(path: &Path, cfg: &PeerAuthConfig) -> Result<bool> {
    let file_name = path
        .file_name()
        .and_then(|n| n.to_str())
        .unwrap_or("");
    if file_name == "credpivot-askpass" {
        return path_is_trusted_askpass(path);
    }
    if file_name != cfg.expected_host_binary_name {
        return Ok(false);
    }
    if installed_native_host(path)? {
        return Ok(true);
    }
    if let Ok(trusted) = std::env::var("CREDPIVOT_TRUSTED_NATIVE_HOST") {
        let peer = fs::canonicalize(path).map_err(|e| AgentError::PeerDenied(e.to_string()))?;
        let expect = fs::canonicalize(&trusted).map_err(|e| AgentError::PeerDenied(e.to_string()))?;
        if peer == expect {
            return Ok(true);
        }
    }
    let s = path.to_string_lossy();
    Ok(s.contains(".app/Contents/MacOS/") || s.contains("CredPivot.app"))
}

#[cfg(target_os = "macos")]
fn paths_same_file(a: &Path, b: &Path) -> Result<bool> {
    if !a.exists() || !b.exists() {
        return Ok(false);
    }
    let a = fs::canonicalize(a).map_err(|e| AgentError::PeerDenied(e.to_string()))?;
    let b = fs::canonicalize(b).map_err(|e| AgentError::PeerDenied(e.to_string()))?;
    Ok(a == b)
}

#[cfg(target_os = "macos")]
fn sha256_file(path: &Path) -> Result<String> {
    let mut f = fs::File::open(path).map_err(|e| AgentError::PeerDenied(e.to_string()))?;
    let mut hasher = Sha256::new();
    let mut buf = [0u8; 8192];
    loop {
        let n = f.read(&mut buf).map_err(|e| AgentError::PeerDenied(e.to_string()))?;
        if n == 0 {
            break;
        }
        hasher.update(&buf[..n]);
    }
    Ok(hex::encode(hasher.finalize()))
}

#[cfg(target_os = "macos")]
fn path_is_trusted_askpass(path: &Path) -> Result<bool> {
    Ok(paths_same_file(path, &materialized_askpass_path())?
        || paths_same_file(path, &bundled_askpass_path()?)?)
}

/// The running App's Resources directory, not a writable installation record, is the trust anchor.
#[cfg(target_os = "macos")]
fn bundled_askpass_path() -> Result<PathBuf> {
    let root = macos_app_bundle_root(&std::env::current_exe()?)
        .filter(|path| path.extension().is_some_and(|ext| ext == "app"))
        .ok_or_else(|| AgentError::PeerDenied("cannot locate the running App bundle".into()))?;
    let resources = root.join("Contents/Resources");
    let bundled = resources.join("credpivot-askpass");
    if !fs::symlink_metadata(&bundled)?.is_file() || !fs::canonicalize(&bundled)?.starts_with(&resources) {
        return Err(AgentError::PeerDenied("invalid bundled askpass reference".into()));
    }
    Ok(bundled)
}

#[cfg(target_os = "macos")]
fn signed_cdhashes(binary: &Path, label: &str) -> Result<Vec<String>> {
    use std::process::Command;
    let mut hashes = Vec::new();
    for arch in ["arm64", "x86_64"] {
        let output = Command::new("/usr/bin/codesign")
            .args(["--display", "--verbose=4", "--architecture", arch])
            .arg(binary).output()?;
        if !output.status.success() { continue; } // A thin helper only has one slice.
        let details = String::from_utf8_lossy(&output.stderr);
        if let Some(hash) = details.lines().find_map(|l| l.strip_prefix("CDHash="))
            .filter(|h| h.len() == 40 && h.bytes().all(|b| b.is_ascii_hexdigit()))
        {
            hashes.push(hash.to_owned());
        }
    }
    if hashes.is_empty() {
        return Err(AgentError::PeerDenied(format!("no signed {label} identity")));
    }
    Ok(hashes)
}

#[cfg(target_os = "macos")]
mod macos_signed_process;

#[cfg(target_os = "macos")]
fn process_matches_signed_identity(pid: u32, hashes: &[String], label: &str) -> Result<()> {
    let requirement = signed_identity_requirement(hashes);
    if !macos_signed_process::matches(pid, &requirement) {
        return Err(AgentError::PeerDenied(format!("running {label} identity mismatch")));
    }
    Ok(())
}

#[cfg(target_os = "macos")]
fn process_matches_audit_token(token: &[u8; 32], hashes: &[String], label: &str) -> Result<()> {
    let requirement = signed_identity_requirement(hashes);
    if !macos_signed_process::matches_audit(token, &requirement) {
        return Err(AgentError::PeerDenied(format!("running {label} identity mismatch")));
    }
    Ok(())
}

#[cfg(target_os = "macos")]
fn signed_identity_requirement(hashes: &[String]) -> String {
    hashes.iter().map(|h| format!("cdhash H\"{h}\"")).collect::<Vec<_>>().join(" or ")
}

#[cfg(target_os = "macos")]
fn askpass_identities() -> &'static std::sync::OnceLock<Vec<String>> {
    static IDS: std::sync::OnceLock<Vec<String>> = std::sync::OnceLock::new();
    &IDS
}

#[cfg(target_os = "macos")]
fn native_host_identities() -> &'static std::sync::OnceLock<Vec<String>> {
    static IDS: std::sync::OnceLock<Vec<String>> = std::sync::OnceLock::new();
    &IDS
}

#[cfg(target_os = "macos")]
fn git_ssh_identities() -> &'static std::sync::OnceLock<Vec<String>> {
    static IDS: std::sync::OnceLock<Vec<String>> = std::sync::OnceLock::new();
    &IDS
}

#[cfg(target_os = "macos")]
fn terminal_connect_identities() -> &'static std::sync::OnceLock<Vec<String>> {
    static IDS: std::sync::OnceLock<Vec<String>> = std::sync::OnceLock::new();
    &IDS
}

/// 用包内受信二进制的 CDHash 校验连接开始时的 audit token，而不是只核对路径字符串。
/// 本进程仍用自己的 PID，因为它不是套接字对端。
#[cfg(target_os = "macos")]
fn verify_running_distribution(
    audit_token: &[u8; 32],
    bundled: &Path,
    label: &str,
    cache: &'static std::sync::OnceLock<Vec<String>>,
) -> Result<()> {
    use std::process::Command;
    if let Some(trusted) = cache.get() {
        return process_matches_audit_token(audit_token, trusted, label);
    }
    let app = macos_app_bundle_root(bundled)
        .filter(|path| path.extension().is_some_and(|ext| ext == "app"))
        .ok_or_else(|| AgentError::PeerDenied(format!("missing {label} bundle")))?;
    let trusted = signed_cdhashes(bundled, label)?;
    // 先校验当前 App 的资源封条，再把这一版身份留在进程内。不使用可写的回执文件。
    let seal = Command::new("/usr/bin/codesign").args(["--verify", "--strict", "--deep"])
        .arg(&app).output()?.status;
    if !seal.success() || trusted != signed_cdhashes(bundled, label)? {
        return Err(AgentError::PeerDenied(format!("{label} distribution seal invalid; reopen the App")));
    }
    process_matches_signed_identity(std::process::id(), &signed_cdhashes(&app, "agent")?, "agent")?;
    let trusted = cache.get_or_init(|| trusted);
    process_matches_audit_token(audit_token, trusted, label)
}

#[cfg(target_os = "macos")]
fn verify_running_askpass(audit_token: &[u8; 32], bundled: &Path) -> Result<()> {
    verify_running_distribution(audit_token, bundled, "askpass", askpass_identities())
}

#[cfg(target_os = "macos")]
fn canonical_native_host_binary() -> Result<PathBuf> {
    if let Ok(trusted) = std::env::var("CREDPIVOT_TRUSTED_NATIVE_HOST") {
        let path = PathBuf::from(trusted);
        if fs::symlink_metadata(&path).map(|meta| meta.is_file()).unwrap_or(false) {
            return Ok(path);
        }
    }
    let bundled = bundled_resource("credpivot-native-host")?;
    if fs::symlink_metadata(&bundled).map(|meta| meta.is_file()).unwrap_or(false) {
        return Ok(bundled);
    }
    let executable = std::env::current_exe().map_err(|e| AgentError::PeerDenied(e.to_string()))?;
    let macos = executable
        .parent()
        .ok_or_else(|| AgentError::PeerDenied("cannot locate native-host signature anchor".into()))?
        .join("credpivot-native-host");
    if fs::symlink_metadata(&macos).map(|meta| meta.is_file()).unwrap_or(false) {
        return Ok(macos);
    }
    Err(AgentError::PeerDenied("cannot locate native-host signature anchor".into()))
}

#[cfg(target_os = "macos")]
fn verify_running_native_host(audit_token: &[u8; 32]) -> Result<()> {
    verify_running_distribution(audit_token, &canonical_native_host_binary()?, "native-host", native_host_identities())
}

#[cfg(target_os = "macos")]
fn verify_askpass_copy(peer: &Path, bundled: &Path) -> Result<()> {
    if sha256_file(peer)? != sha256_file(bundled)? {
        return Err(AgentError::PeerDenied("askpass is outdated; reinstall it from this App".into()));
    }
    Ok(())
}

#[cfg(target_os = "macos")]
fn installed_native_host(path: &Path) -> Result<bool> {
    if paths_same_file(path, &materialized_native_host_path())? { return Ok(true); }
    let directory = crate::paths::runtime_dir().join("native-host");
    if !directory.is_dir() { return Ok(false); }
    let parent = fs::canonicalize(&directory)?;
    let peer = fs::canonicalize(path)?;
    // 只接受固定目录下的一层摘要子目录，不能借助路径前缀或符号链接逃逸。
    Ok(peer.parent().and_then(Path::parent) == Some(parent.as_path())
        && peer.parent().and_then(Path::file_name).and_then(|s|s.to_str())
            .is_some_and(|s|s.len()==64 && s.bytes().all(|c|c.is_ascii_hexdigit())))
}

#[cfg(target_os = "macos")]
fn verify_materialized_native_host_digest(peer_path: &Path) -> Result<()> {
    if !installed_native_host(peer_path)? {
        return Ok(());
    }
    let trusted = std::env::var("CREDPIVOT_TRUSTED_NATIVE_HOST")
        .map(PathBuf::from)
        .map_err(|_| AgentError::PeerDenied("trusted native-host not configured".into()))?;
    if !trusted.exists() {
        return Err(AgentError::PeerDenied(
            "trusted native-host path missing; reinstall from CredPivot App".into(),
        ));
    }
    if paths_same_file(&trusted, peer_path)? {
        return Err(AgentError::PeerDenied(
            "trusted reference must be App bundle binary, not ~/.credpivot copy".into(),
        ));
    }
    let expected = sha256_file(&trusted)?;
    let actual = sha256_file(peer_path)?;
    if expected != actual {
        return Err(AgentError::PeerDenied(
            "native-host is outdated; reconnect to the installed version".into(),
        ));
    }
    Ok(())
}

#[cfg(target_os = "macos")]
fn verify_peer_codesign_matches_self(peer_path: &Path, audit_token: &[u8; 32]) -> Result<()> {
    use std::process::Command;

    if peer_is_askpass_executable(peer_path) {
        let bundled = bundled_askpass_path()?;
        verify_askpass_copy(peer_path, &bundled)?;
        // Bind authorization to the running peer, not only to the file at its pathname.
        return verify_running_askpass(audit_token, &bundled);
    }
    if installed_native_host(peer_path)? {
        verify_materialized_native_host_digest(peer_path)?;
        return verify_running_native_host(audit_token);
    }

    let verify = Command::new("/usr/bin/codesign")
        .args(["--verify", "--deep", "--strict"])
        .arg(peer_path)
        .status()
        .map_err(|e| AgentError::PeerDenied(e.to_string()))?;
    if !verify.success() {
        return Err(AgentError::PeerDenied("peer codesign verification failed".into()));
    }

    let self_path = std::env::current_exe()
        .map_err(|e| AgentError::PeerDenied(e.to_string()))?;
    let verify_self = Command::new("/usr/bin/codesign")
        .args(["--verify", "--deep", "--strict"])
        .arg(&self_path)
        .status()
        .map_err(|e| AgentError::PeerDenied(e.to_string()))?;
    if !verify_self.success() {
        return Err(AgentError::PeerDenied("agent codesign verification failed".into()));
    }

    let peer_team = codesign_team_id(peer_path)?;
    let self_team = codesign_team_id(&self_path)?;
    match (peer_team, self_team) {
        (Some(p), Some(s)) if p == s => {}
        (None, None) if executables_in_same_macos_app_bundle(peer_path, &self_path) => {}
        (None, None) => {
            return Err(AgentError::PeerDenied(
                "ad-hoc signed peer must reside in the same app bundle as agent".into(),
            ));
        }
        _ => {
            return Err(AgentError::PeerDenied(
                "peer team identifier does not match agent".into(),
            ));
        }
    }
    verify_running_native_host(audit_token)
}

#[cfg(target_os = "macos")]
fn macos_app_bundle_root(executable: &Path) -> Option<PathBuf> {
    let mut cur = fs::canonicalize(executable).ok()?;
    while cur.file_name().and_then(|n| n.to_str()) != Some("Contents") {
        if !cur.pop() {
            return None;
        }
    }
    if !cur.pop() {
        return None;
    }
    Some(cur)
}

#[cfg(target_os = "macos")]
fn executables_in_same_macos_app_bundle(a: &Path, b: &Path) -> bool {
    match (macos_app_bundle_root(a), macos_app_bundle_root(b)) {
        (Some(x), Some(y)) => x == y,
        _ => false,
    }
}

#[cfg(target_os = "macos")]
fn codesign_team_id(path: &Path) -> Result<Option<String>> {
    use std::process::Command;
    let output = Command::new("/usr/bin/codesign")
        .args(["-dv", path.to_str().unwrap_or("")])
        .output()
        .map_err(|e| AgentError::PeerDenied(e.to_string()))?;
    let text = String::from_utf8_lossy(&output.stderr);
    for line in text.lines() {
        if let Some(rest) = line.strip_prefix("TeamIdentifier=") {
            let t = rest.trim();
            if t == "not set" {
                return Ok(None);
            }
            return Ok(Some(t.to_string()));
        }
    }
    Ok(None)
}

#[cfg(target_os = "macos")]
pub fn peer_executable_path(pid: u32) -> Result<PathBuf> {
    use std::os::raw::c_void;
    extern "C" {
        fn proc_pidpath(pid: i32, buffer: *mut c_void, buffer_size: u32) -> i32;
    }
    let mut buf = [0u8; 4096];
    let rc = unsafe { proc_pidpath(pid as i32, buf.as_mut_ptr() as *mut c_void, buf.len() as u32) };
    if rc <= 0 {
        return Err(AgentError::PeerDenied("could not resolve peer executable path".into()));
    }
    let len = buf.iter().position(|&b| b == 0).unwrap_or(buf.len());
    let s = std::str::from_utf8(&buf[..len])
        .map_err(|e| AgentError::PeerDenied(e.to_string()))?;
    Ok(PathBuf::from(s))
}
