#[cfg(not(target_os = "android"))]
use crate::error::{AgentError, Result};
#[cfg(not(target_os = "android"))]
use crate::ssh_auth_log::{self, SignedAuthorization};
#[cfg(not(target_os = "android"))]
use crate::vault_session::VaultSession;
#[cfg(not(target_os = "android"))]
use ed25519_dalek::{Signer, SigningKey, VerifyingKey};
#[cfg(not(target_os = "android"))]
use zeroize::Zeroize;
#[cfg(not(target_os = "android"))]
use std::sync::Arc;
use std::collections::HashMap;
use std::time::{Duration, Instant};
use tokio::sync::oneshot;
#[cfg(not(target_os = "android"))]
use base64::Engine;
#[cfg(not(target_os = "android"))]
use sha2::{Digest, Sha256};
#[cfg(not(target_os = "android"))]
use tokio::io::{AsyncReadExt, AsyncWriteExt};
#[cfg(not(target_os = "android"))]
use tokio::net::UnixListener;
#[cfg(not(target_os = "android"))]
use tokio::sync::{Mutex, Semaphore};

#[cfg(not(target_os = "android"))]
const SSH_AGENT_FAILURE: u8 = 5;
/// SSH2 agent identities answer (OpenSSH authfd.h).
#[cfg(not(target_os = "android"))]
const SSH2_AGENT_IDENTITIES_ANSWER: u8 = 12;
#[cfg(not(target_os = "android"))]
const SSH_AGENT_SIGN_RESPONSE: u8 = 14;

#[cfg(not(target_os = "android"))]
const SSH_AGENTC_REQUEST_IDENTITIES: u8 = 11;
#[cfg(not(target_os = "android"))]
const SSH_AGENTC_SIGN_REQUEST: u8 = 13;

const AUTH_TIMEOUT: Duration = Duration::from_secs(90);
/// 尚未完成握手的连接只给很短的首帧时间，避免空连接占满名额。
#[cfg(not(target_os = "android"))]
const SSH_FIRST_HEADER_TIMEOUT: Duration = Duration::from_secs(5);
#[cfg(not(target_os = "android"))]
const SSH_BODY_TIMEOUT: Duration = Duration::from_secs(10);
#[cfg(not(target_os = "android"))]
const SSH_WRITE_TIMEOUT: Duration = Duration::from_secs(10);
/// OpenSSH 会在整个交互会话期间保持 agent 连接。这个上限只回收不再发请求的连接，
/// 不包裹用户确认等待。
#[cfg(not(target_os = "android"))]
const SSH_IDLE_TIMEOUT: Duration = Duration::from_secs(12 * 60 * 60);
#[cfg(not(target_os = "android"))]
const SSH_MAX_CONNECTIONS: usize = 64;

/// 仓库信息只由已验证的 Git 适配器传入，不能根据普通 SSH 签名请求猜测。
#[derive(Debug, Clone, serde::Serialize)]
pub(crate) struct GitContext {
    pub repository: String,
    // 包含 SSH 用户、主机、端口及仓库；不与普通 SSH 请求共享授权。
    #[serde(skip)]
    #[cfg(not(target_os = "android"))]
    pub authorization_scope: String,
    #[serde(skip)]
    #[cfg(not(target_os = "android"))]
    pub ssh_path: String,
    #[serde(skip)]
    #[cfg(not(target_os = "android"))]
    pub ssh_alias: Option<String>,
    #[serde(skip)]
    #[cfg(not(target_os = "android"))]
    pub authorization_generation: u64,
    pub trusted_repository: bool,
    #[serde(skip)]
    #[cfg(not(target_os = "android"))]
    pub manually_signed: Arc<std::sync::atomic::AtomicBool>,
    #[serde(skip)]
    #[cfg(not(target_os = "android"))]
    pub signed: Arc<std::sync::atomic::AtomicBool>,
    #[serde(skip)]
    #[cfg(not(target_os = "android"))]
    pub audit: Option<GitAudit>,
    #[serde(skip)]
    #[cfg(not(target_os = "android"))]
    pub initial_rule: bool,
    pub selection_source: &'static str,
    #[serde(skip_serializing_if = "Option::is_none")]
    pub matched_rule: Option<String>,
}

#[cfg(not(target_os = "android"))]
#[derive(Debug, Clone)]
pub(crate) struct GitAudit {
    pub origin_directory: String,
    pub operation: String,
}

#[derive(Debug, serde::Serialize)]
pub struct PendingAuthorization {
    pub id: String,
    pub key_label: String,
    pub fingerprint: String,
    pub caller: String,
    pub policy: String,
    #[serde(flatten)]
    pub(crate) git: Option<GitContext>,
    #[serde(skip_serializing_if = "Vec::is_empty")]
    pub candidates: Vec<serde_json::Value>,
    #[serde(skip_serializing_if = "Option::is_none")]
    pub reuse_seconds: Option<u64>,
    #[serde(skip)]
    pub(crate) created: Instant,
    #[serde(skip)]
    pub(crate) reply: oneshot::Sender<AuthorizationDecision>,
}

// Android 共用 IPC 的授权状态，但不启动消费这些决策的桌面 SSH 服务。
#[cfg_attr(target_os = "android", allow(dead_code))]
#[derive(Debug)]
pub(crate) struct AuthorizationDecision { pub approved: bool, pub key_id: String, pub remember: bool }

#[derive(Debug, Default)]
pub struct SshAuthorization {
    pub pending: HashMap<String, PendingAuthorization>,
    grants: HashMap<(String, String), Instant>,
    git_grants: HashMap<(String, String, String), Instant>,
    pub(crate) generation: u64,
    approved_once: HashMap<(String,String),(Instant,String)>,
    #[cfg(not(target_os = "android"))]
    pub(crate) clone_receipts: HashMap<crate::git_checkout::GitProcessId, crate::git_checkout::CloneReceipt>,
}
impl SshAuthorization {
    pub fn clear(&mut self) {
        self.generation = self.generation.wrapping_add(1);
        self.pending.clear();
        self.grants.clear();
        self.git_grants.clear();
        self.approved_once.clear();
        #[cfg(not(target_os = "android"))]
        self.clone_receipts.clear();
    }
    pub fn expire(&mut self) {
        self.pending.retain(|_,r|r.created.elapsed() < AUTH_TIMEOUT && !r.reply.is_closed());
        self.grants.retain(|_,until|*until > Instant::now());
        self.git_grants.retain(|_,until|*until > Instant::now());
        self.approved_once.retain(|_,(at,_)|at.elapsed()<Duration::from_secs(120));
    }
    #[cfg(not(target_os = "android"))]
    pub(crate) fn approve_once(&mut self, key_id: String, scope: String, policy: String) {
        self.approved_once.insert((key_id,scope),(Instant::now(),policy));
    }
    pub fn resolve(&mut self, id: &str, approved: bool, key_id: String, remember: bool) -> bool {
        self.expire();
        self.pending.remove(id).is_some_and(|r|r.reply.send(AuthorizationDecision {approved,key_id,remember}).is_ok())
    }
}

/// 仅在明确批准且成功签名后建立固定期限，复用本身不会延长授权。
#[cfg(not(target_os = "android"))]
fn grant_session_authorization(v: &mut VaultSession, key_id: &str, scope: &str, git: Option<&GitContext>) {
    let settings=credpivot_core::effective_app_settings();
    if settings.sensitive_auth_seconds>0 {
        v.ssh_authorization.grants.insert((key_id.into(),scope.into()),Instant::now()+Duration::from_secs(settings.sensitive_auth_seconds));
    }
    if let Some(git)=git.filter(|g|!g.authorization_scope.is_empty()) {
        if settings.git_ssh_auth_seconds>0 {
            v.ssh_authorization.git_grants.insert((key_id.into(),git.authorization_scope.clone(),git.ssh_path.clone()),Instant::now()+Duration::from_secs(settings.git_ssh_auth_seconds));
        }
    }
}

#[cfg(not(target_os = "android"))]
pub(crate) fn signing_policy(v: &VaultSession, id: &str) -> Result<(String, String)> {
    let db = v.db.as_ref().ok_or(AgentError::Locked)?;
    // 授权信息只需要公有元数据，不再次读取私钥 seed。
    let key = db.list_ssh().map_err(|e|AgentError::Vault(e.to_string()))?
        .into_iter().find(|key| key.id == id).ok_or(AgentError::Locked)?;
    let data = credpivot_core::manage_credentials(db.conn(),credpivot_core::VaultAction::ItemDetails {item_id:key.item_id})
        .map_err(|e|AgentError::Vault(e.to_string()))?;
    let configured = data["details"]["ssh_sign_policy"].as_str().unwrap_or("");
    let policy = if configured.is_empty() {credpivot_core::effective_app_settings().ssh_sign_policy} else {configured.into()};
    Ok((key.label,policy))
}

#[cfg(not(target_os = "android"))]
type SignReply = (Vec<u8>, Option<SignedAuthorization>);

#[cfg(not(target_os = "android"))]
async fn authorized_sign(stream: &mut tokio::net::UnixStream, vault: &Arc<Mutex<VaultSession>>, msg: &[u8], caller: &str, scope: &str, selected: Option<&str>, git: Option<&GitContext>) -> Result<SignReply> {
    let refused = || Ok((failure_packet(), None));
    let (id, key_id, expected_key, policy, generation, receiver) = {
        let mut v = vault.lock().await;
        if session_denied(&mut v)
            || git.is_some_and(|git| git.authorization_generation != v.ssh_authorization.generation)
        {
            return refused();
        }
        // 先检查请求和密钥，畸形请求不能触发验证弹窗；此处尚未生成签名。
        let Some((key_id,blob)) = requested_identity(&v,msg,selected)? else { return refused(); };
        if let Some(git) = git {
            if !crate::git_ssh::rule_selection_is_current(&v, git, &key_id)? { return refused(); }
        }
        let (label, policy) = signing_policy(&v,&key_id)?;
        let git_reuse_seconds=if git.is_some() && policy=="session" {credpivot_core::effective_app_settings().git_ssh_auth_seconds} else {0};
        v.ssh_authorization.expire();
        if v.ssh_authorization.approved_once.remove(&(key_id.clone(),scope.into())).is_some_and(|(_,saved)|saved==policy) {
            let result=sign_request(&v,msg,&key_id,git)?;
            if result.0.get(4) == Some(&SSH_AGENT_SIGN_RESPONSE) {
                if let Some(git)=git { git.manually_signed.store(true,std::sync::atomic::Ordering::Relaxed); }
                if policy=="session" {
                    grant_session_authorization(&mut v,&key_id,scope,git);
                }
            }
            v.touch_activity(); return Ok(result);
        }
        if policy == "session" && git.is_some_and(|git| {
            crate::git_ssh::trusted_key(&v,&git.authorization_scope,&git.ssh_path,git.ssh_alias.as_deref()).is_some_and(|(id,fingerprint)| {
                    id == key_id && fingerprint == crate::git_ssh::blob_fingerprint(&blob)
                })
        }) {
            v.touch_activity(); return sign_request(&v,msg,&key_id,git);
        }
        if git_reuse_seconds>0 && git.is_some_and(|g|!g.authorization_scope.is_empty()
            && v.ssh_authorization.git_grants.contains_key(&(key_id.clone(),g.authorization_scope.clone(),g.ssh_path.clone()))) {
            v.touch_activity(); return sign_request(&v,msg,&key_id,git);
        }
        if policy == "session" && v.ssh_authorization.grants.contains_key(&(key_id.clone(),scope.into())) {
            v.touch_activity();
            return sign_request(&v,msg,&key_id,git);
        }
        if v.ssh_authorization.pending.len() >= 8 { return refused(); }
        let (reply, receiver) = oneshot::channel();
        let id = uuid::Uuid::new_v4().to_string();
        v.ssh_authorization.pending.insert(id.clone(),PendingAuthorization {
            id:id.clone(),key_label:label,fingerprint:format!("SHA256:{}",base64::engine::general_purpose::STANDARD_NO_PAD.encode(Sha256::digest(&blob))),
            caller:caller.into(),policy:policy.clone(),created:Instant::now(),reply,
            git:git.cloned(),candidates:Vec::new(),
            reuse_seconds:git.map(|_|git_reuse_seconds),
        });
        (id,key_id,blob,policy,v.ssh_authorization.generation,receiver)
    };
    // 不持有 Vault 锁等待用户；断开连接、超时、锁库都会撤销待确认请求。
    let mut disconnected = [0u8; 1];
    let approved = tokio::select! {
        decision = tokio::time::timeout(AUTH_TIMEOUT,receiver) => matches!(decision,Ok(Ok(AuthorizationDecision {approved:true,..}))),
        _ = stream.read(&mut disconnected) => false,
    };
    let mut v = vault.lock().await;
    v.ssh_authorization.pending.remove(&id);
    if !approved {
        if let Some(git)=git { v.ssh_authorization.git_grants.remove(&(key_id.clone(),git.authorization_scope.clone(),git.ssh_path.clone())); }
    }
    if !approved || session_denied(&mut v) || v.ssh_authorization.generation != generation
        || requested_identity(&v,msg,selected)?.as_ref() != Some(&(key_id.clone(),expected_key))
        || signing_policy(&v,&key_id)?.1 != policy { return refused(); }
    if let Some(git) = git {
        if !crate::git_ssh::rule_selection_is_current(&v, git, &key_id)? { return refused(); }
    }
    let result = sign_request(&v,msg,&key_id,git)?;
    if result.0.get(4) == Some(&SSH_AGENT_SIGN_RESPONSE) {
        if let Some(git)=git { git.manually_signed.store(true,std::sync::atomic::Ordering::Relaxed); }
        if policy == "session" {
            grant_session_authorization(&mut v,&key_id,scope,git);
        }
    }
    v.touch_activity();
    Ok(result)
}

#[cfg(not(target_os = "android"))]
pub(crate) async fn authorize_unlock<'a>(
    stream: &mut tokio::net::UnixStream,
    vault: &'a Mutex<VaultSession>,
    caller: &str,
    git: Option<&GitContext>,
) -> Option<tokio::sync::MutexGuard<'a, VaultSession>> {
    let (id, receiver) = {
        let mut v = vault.lock().await;
        if !session_denied(&mut v) {
            return Some(v);
        }
        v.ssh_authorization.expire();
        if !v.vault_exists() || v.ssh_authorization.pending.len() >= 8 { return None; }
        let id = uuid::Uuid::new_v4().to_string();
        let (reply, receiver) = oneshot::channel();
        v.ssh_authorization.pending.insert(id.clone(), PendingAuthorization {
            id: id.clone(), key_label: String::new(), fingerprint: String::new(),
            caller: caller.into(), policy: "unlock".into(), created: Instant::now(), reply,
            git:git.cloned(),candidates:Vec::new(),reuse_seconds:None,
        });
        (id, receiver)
    };
    let mut disconnected = [0u8; 1];
    let allowed = tokio::select! {
        decision = tokio::time::timeout(AUTH_TIMEOUT, receiver) => match decision {
            Ok(Ok(decision)) => decision.approved,
            // 普通 SSH 沿用共享解锁；Git 请求必须收到 App 对本次请求的确认。
            Ok(Err(_)) => git.is_none(),
            Err(_) => false,
        },
        _ = stream.read(&mut disconnected) => false,
    };
    let mut v = vault.lock().await;
    v.ssh_authorization.pending.remove(&id);
    if !allowed || session_denied(&mut v) { return None; }
    Some(v)
}

#[cfg(not(target_os = "android"))]
async fn authorized_identities(stream: &mut tokio::net::UnixStream, vault: &Mutex<VaultSession>, caller: &str, selected: Option<&str>, git: Option<&GitContext>) -> Result<Vec<u8>> {
    let mut v = if let Some(git) = git {
        let mut v = vault.lock().await;
        // 专用 socket 属于已完成选钥的请求。锁库或换绑后必须重新从 Git 控制请求开始。
        if session_denied(&mut v) || git.authorization_generation != v.ssh_authorization.generation {
            return Ok(failure_packet());
        }
        v
    } else {
        let Some(v) = authorize_unlock(stream, vault, caller, None).await else {
            return Ok(failure_packet());
        };
        v
    };
    v.touch_activity();
    identities_answer(&v,selected)
}

#[cfg(not(target_os = "android"))]
pub async fn serve_ssh_agent(listener: UnixListener, vault: Arc<Mutex<VaultSession>>) -> Result<()> {
    let limit = Arc::new(Semaphore::new(SSH_MAX_CONNECTIONS));
    loop {
        let mut stream = crate::runtime::accept_connection(&listener, "ssh").await;
        let peer = same_user_peer(&stream);
        let permit = match limit.clone().try_acquire_owned() {
            Ok(permit) => permit,
            Err(_) => {
                crate::diagnostics::warn("ssh", "connection limit reached");
                drop(stream);
                continue;
            }
        };
        let vault = vault.clone();
        tokio::spawn(async move {
            let _permit = permit;
            if handle_ssh_connection(&mut stream, vault, peer).await.is_err() {
                crate::diagnostics::debug("ssh", "connection ended with transport or protocol error");
            }
        });
    }
}

#[cfg(not(target_os = "android"))]
async fn handle_ssh_connection(stream: &mut tokio::net::UnixStream, vault: Arc<Mutex<VaultSession>>, peer: Result<()>) -> Result<()> {
    // 身份已在 accept 后同步采样；其他用户或无法确认的进程在读取协议前拒绝。
    let peer = match peer {
        Ok(peer) => peer,
        Err(_) => {
            crate::diagnostics::warn("ssh", "peer rejected");
            return Ok(());
        }
    };
    let _ = peer;
    // The public agent socket serves ordinary SSH only, never trusted Git control.
    dispatch_ssh_connection(stream, vault, Ok(None)).await
}

#[cfg(target_os = "macos")]
pub(crate) async fn serve_trusted_git(
    stream: &mut tokio::net::UnixStream,
    vault: Arc<Mutex<VaultSession>>,
    peer: crate::peer_auth::AuthenticatedGitHelper,
) -> Result<()> {
    dispatch_ssh_connection(stream, vault, Ok(Some(peer))).await
}

#[cfg(not(target_os = "android"))]
async fn dispatch_ssh_connection(
    stream: &mut tokio::net::UnixStream,
    vault: Arc<Mutex<VaultSession>>,
    git_helper: Result<Option<crate::peer_auth::AuthenticatedGitHelper>>,
) -> Result<()> {
    let git_helper = match git_helper {
        Ok(git_helper) => git_helper,
        Err(_) => {
            crate::diagnostics::warn("ssh", "git helper rejected");
            // 认证已经失败；仅限时消费一帧并识别固定前缀，不反序列化或执行业务请求。
            // 先消费请求可避免旧 helper 写入时遇到断连，仍能读到既有升级提示。
            if let Ok(Ok(Some(first))) = tokio::time::timeout(
                SSH_FIRST_HEADER_TIMEOUT, read_message(stream, SSH_FIRST_HEADER_TIMEOUT),
            ).await {
                if first.starts_with(crate::git_ssh::SELECT_PREFIX) {
                    return crate::git_ssh::helper_outdated_reply(stream).await;
                }
            }
            return Ok(());
        }
    };
    let Some(first) = read_message(stream, SSH_FIRST_HEADER_TIMEOUT).await? else { return Ok(()); };
    if let Some(body) = first.strip_prefix(crate::git_ssh::SELECT_PREFIX) {
        let Some(peer) = git_helper else {
            crate::diagnostics::warn("ssh", "git helper rejected");
            return crate::git_ssh::helper_outdated_reply(stream).await;
        };
        return crate::git_ssh::serve_selection(stream, vault, peer, body).await;
    }
    if let Some(body) = first.strip_prefix(crate::git_checkout::CHECKOUT_PREFIX) {
        let Some(peer) = git_helper else {
            crate::diagnostics::warn("ssh", "git helper rejected");
            return Ok(());
        };
        return crate::git_checkout::serve(stream, vault, peer, body).await;
    }
    if git_helper.is_some() {
        return Err(AgentError::Protocol("invalid Git control request".into()));
    }
    normal_connection(stream, vault, None, Some(first)).await
}

#[cfg(target_os = "macos")]
fn same_user_peer(stream: &tokio::net::UnixStream) -> Result<()> {
    use std::os::unix::io::AsRawFd;
    crate::peer_auth::same_socket_user(stream.as_raw_fd())
}

#[cfg(all(not(target_os = "android"), not(target_os = "macos")))]
fn same_user_peer(_stream: &tokio::net::UnixStream) -> Result<()> {
    Err(AgentError::PeerDenied("peer identity cannot be confirmed on this platform".into()))
}

#[cfg(not(target_os = "android"))]
pub(crate) async fn selected_connection(mut stream: tokio::net::UnixStream, vault: Arc<Mutex<VaultSession>>, key_id: String, scope: String, git: GitContext) -> Result<()> {
    normal_connection_with_scope(&mut stream,vault,Some(key_id),None,scope,Some(git)).await
}

#[cfg(not(target_os = "android"))]
async fn read_message(stream: &mut tokio::net::UnixStream, header_timeout: Duration) -> Result<Option<Vec<u8>>> {
    let mut size = [0; 4];
    // 首帧和对端空闲都按正常结束处理，把连接名额还给后续请求。
    match tokio::time::timeout(header_timeout, stream.read_exact(&mut size)).await {
        Ok(Ok(_)) => {}
        Ok(Err(_)) | Err(_) => return Ok(None),
    }
    let size = u32::from_be_bytes(size) as usize;
    if size == 0 || size > 256 * 1024 {
        return Err(AgentError::Protocol("SSH message size invalid".into()));
    }
    let mut message = vec![0; size];
    match tokio::time::timeout(SSH_BODY_TIMEOUT, stream.read_exact(&mut message)).await {
        Ok(Ok(_)) => Ok(Some(message)),
        Ok(Err(error)) => Err(error.into()),
        Err(_) => Err(AgentError::Protocol("SSH message body timed out".into())),
    }
}

#[cfg(not(target_os = "android"))]
async fn write_frame(stream: &mut tokio::net::UnixStream, response: &[u8]) -> Result<()> {
    match tokio::time::timeout(SSH_WRITE_TIMEOUT, stream.write_all(response)).await {
        Ok(Ok(())) => Ok(()),
        Ok(Err(error)) => Err(error.into()),
        Err(_) => Err(AgentError::Protocol("SSH response write timed out".into())),
    }
}

#[cfg(not(target_os = "android"))]
async fn normal_connection(stream: &mut tokio::net::UnixStream, vault: Arc<Mutex<VaultSession>>, selected: Option<String>, mut first: Option<Vec<u8>>) -> Result<()> {
    normal_connection_with_scope(stream,vault,selected,first.take(),uuid::Uuid::new_v4().to_string(),None).await
}

#[cfg(not(target_os = "android"))]
async fn normal_connection_with_scope(stream: &mut tokio::net::UnixStream, vault: Arc<Mutex<VaultSession>>, selected: Option<String>, mut first: Option<Vec<u8>>, connection: String, git: Option<GitContext>) -> Result<()> {
    let caller=stream.peer_cred().ok().and_then(|c|c.pid()).map(|pid| {
        #[cfg(target_os="macos")]
        let name=crate::peer_auth::peer_executable_path(pid as u32).ok().and_then(|p|p.file_name().map(|s|s.to_string_lossy().into_owned())).unwrap_or_else(||"本地进程".into());
        #[cfg(not(target_os="macos"))]
        let name="本地进程";
        format!("{name} (PID {pid})")
    }).unwrap_or_else(||"本地 SSH 进程".into());
    // 首帧（包括 Git 专用 socket）及未成功交互的连接均使用短超时。
    let mut header_timeout = SSH_FIRST_HEADER_TIMEOUT;
    loop {
        let msg=if let Some(first)=first.take() { first } else { match read_message(stream, header_timeout).await? {Some(msg)=>msg,None=>break} };
        let (response, audit)=match msg.as_slice() {
            [SSH_AGENTC_REQUEST_IDENTITIES]=>(authorized_identities(stream,&vault,&caller,selected.as_deref(),git.as_ref()).await?,None),
            [SSH_AGENTC_SIGN_REQUEST, ..]=>authorized_sign(stream,&vault,&msg,&caller,&connection,selected.as_deref(),git.as_ref()).await?,
            // OpenSSH 会先尝试 session-bind 等扩展；维持 failure 回退，允许随后请求 identities。
            _=>(failure_packet(),None),
        };
        // 签名完成后提交独立日志任务。控制连接关闭不会取消已经排队的写入。
        let log_write = audit.map(|record| tokio::task::spawn_blocking(move || ssh_auth_log::record(record)));
        if let Some(git) = git.as_ref().filter(|_| response.get(4) == Some(&SSH_AGENT_SIGN_RESPONSE)) {
            git.signed.store(true, std::sync::atomic::Ordering::Release);
        }
        let written = write_frame(stream, &response).await;
        if let Some(log_write) = log_write {
            let _ = log_write.await;
        }
        written?;
        // 只有成功写回 identities/sign 响应才进入长空闲期；failure（含扩展协商）不算握手完成。
        if matches!(response.get(4), Some(&SSH2_AGENT_IDENTITIES_ANSWER) | Some(&SSH_AGENT_SIGN_RESPONSE)) {
            header_timeout = SSH_IDLE_TIMEOUT;
        }
    }
    Ok(())
}

#[cfg(not(target_os = "android"))]
fn session_denied(v: &mut VaultSession) -> bool {
    if v.idle_expired() {
        v.lock();
        return true;
    }
    !v.unlocked
}

#[cfg(not(target_os = "android"))]
fn failure_packet() -> Vec<u8> {
    let body = vec![SSH_AGENT_FAILURE];
    frame(&body)
}

#[cfg(not(target_os = "android"))]
fn frame(body: &[u8]) -> Vec<u8> {
    let mut out = Vec::with_capacity(4 + body.len());
    out.extend_from_slice(&(body.len() as u32).to_be_bytes());
    out.extend_from_slice(body);
    out
}

#[cfg(not(target_os = "android"))]
fn identities_answer(vault: &VaultSession, selected: Option<&str>) -> Result<Vec<u8>> {
    let db=vault.db.as_ref().ok_or(AgentError::Locked)?;
    let mut keys=db.list_ssh().map_err(|_|AgentError::Protocol("SSH identity read failed".into()))?;
    keys.retain(|key|selected.is_none_or(|id|key.id==id));
    keys.sort_by_key(|key|(vault.ssh_signing_key_id.as_deref()!=Some(key.id.as_str()),!key.is_default));
    let mut body=vec![SSH2_AGENT_IDENTITIES_ANSWER];
    body.extend_from_slice(&(keys.len() as u32).to_be_bytes());
    for key in keys {
        let blob=public_blob(&key.public_openssh)?;
        let comment=key.public_openssh.splitn(3,' ').nth(2).unwrap_or("").as_bytes();
        body.extend_from_slice(&(blob.len() as u32).to_be_bytes()); body.extend_from_slice(&blob);
        body.extend_from_slice(&(comment.len() as u32).to_be_bytes()); body.extend_from_slice(comment);
    }
    if body.len()>256*1024 { return Err(AgentError::Protocol("SSH identity list too large".into())); }
    Ok(frame(&body))
}

#[cfg(not(target_os = "android"))]
pub(crate) fn public_blob(public: &str) -> Result<Vec<u8>> {
    let mut parts=public.split_whitespace();
    if parts.next()!=Some("ssh-ed25519") { return Err(AgentError::Protocol("SSH identity invalid".into())); }
    base64::engine::general_purpose::STANDARD.decode(parts.next().unwrap_or("")).map_err(|_|AgentError::Protocol("SSH identity invalid".into()))
}

#[cfg(not(target_os = "android"))]
fn requested_identity(vault: &VaultSession, msg: &[u8], selected: Option<&str>) -> Result<Option<(String,Vec<u8>)>> {
    let db=vault.db.as_ref().ok_or(AgentError::Locked)?;
    for key in db.list_ssh().map_err(|_|AgentError::Protocol("SSH identity read failed".into()))? {
        if selected.is_some_and(|id|key.id!=id) { continue; }
        let blob=public_blob(&key.public_openssh)?;
        if sign_data(msg,&blob)?.is_some() { return Ok(Some((key.id,blob))); }
    }
    Ok(None)
}

#[cfg(not(target_os = "android"))]
fn ed25519_key_blob(vk: &VerifyingKey) -> Vec<u8> {
    let mut blob = Vec::new();
    let type_name = b"ssh-ed25519";
    blob.extend_from_slice(&(type_name.len() as u32).to_be_bytes());
    blob.extend_from_slice(type_name);
    let key = vk.to_bytes();
    blob.extend_from_slice(&(key.len() as u32).to_be_bytes());
    blob.extend_from_slice(&key);
    blob
}

#[cfg(not(target_os = "android"))]
fn sign_data<'a>(msg: &'a [u8], expected: &[u8]) -> Result<Option<&'a [u8]>> {
    let mut idx = 1;
    let key_len = read_u32_be(msg,&mut idx)? as usize;
    if key_len > msg.len().saturating_sub(idx) || &msg[idx..idx+key_len] != expected { return Ok(None); }
    idx += key_len;
    let len = read_u32_be(msg,&mut idx)? as usize;
    if len > msg.len().saturating_sub(idx) || msg.len()-idx-len != 4 { return Ok(None); }
    let data = &msg[idx..idx+len];
    idx += len;
    if read_u32_be(msg,&mut idx)? != 0 { return Ok(None); }
    Ok(Some(data))
}

#[cfg(not(target_os = "android"))]
fn sign_request(vault: &VaultSession, msg: &[u8], key_id: &str, git: Option<&GitContext>) -> Result<SignReply> {
    let db=vault.db.as_ref().ok_or(AgentError::Locked)?;
    let mut record=db.load_ssh_key(key_id).map_err(|_|AgentError::Protocol("SSH identity unavailable".into()))?;
    let key=SigningKey::from_bytes(&record.seed); record.seed.zeroize();
    let Some(data)=sign_data(msg,&ed25519_key_blob(&key.verifying_key()))? else { return Ok((failure_packet(), None)); };
    let sig=key.sign(data);
    let (directory, remote, operation) = git.and_then(|git| {
        git.audit.as_ref().map(|audit| {
            (audit.origin_directory.as_str(), git.authorization_scope.as_str(), audit.operation.as_str())
        })
    }).unwrap_or(("", "", "ssh"));
    let audit = SignedAuthorization {
        // 停机开始时会先锁库，已生成的签名须在释放保险库锁之前登记待写日志。
        pending_write: ssh_auth_log::track_write(),
        at: std::time::SystemTime::now(),
        generation: ssh_auth_log::generation(),
        vault_id: db.vault_id(),
        directory: directory.to_owned(),
        key_id: record.id,
        key_label: record.label,
        remote: remote.to_owned(),
        operation: operation.to_owned(),
    };
    let sig_blob=ssh_ed25519_signature_blob(&sig.to_bytes());
    let mut body=vec![SSH_AGENT_SIGN_RESPONSE];
    body.extend_from_slice(&(sig_blob.len() as u32).to_be_bytes()); body.extend_from_slice(&sig_blob);
    Ok((frame(&body), Some(audit)))
}

#[cfg(not(target_os = "android"))]
fn ssh_ed25519_signature_blob(sig: &[u8; 64]) -> Vec<u8> {
    let mut blob = Vec::new();
    let type_name = b"ssh-ed25519";
    blob.extend_from_slice(&(type_name.len() as u32).to_be_bytes());
    blob.extend_from_slice(type_name);
    blob.extend_from_slice(&(sig.len() as u32).to_be_bytes());
    blob.extend_from_slice(sig);
    blob
}

#[cfg(not(target_os = "android"))]
fn read_u32_be(buf: &[u8], idx: &mut usize) -> Result<u32> {
    if *idx + 4 > buf.len() {
        return Err(AgentError::Protocol("truncated ssh agent message".into()));
    }
    let v = u32::from_be_bytes(buf[*idx..*idx + 4].try_into().unwrap());
    *idx += 4;
    Ok(v)
}

#[cfg(all(test, not(target_os = "android")))]
mod connection_tests {
    use super::*;
    use tokio::net::UnixStream;

    fn test_vault() -> (tempfile::TempDir, Arc<Mutex<VaultSession>>) {
        let dir = tempfile::tempdir().unwrap();
        let vault = VaultSession::new_at(dir.path().to_path_buf());
        (dir, Arc::new(Mutex::new(vault)))
    }

    fn normal_test_connection(
        vault: Arc<Mutex<VaultSession>>,
        first: Vec<u8>,
    ) -> (UnixStream, tokio::task::JoinHandle<Result<()>>) {
        let (mut server, client) = UnixStream::pair().unwrap();
        let task = tokio::spawn(async move {
            normal_connection(&mut server, vault, None, Some(first)).await
        });
        (client, task)
    }

    fn extension_request() -> Vec<u8> {
        let name = b"session-bind@openssh.com";
        let mut request = vec![27]; // SSH_AGENTC_EXTENSION
        request.extend_from_slice(&(name.len() as u32).to_be_bytes());
        request.extend_from_slice(name);
        request
    }

    #[tokio::test]
    async fn failed_or_unsupported_requests_keep_short_idle_timeout() {
        for first in [
            vec![255],
            vec![SSH_AGENTC_REQUEST_IDENTITIES, 0],
            vec![SSH_AGENTC_REQUEST_IDENTITIES], // 空保险库拒绝，不算握手成功。
            vec![SSH_AGENTC_SIGN_REQUEST],
            extension_request(),
        ] {
            let (_dir, vault) = test_vault();
            let (mut client, task) = normal_test_connection(vault, first);
            assert_eq!(read_message(&mut client, Duration::from_secs(1)).await.unwrap(), Some(vec![SSH_AGENT_FAILURE]));
            tokio::time::pause();
            tokio::time::timeout(SSH_FIRST_HEADER_TIMEOUT + Duration::from_secs(1), task)
                .await.expect("failure enabled the long idle timeout").unwrap().unwrap();
            tokio::time::resume();
        }
    }

    #[tokio::test(start_paused = true)]
    async fn selected_connection_also_has_short_first_header_timeout() {
        let (_dir, vault) = test_vault();
        let (server, _client) = UnixStream::pair().unwrap();
        let git = GitContext {
            repository: String::new(), authorization_scope: String::new(), ssh_path: String::new(),
            ssh_alias: None, authorization_generation: 0, trusted_repository: false,
            manually_signed: Default::default(), signed: Default::default(), audit: None,
            initial_rule: false, selection_source: "manual", matched_rule: None,
        };
        tokio::time::timeout(
            SSH_FIRST_HEADER_TIMEOUT + Duration::from_secs(1),
            selected_connection(server, vault, "unused".into(), "test".into(), git),
        ).await.expect("Git socket used the long timeout before its first request").unwrap();
    }

    #[tokio::test]
    async fn extension_fallback_then_identities_enables_long_idle_timeout() {
        let (dir, vault) = test_vault();
        let material = credpivot_core::bootstrap_vault_dir(dir.path(), "ssh-test-password").unwrap();
        {
            let mut v = vault.lock().await;
            v.apply_settings(credpivot_core::AppSettings::default());
            v.db = Some(credpivot_core::VaultDatabase::open(dir.path(), &material.vmk).unwrap());
            let now = std::time::SystemTime::now().duration_since(std::time::UNIX_EPOCH).unwrap().as_millis() as u64;
            v.local_unlock_policy.last_master_ms = now;
            v.local_unlock_policy.last_unlock_ms = now;
            v.unlocked = true;
            v.touch_activity();
        }
        let (mut client, mut task) = normal_test_connection(vault, extension_request());
        assert_eq!(read_message(&mut client, Duration::from_secs(1)).await.unwrap(), Some(vec![SSH_AGENT_FAILURE]));
        client.write_all(&frame(&[SSH_AGENTC_REQUEST_IDENTITIES])).await.unwrap();
        assert_eq!(read_message(&mut client, Duration::from_secs(1)).await.unwrap(), Some(vec![SSH2_AGENT_IDENTITIES_ANSWER, 0, 0, 0, 0]));
        tokio::time::pause();
        assert!(tokio::time::timeout(SSH_FIRST_HEADER_TIMEOUT + Duration::from_secs(1), &mut task).await.is_err());
        tokio::time::timeout(SSH_IDLE_TIMEOUT, task).await.unwrap().unwrap().unwrap();
    }

    #[tokio::test]
    async fn rejected_git_helper_receives_upgrade_error_without_parsing_or_vault_lock() {
        let (_dir, vault) = test_vault();
        let _busy = vault.lock().await;
        let (mut server, mut client) = UnixStream::pair().unwrap();
        let mut request = crate::git_ssh::SELECT_PREFIX.to_vec();
        request.extend_from_slice(b"not valid JSON");
        client.write_all(&frame(&request)).await.unwrap();
        tokio::time::timeout(
            Duration::from_secs(1),
            dispatch_ssh_connection(&mut server, vault.clone(), Err(AgentError::PeerDenied("outdated".into()))),
        ).await.unwrap().unwrap();
        let response = read_message(&mut client, Duration::from_secs(1)).await.unwrap().unwrap();
        assert_eq!(serde_json::from_slice::<serde_json::Value>(&response).unwrap(), serde_json::json!({"error": "helper_outdated"}));
    }

    #[tokio::test]
    async fn untrusted_control_requests_and_rejected_helpers_cannot_enter_business_handlers() {
        let (_dir, vault) = test_vault();
        let _busy = vault.lock().await;
        for (request, rejected_helper) in [
            (crate::git_ssh::SELECT_PREFIX.to_vec(), false),
            (crate::git_checkout::CHECKOUT_PREFIX.to_vec(), false),
            (vec![SSH_AGENTC_REQUEST_IDENTITIES], true),
        ] {
            let (mut server, mut client) = UnixStream::pair().unwrap();
            client.write_all(&frame(&request)).await.unwrap();
            let authentication = if rejected_helper {
                Err(AgentError::PeerDenied("untrusted".into()))
            } else {
                Ok(None)
            };
            tokio::time::timeout(
                Duration::from_secs(1),
                dispatch_ssh_connection(&mut server, vault.clone(), authentication),
            ).await.unwrap().unwrap();
            if request.starts_with(crate::git_ssh::SELECT_PREFIX) {
                let response = read_message(&mut client, Duration::from_secs(1)).await.unwrap().unwrap();
                assert_eq!(serde_json::from_slice::<serde_json::Value>(&response).unwrap(),
                    serde_json::json!({"error": "helper_outdated"}));
            }
            drop(server);
            let mut response = [0; 1];
            assert_eq!(client.read(&mut response).await.unwrap(), 0);
        }
    }

    #[tokio::test(start_paused = true)]
    async fn rejected_git_helper_has_bounded_wait_for_missing_or_partial_request() {
        for partial in [false, true] {
            let (_dir, vault) = test_vault();
            let (mut server, mut client) = UnixStream::pair().unwrap();
            if partial {
                client.write_all(&100u32.to_be_bytes()).await.unwrap();
                client.write_all(crate::git_ssh::SELECT_PREFIX).await.unwrap();
            }
            tokio::time::timeout(
                SSH_FIRST_HEADER_TIMEOUT + Duration::from_secs(1),
                dispatch_ssh_connection(&mut server, vault, Err(AgentError::PeerDenied("outdated".into()))),
            ).await.expect("rejection waited beyond the short deadline").unwrap();
        }
    }
}
