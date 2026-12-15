use crate::extension_gate::{clear_persisted_extension_gate, extension_gate_idle_secs};
use crate::error::AgentError;
#[cfg(not(target_os = "android"))]
use crate::error::Result;
use crate::passkey::OriginWarning;
#[cfg(not(target_os = "android"))]
use crate::peer_auth::authenticate_peer_token;
use crate::peer_auth::{PeerAuthConfig, PeerKind};
#[cfg(target_os = "macos")]
use crate::peer_auth::connected_peer;
use crate::ssh_session::{prepare_session, consume_askpass_secret, SSH_SESSION_TTL_MS};
use crate::ssh_session::SshSessionGrant;
#[cfg(not(target_os = "android"))]
use crate::session_guard::expire_idle_session;
use crate::protocol::{AgentRequest, AgentResponse, BrowserKind, BrowserSession};
use crate::vault_session::{FillGrant, VaultSession};
use credpivot_core::passkey::BrowserRequest;
use serde_json::{json, Value};
use std::collections::HashMap;
use std::sync::Arc;
use std::time::{Duration, Instant, SystemTime, UNIX_EPOCH};
#[cfg(not(target_os = "android"))]
use tokio::io::{AsyncReadExt, AsyncWriteExt};
#[cfg(not(target_os = "android"))]
use tokio::net::UnixListener;
use tokio::sync::Mutex;
#[cfg(not(target_os = "android"))]
use tokio::sync::Semaphore;

const FILL_TTL_MS: u128 = 60_000;
const EXTENSION_GATE_REQUEST_TTL_MS: u128 = 120_000;
#[cfg(not(target_os = "android"))]
const IPC_MAX_CONNECTIONS: usize = 32;
#[cfg(not(target_os = "android"))]
const IPC_HEADER_TIMEOUT: Duration = Duration::from_secs(5);
#[cfg(not(target_os = "android"))]
const IPC_BODY_TIMEOUT: Duration = Duration::from_secs(10);
#[cfg(not(target_os = "android"))]
const IPC_WRITE_TIMEOUT: Duration = Duration::from_secs(10);
#[cfg(not(target_os = "android"))]
const IPC_MAX_BODY: usize = 4 * 1024 * 1024;

/// 已确认的调用方。套接字身份由一次认证给出，不再同时用多个布尔值表示。
#[derive(Debug, Clone, Copy, PartialEq, Eq)]
pub struct RequestPeerContext {
    pub kind: PeerKind,
    pub browser_session: Option<BrowserSession>,
}

impl RequestPeerContext {
    /// 进程内 App FFI。这种身份不能从 Unix socket 获得。
    pub fn app() -> Self {
        Self { kind: PeerKind::App, browser_session: None }
    }

    pub fn is_app(self) -> bool {
        self.kind == PeerKind::App
    }

    pub fn is_native_host(self) -> bool {
        self.kind == PeerKind::NativeHost
    }

    pub fn is_askpass(self) -> bool {
        self.kind == PeerKind::Askpass
    }
}

pub struct ExtensionGate {
    expires_ms: u128,
    last_native_ms: u128,
}

pub struct IpcState {
    pub vault: Arc<Mutex<VaultSession>>,
    pub pending_fills: HashMap<String, FillGrant>,
    pub pending_ssh_sessions: HashMap<String, SshSessionGrant>,
    pub peer_auth: PeerAuthConfig,
    /// 各浏览器会话独立授权、续期；锁库时统一撤销。
    pub extension_gates: HashMap<BrowserSession, ExtensionGate>,
    pub extension_gate_pending_session: Option<BrowserSession>,
    pub shutting_down: bool,
}

fn extension_gate_active(st: &IpcState, session: Option<BrowserSession>) -> bool {
    session.and_then(|id| st.extension_gates.get(&id))
        .is_some_and(|gate| now_ms() <= gate.expires_ms)
}

pub fn revoke_extension_gate(st: &mut IpcState) {
    st.extension_gates.clear();
    st.extension_gate_pending_session = None;
    st.pending_fills.clear();
    clear_persisted_extension_gate();
    let _ = crate::paths::clear_extension_gate_pending();
}

async fn revoke_browser_gate(st: &mut IpcState, browser: BrowserKind) {
    st.extension_gates.retain(|session, _| session.browser != browser);
    st.pending_fills.retain(|_, grant| !grant.browser_session.is_some_and(|session| session.browser == browser));
    if st.extension_gate_pending_session.is_some_and(|session| session.browser == browser) {
        st.extension_gate_pending_session = None;
        let _ = crate::paths::clear_extension_gate_pending();
    }
    let mut vault = st.vault.lock().await;
    vault.passkey_requests.retain(|request| request.session.browser != browser);
    vault.browser_mfa_requests.0.retain(|_, request| request.session.browser != browser);
    crate::browser_clipboard::clear_pending(browser);
}

fn extension_gate_pending_request(st: &IpcState, allow_expired: bool) -> Option<(BrowserSession, uuid::Uuid)> {
    let data = std::fs::read(crate::paths::extension_gate_pending_path()).ok()?;
    let value: serde_json::Value = serde_json::from_slice(&data).ok()?;
    let session = uuid::Uuid::parse_str(value["session_id"].as_str()?).ok()?;
    let request = uuid::Uuid::parse_str(value["request_id"].as_str()?).ok()?;
    if !allow_expired {
        let created = value["created_ms"].as_u64()? as u128;
        let age = now_ms().checked_sub(created)?;
        if age > EXTENSION_GATE_REQUEST_TTL_MS { return None; }
    }
    st.extension_gate_pending_session.filter(|pending| pending.id == session).map(|pending| (pending, request))
}

fn request_extension_gate(st: &mut IpcState, session: BrowserSession, request: uuid::Uuid, manual: bool) -> std::io::Result<bool> {
    // 系统验证只处理一个请求；相同请求可重入，其他请求必须等待，不能替换正在显示的弹窗。
    if let Some(pending) = extension_gate_pending_request(st, false) {
        return Ok(pending == (session, request));
    }
    crate::paths::ensure_runtime_dir()?;
    // 请求标识防止迟到的取消或验证结果影响同一浏览器刚发起的新请求。
    let pending = json!({
        "session_id": session.id.to_string(),
        "request_id": request.to_string(),
        "created_ms": now_ms(),
        "manual": manual,
    });
    std::fs::write(crate::paths::extension_gate_pending_path(), pending.to_string())?;
    st.extension_gate_pending_session = Some(session);
    Ok(true)
}

fn maybe_expire_extension_gate_idle(st: &mut IpcState) {
    let now = now_ms();
    let idle_ms = extension_gate_idle_secs() as u128 * 1000;
    st.extension_gates.retain(|_, gate|
        now <= gate.expires_ms && now.saturating_sub(gate.last_native_ms) <= idle_ms);
    let gates = &st.extension_gates;
    st.pending_fills.retain(|_, grant| grant.expires_at_ms > now &&
        grant.browser_session.map_or(true, |id| gates.contains_key(&id)));
}

fn grant_extension_gate(st: &mut IpcState, session: BrowserSession, ttl_secs: u64) {
    let ttl = ttl_secs.max(1);
    let now = now_ms();
    st.extension_gates.insert(session, ExtensionGate {
        expires_ms: now + ttl as u128 * 1000,
        last_native_ms: now,
    });
    st.extension_gate_pending_session = None;
}

fn touch_extension_gate_native_activity(st: &mut IpcState, session: Option<BrowserSession>) {
    if !extension_gate_active(st, session) {
        return;
    }
    let Some(gate) = session.and_then(|id| st.extension_gates.get_mut(&id)) else { return; };
    gate.last_native_ms = now_ms();
    let extend = gate.last_native_ms + extension_gate_idle_secs() as u128 * 1000;
    if extend > gate.expires_ms {
        gate.expires_ms = extend;
    }
}

pub fn load_extension_gate_into_state(st: &mut IpcState) {
    // App/Agent 重启后不恢复旧授权；磁盘上只允许保留待确认标记。
    revoke_extension_gate(st);
}

fn native_host_request_allowed(req: &AgentRequest) -> bool {
    matches!(req, AgentRequest::Ping | AgentRequest::Status | AgentRequest::ExtensionConnect { .. }
        | AgentRequest::ExtensionGateCancel { .. }
        | AgentRequest::CredentialSave { .. } | AgentRequest::CredentialSuggest { .. }
        | AgentRequest::BrowserPartitions | AgentRequest::BrowserMfaAccounts { .. }
        | AgentRequest::BrowserCredentialUpdate { .. } | AgentRequest::BrowserCredentialPasswordCheck { .. }
        | AgentRequest::BrowserTotpCode { .. } | AgentRequest::BrowserMfaSuggest { .. }
        | AgentRequest::CredentialFillPrepare { .. } | AgentRequest::CredentialFillConsume { .. }
        | AgentRequest::PasskeyBegin { .. } | AgentRequest::PasskeyPoll { .. } | AgentRequest::PasskeyCancel { .. }
        | AgentRequest::PasskeySitesReport { .. } | AgentRequest::BrowserSettingsSync { .. }
        | AgentRequest::BrowserClipboardCopy { .. } | AgentRequest::BrowserClipboardStatus { .. }
        | AgentRequest::BrowserMfaBegin { .. } | AgentRequest::BrowserMfaPoll { .. } | AgentRequest::BrowserMfaCancel { .. }
        | AgentRequest::CancelRequest { .. })
}

fn req_requires_extension_gate(req: &AgentRequest) -> bool {
    matches!(
        req,
        AgentRequest::CredentialSave { .. }
            | AgentRequest::PasskeyBegin { .. } | AgentRequest::PasskeyPoll { .. }
            | AgentRequest::BrowserMfaBegin { .. } | AgentRequest::BrowserMfaPoll { .. }
            | AgentRequest::BrowserCredentialUpdate { .. } | AgentRequest::BrowserCredentialPasswordCheck { .. }
            | AgentRequest::BrowserTotpCode { .. } | AgentRequest::BrowserMfaSuggest { .. }
            | AgentRequest::BrowserPartitions | AgentRequest::BrowserMfaAccounts { .. }
            | AgentRequest::CredentialSuggest { .. }
            | AgentRequest::CredentialFillPrepare { .. }
            | AgentRequest::CredentialFillConsume { .. }
            | AgentRequest::CredentialGet { .. }
            | AgentRequest::TotpCode { .. }
    )
}

#[cfg(not(target_os = "android"))]
pub async fn serve_ipc(listener: UnixListener, state: Arc<Mutex<IpcState>>) -> Result<()> {
    // 认证配置在运行期间不变；只在监听循环开始前读取，不能让业务锁延迟身份采样。
    let cfg = Arc::new(state.lock().await.peer_auth.clone());
    let limit = Arc::new(Semaphore::new(IPC_MAX_CONNECTIONS));
    loop {
        let mut stream = crate::runtime::accept_connection(&listener, "ipc").await;
        // accept 后同步固定身份，在此之前不得 spawn、await 或等待业务锁。
        let identity = socket_identity(&stream);
        let permit = match limit.clone().try_acquire_owned() {
            Ok(permit) => permit,
            Err(_) => {
                crate::diagnostics::warn("ipc", "connection limit reached");
                drop(stream);
                continue;
            }
        };
        let state = state.clone();
        let cfg = cfg.clone();
        tokio::spawn(async move {
            let _permit = permit;
            if handle_ipc_connection(&mut stream, state, &cfg, identity).await.is_err() {
                crate::diagnostics::debug("ipc", "connection ended with transport or protocol error");
            }
        });
    }
}

#[cfg(not(target_os = "android"))]
async fn handle_ipc_connection(
    stream: &mut tokio::net::UnixStream,
    state: Arc<Mutex<IpcState>>,
    cfg: &PeerAuthConfig,
    identity: Result<(u32, [u8; 32])>,
) -> Result<()> {
    // 只使用 accept 后固定的身份；身份未确认前不读取业务状态或解析请求。
    let (peer_pid, audit_token) = match identity {
        Ok(identity) => identity,
        Err(error) => return reject_unauthenticated(stream, "peer_denied", error.to_string()).await,
    };
    let kind = match authenticate_peer_token(peer_pid, Some(&audit_token), cfg) {
        Ok(kind) => kind,
        Err(error) => {
            let code = if matches!(&error, AgentError::PeerDenied(reason) if reason == "native-host is outdated; reconnect to the installed version") {
                "host_outdated"
            } else {
                "peer_denied"
            };
            return reject_unauthenticated(stream, code, error.to_string()).await;
        }
    };
    let buf = read_ipc_body(stream).await?;
    let req: AgentRequest = serde_json::from_slice(&buf)
        .map_err(|e| AgentError::Protocol(e.to_string()))?;

    if kind == PeerKind::TerminalConnect {
        let AgentRequest::TerminalConnect { vault_id, connection_id } = req else {
            return write_ipc_response(stream, AgentResponse::err(
                "forbidden",
                "终端连接组件只能发起连接请求",
            )).await;
        };
        expire_idle_session(&state).await;
        return crate::terminal_connect::serve(stream, state, &vault_id, &connection_id).await;
    }
    if !matches!(kind, PeerKind::NativeHost | PeerKind::Askpass) {
        return write_ipc_response(stream, AgentResponse::err(
            "peer_denied",
            "peer identity is not allowed on this socket",
        )).await;
    }
    let mut peer = RequestPeerContext { kind, browser_session: None };

    let req = match req {
        AgentRequest::BrowserRequest { browser: Some(browser), session_id, request } if peer.is_native_host() => {
            match uuid::Uuid::parse_str(&session_id) {
                Ok(id) => { peer.browser_session = Some(BrowserSession { browser, id }); *request }
                Err(_) => return write_ipc_response(stream, AgentResponse::err("bad_args", "invalid browser session")).await,
            }
        }
        AgentRequest::BrowserRequest { browser: None, .. } if peer.is_native_host() =>
            return write_ipc_response(stream, AgentResponse::err("host_outdated", "update the Native Host")).await,
        req if !peer.is_native_host() => req,
        _ => return write_ipc_response(stream, AgentResponse::err("protocol_mismatch", "reload the updated CredPivot extension")).await,
    };

    if !req.is_read_only_vault_check() {
        expire_idle_session(&state).await;
    }
    #[cfg(not(target_os = "android"))]
    if req.is_ssh_auth_log() {
        let resp = ssh_auth_log_response(&state, peer.is_app()).await;
        return write_ipc_response(stream, resp).await;
    }
    let resp = {
        let mut st = state.lock().await;
        handle_request(&mut st, req, peer).await
    };

    write_ipc_response(stream, resp).await
}

#[cfg(not(target_os = "android"))]
pub(crate) async fn write_ipc_response(
    stream: &mut tokio::net::UnixStream,
    resp: AgentResponse,
) -> Result<()> {
    let body = serde_json::to_vec(&resp).map_err(|e| AgentError::Protocol(e.to_string()))?;
    let frame_len = (body.len() as u32).to_le_bytes();
    let deadline = tokio::time::Instant::now() + IPC_WRITE_TIMEOUT;
    write_ipc_chunk(stream, &frame_len, deadline).await?;
    write_ipc_chunk(stream, &body, deadline).await
}

#[cfg(not(target_os = "android"))]
async fn write_ipc_chunk(
    stream: &mut tokio::net::UnixStream,
    bytes: &[u8],
    deadline: tokio::time::Instant,
) -> Result<()> {
    match tokio::time::timeout_at(deadline, stream.write_all(bytes)).await {
        Ok(Ok(())) => Ok(()),
        Ok(Err(error)) => Err(error.into()),
        Err(_) => Err(AgentError::Protocol("ipc write timeout".into())),
    }
}

#[cfg(not(target_os = "android"))]
async fn read_ipc_body(stream: &mut tokio::net::UnixStream) -> Result<Vec<u8>> {
    let mut len_buf = [0u8; 4];
    match tokio::time::timeout(IPC_HEADER_TIMEOUT, stream.read_exact(&mut len_buf)).await {
        Ok(Ok(_)) => {}
        Ok(Err(error)) => return Err(error.into()),
        Err(_) => return Err(AgentError::Protocol("ipc header timeout".into())),
    }
    let len = u32::from_le_bytes(len_buf) as usize;
    if len > IPC_MAX_BODY {
        return Err(AgentError::Protocol("ipc message too large".into()));
    }
    let mut buf = vec![0u8; len];
    match tokio::time::timeout(IPC_BODY_TIMEOUT, stream.read_exact(&mut buf)).await {
        Ok(Ok(_)) => Ok(buf),
        Ok(Err(error)) => Err(error.into()),
        Err(_) => Err(AgentError::Protocol("ipc body timeout".into())),
    }
}

#[cfg(not(target_os = "android"))]
async fn reject_unauthenticated(
    stream: &mut tokio::net::UnixStream,
    code: &str,
    message: String,
) -> Result<()> {
    let _ = tokio::time::timeout(IPC_HEADER_TIMEOUT, discard_ipc_frame(stream)).await;
    write_ipc_response(stream, AgentResponse::err(code, message)).await
}

#[cfg(not(target_os = "android"))]
async fn discard_ipc_frame(stream: &mut tokio::net::UnixStream) -> Result<()> {
    let _ = read_ipc_body(stream).await?;
    Ok(())
}

#[cfg(not(target_os = "android"))]
pub(crate) async fn ssh_auth_log_response(state: &Arc<Mutex<IpcState>>, from_app: bool) -> AgentResponse {
    if !from_app {
        return AgentResponse::err("forbidden", "ssh authorization log is App-only");
    }
    let vault = {
        let st = state.lock().await;
        if st.shutting_down {
            return AgentResponse::err("shutting_down", "agent is shutting down");
        }
        st.vault.clone()
    };
    read_ssh_auth_log(&vault).await
}

#[cfg(not(target_os = "android"))]
async fn read_ssh_auth_log(vault: &Mutex<VaultSession>) -> AgentResponse {
    let (vault_id, lock_generation) = {
        let v = vault.lock().await;
        let Some(db) = v.db.as_ref().filter(|_| v.unlocked) else {
            return AgentResponse::err("locked", "vault locked");
        };
        (db.vault_id(), crate::paths::read_vault_lock_generation())
    };
    let records = tokio::task::spawn_blocking(move || crate::ssh_auth_log::list(vault_id)).await;
    let v = vault.lock().await;
    if !v.unlocked {
        return AgentResponse::err("locked", "vault locked");
    }
    if v.db.as_ref().map(|db| db.vault_id()) != Some(vault_id)
        || crate::paths::read_vault_lock_generation() != lock_generation
    {
        return AgentResponse::err("conflict", "vault changed");
    }
    drop(v);
    match records {
        Ok(Ok(items)) => AgentResponse::ok(json!({"items": items})),
        Ok(Err(_)) | Err(_) => {
            // 系统错误原文可能含本机路径，界面只使用固定说明。
            crate::diagnostics::warn("ssh_auth", "authorization records were not read");
            AgentResponse::err("vault", "ssh.authLog.failed")
        }
    }
}

impl crate::protocol::AndroidSaveVault {
    fn matches(&self, vault: &VaultSession) -> bool {
        vault.vault_dir == self.path && vault.db.as_ref().is_some_and(|db| db.vault_id() == self.id)
    }
}

fn android_save_vault_changed() -> AgentResponse {
    AgentResponse::err("vault_changed", "保险库已切换，请重新发起保存")
}

fn vault_directory_failure(operation: &'static str, code: &'static str) -> AgentResponse {
    crate::diagnostics::error(operation, code);
    let message = match code {
        "vault_target_not_empty" => "vault.errors.chooseEmptyDirectory".into(),
        "vault_target_parent_permission" => "vault.errors.targetParentPermission".into(),
        _ => format!("vault.directory.{code}"),
    };
    AgentResponse::err(code, message)
}

pub async fn handle_request(
    st: &mut IpcState,
    req: AgentRequest,
    peer: RequestPeerContext,
) -> AgentResponse {
    // 在解包、触发恢复点或访问保险库之前拒绝未知身份和越权请求。
    match peer.kind {
        PeerKind::App => {}
        PeerKind::NativeHost if native_host_request_allowed(&req) => {}
        PeerKind::Askpass if matches!(&req, AgentRequest::SshAskpass { .. }) => {}
        _ => return AgentResponse::err("forbidden", "peer cannot invoke this agent operation"),
    }
    if peer.is_native_host() {
        let Some(session) = peer.browser_session else {
            return AgentResponse::err("protocol_mismatch", "browser session required");
        };
        if crate::extension_gate::browser_integration_paused(session.browser).unwrap_or(true) {
            return AgentResponse::err("browser_integration_disabled", "CredPivot 已暂停浏览器连接，请在 Mac App 中开启");
        }
    }
    let (req, sync_generation) = match req {
        AgentRequest::SyncSessionWork { generation, request } if peer.is_app() &&
            matches!(&*request, AgentRequest::SyncPrepare {..} | AgentRequest::SyncApply {..}
                | AgentRequest::SyncBackupForPlan {..} | AgentRequest::SyncApplyPrepared {..}) => (*request, Some(generation)),
        AgentRequest::SyncSessionWork { .. } | AgentRequest::SyncBackupForPlan { .. }
        | AgentRequest::SyncApplyPrepared { .. } => return AgentResponse::err("forbidden", "session-bound sync worker required"),
        request => (request,None),
    };
    let (req, partition, save_vault) = match req {
        AgentRequest::PartitionRequest { partition_id, request } => {
            if !peer.is_app() { return AgentResponse::err("forbidden","partition scope is App-only"); }
            // These operations bind the whole vault/session, never a partition. Reject them
            // here as well: unwrapping must not bypass the outer session-work gate above.
            if matches!(&*request, AgentRequest::SyncSessionWork { .. }
                | AgentRequest::SyncBackupForPlan { .. } | AgentRequest::SyncApplyPrepared { .. }) {
                return AgentResponse::err("forbidden", "session-bound sync cannot be partition-wrapped");
            }
            (*request, Some(partition_id), None)
        }
        AgentRequest::AndroidPasswordSave { vault, partition_id, request } => {
            if !cfg!(target_os = "android") || !peer.is_app() {
                return AgentResponse::err("forbidden", "Android system save is App-only");
            }
            let allowed = match request.as_ref() {
                AgentRequest::VaultManage { action: credpivot_core::VaultAction::PartitionList }
                | AgentRequest::CredentialSuggest { .. } => partition_id.is_none(),
                AgentRequest::CredentialGroupList { scope } => partition_id.is_some() && scope == "login",
                AgentRequest::CredentialList { .. }
                | AgentRequest::AppAutofillLogin { expected_revision: None, .. }
                | AgentRequest::AppCredentialPasswordUpdate { .. } => partition_id.is_some(),
                AgentRequest::CredentialSave { request_id, .. } => {
                    partition_id.is_some() && request_id.starts_with("android-system-save:")
                }
                _ => false,
            };
            if !allowed { return AgentResponse::err("bad_args", "invalid Android system save request"); }
            (*request, partition_id, Some(vault))
        }
        request => (request, None, None),
    };
    if partition.is_some() || save_vault.is_some() {
        let v = st.vault.lock().await;
        if !v.unlocked { return AgentResponse::err("locked", "vault locked"); }
        let Some(db) = v.db.as_ref() else { return AgentResponse::err("locked", "database not attached"); };
        if save_vault.as_ref().is_some_and(|expected| !expected.matches(&v)) {
            return android_save_vault_changed();
        }
        if let Some(partition) = partition.as_deref() {
            if let Err(e) = credpivot_core::partitions::require(db.conn(), partition) {
                return AgentResponse::err("vault", e.to_string().trim_start_matches("invalid format: "));
            }
        }
    }
    let moving_partition=matches!(&req,AgentRequest::VaultManage {action:credpivot_core::VaultAction::PartitionMoveApply {..}});
    let operation = req.operation();
    {
        let mut vault = st.vault.lock().await;
        if vault.bootstrap_plan.as_ref().is_some_and(|p|p.expired()) { vault.bootstrap_plan = None; }
    }
    crate::diagnostics::debug(operation, "request started");
    let mutates = matches!(&req,
        AgentRequest::CredentialSave { .. } | AgentRequest::CredentialUpdate { .. } | AgentRequest::BrowserCredentialUpdate { .. } | AgentRequest::AppCredentialPasswordUpdate { .. }
        | AgentRequest::CredentialTrash { .. } | AgentRequest::TotpCreate { .. } | AgentRequest::ImportBitwarden { .. }
        | AgentRequest::SshKeyGenerate { .. } | AgentRequest::SshSelectKey { .. }
        | AgentRequest::RecoveryCodesCreate { .. } | AgentRequest::RecoveryCodesUpdate { .. }
        | AgentRequest::ServerProfileCreate { .. } | AgentRequest::ServerProfileUpdate { .. })
        || matches!(&req, AgentRequest::AppPasskey { kind, complete: true, .. } if kind == "create")
        || matches!(&req, AgentRequest::BrowserMfaResolve { approved: true, .. })
        || matches!(&req, AgentRequest::CredentialGroupCreate { .. }
            | AgentRequest::CredentialGroupDelete { .. } | AgentRequest::CredentialItemSetGroup { .. })
        || matches!(&req,AgentRequest::VaultManage { action } if matches!(action,
            credpivot_core::VaultAction::ItemDetailsSave { .. } | credpivot_core::VaultAction::TotpUpdate { .. }
            | credpivot_core::VaultAction::CandidateCreate { .. } | credpivot_core::VaultAction::CandidateActivate { .. }
            | credpivot_core::VaultAction::CandidateDiscard { .. } | credpivot_core::VaultAction::HistoryRestore { .. }
            | credpivot_core::VaultAction::TrashRestore { .. } | credpivot_core::VaultAction::TrashPurge { .. }
            | credpivot_core::VaultAction::NoteCreate { .. } | credpivot_core::VaultAction::BitwardenImport { .. }
            | credpivot_core::VaultAction::GoogleImport { .. } | credpivot_core::VaultAction::ItemsBatch { .. }
            | credpivot_core::VaultAction::LoginMergeApply { .. }
            | credpivot_core::VaultAction::SshImport { .. } | credpivot_core::VaultAction::RecoveryEntryUse { .. }
            | credpivot_core::VaultAction::PartitionCreate {..} | credpivot_core::VaultAction::PartitionRename {..}
            | credpivot_core::VaultAction::PartitionDelete {..} | credpivot_core::VaultAction::PartitionReorder {..}
            | credpivot_core::VaultAction::PartitionMoveApply {..} | credpivot_core::VaultAction::GroupRename {..}));
    let mut response = handle_request_inner(st, req, peer, partition.as_deref(), save_vault.as_ref(), sync_generation).await;
    if let AgentResponse::Ok {payload,..}=&mut response {
        let v=st.vault.lock().await;
        if let Some(db)=v.db.as_ref() {
            if let Err(e)=credpivot_core::partitions::annotate(db.conn(),payload,partition.as_deref()) {
                response=AgentResponse::err("vault",e.to_string());
            }
        }
    }
    if mutates && matches!(&response,AgentResponse::Ok { .. }) {
        let mut v = st.vault.lock().await;
        v.data_revision = uuid::Uuid::new_v4().to_string();
        v.ssh_authorization.clear();
        if moving_partition {
            v.sync_plan=None;
            v.passkey_requests.clear();
            v.browser_mfa_requests.clear();
            st.pending_fills.clear();
            st.pending_ssh_sessions.clear();
        }
    }
    if let AgentResponse::Err {message,..}=&mut response {
        let key=message.trim_start_matches("invalid format: ");
        if key.starts_with("partitions.errors.") && key.bytes().all(|c|c.is_ascii_alphanumeric() || c==b'.') { *message=key.to_string(); }
    }
    match &response {
        AgentResponse::Ok { .. } => match operation {
            "credential_save" | "credential_update" | "credential_trash"
            | "import_bitwarden" | "totp_create" | "ssh_key_generate" | "ssh_select_key"
            | "ssh_session_prepare" | "vault_change_password" | "vault_export_ovb"
            | "vault_recover_ovb" | "vault_open_dir" | "restore_point_recover"
            | "vault_migrate" | "vault_security_rebuild" | "recovery_codes_create"
            | "recovery_codes_update" | "server_profile_create" | "server_profile_update"
            | "sync_apply" => {
                crate::diagnostics::info(operation, "operation completed");
            }
            _ => crate::diagnostics::debug(operation, "request completed"),
        },
        AgentResponse::Err { code, message, .. } => {
            // 错误正文可能含用户输入或本地路径，只记录固定分类。
            match code.as_str() {
                // 目录失败在构造响应时已经记录了固定错误码。
                code if code.starts_with("vault_directory_")
                    || matches!(code, "vault_target_not_empty" | "vault_target_parent_permission") => {}
                "locked" => crate::diagnostics::warn(operation, "request rejected: vault locked"),
                "bad_unlock" => crate::diagnostics::warn(operation, "authentication failed"),
                "extension_gate_required" | "auth_required" => {
                    crate::diagnostics::debug(operation, "identity confirmation required");
                }
                "forbidden" | "peer_denied" | "askpass_denied" => {
                    crate::diagnostics::warn(operation, "request denied");
                }
                "bad_args" | "conflict" | "not_found" | "request_gone" => {
                    crate::diagnostics::warn(operation, "request rejected: invalid or stale input");
                }
                "origin_mismatch" | "frame_mismatch" => {
                    crate::diagnostics::warn(operation, "fill context mismatch");
                }
                "restore_point_verify" if message == "restorePoint.verify.passwordRequired" => {}
                "sync_error" => {
                    // 只展开固定错误键，不能把任意异常正文写入日志。
                    let event = match message.as_str() {
                        "sync.errors.localChanged" => "sync preview invalidated by local changes",
                        "sync.errors.previewExpired" => "sync preview missing or expired",
                        "sync.errors.previewValidation" => "sync preview validation failed",
                        "sync.errors.recordSchema" => "sync record schema or value type invalid",
                        "sync.errors.recordConstraint" => "sync record database constraint failed",
                        "sync.errors.invalidDetails" => "sync record details format invalid",
                        "sync.errors.invalidWebsiteRules" => "sync website matching rules invalid",
                        "sync.errors.invalidMfa" => "sync MFA secret or parameters invalid",
                        "sync.errors.invalidMfaSecret" => "sync MFA Base32 secret invalid",
                        "sync.errors.invalidMfaAlgorithm" => "sync MFA algorithm unsupported",
                        "sync.errors.invalidMfaParameters" => "sync MFA digits or period invalid",
                        "sync.errors.invalidKey" => "sync SSH or passkey material invalid",
                        "sync.errors.unresolved" => "sync conflicts unresolved",
                        "sync.errors.relatedCredential" => "sync related credential conflict",
                        "sync.errors.relatedMfa" => "sync related MFA conflict",
                        "sync.errors.relatedGroup" => "sync related group conflict",
                        "sync.errors.readLocal" => "sync local data read failed",
                        "sync.errors.backup" => "sync local backup failed",
                        "sync.errors.archive" => "sync encrypted snapshot creation failed",
                        "sync.errors.applyLocal" => "sync local result commit failed",
                        _ => "sync request failed",
                    };
                    crate::diagnostics::error(operation, event);
                }
                _ => crate::diagnostics::error(operation, "request failed"),
            }
        }
    }
    response
}

async fn handle_request_inner(
    st: &mut IpcState,
    req: AgentRequest,
    peer: RequestPeerContext,
    partition: Option<&str>,
    save_vault: Option<&crate::protocol::AndroidSaveVault>,
    sync_generation: Option<u64>,
) -> AgentResponse {
    if st.shutting_down {
        return AgentResponse::err("shutting_down", "agent is shutting down");
    }
    if matches!(&req, AgentRequest::LocalUnlockPolicySet { .. } | AgentRequest::LocalUnlockMaterial
        | AgentRequest::UnlockLocal { .. } | AgentRequest::VerifyMasterPassword { .. }
        | AgentRequest::SensitiveAuthGrant | AgentRequest::ExtensionGateGrant { .. }
        | AgentRequest::AppSettingsGet | AgentRequest::AppSettingsBackup | AgentRequest::AppSettingsSet { .. }
        | AgentRequest::AppOperation { .. }
        | AgentRequest::BrowserExtensionId { .. } | AgentRequest::BrowserIntegration { .. }
        | AgentRequest::SettingsSyncGet { .. } | AgentRequest::SettingsSyncApply { .. }
        | AgentRequest::SettingsTemplateGet | AgentRequest::SettingsTemplatePreview { .. }
        | AgentRequest::AppAutofillLogin { .. }
        | AgentRequest::SyncPolicyGet { .. } | AgentRequest::SyncPolicySet { .. }
        | AgentRequest::SyncStatus | AgentRequest::SyncUnchanged { .. } | AgentRequest::SyncCompatibilityAccess { .. } | AgentRequest::SyncCheckCompatibility { .. }
        | AgentRequest::SyncVerifyHistory { .. } | AgentRequest::SyncS3HistoryIntent { .. }
        | AgentRequest::SyncControlAuthorize | AgentRequest::SyncCancel | AgentRequest::SyncPrepare { .. } | AgentRequest::SyncResolve { .. }
        | AgentRequest::SyncPreviewPage { .. }
        | AgentRequest::SyncConflictPassword { .. }
        | AgentRequest::SyncGoogleDriveConfigure { .. } | AgentRequest::SyncAwsS3Configure { .. } | AgentRequest::SyncRevisionCloudConfigure{..}
        | AgentRequest::DiagnosticGoogleDriveAuth { .. }
        | AgentRequest::SyncApply { .. } | AgentRequest::SyncBackupForPlan { .. } | AgentRequest::SyncApplyPrepared { .. }
        | AgentRequest::SyncPublishAuthorize { .. } | AgentRequest::SyncAcknowledge { .. } | AgentRequest::SyncDisconnect
        | AgentRequest::SyncBootstrapPrepare { .. } | AgentRequest::SyncBootstrapApply { .. } | AgentRequest::SyncBootstrapActivate { .. } | AgentRequest::SyncBootstrapCancel | AgentRequest::SyncBootstrapFinish { .. }
        | AgentRequest::VaultManage { .. } | AgentRequest::AppCredentialPasswordUpdate { .. } | AgentRequest::AppPasskey { .. }
        | AgentRequest::SshAuthorizationsPending | AgentRequest::SshAuthorizationResolve { .. }
        | AgentRequest::TerminalConnectPending | AgentRequest::TerminalConnectResolve { .. }
        | AgentRequest::PasskeyRequestsPending { .. } | AgentRequest::PasskeyResolve { .. } | AgentRequest::PasskeyList
        | AgentRequest::BrowserMfaPending { .. } | AgentRequest::BrowserMfaResolve { .. }
        | AgentRequest::VaultResetRecoveryKey { .. } | AgentRequest::VaultExportJson { .. }
        | AgentRequest::VaultExportBundle { .. } | AgentRequest::VaultInspectBundle { .. } | AgentRequest::VaultImportBundle { .. }
        | AgentRequest::RestorePointVerify { .. }
        | AgentRequest::VaultImportJson { .. } | AgentRequest::VaultVerifyRecoveryKey { .. } | AgentRequest::VaultOpenDir { .. }
        | AgentRequest::UnlockPassword { .. } | AgentRequest::VaultCreate { .. } | AgentRequest::VaultCreateFromTemplate { .. }
        | AgentRequest::VaultCreateAt { .. }
        | AgentRequest::LocalReset { .. } | AgentRequest::PasskeySitesGet) && !peer.is_app() {
        return AgentResponse::err("forbidden", "authentication control is App-only");
    }
    // 连接、取消及周期状态查询必须保持轻量；恢复点已有独立定时任务，不能挡住验证弹窗。
    if !req.is_read_only_vault_check() && !matches!(&req, AgentRequest::Ping | AgentRequest::Status | AgentRequest::AppOperation { .. } | AgentRequest::SyncStatus | AgentRequest::SyncUnchanged { .. } | AgentRequest::AppSettingsGet
        | AgentRequest::SyncBackupForPlan { .. } | AgentRequest::SyncApplyPrepared { .. }
        | AgentRequest::DiagnosticGoogleDriveAuth { .. }
        | AgentRequest::SyncPolicyGet { .. } | AgentRequest::SyncPolicySet { .. }
        | AgentRequest::SettingsSyncGet { .. } | AgentRequest::SettingsSyncApply { .. } | AgentRequest::BrowserSettingsSync { .. }
        | AgentRequest::BrowserExtensionId { .. } | AgentRequest::BrowserIntegration { .. }
        | AgentRequest::ExtensionConnect { .. } | AgentRequest::ExtensionGateCancel { .. }
        | AgentRequest::ExtensionGateGrant { .. } | AgentRequest::SensitiveAuthGrant
        | AgentRequest::LocalUnlockPolicySet { .. } | AgentRequest::LocalUnlockMaterial
        | AgentRequest::UnlockLocal { .. } | AgentRequest::UnlockPassword { .. }
        | AgentRequest::VerifyMasterPassword { .. }
        | AgentRequest::SyncConflictPassword { .. }
        | AgentRequest::SshAuthorizationsPending | AgentRequest::PasskeyRequestsPending { .. }
        | AgentRequest::PasskeyPoll { .. } | AgentRequest::PasskeyCancel { .. }
        | AgentRequest::TerminalConnectPending | AgentRequest::TerminalConnectResolve { .. }
        | AgentRequest::BrowserMfaPending { .. } | AgentRequest::BrowserMfaPoll { .. } | AgentRequest::BrowserMfaCancel { .. }
        | AgentRequest::LocalReset { .. } | AgentRequest::PasskeySitesReport { .. } | AgentRequest::PasskeySitesGet
        | AgentRequest::BrowserClipboardCopy { .. } | AgentRequest::BrowserClipboardStatus { .. }
        | AgentRequest::BrowserClipboardTake | AgentRequest::BrowserClipboardDone { .. }) {
        let mut v = st.vault.lock().await;
        if v.unlocked {
            let _ = v.try_restore_point_if_due();
        }
    }
    maybe_expire_extension_gate_idle(st);
    let (vault_locked, warning_poll) = {
        let mut v = st.vault.lock().await;
        // 已完成的 MFA 结果保留到领取或请求过期，避免将已经落库的保存误报为取消。
        v.browser_mfa_requests.expire();
        v.browser_mfa_requests.0.retain(|_, p| p.outcome.is_some() || extension_gate_active(st, Some(p.session)));
        v.passkey_requests.retain(|p| p.is_origin_warning() || extension_gate_active(st, Some(p.session)));
        let warning_poll = match &req {
            AgentRequest::PasskeyPoll { request_id, origin } => v.passkey_requests.0.get(request_id).is_some_and(|p|
                p.is_origin_warning() && Some(p.session) == peer.browser_session && p.request.origin() == origin.as_str()),
            _ => false,
        };
        (!v.unlocked, warning_poll)
    };
    if vault_locked {
        st.pending_ssh_sessions.clear();
        if !st.extension_gates.is_empty() { revoke_extension_gate(st); }
    }
    let browser_passkey = if let AgentRequest::PasskeyBegin {
        request_id, kind, origin, options, deadline_ms, related_origins, show_origin_warning, origin_lookup_retryable, ..
    } = &req {
        let Some(session) = peer.browser_session.filter(|_| peer.is_native_host()) else {
            return AgentResponse::err("forbidden", "browser only");
        };
        let Ok(id) = uuid::Uuid::parse_str(request_id) else {
            return AgentResponse::err("bad_args", "invalid request id");
        };
        let max_ms = crate::passkey::REQUEST_TTL.as_millis();
        let max_ms = options["timeout"].as_u64().filter(|&ms| ms > 0)
            .map_or(max_ms, |ms| u128::from(ms).min(max_ms));
        let remaining_ms = deadline_ms.map_or(max_ms, |deadline| u128::from(deadline).saturating_sub(now_ms()).min(max_ms));
        if remaining_ms == 0 {
            return AgentResponse::err("request_gone", "通行密钥请求已取消或过期");
        }
        let deadline = Instant::now() + Duration::from_millis(remaining_ms as u64);
        // 在触发 App 验证前检查来源授权。related_origins 只接受受信 Native Host 转发的扩展结果。
        match credpivot_core::passkey::Request::parse_browser(kind, origin, options, related_origins) {
            Ok(BrowserRequest::Authorized(request)) => Some((session, id, request, deadline)),
            Ok(warning @ BrowserRequest::OriginUnverified { .. }) if *show_origin_warning => {
                let mut v = st.vault.lock().await;
                if Instant::now() >= deadline {
                    return AgentResponse::err("request_gone", "通行密钥请求已取消或过期");
                }
                if !v.passkey_requests.can_insert(request_id) {
                    return AgentResponse::err("busy", "已有通行密钥请求正在处理");
                }
                let reason = if !related_origins.is_empty() {
                    OriginWarning::NotAuthorized
                } else if *origin_lookup_retryable && deadline_ms.is_some() {
                    OriginWarning::LookupFailed
                } else {
                    OriginWarning::DeclarationUnavailable
                };
                v.passkey_requests.insert(request_id.clone(), warning, session, None, None, Some(reason), deadline);
                crate::diagnostics::debug("passkey", "origin warning pending");
                return AgentResponse::ok(json!({"state":"pending"}));
            }
            Ok(BrowserRequest::OriginUnverified { .. }) | Err(_) => {
                if !related_origins.is_empty() {
                    crate::diagnostics::debug("passkey", "related origin request failed validation");
                }
                return AgentResponse::ok(json!({"state":"fallback","fallback_reason":"request_validation_failed"}));
            }
        }
    } else {
        None
    };
    let bump_gate_activity = peer.is_native_host() && req_requires_extension_gate(&req) && !warning_poll;
    if bump_gate_activity {
        if !extension_gate_active(st, peer.browser_session) {
            // 读取列表、轮询和取密失败都不能重新唤起指纹；只有显式连接或新建通行密钥请求可以。
            if let Some((session, request_id, _, deadline)) = &browser_passkey {
                if Instant::now() >= *deadline {
                    return AgentResponse::err("request_gone", "通行密钥请求已取消或过期");
                }
                match request_extension_gate(st, *session, *request_id, false) {
                    Ok(true) => {}
                    Ok(false) => return AgentResponse::err("extension_gate_busy", "已有浏览器验证请求正在处理中，请完成或取消后重试"),
                    Err(_) => return AgentResponse::err("auth_request_failed", "无法建立浏览器验证请求，请重试"),
                }
            }
            return AgentResponse::err(
                "extension_gate_required",
                "请在 CredPivot App 中完成指纹确认后重试",
            );
        }
    }
    if peer.is_app() && (matches!(&req,
        AgentRequest::CredentialGet { .. } | AgentRequest::CredentialUpdate { .. } | AgentRequest::AppCredentialPasswordUpdate { .. } | AgentRequest::AppPasskey { complete: true, .. }
        | AgentRequest::AppAutofillLogin { expected_revision: Some(_), .. }
        | AgentRequest::CredentialTrash { .. }
        | AgentRequest::TotpReveal { .. } | AgentRequest::RecoveryCodesGet { .. }
        | AgentRequest::RecoveryCodesUpdate { .. }
        | AgentRequest::ServerProfileUpdate { .. } | AgentRequest::SshSessionPrepare { .. }
        | AgentRequest::ImportBitwarden { .. } | AgentRequest::RestorePointRecover { .. }
        | AgentRequest::VaultMigrate { .. } | AgentRequest::VaultSecurityRebuild { .. })
        || matches!(&req, AgentRequest::VaultManage { action } if action.requires_sensitive_auth())) {
        let mut v = st.vault.lock().await;
        if !v.unlocked { return AgentResponse::err("locked", "vault locked"); }
        if !v.authorize_sensitive_operation() { return AgentResponse::err("auth_required", "identity verification required"); }
    }
    let resp = match req {
        request @ (AgentRequest::BrowserClipboardCopy { .. } | AgentRequest::BrowserClipboardStatus { .. }
            | AgentRequest::BrowserClipboardTake | AgentRequest::BrowserClipboardDone { .. }) =>
            crate::browser_clipboard::handle(request, peer),
        AgentRequest::SyncSessionWork { .. } | AgentRequest::PartitionRequest { .. } | AgentRequest::AndroidPasswordSave { .. } =>
            AgentResponse::err("bad_args", "nested partition scope is not supported"),
        request @ (AgentRequest::SyncBootstrapPrepare { .. } | AgentRequest::SyncBootstrapApply { .. } | AgentRequest::SyncBootstrapActivate { .. } | AgentRequest::SyncBootstrapCancel | AgentRequest::SyncBootstrapFinish { .. }
            | AgentRequest::SyncStatus | AgentRequest::SyncUnchanged { .. } | AgentRequest::SyncCompatibilityAccess { .. } | AgentRequest::SyncCheckCompatibility { .. }
            | AgentRequest::SyncVerifyHistory { .. } | AgentRequest::SyncS3HistoryIntent { .. }
            | AgentRequest::SyncControlAuthorize | AgentRequest::SyncCancel | AgentRequest::SyncPrepare { .. } | AgentRequest::SyncResolve { .. }
            | AgentRequest::SyncPreviewPage { .. }
            | AgentRequest::SyncConflictPassword { .. }
            | AgentRequest::SyncGoogleDriveConfigure { .. } | AgentRequest::SyncAwsS3Configure { .. } | AgentRequest::SyncRevisionCloudConfigure{..}
            | AgentRequest::SyncApply { .. } | AgentRequest::SyncApplyPrepared { .. } | AgentRequest::SyncBackupForPlan { .. }
            | AgentRequest::SyncPublishAuthorize { .. } | AgentRequest::SyncAcknowledge { .. } | AgentRequest::SyncDisconnect) => {
            let applies=matches!(&request,AgentRequest::SyncApply { .. } | AgentRequest::SyncApplyPrepared { .. });
            let needs_sample=applies || matches!(&request,AgentRequest::SyncBackupForPlan {..});
            let reveals=matches!(&request,AgentRequest::SyncConflictPassword { .. });
            let mut vault=st.vault.lock().await;
            if sync_generation.is_some_and(|g|!vault.unlocked || crate::paths::read_vault_lock_generation() != g) {
                return AgentResponse::err("locked", "stale sync session");
            }
            let mut backup_sample = None;
            let observe = if needs_sample && peer.is_app() { Some(&mut backup_sample) } else { None };
            let result=crate::sync::handle_observed(&mut vault,request,observe);
            let locked = !vault.unlocked;
            drop(vault);
            if result.as_ref().is_ok_and(|payload| payload["bootstrap_activated"] == true) {
                revoke_extension_gate(st); st.pending_fills.clear(); st.pending_ssh_sessions.clear();
            }
            if result.as_ref().is_ok_and(|payload| payload["template_applied"] == true) {
                revoke_extension_gate(st);
                st.pending_ssh_sessions.clear();
            }
            // 切换后的会话刷新失败会锁定；错误响应也必须清除切换前的浏览器/SSH 授权。
            if (locked && (applies || reveals)) || (applies && result.as_ref().is_ok_and(|p|p["changed"]==true)) {
                st.pending_fills.clear(); st.pending_ssh_sessions.clear();
                if locked || result.as_ref().is_ok_and(|p|p["vault_switched"]==true) { revoke_extension_gate(st); }
            }
            let mut reply = match result {
                Ok(payload)=>AgentResponse::ok(payload),
                Err(AgentError::Locked)=>AgentResponse::err("locked","vault locked"),
                Err(AgentError::Protocol(message)) if message=="auth_required"=>AgentResponse::err("auth_required","identity verification required"),
                Err(AgentError::Vault(message))=>AgentResponse::err("sync_error",message),
                Err(AgentError::SyncRecord { message, record }) =>
                    AgentResponse::err_with_details("sync_error", message, json!({"record":record})),
                Err(AgentError::SyncSchemaMismatch { local, remote }) => AgentResponse::err_with_details(
                    "sync_error", "sync.errors.schemaVersion", json!({"local_schema_version":local,"remote_schema_version":remote})),
                Err(_)=>AgentResponse::err("sync_error","sync.errors.operation"),
            };
            if let Some(sample) = backup_sample {
                match &mut reply {
                    AgentResponse::Ok { payload, .. } => payload["local_backup_sample"] = json!(sample),
                    AgentResponse::Err { code, details, .. } if code != "locked" => {
                        let fields = details.get_or_insert_with(|| json!({}));
                        fields["local_backup_sample"] = json!(sample);
                    }
                    _ => {}
                }
            }
            reply
        }
        AgentRequest::BrowserRequest { .. } => AgentResponse::err("forbidden", "nested browser request"),
        AgentRequest::Ping => AgentResponse::ok(json!({ "pong": true })),
        AgentRequest::AppAutofillLogin { credential_id, expected_revision } => {
            if !cfg!(target_os = "android") {
                return AgentResponse::err("unsupported", "Android autofill only");
            }
            let Some(partition) = partition else {
                return AgentResponse::err("bad_args", "autofill partition required");
            };
            let mut vault = st.vault.lock().await;
            if !vault.unlocked { return AgentResponse::err("locked", "vault locked"); }
            vault.touch_activity();
            let Some(db) = vault.db.as_ref() else { return AgentResponse::err("locked", "vault locked"); };
            let Ok(row) = db.login_summary(&credential_id) else {
                return AgentResponse::err("account_changed", "填充记录已改变，请重新选择");
            };
            if !credpivot_core::partitions::item_partition(db.conn(), &row.item_id).is_ok_and(|id| id == partition) {
                return AgentResponse::err("account_changed", "填充记录已改变，请重新选择");
            }
            if let Some(expected) = expected_revision {
                if row.current_revision != expected {
                    return AgentResponse::err("account_changed", "填充记录已改变，请重新选择");
                }
                match vault.get_credential(&credential_id) {
                    Ok(login) if !login.password.is_empty() => {
                        let _ = credpivot_core::record_credential_use(db.conn(), &credential_id);
                        AgentResponse::ok(json!({"username":login.username,"password":login.password}))
                    }
                    _ => AgentResponse::err("account_changed", "凭据没有可填入的密码"),
                }
            } else {
                AgentResponse::ok(json!({"item":row}))
            }
        }
        AgentRequest::AppPasskey { kind, origin, options, package_name, client_data_hash, related_origins_document,
            validate_only, complete, credential_id, linked_login_id } => {
            #[cfg(target_os = "android")]
            {
                if validate_only && complete {
                    return AgentResponse::err("bad_args", "通行密钥预校验不能同时提交凭据");
                }
                let related_origins = if let Some(document) = related_origins_document.as_deref() {
                    // 浏览器的 UTF-8 解码器会移除开头的 BOM。
                    let document = document.strip_prefix('\u{feff}').unwrap_or(document);
                    let origins = serde_json::from_str::<Value>(document).ok()
                        .and_then(|mut object| object.as_object_mut()?.remove("origins"))
                        .and_then(|origins| serde_json::from_value::<Vec<String>>(origins).ok())
                        .filter(|origins| !origins.is_empty());
                    let Some(origins) = origins else {
                        let rp_id = if kind == "create" { &options["rp"]["id"] } else { &options["rpId"] };
                        return AgentResponse::err_with_details("related_origins_unavailable", "找不到可用的通行密钥关联来源声明",
                            json!({"origin":origin,"rp_id":rp_id}));
                    };
                    origins
                } else {
                    Vec::new()
                };
                let request = match credpivot_core::passkey::Request::parse_android(
                    &kind, &origin, &options, &package_name, client_data_hash.as_deref(), &related_origins,
                ) {
                    Ok(BrowserRequest::Authorized(request)) => request,
                    Ok(BrowserRequest::OriginUnverified { origin, rp_id }) => {
                        return AgentResponse::err_with_details("passkey_origin_unverified", "无法验证通行密钥请求的来源",
                            json!({"origin":origin,"rp_id":rp_id}));
                    }
                    Err(_) => return AgentResponse::err("passkey_request", "通行密钥请求无效、来源未获授权或参数不受支持"),
                };
                if validate_only {
                    return AgentResponse::ok(json!({"validated":true}));
                }
                let mut v = st.vault.lock().await;
                if !v.unlocked { return AgentResponse::err("locked", "vault locked"); }
                let Some(db) = v.db.as_ref() else { return AgentResponse::err("locked", "vault locked"); };
                let result = if complete {
                    request.complete_in_partition(db.conn(), &credential_id,
                        partition.unwrap_or(credpivot_core::partitions::PERSONAL), &linked_login_id, None)
                        // WebAuthn 结果不使用通用 credential 字段，避免附加本地分区名称后交给网站。
                        .map(|credential|json!({"result":credential}))
                } else {
                    request.candidates(db.conn()).map(|items| {
                        let (logins, unavailable) = if request.create {
                            match request.login_candidates(db.conn()) {
                                Ok(logins) => (logins, false),
                                Err(_) => {
                                    crate::diagnostics::warn("passkey", "linked account list unavailable");
                                    (Vec::new(), true)
                                }
                            }
                        } else { (Vec::new(), false) };
                        json!({"items":items,"login_candidates":logins,"login_candidates_unavailable":unavailable,
                            "rp_id":request.rp_id,"username":request.username,"excluded":request.excluded(db.conn()).unwrap_or(true)})
                    })
                };
                match result {
                    Ok(payload) => {
                        if complete && request.create {
                            crate::passkey_sites::queue_if_unset(&request.origin);
                        }
                        v.touch_activity();
                        AgentResponse::ok(payload)
                    },
                    Err(_) => AgentResponse::err("passkey_request", "通行密钥操作失败，请核对请求或记录"),
                }
            }
            #[cfg(not(target_os = "android"))]
            {
                let _ = (kind, origin, options, package_name, client_data_hash, related_origins_document, validate_only, complete, credential_id, linked_login_id);
                AgentResponse::err("unsupported", "Android credential provider only")
            }
        }
        AgentRequest::PasskeyList => {
            let v = st.vault.lock().await;
            let Some(db) = v.db.as_ref().filter(|_|v.unlocked) else { return AgentResponse::err("locked","vault locked"); };
            match credpivot_core::passkey::list(db.conn()) {
                Ok(items) => AgentResponse::ok(json!({"items":items})),
                Err(_) => AgentResponse::err("vault_error","读取通行密钥失败"),
            }
        }
        AgentRequest::BrowserMfaBegin { request_id, origin, image } => {
            if !peer.is_native_host() { return AgentResponse::err("forbidden", "browser only"); }
            if uuid::Uuid::parse_str(&request_id).is_err() || origin.len() > 4096
                || !(origin.starts_with("https://") || origin.starts_with("http://"))
                || origin.chars().any(char::is_control) || image.len() > 2 * 1024 * 1024
                || (!image.is_empty() && !image.starts_with("data:image/png;base64,") && !image.starts_with("data:image/jpeg;base64,")) {
                return AgentResponse::err("bad_args", "二维码请求无效或图片过大");
            }
            let Some(session) = peer.browser_session else { return AgentResponse::err("forbidden", "browser session required"); };
            let mut v = st.vault.lock().await;
            if !v.unlocked || v.db.is_none() { return AgentResponse::err("locked", "vault locked"); }
            v.browser_mfa_requests.expire();
            if v.browser_mfa_requests.0.contains_key(&request_id) || v.browser_mfa_requests.0.len() >= 4 {
                return AgentResponse::err("busy", "已有 MFA 添加请求，请先处理或取消");
            }
            v.browser_mfa_requests.insert(request_id, origin, image, session);
            AgentResponse::ok(json!({"state":"pending"}))
        }
        AgentRequest::BrowserMfaPoll { request_id, origin } => {
            let mut v = st.vault.lock().await;
            v.browser_mfa_requests.expire();
            let Some(pending) = v.browser_mfa_requests.0.get(&request_id).filter(|p|
                peer.is_native_host() && Some(p.session) == peer.browser_session && p.origin == origin) else {
                return AgentResponse::err("request_gone", "MFA 添加请求已取消或超时");
            };
            let outcome = pending.outcome.clone();
            if let Some(outcome) = outcome {
                v.browser_mfa_requests.0.remove(&request_id);
                AgentResponse::ok(outcome)
            } else { AgentResponse::ok(json!({"state":"pending"})) }
        }
        AgentRequest::BrowserMfaCancel { request_id } => {
            let mut v = st.vault.lock().await;
            let matches = v.browser_mfa_requests.0.get(&request_id)
                .is_some_and(|p| Some(p.session) == peer.browser_session);
            if !matches { return AgentResponse::ok(json!({"cancelled":true})); }
            // 保存已经写入结果时，把完成状态交回扩展，避免扩展把成功显示成跳转失败后再次添加。
            let outcome = v.browser_mfa_requests.0.remove(&request_id).and_then(|pending| pending.outcome);
            AgentResponse::ok(outcome.unwrap_or_else(|| json!({"cancelled":true})))
        }
        AgentRequest::BrowserMfaPending { request_id } => {
            let mut v = st.vault.lock().await;
            v.browser_mfa_requests.expire();
            if !request_id.is_empty() {
                let active = v.browser_mfa_requests.0.get(&request_id).is_some_and(|p|
                    p.outcome.is_none() && extension_gate_active(st, Some(p.session)));
                return AgentResponse::ok(json!({"active":active}));
            }
            let Some((id, pending)) = v.browser_mfa_requests.0.iter().find(|(_,p)|
                !p.claimed && p.outcome.is_none() && extension_gate_active(st, Some(p.session))) else {
                return AgentResponse::ok(json!({"request":null}));
            };
            let (id, origin) = (id.clone(), pending.origin.clone());
            let Some(db) = v.db.as_ref().filter(|_|v.unlocked) else { return AgentResponse::err("locked", "vault locked"); };
            let candidates = (|| -> credpivot_core::Result<Value> {
                let mut rows = Vec::new();
                for login in credpivot_core::browser_login_candidates(db.conn())? {
                    if credpivot_core::credential_matches_origin(db.conn(), &login.id, &origin)? {
                        let created_at_ms: i64 = db.conn().query_row(
                            "SELECT created_at_ms FROM login_credentials WHERE id=?1",
                            [&login.id], |row| row.get(0)).unwrap_or(0);
                        let mut value = serde_json::to_value(login).map_err(|_| credpivot_core::CoreError::format("账号列表编码失败"))?;
                        value["created_at_ms"] = json!(created_at_ms);
                        rows.push(value);
                    }
                }
                rows.sort_by(|left, right| right["created_at_ms"].as_i64().unwrap_or(0).cmp(&left["created_at_ms"].as_i64().unwrap_or(0)));
                let mut payload = json!({"candidates":rows});
                credpivot_core::partitions::annotate(db.conn(), &mut payload, None)?;
                Ok(payload["candidates"].take())
            })();
            let (candidates, unavailable) = match candidates {
                Ok(rows) => (rows, false),
                Err(_) => (json!([]), true),
            };
            let pending = v.browser_mfa_requests.0.get_mut(&id).unwrap();
            pending.claimed = true;
            AgentResponse::ok(json!({"request":{"id":id,"origin":origin,"login_candidates_unavailable":unavailable,
                "image":pending.image.take().unwrap_or_default(),"login_candidates":candidates}}))
        }
        AgentRequest::BrowserMfaResolve { request_id, approved, linked_login_id, issuer, account, input, website_rules } => {
            let mut v = st.vault.lock().await;
            v.browser_mfa_requests.expire();
            let Some(pending) = v.browser_mfa_requests.0.get(&request_id).filter(|p|
                p.outcome.is_none() && extension_gate_active(st, Some(p.session))) else {
                return AgentResponse::err("request_gone", "MFA 添加请求已取消或超时");
            };
            let origin = pending.origin.clone();
            if !approved {
                v.browser_mfa_requests.0.get_mut(&request_id).unwrap().outcome = Some(json!({"state":"cancelled"}));
                return AgentResponse::ok(json!({"resolved":true}));
            }
            if !v.unlocked || !v.authorize_sensitive_operation() { return AgentResponse::err("auth_required", "请先验证身份"); }
            let Some(db) = v.db.as_ref() else { return AgentResponse::err("locked", "vault locked"); };
            match credpivot_core::insert_browser_totp(db.conn(), partition.unwrap_or(credpivot_core::partitions::PERSONAL),
                &origin, &linked_login_id, &issuer, &account, &input, &website_rules) {
                Ok(id) => {
                    v.browser_mfa_requests.0.get_mut(&request_id).unwrap().outcome = Some(json!({"state":"done","id":id}));
                    v.touch_activity();
                    AgentResponse::ok(json!({"resolved":true}))
                }
                Err(error) => AgentResponse::err("vault", error.to_string()),
            }
        }
        AgentRequest::PasskeyBegin { request_id, related_origins, suggested_linked_login_id, suggested_mfa_id, .. } => {
            let Some((session, _, request, deadline)) = browser_passkey else {
                return AgentResponse::err("bad_args", "invalid passkey request");
            };
            let mut v = st.vault.lock().await;
            let Some(db) = v.db.as_ref().filter(|_|v.unlocked) else { return AgentResponse::err("locked","vault locked"); };
            let candidates = match request.candidates(db.conn()) {
                Ok(c) => c,
                Err(_) => return AgentResponse::err("vault_error","读取通行密钥失败"),
            };
            if !request.create && candidates.is_empty() {
                return AgentResponse::ok(json!({"state":"fallback","fallback_reason":"no_matching_credential"}));
            }
            let preferred = if request.create && !suggested_linked_login_id.is_empty() {
                let selected_mfa = opt_nonempty(&suggested_mfa_id)
                    .map(|mfa| (suggested_linked_login_id.as_str(), mfa));
                request.login_candidates_with_mfa(db.conn(), selected_mfa).ok().and_then(|logins| {
                    logins
                        .iter()
                        .any(|login| login.get("id").and_then(Value::as_str) == Some(suggested_linked_login_id.as_str()))
                        .then(|| suggested_linked_login_id.clone())
                })
            } else {
                None
            };
            let suggested_mfa_id = if preferred.is_some() && !suggested_mfa_id.is_empty() {
                Some(suggested_mfa_id)
            } else { None };
            if Instant::now() >= deadline {
                return AgentResponse::err("request_gone", "通行密钥请求已取消或过期");
            }
            if !v.passkey_requests.can_insert(&request_id) {
                return AgentResponse::err("busy","已有通行密钥请求正在处理");
            }
            v.passkey_requests.insert(request_id, BrowserRequest::Authorized(request), session, preferred, suggested_mfa_id, None, deadline);
            if !related_origins.is_empty() {
                crate::diagnostics::debug("passkey", "related origin request pending approval");
            }
            v.touch_activity();
            AgentResponse::ok(json!({"state":"pending"}))
        }
        AgentRequest::PasskeyPoll { request_id, origin } => {
            let mut v = st.vault.lock().await;
            v.passkey_requests.expire();
            let Some(pending) = v.passkey_requests.0.get(&request_id).filter(|p|
                peer.is_native_host() && Some(p.session) == peer.browser_session && p.request.origin() == origin.as_str()) else {
                return AgentResponse::err("request_gone","通行密钥请求已取消或过期");
            };
            if let Some(outcome) = pending.outcome.clone() {
                v.passkey_requests.0.remove(&request_id);
                AgentResponse::ok(outcome)
            } else { AgentResponse::ok(json!({"state":"pending"})) }
        }
        AgentRequest::PasskeyCancel { request_id } => {
            let mut v = st.vault.lock().await;
            if v.passkey_requests.0.get(&request_id).is_some_and(|p|peer.is_native_host() && Some(p.session) == peer.browser_session) {
                v.passkey_requests.cancel(&request_id);
            }
            AgentResponse::ok(json!({"cancelled":true}))
        }
        AgentRequest::PasskeyRequestsPending { status_only } => {
            let mut v = st.vault.lock().await;
            v.passkey_requests.expire();
            let db = v.db.as_ref().filter(|_|v.unlocked);
            let pending = v.passkey_requests.0.iter().filter(|(_,p)|p.outcome.is_none()
                && (p.is_origin_warning() || (db.is_some() && extension_gate_active(st, Some(p.session)))));
            if status_only {
                // 弹窗存活检查只依赖请求状态，不重复读取可选账号或凭据资料。
                let ids: Vec<_> = pending.map(|(id,_)|id).collect();
                return AgentResponse::ok(json!({"request_ids":ids}));
            }
            let requests: Vec<_> = pending.filter_map(|(id,p)| {
                let request = match &p.request {
                    BrowserRequest::Authorized(request) => request,
                    BrowserRequest::OriginUnverified { origin, rp_id } => {
                        return Some(json!({"id":id,"create":true,"origin":origin,"rp_id":rp_id,
                            "origin_unverified":true,"origin_warning":p.origin_warning}));
                    }
                };
                let db = db?;
                let c = request.candidates(db.conn()).ok()?;
                let (logins, unavailable) = if request.create {
                    let selected_mfa = p.preferred_linked_login_id.as_deref().zip(p.suggested_mfa_id.as_deref());
                    match request.login_candidates_with_mfa(db.conn(), selected_mfa) {
                        Ok(logins) => (logins, false),
                        Err(_) => {
                            crate::diagnostics::warn("passkey", "linked account list unavailable");
                            (Vec::new(), true)
                        }
                    }
                } else { (Vec::new(), false) };
                Some(json!({"id":id,"create":request.create,
                    "origin":request.origin,"rp_id":request.rp_id,"username":request.username,
                    "display_name":request.display_name,"candidates":c,"login_candidates":logins,
                    "login_candidates_unavailable":unavailable,
                    "preferred_linked_login_id":p.preferred_linked_login_id.clone().unwrap_or_default()}))
            }).collect();
            AgentResponse::ok(json!({"requests":requests}))
        }
        AgentRequest::PasskeyResolve { request_id, approved, credential_id, use_browser, linked_login_id, partition_id, retry_origin } => {
            let mut v = st.vault.lock().await;
            v.passkey_requests.expire();
            let Some(pending) = v.passkey_requests.0.get(&request_id).filter(|p|p.outcome.is_none()
                && (p.is_origin_warning() || extension_gate_active(st, Some(p.session)))) else {
                return AgentResponse::err("request_gone","通行密钥请求已取消或过期");
            };
            let origin_warning = pending.is_origin_warning();
            let deadline = pending.deadline;
            let outcome = if retry_origin {
                if approved || use_browser || pending.origin_warning != Some(OriginWarning::LookupFailed) {
                    return AgentResponse::err("passkey_origin_not_retryable", "当前通行密钥请求无法重新校验");
                }
                json!({"state":"retry_origin"})
            } else if use_browser {
                let creating = !matches!(&pending.request, BrowserRequest::Authorized(request) if !request.create);
                json!({"state":"fallback","wait_for_focus":creating,"fallback_reason":"browser_selected"})
            }
            else if !approved { crate::passkey::rejected("NotAllowedError","用户取消了通行密钥操作") }
            else {
                let BrowserRequest::Authorized(request) = &pending.request else {
                    return AgentResponse::err("passkey_origin_unverified", "无法验证通行密钥请求的来源");
                };
                let request = request.clone();
                if !v.unlocked || !v.authorize_sensitive_operation() { return AgentResponse::err("auth_required","请先验证身份"); }
                let Some(db) = v.db.as_ref() else { return AgentResponse::err("locked","vault locked"); };
                let outcome = if request.excluded(db.conn()).unwrap_or(true) {
                    crate::passkey::rejected("InvalidStateError","此网站已经注册过该通行密钥")
                } else {
                    if Instant::now() >= deadline {
                        return AgentResponse::err("request_gone", "通行密钥请求已取消或过期");
                    }
                    let completed = if request.create && linked_login_id.is_empty() {
                        request.complete_in_partition(db.conn(), &credential_id,
                            partition_id.as_deref().unwrap_or(credpivot_core::partitions::PERSONAL), &linked_login_id, Some(deadline))
                    } else {
                        request.complete(db.conn(), &credential_id, &linked_login_id, Some(deadline))
                    };
                    match completed {
                        Ok(credential) => json!({"state":"done","credential":credential}),
                        Err(_) if Instant::now() >= deadline => crate::passkey::rejected("NotAllowedError","通行密钥请求已超时"),
                        Err(_) => crate::passkey::rejected("UnknownError","通行密钥操作失败，请重试"),
                    }
                };
                if outcome.get("credential").is_some() {
                    if request.create {
                        crate::passkey_sites::queue_if_unset(&request.origin);
                        v.data_revision = uuid::Uuid::new_v4().to_string();
                        v.ssh_authorization.clear();
                    }
                    crate::diagnostics::info("passkey", if request.create { "credential created" } else { "assertion signed" });
                }
                outcome
            };
            if let Some(pending) = v.passkey_requests.0.get_mut(&request_id) { pending.outcome = Some(outcome); }
            if !origin_warning { v.touch_activity(); }
            AgentResponse::ok(json!({"resolved":true}))
        }
        AgentRequest::SyncPolicyGet { location } => {
            match credpivot_core::sync_policy::get(&location) {
                Ok(policy) => AgentResponse::ok(json!({"policy": policy, "path": credpivot_core::sync_policy::path()})),
                Err(e) => AgentResponse::err("bad_settings", e.to_string()),
            }
        }
        AgentRequest::SyncPolicySet { location, policy } => {
            match credpivot_core::sync_policy::set(&location, policy.clone()) {
                Ok(()) => {
                    st.vault.lock().await.sync_plan = None;
                    AgentResponse::ok(json!({"policy": policy}))
                }
                Err(e) => AgentResponse::err("bad_settings", e.to_string()),
            }
        }
        AgentRequest::SettingsSyncGet { kind } => {
            match credpivot_core::settings_sync::read_settings_document(&kind) {
                Ok(document) => AgentResponse::ok(json!({"document": document,
                    "path": if kind == "browser" { credpivot_core::settings_sync::browser_settings_path() } else { credpivot_core::app_settings_path() }})),
                Err(_) => AgentResponse::err("settings_read", "设置文件无法读取或内容无效"),
            }
        }
        AgentRequest::SettingsTemplateGet => {
            if !st.vault.lock().await.unlocked { return AgentResponse::err("locked", "vault locked"); }
            match credpivot_core::settings_sync::SettingsTemplate::new() {
                Ok(template) => AgentResponse::ok(json!({"template":template})),
                Err(_) => AgentResponse::err("settings_read", "sync.errors.settingsRead"),
            }
        }
        AgentRequest::SettingsTemplatePreview { template } => {
            if st.vault.lock().await.vault_exists() {
                return AgentResponse::err("forbidden", "sync.bootstrap.existing");
            }
            match template.preview() {
                Ok((revision, changes)) => AgentResponse::ok(json!({"changes":changes,
                    "selection":{"template":template,"preview_revision":revision}})),
                Err(_) => AgentResponse::err("bad_settings", "sync.errors.settingsInvalid"),
            }
        }
        AgentRequest::BrowserSettingsSync { document } => {
            let result = match document {
                Some(document) => credpivot_core::settings_sync::apply_settings_document("browser", document, true).map(Some),
                None => credpivot_core::settings_sync::read_settings_document("browser"),
            };
            match result {
                Ok(document) => AgentResponse::ok(json!({"document": document})),
                Err(_) => AgentResponse::err("settings_write", "浏览器设置保存失败，请检查 App 中的配置源文件"),
            }
        }
        AgentRequest::BrowserExtensionId { update } => {
            match credpivot_core::settings_sync::chrome_extension_id(update.as_deref()) {
                Ok((id, changed)) => {
                    if changed { revoke_browser_gate(st, BrowserKind::Chrome).await; }
                    AgentResponse::ok(json!({"chrome_extension_id": id}))
                }
                Err(_) => AgentResponse::err("settings_write", "浏览器插件 ID 无法保存或读取"),
            }
        }
        AgentRequest::BrowserIntegration { browser, paused } => {
            if let Some(paused) = paused {
                if crate::extension_gate::set_browser_integration_paused(browser, paused).is_err() {
                    return AgentResponse::err("browser_integration_write", "Could not save browser connection setting");
                }
                if paused {
                    revoke_browser_gate(st, browser).await;
                }
                return AgentResponse::ok(json!({"paused": paused}));
            }
            match crate::extension_gate::browser_integration_paused(browser) {
                Ok(paused) => AgentResponse::ok(json!({"paused": paused})),
                Err(_) => AgentResponse::err("browser_integration_read", "Could not read browser connection setting"),
            }
        }
        AgentRequest::SettingsSyncApply { kind, document } => {
            if kind != "browser" {
                return AgentResponse::err("forbidden", "应用设置只能在初始化时从模板恢复");
            }
            if !st.vault.lock().await.unlocked { return AgentResponse::err("locked", "vault locked"); }
            let enabled = credpivot_core::read_app_settings().ok().and_then(|settings| settings.webdav)
                .and_then(|settings| credpivot_core::sync_policy::get(&settings.location).ok())
                .and_then(|policy| policy.direction(&kind).ok()).is_some_and(|direction| direction.download);
            if !enabled { return AgentResponse::err("sync_error", "sync.policy.disabled"); }
            let document = match credpivot_core::settings_sync::apply_settings_document(&kind, document, false) {
                Ok(document) => document,
                Err(_) => return AgentResponse::err("settings_write", "同步设置保存失败，原设置未变更"),
            };
            AgentResponse::ok(json!({"document": document}))
        }
        AgentRequest::AppSettingsGet => {
            let warning = if credpivot_core::read_app_settings().is_err() {
                "配置文件无法读取或内容无效，当前使用保守设置；请修正后重新加载，或恢复默认并保存。"
            } else { "" };
            let v = st.vault.lock().await;
            AgentResponse::ok(json!({
                "settings": credpivot_core::effective_app_settings(),
                "defaults": credpivot_core::AppSettings::default(),
                "path": credpivot_core::app_settings_path().to_string_lossy(),
                "warning": warning,
                "vault_exists": v.vault_exists(),
                "vault_path": v.vault_dir.to_string_lossy(),
            }))
        }
        AgentRequest::AppSettingsBackup => {
            match credpivot_core::backup_app_settings() {
                Ok(path) => AgentResponse::ok(json!({ "path": path })),
                Err(_) => AgentResponse::err("settings_backup", "配置备份失败，未恢复默认值"),
            }
        }
        AgentRequest::AppSettingsSet { mut settings } => {
            settings.git_ssh_trusted_repositories = match credpivot_core::ssh_git::normalize_trusted_repositories(&settings.git_ssh_trusted_repositories) {
                Ok(repositories) => repositories,
                Err(_) => return AgentResponse::err("bad_settings", "Git 信任列表地址无效，或超过 100 个不同目标"),
            };
            let mut v = st.vault.lock().await;
            let old = credpivot_core::effective_app_settings();
            settings.google_drive = old.google_drive.clone();
            // Local binding may only change through the dedicated, authenticated transaction.
            settings.aws_s3 = old.aws_s3.clone();
            settings.revision_cloud=old.revision_cloud.clone();
            settings.legacy_chrome_extension_id = old.legacy_chrome_extension_id.clone();
            if let Err(e) = settings.validate() { return AgentResponse::err("bad_settings", e.to_string()); }
            if old.vault_directory != settings.vault_directory {
                return AgentResponse::err("bad_settings", "请使用切换保险库入口修改目录，避免跳过锁定流程");
            }
            let security_changed = old.security_differs(&settings);
            let protection_changed = security_changed
                || old.restore_interval_hours != settings.restore_interval_hours
                || old.restore_keep_count != settings.restore_keep_count;
            if protection_changed && v.vault_exists() && (!v.unlocked || v.idle_expired_with_settings(&old)) {
                return AgentResponse::err("locked", "vault locked");
            }
            if let Err(error) = credpivot_core::write_app_settings(&settings) {
                if error.kind() == std::io::ErrorKind::WouldBlock {
                    return AgentResponse::err("bad_settings", "配置已更新，请重新加载设置后再保存");
                }
                return AgentResponse::err("settings_write", "配置保存失败，原配置未变更");
            }
            settings = match credpivot_core::read_app_settings() {
                Ok(settings) => settings,
                Err(_) => return AgentResponse::err("settings_read", "配置已保存，但无法重新读取，请重新加载设置"),
            };
            v.apply_settings(settings.clone());
            let locked = v.idle_expired();
            if locked { v.lock(); }
            drop(v);
            if security_changed || locked {
                revoke_extension_gate(st);
            }
            if locked { st.pending_ssh_sessions.clear(); }
            crate::diagnostics::info("settings", "application settings updated");
            AgentResponse::ok(json!({ "settings": settings }))
        }
        AgentRequest::LocalReset { scope } => {
            if scope != "vault" && scope != "app" {
                return AgentResponse::err("bad_args", "重置范围无效");
            }
            let session = st.vault.clone();
            let mut v = session.lock().await;
            let vault_dir = v.vault_dir.clone();
            #[cfg(not(target_os = "android"))]
            if scope == "vault" && crate::git_ssh::preserve_unowned_before_reset(&v).is_err() {
                return AgentResponse::err("reset_failed", "无法保留旧 Git SSH 记录，请解锁保险库并检查切库索引后重试。");
            }
            v.discard_secrets();
            st.pending_fills.clear();
            st.pending_ssh_sessions.clear();
            revoke_extension_gate(st);
            let result = if scope == "vault" {
                crate::local_reset::reset_vault(&vault_dir)
            } else {
                crate::local_reset::reset_app(&vault_dir)
            };
            match result {
                Ok(()) => {
                    if let Ok(settings) = credpivot_core::read_app_settings() {
                        v.apply_settings(settings);
                    }
                    v.vault_dir = crate::paths::vault_data_dir();
                    crate::diagnostics::info("vault", "local reset completed without contacting remote storage");
                    AgentResponse::ok(json!({ "reset": scope, "remote": false }))
                }
                Err(_) => AgentResponse::err("reset_failed", "本机重置失败，远端数据没有改动"),
            }
        }
        AgentRequest::PasskeySitesReport { sites } => {
            if !peer.is_native_host() {
                return AgentResponse::err("forbidden", "browser only");
            }
            match crate::passkey_sites::report(&sites) {
                Ok(pending) => AgentResponse::ok(json!({ "pending": pending })),
                Err(_) => AgentResponse::err("bad_args", "站点开关无效"),
            }
        }
        AgentRequest::PasskeySitesGet => AgentResponse::ok(crate::passkey_sites::snapshot()),
        AgentRequest::ExtensionConnect { request_id, manual } => {
            let Ok(request) = uuid::Uuid::parse_str(&request_id) else {
                return AgentResponse::err("invalid_request", "browser verification request is invalid");
            };
            let v = st.vault.lock().await;
            let gate = extension_gate_active(st, peer.browser_session);
            let mut payload = v.vault_status_json();
            drop(v);
            if !gate {
                if let Some(session) = peer.browser_session {
                    match request_extension_gate(st, session, request, manual) {
                        Ok(true) => {}
                        Ok(false) => return AgentResponse::err("extension_gate_busy", "已有浏览器验证请求正在处理中，请完成或取消后重试"),
                        Err(_) => return AgentResponse::err("auth_request_failed", "无法建立浏览器验证请求，请重试"),
                    }
                }
                return AgentResponse::err("extension_gate_required", "请在 CredPivot App 中完成指纹或主密码确认");
            }
            payload["connected"] = json!(true);
            payload["extension_gate_active"] = json!(gate);
            payload["extension_gate_idle_secs"] = json!(extension_gate_idle_secs());
            AgentResponse::ok(payload)
        }
        AgentRequest::ExtensionGateCancel { request_id } => {
            let request = uuid::Uuid::parse_str(&request_id).ok();
            // 取消仍按会话和请求标识匹配；过期不能阻止原请求清理待验证标记。
            if let Some((session, pending)) = extension_gate_pending_request(st, true) {
                if (peer.is_app() || peer.browser_session == Some(session)) && request == Some(pending) {
                    if crate::paths::clear_extension_gate_pending().is_err() {
                        return AgentResponse::err("auth_cancel_failed", "无法取消浏览器验证请求，请重试");
                    }
                    st.extension_gate_pending_session = None;
                }
            }
            AgentResponse::ok(json!({"cancelled":true}))
        }
        AgentRequest::ExtensionGateGrant { session_id, request_id, ttl_secs } => {
            let Some((session, pending)) = extension_gate_pending_request(st, false) else {
                return AgentResponse::err("conflict", "browser request changed; retry connection");
            };
            if uuid::Uuid::parse_str(&session_id).ok() != Some(session.id)
                || uuid::Uuid::parse_str(&request_id).ok() != Some(pending) {
                return AgentResponse::err("conflict", "browser request changed; retry connection");
            }
            if !st.vault.lock().await.authorize_sensitive_operation() { return AgentResponse::err("auth_required", "identity verification required"); }
            let idle = extension_gate_idle_secs();
            let ttl = if ttl_secs == 0 { idle } else { ttl_secs.min(idle) };
            grant_extension_gate(st, session, ttl);
            let _ = crate::paths::clear_extension_gate_pending();
            AgentResponse::ok(json!({
                "extension_gate_active": true,
                "expires_in_secs": ttl,
                "idle_secs": idle,
            }))
        }
        AgentRequest::SshAuthorizationsPending => {
            let mut v = st.vault.lock().await;
            v.ssh_authorization.expire();
            AgentResponse::ok(json!({"requests":v.ssh_authorization.pending.values().collect::<Vec<_>>()}))
        }
        AgentRequest::SshAuthorizationResolve { request_id, approved, key_id, remember } => {
            let mut v = st.vault.lock().await;
            v.ssh_authorization.expire();
            if !v.ssh_authorization.pending.contains_key(&request_id) {
                return AgentResponse::err("request_gone", "SSH 请求已断开或过期");
            }
            if approved && (!v.unlocked || !v.authorize_sensitive_operation()) { return AgentResponse::err("auth_required","请先验证身份"); }
            if v.ssh_authorization.resolve(&request_id,approved,key_id,remember) { AgentResponse::ok(json!({"resolved":true})) }
            else { AgentResponse::err("request_gone","SSH 请求已断开或过期") }
        }
        AgentRequest::AppOperation { vault_lock_generation, operation_id, action, foreground, allow_background } => {
            let mut v = st.vault.lock().await;
            if !cfg!(target_os = "macos") || !v.unlocked || v.idle_expired()
                || crate::paths::read_vault_lock_generation() != vault_lock_generation {
                return AgentResponse::ok(json!({"active":false}));
            }
            use crate::protocol::AppOperationAction;
            let mut background = v.app_operations.get(&operation_id).copied().unwrap_or(false);
            let active = match action {
                AppOperationAction::Begin => match v.app_operations.entry(operation_id) {
                    std::collections::hash_map::Entry::Vacant(entry) => {
                        // 仅在前台开始的本次同步可继续保活，后台轮询不能反复延长解锁。
                        background = allow_background && foreground;
                        entry.insert(background);
                        true
                    }
                    std::collections::hash_map::Entry::Occupied(_) => false,
                },
                AppOperationAction::Refresh => v.app_operations.contains_key(&operation_id),
                AppOperationAction::End => v.app_operations.remove(&operation_id).is_some(),
            };
            // 后台保活资格来自开始时的登记，刷新和结束不能提升其他操作的权限。
            if active {
                v.app_operations_foreground = foreground;
                if foreground || background { v.touch_activity(); }
            }
            AgentResponse::ok(json!({"active":active}))
        }
        AgentRequest::Status => {
            let v = st.vault.lock().await;
            let mut payload = v.vault_status_json();
            if let Some(obj) = payload.as_object_mut() {
                obj.insert(
                    "extension_gate_active".into(),
                    json!(if peer.is_native_host() {
                        extension_gate_active(st, peer.browser_session)
                    } else {
                        st.extension_gates.keys().any(|id| extension_gate_active(st, Some(*id)))
                    }),
                );
                obj.insert(
                    "extension_gate_idle_secs".into(),
                    json!(extension_gate_idle_secs()),
                );
                // 只读状态供页面填充等待验证；取消后不重新发起握手或误续上其他请求。
                let pending = extension_gate_pending_request(st, false).filter(|(session, _)|
                    !peer.is_native_host() || Some(*session) == peer.browser_session);
                obj.insert("extension_gate_pending".into(), json!(pending.is_some()));
                obj.insert("extension_gate_request_id".into(), json!(pending.map(|(_, request)| request.to_string())));
            }
            AgentResponse::ok(payload)
        }
        AgentRequest::Lock => {
            st.vault.lock().await.lock();
            revoke_extension_gate(st);
            st.pending_ssh_sessions.clear();
            AgentResponse::ok(json!({ "locked": true }))
        }
        AgentRequest::UnlockPassword { password, expected_vault_id, expected_generation } => {
            let mut vault = st.vault.lock().await;
            // A slow recovery may return after another vault has been selected or locked.
            if expected_vault_id.is_some() || expected_generation.is_some() {
                if expected_generation != Some(crate::paths::read_vault_lock_generation())
                    || expected_vault_id.as_deref() != credpivot_core::read_vault_json(&vault.vault_dir).ok().map(|v|v.vault_id).as_deref()
                    || expected_vault_id.is_none() {
                    return AgentResponse::err("locked", "Restored session changed");
                }
            }
            match vault.unlock_password(&password) {
                Ok(()) => AgentResponse::ok(json!({ "unlocked": true })),
                Err(e) => AgentResponse::err("bad_unlock", e.to_string()),
            }
        }
        request @ (AgentRequest::VaultCreate { .. } | AgentRequest::VaultCreateFromTemplate { .. }
            | AgentRequest::VaultCreateAt { .. }) => {
            let operation = request.operation();
            let (password, template, target) = match request {
                AgentRequest::VaultCreate { password } => (password, None, None),
                AgentRequest::VaultCreateFromTemplate { password, template } => (password, Some(template), None),
                AgentRequest::VaultCreateAt { password, template, path } => (password, template, Some(std::path::PathBuf::from(path))),
                _ => unreachable!(),
            };
            if credpivot_core::read_app_settings().is_err() {
                return vault_directory_failure(operation, "vault_directory_bad_settings");
            }
            let mut vault = st.vault.lock().await;
            match vault.create_vault(&password, target.as_deref()) {
                Ok((recovery_display, vault_id, path, active)) => {
                    let template_failed = active && template.as_ref().is_some_and(|template| template.apply().is_err());
                    if active && template.is_some() && !template_failed {
                        vault.apply_settings(credpivot_core::effective_app_settings());
                    }
                    AgentResponse::ok(json!({
                        "created": true,
                        "active": active,
                        "vault_path": path.to_string_lossy(),
                        "recovery_key": recovery_display,
                        "unlocked": active && vault.unlocked,
                        "template_failed": template_failed,
                        "vault_id": vault_id,
                        "vault_lock_generation": crate::paths::read_vault_lock_generation(),
                    }))
                }
                Err(AgentError::VaultTargetNotEmpty) =>
                    vault_directory_failure(operation, "vault_target_not_empty"),
                Err(AgentError::VaultTargetParentPermission) =>
                    vault_directory_failure(operation, "vault_target_parent_permission"),
                Err(AgentError::VaultDirectory(code)) => vault_directory_failure(operation, code),
                Err(_) => vault_directory_failure(operation, "vault_directory_create_failed"),
            }
        }
        AgentRequest::VaultChangePassword {
            old_password,
            new_password,
        } => {
            let mut v = st.vault.lock().await;
            if !v.unlocked {
                return AgentResponse::err("locked", "vault locked");
            }
            match v.change_password(&old_password, &new_password) {
                Ok(()) => {
                    drop(v);
                    revoke_extension_gate(st);
                    st.pending_ssh_sessions.clear();
                    AgentResponse::ok(json!({ "changed": true }))
                }
                Err(AgentError::Vault(message)) if message.starts_with("sync.") => AgentResponse::err("sync_error", message),
                Err(AgentError::BadUnlock) => AgentResponse::err("bad_unlock", "vault.unlock.text.item2"),
                Err(e) => AgentResponse::err("change_password", e.to_string()),
            }
        }
        AgentRequest::VaultExportOvb { output_path, password } => {
            let mut v = st.vault.lock().await;
            if !v.unlocked {
                return AgentResponse::err("locked", "vault locked");
            }
            match v.export_ovb(&output_path, &password) {
                Ok(()) => AgentResponse::ok(json!({ "exported": true, "path": output_path })),
                Err(AgentError::BadUnlock) => AgentResponse::err("bad_unlock", "vault.exportOvb.passwordInvalid"),
                Err(e) => AgentResponse::err("export_ovb", e.to_string()),
            }
        }
        AgentRequest::VaultRecoverOvb {
            ovb_path,
            target_dir,
            password,
            recovery_key,
        } => match VaultSession::recover_ovb(
            &ovb_path,
            &target_dir,
            password.as_deref(),
            recovery_key.as_deref(),
        ) {
            Ok(()) => AgentResponse::ok(json!({
                "recovered": true,
                "target_dir": target_dir,
            })),
            Err(e) => AgentResponse::err("recover_ovb", e.to_string()),
        },
        AgentRequest::VaultOpenDir { path } => {
            let mut v = st.vault.lock().await;
            match v.open_dir(std::path::PathBuf::from(path)) {
                Ok(()) => {
                    let path = v.vault_dir.to_string_lossy().to_string();
                    drop(v);
                    revoke_extension_gate(st);
                    st.pending_fills.clear();
                    st.pending_ssh_sessions.clear();
                    AgentResponse::ok(json!({"opened": true, "vault_path": path}))
                },
                Err(AgentError::VaultDirectory(code)) => vault_directory_failure("vault_open_dir", code),
                Err(_) => vault_directory_failure("vault_open_dir", "vault_directory_io"),
            }
        }
        AgentRequest::LocalUnlockPolicySet { policy } => {
            let configured = st.vault.lock().await.load_local_unlock_policy(policy);
            AgentResponse::ok(json!({ "configured": configured }))
        }
        AgentRequest::LocalUnlockMaterial => {
            match st.vault.lock().await.local_unlock_material() {
                Ok(material) => AgentResponse::ok(json!({ "material": material })),
                Err(_) => AgentResponse::err("locked", "master password required"),
            }
        }
        AgentRequest::UnlockLocal { material, expected_lock_generation } => {
            let mut vault = st.vault.lock().await;
            if expected_lock_generation.is_some_and(|generation| {
                generation != crate::paths::read_vault_lock_generation()
            }) {
                return AgentResponse::err("bad_unlock", "vault locked during local authentication");
            }
            match vault.unlock_local(material) {
                Ok(()) => AgentResponse::ok(json!({ "unlocked": true })),
                Err(_) => AgentResponse::err("bad_unlock", "local unlock unavailable; use master password"),
            }
        }
        AgentRequest::VerifyMasterPassword { password } => {
            match st.vault.lock().await.verify_master_password(&password) {
                Ok(()) => AgentResponse::ok(json!({ "verified": true })),
                Err(_) => AgentResponse::err("bad_unlock", "master password verification failed"),
            }
        }
        AgentRequest::SensitiveAuthGrant => {
            let mut v = st.vault.lock().await;
            if !v.unlocked || v.master_password_required() { return AgentResponse::err("locked", "master password required"); }
            v.grant_sensitive_auth();
            AgentResponse::ok(json!({ "verified": true }))
        }
        AgentRequest::CredentialSave {
            password_active_since_ms,
            request_id,
            origin,
            username,
            password,
            display_name,
            connection_host,
            linked_totp_id,
            group_id,
            website_rules,
            linked_mfa_ids,
            linked_ssh_key_ids,
            linked_passkey_ids,
            partition_id,
        } => {
            let display_name = if peer.is_native_host() {
                let name = display_name.trim();
                if name.chars().count() > 200 || name.chars().any(char::is_control) {
                    return AgentResponse::err("bad_args", "名称过长或包含无法保存的字符");
                }
                name.to_string()
            } else {
                display_name
            };
            // App 的分区来自外层 PartitionRequest。浏览器不能使用那层封装，只接受本次显式选择。
            let target = if let Some(id) = partition.filter(|id| !id.is_empty()) {
                id.to_string()
            } else if peer.is_native_host() && !partition_id.trim().is_empty() {
                partition_id.trim().to_string()
            } else {
                credpivot_core::partitions::PERSONAL.to_string()
            };
            let mut v = st.vault.lock().await;
            if !v.unlocked {
                return AgentResponse::err("locked", "vault locked");
            }
            if save_vault.is_some_and(|expected| !expected.matches(&v)) {
                return android_save_vault_changed();
            }
            v.touch_activity();
            let Some(db)=v.db.as_ref() else { return AgentResponse::err("locked","database not attached"); };
            #[cfg(target_os = "android")]
            if let Some(id) = request_id.strip_prefix("android-system-save:").filter(|_| peer.is_app()) {
                if save_vault.is_none() { return AgentResponse::err("bad_args", "missing Android system save target"); }
                let Ok(id) = uuid::Uuid::parse_str(id) else {
                    return AgentResponse::err("bad_args", "invalid Android system save request");
                };
                return match credpivot_core::save_system_login(db.conn(), &target, id,
                    &origin, &username, &password, &display_name, group_id.as_deref().and_then(opt_nonempty)) {
                    Ok(_) => AgentResponse::ok(json!({"request_id":request_id,"saved":true})),
                    Err(credpivot_core::CoreError::Conflict) => AgentResponse::err("account_changed", "记录已改变，请刷新后重试"),
                    Err(e) => AgentResponse::err("vault", e.to_string()),
                };
            }
            let cred = match credpivot_core::insert_login_extended_in_partition(db.conn(), &target,
                &origin,
                &username,
                &password,
                &display_name,
                &connection_host,
                linked_totp_id.as_deref().and_then(|s| opt_nonempty(s)),
                group_id.as_deref().and_then(|s| opt_nonempty(s)),
                website_rules.as_deref(),
                linked_mfa_ids.as_deref(),
                password_active_since_ms,
                linked_ssh_key_ids.as_deref(),
                linked_passkey_ids.as_deref(),
            ) {
                Ok(c) => c,
                Err(e) => return AgentResponse::err("vault", e.to_string()),
            };
            if let Some(ids) = &linked_passkey_ids {
                if let Some(db) = v.db.as_ref() {
                    if let Ok(origins) = credpivot_core::passkey::link_origins(db.conn(), ids) {
                        for origin in origins { crate::passkey_sites::queue_if_unset(&origin); }
                    }
                }
            }
            let mut credential = json!(cred);
            if peer.is_app() && refresh_linked_git_identities(&v, linked_ssh_key_ids.as_deref()) {
                credential["git_identity_update_pending"] = json!(true);
            }
            AgentResponse::ok(json!({
                "request_id": request_id,
                "saved": true,
                "credential": credential,
            }))
        }
        AgentRequest::BrowserCredentialPasswordCheck { origin, username, password } => {
            if !peer.is_native_host() { return AgentResponse::err("forbidden", "browser only"); }
            let mut v = st.vault.lock().await;
            if !v.unlocked { return AgentResponse::err("locked", "vault locked"); }
            let Some(db) = v.db.as_ref() else { return AgentResponse::err("locked", "vault locked"); };
            match credpivot_core::browser_password_check(db.conn(), &origin, &username, &password) {
                Ok(payload) => { v.touch_activity(); AgentResponse::ok(payload) }
                Err(_) => AgentResponse::err("vault", "无法核对密码"),
            }
        }
        AgentRequest::BrowserCredentialUpdate { credential_id, expected_revision, origin, username, password } => {
            if !peer.is_native_host() { return AgentResponse::err("forbidden", "browser only"); }
            let mut v=st.vault.lock().await;
            if !v.unlocked { return AgentResponse::err("locked", "vault locked"); }
            let Ok(cred)=v.get_credential(&credential_id) else { return AgentResponse::err("not_found", "credential not found"); };
            if !v.credential_matches_page(&credential_id,&origin) { return AgentResponse::err("origin_mismatch", "网站与凭据不匹配"); }
            let Some(db)=v.db.as_ref() else { return AgentResponse::err("locked", "vault locked"); };
            let _=cred;
            match credpivot_core::update_login_from_browser(db.conn(),&credential_id,&expected_revision,&username,&password) {
                Ok(())=>{v.touch_activity();AgentResponse::ok(json!({"updated":true}))},
                Err(credpivot_core::CoreError::Conflict)=>AgentResponse::err("conflict","记录已改变，请刷新后重试"),
                Err(_)=>AgentResponse::err("vault","密码更新失败"),
            }
        }
        AgentRequest::AppCredentialPasswordUpdate { credential_id, expected_revision, username, password } => {
            let mut v = st.vault.lock().await;
            let Some(db) = v.db.as_ref() else { return AgentResponse::err("locked", "vault locked"); };
            let updated = if let Some(expected) = save_vault {
                if !expected.matches(&v) { return android_save_vault_changed(); }
                let Some(partition) = partition else { return AgentResponse::err("bad_args", "missing save partition"); };
                credpivot_core::update_login_password_in_partition(
                    db.conn(), partition, &credential_id, &expected_revision, &username, &password,
                )
            } else {
                if cfg!(target_os = "android") {
                    return AgentResponse::err("bad_args", "missing Android system save target");
                }
                credpivot_core::update_login_from_browser(db.conn(), &credential_id, &expected_revision, &username, &password)
            };
            match updated {
                Ok(()) => { v.touch_activity(); AgentResponse::ok(json!({"updated":true})) },
                Err(credpivot_core::CoreError::Conflict) => AgentResponse::err("conflict", "记录已改变，请刷新后重试"),
                Err(_) => AgentResponse::err("vault", "密码更新失败"),
            }
        }
        AgentRequest::BrowserPartitions => {
            if !peer.is_native_host() { return AgentResponse::err("forbidden", "browser only"); }
            let v = st.vault.lock().await;
            if !v.unlocked { return AgentResponse::err("locked", "vault locked"); }
            let Some(db) = v.db.as_ref() else { return AgentResponse::err("locked", "vault locked"); };
            match credpivot_core::partitions::names(db.conn()) {
                Ok(payload) => AgentResponse::ok(payload),
                Err(_) => AgentResponse::err("vault", "分区读取失败"),
            }
        }
        AgentRequest::BrowserMfaSuggest { origin, credential_id, include_other_matches: _ } => {
            let v = st.vault.lock().await;
            if !v.unlocked { return AgentResponse::err("locked", "vault locked"); }
            let Some(db) = v.db.as_ref() else { return AgentResponse::err("locked", "vault locked"); };
            match credpivot_core::browser_mfa_candidates(db.conn(), &origin, opt_nonempty(&credential_id), partition) {
                Ok(payload) => AgentResponse::ok(payload),
                Err(_) => AgentResponse::err("vault", "MFA 候选读取失败"),
            }
        }
        AgentRequest::BrowserTotpCode { credential_id, origin, totp_id } => {
            if !peer.is_native_host() { return AgentResponse::err("forbidden", "browser only"); }
            let mut v=st.vault.lock().await;
            if !v.unlocked { return AgentResponse::err("locked", "vault locked"); }
            let Some(db)=v.db.as_ref() else { return AgentResponse::err("locked","vault locked"); };
            if totp_id.is_empty() { return AgentResponse::err("bad_args", "请选择当前网站的 MFA"); }
            if !credential_id.is_empty() && !credpivot_core::partitions::same_credentials(db.conn(),&credential_id,&totp_id).unwrap_or(false) {
                return AgentResponse::err("forbidden","partitions.errors.crossLink");
            }
            if !credpivot_core::browser_mfa_allowed(db.conn(), &origin, opt_nonempty(&credential_id), &totp_id, partition).unwrap_or(false) {
                return AgentResponse::err("origin_mismatch", "MFA 与网站不匹配");
            }
            let id = totp_id;
            match credpivot_core::manage_credentials(db.conn(),credpivot_core::VaultAction::TotpStatus {id,min_valid_seconds:5,passive:false}) {
                Ok(payload)=>{v.touch_activity();AgentResponse::ok(payload)},Err(_)=>AgentResponse::err("vault","MFA 读取失败"),
            }
        }
        AgentRequest::BrowserMfaAccounts { origin } => {
            let mut v = st.vault.lock().await;
            if !v.unlocked { return AgentResponse::err("locked", "vault locked"); }
            let Some(db) = v.db.as_ref() else { return AgentResponse::err("locked", "database not attached"); };
            let result = credpivot_core::browser_mfa_accounts(db.conn(), &origin);
            v.touch_activity();
            match result {
                Ok(payload) => AgentResponse::ok(payload),
                Err(error) => AgentResponse::err("vault", error.to_string()),
            }
        }
        AgentRequest::CredentialSuggest { origin } => {
            let mut v = st.vault.lock().await;
            if !v.unlocked {
                return AgentResponse::err("locked", "vault locked");
            }
            v.touch_activity();
            let items = match v.suggest_for_origin(&origin) {
                Ok(c) => c,
                Err(e) => return AgentResponse::err("vault", e.to_string()),
            };
            let items: Vec<_> = items
                .into_iter()
                .map(|item| {
                    let mut candidate = json!({
                        "id": item.id,
                        "origin": item.origin,
                        "username": item.username,
                        "display_name": item.display_name,
                        "current_revision": item.current_revision,
                    });
                    if let Some(totp_id) = item.linked_totp_id {
                        candidate["linked_totp_id"] = json!(totp_id);
                    }
                    candidate
                })
                .collect();
            AgentResponse::ok(json!({ "candidates": items }))
        }
        AgentRequest::CredentialFillPrepare {
            request_id,
            credential_id,
            origin,
            tab_id,
            frame_id,
            document_id,
        } => {
            let mut v = st.vault.lock().await;
            if !v.unlocked {
                return AgentResponse::err("locked", "vault locked");
            }
            v.touch_activity();
            if !v.db.as_ref().is_some_and(|db| db.login_summary(&credential_id).is_ok()) {
                return AgentResponse::err("not_found", "credential not found");
            }
            if !v.credential_matches_page(&credential_id, &origin) {
                return AgentResponse::err("origin_mismatch", "credential does not match page origin");
            }
            let now = now_ms();
            // 页面跳转或面板关闭后可能不再 consume，过期授权不能永久留在内存。
            st.pending_fills.retain(|_, grant| grant.expires_at_ms > now);
            if st.pending_fills.get(&request_id).is_some_and(|grant| grant.browser_session != peer.browser_session) {
                return AgentResponse::err("conflict", "fill request belongs to another browser session");
            }
            let grant = FillGrant {
                request_id: request_id.clone(),
                browser_session: peer.browser_session,
                credential_id,
                origin,
                tab_id,
                frame_id,
                document_id,
                expires_at_ms: now + FILL_TTL_MS,
            };
            let rid = grant.request_id.clone();
            st.pending_fills.insert(rid.clone(), grant);
            AgentResponse::ok(json!({ "prepared": true, "request_id": rid }))
        }
        AgentRequest::CredentialFillConsume {
            request_id,
            frame_id,
            document_id,
            origin,
        } => {
            let mut v = st.vault.lock().await;
            if !v.unlocked {
                return AgentResponse::err("locked", "vault locked");
            }
            v.touch_activity();
            // 先核对归属再领取，其他浏览器不能消费或清除本会话的填充票据。
            if st.pending_fills.get(&request_id).is_some_and(|grant| grant.browser_session != peer.browser_session) {
                return AgentResponse::err("request_gone", "unknown or cancelled request");
            }
            let grant = st.pending_fills.remove(&request_id);
            let grant = match grant {
                Some(g) => g,
                None => return AgentResponse::err("request_gone", "unknown or cancelled request"),
            };
            if now_ms() > grant.expires_at_ms {
                return AgentResponse::err("request_gone", "fill grant expired");
            }
            if grant.frame_id != frame_id || grant.document_id != document_id {
                return AgentResponse::err("frame_mismatch", "frame/document mismatch");
            }
            if grant.origin != origin {
                return AgentResponse::err("origin_mismatch", "origin mismatch");
            }
            match v.get_credential(&grant.credential_id) {
                Ok(c) => {
                    if !v.credential_matches_page(&grant.credential_id, &grant.origin) {
                        return AgentResponse::err("origin_mismatch", "credential origin mismatch");
                    }
                    if let Some(db)=v.db.as_ref() { let _=credpivot_core::record_credential_use(db.conn(),&grant.credential_id); }
                    let totp_code: Option<String> = None;
                    AgentResponse::ok(json!({
                    "username": c.username,
                    "password": c.password,
                    "origin": c.origin,
                    "linked_totp_id": c.linked_totp_id,
                    "totp_code": totp_code,
                }))
                }
                Err(_) => AgentResponse::err("not_found", "credential not found"),
            }
        }
        AgentRequest::CancelRequest { request_id } => {
            if st.pending_fills.get(&request_id).is_some_and(|grant|
                peer.is_app() || grant.browser_session == peer.browser_session) {
                st.pending_fills.remove(&request_id);
            }
            AgentResponse::ok(json!({ "cancelled": true }))
        }
        AgentRequest::CredentialGet { credential_id } => {
            let v = st.vault.lock().await;
            if !v.unlocked {
                return AgentResponse::err("locked", "vault locked");
            }
            match v.get_credential(&credential_id) {
                Ok(c) => {
                    if let Some(db)=v.db.as_ref() { let _=credpivot_core::record_credential_use(db.conn(),&credential_id); }
                    AgentResponse::ok(json!({"id":c.id,"origin":c.origin,"username":c.username,"password":c.password}))
                },
                Err(e) => AgentResponse::err("not_found", e.to_string()),
            }
        }
        AgentRequest::CredentialList { query, limit, offset } => {
            let mut v = st.vault.lock().await;
            if !v.unlocked {
                return AgentResponse::err("locked", "vault locked");
            }
            v.touch_activity();
            let lim = limit.unwrap_or(100);
            let Some(db)=v.db.as_ref() else { return AgentResponse::err("locked","database not attached"); };
            match credpivot_core::list_logins_page_in_partition(db.conn(), query.as_deref(), lim, offset, partition) {
                Ok(items) => AgentResponse::ok(json!({ "items": items })),
                Err(e) => AgentResponse::err("vault", e.to_string()),
            }
        }
        AgentRequest::CredentialUpdate {
            credential_id,
            expected_revision,
            origin,
            username,
            display_name,
            group_id,
            connection_host,
            linked_totp_id,
            password,
            website_rules,
            linked_mfa_ids,
            linked_ssh_key_ids,
            linked_passkey_ids,
        } => {
            let mut v = st.vault.lock().await;
            if !v.unlocked {
                return AgentResponse::err("locked", "vault locked");
            }
            v.touch_activity();
            match v.update_credential(
                &credential_id,
                &expected_revision,
                &origin,
                &username,
                &display_name,
                &connection_host,
                opt_nonempty(&linked_totp_id),
                opt_nonempty(&group_id),
                password.as_deref(),
                website_rules.as_deref(),
                linked_mfa_ids.as_deref(),
                linked_ssh_key_ids.as_deref(),
                linked_passkey_ids.as_deref(),
            ) {
                Ok(row) => {
                    if let Some(ids) = &linked_passkey_ids {
                        if let Some(db) = v.db.as_ref() {
                            if let Ok(origins) = credpivot_core::passkey::link_origins(db.conn(), ids) {
                                for origin in origins { crate::passkey_sites::queue_if_unset(&origin); }
                            }
                        }
                    }
                    let mut item = json!(row);
                    if peer.is_app() && refresh_linked_git_identities(&v, linked_ssh_key_ids.as_deref()) {
                        item["git_identity_update_pending"] = json!(true);
                    }
                    AgentResponse::ok(json!({ "updated": true, "item": item }))
                }
                Err(e) => {
                    let msg = e.to_string();
                    if msg.contains("revision conflict") {
                        AgentResponse::err("conflict", msg)
                    } else {
                        AgentResponse::err("vault", msg)
                    }
                }
            }
        }
        AgentRequest::CredentialTrash { item_id } => {
            let mut v = st.vault.lock().await;
            if !v.unlocked {
                return AgentResponse::err("locked", "vault locked");
            }
            v.touch_activity();
            match v.trash_credential_item(&item_id) {
                Ok(()) => AgentResponse::ok(json!({ "trashed": true })),
                Err(e) => AgentResponse::err("vault", e.to_string()),
            }
        }
        #[cfg(not(target_os = "android"))]
        AgentRequest::VaultManage { action: credpivot_core::VaultAction::SshGitForget { scope } } => {
            let mut v = st.vault.lock().await;
            if !v.unlocked { return AgentResponse::err("locked", "vault locked"); }
            v.touch_activity();
            match crate::git_identity::forget_binding(&mut v, &scope) {
                Ok(payload) => AgentResponse::ok(payload),
                Err(e) => AgentResponse::err("vault", e.to_string()),
            }
        }
        #[cfg(not(target_os = "android"))]
        AgentRequest::VaultManage { action: credpivot_core::VaultAction::SshAuthLog } => {
            // 套接字和进程内入口在加锁前读日志。这里只服务已经持有 IpcState 的直接调用。
            if !peer.is_app() { return AgentResponse::err("forbidden", "ssh authorization log is App-only"); }
            read_ssh_auth_log(&st.vault).await
        }
        #[cfg(not(target_os = "android"))]
        AgentRequest::VaultManage { action: credpivot_core::VaultAction::SshGitIdentityPreview { directory } } => {
            let v = st.vault.lock().await;
            if !v.unlocked { return AgentResponse::err("locked", "vault locked"); }
            match crate::git_identity::preview(&v, &directory) {
                Ok(payload) => AgentResponse::ok(payload),
                Err(e) => AgentResponse::err("vault", e.to_string()),
            }
        }
        #[cfg(not(target_os = "android"))]
        AgentRequest::VaultManage { action: credpivot_core::VaultAction::SshGitIdentityBind {
            directory, remote, key_id, config_revision, expected_identity,
        } } => {
            let mut v = st.vault.lock().await;
            if !v.unlocked { return AgentResponse::err("locked", "vault locked"); }
            v.touch_activity();
            match crate::git_identity::bind(&v, &directory, &remote, &key_id, &config_revision, &expected_identity) {
                Ok(payload) => {
                    v.ssh_authorization.clear();
                    AgentResponse::ok(payload)
                }
                Err(e) => AgentResponse::err("vault", e.to_string()),
            }
        }
        AgentRequest::VaultManage { action } => {
            let mut v = st.vault.lock().await;
            if !v.unlocked { return AgentResponse::err("locked", "vault locked"); }
            let revoke_ssh=matches!(&action,credpivot_core::VaultAction::SshGitForget {..} | credpivot_core::VaultAction::SshGitRechoose {..});
            #[cfg(not(target_os = "android"))]
            if let credpivot_core::VaultAction::SshGitRechoose {scope} = &action {
                if let Err(error)=crate::git_ssh::forget_trust(&v,scope) { return AgentResponse::err("vault",error.to_string()); }
            }
            if !action.is_passive() { v.touch_activity(); }
            // 导入和永久删除前保留可恢复快照，且失败时不执行危险操作。
            if matches!(&action, credpivot_core::VaultAction::BitwardenImport { .. } | credpivot_core::VaultAction::GoogleImport { .. } | credpivot_core::VaultAction::TrashPurge { .. } | credpivot_core::VaultAction::PartitionMoveApply {..} | credpivot_core::VaultAction::LoginMergeApply {..}) {
                let (Some(vmk), Some(db)) = (v.vmk.as_ref(), v.db.as_ref()) else { return AgentResponse::err("locked", "vault locked"); };
                if credpivot_core::create_restore_point_for_risky_op(&v.vault_dir, &**vmk, db.conn()).is_err() {
                    return AgentResponse::err("backup", "操作前的恢复点创建失败");
                }
            }
            let Some(db) = v.db.as_ref() else { return AgentResponse::err("locked", "database not attached"); };
            #[cfg(not(target_os = "android"))]
            let changes_ssh_rules = {
                use credpivot_core::VaultAction::*;
                let is_ssh = |item_id: &str| db.conn().query_row(
                    "SELECT EXISTS(SELECT 1 FROM ssh_keys WHERE item_id=?1)",
                    [item_id], |row| row.get::<_, bool>(0),
                ).unwrap_or(true);
                match &action {
                    ItemDetailsSave { item_id, .. } | TrashRestore { item_id, .. } => is_ssh(item_id),
                    ItemsBatch { operation, expected, .. } if matches!(operation.as_str(), "trash" | "restore") =>
                        expected.keys().any(|item_id| is_ssh(item_id)),
                    LoginDeleteApply { also, .. } => also.iter().any(|item_id| is_ssh(item_id)),
                    _ => false,
                }
            };
            let apply = || match (partition, action) {
                (Some(partition),credpivot_core::VaultAction::NoteCreate {title,text}) => credpivot_core::partitions::create_note(db.conn(),partition,&title,&text),
                (Some(partition),credpivot_core::VaultAction::SshImport {label,pem,passphrase}) => credpivot_core::partitions::import_ssh_key(db.conn(),partition,&label,&pem,&passphrase),
                (_,action) => credpivot_core::manage_credentials(db.conn(),action),
            };
            #[cfg(not(target_os = "android"))]
            let result = if changes_ssh_rules {
                match crate::git_ssh::update_remembered_routes(&v, || Ok(apply())) {
                    Ok(result) => result,
                    Err(error) => return AgentResponse::err("vault", error.to_string()),
                }
            } else { apply() };
            #[cfg(target_os = "android")]
            let result = apply();
            match result {
                Ok(payload) => {
                    if revoke_ssh { v.ssh_authorization.clear(); }
                    #[cfg(not(target_os = "android"))]
                    let mut payload = payload;
                    #[cfg(not(target_os = "android"))]
                    if let Some(key_id) = payload["git_identity_changed_for"].as_str() {
                        let pending = crate::git_identity::refresh_bindings(&v, key_id).unwrap_or(true);
                        payload["git_identity_update_pending"] = json!(pending);
                    }
                    if let (Some(key_id), Some(comment)) = (
                        payload["ssh_key_id"].as_str(), payload["ssh_public_comment"].as_str(),
                    ) {
                        if v.ssh_signing_key_id.as_deref() == Some(key_id) {
                            v.ssh_signing_key_comment = comment.to_string();
                        }
                    }
                    AgentResponse::ok(payload)
                }
                Err(credpivot_core::CoreError::Conflict) => AgentResponse::err("conflict", "记录已改变，请刷新重试"),
                Err(e) => AgentResponse::err("vault", e.to_string()),
            }
        }
        AgentRequest::SecuritySummary => {
            let v = st.vault.lock().await;
            if !v.unlocked {
                return AgentResponse::err("locked", "vault locked");
            }
            match v.security_summary() {
                Ok(s) => AgentResponse::ok(json!({ "summary": s })),
                Err(e) => AgentResponse::err("vault", e.to_string()),
            }
        }
        AgentRequest::ImportBitwarden { json } => {
            let mut v = st.vault.lock().await;
            if !v.unlocked {
                return AgentResponse::err("locked", "vault locked");
            }
            v.touch_activity();
            match v.import_bitwarden(&json, partition.unwrap_or(credpivot_core::partitions::PERSONAL)) {
                Ok(report) => AgentResponse::ok(json!({ "report": report })),
                Err(e) => AgentResponse::err("vault", e.to_string()),
            }
        }
        AgentRequest::TotpList => {
            let v = st.vault.lock().await;
            if !v.unlocked {
                return AgentResponse::err("locked", "vault locked");
            }
            match v.list_totp() {
                Ok(items) => AgentResponse::ok(json!({ "items": items })),
                Err(e) => AgentResponse::err("vault", e.to_string()),
            }
        }
        AgentRequest::TotpCreate {
            issuer,
            account,
            secret_base32,
            group_id,
            website_rules,
        } => {
            let mut v = st.vault.lock().await;
            if !v.unlocked {
                return AgentResponse::err("locked", "vault locked");
            }
            v.touch_activity();
            let result=(|| -> credpivot_core::Result<credpivot_core::TotpListRow> {
                let db=v.db.as_ref().ok_or_else(||credpivot_core::CoreError::format("database not attached"))?;
                let id=credpivot_core::insert_totp_with_rules_in_partition(db.conn(),partition.unwrap_or(credpivot_core::partitions::PERSONAL),
                &issuer,
                &account,
                &secret_base32,
                group_id.as_deref().and_then(|s| opt_nonempty(s)),
                &website_rules)?;
                db.list_totp()?.into_iter().find(|row|row.id==id).ok_or_else(||credpivot_core::CoreError::format("MFA not found"))
            })();
            match result {
                Ok(row) => AgentResponse::ok(json!({ "item": row })),
                Err(e) => AgentResponse::err("vault", e.to_string()),
            }
        }
        AgentRequest::TotpReveal { totp_id } => {
            let v = st.vault.lock().await;
            if !v.unlocked {
                return AgentResponse::err("locked", "vault locked");
            }
            match v.totp_reveal(&totp_id) {
                Ok(reveal) => AgentResponse::ok(json!({ "reveal": reveal })),
                Err(e) => AgentResponse::err("vault", e.to_string()),
            }
        }
        AgentRequest::TotpCode { totp_id } => {
            let v = st.vault.lock().await;
            if !v.unlocked {
                return AgentResponse::err("locked", "vault locked");
            }
            match v.totp_code(&totp_id) {
                Ok(code) => AgentResponse::ok(json!({ "code": code })),
                Err(e) => AgentResponse::err("vault", e.to_string()),
            }
        }
        AgentRequest::SshKeyList => {
            let v = st.vault.lock().await;
            if !v.unlocked {
                return AgentResponse::err("locked", "vault locked");
            }
            match v.list_ssh_keys() {
                Ok(items) => AgentResponse::ok(json!({
                    "items": items,
                    "storage_path": v.vault_dir.join(credpivot_core::DB_FILENAME).to_string_lossy(),
                    "agent_socket": crate::paths::ssh_agent_socket_path().to_string_lossy(),
                })),
                Err(e) => AgentResponse::err("vault", e.to_string()),
            }
        }
        AgentRequest::SshKeyGenerate {
            label,
            set_default,
            group_id,
            comment,
            sign_policy,
            git_rules,
        } => {
            let mut v = st.vault.lock().await;
            if !v.unlocked {
                return AgentResponse::err("locked", "vault locked");
            }
            v.touch_activity();
            let def = set_default.unwrap_or(false);
            let Some(db)=v.db.as_ref() else { return AgentResponse::err("locked","database not attached"); };
            let generate = || credpivot_core::generate_ssh_key_with_options_in_partition(db.conn(), partition.unwrap_or(credpivot_core::partitions::PERSONAL),
                &label,
                def,
                group_id.as_deref().and_then(|s| opt_nonempty(s)),
                &comment,
                &sign_policy,
                &git_rules,
            );
            #[cfg(not(target_os = "android"))]
            let result = if git_rules.is_empty() {
                generate()
            } else {
                match crate::git_ssh::update_remembered_routes(&v, || Ok(generate())) {
                    Ok(result) => result,
                    Err(error) => return AgentResponse::err("vault", error.to_string()),
                }
            };
            #[cfg(target_os = "android")]
            let result = generate();
            match result {
                Ok(row) => match v.sync_ssh_from_db() {
                    Ok(()) => AgentResponse::ok(json!({"item":row})),
                    Err(e) => AgentResponse::err("vault",e.to_string()),
                },
                Err(e) => AgentResponse::err("vault", e.to_string().trim_start_matches("invalid format: ")),
            }
        }
        AgentRequest::SshSelectKey { key_id } => {
            let mut v = st.vault.lock().await;
            if !v.unlocked {
                return AgentResponse::err("locked", "vault locked");
            }
            v.touch_activity();
            match v.select_ssh_key(&key_id) {
                Ok(()) => AgentResponse::ok(json!({ "selected": key_id })),
                Err(e) => AgentResponse::err("vault", e.to_string()),
            }
        }
        AgentRequest::TerminalConnect { .. } => AgentResponse::err("forbidden", "terminal connection requires its dedicated socket entry"),
        AgentRequest::TerminalConnectPending => {
            let mut vault = st.vault.lock().await;
            AgentResponse::ok(json!({"requests": crate::terminal_connect::pending(&mut vault)}))
        }
        AgentRequest::TerminalConnectResolve { request_id, approved } => crate::terminal_connect::resolve(st, &request_id, approved).await,
        AgentRequest::SshSessionPrepare {
            host,
            port,
            user,
            login_credential_id,
            totp_id,
            server_profile_id,
        } => {
            if peer.is_native_host() {
                return AgentResponse::err("forbidden", "extension cannot prepare ssh session");
            }
            let mut v = st.vault.lock().await;
            if !v.unlocked {
                return AgentResponse::err("locked", "vault locked");
            }
            v.touch_activity();
            if host.trim().is_empty() || user.trim().is_empty()
                || (login_credential_id.trim().is_empty() && server_profile_id.trim().is_empty())
            {
                return AgentResponse::err("bad_args", "host, user and a credential source are required");
            }
            let totp = totp_id.filter(|s| !s.trim().is_empty());
            let source = if server_profile_id.trim().is_empty() { None } else {
                match crate::terminal_connect::SessionSource::from_request(
                    &v, server_profile_id.trim(), &host, port, &user, &login_credential_id, totp.as_deref(),
                ) {
                    Ok(source) => Some(source),
                    Err(message) => return AgentResponse::err("vault", message),
                }
            };
            if !login_credential_id.trim().is_empty()
                && !v.db.as_ref().is_some_and(|db| db.login_summary(&login_credential_id).is_ok())
            {
                return AgentResponse::err("not_found", "login credential not found");
            }
            if let Some(totp)=&totp {
                let Some(db)=v.db.as_ref() else { return AgentResponse::err("locked","vault locked"); };
                let same = if login_credential_id.trim().is_empty() {
                    credpivot_core::partitions::server_profile_matches_totp(db.conn(), server_profile_id.trim(), totp).unwrap_or(false)
                } else {
                    credpivot_core::partitions::same_credentials(db.conn(), &login_credential_id, totp).unwrap_or(false)
                };
                if !same {
                    return AgentResponse::err("forbidden","partitions.errors.crossLink");
                }
            }
            let identity_file = match source.as_ref() {
                Some(source) => match source.identity_file(&v) {
                    Ok(path) => path,
                    Err(message) => return AgentResponse::err("vault", message),
                },
                None => None,
            };
            let session_id = prepare_session(
                &mut st.pending_ssh_sessions,
                &host,
                port,
                &user,
                &login_credential_id,
                totp,
                "",
            );
            if let Some(source) = source {
                if let Some(grant) = st.pending_ssh_sessions.get_mut(&session_id) {
                    grant.allow_account_mfa_fallback = false;
                    grant.connection_source = Some(source);
                }
            }
            AgentResponse::ok(json!({
                "session_id": session_id,
                "expires_in_ms": SSH_SESSION_TTL_MS,
                "identity_file": identity_file,
            }))
        }
        AgentRequest::SshAskpass {
            session_id,
            prompt,
            force_kind,
        } => {
            if !peer.is_askpass() {
                return AgentResponse::err("peer_denied", "ssh askpass requires credpivot-askpass peer");
            }
            let mut v = st.vault.lock().await;
            if !v.unlocked {
                return AgentResponse::err("locked", "vault locked");
            }
            v.touch_activity();
            match consume_askpass_secret(
                &mut st.pending_ssh_sessions,
                &mut v,
                &session_id,
                &prompt,
                force_kind.as_deref(),
            ) {
                Ok(secret) => AgentResponse::ok(json!({ "secret": secret })),
                Err(e) => AgentResponse::err("askpass_denied", e.to_string()),
            }
        }
        AgentRequest::RecoveryCodesList => {
            let v = st.vault.lock().await;
            if !v.unlocked { return AgentResponse::err("locked", "vault locked"); }
            match v.list_recovery_codes() {
                Ok(items) => {
                    // 列表仅返回元数据，二次验证后再按条目读取恢复码。
                    let items: Vec<_> = items.into_iter().map(|item| {
                        let recovery_id = item.id.clone();
                        let mut value = json!(item);
                        let count = value["codes"].as_array().map_or(0, Vec::len);
                        value.as_object_mut().unwrap().remove("codes");
                        value["code_count"] = json!(count);
                        let (total, remaining) = v.db.as_ref().and_then(|db| db.conn().query_row(
                            "SELECT COUNT(*),COALESCE(SUM(used_at_ms IS NULL),0) FROM recovery_code_entries WHERE recovery_id=?1",
                            [&recovery_id], |r| Ok((r.get::<_, i64>(0)?,r.get::<_, i64>(1)?))).ok()).unwrap_or((count as i64,0));
                        value["code_count"] = json!(total);
                        value["remaining_count"] = json!(remaining);
                        value
                    }).collect();
                    AgentResponse::ok(json!({ "items": items }))
                }
                Err(e) => AgentResponse::err("vault", e.to_string()),
            }
        }
        AgentRequest::RecoveryCodesGet { id } => {
            let v = st.vault.lock().await;
            if !v.unlocked { return AgentResponse::err("locked", "vault locked"); }
            match v.list_recovery_codes() {
                Ok(items) => match items.into_iter().find(|item| item.id == id) {
                    Some(item) => AgentResponse::ok(json!({ "item": item })),
                    None => AgentResponse::err("not_found", "recovery codes not found"),
                },
                Err(e) => AgentResponse::err("vault", e.to_string()),
            }
        }
        AgentRequest::RecoveryCodesCreate { service_name, codes } => {
            let mut v = st.vault.lock().await;
            if !v.unlocked {
                return AgentResponse::err("locked", "vault locked");
            }
            v.touch_activity();
            let Some(db)=v.db.as_ref() else { return AgentResponse::err("locked","database not attached"); };
            match credpivot_core::insert_recovery_codes_in_partition(db.conn(), partition.unwrap_or(credpivot_core::partitions::PERSONAL),&service_name, &codes) {
                Ok(row) => AgentResponse::ok(json!({ "item": row })),
                Err(e) => AgentResponse::err("vault", e.to_string()),
            }
        }
        AgentRequest::RecoveryCodesUpdate {
            id,
            expected_revision,
            service_name,
            codes,
        } => {
            let mut v = st.vault.lock().await;
            if !v.unlocked {
                return AgentResponse::err("locked", "vault locked");
            }
            v.touch_activity();
            match v.update_recovery_codes(&id, &expected_revision, &service_name, &codes) {
                Ok(row) => AgentResponse::ok(json!({ "item": row })),
                Err(e) => {
                    let msg = e.to_string();
                    if msg.contains("revision conflict") {
                        AgentResponse::err("conflict", msg)
                    } else {
                        AgentResponse::err("vault", msg)
                    }
                }
            }
        }
        AgentRequest::RestorePointsList => {
            let v = st.vault.lock().await;
            if !v.unlocked {
                return AgentResponse::err("locked", "vault locked");
            }
            if !v.unlocked_for_read_only_check() {
                return AgentResponse::err("restore_point_verify", "agent.diagnosticMessage.text.item2");
            }
            match v.list_restore_points() {
                Ok(points) => AgentResponse::ok(json!({ "points": points })),
                Err(e) => AgentResponse::err("vault", e.to_string()),
            }
        }
        AgentRequest::RestorePointVerify { created_at_ms, password } => {
            let password = password.map(zeroize::Zeroizing::new);
            let v = st.vault.lock().await;
            let password = password.as_ref().map(|password| password.as_str());
            match v.verify_restore_point(created_at_ms, password) {
                Ok(()) => AgentResponse::ok(json!({"verified":true})),
                Err(stage) => AgentResponse::err("restore_point_verify", stage),
            }
        }
        AgentRequest::RestorePointRecover {
            created_at_ms,
            target_dir,
            password,
        } => {
            let v = st.vault.lock().await;
            if !v.unlocked {
                return AgentResponse::err("locked", "vault locked");
            }
            match v.recover_restore_point(created_at_ms, &target_dir, password.as_deref()) {
                Ok(()) => AgentResponse::ok(json!({ "recovered": true, "target_dir": target_dir })),
                Err(e) => AgentResponse::err("vault", e.to_string()),
            }
        }
        AgentRequest::VaultMigrate { target_dir } => {
            let mut v = st.vault.lock().await;
            if !v.unlocked {
                return AgentResponse::err("locked", "vault locked");
            }
            v.touch_activity();
            match v.migrate_vault_to(&target_dir) {
                Ok(()) => AgentResponse::ok(json!({ "migrated": true, "vault_path": target_dir })),
                Err(e) => AgentResponse::err("vault", e.to_string()),
            }
        }
        AgentRequest::VaultSecurityRebuild { password, recovery_key } => {
            let mut v = st.vault.lock().await;
            if !v.unlocked {
                return AgentResponse::err("locked", "vault locked");
            }
            v.touch_activity();
            match v.security_rebuild(&password, &recovery_key) {
                Ok(new_recovery_key) => {
                    let warning = if v.unlocked { None } else {
                        Some("安全重建已完成，但会话恢复失败。请先保存新的恢复密钥，再重新解锁保险库。")
                    };
                    drop(v);
                    revoke_extension_gate(st);
                    st.pending_ssh_sessions.clear();
                    AgentResponse::ok(json!({
                        "rebuilt": true,
                        "new_recovery_key": new_recovery_key,
                        "warning": warning,
                    }))
                }
                Err(e) => AgentResponse::err("vault", e.to_string()),
            }
        }
        AgentRequest::BackupStatus => {
            let v = st.vault.lock().await;
            if !v.unlocked {
                return AgentResponse::err("locked", "vault locked");
            }
            match v.backup_status() {
                Ok(s) => AgentResponse::ok(json!({ "status": s })),
                Err(e) => AgentResponse::err("vault", e.to_string()),
            }
        }
        // The only supported entry is the direct in-process App request, never a socket or a wrapped request.
        AgentRequest::CloudStageBegin{..}|AgentRequest::CloudStageEnd{..}=>AgentResponse::err("forbidden","App-only private staging"),
        AgentRequest::SyncS3Verify { .. } => AgentResponse::err("forbidden", "App-only verification"),
        AgentRequest::VaultRehearseOvb { .. } => AgentResponse::err("forbidden", "App-only rehearsal"),
        AgentRequest::VaultVerifyOvb { ovb_path, password } => {
            let v = st.vault.lock().await;
            if !v.unlocked {
                return AgentResponse::err("locked", "vault locked");
            }
            match v.verify_ovb_file(&ovb_path, &password) {
                Ok(()) => AgentResponse::ok(json!({ "verified": true })),
                Err(e) => AgentResponse::err("vault", e.to_string()),
            }
        }
        AgentRequest::VaultExportBundle { output_path, password } => {
            let mut v = st.vault.lock().await;
            match v.export_bundle(&output_path, &password) {
                Ok(result) => AgentResponse::ok(result),
                Err(e) => AgentResponse::err("vault", e.to_string()),
            }
        }
        AgentRequest::VaultInspectBundle { input_path } => match crate::vault_bundle::inspect(&input_path) {
            Ok(result) => AgentResponse::ok(result),
            Err(e) => AgentResponse::err("vault", e.to_string()),
        },
        AgentRequest::VaultImportBundle { input_path, target_dir, password, preview_token, restore_settings, use_recovery } => {
            let mut v = st.vault.lock().await;
            if restore_settings && v.vault_exists() && !v.authorize_sensitive_operation() {
                return AgentResponse::err("auth_required", "identity verification required");
            }
            match crate::vault_bundle::import(&input_path, &target_dir, &password, use_recovery, &preview_token, restore_settings) {
                Ok(result) => {
                    v.apply_settings(credpivot_core::effective_app_settings());
                    if v.idle_expired() { v.lock(); }
                    drop(v);
                    if restore_settings { revoke_extension_gate(st); st.pending_fills.clear(); st.pending_ssh_sessions.clear(); }
                    AgentResponse::ok(result)
                },
                Err(e) => AgentResponse::err("vault", e.to_string()),
            }
        }
        AgentRequest::VaultExportJson { output_path, password } => {
            let mut v = st.vault.lock().await;
            match v.export_json(&output_path, &password) {
                Ok(()) => AgentResponse::ok(json!({"exported": true})),
                Err(e) => AgentResponse::err("vault", e.to_string()),
            }
        }
        AgentRequest::VaultImportJson { input_path, target_dir, password } => {
            // 持有会话锁，避免导入途中其他请求切换当前保险库。
            let _v = st.vault.lock().await;
            let result = (|| -> credpivot_core::Result<String> {
                let file = std::fs::File::open(&input_path).map_err(|_| credpivot_core::CoreError::format("无法读取明文文件"))?;
                use std::io::Read;
                let mut json = String::new();
                file.take(64 * 1024 * 1024 + 1).read_to_string(&mut json).map_err(|_| credpivot_core::CoreError::format("无法读取明文文件"))?;
                if json.len() > 64 * 1024 * 1024 { return Err(credpivot_core::CoreError::limit("明文文件最大 64 MiB")); }
                credpivot_core::import_logical_json_to_dir(&json, std::path::Path::new(&target_dir), &password)
            })();
            match result {
                Ok(key) => AgentResponse::ok(json!({"imported":true,"new_recovery_key":key})),
                Err(_) => AgentResponse::err("vault", "导入失败：请检查文件格式与版本、新主密码长度及目标目录是否为空"),
            }
        }
        AgentRequest::VaultResetRecoveryKey { password, recovery_key } => {
            let mut v = st.vault.lock().await;
            match v.reset_recovery_key(&password, &recovery_key) {
                Ok(key) => {
                    drop(v);
                    revoke_extension_gate(st);
                    st.pending_ssh_sessions.clear();
                    AgentResponse::ok(json!({"new_recovery_key": key}))
                },
                Err(e) => AgentResponse::err("vault", e.to_string()),
            }
        }
        AgentRequest::VaultVerifyRecoveryKey { recovery_key } => {
            let v = st.vault.lock().await;
            if !v.unlocked {
                return AgentResponse::err("locked", "vault locked");
            }
            match v.verify_recovery_key(&recovery_key) {
                Ok(()) => AgentResponse::ok(json!({ "verified": true })),
                Err(e) => AgentResponse::err("vault", e.to_string()),
            }
        }
        AgentRequest::CredentialGroupList { scope } => {
            let v = st.vault.lock().await;
            if !v.unlocked {
                return AgentResponse::err("locked", "vault locked");
            }
            match v.list_credential_groups(&scope) {
                Ok(items) => AgentResponse::ok(json!({ "items": items })),
                Err(e) => AgentResponse::err("vault", e.to_string()),
            }
        }
        AgentRequest::CredentialGroupCreate { scope, name } => {
            let mut v = st.vault.lock().await;
            if !v.unlocked {
                return AgentResponse::err("locked", "vault locked");
            }
            v.touch_activity();
            let Some(db)=v.db.as_ref() else { return AgentResponse::err("locked","database not attached"); };
            match credpivot_core::create_credential_group_in_partition(db.conn(), partition.unwrap_or(credpivot_core::partitions::PERSONAL),&scope, &name) {
                Ok(item) => AgentResponse::ok(json!({ "item": item })),
                Err(e) => AgentResponse::err("vault", e.to_string()),
            }
        }
        AgentRequest::CredentialGroupDelete { id } => {
            let mut v = st.vault.lock().await;
            if !v.unlocked {
                return AgentResponse::err("locked", "vault locked");
            }
            v.touch_activity();
            match v.delete_credential_group(&id) {
                Ok(()) => AgentResponse::ok(json!({ "deleted": true })),
                Err(e) => AgentResponse::err("vault", e.to_string()),
            }
        }
        AgentRequest::CredentialItemSetGroup { item_id, group_id } => {
            let mut v = st.vault.lock().await;
            if !v.unlocked {
                return AgentResponse::err("locked", "vault locked");
            }
            v.touch_activity();
            match v.set_item_group(&item_id, opt_nonempty(&group_id)) {
                Ok(()) => AgentResponse::ok(json!({ "updated": true })),
                Err(e) => AgentResponse::err("vault", e.to_string()),
            }
        }
        AgentRequest::ServerProfileList => {
            let v = st.vault.lock().await;
            if !v.unlocked {
                return AgentResponse::err("locked", "vault locked");
            }
            match v.list_server_profiles() {
                Ok(items) => AgentResponse::ok(json!({ "items": items })),
                Err(e) => AgentResponse::err("vault", e.to_string()),
            }
        }
        AgentRequest::ServerProfileCreate {
            label,
            host,
            port,
            manual_username,
            linked_login_id,
            linked_totp_id,
            linked_ssh_key_id,
            group_id,
            manual_secret,
        } => {
            let mut v = st.vault.lock().await;
            if !v.unlocked {
                return AgentResponse::err("locked", "vault locked");
            }
            v.touch_activity();
            let Some(db)=v.db.as_ref() else { return AgentResponse::err("locked","database not attached"); };
            match credpivot_core::insert_server_profile_in_partition(db.conn(), partition.unwrap_or(credpivot_core::partitions::PERSONAL),
                &label,
                &host,
                port,
                &manual_username,
                linked_login_id.as_deref().and_then(|s| opt_nonempty(s)),
                linked_totp_id.as_deref().and_then(|s| opt_nonempty(s)),
                linked_ssh_key_id.as_deref().and_then(|s| opt_nonempty(s)),
                group_id.as_deref().and_then(|s| opt_nonempty(s)),
                manual_secret.as_deref(),
            ) {
                Ok(item) => AgentResponse::ok(json!({ "item": item })),
                Err(e) => AgentResponse::err("vault", e.to_string()),
            }
        }
        AgentRequest::ServerProfileUpdate {
            id,
            expected_revision,
            label,
            host,
            port,
            manual_username,
            linked_login_id,
            linked_totp_id,
            linked_ssh_key_id,
            group_id,
            manual_secret,
        } => {
            let mut v = st.vault.lock().await;
            if !v.unlocked {
                return AgentResponse::err("locked", "vault locked");
            }
            v.touch_activity();
            match v.update_server_profile(
                &id,
                &expected_revision,
                &label,
                &host,
                port,
                &manual_username,
                opt_nonempty(&linked_login_id),
                opt_nonempty(&linked_totp_id),
                opt_nonempty(&linked_ssh_key_id),
                opt_nonempty(&group_id),
                manual_secret.as_deref(),
            ) {
                Ok(item) => AgentResponse::ok(json!({ "item": item })),
                Err(e) => {
                    let msg = e.to_string();
                    if msg.contains("revision conflict") || msg.contains("Conflict") {
                        AgentResponse::err("conflict", msg)
                    } else {
                        AgentResponse::err("vault", msg)
                    }
                }
            }
        }
        AgentRequest::DiagnosticLogTail { max_lines, file } => {
            let lines = max_lines.clamp(1, 2000);
            match crate::diagnostics::read_log(file.as_deref(), lines) {
                Ok((path, text, files)) => AgentResponse::ok(json!({
                    "file": path.file_name().and_then(|v| v.to_str()),
                    "path": path.to_string_lossy(), "files": files,
                    "text": text, "order": "newest_first",
                    "level": crate::diagnostics::level(),
                })),
                Err(_) => AgentResponse::err("diagnostics", "log file unavailable"),
            }
        }
        AgentRequest::DiagnosticLogSetLevel { level } => {
            match crate::diagnostics::set_level(level) {
                Ok(()) => {
                    crate::diagnostics::info("diagnostics", "log level updated");
                    AgentResponse::ok(json!({ "level": level }))
                }
                Err(_) => AgentResponse::err("log_config", "日志级别保存失败"),
            }
        }
        AgentRequest::DiagnosticGoogleDriveAuth { attempt, stage, outcome, http_status, reason } => {
            crate::diagnostics::google_drive_auth_event(attempt, &stage, &outcome, http_status, reason.as_deref());
            AgentResponse::ok(json!({}))
        }
    };
    if bump_gate_activity && matches!(&resp, AgentResponse::Ok { .. }) {
        touch_extension_gate_native_activity(st, peer.browser_session);
    }
    resp
}

fn refresh_linked_git_identities(vault: &crate::VaultSession, key_ids: Option<&[String]>) -> bool {
    #[cfg(not(target_os = "android"))]
    {
        let mut pending = false;
        for key_id in key_ids.unwrap_or_default() {
            pending |= crate::git_identity::refresh_bindings(vault, key_id).unwrap_or(true);
        }
        pending
    }
    #[cfg(target_os = "android")]
    {
        let _ = (vault, key_ids);
        false
    }
}

fn opt_nonempty(s: &str) -> Option<&str> {
    let t = s.trim();
    if t.is_empty() {
        None
    } else {
        Some(t)
    }
}

fn now_ms() -> u128 {
    SystemTime::now()
        .duration_since(UNIX_EPOCH)
        .map(|d| d.as_millis())
        .unwrap_or(0)
}

#[cfg(target_os = "macos")]
fn socket_identity(stream: &tokio::net::UnixStream) -> Result<(u32, [u8; 32])> {
    use std::os::unix::io::AsRawFd;
    let peer = connected_peer(stream.as_raw_fd())?;
    Ok((peer.pid, peer.audit_token))
}

#[cfg(not(any(target_os = "macos", target_os = "android")))]
fn socket_identity(_stream: &tokio::net::UnixStream) -> Result<(u32, [u8; 32])> {
    // Android 仅允许进程内调用，不能把缺少桌面进程身份校验解释为授权成功。
    Err(AgentError::PeerDenied("external IPC is unavailable on this platform".into()))
}

#[cfg(all(test, not(target_os = "android")))]
mod connection_tests {
    use super::*;

    fn locked_state(path: &std::path::Path) -> IpcState {
        IpcState { vault: Arc::new(Mutex::new(VaultSession::new_at(path.into()))),
            pending_fills: HashMap::new(), pending_ssh_sessions: HashMap::new(),
            peer_auth: PeerAuthConfig::default(), extension_gates: HashMap::new(),
            extension_gate_pending_session: None, shutting_down: false }
    }

    #[tokio::test]
    async fn askpass_denies_sensitive_requests_and_wrappers_before_any_dispatch() {
        let dir = tempfile::tempdir().unwrap();
        let mut st = locked_state(dir.path());
        let peer = RequestPeerContext { kind: PeerKind::Askpass, browser_session: None };
        let cases = [
            json!({"type":"status"}), json!({"type":"credential_list","query":""}),
            json!({"type":"credential_get","credential_id":"fixture"}),
            json!({"type":"import_bitwarden","json":"{}"}),
            json!({"type":"partition_request","partition_id":"personal","request":{"type":"ssh_askpass","session_id":"fixture","prompt":"Password:"}}),
            json!({"type":"sync_session_work","generation":0,"request":{"type":"sync_backup_for_plan","plan_id":"fixture","host_name":""}}),
        ];
        for value in cases {
            let req: AgentRequest = serde_json::from_value(value).unwrap();
            assert!(matches!(handle_request(&mut st, req, peer).await,
                AgentResponse::Err { code, .. } if code == "forbidden"));
        }
        let req = AgentRequest::SshAskpass {session_id:"fixture".into(),prompt:"Password:".into(),force_kind:None};
        assert!(matches!(handle_request(&mut st, req, peer).await,
            AgentResponse::Err {code, ..} if code == "locked"));
    }

    #[tokio::test]
    async fn partition_wrapper_cannot_bypass_session_bound_sync_requirement() {
        let dir = tempfile::tempdir().unwrap();
        let mut st = locked_state(dir.path());
        for request in [
            json!({"type":"sync_backup_for_plan","plan_id":"fixture","host_name":""}),
            json!({"type":"sync_apply_prepared","plan_id":"fixture","host_name":"","backup_ticket":"fixture"}),
            json!({"type":"sync_session_work","generation":0,"request":{"type":"sync_backup_for_plan","plan_id":"fixture","host_name":""}}),
        ] {
            let req = serde_json::from_value(json!({"type":"partition_request","partition_id":"personal","request":request})).unwrap();
            assert!(matches!(handle_request(&mut st, req, RequestPeerContext::app()).await,
                AgentResponse::Err {code, ..} if code == "forbidden"));
        }
    }

    #[tokio::test]
    async fn authentication_does_not_wait_for_business_lock_or_parse_request() {
        let dir = tempfile::tempdir().unwrap();
        let cfg = PeerAuthConfig::default();
        let state = Arc::new(Mutex::new(IpcState {
            vault: Arc::new(Mutex::new(VaultSession::new_at(dir.path().to_path_buf()))),
            pending_fills: HashMap::new(),
            pending_ssh_sessions: HashMap::new(),
            peer_auth: cfg.clone(),
            extension_gates: HashMap::new(),
            extension_gate_pending_session: None,
            shutting_down: false,
        }));
        let _busy = state.lock().await;
        for identity in [
            Err(AgentError::PeerDenied("identity unavailable".into())),
            Ok((u32::MAX, [0u8; 32])),
        ] {
            let (mut server, mut client) = tokio::net::UnixStream::pair().unwrap();
            // 故意发送非 JSON：必须返回认证拒绝，而不是解析失败或等待业务锁。
            client.write_all(&[1, 0, 0, 0, 0xff]).await.unwrap();
            tokio::time::timeout(
                Duration::from_secs(1),
                handle_ipc_connection(&mut server, state.clone(), &cfg, identity),
            ).await.expect("authentication waited for business lock").unwrap();
            let body = read_ipc_body(&mut client).await.unwrap();
            let response: AgentResponse = serde_json::from_slice(&body).unwrap();
            assert!(matches!(response, AgentResponse::Err { code, .. } if code == "peer_denied"));
        }
    }
}
