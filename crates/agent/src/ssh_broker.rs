//! SSH-only channel: kernel message identity + a private reply port, never a bearer token.
use crate::{ipc::IpcState, AgentResponse};
use serde::{Deserialize, Serialize};
use std::{
    collections::HashMap,
    ffi::CString,
    sync::{
        atomic::{AtomicBool, Ordering},
        Arc, Mutex,
    },
    time::{Duration, Instant},
};
use tokio::sync::{watch, Mutex as AsyncMutex};
use zeroize::Zeroizing;

const MAX: usize = 4 * 1024 * 1024;
const MAX_CHANNELS: usize = 8;
extern "C" {
    fn cp_mach_allocate(port: *mut u32) -> i32;
    fn cp_mach_destroy(port: u32);
    fn cp_mach_release(port: u32);
    fn cp_mach_alive(port: u32) -> i32;
    #[cfg(test)]
    fn cp_mach_send_refs(port: u32) -> u32;
    fn cp_mach_publish(name: *const std::ffi::c_char, port: u32) -> i32;
    fn cp_mach_unpublish(name: *const std::ffi::c_char, own: u32);
    fn cp_mach_lookup(name: *const std::ffi::c_char, port: *mut u32) -> i32;
    fn cp_mach_send(destination: u32, reply: u32, data: *const u8, length: u32) -> i32;
    fn cp_mach_receive(
        port: u32,
        timeout: u32,
        data: *mut u8,
        capacity: u32,
        length: *mut u32,
        reply: *mut u32,
        audit: *mut u8,
    ) -> i32;
}
fn service() -> CString {
    CString::new(format!(
        "com.credpivot.ssh-broker.{}.{}",
        unsafe { libc::geteuid() },
        if crate::MACOS_DEBUG_BUILD {
            "debug"
        } else {
            "release"
        }
    ))
    .unwrap()
}
pub(crate) struct ReceivePort(pub(crate) u32);
impl ReceivePort {
    pub(crate) fn new() -> Result<Self, String> {
        let mut p = 0;
        let r = unsafe { cp_mach_allocate(&mut p) };
        if r == 0 {
            Ok(Self(p))
        } else {
            Err(format!("Mach receive port unavailable ({r})"))
        }
    }
    fn receive(&self, timeout: u32) -> Result<Option<Message>, String> {
        self.receive_bounded(timeout, MAX)
    }
    pub(crate) fn receive_bounded(&self, timeout: u32, capacity: usize) -> Result<Option<Message>, String> {
        let mut data = Zeroizing::new(vec![0; capacity]);
        let (mut length, mut reply) = (0, 0);
        let mut audit = [0; 32];
        let r = unsafe {
            cp_mach_receive(
                self.0,
                timeout,
                data.as_mut_ptr(),
                capacity as u32,
                &mut length,
                &mut reply,
                audit.as_mut_ptr(),
            )
        };
        match r {
            0 => {
                data.truncate(length as usize);
                Ok(Some(Message {
                    data,
                    audit,
                    reply: if reply == 0 {
                        None
                    } else {
                        Some(SendPort(reply))
                    },
                }))
            }
            1 | 2 => Ok(None),
            _ => Err(format!("Mach receive failed ({r})")),
        }
    }
}
impl Drop for ReceivePort {
    fn drop(&mut self) {
        unsafe { cp_mach_destroy(self.0) }
    }
}
pub(crate) struct SendPort(pub(crate) u32);
impl SendPort {
    pub(crate) fn send(&self, reply: u32, data: &[u8]) -> Result<(), String> {
        if data.len() > MAX {
            return Err("SSH response exceeds the transport limit".into());
        }
        let r = unsafe { cp_mach_send(self.0, reply, data.as_ptr(), data.len() as u32) };
        if r == 0 {
            Ok(())
        } else {
            Err(format!("SSH channel disconnected ({r})"))
        }
    }
    fn alive(&self) -> bool {
        unsafe { cp_mach_alive(self.0) != 0 }
    }
}
impl Drop for SendPort {
    fn drop(&mut self) {
        unsafe { cp_mach_release(self.0) }
    }
}
pub(crate) struct Message {
    pub(crate) data: Zeroizing<Vec<u8>>,
    pub(crate) audit: [u8; 32],
    pub(crate) reply: Option<SendPort>,
}
#[derive(Serialize, Deserialize)]
#[serde(tag = "operation", rename_all = "snake_case", deny_unknown_fields)]
enum Request {
    Probe,
    Open {
        vault_id: String,
        connection_id: String,
    },
    Secret {
        kind: String,
    },
    Close,
}
fn same_owner(expected: &[u8; 32], actual: &[u8; 32]) -> bool {
    expected == actual
}
fn authenticate(audit: &[u8; 32]) -> bool {
    let uid = u32::from_ne_bytes(audit[4..8].try_into().unwrap());
    let pid = u32::from_ne_bytes(audit[20..24].try_into().unwrap());
    uid == unsafe { libc::geteuid() }
        && matches!(
            crate::peer_auth::authenticate_peer_token(
                pid,
                Some(audit),
                &crate::PeerAuthConfig::default()
            ),
            Ok(crate::PeerKind::TerminalConnect)
        )
}
fn send_response(port: &SendPort, response: &AgentResponse) -> bool {
    serde_json::to_vec(response)
        .ok()
        .map(Zeroizing::new)
        .is_some_and(|body| port.send(0, &body).is_ok())
}
struct Channel {
    owner: [u8; 32],
    port: SendPort,
    created: Instant,
    cancelled: watch::Sender<bool>,
    operation: Arc<AsyncMutex<()>>,
    session: Mutex<Option<String>>,
}
impl Channel {
    fn stop(&self, state: Arc<AsyncMutex<IpcState>>, runtime: &tokio::runtime::Handle) {
        self.cancelled.send_replace(true);
        if let Some(id) = self.session.lock().unwrap().take() {
            runtime.spawn(async move {
                state.lock().await.pending_ssh_sessions.remove(&id);
            });
        }
    }
}
struct PublishedPort {
    receive: ReceivePort,
    name: CString,
}
impl Drop for PublishedPort {
    fn drop(&mut self) {
        unsafe { cp_mach_unpublish(self.name.as_ptr(), self.receive.0) };
    }
}

pub(crate) struct Server {
    stop: Arc<AtomicBool>,
    thread: Option<std::thread::JoinHandle<()>>,
}
impl Server {
    pub(crate) fn start(state: Arc<AsyncMutex<IpcState>>) -> Result<Self, String> {
        let receive = ReceivePort::new()?;
        let name = service();
        let r = unsafe { cp_mach_publish(name.as_ptr(), receive.0) };
        if r != 0 {
            return Err(format!("SSH broker registration failed ({r})"));
        }
        let published = PublishedPort { receive, name };
        let stop = Arc::new(AtomicBool::new(false));
        let stopping = stop.clone();
        let runtime = tokio::runtime::Handle::current();
        let thread = std::thread::Builder::new()
            .name("credpivot-ssh-broker".into())
            .spawn(move || {
                let receive = &published.receive;
                let mut channels: HashMap<u32, Arc<Channel>> = HashMap::new();
                while !stopping.load(Ordering::Acquire) {
                    channels.retain(|_, c| {
                        let live = c.port.alive()
                            && c.created.elapsed() < Duration::from_secs(125 + 300)
                            && !*c.cancelled.borrow();
                        if !live {
                            c.stop(state.clone(), &runtime);
                        }
                        live
                    });
                    let message = match receive.receive_bounded(250, 4096) {
                        Ok(Some(m)) => m,
                        Ok(None) => continue,
                        Err(_) => break,
                    };
                    let Some(port) = message.reply else { continue };
                    if message.data.len() > 4096 || !authenticate(&message.audit) {
                        send_response(
                            &port,
                            &AgentResponse::err(
                                "peer_denied",
                                "连接程序身份无效，请更新 App 后重试",
                            ),
                        );
                        continue;
                    }
                    let request = match serde_json::from_slice::<Request>(&message.data) {
                        Ok(r) => r,
                        Err(_) => {
                            send_response(
                                &port,
                                &AgentResponse::err("bad_request", "无效的 SSH 通道请求"),
                            );
                            continue;
                        }
                    };
                    let key = port.0;
                    match request {
                        Request::Probe => {
                            send_response(
                                &port,
                                &AgentResponse::ok(
                                    serde_json::json!({"transport":"mach-audit-v1"}),
                                ),
                            );
                        }
                        Request::Open {
                            vault_id,
                            connection_id,
                        } => {
                            if channels.contains_key(&key) || channels.len() >= MAX_CHANNELS {
                                send_response(
                                    &port,
                                    &AgentResponse::err("busy", "连接已存在或待处理连接过多"),
                                );
                                continue;
                            }
                            let (cancelled, mut cancel) = watch::channel(false);
                            let channel = Arc::new(Channel {
                                owner: message.audit,
                                port,
                                created: Instant::now(),
                                cancelled,
                                operation: Arc::new(AsyncMutex::new(())),
                                session: Mutex::new(None),
                            });
                            channels.insert(key, channel.clone());
                            let state = state.clone();
                            runtime.spawn(async move {
                                let _operation = channel.operation.lock().await;
                                let mut response = crate::terminal_connect::authorize(
                                    state.clone(),
                                    &vault_id,
                                    &connection_id,
                                    &mut cancel,
                                )
                                .await;
                                let id = if let AgentResponse::Ok { payload, .. } = &mut response {
                                    payload
                                        .as_object_mut()
                                        .and_then(|p| p.remove("session_id"))
                                        .and_then(|v| v.as_str().map(str::to_owned))
                                } else {
                                    None
                                };
                                let registered = {
                                    let mut slot = channel.session.lock().unwrap();
                                    if *cancel.borrow() || !channel.port.alive() {
                                        false
                                    } else {
                                        *slot = id.clone();
                                        true
                                    }
                                };
                                if !registered {
                                    if let Some(id) = id {
                                        state.lock().await.pending_ssh_sessions.remove(&id);
                                    }
                                    return;
                                }
                                if !send_response(&channel.port, &response)
                                    || !matches!(response, AgentResponse::Ok { .. })
                                {
                                    channel.stop(state, &tokio::runtime::Handle::current());
                                }
                            });
                        }
                        Request::Secret { kind } => {
                            let Some(channel) = channels
                                .get(&key)
                                .filter(|c| same_owner(&c.owner, &message.audit))
                                .cloned()
                            else {
                                send_response(
                                    &port,
                                    &AgentResponse::err("session_denied", "连接未获授权或已结束"),
                                );
                                continue;
                            };
                            let Ok(guard) = channel.operation.clone().try_lock_owned() else {
                                send_response(
                                    &port,
                                    &AgentResponse::err("busy", "连接仍在等待授权"),
                                );
                                continue;
                            };
                            let state = state.clone();
                            runtime.spawn(async move {
                                let _guard = guard;
                                let id = channel.session.lock().unwrap().clone();
                                let response = if !matches!(kind.as_str(), "password" | "otp")
                                    || *channel.cancelled.borrow()
                                    || id.is_none()
                                {
                                    AgentResponse::err("session_denied", "无效或尚未授权的取密请求")
                                } else {
                                    crate::session_guard::expire_idle_session(&state).await;
                                    let mut st = state.lock().await;
                                    let shared = st.vault.clone();
                                    let mut vault = shared.lock().await;
                                    // The deadline may pass while waiting for a busy vault lock.
                                    if vault.idle_expired() {
                                        vault.lock();
                                        st.pending_ssh_sessions.clear();
                                        crate::ipc::revoke_extension_gate(&mut st);
                                    }
                                    if st.shutting_down
                                        || *channel.cancelled.borrow()
                                        || !channel.port.alive()
                                        || !vault.unlocked
                                    {
                                        AgentResponse::err("locked", "保险库已锁定或连接已结束")
                                    } else {
                                        match crate::ssh_session::consume_askpass_secret(
                                            &mut st.pending_ssh_sessions,
                                            &mut vault,
                                            id.as_deref().unwrap(),
                                            "",
                                            Some(&kind),
                                        ) {
                                            Ok(secret) => {
                                                vault.touch_activity();
                                                AgentResponse::ok(
                                                    serde_json::json!({"secret":secret}),
                                                )
                                            }
                                            Err(_) => AgentResponse::err(
                                                "session_denied",
                                                "连接授权已失效，请重新连接",
                                            ),
                                        }
                                    }
                                };
                                if !send_response(&port, &response) {
                                    channel.stop(state, &tokio::runtime::Handle::current());
                                }
                            });
                        }
                        Request::Close => {
                            if let Some(c) = channels
                                .get(&key)
                                .filter(|c| same_owner(&c.owner, &message.audit))
                                .cloned()
                            {
                                channels.remove(&key);
                                c.stop(state.clone(), &runtime);
                            }
                            send_response(
                                &port,
                                &AgentResponse::ok(serde_json::json!({"closed":true})),
                            );
                        }
                    }
                }
                for c in channels.values() {
                    c.stop(state.clone(), &runtime);
                }
                drop(published);
            })
            .map_err(|e| e.to_string())?;
        Ok(Self {
            stop,
            thread: Some(thread),
        })
    }
}
impl Drop for Server {
    fn drop(&mut self) {
        self.stop.store(true, Ordering::Release);
        if let Some(t) = self.thread.take() {
            let _ = t.join();
        }
    }
}

/// Kept exclusively by the signed connection process. Its receive right is never inherited.
pub struct Client {
    server: SendPort,
    reply: ReceivePort,
    server_owner: Option<[u8; 32]>,
    poisoned: bool,
}
impl Client {
    pub fn probe() -> Result<(), String> {
        let mut client = Self::attach()?;
        client.request(&Request::Probe, 15_000)?;
        Ok(())
    }
    fn attach() -> Result<Self, String> {
        let mut p = 0;
        let r = unsafe { cp_mach_lookup(service().as_ptr(), &mut p) };
        if r != 0 {
            return Err("SSH 安全通道尚未就绪，请更新并重新打开 App".into());
        }
        Ok(Self {
            server: SendPort(p),
            reply: ReceivePort::new()?,
            server_owner: None,
            poisoned: false,
        })
    }
    pub fn connect(
        vault_id: String,
        connection_id: String,
    ) -> Result<(Self, serde_json::Value), String> {
        let mut client = Self::attach()?;
        let payload = client.request(
            &Request::Open {
                vault_id,
                connection_id,
            },
            125_000,
        )?;
        Ok((client, payload))
    }
    fn request(&mut self, request: &Request, timeout: u32) -> Result<serde_json::Value, String> {
        if self.poisoned {
            return Err("SSH 通道已失效，请重新连接".into());
        }
        let result = self.exchange(request, timeout);
        if result.is_err() {
            self.poisoned = true;
        }
        result
    }
    fn exchange(&mut self, request: &Request, timeout: u32) -> Result<serde_json::Value, String> {
        let data = serde_json::to_vec(request).map_err(|_| "请求编码失败")?;
        self.server.send(self.reply.0, &data)?;
        let response = self
            .reply
            .receive(timeout)?
            .ok_or("等待 App 响应超时，请重新连接")?;
        if response.reply.is_some() {
            return Err("App 返回了无效的通道".into());
        }
        crate::peer_auth::verify_ssh_broker_app(&response.audit)
            .map_err(|_| "无法确认 App 的签名身份，请重新安装匹配版本")?;
        if self
            .server_owner
            .is_some_and(|owner| !same_owner(&owner, &response.audit))
        {
            return Err("App 已重启，请重新连接".into());
        }
        self.server_owner = Some(response.audit);
        match serde_json::from_slice::<AgentResponse>(&response.data)
            .map_err(|_| "App 返回无效响应")?
        {
            AgentResponse::Ok { payload, .. } => Ok(payload),
            AgentResponse::Err { message, .. } => Err(message),
        }
    }
    pub fn secret(&mut self, kind: &str) -> Result<Zeroizing<String>, String> {
        let mut payload = self.request(&Request::Secret { kind: kind.into() }, 15_000)?;
        let Some(serde_json::Value::String(secret)) =
            payload.get_mut("secret").map(serde_json::Value::take)
        else {
            return Err("App 未返回认证数据".into());
        };
        Ok(Zeroizing::new(secret))
    }
}
impl Drop for Client {
    fn drop(&mut self) {
        if let Ok(data) = serde_json::to_vec(&Request::Close) {
            let _ = self.server.send(self.reply.0, &data);
        }
        // Destroying the receive right revokes this channel even when Close cannot be delivered.
    }
}

#[cfg(test)]
mod tests {
    use super::*;
    #[test]
    fn ssh_broker_owner_includes_process_generation() {
        let a = [1; 32];
        let mut b = a;
        b[28] ^= 1;
        assert!(same_owner(&a, &a));
        assert!(!same_owner(&a, &b));
    }
    #[test]
    fn ssh_broker_protocol_has_no_bearer_token_or_unknown_fields() {
        assert!(serde_json::from_str::<Request>(
            r#"{"operation":"secret","kind":"password","session_id":"copied"}"#
        )
        .is_err());
        assert!(serde_json::from_str::<Request>(
            r#"{"operation":"open","vault_id":"v","connection_id":"c","owner":1}"#
        )
        .is_err());
    }
    #[test]
    fn ssh_broker_full_queue_does_not_leak_send_rights() {
        let server = ReceivePort::new().unwrap();
        let reply = ReceivePort::new().unwrap();
        let name = CString::new(format!("com.credpivot.test.{}", uuid::Uuid::new_v4())).unwrap();
        assert_eq!(unsafe { cp_mach_publish(name.as_ptr(), server.0) }, 0);
        let mut p = 0;
        assert_eq!(unsafe { cp_mach_lookup(name.as_ptr(), &mut p) }, 0);
        let peer = SendPort(p);
        let before = unsafe { cp_mach_send_refs(peer.0) };
        for _ in 0..5 {
            peer.send(reply.0, b"fixture").unwrap();
        }
        assert!(peer.send(reply.0, b"timeout").is_err());
        assert_eq!(unsafe { cp_mach_send_refs(peer.0) }, before);
        assert_eq!(unsafe { cp_mach_send_refs(reply.0) }, 0);
        for _ in 0..5 {
            drop(server.receive_bounded(1000, 4096).unwrap().unwrap());
        }
        peer.send(reply.0, b"still alive").unwrap();
        assert_eq!(
            &*server.receive_bounded(1000, 4096).unwrap().unwrap().data,
            b"still alive"
        );
        unsafe { cp_mach_unpublish(name.as_ptr(), server.0) };
    }
    #[test]
    fn ssh_broker_oversize_message_does_not_poison_queue() {
        let server = ReceivePort::new().unwrap();
        let name = CString::new(format!("com.credpivot.test.{}", uuid::Uuid::new_v4())).unwrap();
        assert_eq!(unsafe { cp_mach_publish(name.as_ptr(), server.0) }, 0);
        let mut p = 0;
        assert_eq!(unsafe { cp_mach_lookup(name.as_ptr(), &mut p) }, 0);
        let peer = SendPort(p);
        peer.send(0, &vec![0; 8192]).unwrap();
        assert!(server.receive_bounded(1000, 4096).unwrap().is_none());
        peer.send(0, b"valid").unwrap();
        assert_eq!(
            &*server.receive_bounded(1000, 4096).unwrap().unwrap().data,
            b"valid"
        );
        unsafe { cp_mach_unpublish(name.as_ptr(), server.0) };
    }
    #[tokio::test]
    async fn ssh_broker_stop_cancels_after_approval_receiver_is_gone() {
        let dir = tempfile::tempdir().unwrap();
        let state = Arc::new(AsyncMutex::new(IpcState {
            vault: Arc::new(AsyncMutex::new(crate::vault_session::VaultSession::new_at(
                dir.path().into(),
            ))),
            pending_fills: HashMap::new(),
            pending_ssh_sessions: HashMap::new(),
            peer_auth: crate::PeerAuthConfig::default(),
            extension_gates: HashMap::new(),
            extension_gate_pending_session: None,
            shutting_down: false,
        }));
        let id = crate::ssh_session::prepare_session(
            &mut state.lock().await.pending_ssh_sessions,
            "fixture",
            22,
            "fixture",
            "fixture",
            None,
            "",
        );
        let (cancelled, receiver) = watch::channel(false);
        drop(receiver);
        let channel = Channel {
            owner: [0; 32],
            port: SendPort(0),
            created: Instant::now(),
            cancelled,
            operation: Arc::new(AsyncMutex::new(())),
            session: Mutex::new(Some(id)),
        };
        channel.stop(state.clone(), &tokio::runtime::Handle::current());
        assert!(*channel.cancelled.borrow());
        assert!(channel.session.lock().unwrap().is_none());
        tokio::task::yield_now().await;
        assert!(state.lock().await.pending_ssh_sessions.is_empty());
    }
    #[test]
    fn ssh_broker_kernel_trailer_and_private_reply_port() {
        let server = ReceivePort::new().unwrap();
        let client = ReceivePort::new().unwrap();
        let name = CString::new(format!("com.credpivot.test.{}", uuid::Uuid::new_v4())).unwrap();
        assert_eq!(unsafe { cp_mach_publish(name.as_ptr(), server.0) }, 0);
        let mut p = 0;
        assert_eq!(unsafe { cp_mach_lookup(name.as_ptr(), &mut p) }, 0);
        let peer = SendPort(p);
        peer.send(client.0, b"fixture").unwrap();
        let message = server.receive(1000).unwrap().unwrap();
        assert_eq!(&*message.data, b"fixture");
        assert_eq!(
            u32::from_ne_bytes(message.audit[20..24].try_into().unwrap()),
            std::process::id()
        );
        let reply = message.reply.unwrap();
        assert!(reply.alive());
        reply.send(0, b"response").unwrap();
        assert_eq!(&*client.receive(1000).unwrap().unwrap().data, b"response");
        drop(client);
        assert!(!reply.alive());
        unsafe { cp_mach_unpublish(name.as_ptr(), server.0) };
    }
}
