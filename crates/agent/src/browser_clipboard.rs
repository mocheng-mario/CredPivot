use crate::{ipc::RequestPeerContext, protocol::{AgentRequest, AgentResponse, BrowserKind, BrowserSession}};
use serde_json::json;
use std::{sync::Mutex, time::{Duration, Instant}};
use uuid::Uuid;
use zeroize::Zeroizing;

struct CopyRequest {
    id: Uuid,
    session: BrowserSession,
    secret: Option<Zeroizing<String>>,
    copied: Option<bool>,
    expires: Instant,
}

static PENDING: Mutex<Option<CopyRequest>> = Mutex::new(None);
const TTL: Duration = Duration::from_secs(5);

pub fn clear_pending(browser: BrowserKind) {
    let mut pending = PENDING.lock().unwrap_or_else(|e| e.into_inner());
    if pending.as_ref().is_some_and(|request| request.session.browser == browser) {
        *pending = None;
    }
}

pub fn handle(request: AgentRequest, peer: RequestPeerContext) -> AgentResponse {
    let mut pending = PENDING.lock().unwrap_or_else(|e| e.into_inner());
    if pending.as_ref().is_some_and(|request| request.expires <= Instant::now()) {
        *pending = None;
    }
    match request {
        AgentRequest::BrowserClipboardCopy { password } if peer.from_native_host => {
            let password = Zeroizing::new(password);
            let Some(session) = peer.browser_session else { return denied(); };
            if !(5..=128).contains(&password.len()) || !password.bytes().all(|b| b.is_ascii_graphic()) {
                return AgentResponse::err("bad_args", "invalid generated password");
            }
            if pending.as_ref().is_some_and(|request| request.copied.is_none()) {
                return AgentResponse::err("clipboard_busy", "剪贴板正在处理上一条复制请求");
            }
            let id = Uuid::new_v4();
            *pending = Some(CopyRequest {
                id, session, secret: Some(password), copied: None, expires: Instant::now() + TTL,
            });
            tokio::spawn(async move {
                tokio::time::sleep(TTL).await;
                let mut pending = PENDING.lock().unwrap_or_else(|e| e.into_inner());
                if pending.as_ref().is_some_and(|request| request.id == id) { *pending = None; }
            });
            AgentResponse::ok(json!({"id":id}))
        }
        AgentRequest::BrowserClipboardStatus { id } if peer.from_native_host => {
            let id = Uuid::parse_str(&id).ok();
            let Some(request) = pending.as_ref().filter(|request|
                Some(request.id) == id && Some(request.session) == peer.browser_session) else {
                return AgentResponse::err("request_gone", "复制请求已结束");
            };
            let copied = request.copied;
            if copied.is_some() { *pending = None; }
            AgentResponse::ok(json!({"copied":copied}))
        }
        AgentRequest::BrowserClipboardTake if peer.from_app => {
            match pending.as_mut().and_then(|request| request.secret.take().map(|secret| (request.id, secret))) {
                Some((id, secret)) => AgentResponse::ok(json!({"id":id,"secret":secret.as_str()})),
                None => AgentResponse::ok(json!({})),
            }
        }
        AgentRequest::BrowserClipboardDone { id, copied } if peer.from_app => {
            if let Some(request) = pending.as_mut().filter(|r| r.secret.is_none() && Some(r.id) == Uuid::parse_str(&id).ok()) {
                request.copied = Some(copied);
            }
            AgentResponse::ok(json!({}))
        }
        _ => denied(),
    }
}

fn denied() -> AgentResponse {
    AgentResponse::err("forbidden", "clipboard operation not allowed")
}
