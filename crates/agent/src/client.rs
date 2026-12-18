use crate::error::Result;
use crate::ipc::{handle_request, IpcState, RequestPeerContext};
use crate::session_guard::expire_idle_session;
use crate::protocol::{AgentRequest, AgentResponse};
use std::sync::Arc;
use tokio::io::{AsyncReadExt, AsyncWriteExt};
use tokio::net::UnixStream;
use tokio::sync::Mutex;

/// Length-prefixed JSON IPC (same framing as native-host ↔ agent).
pub async fn call_agent(socket_path: &std::path::Path, req: AgentRequest) -> Result<AgentResponse> {
    #[cfg(target_os = "macos")]
    let mut stream = {
        let _ = socket_path;
        let stream = tokio::task::spawn_blocking(crate::trusted_ipc::connect).await
            .map_err(|e| crate::error::AgentError::Protocol(e.to_string()))??;
        stream.set_nonblocking(true)?;
        UnixStream::from_std(stream)?
    };
    #[cfg(not(target_os = "macos"))]
    let mut stream = UnixStream::connect(socket_path).await?;
    exchange(&mut stream, req).await
}

async fn exchange(stream: &mut UnixStream, req: AgentRequest) -> Result<AgentResponse> {
    let body = serde_json::to_vec(&req).map_err(|e| crate::error::AgentError::Protocol(e.to_string()))?;
    const MAX_BODY: usize = 4 * 1024 * 1024;
    if body.len() > MAX_BODY {
        return Err(crate::error::AgentError::Protocol("IPC request too large".into()));
    }
    let frame_len = (body.len() as u32).to_le_bytes();
    stream.write_all(&frame_len).await?;
    stream.write_all(&body).await?;
    let mut len_buf = [0u8; 4];
    stream.read_exact(&mut len_buf).await?;
    let len = u32::from_le_bytes(len_buf) as usize;
    if len == 0 || len > MAX_BODY {
        return Err(crate::error::AgentError::Protocol("invalid IPC response size".into()));
    }
    let mut buf = vec![0u8; len];
    stream.read_exact(&mut buf).await?;
    let resp: AgentResponse = serde_json::from_slice(&buf)
        .map_err(|e| crate::error::AgentError::Protocol(e.to_string()))?;
    Ok(resp)
}

pub async fn call_in_process(
    state: &Arc<Mutex<IpcState>>,
    req: AgentRequest,
) -> AgentResponse {
    // Release uses only an unguessable local ticket: even a now-locked window must be able to drop it.
    if let AgentRequest::CloudStageEnd{id}=req {return crate::cloud_scratch::finish(id);}
    if let AgentRequest::SyncCiphertextEnd{file}=&req {return crate::cloud_scratch::end_sync(file);}
    // 自检仅判断会话是否过期，避免触发锁库时写入恢复点。
    if !req.is_read_only_vault_check() {
        expire_idle_session(state).await;
    }
    if let AgentRequest::CloudStageBegin{id,generation,empty}=req {return crate::cloud_scratch::begin(state,id,generation,empty).await;}
    if let AgentRequest::SyncCiphertextBegin{generation,empty}=req {return crate::cloud_scratch::begin_sync(state,generation,empty).await;}
    if let AgentRequest::SyncCiphertextInspect{file,metadata_only}=&req {
        let vault={let st=state.lock().await; st.vault.clone()};
        let v=vault.lock().await;
        return match crate::cloud_scratch::inspect_sync(&v,file,*metadata_only) {
            Ok(data)=>AgentResponse::ok(data),
            Err(error)=>AgentResponse::err("vault",&error.to_string()),
        };
    }
    if let AgentRequest::SyncCiphertextRead { file, offset, length, expected_bytes } = &req {
        let vault = { let st = state.lock().await; st.vault.clone() };
        let v = vault.lock().await;
        return match crate::cloud_scratch::read_chunk(&v, file, *offset, *length, *expected_bytes) {
            Ok(bytes) => {
                use base64::{engine::general_purpose::STANDARD, Engine};
                AgentResponse::ok(serde_json::json!({"bytes":STANDARD.encode(bytes)}))
            }
            Err(error) => AgentResponse::err("vault", error.to_string()),
        };
    }
    if let AgentRequest::SyncCiphertextWrite { file, offset, bytes } = &req {
        let vault = { let st = state.lock().await; st.vault.clone() };
        let v = vault.lock().await;
        return match crate::cloud_scratch::write_chunk(&v, file, *offset, bytes) {
            Ok(()) => AgentResponse::ok(serde_json::json!({"written":true})),
            Err(error) => AgentResponse::err("vault", error.to_string()),
        };
    }
    if let AgentRequest::SyncS3Verify { proof } = req {
        return crate::s3_proof::respond(state, proof).await;
    }
    // Run the temporary recovery without holding the IPC or active vault mutex.
    if let AgentRequest::VaultRehearseOvb { ovb_path, vault_lock_generation, credential,backup_bytes } = req {
        return crate::ovb_rehearsal::respond(state, ovb_path, vault_lock_generation, credential,backup_bytes).await;
    }
    // 日志扫描不能占着进程内 IPC 锁，否则验证、状态和授权确认都要排队。
    #[cfg(not(target_os = "android"))]
    if req.is_ssh_auth_log() {
        return crate::ipc::ssh_auth_log_response(state, true).await;
    }
    let mut st = state.lock().await;
    handle_request(&mut st, req, RequestPeerContext::app()).await
}

/// Preserve explicit bindings and add the submission generation to session-establishing requests.
/// Each handler checks it while holding the vault mutex through creation/unlock.
pub async fn call_in_process_for_generation(
    state: &Arc<Mutex<IpcState>>, mut req: AgentRequest, generation: u64,
) -> AgentResponse {
    let expected = match &mut req {
        AgentRequest::VaultCreate { expected_generation, .. }
        | AgentRequest::VaultCreateFromTemplate { expected_generation, .. }
        | AgentRequest::VaultCreateAt { expected_generation, .. }
        | AgentRequest::UnlockPassword { expected_generation, .. } => expected_generation,
        AgentRequest::UnlockLocal { expected_lock_generation, .. } => expected_lock_generation,
        _ => return AgentResponse::err("bad_args", "invalid queued session request"),
    };
    if expected.is_some_and(|value| value != generation) {
        return AgentResponse::err("locked", "stale queued session request");
    }
    *expected = Some(generation);
    if let AgentRequest::UnlockPassword { expected_vault_id, .. } = &mut req {
        if expected_vault_id.is_none() {
            let vault = { let st = state.lock().await; st.vault.clone() };
            let vault = vault.lock().await;
            *expected_vault_id = credpivot_core::read_vault_json(&vault.vault_dir).ok().map(|v| v.vault_id);
        }
    }
    call_in_process(state, req).await
}

#[cfg(test)]
mod transport_tests {
    use super::*;

    fn isolated(name: &str) -> bool {
        const CHILD: &str = "CREDPIVOT_SECURITY_REGRESSION_CHILD";
        if std::env::var(CHILD).ok().as_deref() == Some(name) { return true; }
        let home = tempfile::tempdir().unwrap();
        let status = std::process::Command::new(std::env::current_exe().unwrap())
            .args(["--exact", name, "--nocapture"])
            .env(CHILD, name).env("HOME", home.path()).env("CREDPIVOT_VAULT_DIR", home.path().join("vault"))
            .status().unwrap();
        assert!(status.success()); false
    }
    fn state() -> Arc<Mutex<IpcState>> {
        Arc::new(Mutex::new(IpcState {
            vault: Arc::new(Mutex::new(crate::VaultSession::new_at(std::path::PathBuf::from(std::env::var_os("CREDPIVOT_VAULT_DIR").unwrap())))),
            pending_fills: Default::default(), pending_ssh_sessions: Default::default(), peer_auth: Default::default(),
            extension_gates: Default::default(), extension_gate_pending_session: None, shutting_down: false,
        }))
    }
    #[tokio::test]
    async fn queued_create_rejects_generation_changed_by_lock_before_execution() {
        if !isolated("client::transport_tests::queued_create_rejects_generation_changed_by_lock_before_execution") { return; }
        let state = state();
        let submitted = crate::paths::read_vault_lock_generation();
        assert!(matches!(call_in_process(&state, AgentRequest::Lock).await, AgentResponse::Ok { .. }));
        // Exercise the real dispatch: no vault/directory may be created by a stale queued request.
        let request = || AgentRequest::VaultCreate { password: "synthetic-queue-password".into(), expected_generation: None };
        assert!(matches!(call_in_process_for_generation(&state, request(), submitted).await, AgentResponse::Err { code, .. } if code == "locked"));
        let vault = { let st = state.lock().await; st.vault.clone() };
        assert!(!vault.lock().await.unlocked);
        assert!(!vault.lock().await.vault_exists());
        let fresh = crate::paths::read_vault_lock_generation();
        assert!(matches!(call_in_process_for_generation(&state, request(), fresh).await, AgentResponse::Ok { .. }));
        assert!(vault.lock().await.unlocked);
        assert!(vault.lock().await.vault_exists());
    }
    #[tokio::test]
    async fn compatibility_file_requests_reject_expiry_without_lock_or_restore_point() {
        use crate::protocol::SyncCiphertextRef;
        if !isolated("client::transport_tests::compatibility_file_requests_reject_expiry_without_lock_or_restore_point") { return; }
        let state = state();
        let vault = { let st = state.lock().await; st.vault.clone() };
        vault.lock().await.create_vault("synthetic-read-only-password", None).unwrap();
        let response = call_in_process(&state, AgentRequest::SyncCiphertextBegin { generation: None, empty: false }).await;
        let AgentResponse::Ok { payload, .. } = response else { panic!("private file not issued") };
        let ticket: SyncCiphertextRef = serde_json::from_value(payload["file"].clone()).unwrap();
        let (directory, generation, activity, config, database, points) = {
            let mut v = vault.lock().await;
            v.last_activity = std::time::Instant::now() - std::time::Duration::from_secs(3600);
            assert!(!v.unlocked_for_read_only_check());
            let directory = v.vault_dir.clone();
            (directory.clone(), crate::paths::read_vault_lock_generation(), v.last_activity,
                std::fs::read(directory.join("vault.json")).unwrap(), std::fs::read(directory.join("vault.db")).unwrap(),
                std::fs::read_dir(directory.join(credpivot_core::RESTORE_POINTS_DIR)).ok().map(|r| r.count()))
        };
        for request in [
            AgentRequest::SyncCiphertextBegin { generation: None, empty: false },
            AgentRequest::SyncCiphertextInspect { file: ticket.clone(), metadata_only: true },
            AgentRequest::SyncCiphertextRead { file: ticket.clone(), offset: 0, length: 4, expected_bytes: 4 },
            AgentRequest::SyncCiphertextWrite { file: ticket.clone(), offset: 0, bytes: "T1ZCMQ==".into() },
        ] {
            assert!(request.is_read_only_vault_check());
            assert!(matches!(call_in_process(&state, request).await, AgentResponse::Err { .. }));
            let v = vault.lock().await;
            assert!(v.unlocked && v.vmk.is_some() && v.db.is_some());
            assert_eq!(v.last_activity, activity);
            assert_eq!(crate::paths::read_vault_lock_generation(), generation);
            assert_eq!(std::fs::read(directory.join("vault.json")).unwrap(), config);
            assert_eq!(std::fs::read(directory.join("vault.db")).unwrap(), database);
            assert_eq!(std::fs::read_dir(directory.join(credpivot_core::RESTORE_POINTS_DIR)).ok().map(|r| r.count()), points);
        }
        let _ = call_in_process(&state, AgentRequest::SyncCiphertextEnd { file: ticket }).await;
    }

    #[tokio::test]
    async fn invalid_response_sizes_are_rejected_before_reading_or_allocating_a_body() {
        for size in [0u32, 4 * 1024 * 1024 + 1, u32::MAX] {
            let (mut client, mut server) = UnixStream::pair().unwrap();
            let responder = tokio::spawn(async move {
                let size = size;
                let mut length = [0; 4];
                server.read_exact(&mut length).await.unwrap();
                let mut request = vec![0; u32::from_le_bytes(length) as usize];
                server.read_exact(&mut request).await.unwrap();
                server.write_all(&size.to_le_bytes()).await.unwrap();
            });
            let result = tokio::time::timeout(std::time::Duration::from_secs(1),
                exchange(&mut client, AgentRequest::Ping)).await.unwrap();
            assert!(matches!(result, Err(crate::AgentError::Protocol(_))));
            responder.await.unwrap();
        }
    }

    #[tokio::test]
    async fn oversized_requests_do_not_write_a_partial_frame() {
        let (mut client, server) = UnixStream::pair().unwrap();
        let request = AgentRequest::BrowserRequest { browser: None,
            session_id: "x".repeat(4 * 1024 * 1024 + 1), request: Box::new(AgentRequest::Ping) };
        assert!(matches!(exchange(&mut client, request).await, Err(crate::AgentError::Protocol(_))));
        assert_eq!(server.try_read(&mut [0]).unwrap_err().kind(), std::io::ErrorKind::WouldBlock);
    }
}
