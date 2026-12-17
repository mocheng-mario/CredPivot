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

#[cfg(test)]
mod transport_tests {
    use super::*;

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
