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
    let mut stream = UnixStream::connect(socket_path).await?;
    let body = serde_json::to_vec(&req).map_err(|e| crate::error::AgentError::Protocol(e.to_string()))?;
    let frame_len = (body.len() as u32).to_le_bytes();
    stream.write_all(&frame_len).await?;
    stream.write_all(&body).await?;
    let mut len_buf = [0u8; 4];
    stream.read_exact(&mut len_buf).await?;
    let len = u32::from_le_bytes(len_buf) as usize;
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
    // 自检仅判断会话是否过期，避免触发锁库时写入恢复点。
    if !req.is_read_only_vault_check() {
        expire_idle_session(state).await;
    }
    if let AgentRequest::CloudStageBegin{id,generation,empty}=req {return crate::cloud_scratch::begin(state,id,generation,empty).await;}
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
