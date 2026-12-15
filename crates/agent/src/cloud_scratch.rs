//! Process-owned ciphertext staging. No user paths are accepted and the typed in-process API is not an IPC capability.
use crate::{AgentResponse,IpcState,rehearsal_scratch::Work};
use std::sync::{Arc,Mutex};
use tokio::sync::Mutex as AsyncMutex;
use uuid::Uuid;
use serde_json::json;
static ACTIVE:Mutex<Option<(Uuid,Work)>>=Mutex::new(None);
fn failed()->AgentResponse{AgentResponse::err("cloud_stage","sync.cloud.staging")}
pub(crate) async fn begin(state:&Arc<AsyncMutex<IpcState>>,id:Uuid,generation:u64,empty:bool)->AgentResponse{
    let vault={let st=state.lock().await;if st.shutting_down{return failed();}st.vault.clone()};
    let current=|v:&crate::vault_session::VaultSession|generation==crate::paths::read_vault_lock_generation()
       && if empty{!v.unlocked && !v.vault_exists()}else{v.unlocked_for_read_only_check()};
    let path={let v=vault.lock().await;if !current(&v){return AgentResponse::err("locked","sync.errors.locked");}v.vault_dir.clone()};
    // No network or user-selected destination, and no vault guard while acquiring or sweeping private files.
    let made=tokio::task::spawn_blocking(move||Work::new_cloud(&std::env::temp_dir(),&path)).await;
    let Ok(Ok(work))=made else{return failed()};
    let v=vault.lock().await;if !current(&v){drop(v);drop(work);return AgentResponse::err("locked","sync.errors.locked");}
    let Ok(mut active)=ACTIVE.lock() else{return failed()};
    if active.is_some(){return failed();}
    let answer=json!({"id":id,"path":work.path().join("ciphertext")});
    *active=Some((id,work));AgentResponse::ok(answer)
}
pub(crate) fn finish(id:Uuid)->AgentResponse{
    let work={let Ok(mut active)=ACTIVE.lock() else{return failed()};
        if !active.as_ref().is_some_and(|(token,_)|*token==id){return AgentResponse::ok(json!({"released":true}));}
        active.take().expect("matching lease").1};
    if work.close().is_err(){return failed();}AgentResponse::ok(json!({"released":true}))
}
