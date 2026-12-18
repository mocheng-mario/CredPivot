mod client;
pub mod diagnostics;
mod extension_gate;
mod error;
mod ipc;
mod local_reset;
mod passkey_sites;
mod paths;
mod passkey;
mod browser_mfa;
mod peer_auth;
mod protocol;
mod runtime;
mod session_guard;
#[cfg(not(target_os = "android"))]
mod git_identity;
#[cfg(not(target_os = "android"))]
mod git_checkout;
#[cfg(target_os = "macos")]
mod git_child;
mod single_writer;
mod ssh_agent;
#[cfg(not(target_os = "android"))]
pub mod git_ssh;
#[cfg(not(target_os = "android"))]
mod ssh_auth_log;
mod ssh_session;
mod terminal_connect;
#[cfg(target_os = "macos")]
pub mod ssh_broker;
#[cfg(target_os = "macos")]
mod trusted_ipc;
mod vault_session;
mod vault_bundle;
mod ovb_rehearsal;
mod s3_proof;
#[cfg(target_os="macos")] pub use s3_proof::{CloudKitReader,register_cloudkit_reader};
mod rehearsal_scratch;
mod cloud_scratch;
mod sync;
mod sync_idle;
mod sync_backup_sample;
mod sync_backup_stage;
mod sync_checkpoint;

pub use client::{call_agent, call_in_process, call_in_process_for_generation};
pub use paths::read_vault_lock_generation;
pub use credpivot_core::MACOS_DEBUG_BUILD;
pub use diagnostics::{init as init_diagnostics, log_file_path, tail_lines as diagnostic_log_tail};
pub use error::{AgentError, Result};
pub use ipc::{handle_request, load_extension_gate_into_state, IpcState, RequestPeerContext};
pub use peer_auth::{PeerAuthConfig, PeerKind};
pub use paths::{
    agent_socket_path, ensure_runtime_dir, materialized_askpass_path, materialized_native_host_path,
    runtime_dir, ssh_agent_socket_path, single_writer_lock_path, touch_extension_gate_pending,
    touch_extension_gate_pending_if_absent,
};
pub use protocol::{AgentRequest, AgentResponse, OvbRehearsalCredential, BrowserKind, BrowserSession, MIN_COMPATIBLE_PROTOCOL, PROTOCOL_VERSION};
pub use runtime::AgentRuntime;
pub use ssh_session::{classify_askpass_prompt, AskpassKind, SSH_SESSION_TTL_MS};
pub use single_writer::SingleWriterLock;
pub use vault_session::{FakeCredential, VaultSession};
mod browser_clipboard;
