use super::*;
use std::{collections::HashMap, sync::Arc};
use tokio::sync::{watch, Mutex};

type State = Arc<Mutex<IpcState>>;

// Session expiry updates global lock markers. Never let a unit test touch the user's HOME.
fn isolated() -> bool {
    const FLAG: &str = "CREDPIVOT_SSH_AUTH_TEST_HOME";
    if let Some(home) = std::env::var_os(FLAG) {
        assert_eq!(std::env::var_os("HOME"), Some(home));
        return false;
    }
    let dir = tempfile::tempdir().unwrap();
    let name = std::thread::current().name().unwrap().to_owned();
    assert!(name.starts_with("terminal_connect::tests::"));
    let status = std::process::Command::new(std::env::current_exe().unwrap())
        .args(["--exact", &name])
        .env(FLAG, dir.path())
        .env("HOME", dir.path())
        .env("CREDPIVOT_VAULT_DIR", dir.path().join("vault"))
        .status()
        .unwrap();
    assert!(status.success());
    true
}

fn fixture() -> (tempfile::TempDir, State, String, String) {
    let dir = tempfile::tempdir().unwrap();
    let material =
        credpivot_core::bootstrap_vault_dir(dir.path(), "synthetic-connection-test").unwrap();
    let db = credpivot_core::VaultDatabase::open(dir.path(), &material.vmk).unwrap();
    let login = db
        .insert_login(
            "https://example.invalid",
            "fixture",
            "synthetic-secret-only",
        )
        .unwrap();
    let connection = db
        .create_server_profile(
            "fixture",
            "example.invalid",
            22,
            "",
            Some(&login.id),
            None,
            None,
            None,
        )
        .unwrap();
    let vault_id = credpivot_core::read_vault_json(dir.path())
        .unwrap()
        .vault_id;
    let mut vault = VaultSession::new_at(dir.path().into());
    vault.apply_settings(credpivot_core::AppSettings::default());
    vault.db = Some(db);
    vault.unlocked = true;
    vault.local_unlock_policy.last_master_ms = crate::ssh_session::now_ms() as u64;
    vault.local_unlock_policy.last_unlock_ms = vault.local_unlock_policy.last_master_ms;
    vault.grant_sensitive_auth();
    let state = Arc::new(Mutex::new(IpcState {
        vault: Arc::new(Mutex::new(vault)),
        pending_fills: HashMap::new(),
        pending_ssh_sessions: HashMap::new(),
        peer_auth: crate::PeerAuthConfig::default(),
        extension_gates: HashMap::new(),
        extension_gate_pending_session: None,
        shutting_down: false,
    }));
    (dir, state, vault_id, connection.id)
}

async fn begin(
    state: State,
    vault: String,
    connection: String,
) -> (
    watch::Sender<bool>,
    tokio::task::JoinHandle<AgentResponse>,
    String,
) {
    let (cancel, mut cancellation) = watch::channel(false);
    let shared = state.clone();
    let task =
        tokio::spawn(
            async move { authorize(shared, &vault, &connection, &mut cancellation).await },
        );
    let id = tokio::time::timeout(Duration::from_secs(2), async {
        loop {
            let vault = state.lock().await.vault.clone();
            let list = pending(&mut *vault.lock().await);
            if let Some(first) = list.first() {
                return first["id"].as_str().unwrap().to_owned();
            }
            tokio::task::yield_now().await;
        }
    })
    .await
    .unwrap();
    (cancel, task, id)
}

#[tokio::test]
async fn ssh_approval_and_cancellation_ready_together_do_not_orphan_grant() {
    if isolated() {
        return;
    }
    let (_dir, state, vault, connection) = fixture();
    let (cancel, task, id) = begin(state.clone(), vault, connection).await;
    let mut st = state.lock().await;
    assert!(matches!(
        resolve(&mut st, &id, true).await,
        AgentResponse::Ok { .. }
    ));
    assert_eq!(st.pending_ssh_sessions.len(), 1);
    // No yield between approval and cancellation: both events are ready on next poll.
    cancel.send_replace(true);
    drop(st);
    assert!(matches!(task.await.unwrap(), AgentResponse::Err { .. }));
    assert!(state.lock().await.pending_ssh_sessions.is_empty());
}

#[tokio::test]
async fn ssh_cancellation_before_approval_removes_pending_request() {
    if isolated() {
        return;
    }
    let (_dir, state, vault, connection) = fixture();
    let (cancel, task, id) = begin(state.clone(), vault, connection).await;
    cancel.send_replace(true);
    assert!(matches!(task.await.unwrap(), AgentResponse::Err { .. }));
    let mut st = state.lock().await;
    assert!(
        matches!(resolve(&mut st, &id, true).await, AgentResponse::Err {code,..} if code == "request_gone")
    );
    assert!(st.pending_ssh_sessions.is_empty());
    assert!(st.vault.lock().await.terminal_connections.is_empty());
}

#[tokio::test]
async fn ssh_approval_rejects_a_closed_receiver() {
    if isolated() {
        return;
    }
    let (_dir, state, vault, connection) = fixture();
    let (_cancel, task, id) = begin(state.clone(), vault, connection).await;
    task.abort();
    assert!(task.await.unwrap_err().is_cancelled());
    let mut st = state.lock().await;
    resolve(&mut st, &id, true).await;
    assert!(st.pending_ssh_sessions.is_empty());
}

#[tokio::test]
async fn ssh_timeout_removes_pending_request() {
    if isolated() {
        return;
    }
    let (_dir, state, vault, connection) = fixture();
    let (_cancel, task, _id) = begin(state.clone(), vault, connection).await;
    tokio::time::pause();
    tokio::time::advance(REQUEST_TTL + Duration::from_secs(1)).await;
    assert!(matches!(task.await.unwrap(), AgentResponse::Err { .. }));
    let st = state.lock().await;
    assert!(st.pending_ssh_sessions.is_empty());
    assert!(st.vault.lock().await.terminal_connections.is_empty());
}

#[tokio::test]
async fn ssh_expired_idle_session_is_locked_before_requesting_approval() {
    if isolated() {
        return;
    }
    let (_dir, state, vault, connection) = fixture();
    let shared = state.lock().await.vault.clone();
    {
        let mut v = shared.lock().await;
        assert!(!v.idle_timeout.is_zero());
        v.last_activity = Instant::now() - v.idle_timeout - Duration::from_secs(1);
    }
    let (cancel, task, _id) = begin(state.clone(), vault, connection).await;
    {
        let mut v = shared.lock().await;
        assert!(!v.unlocked);
        assert_eq!(pending(&mut v)[0]["needs_unlock"], true);
    }
    cancel.send_replace(true);
    assert!(matches!(task.await.unwrap(), AgentResponse::Err { .. }));
    assert!(state.lock().await.pending_ssh_sessions.is_empty());
}

#[tokio::test]
async fn ssh_lock_revokes_an_already_approved_grant() {
    if isolated() {
        return;
    }
    let (_dir, state, vault, connection) = fixture();
    let (_cancel, task, id) = begin(state.clone(), vault, connection).await;
    resolve(&mut *state.lock().await, &id, true).await;
    assert!(matches!(task.await.unwrap(), AgentResponse::Ok { .. }));
    let mut st = state.lock().await;
    assert_eq!(st.pending_ssh_sessions.len(), 1);
    let response = crate::ipc::handle_request(
        &mut st,
        crate::AgentRequest::Lock,
        crate::ipc::RequestPeerContext::app(),
    )
    .await;
    assert!(matches!(response, AgentResponse::Ok { .. }));
    assert!(st.pending_ssh_sessions.is_empty());
    assert!(!st.vault.lock().await.unlocked);
}

#[tokio::test]
async fn ssh_approved_grant_preserves_source_checks_and_disables_late_mfa_fallback() {
    if isolated() {
        return;
    }
    let (_dir, state, vault_id, connection) = fixture();
    let (_cancel, task, id) = begin(state.clone(), vault_id, connection.clone()).await;
    resolve(&mut *state.lock().await, &id, true).await;
    let AgentResponse::Ok { payload, .. } = task.await.unwrap() else {
        panic!("approval should succeed")
    };
    let session = payload["session_id"].as_str().unwrap();
    let mut st = state.lock().await;
    assert!(!st.pending_ssh_sessions[session].allow_account_mfa_fallback);
    let shared = st.vault.clone();
    let mut vault = shared.lock().await;
    assert_eq!(
        crate::ssh_session::consume_askpass_secret(
            &mut st.pending_ssh_sessions,
            &mut vault,
            session,
            "",
            Some("password")
        )
        .unwrap(),
        "synthetic-secret-only"
    );
    let db = vault.db.as_ref().unwrap();
    let row = db
        .list_server_profiles()
        .unwrap()
        .into_iter()
        .find(|r| r.id == connection)
        .unwrap();
    db.update_server_profile(
        &row.id,
        &row.current_revision,
        &row.label,
        "changed.invalid",
        row.port,
        &row.manual_username,
        row.linked_login_id.as_deref(),
        None,
        None,
        None,
        None,
    )
    .unwrap();
    assert!(crate::ssh_session::consume_askpass_secret(
        &mut st.pending_ssh_sessions,
        &mut vault,
        session,
        "",
        Some("password")
    )
    .is_err());
}

async fn account_mfas(state: &State, connection: &str, count: usize) -> Vec<String> {
    let shared = state.lock().await.vault.clone();
    let vault = shared.lock().await;
    let db = vault.db.as_ref().unwrap();
    let profile = db.list_server_profiles().unwrap().into_iter().find(|r| r.id == connection).unwrap();
    let login = db.login_summary(profile.linked_login_id.as_deref().unwrap()).unwrap();
    let ids: Vec<_> = (0..count).map(|i| db.add_totp(&format!("fixture-{i}"), "fixture", "JBSWY3DPEHPK3PXP", None).unwrap().id).collect();
    db.update_login_with_mfa(&login.id, &login.current_revision, &login.origin, &login.username,
        &login.display_name, &login.connection_host, None, login.group_id.as_deref(), None,
        None, Some(&ids), None, None, None).unwrap();
    ids
}

async fn approve(state: &State, vault: String, connection: String) -> String {
    let (_cancel, task, id) = begin(state.clone(), vault, connection).await;
    resolve(&mut *state.lock().await, &id, true).await;
    let AgentResponse::Ok { payload, .. } = task.await.unwrap() else { panic!("approval failed") };
    payload["session_id"].as_str().unwrap().into()
}

#[tokio::test]
async fn ssh_inherits_and_freezes_the_accounts_unique_mfa() {
    if isolated() { return; }
    let (_dir, state, vault_id, connection) = fixture();
    let ids = account_mfas(&state, &connection, 1).await;
    let session = approve(&state, vault_id, connection).await;
    let mut st = state.lock().await;
    assert_eq!(st.pending_ssh_sessions[&session].totp_id.as_deref(), Some(ids[0].as_str()));
    assert!(!st.pending_ssh_sessions[&session].allow_account_mfa_fallback);
    let shared = st.vault.clone();
    let mut vault = shared.lock().await;
    let code = crate::ssh_session::consume_askpass_secret(&mut st.pending_ssh_sessions, &mut vault, &session, "", Some("otp")).unwrap();
    assert_eq!(code.len(), 6);
    assert!(code.bytes().all(|b| b.is_ascii_digit()));
}

#[tokio::test]
async fn ssh_explicit_mfa_overrides_multiple_account_mfas() {
    if isolated() { return; }
    let (_dir, state, vault_id, connection) = fixture();
    let ids = account_mfas(&state, &connection, 2).await;
    {
        let shared = state.lock().await.vault.clone();
        let vault = shared.lock().await;
        let db = vault.db.as_ref().unwrap();
        let row = db.list_server_profiles().unwrap().remove(0);
        db.update_server_profile(&row.id, &row.current_revision, &row.label, &row.host, row.port,
            &row.manual_username, row.linked_login_id.as_deref(), Some(&ids[1]), None, None, None).unwrap();
    }
    let session = approve(&state, vault_id, connection).await;
    let mut st = state.lock().await;
    assert_eq!(st.pending_ssh_sessions[&session].totp_id.as_deref(), Some(ids[1].as_str()));
    let shared = st.vault.clone();
    let mut vault = shared.lock().await;
    assert!(crate::ssh_session::consume_askpass_secret(&mut st.pending_ssh_sessions, &mut vault, &session, "", Some("otp")).is_ok());
}

#[tokio::test]
async fn ssh_ambiguous_mfa_requires_selection_but_does_not_break_password() {
    if isolated() { return; }
    let (_dir, state, vault_id, connection) = fixture();
    account_mfas(&state, &connection, 2).await;
    let session = approve(&state, vault_id, connection).await;
    let mut st = state.lock().await;
    assert!(st.pending_ssh_sessions[&session].totp_id.is_none());
    let shared = st.vault.clone();
    let mut vault = shared.lock().await;
    let error = crate::ssh_session::consume_askpass_secret(&mut st.pending_ssh_sessions, &mut vault, &session, "", Some("otp")).unwrap_err();
    assert!(error.to_string().contains("多个 MFA"));
    assert_eq!(crate::ssh_session::consume_askpass_secret(&mut st.pending_ssh_sessions, &mut vault, &session, "", Some("password")).unwrap(), "synthetic-secret-only");
}

#[tokio::test]
async fn ssh_mfa_change_during_approval_is_rejected() {
    if isolated() { return; }
    let (_dir, state, vault_id, connection) = fixture();
    account_mfas(&state, &connection, 1).await;
    let (_cancel, task, id) = begin(state.clone(), vault_id, connection.clone()).await;
    account_mfas(&state, &connection, 1).await;
    resolve(&mut *state.lock().await, &id, true).await;
    assert!(matches!(task.await.unwrap(), AgentResponse::Err { .. }));
    assert!(state.lock().await.pending_ssh_sessions.is_empty());
}

#[tokio::test]
async fn ssh_mfa_changes_after_approval_revoke_instead_of_switching_factors() {
    if isolated() { return; }
    // None -> one, one -> a different one, one -> ambiguous, one -> none.
    for (before, after) in [(0, 1), (1, 1), (1, 2), (1, 0)] {
        let (_dir, state, vault_id, connection) = fixture();
        account_mfas(&state, &connection, before).await;
        let session = approve(&state, vault_id, connection.clone()).await;
        account_mfas(&state, &connection, after).await;
        let mut st = state.lock().await;
        let shared = st.vault.clone();
        let mut vault = shared.lock().await;
        assert!(crate::ssh_session::consume_askpass_secret(&mut st.pending_ssh_sessions, &mut vault, &session, "", Some("otp")).is_err());
        assert!(!st.pending_ssh_sessions.contains_key(&session));
    }
}

#[tokio::test]
async fn ssh_inheritance_rejects_cross_partition_and_ignores_trashed_mfa() {
    if isolated() { return; }
    let (_dir, state, _vault_id, connection) = fixture();
    let ids = account_mfas(&state, &connection, 1).await;
    let shared = state.lock().await.vault.clone();
    let vault = shared.lock().await;
    let db = vault.db.as_ref().unwrap();
    let other = credpivot_core::partitions::create(db.conn(), "other-fixture").unwrap();
    let partition = other["id"].as_str().unwrap();
    // Only in this synthetic database: emulate an invalid imported relationship,
    // then clear the migration marker before checking runtime authorization.
    db.conn().execute("INSERT INTO sync_state VALUES ('partition_moving','true')", []).unwrap();
    db.conn().execute("UPDATE items SET partition_id=?1 WHERE id=(SELECT item_id FROM totp_credentials WHERE id=?2)", [partition, ids[0].as_str()]).unwrap();
    db.conn().execute("DELETE FROM sync_state WHERE key='partition_moving'", []).unwrap();
    assert!(target(&vault, &connection).is_err());
    db.conn().execute("UPDATE items SET trashed=1 WHERE id=(SELECT item_id FROM totp_credentials WHERE id=?1)", [&ids[0]]).unwrap();
    assert!(target(&vault, &connection).unwrap().totp_id.is_none());
}
