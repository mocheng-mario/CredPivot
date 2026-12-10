//! Prove that one selected archive restores, without opening it as the active vault.
use crate::{AgentResponse, IpcState, OvbRehearsalCredential};
use credpivot_core::{parse_ovb_header, read_ovb_file, read_vault_json, recover_ovb_to_dir, RecoveryUnlock};
use serde_json::json;
use std::{fs, path::Path, sync::Arc};
use tokio::sync::{Mutex, Semaphore};
use uuid::Uuid;
use zeroize::Zeroizing;

// Do not let overlapping application windows allocate multiple full-archive buffers.
static REHEARSAL: Semaphore = Semaphore::const_new(1);
const SOURCE: &str = "vaultTransfer.rehearseSource";
const FOREIGN: &str = "vaultTransfer.rehearseForeign";
const RESTORE: &str = "vaultTransfer.rehearseFailed";
const SCRATCH: &str = "vaultTransfer.rehearseScratch";
const CLEANUP: &str = "vaultTransfer.rehearseCleanup";

pub(crate) async fn respond(state: &Arc<Mutex<IpcState>>, path: String, credential: OvbRehearsalCredential) -> AgentResponse {
    let vault = {
        let st = state.lock().await;
        if st.shutting_down { return AgentResponse::err("shutting_down", "vaultTransfer.rehearseFailed"); }
        st.vault.clone()
    };
    let (expected, active, generation) = {
        let v = vault.lock().await;
        let Some(db) = v.db.as_ref().filter(|_| v.unlocked_for_read_only_check()) else {
            return AgentResponse::err("locked", "agent.diagnosticMessage.text.item2");
        };
        (db.vault_id(), v.vault_dir.clone(), crate::paths::read_vault_lock_generation())
    };
    let Ok(permit) = REHEARSAL.try_acquire() else {
        return AgentResponse::err("ovb_rehearsal", "vaultTransfer.rehearseBusy");
    };
    let outcome = tokio::task::spawn_blocking(move || {
        let _permit = permit;
        run(Path::new(&path), expected, &active, &std::env::temp_dir(), credential)
    }).await;
    let v = vault.lock().await;
    if !v.unlocked_for_read_only_check() || v.db.as_ref().map(|db| db.vault_id()) != Some(expected)
        || crate::paths::read_vault_lock_generation() != generation {
        return AgentResponse::err("locked", "agent.diagnosticMessage.text.item2");
    }
    match outcome {
        Ok(Ok(method)) => AgentResponse::ok(json!({"restored":true,"method":method})),
        Ok(Err(key)) => AgentResponse::err("ovb_rehearsal", key),
        Err(_) => AgentResponse::err("ovb_rehearsal", RESTORE),
    }
}

fn run(source: &Path, expected: Uuid, active: &Path, scratch_root: &Path, mut credential: OvbRehearsalCredential)
    -> Result<&'static str, &'static str>
{
    if !fs::metadata(source).is_ok_and(|m| m.is_file()) { return Err(SOURCE); }
    let archive = read_ovb_file(source).map_err(|_| SOURCE)?;
    if parse_ovb_header(&archive).map_err(|_| SOURCE)?.vault_id != expected { return Err(FOREIGN); }
    let (method, unlock) = match &mut credential {
        OvbRehearsalCredential::MasterPassword(value) => ("master_password", RecoveryUnlock::MasterPassword(std::mem::take(value))),
        OvbRehearsalCredential::RecoveryKey(value) => {
            let decoded = Zeroizing::new(credpivot_core::parse_recovery_display(value.trim()).map_err(|_| RESTORE)?);
            ("recovery_key", RecoveryUnlock::RecoverySecret(decoded.as_slice().try_into().map_err(|_| RESTORE)?))
        }
    };
    drop(credential);
    let scratch_root = scratch_root.canonicalize().map_err(|_| SCRATCH)?;
    let active = active.canonicalize().map_err(|_| SCRATCH)?;
    if scratch_root.starts_with(&active) { return Err(SCRATCH); }
    let mut builder = tempfile::Builder::new();
    builder.prefix("credpivot-rehearsal-");
    #[cfg(unix)] {
        use std::os::unix::fs::PermissionsExt;
        builder.permissions(fs::Permissions::from_mode(0o700));
    }
    // No caller-provided target. Android TMPDIR is the application's internal cache.
    let work = builder.tempdir_in(scratch_root).map_err(|_| SCRATCH)?;
    let restored = work.path().join("vault");
    let outcome = (|| {
        // This performs real snapshot extraction, authenticates vault.json, opens SQLCipher and
        // checks PRAGMA integrity_check. It never calls vault_open_dir or writes a status receipt.
        recover_ovb_to_dir(&archive, &restored, unlock).map_err(|_| RESTORE)?;
        let cfg = read_vault_json(&restored).map_err(|_| RESTORE)?;
        if Uuid::parse_str(&cfg.vault_id).ok() != Some(expected) { return Err(FOREIGN); }
        Ok(method)
    })();
    // Do not report success if cleanup itself failed; TempDir also guards unwinding.
    work.close().map_err(|_| CLEANUP)?;
    outcome
}

#[cfg(test)]
mod tests {
    use super::*;
    use credpivot_core::{bootstrap_vault_dir, export_ovb_from_dir, insert_login_credential, open_database};
    use sha2::{Digest, Sha256};
    use std::{collections::BTreeMap, path::PathBuf};

    const PASSWORD: &str = "synthetic migration test only";

    fn snapshot(dir: &Path) -> BTreeMap<PathBuf, Vec<u8>> {
        fn visit(root: &Path, path: &Path, map: &mut BTreeMap<PathBuf, Vec<u8>>) {
            for e in fs::read_dir(path).unwrap() {
                let p = e.unwrap().path();
                let key = p.strip_prefix(root).unwrap().to_owned();
                if p.is_dir() { map.insert(key, Vec::new()); visit(root, &p, map); }
                else { map.insert(key, Sha256::digest(fs::read(p).unwrap()).to_vec()); }
            }
        }
        let mut result = BTreeMap::new();
        visit(dir, dir, &mut result);
        result
    }

    #[test]
    fn real_password_and_key_recoveries_leave_no_files_or_active_changes() {
        let tmp = tempfile::tempdir().unwrap();
        let active = tmp.path().join("synthetic-current");
        let scratch = tmp.path().join("private-cache");
        fs::create_dir(&scratch).unwrap();
        let material = bootstrap_vault_dir(&active, PASSWORD).unwrap();
        {
            let db = open_database(&active, &material.vmk).unwrap();
            insert_login_credential(&db, "https://example.test", "synthetic-user", "synthetic-value").unwrap();
        }
        let id = Uuid::parse_str(&material.config.vault_id).unwrap();
        let archive = tmp.path().join("selected.ovb");
        fs::write(&archive, export_ovb_from_dir(&active, PASSWORD).unwrap()).unwrap();
        let before = snapshot(&active);
        let before_file = fs::read(&archive).unwrap();
        let wrong_key = credpivot_core::generate_recovery_key().1;
        for (credential, expected) in [
            (OvbRehearsalCredential::MasterPassword(PASSWORD.into()), Ok("master_password")),
            (OvbRehearsalCredential::RecoveryKey(material.recovery_display.clone()), Ok("recovery_key")),
            (OvbRehearsalCredential::MasterPassword("not the test password".into()), Err(RESTORE)),
            (OvbRehearsalCredential::RecoveryKey(wrong_key), Err(RESTORE)),
        ] {
            assert_eq!(run(&archive, id, &active, &scratch, credential), expected);
            assert!(snapshot(&scratch).is_empty());
            assert_eq!(snapshot(&active), before);
        }
        assert_eq!(run(&archive, Uuid::new_v4(), &active, &scratch,
            OvbRehearsalCredential::MasterPassword(PASSWORD.into())), Err(FOREIGN));
        assert_eq!(run(&archive, id, &active, &active,
            OvbRehearsalCredential::MasterPassword(PASSWORD.into())), Err(SCRATCH));
        assert!(snapshot(&scratch).is_empty());
        assert_eq!(snapshot(&active), before);
        assert_eq!(fs::read(archive).unwrap(), before_file);
    }

    #[test]
    fn an_authentic_snapshot_without_a_database_is_not_a_rehearsal_success() {
        let tmp = tempfile::tempdir().unwrap();
        let active = tmp.path().join("current");
        let scratch = tmp.path().join("cache");
        fs::create_dir(&scratch).unwrap();
        let material = bootstrap_vault_dir(&active, PASSWORD).unwrap();
        let id = Uuid::parse_str(&material.config.vault_id).unwrap();
        // Valid credentials and encrypted envelope. Extraction can start, but there is no database to open.
        let plain = serde_json::to_vec(&json!({
            "format":"credpivot-snapshot-m1", "version":1,
            "vault_json":fs::read_to_string(active.join("vault.json")).unwrap()
        })).unwrap();
        let bytes = credpivot_core::build_ovb_file(&material.vmk, &id, material.config.key_slots, &plain).unwrap();
        let archive = tmp.path().join("synthetic-control-only.ovb");
        fs::write(&archive, bytes).unwrap();
        let before = snapshot(&active);
        assert_eq!(run(&archive, id, &active, &scratch,
            OvbRehearsalCredential::MasterPassword(PASSWORD.into())), Err(RESTORE));
        assert!(snapshot(&scratch).is_empty());
        assert_eq!(snapshot(&active), before);
    }

    #[test]
    fn direct_request_is_read_only_and_credential_is_redacted() {
        let request: crate::AgentRequest = serde_json::from_value(json!({
            "type":"vault_rehearse_ovb", "ovb_path":"example.ovb",
            "credential":{"master_password":"synthetic-private-value"}
        })).unwrap();
        assert!(request.is_read_only_vault_check());
        assert_eq!(request.operation(), "vault_rehearse_ovb");
        assert!(!format!("{request:?}").contains("synthetic-private-value"));
        assert!(serde_json::from_value::<OvbRehearsalCredential>(json!({
            "master_password":"one","recovery_key":"two"
        })).is_err());
    }
}
