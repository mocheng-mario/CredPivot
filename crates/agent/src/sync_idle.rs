//! Device-local evidence for skipping a read. Never authorizes publication or apply.
use crate::vault_session::VaultSession;
use credpivot_core::{sync::{self, Head, Plan}, sync_revision::{self, RECEIPT_KEY}};
use serde::{Deserialize, Serialize};
use sha2::{Digest, Sha256};
use std::{fs, io::{Read, Write}, path::{Path, PathBuf}};
use uuid::Uuid;

#[derive(Debug, PartialEq, Serialize, Deserialize)]
#[serde(deny_unknown_fields)]
struct Proof {
    marker: Uuid,
    revision: [u8; 32],
    scope: [u8; 32],
    head: Head,
    version_token: String,
    download_only: bool,
}

pub(crate) struct Receipt {
    proof: Proof,
    summary: serde_json::Value,
}
impl std::fmt::Debug for Receipt {
    fn fmt(&self, f: &mut std::fmt::Formatter<'_>) -> std::fmt::Result {
        f.write_str("VerifiedIdle([redacted])")
    }
}

struct Scope {
    fingerprint: [u8; 32],
    marker_path: PathBuf,
}

fn scope(v: &VaultSession, location: &str) -> Option<Scope> {
    if !v.unlocked { return None; }
    let db = v.db.as_ref()?;
    let file = db.sync_file_id(&v.vault_dir)?;
    let vmk = v.vmk.as_ref()?;
    let settings_path = credpivot_core::app_settings_path();
    let policy_path = credpivot_core::sync_policy::path();
    let settings_id = file_identity(&settings_path);
    let policy_id = file_identity(&policy_path);
    let config = credpivot_core::read_vault_json(&v.vault_dir).ok()?;
    config.verify_mac(vmk).ok()?;
    let app = credpivot_core::read_app_settings().ok()?;
    if app.verified_object_location().is_some() || app.sync_location() != Some(location)
        || !(app.webdav.as_ref().is_some_and(|s| s.location == location)
            || app.google_drive.as_ref().is_some_and(|s| s.location == location)) {
        return None;
    }
    let policy = credpivot_core::sync_policy::get(location).ok()?;
    if !policy.vault.download || settings_id.is_none()
        || settings_id != file_identity(&settings_path) || policy_id != file_identity(&policy_path) { return None; }
    let directory = v.vault_dir.canonicalize().ok()?;
    let path_id = Sha256::digest(directory.as_os_str().as_encoded_bytes());
    let metadata = serde_json::to_vec(&(
        path_id.as_slice(), file, db.vault_id(), location, sync::control_hash(&config).ok()?,
        &app.webdav, &app.google_drive, settings_id, policy_id, policy,
    )).ok()?;
    let marker_path = credpivot_core::app_data_dir().join(format!("sync-check-{}.token", hex::encode(path_id)));
    Some(Scope { fingerprint: Sha256::digest(metadata).into(), marker_path })
}

pub(crate) fn preview_version(v: &VaultSession, location: &str, token: Option<String>) -> Option<(String, [u8; 32])> {
    let token = token.filter(|token| !token.is_empty() && token.len() <= 4096)?;
    Some((token, scope(v, location)?.fingerprint))
}

const UNSETTLED: &str = "EXISTS(SELECT 1 FROM sync_state
    WHERE key IN ('pending','applying','bootstrap_pending','password_remote','password_local')
    OR (key='download_local_changes' AND value != 'false'))";

#[cfg(unix)]
fn file_identity(path: &Path) -> Option<(u64, u64)> {
    use std::os::unix::fs::MetadataExt;
    let metadata = fs::symlink_metadata(path).ok()?;
    metadata.is_file().then(|| (metadata.dev(), metadata.ino()))
}

#[cfg(not(unix))]
fn file_identity(_: &Path) -> Option<(u64, u64)> { None }

fn read_marker(path: &Path) -> Option<Uuid> {
    let metadata = fs::symlink_metadata(path).ok()?;
    if !metadata.is_file() || metadata.len() != 16 { return None; }
    let mut bytes = [0; 16];
    fs::File::open(path).ok()?.read_exact(&mut bytes).ok()?;
    Some(Uuid::from_bytes(bytes))
}

fn write_marker(path: &Path, marker: Uuid) -> std::io::Result<()> {
    let mut staged = tempfile::NamedTempFile::new_in(path.parent().expect("marker directory"))?;
    staged.write_all(marker.as_bytes())?;
    staged.as_file().sync_all()?;
    staged.persist(path)?;
    Ok(())
}

/// The marker stays outside vault exports and binds only the latest proof for the directory.
/// A crash or transaction rollback can leave the marker ahead of SQLite, which causes a miss.
pub(crate) fn store(v: &VaultSession, plan: &Plan, versions: (i64, i64)) -> credpivot_core::Result<bool> {
    let db = v.db.as_ref().ok_or(credpivot_core::CoreError::Auth)?;
    let candidate = (|| {
        if plan.initial || plan.password_updated || plan.independent_password_confirmed
            || plan.lineage_confirmation_required || plan.preserve_previous {
            return None;
        }
        let (version_token, preview_scope) = plan.idle_preview_version.as_ref()?;
        let current = scope(v, &plan.location)?;
        if current.fingerprint != *preview_scope
            || db.conn().query_row(&format!("SELECT {UNSETTLED}"), [], |r| r.get::<_, bool>(0)).ok()? {
            return None;
        }
        let head = plan.remote_head.as_ref()?;
        sync::verify_idle_head(head, v.vmk.as_ref()?, db.vault_id()).ok()?;
        Some((version_token, current, head))
    })();
    let mut seeded = false;
    sync::store_current_guarded_with(db.conn(), plan, Some(versions), |tx| {
        if let Some((version_token, current, head)) = candidate {
            if tx.query_row(&format!("SELECT {UNSETTLED}"), [], |r| r.get::<_, bool>(0))? {
                return Ok(());
            }
            let marker = Uuid::new_v4();
            if write_marker(&current.marker_path, marker).is_err() {
                return Ok(());
            }
            let proof = Proof {
                marker, revision: sync_revision::current(tx)?, scope: current.fingerprint,
                head: head.clone(), version_token: version_token.clone(), download_only: plan.download_only,
            };
            let value = serde_json::to_string(&proof).map_err(|_| credpivot_core::CoreError::format("sync.errors.format"))?;
            tx.execute("INSERT OR REPLACE INTO sync_state(key,value) VALUES (?1,?2)", (RECEIPT_KEY, value))?;
            seeded = true;
        }
        Ok(())
    })?;
    Ok(seeded)
}

fn current(v: &VaultSession, location: &str) -> Option<Proof> {
    if v.sync_plan.is_some() { return None; }
    let before = scope(v, location)?;
    let marker = read_marker(&before.marker_path)?;
    let db = v.db.as_ref()?;
    // Read the proof, revision and pending flags from one SQLite snapshot.
    let (raw, revision): (String, [u8; 32]) = db.conn().query_row(
        &format!("SELECT value, (SELECT revision FROM sync_local_revision WHERE id=1)
            FROM sync_state WHERE key=?1 AND NOT {UNSETTLED}"),
        [RECEIPT_KEY], |r| Ok((r.get(0)?, r.get(1)?)),
    ).ok()?;
    let proof: Proof = serde_json::from_str(&raw).ok()?;
    (proof.marker == marker && proof.scope == before.fingerprint && proof.revision == revision
        && scope(v, location)?.fingerprint == before.fingerprint
        && read_marker(&before.marker_path) == Some(marker)).then_some(proof)
}

pub(crate) fn matches(v: &VaultSession, location: &str, head: &Head, token: Option<&str>, download_only: bool) -> bool {
    let Some(proof) = current(v, location) else { return false; };
    if proof.head != *head || token != Some(proof.version_token.as_str()) || proof.download_only != download_only {
        return false;
    }
    v.db.as_ref().zip(v.vmk.as_ref()).is_some_and(|(db, vmk)| sync::verify_idle_head(head, vmk, db.vault_id()).is_ok())
}

pub(crate) fn cached_status(v: &VaultSession) -> Option<serde_json::Value> {
    let receipt = v.verified_idle.as_ref()?;
    let location = receipt.summary["location"].as_str()?;
    (current(v, location).as_ref() == Some(&receipt.proof)).then(|| receipt.summary.clone())
}

pub(crate) fn remember_status(v: &mut VaultSession, status: &mut serde_json::Value) {
    let proof = status["location"].as_str().and_then(|location| current(v, location));
    status["version_check_ready"] = serde_json::Value::Bool(proof.is_some());
    v.verified_idle = proof.map(|proof| Receipt { proof, summary: status.clone() });
}
#[cfg(test)]
mod tests {
    use super::*;
    use serde_json::{json,Value};
    use crate::protocol::AgentRequest;
    use std::path::PathBuf;

    #[test]
    fn authenticated_idle_survives_reopen_and_rejects_changes() {
        let name="sync_idle::tests::authenticated_idle_survives_reopen_and_rejects_changes";
        const VAR:&str="CREDPIVOT_TEST_IDLE_PRIVATE_HOME";
        if std::env::var_os(VAR).is_none() {
            let tmp=tempfile::tempdir().unwrap();
            let ok=std::process::Command::new(std::env::current_exe().unwrap()).arg("--exact").arg(name)
                .env(VAR,tmp.path()).env("HOME",tmp.path()).env("CREDPIVOT_VAULT_DIR",tmp.path().join("vault")).status().unwrap();
            assert!(ok.success()); return
        }
        let home=PathBuf::from(std::env::var_os(VAR).unwrap());
        assert_eq!(std::env::var_os("HOME").unwrap(),home.as_os_str());
        let mut v=VaultSession::new_at(home.join("vault"));
        v.create_vault("offline-synthetic-idle-check",None).unwrap();
        v.grant_sensitive_auth();
        let loc=hex::encode(Sha256::digest(b"offline-idle-test"));
        let mut app=credpivot_core::read_app_settings().unwrap();
        app.webdav=serde_json::from_value(json!({"root":"https://example.invalid/vault/","provider":"custom",
            "server_url":"https://example.invalid/","directory":"vault","username":"fiction","location":loc,
            "automatic":true,"interval_seconds":300})).unwrap();
        credpivot_core::write_app_settings(&app).unwrap();
        let call=|v:&mut VaultSession,r:Value|crate::sync::handle(v,serde_json::from_value::<AgentRequest>(r).unwrap()).unwrap();
        let plan=call(&mut v,json!({"type":"sync_prepare","location":loc,"strategy":"local","remote_password":""}));
        let mut backup = None;
        let published = crate::sync::handle_observed(&mut v, serde_json::from_value(json!({
            "type":"sync_apply","plan_id":plan["plan_id"],"host_name":"Test"
        })).unwrap(), Some(&mut backup)).unwrap();
        let measured = serde_json::to_value(backup).unwrap();
        assert!(measured["ms"].is_u64(), "initial backup must be measured");
        #[cfg(target_os="macos")]
        assert!(measured["start"].as_u64().unwrap() > 0 && measured["peak"].as_u64() >= measured["end"].as_u64());
        let head=published["head"].clone();
        let idle_token = |v: &mut VaultSession, head: &Value, token: &str| call(v, json!({
            "type":"sync_unchanged","location":loc,"head":head,"version_token":token
        }))["unchanged"] == true;
        let idle = |v: &mut VaultSession, head: &Value| idle_token(v, head, "commit-1");
        assert!(!idle(&mut v,&head),"pending cannot be classified unchanged");
        call(&mut v,json!({"type":"sync_acknowledge","location":loc,"head":head}));
        let seed=|v:&mut VaultSession|{
            let p=call(v,json!({"type":"sync_prepare","location":loc,"head":head,"remote_ovb":published["ovb"],"remote_password":"","version_token":"commit-1"}));
            let mut idle_backup = None;
            let done=crate::sync::handle_observed(v,serde_json::from_value(json!({
                "type":"sync_apply","plan_id":p["plan_id"],"host_name":"Test"
            })).unwrap(),Some(&mut idle_backup)).unwrap();
            assert!(idle_backup.is_none(), "no local backup on a no-change apply");
            assert_eq!(done["verified_idle"],true,"{done}");
        };
        assert!(!idle(&mut v, &head), "acknowledge alone cannot seed evidence");
        seed(&mut v);
        assert_eq!(call(&mut v, json!({"type":"sync_status"}))["version_check_ready"], true);
        v.lock();
        v = VaultSession::new_at(home.join("vault"));
        v.unlock_password("offline-synthetic-idle-check").unwrap();
        assert!(v.verified_idle.is_none());
        assert_eq!(call(&mut v, json!({"type":"sync_status"}))["version_check_ready"], true);
        assert!(!idle_token(&mut v, &head, "different-commit"));
        assert!(!idle_token(&mut v, &head, ""));
        let mut invalid = head.clone();
        invalid["mac"] = json!("00".repeat(32));
        assert!(!idle(&mut v, &invalid));
        assert_eq!(call(&mut v, json!({"type":"sync_unchanged","location":loc,"head":head,
            "version_token":"commit-1","download_only":true}))["unchanged"], false);
        for _ in 0..3 { assert!(idle(&mut v,&head)); }
        let mut different=head.clone(); different["revision"]=json!(Uuid::new_v4());
        assert!(!idle(&mut v,&different));
        let other_location=hex::encode(Sha256::digest(b"other-test"));
        assert_eq!(call(&mut v,json!({"type":"sync_unchanged","location":other_location,"head":head}))["unchanged"],false);
        let saved=credpivot_core::sync_policy::get(&loc).unwrap();
        let mut policy=saved.clone();policy.vault.upload=false;credpivot_core::sync_policy::set(&loc,policy).unwrap();
        assert!(!idle(&mut v,&head));credpivot_core::sync_policy::set(&loc,saved).unwrap();
        assert!(!idle(&mut v,&head), "the policy file was replaced");
        seed(&mut v);
        let db = v.db.as_ref().unwrap();
        let revision = sync_revision::current(db.conn()).unwrap();
        let tx = db.conn().unchecked_transaction().unwrap();
        tx.execute("INSERT INTO sync_tombstones VALUES ('item:fixture',42)", []).unwrap();
        assert_ne!(sync_revision::current(&tx).unwrap(), revision);
        tx.rollback().unwrap();
        assert_eq!(sync_revision::current(db.conn()).unwrap(), revision);
        assert!(idle(&mut v, &head));
        v.db.as_ref().unwrap().conn().execute("INSERT OR REPLACE INTO sync_state(key,value) VALUES('pending','{}')",[]).unwrap();
        assert!(!idle(&mut v,&head));v.db.as_ref().unwrap().conn().execute("DELETE FROM sync_state WHERE key='pending'",[]).unwrap();
        assert!(!idle(&mut v,&head),"a same-connection write must invalidate it even after removing pending");
        seed(&mut v);
        let second=credpivot_core::VaultDatabase::open(&v.vault_dir,v.vmk.as_ref().unwrap()).unwrap();
        second.conn().execute("INSERT INTO sync_state(key,value) VALUES('test_write_external','true')",[]).unwrap();
        assert!(!idle(&mut v,&head),"another connection's commit must invalidate");
        seed(&mut v);
        v.db = Some(second);
        assert!(idle(&mut v, &head), "the revision is shared across independent handles");
        let stale = credpivot_core::checkpoint_versions(v.db.as_ref().unwrap().conn()).unwrap();
        let writer = credpivot_core::VaultDatabase::open(&v.vault_dir, v.vmk.as_ref().unwrap()).unwrap();
        writer.conn().execute("INSERT OR REPLACE INTO sync_state VALUES ('test_write_external','false')", []).unwrap();
        let plan = sync::prepare(v.db.as_ref().unwrap().conn(),
            &credpivot_core::read_vault_json(&v.vault_dir).unwrap(), v.vmk.as_ref().unwrap(), &loc,
            Some(serde_json::from_value(head.clone()).unwrap()),
            Some(&base64::Engine::decode(&base64::engine::general_purpose::STANDARD, published["ovb"].as_str().unwrap()).unwrap()),
            None, "").unwrap();
        assert!(store(&v, &plan, stale).is_err());
        assert!(!idle(&mut v, &head));
        drop(writer);
        seed(&mut v);
        let change=call(&mut v,json!({"type":"sync_prepare","location":loc,"head":head,"remote_ovb":published["ovb"],"remote_password":"","version_token":"commit-1"}));
        assert!(change["plan_id"].is_string());assert!(!idle(&mut v,&head),"an open preview is not idle");
        call(&mut v,json!({"type":"sync_cancel"}));
        assert!(idle(&mut v, &head));
        v.lock();
        let db_path = v.vault_dir.join(credpivot_core::DB_FILENAME);
        let previous = home.join("old.db");
        fs::rename(&db_path, &previous).unwrap();
        fs::copy(&previous, &db_path).unwrap();
        v.unlock_password("offline-synthetic-idle-check").unwrap();
        assert!(!idle(&mut v, &head), "a copy can include the original revision and proof");
        seed(&mut v);
        v.lock();
        fs::rename(&previous, &db_path).unwrap();
        v.unlock_password("offline-synthetic-idle-check").unwrap();
        assert!(!idle(&mut v, &head), "restoring the original inode cannot recover the previous marker");
        seed(&mut v);
        let vmk = v.vmk.as_ref().unwrap();
        let db = v.db.as_ref().unwrap();
        let point = credpivot_core::create_restore_point(&v.vault_dir, vmk, db.conn()).unwrap();
        let restored_path = home.join("restore-from-proof");
        credpivot_core::recover_restore_point_to_dir(&point, &restored_path, vmk, None).unwrap();
        let mut restored = VaultSession::new_at(restored_path);
        restored.unlock_password("offline-synthetic-idle-check").unwrap();
        assert!(!idle(&mut restored, &head), "native restore does not retain the proof");
        assert_eq!(call(&mut restored, json!({"type":"sync_status"}))["connected"], false);

        let revision = sync_revision::current(db.conn()).unwrap();
        let import = r#"{"encrypted":false,"items":[{"id":"fixture","name":"Synthetic","login":{"username":"sample","password":"fixture","uris":[{"uri":"https://example.invalid/"}]}}]}"#;
        assert_eq!(db.import_bitwarden(&v.vault_dir, vmk, import).unwrap().imported, 1);
        assert_ne!(sync_revision::current(db.conn()).unwrap(), revision);
        assert!(!idle(&mut v, &head));

        let db = v.db.as_ref().unwrap();
        let login = db.insert_login("https://example.invalid/fixture","paint","synthetic").unwrap().item_id;
        let after_insert = sync_revision::current(db.conn()).unwrap();
        let tx = db.conn().unchecked_transaction().unwrap();
        tx.execute("DELETE FROM login_credentials WHERE item_id=?1", [&login]).unwrap();
        tx.execute("DELETE FROM items WHERE id=?1", [&login]).unwrap();
        tx.commit().unwrap();
        assert_ne!(sync_revision::current(db.conn()).unwrap(), after_insert);
        assert!(db.conn().query_row("SELECT EXISTS(SELECT 1 FROM sync_tombstones WHERE record_key=?1)",
            [format!("item:{login}")], |r| r.get::<_, bool>(0)).unwrap());
        assert!(!idle(&mut v,&head));
        v.lock();assert!(v.verified_idle.is_none());
        v.unlock_password("offline-synthetic-idle-check").unwrap();assert!(!idle(&mut v,&head));
        // A Flutter request already queued before lock/re-unlock must not apply even a valid current plan.
        let plan=call(&mut v,json!({"type":"sync_prepare","location":loc,"head":head,"remote_ovb":published["ovb"],"remote_password":"","version_token":"commit-1"}));
        let gen=crate::paths::read_vault_lock_generation();
        let st=std::sync::Arc::new(tokio::sync::Mutex::new(crate::ipc::IpcState{
            vault:std::sync::Arc::new(tokio::sync::Mutex::new(v)),pending_fills:Default::default(),
            pending_ssh_sessions:Default::default(),peer_auth:Default::default(),extension_gates:Default::default(),
            extension_gate_pending_session:None,shutting_down:false,
        }));
        let rt=tokio::runtime::Runtime::new().unwrap();
        let run=|g|rt.block_on(crate::call_in_process(&st,serde_json::from_value(json!({
            "type":"sync_session_work","generation":g,"request":{"type":"sync_apply","plan_id":plan["plan_id"],"host_name":"Probe"}
        })).unwrap()));
        let stale=serde_json::to_value(run(gen.wrapping_sub(1))).unwrap();
        assert_eq!(stale["code"],"locked");
        let valid=serde_json::to_value(run(gen)).unwrap();
        assert_eq!(valid["type"],"ok","{valid}");
        let vault = rt.block_on(async { st.lock().await.vault.clone() });
        rt.block_on(async {
            let mut view=vault.lock().await;
            view.last_activity=std::time::Instant::now()-std::time::Duration::from_secs(86400*10);
        });
        let read: AgentRequest=serde_json::from_value(json!({
            "type":"sync_unchanged","location":loc,"head":head
        })).unwrap();
        assert!(read.is_read_only_vault_check());
        let denied=serde_json::to_value(rt.block_on(crate::call_in_process(&st,read))).unwrap();
        assert_eq!(denied["message"],"sync.errors.locked");
        assert!(rt.block_on(async{vault.lock().await.unlocked}), "a probe must refuse expiry without running lock-time backup");

    }
}
