//! Prove that one selected archive restores, without opening it as the active vault.
use crate::{AgentResponse, IpcState, OvbRehearsalCredential};
use credpivot_core::{parse_ovb_header, read_vault_json, recover_ovb_to_dir_checked, RecoveryUnlock};
use serde_json::json;
use std::{path::Path, sync::Arc};
use tokio::sync::{Mutex, Semaphore};
use uuid::Uuid;

// Do not let overlapping application windows allocate multiple full-archive buffers.
static REHEARSAL: Semaphore = Semaphore::const_new(1);
const SOURCE: &str = "vaultTransfer.rehearseSource";
const FOREIGN: &str = "vaultTransfer.rehearseForeign";
const RESTORE: &str = "vaultTransfer.rehearseFailed";
const CANCELLED: &str = "rehearsal_cancelled";
const SCRATCH: &str = "vaultTransfer.rehearseScratch";
const CLEANUP: &str = "vaultTransfer.rehearseCleanup";

pub(crate) async fn respond(state: &Arc<Mutex<IpcState>>, path: String, generation: u64, credential: OvbRehearsalCredential, backup_bytes:bool) -> AgentResponse {
    let vault = {
        let st = state.lock().await;
        if st.shutting_down { return AgentResponse::err("shutting_down", "vaultTransfer.rehearseFailed"); }
        st.vault.clone()
    };
    let (expected, active, epoch, ticket) = {
        let v = vault.lock().await;
        let Some(db) = v.db.as_ref().filter(|_| v.unlocked_for_read_only_check()) else {
            return AgentResponse::err("locked", "agent.diagnosticMessage.text.item2");
        };
        if crate::paths::read_vault_lock_generation() != generation {
            return AgentResponse::err(CANCELLED, "common.unlockFirst");
        }
        (db.vault_id(), v.vault_dir.clone(), v.rehearsal_epoch.clone(),
            v.rehearsal_epoch.load(std::sync::atomic::Ordering::Acquire))
    };
    let Ok(permit) = REHEARSAL.try_acquire() else {
        return AgentResponse::err("ovb_rehearsal", "vaultTransfer.rehearseBusy");
    };
    let outcome = tokio::task::spawn_blocking(move || {
        let _permit = permit;
        verified_backup(Path::new(&path), expected, &active, &std::env::temp_dir(), credential,backup_bytes,
            || epoch.load(std::sync::atomic::Ordering::Acquire) != ticket)
    }).await;
    let v = vault.lock().await;
    if !v.unlocked_for_read_only_check() || v.db.as_ref().map(|db| db.vault_id()) != Some(expected)
        || v.rehearsal_epoch.load(std::sync::atomic::Ordering::Acquire) != ticket
        || crate::paths::read_vault_lock_generation() != generation {
        return AgentResponse::err(CANCELLED, "common.unlockFirst");
    }
    match outcome {
        Ok(Ok((method,Some(cipher))))=>{drop(v);let mut out=json!({"restored":true,"method":method});out["verified_ovb"]=serde_json::Value::String(cipher);AgentResponse::ok(out)},
        Ok(Ok((method,None))) => AgentResponse::ok(json!({"restored":true,"method":method})),
        Ok(Err(CANCELLED)) => AgentResponse::err(CANCELLED, "common.unlockFirst"),
        Ok(Err(key)) => AgentResponse::err("ovb_rehearsal", key),
        Err(_) => AgentResponse::err("ovb_rehearsal", RESTORE),
    }
}

#[cfg(test)]
fn run(source: &Path, expected: Uuid, active: &Path, scratch_root: &Path, credential: OvbRehearsalCredential)
    -> Result<&'static str, &'static str> {
    run_checked(source, expected, active, scratch_root, credential, || false)
}

// Duplicate the app-owned, unlinked regular file directly. No procfs path, SELinux path
// lookup, or pointer to a provider-owned file. Kotlin holds its own duplicate until FFI returns.
#[cfg(any(target_os="android", test))]
fn anonymous_input(fd: i32) -> Result<Vec<u8>, &'static str> {
    use std::io::{Seek, SeekFrom};
    use std::os::fd::FromRawFd;
    use std::os::unix::fs::MetadataExt;
    let duplicate = unsafe { libc::fcntl(fd, libc::F_DUPFD_CLOEXEC, 0) };
    if duplicate < 0 { return Err(SOURCE); }
    let mut file = unsafe { std::fs::File::from_raw_fd(duplicate) };
    let meta = file.metadata().map_err(|_| SOURCE)?;
    if !meta.is_file() || meta.nlink() != 0 || meta.uid() != unsafe { libc::geteuid() } { return Err(SOURCE); }
    file.seek(SeekFrom::Start(0)).map_err(|_| SOURCE)?;
    credpivot_core::read_ovb_handle(file).map_err(|_| SOURCE)
}

fn read_selected(source: &Path) -> Result<Vec<u8>, &'static str> {
    #[cfg(target_os="android")]
    {
        let fd = source.to_str().and_then(|p| p.strip_prefix("credpivot-anonymous-fd:"))
            .and_then(|s| s.parse::<i32>().ok()).filter(|n| *n >= 0).ok_or(SOURCE)?;
        anonymous_input(fd)
    }
    #[cfg(not(target_os="android"))]
    { credpivot_core::read_ovb_file(source).map_err(|_| SOURCE) }
}

#[cfg(test)]
fn run_checked(source:&Path,expected:Uuid,active:&Path,scratch_root:&Path,credential:OvbRehearsalCredential,cancelled:impl Fn()->bool)->Result<&'static str,&'static str>{
    verified_backup(source,expected,active,scratch_root,credential,false,cancelled).map(|v|v.0)
}
fn verified_backup(source:&Path,expected:Uuid,active:&Path,scratch_root:&Path,mut credential:OvbRehearsalCredential,include:bool,cancelled:impl Fn()->bool)->Result<(&'static str,Option<String>),&'static str>{
    if cancelled() { return Err(CANCELLED); }
    let archive=if include {
        #[cfg(not(target_os="android"))] {
         use std::io::Read;let f=std::fs::File::open(source).map_err(|_|SOURCE)?;let stat=f.metadata().map_err(|_|SOURCE)?;
         if !stat.is_file()||stat.len()>credpivot_core::sync::MAX_SYNC_BYTES as u64{return Err(SOURCE);}
         let mut bytes=Vec::new();f.take(credpivot_core::sync::MAX_SYNC_BYTES as u64+1).read_to_end(&mut bytes).map_err(|_|SOURCE)?;bytes
        }
        #[cfg(target_os="android")] {read_selected(source)?}
    }else{read_selected(source)?};
    if include&&archive.len()>credpivot_core::sync::MAX_SYNC_BYTES{return Err(SOURCE);}
    if cancelled() { return Err(CANCELLED); }
    if parse_ovb_header(&archive).map_err(|_| SOURCE)?.vault_id != expected { return Err(FOREIGN); }
    let (method, unlock) = match &mut credential {
        OvbRehearsalCredential::MasterPassword(value) => ("master_password", RecoveryUnlock::MasterPassword(std::mem::take(value))),
        OvbRehearsalCredential::RecoveryKey(value) => {
            let decoded = credpivot_core::parse_recovery_display(value.trim()).map_err(|_| RESTORE)?;
            ("recovery_key", RecoveryUnlock::RecoverySecret(decoded))
        }
    };
    drop(credential);
    if cancelled() { return Err(CANCELLED); }
    let work = crate::rehearsal_scratch::Work::new(scratch_root, active).map_err(|_| SCRATCH)?;
    let restored = work.path().join("vault");
    let outcome = (|| {
        // This performs real snapshot extraction, authenticates vault.json, opens SQLCipher and
        // checks PRAGMA integrity_check. It never calls vault_open_dir or writes a status receipt.
        recover_ovb_to_dir_checked(&archive, &restored, unlock, || {
            if cancelled() { Err(credpivot_core::CoreError::Conflict) } else { Ok(()) }
        }).map_err(|_| if cancelled() { CANCELLED } else { RESTORE })?;
        if cancelled() { return Err(CANCELLED); }
        let cfg = read_vault_json(&restored).map_err(|_| RESTORE)?;
        if Uuid::parse_str(&cfg.vault_id).ok() != Some(expected) { return Err(FOREIGN); }
        Ok(method)
    })();
    // Never report success unless checked cleanup completed. The receipt also survives process death.
    work.close().map_err(|_| CLEANUP)?;
    let method=outcome?; if cancelled(){return Err(CANCELLED);}
    use base64::Engine as _;
    Ok((method,include.then(||base64::engine::general_purpose::STANDARD.encode(&archive))))
}

#[cfg(test)]
mod tests {
    use super::*;
    use credpivot_core::{bootstrap_vault_dir, export_ovb_from_dir, insert_login_credential, open_database};
    use sha2::{Digest, Sha256};
    use std::{collections::BTreeMap, fs, path::PathBuf};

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

    fn scratch_empty(dir: &Path) -> bool {
        snapshot(dir).keys().all(|p| p == Path::new("credpivot-private-restore-rehearsals-v1"))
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
        let exported=verified_backup(&archive,id,&active,&scratch,OvbRehearsalCredential::MasterPassword(PASSWORD.into()),true,||false).unwrap();
        assert_eq!(exported.0,"master_password");
        use base64::Engine as _;
        assert_eq!(base64::engine::general_purpose::STANDARD.decode(exported.1.unwrap()).unwrap(),before_file);
        assert!(verified_backup(&archive,id,&active,&scratch,OvbRehearsalCredential::MasterPassword("incorrect-fixture".into()),true,||false).is_err());
        assert!(verified_backup(&archive,id,&active,&scratch,OvbRehearsalCredential::MasterPassword(PASSWORD.into()),true,||true).is_err());
        assert_eq!(snapshot(&active),before);assert!(scratch_empty(&scratch));
        let wrong_key = credpivot_core::generate_recovery_key().1;
        for (credential, expected) in [
            (OvbRehearsalCredential::MasterPassword(PASSWORD.into()), Ok("master_password")),
            (OvbRehearsalCredential::RecoveryKey(material.recovery_display.clone()), Ok("recovery_key")),
            (OvbRehearsalCredential::MasterPassword("not the test password".into()), Err(RESTORE)),
            (OvbRehearsalCredential::RecoveryKey(wrong_key), Err(RESTORE)),
        ] {
            assert_eq!(run(&archive, id, &active, &scratch, credential), expected);
            assert!(scratch_empty(&scratch));
            assert_eq!(snapshot(&active), before);
        }
        assert_eq!(run(&archive, Uuid::new_v4(), &active, &scratch,
            OvbRehearsalCredential::MasterPassword(PASSWORD.into())), Err(FOREIGN));
        assert_eq!(run(&archive, id, &active, &active,
            OvbRehearsalCredential::MasterPassword(PASSWORD.into())), Err(SCRATCH));
        assert!(scratch_empty(&scratch));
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
        assert!(scratch_empty(&scratch));
        assert_eq!(snapshot(&active), before);
    }

    #[test]
    fn cancellation_during_recovery_stops_before_publication_and_cleans_scratch() {
        use std::sync::{atomic::{AtomicBool, Ordering}, mpsc};
        use std::time::Duration;
        let tmp=tempfile::tempdir().unwrap();
        let active=tmp.path().join("synthetic-vault"); let cache=tmp.path().join("private-cache");
        fs::create_dir(&cache).unwrap();
        let material=bootstrap_vault_dir(&active,PASSWORD).unwrap();
        let id=Uuid::parse_str(&material.config.vault_id).unwrap();
        let source=tmp.path().join("selected.ovb");
        fs::write(&source,export_ovb_from_dir(&active,PASSWORD).unwrap()).unwrap();
        let before=snapshot(&active);
        let invalidated=AtomicBool::new(false);
        std::thread::scope(|scope| {
            let (signal,pause)=mpsc::channel(); let (go,wait)=mpsc::channel();
            let flag=&invalidated; let cache=&cache; let active=&active; let source=&source;
            let worker=scope.spawn(move || {
                let first=std::cell::Cell::new(true);
                run_checked(source,id,active,cache,OvbRehearsalCredential::MasterPassword(PASSWORD.into()),|| {
                    // The publishing stage is now started; both the private directory and receipt exist.
                    if first.get() && fs::read_dir(cache).unwrap().next().is_some() {
                        first.set(false); signal.send(()).unwrap(); wait.recv_timeout(Duration::from_secs(10)).unwrap();
                    }
                    flag.load(Ordering::Acquire)
                })
            });
            pause.recv_timeout(Duration::from_secs(5)).unwrap(); invalidated.store(true,Ordering::Release);
            go.send(()).unwrap(); assert_eq!(worker.join().unwrap(),Err(CANCELLED));
        });
        assert!(scratch_empty(&cache)); assert_eq!(snapshot(&active),before);
    }

    #[test]
    fn android_ticket_reads_only_the_owned_unlinked_regular_descriptor() {
        use std::{io::Write, os::fd::AsRawFd};
        let mut file=tempfile::tempfile().unwrap();
        file.write_all(b"synthetic selected content").unwrap();
        assert_eq!(anonymous_input(file.as_raw_fd()).unwrap(),b"synthetic selected content");
        // The platform never passes the picked original, and the extra check rejects a named file.
        let original=tempfile::NamedTempFile::new().unwrap();
        assert_eq!(anonymous_input(original.as_file().as_raw_fd()),Err(SOURCE));
        assert!(original.path().exists());
    }

    #[test]
    fn direct_request_is_read_only_and_credential_is_redacted() {
        let request: crate::AgentRequest = serde_json::from_value(json!({
            "type":"vault_rehearse_ovb", "ovb_path":"example.ovb","vault_lock_generation":0,
            "credential":{"master_password":"synthetic-private-value"}
        })).unwrap();
        assert!(request.is_read_only_vault_check());
        assert!(request.uses_concurrent_app_worker());
        assert_eq!(request.operation(), "vault_rehearse_ovb");
        assert!(!format!("{request:?}").contains("synthetic-private-value"));
        assert!(serde_json::from_value::<OvbRehearsalCredential>(json!({
            "master_password":"one","recovery_key":"two"
        })).is_err());
    }
}
