//! Process-owned ciphertext staging. No user paths are accepted and the typed in-process API is not an IPC capability.
use crate::{AgentResponse,IpcState,rehearsal_scratch::Work};
use std::sync::{Arc,Mutex};
use tokio::sync::Mutex as AsyncMutex;
use uuid::Uuid;
use serde_json::json;
use crate::{error::{AgentError, Result}, protocol::SyncCiphertextRef, vault_session::VaultSession};
use std::{fs::{File, OpenOptions}, io::{Read, Write}, path::PathBuf};
use sha2::{Digest, Sha256};
static ACTIVE:Mutex<Option<(Uuid,Work)>>=Mutex::new(None);
fn failed()->AgentResponse{AgentResponse::err("cloud_stage","sync.cloud.staging")}
pub(crate) async fn begin(state:&Arc<AsyncMutex<IpcState>>,id:Uuid,generation:u64,empty:bool)->AgentResponse{
    let vault={let st=state.lock().await;if st.shutting_down{return failed();}st.vault.clone()};
    let current=|v:&crate::vault_session::VaultSession|generation==crate::paths::read_vault_lock_generation()
       && if empty{!v.unlocked && !v.vault_exists()}else{v.unlocked_for_read_only_check()};
    let path={let v=vault.lock().await;if !current(&v){return AgentResponse::err("locked","sync.errors.locked");}v.vault_dir.clone()};
    // No network or user-selected destination, and no vault guard while acquiring or sweeping private files.
    let made=tokio::task::spawn_blocking(move||new_cloud_work(&path)).await;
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

// Retain the original inode until ticket release, so unlink/recreation cannot reuse its identity.
struct SyncFile { ticket: SyncCiphertextRef, vault: PathBuf, empty: bool, work: Work, identity: (u64, u64), _file: File }
// A few attempts may overlap during cancellation/readback, but tickets cannot grow without bound.
static SYNC_FILES: Mutex<Vec<SyncFile>> = Mutex::new(Vec::new());
fn new_cloud_work(path:&std::path::Path)->std::io::Result<Work>{
    let leases=SYNC_FILES.lock().map_err(|_|std::io::Error::from(std::io::ErrorKind::Other))?;
    if let Some(lease)=leases.first(){return lease.work.sibling_cloud(path);}
    let active=ACTIVE.lock().map_err(|_|std::io::Error::from(std::io::ErrorKind::Other))?;
    match active.as_ref(){Some((_,work))=>work.sibling_cloud(path),None=>Work::new_cloud(&std::env::temp_dir(),path)}
}
const MAX_SYNC_FILES: usize = 8;
fn sync_error() -> AgentError { AgentError::Vault("sync.cloud.staging".into()) }
fn current(vault: &VaultSession, generation: u64, empty: bool) -> bool {
    generation == crate::paths::read_vault_lock_generation() &&
        if empty { !vault.unlocked && !vault.vault_exists() } else { vault.unlocked_for_read_only_check() }
}
fn file_path(vault: &VaultSession, file: &SyncCiphertextRef, leases: &[SyncFile]) -> Result<PathBuf> {
    let lease = leases.iter().find(|l| l.ticket.id == file.id && l.ticket.generation == file.generation)
        .ok_or_else(sync_error)?;
    if lease.vault != vault.vault_dir || !current(vault, file.generation, lease.empty) { return Err(AgentError::Locked); }
    Ok(lease.work.path().join("ciphertext"))
}
fn open_ciphertext(path: &std::path::Path, allow_empty: bool) -> Result<(File, u64)> {
    let mut options = OpenOptions::new(); options.read(true);
    #[cfg(unix)] { use std::os::unix::fs::OpenOptionsExt; options.custom_flags(libc::O_NOFOLLOW | libc::O_NONBLOCK); }
    let file = options.open(path).map_err(|_| sync_error())?;
    let meta = file.metadata().map_err(|_| sync_error())?;
    if !meta.is_file() || (!allow_empty && meta.len() == 0) || meta.len() > credpivot_core::sync::MAX_SYNC_BYTES as u64 { return Err(sync_error()); }
    #[cfg(unix)] { use std::os::unix::fs::MetadataExt;
        if meta.nlink()!=1 || meta.mode()&0o777!=0o600 || meta.uid()!=unsafe{libc::geteuid()} { return Err(sync_error()); }
    }
    // Use this validated size for allocation; a later stat could observe an unchecked growth.
    Ok((file, meta.len()))
}
pub(crate) async fn begin_sync(state: &Arc<AsyncMutex<IpcState>>, generation: Option<u64>, empty: bool) -> AgentResponse {
    let vault = { let st=state.lock().await; if st.shutting_down { return failed(); } st.vault.clone() };
    let (path, generation) = { let v = vault.lock().await;
        let generation = generation.unwrap_or_else(crate::paths::read_vault_lock_generation);
        if !current(&v, generation, empty) { return AgentResponse::err("locked", "sync.errors.locked"); }
        (v.vault_dir.clone(), generation)
    };
    let target=path.clone();
    let made=tokio::task::spawn_blocking(move || new_cloud_work(&target)).await;
    let Ok(Ok(work))=made else { return failed(); };
    let v=vault.lock().await;
    if v.vault_dir != path || !current(&v,generation,empty) { return AgentResponse::err("locked","sync.errors.locked"); }
    let Ok(mut leases)=SYNC_FILES.lock() else { return failed(); };
    if leases.len() >= MAX_SYNC_FILES { return AgentResponse::err("busy","sync.errors.busy"); }
    let ticket=SyncCiphertextRef { id:Uuid::new_v4(), generation };
    let Ok((file, 0)) = open_ciphertext(&work.path().join("ciphertext"), true) else { return failed(); };
    let Ok(identity) = identity(&file) else { return failed(); };
    let answer=json!({"file":ticket,"path":work.path().join("ciphertext")});
    leases.push(SyncFile {ticket,vault:path,empty,work,identity,_file:file});
    AgentResponse::ok(answer)
}
pub(crate) fn end_sync(file: &SyncCiphertextRef) -> AgentResponse {
    let lease={
        let Ok(mut leases)=SYNC_FILES.lock() else {return failed()};
        leases.iter().position(|l|l.ticket.id==file.id && l.ticket.generation==file.generation)
            .map(|index|leases.swap_remove(index))
    };
    if lease.is_some_and(|l|l.work.close().is_err()) { return failed(); }
    AgentResponse::ok(json!({"released":true}))
}
pub(crate) fn clear_sync() {
    let leases = SYNC_FILES.lock().map(|mut files|std::mem::take(&mut *files)).unwrap_or_default();
    drop(leases);
}
fn identity(file: &File) -> Result<(u64, u64)> {
    use std::os::unix::fs::MetadataExt;
    let meta = file.metadata().map_err(|_| sync_error())?;
    Ok((meta.dev(), meta.ino()))
}
fn check_identity(file: &File, ticket: &SyncCiphertextRef, leases: &[SyncFile]) -> Result<()> {
    let lease = leases.iter().find(|l| l.ticket.id == ticket.id && l.ticket.generation == ticket.generation)
        .ok_or_else(sync_error)?;
    if identity(file)? != lease.identity { return Err(sync_error()); }
    Ok(())
}

pub(crate) fn read_chunk(vault: &VaultSession, ticket: &SyncCiphertextRef, offset: u64, length: usize, expected_bytes: u64) -> Result<Vec<u8>> {
    use std::io::{Seek, SeekFrom};
    if length == 0 || length > 64 * 1024 || expected_bytes > credpivot_core::sync::MAX_SYNC_BYTES as u64
        || offset > expected_bytes || length as u64 > expected_bytes - offset { return Err(sync_error()); }
    let leases = SYNC_FILES.lock().map_err(|_| sync_error())?;
    let path = file_path(vault, ticket, &leases)?;
    let (mut file, bytes) = open_ciphertext(&path, false)?;
    check_identity(&file, ticket, &leases)?;
    if bytes != expected_bytes { return Err(sync_error()); }
    file.seek(SeekFrom::Start(offset)).map_err(|_| sync_error())?;
    let mut block = vec![0; length];
    file.read_exact(&mut block).map_err(|_| sync_error())?;
    if file.metadata().map_err(|_| sync_error())?.len() != expected_bytes { return Err(sync_error()); }
    Ok(block)
}

pub(crate) fn write_chunk(vault: &VaultSession, ticket: &SyncCiphertextRef, offset: u64, text: &str) -> Result<()> {
    use base64::{engine::general_purpose::STANDARD, Engine};
    use std::io::{Seek, SeekFrom};
    // Local transport blocks are bounded even before Base64 decoding; never truncate or create a path.
    if text.len() > 64 * 1024 / 3 * 4 + 4 { return Err(sync_error()); }
    let bytes = STANDARD.decode(text).map_err(|_| sync_error())?;
    if bytes.len() > 64 * 1024 || offset > credpivot_core::sync::MAX_SYNC_BYTES as u64
        || bytes.len() as u64 > credpivot_core::sync::MAX_SYNC_BYTES as u64 - offset { return Err(sync_error()); }
    let leases = SYNC_FILES.lock().map_err(|_| sync_error())?;
    let path = file_path(vault, ticket, &leases)?;
    let mut options = OpenOptions::new(); options.write(true);
    use std::os::unix::fs::{OpenOptionsExt, MetadataExt};
    options.custom_flags(libc::O_NOFOLLOW | libc::O_NONBLOCK);
    let mut file = options.open(path).map_err(|_| sync_error())?;
    let meta = file.metadata().map_err(|_| sync_error())?;
    if !meta.is_file() || meta.len() != offset || meta.nlink() != 1 || meta.mode() & 0o777 != 0o600
        || meta.uid() != unsafe { libc::geteuid() } { return Err(sync_error()); }
    check_identity(&file, ticket, &leases)?;
    file.seek(SeekFrom::Start(offset)).map_err(|_| sync_error())?;
    file.write_all(&bytes).map_err(|_| sync_error())
}

pub(crate) fn inspect_sync(vault: &VaultSession, ticket: &SyncCiphertextRef, metadata_only: bool) -> Result<serde_json::Value> {
    let leases=SYNC_FILES.lock().map_err(|_|sync_error())?;
    let path=file_path(vault,ticket,&leases)?;
    let (mut file,expected)=open_ciphertext(&path,metadata_only)?;
    check_identity(&file, ticket, &leases)?;
    let (device, inode) = identity(&file)?;
    if metadata_only { return Ok(json!({"file":ticket,"path":path,"bytes":expected,"device":device,"inode":inode})); }
    let mut hash=Sha256::new(); let mut bytes=0u64; let mut block=vec![0u8;64*1024];
    loop {
        let count=file.read(&mut block).map_err(|_|sync_error())?;
        if count==0 { break; }
        if bytes==0 && (count<4 || &block[..4]!=b"OVB1") { return Err(sync_error()); }
        bytes+=count as u64;
        if bytes>credpivot_core::sync::MAX_SYNC_BYTES as u64 { return Err(sync_error()); }
        hash.update(&block[..count]);
    }
    if bytes!=expected { return Err(sync_error()); }
    Ok(json!({"file":ticket,"path":path,"bytes":bytes,"sha256":hex::encode(hash.finalize()),"device":device,"inode":inode}))
}
pub(crate) fn read_sync(vault: &VaultSession, ticket: &SyncCiphertextRef) -> Result<Vec<u8>> {
    let leases=SYNC_FILES.lock().map_err(|_|sync_error())?;
    let path=file_path(vault,ticket,&leases)?;
    let (mut file,expected)=open_ciphertext(&path,false)?;
    check_identity(&file, ticket, &leases)?;
    let mut bytes=vec![0u8;expected as usize];
    file.read_exact(&mut bytes).map_err(|_|sync_error())?;
    if file.read(&mut [0u8;1]).map_err(|_|sync_error())?!=0 { return Err(sync_error()); }
    // Existing callers still authenticate head/SHA/AEAD; a local ticket never replaces those checks.
    Ok(bytes)
}
pub(crate) fn write_sync(vault: &VaultSession, ticket: &SyncCiphertextRef, bytes: &[u8]) -> Result<()> {
    if bytes.len()<4 || &bytes[..4]!=b"OVB1" || bytes.len()>credpivot_core::sync::MAX_SYNC_BYTES { return Err(sync_error()); }
    let leases=SYNC_FILES.lock().map_err(|_|sync_error())?;
    let path=file_path(vault,ticket,&leases)?;
    let mut options=OpenOptions::new(); options.write(true);
    #[cfg(unix)] { use std::os::unix::fs::OpenOptionsExt; options.custom_flags(libc::O_NOFOLLOW | libc::O_NONBLOCK); }
    let mut file=options.open(path).map_err(|_|sync_error())?;
    let meta=file.metadata().map_err(|_|sync_error())?;
    if !meta.is_file() || meta.len()!=0 { return Err(sync_error()); }
    #[cfg(unix)] { use std::os::unix::fs::MetadataExt;
        if meta.nlink()!=1 || meta.mode()&0o777!=0o600 || meta.uid()!=unsafe{libc::geteuid()} { return Err(sync_error()); }
    }
    check_identity(&file, ticket, &leases)?;
    file.write_all(bytes).map_err(|_|sync_error())
}
pub(crate) fn rebind_sync(vault:&VaultSession, ticket:&SyncCiphertextRef, previous:&std::path::Path)->Result<()> {
    let mut leases=SYNC_FILES.lock().map_err(|_|sync_error())?;
    let lease=leases.iter_mut().find(|l|l.ticket.id==ticket.id && l.ticket.generation==ticket.generation).ok_or_else(sync_error)?;
    if lease.vault!=previous || lease.empty || !current(vault,ticket.generation,false){return Err(AgentError::Locked);}
    lease.vault=vault.vault_dir.clone();
    Ok(())
}

#[cfg(test)]
mod tests {
    use super::*;
    #[test]
    fn sync_ciphertext_open_keeps_checked_length_when_file_changes() {
        let mut file=tempfile::NamedTempFile::new().unwrap();
        file.write_all(b"OVB1").unwrap();
        let (mut reader,checked_len)=open_ciphertext(file.path(),false).unwrap();
        // A writer after validation must not increase the size used for allocation.
        file.write_all(b"changed").unwrap();
        assert_eq!(checked_len,4);
        let mut bytes=vec![0;checked_len as usize];reader.read_exact(&mut bytes).unwrap();
        assert_ne!(reader.read(&mut [0;1]).unwrap(),0);
        let (mut reader,checked_len)=open_ciphertext(file.path(),false).unwrap();
        file.as_file().set_len(1).unwrap();
        assert!(reader.read_exact(&mut vec![0;checked_len as usize]).is_err());
    }

    #[test]
    fn sync_ciphertext_open_rejects_oversize_links_and_unsafe_permissions() {
        use std::os::unix::fs::{symlink,PermissionsExt};
        let dir=tempfile::tempdir().unwrap();let path=dir.path().join("ciphertext");
        let mut file=OpenOptions::new().write(true).create_new(true).open(&path).unwrap();
        std::fs::set_permissions(&path,std::fs::Permissions::from_mode(0o600)).unwrap();
        assert!(open_ciphertext(&path,true).is_ok());assert!(open_ciphertext(&path,false).is_err());
        file.set_len(credpivot_core::sync::MAX_SYNC_BYTES as u64+1).unwrap();
        assert!(open_ciphertext(&path,true).is_err());assert!(open_ciphertext(&path,false).is_err());
        file.set_len(0).unwrap();file.write_all(b"OVB1").unwrap();
        std::fs::set_permissions(&path,std::fs::Permissions::from_mode(0o640)).unwrap();
        assert!(open_ciphertext(&path,false).is_err());
        std::fs::set_permissions(&path,std::fs::Permissions::from_mode(0o600)).unwrap();
        let alias=dir.path().join("alias");std::fs::hard_link(&path,&alias).unwrap();
        assert!(open_ciphertext(&path,false).is_err());std::fs::remove_file(alias).unwrap();
        let link=dir.path().join("link");symlink(&path,&link).unwrap();
        assert!(open_ciphertext(&link,false).is_err());assert!(open_ciphertext(dir.path(),false).is_err());
        assert!(open_ciphertext(&path,false).is_ok());
    }

    #[test]
    fn chunk_writes_reject_replaced_paths_and_never_truncate_external_files() {
        use base64::{engine::general_purpose::STANDARD, Engine};
        use std::os::unix::fs::{symlink, PermissionsExt};
        const CHILD: &str = "CREDPIVOT_TEST_SAFE_CHUNK_HOME";
        if std::env::var_os(CHILD).is_none() {
            let home = tempfile::tempdir().unwrap();
            let result = std::process::Command::new(std::env::current_exe().unwrap())
                .args(["--exact", "cloud_scratch::tests::chunk_writes_reject_replaced_paths_and_never_truncate_external_files", "--nocapture"])
                .env(CHILD, home.path()).env("HOME", home.path()).env("CREDPIVOT_VAULT_DIR", home.path().join("vault"))
                .status().unwrap(); assert!(result.success()); return;
        }
        let home = PathBuf::from(std::env::var_os(CHILD).unwrap());
        let mut vault = VaultSession::new_at(home.join("vault"));
        vault.create_vault("synthetic-safe-file-password", None).unwrap();
        for kind in ["symlink", "hardlink", "regular"] {
            let ticket = SyncCiphertextRef { id: Uuid::new_v4(), generation: crate::paths::read_vault_lock_generation() };
            let work = Work::new_cloud(&home, &vault.vault_dir).unwrap();
            let path = work.path().join("ciphertext");
            let original_file = File::open(&path).unwrap();
            let file_identity = identity(&original_file).unwrap();
            SYNC_FILES.lock().unwrap().push(SyncFile { ticket: ticket.clone(), vault: vault.vault_dir.clone(), empty: false, work, identity: file_identity, _file: original_file });
            let external = home.join(format!("outside-{kind}"));
            let expected = if kind == "regular" { &b""[..] } else { &b"untouched external file"[..] };
            std::fs::write(&external, expected).unwrap();
            std::fs::set_permissions(&external, std::fs::Permissions::from_mode(0o600)).unwrap();
            let original = path.with_extension("original");
            std::fs::rename(&path, &original).unwrap();
            match kind {
                "symlink" => symlink(&external, &path).unwrap(),
                "hardlink" => std::fs::hard_link(&external, &path).unwrap(),
                _ => std::fs::rename(&external, &path).unwrap(),
            }
            assert!(write_chunk(&vault, &ticket, 0, &STANDARD.encode(b"OVB1ciphertext")).is_err());
            assert_eq!(std::fs::read(if kind == "regular" { &path } else { &external }).unwrap(), expected);
            assert_eq!(std::fs::read(&original).unwrap(), b"");
            if kind == "regular" { std::fs::rename(&path, &external).unwrap(); } else { std::fs::remove_file(&path).unwrap(); }
            std::fs::rename(&original, &path).unwrap();
            write_chunk(&vault, &ticket, 0, &STANDARD.encode(b"OVB1")).unwrap();
            assert!(write_chunk(&vault, &ticket, 0, &STANDARD.encode(b"overwrite")).is_err());
            assert!(write_chunk(&vault, &ticket, 8, &STANDARD.encode(b"gap")).is_err());
            assert!(write_chunk(&vault, &ticket, 4, &STANDARD.encode(vec![0; 65537])).is_err());
            write_chunk(&vault, &ticket, 4, &STANDARD.encode(b"ciphertext")).unwrap();
            assert_eq!(read_sync(&vault, &ticket).unwrap(), b"OVB1ciphertext");
            let _ = end_sync(&ticket);
        }
    }

    #[test]
    fn chunk_reads_bind_original_identity_and_reject_changed_sizes_and_sessions() {
        use std::os::unix::fs::{symlink, PermissionsExt};
        const CHILD: &str = "CREDPIVOT_TEST_SAFE_READ_HOME";
        if std::env::var_os(CHILD).is_none() {
            let home = tempfile::tempdir().unwrap();
            let result = std::process::Command::new(std::env::current_exe().unwrap())
                .args(["--exact", "cloud_scratch::tests::chunk_reads_bind_original_identity_and_reject_changed_sizes_and_sessions", "--nocapture"])
                .env(CHILD, home.path()).env("HOME", home.path()).env("CREDPIVOT_VAULT_DIR", home.path().join("vault"))
                .status().unwrap(); assert!(result.success()); return;
        }
        let home = PathBuf::from(std::env::var_os(CHILD).unwrap());
        let mut vault = VaultSession::new_at(home.join("vault"));
        vault.create_vault("synthetic-safe-read-password", None).unwrap();
        let ticket = SyncCiphertextRef { id: Uuid::new_v4(), generation: crate::paths::read_vault_lock_generation() };
        let work = Work::new_cloud(&home, &vault.vault_dir).unwrap();
        let path = work.path().join("ciphertext");
        let file = File::open(&path).unwrap();
        let identity = identity(&file).unwrap();
        SYNC_FILES.lock().unwrap().push(SyncFile { ticket: ticket.clone(), vault: vault.vault_dir.clone(), empty: false, work, identity, _file: file });
        let payload = b"OVB1synthetic-upload-ciphertext";
        write_sync(&vault, &ticket, payload).unwrap();
        let size = payload.len() as u64;
        assert_eq!(read_chunk(&vault, &ticket, 0, 4, size).unwrap(), &payload[..4]);
        assert_eq!(read_chunk(&vault, &ticket, 4, payload.len()-4, size).unwrap(), &payload[4..]);
        assert!(read_chunk(&vault, &ticket, 0, 65537, 65537).is_err());
        assert!(read_chunk(&vault, &ticket, size+1, 1, size).is_err());
        assert!(read_chunk(&vault, &ticket, 0, 4, size+1).is_err());
        let wrong = SyncCiphertextRef { id: ticket.id, generation: ticket.generation+1 };
        assert!(read_chunk(&vault, &wrong, 0, 4, size).is_err());
        // Replace the pathname after inspection; never return bytes from any replacement.
        for kind in ["symlink", "hardlink", "regular"] {
            let original = path.with_extension("original");
            std::fs::rename(&path, &original).unwrap();
            let external = home.join(format!("outside-read-{kind}"));
            let sentinel = vec![b'x'; payload.len()];
            std::fs::write(&external, &sentinel).unwrap();
            std::fs::set_permissions(&external, std::fs::Permissions::from_mode(0o600)).unwrap();
            match kind {
                "symlink" => symlink(&external, &path).unwrap(),
                "hardlink" => std::fs::hard_link(&external, &path).unwrap(),
                _ => std::fs::rename(&external, &path).unwrap(),
            }
            assert!(read_chunk(&vault, &ticket, 0, 4, size).is_err());
            assert_eq!(std::fs::read(if kind == "regular" { &path } else { &external }).unwrap(), sentinel);
            if kind == "regular" { std::fs::rename(&path, &external).unwrap(); } else { std::fs::remove_file(&path).unwrap(); }
            std::fs::rename(&original, &path).unwrap();
        }
        std::fs::write(&path, b"OVB1").unwrap();
        assert!(read_chunk(&vault, &ticket, 0, 4, size).is_err());
        vault.lock();
        assert!(read_chunk(&vault, &ticket, 0, 4, size).is_err());
        assert!(SYNC_FILES.lock().unwrap().is_empty());
    }

    #[test]
    fn sync_tickets_reject_other_sessions_paths_and_rewrites_and_release_on_lock() {
        const CHILD:&str="CREDPIVOT_TEST_SYNC_TICKETS_HOME";
        if std::env::var_os(CHILD).is_none() {
            let home=tempfile::tempdir().unwrap();
            let result=std::process::Command::new(std::env::current_exe().unwrap())
                .args(["--exact","cloud_scratch::tests::sync_tickets_reject_other_sessions_paths_and_rewrites_and_release_on_lock","--nocapture"])
                .env(CHILD,home.path()).env("HOME",home.path()).env("CREDPIVOT_VAULT_DIR",home.path().join("vault"))
                .status().unwrap();
            assert!(result.success());return;
        }
        let home=PathBuf::from(std::env::var_os(CHILD).unwrap());
        let mut vault=VaultSession::new_at(home.join("vault"));
        vault.create_vault("synthetic-file-capability-password",None).unwrap();
        let ticket=SyncCiphertextRef{id:Uuid::new_v4(),generation:crate::paths::read_vault_lock_generation()};
        let work=Work::new_cloud(&home,&vault.vault_dir).unwrap();
        let path=work.path().join("ciphertext");
        let original = File::open(&path).unwrap();
        let file_identity = identity(&original).unwrap();
        SYNC_FILES.lock().unwrap().push(SyncFile{ticket:ticket.clone(),vault:vault.vault_dir.clone(),empty:false,work,identity:file_identity,_file:original});
        assert_eq!(inspect_sync(&vault,&ticket,true).unwrap()["bytes"],0);
        assert!(inspect_sync(&vault,&ticket,false).is_err());
        assert!(serde_json::from_value::<SyncCiphertextRef>(json!({"id":ticket.id,"generation":ticket.generation,"path":path})).is_err());
        let wrong=SyncCiphertextRef{id:ticket.id,generation:ticket.generation+1};
        assert!(read_sync(&vault,&wrong).is_err());
        write_sync(&vault,&ticket,b"OVB1synthetic-ciphertext").unwrap();
        assert!(write_sync(&vault,&ticket,b"OVB1overwrite").is_err());
        assert_eq!(read_sync(&vault,&ticket).unwrap(),b"OVB1synthetic-ciphertext");
        let checked=inspect_sync(&vault,&ticket,false).unwrap();
        assert_eq!(checked["sha256"],hex::encode(Sha256::digest(b"OVB1synthetic-ciphertext")));
        let own=vault.vault_dir.clone();vault.vault_dir=home.join("other");
        assert!(read_sync(&vault,&ticket).is_err());vault.vault_dir=own;
        vault.lock();
        assert!(!path.exists());assert!(read_sync(&vault,&ticket).is_err());
        assert!(SYNC_FILES.lock().unwrap().is_empty());
    }
}
