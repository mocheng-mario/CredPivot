//! Exact, session-local proof for an already validated native restore point; never use a
//! timestamp, marker, or dirty bit as permission to skip a backup.
use credpivot_core::{CoreError, VaultDatabase, sync::BackupUsage, DB_FILENAME, PRE_SYNC_MARKER, RESTORE_POINTS_DIR};
use sha2::{Digest, Sha256};
use std::{ffi::CString, fs::{self, File, OpenOptions}, io::{self, Read}, os::unix::{
    ffi::OsStrExt, fs::{MetadataExt, OpenOptionsExt}, io::{AsRawFd, FromRawFd}}, path::{Path, PathBuf}};
use uuid::Uuid;

type Id = (u64, u64);
fn id(m: &fs::Metadata) -> Id { (m.dev(), m.ino()) }
fn own(m: &fs::Metadata) -> bool { m.uid() == unsafe {libc::geteuid()} }
fn invalid() -> io::Error {io::ErrorKind::InvalidData.into()}
fn dir(path: &Path) -> io::Result<File> {
    let d=OpenOptions::new().read(true).custom_flags(libc::O_DIRECTORY|libc::O_NOFOLLOW|libc::O_CLOEXEC).open(path)?;
    if !own(&d.metadata()?) {return Err(invalid());} Ok(d)
}
fn child(parent:&File, name:&std::ffi::OsStr, flags:i32)->io::Result<File>{
    let name=CString::new(name.as_bytes()).map_err(|_|invalid())?;
    let fd=unsafe{libc::openat(parent.as_raw_fd(),name.as_ptr(),flags|libc::O_NOFOLLOW|libc::O_NONBLOCK|libc::O_CLOEXEC,0o600)};
    if fd<0 {return Err(io::Error::last_os_error());}
    let f=unsafe{File::from_raw_fd(fd)};
    if !own(&f.metadata()?) {return Err(invalid());} Ok(f)
}
#[derive(Clone, PartialEq, Eq)]
struct DigestFile { id:Id, len:u64, digest:[u8;32] }
fn digest(parent:&File,name:&str,max:u64)->io::Result<DigestFile>{
    let mut f=child(parent,name.as_ref(),libc::O_RDONLY)?;
    let m=f.metadata()?;
    if !m.is_file() || m.len()==0 || m.len()>max {return Err(invalid());}
    let mut hash=Sha256::new(); let mut buf=[0u8;64*1024]; let mut left=m.len();
    while left>0 {
        let want=left.min(buf.len() as u64) as usize;
        let n=f.read(&mut buf[..want])?; if n==0 {return Err(invalid());}
        hash.update(&buf[..n]); left-=n as u64;
    }
    if f.read(&mut buf[..1])?!=0 {return Err(invalid());}
    let linked=child(parent,name.as_ref(),libc::O_RDONLY)?.metadata()?;
    if !linked.is_file() || (id(&linked),linked.len())!=(id(&m),m.len()) {return Err(invalid());}
    Ok(DigestFile{id:id(&m),len:m.len(),digest:hash.finalize().into()})
}
#[derive(Clone, PartialEq, Eq)]
struct Files { directory:Id, config:DigestFile, db:DigestFile }
fn files(d:&File)->io::Result<Files>{
    for suffix in ["vault.db-wal","vault.db-journal"] {
        match child(d,suffix.as_ref(),libc::O_RDONLY) {
            Ok(f) if f.metadata()?.is_file() && f.metadata()?.len()==0 => (),
            Err(e) if e.kind()==io::ErrorKind::NotFound => (),
            _ => return Err(invalid()),
        }
    }
    Ok(Files{directory:id(&d.metadata()?),config:digest(d,"vault.json",1024*1024)?,
        db:digest(d,DB_FILENAME,credpivot_core::MAX_OVB_FILE_BYTES)?})
}

#[derive(Clone)]
pub(crate) struct Point {
    pub path:String, pub versions:(i64,i64), control:String, files:Files,
    vault_dir:PathBuf, vault:Uuid, connection:Uuid, epoch:u64, lock_generation:u64, root_id:Id,
}
impl std::fmt::Debug for Point {fn fmt(&self,f:&mut std::fmt::Formatter<'_>)->std::fmt::Result{f.write_str("VerifiedRestorePoint([redacted])")}}
impl Point {
    fn with_verified_dir(&self, vault:&Path, label:bool)->io::Result<()>{
        let path=Path::new(&self.path);let parent=vault.join(RESTORE_POINTS_DIR);
        let name=path.file_name().and_then(|x|x.to_str()).ok_or_else(invalid)?;
        if vault!=self.vault_dir || path.parent()!=Some(&parent) ||
            !name.parse::<i64>().is_ok_and(|t|t>0 && t.to_string()==name) {return Err(invalid());}
        let root=dir(&parent)?;
        if id(&root.metadata()?)!=self.root_id {return Err(invalid());}
        let d=child(&root,name.as_ref(),libc::O_RDONLY|libc::O_DIRECTORY)?;
        if files(&d)?!=self.files {return Err(invalid());}
        if label {
            match child(&d,PRE_SYNC_MARKER.as_ref(),libc::O_WRONLY|libc::O_CREAT|libc::O_EXCL){
                Ok(f)=>{f.sync_all()?; d.sync_all()?;}
                Err(e) if e.kind()==io::ErrorKind::AlreadyExists => {
                    let m=child(&d,PRE_SYNC_MARKER.as_ref(),libc::O_RDONLY)?.metadata()?;
                    if !m.is_file() || m.len()!=0 {return Err(invalid());}
                }
                Err(e)=>return Err(e),
            }
        }
        let linked_root=dir(&parent)?;
        let linked=child(&linked_root,name.as_ref(),libc::O_RDONLY|libc::O_DIRECTORY)?;
        if id(&linked_root.metadata()?)!=self.root_id || id(&linked.metadata()?)!=self.files.directory {return Err(invalid());}
        Ok(())
    }
    pub(crate) fn verified(&self, vault:&Path)->bool{self.with_verified_dir(vault,false).is_ok()}
    pub(crate) fn reusable(&self, vault:&Path, db:&VaultDatabase, epoch:u64, versions:(i64,i64), control:&str)->bool{
        self.vault_dir==vault && self.vault==db.vault_id() && self.connection==db.connection_id() &&
        self.epoch==epoch && self.lock_generation==crate::paths::read_vault_lock_generation() &&
        self.versions==versions && self.control==control && self.with_verified_dir(vault,true).is_ok()
    }
}
pub(crate) fn capture(vault:&Path, vmk:&[u8;32], db:&VaultDatabase, epoch:u64, versions:(i64,i64),
    pre_sync:bool, expected_control:Option<&str>,mut sample: impl FnMut())->credpivot_core::Result<Option<Point>>{
    let parent=vault.join(RESTORE_POINTS_DIR);
    // Don't write through an unsuitable pre-existing root. A missing root is created privately
    // by the normal checkpoint flow. Only a regular, owner-controlled artifact can be reused.
    match dir(&parent) {
        Ok(root) if root.metadata()?.mode() & 0o022 == 0 => (),
        Err(e) if e.kind()==io::ErrorKind::NotFound && fs::symlink_metadata(&parent).is_err_and(|e|e.kind()==io::ErrorKind::NotFound) => (),
        _=>return Err(CoreError::format("invalid restore point root")),
    }
    let generation=crate::paths::read_vault_lock_generation();
    let captured=credpivot_core::create_verified_point(vault,vmk,db.conn(),versions,pre_sync,|staged|{
        sample();
        let held=dir(staged)?;
        let seal=match files(&held) {
            Ok(seal)=>Some(seal),
            // Auxiliary receipt is optional for the scheduler, NOT for a pre-write sync:
            // the ordinary point has independently passed SQLCipher integrity and config MAC.
            Err(_) if !pre_sync => None,
            Err(e)=>return Err(e.into()),
        };
        sample(); Ok(seal)
    })?;
    let Some(seal)=captured.seal else {return Ok(None)};
    if generation!=crate::paths::read_vault_lock_generation() ||
        expected_control.is_some_and(|c|c!=captured.control_hash) {return Err(CoreError::Conflict);}
    let root=dir(&parent)?;
    let p=Point{path:captured.path.to_str().ok_or(CoreError::Conflict)?.into(), versions:captured.versions,
        control:captured.control_hash, files:seal, vault_dir:vault.into(),vault:db.vault_id(),connection:db.connection_id(),
        epoch,lock_generation:generation,root_id:id(&root.metadata()?)};
    Ok(Some(p))
}
pub(crate) fn usage(vault:&Path,db:&VaultDatabase)->Option<BackupUsage>{
    let points=credpivot_core::list_restore_points(vault).ok()?;
    let mut bytes=0u64;
    for p in &points {
        for name in ["vault.json",DB_FILENAME] {
            let m=fs::symlink_metadata(p.path.join(name)).ok()?;
            if !m.is_file() {return None;} bytes=bytes.checked_add(m.len())?;
        }
    }
    let pending=db.conn().query_row("SELECT EXISTS(SELECT 1 FROM vault_settings WHERE key='restore_prune_pending')",[],|r|r.get(0)).ok()?;
    Some(BackupUsage{count:points.len(),bytes,cleanup_pending:pending})
}
