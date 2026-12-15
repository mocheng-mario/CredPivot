//! Ephemeral backup proof only: not a data/apply authorization or a publish receipt.
use crate::{error::{AgentError,Result}, vault_session::VaultSession};
use credpivot_core::sync::{self, LocalSyncBackup};
use serde_json::{json,Value};
use sha2::{Digest,Sha256};
use std::{ffi::CString,fs::{File,OpenOptions},io::Read,os::unix::{ffi::OsStrExt,fs::OpenOptionsExt,io::{AsRawFd,FromRawFd}},path::Path,time::{Duration,Instant}};
use uuid::Uuid;

pub(crate) fn stale() -> AgentError { AgentError::Vault("sync.errors.previewExpired".into()) }

#[derive(Debug,PartialEq,Eq)]
pub(crate) struct Stamp {
    pub db_versions: (i64,i64), vault:Uuid, directory:std::path::PathBuf, connection:Uuid, epoch:u64, lock_generation:u64, inputs:[u8;32],
}

pub(crate) fn stamp(v:&VaultSession,id:&str,host:&str)->Result<Stamp>{
    if !v.unlocked_for_read_only_check() { return Err(AgentError::Locked); }
    let p=v.sync_plan.as_ref().filter(|p|p.id==id).ok_or_else(stale)?;
    let db=v.db.as_ref().ok_or(AgentError::Locked)?;
    let cfg=credpivot_core::read_vault_json(&v.vault_dir).map_err(|_|stale())?;
    cfg.verify_mac(v.vmk.as_deref().ok_or(AgentError::Locked)?).map_err(|_|stale())?;
    let app=credpivot_core::read_app_settings().map_err(|_|stale())?;
    if app.sync_location()!=Some(p.location.as_str()){return Err(stale());}
    let policy=credpivot_core::sync_policy::get(&p.location).map_err(|_|stale())?;
    let current=sync::control_hash(&cfg).map_err(|_|stale())?;
    if current!=p.local_control_hash { return Err(stale()); }
    let target=sync::control_hash(&p.target_config).map_err(|_|stale())?;
    let identity=(&p.id,&p.location,host.trim(),&p.strategy,&p.local_fingerprint,&p.decisions,&p.remote_head,
        &p.s3_preview_etag,current,target);
    let authority=(&app.webdav,&app.google_drive,&app.aws_s3,&app.revision_cloud,policy);
    let small=serde_json::to_vec(&(identity,authority)).map_err(|_|stale())?;
    let versions=db.conn().query_row("SELECT (SELECT data_version FROM pragma_data_version),total_changes()",[],
        |r|Ok((r.get(0)?,r.get(1)?))).map_err(|_|stale())?;
    Ok(Stamp{db_versions:versions,vault:db.vault_id(),directory:v.vault_dir.clone(),connection:db.connection_id(),
        epoch:v.rehearsal_epoch.load(std::sync::atomic::Ordering::Acquire),
        lock_generation:crate::paths::read_vault_lock_generation(), inputs:Sha256::digest(small).into()})
}

pub(crate) enum Artifact {
    Portable(LocalSyncBackup),
    Native(crate::sync_checkpoint::Point, Option<sync::BackupUsage>),
}
impl Artifact {
    pub fn path(&self)->&str {match self{Self::Portable(b)=>&b.path,Self::Native(p,_)=>&p.path}}
    pub fn usage(&self)->Option<&sync::BackupUsage>{match self{Self::Portable(b)=>b.usage.as_ref(),Self::Native(_,u)=>u.as_ref()}}
    pub fn kind(&self)->&'static str{match self{Self::Portable(_)=>"ovb",Self::Native(..)=>"restore_point"}}
    pub fn native_versions(&self)->Option<(i64,i64)>{if let Self::Native(p,_)=self{Some(p.versions)}else{None}}
}

pub(crate) struct Receipt {
    ticket:String, pub stamp:Stamp, pub backup:Option<Artifact>, time:Instant,
}
impl std::fmt::Debug for Receipt { fn fmt(&self,f:&mut std::fmt::Formatter<'_>)->std::fmt::Result{f.write_str("PreparedBackup([redacted])")} }
impl Receipt {
    pub fn new(stamp:Stamp,backup:Option<Artifact>)->Self{
        Self{ticket:Uuid::new_v4().to_string(),stamp,backup,time:Instant::now()}
    }
    pub fn matches(&self,stamp:&Stamp,ticket:Option<&str>)->bool{
        self.stamp==*stamp && self.time.elapsed()<=Duration::from_secs(600) &&
            ticket.is_none_or(|t|t==self.ticket)
    }
    pub fn result(&self)->Value{
        let mut reply=json!({"backup_ticket":self.ticket,"backup_required":self.backup.is_some()});
        if let Some(b)=&self.backup {reply["backup_path"]=json!(b.path());reply["backup_usage"]=json!(b.usage());reply["backup_kind"]=json!(b.kind());}
        reply
    }
    pub fn still_on_disk(&self,vault:&Path)->bool{
        saved_ok(vault,self.backup.as_ref())
    }
}

pub(crate) fn saved_ok(vault:&Path,backup:Option<&Artifact>)->bool {
    backup.is_none_or(|b|match b {Artifact::Portable(b)=>verified_file(vault,b).unwrap_or(false),Artifact::Native(p,_)=>p.verified(vault)})
}

fn verified_file(vault:&Path,b:&LocalSyncBackup)->std::io::Result<bool>{
    let dir=vault.join("sync-backups");
    let path=Path::new(&b.path);
    let Some(name)=path.file_name() else {return Ok(false)};
    if path.parent()!=Some(dir.as_path()){return Ok(false)}
    let parent=OpenOptions::new().read(true).custom_flags(libc::O_DIRECTORY|libc::O_NOFOLLOW|libc::O_CLOEXEC).open(&dir)?;
    let leaf=CString::new(name.as_bytes()).map_err(|_|std::io::ErrorKind::InvalidInput)?;
    let fd=unsafe{libc::openat(parent.as_raw_fd(),leaf.as_ptr(),libc::O_RDONLY|libc::O_NOFOLLOW|libc::O_NONBLOCK|libc::O_CLOEXEC)};
    if fd<0{return Err(std::io::Error::last_os_error())}
    let mut file=unsafe{File::from_raw_fd(fd)};
    use std::os::unix::fs::MetadataExt;
    let initial=file.metadata()?;
    if !initial.is_file() || initial.len()!=b.bytes || initial.uid()!=unsafe{libc::geteuid()} {return Ok(false)}
    let mut buf=[0u8;64*1024];let mut hash=Sha256::new();let mut left=b.bytes;
    while left>0 {
        let want=left.min(buf.len() as u64) as usize;
        let n=file.read(&mut buf[..want])?;if n==0 {return Ok(false)}
        hash.update(&buf[..n]);left-=n as u64;
    }
    if file.read(&mut buf[..1])?!=0{return Ok(false)}
    let linked=std::fs::symlink_metadata(path)?;let linked_dir=std::fs::symlink_metadata(&dir)?;let held_dir=parent.metadata()?;
    Ok(linked_dir.is_dir() && (held_dir.dev(),held_dir.ino())==(linked_dir.dev(),linked_dir.ino()) &&
        linked.is_file() && (initial.dev(),initial.ino(),initial.len())==(linked.dev(),linked.ino(),linked.len()) &&
        hex::encode(hash.finalize())==b.sha256)
}

#[cfg(test)]
#[path="sync_backup_stage_tests.rs"]
mod tests;
