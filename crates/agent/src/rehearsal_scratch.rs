//! Only this cache namespace and a receipt for a particular UUID authorize recovery cleanup.
//! A directory flock is held from before the receipt is created until all of its material is gone.
use fs2::FileExt;
use std::{
    fs::{self, DirBuilder, File, OpenOptions},
    io::{self, Read, Write},
    os::unix::fs::{DirBuilderExt, MetadataExt, OpenOptionsExt},
    path::{Path, PathBuf},
    sync::Arc,
};
use uuid::Uuid;

const SPACE: &str = "credpivot-private-restore-rehearsals-v1";
const MARK: &str = "owner-";
#[derive(Clone,Copy,PartialEq)]
enum Kind { Rehearsal, Cloud }
impl Kind {
    fn space(self)->&'static str {match self {Self::Rehearsal=>SPACE, Self::Cloud if credpivot_core::MACOS_DEBUG_BUILD=>"credpivot-debug-private-cloud-ciphertexts-v1", Self::Cloud=>"credpivot-private-cloud-ciphertexts-v1"}}
    fn receipt(self,id:Uuid)->String {match self {Self::Rehearsal=>magic(id),Self::Cloud=>format!("CredPivot cloud ciphertext v1\n{id}\n")}}
}
fn magic(id: Uuid) -> String {
    format!("CredPivot restore rehearsal v1\n{id}\n")
}
fn invalid() -> io::Error {
    io::Error::new(io::ErrorKind::InvalidData, "invalid rehearsal workspace")
}
fn overlaps(a: &Path, b: &Path) -> bool {
    a.starts_with(b) || b.starts_with(a)
}
fn my_uid() -> u32 {
    unsafe { libc::geteuid() }
}

// Never follow a namespace/receipt symlink. An arbitrary directory in the system's temp root,
// including directories from builds without ownership receipts, is not a cleanup candidate.
struct Space {
    path: PathBuf,
    _lease: File,
    kind: Kind,
}
impl Space {
    fn open(base: &Path, active: &Path, create: bool) -> io::Result<Option<Self>> {
        Self::open_for(base,active,create,Kind::Rehearsal)
    }
    fn open_for(base:&Path,active:&Path,create:bool,kind:Kind)->io::Result<Option<Self>> {
        let path = base.canonicalize()?.join(kind.space());
        let active = match active.canonicalize() {
            Ok(p) => p,
            Err(e) if e.kind() == io::ErrorKind::NotFound && active.is_absolute() => {
                active.to_owned()
            }
            Err(e) => return Err(e),
        };
        if overlaps(&active, &path) {
            return Err(invalid());
        }
        if create {
            match DirBuilder::new().mode(0o700).create(&path) {
                Ok(()) => {}
                Err(e) if e.kind() == io::ErrorKind::AlreadyExists => {}
                Err(e) => return Err(e),
            }
        }
        let lease = match OpenOptions::new()
            .read(true)
            .custom_flags(libc::O_NOFOLLOW | libc::O_DIRECTORY)
            .open(&path)
        {
            Ok(f) => f,
            Err(e) if !create && e.kind() == io::ErrorKind::NotFound => return Ok(None),
            Err(e) => return Err(e),
        };
        let m = lease.metadata()?;
        if m.uid() != my_uid() || m.mode() & 0o777 != 0o700 {
            return Err(invalid());
        }
        match FileExt::try_lock_exclusive(&lease) {
            Ok(()) => Ok(Some(Self {
                path,
                _lease: lease,
                kind,
            })),
            Err(e) if e.kind() == io::ErrorKind::WouldBlock => Ok(None),
            Err(e) => Err(e),
        }
    }

    fn remove_owned(&self, id: Uuid) -> io::Result<()> {
        let marker = self.path.join(format!("{MARK}{id}"));
        let dir = self.path.join(format!("run-{id}"));
        let meta = fs::symlink_metadata(&marker)?;
        if !meta.is_file()
            || meta.uid() != my_uid()
            || meta.nlink() != 1
            || meta.mode() & 0o777 != 0o600
        {
            return Ok(());
        }
        let expected = self.kind.receipt(id);
        let mut found = Vec::new();
        OpenOptions::new()
            .read(true)
            .custom_flags(libc::O_NOFOLLOW | libc::O_NONBLOCK)
            .open(&marker)?
            .take(expected.len() as u64 + 1)
            .read_to_end(&mut found)?;
        if found != expected.as_bytes() {
            // Power loss before finishing the receipt cannot have produced a run directory.
            if expected.as_bytes().starts_with(&found)
                && matches!(fs::symlink_metadata(&dir), Err(e) if e.kind() == io::ErrorKind::NotFound)
            {
                fs::remove_file(marker)?;
            }
            return Ok(());
        }
        match fs::symlink_metadata(&dir) {
            Ok(m) if m.is_dir() && m.uid() == my_uid() && m.mode() & 0o777 == 0o700 => {
                if self.kind==Kind::Cloud {
                    // Only this one, precreated, private regular file belongs to us. Do not recurse
                    // or unlink a symlink, hardlink, user export or foreign content. The lease guards cooperating writers.
                    for entry in fs::read_dir(&dir)? {
                        let e=entry?;if e.file_name()!="ciphertext"{return Err(invalid());}
                        let m=fs::symlink_metadata(e.path())?;
                        if !m.is_file() || m.uid()!=my_uid() || m.nlink()!=1 || m.mode()&0o777!=0o600{return Err(invalid());}
                    }
                    let file=dir.join("ciphertext");
                    match fs::symlink_metadata(&file) {Ok(m) if m.is_file() && m.nlink()==1=>fs::remove_file(file)?,
                        Err(e) if e.kind()==io::ErrorKind::NotFound=>{},_=>return Err(invalid())}
                    fs::remove_dir(&dir)?;
                    return fs::remove_file(marker)
                }
                // Never remove a manually placed backup or unrelated top-level directory. The
                // restore routine uses only "vault" and its private publishing directory here.
                for entry in fs::read_dir(&dir)? {
                    let name = entry?.file_name();
                    let Some(name) = name.to_str() else {
                        return Err(invalid());
                    };
                    if name != "vault"
                        && !name
                            .strip_prefix(".credpivot-vault-")
                            .is_some_and(|suffix| {
                                suffix.len() == 6
                                    && suffix.bytes().all(|b| b.is_ascii_alphanumeric())
                            })
                    {
                        return Err(invalid());
                    }
                }
                // remove_dir_all does not follow links inside this private work directory.
                protect_backups(&dir, 0)?;
                fs::remove_dir_all(&dir)?;
            }
            Ok(_) => return Ok(()),
            Err(e) if e.kind() == io::ErrorKind::NotFound => {}
            Err(e) => return Err(e),
        }
        fs::remove_file(marker)
    }

    fn sweep(&self) -> io::Result<()> {
        let mut first_error = None;
        for item in fs::read_dir(&self.path)? {
            let item = item?;
            let name = item.file_name();
            let Some(raw) = name.to_str().and_then(|n| n.strip_prefix(MARK)) else {
                continue;
            };
            let Ok(id) = Uuid::parse_str(raw) else {
                continue;
            };
            if raw != id.hyphenated().to_string() {
                continue;
            }
            if let Err(err) = self.remove_owned(id) {
                first_error.get_or_insert(err);
            }
        }
        first_error.map_or(Ok(()), Err)
    }
}

// A real exported .ovb is never generated by a rehearsal. Fail closed if one was placed here.
fn protect_backups(dir: &Path, depth: usize) -> io::Result<()> {
    if depth > 4 {
        return Err(invalid());
    }
    for e in fs::read_dir(dir)? {
        let e = e?;
        let p = e.path();
        if p.extension()
            .and_then(|s| s.to_str())
            .is_some_and(|s| s.eq_ignore_ascii_case("ovb"))
        {
            return Err(invalid());
        }
        if e.file_type()?.is_dir() {
            protect_backups(&p, depth + 1)?;
        }
    }
    Ok(())
}

pub(crate) fn sweep(base: &Path, active: &Path) -> io::Result<()> {
    if let Some(space) = Space::open(base, active, false)? {
        space.sweep()?;
    }
    Ok(())
}

pub(crate) struct Work {
    id: Uuid,
    space: Arc<Space>,
    path: PathBuf,
    closed: bool,
}
impl Work {
    pub(crate) fn new(base: &Path, active: &Path) -> io::Result<Self> {
        Self::for_kind(base,active,Kind::Rehearsal)
    }
    fn for_kind(base:&Path,active:&Path,kind:Kind)->io::Result<Self>{
        let space = Space::open_for(base, active, true,kind)?
            .ok_or_else(|| io::Error::from(io::ErrorKind::WouldBlock))?;
        space.sweep()?;
        Self::in_space(Arc::new(space))
    }
    fn in_space(space:Arc<Space>)->io::Result<Self>{
        let kind=space.kind;
        let id = Uuid::new_v4();
        let path = space.path.join(format!("run-{id}"));
        if fs::symlink_metadata(&path).is_ok() {
            return Err(invalid());
        }
        let marker = space.path.join(format!("{MARK}{id}"));
        let mut receipt = OpenOptions::new()
            .create_new(true)
            .write(true)
            .mode(0o600)
            .open(&marker)?;
        receipt.write_all(kind.receipt(id).as_bytes())?;
        receipt.sync_all()?;
        space._lease.sync_all()?;
        DirBuilder::new().mode(0o700).create(&path)?;
        Ok(Self {
            id,
            space,
            path,
            closed: false,
        })
    }
    pub(crate) fn new_cloud(base:&Path,active:&Path)->io::Result<Self>{
        let work=Self::for_kind(base,active,Kind::Cloud)?;
        OpenOptions::new().write(true).create_new(true).mode(0o600).custom_flags(libc::O_NOFOLLOW)
            .open(work.path.join("ciphertext"))?;
        Ok(work)
    }
    // Concurrent sync files share the namespace lease, never a file or a cleanup receipt.
    pub(crate) fn sibling_cloud(&self, active:&Path)->io::Result<Self>{
        let active=match active.canonicalize(){Ok(path)=>path,
            Err(e) if e.kind()==io::ErrorKind::NotFound && active.is_absolute()=>active.to_owned(),Err(e)=>return Err(e)};
        if self.space.kind!=Kind::Cloud || overlaps(&active,&self.space.path){return Err(invalid());}
        let work=Self::in_space(self.space.clone())?;
        OpenOptions::new().write(true).create_new(true).mode(0o600).custom_flags(libc::O_NOFOLLOW)
            .open(work.path.join("ciphertext"))?;
        Ok(work)
    }
    pub(crate) fn path(&self) -> &Path {
        &self.path
    }
    pub(crate) fn close(mut self) -> io::Result<()> {
        self.space.remove_owned(self.id)?;
        match fs::symlink_metadata(&self.path) {
            Err(e) if e.kind() == io::ErrorKind::NotFound => {}
            Err(e) => return Err(e),
            Ok(_) => return Err(invalid()),
        }
        self.closed = true;
        Ok(())
    }
}
pub(crate) fn sweep_cloud(base:&Path,active:&Path)->io::Result<()> {
    if let Some(space)=Space::open_for(base,active,false,Kind::Cloud)? {space.sweep()?;}
    Ok(())
}
#[cfg(test)]
#[path="cloud_scratch_tests.rs"]
mod cloud_tests;
#[cfg(test)]
#[path = "rehearsal_scratch_tests.rs"]
mod tests;

impl Drop for Work {
    fn drop(&mut self) {
        if !self.closed {
            let _ = self.space.remove_owned(self.id);
        }
    }
}
