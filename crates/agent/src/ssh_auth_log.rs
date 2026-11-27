use serde_json::{json, Value};
use std::fs::{self, OpenOptions};
use std::io::{Read, Seek, SeekFrom, Write};
use std::path::{Path, PathBuf};
use std::sync::Mutex;
use std::sync::atomic::{AtomicU64, AtomicUsize, Ordering};
use std::time::SystemTime;
use tokio::sync::Notify;
use uuid::Uuid;

const KEEP_DAYS: u32 = 7;
const MAX_FILE_BYTES: u64 = 1024 * 1024;

static WRITE_LOCK: Mutex<()> = Mutex::new(());
static GENERATION: AtomicU64 = AtomicU64::new(0);
static PENDING_WRITES: AtomicUsize = AtomicUsize::new(0);
static WRITES_DRAINED: Notify = Notify::const_new();

pub(crate) struct SignedAuthorization {
    pub pending_write: PendingWrite,
    pub at: SystemTime,
    pub generation: u64,
    pub vault_id: Uuid,
    pub directory: String,
    pub key_id: String,
    pub key_label: String,
    pub remote: String,
    pub operation: String,
}

pub(crate) struct PendingWrite(());

impl Drop for PendingWrite {
    fn drop(&mut self) {
        if PENDING_WRITES.fetch_sub(1, Ordering::AcqRel) == 1 {
            WRITES_DRAINED.notify_one();
        }
    }
}

pub(crate) fn track_write() -> PendingWrite {
    PENDING_WRITES.fetch_add(1, Ordering::AcqRel);
    PendingWrite(())
}

pub(crate) async fn drain() {
    while PENDING_WRITES.load(Ordering::Acquire) != 0 {
        WRITES_DRAINED.notified().await;
    }
}

pub(crate) fn generation() -> u64 {
    GENERATION.load(Ordering::Acquire)
}

pub(crate) fn reset_runtime(remove_runtime: impl FnOnce() -> std::io::Result<()>) -> std::io::Result<()> {
    let _guard = WRITE_LOCK.lock().unwrap_or_else(|error| error.into_inner());
    GENERATION.fetch_add(1, Ordering::AcqRel);
    remove_runtime()
}

pub(crate) fn record(authorization: SignedAuthorization) {
    if append(&authorization).is_err() {
        crate::diagnostics::warn("ssh_auth", "authorization record was not saved");
    }
    drop(authorization.pending_write);
}

pub(crate) fn list(vault_id: Uuid) -> std::io::Result<Vec<Value>> {
    let today = chrono::Local::now().date_naive();
    let _guard = WRITE_LOCK.lock().unwrap_or_else(|error| error.into_inner());
    prune(today)?;
    let mut items = Vec::new();
    let directory = crate::paths::runtime_dir().join("ssh-auth");
    if directory.is_dir() {
        let oldest = cutoff(today);
        for entry in fs::read_dir(directory)? {
            let entry = entry?;
            let name = entry.file_name();
            let Some(name) = name.to_str() else { continue };
            let Some((date, _)) = parse_log_name(name) else { continue };
            if date < oldest || date > today {
                continue;
            }
            let bytes = fs::read(entry.path())?;
            for line in bytes.split(|byte| *byte == b'\n') {
                let Ok(line) = std::str::from_utf8(line) else { continue };
                if let Ok(value) = serde_json::from_str::<Value>(line) {
                    if value["vault_id"].as_str().and_then(|id| Uuid::parse_str(id).ok()) == Some(vault_id)
                        && value["at_ms"].as_i64().is_some()
                    {
                        items.push(value);
                    }
                }
            }
        }
    }
    items.sort_by_key(|item| std::cmp::Reverse(item["at_ms"].as_i64().unwrap_or(0)));
    Ok(items)
}

fn append(authorization: &SignedAuthorization) -> std::io::Result<()> {
    let today = chrono::Local::now().date_naive();
    let signed_at = chrono::DateTime::<chrono::Local>::from(authorization.at);
    let date = signed_at.date_naive();
    let _guard = WRITE_LOCK.lock().unwrap_or_else(|error| error.into_inner());
    if authorization.generation != generation() || date < cutoff(today) {
        return Ok(());
    }
    prepare_dir()?;
    prune(today)?;
    let record = json!({
        "at_ms": signed_at.timestamp_millis(),
        "vault_id": authorization.vault_id.to_string(),
        "directory": stored_directory(&authorization.directory),
        "key_id": clip(&authorization.key_id),
        "key_label": clip(&authorization.key_label),
        "remote": clip(&authorization.remote),
        "operation": match authorization.operation.as_str() {
            operation @ ("fetch" | "push" | "ssh") => operation,
            _ => "",
        },
    });
    let line = serde_json::to_string(&record).map_err(|error| std::io::Error::new(std::io::ErrorKind::InvalidData, error))?;
    // 单文件写满后换下一个分片，已经写入的记录继续保留。
    let extra = (line.len() + 1) as u64;
    let mut part = 1u32;
    let path = loop {
        let candidate = file_path(date, part);
        let len = if candidate.is_file() { candidate.metadata()?.len() } else { 0 };
        if len == 0 || len.saturating_add(extra) <= MAX_FILE_BYTES {
            break candidate;
        }
        part = part.checked_add(1).ok_or_else(|| {
            std::io::Error::new(std::io::ErrorKind::Other, "too many ssh authorization records")
        })?;
    };
    let mut file = open_private(&path)?;
    // 上次追加停在多字节字符中间时，先丢掉残缺末行，避免整份日志无法解码。
    discard_incomplete_line(&mut file)?;
    writeln!(file, "{line}")?;
    file.sync_all()?;
    Ok(())
}

fn prepare_dir() -> std::io::Result<PathBuf> {
    crate::paths::ensure_runtime_dir()?;
    let directory = crate::paths::runtime_dir().join("ssh-auth");
    fs::create_dir_all(&directory)?;
    #[cfg(unix)]
    {
        use std::os::unix::fs::PermissionsExt;
        fs::set_permissions(&directory, fs::Permissions::from_mode(0o700))?;
    }
    Ok(directory)
}

fn file_path(date: chrono::NaiveDate, part: u32) -> PathBuf {
    let name = if part <= 1 {
        format!("ssh-auth-{date}.jsonl")
    } else {
        format!("ssh-auth-{date}-{part}.jsonl")
    };
    crate::paths::runtime_dir().join("ssh-auth").join(name)
}

fn parse_log_name(name: &str) -> Option<(chrono::NaiveDate, u32)> {
    let rest = name.strip_prefix("ssh-auth-")?.strip_suffix(".jsonl")?;
    if rest.len() == 10 {
        return chrono::NaiveDate::parse_from_str(rest, "%Y-%m-%d").ok().map(|date| (date, 1));
    }
    let (date, part) = rest.rsplit_once('-')?;
    if date.len() != 10 {
        return None;
    }
    let part = part.parse().ok()?;
    if part < 2 {
        return None;
    }
    chrono::NaiveDate::parse_from_str(date, "%Y-%m-%d").ok().map(|date| (date, part))
}

fn cutoff(today: chrono::NaiveDate) -> chrono::NaiveDate {
    let mut date = today;
    for _ in 1..KEEP_DAYS {
        date = date.pred_opt().unwrap_or(date);
    }
    date
}

pub(crate) fn prune_expired() -> std::io::Result<()> {
    let _guard = WRITE_LOCK.lock().unwrap_or_else(|error| error.into_inner());
    prune(chrono::Local::now().date_naive())
}

fn prune(today: chrono::NaiveDate) -> std::io::Result<()> {
    let directory = crate::paths::runtime_dir().join("ssh-auth");
    if !directory.is_dir() {
        return Ok(());
    }
    let oldest = cutoff(today);
    for entry in fs::read_dir(directory)? {
        let entry = entry?;
        let name = entry.file_name();
        let Some(name) = name.to_str() else { continue };
        let Some((date, _)) = parse_log_name(name) else { continue };
        if date < oldest {
            fs::remove_file(entry.path())?;
        }
    }
    Ok(())
}

fn clip(value: &str) -> String {
    value.chars().filter(|ch| !ch.is_control()).take(4096).collect()
}

fn stored_directory(value: &str) -> String {
    let value = clip(value);
    if Path::new(&value).is_absolute() { value } else { String::new() }
}

fn discard_incomplete_line(file: &mut fs::File) -> std::io::Result<()> {
    let len = file.metadata()?.len();
    if len == 0 { return Ok(()); }
    file.seek(SeekFrom::End(-1))?;
    let mut last = [0u8; 1];
    file.read_exact(&mut last)?;
    if last[0] == b'\n' { return Ok(()); }
    file.seek(SeekFrom::Start(0))?;
    let mut body = Vec::new();
    file.read_to_end(&mut body)?;
    let end = body.iter().rposition(|byte| *byte == b'\n').map(|index| index as u64 + 1).unwrap_or(0);
    file.set_len(end)
}

fn open_private(path: &Path) -> std::io::Result<std::fs::File> {
    let mut options = OpenOptions::new();
    options.create(true).read(true).append(true);
    #[cfg(unix)]
    {
        use std::os::unix::fs::OpenOptionsExt;
        options.mode(0o600);
    }
    let file = options.open(path)?;
    #[cfg(unix)]
    {
        use std::os::unix::fs::PermissionsExt;
        file.set_permissions(fs::Permissions::from_mode(0o600))?;
    }
    Ok(file)
}
