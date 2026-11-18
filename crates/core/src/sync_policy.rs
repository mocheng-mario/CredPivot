use serde::{Deserialize, Serialize};
use std::{collections::BTreeMap, fs, io, sync::Mutex};

static WRITE_LOCK: Mutex<()> = Mutex::new(());

#[derive(Debug, Clone, Copy, Default, PartialEq, Eq, Serialize, Deserialize)]
#[serde(deny_unknown_fields)]
pub struct Direction { pub download: bool, pub upload: bool }

#[derive(Debug, Clone, PartialEq, Eq, Serialize, Deserialize)]
#[serde(deny_unknown_fields)]
pub struct SyncPolicy {
    pub vault: Direction,
    pub browser: Direction,
    pub macos: Direction,
    pub android: Direction,
}

impl Default for SyncPolicy {
    fn default() -> Self {
        Self { vault: Direction { download: true, upload: true }, browser: Direction::default(),
            macos: Direction::default(), android: Direction::default() }
    }
}

impl SyncPolicy {
    fn disable_app_sync(&mut self) {
        self.macos = Direction::default();
        self.android = Direction::default();
    }

    pub fn direction(&self, kind: &str) -> io::Result<Direction> {
        match kind { "vault" => Ok(self.vault), "browser" => Ok(self.browser), "macos" => Ok(self.macos),
            "android" => Ok(self.android), _ => Err(invalid()) }
    }
    pub fn validate(&self) -> io::Result<()> {
        if [self.vault, self.browser, self.macos, self.android].iter().any(|v| v.upload && !v.download) { return Err(invalid()); }
        let unsupported = if cfg!(target_os = "android") { self.macos.download || self.browser.download } else { self.android.download };
        if unsupported { return Err(invalid()); }
        Ok(())
    }
}

#[derive(Serialize, Deserialize)]
#[serde(deny_unknown_fields)]
struct Policies { version: u32, connections: BTreeMap<String, SyncPolicy> }
fn invalid() -> io::Error { io::Error::new(io::ErrorKind::InvalidData, "同步范围配置无效：上传必须同时开启下载") }
fn valid_location(location: &str) -> bool { location.is_empty() || (location.len() == 64 && hex::decode(location).is_ok()) }
pub fn path() -> std::path::PathBuf { crate::app_settings_path().with_file_name("sync-policy.json") }
fn read() -> io::Result<Policies> {
    match fs::read(path()) {
        Ok(bytes) => {
            if bytes.len() > 256 * 1024 { return Err(invalid()); }
            let mut value: Policies = serde_json::from_slice(&bytes).map_err(|_| invalid())?;
            if value.version != 1 || value.connections.len() > 128 { return Err(invalid()); }
            for policy in value.connections.values_mut() { policy.disable_app_sync(); }
            for (location, policy) in &value.connections { if !valid_location(location) { return Err(invalid()); } policy.validate()?; }
            Ok(value)
        }
        Err(e) if e.kind() == io::ErrorKind::NotFound => Ok(Policies { version: 1, connections: BTreeMap::new() }),
        Err(e) => Err(e),
    }
}
pub fn get(location: &str) -> io::Result<SyncPolicy> {
    if !valid_location(location) { return Err(invalid()); }
    // 空位置保存初始化选择；新连接在选择页读取它，保存时写入自己的位置。
    // 旧连接缺少配置时采用默认值，不能被后来修改的初始化选择影响。
    let values = read()?;
    Ok(values.connections.get(location).cloned().unwrap_or_default())
}
pub fn set(location: &str, mut policy: SyncPolicy) -> io::Result<()> {
    if !valid_location(location) { return Err(invalid()); }
    policy.disable_app_sync();
    policy.validate()?;
    let _guard = WRITE_LOCK.lock().unwrap_or_else(|e| e.into_inner());
    let mut values = read()?;
    values.connections.insert(location.into(), policy);
    if values.connections.len() > 128 { return Err(invalid()); }
    let path = path();
    fs::create_dir_all(path.parent().unwrap())?;
    let next = path.with_extension("json.next");
    fs::write(&next, serde_json::to_vec_pretty(&values).map_err(io::Error::other)?)?;
    fs::File::open(&next)?.sync_all()?;
    fs::rename(next, path)
}
