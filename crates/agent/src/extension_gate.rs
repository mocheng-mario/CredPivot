use crate::paths::runtime_dir;
use crate::BrowserKind;
use std::fs;
use std::io::{self, Write};

fn browser_pause_path(browser: BrowserKind) -> std::path::PathBuf {
    runtime_dir().join(match browser {
        BrowserKind::Chrome => "chrome-connection",
        BrowserKind::Firefox => "firefox-connection",
    })
}

pub fn browser_integration_paused(browser: BrowserKind) -> io::Result<bool> {
    match fs::read(browser_pause_path(browser)) {
        Ok(value) if value == b"paused" => Ok(true),
        Ok(value) if value == b"enabled" => Ok(false),
        Ok(_) => Err(io::Error::new(io::ErrorKind::InvalidData, "invalid browser connection setting")),
        // 从全局暂停升级时，两款浏览器都延续原状态，直到分别修改开关。
        Err(error) if error.kind() == io::ErrorKind::NotFound => runtime_dir().join("browser-integration-paused").try_exists(),
        Err(error) => Err(error),
    }
}

pub fn set_browser_integration_paused(browser: BrowserKind, paused: bool) -> io::Result<()> {
    crate::paths::ensure_runtime_dir()?;
    let value: &[u8] = if paused { b"paused" } else { b"enabled" };
    let mut staged = tempfile::NamedTempFile::new_in(runtime_dir())?;
    staged.write_all(value)?;
    staged.as_file().sync_all()?;
    staged.persist(browser_pause_path(browser)).map_err(|error| error.error)?;
    Ok(())
}

pub fn extension_gate_until_path() -> std::path::PathBuf {
    runtime_dir().join("extension_gate_until_ms")
}

/// 浏览器空闲授权与 App 设置使用同一配置，锁库仍会立即撤销授权。
pub fn extension_gate_idle_secs() -> u64 {
    credpivot_core::effective_app_settings().browser_idle_seconds
}

pub fn clear_persisted_extension_gate() {
    let _ = fs::remove_file(extension_gate_until_path());
}
