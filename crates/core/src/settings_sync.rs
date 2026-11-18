use crate::app_settings::SETTINGS_WRITE_LOCK;
use crate::{app_settings_path, read_app_settings, AppSettings};
use serde::{Deserialize, Serialize};
use serde_json::{json, Value};
use std::{fs, io, path::PathBuf};

// 本机位置、安装状态和同步连接不能被另一台设备的设置覆盖。
const LOCAL_FIELDS: &[&str] = &[
    "updated_at_ms", "device_name", "vault_directory", "terminal_app_path",
    "chrome_extension_id", "webdav", "sync_host_names", "launch_at_login",
];

#[derive(Debug, Clone, PartialEq, Serialize, Deserialize)]
#[serde(deny_unknown_fields)]
pub struct SettingsDocument {
    pub version: u32,
    pub updated_at_ms: i64,
    pub device_name: String,
    pub settings: Value,
}

pub fn device_name() -> String {
    std::env::var("CREDPIVOT_DEVICE_NAME").or_else(|_| std::env::var("HOSTNAME"))
        .unwrap_or_else(|_| std::env::consts::OS.into())
        .chars().filter(|c| !c.is_control()).take(128).collect()
}

pub(crate) fn valid_metadata(time: i64, name: &str) -> bool {
    (0..=253_402_300_799_999).contains(&time)
        && name.chars().count() <= 128 && !name.chars().any(char::is_control)
}

pub(crate) fn app_values(settings: &AppSettings) -> Value {
    let mut value = serde_json::to_value(settings).expect("AppSettings serialization");
    for key in LOCAL_FIELDS { value.as_object_mut().unwrap().remove(*key); }
    value
}

pub fn browser_settings_path() -> PathBuf {
    app_settings_path().with_file_name("browser-settings.json")
}

fn invalid() -> io::Error { io::Error::new(io::ErrorKind::InvalidData, "设置文件格式或版本无效") }

impl SettingsDocument {
    pub fn validate(&self, kind: &str) -> io::Result<()> {
        if self.version != 1 || !valid_metadata(self.updated_at_ms, &self.device_name)
            || !self.settings.is_object() || serde_json::to_vec(self).map_err(io::Error::other)?.len() > 4 * 1024 * 1024 {
            return Err(invalid());
        }
        if kind == app_kind() {
            let mut value = self.settings.clone();
            if LOCAL_FIELDS.iter().any(|key| value.get(*key).is_some()) { return Err(invalid()); }
            // 要求完整的当前版本配置，避免损坏的空对象被当成恢复默认值。
            let expected = app_values(&AppSettings::default());
            let fields = value.as_object().unwrap();
            if fields.len() != expected.as_object().unwrap().len() || fields.keys().any(|key| expected.get(key).is_none()) { return Err(invalid()); }
            value["updated_at_ms"] = json!(self.updated_at_ms);
            value["device_name"] = json!(self.device_name);
            let settings: AppSettings = serde_json::from_value(value).map_err(|_| invalid())?;
            settings.validate()
        } else if kind == "browser" {
            validate_browser(&self.settings)
        } else { Err(invalid()) }
    }

    pub fn newer_than(&self, other: &Self) -> bool {
        // 同一毫秒修改时固定排序，避免两端反复交换不同内容。
        (self.updated_at_ms, &self.device_name, self.settings.to_string())
            > (other.updated_at_ms, &other.device_name, other.settings.to_string())
    }
}

fn validate_browser(value: &Value) -> io::Result<()> {
    let object = value.as_object().ok_or_else(invalid)?;
    if object.len() != 5 || value["version"] != 1 || !value["simplify_single_confirmation"].is_boolean() { return Err(invalid()); }
    for section in ["passkey", "fill", "save_prompt"] {
        let policy = value[section].as_object().ok_or_else(invalid)?;
        let save = section == "save_prompt";
        if policy.len() != (if save { 2 } else { 3 })
            || !policy.get(if save { "enabled" } else { "default_enabled" }).is_some_and(Value::is_boolean) {
            return Err(invalid());
        }
        for name in if save { &["deny"][..] } else { &["allow", "deny"][..] } {
            let rules = policy.get(*name).and_then(Value::as_array).ok_or_else(invalid)?;
            if rules.len() > 100 { return Err(invalid()); }
            let mut ids = std::collections::HashSet::new();
            for rule in rules {
                let id = rule["id"].as_str().ok_or_else(invalid)?;
                let uri = rule["uri"].as_str().ok_or_else(invalid)?;
                let mode = rule["match_mode"].as_str().ok_or_else(invalid)?;
                if rule.as_object().is_none_or(|r| r.len() != 3) || id.is_empty() || id.len() > 100
                    || !ids.insert(id) || uri.is_empty() || uri.len() > 4096
                    || !matches!(mode, "exact_origin" | "bitwarden_default" | "wildcard" | "regex") { return Err(invalid()); }
                // 正则由浏览器按 JavaScript 语法校验，不能用 Rust 正则规则改变支持范围。
                if mode != "regex" {
                    crate::website_rules::validate_website_rules(&[crate::UriRule {
                        id: id.into(), uri: uri.into(), match_mode: mode.into(),
                    }]).map_err(|_| invalid())?;
                }
            }
        }
    }
    Ok(())
}

pub fn read_settings_document(kind: &str) -> io::Result<Option<SettingsDocument>> {
    match kind {
        kind if kind == app_kind() => {
            let settings = read_app_settings()?;
            Ok(Some(SettingsDocument { version: 1, updated_at_ms: settings.updated_at_ms,
                device_name: settings.device_name.clone(), settings: app_values(&settings) }))
        }
        "browser" => match fs::read(browser_settings_path()) {
            Ok(bytes) => {
                if bytes.len() > 4 * 1024 * 1024 { return Err(invalid()); }
                let document: SettingsDocument = serde_json::from_slice(&bytes).map_err(|_| invalid())?;
                document.validate(kind)?;
                Ok(Some(document))
            }
            Err(e) if e.kind() == io::ErrorKind::NotFound => Ok(None),
            Err(e) => Err(e),
        },
        _ => Err(invalid()),
    }
}

/// 单写者锁内再次比较本机版本，下载期间的本地编辑不能被旧快照覆盖。
pub fn apply_settings_document(kind: &str, mut document: SettingsDocument, from_browser: bool) -> io::Result<SettingsDocument> {
    if kind != "browser" { return Err(invalid()); }
    document.validate(kind)?;
    let _guard = SETTINGS_WRITE_LOCK.lock().unwrap_or_else(|e| e.into_inner());
    let current = read_settings_document(kind)?;
    if let Some(current) = current {
        if !document.newer_than(&current) { return Ok(current); }
    }
    if from_browser { document.device_name = device_name(); }
    let path = browser_settings_path();
    fs::create_dir_all(path.parent().unwrap())?;
    let next = path.with_extension("json.next");
    fs::write(&next, serde_json::to_vec_pretty(&document).map_err(io::Error::other)?)?;
    fs::File::open(&next)?.sync_all()?;
    fs::rename(next, path)?;
    Ok(document)
}

pub fn app_kind() -> &'static str { if cfg!(target_os = "android") { "android" } else { "macos" } }

#[derive(Debug, Clone, Serialize, Deserialize)]
#[serde(deny_unknown_fields)]
pub struct SettingsTemplate {
    pub format: String,
    pub platform: String,
    pub document: SettingsDocument,
}

#[derive(Debug, Clone, Serialize, Deserialize)]
#[serde(deny_unknown_fields)]
pub struct TemplateSelection {
    pub template: SettingsTemplate,
    pub preview_revision: String,
}

impl SettingsTemplate {
    pub fn new() -> io::Result<Self> {
        let mut document = read_settings_document(app_kind())?.ok_or_else(invalid)?;
        document.updated_at_ms = crate::repo::now_ms();
        document.device_name = device_name();
        Ok(Self { format: "credpivot-app-settings-template".into(), platform: app_kind().into(), document })
    }

    fn changes(&self, current: &AppSettings) -> io::Result<(String, serde_json::Map<String, Value>)> {
        if self.format != "credpivot-app-settings-template" || self.platform != app_kind() {
            return Err(invalid());
        }
        self.document.validate(app_kind())?;
        let local = app_values(current);
        let revision = crate::sync::digest(&serde_json::to_vec(&(&local, self)).map_err(io::Error::other)?);
        let changed = self.document.settings.as_object().ok_or_else(invalid)?.iter()
            .filter(|(key, value)| local.get(*key) != Some(*value))
            .map(|(key, value)| (key.clone(), value.clone()))
            .collect();
        Ok((revision, changed))
    }

    pub fn preview(&self) -> io::Result<(String, serde_json::Map<String, Value>)> {
        self.changes(&read_app_settings()?)
    }
}

impl TemplateSelection {
    pub fn apply(&self) -> io::Result<()> {
        let current = read_app_settings()?;
        let (revision, changes) = self.template.changes(&current)?;
        if self.preview_revision != revision { return Err(invalid()); }
        if changes.is_empty() { return Ok(()); }
        let mut next = serde_json::to_value(&current).map_err(io::Error::other)?;
        for (key, value) in changes { next[key] = value; }
        let next: AppSettings = serde_json::from_value(next).map_err(|_| invalid())?;
        crate::write_app_settings(&next)
    }
}
