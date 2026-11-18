use crate::{AgentError, Result};
use credpivot_core::settings_sync::SettingsDocument;
use serde_json::{json, Value};
use sha2::{Digest, Sha256};
use std::{collections::{BTreeMap, BTreeSet}, fs, io::{Read, Write}, path::{Path, PathBuf}, process::{Command, Stdio}, sync::OnceLock};
use zeroize::Zeroizing;

const FILES: &[&str] = &["manifest.json", "vault.ovb", "credentials.json", "app-settings.json", "browser-settings.json"];
const LANGUAGE_FILE: &str = "language-packs.json";
const MAX_LANGUAGE: u64 = 4 * 1024 * 1024;
const MAX_JSON: u64 = 64 * 1024 * 1024;
const MAX_OVB: u64 = 256 * 1024 * 1024;
type BundleFiles = BTreeMap<String, Zeroizing<Vec<u8>>>;
fn error(message: &str) -> AgentError { AgentError::Vault(message.into()) }
fn io_error(_: impl std::fmt::Display) -> AgentError { error("备份文件读写失败，请检查目录权限与可用空间") }
fn invalid(_: impl std::fmt::Display) -> AgentError { error("备份不完整、已损坏或版本不受支持") }
fn hash(bytes: &[u8]) -> String { hex::encode(Sha256::digest(bytes)) }
fn limit(name: &str) -> u64 { if name == "vault.ovb" { MAX_OVB } else if name == "credentials.json" || name == LANGUAGE_FILE { MAX_JSON } else { 4 * 1024 * 1024 } }

struct Staging(PathBuf);
impl Staging {
    fn new(parent: &Path) -> Result<Self> {
        let path = parent.join(format!(".credpivot-bundle-{}", uuid::Uuid::new_v4()));
        let mut builder = fs::DirBuilder::new();
        #[cfg(unix)] { use std::os::unix::fs::DirBuilderExt; builder.mode(0o700); }
        builder.create(&path).map_err(io_error)?;
        Ok(Self(path))
    }
}
impl Drop for Staging { fn drop(&mut self) { let _ = fs::remove_dir_all(&self.0); } }

fn write_private(path: &Path, bytes: &[u8]) -> Result<()> {
    let mut options = fs::OpenOptions::new();
    options.write(true).create_new(true);
    #[cfg(unix)] { use std::os::unix::fs::OpenOptionsExt; options.mode(0o600); }
    let mut file = options.open(path).map_err(io_error)?;
    file.write_all(bytes).and_then(|_| file.sync_all()).map_err(io_error)
}

fn languages_dir() -> PathBuf { credpivot_core::app_settings_path().with_file_name("languages") }

fn valid_locale(locale: &str) -> bool {
    !locale.is_empty() && locale.len() <= 64 && locale != "zh-CN"
        && locale.bytes().all(|c| c.is_ascii_alphanumeric() || c == b'_' || c == b'-')
}

fn valid_language_key(key: &str) -> bool {
    key.len() <= 200 && key.contains('.') && key.split('.').enumerate().all(|(index, part)| {
        let mut bytes = part.bytes();
        bytes.next().is_some_and(|first| if index == 0 { first.is_ascii_lowercase() } else { first.is_ascii_alphabetic() })
            && bytes.all(|c| c.is_ascii_alphanumeric())
    })
}

fn language_parameters(text: &str) -> BTreeSet<&str> {
    text.split('{').skip(1).filter_map(|tail| {
        let (name, _) = tail.split_once('}')?;
        let mut bytes = name.bytes();
        if bytes.next().is_some_and(|first| first.is_ascii_alphabetic())
            && bytes.all(|c| c.is_ascii_alphanumeric() || c == b'_') {
            Some(name)
        } else { None }
    }).collect()
}

fn validate_language_pack(locale: &str, pack: &Value) -> Result<()> {
    if !valid_locale(locale) || pack["format"] != "credpivot-language" || pack["version"] != 2
        || pack["locale"].as_str() != Some(locale)
        || pack["name"].as_str().is_none_or(|name| name.trim_matches(|c: char| c.is_whitespace() || c == '\u{FEFF}').is_empty() || name.encode_utf16().count() > 100)
        || pack["messages"].as_object().is_none_or(|messages| messages.len() > 10000
            || messages.values().any(|entry| entry["translation"].as_str().is_none_or(|text| text.encode_utf16().count() > 8192)))
        || serde_json::to_vec(pack).map_err(invalid)?.len() as u64 > MAX_LANGUAGE {
        return Err(error("备份中的语言包无效或过大"));
    }
    // 使用与界面相同的内置定义，不能信任备份自带的 source 或 placeholders 字段。
    static CATALOG: OnceLock<Value> = OnceLock::new();
    let catalog = CATALOG.get_or_init(|| serde_json::from_str(include_str!("../../../apps/macos/assets/languages/zh-CN.json"))
        .expect("built-in language catalog must be valid JSON"));
    let messages = pack["messages"].as_object().ok_or_else(|| error("语言包文案格式无效"))?;
    for (key, entry) in messages {
        if !valid_language_key(key) { return Err(error("语言包文案 key 格式无效")); }
        let translation = entry["translation"].as_str().ok_or_else(|| error("语言包译文格式无效"))?;
        // 已下线的 key 和空译文沿用 App 的跳过/回退规则。
        let Some(source) = catalog["messages"].get(key).and_then(|value| value["source"].as_str()) else { continue; };
        if !translation.trim_matches(|c: char| c.is_whitespace() || c == '\u{FEFF}').is_empty()
            && language_parameters(source) != language_parameters(translation) {
            return Err(error(&format!("语言包 {locale} 的文案 {key} 占位符与内置定义不一致")));
        }
    }
    Ok(())
}

fn read_language_packs() -> Result<BTreeMap<String, Value>> {
    let entries = match fs::read_dir(languages_dir()) {
        Ok(entries) => entries,
        Err(e) if e.kind() == std::io::ErrorKind::NotFound => return Ok(BTreeMap::new()),
        Err(e) => return Err(io_error(e)),
    };
    let mut packs = BTreeMap::new();
    let mut total = 0;
    for entry in entries {
        let entry = entry.map_err(io_error)?;
        if !entry.file_type().map_err(io_error)?.is_file() || entry.path().extension().is_none_or(|ext| ext != "json") { continue; }
        let mut bytes = Vec::new();
        fs::File::open(entry.path()).map_err(io_error)?.take(MAX_LANGUAGE + 1).read_to_end(&mut bytes).map_err(io_error)?;
        // 旧版或无效语言包不属于界面可用的设置，不影响保险库备份。
        if bytes.len() as u64 > MAX_LANGUAGE { continue; }
        let Ok(pack) = serde_json::from_slice::<Value>(&bytes) else { continue; };
        let Some(locale) = pack["locale"].as_str() else { continue; };
        if validate_language_pack(locale, &pack).is_err() { continue; }
        total += bytes.len() as u64;
        if total > MAX_JSON { return Err(error("语言包总大小超出备份限制")); }
        if packs.insert(locale.to_string(), pack).is_some() { return Err(error("存在重复语言标识，请先整理应用语言目录")); }
    }
    Ok(packs)
}

fn bundle_language_packs(files: &BundleFiles) -> Result<BTreeMap<String, Value>> {
    let Some(bytes) = files.get(LANGUAGE_FILE) else { return Ok(BTreeMap::new()); };
    let packs: BTreeMap<String, Value> = serde_json::from_slice(bytes).map_err(invalid)?;
    for (locale, pack) in &packs { validate_language_pack(locale, pack)?; }
    Ok(packs)
}

fn restore_language_packs(packs: &BTreeMap<String, Value>) -> Result<()> {
    if packs.is_empty() { return Ok(()); }
    let directory = languages_dir();
    fs::create_dir_all(directory.parent().ok_or_else(|| error("应用语言目录无效"))?).map_err(io_error)?;
    let staging = Staging::new(directory.parent().unwrap())?;
    for (locale, pack) in packs {
        write_private(&staging.0.join(format!("{locale}.json")), &serde_json::to_vec(pack).map_err(invalid)?)?;
    }
    match fs::symlink_metadata(&directory) {
        Ok(metadata) if !metadata.is_dir() => return Err(error("应用语言目录不是普通目录")),
        Ok(_) => {},
        Err(e) if e.kind() == std::io::ErrorKind::NotFound => fs::create_dir(&directory).map_err(io_error)?,
        Err(e) => return Err(io_error(e)),
    }
    for locale in packs.keys() {
        let name = format!("{locale}.json");
        let target = directory.join(&name);
        match fs::symlink_metadata(&target) {
            Ok(metadata) if !metadata.is_file() => return Err(error("现有语言包不是普通文件")),
            Ok(_) => {},
            Err(e) if e.kind() == std::io::ErrorKind::NotFound => {},
            Err(e) => return Err(io_error(e)),
        }
        fs::rename(staging.0.join(name), target).map_err(io_error)?;
    }
    fs::File::open(&directory).and_then(|file| file.sync_all()).map_err(io_error)
}

pub(crate) fn export(output: &str, ovb: Vec<u8>, logical: String) -> Result<Value> {
    if !cfg!(target_os = "macos") { return Err(error("完整 ZIP 备份仅支持 macOS")); }
    let output = Path::new(output);
    let staging = Staging::new(output.parent().ok_or_else(|| error("请选择导出文件"))?)?;
    let content = staging.0.join("content");
    fs::create_dir(&content).map_err(io_error)?;
    let app = credpivot_core::read_app_settings().map_err(io_error)?;
    let browser = credpivot_core::settings_sync::read_settings_document("browser").map_err(io_error)?;
    let browser_present = browser.is_some();
    let (header, _) = credpivot_core::parse_ovb_file(&ovb).map_err(invalid)?;
    let mut files = BundleFiles::new();
    files.insert("vault.ovb".into(), Zeroizing::new(ovb));
    files.insert("credentials.json".into(), Zeroizing::new(logical.into_bytes()));
    files.insert("app-settings.json".into(), Zeroizing::new(serde_json::to_vec_pretty(&app).map_err(invalid)?));
    files.insert("browser-settings.json".into(), Zeroizing::new(serde_json::to_vec_pretty(&browser).map_err(invalid)?));
    files.insert(LANGUAGE_FILE.into(), Zeroizing::new(serde_json::to_vec(&read_language_packs()?).map_err(invalid)?));
    let manifest = json!({"format":"credpivot-bundle","version":1,"created_at_ms":chrono::Utc::now().timestamp_millis(),
        "vault_id":header.vault_id.to_string(), "schema_version":credpivot_core::SCHEMA_USER_VERSION,
        "files":files.iter().map(|(name, bytes)| (name.clone(),json!({"size":bytes.len(),"sha256":hash(bytes)}))).collect::<BTreeMap<_,_>>()});
    files.insert("manifest.json".into(), Zeroizing::new(serde_json::to_vec_pretty(&manifest).map_err(invalid)?));
    for (name, bytes) in &files {
        if bytes.len() as u64 > limit(name) { return Err(error("备份内容超出支持的大小")); }
        write_private(&content.join(name), bytes)?;
    }
    let archive = staging.0.join("backup.zip");
    let status = Command::new("/usr/bin/ditto").args(["-c", "-k", "--norsrc", "--noextattr"])
        .arg(&content).arg(&archive).stdin(Stdio::null()).stdout(Stdio::null()).stderr(Stdio::null())
        .status().map_err(io_error)?;
    if !status.success() { return Err(error("ZIP 压缩失败")); }
    #[cfg(unix)] { use std::os::unix::fs::PermissionsExt; fs::set_permissions(&archive, fs::Permissions::from_mode(0o600)).map_err(io_error)?; }
    fs::File::open(&archive).and_then(|f| f.sync_all()).map_err(io_error)?;
    // create_new 拒绝覆盖已有文件，也支持没有硬链接能力的移动磁盘。
    let mut options = fs::OpenOptions::new();
    options.write(true).create_new(true);
    #[cfg(unix)] { use std::os::unix::fs::OpenOptionsExt; options.mode(0o600); }
    let mut destination = options.open(output).map_err(|_| error("无法创建备份，请选择未使用的文件名"))?;
    let copied = (|| -> std::io::Result<()> {
        std::io::copy(&mut fs::File::open(&archive)?, &mut destination)?;
        destination.sync_all()
    })();
    if copied.is_err() {
        drop(destination); let _ = fs::remove_file(output);
        return Err(error("备份写入失败，请检查可用空间"));
    }
    Ok(json!({"exported":true,"browser_settings_present":browser_present}))
}

fn read_zip_file(path: &Path, name: &str) -> Result<Zeroizing<Vec<u8>>> {
    // 只向 stdout 读取固定文件名，不使用解压命令，归档路径和链接不能写入磁盘。
    let mut child = Command::new("/usr/bin/unzip").arg("-p").arg(path).arg(name)
        .stdin(Stdio::null()).stdout(Stdio::piped()).stderr(Stdio::null()).spawn().map_err(io_error)?;
    let mut bytes = Zeroizing::new(Vec::new());
    let Some(stdout) = child.stdout.take() else {
        let _ = child.kill(); let _ = child.wait();
        return Err(error("无法读取 ZIP"));
    };
    let result = stdout.take(limit(name) + 1).read_to_end(&mut bytes);
    if result.is_err() || bytes.len() as u64 > limit(name) {
        let _ = child.kill(); let _ = child.wait();
        return Err(error("ZIP 读取失败或内容超出支持的大小"));
    }
    if !child.wait().map_err(io_error)?.success() { return Err(error("ZIP 缺少备份文件或无法读取")); }
    Ok(bytes)
}

fn read_bundle_file(path: &Path, name: &str) -> Result<Zeroizing<Vec<u8>>> {
    if !path.is_dir() { return read_zip_file(path, name); }
    let file = path.join(name);
    let metadata = fs::symlink_metadata(&file).map_err(io_error)?;
    if !metadata.is_file() || metadata.len() > limit(name) { return Err(error("备份文件类型或大小无效")); }
    let mut bytes = Zeroizing::new(Vec::new());
    fs::File::open(file).map_err(io_error)?.take(limit(name) + 1).read_to_end(&mut bytes).map_err(io_error)?;
    if bytes.len() as u64 > limit(name) { return Err(error("备份文件过大")); }
    Ok(bytes)
}

fn read_bundle(input: &str) -> Result<BundleFiles> {
    if !cfg!(target_os = "macos") { return Err(error("完整 ZIP 备份仅支持 macOS")); }
    let path = fs::canonicalize(input).map_err(io_error)?;
    if !path.is_dir() && fs::metadata(&path).map_err(io_error)?.len() > MAX_OVB + MAX_JSON * 2 + 16 * 1024 * 1024 {
        return Err(error("ZIP 文件过大"));
    }
    let mut files = BundleFiles::new();
    for name in FILES { files.insert((*name).into(), read_bundle_file(&path, name)?); }
    let manifest: Value = serde_json::from_slice(&files["manifest.json"]).map_err(invalid)?;
    let has_languages = manifest["files"].get(LANGUAGE_FILE).is_some();
    if manifest["format"] != "credpivot-bundle" || manifest["version"] != 1
        || manifest["schema_version"] != credpivot_core::SCHEMA_USER_VERSION
        || manifest["files"].as_object().is_none_or(|f| f.len() != FILES.len()-1 + usize::from(has_languages)) {
        return Err(error("备份格式或版本不受支持"));
    }
    // 旧备份没有语言包字段；新增文件仍只能来自固定白名单。
    if has_languages { files.insert(LANGUAGE_FILE.into(), read_bundle_file(&path, LANGUAGE_FILE)?); }
    for (name, bytes) in files.iter().filter(|(name, _)| name.as_str() != "manifest.json") {
        if manifest["files"][name]["size"].as_u64() != Some(bytes.len() as u64)
            || manifest["files"][name]["sha256"].as_str() != Some(hash(bytes).as_str()) { return Err(error("备份文件完整性校验失败")); }
    }
    let (header, _) = credpivot_core::parse_ovb_file(&files["vault.ovb"]).map_err(invalid)?;
    if manifest["vault_id"].as_str() != Some(header.vault_id.to_string().as_str()) { return Err(error("备份保险库标识不一致")); }
    let app: credpivot_core::AppSettings = serde_json::from_slice(&files["app-settings.json"]).map_err(invalid)?;
    app.validate().map_err(invalid)?;
    let browser: Option<SettingsDocument> = serde_json::from_slice(&files["browser-settings.json"]).map_err(invalid)?;
    if let Some(document) = browser { document.validate("browser").map_err(invalid)?; }
    let logical: Value = serde_json::from_slice(&files["credentials.json"]).map_err(invalid)?;
    if logical["format"] != "credpivot-logical" || logical["version"] != 1
        || logical["schema_version"] != credpivot_core::SCHEMA_USER_VERSION
        || !logical["tables"]["partitions"].is_array() || !logical["tables"]["items"].is_array() {
        return Err(error("备份中的保险库信息无效"));
    }
    bundle_language_packs(&files)?;
    Ok(files)
}

pub(crate) fn inspect(input: &str) -> Result<Value> {
    let files = read_bundle(input)?;
    let manifest: Value = serde_json::from_slice(&files["manifest.json"]).map_err(invalid)?;
    let logical: Value = serde_json::from_slice(&files["credentials.json"]).map_err(invalid)?;
    Ok(json!({"vault_id":manifest["vault_id"],"created_at_ms":manifest["created_at_ms"],
        "preview_token":hash(&files["manifest.json"]),"partitions":logical["tables"]["partitions"],
        "item_count":logical["tables"]["items"].as_array().map_or(0, Vec::len),
        "browser_settings_present":serde_json::from_slice::<Value>(&files["browser-settings.json"]).map_err(invalid)? != Value::Null}))
}

pub(crate) fn import(input: &str, target: &str, password: &str, token: &str, restore_settings: bool) -> Result<Value> {
    let files = read_bundle(input)?;
    if hash(&files["manifest.json"]) != token { return Err(error("备份文件已改变，请重新读取预览")); }
    let target = Path::new(target);
    credpivot_core::ensure_empty_target(target).map_err(|_| error("请选择空目录，现有保险库不会被覆盖"))?;
    let staging = Staging::new(target.parent().ok_or_else(|| error("请选择恢复目录"))?)?;
    let vault = staging.0.join("vault");
    credpivot_core::recover_ovb_to_dir(&files["vault.ovb"], &vault,
        credpivot_core::RecoveryUnlock::MasterPassword(password.into())).map_err(|_| error("保险库恢复失败，请检查原保险库主密码与备份内容"))?;
    credpivot_core::ensure_empty_target(target).map_err(|_| error("目标目录已改变，请重新选择空目录"))?;
    fs::rename(&vault, target).map_err(io_error)?;
    if let Some(parent) = target.parent() { let _ = fs::File::open(parent).and_then(|f| f.sync_all()); }
    // 保险库已经交付后，设置恢复失败单独报告，避免用户重复导入。
    let settings_error = restore_settings && restore_preferences(&files).is_err();
    Ok(json!({"imported":true,"target_dir":target.to_string_lossy(),"settings_restored":restore_settings && !settings_error,
        "settings_warning":if settings_error { "保险库已恢复，但设置未能完整恢复，请检查应用设置" } else { "" }}))
}

fn restore_preferences(files: &BundleFiles) -> Result<()> {
    let mut app: credpivot_core::AppSettings = serde_json::from_slice(&files["app-settings.json"]).map_err(invalid)?;
    let current = credpivot_core::read_app_settings().map_err(io_error)?;
    // 备份保留完整配置供查看；迁移时本机路径、集成与连接仍由本机管理。
    app.updated_at_ms = current.updated_at_ms;
    app.device_name = current.device_name;
    app.vault_directory = current.vault_directory;
    app.terminal_app_path = current.terminal_app_path;
    app.chrome_extension_id = current.chrome_extension_id;
    app.webdav = current.webdav;
    app.sync_host_names = current.sync_host_names;
    app.launch_at_login = current.launch_at_login;
    app.validate().map_err(invalid)?;
    let browser: Option<SettingsDocument> = serde_json::from_slice(&files["browser-settings.json"]).map_err(invalid)?;
    if let Some(document) = &browser { document.validate("browser").map_err(invalid)?; }
    let packs = bundle_language_packs(files)?;
    restore_language_packs(&packs)?;
    credpivot_core::write_app_settings(&app).map_err(io_error)?;
    if let Some(mut document) = browser {
        let previous = credpivot_core::settings_sync::read_settings_document("browser").map_err(io_error)?;
        document.updated_at_ms = chrono::Utc::now().timestamp_millis().max(previous.map_or(0, |d| d.updated_at_ms + 1));
        document.device_name = credpivot_core::settings_sync::device_name();
        credpivot_core::settings_sync::apply_settings_document("browser", document, false).map_err(io_error)?;
    }
    Ok(())
}
