#[cfg(target_os = "macos")]
mod connect_relay;
#[cfg(target_os = "macos")]
use credpivot_agent::{agent_socket_path, runtime_dir, ssh_broker::Client};
#[cfg(target_os = "macos")]
use std::{
    io::IsTerminal,
    os::unix::process::CommandExt,
    process::Command,
    time::{Duration, Instant},
};

fn main() {
    match run() {
        Ok(code) => std::process::exit(code),
        Err(message) => {
            eprintln!("CredPivot: {message}");
            std::process::exit(1);
        }
    }
}

#[cfg(not(target_os = "macos"))]
fn run() -> Result<i32, String> {
    Err("此连接程序只支持 macOS".into())
}

#[cfg(target_os = "macos")]
fn run() -> Result<i32, String> {
    let args: Vec<_> = std::env::args().skip(1).collect();
    if args.len() == 1 && matches!(args[0].as_str(), "--help" | "-h") {
        println!("用法：credpivot-connect --vault 保险库ID --connection 连接ID\n自检：credpivot-connect --self-check（不申请授权、不读取秘密）");
        return Ok(0);
    }
    if args == ["--self-check"] {
        ensure_app()?;
        redirect_to_latest(&args)?;
        Client::probe()?;
        println!("SSH 安全通道、App 签名及连接组件身份验证通过。尚未测试真实 SSH 登录。");
        return Ok(0);
    }
    let mut vault_id = None;
    let mut connection_id = None;
    let mut index = 0;
    while index < args.len() {
        let value = args
            .get(index + 1)
            .filter(|value| !value.is_empty())
            .ok_or("请从 App 重新复制终端连接命令")?;
        match args[index].as_str() {
            "--vault" if vault_id.is_none() => vault_id = Some(value.clone()),
            "--connection" if connection_id.is_none() => connection_id = Some(value.clone()),
            _ => return Err("参数无效，请从 App 重新复制终端连接命令".into()),
        }
        index += 2;
    }
    let vault_id = vault_id.ok_or("缺少保险库 ID，请从 App 重新复制终端连接命令")?;
    let connection_id = connection_id.ok_or("缺少连接 ID，请从 App 重新复制终端连接命令")?;
    if !std::io::stdin().is_terminal() || !std::io::stdout().is_terminal() {
        return Err("请在交互式终端中执行这条连接命令".into());
    }
    if !std::path::Path::new("/usr/bin/expect").is_file() {
        return Err("系统缺少 Expect 连接组件".into());
    }
    ensure_app()?;
    redirect_to_latest(&args)?;
    // Startup can expose the legacy socket before the new helper has been installed.
    let started = Instant::now();
    loop {
        match Client::probe() {
            Ok(()) => break,
            Err(message) => {
                redirect_to_latest(&args)?;
                if started.elapsed() >= Duration::from_secs(15) {
                    return Err(message);
                }
                std::thread::sleep(Duration::from_millis(250));
            }
        }
    }
    eprintln!("正在等待 CredPivot 验证，按 Ctrl+C 可取消…");
    let (client, payload) = Client::connect(vault_id, connection_id)?;
    connect_relay::run(client, &payload)
}

#[cfg(target_os = "macos")]
fn redirect_to_latest(args: &[String]) -> Result<(), String> {
    if std::env::var_os("CREDPIVOT_CONNECT_REDIRECTED").is_some() {
        return Ok(());
    }
    let installed = runtime_dir().join("credpivot-connect");
    if let (Ok(current), Ok(latest)) = (
        std::env::current_exe().and_then(std::fs::canonicalize),
        std::fs::canonicalize(installed),
    ) {
        if current != latest {
            return Err(Command::new(latest)
                .args(args)
                .env("CREDPIVOT_CONNECT_REDIRECTED", "1")
                .exec()
                .to_string());
        }
    }
    Ok(())
}

#[cfg(target_os = "macos")]
fn ensure_app() -> Result<(), String> {
    let socket = agent_socket_path();
    if std::os::unix::net::UnixStream::connect(&socket).is_ok() {
        return Ok(());
    }
    let path = std::fs::read_to_string(runtime_dir().join("terminal-app.path"))
        .map_err(|_| "请先打开一次 CredPivot App，安装终端连接组件")?;
    let app = std::path::Path::new(path.trim());
    if !app.is_absolute()
        || app.extension().and_then(|s| s.to_str()) != Some("app")
        || !app.is_dir()
    {
        return Err("App 路径已失效，请重新打开 CredPivot App".into());
    }
    let info = Command::new("/usr/bin/plutil")
        .args(["-extract", "CFBundleIdentifier", "raw", "-o", "-"])
        .arg(app.join("Contents/Info.plist"))
        .output()
        .map_err(|_| "无法检查 CredPivot App")?;
    let bundle_id = if credpivot_agent::MACOS_DEBUG_BUILD {
        "com.credpivot.macos.debug"
    } else {
        "com.credpivot.macos"
    };
    if !info.status.success() || String::from_utf8_lossy(&info.stdout).trim() != bundle_id {
        return Err("记录的 App 无效，请重新打开 CredPivot App".into());
    }
    eprintln!("正在启动 CredPivot…");
    if !Command::new("/usr/bin/open")
        .args(["-g", "-a"])
        .arg(app)
        .args(["--args", "--credpivot-terminal-background"])
        .status()
        .map_err(|_| "无法启动 CredPivot")?
        .success()
    {
        return Err("无法启动 CredPivot，请手动打开 App 后重试".into());
    }
    let started = Instant::now();
    while started.elapsed() < Duration::from_secs(15) {
        if std::os::unix::net::UnixStream::connect(&socket).is_ok() {
            return Ok(());
        }
        std::thread::sleep(Duration::from_millis(100));
    }
    Err("等待 App 启动超时，请手动打开 CredPivot 后重试".into())
}
