//! Only the signed parent owns the App channel; the embedded script gets one private socket.
use credpivot_agent::{ssh_agent_socket_path, ssh_broker::Client};
use std::{
    io::{Read, Write},
    os::{
        fd::AsRawFd,
        unix::{
            net::UnixStream,
            process::{CommandExt, ExitStatusExt},
        },
    },
    process::{Child, Command},
    time::Duration,
};
use zeroize::Zeroizing;

const SCRIPT: &str = include_str!("../../../assets/ssh-expect-pass.exp");

fn encode_reply(
    request: &[u8],
    secret: impl FnOnce(&str) -> Result<Zeroizing<String>, String>,
) -> Zeroizing<String> {
    let kind = match request {
        b"password" => "password",
        b"otp" => "otp",
        _ => return Zeroizing::new("err\n".into()),
    };
    match secret(kind) {
        Ok(secret) => {
            let encoded = Zeroizing::new(hex::encode(secret.as_bytes()));
            Zeroizing::new(format!("ok {}\n", encoded.as_str()))
        }
        Err(_) => Zeroizing::new("err\n".into()),
    }
}

struct ChildGuard(Child);
impl Drop for ChildGuard {
    fn drop(&mut self) {
        if !matches!(self.0.try_wait(), Ok(Some(_))) {
            let _ = self.0.kill();
            let _ = self.0.wait();
        }
    }
}

pub fn run(mut client: Client, payload: &serde_json::Value) -> Result<i32, String> {
    let host = payload["host"].as_str().ok_or("App 返回的主机无效")?;
    let user = payload["user"].as_str().ok_or("App 返回的账号无效")?;
    let port = payload["port"]
        .as_u64()
        .filter(|p| (1..=65535).contains(p))
        .ok_or("App 返回的端口无效")?;
    let (mut parent, script) = UnixStream::pair().map_err(|_| "无法创建私有认证通道")?;
    parent
        .set_read_timeout(Some(Duration::from_millis(250)))
        .map_err(|e| e.to_string())?;
    parent
        .set_write_timeout(Some(Duration::from_secs(2)))
        .map_err(|e| e.to_string())?;
    let fd = script.as_raw_fd();
    let mut command = Command::new("/usr/bin/expect");
    // No mutable script, rc file, Tcl/DYLD startup hook or inherited credential environment.
    command
        .args(["-n", "-N", "-c", SCRIPT])
        .env_clear()
        .env(
            "PATH",
            std::env::var_os("PATH").unwrap_or_else(|| "/usr/bin:/bin:/usr/sbin:/sbin".into()),
        )
        .env("HOME", std::env::var_os("HOME").ok_or("HOME 未设置")?)
        .env("LANG", "en_US.UTF-8")
        .env(
            "TERM",
            std::env::var_os("TERM").unwrap_or_else(|| "xterm-256color".into()),
        )
        .env("CREDPIVOT_TARGET_HOST", host)
        .env("CREDPIVOT_TARGET_USER", user)
        .env("CREDPIVOT_TARGET_PORT", port.to_string())
        .env("CREDPIVOT_BROKER_FD", fd.to_string());
    // Preserve ordinary terminal/SSH settings, never interpreter startup hooks.
    for name in [
        "LANG",
        "LC_ALL",
        "LC_CTYPE",
        "COLORTERM",
        "SSH_AUTH_SOCK",
        "SSH_AGENT_PID",
    ] {
        if let Some(value) = std::env::var_os(name) {
            command.env(name, value);
        }
    }
    if let Some(path) = payload["identity_file"].as_str().filter(|p| !p.is_empty()) {
        command
            .env("CREDPIVOT_IDENTITY_FILE", path)
            .env("CREDPIVOT_IDENTITY_AGENT", ssh_agent_socket_path());
    }
    // Only this descriptor loses CLOEXEC, only in the child. Mach rights are not inherited.
    unsafe {
        command.pre_exec(move || {
            if libc::fcntl(fd, libc::F_SETFD, 0) == -1 {
                return Err(std::io::Error::last_os_error());
            }
            Ok(())
        });
    }
    eprintln!("正在连接 {user}@{host}:{port}…");
    let mut child = ChildGuard(command.spawn().map_err(|_| "无法启动 SSH 连接组件")?);
    drop(script);
    let mut request = Vec::with_capacity(8);
    let mut byte = [0; 1];
    loop {
        if let Some(status) = child.0.try_wait().map_err(|e| e.to_string())? {
            return Ok(status
                .code()
                .unwrap_or_else(|| 128 + status.signal().unwrap_or(1)));
        }
        match parent.read(&mut byte) {
            Ok(0) => {
                drop(client);
                let status = child.0.wait().map_err(|e| e.to_string())?;
                return Ok(status
                    .code()
                    .unwrap_or_else(|| 128 + status.signal().unwrap_or(1)));
            }
            Ok(_) if byte[0] == b'\n' => {
                if request == b"done" {
                    drop(client);
                    drop(parent);
                    let status = child.0.wait().map_err(|e| e.to_string())?;
                    return Ok(status
                        .code()
                        .unwrap_or_else(|| 128 + status.signal().unwrap_or(1)));
                }
                let reply = encode_reply(&request, |kind| client.secret(kind));
                request.clear();
                parent
                    .write_all(reply.as_bytes())
                    .map_err(|_| "私有认证通道已断开")?;
            }
            Ok(_) => {
                if request.len() >= 8 {
                    return Err("认证通道请求无效".into());
                }
                request.push(byte[0]);
            }
            Err(e)
                if matches!(
                    e.kind(),
                    std::io::ErrorKind::Interrupted
                        | std::io::ErrorKind::WouldBlock
                        | std::io::ErrorKind::TimedOut
                ) =>
            {
                continue
            }
            Err(_) => return Err("私有认证通道已断开".into()),
        }
    }
}

#[cfg(test)]
mod tests {
    use super::*;
    #[test]
    fn relay_preserves_whitespace_unicode_and_newlines() {
        let original = " 密码\t\nend\n";
        let reply = encode_reply(b"password", |kind| {
            assert_eq!(kind, "password");
            Ok(Zeroizing::new(original.into()))
        });
        let bytes = hex::decode(
            reply
                .strip_prefix("ok ")
                .unwrap()
                .strip_suffix('\n')
                .unwrap(),
        )
        .unwrap();
        assert_eq!(bytes, original.as_bytes());
    }
    #[test]
    fn relay_rejects_untyped_requests_without_retrieving_secrets() {
        for request in [b"session_id".as_slice(), b"", b"password\r", b"prompt"] {
            assert_eq!(
                &*encode_reply(request, |_| panic!("must not fetch")),
                "err\n"
            );
        }
    }
    #[test]
    fn relay_never_returns_internal_errors() {
        assert_eq!(
            &*encode_reply(b"otp", |_| Err("private diagnostic".into())),
            "err\n"
        );
    }
    #[test]
    fn embedded_expect_reads_only_private_channel_without_starting_ssh() {
        use std::{
            io::{BufRead, BufReader},
            process::Stdio,
        };
        let (mut parent, script) = UnixStream::pair().unwrap();
        parent
            .set_read_timeout(Some(Duration::from_secs(5)))
            .unwrap();
        let fd = script.as_raw_fd();
        let original = " 密码\t\nend\n";
        let expected = hex::encode(original);
        // Stub the one network-spawning primitive inside this test process only.
        let instrumented=format!("proc interact {{args}} {{}}\nproc spawn {{args}} {{\nif {{[info exists env(CREDPIVOT_BROKER_FD)]}} {{exit 12}}\nbinary scan [encoding convertto utf-8 [fetch_secret password]] H* got\nif {{$got ne \"{expected}\"}} {{exit 13}}\nproc finish_ssh {{}} {{exit 37}}\nmanual_interaction\n}}\n{SCRIPT}");
        let mut command = Command::new("/usr/bin/expect");
        command
            .args(["-n", "-N", "-c", &instrumented])
            .env_clear()
            .env("HOME", "/nonexistent-credpivot-test-home")
            .env("PATH", "/usr/bin:/bin")
            .env("CREDPIVOT_TARGET_USER", "fixture")
            .env("CREDPIVOT_TARGET_HOST", "example.invalid")
            .env("CREDPIVOT_TARGET_PORT", "22")
            .env("CREDPIVOT_BROKER_FD", fd.to_string())
            .stdin(Stdio::null())
            .stdout(Stdio::null())
            .stderr(Stdio::piped());
        unsafe {
            command.pre_exec(move || {
                if libc::fcntl(fd, libc::F_SETFD, 0) == -1 {
                    return Err(std::io::Error::last_os_error());
                }
                Ok(())
            });
        }
        let mut child = ChildGuard(command.spawn().unwrap());
        drop(script);
        let mut line = String::new();
        BufReader::new(parent.try_clone().unwrap())
            .read_line(&mut line)
            .unwrap();
        assert_eq!(line, "password\n");
        let reply = encode_reply(b"password", |_| Ok(Zeroizing::new(original.into())));
        parent.write_all(reply.as_bytes()).unwrap();
        line.clear();
        BufReader::new(parent.try_clone().unwrap())
            .read_line(&mut line)
            .unwrap();
        assert_eq!(line, "done\n");
        assert_eq!(child.0.wait().unwrap().code(), Some(37));
    }
    #[test]
    fn embedded_script_matches_bundle_and_has_no_bearer_path() {
        assert_eq!(
            SCRIPT,
            include_str!("../../../apps/macos/macos/Runner/ssh-expect-pass.exp")
        );
        assert!(!SCRIPT.contains("session_id"));
        assert!(!SCRIPT.contains("CREDPIVOT_SESSION_ID"));
        assert!(!SCRIPT.contains("askpass_bin"));
        assert!(SCRIPT.contains("/dev/fd/"));
    }
}
