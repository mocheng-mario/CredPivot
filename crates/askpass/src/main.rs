// Kept as a fail-closed compatibility stub for old installations and packaging.
// Bearer-session retrieval must not be resurrected through this executable.
fn main() {
    eprintln!("CredPivot: 旧版 askpass 取密入口已停用，请从新版 App 发起连接或重新复制终端连接命令。");
    std::process::exit(1);
}
