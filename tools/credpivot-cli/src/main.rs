use clap::{Parser, Subcommand};
use credpivot_core::{
    bootstrap_vault_dir, export_ovb_from_dir, parse_config, parse_ovb_file, read_vault_json,
    parse_recovery_display, recover_ovb_to_dir, validate_new_master_password, CpvcConfig, RecoveryUnlock,
};
use ovb1_structure::parse_layout;
use std::fs;
use std::path::PathBuf;

mod clear_associations;
mod legacy_upgrade;

#[derive(Parser)]
#[command(name = "credpivot-cli", version, about = "CredPivot vault inspect / verify / recover")]
struct Cli {
    #[command(subcommand)]
    command: Commands,
}

#[derive(Subcommand)]
enum Commands {
    /// 清空认证关联。不加 --apply 只预览计数；不升级数据库版本，不打印秘密
    ClearAssociations {
        /// 不指定时读取本机配置中的保险库目录
        vault_dir: Option<PathBuf>,
        #[arg(long)]
        apply: bool,
    },
    /// 独立升级检查：仅输出计数；--apply 备份后迁移，不导出秘密
    UpgradeLegacy {
        /// 不指定时读取本机配置中的保险库目录
        vault_dir: Option<PathBuf>,
        #[arg(long)]
        apply: bool,
        /// 仅在旧配置缺少该项时使用，避免猜测系统登录项状态
        #[arg(long, action = clap::ArgAction::Set)]
        launch_at_login: Option<bool>,
    },
    /// 查看 vault.json 或 .ovb 元数据（不解密业务）
    Inspect {
        path: PathBuf,
    },
    /// 校验 CPVC MAC 或 OVB 结构
    Verify {
        path: PathBuf,
    },
    /// 用主密码试解 VMK（交互输入口令）
    UnlockTest {
        vault_dir: PathBuf,
    },
    /// 在空目录创建新 Vault（交互主密码）
    Init {
        target_dir: PathBuf,
    },
    /// 从工作目录导出 OVB（交互主密码）
    ExportOvb {
        vault_dir: PathBuf,
        output: PathBuf,
    },
    /// 明文逻辑 JSON 导出（含全部秘密，文件权限 0600，不覆盖已有文件）
    ExportJson { vault_dir: PathBuf, output: PathBuf },
    /// 从 OVB 恢复到空目录（主密码或恢复密钥，交互输入）
    Recover {
        ovb: PathBuf,
        target_dir: PathBuf,
        /// 使用恢复密钥而非主密码
        #[arg(long)]
        recovery: bool,
    },
}

fn main() {
    let cli = Cli::parse();
    let code = match cli.command {
        Commands::ClearAssociations { vault_dir, apply } => {
            match clear_associations::run(vault_dir, apply) {
                Ok(()) => 0,
                Err(message) => { eprintln!("关联清空未完成：{message}"); 1 }
            }
        }
        Commands::UpgradeLegacy { vault_dir, apply, launch_at_login } => {
            match legacy_upgrade::run(vault_dir, apply, launch_at_login) {
                Ok(()) => 0,
                Err(message) => { eprintln!("升级未完成：{message}"); 1 }
            }
        }
        Commands::Inspect { path } => cmd_inspect(&path),
        Commands::Verify { path } => cmd_verify(&path),
        Commands::UnlockTest { vault_dir } => cmd_unlock_test(&vault_dir),
        Commands::Init { target_dir } => cmd_init(&target_dir),
        Commands::ExportOvb { vault_dir, output } => cmd_export_ovb(&vault_dir, &output),
        Commands::ExportJson { vault_dir, output } => cmd_export_json(&vault_dir, &output),
        Commands::Recover { ovb, target_dir, recovery } => cmd_recover(&ovb, &target_dir, recovery),
    };
    std::process::exit(code);
}

fn cmd_inspect(path: &PathBuf) -> i32 {
    if path.extension().and_then(|s| s.to_str()) == Some("ovb") {
        let data = credpivot_core::read_ovb_file(path).expect("read ovb");
        let (header, ct) = parse_ovb_file(&data).expect("parse");
        println!(
            "OVB1 vault={} archive_id={} slots={} ciphertext={} bytes",
            header.vault_id,
            hex_encode(header.archive_id),
            header.slots.len(),
            ct.len()
        );
        return 0;
    }
    if path.is_dir() {
        let cfg = read_vault_json(path).expect("vault.json");
        print_cpvc(&cfg);
        return 0;
    }
    let body = fs::read_to_string(path).expect("read");
    let cfg = parse_config(&body).expect("cpvc");
    print_cpvc(&cfg);
    0
}

fn print_cpvc(cfg: &CpvcConfig) {
    println!(
        "CPVC1 vault={} revision={} slots={}",
        cfg.vault_id,
        cfg.control_revision,
        cfg.key_slots.len()
    );
}

fn verify_ovb_structure(data: &[u8]) -> Result<(), &'static str> {
    parse_layout(data).map_err(|_| "OVB 结构无效")?;
    // 以恢复器的解析器确认版本、算法、各密钥槽与整个密文边界。
    credpivot_core::parse_ovb_header(data)
        .map(|_| ())
        .map_err(|_| "恢复器不接受此 OVB 结构")
}

#[cfg(test)]
mod verify_tests {
    use super::verify_ovb_structure;

    #[test]
    fn accepts_complete_core_export_and_requires_the_full_envelope() {
        let vault = credpivot_core::create_vault_config("synthetic test passphrase").unwrap();
        let id = uuid::Uuid::parse_str(&vault.config.vault_id).unwrap();
        let bytes = credpivot_core::build_ovb_file(
            &vault.vmk, &id, vault.config.key_slots, b"synthetic test snapshot",
        ).unwrap();
        assert!(verify_ovb_structure(&bytes).is_ok());
        assert!(verify_ovb_structure(&bytes[..bytes.len() - 1]).is_err());
        let mut padded = bytes;
        padded.push(0);
        assert!(verify_ovb_structure(&padded).is_err());
    }
}

fn cmd_verify(path: &PathBuf) -> i32 {
    if path.extension().and_then(|s| s.to_str()) == Some("ovb") {
        let result = credpivot_core::read_ovb_file(path)
            .map_err(|_| "无法读取 OVB 或文件过大")
            .and_then(|data| verify_ovb_structure(&data));
        if let Err(message) = result { eprintln!("{message}"); return 1; }
        println!("OVB1 structure OK (not decrypted; use recover to verify restoration)");
        return 0;
    }
    let cfg = if path.is_dir() {
        read_vault_json(path).expect("vault")
    } else {
        parse_config(&fs::read_to_string(path).expect("read")).expect("cpvc")
    };
    let pw = rpassword::prompt_password("主密码: ").expect("tty");
    let vmk = cfg.unlock_master(&pw).expect("unlock");
    cfg.verify_mac(&*vmk).expect("mac");
    println!("CPVC1 MAC OK");
    0
}

fn cmd_unlock_test(vault_dir: &PathBuf) -> i32 {
    let cfg = read_vault_json(vault_dir).expect("vault");
    let pw = rpassword::prompt_password("主密码: ").expect("tty");
    let _vmk = cfg.unlock_master(&pw).expect("unlock");
    println!("unlock OK");
    0
}

fn cmd_init(target_dir: &PathBuf) -> i32 {
    let pw = rpassword::prompt_password("新主密码: ").expect("tty");
    if let Err(error) = validate_new_master_password(&pw) {
        eprintln!("{error}");
        return 1;
    }
    let material = match bootstrap_vault_dir(target_dir, &pw) {
        Ok(material) => material,
        Err(credpivot_core::CoreError::VaultTargetParentPermission) => {
            eprintln!("创建保险库需要在父目录中创建和替换目录，请选择父目录可写、且允许替换的空目录。");
            return 1;
        }
        Err(error) => {
            eprintln!("创建保险库失败：{error}");
            return 1;
        }
    };
    println!("vault_id={}", material.config.vault_id);
    println!("recovery_key={}", material.recovery_display);
    0
}

fn cmd_export_ovb(vault_dir: &PathBuf, output: &PathBuf) -> i32 {
    let pw = rpassword::prompt_password("主密码: ").expect("tty");
    let bytes = export_ovb_from_dir(vault_dir, &pw).expect("export");
    credpivot_core::write_file_atomic(output, &bytes).expect("write ovb");
    println!("wrote {}", output.display());
    0
}

fn cmd_recover(ovb: &PathBuf, target_dir: &PathBuf, recovery: bool) -> i32 {
    let data = credpivot_core::read_ovb_file(ovb).expect("read ovb");
    if recovery {
        let display = rpassword::prompt_password("恢复密钥: ").expect("tty");
        let bytes = parse_recovery_display(display.trim()).expect("recovery key");
        let mut secret = [0u8; 32];
        secret.copy_from_slice(&bytes);
        recover_ovb_to_dir(&data, target_dir, RecoveryUnlock::RecoverySecret(secret)).expect("recover");
    } else {
        let pw = rpassword::prompt_password("主密码: ").expect("tty");
        recover_ovb_to_dir(&data, target_dir, RecoveryUnlock::MasterPassword(pw)).expect("recover");
    }
    println!("recovered to {}", target_dir.display());
    0
}

fn hex_encode(bytes: impl AsRef<[u8]>) -> String {
    bytes
        .as_ref()
        .iter()
        .map(|b| format!("{:02x}", b))
        .collect()
}

fn cmd_export_json(vault_dir: &PathBuf, output: &PathBuf) -> i32 {
    use std::io::Write;
    let outcome = (|| -> Result<(), Box<dyn std::error::Error>> {
        eprintln!("明文导出包含密码、MFA 密钥、SSH 私钥、通行密钥私钥和回收站内容，请妥善保管。");
        let password = rpassword::prompt_password("主密码: ")?;
        let cfg = read_vault_json(vault_dir)?;
        let vmk = cfg.unlock_master(&password)?;
        let db = credpivot_core::VaultDatabase::open(vault_dir, &vmk)?;
        let json = credpivot_core::export_logical_json(db.conn())?;
        let mut options = fs::OpenOptions::new();
        options.write(true).create_new(true);
        #[cfg(unix)] { use std::os::unix::fs::OpenOptionsExt; options.mode(0o600); }
        let mut file = options.open(output)?;
        if let Err(error) = file.write_all(json.as_bytes()).and_then(|_| file.sync_all()) {
            let _ = fs::remove_file(output);
            return Err(error.into());
        }
        println!("已导出: {}", output.display());
        Ok(())
    })();
    match outcome { Ok(()) => 0, Err(_) => { eprintln!("导出失败，请检查主密码、保险库和输出路径（不会覆盖已有文件）。"); 1 } }
}
