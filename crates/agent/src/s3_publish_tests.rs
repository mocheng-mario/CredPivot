use super::*;
use sha2::{Digest, Sha256};
use std::path::PathBuf;

#[test]
fn s3_protected_publish_keeps_preview_pending_and_active_vault_unchanged() {
    const WORKER: &str = "CREDPIVOT_TEST_S3_PRIVATE_HOME";
    let exe = std::env::current_exe().unwrap();
    if std::env::var_os(WORKER).is_none() {
        let home = tempfile::tempdir().unwrap();
        let status = std::process::Command::new(exe)
            .arg("--exact").arg("sync::s3_publish_tests::s3_protected_publish_keeps_preview_pending_and_active_vault_unchanged")
            .arg("--nocapture").env(WORKER, home.path()).env("HOME",home.path())
            .env("CREDPIVOT_VAULT_DIR",home.path().join("vault")).status().unwrap();
        assert!(status.success());
        return;
    }
    let home = PathBuf::from(std::env::var_os(WORKER).unwrap());
    assert_eq!(std::env::var_os("HOME").as_deref(), Some(home.as_os_str()));
    let path = home.join("vault");
    let mut vault = VaultSession::new_at(path.clone());
    vault
        .create_vault("synthetic-offline-test-password", None)
        .unwrap();
    assert!(vault.unlocked);
    vault.grant_sensitive_auth();
    let location = hex::encode(Sha256::digest(
        b"credpivot:s3:aws:ap-northeast-1:sample.unit:test/vault",
    ));
    let call = |v: &mut VaultSession, x: Value| handle(v, serde_json::from_value(x).unwrap());
    let settings = json!({"channel":"aws","region":"ap-northeast-1","bucket":"sample.unit","prefix":"test/vault","location":location});
    call(
        &mut vault,
        json!({"type":"sync_aws_s3_configure","settings":settings}),
    )
    .unwrap();
    let p = call(
        &mut vault,
        json!({"type":"sync_prepare","location":location,"strategy":"local","remote_password":""}),
    )
    .unwrap();
    let first = call(
        &mut vault,
        json!({"type":"sync_apply","plan_id":p["plan_id"],"host_name":"Test"}),
    )
    .unwrap();
    assert!(first["head"].is_object());
    assert!(first["ovb"].is_string());
    let before = call(&mut vault, json!({"type":"sync_status"})).unwrap();
    assert_eq!(before["pending_upload"], true);
    let control = std::fs::read(path.join("vault.json")).unwrap();
    let snapshot = |v: &VaultSession| {
        sync::fingerprint(&sync::capture(v.db.as_ref().unwrap().conn()).unwrap()).unwrap()
    };
    let fingerprint = snapshot(&vault);
    let backups = || -> Vec<PathBuf> {
        let mut files: Vec<_> = std::fs::read_dir(path.join("sync-backups"))
            .unwrap()
            .map(|e| e.unwrap().path())
            .collect();
        files.sort();
        files
    };
    let previous_backups = backups();
    let preview = call(
        &mut vault,
        json!({"type":"sync_prepare","location":location,"strategy":"local","remote_password":"",
        "head":first["head"],"remote_ovb":first["ovb"]}),
    )
    .unwrap();
    let id = preview["plan_id"].as_str().unwrap();
    vault.grant_sensitive_auth();
    let error = call(
        &mut vault,
        json!({"type":"sync_apply","plan_id":id,"host_name":"Test"}),
    )
    .unwrap_err();
    assert!(matches!(error,AgentError::Vault(ref k) if k=="sync.s3.protectedHead"));
    assert_eq!(vault.sync_plan.as_ref().map(|p| p.id.as_str()), Some(id));
    assert_eq!(
        call(&mut vault, json!({"type":"sync_status"})).unwrap(),
        before
    );
    assert_eq!(control, std::fs::read(path.join("vault.json")).unwrap());
    assert_eq!(snapshot(&vault), fingerprint);
    assert_eq!(backups(), previous_backups);
    assert_eq!(vault.vault_dir, path);
}
