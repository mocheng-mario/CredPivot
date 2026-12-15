use super::*;
use sha2::{Digest,Sha256};
use std::{fs,path::PathBuf,process::Command};

#[test]
fn s3_new_device_restores_verified_pair_without_replacing_an_existing_vault(){
    const WORKER:&str="CREDPIVOT_SYNTHETIC_BOOTSTRAP_HOME";
    if std::env::var_os(WORKER).is_none(){
        let dir=tempfile::tempdir().unwrap();
        let r=Command::new(std::env::current_exe().unwrap())
            .args(["--exact","sync::s3_bootstrap_tests::s3_new_device_restores_verified_pair_without_replacing_an_existing_vault","--nocapture"])
            .env(WORKER,dir.path()).env("HOME",dir.path()).env_remove("CREDPIVOT_VAULT_DIR").status().unwrap();
        assert!(r.success());return;
    }
    let home=PathBuf::from(std::env::var_os(WORKER).unwrap());
    assert_eq!(std::env::var_os("HOME").as_deref(),Some(home.as_os_str()));
    let source_path=home.join("source");let destination=home.join("fresh-device");
    let pw="synthetic-restore-only-password";
    let loc=hex::encode(Sha256::digest(b"credpivot:s3:aws:ap-northeast-1:sample.unit:test/vault"));
    let call=|v:&mut VaultSession,x:Value|handle(v,serde_json::from_value(x).unwrap());
    let cfg=json!({"channel":"aws","region":"ap-northeast-1","bucket":"sample.unit","prefix":"test/vault","location":loc});
    let sender=home.join("separate-source-device");fs::create_dir(&sender).unwrap();std::env::set_var("HOME", &sender);
    let mut source=VaultSession::new_at(source_path.clone());
    let (_,vid,_,_)=source.create_vault(pw,None).unwrap();source.grant_sensitive_auth();
    source.save_credential("https://synthetic.invalid","fixture-user","fixture-password","fixture","",None,None,None,None,None).unwrap();
    let p=call(&mut source,json!({"type":"sync_prepare","location":loc,"strategy":"local","remote_password":""})).unwrap();
    let encrypted=call(&mut source,json!({"type":"sync_apply","plan_id":p["plan_id"],"host_name":"Fixture"})).unwrap();
    let head=encrypted["head"].clone();std::env::set_var("HOME",&home);let mut dest=VaultSession::new_at(destination.clone());
    let prepare=|v:&mut VaultSession,h:&Value,pass:&str|call(v,json!({"type":"sync_bootstrap_prepare","location":loc,"head":h,"remote_ovb":encrypted["ovb"],"password":pass}));
    assert!(prepare(&mut source,&head,pw).is_err()); // existing active vault cannot be overwritten
    assert!(prepare(&mut dest,&head,"synthetic-wrong-password").is_err());
    let mut mismatched=head.clone();mismatched["vault_id"]=json!("00112233-4455-6677-8899-001122334455");
    assert!(prepare(&mut dest,&mismatched,pw).is_err());
    assert!(!destination.exists());assert!(credpivot_core::read_app_settings().unwrap().aws_s3.is_none());
    let preview=prepare(&mut dest,&head,pw).unwrap();
    assert_eq!(preview["vault_id"],vid);assert_eq!(preview["counts"]["login"],1);
    call(&mut dest,json!({"type":"sync_bootstrap_cancel"})).unwrap();
    assert!(call(&mut dest,json!({"type":"sync_bootstrap_activate","plan_id":preview["plan_id"]})).is_err());
    assert!(!destination.exists());
    let preview=prepare(&mut dest,&head,pw).unwrap();
    fs::create_dir_all(&destination).unwrap();fs::write(destination.join("vault.db"),b"pre-existing partial vault").unwrap();
    assert!(call(&mut dest,json!({"type":"sync_bootstrap_activate","plan_id":preview["plan_id"]})).is_err());
    assert_eq!(fs::read(destination.join("vault.db")).unwrap(),b"pre-existing partial vault");
    fs::remove_file(destination.join("vault.db")).unwrap();
    let restored=call(&mut dest,json!({"type":"sync_bootstrap_activate","plan_id":preview["plan_id"]})).unwrap();
    assert_eq!(restored["bootstrap_activated"],true,"{:?}",restored["activation_error"]);assert_eq!(restored["vault_id"],vid);
    assert!(!dest.unlocked);assert!(credpivot_core::read_app_settings().unwrap().aws_s3.is_none());
    dest.unlock_password(pw).unwrap();assert_eq!(dest.list_credentials(None,10,0).unwrap().len(),1);
    let g=restored["vault_lock_generation"].as_u64().unwrap();
    dest.grant_sensitive_auth();
    assert!(call(&mut dest,json!({"type":"sync_aws_s3_configure","settings":cfg,"bootstrap_head":head,"bootstrap_generation":g+1})).is_err());
    assert!(credpivot_core::read_app_settings().unwrap().aws_s3.is_none());
    dest.grant_sensitive_auth();
    call(&mut dest,json!({"type":"sync_aws_s3_configure","settings":cfg,"bootstrap_head":head,"bootstrap_generation":g})).unwrap();
    assert_eq!(call(&mut dest,json!({"type":"sync_status"})).unwrap()["connected"],false);
    call(&mut dest,json!({"type":"sync_bootstrap_finish","location":loc,"head":head})).unwrap();
    let state=call(&mut dest,json!({"type":"sync_status"})).unwrap();
    assert_eq!(state["connected"],true);assert_eq!(state["pending_upload"],false);assert_eq!(state["known_head"],head);
    assert_eq!(source.list_credentials(None,10,0).unwrap().len(),1);
}
