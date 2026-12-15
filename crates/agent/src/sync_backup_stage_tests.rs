use super::*;
use serde_json::{json,Value};
use std::path::PathBuf;

const PW:&str="synthetic-prewrite-password";
fn req(v:&mut VaultSession,body:Value)->Result<Value>{
    crate::sync::handle(v,serde_json::from_value(body).unwrap())
}
fn step(v:&mut VaultSession,kind:&str,id:&Value,ticket:Option<&str>)->Result<Value>{
    req(v,json!({"type":kind,"plan_id":id,"host_name":"Synthetic","backup_ticket":ticket}))
}
fn fp(v:&VaultSession)->String{
    sync::fingerprint(&sync::capture(v.db.as_ref().unwrap().conn()).unwrap()).unwrap()
}
fn backup_count(v:&VaultSession)->usize{
    std::fs::read_dir(v.vault_dir.join("sync-backups")).into_iter().flatten().filter_map(|x|x.ok())
        .filter(|e|e.path().extension().is_some_and(|ext|ext=="ovb")).count()
}
fn prepare(v:&mut VaultSession,loc:&str,revision:&Value)->Value{
    req(v,json!({"type":"sync_prepare","location":loc,"head":revision["head"],
        "remote_ovb":revision["ovb"],"remote_password":""})).unwrap()["plan_id"].clone()
}
#[test]
fn separates_local_upload_remote_backup_failure_tampering_and_late_writes(){
    let name="sync_backup_stage::tests::separates_local_upload_remote_backup_failure_tampering_and_late_writes";
    const VAR:&str="CREDPIVOT_SYNTHETIC_STAGES_HOME";
    if std::env::var_os(VAR).is_none(){
        let tmp=tempfile::tempdir().unwrap();
        let out=std::process::Command::new(std::env::current_exe().unwrap()).arg("--exact").arg(name)
            .env(VAR,tmp.path()).env("HOME",tmp.path()).env("CREDPIVOT_VAULT_DIR",tmp.path().join("seed")).status().unwrap();
        assert!(out.success());return;
    }
    let home=PathBuf::from(std::env::var_os(VAR).unwrap());
    assert_eq!(std::env::var_os("HOME").unwrap(),home.as_os_str());
    let mut first=VaultSession::new_at(home.join("seed"));first.create_vault(PW,None).unwrap();
    first.grant_sensitive_auth();
    let loc=hex::encode(Sha256::digest(b"local-only-prewrite-fixture"));
    let mut a=credpivot_core::read_app_settings().unwrap();
    a.webdav=serde_json::from_value(json!({"root":"https://example.invalid/v/","provider":"custom","server_url":"https://example.invalid/",
        "username":"test","directory":"v","location":loc,"automatic":true,"interval_seconds":300})).unwrap();
    credpivot_core::write_app_settings(&a).unwrap();
    let id=req(&mut first,json!({"type":"sync_prepare","location":loc,"strategy":"local","remote_password":""})).unwrap()["plan_id"].clone();
    let base=step(&mut first,"sync_apply",&id,None).unwrap();
    assert_eq!(base["backup_kind"],"ovb");
    assert!(Path::new(base["backup_path"].as_str().unwrap()).is_file());
    req(&mut first,json!({"type":"sync_acknowledge","location":loc,"head":base["head"]})).unwrap();
    let copy=|name:&str|{
        let p=home.join(name);credpivot_core::copy_vault_for_migration(&first.vault_dir,&p,first.vmk.as_ref().unwrap()).unwrap();
        let mut v=VaultSession::new_at(p);v.unlock_password(PW).unwrap();v.grant_sensitive_auth();v
    };
    let mut writer=copy("writer");let mut reader=copy("reader");let mut relock=copy("lock-cycle");
    writer.db.as_ref().unwrap().insert_login("https://example.invalid/fake","fixture","not-real").unwrap();
    let fp_local=fp(&writer);let count=backup_count(&writer);
    let points=|v:&VaultSession|credpivot_core::list_restore_points(&v.vault_dir).unwrap().len();
    let writer_points=points(&writer);
    let outbound=prepare(&mut writer,&loc,&base);
    let pure=step(&mut writer,"sync_backup_for_plan",&outbound,None).unwrap();
    assert_eq!(pure["backup_required"],false);
    assert_eq!(backup_count(&writer),count);
    let released=step(&mut writer,"sync_apply_prepared",&outbound,pure["backup_ticket"].as_str()).unwrap();
    assert_eq!(released["changed"],false);assert!(released["head"].is_object());assert!(released["ovb"].is_string());
    assert_eq!(fp(&writer),fp_local);assert_eq!(backup_count(&writer),count);
    assert!(step(&mut writer,"sync_apply_prepared",&outbound,pure["backup_ticket"].as_str()).is_err());
    assert_eq!(points(&writer),writer_points);
    let inbound=prepare(&mut reader,&loc,&released);let old=fp(&reader);let portable_count=backup_count(&reader);
    let managed=reader.vault_dir.join(credpivot_core::RESTORE_POINTS_DIR);let aside=home.join("test-old-backups");
    if managed.exists(){std::fs::rename(&managed,&aside).unwrap();}
    std::fs::write(&managed,b"fixture preventing directory creation").unwrap();
    assert!(step(&mut reader,"sync_backup_for_plan",&inbound,None).is_err());assert_eq!(fp(&reader),old);
    std::fs::remove_file(&managed).unwrap();if aside.exists(){std::fs::rename(aside,&managed).unwrap();}
    let checked=step(&mut reader,"sync_backup_for_plan",&inbound,None).unwrap();
    assert_eq!(checked["backup_required"],true);
    assert_eq!(checked["backup_kind"],"restore_point");
    let saved=PathBuf::from(checked["backup_path"].as_str().unwrap());
    assert!(saved.is_dir());let selected=saved.file_name().unwrap().to_str().unwrap().parse::<i64>().unwrap();
    let inventory=reader.list_restore_points().unwrap();
    assert!(inventory.iter().any(|v|v["created_at_ms"]==selected && v["pre_sync"]==true));
    assert_eq!(checked["backup_usage"]["count"].as_u64(),Some(points(&reader) as u64));
    assert!(checked["backup_usage"]["bytes"].as_u64().unwrap()>0);
    assert_eq!(backup_count(&reader),portable_count);
    assert_eq!(fp(&reader),old);let after_backup=points(&reader);
    assert_eq!(step(&mut reader,"sync_backup_for_plan",&inbound,None).unwrap(),checked);
    assert_eq!(points(&reader),after_backup);
    assert!(step(&mut reader,"sync_apply_prepared",&inbound,Some("wrong-test-ticket")).is_err());
    // Changed artifact cannot be used in spite of the same plan and unchanged DB.
    let db_file=saved.join(credpivot_core::DB_FILENAME);
    let keep=home.join("held-synthetic-db");std::fs::rename(&db_file,&keep).unwrap();
    std::fs::write(&db_file,b"synthetic unusable artifact").unwrap();
    assert!(step(&mut reader,"sync_apply_prepared",&inbound,checked["backup_ticket"].as_str()).is_err());
    assert_eq!(fp(&reader),old);std::fs::remove_file(&db_file).unwrap();std::fs::rename(&keep,&db_file).unwrap();
    let c=step(&mut reader,"sync_backup_for_plan",&inbound,None).unwrap();
    let another=credpivot_core::VaultDatabase::open(&reader.vault_dir,reader.vmk.as_ref().unwrap()).unwrap();
    another.conn().execute("INSERT INTO sync_state(key,value) VALUES('fixture_change','true')",[]).unwrap();
    assert!(step(&mut reader,"sync_apply_prepared",&inbound,c["backup_ticket"].as_str()).is_err());
    assert_eq!(fp(&reader),old);drop(another);
    let c=step(&mut reader,"sync_backup_for_plan",&inbound,None).unwrap();
    let n=points(&reader);
    let applied=step(&mut reader,"sync_apply_prepared",&inbound,c["backup_ticket"].as_str()).unwrap();
    assert_eq!(applied["changed"],true);assert_eq!(applied["no_upload"],true);assert_eq!(points(&reader),n); assert_eq!(backup_count(&reader),portable_count);
    assert_ne!(fp(&reader),old);
    let path=Path::new(applied["backup_path"].as_str().unwrap());
    let ts=path.file_name().unwrap().to_str().unwrap().parse().unwrap();let restored=home.join("restored-original");
    reader.verify_restore_point(ts,None).unwrap();
    reader.recover_restore_point(ts,restored.to_str().unwrap(),None).unwrap();
    let restored=credpivot_core::VaultDatabase::open(&restored,reader.vmk.as_ref().unwrap()).unwrap();
    assert_eq!(sync::fingerprint(&sync::capture(restored.conn()).unwrap()).unwrap(),old);
    // A valid but unusually whitespace-formatted synthetic config exceeds only the extra
    // in-process fingerprint budget; an ordinary scheduled point must remain recoverable.
    let mut independent=copy("periodic-alone");let cfg=independent.vault_dir.join("vault.json");
    let mut body=std::fs::read(&cfg).unwrap();body.resize(1024*1024+5,b' ');std::fs::write(&cfg,body).unwrap();
    let db=independent.db.as_ref().unwrap().conn();
    db.execute("INSERT OR REPLACE INTO vault_settings VALUES('restore_dirty','1'),('restore_last_created_ms','0')",[]).unwrap();
    let n=points(&independent);independent.try_restore_point_if_due().unwrap();
    assert_eq!(points(&independent),n+1);assert!(independent.latest_checkpoint.is_none());
    let entry=independent.list_restore_points().unwrap().remove(0);
    let ts=entry["created_at_ms"].as_i64().unwrap();independent.verify_restore_point(ts,None).unwrap();
    let blocked_plan=prepare(&mut independent,&loc,&released);
    assert!(step(&mut independent,"sync_backup_for_plan",&blocked_plan,None).is_err());
    assert_eq!(points(&independent),n+1); // No unverified pre-write point or apply.

    let id=prepare(&mut relock,&loc,&released);
    let c=step(&mut relock,"sync_backup_for_plan",&id,None).unwrap();
    relock.lock();relock.unlock_password(PW).unwrap();relock.grant_sensitive_auth();
    assert!(step(&mut relock,"sync_apply_prepared",&id,c["backup_ticket"].as_str()).is_err());
    let new_id=prepare(&mut relock,&loc,&released);
    assert!(step(&mut relock,"sync_apply_prepared",&new_id,c["backup_ticket"].as_str()).is_err());
    // An existing verified, due periodic point with exactly the same preimage is relabelled.
    // After the actual write the new state stays dirty, but isn't checkpointed a second time immediately.
    let dir=relock.vault_dir.clone();
    let count_points=||credpivot_core::list_restore_points(&dir).unwrap().len();
    let start_points=count_points();
    let db=relock.db.as_ref().unwrap().conn();
    db.execute("INSERT OR REPLACE INTO vault_settings(key,value) VALUES('restore_dirty','1'),('restore_last_created_ms','0')",[]).unwrap();
    assert!(credpivot_core::should_create_restore_point(db));
    relock.try_restore_point_if_due().unwrap();
    assert_eq!(count_points(),start_points+1);
    let periodic_path=relock.latest_checkpoint.as_ref().unwrap().path.clone();
    assert!(!Path::new(&periodic_path).join(credpivot_core::PRE_SYNC_MARKER).exists());
    let vault=std::sync::Arc::new(tokio::sync::Mutex::new(relock));
    let state=std::sync::Arc::new(tokio::sync::Mutex::new(crate::ipc::IpcState{
        vault:vault.clone(),pending_fills:Default::default(),pending_ssh_sessions:Default::default(),
        peer_auth:Default::default(),extension_gates:Default::default(),extension_gate_pending_session:None,shutting_down:false}));
    let rt=tokio::runtime::Runtime::new().unwrap();let gen=crate::paths::read_vault_lock_generation();
    let invoke=|kind:&str,t:Option<&str>|{
        let envelope=json!({"type":"sync_session_work","generation":gen,"request":{
            "type":kind,"plan_id":new_id,"host_name":"Synthetic","backup_ticket":t}});
        serde_json::to_value(rt.block_on(crate::call_in_process(&state,serde_json::from_value(envelope).unwrap()))).unwrap()
    };
    let before=invoke("sync_backup_for_plan",None);assert_eq!(before["type"],"ok","{:?}",before["message"]);
    assert_eq!(before["payload"]["backup_required"],true);assert_eq!(count_points(),start_points+1);
    assert_eq!(before["payload"]["backup_path"],periodic_path);
    assert!(Path::new(&periodic_path).join(credpivot_core::PRE_SYNC_MARKER).is_file());
    rt.block_on(async {assert!(!credpivot_core::should_create_restore_point(vault.lock().await.db.as_ref().unwrap().conn()));});
    let after=invoke("sync_apply_prepared",before["payload"]["backup_ticket"].as_str());
    assert_eq!(after["type"],"ok","{:?}",after["message"]);assert_eq!(after["payload"]["changed"],true);
    assert_eq!(count_points(),start_points+1);
    rt.block_on(async {
        let mut v=vault.lock().await;
        let conn=v.db.as_ref().unwrap().conn();
        assert_eq!(conn.query_row("SELECT value FROM vault_settings WHERE key='restore_dirty'",[],|r|r.get::<_,String>(0)).unwrap(),"1");
        assert!(!credpivot_core::should_create_restore_point(conn));
        conn.execute("UPDATE vault_settings SET value='0' WHERE key='restore_last_created_ms'",[]).unwrap();
        assert!(credpivot_core::should_create_restore_point(conn));
        v.try_restore_point_if_due().unwrap();
        assert!(!credpivot_core::should_create_restore_point(v.db.as_ref().unwrap().conn()));
    });
    assert_eq!(count_points(),start_points+2);

    // An actual password-slot transition remains portable: recover the protected old control
    // using its original password after the writer publishes an authenticated successor.
    const NEW:&str="synthetic-next-master-password";
    let mut rotation=copy("password-writer");let mut recipient=copy("password-recipient");
    rotation.change_password(PW,NEW).unwrap();rotation.grant_sensitive_auth();
    let id=prepare(&mut rotation,&loc,&base);
    let updated=step(&mut rotation,"sync_apply",&id,None).unwrap();
    let cfg=credpivot_core::read_vault_json(&recipient.vault_dir).unwrap();
    let preview=req(&mut recipient,json!({"type":"sync_prepare","location":loc,"head":updated["head"],
        "remote_ovb":updated["ovb"],"remote_password":NEW})).unwrap();
    assert_eq!(preview["password_updated"],true);recipient.grant_sensitive_auth();
    let backed=step(&mut recipient,"sync_backup_for_plan",&preview["plan_id"],None).unwrap();
    assert_eq!(backed["backup_required"],true);assert_eq!(backed["backup_kind"],"ovb");
    let path=Path::new(backed["backup_path"].as_str().unwrap());
    let prior=home.join("control-before-change");credpivot_core::recover_ovb_to_dir(&std::fs::read(path).unwrap(),&prior,
        credpivot_core::RecoveryUnlock::MasterPassword(PW.into())).unwrap();
    assert_eq!(sync::control_hash(&credpivot_core::read_vault_json(&prior).unwrap()).unwrap(),sync::control_hash(&cfg).unwrap());
}
