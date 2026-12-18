use super::*;
use std::os::unix::fs::PermissionsExt;

#[test]
fn concurrent_ciphertext_files_keep_separate_ownership_and_one_namespace_lease(){
    let root=tempfile::tempdir().unwrap();
    let cache=root.path().join("cache"); let active=root.path().join("active");
    fs::create_dir(&cache).unwrap(); fs::create_dir(&active).unwrap();
    let first=Work::new_cloud(&cache,&active).unwrap();
    let second=first.sibling_cloud(&active).unwrap();
    let first_path=first.path().to_owned(); let second_path=second.path().to_owned();
    assert_ne!(first_path,second_path);
    assert_eq!(fs::metadata(second_path.join("ciphertext")).unwrap().permissions().mode()&0o777,0o600);
    first.close().unwrap();
    assert!(!first_path.exists()); assert!(second_path.join("ciphertext").exists());
    // Releasing one download must not unlock/sweep another pending upload.
    assert!(Work::new_cloud(&cache,&active).is_err());
    second.close().unwrap();
    assert!(!second_path.exists());
    Work::new_cloud(&cache,&active).unwrap().close().unwrap();
}
use std::{os::unix::fs::symlink,process::{Command,Stdio},thread,time::{Duration,Instant}};
#[test]
fn cloud_ciphertext_sweep_requires_ownership_and_a_dead_process() {
    const CHILD:&str="CREDPIVOT_TEST_PRIVATE_CLOUD_SCRATCH";
    if let Some(p)=std::env::var_os(CHILD) {
        let p=PathBuf::from(p);assert_eq!(fs::read(p.join("test-owner")).unwrap(),b"synthetic");
        let w=Work::new_cloud(&p.join("cache"),&p.join("vault")).unwrap();
        fs::write(w.path().join("ciphertext"),b"encrypted synthetic").unwrap();
        fs::write(p.join("ready"),w.path().to_str().unwrap()).unwrap();
        let mut one=[0];let _=std::io::stdin().read(&mut one);drop(w);return
    }
    let temp=tempfile::tempdir().unwrap();let root=temp.path();let cache=root.join("cache");let active=root.join("vault");
    fs::create_dir(&cache).unwrap();fs::create_dir(&active).unwrap();fs::write(root.join("test-owner"),b"synthetic").unwrap();
    let user_file=active.join("selected.ovb");fs::write(&user_file,b"selected by the user").unwrap();
    let legacy=cache.join("onedrive-backup-old");fs::create_dir(&legacy).unwrap();fs::write(legacy.join("backup.ovb"),b"old").unwrap();
    let mut c=Command::new(std::env::current_exe().unwrap()).args(["--exact","rehearsal_scratch::cloud_tests::cloud_ciphertext_sweep_requires_ownership_and_a_dead_process","--nocapture"])
      .env(CHILD,root).stdin(Stdio::piped()).stdout(Stdio::null()).spawn().unwrap();
    let t=Instant::now();let path=loop{if let Ok(v)=fs::read_to_string(root.join("ready")){if !v.is_empty(){break PathBuf::from(v);}}
      assert!(t.elapsed()<Duration::from_secs(10));thread::sleep(Duration::from_millis(5));};
    sweep_cloud(&cache,&active).unwrap();assert!(Work::new_cloud(&cache,&active).is_err());
    assert_eq!(fs::read(path.join("ciphertext")).unwrap(),b"encrypted synthetic");
    c.kill().unwrap();c.wait().unwrap();sweep_cloud(&cache,&active).unwrap();assert!(!path.exists());
    // An otherwise valid receipt does not authorize deleting links, unrelated entries or user exports.
    let w=Work::new_cloud(&cache,&active).unwrap();let private=w.path().join("ciphertext");
    fs::remove_file(&private).unwrap();symlink(&user_file,&private).unwrap();
    assert!(w.close().is_err());assert!(sweep_cloud(&cache,&active).is_err());assert!(private.is_symlink());
    fs::remove_file(&private).unwrap();sweep_cloud(&cache,&active).unwrap();
    let w=Work::new_cloud(&cache,&active).unwrap();let other=w.path().join("user.ovb");fs::write(&other,b"unrelated").unwrap();
    assert!(w.close().is_err());assert!(other.exists());fs::remove_file(&other).unwrap();sweep_cloud(&cache,&active).unwrap();
    let space=cache.join(Kind::Cloud.space());fs::remove_dir(space.clone()).unwrap();symlink(&active,&space).unwrap();
    assert!(sweep_cloud(&cache,&active).is_err());assert!(space.is_symlink());
    assert_eq!(fs::read(user_file).unwrap(),b"selected by the user");assert_eq!(fs::read(legacy.join("backup.ovb")).unwrap(),b"old");
}
