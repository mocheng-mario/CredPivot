use super::*;
use std::{os::unix::fs::symlink, process::Command};

#[test]
fn startup_reclaims_abandoned_trials_but_preserves_live_or_unowned_material() {
    const CHILD: &str = "CREDPIVOT_TEST_REHEARSAL_CHILD";
    if let Some(root) = std::env::var_os(CHILD) {
        let root = PathBuf::from(root);
        assert!(root.join("test-owner").is_file());
        let work = Work::new(&root.join("cache"), &root.join("synthetic-active")).unwrap();
        fs::create_dir(work.path().join("vault")).unwrap();
        fs::write(
            work.path().join("vault/vault.db"),
            b"synthetic restored fixture",
        )
        .unwrap();
        // Process exit bypasses all Rust destructors and releases the kernel flock, like force quit.
        std::process::exit(0);
    }
    let temp = tempfile::tempdir().unwrap();
    let root = temp.path();
    fs::write(root.join("test-owner"), b"fixture").unwrap();
    let active = root.join("synthetic-active");
    let cache = root.join("cache");
    fs::create_dir(&active).unwrap();
    fs::create_dir(&cache).unwrap();
    let active_data = active.join("vault.db");
    fs::write(&active_data, b"original").unwrap();
    let outcome=Command::new(std::env::current_exe().unwrap()).args(["--exact",
        "rehearsal_scratch::tests::startup_reclaims_abandoned_trials_but_preserves_live_or_unowned_material"])
        .env(CHILD,root).status().unwrap();
    assert!(outcome.success());
    let space = cache.join(SPACE);
    assert_eq!(fs::read_dir(&space).unwrap().count(), 2);
    let unrelated = space.join(format!("run-{}", Uuid::new_v4()));
    fs::create_dir(&unrelated).unwrap();
    fs::write(unrelated.join("real.ovb"), b"leave").unwrap();
    let alias = space.join(format!("{MARK}{}", Uuid::new_v4()));
    symlink(&active_data, &alias).unwrap();
    let legacy = cache.join("credpivot-rehearsal-unowned");
    fs::create_dir(&legacy).unwrap();
    sweep(&cache, &active).unwrap();
    assert_eq!(fs::read_dir(&space).unwrap().count(), 2);
    assert!(alias.is_symlink() && legacy.is_dir());
    assert_eq!(fs::read(unrelated.join("real.ovb")).unwrap(), b"leave");
    let work = Work::new(&cache, &active).unwrap();
    fs::create_dir(work.path().join("vault")).unwrap();
    symlink(&active, work.path().join("vault/other")).unwrap();
    sweep(&cache, &active).unwrap();
    assert!(work.path().join("vault").is_dir());
    assert!(Work::new(&cache, &active).is_err());
    work.close().unwrap();
    assert_eq!(fs::read(active_data).unwrap(), b"original");
    // Even a receipted directory is not authority to erase a formal backup placed inside it.
    let extra = Work::new(&cache, &active).unwrap();
    fs::create_dir(extra.path().join("vault")).unwrap();
    let protected = extra.path().join("vault/keep.OVB");
    fs::write(&protected, b"synthetic backup").unwrap();
    assert!(extra.close().is_err());
    assert!(sweep(&cache, &active).is_err());
    assert_eq!(fs::read(&protected).unwrap(), b"synthetic backup");
    fs::remove_file(protected).unwrap();
    sweep(&cache, &active).unwrap();
}

#[test]
fn reserved_workspace_never_overlaps_the_active_vault_or_follows_a_namespace_link() {
    let tmp = tempfile::tempdir().unwrap();
    let cache = tmp.path().join("cache");
    let active = tmp.path().join("vault");
    fs::create_dir(&active).unwrap();
    fs::create_dir(&cache).unwrap();
    symlink(&active, cache.join(SPACE)).unwrap();
    assert!(sweep(&cache, &active).is_err() && Work::new(&cache, &active).is_err());
    assert_eq!(fs::read_dir(&active).unwrap().count(), 0);
    assert!(Work::new(&active, &active).is_err());
}
