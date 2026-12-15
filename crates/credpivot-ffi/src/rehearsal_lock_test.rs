use super::*;
use serde_json::{json, Value};
use std::{
    fs,
    os::unix::fs::DirBuilderExt,
    path::PathBuf,
    process::Command,
    sync::mpsc,
    thread,
    time::{Duration, SystemTime, UNIX_EPOCH},
};

fn request(input: Value) -> Value {
    let body = CString::new(input.to_string()).unwrap();
    let ptr = credpivot_agent_request_json(body.as_ptr());
    assert!(!ptr.is_null());
    let response = unsafe { CStr::from_ptr(ptr) }.to_bytes().to_vec();
    credpivot_string_free(ptr);
    serde_json::from_slice(&response).unwrap()
}

#[test]
fn lock_reaches_the_vault_while_a_rehearsal_owns_a_worker() {
    const MODE: &str = "CREDPIVOT_TEST_FFI_REHEARSAL_HOME";
    let Some(path) = std::env::var_os(MODE) else {
        // AF_UNIX limits the socket path: use a new short, mode-0700 directory, never the user's HOME.
        let root = PathBuf::from("/tmp").join(format!(
            "cp-lock-{}-{}",
            std::process::id(),
            SystemTime::now()
                .duration_since(UNIX_EPOCH)
                .unwrap()
                .as_nanos()
        ));
        fs::DirBuilder::new().mode(0o700).create(&root).unwrap();
        fs::write(root.join("synthetic-ffi-test"), b"synthetic only").unwrap();
        let output = Command::new(std::env::current_exe().unwrap())
            .args([
                "--exact",
                "rehearsal_lock_test::lock_reaches_the_vault_while_a_rehearsal_owns_a_worker",
                "--nocapture",
            ])
            .env(MODE, &root)
            .env("HOME", &root)
            .env("TMPDIR", &root)
            .env("CREDPIVOT_VAULT_DIR", root.join("synthetic"))
            .output();
        fs::remove_dir_all(&root).unwrap();
        let output = output.unwrap();
        assert!(
            output.status.success(),
            "{}",
            String::from_utf8_lossy(&output.stderr)
        );
        return;
    };
    let root = PathBuf::from(path);
    assert_eq!(root.parent(), Some(std::path::Path::new("/tmp")));
    assert!(root
        .file_name()
        .unwrap()
        .to_string_lossy()
        .starts_with("cp-lock-"));
    assert_eq!(
        fs::read(root.join("synthetic-ffi-test")).unwrap(),
        b"synthetic only"
    );
    assert_eq!(std::env::var_os("HOME").unwrap(), root);
    assert_eq!(credpivot_agent_start(), 0);
    let password = "Synthetic rehearsal 42!";
    assert_eq!(
        request(json!({"type":"vault_create","password":password}))["type"],
        "ok"
    );
    let status = request(json!({"type":"status"}));
    assert_eq!(status["payload"]["unlocked"], true);
    let generation = status["payload"]["vault_lock_generation"].as_u64().unwrap();
    let req: AgentRequest = serde_json::from_value(
        json!({"type":"vault_rehearse_ovb","ovb_path":root.join("selected.ovb"),
       "vault_lock_generation":generation,"credential":{"master_password":password}}),
    )
    .unwrap();
    assert!(req.uses_concurrent_app_worker());
    let (entered, ready) = mpsc::channel();
    let (resume, paused) = mpsc::channel();
    let worker = thread::spawn(move || {
        with_app_worker(|runtime, state| {
            // Deterministic contested worker, not a wall-clock race against Argon2 on a fast device.
            entered.send(()).unwrap();
            paused.recv_timeout(Duration::from_secs(10)).unwrap();
            runtime.block_on(call_in_process(&state, req))
        })
        .unwrap()
    });
    ready.recv_timeout(Duration::from_secs(5)).unwrap();
    let (locked, completed) = mpsc::channel();
    let lock = thread::spawn(move || {
        let answer = request(json!({"type":"lock"}));
        let erased = with_app_worker(|r, s| {
            r.block_on(async {
                let vault = s.lock().await.vault.clone();
                let v = vault.lock().await;
                assert_eq!(format!("{v:?}"), "VaultSession([REDACTED])");
                !v.unlocked && v.vmk.is_none() && v.db.is_none()
            })
        })
        .unwrap();
        locked.send(answer["type"] == "ok" && erased).unwrap();
    });
    assert!(
        completed.recv_timeout(Duration::from_secs(5)).unwrap(),
        "actual lock must not wait for rehearsal"
    );
    lock.join().unwrap();
    assert_eq!(
        request(json!({"type":"unlock_password","password":password}))["type"],
        "ok"
    );
    resume.send(()).unwrap();
    let stale = serde_json::to_value(worker.join().unwrap()).unwrap();
    assert_eq!(stale["code"], "rehearsal_cancelled");
    assert_eq!(
        request(json!({"type":"status"}))["payload"]["unlocked"],
        true
    );
    assert_eq!(credpivot_agent_stop(), 0);
}
