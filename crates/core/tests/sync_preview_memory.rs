use credpivot_core::{create_vault_config, initialize_schema, insert_login_credential, sync};
use rusqlite::Connection;
use serde_json::json;
use std::alloc::{GlobalAlloc, Layout, System};
use std::sync::atomic::{AtomicBool, AtomicUsize, Ordering::Relaxed};
use std::sync::Arc;
use std::time::{Duration, Instant};

// This allocator belongs only to this test executable. It counts requested Rust heap
// bytes, not SQLite/native allocations or allocator capacity; task_info covers those.
struct CountingAllocator;
static LIVE: AtomicUsize = AtomicUsize::new(0);
static PEAK: AtomicUsize = AtomicUsize::new(0);
static ALLOCATED: AtomicUsize = AtomicUsize::new(0);

fn allocated(size: usize) {
    let live = LIVE.fetch_add(size, Relaxed) + size;
    PEAK.fetch_max(live, Relaxed);
    ALLOCATED.fetch_add(size, Relaxed);
}
unsafe impl GlobalAlloc for CountingAllocator {
    unsafe fn alloc(&self, layout: Layout) -> *mut u8 {
        let ptr = System.alloc(layout);
        if !ptr.is_null() { allocated(layout.size()); }
        ptr
    }
    unsafe fn alloc_zeroed(&self, layout: Layout) -> *mut u8 {
        let ptr = System.alloc_zeroed(layout);
        if !ptr.is_null() { allocated(layout.size()); }
        ptr
    }
    unsafe fn dealloc(&self, ptr: *mut u8, layout: Layout) {
        LIVE.fetch_sub(layout.size(), Relaxed);
        System.dealloc(ptr, layout);
    }
    unsafe fn realloc(&self, ptr: *mut u8, layout: Layout, size: usize) -> *mut u8 {
        let next = System.realloc(ptr, layout, size);
        if !next.is_null() {
            ALLOCATED.fetch_add(size, Relaxed);
            if size >= layout.size() {
                let live = LIVE.fetch_add(size - layout.size(), Relaxed) + size - layout.size();
                PEAK.fetch_max(live, Relaxed);
            } else { LIVE.fetch_sub(layout.size() - size, Relaxed); }
        }
        next
    }
}
#[global_allocator]
static ALLOCATOR: CountingAllocator = CountingAllocator;

#[cfg(target_os = "macos")]
fn process_memory() -> (usize, usize) {
    // TASK_VM_INFO rev1 prefix from mach/task_info.h. A caller may request this
    // prefix without depending on newer SDK fields. Never use lifetime peak fields.
    #[repr(C)]
    struct VmInfo {
        virtual_size: u64,
        region_count: i32,
        page_size: i32,
        resident_size: u64,
        resident_peak: u64,
        counters_before_footprint: [u64; 14],
        phys_footprint: u64,
    }
    unsafe extern "C" {
        static mach_task_self_: u32;
        fn task_info(task: u32, flavor: u32, info: *mut i32, count: *mut u32) -> i32;
    }
    let mut info: VmInfo = unsafe { std::mem::zeroed() };
    let mut count = (std::mem::size_of::<VmInfo>() / 4) as u32;
    let result = unsafe { task_info(mach_task_self_, 22, (&mut info as *mut VmInfo).cast(), &mut count) };
    assert_eq!(result, 0, "TASK_VM_INFO failed");
    assert_eq!(count as usize * 4, std::mem::size_of::<VmInfo>());
    (info.resident_size as usize, info.phys_footprint as usize)
}
#[cfg(not(target_os = "macos"))]
fn process_memory() -> (usize, usize) { (0, 0) }

fn measure<T>(phase: &str, round: usize, work: impl FnOnce() -> T) -> T {
    let active = Arc::new(AtomicBool::new(true));
    let peak_rss = Arc::new(AtomicUsize::new(0));
    let peak_footprint = Arc::new(AtomicUsize::new(0));
    let sampler = {
        let (active, rss, footprint) = (active.clone(), peak_rss.clone(), peak_footprint.clone());
        std::thread::spawn(move || {
            while active.load(Relaxed) {
                let (r, f) = process_memory();
                rss.fetch_max(r, Relaxed);
                footprint.fetch_max(f, Relaxed);
                std::thread::sleep(Duration::from_millis(10));
            }
        })
    };
    let (rss_start, footprint_start) = process_memory();
    let before = LIVE.load(Relaxed);
    PEAK.store(before, Relaxed);
    ALLOCATED.store(0, Relaxed);
    let start = Instant::now();
    let output = work();
    let elapsed = start.elapsed();
    let retained = LIVE.load(Relaxed).saturating_sub(before);
    let heap_peak = PEAK.load(Relaxed).saturating_sub(before);
    let allocated = ALLOCATED.load(Relaxed);
    let (rss_end, footprint_end) = process_memory();
    active.store(false, Relaxed);
    sampler.join().unwrap();
    println!("SYNC_MEMORY {}", json!({
        "phase":phase,"round":round,"elapsed_ms":elapsed.as_secs_f64()*1000.0,
        "rust_peak_added_bytes":heap_peak,"rust_retained_added_bytes":retained,
        "rust_allocated_bytes":allocated,
        "rss_start_bytes":rss_start,"rss_peak_bytes":peak_rss.load(Relaxed).max(rss_start).max(rss_end),"rss_end_bytes":rss_end,
        "footprint_start_bytes":footprint_start,"footprint_peak_bytes":peak_footprint.load(Relaxed).max(footprint_start).max(footprint_end),"footprint_end_bytes":footprint_end
    }));
    output
}

fn fixture(rows: usize, note_bytes: usize) -> (Connection, credpivot_core::NewVaultMaterial, String, sync::Head, Vec<u8>) {
    // Synthetic-only, in-memory SQLite. No app settings, real vault, filesystem or cloud access.
    let conn = Connection::open_in_memory().unwrap();
    initialize_schema(&conn).unwrap();
    let material = create_vault_config("synthetic-memory-fixture").unwrap();
    for index in 0..rows {
        insert_login_credential(&conn, "https://example.invalid", &format!("fixture-{index}"), "synthetic-only").unwrap();
    }
    let details = json!({"notes":"x".repeat(note_bytes)}).to_string();
    conn.execute("UPDATE items SET details_json=?1 WHERE kind='login'", [&details]).unwrap();
    let location = "a".repeat(64);
    let mut initial = sync::prepare(&conn, &material.config, &material.vmk, &location, None, None, Some("local"), "").unwrap();
    initial.finish().unwrap();
    let (head, bytes) = initial.archive().unwrap();
    sync::store_pending(&conn, &initial, &head).unwrap();
    drop(initial);
    sync::acknowledge(&conn, &material.config, &location, &head).unwrap();
    conn.execute("UPDATE items SET title=title || ' changed' WHERE id IN (SELECT item_id FROM login_credentials WHERE username='fixture-0')", []).unwrap();
    (conn, material, location, head, bytes)
}

fn parameter(name: &str, default: usize) -> usize {
    std::env::var(name).map(|s| s.parse().expect("invalid numeric benchmark parameter")).unwrap_or(default)
}

// Opt-in: cargo test -p credpivot-core --test sync_preview_memory --offline --
// --ignored --exact sync_preview_memory --nocapture --test-threads=1
#[test]
#[ignore = "opt-in large synthetic sync memory benchmark"]
fn sync_preview_memory() {
    let rows = parameter("CREDPIVOT_SYNC_BENCH_ROWS", 3000);
    let note_bytes = parameter("CREDPIVOT_SYNC_BENCH_NOTE_BYTES", 17000);
    let rounds = parameter("CREDPIVOT_SYNC_BENCH_ROUNDS", 3);
    assert!((1..=20000).contains(&rows) && rows.saturating_mul(note_bytes) <= 72*1024*1024);
    assert!((1..=10).contains(&rounds));
    let (conn, material, location, head, bytes) = fixture(rows, note_bytes);
    println!("SYNC_FIXTURE {}", json!({"rows":rows,"note_bytes":note_bytes,"ovb_bytes":bytes.len(),"rounds":rounds}));
    for round in 1..=rounds {
        let before = LIVE.load(Relaxed);
        let plan = measure("prepare", round, || sync::prepare(&conn, &material.config, &material.vmk,
            &location, Some(head.clone()), Some(&bytes), None, "").unwrap());
        let preview = measure("preview", round, || plan.preview());
        assert_eq!(preview["changes_total"], 1);
        assert!(plan.conflicts.is_empty());
        assert!(plan.local == plan.result, "unchanged remote must preserve the local edit");
        drop(preview);
        drop(plan);
        let remaining = LIVE.load(Relaxed).saturating_sub(before);
        println!("SYNC_RELEASE {}", json!({"round":round,"rust_remaining_added_bytes":remaining}));
        assert!(remaining < 64*1024, "a completed round retained Rust heap objects");
    }
}

#[test]
fn owned_prepare_matches_borrowed_and_rejects_tampering() {
    let (conn, material, location, head, bytes) = fixture(3, 128);
    let borrowed = sync::prepare(&conn, &material.config, &material.vmk, &location,
        Some(head.clone()), Some(&bytes), None, "").unwrap();
    let owned = sync::prepare_owned(&conn, &material.config, &material.vmk, &location,
        Some(head.clone()), Some(bytes.clone()), None, "").unwrap();
    assert!(borrowed.local == owned.local && borrowed.remote == owned.remote && borrowed.result == owned.result);
    assert_eq!(borrowed.conflicts, owned.conflicts);
    assert_eq!(borrowed.local_fingerprint, sync::fingerprint_connection(&conn).unwrap());
    assert_eq!(borrowed.local_fingerprint, owned.local_fingerprint);
    let mut corrupted = bytes;
    *corrupted.last_mut().unwrap() ^= 1;
    let old = sync::prepare(&conn, &material.config, &material.vmk, &location,
        Some(head.clone()), Some(&corrupted), None, "").err().unwrap();
    let new = sync::prepare_owned(&conn, &material.config, &material.vmk, &location,
        Some(head), Some(corrupted), None, "").err().unwrap();
    assert_eq!(old.to_string(), new.to_string());
}

#[test]
fn preview_fingerprint_and_apply_remain_equivalent() {
    let (conn, material, location, head, bytes) = fixture(3, 128);
    let mut plan = sync::prepare(&conn, &material.config, &material.vmk, &location,
        Some(head.clone()), Some(&bytes), None, "").unwrap();
    let expected = sync::digest(&serde_json::to_vec(&plan.local).unwrap());
    assert_eq!(plan.local_fingerprint, expected);
    assert_eq!(sync::fingerprint(&plan.local).unwrap(), expected);
    assert_eq!(plan.preview()["changes_total"], 1);
    assert_eq!(plan.preview_changes(0, 1)["changes"].as_array().unwrap().len(), 1);
    plan.finish().unwrap();
    assert!(!plan.no_upload);
    assert!(!plan.changes_local());
    let (next, archive) = plan.archive().unwrap();
    let again = sync::prepare(&conn, &material.config, &material.vmk, &location,
        Some(next), Some(&archive), Some("remote"), "").unwrap();
    assert!(plan.result == again.result, "archive round trip changed the resolved document");
    let mut corrupted = bytes;
    *corrupted.last_mut().unwrap() ^= 1;
    assert!(sync::prepare(&conn, &material.config, &material.vmk, &location,
        Some(head), Some(&corrupted), None, "").is_err(), "tampered ciphertext must still be rejected");
}

#[test]
fn same_vault_no_upload_applies_transactionally_without_pending_snapshot() {
    let (conn, material, location, head, bytes) = fixture(3, 128);
    let mut plan = sync::prepare(&conn, &material.config, &material.vmk, &location,
        Some(head.clone()), Some(&bytes), Some("remote"), "").unwrap();
    plan.finish().unwrap();
    assert!(plan.no_upload && plan.changes_local());
    let version = credpivot_core::checkpoint_versions(&conn).unwrap();
    sync::apply_current_guarded(&conn, &plan, Some(version)).unwrap();
    assert_eq!(sync::fingerprint(&sync::capture(&conn).unwrap()).unwrap(), sync::fingerprint(&plan.result).unwrap());
    assert_eq!(conn.query_row("SELECT count(*) FROM sync_state WHERE key='pending'", [], |r| r.get::<_,i64>(0)).unwrap(), 0);
    assert_eq!(sync::binding(&conn).unwrap().unwrap().head, Some(head));
}

#[test]
fn buffered_fingerprint_matches_json_across_buffer_boundaries() {
    for padding in [0, 65535, 65536, 65537, 131072] {
        let text = format!("{}中文\n\"quoted\"\u{0}\\", "x".repeat(padding));
        let wire = json!({"records":{"item:fixture":{"tables":{"items":[
            {"text":text,"integer":u64::MAX,"float":1.25,"null":null,"array":[true,false]}
        ]}}},"tombstones":{}});
        let doc: sync::Document = serde_json::from_value(wire).unwrap();
        assert_eq!(sync::fingerprint(&doc).unwrap(), sync::digest(&serde_json::to_vec(&doc).unwrap()));
    }
}

#[test]
fn shared_records_keep_wire_format_and_detach_on_write() {
    // Sharing is an implementation detail: no reference IDs may enter serialized snapshots.
    let wire = json!({"records":{"item:fixture":{"tables":{"items":[
        {"title":"中文\n\"quoted\"", "updated_at_ms":7, "number":9007199254740991u64}
    ]}}},"tombstones":{"item:deleted":5}});
    let original: sync::Document = serde_json::from_value(wire.clone()).unwrap();
    let mut changed = original.clone();
    assert!(Arc::ptr_eq(&original.records["item:fixture"].tables, &changed.records["item:fixture"].tables));
    assert_eq!(serde_json::to_value(&original).unwrap(), wire);
    assert_eq!(sync::fingerprint(&original).unwrap(), sync::digest(&serde_json::to_vec(&wire).unwrap()));
    let record = changed.records.get_mut("item:fixture").unwrap();
    Arc::make_mut(&mut record.tables).get_mut("items").unwrap()[0]["title"] = json!("changed");
    assert_eq!(serde_json::to_value(&original).unwrap(), wire);
    assert!(!Arc::ptr_eq(&original.records["item:fixture"].tables, &changed.records["item:fixture"].tables));
}

#[test]
fn conflict_resolution_keeps_both_source_snapshots_immutable() {
    let (conn, material, location, head, bytes) = fixture(3, 128);
    let mut plan = sync::prepare(&conn, &material.config, &material.vmk, &location,
        Some(head), Some(&bytes), None, "").unwrap();
    let local_hash = sync::fingerprint(&plan.local).unwrap();
    let remote_hash = sync::fingerprint(&plan.remote).unwrap();
    let changed_key = plan.local.records.iter().find(|(key, record)| plan.remote.records.get(*key) != Some(*record)).unwrap().0.clone();
    let unchanged = plan.local.records.iter().find(|(key, record)| plan.remote.records.get(*key) == Some(*record)).unwrap().0;
    assert!(Arc::ptr_eq(&plan.local.records[unchanged].tables, &plan.remote.records[unchanged].tables));
    assert!(Arc::ptr_eq(&plan.local.records[unchanged].tables, &plan.result.records[unchanged].tables));
    // Force a decision on the differing record, then exercise finish's revision mutation.
    plan.conflicts = vec![changed_key.clone()];
    plan.resolve(std::collections::BTreeMap::from([(changed_key.clone(), "remote".into())])).unwrap();
    plan.finish().unwrap();
    assert!(plan.changes_local());
    assert_eq!(sync::fingerprint(&plan.local).unwrap(), local_hash);
    assert_eq!(sync::fingerprint(&plan.remote).unwrap(), remote_hash);
    assert!(!Arc::ptr_eq(&plan.remote.records[&changed_key].tables, &plan.result.records[&changed_key].tables));
}

#[test]
fn bootstrap_restore_matches_snapshot_recovery_and_keeps_pending_guard() {
    // Compare first-use restoration with the independent ciphertext recovery entry,
    // including controls and the guard that prevents automatic sync before confirmation.
    let (_source, material, location, head, bytes) = fixture(3, 128);
    let reference = tempfile::tempdir().unwrap();
    sync::restore_with_vmk(&bytes, reference.path(), &material.vmk).unwrap();
    let reference_db = credpivot_core::open_database(reference.path(), &material.vmk).unwrap();
    let expected = sync::fingerprint_connection(&reference_db).unwrap();
    let plan = sync::bootstrap_prepare(&location, head.clone(), bytes, "synthetic-memory-fixture").unwrap();
    assert_eq!(plan.preview()["counts"]["login"], 3);
    let restored = tempfile::tempdir().unwrap();
    plan.restore(restored.path()).unwrap();
    let config = credpivot_core::read_vault_json(restored.path()).unwrap();
    assert_eq!(sync::control_hash(&config).unwrap(), sync::control_hash(&material.config).unwrap());
    let db = credpivot_core::open_database(restored.path(), &material.vmk).unwrap();
    assert_eq!(sync::fingerprint_connection(&db).unwrap(), expected);
    let binding = sync::binding(&db).unwrap().unwrap();
    assert_eq!(binding.location, location);
    assert_eq!(binding.head, Some(head.clone()));
    assert_eq!(sync::fingerprint(&binding.baseline).unwrap(), expected);
    assert_eq!(sync::status(&db).unwrap()["connected"], false);
    sync::verify_bootstrap_context(&db, &config, &material.vmk, &location, &head).unwrap();
    assert!(sync::bootstrap_finish(&db, &config, &material.vmk, &"b".repeat(64), &head).is_err());
    assert_eq!(sync::status(&db).unwrap()["connected"], false);
    sync::bootstrap_finish(&db, &config, &material.vmk, &location, &head).unwrap();
    assert_eq!(sync::status(&db).unwrap()["connected"], true);
}

#[test]
fn bootstrap_rejects_wrong_password_corruption_and_untrusted_head() {
    let (_source, material, location, head, bytes) = fixture(1, 128);
    assert!(sync::bootstrap_prepare(&location, head.clone(), bytes.clone(), "wrong-synthetic-password").is_err());
    let mut untrusted = head.clone();
    untrusted.mac = "0".repeat(64);
    assert!(sync::bootstrap_prepare(&location, untrusted, bytes.clone(), "synthetic-memory-fixture").is_err());
    let mut corrupted = bytes;
    *corrupted.last_mut().unwrap() ^= 1;
    assert!(sync::bootstrap_prepare(&location, head, corrupted.clone(), "synthetic-memory-fixture").is_err());
    let target = tempfile::tempdir().unwrap();
    assert!(sync::restore_with_vmk(&corrupted, target.path(), &material.vmk).is_err());
    assert_eq!(std::fs::read_dir(target.path()).unwrap().count(), 0, "authentication failure wrote target files");
}

#[test]
fn snapshot_recovery_rejects_authenticated_invalid_document_before_writing() {
    // A valid AEAD tag is not sufficient: malformed schema/relations must fail
    // before creating the vault files in the shared restoration implementation.
    let (_source, material, _location, _head, bytes) = fixture(1, 128);
    let (header, aad, cipher) = credpivot_core::parse_ovb_with_aad(&bytes).unwrap();
    let plain = credpivot_core::decrypt_snapshot(&material.vmk, &header, &aad, &cipher).unwrap();
    let envelope: serde_json::Value = serde_json::from_slice(&plain).unwrap();
    for bad_schema in [true, false] {
        let mut malformed = envelope.clone();
        if bad_schema {
            malformed["schema_version"] = json!(0);
        } else {
            let key = malformed["document"]["records"].as_object().unwrap().keys()
                .find(|key| key.starts_with("item:")).unwrap().clone();
            malformed["document"]["records"][&key]["tables"]["items"][0]["id"] = json!(uuid::Uuid::new_v4().to_string());
        }
        let encrypted = credpivot_core::build_ovb_file(&material.vmk, &header.vault_id,
            header.slots.clone(), &serde_json::to_vec(&malformed).unwrap()).unwrap();
        let target = tempfile::tempdir().unwrap();
        assert!(sync::restore_with_vmk(&encrypted, target.path(), &material.vmk).is_err());
        assert_eq!(std::fs::read_dir(target.path()).unwrap().count(), 0, "invalid authenticated document wrote target files");
    }
}

#[test]
fn bootstrap_restore_refuses_nonempty_target_without_changing_it() {
    let (_source, _material, location, head, bytes) = fixture(1, 128);
    let plan = sync::bootstrap_prepare(&location, head, bytes, "synthetic-memory-fixture").unwrap();
    let target = tempfile::tempdir().unwrap();
    let marker = target.path().join("existing-data");
    std::fs::write(&marker, b"leave this untouched").unwrap();
    assert!(plan.restore(target.path()).is_err());
    assert_eq!(std::fs::read(&marker).unwrap(), b"leave this untouched");
    assert_eq!(std::fs::read_dir(target.path()).unwrap().count(), 1);
}

#[test]
#[ignore = "opt-in synthetic bootstrap and baseline stage benchmark"]
fn bootstrap_and_baseline_memory() {
    let rows = parameter("CREDPIVOT_SYNC_BENCH_ROWS", 218);
    let note_bytes = parameter("CREDPIVOT_SYNC_BENCH_NOTE_BYTES", 230000);
    let rounds = parameter("CREDPIVOT_SYNC_BENCH_ROUNDS", 3);
    assert!((1..=20000).contains(&rows) && rows.saturating_mul(note_bytes) <= 72*1024*1024);
    assert!((1..=10).contains(&rounds));
    let (source, material, location, head, bytes) = fixture(rows, note_bytes);
    drop(source);
    println!("SYNC_FIXTURE {}", json!({"rows":rows,"note_bytes":note_bytes,"ovb_bytes":bytes.len(),"rounds":rounds,
        "scope":"synthetic core stage timings and Rust allocations; process footprint includes fixture preparation"}));
    for round in 1..=rounds {
        let ciphertext = bytes.clone();
        let plan = measure("bootstrap_prepare", round, || sync::bootstrap_prepare(
            &location, head.clone(), ciphertext, "synthetic-memory-fixture").unwrap());
        assert_eq!(plan.preview()["counts"]["login"], rows);
        let target = tempfile::tempdir().unwrap();
        measure("bootstrap_restore", round, || plan.restore(target.path()).unwrap());
        drop(plan);
        let db = credpivot_core::open_database(target.path(), &material.vmk).unwrap();
        sync::bootstrap_finish(&db, &material.config, &material.vmk, &location, &head).unwrap();
        let mut idle = measure("idle_prepare", round, || sync::prepare(&db, &material.config, &material.vmk,
            &location, Some(head.clone()), Some(&bytes), None, "").unwrap());
        assert!(idle.local == idle.remote && idle.local == idle.result, "restored document differs from authenticated snapshot");
        measure("idle_finish", round, || idle.finish().unwrap());
        assert!(idle.no_upload && !idle.changes_local());
        let version = credpivot_core::checkpoint_versions(&db).unwrap();
        measure("idle_store_current", round, || sync::store_current_guarded(&db, &idle, Some(version)).unwrap());
        assert_eq!(sync::binding(&db).unwrap().unwrap().head, Some(head.clone()));
        drop(idle);
        drop(db);
        target.close().unwrap();
    }
}
