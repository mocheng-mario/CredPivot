use credpivot_core::{sync, CoreError, RecoveryUnlock};
use serde_json::json;
use std::alloc::{GlobalAlloc, Layout, System};
use std::io::{Read, Write};
use sha2::{Digest, Sha256};
use std::sync::{Arc, atomic::{AtomicBool, AtomicUsize, Ordering::Relaxed}};
use std::time::{Duration, Instant};
use zeroize::Zeroizing;

// Standalone on purpose: the exact same harness can compile against the pre-COW
// revision. Counts requested Rust bytes; native SQLite memory is in TASK_VM_INFO.
struct CountingAllocator;
static LIVE: AtomicUsize = AtomicUsize::new(0);
static PEAK: AtomicUsize = AtomicUsize::new(0);
fn allocated(size: usize) { PEAK.fetch_max(LIVE.fetch_add(size, Relaxed) + size, Relaxed); }
unsafe impl GlobalAlloc for CountingAllocator {
    unsafe fn alloc(&self, layout: Layout) -> *mut u8 {
        let p=System.alloc(layout); if !p.is_null(){allocated(layout.size())} p
    }
    unsafe fn alloc_zeroed(&self, layout: Layout) -> *mut u8 {
        let p=System.alloc_zeroed(layout); if !p.is_null(){allocated(layout.size())} p
    }
    unsafe fn dealloc(&self, p:*mut u8, layout:Layout) {
        LIVE.fetch_sub(layout.size(),Relaxed); System.dealloc(p,layout);
    }
    unsafe fn realloc(&self,p:*mut u8,layout:Layout,size:usize)->*mut u8 {
        let next=System.realloc(p,layout,size);
        if !next.is_null() {
            if size>=layout.size(){allocated(size-layout.size());}
            else {LIVE.fetch_sub(layout.size()-size,Relaxed);}
        }
        next
    }
}
#[global_allocator]
static ALLOCATOR: CountingAllocator = CountingAllocator;

#[cfg(target_os="macos")]
fn memory()->(usize,usize) {
    #[repr(C)]
    struct VmInfo { virtual_size:u64, region_count:i32, page_size:i32, resident_size:u64,
        resident_peak:u64, counters_before_footprint:[u64;14], phys_footprint:u64 }
    unsafe extern "C" {
        static mach_task_self_:u32;
        fn task_info(task:u32,flavor:u32,info:*mut i32,count:*mut u32)->i32;
    }
    let mut info:VmInfo=unsafe{std::mem::zeroed()};
    let mut count=(std::mem::size_of::<VmInfo>()/4) as u32;
    assert_eq!(unsafe{task_info(mach_task_self_,22,(&mut info as *mut VmInfo).cast(),&mut count)},0);
    assert_eq!(count as usize*4,std::mem::size_of::<VmInfo>());
    (info.resident_size as usize,info.phys_footprint as usize)
}
#[cfg(not(target_os="macos"))]
fn memory()->(usize,usize){(0,0)}

fn measure<T>(phase:&str,work:impl FnOnce()->T)->T {
    let active=Arc::new(AtomicBool::new(true));
    let rss=Arc::new(AtomicUsize::new(0));
    let footprint=Arc::new(AtomicUsize::new(0));
    let sampler={
        let (active,rss,footprint)=(active.clone(),rss.clone(),footprint.clone());
        std::thread::spawn(move||while active.load(Relaxed){
            let (r,f)=memory(); rss.fetch_max(r,Relaxed); footprint.fetch_max(f,Relaxed);
            std::thread::sleep(Duration::from_millis(10));
        })
    };
    let before=LIVE.load(Relaxed);
    let sqlite_start=unsafe{rusqlite::ffi::sqlite3_memory_used()};
    unsafe{rusqlite::ffi::sqlite3_memory_highwater(1)};
    let (rss_start,footprint_start)=memory();
    PEAK.store(before,Relaxed);
    let start=Instant::now();
    let output=work();
    let elapsed=start.elapsed().as_secs_f64()*1000.0;
    let heap_peak=PEAK.load(Relaxed).saturating_sub(before);
    let retained=LIVE.load(Relaxed).saturating_sub(before);
    let sqlite_end=unsafe{rusqlite::ffi::sqlite3_memory_used()};
    let sqlite_peak=unsafe{rusqlite::ffi::sqlite3_memory_highwater(0)};
    let (rss_end,footprint_end)=memory();
    active.store(false,Relaxed);sampler.join().unwrap();
    println!("BACKUP_MEMORY {}",json!({"phase":phase,"elapsed_ms":elapsed,
        "rust_start_bytes":before,"rust_end_bytes":LIVE.load(Relaxed),
        "rust_peak_added_bytes":heap_peak,"rust_retained_added_bytes":retained,
        "sqlite_start_bytes":sqlite_start,"sqlite_peak_bytes":sqlite_peak,"sqlite_end_bytes":sqlite_end,
        "rss_start_bytes":rss_start,"rss_peak_bytes":rss.load(Relaxed).max(rss_start).max(rss_end),"rss_end_bytes":rss_end,
        "footprint_start_bytes":footprint_start,"footprint_peak_bytes":footprint.load(Relaxed).max(footprint_start).max(footprint_end),"footprint_end_bytes":footprint_end}));
    output
}
fn checked<T>(result:credpivot_core::Result<T>,phase:&str)->T {
    result.unwrap_or_else(|e|{
        let category=match e { CoreError::Auth|CoreError::BadSecret=>"authentication",
            CoreError::Limit(_)=>"size_limit", CoreError::Io(_)=>"io", _=>"validation" };
        panic!("{phase} failed: {category}; no secret or record content logged")
    })
}

#[test]
#[ignore="explicit real-backup memory comparison; password via stdin only"]
fn sync_backup_memory() {
    run_backup_memory(false, false);
}

#[test]
#[ignore="explicit real-backup portable backup and apply comparison; password via stdin only"]
fn sync_backup_apply_memory() {
    run_backup_memory(true, false);
}

#[test]
#[ignore="explicit real-backup owned-input preview comparison; password via stdin only"]
fn sync_backup_streamed_memory() {
    run_backup_memory(false, true);
}

#[test]
#[ignore="explicit real-backup App-core path comparison; password via stdin only"]
fn sync_backup_apply_streamed_memory() {
    run_backup_memory(true, true);
}

fn file_digest(path: &std::path::Path) -> String {
    let mut file=std::fs::File::open(path).expect("open input for digest");
    assert!(file.metadata().unwrap().is_file(),"input must be a regular file");
    let mut hash=Sha256::new();
    let mut buffer=[0u8;64*1024];
    loop {
        let n=file.read(&mut buffer).expect("read digest block");
        if n==0 {break;}
        hash.update(&buffer[..n]);
    }
    hex::encode(hash.finalize())
}

fn run_backup_memory(apply:bool,streamed:bool) {
    const HOME_VAR:&str="CREDPIVOT_MEMORY_TEST_HOME";
    let test=match (apply,streamed) {
        (false,false)=>"sync_backup_memory", (true,false)=>"sync_backup_apply_memory",
        (false,true)=>"sync_backup_streamed_memory", (true,true)=>"sync_backup_apply_streamed_memory",
    };
    let mut password=Zeroizing::new(String::new());
    std::io::stdin().take(1024).read_to_string(&mut password).expect("read password stdin");
    while password.ends_with('\n')||password.ends_with('\r'){password.pop();}
    assert!(!password.is_empty(),"password stdin is empty");
    if std::env::var_os(HOME_VAR).is_none() {
        // Prepare and measure in separate processes so fixture construction cannot
        // inflate measured footprint through allocator pages that have not been returned.
        let home=tempfile::tempdir().expect("isolated test home");
        for phase in ["setup","measure"] {
            let mut child=std::process::Command::new(std::env::current_exe().unwrap())
                .args(["--ignored","--exact",test,"--nocapture","--test-threads=1"])
                .env("HOME",home.path()).env(HOME_VAR,home.path())
                .env("CREDPIVOT_MEMORY_PHASE",phase)
                .env("CREDPIVOT_VAULT_DIR",home.path().join("unused-vault"))
                .stdin(std::process::Stdio::piped()).spawn().expect("start isolated memory test");
            let mut stdin=child.stdin.take().unwrap();
            stdin.write_all(password.as_bytes()).expect("send test password via stdin");
            drop(stdin);
            assert!(child.wait().expect("wait for memory test").success(),"isolated memory test failed");
        }
        home.close().expect("remove only this test's isolated data");
        return;
    }
    assert_eq!(std::env::var_os("HOME"),std::env::var_os(HOME_VAR));
    let home=std::path::PathBuf::from(std::env::var_os(HOME_VAR).unwrap());
    let dir=home.join("vault");
    let path=std::env::var_os("CREDPIVOT_SYNC_BACKUP").expect("set backup input path");
    let input_hash=file_digest(std::path::Path::new(&path));
    let phase=std::env::var("CREDPIVOT_MEMORY_PHASE").expect("explicit isolated test phase");
    let location="a".repeat(64);
    if phase=="setup" {
        let input=checked(credpivot_core::read_ovb_file(std::path::Path::new(&path)),"read input");
        assert_eq!(sync::digest(&input),input_hash,"input changed during preparation");
        std::fs::create_dir(&dir).expect("create isolated encrypted vault directory");
        checked(credpivot_core::recover_ovb_to_dir(&input,&dir,
            RecoveryUnlock::MasterPassword(password.to_string())),"restore input");
        drop(input);
        let config=checked(credpivot_core::read_vault_json(&dir),"read restored configuration");
        let vmk=checked(config.unlock_master(&password),"unlock restored database");
        let conn=checked(credpivot_core::open_database(&dir,&vmk),"open isolated database");
        let mut initial=checked(sync::prepare(&conn,&config,&vmk,&location,None,None,Some("local"),""),"initial prepare");
        checked(initial.finish(),"initial finish");
        let (head,bytes)=checked(initial.archive(),"initial archive");
        checked(sync::store_pending(&conn,&initial,&head),"initial pending");
        drop(initial);
        checked(sync::acknowledge(&conn,&config,&location,&head),"initial acknowledge");
        let changed=conn.execute("UPDATE items SET title=CASE WHEN title='sync-memory-probe' THEN 'sync-memory-probe-2' ELSE 'sync-memory-probe' END WHERE id=(SELECT id FROM items WHERE kind='login' ORDER BY id LIMIT 1)",[]).expect("isolated one-record edit");
        assert_eq!(changed,1,"backup must contain at least one login record for this scenario");
        // Only encrypted OVB/SQLCipher data and public head metadata cross the process boundary.
        std::fs::write(home.join("remote.ovb"),bytes).expect("write isolated encrypted fixture");
        std::fs::write(home.join("head.json"),serde_json::to_vec(&head).unwrap()).expect("write fixture head");
        std::fs::write(home.join("input.sha256"),input_hash).expect("write input integrity marker");
        drop(conn);
        return;
    }
    assert_eq!(phase,"measure");
    assert_eq!(input_hash,std::fs::read_to_string(home.join("input.sha256")).unwrap(),"input changed between processes");
    println!("BACKUP_FIXTURE {}",json!({"source":"user_supplied_backup","input_bytes":std::fs::metadata(&path).unwrap().len(),
        "input_sha256":input_hash,"separate_fixture_process":true,"scope":"isolated Rust core; no Flutter/JNI/cloud/App process"}));
    let config=checked(credpivot_core::read_vault_json(&dir),"read prepared configuration");
    let vmk=checked(config.unlock_master(&password),"unlock prepared database");
    let conn=checked(credpivot_core::open_database(&dir,&vmk),"open prepared database");
    let head:sync::Head=serde_json::from_slice(&std::fs::read(home.join("head.json")).unwrap()).expect("read fixture head");
    let bytes=std::fs::read(home.join("remote.ovb")).expect("read encrypted remote fixture");
    let count:i64=conn.query_row("SELECT count(*) FROM items",[],|r|r.get(0)).unwrap();
    println!("BACKUP_SCENARIO {}",json!({"items":count,"sync_ovb_bytes":bytes.len(),"local_edits":1,"remote_edits":0,"rounds":1,
        "scenario":if apply {"explicit_remote_replacement_with_portable_backup"} else {"bound_preview"},
        "owned_input_and_streamed_recheck":streamed,
        "process_id":std::process::id()}));
    if std::env::var_os("CREDPIVOT_MEMORY_PROBE").is_some() {
        // Diagnostic-only queries; never include this warmed run in before/after results.
        let controls:String=measure("probe_binding_controls_sql",||conn.query_row(
            "SELECT json_set(value,'$.baseline',NULL) FROM sync_state WHERE key='binding'",[],|r|r.get(0)).unwrap());
        measure("probe_binding_document_sql",||{
            let text:String=conn.query_row(
                "SELECT json_extract(value,'$.baseline') FROM sync_state WHERE key='binding' AND json_set(value,'$.baseline',NULL)=?1",
                [&controls],|r|r.get(0)).unwrap();
            drop(text);
        });
        measure("probe_binding_borrowed",||conn.query_row(
            "SELECT value FROM sync_state WHERE key='binding'",[],|r|{
                let raw=r.get_ref(0)?;
                let text=raw.as_str().expect("state must be text");
                serde_json::from_str::<serde::de::IgnoredAny>(text).expect("valid state JSON");
                Ok(sync::digest(text.as_bytes()))
            }).unwrap());
    }
    let input_capacity=bytes.capacity();
    let mut bytes=Some(bytes);
    let before=LIVE.load(Relaxed);
    let mut plan=measure("prepare",||checked(if streamed {
        sync::prepare_owned(&conn,&config,&vmk,&location,Some(head),bytes.take(),
            if apply {Some("remote")} else {None},"")
    } else {
        sync::prepare(&conn,&config,&vmk,&location,Some(head),bytes.as_deref(),
            if apply {Some("remote")} else {None},"")
    },"prepare"));
    let preview=measure("preview",||plan.preview());
    assert_eq!(preview["changes_total"],1);
    assert!(plan.conflicts.is_empty());
    if apply {
        // Explicitly accepting the remote version changes the isolated local title and
        // requires an OVB backup; ordinary same-vault merge may use a native restore point.
        assert!(plan.initial && plan.result==plan.remote && plan.changes_local());
        let versions=checked(credpivot_core::checkpoint_versions(&conn),"local versions");
        let original_hash=measure("recheck_local",||{
            if streamed { checked(sync::fingerprint_connection(&conn),"fingerprint local") }
            else {
                let current=checked(sync::capture(&conn),"recapture local");
                checked(sync::fingerprint(&current),"fingerprint local")
            }
        });
        assert!(original_hash==plan.local_fingerprint,"preview local preimage changed");
        measure("finish",||checked(plan.finish(),"finish preview"));
        assert!(plan.no_upload && plan.changes_local(),"remote-only application must not publish");
        let expected_hash=checked(sync::fingerprint(&plan.result),"fingerprint result");
        // The Agent releases the downloaded OVB after prepare; exclude that allocation
        // from the release baseline so it cannot mask a leaked Plan in this scenario.
        let release_baseline=before.saturating_sub(input_capacity);
        drop(bytes);
        let stage_probe=std::env::var_os("CREDPIVOT_BACKUP_STAGES").is_some();
        let backup=measure("portable_backup",||{
            if !stage_probe {
                return checked(sync::backup_with_retention(&dir,&vmk),"portable backup");
            }
            // Diagnostic-only checkpoints use the existing passive observer; these
            // timings must not be mixed into the uninstrumented before/after comparison.
            let pages:i64=conn.query_row("PRAGMA page_count",[],|r|r.get(0)).unwrap();
            // SQLCipher exposes cipher_page_size as text, unlike SQLite's integer pragmas.
            let page_size:i64=conn.query_row("PRAGMA cipher_page_size",[],|r|r.get::<_,String>(0))
                .unwrap().parse().expect("numeric cipher page size");
            let free_pages:i64=conn.query_row("PRAGMA freelist_count",[],|r|r.get(0)).unwrap();
            println!("BACKUP_DATABASE {}",json!({"pages":pages,"page_size":page_size,"free_pages":free_pages}));
            let mut checkpoint=0;
            let mut segment_started=Instant::now();
            let result=checked(sync::backup_with_observer(&dir,&vmk,||{
                let segment=match checkpoint {
                    0=>"export_and_pack",1=>"encrypt_build_and_decrypt",2=>"compare_release_and_write",
                    _=>panic!("unexpected backup checkpoint"),
                };
                let elapsed=segment_started.elapsed().as_secs_f64()*1000.0;
                let (rss,footprint)=memory();
                println!("BACKUP_CHECKPOINT {}",json!({"segment":segment,"elapsed_ms":elapsed,
                    "rust_live_bytes":LIVE.load(Relaxed),"rss_bytes":rss,"footprint_bytes":footprint}));
                checkpoint+=1;segment_started=Instant::now();
            }),"portable backup");
            assert_eq!(checkpoint,3,"backup observer boundaries changed");
            let (rss,footprint)=memory();
            println!("BACKUP_CHECKPOINT {}",json!({"segment":"readback_digest_and_retention",
                "elapsed_ms":segment_started.elapsed().as_secs_f64()*1000.0,
                "rust_live_bytes":LIVE.load(Relaxed),"rss_bytes":rss,"footprint_bytes":footprint}));
            result
        });
        measure("apply",||checked(sync::apply_current_guarded(&conn,&plan,Some(versions)),"apply remote"));
        drop(preview);drop(plan);
        let retained=LIVE.load(Relaxed).saturating_sub(release_baseline);
        let (rss,footprint)=memory();
        println!("BACKUP_RELEASE {}",json!({"rust_remaining_added_bytes":retained,"rss_bytes":rss,"footprint_bytes":footprint}));
        assert!(retained<64*1024,"released plan retained Rust objects");
        drop(conn);
        // Check committed data through a reopened connection, not the write connection's cache.
        let reopened=checked(credpivot_core::open_database(&dir,&vmk),"reopen applied database");
        let actual=checked(sync::capture(&reopened),"capture applied database");
        assert!(checked(sync::fingerprint(&actual),"fingerprint applied database")==expected_hash,"applied state differs");
        drop(actual);drop(reopened);
        // Verification is outside the measured backup/apply phases and restores only to
        // a fresh temporary directory. The backup must contain the pre-apply document.
        let backup_bytes=checked(credpivot_core::read_ovb_file(std::path::Path::new(&backup.path)),"read portable backup");
        assert!(sync::digest(&backup_bytes)==backup.sha256,"portable backup digest changed");
        let restored=tempfile::tempdir().expect("isolated backup restore");
        measure("verify_portable_restore",||checked(credpivot_core::recover_ovb_to_dir(&backup_bytes,restored.path(),
            RecoveryUnlock::MasterPassword(password.to_string())),"restore portable backup"));
        drop(backup_bytes);drop(backup);
        let restored_conn=checked(credpivot_core::open_database(restored.path(),&vmk),"open restored backup");
        let original=checked(sync::capture(&restored_conn),"capture restored backup");
        assert!(checked(sync::fingerprint(&original),"fingerprint restored backup")==original_hash,"backup lost the pre-apply state");
        drop(original);drop(restored_conn);
        restored.close().expect("remove isolated backup restore");
    } else {
        assert!(plan.result==plan.local,"unchanged remote must preserve the isolated local edit");
        drop(preview);drop(plan);
        let release_baseline=before.saturating_sub(if streamed {input_capacity} else {0});
        let retained=LIVE.load(Relaxed).saturating_sub(release_baseline);
        let (rss,footprint)=memory();
        println!("BACKUP_RELEASE {}",json!({"rust_remaining_added_bytes":retained,"rss_bytes":rss,"footprint_bytes":footprint}));
        assert!(retained<64*1024,"released plan retained Rust objects");
        drop(bytes);drop(conn);
    }
    drop(password);drop(vmk);
    assert_eq!(file_digest(std::path::Path::new(&path)),input_hash,"input backup must remain unchanged");
}
