use credpivot_agent::AgentRequest;
use credpivot_agent::{call_in_process, AgentRuntime};
use std::ffi::{CStr, CString};
use std::os::raw::c_char;
use std::panic::{catch_unwind, AssertUnwindSafe};
use std::sync::Mutex;
use tokio::runtime::Runtime;

struct FfiState {
    runtime: Runtime,
    agent: Option<AgentRuntime>,
}

static STATE: Mutex<Option<FfiState>> = Mutex::new(None);

// Shared by macOS and Android. A poisoned state remains fail-closed; do not resume it.
// This catches Rust unwinding only, not aborts or invalid pointers supplied by the caller.
fn catch_ffi<T>(operation: impl FnOnce() -> T) -> Result<T, ()> {
    catch_unwind(AssertUnwindSafe(operation)).map_err(|payload| {
        // Even a custom panic payload's destructor can panic. Never drop it across the ABI.
        std::mem::forget(payload);
    })
}

fn ffi_status(operation: impl FnOnce() -> i32) -> i32 {
    catch_ffi(operation).unwrap_or(-1)
}

fn ffi_json(operation: impl FnOnce() -> *mut c_char) -> *mut c_char {
    catch_ffi(operation).unwrap_or_else(|_| json_err("internal ffi panic"))
}

#[cfg(target_os = "macos")]
#[no_mangle]
pub extern "C" fn credpivot_install_private_ck_reader(reader: credpivot_agent::CloudKitReader) {
    let _ = catch_ffi(|| credpivot_agent::register_cloudkit_reader(reader));
}

#[no_mangle]
pub extern "C" fn credpivot_macos_debug_build() -> i32 {
    ffi_status(|| i32::from(credpivot_agent::MACOS_DEBUG_BUILD))
}

/// 原生验证阶段日志不经过 Agent 状态锁，否则排队本身会掩盖实际延迟。
#[no_mangle]
pub extern "C" fn credpivot_browser_auth_event(stage: u32, elapsed_ms: u64) {
    let _ = catch_ffi(|| {
        let event = match stage {
            1 => "request observed by App",
            2 => "App preflight completed",
            3 => "authentication dispatch returned",
            4 => "authentication succeeded",
            5 => "authentication cancelled or failed",
            6 => "request invalidated",
            7 => "request rejected: busy or expired",
            8 => "browser authorization granted",
            9 => "browser authorization not granted",
            _ => return,
        };
        credpivot_agent::diagnostics::browser_auth_event(event, elapsed_ms);
    });
}

#[no_mangle]
pub extern "C" fn credpivot_webdav_error(
    operation: u32,
    phase: u32,
    directory: u32,
    status: u32,
    reason: u32,
) {
    let _ = catch_ffi(|| {
        credpivot_agent::diagnostics::webdav_error(operation, phase, directory, status, reason)
    });
}

#[no_mangle]
pub extern "C" fn credpivot_webdav_concurrent_probe(
    first: i32,
    second: i32,
    first_ms: u64,
    second_ms: u64,
    readback: i32,
    matched: u32,
    passed: u32,
) {
    let _ = catch_ffi(|| {
        credpivot_agent::diagnostics::webdav_concurrent_probe(
            [first, second, readback],
            [first_ms, second_ms],
            matched == 1,
            passed == 1,
        )
    });
}

fn with_state<F, T>(f: F) -> Result<T, String>
where
    F: FnOnce(&mut FfiState) -> Result<T, String>,
{
    let mut guard = STATE.lock().map_err(|_| "ffi lock poisoned")?;
    if guard.is_none() {
        let runtime = Runtime::new().map_err(|e| e.to_string())?;
        *guard = Some(FfiState {
            runtime,
            agent: None,
        });
    }
    f(guard.as_mut().unwrap())
}

#[no_mangle]
pub extern "C" fn credpivot_agent_start() -> i32 {
    ffi_status(|| {
        with_state(|st| {
            if st.agent.is_some() {
                return Ok(());
            }
            let agent = st.runtime.block_on(AgentRuntime::start()).map_err(|e| {
                credpivot_agent::diagnostics::error("agent", "runtime start failed");
                e.to_string()
            })?;
            st.agent = Some(agent);
            Ok(())
        })
        .map(|_| 0)
        .unwrap_or(-1)
    })
}

/// 1 = running, 0 = not started, -1 = internal error
#[no_mangle]
pub extern "C" fn credpivot_agent_is_running() -> i32 {
    ffi_status(|| with_state(|st| Ok(if st.agent.is_some() { 1 } else { 0 })).unwrap_or(-1))
}

#[no_mangle]
pub extern "C" fn credpivot_agent_restart() -> i32 {
    ffi_status(|| {
        with_state(|st| {
            if let Some(agent) = st.agent.take() {
                st.runtime.block_on(agent.shutdown());
            }
            let agent = st.runtime.block_on(AgentRuntime::start()).map_err(|e| {
                credpivot_agent::diagnostics::error("agent", "runtime restart failed");
                e.to_string()
            })?;
            st.agent = Some(agent);
            Ok(())
        })
        .map(|_| 0)
        .unwrap_or(-1)
    })
}

#[no_mangle]
pub extern "C" fn credpivot_agent_stop() -> i32 {
    ffi_status(|| {
        with_state(|st| {
            if let Some(agent) = st.agent.take() {
                st.runtime.block_on(agent.shutdown());
            }
            Ok(())
        })
        .map(|_| 0)
        .unwrap_or(-1)
    })
}

/// Clone only the runtime handle and state, not the process-wide mutex guard.
fn with_app_worker<R>(
    job: impl FnOnce(
        tokio::runtime::Handle,
        std::sync::Arc<tokio::sync::Mutex<credpivot_agent::IpcState>>,
    ) -> R,
) -> Result<R, String> {
    let (runtime, state) = with_state(|st| {
        let agent = st
            .agent
            .as_ref()
            .ok_or_else(|| "agent_not_started".to_string())?;
        Ok((st.runtime.handle().clone(), agent.state.clone()))
    })?;
    Ok(job(runtime, state))
}

#[no_mangle]
pub extern "C" fn credpivot_agent_request_json(request_json: *const c_char) -> *mut c_char {
    ffi_json(|| {
        let req_str = unsafe {
            if request_json.is_null() {
                return json_err("null request");
            }
            CStr::from_ptr(request_json).to_string_lossy()
        };
        let result = (|| {
            let req: AgentRequest = serde_json::from_str(&req_str).map_err(|_| {
                credpivot_agent::diagnostics::warn("ffi", "invalid request JSON");
                "bad json: invalid request".to_string()
            })?;
            if req.uses_concurrent_app_worker() {
                // Never keep STATE across a full rehearsal. Lock and shutdown must reach the actual vault.
                let response = with_app_worker(|runtime, state| {
                    runtime.block_on(call_in_process(&state, req))
                })?;
                return serde_json::to_string(&response).map_err(|e| e.to_string());
            }
            with_state(|st| {
                let agent = st
                    .agent
                    .as_ref()
                    .ok_or_else(|| "agent_not_started".to_string())?;
                let response = st.runtime.block_on(call_in_process(&agent.state, req));
                serde_json::to_string(&response).map_err(|e| e.to_string())
            })
        })();
        match result {
            Ok(json) => CString::new(json)
                .map(CString::into_raw)
                .unwrap_or(std::ptr::null_mut()),
            Err(e) => json_err(&e),
        }
    })
}

/// Read only the generation file, without waiting for the runtime/request mutex.
#[no_mangle]
pub extern "C" fn credpivot_vault_lock_generation() -> u64 {
    catch_ffi(credpivot_agent::read_vault_lock_generation).unwrap_or(u64::MAX)
}

#[no_mangle]
pub extern "C" fn credpivot_agent_request_json_for_generation(
    request_json: *const c_char, generation: u64,
) -> *mut c_char {
    ffi_json(|| {
        if request_json.is_null() { return json_err("null request"); }
        let result = (|| {
            let text = unsafe { CStr::from_ptr(request_json) }.to_string_lossy();
            let req: AgentRequest = serde_json::from_str(&text).map_err(|_| "bad json: invalid request".to_string())?;
            with_state(|st| {
                let agent = st.agent.as_ref().ok_or_else(|| "agent_not_started".to_string())?;
                let response = st.runtime.block_on(credpivot_agent::call_in_process_for_generation(&agent.state, req, generation));
                serde_json::to_string(&response).map_err(|e| e.to_string())
            })
        })();
        match result {
            Ok(json) => CString::new(json).map(CString::into_raw).unwrap_or(std::ptr::null_mut()),
            Err(error) => json_err(&error),
        }
    })
}

fn json_err(message: &str) -> *mut c_char {
    let code = if message == "agent_not_started" {
        "agent_not_started"
    } else {
        "ffi_error"
    };
    let body = serde_json::json!({
        "type": "err",
        "protocol_version": credpivot_agent::PROTOCOL_VERSION,
        "code": code,
        "message": message,
    })
    .to_string();
    CString::new(body)
        .map(CString::into_raw)
        .unwrap_or(std::ptr::null_mut())
}

#[cfg(test)]
#[path = "rehearsal_lock_test.rs"]
mod rehearsal_lock_test;

#[no_mangle]
pub extern "C" fn credpivot_string_free(ptr: *mut c_char) {
    let _ = catch_ffi(|| {
        if ptr.is_null() {
            return;
        }
        unsafe {
            // from_raw 需要原始 NUL 位置；不能在 C/JNI 侧先清空字符串。
            let mut bytes = CString::from_raw(ptr).into_bytes_with_nul();
            for byte in &mut bytes {
                std::ptr::write_volatile(byte, 0);
            }
            std::sync::atomic::compiler_fence(std::sync::atomic::Ordering::SeqCst);
        }
    });
}

#[cfg(test)]
mod security_tests {
    use super::*;

    fn response(ptr: *mut c_char) -> serde_json::Value {
        assert!(!ptr.is_null());
        let value = serde_json::from_slice(unsafe { CStr::from_ptr(ptr) }.to_bytes()).unwrap();
        credpivot_string_free(ptr);
        value
    }

    #[test]
    fn json_errors_escape_all_control_characters_and_unicode() {
        let message = format!(
            "quote\" slash\\ 中文 {}",
            (0..=31).map(char::from).collect::<String>()
        );
        let value = response(json_err(&message));
        assert_eq!(value["message"], message);
        assert_eq!(value["code"], "ffi_error");
        assert_eq!(
            response(json_err("agent_not_started"))["code"],
            "agent_not_started"
        );
    }

    #[test]
    fn null_request_and_null_free_are_safe() {
        assert_eq!(
            response(credpivot_agent_request_json(std::ptr::null()))["message"],
            "null request"
        );
        credpivot_string_free(std::ptr::null_mut());
    }

    #[test]
    fn panics_become_status_or_sanitized_json() {
        assert_eq!(ffi_status(|| panic!("synthetic panic")), -1);
        assert!(catch_ffi(|| panic!("synthetic void panic")).is_err());
        let value = response(ffi_json(|| panic!("synthetic-secret-not-for-response")));
        assert_eq!(value["code"], "ffi_error");
        assert_eq!(value["message"], "internal ffi panic");
        assert_eq!(ffi_status(|| 0), 0);
    }

    #[test]
    fn poisoned_state_is_not_recovered_after_panic() {
        let state = Mutex::new(());
        assert_eq!(
            ffi_status(|| {
                let _guard = state.lock().unwrap();
                panic!("synthetic state panic");
            }),
            -1
        );
        assert!(state.is_poisoned());
        assert_eq!(ffi_status(|| state.lock().map(|_| 0).unwrap_or(-1)), -1);
    }

    #[test]
    fn sensitive_protocol_debug_is_redacted_without_changing_serialization() {
        let request: AgentRequest = serde_json::from_value(serde_json::json!({
            "type": "unlock_password", "password": "synthetic-password"
        }))
        .unwrap();
        assert_eq!(format!("{request:?}"), "AgentRequest([REDACTED])");
        assert_eq!(
            serde_json::to_value(request).unwrap()["password"],
            "synthetic-password"
        );
        for response in [
            credpivot_agent::AgentResponse::ok(
                serde_json::json!({"password":"synthetic-password"}),
            ),
            credpivot_agent::AgentResponse::err("synthetic", "synthetic-secret-error"),
        ] {
            assert_eq!(format!("{response:#?}"), "AgentResponse([REDACTED])");
        }
        let credential = credpivot_agent::FakeCredential {
            id: "id".into(),
            origin: "origin".into(),
            username: "user".into(),
            password: "synthetic-password".into(),
            linked_totp_id: None,
        };
        assert_eq!(format!("{credential:?}"), "FakeCredential([REDACTED])");
    }

    #[test]
    fn panicking_payload_destructor_cannot_escape() {
        struct PanicOnDrop;
        impl Drop for PanicOnDrop {
            fn drop(&mut self) {
                panic!("payload destructor");
            }
        }
        assert_eq!(ffi_status(|| std::panic::panic_any(PanicOnDrop)), -1);
    }
}
