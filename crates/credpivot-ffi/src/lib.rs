use credpivot_agent::AgentRequest;
use credpivot_agent::{call_in_process, AgentRuntime};
use std::ffi::{CStr, CString};
use std::os::raw::c_char;
use std::sync::Mutex;
use tokio::runtime::Runtime;

struct FfiState {
    runtime: Runtime,
    agent: Option<AgentRuntime>,
}

static STATE: Mutex<Option<FfiState>> = Mutex::new(None);

#[no_mangle]
pub extern "C" fn credpivot_macos_debug_build() -> i32 {
    i32::from(credpivot_agent::MACOS_DEBUG_BUILD)
}

/// 原生验证阶段日志不经过 Agent 状态锁，否则排队本身会掩盖实际延迟。
#[no_mangle]
pub extern "C" fn credpivot_browser_auth_event(stage: u32, elapsed_ms: u64) {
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
}

#[no_mangle]
pub extern "C" fn credpivot_webdav_error(operation: u32, phase: u32, directory: u32, status: u32, reason: u32) {
    credpivot_agent::diagnostics::webdav_error(operation, phase, directory, status, reason);
}

#[no_mangle]
pub extern "C" fn credpivot_webdav_concurrent_probe(
    first: i32, second: i32, first_ms: u64, second_ms: u64, readback: i32, matched: u32, passed: u32,
) {
    credpivot_agent::diagnostics::webdav_concurrent_probe([first, second, readback], [first_ms, second_ms], matched == 1, passed == 1);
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
    with_state(|st| {
        if st.agent.is_some() {
            return Ok(());
        }
        let agent = st
            .runtime
            .block_on(AgentRuntime::start())
            .map_err(|e| {
                credpivot_agent::diagnostics::error("agent", "runtime start failed");
                e.to_string()
            })?;
        st.agent = Some(agent);
        Ok(())
    })
    .map(|_| 0)
    .unwrap_or(-1)
}

/// 1 = running, 0 = not started, -1 = internal error
#[no_mangle]
pub extern "C" fn credpivot_agent_is_running() -> i32 {
    with_state(|st| Ok(if st.agent.is_some() { 1 } else { 0 }))
        .unwrap_or(-1)
}

#[no_mangle]
pub extern "C" fn credpivot_agent_restart() -> i32 {
    with_state(|st| {
        if let Some(agent) = st.agent.take() {
            st.runtime.block_on(agent.shutdown());
        }
        let agent = st
            .runtime
            .block_on(AgentRuntime::start())
            .map_err(|e| {
                credpivot_agent::diagnostics::error("agent", "runtime restart failed");
                e.to_string()
            })?;
        st.agent = Some(agent);
        Ok(())
    })
    .map(|_| 0)
    .unwrap_or(-1)
}

#[no_mangle]
pub extern "C" fn credpivot_agent_stop() -> i32 {
    with_state(|st| {
        if let Some(agent) = st.agent.take() {
            st.runtime.block_on(agent.shutdown());
        }
        Ok(())
    })
    .map(|_| 0)
    .unwrap_or(-1)
}

/// Clone only the runtime handle and state, not the process-wide mutex guard.
fn with_app_worker<R>(job: impl FnOnce(tokio::runtime::Handle, std::sync::Arc<tokio::sync::Mutex<credpivot_agent::IpcState>>) -> R)
    -> Result<R, String> {
    let (runtime, state) = with_state(|st| {
        let agent = st.agent.as_ref().ok_or_else(|| "agent_not_started".to_string())?;
        Ok((st.runtime.handle().clone(), agent.state.clone()))
    })?;
    Ok(job(runtime, state))
}

#[no_mangle]
pub extern "C" fn credpivot_agent_request_json(request_json: *const c_char) -> *mut c_char {
    let req_str = unsafe {
        if request_json.is_null() {
            return json_err("null request");
        }
        CStr::from_ptr(request_json).to_string_lossy()
    };
    let result = (|| {
        let req: AgentRequest =
            serde_json::from_str(&req_str).map_err(|_| {
                credpivot_agent::diagnostics::warn("ffi", "invalid request JSON");
                "bad json: invalid request".to_string()
            })?;
        if req.uses_concurrent_app_worker() {
            // Never keep STATE across a full rehearsal. Lock and shutdown must reach the actual vault.
            let response = with_app_worker(|runtime, state| runtime.block_on(call_in_process(&state, req)))?;
            return serde_json::to_string(&response).map_err(|e| e.to_string());
        }
        with_state(|st| {
            let agent = st.agent.as_ref().ok_or_else(|| "agent_not_started".to_string())?;
            let response = st.runtime.block_on(call_in_process(&agent.state, req));
            serde_json::to_string(&response).map_err(|e| e.to_string())
        })
    })();
    match result {
        Ok(json) => CString::new(json).map(CString::into_raw).unwrap_or(std::ptr::null_mut()),
        Err(e) => json_err(&e),
    }
}

fn json_err(message: &str) -> *mut c_char {
    let code = if message == "agent_not_started" {
        "agent_not_started"
    } else {
        "ffi_error"
    };
    let body = format!(
        r#"{{"type":"err","protocol_version":{},"code":"{code}","message":"{}"}}"#,
        credpivot_agent::PROTOCOL_VERSION,
        message.replace('"', "\\\"")
    );
    CString::new(body)
        .map(CString::into_raw)
        .unwrap_or(std::ptr::null_mut())
}

#[cfg(test)]
#[path = "rehearsal_lock_test.rs"]
mod rehearsal_lock_test;

#[no_mangle]
pub extern "C" fn credpivot_string_free(ptr: *mut c_char) {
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
}
