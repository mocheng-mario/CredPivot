use credpivot_agent::BrowserKind;
use thiserror::Error;

#[derive(Debug, Error)]
pub enum ParentCheckError {
    #[error("could not identify browser parent process")]
    ParentUnknown,
    #[error("parent process is not a trusted browser")]
    SignatureRejected,
    #[error("browser signature verification is unavailable")]
    VerificationUnavailable,
}
impl ParentCheckError {
    pub fn event(&self) -> &'static str {
        match self {
            Self::ParentUnknown => "parent process unavailable",
            Self::SignatureRejected => "browser signature rejected",
            Self::VerificationUnavailable => "browser verification unavailable",
        }
    }
}

pub fn verify_browser_parent() -> Result<BrowserKind, ParentCheckError> {
    #[cfg(target_os = "macos")]
    {
        let pid = unsafe { libc::getppid() };
        if pid <= 1 {
            return Err(ParentCheckError::ParentUnknown);
        }
        let browser = verify_browser_process(pid)?;
        if unsafe { libc::getppid() } != pid {
            return Err(ParentCheckError::ParentUnknown);
        }
        Ok(browser)
    }
    #[cfg(not(target_os = "macos"))]
    { Ok(BrowserKind::Chrome) }
}

/// 只接受 Chrome/Canary 及其 Helper 或 Firefox 的直接父进程；Firefox 可能由 nmhproxy 启动。
#[cfg(target_os = "macos")]
fn verify_browser_process(pid: i32) -> Result<BrowserKind, ParentCheckError> {
    extern "C" {
        fn credpivot_check_browser_signature(pid: i32) -> i32;
    }

    match unsafe { credpivot_check_browser_signature(pid) } {
        0 => Ok(BrowserKind::Chrome),
        1 => Ok(BrowserKind::Firefox),
        2 => {
            credpivot_agent::diagnostics::info(
                "native_host",
                "running Chrome signature verified after disk update",
            );
            Ok(BrowserKind::Chrome)
        }
        -1 => Err(ParentCheckError::ParentUnknown),
        -2 => Err(ParentCheckError::SignatureRejected),
        _ => Err(ParentCheckError::VerificationUnavailable),
    }
}

#[cfg(all(test, target_os = "macos"))]
mod tests {
    use super::*;
    #[test]
    fn ordinary_local_process_cannot_impersonate_chrome() {
        assert!(matches!(verify_browser_process(std::process::id() as i32), Err(ParentCheckError::SignatureRejected)));
    }
    #[test]
    fn vanished_browser_parent_is_rejected() {
        assert!(verify_browser_process(-1).is_err());
    }
    #[test]
    #[ignore = "requires an explicitly supplied PID of a running Google Chrome"]
    fn running_google_chrome_signature_is_accepted() {
        let pid = std::env::var("CREDPIVOT_TEST_CHROME_PID").expect("browser PID").parse().unwrap();
        verify_browser_process(pid).expect("running Chrome signature");
    }
}
