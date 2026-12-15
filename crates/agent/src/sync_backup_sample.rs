//! In-process measurements of the pre-apply backup, separate from the encompassing apply.
use serde::Serialize;
use std::time::Instant;

#[derive(Serialize)]
pub(crate) struct BackupSample {
    ms: u64,
    start: u64,
    peak: u64,
    end: u64,
}

#[cfg(target_os = "macos")]
fn resident_bytes() -> u64 {
    // Query our own PID only, using the same resident-size concept as the App timer.
    use std::mem::{size_of, MaybeUninit};
    let mut info = MaybeUninit::<libc::proc_taskinfo>::uninit();
    let size = size_of::<libc::proc_taskinfo>() as libc::c_int;
    let len = unsafe { libc::proc_pidinfo(
        std::process::id() as libc::c_int, libc::PROC_PIDTASKINFO, 0, info.as_mut_ptr().cast(), size
    ) };
    if len != size { return 0; }
    unsafe { info.assume_init().pti_resident_size }
}

#[cfg(not(target_os = "macos"))]
fn resident_bytes() -> u64 { 0 }

impl BackupSample {
    pub fn observe<T>(operation: impl FnOnce(&mut dyn FnMut()) -> T) -> (T, Self) {
        Self::capture(resident_bytes, operation)
    }
    fn capture<T>(mut rss: impl FnMut() -> u64, operation: impl FnOnce(&mut dyn FnMut()) -> T) -> (T, Self) {
        let clock = Instant::now();
        let start = rss();
        let mut peak = start;
        let result = operation(&mut || peak = peak.max(rss()));
        let end = rss();
        (result, Self { ms: clock.elapsed().as_millis().min(u64::MAX as u128) as u64,
            start, peak: peak.max(end), end })
    }
}

#[cfg(test)]
mod tests {
    use super::*;
    #[test]
    fn reports_only_bounded_integer_metrics_even_on_failure() {
        let mut readings = [12, 48, 25, 16].into_iter();
        let (result, sample) = BackupSample::capture(|| readings.next().unwrap(), |checkpoint| {
            checkpoint(); checkpoint(); Err::<(), _>("synthetic failure")
        });
        assert!(result.is_err());
        let value = serde_json::to_value(sample).unwrap();
        assert_eq!(value.as_object().unwrap().len(), 4);
        assert_eq!((value["start"].as_u64(), value["peak"].as_u64(), value["end"].as_u64()),
                   (Some(12), Some(48), Some(16)));
        assert!(value["ms"].is_u64());
    }
}
