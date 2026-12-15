//! Start SSH only after the Agent has bound a fresh lease to this child's lifetime.
use std::{io::{self, Read, Write}, os::{fd::{AsRawFd, FromRawFd}, unix::{net::UnixStream, process::CommandExt}},
    process::{Child, Command, ExitStatus}, time::Duration};

extern "C" { fn cp_process_start(pid: u32) -> u64; }
const GATE_ARGUMENT: &str = "--credpivot-private-ssh-start";

pub(crate) fn process_start(pid: u32) -> Option<u64> {
    let start = unsafe { cp_process_start(pid) };
    (start != 0).then_some(start)
}

pub(crate) struct Lease {
    pub(crate) listener: tokio::net::UnixListener,
    path: std::path::PathBuf,
    pid: u32,
    started: u64,
}
impl Lease {
    pub(crate) fn bind(path: &std::path::Path, pid: u32, started: u64) -> io::Result<Self> {
        if started == 0 || process_start(pid) != Some(started) {
            return Err(io::Error::other("SSH child lifetime mismatch"));
        }
        // Creation order matters: no connection from an older owner of this PID
        // could have queued on a socket that did not exist before this child.
        let listener = tokio::net::UnixListener::bind(path)?;
        Ok(Self { listener, path: path.into(), pid, started })
    }
    pub(crate) fn accepts(&self, stream: &tokio::net::UnixStream) -> bool {
        stream.peer_cred().is_ok_and(|peer| peer.uid() == unsafe { libc::geteuid() }
            && peer.pid().map(|pid| pid as u32) == Some(self.pid))
            && process_start(self.pid) == Some(self.started)
    }
}
impl Drop for Lease {
    fn drop(&mut self) { let _ = std::fs::remove_file(&self.path); }
}

pub(crate) struct GatedChild {
    process: Child,
    gate: Option<UnixStream>,
    started: u64,
    reaped: bool,
}
impl GatedChild {
    pub(crate) fn spawn(command: &Command) -> io::Result<Self> {
        let (gate, inherited) = UnixStream::pair()?;
        gate.set_read_timeout(Some(Duration::from_secs(10)))?;
        gate.set_write_timeout(Some(Duration::from_secs(10)))?;
        let fd = inherited.as_raw_fd();
        let mut wrapper = Command::new(std::env::current_exe()?);
        #[cfg(not(test))]
        wrapper.arg(GATE_ARGUMENT).arg(fd.to_string());
        #[cfg(test)]
        wrapper.args(["--exact", "git_child::tests::gate_fixture", "--nocapture"])
            .env("CREDPIVOT_TEST_GATE_FD", fd.to_string());
        #[cfg(not(test))]
        wrapper.arg(command.get_program()).args(command.get_args());
        #[cfg(test)]
        {
            use std::os::unix::ffi::OsStrExt;
            let args: Vec<Vec<u8>> = std::iter::once(command.get_program()).chain(command.get_args())
                .map(|arg| arg.as_bytes().to_vec()).collect();
            wrapper.env("CREDPIVOT_TEST_GATE_COMMAND", serde_json::to_string(&args).map_err(io::Error::other)?);
        }
        for (key, value) in command.get_envs() {
            match value { Some(value) => { wrapper.env(key, value); }, None => { wrapper.env_remove(key); } }
        }
        if let Some(directory) = command.get_current_dir() { wrapper.current_dir(directory); }
        unsafe {
            // Only the private start gate survives this one exec. In particular the
            // authenticated Agent control connection remains close-on-exec.
            wrapper.pre_exec(move || {
                let flags = libc::fcntl(fd, libc::F_GETFD);
                if flags < 0 || libc::fcntl(fd, libc::F_SETFD, flags & !libc::FD_CLOEXEC) < 0 {
                    return Err(io::Error::last_os_error());
                }
                Ok(())
            });
        }
        let process = wrapper.spawn()?;
        drop(inherited);
        let mut child = Self { process, gate: Some(gate), started: 0, reaped: false };
        let mut started = [0; 8];
        child.gate.as_mut().unwrap().read_exact(&mut started)?;
        child.started = u64::from_be_bytes(started);
        if child.started == 0 { return Err(io::Error::other("SSH child identity unavailable")); }
        Ok(child)
    }
    pub(crate) fn id(&self) -> u32 { self.process.id() }
    pub(crate) fn started(&self) -> u64 { self.started }
    pub(crate) fn release(&mut self) -> io::Result<()> {
        self.gate.take().ok_or_else(|| io::Error::other("SSH child already released"))?.write_all(&[1])
    }
    pub(crate) fn wait(&mut self) -> io::Result<ExitStatus> {
        let status = self.process.wait()?;
        self.reaped = true;
        Ok(status)
    }
    pub(crate) fn kill(&mut self) -> io::Result<()> { self.process.kill() }
}
impl Drop for GatedChild {
    fn drop(&mut self) {
        drop(self.gate.take());
        if !self.reaped {
            let _ = self.process.kill();
            let _ = self.process.wait();
        }
    }
}

pub(crate) fn run_if_requested() -> Option<io::Result<()>> {
    let mut args = std::env::args_os().skip(1);
    if args.next().as_deref() != Some(std::ffi::OsStr::new(GATE_ARGUMENT)) { return None; }
    Some((|| {
        let fd = args.next().and_then(|v| v.to_str().and_then(|s| s.parse::<i32>().ok()))
            .filter(|fd| *fd >= 3).ok_or_else(|| io::Error::other("invalid SSH start gate"))?;
        let program = args.next().ok_or_else(|| io::Error::other("missing SSH command"))?;
        if program != "/usr/bin/sandbox-exec" { return Err(io::Error::other("invalid SSH command")); }
        exec_after_release(fd, Command::new(program).args(args))
    })())
}

fn exec_after_release(fd: i32, command: &mut Command) -> io::Result<()> {
    let mut gate = unsafe { UnixStream::from_raw_fd(fd) };
    gate.set_read_timeout(Some(Duration::from_secs(15)))?;
    gate.set_write_timeout(Some(Duration::from_secs(10)))?;
    let started = process_start(std::process::id()).ok_or_else(|| io::Error::other("SSH child identity unavailable"))?;
    gate.write_all(&started.to_be_bytes())?;
    let mut ready = [0];
    gate.read_exact(&mut ready)?;
    if ready != [1] { return Err(io::Error::other("SSH lease rejected")); }
    drop(gate);
    Err(command.exec())
}

#[cfg(test)]
mod tests {
    use super::*;
    use std::os::unix::ffi::OsStringExt;

    #[test]
    fn gate_fixture() {
        let Ok(raw) = std::env::var("CREDPIVOT_TEST_GATE_FD") else { return; };
        let fd: i32 = raw.parse().unwrap();
        let words: Vec<Vec<u8>> = serde_json::from_str(&std::env::var("CREDPIVOT_TEST_GATE_COMMAND").unwrap()).unwrap();
        let mut words = words.into_iter().map(std::ffi::OsString::from_vec);
        let mut command = Command::new(words.next().unwrap());
        command.args(words);
        // Exec succeeds without returning. Cancellation is an expected child exit,
        // not a panic in a nested libtest harness.
        let _ = exec_after_release(fd, &mut command);
        std::process::exit(71);
    }

    fn marker_command(marker: &std::path::Path) -> Command {
        let mut command = Command::new("/bin/sh");
        command.args(["-c", "printf ready > \"$1\"; exec /bin/sleep 2", "fixture"]).arg(marker);
        command
    }

    #[tokio::test]
    async fn socket_is_created_after_child_birth_and_keeps_identity_across_exec() {
        // Register a child blocked on its private gate, then bind; an older PID
        // owner cannot have queued on this socket before registration.
        let dir = tempfile::tempdir().unwrap();
        let marker = dir.path().join("executed");
        let socket = dir.path().join("lease");
        let mut child = GatedChild::spawn(&marker_command(&marker)).unwrap();
        let started = child.started();
        assert!(!marker.exists());
        assert!(!socket.exists());
        let lease = Lease::bind(&socket, child.id(), started).unwrap();
        let unrelated = tokio::net::UnixStream::connect(&socket).await.unwrap();
        let (accepted, _) = lease.listener.accept().await.unwrap();
        assert!(!lease.accepts(&accepted), "same UID is not the registered SSH child");
        drop((unrelated, accepted));
        child.release().unwrap();
        let deadline = std::time::Instant::now() + Duration::from_secs(2);
        while !marker.exists() && std::time::Instant::now() < deadline {
            tokio::time::sleep(Duration::from_millis(10)).await;
        }
        assert!(marker.exists(), "child did not execute after lease readiness");
        assert_eq!(process_start(child.id()), Some(started));
        assert!(child.wait().unwrap().success());
        drop(lease);
        assert!(!socket.exists());
    }

    #[test]
    fn cancelling_before_lease_readiness_never_executes_ssh_and_reaps_the_child() {
        let dir = tempfile::tempdir().unwrap();
        let marker = dir.path().join("must-not-execute");
        let child = GatedChild::spawn(&marker_command(&marker)).unwrap();
        let (pid, started) = (child.id(), child.started());
        drop(child);
        assert!(!marker.exists());
        assert_ne!(process_start(pid), Some(started));
    }

    #[tokio::test]
    async fn missing_or_mismatched_generation_cannot_create_a_lease() {
        let dir = tempfile::tempdir().unwrap();
        let path = dir.path().join("must-not-exist");
        let pid = std::process::id();
        let started = process_start(pid).unwrap();
        assert!(Lease::bind(&path, pid, 0).is_err());
        assert!(Lease::bind(&path, pid, started.wrapping_add(1)).is_err());
        assert!(Lease::bind(&path, 0, started).is_err());
        assert!(!path.exists());
    }

    #[tokio::test]
    async fn same_pid_with_another_lifetime_is_not_authorized() {
        let dir = tempfile::tempdir().unwrap();
        let path = dir.path().join("lease");
        let pid = std::process::id();
        let started = process_start(pid).unwrap();
        let mut lease = Lease::bind(&path, pid, started).unwrap();
        let _client = tokio::net::UnixStream::connect(&path).await.unwrap();
        let (server, _) = lease.listener.accept().await.unwrap();
        assert!(lease.accepts(&server));
        // Deterministically exercise generation mismatch without racing the OS PID allocator.
        lease.started = started.wrapping_add(1);
        assert!(!lease.accepts(&server));
    }
}
