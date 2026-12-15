//! Authenticate a kernel Mach sender, then hand it a private stream.
//! The existing JSON/Git framing and disconnect-driven cancellation remain unchanged.
use crate::{error::{AgentError, Result}, ipc::IpcState, peer_auth::MachPeer,
    ssh_broker::{ReceivePort, SendPort}, PeerAuthConfig};
use std::{ffi::CString, os::fd::{AsRawFd, FromRawFd}, os::unix::net::UnixStream,
    sync::{Arc, atomic::{AtomicBool, Ordering}}, time::Duration};
use tokio::sync::Mutex;

extern "C" {
    fn cp_mach_publish(name: *const std::ffi::c_char, port: u32) -> i32;
    fn cp_mach_unpublish(name: *const std::ffi::c_char, own: u32);
    fn cp_mach_lookup(name: *const std::ffi::c_char, port: *mut u32) -> i32;
    fn cp_mach_send_stream(destination: u32, fd: i32) -> i32;
    fn cp_mach_receive_stream(port: u32, timeout: u32, fd: *mut i32, audit: *mut u8) -> i32;
}
const OPEN: &[u8] = b"credpivot-private-stream-v1";
const MAX_CONNECTIONS: usize = 64;

fn service() -> CString {
    CString::new(format!("com.credpivot.ipc.{}.{}", unsafe { libc::geteuid() },
        if crate::MACOS_DEBUG_BUILD { "debug" } else { "release" })).unwrap()
}

struct Published {
    port: ReceivePort,
    name: CString,
}
impl Drop for Published {
    fn drop(&mut self) { unsafe { cp_mach_unpublish(self.name.as_ptr(), self.port.0) }; }
}

pub(crate) struct Server {
    stopping: Arc<AtomicBool>,
    thread: Option<std::thread::JoinHandle<()>>,
}
impl Server {
    pub(crate) fn start(state: Arc<Mutex<IpcState>>, cfg: PeerAuthConfig) -> Result<Self> {
        let port = ReceivePort::new().map_err(AgentError::Protocol)?;
        let name = service();
        if unsafe { cp_mach_publish(name.as_ptr(), port.0) } != 0 {
            return Err(AgentError::Protocol("trusted IPC service registration failed".into()));
        }
        let published = Published { port, name };
        let stopping = Arc::new(AtomicBool::new(false));
        let stop = stopping.clone();
        let runtime = tokio::runtime::Handle::current();
        let thread = std::thread::Builder::new().name("credpivot-trusted-ipc".into()).spawn(move || {
            let mut tasks = tokio::task::JoinSet::new();
            while !stop.load(Ordering::Acquire) {
                while tasks.try_join_next().is_some() {}
                let message = match published.port.receive_bounded(250, OPEN.len()) {
                    Ok(Some(message)) => message,
                    Ok(None) => continue,
                    Err(_) => break,
                };
                if message.data.as_slice() != OPEN || tasks.len() >= MAX_CONNECTIONS { continue; }
                let Some(reply) = message.reply else { continue; };
                let peer = match crate::peer_auth::authenticate_mach_peer(&message.audit, &cfg) {
                    Ok(peer) => peer,
                    Err(_) => continue,
                };
                let Ok((server, client)) = UnixStream::pair() else { continue; };
                if server.set_nonblocking(true).is_err() { continue; }
                if unsafe { cp_mach_send_stream(reply.0, client.as_raw_fd()) } != 0 { continue; }
                // No pathname, no PID lookup, and no later accept can substitute this endpoint.
                drop(client);
                let state = state.clone();
                tasks.spawn_on(async move {
                    let Ok(mut stream) = tokio::net::UnixStream::from_std(server) else { return; };
                    let result = match peer {
                        MachPeer::NativeHost => crate::ipc::handle_authenticated_ipc(
                            &mut stream, state, crate::PeerKind::NativeHost).await,
                        MachPeer::Git(peer) => {
                            let vault = state.lock().await.vault.clone();
                            crate::ssh_agent::serve_trusted_git(&mut stream, vault, peer).await
                        }
                    };
                    if result.is_err() {
                        crate::diagnostics::debug("ipc", "private connection ended");
                    }
                }, &runtime);
            }
            tasks.abort_all();
        })?;
        Ok(Self { stopping, thread: Some(thread) })
    }
}
impl Drop for Server {
    fn drop(&mut self) {
        self.stopping.store(true, Ordering::Release);
        if let Some(thread) = self.thread.take() { let _ = thread.join(); }
    }
}

pub(crate) fn connect() -> Result<UnixStream> {
    let mut destination = 0;
    if unsafe { cp_mach_lookup(service().as_ptr(), &mut destination) } != 0 {
        return Err(std::io::Error::new(std::io::ErrorKind::NotFound, "CredPivot App is unavailable").into());
    }
    connect_to(SendPort(destination))
}

fn connect_to(destination: SendPort) -> Result<UnixStream> {
    let receive = ReceivePort::new().map_err(AgentError::Protocol)?;
    destination.send(receive.0, OPEN).map_err(AgentError::Protocol)?;
    let (mut fd, mut audit) = (-1, [0; 32]);
    let result = unsafe { cp_mach_receive_stream(receive.0, 10_000, &mut fd, audit.as_mut_ptr()) };
    if result != 0 || fd < 0 {
        return Err(AgentError::PeerDenied("trusted IPC handshake failed; update the App and helper".into()));
    }
    // Own the descriptor before validating so every rejection closes it. Never write
    // browser data, repository context, or credentials before authenticating the App.
    let stream = unsafe { UnixStream::from_raw_fd(fd) };
    crate::peer_auth::verify_ipc_app(&audit)?;
    stream.set_write_timeout(Some(Duration::from_secs(10)))?;
    Ok(stream)
}

#[cfg(test)]
mod tests {
    use super::*;
    use std::io::{Read, Write};
    extern "C" { fn cp_mach_send_refs(port: u32) -> u32; }

    fn private_port() -> (Published, SendPort) {
        let port = ReceivePort::new().unwrap();
        let name = CString::new(format!("com.credpivot.test.{}", uuid::Uuid::new_v4())).unwrap();
        assert_eq!(unsafe { cp_mach_publish(name.as_ptr(), port.0) }, 0);
        let mut send = 0;
        assert_eq!(unsafe { cp_mach_lookup(name.as_ptr(), &mut send) }, 0);
        (Published { port, name }, SendPort(send))
    }

    fn receive(port: &ReceivePort) -> (UnixStream, [u8; 32]) {
        let (mut fd, mut audit) = (-1, [0; 32]);
        assert_eq!(unsafe { cp_mach_receive_stream(port.0, 1000, &mut fd, audit.as_mut_ptr()) }, 0);
        assert!(fd >= 0);
        (unsafe { UnixStream::from_raw_fd(fd) }, audit)
    }

    #[test]
    fn private_stream_carries_kernel_identity_and_eof_without_a_named_socket() {
        // A transferred endpoint must be this socket pair, not a later pathname accept.
        let (published, destination) = private_port();
        let (mut server, client) = UnixStream::pair().unwrap();
        server.set_read_timeout(Some(Duration::from_secs(1))).unwrap();
        assert_eq!(unsafe { cp_mach_send_stream(destination.0, client.as_raw_fd()) }, 0);
        drop(client);
        let (mut received, audit) = receive(&published.port);
        assert_eq!(u32::from_ne_bytes(audit[20..24].try_into().unwrap()), std::process::id());
        assert_eq!(u32::from_ne_bytes(audit[4..8].try_into().unwrap()), unsafe { libc::geteuid() });
        assert_ne!(unsafe { libc::fcntl(received.as_raw_fd(), libc::F_GETFD) } & libc::FD_CLOEXEC, 0);
        received.write_all(b"private").unwrap();
        let mut data = [0; 7];
        server.read_exact(&mut data).unwrap();
        assert_eq!(&data, b"private");
        drop(received);
        assert_eq!(server.read(&mut [0]).unwrap(), 0);
    }

    #[test]
    fn wrong_wire_format_and_non_socket_descriptors_are_rejected() {
        let (published, destination) = private_port();
        let file = tempfile::tempfile().unwrap();
        assert_eq!(unsafe { cp_mach_send_stream(destination.0, file.as_raw_fd()) }, 0);
        let (mut fd, mut audit) = (-1, [0; 32]);
        assert_eq!(unsafe { cp_mach_receive_stream(published.port.0, 1000, &mut fd, audit.as_mut_ptr()) }, 2);
        assert_eq!(fd, -1);
        destination.send(0, b"not a descriptor reply").unwrap();
        assert_eq!(unsafe { cp_mach_receive_stream(published.port.0, 1000, &mut fd, audit.as_mut_ptr()) }, 2);
        let (_server, client) = UnixStream::pair().unwrap();
        assert_eq!(unsafe { cp_mach_send_stream(destination.0, client.as_raw_fd()) }, 0);
        drop(receive(&published.port));
    }

    #[test]
    fn ssh_decoder_still_rejects_complex_stream_messages_and_drops_the_right() {
        let (published, destination) = private_port();
        let (mut server, client) = UnixStream::pair().unwrap();
        server.set_read_timeout(Some(Duration::from_secs(1))).unwrap();
        assert_eq!(unsafe { cp_mach_send_stream(destination.0, client.as_raw_fd()) }, 0);
        drop(client);
        assert!(published.port.receive_bounded(1000, 4096).unwrap().is_none());
        assert_eq!(server.read(&mut [0]).unwrap(), 0);
    }

    #[test]
    fn full_queue_and_port_destruction_release_transferred_endpoints() {
        let (published, destination) = private_port();
        let (mut server, client) = UnixStream::pair().unwrap();
        server.set_read_timeout(Some(Duration::from_secs(1))).unwrap();
        let refs = unsafe { cp_mach_send_refs(destination.0) };
        for _ in 0..5 { assert_eq!(unsafe { cp_mach_send_stream(destination.0, client.as_raw_fd()) }, 0); }
        assert_ne!(unsafe { cp_mach_send_stream(destination.0, client.as_raw_fd()) }, 0);
        assert_eq!(unsafe { cp_mach_send_refs(destination.0) }, refs);
        drop(client);
        drop(published);
        assert_eq!(server.read(&mut [0]).unwrap(), 0);
    }

    #[test]
    fn counterfeit_app_is_rejected_before_any_business_bytes_are_written() {
        let (published, destination) = private_port();
        let server = std::thread::spawn(move || {
            let request = published.port.receive_bounded(1000, OPEN.len()).unwrap().unwrap();
            assert_eq!(request.data.as_slice(), OPEN);
            let (mut server, client) = UnixStream::pair().unwrap();
            server.set_read_timeout(Some(Duration::from_secs(2))).unwrap();
            assert_eq!(unsafe { cp_mach_send_stream(request.reply.unwrap().0, client.as_raw_fd()) }, 0);
            drop(client);
            // The test process is not the expected signed App. The client must close,
            // not send credential JSON to an unauthenticated service.
            assert_eq!(server.read(&mut [0]).unwrap(), 0);
        });
        assert!(connect_to(destination).is_err());
        server.join().unwrap();
    }

    #[test]
    fn kernel_sender_is_not_promoted_to_a_helper_by_a_claim_in_the_payload() {
        let (published, destination) = private_port();
        let reply = ReceivePort::new().unwrap();
        destination.send(reply.0, b"native-host").unwrap();
        let message = published.port.receive_bounded(1000, 128).unwrap().unwrap();
        let cfg = PeerAuthConfig { dev_skip_peer_check: false, ..PeerAuthConfig::default() };
        assert!(crate::peer_auth::authenticate_mach_peer(&message.audit, &cfg).is_err());
        let mut other_user = message.audit;
        other_user[4..8].copy_from_slice(&unsafe { libc::geteuid() }.wrapping_add(1).to_ne_bytes());
        assert!(crate::peer_auth::authenticate_mach_peer(&other_user, &cfg).is_err());
    }
}
