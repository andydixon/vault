// SPDX-License-Identifier: GPL-3.0-or-later

//! The mount's control channel and the few process primitives around it.
//!
//! Unix: a socket in the private per-user directory, mode 0600, and every
//! connection's peer UID checked (`SO_PEERCRED` on Linux, `getpeereid`
//! elsewhere). Windows (unverified): a named pipe whose only access-control
//! entry is this user's SID, remote clients rejected, created as the first
//! instance (so a pipe of that name made by anyone else is refused) and
//! always kept with a spare instance so the name cannot be taken over.
//!
//! Requests arrive whole: each connection is read on its own thread, with
//! a deadline (on Windows a timer that cancels the read), and handed over
//! as a line and a [`Conn`] to answer. On Windows a reply is waited out and
//! the pipe disconnected on a thread of its own, so a client that does not
//! read cannot hold up whoever answered it.

use std::io::{self, BufRead, Read, Write};
use std::path::Path;
use std::time::Duration;

/// Reads exactly `buf.len()` bytes from standard input with no buffering
/// in between (a secret is never copied into a library's buffer).
pub fn read_stdin_exact(buf: &mut [u8]) -> io::Result<()> {
    let mut done = 0;
    while done < buf.len() {
        match read_stdin(&mut buf[done..]) {
            Ok(0) => return Err(io::ErrorKind::UnexpectedEof.into()),
            Ok(n) => done += n,
            Err(e) if e.kind() == io::ErrorKind::Interrupted => {}
            Err(e) => return Err(e),
        }
    }
    Ok(())
}

#[cfg(unix)]
fn read_stdin(buf: &mut [u8]) -> io::Result<usize> {
    rustix::io::read(rustix::stdio::stdin(), buf).map_err(io::Error::from)
}

#[cfg(windows)]
fn read_stdin(buf: &mut [u8]) -> io::Result<usize> {
    use windows_sys::Win32::Foundation::ERROR_BROKEN_PIPE;
    use windows_sys::Win32::Storage::FileSystem::ReadFile;
    use windows_sys::Win32::System::Console::{GetStdHandle, STD_INPUT_HANDLE};
    let mut n = 0u32;
    let len = buf.len().min(u32::MAX as usize) as u32;
    // SAFETY: the process's own standard input handle, a buffer of `len`
    // writable bytes and a local for the count; no overlapped I/O.
    let ok = unsafe { ReadFile(GetStdHandle(STD_INPUT_HANDLE), buf.as_mut_ptr(), len, &mut n, std::ptr::null_mut()) };
    if ok == 0 {
        let e = io::Error::last_os_error();
        // The writer closed the pipe: end of file.
        return if e.raw_os_error() == Some(ERROR_BROKEN_PIPE as i32) {
            Ok(0)
        } else {
            Err(e)
        };
    }
    Ok(n as usize)
}

/// Points standard output at the null device, so a parent reading it to
/// the end sees the end now.
pub fn close_stdout() {
    #[cfg(unix)]
    if let Ok(null) = rustix::fs::open("/dev/null", rustix::fs::OFlags::WRONLY, rustix::fs::Mode::empty()) {
        let _ = rustix::stdio::dup2_stdout(&null);
    }
}

/// One accepted connection: answer it with `write_all`.
pub struct Conn(#[cfg(unix)] std::os::unix::net::UnixStream, #[cfg(windows)] PipeConn);

impl Write for Conn {
    fn write(&mut self, b: &[u8]) -> io::Result<usize> {
        self.0.write(b)
    }
    fn flush(&mut self) -> io::Result<()> {
        self.0.flush()
    }
}

/// Reads one line of at most `max` bytes; `None` without a newline.
fn line(r: impl Read, max: usize) -> Option<String> {
    let mut s = String::new();
    io::BufReader::new(r.take(max as u64)).read_line(&mut s).ok()?;
    s.ends_with('\n').then(|| s.trim_end().to_string())
}

/// Accepts connections forever on a thread of its own, reading each
/// request on another, and passes `(line, conn)` to `on`. A connection
/// from another user, or with no full line within the deadline, is
/// dropped unanswered.
pub fn serve(l: Listener, max: usize, deadline: Duration, on: impl Fn(String, Conn) + Send + Sync + 'static) -> io::Result<()> {
    let on = std::sync::Arc::new(on);
    std::thread::Builder::new().name("control".into()).spawn(move || {
        loop {
            let c = match l.accept(deadline) {
                Ok(c) => c,
                Err(e) if e.kind() == io::ErrorKind::PermissionDenied => continue,
                // Out of descriptors and the like: do not spin.
                Err(_) => {
                    std::thread::sleep(Duration::from_millis(100));
                    continue;
                }
            };
            let on = std::sync::Arc::clone(&on);
            let _ = std::thread::Builder::new().name("control-request".into()).spawn(move || {
                if let Some(req) = c.request(max) {
                    on(req, c);
                }
            });
        }
    })?;
    Ok(())
}

/// Sends `req` and a newline to the endpoint at `path`; returns the reply
/// line (at most `max` bytes, without its newline), all within `deadline`.
pub fn request(path: &Path, req: &str, deadline: Duration, max: usize) -> io::Result<String> {
    imp::request(path, req, deadline, max)
}

pub use imp::{Listener, Parent};

#[cfg(unix)]
pub use imp::same_user;

#[cfg(unix)]
mod imp {
    use super::*;
    use std::os::unix::net::{UnixListener, UnixStream};

    pub struct Listener(UnixListener);

    impl Listener {
        /// Binds `path` (removing a stale socket first), mode 0600.
        pub fn bind(path: &Path) -> io::Result<Listener> {
            use std::os::unix::fs::PermissionsExt;
            let _ = std::fs::remove_file(path);
            let l = UnixListener::bind(path)?;
            std::fs::set_permissions(path, std::fs::Permissions::from_mode(0o600))?;
            Ok(Listener(l))
        }

        pub(super) fn accept(&self, deadline: Duration) -> io::Result<Conn> {
            let (c, _) = self.0.accept()?;
            if !same_user(&c) {
                return Err(io::ErrorKind::PermissionDenied.into());
            }
            c.set_read_timeout(Some(deadline))?;
            c.set_write_timeout(Some(deadline))?;
            Ok(Conn(c))
        }
    }

    impl Conn {
        pub(super) fn request(&self, max: usize) -> Option<String> {
            line(&self.0, max)
        }
    }

    /// Whether the process at the other end of `c` runs as this user
    /// (false when that cannot be established). For the mount's control
    /// socket and the key agent's.
    pub fn same_user(c: &UnixStream) -> bool {
        peer_uid(c) == Some(rustix::process::getuid().as_raw())
    }

    #[cfg(any(target_os = "linux", target_os = "android"))]
    fn peer_uid(c: &UnixStream) -> Option<u32> {
        rustix::net::sockopt::socket_peercred(c).ok().map(|c| c.uid.as_raw())
    }

    #[cfg(not(any(target_os = "linux", target_os = "android")))]
    fn peer_uid(c: &UnixStream) -> Option<u32> {
        use std::os::fd::AsRawFd;
        let (mut uid, mut gid) = (0, 0);
        // SAFETY: getpeereid on a connected socket we own, writing two locals.
        (unsafe { libc::getpeereid(c.as_raw_fd(), &mut uid, &mut gid) } == 0).then_some(uid)
    }

    pub fn request(path: &Path, req: &str, deadline: Duration, max: usize) -> io::Result<String> {
        let mut c = UnixStream::connect(path)?;
        c.set_read_timeout(Some(deadline))?;
        c.set_write_timeout(Some(deadline))?;
        c.write_all(format!("{req}\n").as_bytes())?;
        let mut r = String::new();
        io::BufReader::new(c.take(max as u64)).read_line(&mut r)?;
        Ok(r.trim_end().to_string())
    }

    /// The worker that started this watchdog, and only it.
    pub struct Parent {
        #[cfg(any(target_os = "linux", target_os = "android"))]
        fd: std::os::fd::OwnedFd,
        pid: rustix::process::Pid,
    }

    impl Parent {
        pub fn open(pid: u32) -> io::Result<Parent> {
            let pid = i32::try_from(pid)
                .ok()
                .and_then(rustix::process::Pid::from_raw)
                .ok_or(io::ErrorKind::InvalidInput)?;
            if rustix::process::getppid() != Some(pid) {
                return Err(io::Error::other("not started by that process"));
            }
            Ok(Parent {
                // A pidfd cannot name another process that reuses the number.
                #[cfg(any(target_os = "linux", target_os = "android"))]
                fd: rustix::process::pidfd_open(pid, rustix::process::PidfdFlags::empty())?,
                pid,
            })
        }

        pub fn kill(&self) {
            #[cfg(any(target_os = "linux", target_os = "android"))]
            let _ = rustix::process::pidfd_send_signal(&self.fd, rustix::process::Signal::KILL);
            // Elsewhere: only while it is still our parent, so the number
            // cannot have been reused.
            #[cfg(not(any(target_os = "linux", target_os = "android")))]
            if rustix::process::getppid() == Some(self.pid) {
                let _ = rustix::process::kill_process(self.pid, rustix::process::Signal::KILL);
            }
            let _ = self.pid;
        }
    }
}

/// A connected server end of the pipe. Unverified.
#[cfg(windows)]
pub struct PipeConn {
    /// Taken when dropped.
    pipe: Option<std::fs::File>,
    /// How long the client has to send its request.
    deadline: Duration,
}

#[cfg(windows)]
impl Write for PipeConn {
    fn write(&mut self, b: &[u8]) -> io::Result<usize> {
        match self.pipe.as_mut() {
            Some(f) => f.write(b),
            None => Err(io::ErrorKind::BrokenPipe.into()),
        }
    }
    fn flush(&mut self) -> io::Result<()> {
        match self.pipe.as_mut() {
            Some(f) => f.flush(),
            None => Ok(()),
        }
    }
}

#[cfg(windows)]
impl Drop for PipeConn {
    fn drop(&mut self) {
        let Some(pipe) = self.pipe.take() else { return };
        // FlushFileBuffers returns only when the client has read the reply
        // or closed its end. Whoever drops the connection (the session
        // loop, after answering) must not wait for that, so it happens on
        // a thread that ends with the client. If the thread cannot start,
        // the handle is just closed.
        let _ = std::thread::Builder::new().name("control-reply".into()).spawn(move || {
            use std::os::windows::io::AsRawHandle;
            use windows_sys::Win32::Storage::FileSystem::FlushFileBuffers;
            use windows_sys::Win32::System::Pipes::DisconnectNamedPipe;
            // SAFETY: our own server pipe handle, open until `pipe` is
            // dropped at the end of this closure: let the client read the
            // reply before the instance is disconnected.
            unsafe {
                FlushFileBuffers(pipe.as_raw_handle());
                DisconnectNamedPipe(pipe.as_raw_handle());
            }
        });
    }
}

/// Named pipes. Unverified.
#[cfg(windows)]
mod imp {
    use super::*;
    use std::os::windows::io::FromRawHandle;
    use windows_sys::Win32::Foundation::{
        CloseHandle, ERROR_PIPE_BUSY, ERROR_PIPE_CONNECTED, GetLastError, HANDLE, INVALID_HANDLE_VALUE, LocalFree,
    };
    use windows_sys::Win32::Security::Authorization::{
        ConvertSidToStringSidW, ConvertStringSecurityDescriptorToSecurityDescriptorW, SDDL_REVISION_1,
    };
    use windows_sys::Win32::Security::{
        GetTokenInformation, PSECURITY_DESCRIPTOR, SECURITY_ATTRIBUTES, TOKEN_QUERY, TOKEN_USER, TokenUser,
    };
    use windows_sys::Win32::Storage::FileSystem::{FILE_FLAG_FIRST_PIPE_INSTANCE, PIPE_ACCESS_DUPLEX};
    use windows_sys::Win32::System::IO::CancelIoEx;
    use windows_sys::Win32::System::Pipes::{
        ConnectNamedPipe, CreateNamedPipeW, PIPE_READMODE_BYTE, PIPE_REJECT_REMOTE_CLIENTS, PIPE_TYPE_BYTE, PIPE_UNLIMITED_INSTANCES,
        PIPE_WAIT, WaitNamedPipeW,
    };
    use windows_sys::Win32::System::Threading::{GetCurrentProcess, OpenProcess, OpenProcessToken, PROCESS_TERMINATE, TerminateProcess};

    fn wide(s: &std::ffi::OsStr) -> Vec<u16> {
        use std::os::windows::ffi::OsStrExt;
        s.encode_wide().chain(Some(0)).collect()
    }

    /// This process's user SID as a string (`S-1-5-21-…`).
    pub fn user_sid() -> io::Result<String> {
        // SAFETY: the token handle and buffers are locals, sized as the
        // first GetTokenInformation call reports; the SID string is freed
        // with LocalFree as documented.
        unsafe {
            let mut tok: HANDLE = std::ptr::null_mut();
            if OpenProcessToken(GetCurrentProcess(), TOKEN_QUERY, &mut tok) == 0 {
                return Err(io::Error::last_os_error());
            }
            let mut len = 0u32;
            GetTokenInformation(tok, TokenUser, std::ptr::null_mut(), 0, &mut len);
            let mut buf = vec![0u64; (len as usize).div_ceil(8)];
            let ok = GetTokenInformation(tok, TokenUser, buf.as_mut_ptr().cast(), len, &mut len);
            CloseHandle(tok);
            if ok == 0 {
                return Err(io::Error::last_os_error());
            }
            let user = &*buf.as_ptr().cast::<TOKEN_USER>();
            let mut s: *mut u16 = std::ptr::null_mut();
            if ConvertSidToStringSidW(user.User.Sid, &mut s) == 0 {
                return Err(io::Error::last_os_error());
            }
            let n = (0..).take_while(|&i| *s.add(i) != 0).count();
            let out = String::from_utf16_lossy(std::slice::from_raw_parts(s, n));
            LocalFree(s.cast());
            Ok(out)
        }
    }

    struct Sd(PSECURITY_DESCRIPTOR);
    impl Drop for Sd {
        fn drop(&mut self) {
            // SAFETY: allocated by ConvertStringSecurityDescriptor…, freed once.
            unsafe { LocalFree(self.0) };
        }
    }

    struct H(HANDLE);
    // SAFETY: a pipe handle, usable from any thread.
    unsafe impl Send for H {}

    impl H {
        fn raw(&self) -> HANDLE {
            self.0
        }
    }

    /// The pipe's buffers, in bytes. A reply must fit the output buffer
    /// whole (the longest, a `status` line, is under 16 KiB): a write
    /// within it completes at once, where a larger one would wait for the
    /// client to read.
    const BUFFER: u32 = 32 << 10;

    pub struct Listener {
        name: Vec<u16>,
        sd: Sd,
        next: std::sync::Mutex<H>,
    }
    // SAFETY: the descriptor is read-only after creation; the spare handle
    // is behind a mutex.
    unsafe impl Send for Listener {}
    unsafe impl Sync for Listener {}

    impl Listener {
        fn instance(&self, first: bool) -> io::Result<H> {
            let sa = SECURITY_ATTRIBUTES {
                nLength: std::mem::size_of::<SECURITY_ATTRIBUTES>() as u32,
                lpSecurityDescriptor: self.sd.0,
                bInheritHandle: 0,
            };
            let mode = PIPE_ACCESS_DUPLEX | if first { FILE_FLAG_FIRST_PIPE_INSTANCE } else { 0 };
            // SAFETY: a NUL-terminated name, attributes pointing to our live
            // descriptor; the handle is owned by the caller.
            let h = unsafe {
                CreateNamedPipeW(
                    self.name.as_ptr(),
                    mode,
                    PIPE_TYPE_BYTE | PIPE_READMODE_BYTE | PIPE_WAIT | PIPE_REJECT_REMOTE_CLIENTS,
                    PIPE_UNLIMITED_INSTANCES,
                    BUFFER,
                    4096,
                    0,
                    &sa,
                )
            };
            if h == INVALID_HANDLE_VALUE {
                Err(io::Error::last_os_error())
            } else {
                Ok(H(h))
            }
        }

        /// Creates the pipe `path` (`\\.\pipe\…`), refusing a name in use.
        pub fn bind(path: &Path) -> io::Result<Listener> {
            let sddl = wide(format!("D:P(A;;GA;;;{})", user_sid()?).as_ref());
            let mut sd: PSECURITY_DESCRIPTOR = std::ptr::null_mut();
            // SAFETY: a NUL-terminated SDDL string and a local out pointer.
            if unsafe {
                ConvertStringSecurityDescriptorToSecurityDescriptorW(sddl.as_ptr(), SDDL_REVISION_1, &mut sd, std::ptr::null_mut())
            } == 0
            {
                return Err(io::Error::last_os_error());
            }
            let mut l = Listener {
                name: wide(path.as_os_str()),
                sd: Sd(sd),
                next: std::sync::Mutex::new(H(std::ptr::null_mut())),
            };
            let first = l.instance(true)?;
            *l.next.get_mut().unwrap_or_else(|e| e.into_inner()) = first;
            Ok(l)
        }

        pub(super) fn accept(&self, deadline: Duration) -> io::Result<Conn> {
            let mut next = self.next.lock().unwrap_or_else(|e| e.into_inner());
            // SAFETY: the spare instance we own; blocking connect.
            let ok = unsafe { ConnectNamedPipe(next.0, std::ptr::null_mut()) } != 0;
            // SAFETY: reads the thread's last error.
            if !ok && unsafe { GetLastError() } != ERROR_PIPE_CONNECTED {
                let e = io::Error::last_os_error();
                // SAFETY: as above; replaced by a fresh instance next time.
                unsafe { CloseHandle(next.0) };
                *next = self.instance(false)?;
                return Err(e);
            }
            // A spare before handing this one out: the name is never free.
            let h = std::mem::replace(&mut *next, self.instance(false)?);
            // SAFETY: a connected handle we own, now owned by the File.
            let pipe = unsafe { std::fs::File::from_raw_handle(h.0) };
            Ok(Conn(PipeConn {
                pipe: Some(pipe),
                deadline,
            }))
        }
    }

    impl Drop for Listener {
        fn drop(&mut self) {
            let h = self.next.get_mut().unwrap_or_else(|e| e.into_inner());
            // SAFETY: our spare instance, closed once.
            unsafe { CloseHandle(h.0) };
        }
    }

    impl Conn {
        /// A pipe read has no deadline of its own: a timer cancels it
        /// when the client has not sent its line in time, and the
        /// connection is then dropped unanswered.
        pub(super) fn request(&self, max: usize) -> Option<String> {
            use std::os::windows::io::AsRawHandle;
            use std::sync::{Arc, Condvar, Mutex};
            let pipe = self.0.pipe.as_ref()?;
            let deadline = self.0.deadline;
            // Set, under the lock, once the read below has returned.
            let finished = Arc::new((Mutex::new(false), Condvar::new()));
            let timer = {
                let finished = Arc::clone(&finished);
                let handle = H(pipe.as_raw_handle());
                std::thread::Builder::new().name("control-deadline".into()).spawn(move || {
                    let (lock, wake) = &*finished;
                    let guard = lock.lock().unwrap_or_else(|e| e.into_inner());
                    let (guard, _) = wake
                        .wait_timeout_while(guard, deadline, |done| !*done)
                        .unwrap_or_else(|e| e.into_inner());
                    if !*guard {
                        // SAFETY: the handle is open: the reader cannot
                        // return, and so cannot close it, before it has
                        // taken the lock held here, and it joins this
                        // thread besides. CancelIoEx with no OVERLAPPED
                        // cancels the pending read on the handle, issued
                        // by another thread of this process; with none
                        // pending it does nothing.
                        unsafe { CancelIoEx(handle.raw(), std::ptr::null()) };
                    }
                })
            };
            // Without the timer nothing would bound the read.
            let timer = timer.ok()?;
            let got = line(pipe, max);
            *finished.0.lock().unwrap_or_else(|e| e.into_inner()) = true;
            finished.1.notify_all();
            let _ = timer.join();
            got
        }
    }

    pub fn request(path: &Path, req: &str, deadline: Duration, max: usize) -> io::Result<String> {
        let (path, req) = (path.to_path_buf(), req.to_string());
        let (tx, rx) = std::sync::mpsc::channel();
        // Pipes have no read deadline: the exchange runs on a thread that
        // is abandoned if the deadline passes.
        std::thread::spawn(move || {
            let r = (|| {
                let open = || std::fs::OpenOptions::new().read(true).write(true).open(&path);
                let mut f = match open() {
                    Err(e) if e.raw_os_error() == Some(ERROR_PIPE_BUSY as i32) => {
                        // SAFETY: a NUL-terminated name; waits at most the deadline.
                        unsafe { WaitNamedPipeW(wide(path.as_os_str()).as_ptr(), deadline.as_millis().min(u32::MAX as u128) as u32) };
                        open()?
                    }
                    r => r?,
                };
                f.write_all(format!("{req}\n").as_bytes())?;
                let mut r = String::new();
                io::BufReader::new((&f).take(max as u64)).read_line(&mut r)?;
                Ok::<_, io::Error>(r.trim_end().to_string())
            })();
            let _ = tx.send(r);
        });
        rx.recv_timeout(deadline).map_err(|_| io::Error::from(io::ErrorKind::TimedOut))?
    }

    /// The worker that started this watchdog. Windows has no parent check:
    /// the handle is opened at once, while the worker (which holds our
    /// pipe) is alive, so it cannot name a reused process ID.
    pub struct Parent(HANDLE);
    // SAFETY: a process handle, usable from any thread.
    unsafe impl Send for Parent {}

    impl Parent {
        pub fn open(pid: u32) -> io::Result<Parent> {
            // SAFETY: opens a handle we own and close on drop.
            let h = unsafe { OpenProcess(PROCESS_TERMINATE, 0, pid) };
            if h.is_null() {
                Err(io::Error::last_os_error())
            } else {
                Ok(Parent(h))
            }
        }

        pub fn kill(&self) {
            // SAFETY: our handle, opened with PROCESS_TERMINATE.
            unsafe { TerminateProcess(self.0, 1) };
        }
    }

    impl Drop for Parent {
        fn drop(&mut self) {
            // SAFETY: our handle, closed once.
            unsafe { CloseHandle(self.0) };
        }
    }
}

#[cfg(windows)]
pub use imp::user_sid;

#[cfg(all(test, unix))]
mod tests {
    use super::*;

    #[test]
    fn request_and_reply_over_the_channel() {
        let dir = std::env::temp_dir().join(format!("vault-ipc-{}", std::process::id()));
        let _ = std::fs::create_dir(&dir);
        let sock = dir.join("s");
        let l = Listener::bind(&sock).unwrap();
        serve(l, 64, Duration::from_secs(2), |req, mut c| {
            let _ = c.write_all(format!("ok {req}\n").as_bytes());
        })
        .unwrap();
        assert_eq!(request(&sock, "v1 ping", Duration::from_secs(2), 64).unwrap(), "ok v1 ping");
        // An over-long request gets no answer.
        assert_eq!(request(&sock, &"x".repeat(100), Duration::from_secs(2), 64).unwrap_or_default(), "");
        let _ = std::fs::remove_dir_all(&dir);
    }

    #[test]
    fn a_peer_of_this_process_is_the_same_user() {
        let (a, b) = std::os::unix::net::UnixStream::pair().unwrap();
        assert!(same_user(&a) && same_user(&b));
    }
}
