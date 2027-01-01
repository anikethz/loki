//! What differs between systems: who may connect, and how a silent connection
//! is dropped.

use std::{io, path::Path, time::Duration};

use interprocess::local_socket::{Listener, ListenerOptions, Name, Stream};

/// Creates the data directory, private to this user where the system needs it
/// to be (the Unix socket lives in it).
pub fn prepare_dir(dir: &Path) -> io::Result<()> {
    #[cfg(unix)]
    {
        use std::{
            fs,
            os::unix::fs::{DirBuilderExt, PermissionsExt},
        };
        fs::DirBuilder::new()
            .recursive(true)
            .mode(0o700)
            .create(dir)?;
        // Fails if the directory belongs to someone else.
        fs::set_permissions(dir, fs::Permissions::from_mode(0o700))
    }
    #[cfg(not(unix))]
    {
        std::fs::create_dir_all(dir)
    }
}

/// Removes a socket left behind by a copy that did not exit cleanly. Call only
/// while holding the instance lock, so that no live server owns it.
#[cfg(unix)]
pub fn remove_stale_socket(path: &Path) -> io::Result<()> {
    use std::{fs, os::unix::fs::FileTypeExt};
    match fs::symlink_metadata(path) {
        Ok(metadata) if metadata.file_type().is_socket() => fs::remove_file(path),
        Ok(_) => Err(io::Error::new(
            io::ErrorKind::AlreadyExists,
            "the socket path is taken by something that is not a socket",
        )),
        Err(e) if e.kind() == io::ErrorKind::NotFound => Ok(()),
        Err(e) => Err(e),
    }
}

/// Listens on `name`. On Windows the pipe's security descriptor admits only the
/// current user, and remote clients are refused (the library's default).
pub fn listen(name: Name<'_>) -> io::Result<Listener> {
    let options = ListenerOptions::new().name(name);
    #[cfg(windows)]
    let options = {
        use interprocess::os::windows::{
            local_socket::ListenerOptionsExt, security_descriptor::SecurityDescriptor,
        };
        let sid = current_user_sid()?;
        // Owner: this user, so the bridge can check who it is talking to.
        // Protected DACL with a single entry: this user.
        let sddl = widestring::U16CString::from_str(format!("O:{sid}D:P(A;;GA;;;{sid})"))
            .map_err(|_| io::Error::other("invalid security descriptor"))?;
        options.security_descriptor(SecurityDescriptor::deserialize(&sddl)?)
    };
    options.create_sync()
}

#[cfg(windows)]
fn current_user_sid() -> io::Result<String> {
    use std::ptr;
    use windows_sys::Win32::{
        Foundation::{CloseHandle, HANDLE, LocalFree},
        Security::{
            Authorization::ConvertSidToStringSidW, GetTokenInformation, TOKEN_QUERY, TOKEN_USER,
            TokenUser,
        },
        System::Threading::{GetCurrentProcess, OpenProcessToken},
    };

    // SAFETY: every pointer passed is valid for the call, the buffer is large
    // and aligned enough for TOKEN_USER, and what Windows allocates is freed.
    unsafe {
        let mut token: HANDLE = ptr::null_mut();
        if OpenProcessToken(GetCurrentProcess(), TOKEN_QUERY, &mut token) == 0 {
            return Err(io::Error::last_os_error());
        }
        let mut buffer = [0u64; 64];
        let mut length = 0;
        let found = GetTokenInformation(
            token,
            TokenUser,
            buffer.as_mut_ptr().cast(),
            size_of_val(&buffer) as u32,
            &mut length,
        );
        let error = io::Error::last_os_error();
        CloseHandle(token);
        if found == 0 {
            return Err(error);
        }
        let user = &*buffer.as_ptr().cast::<TOKEN_USER>();
        let mut text: *mut u16 = ptr::null_mut();
        if ConvertSidToStringSidW(user.User.Sid, &mut text) == 0 {
            return Err(io::Error::last_os_error());
        }
        let mut end = 0;
        while *text.add(end) != 0 {
            end += 1;
        }
        let sid = String::from_utf16_lossy(std::slice::from_raw_parts(text, end));
        LocalFree(text.cast());
        Ok(sid)
    }
}

/// Whether the client is still there waiting for its reply. Never blocks. A
/// client that sends more while it waits breaks the protocol, and counts as
/// gone, because unread data could hide that it has closed the connection.
pub fn peer_waiting(stream: &Stream) -> bool {
    #[cfg(windows)]
    {
        use std::{
            os::windows::io::{AsHandle, AsRawHandle},
            ptr,
        };
        use windows_sys::Win32::System::Pipes::PeekNamedPipe;

        let Stream::NamedPipe(pipe) = stream;
        let mut available = 0;
        // SAFETY: the handle is open, nothing is copied, and `available` is valid.
        let open = unsafe {
            PeekNamedPipe(
                pipe.as_handle().as_raw_handle(),
                ptr::null_mut(),
                0,
                ptr::null_mut(),
                &mut available,
                ptr::null_mut(),
            )
        };
        open != 0 && available == 0
    }
    #[cfg(unix)]
    {
        use std::os::fd::{AsFd, AsRawFd};

        let Stream::UdSocket(socket) = stream;
        let mut poll = libc::pollfd {
            fd: socket.as_fd().as_raw_fd(),
            events: libc::POLLIN,
            revents: 0,
        };
        // Readable means data or end of file; hang-ups are always reported.
        // SAFETY: one valid `pollfd`, and no waiting.
        match unsafe { libc::poll(&mut poll, 1, 0) } {
            0 => true,
            -1 => io::Error::last_os_error().kind() == io::ErrorKind::Interrupted,
            _ => false,
        }
    }
}

/// Connects to a copy of the app that is already listening, and makes sure it
/// is this user's before anything is said to it.
pub fn connect_to_own(name: &Name<'static>) -> io::Result<Stream> {
    #[cfg(windows)]
    {
        let stream = connect_identified(name)?;
        verify_owner(&stream)?;
        Ok(stream)
    }
    #[cfg(unix)]
    {
        use interprocess::local_socket::traits::Stream as _;
        // The socket lives in a directory only this user can enter.
        Stream::connect(name.clone())
    }
}

/// Opens the pipe so that its server may learn who we are but not act as us.
/// The library's own connect cannot ask for that.
#[cfg(windows)]
fn connect_identified(name: &Name<'static>) -> io::Result<Stream> {
    use interprocess::os::windows::named_pipe::local_socket::Stream as PipeStream;
    use std::{
        fs::File,
        os::windows::{fs::OpenOptionsExt, io::OwnedHandle},
    };
    use windows_sys::Win32::{
        Foundation::ERROR_PIPE_BUSY,
        Storage::FileSystem::{FILE_FLAG_OVERLAPPED, SECURITY_IDENTIFICATION},
    };

    // The name type has no accessor; its `Debug` form quotes the path, with
    // the terminating NUL.
    let debug = format!("{name:?}");
    let path = debug
        .split('"')
        .nth(1)
        .map(|quoted| quoted.trim_end_matches(r"\0").replace(r"\\", r"\"))
        .filter(|path| path.starts_with(r"\\.\pipe\"))
        .ok_or_else(|| io::Error::other("could not tell the pipe's path"))?;
    let mut tries = 0;
    let pipe = loop {
        match File::options()
            .read(true)
            .write(true)
            .custom_flags(FILE_FLAG_OVERLAPPED)
            .security_qos_flags(SECURITY_IDENTIFICATION)
            .open(&path)
        {
            Ok(pipe) => break pipe,
            // Every instance is taken for a moment.
            Err(e) if e.raw_os_error() == Some(ERROR_PIPE_BUSY as i32) && tries < 100 => {
                tries += 1;
                std::thread::sleep(Duration::from_millis(20));
            }
            Err(e) => return Err(e),
        }
    };
    PipeStream::try_from(OwnedHandle::from(pipe))
        .map(Stream::from)
        .map_err(|_| io::Error::other("not a pipe"))
}

/// Refuses a pipe that another user created under our name.
#[cfg(windows)]
fn verify_owner(stream: &Stream) -> io::Result<()> {
    use std::{
        os::windows::io::{AsHandle, AsRawHandle},
        ptr,
    };
    use windows_sys::Win32::{
        Foundation::LocalFree,
        Security::{
            Authorization::{ConvertSidToStringSidW, GetSecurityInfo, SE_KERNEL_OBJECT},
            OWNER_SECURITY_INFORMATION, PSECURITY_DESCRIPTOR, PSID,
        },
    };

    let Stream::NamedPipe(pipe) = stream;
    let ours = current_user_sid()?;
    // SAFETY: every pointer passed is valid for its call, and what Windows
    // allocates is freed after its last use.
    let owner = unsafe {
        let mut owner: PSID = ptr::null_mut();
        let mut descriptor: PSECURITY_DESCRIPTOR = ptr::null_mut();
        let status = GetSecurityInfo(
            pipe.as_handle().as_raw_handle(),
            SE_KERNEL_OBJECT,
            OWNER_SECURITY_INFORMATION,
            &mut owner,
            ptr::null_mut(),
            ptr::null_mut(),
            ptr::null_mut(),
            &mut descriptor,
        );
        if status != 0 {
            return Err(io::Error::from_raw_os_error(status as i32));
        }
        let mut text: *mut u16 = ptr::null_mut();
        let converted = ConvertSidToStringSidW(owner, &mut text);
        LocalFree(descriptor);
        if converted == 0 {
            return Err(io::Error::last_os_error());
        }
        let mut end = 0;
        while *text.add(end) != 0 {
            end += 1;
        }
        let owner = String::from_utf16_lossy(std::slice::from_raw_parts(text, end));
        LocalFree(text.cast());
        owner
    };
    if owner == ours {
        Ok(())
    } else {
        Err(io::Error::new(
            io::ErrorKind::PermissionDenied,
            "the pipe Loki uses belongs to another user",
        ))
    }
}

/// Lets the running copy bring its window to the front (Windows otherwise only
/// flashes it in the taskbar).
pub fn allow_foreground() {
    #[cfg(windows)]
    {
        use windows_sys::Win32::UI::WindowsAndMessaging::{ASFW_ANY, AllowSetForegroundWindow};
        // SAFETY: takes no pointers.
        unsafe {
            AllowSetForegroundWindow(ASFW_ANY);
        }
    }
}

/// Drops connections that stay silent, or stop reading, for too long.
#[cfg(unix)]
#[derive(Default)]
pub struct Reaper;

#[cfg(unix)]
impl Reaper {
    pub fn start() -> std::sync::Arc<Self> {
        std::sync::Arc::default()
    }

    pub fn watch<'a>(&'a self, stream: &'a Stream) -> Watch<'a> {
        Watch(stream)
    }

    pub fn stop(&self) {}
}

#[cfg(unix)]
pub struct Watch<'a>(&'a Stream);

#[cfg(unix)]
impl Watch<'_> {
    /// Each read or write from now on must make progress within `limit`.
    pub fn arm(&self, limit: Duration) {
        use interprocess::local_socket::traits::Stream as _;
        let _ = self.0.set_recv_timeout(Some(limit));
        let _ = self.0.set_send_timeout(Some(limit));
    }

    pub fn disarm(&self) {}
}

/// Drops connections that stay silent, or stop reading, for too long. Named
/// pipes have no timeouts, so one thread cancels overdue pipe operations.
#[cfg(windows)]
#[derive(Default)]
pub struct Reaper {
    state: std::sync::Mutex<Watched>,
    changed: std::sync::Condvar,
}

#[cfg(windows)]
#[derive(Default)]
struct Watched {
    /// Pipe handle and deadline for each connection.
    pipes: std::collections::HashMap<u64, (usize, Option<std::time::Instant>)>,
    next: u64,
    stopped: bool,
}

#[cfg(windows)]
impl Reaper {
    pub fn start() -> std::sync::Arc<Self> {
        let reaper = std::sync::Arc::new(Self::default());
        let worker = std::sync::Arc::clone(&reaper);
        std::thread::spawn(move || worker.run());
        reaper
    }

    fn lock(&self) -> std::sync::MutexGuard<'_, Watched> {
        self.state
            .lock()
            .unwrap_or_else(std::sync::PoisonError::into_inner)
    }

    /// Sleeps until the nearest deadline or a change; never polls while idle.
    fn run(&self) {
        use std::{sync::PoisonError, time::Instant};
        use windows_sys::Win32::System::IO::CancelIoEx;

        let mut state = self.lock();
        while !state.stopped {
            let now = Instant::now();
            let mut next: Option<Instant> = None;
            for (handle, deadline) in state.pipes.values_mut() {
                let Some(at) = deadline else { continue };
                if *at <= now {
                    // SAFETY: the handle stays open while it is in the map: its
                    // `Watch` removes it, under this lock, before the stream drops.
                    unsafe {
                        CancelIoEx(*handle as _, std::ptr::null());
                    }
                    // Again shortly, in case no operation was pending just now.
                    *at = now + Duration::from_millis(100);
                }
                next = Some(next.map_or(*at, |other| other.min(*at)));
            }
            state = match next {
                None => self
                    .changed
                    .wait(state)
                    .unwrap_or_else(PoisonError::into_inner),
                Some(at) => {
                    self.changed
                        .wait_timeout(state, at.saturating_duration_since(now))
                        .unwrap_or_else(PoisonError::into_inner)
                        .0
                }
            };
        }
    }

    /// The returned guard must be dropped before `stream`.
    pub fn watch<'a>(&'a self, stream: &'a Stream) -> Watch<'a> {
        use std::os::windows::io::{AsHandle, AsRawHandle};

        let Stream::NamedPipe(pipe) = stream;
        let handle = pipe.as_handle().as_raw_handle() as usize;
        let mut state = self.lock();
        state.next += 1;
        let id = state.next;
        state.pipes.insert(id, (handle, None));
        Watch { reaper: self, id }
    }

    pub fn stop(&self) {
        self.lock().stopped = true;
        self.changed.notify_all();
    }
}

#[cfg(windows)]
pub struct Watch<'a> {
    reaper: &'a Reaper,
    id: u64,
}

#[cfg(windows)]
impl Watch<'_> {
    /// Whatever the connection is doing must finish within `limit`.
    pub fn arm(&self, limit: Duration) {
        self.set(Some(std::time::Instant::now() + limit));
    }

    /// No deadline, while a request is being handled.
    pub fn disarm(&self) {
        self.set(None);
    }

    fn set(&self, deadline: Option<std::time::Instant>) {
        if let Some(pipe) = self.reaper.lock().pipes.get_mut(&self.id) {
            pipe.1 = deadline;
        }
        self.reaper.changed.notify_all();
    }
}

#[cfg(windows)]
impl Drop for Watch<'_> {
    fn drop(&mut self) {
        self.reaper.lock().pipes.remove(&self.id);
    }
}
