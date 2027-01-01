//! The connection to the Loki app: one connection per request, so nothing
//! breaks when the app restarts. The app is started if it is not listening.

use std::{
    ffi::OsString,
    io,
    path::{Path, PathBuf},
    process::{Command, Stdio},
    sync::{Mutex, OnceLock, PoisonError},
    thread,
    time::{Duration, Instant},
};

use interprocess::local_socket::Stream;
use loki_core::{
    ipc, paths,
    protocol::{ClientKind, Request, Response, read_message, write_message},
};

const START_TIMEOUT: Duration = Duration::from_secs(15);
/// How often a wait for a reply checks that it is still wanted.
const POLL: Duration = Duration::from_millis(50);
/// Time given to a reply already on its way when our input closes.
const INPUT_GRACE: Duration = Duration::from_secs(1);

/// Notes when the client closed its end of our standard input.
pub struct Input(OnceLock<Instant>);

impl Input {
    pub const fn new() -> Self {
        Self(OnceLock::new())
    }

    pub fn closed(&self) {
        self.0.get_or_init(Instant::now);
    }

    /// Whether nobody is left to read a reply.
    pub fn gone(&self) -> bool {
        self.0.get().is_some_and(|at| at.elapsed() > INPUT_GRACE)
    }
}

/// Sends one request and waits for its reply, however long a prompt takes, but
/// only while `cancelled` returns `false`. Giving up closes the connection, which
/// withdraws the prompt and stops the app from acting.
pub fn call(
    client: ClientKind,
    name: &str,
    request: &Request,
    cancelled: &dyn Fn() -> bool,
) -> io::Result<Response> {
    let stream = connect_or_start()?;
    // Another user could be squatting on the pipe name; send it nothing.
    #[cfg(windows)]
    owner::verify(&stream)?;
    exchange(stream, client, name, request, cancelled)
}

fn exchange(
    mut stream: Stream,
    client: ClientKind,
    name: &str,
    request: &Request,
    cancelled: &dyn Fn() -> bool,
) -> io::Result<Response> {
    let gone = || io::Error::new(io::ErrorKind::Interrupted, "the request was cancelled");
    if cancelled() {
        return Err(gone());
    }
    let hello = Request::Hello {
        client,
        name: name.to_owned(),
    };
    write_message(&mut stream, &hello)?;
    write_message(&mut stream, request)?;
    while !readable(&stream) {
        if cancelled() {
            return Err(gone());
        }
        thread::sleep(POLL);
    }
    read_message(&mut stream)?.ok_or_else(|| {
        io::Error::new(
            io::ErrorKind::UnexpectedEof,
            "Loki closed the connection without replying",
        )
    })
}

/// Whether reading would not block: a reply, or the end of the connection.
#[cfg(windows)]
fn readable(stream: &Stream) -> bool {
    use std::{
        os::windows::io::{AsHandle, AsRawHandle},
        ptr,
    };
    use windows_sys::Win32::System::Pipes::PeekNamedPipe;

    let Stream::NamedPipe(pipe) = stream;
    let mut available = 0;
    // SAFETY: nothing is copied out; the one pointer passed is valid.
    let open = unsafe {
        PeekNamedPipe(
            pipe.as_handle().as_raw_handle(),
            ptr::null_mut(),
            0,
            ptr::null_mut(),
            &mut available,
            ptr::null_mut(),
        )
    } != 0;
    !open || available > 0
}

#[cfg(unix)]
fn readable(stream: &Stream) -> bool {
    use std::os::fd::{AsFd, AsRawFd};

    let Stream::UdSocket(socket) = stream;
    let mut poll = libc::pollfd {
        fd: socket.as_fd().as_raw_fd(),
        events: libc::POLLIN,
        revents: 0,
    };
    // SAFETY: one valid entry, and no waiting.
    match unsafe { libc::poll(&mut poll, 1, 0) } {
        0 => false,
        // An error other than an interruption is for the read to report.
        n => n > 0 || io::Error::last_os_error().kind() != io::ErrorKind::Interrupted,
    }
}

fn not_running(detail: &str) -> io::Error {
    io::Error::new(
        io::ErrorKind::NotConnected,
        format!("Loki is not running{detail}"),
    )
}

/// On Windows the app is allowed to learn who we are, but not to act as us.
fn connect() -> io::Result<Stream> {
    #[cfg(windows)]
    return owner::connect(&ipc::socket_name()?);
    #[cfg(unix)]
    ipc::connect()
}

fn connect_or_start() -> io::Result<Stream> {
    if let Ok(stream) = connect() {
        return Ok(stream);
    }
    if std::env::var_os(paths::NO_AUTOSTART_ENV).is_some_and(|v| !v.is_empty()) {
        return Err(not_running(""));
    }
    // One start at a time, however many requests are waiting.
    static STARTING: Mutex<()> = Mutex::new(());
    let _guard = STARTING.lock().unwrap_or_else(PoisonError::into_inner);
    if let Ok(stream) = connect() {
        return Ok(stream);
    }
    start_app().map_err(|e| not_running(&format!(" and could not be started: {e}")))?;
    let deadline = Instant::now() + START_TIMEOUT;
    loop {
        match connect() {
            Ok(stream) => return Ok(stream),
            Err(_) if Instant::now() >= deadline => {
                return Err(not_running(" and did not start in time"));
            }
            Err(_) => thread::sleep(Duration::from_millis(100)),
        }
    }
}

/// The `loki` program next to this one.
fn app_path() -> io::Result<PathBuf> {
    let bridge = std::env::current_exe()?;
    // Follow a link to where the two programs really are.
    #[cfg(unix)]
    let bridge = bridge.canonicalize()?;
    let path = bridge.with_file_name(format!("loki{}", std::env::consts::EXE_SUFFIX));
    if path.is_file() {
        Ok(path)
    } else {
        Err(io::Error::new(
            io::ErrorKind::NotFound,
            "the loki program is not next to loki-bridge",
        ))
    }
}

/// What a desktop program needs from the environment. Anything else could make
/// the app load code chosen by whoever started this bridge, such as an AI
/// client. Names starting with `LC_`, and on Linux `XDG_` or `XCURSOR_`, are
/// kept too.
const APP_VARIABLES: &[&str] = if cfg!(windows) {
    &[
        "ALLUSERSPROFILE",
        "APPDATA",
        "COMMONPROGRAMFILES",
        "COMMONPROGRAMFILES(X86)",
        "COMMONPROGRAMW6432",
        "COMPUTERNAME",
        "HOMEDRIVE",
        "HOMEPATH",
        "LOCALAPPDATA",
        "LOGONSERVER",
        "NUMBER_OF_PROCESSORS",
        "OS",
        "PATHEXT",
        "PROCESSOR_ARCHITECTURE",
        "PROGRAMDATA",
        "PROGRAMFILES",
        "PROGRAMFILES(X86)",
        "PROGRAMW6432",
        "PUBLIC",
        "SESSIONNAME",
        "SYSTEMDRIVE",
        "SYSTEMROOT",
        "TEMP",
        "TMP",
        "USERDOMAIN",
        "USERNAME",
        "USERPROFILE",
        "WINDIR",
        paths::DATA_DIR_ENV,
    ]
} else {
    &[
        "DBUS_SESSION_BUS_ADDRESS",
        "DISPLAY",
        "HOME",
        "LANG",
        "LANGUAGE",
        "LOGNAME",
        "TMPDIR",
        "TZ",
        "USER",
        "WAYLAND_DISPLAY",
        "XAUTHORITY",
        "XMODIFIERS",
        "__CF_USER_TEXT_ENCODING",
        paths::DATA_DIR_ENV,
    ]
};

fn app_environment(
    variables: impl Iterator<Item = (OsString, OsString)>,
) -> impl Iterator<Item = (OsString, OsString)> {
    variables.filter_map(|(key, value)| {
        let name = key.to_str()?;
        // Windows ignores the case of names.
        let name = if cfg!(windows) {
            name.to_ascii_uppercase()
        } else {
            name.to_owned()
        };
        if name == "PATH" {
            let local = std::env::split_paths(&value).filter(|dir| is_local(dir));
            return Some((key, std::env::join_paths(local).ok()?));
        }
        let prefixed = !cfg!(windows)
            && ["LC_", "XDG_", "XCURSOR_"]
                .iter()
                .any(|p| name.starts_with(p));
        (prefixed || APP_VARIABLES.contains(&name.as_str())).then_some((key, value))
    })
}

/// An absolute path that does not name another machine.
fn is_local(path: &Path) -> bool {
    let start = path.as_os_str().as_encoded_bytes();
    path.is_absolute() && !matches!(start, [b'/' | b'\\', b'/' | b'\\', ..])
}

/// Starts the app detached, with none of this process's standard streams, which
/// carry MCP or native messaging traffic.
fn start_app() -> io::Result<()> {
    let app = app_path()?;
    let folder = app.parent().map(Path::to_owned).unwrap_or_default();
    let mut command = Command::new(app);
    command
        // Ours may be any folder the client chose.
        .current_dir(folder)
        .env_clear()
        .envs(app_environment(std::env::vars_os()))
        .stdin(Stdio::null())
        .stdout(Stdio::null())
        .stderr(Stdio::null());
    #[cfg(windows)]
    let mut child = {
        use std::os::windows::{io::AsRawHandle, process::CommandExt};
        use windows_sys::Win32::{
            Foundation::{HANDLE_FLAG_INHERIT, SetHandleInformation},
            System::Threading::{
                CREATE_BREAKAWAY_FROM_JOB, CREATE_NEW_PROCESS_GROUP, DETACHED_PROCESS,
            },
        };
        // Null stdio is not enough: Windows would still pass our own pipe
        // handles to the child, keeping them open after we exit.
        for handle in [
            io::stdin().as_raw_handle(),
            io::stdout().as_raw_handle(),
            io::stderr().as_raw_handle(),
        ] {
            // SAFETY: clears a flag on a handle this process owns.
            unsafe {
                SetHandleInformation(handle, HANDLE_FLAG_INHERIT, 0);
            }
        }
        let flags = DETACHED_PROCESS | CREATE_NEW_PROCESS_GROUP;
        // Leave the client's job, if allowed, so the app outlives the bridge.
        command.creation_flags(flags | CREATE_BREAKAWAY_FROM_JOB);
        match command.spawn() {
            Ok(child) => child,
            Err(_) => command.creation_flags(flags).spawn()?,
        }
    };
    #[cfg(unix)]
    let mut child = {
        use std::os::unix::process::CommandExt;
        command.process_group(0).spawn()?
    };
    thread::spawn(move || {
        let _ = child.wait();
    });
    Ok(())
}

/// Connecting to the app's pipe, and checking that it belongs to the current
/// user.
#[cfg(windows)]
mod owner {
    use std::{
        fs::File,
        io,
        os::windows::{
            fs::OpenOptionsExt,
            io::{AsHandle, AsRawHandle, OwnedHandle},
        },
        ptr, thread,
        time::Duration,
    };

    use interprocess::{
        local_socket::{Name, Stream},
        os::windows::named_pipe::local_socket::Stream as PipeStream,
    };
    use windows_sys::Win32::{
        Foundation::{CloseHandle, ERROR_PIPE_BUSY, HANDLE, LocalFree},
        Security::{
            Authorization::{GetSecurityInfo, SE_KERNEL_OBJECT},
            EqualSid, GetTokenInformation, OWNER_SECURITY_INFORMATION, PSECURITY_DESCRIPTOR, PSID,
            TOKEN_QUERY, TOKEN_USER, TokenUser,
        },
        Storage::FileSystem::{FILE_FLAG_OVERLAPPED, SECURITY_IDENTIFICATION},
        System::Threading::{GetCurrentProcess, OpenProcessToken},
    };

    /// Opens the pipe so that its server may learn who we are but not act as
    /// us. The library's own connect cannot ask for that.
    pub fn connect(name: &Name<'_>) -> io::Result<Stream> {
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
                    thread::sleep(Duration::from_millis(20));
                }
                Err(e) => return Err(e),
            }
        };
        PipeStream::try_from(OwnedHandle::from(pipe))
            .map(Stream::from)
            .map_err(|_| io::Error::other("not a pipe"))
    }

    pub fn verify(stream: &Stream) -> io::Result<()> {
        let Stream::NamedPipe(pipe) = stream;
        let handle = pipe.as_handle().as_raw_handle();
        // SAFETY: every pointer passed is valid for the call, the buffer is
        // large and aligned enough for TOKEN_USER, and what Windows allocates
        // is freed after its last use.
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
            let mut owner: PSID = ptr::null_mut();
            let mut descriptor: PSECURITY_DESCRIPTOR = ptr::null_mut();
            let status = GetSecurityInfo(
                handle,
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
            let ours = EqualSid(owner, user.User.Sid) != 0;
            LocalFree(descriptor);
            if ours {
                Ok(())
            } else {
                Err(io::Error::new(
                    io::ErrorKind::PermissionDenied,
                    "the Loki pipe belongs to another user",
                ))
            }
        }
    }
}

#[cfg(test)]
mod tests {
    use std::sync::mpsc;

    use interprocess::local_socket::{ListenerOptions, Name, prelude::*};

    use super::*;

    fn test_name(dir: &Path) -> Name<'static> {
        #[cfg(windows)]
        {
            use interprocess::local_socket::{GenericNamespaced, ToNsName};
            let unique = dir.to_string_lossy().replace(['\\', '/', ':'], "-");
            format!("loki-bridge-test-{unique}")
                .to_ns_name::<GenericNamespaced>()
                .unwrap()
        }
        #[cfg(unix)]
        {
            use interprocess::local_socket::{GenericFilePath, ToFsName};
            dir.join("s").to_fs_name::<GenericFilePath>().unwrap()
        }
    }

    #[test]
    fn a_cancelled_request_closes_the_connection() {
        let dir = tempfile::tempdir().unwrap();
        let name = test_name(dir.path());
        let listener = ListenerOptions::new()
            .name(name.clone())
            .create_sync()
            .unwrap();
        let (send, closed) = mpsc::channel();
        thread::spawn(move || {
            let mut server = listener.accept().unwrap();
            for _ in 0..2 {
                assert!(read_message::<Request>(&mut server).unwrap().is_some());
            }
            // Never replies; only the client leaving ends this read.
            let end = read_message::<Request>(&mut server);
            let _ = send.send(matches!(end, Ok(None) | Err(_)));
        });
        #[cfg(windows)]
        let stream = owner::connect(&name).unwrap();
        #[cfg(unix)]
        let stream = Stream::connect(name).unwrap();
        let start = Instant::now();
        let cancelled = || start.elapsed() > Duration::from_millis(200);
        let error = exchange(
            stream,
            ClientKind::Mcp,
            "test",
            &Request::Status,
            &cancelled,
        )
        .unwrap_err();
        assert_eq!(error.kind(), io::ErrorKind::Interrupted);
        assert_eq!(closed.recv_timeout(Duration::from_secs(10)), Ok(true));
    }

    #[test]
    fn input_is_gone_only_after_a_grace_period() {
        let input = Input::new();
        assert!(!input.gone());
        input.closed();
        assert!(!input.gone());
        thread::sleep(INPUT_GRACE + Duration::from_millis(100));
        assert!(input.gone());
    }

    #[test]
    fn the_app_gets_a_cut_down_environment() {
        let here = std::env::temp_dir();
        let path = std::env::join_paths([here.as_path(), Path::new("relative")]).unwrap();
        let system = if cfg!(windows) {
            "SystemRoot"
        } else {
            "DISPLAY"
        };
        let kept: Vec<_> = app_environment(
            [
                "PATH",
                "PYTHONPATH",
                "LD_PRELOAD",
                "OPENSSL_CONF",
                paths::DATA_DIR_ENV,
                system,
            ]
            .into_iter()
            .map(|name| {
                let value = if name == "PATH" {
                    path.clone()
                } else {
                    "x".into()
                };
                (name.into(), value)
            }),
        )
        .collect();
        let names: Vec<_> = kept.iter().map(|(k, _)| k.to_str().unwrap()).collect();
        assert_eq!(names, ["PATH", paths::DATA_DIR_ENV, system]);
        assert_eq!(kept[0].1, here.as_os_str());
    }
}
