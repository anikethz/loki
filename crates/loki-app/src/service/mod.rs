//! The local socket server: applies the access rules to requests from the bridge.
//!
//! Owner: service builder.

mod handler;
mod platform;
mod run;
#[cfg(test)]
mod tests;

use std::{
    fs::{File, TryLockError},
    io,
    panic::{AssertUnwindSafe, catch_unwind},
    sync::{
        Arc,
        atomic::{AtomicBool, AtomicUsize, Ordering},
    },
    thread,
    time::{Duration, Instant},
};

use anyhow::{Context, bail};
use interprocess::local_socket::{Listener, Name, Stream, prelude::*};
use loki_core::{
    ipc, paths,
    protocol::{ClientKind, ErrorCode, Request, Response, read_message, write_message},
};

use crate::session::Session;
use handler::{Client, Handler};
use platform::Reaper;

const MAX_CONNECTIONS: usize = 32;

#[derive(Clone, Copy)]
struct Limits {
    connections: usize,
    /// For a new connection to say who it is.
    hello: Duration,
    /// Between requests, and for a client to take a response.
    idle: Duration,
}

const LIMITS: Limits = Limits {
    connections: MAX_CONNECTIONS,
    hello: Duration::from_secs(5),
    idle: Duration::from_secs(120),
};

/// A listening server. Keep it alive for as long as the app runs.
pub struct Service {
    name: Name<'static>,
    stopping: Arc<AtomicBool>,
    accepting: Option<thread::JoinHandle<()>>,
    reaper: Arc<Reaper>,
    /// Held so that only one copy of the app serves this data directory.
    _lock: Option<File>,
}

pub enum Started {
    Running(Service),
    /// Another copy owns the socket and has been asked to show its window.
    AlreadyRunning,
}

/// Starts serving on background threads and returns immediately.
pub fn start(session: Arc<Session>) -> anyhow::Result<Started> {
    let dir = paths::data_dir();
    platform::prepare_dir(&dir).context("could not prepare Loki's data directory")?;
    let lock = File::options()
        .read(true)
        .write(true)
        .create(true)
        .truncate(false)
        .open(dir.join("loki.lock"))
        .context("could not open the instance lock")?;
    let name = ipc::socket_name()?;
    match lock.try_lock() {
        Ok(()) => {}
        Err(TryLockError::WouldBlock) => {
            show_running_copy(&name)?;
            return Ok(Started::AlreadyRunning);
        }
        Err(TryLockError::Error(e)) => return Err(e).context("could not lock the instance file"),
    }
    #[cfg(unix)]
    platform::remove_stale_socket(&dir.join("loki.sock"))?;

    // A running Loki holds the lock, so whatever has the name now is not one.
    let listener = platform::listen(name.clone())
        .context("could not listen for connections; another program may hold Loki's pipe")?;
    let handler = Handler::new(session);
    let mut service = serve(handler, listener, name, LIMITS);
    service._lock = Some(lock);
    Ok(Started::Running(service))
}

/// Asks the copy holding the lock to show its window. It may still be starting.
fn show_running_copy(name: &Name<'static>) -> anyhow::Result<()> {
    let deadline = Instant::now() + Duration::from_secs(5);
    loop {
        match show_window(name) {
            Ok(()) => return Ok(()),
            Err(e) if e.kind() == io::ErrorKind::PermissionDenied => {
                return Err(e).context("will not talk to the program using Loki's pipe");
            }
            Err(e) if Instant::now() >= deadline => {
                bail!("Loki is already running but does not answer: {e}")
            }
            Err(_) => thread::sleep(Duration::from_millis(50)),
        }
    }
}

fn show_window(name: &Name<'static>) -> io::Result<()> {
    let mut stream = platform::connect_to_own(name)?;
    platform::allow_foreground();
    let hello = Request::Hello {
        client: ClientKind::App,
        name: "Loki".into(),
    };
    write_message(&mut stream, &hello)?;
    write_message(&mut stream, &Request::ShowWindow)?;
    match read_message::<Response>(&mut stream)? {
        Some(Response::Ok) => Ok(()),
        _ => Err(io::Error::other("unexpected reply")),
    }
}

fn serve(handler: Handler, listener: Listener, name: Name<'static>, limits: Limits) -> Service {
    let stopping = Arc::new(AtomicBool::new(false));
    let reaper = Reaper::start();
    let accepting = {
        let stopping = Arc::clone(&stopping);
        let reaper = Arc::clone(&reaper);
        thread::spawn(move || accept(listener, Arc::new(handler), reaper, stopping, limits))
    };
    Service {
        name,
        stopping,
        accepting: Some(accepting),
        reaper,
        _lock: None,
    }
}

/// Counts one open connection for as long as it lives.
struct Slot(Arc<AtomicUsize>);

impl Drop for Slot {
    fn drop(&mut self) {
        self.0.fetch_sub(1, Ordering::SeqCst);
    }
}

fn accept(
    listener: Listener,
    handler: Arc<Handler>,
    reaper: Arc<Reaper>,
    stopping: Arc<AtomicBool>,
    limits: Limits,
) {
    let open = Arc::new(AtomicUsize::new(0));
    loop {
        let stream = listener.accept();
        if stopping.load(Ordering::SeqCst) {
            break;
        }
        let Ok(stream) = stream else {
            // Don't spin if accepting keeps failing.
            thread::sleep(Duration::from_millis(100));
            continue;
        };
        let slot = Slot(Arc::clone(&open));
        if open.fetch_add(1, Ordering::SeqCst) >= limits.connections {
            // Dropping the stream closes it.
            continue;
        }
        let handler = Arc::clone(&handler);
        let reaper = Arc::clone(&reaper);
        // If no thread can be started, the connection is dropped.
        let _ = thread::Builder::new()
            .name("loki-client".into())
            .spawn(move || {
                let _slot = slot;
                serve_connection(&handler, &reaper, &stream, limits);
            });
    }
}

fn error(code: ErrorCode, message: &str) -> Response {
    Response::Error {
        code,
        message: message.into(),
    }
}

/// Parse errors are not passed on: they can quote the message, secrets included.
fn serve_connection(handler: &Handler, reaper: &Reaper, stream: &Stream, limits: Limits) {
    // Declared after `stream` is borrowed, so it is dropped first.
    let watch = reaper.watch(stream);
    let mut reader = stream;
    let mut writer = stream;

    watch.arm(limits.hello);
    let waiting = || platform::peer_waiting(stream);
    let client = match read_message::<Request>(&mut reader) {
        Ok(Some(Request::Hello { client, name })) => {
            Client::new(client, &name).while_waiting(&waiting)
        }
        Ok(Some(_)) => {
            let reply = error(ErrorCode::Invalid, "say hello first");
            let _ = write_message(&mut writer, &reply);
            return;
        }
        Ok(None) | Err(_) => return,
    };

    loop {
        watch.arm(limits.idle);
        let request = match read_message::<Request>(&mut reader) {
            Ok(Some(request)) => request,
            Ok(None) => return,
            Err(e) => {
                if e.kind() == io::ErrorKind::InvalidData {
                    let reply = error(ErrorCode::Invalid, "unrecognised request");
                    let _ = write_message(&mut writer, &reply);
                }
                return;
            }
        };
        watch.disarm();
        let response = catch_unwind(AssertUnwindSafe(|| handler.handle(&client, request)))
            .unwrap_or_else(|_| error(ErrorCode::Internal, "the request failed"));
        watch.arm(limits.idle);
        match write_message(&mut writer, &response) {
            Ok(()) => {}
            // Nothing has been sent when the response is too large.
            Err(e) if e.kind() == io::ErrorKind::InvalidData => {
                let reply = error(ErrorCode::Invalid, "too much to send; narrow the search");
                if write_message(&mut writer, &reply).is_err() {
                    return;
                }
            }
            Err(_) => return,
        }
    }
}

impl Drop for Service {
    fn drop(&mut self) {
        self.stopping.store(true, Ordering::SeqCst);
        // Wake the accept loop, which then drops the listener. The connection
        // stays open until it has: Windows would otherwise wait for another if
        // this one had come and gone before the loop was listening.
        let waker = Stream::connect(self.name.clone());
        if let Some(accepting) = self.accepting.take()
            && waker.is_ok()
        {
            let _ = accepting.join();
        }
        self.reaper.stop();
    }
}
