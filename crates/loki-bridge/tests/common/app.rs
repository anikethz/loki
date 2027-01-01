//! Test fixture: the real service run in-process, with the test playing the user.
//!
//! `LOKI_DATA_DIR` is process-wide, so every test re-runs its own binary as a
//! child process with a private temporary directory (see [`isolated`]).
//!
//! Also used by `loki-app/tests` through `#[path]`.

#![allow(dead_code)]

use std::{
    io::{Read, Write},
    process::{Command, Stdio},
    sync::{
        Arc, Mutex,
        mpsc::{Receiver, Sender, channel},
    },
    thread,
    time::{Duration, Instant},
};

use loki_app::{
    service,
    session::{ApprovalRequest, Session, UiEvent},
};
use loki_core::{
    AccessPolicy, Entry, EntryDraft, KdfParams, Secret, Vault, ipc, paths,
    protocol::{self, ClientKind, Request, Response},
};
use serde_json::Value;
use uuid::Uuid;

pub const MASTER: &str = "test master password";

pub const ASK_PW: &str = "askPW7f3a9cQx";
pub const ASK_NOTE: &str = "askNOTEprivate41";
pub const ALLOW_PW: &str = "allowPW55b1zRk";
pub const ALLOW_NOTE: &str = "allowNOTEprivate92";
pub const HTTP_PW: &str = "httpPW88aaTt";
pub const HTTP_NOTE: &str = "httpNOTEprivate07";
pub const SECRETS: [&str; 6] = [ASK_PW, ASK_NOTE, ALLOW_PW, ALLOW_NOTE, HTTP_PW, HTTP_NOTE];

#[track_caller]
pub fn assert_no_secrets(context: &str, text: &str) {
    for secret in SECRETS {
        assert!(
            !text.contains(secret),
            "{context}: leaked {secret} in {text}"
        );
    }
}

/// Runs `body` in a child copy of this test binary that has its own data
/// directory. `name` must be the test function's name.
pub fn isolated(name: &str, body: impl FnOnce()) {
    if std::env::var("LOKI_TEST_CHILD").is_ok_and(|child| child == name) {
        body();
        return;
    }
    let dir = tempfile::tempdir().unwrap();
    let mut child = Command::new(std::env::current_exe().unwrap())
        .args([
            name,
            "--exact",
            "--nocapture",
            "--include-ignored",
            "--test-threads=1",
        ])
        .env("LOKI_TEST_CHILD", name)
        .env("LOKI_DATA_DIR", dir.path())
        .env("LOKI_NO_AUTOSTART", "1")
        .env("RUST_BACKTRACE", "0")
        .stdin(Stdio::null())
        .stdout(Stdio::piped())
        .stderr(Stdio::piped())
        .spawn()
        .unwrap();
    let out = drain(child.stdout.take().unwrap());
    let err = drain(child.stderr.take().unwrap());
    let deadline = Instant::now() + Duration::from_secs(240);
    let status = loop {
        if let Some(status) = child.try_wait().unwrap() {
            break Some(status);
        }
        if Instant::now() > deadline {
            let _ = child.kill();
            let _ = child.wait();
            break None;
        }
        thread::sleep(Duration::from_millis(50));
    };
    // A grandchild may still hold a pipe open, so do not wait for end of file.
    thread::sleep(Duration::from_millis(100));
    let out = String::from_utf8_lossy(&out.lock().unwrap()).into_owned();
    let err = String::from_utf8_lossy(&err.lock().unwrap()).into_owned();
    let passed = status.is_some_and(|s| s.success()) && out.contains("1 passed");
    assert!(
        passed,
        "{name} failed ({})\n--- stdout\n{out}\n--- stderr\n{err}",
        match status {
            Some(status) => status.to_string(),
            None => "hung, killed".into(),
        }
    );
}

fn drain(mut from: impl Read + Send + 'static) -> Arc<Mutex<Vec<u8>>> {
    let buffer = Arc::new(Mutex::new(Vec::new()));
    let sink = buffer.clone();
    thread::spawn(move || {
        let mut chunk = [0u8; 4096];
        while let Ok(n) = from.read(&mut chunk) {
            if n == 0 {
                break;
            }
            sink.lock().unwrap().extend_from_slice(&chunk[..n]);
        }
    });
    buffer
}

#[derive(Clone, Copy, PartialEq, Eq, Debug)]
pub enum Answer {
    Approve,
    Deny,
    /// Leave the prompt waiting.
    Ignore,
}

pub struct App {
    pub session: Arc<Session>,
    _service: service::Service,
    answer: Arc<Mutex<Answer>>,
    prompts: Arc<Mutex<Vec<ApprovalRequest>>>,
    events: Arc<Mutex<Vec<UiEvent>>>,
    pub ask: Uuid,
    pub allow: Uuid,
    pub http: Uuid,
}

fn draft(
    title: &str,
    user: &str,
    password: &str,
    url: &str,
    notes: &str,
    access: AccessPolicy,
) -> EntryDraft {
    EntryDraft {
        title: title.into(),
        username: user.into(),
        password: Secret::new(password),
        urls: vec![url.into()],
        notes: notes.into(),
        tags: vec!["fixture-tag".into()],
        access: access.into(),
    }
}

impl App {
    /// An unlocked vault with three entries, served on the socket. Prompts are
    /// denied until the test says otherwise.
    pub fn start() -> App {
        assert!(
            std::env::var_os("LOKI_TEST_CHILD").is_some(),
            "App::start must run inside isolated()"
        );
        // A data directory that was ignored would mean the real vault.
        assert_eq!(
            Some(paths::data_dir().into_os_string()),
            std::env::var_os("LOKI_DATA_DIR"),
            "the test data directory is not in use"
        );
        let session = Session::new(paths::vault_path());
        let events = Arc::new(Mutex::new(Vec::new()));
        let sink = events.clone();
        session.set_notifier(move |event| sink.lock().unwrap().push(event));

        let mut vault =
            Vault::create_with_params(session.vault_path(), &Secret::new(MASTER), KdfParams::MIN)
                .expect("could not create the test vault");
        let ask = vault
            .add(draft(
                "AskEntry",
                "ask-user",
                ASK_PW,
                "https://example.com",
                ASK_NOTE,
                AccessPolicy::Ask,
            ))
            .unwrap();
        let allow = vault
            .add(draft(
                "AllowEntry",
                "allow-user",
                ALLOW_PW,
                "https://allow.example.org",
                ALLOW_NOTE,
                AccessPolicy::Allow,
            ))
            .unwrap();
        let http = vault
            .add(draft(
                "HttpEntry",
                "http-user",
                HTTP_PW,
                "http://intranet.test",
                HTTP_NOTE,
                AccessPolicy::Ask,
            ))
            .unwrap();
        session.install(vault);

        let running = match service::start(session.clone()).expect("service did not start") {
            service::Started::Running(service) => service,
            service::Started::AlreadyRunning => panic!("another service owns this socket"),
        };

        let answer = Arc::new(Mutex::new(Answer::Deny));
        let prompts = Arc::new(Mutex::new(Vec::new()));
        let (user, mode, log) = (session.clone(), answer.clone(), prompts.clone());
        thread::spawn(move || {
            let mut seen = 0;
            loop {
                if let Some(pending) = user.pending_approval()
                    && pending.id > seen
                {
                    seen = pending.id;
                    log.lock().unwrap().push(pending.request.clone());
                    match *mode.lock().unwrap() {
                        Answer::Approve => user.resolve(pending.id, true),
                        Answer::Deny => user.resolve(pending.id, false),
                        Answer::Ignore => {}
                    }
                }
                thread::sleep(Duration::from_millis(10));
            }
        });

        App {
            session,
            _service: running,
            answer,
            prompts,
            events,
            ask,
            allow,
            http,
        }
    }

    pub fn answer(&self, answer: Answer) {
        *self.answer.lock().unwrap() = answer;
    }

    pub fn prompts(&self) -> Vec<ApprovalRequest> {
        self.prompts.lock().unwrap().clone()
    }

    pub fn prompt_count(&self) -> usize {
        self.prompts.lock().unwrap().len()
    }

    #[track_caller]
    pub fn last_prompt(&self) -> ApprovalRequest {
        self.prompts().pop().expect("no prompt was raised")
    }

    #[track_caller]
    pub fn wait_for_prompt(&self) -> u64 {
        let deadline = Instant::now() + Duration::from_secs(10);
        loop {
            if let Some(pending) = self.session.pending_approval() {
                return pending.id;
            }
            assert!(Instant::now() < deadline, "no prompt appeared");
            thread::sleep(Duration::from_millis(10));
        }
    }

    pub fn clear_events(&self) {
        self.events.lock().unwrap().clear();
    }

    /// How many times the window was told to show itself.
    pub fn show_count(&self) -> usize {
        let events = self.events.lock().unwrap();
        events.iter().filter(|e| **e == UiEvent::Show).count()
    }

    /// Whether the window was asked to come up.
    pub fn asked_for_window(&self) -> bool {
        self.events
            .lock()
            .unwrap()
            .iter()
            .any(|e| matches!(e, UiEvent::Show | UiEvent::ApprovalRequested))
    }

    pub fn entry(&self, id: Uuid) -> Option<Entry> {
        self.session
            .with_vault(|v| v.get(id).cloned())
            .expect("vault is locked")
    }

    pub fn entries(&self) -> Vec<Entry> {
        self.session
            .with_vault(|v| v.entries().to_vec())
            .expect("vault is locked")
    }

    /// A snapshot for checking that nothing was changed.
    pub fn snapshot(&self) -> String {
        self.session
            .with_vault(|v| {
                format!(
                    "{}{}",
                    serde_json::to_string(v.entries()).unwrap(),
                    serde_json::to_string(v.settings()).unwrap()
                )
            })
            .expect("vault is locked")
    }

    /// Sends a request that raises a prompt, then closes the connection while
    /// the prompt is waiting. Returns the prompt's id once it is withdrawn.
    #[track_caller]
    pub fn hang_up_during_prompt(&self, request: &Request) -> u64 {
        self.answer(Answer::Ignore);
        let mut stream = ipc::connect().expect("could not connect to the service");
        let hello = Request::Hello {
            client: ClientKind::Mcp,
            name: "quitter".into(),
        };
        protocol::write_message(&mut stream, &hello).unwrap();
        protocol::write_message(&mut stream, request).unwrap();
        let id = self.wait_for_prompt();
        drop(stream);
        self.wait_for_withdrawal();
        id
    }

    #[track_caller]
    pub fn wait_for_withdrawal(&self) {
        let deadline = Instant::now() + Duration::from_secs(5);
        while self.session.pending_approval().is_some() {
            assert!(
                Instant::now() < deadline,
                "the prompt is still waiting after its client left"
            );
            thread::sleep(Duration::from_millis(20));
        }
    }

    pub fn unlock_again(&self) {
        self.session.unlock(&Secret::new(MASTER)).unwrap();
    }
}

fn frame(message: &Value) -> Vec<u8> {
    let body = serde_json::to_vec(message).unwrap();
    let mut bytes = (body.len() as u32).to_le_bytes().to_vec();
    bytes.extend(body);
    bytes
}

/// A program talking to the socket directly, bypassing the bridge.
pub struct Raw {
    /// Bytes to write, and whether to wait for a reply to them.
    send: Sender<(Vec<u8>, bool)>,
    replies: Receiver<Option<Value>>,
}

impl Raw {
    pub fn connect() -> Raw {
        let mut stream = ipc::connect().expect("could not connect to the service");
        let (send, outgoing) = channel::<(Vec<u8>, bool)>();
        let (incoming, replies) = channel();
        thread::spawn(move || {
            for (bytes, wants_reply) in outgoing {
                if stream
                    .write_all(&bytes)
                    .and_then(|()| stream.flush())
                    .is_err()
                {
                    let _ = incoming.send(None);
                    break;
                }
                if !wants_reply {
                    continue;
                }
                let reply = protocol::read_message::<Value>(&mut stream).ok().flatten();
                if incoming.send(reply).is_err() {
                    break;
                }
            }
        });
        Raw { send, replies }
    }

    /// Connects and introduces itself. A greeting gets no reply.
    pub fn hello(client: ClientKind, name: &str) -> Raw {
        let raw = Raw::connect();
        let greeting = serde_json::json!({"type": "hello", "client": client, "name": name});
        raw.send.send((frame(&greeting), false)).unwrap();
        raw
    }

    /// Writes exactly these bytes and waits for one reply; `None` if the server
    /// closed the connection or said nothing.
    pub fn send_bytes(&mut self, bytes: Vec<u8>, wait: Duration) -> Option<Value> {
        if self.send.send((bytes, true)).is_err() {
            return None;
        }
        self.replies.recv_timeout(wait).ok().flatten()
    }

    pub fn send_within(&mut self, message: &Value, wait: Duration) -> Option<Value> {
        self.send_bytes(frame(message), wait)
    }

    pub fn send(&mut self, message: &Value) -> Option<Value> {
        self.send_within(message, Duration::from_secs(10))
    }

    #[track_caller]
    pub fn call_within(&mut self, request: &Request, wait: Duration) -> Response {
        let value = serde_json::to_value(request).unwrap();
        let reply = self
            .send_within(&value, wait)
            .expect("the service did not answer");
        serde_json::from_value(reply).expect("not a protocol response")
    }

    #[track_caller]
    pub fn call(&mut self, request: &Request) -> Response {
        self.call_within(request, Duration::from_secs(20))
    }
}
