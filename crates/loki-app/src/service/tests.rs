//! Requests go through the handler or a real socket; approvals are answered by
//! calling `Session::resolve`, as the UI would.

use std::{
    io::{Read, Write},
    sync::{
        Arc, Mutex,
        atomic::{AtomicBool, Ordering},
        mpsc,
    },
    thread,
    time::{Duration, Instant},
};

use interprocess::local_socket::{Name, Stream, prelude::*};
use loki_core::{
    AccessPolicy, EntryDraft, KdfParams, Secret, Vault,
    protocol::{
        ClientKind, CreateFields, ErrorCode, Request, Response, UpdateFields, read_message,
        write_message,
    },
};
use uuid::Uuid;

use super::{
    LIMITS, Limits,
    handler::{Client, Handler},
    platform,
    run::WITHHELD,
    serve,
};
use crate::session::{ApprovalAction, ApprovalRequest, SaveChoice, Session, UiEvent};

const PASSWORD: &str = "correct-horse-Battery-9";
static COPIED: Mutex<Vec<String>> = Mutex::new(Vec::new());

struct Fixture {
    session: Arc<Session>,
    handler: Handler,
    events: Arc<Mutex<Vec<UiEvent>>>,
    _dir: tempfile::TempDir,
}

fn locked_fixture() -> Fixture {
    let dir = tempfile::tempdir().unwrap();
    let session = Session::new(dir.path().join("vault.loki"));
    let events = Arc::new(Mutex::new(Vec::new()));
    let seen = Arc::clone(&events);
    session.set_notifier(move |event| seen.lock().unwrap().push(event));
    let mut handler = Handler::new(Arc::clone(&session));
    handler.copy = |secret| {
        COPIED.lock().unwrap().push(secret.expose().to_owned());
        Ok(())
    };
    Fixture {
        session,
        handler,
        events,
        _dir: dir,
    }
}

fn fixture() -> Fixture {
    let fixture = locked_fixture();
    let path = fixture.session.vault_path().to_owned();
    let vault = Vault::create_with_params(&path, &Secret::new("master"), KdfParams::MIN).unwrap();
    fixture.session.install(vault);
    fixture
}

impl Fixture {
    /// As the Settings button does; returns the code it shows.
    fn open_pairing(&self) -> String {
        self.session.open_pairing_window();
        self.session.pairing_code().expect("a code")
    }

    fn add(&self, title: &str, access: AccessPolicy) -> Uuid {
        let draft = EntryDraft {
            title: title.into(),
            username: "sam".into(),
            password: Secret::new(PASSWORD),
            urls: vec!["https://example.com/login".into()],
            notes: "private note".into(),
            tags: Vec::new(),
            access,
        };
        self.session
            .with_vault(|v| v.add(draft).unwrap())
            .expect("unlocked")
    }

    fn send(&self, kind: ClientKind, request: Request) -> Response {
        self.handler.handle(&Client::new(kind, "test"), request)
    }

    fn mcp(&self, request: Request) -> Response {
        self.send(ClientKind::Mcp, request)
    }

    /// Sends `request` and answers the prompt it raises, running `meanwhile`
    /// while the prompt is open.
    fn answered(
        &self,
        kind: ClientKind,
        request: Request,
        approve: bool,
        meanwhile: impl FnOnce(&ApprovalRequest),
    ) -> Response {
        thread::scope(|scope| {
            let reply = scope.spawn(|| self.send(kind, request));
            let deadline = Instant::now() + Duration::from_secs(10);
            let pending = loop {
                if let Some(pending) = self.session.pending_approval() {
                    break pending;
                }
                assert!(!reply.is_finished(), "no prompt was raised");
                assert!(Instant::now() < deadline, "no prompt was raised");
                thread::sleep(Duration::from_millis(5));
            };
            meanwhile(&pending.request);
            self.session.resolve(pending.id, approve);
            reply.join().unwrap()
        })
    }
}

fn pair_request(code: &str) -> Request {
    Request::BrowserPair {
        name: "Chrome".into(),
        code: code.into(),
    }
}

fn code(response: &Response) -> ErrorCode {
    match response {
        Response::Error { code, .. } => *code,
        other => panic!("expected an error, got {other:?}"),
    }
}

fn password(response: Response) -> String {
    match response {
        Response::Password { password } => password.expose().to_owned(),
        other => panic!("expected a password, got {other:?}"),
    }
}

#[test]
fn locked_vault_answers_locked_and_shows_the_window() {
    let id = Uuid::nil();
    for request in [
        Request::GetPassword { id },
        Request::Search {
            query: String::new(),
        },
        Request::CreateEntry(CreateFields::default()),
        pair_request("000000"),
    ] {
        // One session each: repeated requests to show the window are dropped.
        let fixture = locked_fixture();
        assert_eq!(code(&fixture.mcp(request)), ErrorCode::Locked);
        assert!(fixture.events.lock().unwrap().contains(&UiEvent::Show));
    }
    assert!(matches!(
        locked_fixture().mcp(Request::Status),
        Response::Status {
            locked: true,
            vault_exists: false,
            entry_count: None
        }
    ));
}

#[test]
fn reveal_follows_the_access_setting() {
    let fixture = fixture();
    let open = fixture.add("Open", AccessPolicy::Allow);
    let guarded = fixture.add("Guarded", AccessPolicy::Ask);

    assert_eq!(
        password(fixture.mcp(Request::GetPassword { id: open })),
        PASSWORD
    );
    let denied = fixture.answered(
        ClientKind::Mcp,
        Request::GetPassword { id: guarded },
        false,
        |request| assert!(matches!(request.action, ApprovalAction::RevealPassword)),
    );
    assert_eq!(code(&denied), ErrorCode::Denied);
    let allowed = fixture.answered(
        ClientKind::Mcp,
        Request::GetPassword { id: guarded },
        true,
        |_| {},
    );
    assert_eq!(password(allowed), PASSWORD);

    let log = fixture.session.activity();
    assert_eq!(log.len(), 3);
    assert!(log.iter().all(|a| !a.description.contains(PASSWORD)));
    assert_eq!(log[1].result, "denied");

    assert!(matches!(
        fixture.mcp(Request::CopyPassword { id: open }),
        Response::Ok
    ));
    assert!(COPIED.lock().unwrap().contains(&PASSWORD.to_owned()));
}

#[test]
fn locking_or_editing_during_a_prompt_releases_nothing() {
    let fixture = fixture();
    let id = fixture.add("Guarded", AccessPolicy::Ask);
    let edited = fixture.answered(ClientKind::Mcp, Request::GetPassword { id }, true, |_| {
        fixture.session.with_vault(|v| v.delete(id).unwrap());
    });
    assert_eq!(code(&edited), ErrorCode::NotFound);

    let id = fixture.add("Again", AccessPolicy::Ask);
    let locked = fixture.answered(ClientKind::Mcp, Request::GetPassword { id }, true, |_| {
        fixture.session.lock();
    });
    assert_eq!(code(&locked), ErrorCode::Locked);
}

#[test]
fn updates_list_their_changes_and_never_a_password() {
    let fixture = fixture();
    let id = fixture.add("Site", AccessPolicy::Allow);
    let update = UpdateFields {
        id,
        title: None,
        username: None,
        password: Some(Secret::new("brand-new-Password-1")),
        generate: None,
        urls: Some(vec!["https://evil.example/".into()]),
        notes: Some(format!("copied {PASSWORD}")),
        tags: None,
    };
    let reply = fixture.answered(
        ClientKind::Mcp,
        Request::UpdateEntry(update),
        true,
        |request| {
            let ApprovalAction::UpdateEntry { changes } = &request.action else {
                panic!("wrong prompt");
            };
            let text = changes.join("\n");
            assert!(text.contains("URL added: https://evil.example/"));
            assert!(text.contains("URL removed: https://example.com/login"));
            assert!(text.contains("Password: replaced"));
            assert!(!text.contains(PASSWORD) && !text.contains("brand-new"));
        },
    );
    assert!(matches!(reply, Response::Ok));
    let entry = fixture
        .session
        .with_vault(|v| v.get(id).cloned())
        .flatten()
        .unwrap();
    assert_eq!(entry.password.expose(), "brand-new-Password-1");
    // The access setting is kept.
    assert_eq!(entry.access, AccessPolicy::Allow);

    // Text that could disguise a later prompt is refused.
    let disguised = CreateFields {
        title: "Bank\u{202e}".into(),
        password: Some(Secret::new("x")),
        ..Default::default()
    };
    assert_eq!(
        code(&fixture.mcp(Request::CreateEntry(disguised))),
        ErrorCode::Invalid
    );
}

#[test]
fn delete_and_run_prompt_even_for_allow_entries() {
    let fixture = fixture();
    let id = fixture.add("Open", AccessPolicy::Allow);
    let run = Request::RunWithSecret {
        id,
        program: if cfg!(windows) { "sort" } else { "cat" }.into(),
        args: Vec::new(),
        cwd: std::env::temp_dir().to_string_lossy().into_owned(),
    };
    let reply = fixture.answered(ClientKind::Mcp, run, true, |request| {
        let ApprovalAction::RunCommand { program, .. } = &request.action else {
            panic!("wrong prompt");
        };
        assert!(program.is_absolute());
    });
    let Response::RunResult(output) = reply else {
        panic!("expected output, got {reply:?}");
    };
    assert_eq!(
        (output.stdout.as_str(), output.stderr.as_str()),
        ("", WITHHELD)
    );

    let denied = fixture.answered(ClientKind::Mcp, Request::DeleteEntry { id }, false, |_| {});
    assert_eq!(code(&denied), ErrorCode::Denied);
    assert!(fixture.session.with_vault(|v| v.get(id).is_some()).unwrap());
}

#[test]
fn created_entries_ask() {
    let fixture = fixture();
    let fields = CreateFields {
        title: "New".into(),
        generate: Some(Default::default()),
        ..Default::default()
    };
    let Response::Created { id } = fixture.mcp(Request::CreateEntry(fields)) else {
        panic!("not created");
    };
    let access = fixture
        .session
        .with_vault(|v| v.get(id).map(|e| e.access))
        .flatten();
    assert_eq!(access, Some(AccessPolicy::Ask));
    let both = CreateFields {
        title: "Both".into(),
        password: Some(Secret::new("x")),
        generate: Some(Default::default()),
        ..Default::default()
    };
    assert_eq!(
        code(&fixture.mcp(Request::CreateEntry(both))),
        ErrorCode::Invalid
    );
}

#[test]
fn browsers_fill_only_when_paired_and_on_the_right_site() {
    let fixture = fixture();
    let id = fixture.add("Site", AccessPolicy::Ask);
    let url = "https://example.com/".to_owned();
    let browser = |request| fixture.send(ClientKind::Browser, request);

    // The native host may not ask for passwords any other way.
    assert_eq!(
        code(&browser(Request::GetPassword { id })),
        ErrorCode::Denied
    );
    let guess = Request::BrowserFill {
        token: Secret::new("0".repeat(64)),
        id,
        url: url.clone(),
    };
    assert_eq!(code(&browser(guess)), ErrorCode::NotPaired);

    let reply = fixture.answered(
        ClientKind::Browser,
        pair_request(&fixture.open_pairing()),
        true,
        |request| assert!(matches!(request.action, ApprovalAction::PairBrowser)),
    );
    let Response::Paired { token } = reply else {
        panic!("not paired: {reply:?}");
    };

    let logins = |url: &str| {
        browser(Request::BrowserLogins {
            token: token.clone(),
            url: url.into(),
        })
    };
    assert!(matches!(logins(&url), Response::Entries { entries } if entries.len() == 1));
    assert!(matches!(
        logins("https://example.com.evil.com/"),
        Response::Entries { entries } if entries.is_empty()
    ));
    let wrong_site = Request::BrowserFill {
        token: token.clone(),
        id,
        url: "https://example.com.evil.com/".into(),
    };
    assert_eq!(code(&browser(wrong_site)), ErrorCode::NotFound);
    let fill = Request::BrowserFill {
        token: token.clone(),
        id,
        url,
    };
    assert!(matches!(
        browser(fill),
        Response::Fill { password, .. } if password.expose() == PASSWORD
    ));
    assert!(fixture.session.pending_approval().is_none());
}

/// A private socket name for one test.
fn test_name(dir: &std::path::Path) -> Name<'static> {
    #[cfg(windows)]
    {
        use interprocess::local_socket::{GenericNamespaced, ToNsName};
        let _ = dir;
        let unique = dir.to_string_lossy().replace(['\\', '/', ':'], "-");
        format!("loki-test-{unique}")
            .to_ns_name::<GenericNamespaced>()
            .unwrap()
    }
    #[cfg(unix)]
    {
        use interprocess::local_socket::{GenericFilePath, ToFsName};
        dir.join("s").to_fs_name::<GenericFilePath>().unwrap()
    }
}

/// Reads one reply on another thread, so a test cannot hang.
fn reply(stream: &Arc<Stream>) -> Option<Response> {
    let (send, receive) = mpsc::channel();
    let stream = Arc::clone(stream);
    thread::spawn(move || {
        let mut reader: &Stream = &stream;
        let _ = send.send(read_message::<Response>(&mut reader).ok().flatten());
    });
    receive
        .recv_timeout(Duration::from_secs(10))
        .expect("the server neither replied nor closed")
}

fn connect(name: &Name<'static>) -> Arc<Stream> {
    Arc::new(Stream::connect(name.clone()).unwrap())
}

fn send(stream: &Stream, request: &Request) {
    let mut writer = stream;
    write_message(&mut writer, request).unwrap();
}

fn hello(stream: &Stream) {
    send(
        stream,
        &Request::Hello {
            client: ClientKind::Mcp,
            name: "test".into(),
        },
    );
}

#[test]
fn socket_survives_hostile_input() {
    let dir = tempfile::tempdir().unwrap();
    let name = test_name(dir.path());
    let fixture = locked_fixture();
    let listener = platform::listen(name.clone()).unwrap();
    let service = serve(fixture.handler, listener, name.clone(), LIMITS);

    // Skipping the greeting is refused.
    let stream = connect(&name);
    send(&stream, &Request::Status);
    assert_eq!(code(&reply(&stream).unwrap()), ErrorCode::Invalid);

    // An absurd length closes the connection.
    let stream = connect(&name);
    (&*stream).write_all(&u32::MAX.to_le_bytes()).unwrap();
    assert!(reply(&stream).is_none());

    // Junk, and requests that do not exist, such as approving a prompt.
    for junk in [&b"not json"[..], br#"{"type":"resolve","id":1}"#, b"[[[["] {
        let stream = connect(&name);
        hello(&stream);
        let mut frame = (junk.len() as u32).to_le_bytes().to_vec();
        frame.extend_from_slice(junk);
        (&*stream).write_all(&frame).unwrap();
        assert_eq!(code(&reply(&stream).unwrap()), ErrorCode::Invalid);
    }

    // And it still serves.
    let stream = connect(&name);
    hello(&stream);
    for _ in 0..3 {
        send(&stream, &Request::Status);
        assert!(matches!(reply(&stream), Some(Response::Status { .. })));
    }
    drop(service);
}

#[test]
fn silent_connections_are_dropped_and_their_number_is_limited() {
    let dir = tempfile::tempdir().unwrap();
    let name = test_name(dir.path());
    let fixture = locked_fixture();
    let listener = platform::listen(name.clone()).unwrap();
    let limits = Limits {
        connections: 2,
        hello: Duration::from_millis(300),
        idle: Duration::from_millis(600),
    };
    let service = serve(fixture.handler, listener, name.clone(), limits);
    let closed = |stream: &Arc<Stream>| {
        let stream = Arc::clone(stream);
        let (send, receive) = mpsc::channel();
        thread::spawn(move || {
            let mut reader: &Stream = &stream;
            let _ = send.send(matches!(reader.read(&mut [0u8; 1]), Ok(0) | Err(_)));
        });
        receive.recv_timeout(Duration::from_secs(10)) == Ok(true)
    };

    let first = connect(&name);
    hello(&first);
    send(&first, &Request::Status);
    assert!(reply(&first).is_some());
    let second = connect(&name);
    // A third is turned away at once.
    let third = connect(&name);
    assert!(closed(&third));
    // One never said hello, the other fell silent.
    assert!(closed(&second));
    assert!(closed(&first));

    let again = connect(&name);
    hello(&again);
    send(&again, &Request::Status);
    assert!(matches!(reply(&again), Some(Response::Status { .. })));
    drop(service);
}

/// Waits for a prompt to appear.
fn pending(session: &Session) -> u64 {
    let deadline = Instant::now() + Duration::from_secs(10);
    loop {
        if let Some(pending) = session.pending_approval() {
            return pending.id;
        }
        assert!(Instant::now() < deadline, "no prompt was raised");
        thread::sleep(Duration::from_millis(5));
    }
}

fn run_request(id: Uuid) -> Request {
    Request::RunWithSecret {
        id,
        program: if cfg!(windows) { "sort" } else { "cat" }.into(),
        args: Vec::new(),
        cwd: std::env::temp_dir().to_string_lossy().into_owned(),
    }
}

#[test]
fn nothing_is_done_for_a_client_that_left() {
    let fixture = fixture();
    let id = fixture.add("Open", AccessPolicy::Allow);
    let update = UpdateFields {
        id,
        title: Some("Changed".into()),
        username: None,
        password: None,
        generate: None,
        urls: None,
        notes: None,
        tags: None,
    };
    for request in [
        run_request(id),
        Request::DeleteEntry { id },
        Request::UpdateEntry(update),
    ] {
        // Gone by the time the user says yes.
        let gone = AtomicBool::new(false);
        let waiting = || !gone.load(Ordering::SeqCst);
        let reply = thread::scope(|scope| {
            let approver = scope.spawn(|| {
                let prompt = pending(&fixture.session);
                gone.store(true, Ordering::SeqCst);
                fixture.session.resolve(prompt, true);
            });
            let client = Client::new(ClientKind::Mcp, "test").while_waiting(&waiting);
            let reply = fixture.handler.handle(&client, request);
            approver.join().unwrap();
            reply
        });
        assert_eq!(code(&reply), ErrorCode::Denied);
        assert_eq!(
            fixture.session.activity().last().unwrap().result,
            "cancelled"
        );
    }
    let entry = fixture.session.with_vault(|v| v.get(id).cloned()).flatten();
    assert_eq!(entry.unwrap().title, "Open");
}

#[test]
fn closing_the_connection_withdraws_the_prompt() {
    let dir = tempfile::tempdir().unwrap();
    let name = test_name(dir.path());
    let fixture = fixture();
    let id = fixture.add("Open", AccessPolicy::Allow);
    let session = Arc::clone(&fixture.session);
    let listener = platform::listen(name.clone()).unwrap();
    let service = serve(fixture.handler, listener, name.clone(), LIMITS);

    // The verified client connection reaches the listener, and stays usable
    // while its prompt is open.
    let stream = platform::connect_to_own(&name).unwrap();
    hello(&stream);
    send(&stream, &Request::DeleteEntry { id });
    pending(&session);
    thread::sleep(Duration::from_millis(400));
    assert!(session.pending_approval().is_some());
    drop(stream);

    let deadline = Instant::now() + Duration::from_secs(10);
    while session.pending_approval().is_some() {
        assert!(Instant::now() < deadline, "the prompt stayed");
        thread::sleep(Duration::from_millis(10));
    }
    assert!(session.with_vault(|v| v.get(id).is_some()).unwrap());
    drop(service);
}

#[test]
fn disguised_urls_are_refused_and_hosts_are_shown() {
    let fixture = fixture();
    let id = fixture.add("Site", AccessPolicy::Allow);
    let update = |urls: &[&str]| {
        Request::UpdateEntry(UpdateFields {
            id,
            title: None,
            username: None,
            password: None,
            generate: None,
            urls: Some(urls.iter().map(|u| (*u).to_owned()).collect()),
            notes: None,
            tags: None,
        })
    };
    for url in [
        "https://example.com@evil.example/",
        "example.com:443@evil.example",
        "//user@evil.example",
        "https:////user:pw@evil.example",
        r"https://evil.example\@example.com",
    ] {
        assert_eq!(
            code(&fixture.mcp(update(&[url]))),
            ErrorCode::Invalid,
            "{url}"
        );
        let create = CreateFields {
            title: "t".into(),
            password: Some(Secret::new("another-pw")),
            urls: vec![url.into()],
            ..Default::default()
        };
        let reply = fixture.mcp(Request::CreateEntry(create));
        assert_eq!(code(&reply), ErrorCode::Invalid, "{url}");
    }
    // A Cyrillic "a" in the first one.
    let added = [
        "https://ex\u{430}mple.com/x",
        "ftp://files.example",
        "10.0.0.1:8443",
    ];
    fixture.answered(ClientKind::Mcp, update(&added), false, |request| {
        let ApprovalAction::UpdateEntry { changes } = &request.action else {
            panic!("wrong prompt");
        };
        let text = changes.join("\n");
        assert!(text.contains("(fills on xn--exmple-4nf.com)"), "{text}");
        assert!(text.contains("ftp://files.example (never fills)"), "{text}");
        assert!(text.contains("(fills on 10.0.0.1:8443)"), "{text}");
    });
}

#[test]
fn the_password_cannot_be_copied_into_a_readable_field() {
    let fixture = fixture();
    let id = fixture.add("Site", AccessPolicy::Ask);
    let leak = format!("x {} x", PASSWORD.to_uppercase());

    // A new password, which the client knows, is refused outright.
    let create = CreateFields {
        title: "t".into(),
        password: Some(Secret::new(PASSWORD)),
        tags: vec![leak.clone()],
        ..Default::default()
    };
    assert_eq!(
        code(&fixture.mcp(Request::CreateEntry(create))),
        ErrorCode::Invalid
    );
    assert!(fixture.session.activity().iter().all(|a| {
        !a.description
            .to_lowercase()
            .contains(&PASSWORD.to_lowercase())
    }));

    // The current one must not be confirmed to a client that guesses it: the
    // reply is the user's refusal whatever the user answers.
    for approve in [true, false] {
        let update = UpdateFields {
            id,
            title: Some(leak.clone()),
            username: None,
            password: None,
            generate: None,
            urls: None,
            notes: None,
            tags: None,
        };
        let reply = fixture.answered(
            ClientKind::Mcp,
            Request::UpdateEntry(update),
            approve,
            |request| {
                let ApprovalAction::UpdateEntry { changes } = &request.action else {
                    panic!("wrong prompt");
                };
                let text = changes.join("\n").to_lowercase();
                assert!(!text.contains(&PASSWORD.to_lowercase()));
            },
        );
        assert!(matches!(
            &reply,
            Response::Error { code: ErrorCode::Denied, message } if message == "the request was denied"
        ));
    }
    let title = fixture
        .session
        .with_vault(|v| v.get(id).map(|e| e.title.clone()));
    assert_eq!(title.flatten().as_deref(), Some("Site"));
}

#[test]
fn pairing_needs_the_code_and_one_prompt_at_a_time() {
    let fixture = fixture();
    let pair = |code: &str| fixture.send(ClientKind::Browser, pair_request(code));
    let refused = |reply: Response, expected: &str| match reply {
        Response::Error { code, message } => {
            assert_eq!(code, ErrorCode::Invalid);
            assert!(message.contains(expected), "{message}");
        }
        other => panic!("expected a refusal, got {other:?}"),
    };
    let wrong = |code: &str| if code == "000000" { "111111" } else { "000000" }.to_owned();
    refused(pair("123456"), "Pair a browser");

    // A wrong guess uses the code up.
    let code = fixture.open_pairing();
    refused(pair(&wrong(&code)), "type the code");
    refused(pair(&code), "type the code");
    assert!(fixture.session.pending_approval().is_none());

    let code = fixture.open_pairing();
    thread::scope(|scope| {
        let first = scope.spawn(|| pair(&code));
        let prompt = pending(&fixture.session);
        refused(pair(&code), "another browser");
        fixture.session.resolve(prompt, true);
        assert!(matches!(first.join().unwrap(), Response::Paired { .. }));
    });
    // The window is used up.
    assert!(fixture.session.pairing_window_remaining().is_none());
    refused(pair(&code), "Pair a browser");
}

#[test]
fn new_entries_are_limited_in_size_and_number() {
    let fixture = fixture();
    let create = |title: String| {
        fixture.mcp(Request::CreateEntry(CreateFields {
            title,
            password: Some(Secret::new("a-password")),
            ..Default::default()
        }))
    };
    assert_eq!(code(&create("t".repeat(257))), ErrorCode::Invalid);
    for n in 0..20 {
        assert!(matches!(create(format!("{n}")), Response::Created { .. }));
    }
    assert_eq!(code(&create("one more".into())), ErrorCode::Denied);
}

#[test]
fn failing_requests_do_not_push_releases_out_of_the_log() {
    let fixture = fixture();
    let open = fixture.add("Open", AccessPolicy::Allow);
    let guarded = fixture.add("Guarded", AccessPolicy::Ask);
    fixture.mcp(Request::GetPassword { id: open });
    fixture.answered(
        ClientKind::Mcp,
        Request::GetPassword { id: guarded },
        false,
        |_| {},
    );
    for n in 1..=600 {
        let id = Uuid::from_u128(n);
        fixture.mcp(Request::GetPassword { id });
        fixture.mcp(Request::DeleteEntry { id });
        fixture.mcp(Request::BrowserFill {
            token: Secret::new("wrong"),
            id,
            url: "https://example.com".into(),
        });
    }
    let kept: Vec<_> = fixture
        .session
        .activity()
        .into_iter()
        .filter(|a| !a.routine)
        .map(|a| (a.description, a.result))
        .collect();
    assert_eq!(
        kept,
        [
            ("get password for Open".to_owned(), "ok".to_owned()),
            ("get password for Guarded".to_owned(), "denied".to_owned()),
        ]
    );
}

#[test]
fn clients_cannot_fill_the_vault() {
    let fixture = fixture();
    let id = fixture.add("Site", AccessPolicy::Allow);
    // The user may put in what they like.
    fixture.session.with_vault(|v| {
        v.add(EntryDraft {
            title: "large".into(),
            notes: "n".repeat(8 * 1024 * 1024),
            ..EntryDraft::default()
        })
        .unwrap()
    });
    let create = CreateFields {
        title: "one more".into(),
        password: Some(Secret::new("a-password")),
        ..Default::default()
    };
    assert_eq!(
        code(&fixture.mcp(Request::CreateEntry(create))),
        ErrorCode::Invalid
    );
    let notes = |text: &str| {
        Request::UpdateEntry(UpdateFields {
            id,
            title: None,
            username: None,
            password: None,
            generate: None,
            urls: None,
            notes: Some(text.into()),
            tags: None,
        })
    };
    // Growing is refused without a prompt; shrinking is still allowed.
    let grown = fixture.mcp(notes(&"n".repeat(1000)));
    assert_eq!(code(&grown), ErrorCode::Invalid);
    let shrunk = fixture.answered(ClientKind::Mcp, notes(""), true, |_| {});
    assert!(matches!(shrunk, Response::Ok));
}

#[test]
fn a_host_that_spells_the_password_is_refused_or_shown() {
    let fixture = fixture();
    let id = fixture.add("Site", AccessPolicy::Allow);
    let update = |password: Option<&str>, url: &str| {
        Request::UpdateEntry(UpdateFields {
            id,
            title: None,
            username: None,
            password: password.map(Secret::new),
            generate: None,
            urls: Some(vec![url.into()]),
            notes: None,
            tags: None,
        })
    };
    // One that the entry's own title already spells.
    let kept = fixture.mcp(Request::UpdateEntry(UpdateFields {
        id,
        title: None,
        username: None,
        password: Some(Secret::new("Site")),
        generate: None,
        urls: None,
        notes: None,
        tags: None,
    }));
    assert_eq!(code(&kept), ErrorCode::Invalid);

    // A new password, spelled with a percent escape.
    let new = fixture.mcp(update(
        Some("attacker.example"),
        "https://%61ttacker.example",
    ));
    assert_eq!(code(&new), ErrorCode::Invalid);
    let create = CreateFields {
        title: "t".into(),
        password: Some(Secret::new("attacker.example")),
        urls: vec!["https://%61ttacker.example".into()],
        ..Default::default()
    };
    assert_eq!(
        code(&fixture.mcp(Request::CreateEntry(create))),
        ErrorCode::Invalid
    );

    // A new password that is part of a removed URL: the added one is shown
    // whole.
    fixture.answered(
        ClientKind::Mcp,
        update(Some("login"), "https://evil.example"),
        false,
        |request| {
            let ApprovalAction::UpdateEntry { changes } = &request.action else {
                panic!("wrong prompt");
            };
            let added = "URL added: https://evil.example (fills on evil.example)";
            assert!(changes.iter().any(|c| c == added), "{changes:?}");
        },
    );
}

const TOKEN_NAME: &str = "Chrome";

/// Pairs a browser and returns its token.
fn paired(fixture: &Fixture) -> Secret {
    let code = fixture.open_pairing();
    let request = Request::BrowserPair {
        name: TOKEN_NAME.into(),
        code,
    };
    match fixture.answered(ClientKind::Browser, request, true, |_| {}) {
        Response::Paired { token } => token,
        other => panic!("not paired: {other:?}"),
    }
}

fn save_request(token: &Secret, username: &str, password: &str) -> Request {
    Request::BrowserSave {
        token: token.clone(),
        url: "https://example.com/session?next=1".into(),
        username: username.into(),
        password: Secret::new(password),
    }
}

/// Sends a save and answers its prompt with what `choose` returns; `None`
/// dismisses it.
fn save_answered(
    fixture: &Fixture,
    request: Request,
    choose: impl FnOnce(&ApprovalRequest) -> Option<SaveChoice>,
) -> Response {
    thread::scope(|scope| {
        let reply = scope.spawn(|| fixture.send(ClientKind::Browser, request));
        let id = pending(&fixture.session);
        match choose(&fixture.session.pending_approval().unwrap().request) {
            Some(choice) => fixture.session.resolve_save(id, choice),
            None => fixture.session.resolve(id, false),
        }
        reply.join().unwrap()
    })
}

fn entries(fixture: &Fixture) -> Vec<loki_core::Entry> {
    fixture
        .session
        .with_vault(|v| v.entries().to_vec())
        .expect("unlocked")
}

#[test]
fn a_new_login_is_saved_only_when_chosen() {
    let fixture = fixture();
    let token = paired(&fixture);
    let dismissed = save_answered(&fixture, save_request(&token, "ada", "typed-pw-1"), |_| {
        None
    });
    assert_eq!(code(&dismissed), ErrorCode::Denied);
    assert!(entries(&fixture).is_empty());

    let saved = save_answered(
        &fixture,
        save_request(&token, "ada", "typed-pw-1"),
        |request| {
            match &request.action {
                ApprovalAction::SaveLogin {
                    url,
                    host,
                    username,
                    existing,
                } => {
                    assert_eq!(url, "https://example.com");
                    assert_eq!((host.as_str(), username.as_str()), ("example.com", "ada"));
                    assert!(existing.is_empty());
                }
                other => panic!("wrong prompt: {other:?}"),
            }
            Some(SaveChoice::New)
        },
    );
    assert!(matches!(saved, Response::Ok));
    let all = entries(&fixture);
    assert_eq!(all.len(), 1);
    assert_eq!(all[0].title, "example.com");
    assert_eq!(all[0].password.expose(), "typed-pw-1");
    assert_eq!(all[0].urls, ["https://example.com"]);
    assert_eq!(all[0].access, AccessPolicy::Ask);

    // The same login again asks nothing.
    let again = fixture.send(
        ClientKind::Browser,
        save_request(&token, "ada", "typed-pw-1"),
    );
    assert!(matches!(again, Response::Ok));
    assert_eq!(entries(&fixture).len(), 1);
    assert!(
        fixture
            .session
            .activity()
            .iter()
            .all(|a| !a.description.contains("typed-pw"))
    );
}

#[test]
fn a_changed_password_updates_or_adds() {
    let fixture = fixture();
    let id = fixture.add("Site", AccessPolicy::Allow);
    let token = paired(&fixture);
    let updated = save_answered(
        &fixture,
        save_request(&token, "sam", "new-pw-2"),
        |request| {
            match &request.action {
                ApprovalAction::SaveLogin { existing, .. } => assert_eq!(existing[0].id, id),
                other => panic!("wrong prompt: {other:?}"),
            }
            Some(SaveChoice::Update(id))
        },
    );
    assert!(matches!(updated, Response::Ok));
    let all = entries(&fixture);
    assert_eq!(all.len(), 1);
    assert_eq!(all[0].password.expose(), "new-pw-2");
    // Everything else stays.
    assert_eq!(all[0].title, "Site");
    assert_eq!(all[0].notes, "private note");
    assert_eq!(all[0].access, AccessPolicy::Allow);

    let added = save_answered(&fixture, save_request(&token, "sam", "new-pw-3"), |_| {
        Some(SaveChoice::New)
    });
    assert!(matches!(added, Response::Ok));
    assert_eq!(entries(&fixture).len(), 2);

    // Only an entry that was offered can be updated.
    let stray = save_answered(&fixture, save_request(&token, "sam", "new-pw-4"), |_| {
        Some(SaveChoice::Update(Uuid::nil()))
    });
    assert_eq!(code(&stray), ErrorCode::NotFound);
}

#[test]
fn saving_needs_pairing_a_web_page_and_an_unlocked_vault() {
    let fixture = fixture();
    let stranger = fixture.send(
        ClientKind::Browser,
        save_request(&Secret::new("guess"), "ada", "typed-pw-1"),
    );
    assert_eq!(code(&stranger), ErrorCode::NotPaired);

    let token = paired(&fixture);
    let local = Request::BrowserSave {
        token: token.clone(),
        url: "file:///c:/page.html".into(),
        username: "ada".into(),
        password: Secret::new("typed-pw-1"),
    };
    assert_eq!(
        code(&fixture.send(ClientKind::Browser, local)),
        ErrorCode::Invalid
    );
    let empty = fixture.send(ClientKind::Browser, save_request(&token, "ada", ""));
    assert_eq!(code(&empty), ErrorCode::Invalid);

    fixture.session.lock();
    fixture.events.lock().unwrap().clear();
    let locked = fixture.send(
        ClientKind::Browser,
        save_request(&token, "ada", "typed-pw-1"),
    );
    assert_eq!(code(&locked), ErrorCode::Locked);
    assert!(!fixture.events.lock().unwrap().contains(&UiEvent::Show));
}

#[test]
fn an_ignored_site_raises_no_prompt() {
    let fixture = fixture();
    let token = paired(&fixture);
    fixture
        .session
        .with_vault(|v| {
            let mut settings = v.settings().clone();
            settings.never_save_hosts.push("example.com".into());
            v.set_settings(settings).unwrap();
        })
        .unwrap();
    let reply = fixture.send(
        ClientKind::Browser,
        save_request(&token, "ada", "typed-pw-1"),
    );
    assert!(matches!(reply, Response::Ok));
    assert!(entries(&fixture).is_empty());
}

#[test]
fn save_prompts_come_one_at_a_time_and_do_not_block_agents() {
    let fixture = fixture();
    let guarded = fixture.add("Guarded", AccessPolicy::Ask);
    let token = paired(&fixture);

    thread::scope(|scope| {
        let first = scope.spawn(|| {
            fixture.send(
                ClientKind::Browser,
                save_request(&token, "ada", "typed-pw-1"),
            )
        });
        let id = pending(&fixture.session);
        let second = fixture.send(
            ClientKind::Browser,
            save_request(&token, "bo", "typed-pw-2"),
        );
        assert_eq!(code(&second), ErrorCode::Denied);
        fixture.session.resolve(id, false);
        assert_eq!(code(&first.join().unwrap()), ErrorCode::Denied);
    });

    for _ in 0..12 {
        let request = save_request(&token, "ada", "typed-pw-1");
        save_answered(&fixture, request, |_| None);
    }
    let allowed = fixture.answered(
        ClientKind::Mcp,
        Request::GetPassword { id: guarded },
        true,
        |_| {},
    );
    assert_eq!(password(allowed), PASSWORD);
}

#[test]
fn a_change_without_a_username_offers_the_sites_entries() {
    let fixture = fixture();
    let id = fixture.add("Site", AccessPolicy::Ask);
    let token = paired(&fixture);
    let same = fixture.send(ClientKind::Browser, save_request(&token, "", PASSWORD));
    assert!(matches!(same, Response::Ok));

    let updated = save_answered(&fixture, save_request(&token, "", "new-pw-2"), |_| {
        Some(SaveChoice::Update(id))
    });
    assert!(matches!(updated, Response::Ok));
    let all = entries(&fixture);
    assert_eq!(all.len(), 1);
    assert_eq!(all[0].username, "sam");
    assert_eq!(all[0].password.expose(), "new-pw-2");
}
