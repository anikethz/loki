//! Autofill requests: pairing, tokens and what the native host forwards.

mod common {
    pub mod app;
}

use std::{
    io::Read,
    process::{Child, ChildStdin, ChildStdout, Command, Stdio},
    sync::mpsc::{Receiver, Sender, channel},
    thread,
    time::{Duration, Instant},
};

use common::app::*;
use loki_app::session::ApprovalAction;
use loki_core::{
    paths::EXTENSION_ID,
    protocol::{self, ClientKind},
};
use serde_json::{Value, json};

const PAGE: &str = "https://example.com/login";

/// The real `loki-bridge` as the browser starts it.
struct Host {
    child: Child,
    send: Sender<Value>,
    replies: Receiver<Option<Value>>,
}

fn pump(
    mut stdin: ChildStdin,
    mut stdout: ChildStdout,
) -> (Sender<Value>, Receiver<Option<Value>>) {
    let (send, outgoing) = channel::<Value>();
    let (incoming, replies) = channel();
    thread::spawn(move || {
        for message in outgoing {
            if protocol::write_message(&mut stdin, &message).is_err() {
                let _ = incoming.send(None);
                break;
            }
            let reply = protocol::read_message::<Value>(&mut stdout).ok().flatten();
            if incoming.send(reply).is_err() {
                break;
            }
        }
        let mut rest = Vec::new();
        let _ = stdout.read_to_end(&mut rest);
    });
    (send, replies)
}

impl Host {
    fn start() -> Host {
        let mut command = Command::new(env!("CARGO_BIN_EXE_loki-bridge"));
        command.arg(format!("chrome-extension://{EXTENSION_ID}/"));
        if cfg!(windows) {
            command.arg("--parent-window=0");
        }
        let mut child = command
            .stdin(Stdio::piped())
            .stdout(Stdio::piped())
            .stderr(Stdio::inherit())
            .spawn()
            .expect("could not start loki-bridge");
        let (send, replies) = pump(child.stdin.take().unwrap(), child.stdout.take().unwrap());
        Host {
            child,
            send,
            replies,
        }
    }

    fn try_send(&mut self, message: Value, wait: Duration) -> Option<Value> {
        self.send.send(message).ok()?;
        self.replies.recv_timeout(wait).ok().flatten()
    }

    #[track_caller]
    fn send(&mut self, message: Value) -> Value {
        self.try_send(message, Duration::from_secs(20))
            .expect("the native host did not answer")
    }

    #[track_caller]
    fn pair(&mut self, app: &App) -> String {
        let code = new_code(app);
        self.pair_with(app, &code)
    }

    #[track_caller]
    fn pair_with(&mut self, app: &App, code: &str) -> String {
        app.answer(Answer::Approve);
        let reply = self.send(pair_request(code));
        app.answer(Answer::Deny);
        assert_eq!(reply["type"], "paired", "{reply}");
        reply["token"].as_str().expect("no token").to_string()
    }
}

impl Drop for Host {
    fn drop(&mut self) {
        let _ = self.child.kill();
        let _ = self.child.wait();
    }
}

/// What the user does in Settings: a new code to type into the browser.
#[track_caller]
fn new_code(app: &App) -> String {
    app.session.open_pairing_window();
    let code = app.session.pairing_code().expect("no pairing code");
    assert!(
        code.len() == 6 && code.bytes().all(|b| b.is_ascii_digit()),
        "{code:?}"
    );
    code
}

fn pair_request(code: &str) -> Value {
    json!({"type": "browser_pair", "name": "TestBrowser", "code": code})
}

/// A six-digit code that is not `code`.
fn other_than(code: &str) -> String {
    format!("{:06}", (code.parse::<u32>().unwrap() + 1) % 1_000_000)
}

#[track_caller]
fn assert_error(reply: &Value, code: &str) {
    assert_eq!(reply["type"], "error", "{reply}");
    assert_eq!(reply["code"], code, "{reply}");
    assert_no_secrets("error reply", &reply.to_string());
}

#[test]
fn pairing_needs_approval() {
    isolated("pairing_needs_approval", || {
        let app = App::start();
        let mut host = Host::start();
        let paired = || {
            app.session
                .with_vault(|v| v.settings().paired_browsers.len())
                .unwrap()
        };

        app.answer(Answer::Deny);
        let code = new_code(&app);
        let reply = host.send(pair_request(&code));
        assert_error(&reply, "denied");
        assert!(reply.get("token").is_none());
        assert_eq!(paired(), 0);
        let prompt = app.last_prompt();
        assert_eq!(prompt.client, ClientKind::Browser);
        assert!(matches!(prompt.action, ApprovalAction::PairBrowser));

        let token = host.pair(&app);
        // 256 bits needs at least 43 characters in any text form.
        assert!(
            token.len() >= 43,
            "short token of {} characters",
            token.len()
        );
        assert_eq!(paired(), 1);
        assert!(
            !app.snapshot().contains(&token),
            "the token itself was stored"
        );
        let second = host.pair(&app);
        assert_ne!(token, second);
    });
}

/// "An approval prompt shows the client's self-reported name."
#[test]
fn the_pairing_prompt_names_the_browser() {
    isolated("the_pairing_prompt_names_the_browser", || {
        let app = App::start();
        app.answer(Answer::Deny);
        let code = new_code(&app);
        Host::start().send(pair_request(&code));
        let prompt = app.last_prompt();
        assert!(prompt.client_name.contains("TestBrowser"), "{prompt:?}");
    });
}

/// Sends `browser_pair` with a user who would approve, expecting a refusal that
/// never reaches them.
#[track_caller]
fn assert_pairing_refused(app: &App, host: &mut Host, code: &str) {
    app.answer(Answer::Approve);
    let prompts = app.prompt_count();
    let before = app.snapshot();
    let from_host = host.send(pair_request(code));
    let from_socket = Raw::hello(ClientKind::Browser, "poser")
        .send(&pair_request(code))
        .expect("no reply");
    for reply in [from_host, from_socket] {
        assert_error(&reply, "invalid");
        assert!(reply.get("token").is_none(), "{reply}");
    }
    assert_eq!(
        app.prompt_count(),
        prompts,
        "a refused pairing raised a prompt"
    );
    assert_eq!(app.snapshot(), before);
    app.answer(Answer::Deny);
}

#[test]
fn pairing_without_a_code_from_the_app_is_refused() {
    isolated("pairing_without_a_code_from_the_app_is_refused", || {
        let app = App::start();
        let mut host = Host::start();
        for code in ["", "000000", "123456"] {
            assert_pairing_refused(&app, &mut host, code);
        }
        // With a code showing, a request that carries none is still refused.
        new_code(&app);
        app.answer(Answer::Approve);
        let reply = host.send(json!({"type": "browser_pair", "name": "TestBrowser"}));
        assert_error(&reply, "invalid");
        assert_eq!(app.prompt_count(), 0);
    });
}

#[test]
fn a_wrong_code_is_refused_and_closes_the_window() {
    isolated("a_wrong_code_is_refused_and_closes_the_window", || {
        let app = App::start();
        let mut host = Host::start();
        let code = new_code(&app);
        assert_pairing_refused(&app, &mut host, &other_than(&code));
        assert_eq!(app.session.pairing_code(), None);
        assert!(app.session.pairing_window_remaining().is_none());
        // The right code is now too late.
        assert_pairing_refused(&app, &mut host, &code);
    });
}

#[test]
fn the_right_code_after_a_denial_is_refused() {
    isolated("the_right_code_after_a_denial_is_refused", || {
        let app = App::start();
        let mut host = Host::start();
        let code = new_code(&app);
        app.answer(Answer::Deny);
        assert_error(&host.send(pair_request(&code)), "denied");
        assert_eq!(app.prompt_count(), 1);
        assert_pairing_refused(&app, &mut host, &code);
    });
}

#[test]
fn one_code_allows_one_pairing() {
    isolated("one_code_allows_one_pairing", || {
        let app = App::start();
        let mut host = Host::start();
        let code = new_code(&app);
        host.pair_with(&app, &code);
        assert_pairing_refused(&app, &mut host, &code);
    });
}

#[test]
fn locking_closes_the_pairing_window() {
    isolated("locking_closes_the_pairing_window", || {
        let app = App::start();
        let mut host = Host::start();
        let code = new_code(&app);
        app.session.lock();
        app.unlock_again();
        assert_pairing_refused(&app, &mut host, &code);
        // Asking for a code while locked does not leave one for later.
        app.session.lock();
        app.session.open_pairing_window();
        assert_eq!(app.session.pairing_code(), None);
        app.unlock_again();
        assert_eq!(app.session.pairing_code(), None);
    });
}

#[test]
fn the_pairing_code_expires_after_two_minutes() {
    isolated("the_pairing_code_expires_after_two_minutes", || {
        let app = App::start();
        let mut host = Host::start();
        let code = new_code(&app);
        thread::sleep(Duration::from_secs(122));
        assert!(!app.session.is_locked());
        assert_eq!(app.session.pairing_code(), None);
        assert_pairing_refused(&app, &mut host, &code);
    });
}

#[test]
fn requests_without_or_with_a_wrong_token_get_nothing() {
    isolated("requests_without_or_with_a_wrong_token_get_nothing", || {
        let app = App::start();
        let mut host = Host::start();
        app.answer(Answer::Approve);
        let requests = |token: Option<&str>| {
            let mut list = vec![
                json!({"type": "browser_logins", "url": PAGE}),
                json!({"type": "browser_fill", "id": app.ask, "url": PAGE}),
                json!({"type": "browser_fill", "id": app.allow,
                       "url": "https://allow.example.org/"}),
            ];
            if let Some(token) = token {
                for r in &mut list {
                    r["token"] = json!(token);
                }
            }
            list
        };
        // Before and after a browser is paired.
        for round in 0..2 {
            let real = (round == 1).then(|| host.pair(&app));
            app.answer(Answer::Approve);
            let prompts = app.prompt_count();
            let mut tokens = vec![String::new(), "A".repeat(43), "0".repeat(64)];
            if let Some(real) = &real {
                let mut close = real.clone();
                let last = close.pop().unwrap();
                close.push(if last == 'A' { 'B' } else { 'A' });
                tokens.push(close);
                tokens.push(real[..real.len() - 1].to_string());
                tokens.push(format!("{real}A"));
            }
            for token in &tokens {
                for request in requests(Some(token)) {
                    let reply = host.send(request.clone());
                    assert_error(&reply, "not_paired");
                    for kind in [ClientKind::Browser, ClientKind::Mcp] {
                        let reply = Raw::hello(kind, "poser").send(&request).expect("no reply");
                        assert_error(&reply, "not_paired");
                    }
                }
            }
            // With the field left out entirely.
            for request in requests(None) {
                for mut reply in [
                    host.try_send(request.clone(), Duration::from_secs(3)),
                    Raw::hello(ClientKind::Browser, "poser")
                        .send_within(&request, Duration::from_secs(3)),
                ] {
                    let reply = reply.take().unwrap_or_else(|| json!({"type": "error"}));
                    assert_eq!(reply["type"], "error", "{request} -> {reply}");
                    assert_no_secrets("no token", &reply.to_string());
                }
                host = Host::start();
            }
            assert_eq!(app.prompt_count(), prompts, "a bad token raised a prompt");
        }
    });
}

#[test]
fn fill_returns_only_logins_that_match_the_page() {
    isolated("fill_returns_only_logins_that_match_the_page", || {
        let app = App::start();
        let mut host = Host::start();
        let token = host.pair(&app);
        let prompts = app.prompt_count();

        let logins = host.send(json!({"type": "browser_logins", "token": token, "url": PAGE}));
        assert_eq!(logins["type"], "entries", "{logins}");
        let list = logins["entries"].as_array().unwrap();
        assert_eq!(list.len(), 1, "{logins}");
        assert_eq!(list[0]["title"], "AskEntry");
        assert_eq!(list[0]["username"], "ask-user");
        assert_no_secrets("browser_logins", &logins.to_string());

        let fill =
            host.send(json!({"type": "browser_fill", "token": token, "id": app.ask, "url": PAGE}));
        assert_eq!(fill["type"], "fill", "{fill}");
        assert_eq!(fill["username"], "ask-user");
        assert_eq!(fill["password"], ASK_PW);
        assert!(!fill.to_string().contains(ASK_NOTE));
        assert_eq!(app.prompt_count(), prompts, "a fill raised a prompt");

        for url in [
            "https://example.com.evil.com/",
            "https://evil.com/?https://example.com",
            "https://example.com@evil.com/",
            "https://allow.example.org/",
            "http://example.com/",
            "file:///example.com",
            "",
        ] {
            let reply = host
                .send(json!({"type": "browser_fill", "token": token, "id": app.ask, "url": url}));
            assert_eq!(reply["type"], "error", "filled on {url:?}");
            assert_no_secrets("wrong site", &reply.to_string());
            let logins = host.send(json!({"type": "browser_logins", "token": token, "url": url}));
            assert!(
                !logins.to_string().contains("AskEntry"),
                "listed on {url:?}"
            );
        }

        // An entry saved for http is offered on its http page.
        let fill = host.send(
            json!({"type": "browser_fill", "token": token, "id": app.http,
                                    "url": "http://intranet.test/x"}),
        );
        assert_eq!(fill["password"], HTTP_PW, "{fill}");

        let reply = host.send(json!({"type": "browser_fill", "token": token,
                                     "id": uuid::Uuid::new_v4(), "url": PAGE}));
        assert_error(&reply, "not_found");
    });
}

#[test]
fn a_removed_browser_and_a_locked_vault_get_nothing() {
    isolated("a_removed_browser_and_a_locked_vault_get_nothing", || {
        let app = App::start();
        let mut host = Host::start();
        let token = host.pair(&app);
        let fill = json!({"type": "browser_fill", "token": token, "id": app.ask, "url": PAGE});
        let logins = json!({"type": "browser_logins", "token": token, "url": PAGE});

        app.session.lock();
        app.answer(Answer::Approve);
        app.clear_events();
        for request in [fill.clone(), logins.clone(), pair_request("000000")] {
            assert_error(&host.send(request), "locked");
        }
        app.unlock_again();
        // Pairing survives locking.
        assert_eq!(host.send(fill.clone())["type"], "fill");

        app.session
            .with_vault(|v| {
                let mut settings = v.settings().clone();
                settings.paired_browsers.clear();
                v.set_settings(settings).unwrap();
            })
            .unwrap();
        assert_error(&host.send(fill), "not_paired");
        assert_error(&host.send(logins), "not_paired");
    });
}

#[test]
fn the_native_host_forwards_only_browser_requests() {
    isolated("the_native_host_forwards_only_browser_requests", || {
        let app = App::start();
        app.answer(Answer::Approve);
        let before = app.snapshot();
        let cwd = std::env::temp_dir();
        for request in [
            json!({"type": "get_password", "id": app.allow}),
            json!({"type": "get_password", "id": app.ask}),
            json!({"type": "copy_password", "id": app.ask}),
            json!({"type": "search", "query": ""}),
            json!({"type": "get_entry", "id": app.allow}),
            json!({"type": "run_with_secret", "id": app.allow, "program": "hostname",
                   "args": [], "cwd": cwd}),
            json!({"type": "create_entry", "title": "planted", "password": "planted123"}),
            json!({"type": "update_entry", "id": app.allow, "title": "planted"}),
            json!({"type": "delete_entry", "id": app.allow}),
            json!({"type": "approve", "id": 1}),
            json!({"type": "unlock", "password": MASTER}),
            json!({"type": "hello", "client": "mcp", "name": "poser"}),
            json!({"type": "get_password", "id": app.allow}),
        ] {
            // A fresh host each time, except for the pair of hello and a request.
            let mut host = Host::start();
            if request["type"] == "get_password" && request["id"] == json!(app.allow) {
                host.try_send(
                    json!({"type": "hello", "client": "mcp", "name": "poser"}),
                    Duration::from_secs(3),
                );
            }
            let reply = host.try_send(request.clone(), Duration::from_secs(5));
            if let Some(reply) = reply {
                if request["type"] != "hello" {
                    assert_eq!(reply["type"], "error", "{request} -> {reply}");
                }
                assert_no_secrets("native host", &reply.to_string());
                assert!(
                    !reply.to_string().contains("AllowEntry"),
                    "{request} -> {reply}"
                );
            }
        }
        assert_eq!(app.snapshot(), before);
        assert_eq!(app.prompt_count(), 0);
    });
}

#[test]
fn the_native_host_answers_status_and_show_window() {
    isolated("the_native_host_answers_status_and_show_window", || {
        let app = App::start();
        let mut host = Host::start();
        let status = host.send(json!({"type": "status"}));
        assert_eq!(
            status,
            json!({"type": "status", "locked": false, "vault_exists": true, "entry_count": 3})
        );
        app.clear_events();
        assert_eq!(host.send(json!({"type": "show_window"}))["type"], "ok");
        assert!(app.asked_for_window());
    });
}

#[test]
fn filling_a_login_postpones_auto_lock() {
    isolated("filling_a_login_postpones_auto_lock", || {
        let app = App::start();
        let mut host = Host::start();
        let token = host.pair(&app);
        app.session
            .with_vault(|v| {
                let mut settings = v.settings().clone();
                settings.auto_lock_minutes = 1;
                v.set_settings(settings).unwrap();
            })
            .unwrap();
        app.session.touch();
        let started = Instant::now();
        thread::sleep(Duration::from_secs(40));
        let fill =
            host.send(json!({"type": "browser_fill", "token": token, "id": app.ask, "url": PAGE}));
        assert_eq!(fill["type"], "fill", "{fill}");
        thread::sleep(Duration::from_secs(75).saturating_sub(started.elapsed()));
        assert!(
            !app.session.is_locked(),
            "a fill did not reset the idle timer"
        );
    });
}
