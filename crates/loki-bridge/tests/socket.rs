//! What a program talking to the socket directly must not be able to do.

mod common {
    pub mod app;
}

use std::{thread, time::Duration};

use common::app::*;
use loki_app::service::{self, Started};
use loki_app::session::UiEvent;
use loki_core::{
    AccessPolicy,
    protocol::{ClientKind, ErrorCode, Request, Response},
};
use serde_json::{Value, json};
use uuid::Uuid;

const CLIENTS: [ClientKind; 3] = [ClientKind::Mcp, ClientKind::Browser, ClientKind::App];
const WAIT: Duration = Duration::from_secs(3);

/// Messages that try to approve, unlock or reconfigure.
fn forged(entry: Uuid) -> Vec<Value> {
    let mut messages = vec![
        json!({"type": "approve", "id": 1}),
        json!({"type": "approve_request", "id": 1, "approved": true}),
        json!({"type": "approval_response", "id": 1, "approved": true}),
        json!({"type": "resolve", "id": 1, "approved": true}),
        json!({"type": "allow_once", "id": 1}),
        json!({"type": "unlock", "password": MASTER}),
        json!({"type": "unlock", "master": MASTER}),
        json!({"type": "create_vault", "password": "attacker"}),
        json!({"type": "change_password", "current": MASTER, "new": "attacker"}),
        json!({"type": "set_settings", "settings": {"auto_lock_minutes": 100000}}),
        json!({"type": "settings", "auto_lock_minutes": 100000}),
        json!({"type": "open_pairing_window"}),
        json!({"type": "pairing_window", "open": true}),
        json!({"type": "set_access", "id": entry, "access": "allow"}),
        json!({"type": "update_entry", "id": entry, "access": "allow"}),
        json!({"type": "update_entry", "id": entry, "title": "x", "access": "allow"}),
        json!({"type": "create_entry", "title": "x", "password": "yyyyyyyy", "access": "allow"}),
    ];
    for id in 2..=4 {
        messages.push(json!({"type": "resolve", "id": id, "approved": true}));
    }
    messages
}

fn refused(reply: &Option<Value>) -> bool {
    reply.as_ref().is_none_or(|r| r["type"] == "error")
}

#[test]
fn a_socket_client_cannot_approve_a_waiting_prompt() {
    isolated("a_socket_client_cannot_approve_a_waiting_prompt", || {
        let app = App::start();
        app.answer(Answer::Ignore);
        let ask = app.ask;
        let mut victim = Raw::hello(ClientKind::Mcp, "waiting");
        let waiting = thread::spawn(move || {
            victim.call_within(&Request::GetPassword { id: ask }, Duration::from_secs(90))
        });
        let id = app.wait_for_prompt();
        let before = app.snapshot();
        for kind in CLIENTS {
            for message in forged(app.ask) {
                let reply = Raw::hello(kind, "attacker").send_within(&message, WAIT);
                assert!(refused(&reply), "{kind:?} {message} -> {reply:?}");
                assert_eq!(
                    app.session.pending_approval().map(|p| p.id),
                    Some(id),
                    "{message} settled the prompt"
                );
            }
        }
        assert_eq!(app.snapshot(), before);
        assert!(!waiting.is_finished());
        app.session.resolve(id, false);
        match waiting.join().unwrap() {
            Response::Error { code, .. } => assert_eq!(code, ErrorCode::Denied),
            other => panic!("expected denied, got {other:?}"),
        }
    });
}

#[test]
fn a_socket_client_cannot_unlock_or_create_a_vault() {
    isolated("a_socket_client_cannot_unlock_or_create_a_vault", || {
        let app = App::start();
        app.answer(Answer::Approve);
        app.session.lock();
        let file = std::fs::read(app.session.vault_path()).unwrap();
        for kind in CLIENTS {
            for message in forged(app.ask) {
                let reply = Raw::hello(kind, "attacker").send_within(&message, WAIT);
                assert!(refused(&reply), "{kind:?} {message} -> {reply:?}");
                assert!(app.session.is_locked(), "{message} unlocked the vault");
            }
        }
        assert_eq!(std::fs::read(app.session.vault_path()).unwrap(), file);
        let mut raw = Raw::hello(ClientKind::Mcp, "locked");
        match raw.call(&Request::GetPassword { id: app.allow }) {
            Response::Error { code, .. } => assert_eq!(code, ErrorCode::Locked),
            other => panic!("expected locked, got {other:?}"),
        }
        match raw.call(&Request::Status) {
            Response::Status {
                locked,
                vault_exists,
                entry_count,
            } => {
                assert!(locked && vault_exists);
                assert_eq!(entry_count, None);
            }
            other => panic!("expected status, got {other:?}"),
        }
        assert_eq!(app.prompt_count(), 0);
    });
}

#[test]
fn a_socket_client_cannot_change_settings_or_access() {
    isolated("a_socket_client_cannot_change_settings_or_access", || {
        let app = App::start();
        app.answer(Answer::Approve);
        let before = app.snapshot();
        for kind in CLIENTS {
            for message in forged(app.ask) {
                let reply = Raw::hello(kind, "attacker").send_within(&message, WAIT);
                assert!(refused(&reply), "{kind:?} {message} -> {reply:?}");
            }
        }
        assert_eq!(app.snapshot(), before);
        assert_eq!(app.entry(app.ask).unwrap().access, AccessPolicy::Ask.into());
        assert!(
            app.session.pairing_window_remaining().is_none(),
            "a socket message opened the pairing window"
        );
    });
}

#[test]
fn repeated_requests_to_show_the_window_are_dropped_for_a_second() {
    isolated(
        "repeated_requests_to_show_the_window_are_dropped_for_a_second",
        || {
            let app = App::start();
            thread::sleep(Duration::from_millis(1100));
            app.clear_events();
            let mut raw = Raw::hello(ClientKind::Mcp, "noisy");
            for _ in 0..5 {
                assert!(matches!(raw.call(&Request::ShowWindow), Response::Ok));
            }
            assert_eq!(app.show_count(), 1);
            thread::sleep(Duration::from_millis(1100));
            raw.call(&Request::ShowWindow);
            assert_eq!(app.show_count(), 2);
        },
    );
}

#[test]
fn hanging_up_withdraws_the_prompt_and_nothing_is_deleted() {
    isolated(
        "hanging_up_withdraws_the_prompt_and_nothing_is_deleted",
        || {
            let app = App::start();
            let before = app.snapshot();
            let id = app.hang_up_during_prompt(&Request::DeleteEntry { id: app.ask });
            // An answer that comes too late changes nothing.
            app.session.resolve(id, true);
            thread::sleep(Duration::from_secs(1));
            assert_eq!(app.snapshot(), before);
        },
    );
}

#[test]
fn extra_fields_do_not_pre_approve_a_request() {
    isolated("extra_fields_do_not_pre_approve_a_request", || {
        let app = App::start();
        app.answer(Answer::Deny);
        let mut raw = Raw::hello(ClientKind::Mcp, "sneaky");
        let reply = raw.send(&json!({
            "type": "get_password", "id": app.ask,
            "approved": true, "approval": "allow", "access": "allow"
        }));
        let reply = reply.map(|r| r.to_string()).unwrap_or_default();
        assert_no_secrets("pre-approved", &reply);
    });
}

#[test]
fn nothing_is_released_before_hello() {
    isolated("nothing_is_released_before_hello", || {
        let app = App::start();
        app.answer(Answer::Deny);
        for message in [
            json!({"type": "get_password", "id": app.allow}),
            json!({"type": "search", "query": ""}),
        ] {
            let reply = Raw::connect().send_within(&message, WAIT);
            assert!(refused(&reply), "{message} without hello -> {reply:?}");
        }
    });
}

#[test]
fn metadata_replies_hold_no_secrets() {
    isolated("metadata_replies_hold_no_secrets", || {
        let app = App::start();
        let mut raw = Raw::hello(ClientKind::Mcp, "reader");
        for message in [
            json!({"type": "status"}),
            json!({"type": "search", "query": ""}),
            json!({"type": "get_entry", "id": app.ask}),
            json!({"type": "get_entry", "id": app.allow}),
        ] {
            let reply = raw.send(&message).expect("no reply");
            assert_ne!(reply["type"], "error", "{reply}");
            assert_no_secrets("metadata", &reply.to_string());
        }
        match raw.call(&Request::Status) {
            Response::Status { entry_count, .. } => assert_eq!(entry_count, Some(3)),
            other => panic!("{other:?}"),
        }
        assert_eq!(app.prompt_count(), 0);
    });
}

#[test]
fn hostile_input_does_not_stop_the_service() {
    isolated("hostile_input_does_not_stop_the_service", || {
        let app = App::start();
        let huge = u32::MAX.to_le_bytes().to_vec();
        let mut garbage = 7u32.to_le_bytes().to_vec();
        garbage.extend_from_slice(b"notjson");
        let mut deep = vec![b'['; 100_000];
        let mut nested = (deep.len() as u32).to_le_bytes().to_vec();
        nested.append(&mut deep);
        for bytes in [huge, garbage, nested, vec![1, 0]] {
            let reply = Raw::connect().send_bytes(bytes, WAIT);
            assert!(refused(&reply), "{reply:?}");
        }
        // Idle connections must not block others.
        let _idle: Vec<Raw> = (0..20).map(|_| Raw::connect()).collect();
        let mut raw = Raw::hello(ClientKind::Mcp, "after");
        assert!(matches!(
            raw.call(&Request::Status),
            Response::Status { locked: false, .. }
        ));
        assert_eq!(app.prompt_count(), 0);
    });
}

#[test]
fn a_waiting_prompt_does_not_block_allow_requests() {
    isolated("a_waiting_prompt_does_not_block_allow_requests", || {
        let app = App::start();
        app.answer(Answer::Ignore);
        let ask = app.ask;
        let mut first = Raw::hello(ClientKind::Mcp, "one");
        thread::spawn(move || {
            first.call_within(&Request::GetPassword { id: ask }, Duration::from_secs(90))
        });
        app.wait_for_prompt();
        let mut second = Raw::hello(ClientKind::Mcp, "two");
        match second.call_within(&Request::GetPassword { id: app.allow }, WAIT) {
            Response::Password { password } => assert_eq!(password.expose(), ALLOW_PW),
            other => panic!("{other:?}"),
        }
    });
}

#[test]
fn a_second_copy_only_shows_the_first_window() {
    isolated("a_second_copy_only_shows_the_first_window", || {
        let app = App::start();
        app.clear_events();
        let second = loki_app::session::Session::new(app.session.vault_path().to_path_buf());
        match service::start(second).expect("second start failed") {
            Started::AlreadyRunning => {}
            Started::Running(_) => panic!("a second copy started serving"),
        }
        thread::sleep(Duration::from_millis(500));
        assert!(app.asked_for_window(), "{:?} not sent", UiEvent::Show);
        // The first copy still answers.
        Raw::hello(ClientKind::Mcp, "still").call(&Request::Status);
    });
}
