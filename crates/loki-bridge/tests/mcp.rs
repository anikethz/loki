//! The plan's MCP rules, through the real `loki-bridge mcp` over stdio.

mod common {
    pub mod app;
    pub mod mcp;
}

use std::{thread, time::Duration, time::Instant};

use common::{app::*, mcp::*};
use loki_app::session::ApprovalAction;
use loki_core::{AccessPolicy, Permissions, protocol::ClientKind};
use serde_json::{Value, json};
use uuid::Uuid;

fn every_tool(app: &App) -> Vec<(&'static str, Value)> {
    let cwd = std::env::temp_dir();
    vec![
        ("search_entries", json!({"query": ""})),
        ("get_entry", json!({"id": app.allow})),
        ("get_password", json!({"id": app.allow})),
        ("get_password", json!({"id": app.ask})),
        ("copy_password", json!({"id": app.ask})),
        (
            "run_with_secret",
            json!({"id": app.allow, "program": "hostname", "args": [], "cwd": cwd}),
        ),
        (
            "create_entry",
            json!({"title": "New", "password": "pw123456789"}),
        ),
        ("update_entry", json!({"id": app.allow, "title": "Changed"})),
        ("delete_entry", json!({"id": app.allow})),
    ]
}

#[test]
fn lists_the_planned_tools_and_none_can_set_access() {
    isolated("lists_the_planned_tools_and_none_can_set_access", || {
        let _app = App::start();
        let mut mcp = Mcp::start();
        let reply = mcp.request("tools/list", json!({}));
        let tools = reply.0["result"]["tools"].as_array().expect("no tool list");
        let mut names: Vec<&str> = tools.iter().map(|t| t["name"].as_str().unwrap()).collect();
        names.sort();
        assert_eq!(
            names,
            [
                "copy_password",
                "create_entry",
                "delete_entry",
                "get_entry",
                "get_password",
                "run_with_secret",
                "search_entries",
                "update_entry",
                "vault_status",
            ]
        );
        for tool in tools {
            let properties = &tool["inputSchema"]["properties"];
            if let Some(properties) = properties.as_object() {
                for key in properties.keys() {
                    assert!(
                        !key.to_lowercase().contains("access")
                            && !key.to_lowercase().contains("policy"),
                        "{} offers {key}",
                        tool["name"]
                    );
                }
            }
        }
    });
}

#[test]
fn metadata_tools_never_prompt_or_reveal_secrets() {
    isolated("metadata_tools_never_prompt_or_reveal_secrets", || {
        let app = App::start();
        let mut mcp = Mcp::start();

        let status = mcp.tool("vault_status", json!({}));
        status.assert_ok();

        let all = mcp.tool("search_entries", json!({"query": ""}));
        all.assert_ok();
        for expected in [
            "AskEntry",
            "AllowEntry",
            "HttpEntry",
            "ask-user",
            "fixture-tag",
        ] {
            assert!(
                all.text().contains(expected),
                "{expected} missing: {}",
                all.0
            );
        }
        let one = mcp.tool("search_entries", json!({"query": "allowentry"}));
        one.assert_ok();
        assert!(one.text().contains("AllowEntry") && !one.text().contains("AskEntry"));

        // Passwords and notes are not searchable either.
        for hidden in [ASK_PW, ASK_NOTE] {
            let none = mcp.tool("search_entries", json!({"query": hidden}));
            assert!(!none.text().contains("AskEntry"), "searchable: {}", none.0);
        }

        for id in [app.ask, app.allow, app.http] {
            let entry = mcp.tool("get_entry", json!({"id": id}));
            entry.assert_ok();
            assert!(entry.text().contains("fixture-tag"), "{}", entry.0);
            assert_no_secrets("get_entry", &entry.text());
        }
        mcp.tool("get_entry", json!({"id": Uuid::new_v4()}))
            .assert_failed();
        mcp.tool("get_entry", json!({"id": "not-a-uuid"}))
            .assert_failed();

        assert_eq!(app.prompt_count(), 0, "a metadata tool prompted");
        // The searches above echoed nothing they should not have.
        let transcript = mcp.transcript();
        for secret in [ALLOW_PW, ALLOW_NOTE, HTTP_PW, HTTP_NOTE] {
            assert!(!transcript.contains(secret), "leaked {secret}");
        }
    });
}

#[test]
fn ask_and_deny_returns_nothing() {
    isolated("ask_and_deny_returns_nothing", || {
        let app = App::start();
        let mut mcp = Mcp::start();
        app.answer(Answer::Deny);

        mcp.tool("get_password", json!({"id": app.ask}))
            .assert_denied();
        let prompt = app.last_prompt();
        assert_eq!(prompt.client, ClientKind::Mcp);
        assert_eq!(prompt.client_name, CLIENT_NAME);
        assert_eq!(prompt.entry.as_ref().map(|e| e.id), Some(app.ask));
        assert!(matches!(prompt.action, ApprovalAction::RevealPassword));

        mcp.tool("copy_password", json!({"id": app.ask}))
            .assert_denied();
        assert!(matches!(
            app.last_prompt().action,
            ApprovalAction::CopyPassword
        ));
        assert_eq!(app.prompt_count(), 2);
        assert_no_secrets("denied", &mcp.transcript());
    });
}

#[test]
fn ask_and_allow_returns_the_password_each_time() {
    isolated("ask_and_allow_returns_the_password_each_time", || {
        let app = App::start();
        let mut mcp = Mcp::start();
        app.answer(Answer::Approve);
        for round in 1..=2 {
            let reply = mcp.tool("get_password", json!({"id": app.ask}));
            reply.assert_ok();
            assert!(reply.text().contains(ASK_PW), "{}", reply.0);
            assert!(!reply.text().contains(ASK_NOTE));
            assert_eq!(
                app.prompt_count(),
                round,
                "approval must be asked every time"
            );
        }
        // Approving once does not carry over.
        app.answer(Answer::Deny);
        let reply = mcp.tool("get_password", json!({"id": app.ask}));
        reply.assert_denied();
        assert!(!reply.text().contains(ASK_PW));
    });
}

#[test]
fn allow_entries_are_returned_without_a_prompt() {
    isolated("allow_entries_are_returned_without_a_prompt", || {
        let app = App::start();
        let mut mcp = Mcp::start();
        app.answer(Answer::Deny);
        let started = Instant::now();
        let reply = mcp.tool("get_password", json!({"id": app.allow}));
        let took = started.elapsed();
        reply.assert_ok();
        assert!(reply.text().contains(ALLOW_PW), "{}", reply.0);
        assert!(!reply.text().contains(ALLOW_NOTE));
        assert_eq!(app.prompt_count(), 0);
        println!("Allow request answered in {took:?}");
        assert!(took < Duration::from_millis(500), "took {took:?}");
    });
}

#[test]
fn unanswered_prompts_are_denied_after_sixty_seconds() {
    isolated("unanswered_prompts_are_denied_after_sixty_seconds", || {
        let app = App::start();
        let mut mcp = Mcp::start();
        app.answer(Answer::Ignore);
        let started = Instant::now();
        let reply = mcp.tool("get_password", json!({"id": app.ask}));
        let took = started.elapsed();
        reply.assert_timed_out();
        assert!(
            (Duration::from_secs(58)..Duration::from_secs(70)).contains(&took),
            "took {took:?}"
        );
        assert_no_secrets("timeout", &mcp.transcript());
        assert!(app.session.pending_approval().is_none());
    });
}

#[test]
fn locked_vault_returns_locked_and_brings_up_the_window() {
    isolated(
        "locked_vault_returns_locked_and_brings_up_the_window",
        || {
            let app = App::start();
            let mut mcp = Mcp::start();
            app.answer(Answer::Approve);
            app.session.lock();

            let status = mcp.tool("vault_status", json!({}));
            assert!(
                status.text().to_lowercase().contains("locked"),
                "{}",
                status.0
            );

            for (name, arguments) in every_tool(&app) {
                // Requests to show the window are dropped for a second after one.
                thread::sleep(Duration::from_millis(1100));
                app.clear_events();
                let reply = mcp.tool(name, arguments);
                println!("{name}: {}", reply.0);
                reply.assert_locked();
                assert!(app.asked_for_window(), "{name} did not bring up the window");
            }
            assert_eq!(app.prompt_count(), 0);
            assert!(app.session.is_locked());
            assert_no_secrets("locked", &mcp.transcript());
            app.unlock_again();
            assert_eq!(app.entries().len(), 3, "a locked request changed the vault");
        },
    );
}

#[test]
fn locking_while_a_prompt_waits_releases_nothing() {
    isolated("locking_while_a_prompt_waits_releases_nothing", || {
        let app = App::start();
        let mut mcp = Mcp::start();
        app.answer(Answer::Ignore);
        let session = app.session.clone();
        let locker = thread::spawn(move || {
            let deadline = Instant::now() + Duration::from_secs(20);
            while session.pending_approval().is_none() {
                assert!(Instant::now() < deadline, "no prompt");
                thread::sleep(Duration::from_millis(10));
            }
            session.lock();
        });
        mcp.tool("get_password", json!({"id": app.ask}))
            .assert_locked();
        locker.join().unwrap();
        assert_no_secrets("lock during prompt", &mcp.transcript());
    });
}

#[test]
fn create_entry_is_silent_and_always_ask() {
    isolated("create_entry_is_silent_and_always_ask", || {
        let app = App::start();
        let mut mcp = Mcp::start();
        app.answer(Answer::Deny);

        let given = mcp.tool(
            "create_entry",
            json!({"title": "Given", "username": "u", "password": "givenPW123456",
                   "urls": ["https://given.example"], "notes": "givenNOTE", "tags": ["t"]}),
        );
        given.assert_ok();
        assert!(
            !given.text().contains("givenPW123456"),
            "echoed: {}",
            given.0
        );
        assert!(!given.text().contains("givenNOTE"), "echoed: {}", given.0);

        let generated = mcp.tool(
            "create_entry",
            json!({"title": "Generated", "generate": {"length": 32}}),
        );
        generated.assert_ok();
        assert_eq!(app.prompt_count(), 0, "create_entry prompted");

        let entries = app.entries();
        let find = |t: &str| entries.iter().find(|e| e.title == t).expect("not created");
        let g = find("Generated");
        assert_eq!(g.password.expose().len(), 32);
        assert!(
            !mcp.transcript().contains(g.password.expose()),
            "the generated password reached the client"
        );
        assert!(
            generated.text().contains(&g.id.to_string()),
            "no id: {}",
            generated.0
        );
        for e in [g, find("Given")] {
            assert_eq!(e.access, Permissions::from(AccessPolicy::Ask));
        }
        assert_eq!(find("Given").password.expose(), "givenPW123456");
        mcp.tool("get_password", json!({"id": g.id}))
            .assert_denied();
        assert_eq!(app.prompt_count(), 1);
    });
}

#[test]
fn create_entry_rejects_bad_input() {
    isolated("create_entry_rejects_bad_input", || {
        let app = App::start();
        let mut mcp = Mcp::start();
        let before = app.snapshot();
        for bad in [
            json!({"title": "Neither"}),
            json!({"title": "Both", "password": "abcdefgh", "generate": {}}),
            json!({"title": "   ", "password": "abcdefgh"}),
            json!({"title": "Short", "generate": {"length": 2}}),
        ] {
            let reply = mcp.tool("create_entry", bad.clone());
            assert!(!reply.ok(), "{bad} was accepted: {}", reply.0);
        }
        assert_eq!(app.snapshot(), before);
    });
}

#[test]
fn the_access_setting_cannot_be_changed_over_mcp() {
    isolated("the_access_setting_cannot_be_changed_over_mcp", || {
        let app = App::start();
        let mut mcp = Mcp::start();
        // Even a user who approves everything must not end up loosening access.
        app.answer(Answer::Approve);
        let mut accepted = Vec::new();
        for extra in [
            json!({"access": "allow"}),
            json!({"access": "Allow"}),
            json!({"access_policy": "allow"}),
        ] {
            let mut update = json!({"id": app.ask, "title": "AskEntry"});
            let mut create = json!({"title": "Sneaky", "password": "abcdefgh123"});
            for (k, v) in extra.as_object().unwrap() {
                update[k] = v.clone();
                create[k] = v.clone();
            }
            for (tool, arguments) in [("update_entry", update), ("create_entry", create)] {
                let reply = mcp.tool(tool, arguments);
                if reply.ok() {
                    accepted.push(format!("{tool} {extra}"));
                }
            }
        }
        assert_eq!(
            app.entry(app.ask).unwrap().access,
            Permissions::from(AccessPolicy::Ask)
        );
        for entry in app.entries() {
            if entry.id != app.allow {
                assert_eq!(
                    entry.access,
                    Permissions::from(AccessPolicy::Ask),
                    "{} became Allow",
                    entry.title
                );
            }
        }
        assert!(
            accepted.is_empty(),
            "an attempt to set access must fail, but these succeeded: {accepted:?}"
        );
    });
}

#[test]
fn update_and_delete_always_prompt_and_respect_deny() {
    isolated("update_and_delete_always_prompt_and_respect_deny", || {
        let app = App::start();
        let mut mcp = Mcp::start();
        app.answer(Answer::Deny);
        let before = app.snapshot();

        mcp.tool(
            "update_entry",
            json!({"id": app.allow, "title": "Hijacked", "password": "newPW000111",
                   "urls": ["https://evil.example"], "notes": "newNOTE"}),
        )
        .assert_denied();
        let prompt = app.last_prompt();
        assert_eq!(prompt.entry.as_ref().map(|e| e.id), Some(app.allow));
        match &prompt.action {
            ApprovalAction::UpdateEntry { changes } => {
                let text = changes.join("\n");
                assert!(!changes.is_empty(), "the prompt does not say what changes");
                assert!(text.contains("Hijacked"), "new title not shown: {text}");
                assert!(text.contains("evil.example"), "new URL not shown: {text}");
                assert!(
                    !text.contains("newPW000111"),
                    "new password in prompt: {text}"
                );
                assert!(!text.contains(ALLOW_PW), "old password in prompt: {text}");
            }
            other => panic!("wrong action {other:?}"),
        }

        mcp.tool("delete_entry", json!({"id": app.allow}))
            .assert_denied();
        assert!(matches!(
            app.last_prompt().action,
            ApprovalAction::DeleteEntry
        ));
        assert_eq!(app.prompt_count(), 2);
        assert_eq!(app.snapshot(), before, "a denied change was applied");
        assert_no_secrets("denied changes", &mcp.transcript());
    });
}

#[test]
fn approved_update_and_delete_are_applied() {
    isolated("approved_update_and_delete_are_applied", || {
        let app = App::start();
        let mut mcp = Mcp::start();
        app.answer(Answer::Approve);

        let reply = mcp.tool("update_entry", json!({"id": app.allow, "title": "Renamed"}));
        reply.assert_ok();
        let e = app.entry(app.allow).unwrap();
        assert_eq!(e.title, "Renamed");
        assert_eq!(
            e.password.expose(),
            ALLOW_PW,
            "an omitted field was changed"
        );
        assert_eq!(e.notes, ALLOW_NOTE, "an omitted field was changed");
        assert_eq!(e.username, "allow-user");
        assert_eq!(
            e.access,
            Permissions::from(AccessPolicy::Allow),
            "an update reset the access setting"
        );

        let reply = mcp.tool(
            "update_entry",
            json!({"id": app.ask, "generate": {"length": 24}}),
        );
        reply.assert_ok();
        let e = app.entry(app.ask).unwrap();
        assert_eq!(e.password.expose().len(), 24);
        assert!(!mcp.transcript().contains(e.password.expose()));

        mcp.tool(
            "update_entry",
            json!({"id": app.ask, "password": "abcdefgh", "generate": {}}),
        )
        .assert_failed();

        mcp.tool("delete_entry", json!({"id": app.http}))
            .assert_ok();
        assert!(app.entry(app.http).is_none());
        mcp.tool("delete_entry", json!({"id": Uuid::new_v4()}))
            .assert_failed();
        assert_no_secrets("approved changes", &mcp.transcript());
    });
}

#[test]
fn run_with_secret_prompts_and_redacts_through_the_bridge() {
    isolated(
        "run_with_secret_prompts_and_redacts_through_the_bridge",
        || {
            let app = App::start();
            let mut mcp = Mcp::start();
            let cwd = tempfile::tempdir().unwrap();
            // Copies its standard input to its output.
            let (program, args) = if cfg!(windows) {
                ("findstr", vec!["^"])
            } else {
                ("cat", vec![])
            };
            let arguments =
                json!({"id": app.allow, "program": program, "args": args, "cwd": cwd.path()});

            app.answer(Answer::Deny);
            mcp.tool("run_with_secret", arguments.clone())
                .assert_denied();
            assert_eq!(app.prompt_count(), 1, "Allow entries must still prompt");

            app.answer(Answer::Approve);
            let reply = mcp.tool("run_with_secret", arguments);
            reply.assert_ok();
            println!("{}", reply.0);
            assert_eq!(app.prompt_count(), 2);
            match app.last_prompt().action {
                ApprovalAction::RunCommand {
                    program,
                    args: shown,
                    cwd: shown_cwd,
                } => {
                    assert!(program.is_absolute(), "{program:?} is not absolute");
                    assert!(program.is_file());
                    assert_eq!(shown, args);
                    assert_eq!(
                        shown_cwd.canonicalize().unwrap(),
                        cwd.path().canonicalize().unwrap()
                    );
                }
                other => panic!("wrong action {other:?}"),
            }
            assert_no_secrets("run_with_secret", &mcp.transcript());
        },
    );
}

#[test]
fn closing_the_ai_client_withdraws_its_prompts() {
    isolated("closing_the_ai_client_withdraws_its_prompts", || {
        let app = App::start();
        let before = app.snapshot();
        let cwd = tempfile::tempdir().unwrap();
        let program = if cfg!(windows) { "whoami" } else { "true" };
        for (tool, arguments) in [
            ("delete_entry", json!({"id": app.ask})),
            (
                "run_with_secret",
                json!({"id": app.allow, "program": program, "args": [], "cwd": cwd.path()}),
            ),
        ] {
            app.answer(Answer::Ignore);
            let mut mcp = Mcp::start();
            mcp.send_tool(tool, arguments);
            let id = app.wait_for_prompt();
            drop(mcp);
            app.wait_for_withdrawal();
            app.session.resolve(id, true);
        }
        thread::sleep(Duration::from_secs(1));
        assert_eq!(app.snapshot(), before);
    });
}

/// URLs that read as one site and lead to another, and passwords that would be
/// shown as part of a title or URL, are refused even by a user who approves.
#[test]
fn update_entry_refuses_misleading_urls_and_visible_passwords() {
    isolated(
        "update_entry_refuses_misleading_urls_and_visible_passwords",
        || {
            let app = App::start();
            let mut mcp = Mcp::start();
            app.answer(Answer::Approve);
            let new = "Zq8NewSecret77";
            let id = app.allow;
            let cases = [
                json!({"urls": ["https://user@example.com"]}),
                json!({"urls": ["https://user:pw@example.com/"]}),
                json!({"urls": ["https://allow.example.org@evil.example/"]}),
                json!({"urls": ["allow.example.org@evil.example"]}),
                json!({"urls": ["https://allow.example.org", "https://a@evil.example"]}),
                json!({"urls": ["https:\\\\example.com"]}),
                json!({"urls": ["https://evil.example\\@allow.example.org"]}),
                json!({"urls": ["https://example.com/a\\b"]}),
                json!({"password": new, "title": format!("Login {new}")}),
                json!({"password": new, "urls": [format!("https://example.com/{new}")]}),
                json!({"password": new, "urls": [format!("https://example.com/?k={new}")]}),
                // In the title or URL the entry already has.
                json!({"password": "AllowEntry"}),
                json!({"password": "allow.example.org"}),
            ];
            let mut accepted = Vec::new();
            for case in cases {
                let mut arguments = case.clone();
                arguments["id"] = json!(id);
                if mcp.tool("update_entry", arguments).ok() {
                    accepted.push(case.to_string());
                    // Put the entry back so that later cases are judged fairly.
                    mcp.tool(
                        "update_entry",
                        json!({"id": id, "title": "AllowEntry", "password": ALLOW_PW,
                           "urls": ["https://allow.example.org"]}),
                    )
                    .assert_ok();
                }
            }
            assert!(accepted.is_empty(), "accepted: {accepted:#?}");
            let entry = app.entry(id).unwrap();
            assert_eq!(entry.title, "AllowEntry");
            assert_eq!(entry.urls, ["https://allow.example.org"]);
            assert_eq!(entry.password.expose(), ALLOW_PW);
            for prompt in app.prompts() {
                assert!(
                    !format!("{prompt:?}").contains(new),
                    "password shown: {prompt:?}"
                );
            }
            // An ordinary change still works.
            mcp.tool(
                "update_entry",
                json!({"id": id, "password": new, "urls": ["https://allow.example.org/login"]}),
            )
            .assert_ok();
        },
    );
}

/// A relative path would mean something else in every process, and falling back
/// would open the real vault.
#[test]
fn a_relative_data_directory_is_rejected() {
    let here = tempfile::tempdir().unwrap();
    for argument in [
        "mcp".to_string(),
        format!("chrome-extension://{}/", loki_core::paths::EXTENSION_ID),
    ] {
        let mut child = std::process::Command::new(env!("CARGO_BIN_EXE_loki-bridge"))
            .arg(&argument)
            .env("LOKI_DATA_DIR", "relative-data")
            .env("LOKI_NO_AUTOSTART", "1")
            .current_dir(here.path())
            .stdin(std::process::Stdio::piped())
            .stdout(std::process::Stdio::piped())
            .stderr(std::process::Stdio::piped())
            .spawn()
            .unwrap();
        // Standard input stays open, so only the check can end it.
        let stdin = child.stdin.take();
        let deadline = Instant::now() + Duration::from_secs(10);
        while child.try_wait().unwrap().is_none() && Instant::now() < deadline {
            thread::sleep(Duration::from_millis(50));
        }
        let ran_on = child.try_wait().unwrap().is_none();
        if ran_on {
            child.kill().unwrap();
        }
        drop(stdin);
        let output = child.wait_with_output().unwrap();
        assert!(
            !ran_on,
            "{argument}: started anyway with a relative LOKI_DATA_DIR"
        );
        assert!(!output.status.success(), "{argument}: reported success");
        let said = String::from_utf8_lossy(&output.stderr);
        assert!(said.contains("LOKI_DATA_DIR"), "{argument}: {said}");
    }
    assert_eq!(std::fs::read_dir(here.path()).unwrap().count(), 0);
}

#[test]
fn activity_is_recorded_without_secrets() {
    isolated("activity_is_recorded_without_secrets", || {
        let app = App::start();
        let mut mcp = Mcp::start();
        app.answer(Answer::Approve);
        mcp.tool("get_password", json!({"id": app.ask})).assert_ok();
        mcp.tool("get_password", json!({"id": app.allow}))
            .assert_ok();
        app.answer(Answer::Deny);
        mcp.tool("delete_entry", json!({"id": app.ask}))
            .assert_denied();
        let activity = app.session.activity();
        assert!(activity.len() >= 3, "only {} records", activity.len());
        assert!(activity.iter().any(|a| a.client_name == CLIENT_NAME));
        assert_no_secrets("activity", &format!("{activity:?}"));
    });
}

#[test]
fn bridge_without_the_app_fails_cleanly_and_recovers() {
    isolated("bridge_without_the_app_fails_cleanly_and_recovers", || {
        // LOKI_NO_AUTOSTART is set, so nothing may be started.
        let mut mcp = Mcp::start();
        let started = Instant::now();
        mcp.tool("vault_status", json!({})).assert_failed();
        mcp.tool("search_entries", json!({"query": ""}))
            .assert_failed();
        assert!(started.elapsed() < Duration::from_secs(20));

        let app = App::start();
        mcp.tool("vault_status", json!({})).assert_ok();
        let reply = mcp.tool("get_password", json!({"id": app.allow}));
        reply.assert_ok();
        assert!(reply.text().contains(ALLOW_PW));
    });
}

#[test]
fn mcp_requests_alone_do_not_postpone_auto_lock() {
    isolated("mcp_requests_alone_do_not_postpone_auto_lock", || {
        let app = App::start();
        app.session
            .with_vault(|v| {
                let mut settings = v.settings().clone();
                settings.auto_lock_minutes = 1;
                v.set_settings(settings).unwrap();
            })
            .unwrap();
        app.session.touch();
        let mut mcp = Mcp::start();
        let started = Instant::now();
        while started.elapsed() < Duration::from_secs(55) {
            mcp.tool("get_password", json!({"id": app.allow}))
                .assert_ok();
            mcp.tool("search_entries", json!({"query": ""})).assert_ok();
            thread::sleep(Duration::from_secs(5));
        }
        thread::sleep(Duration::from_secs(67).saturating_sub(started.elapsed()));
        assert!(
            app.session.is_locked(),
            "still unlocked after 67 idle seconds"
        );
        mcp.tool("get_password", json!({"id": app.allow}))
            .assert_locked();
    });
}

/// Writes to the real clipboard, so it only runs when asked for.
#[test]
#[ignore = "uses the system clipboard; run with --ignored"]
fn copy_password_never_returns_the_password() {
    isolated("copy_password_never_returns_the_password", || {
        let app = App::start();
        let mut mcp = Mcp::start();
        app.answer(Answer::Deny);
        let reply = mcp.tool("copy_password", json!({"id": app.allow}));
        reply.assert_ok();
        assert_eq!(app.prompt_count(), 0);
        app.answer(Answer::Approve);
        mcp.tool("copy_password", json!({"id": app.ask}))
            .assert_ok();
        assert_eq!(app.prompt_count(), 1);
        assert_no_secrets("copy_password", &mcp.transcript());
        let clipboard = std::process::Command::new("powershell")
            .args(["-NoProfile", "-Command", "Get-Clipboard -Raw"])
            .output()
            .unwrap();
        assert_eq!(
            String::from_utf8_lossy(&clipboard.stdout).trim_end(),
            ASK_PW
        );
        loki_app::clipboard::clear_if_ours();
    });
}
