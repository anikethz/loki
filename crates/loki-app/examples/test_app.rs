//! Host for `tests/autofill`: the real service over a throwaway vault.
//!
//! It plays the user for one thing only, browser pairing: a `pair` line on
//! standard input opens the pairing window and prints the code, and the prompt
//! that follows the right code is approved. A `list` line prints the logins,
//! which are all test data. It refuses to run
//! unless `LOKI_DATA_DIR` is a new folder under the temporary directory.
//! Arguments: the URL to save with the test login.

use std::{io::BufRead, thread, time::Duration};

use loki_app::{
    service,
    session::{ApprovalAction, Session},
};
use loki_core::{EntryDraft, KdfParams, Secret, Vault, paths};

fn main() {
    let dir = std::env::var_os("LOKI_DATA_DIR").expect("LOKI_DATA_DIR must be set");
    assert!(
        std::path::Path::new(&dir).starts_with(std::env::temp_dir()),
        "LOKI_DATA_DIR must be under {:?}",
        std::env::temp_dir()
    );
    let site = std::env::args().nth(1).expect("usage: test_app <url>");

    let session = Session::new(paths::vault_path());
    assert!(!session.vault_exists(), "refusing to use an existing vault");
    let mut vault = Vault::create_with_params(
        session.vault_path(),
        &Secret::new("autofill test master"),
        KdfParams::MIN,
    )
    .unwrap();
    for (title, username, password, url) in [
        (
            "SiteLogin",
            "autofill-user",
            "autofillPW-1234",
            site.as_str(),
        ),
        (
            "OtherLogin",
            "other-user",
            "otherPW-5678",
            "https://other.example",
        ),
    ] {
        vault
            .add(EntryDraft {
                title: title.into(),
                username: username.into(),
                password: Secret::new(password),
                urls: vec![url.into()],
                ..EntryDraft::default()
            })
            .unwrap();
    }
    session.install(vault);
    let _service = match service::start(session.clone()).unwrap() {
        service::Started::Running(service) => service,
        service::Started::AlreadyRunning => panic!("socket already in use"),
    };

    let user = session.clone();
    thread::spawn(move || {
        let mut seen = 0;
        loop {
            if let Some(pending) = user.pending_approval()
                && pending.id > seen
            {
                seen = pending.id;
                let pairing = matches!(pending.request.action, ApprovalAction::PairBrowser);
                println!("prompt pairing={pairing}");
                user.resolve(pending.id, pairing);
            }
            thread::sleep(Duration::from_millis(20));
        }
    });

    println!("ready");
    // Runs until the test closes standard input.
    for line in std::io::stdin().lock().lines() {
        let Ok(line) = line else { break };
        if line == "list" {
            let logins = session.with_vault(|v| {
                v.entries()
                    .iter()
                    .map(|e| format!("{}:{}", e.username, e.password.expose()))
                    .collect::<Vec<_>>()
            });
            println!("logins [{}]", logins.unwrap_or_default().join(" "));
        }
        if line == "pair" {
            session.open_pairing_window();
            println!(
                "pairing code {}",
                session.pairing_code().expect("no pairing code")
            );
        }
    }
}
