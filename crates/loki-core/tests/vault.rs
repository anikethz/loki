//! Vault behaviour from the plan and the doc comments on `loki_core::vault`.

use std::{fs, path::Path, path::PathBuf};

use loki_core::{
    AccessPolicy, EntryDraft, KdfParams, PairedBrowser, Secret, Settings, Vault, VaultError,
};
use uuid::Uuid;

const MASTER: &str = "correct horse battery staple";

fn master() -> Secret {
    Secret::new(MASTER)
}

fn draft(title: &str) -> EntryDraft {
    EntryDraft {
        title: title.into(),
        username: format!("{title}-user@example.com"),
        password: Secret::new(format!("{title}-PASSWORD-9x7q")),
        urls: vec![format!(
            "https://{}.example.com/login",
            title.to_lowercase()
        )],
        notes: format!("{title}-NOTE-private"),
        tags: vec![format!("{title}-tag")],
        access: AccessPolicy::Ask,
    }
}

fn new_vault() -> (tempfile::TempDir, PathBuf, Vault) {
    let dir = tempfile::tempdir().unwrap();
    let path = dir.path().join("vault.loki");
    let vault = Vault::create_with_params(&path, &master(), KdfParams::MIN).unwrap();
    (dir, path, vault)
}

fn open(path: &Path) -> Result<Vault, VaultError> {
    Vault::open(path, &master())
}

fn bak(path: &Path) -> PathBuf {
    let mut name = path.file_name().unwrap().to_os_string();
    name.push(".bak");
    path.with_file_name(name)
}

fn expect_err<T>(result: Result<T, VaultError>) -> VaultError {
    match result {
        Ok(_) => panic!("expected an error, got success"),
        Err(e) => e,
    }
}

#[test]
fn default_kdf_settings_match_the_plan() {
    assert_eq!(
        KdfParams::default(),
        KdfParams {
            memory_kib: 256 * 1024,
            iterations: 3,
            lanes: 4
        }
    );
}

#[test]
fn create_with_default_settings_round_trips() {
    let dir = tempfile::tempdir().unwrap();
    let path = dir.path().join("vault.loki");
    drop(Vault::create(&path, &master()).unwrap());
    assert!(open(&path).unwrap().entries().is_empty());
}

#[test]
fn every_field_survives_save_and_load() {
    let (_dir, path, mut vault) = new_vault();
    let mut wanted = draft("Ünïcode \"quoted\" 🔑");
    wanted.access = AccessPolicy::Allow;
    wanted.notes = "line one\nline two\ttab \0 nul".into();
    wanted.urls = vec!["https://a.example".into(), "http://b.example".into()];
    let id = vault.add(wanted.clone()).unwrap();
    drop(vault);

    let vault = open(&path).unwrap();
    let e = vault.get(id).expect("entry missing after reload");
    assert_eq!(e.id, id);
    assert_eq!(e.title, wanted.title);
    assert_eq!(e.username, wanted.username);
    assert_eq!(e.password.expose(), wanted.password.expose());
    assert_eq!(e.urls, wanted.urls);
    assert_eq!(e.notes, wanted.notes);
    assert_eq!(e.tags, wanted.tags);
    assert_eq!(e.access, AccessPolicy::Allow);
    assert!(
        e.created_at > 1_600_000_000,
        "created_at is not epoch seconds"
    );
    assert!(e.updated_at >= e.created_at);
}

#[test]
fn update_and_delete_are_persisted() {
    let (_dir, path, mut vault) = new_vault();
    let keep = vault.add(draft("Keep")).unwrap();
    let gone = vault.add(draft("Gone")).unwrap();
    let created = vault.get(keep).unwrap().created_at;
    vault.update(keep, draft("Renamed")).unwrap();
    vault.delete(gone).unwrap();
    drop(vault);

    let vault = open(&path).unwrap();
    assert_eq!(vault.entries().len(), 1);
    assert!(vault.get(gone).is_none());
    let e = vault.get(keep).unwrap();
    assert_eq!(e.title, "Renamed");
    assert_eq!(e.password.expose(), "Renamed-PASSWORD-9x7q");
    assert_eq!(e.created_at, created);
}

#[test]
fn settings_are_persisted() {
    let (_dir, path, mut vault) = new_vault();
    assert_eq!(vault.settings().auto_lock_minutes, 10);
    let browser = PairedBrowser {
        id: Uuid::new_v4(),
        name: "Chrome".into(),
        token_sha256: [7; 32],
        created_at: 1_700_000_000,
    };
    vault
        .set_settings(Settings {
            auto_lock_minutes: 3,
            paired_browsers: vec![browser.clone()],
            ..Default::default()
        })
        .unwrap();
    drop(vault);
    let vault = open(&path).unwrap();
    assert_eq!(vault.settings().auto_lock_minutes, 3);
    assert_eq!(vault.settings().paired_browsers.len(), 1);
    assert_eq!(vault.settings().paired_browsers[0].id, browser.id);
    assert_eq!(vault.settings().paired_browsers[0].token_sha256, [7; 32]);
}

#[test]
fn blank_title_and_unknown_ids_are_rejected() {
    let (_dir, _path, mut vault) = new_vault();
    for title in ["", "   ", "\t\n"] {
        let mut d = draft("x");
        d.title = title.into();
        assert!(
            matches!(vault.add(d), Err(VaultError::Invalid(_))),
            "title {title:?} was accepted by add"
        );
    }
    let id = vault.add(draft("Real")).unwrap();
    let mut d = draft("Real");
    d.title = "  ".into();
    assert!(matches!(vault.update(id, d), Err(VaultError::Invalid(_))));
    assert_eq!(vault.get(id).unwrap().title, "Real");
    assert!(matches!(
        vault.update(Uuid::new_v4(), draft("y")),
        Err(VaultError::EntryNotFound)
    ));
    assert!(matches!(
        vault.delete(Uuid::new_v4()),
        Err(VaultError::EntryNotFound)
    ));
    assert_eq!(vault.entries().len(), 1);
}

#[test]
fn search_covers_public_fields_only_and_sorts_by_title() {
    let (_dir, _path, mut vault) = new_vault();
    for title in ["Charlie", "alpha", "Bravo"] {
        vault.add(draft(title)).unwrap();
    }
    let titles =
        |q: &str| -> Vec<String> { vault.search(q).iter().map(|e| e.title.clone()).collect() };
    let all = titles("");
    assert_eq!(all.len(), 3);
    let lower: Vec<String> = all.iter().map(|t| t.to_lowercase()).collect();
    assert_eq!(lower, ["alpha", "bravo", "charlie"], "not sorted by title");
    assert_eq!(titles("CHARL"), ["Charlie"]);
    assert_eq!(titles("bravo-USER"), ["Bravo"]);
    assert_eq!(titles("alpha.example.com"), ["alpha"]);
    assert_eq!(titles("charlie-tag"), ["Charlie"]);
    assert!(
        titles("PASSWORD-9x7q").is_empty(),
        "search looks at passwords"
    );
    assert!(titles("NOTE-private").is_empty(), "search looks at notes");
}

#[test]
fn nothing_readable_is_left_in_the_file() {
    let (_dir, path, mut vault) = new_vault();
    vault.add(draft("Zanzibar")).unwrap();
    for file in [path.clone(), bak(&path)] {
        let bytes = fs::read(&file).unwrap();
        for needle in [
            "Zanzibar",
            "zanzibar",
            "PASSWORD-9x7q",
            "NOTE-private",
            "example.com",
            MASTER,
        ] {
            assert!(
                !bytes.windows(needle.len()).any(|w| w == needle.as_bytes()),
                "{needle:?} is readable in {file:?}"
            );
        }
    }
}

#[test]
fn each_save_uses_fresh_randomness() {
    let (_dir, path, mut vault) = new_vault();
    let settings = vault.settings().clone();
    vault.set_settings(settings.clone()).unwrap();
    let first = fs::read(&path).unwrap();
    vault.set_settings(settings).unwrap();
    let second = fs::read(&path).unwrap();
    assert_ne!(first, second, "the same contents produced identical files");

    let (_d2, other, _v) = new_vault();
    let (_d3, third, _v3) = new_vault();
    assert_ne!(fs::read(other).unwrap(), fs::read(third).unwrap());
}

#[test]
fn wrong_password_is_rejected() {
    let (_dir, path, _vault) = new_vault();
    for wrong in [
        "",
        "correct horse battery stapl",
        "Correct horse battery staple",
    ] {
        assert!(matches!(
            Vault::open(&path, &Secret::new(wrong)),
            Err(VaultError::WrongPasswordOrCorrupt)
        ));
    }
    open(&path).unwrap();
}

#[test]
fn create_refuses_to_replace_and_open_reports_missing() {
    let (dir, path, mut vault) = new_vault();
    vault.add(draft("Precious")).unwrap();
    let before = fs::read(&path).unwrap();
    assert!(matches!(
        Vault::create_with_params(&path, &Secret::new("other"), KdfParams::MIN),
        Err(VaultError::AlreadyExists)
    ));
    assert_eq!(fs::read(&path).unwrap(), before);
    assert!(matches!(
        open(&dir.path().join("absent.loki")),
        Err(VaultError::NotFound)
    ));
}

#[test]
fn create_makes_missing_parent_directories() {
    let dir = tempfile::tempdir().unwrap();
    let path = dir.path().join("a").join("b").join("vault.loki");
    Vault::create_with_params(&path, &master(), KdfParams::MIN).unwrap();
    open(&path).unwrap();
}

#[test]
fn unsafe_kdf_settings_are_refused() {
    let dir = tempfile::tempdir().unwrap();
    let min = KdfParams::MIN;
    let max = KdfParams::MAX;
    let cases = [
        KdfParams {
            memory_kib: min.memory_kib - 1,
            ..min
        },
        KdfParams {
            iterations: min.iterations - 1,
            ..min
        },
        KdfParams { lanes: 0, ..min },
        KdfParams {
            memory_kib: max.memory_kib + 1,
            ..min
        },
        KdfParams {
            memory_kib: u32::MAX,
            ..min
        },
        KdfParams {
            iterations: max.iterations + 1,
            ..min
        },
        KdfParams {
            lanes: max.lanes + 1,
            ..min
        },
    ];
    for (i, params) in cases.into_iter().enumerate() {
        let path = dir.path().join(format!("v{i}.loki"));
        let result = Vault::create_with_params(&path, &master(), params);
        assert!(
            matches!(result, Err(VaultError::BadKdfParams)),
            "{params:?} was not refused"
        );
        assert!(!path.exists(), "{params:?} left a file behind");
    }
}

#[test]
fn saving_keeps_one_previous_copy() {
    let (dir, path, mut vault) = new_vault();
    vault.add(draft("First")).unwrap();
    let previous = fs::read(&path).unwrap();
    vault.add(draft("Second")).unwrap();
    assert_eq!(fs::read(bak(&path)).unwrap(), previous);
    assert_eq!(open(&bak(&path)).unwrap().entries().len(), 1);
    vault.add(draft("Third")).unwrap();
    assert_eq!(open(&bak(&path)).unwrap().entries().len(), 2);
    let mut names: Vec<String> = fs::read_dir(dir.path())
        .unwrap()
        .map(|f| f.unwrap().file_name().to_string_lossy().into_owned())
        .collect();
    names.sort();
    assert_eq!(
        names,
        ["vault.loki", "vault.loki.bak"],
        "temporary files were left behind"
    );
}

#[cfg(unix)]
#[test]
fn vault_file_is_private_to_the_user() {
    use std::os::unix::fs::PermissionsExt;
    let (_dir, path, mut vault) = new_vault();
    vault.add(draft("x")).unwrap();
    for file in [path.clone(), bak(&path)] {
        assert_eq!(
            fs::metadata(&file).unwrap().permissions().mode() & 0o777,
            0o600
        );
    }
}

#[test]
fn changing_the_master_password_rekeys() {
    let (_dir, path, mut vault) = new_vault();
    vault.add(draft("Entry")).unwrap();
    let old_copy = path.with_file_name("old-copy.loki");
    fs::copy(&path, &old_copy).unwrap();

    let before = fs::read(&path).unwrap();
    assert!(
        vault
            .change_password(&Secret::new("not it"), &Secret::new("new one"))
            .is_err(),
        "the current password was not checked"
    );
    assert_eq!(fs::read(&path).unwrap(), before);

    vault
        .change_password(&master(), &Secret::new("a brand new password"))
        .unwrap();
    assert!(open(&path).is_err(), "old password still opens the vault");
    let reopened = Vault::open(&path, &Secret::new("a brand new password")).unwrap();
    assert_eq!(reopened.entries().len(), 1);
    assert_eq!(open(&old_copy).unwrap().entries().len(), 1);

    // The vault stays usable after the change.
    vault.add(draft("After")).unwrap();
    let reopened = Vault::open(&path, &Secret::new("a brand new password")).unwrap();
    assert_eq!(reopened.entries().len(), 2);
}

#[test]
fn a_password_change_leaves_nothing_that_opens_with_the_old_one() {
    let (dir, path, mut vault) = new_vault();
    vault.add(draft("One")).unwrap();
    vault.add(draft("Two")).unwrap();
    assert!(bak(&path).exists(), "no earlier copy to begin with");
    vault
        .change_password(&master(), &Secret::new("a brand new password"))
        .unwrap();
    let check = || {
        let mut folders = vec![dir.path().to_path_buf()];
        let mut files = 0;
        while let Some(folder) = folders.pop() {
            for item in fs::read_dir(folder).unwrap() {
                let file = item.unwrap().path();
                if file.is_dir() {
                    folders.push(file);
                    continue;
                }
                files += 1;
                assert!(open(&file).is_err(), "{file:?} opens with the old password");
            }
        }
        assert!(files > 0);
    };
    check();
    // Nor does the next save bring an old copy back.
    vault.add(draft("Three")).unwrap();
    check();
}

/// Makes every attempt to replace the vault file fail while the guard lives.
#[cfg(windows)]
fn block_saving(path: &Path) -> Box<dyn std::any::Any> {
    use std::os::windows::fs::OpenOptionsExt;
    const FILE_SHARE_READ: u32 = 1;
    Box::new(
        fs::OpenOptions::new()
            .read(true)
            .share_mode(FILE_SHARE_READ)
            .open(path)
            .unwrap(),
    )
}

#[cfg(unix)]
fn block_saving(path: &Path) -> Box<dyn std::any::Any> {
    use std::os::unix::fs::PermissionsExt;
    struct Restore(PathBuf);
    impl Drop for Restore {
        fn drop(&mut self) {
            let _ = fs::set_permissions(&self.0, fs::Permissions::from_mode(0o700));
        }
    }
    let dir = path.parent().unwrap().to_path_buf();
    fs::set_permissions(&dir, fs::Permissions::from_mode(0o500)).unwrap();
    Box::new(Restore(dir))
}

#[test]
fn a_failed_save_keeps_the_old_vault() {
    let (_dir, path, mut vault) = new_vault();
    let id = vault.add(draft("Original")).unwrap();
    let before = fs::read(&path).unwrap();
    let settings_before = vault.settings().auto_lock_minutes;

    let guard = block_saving(&path);
    assert!(
        matches!(vault.add(draft("New")), Err(VaultError::Io(_))),
        "add"
    );
    assert!(vault.update(id, draft("Changed")).is_err(), "update");
    assert!(vault.delete(id).is_err(), "delete");
    let mut settings = vault.settings().clone();
    settings.auto_lock_minutes = 1;
    assert!(vault.set_settings(settings).is_err(), "set_settings");
    assert!(
        vault
            .change_password(&master(), &Secret::new("never applied"))
            .is_err(),
        "change_password"
    );

    assert_eq!(
        vault.entries().len(),
        1,
        "memory changed after a failed save"
    );
    assert_eq!(vault.get(id).unwrap().title, "Original");
    assert_eq!(vault.settings().auto_lock_minutes, settings_before);
    assert_eq!(
        fs::read(&path).unwrap(),
        before,
        "file changed by a failed save"
    );
    drop(guard);

    // Once the file can be written again, saving works with the old key.
    vault.add(draft("Later")).unwrap();
    assert_eq!(open(&path).unwrap().entries().len(), 2);
}

#[test]
fn outside_change_is_not_overwritten_and_reload_picks_it_up() {
    let (_dir, path, mut ours) = new_vault();
    let mut theirs = open(&path).unwrap();
    theirs.add(draft("Theirs")).unwrap();
    let their_file = fs::read(&path).unwrap();

    assert!(matches!(
        ours.add(draft("Ours")),
        Err(VaultError::ChangedOnDisk)
    ));
    assert!(ours.entries().is_empty());
    assert_eq!(fs::read(&path).unwrap(), their_file);

    ours.reload().unwrap();
    assert_eq!(ours.entries().len(), 1);
    ours.add(draft("Ours")).unwrap();
    assert_eq!(open(&path).unwrap().entries().len(), 2);
}

#[test]
fn outside_change_with_the_same_size_and_time_is_still_noticed() {
    let (_dir, path, mut vault) = new_vault();
    let settings = vault.settings().clone();
    vault.set_settings(settings.clone()).unwrap();
    let ours = fs::read(&path).unwrap();
    let modified = fs::metadata(&path).unwrap().modified().unwrap();

    // Another copy saves the same contents: same length, new nonce.
    open(&path).unwrap().set_settings(settings.clone()).unwrap();
    let theirs = fs::read(&path).unwrap();
    assert_eq!(theirs.len(), ours.len());
    fs::File::options()
        .write(true)
        .open(&path)
        .unwrap()
        .set_modified(modified)
        .unwrap();

    assert!(matches!(
        vault.set_settings(settings),
        Err(VaultError::ChangedOnDisk)
    ));
    assert_eq!(fs::read(&path).unwrap(), theirs);
}

#[test]
fn outside_garbage_is_not_overwritten() {
    let (_dir, path, mut vault) = new_vault();
    fs::write(&path, b"sync conflict rubbish").unwrap();
    assert!(matches!(
        vault.add(draft("x")),
        Err(VaultError::ChangedOnDisk)
    ));
    assert_eq!(fs::read(&path).unwrap(), b"sync conflict rubbish");
    assert!(vault.reload().is_err());
}

#[test]
fn reload_fails_when_the_password_was_changed_elsewhere() {
    let (_dir, path, mut ours) = new_vault();
    open(&path)
        .unwrap()
        .change_password(&master(), &Secret::new("changed elsewhere"))
        .unwrap();
    assert!(matches!(
        ours.reload(),
        Err(VaultError::WrongPasswordOrCorrupt)
    ));
    let err = expect_err(ours.add(draft("x")));
    assert!(matches!(err, VaultError::ChangedOnDisk), "got {err:?}");
    Vault::open(&path, &Secret::new("changed elsewhere")).unwrap();
}

#[test]
fn secrets_stay_out_of_debug_output_and_summaries() {
    let (_dir, _path, mut vault) = new_vault();
    let id = vault.add(draft("Dbg")).unwrap();
    let entry = vault.get(id).unwrap();
    assert!(!format!("{entry:?}").contains("PASSWORD-9x7q"));
    let summary = serde_json::to_string(&entry.summary()).unwrap();
    assert!(!summary.contains("PASSWORD-9x7q"));
    assert!(!summary.contains("NOTE-private"));
}
