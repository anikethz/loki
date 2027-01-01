//! What the app refuses to start with.

use std::{
    process::{Command, Stdio},
    thread,
    time::{Duration, Instant},
};

/// The app stops before it opens anything. (`paths::data_dir` panics on such a
/// path as well, so even a missing check could not reach the real vault.)
#[test]
fn a_relative_data_directory_is_rejected() {
    let here = tempfile::tempdir().unwrap();
    let exe = env!("CARGO_BIN_EXE_loki");
    let mut child = Command::new(exe)
        .env("LOKI_DATA_DIR", "relative-data")
        .current_dir(here.path())
        .stdin(Stdio::null())
        .stdout(Stdio::piped())
        .stderr(Stdio::piped())
        .spawn()
        .unwrap();
    let deadline = Instant::now() + Duration::from_secs(10);
    while child.try_wait().unwrap().is_none() && Instant::now() < deadline {
        thread::sleep(Duration::from_millis(50));
    }
    let ran_on = child.try_wait().unwrap().is_none();
    if ran_on {
        child.kill().unwrap();
    }
    let output = child.wait_with_output().unwrap();
    assert!(!ran_on, "the app started with a relative LOKI_DATA_DIR");
    assert!(!output.status.success());
    let said = String::from_utf8_lossy(&output.stderr);
    assert!(said.contains("LOKI_DATA_DIR"), "{said}");
    assert_eq!(std::fs::read_dir(here.path()).unwrap().count(), 0);
    let beside = std::path::Path::new(exe).with_file_name("relative-data");
    assert!(!beside.exists(), "{beside:?} was created");
}
