//! A damaged or altered vault file must never open, crash or exhaust memory.

use std::fs;

use loki_core::{EntryDraft, KdfParams, Secret, Vault};

fn sample() -> (tempfile::TempDir, std::path::PathBuf, Vec<u8>) {
    let dir = tempfile::tempdir().unwrap();
    let path = dir.path().join("vault.loki");
    let mut vault =
        Vault::create_with_params(&path, &Secret::new("master"), KdfParams::MIN).unwrap();
    vault
        .add(EntryDraft {
            title: "Bank".into(),
            password: Secret::new("hunter2hunter2"),
            ..EntryDraft::default()
        })
        .unwrap();
    let bytes = fs::read(&path).unwrap();
    (dir, path, bytes)
}

fn opens(path: &std::path::Path, bytes: &[u8]) -> bool {
    fs::write(path, bytes).unwrap();
    Vault::open(path, &Secret::new("master")).is_ok()
}

#[test]
fn flipping_any_single_byte_is_detected() {
    let (_dir, path, original) = sample();
    assert!(opens(&path, &original));
    for mask in [0x01u8, 0x80] {
        let mut accepted = Vec::new();
        for i in 0..original.len() {
            let mut altered = original.clone();
            altered[i] ^= mask;
            if opens(&path, &altered) {
                accepted.push(i);
            }
        }
        assert!(
            accepted.is_empty(),
            "xor {mask:#04x} went unnoticed at offsets {accepted:?} of {}",
            original.len()
        );
    }
}

#[test]
fn large_values_written_into_the_header_are_refused() {
    // Whatever the layout, overwriting header words with all ones must not make
    // the app try to allocate gigabytes or loop for a very long time.
    let (_dir, path, original) = sample();
    let started = std::time::Instant::now();
    for i in 0..original.len().min(96).saturating_sub(3) {
        let mut altered = original.clone();
        altered[i..i + 4].copy_from_slice(&[0xff; 4]);
        assert!(!opens(&path, &altered), "accepted with ones at offset {i}");
    }
    assert!(started.elapsed().as_secs() < 120);
}

#[test]
fn truncated_extended_and_foreign_files_are_refused() {
    let (_dir, path, original) = sample();
    for len in 0..original.len() {
        assert!(
            !opens(&path, &original[..len]),
            "opened when cut to {len} bytes"
        );
    }
    for extra in [&b"x"[..], &[0u8; 64][..]] {
        let mut longer = original.clone();
        longer.extend_from_slice(extra);
        assert!(!opens(&path, &longer), "opened with trailing bytes");
    }
    assert!(!opens(&path, b""));
    assert!(!opens(&path, b"{}"));
    assert!(!opens(&path, &[0xff; 4096]));
}

#[test]
fn parts_of_two_files_cannot_be_mixed() {
    let (_dir, path, first) = sample();
    let (_dir2, _path2, second) = sample();
    if first.len() != second.len() {
        return;
    }
    for split in [16, 32, 64, first.len() / 2, first.len() - 16] {
        let mut mixed = first.clone();
        mixed[split..].copy_from_slice(&second[split..]);
        if mixed != first && mixed != second {
            assert!(!opens(&path, &mixed), "a splice at {split} opened");
        }
    }
}
