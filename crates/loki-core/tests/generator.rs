//! Password generator rules from `loki_core::generator`.

use std::collections::HashSet;

use loki_core::generator::{GeneratorError, GeneratorOptions, MAX_LENGTH, MIN_LENGTH, generate};

fn options(length: usize, mask: u8) -> GeneratorOptions {
    GeneratorOptions {
        length,
        lowercase: mask & 1 != 0,
        uppercase: mask & 2 != 0,
        digits: mask & 4 != 0,
        symbols: mask & 8 != 0,
    }
}

#[test]
fn every_selected_kind_appears_and_no_other() {
    for mask in 1u8..16 {
        let o = options(MIN_LENGTH, mask);
        for _ in 0..300 {
            let password = generate(&o).unwrap();
            let p = password.expose();
            assert_eq!(p.chars().count(), MIN_LENGTH);
            assert!(
                p.chars().all(|c| c.is_ascii_graphic()),
                "{mask}: odd character"
            );
            let has = [
                p.chars().any(|c| c.is_ascii_lowercase()),
                p.chars().any(|c| c.is_ascii_uppercase()),
                p.chars().any(|c| c.is_ascii_digit()),
                p.chars().any(|c| c.is_ascii_punctuation()),
            ];
            let want = [o.lowercase, o.uppercase, o.digits, o.symbols];
            assert_eq!(has, want, "mask {mask}");
        }
    }
}

#[test]
fn length_limits() {
    for length in [MIN_LENGTH, 20, MAX_LENGTH] {
        assert_eq!(
            generate(&options(length, 15)).unwrap().expose().len(),
            length
        );
    }
    for length in [0, 1, MIN_LENGTH - 1, MAX_LENGTH + 1, usize::MAX] {
        assert!(
            matches!(generate(&options(length, 15)), Err(GeneratorError::Length)),
            "length {length}"
        );
    }
    assert!(matches!(
        generate(&options(20, 0)),
        Err(GeneratorError::NoCharacters)
    ));
}

#[test]
fn passwords_do_not_repeat() {
    let mut seen = HashSet::new();
    for _ in 0..2000 {
        let p = generate(&GeneratorOptions::default()).unwrap();
        assert!(seen.insert(p.expose().to_string()));
    }
}

#[test]
fn digits_are_evenly_spread() {
    // A plain `byte % 10` scores about 360 here; a fair source stays under 45.
    let mut counts = [0u64; 10];
    for _ in 0..8000 {
        for b in generate(&options(MAX_LENGTH, 4)).unwrap().expose().bytes() {
            counts[usize::from(b - b'0')] += 1;
        }
    }
    let expected = counts.iter().sum::<u64>() as f64 / 10.0;
    let chi: f64 = counts
        .iter()
        .map(|&c| (c as f64 - expected).powi(2) / expected)
        .sum();
    assert!(chi < 60.0, "chi-square {chi}: {counts:?}");
}

#[test]
fn options_reject_unknown_fields() {
    assert!(serde_json::from_str::<GeneratorOptions>(r#"{"length":20,"access":"allow"}"#).is_err());
    let partial: GeneratorOptions = serde_json::from_str(r#"{"length":30}"#).unwrap();
    assert_eq!(partial.length, 30);
    assert!(partial.lowercase && partial.uppercase && partial.digits && partial.symbols);
}
