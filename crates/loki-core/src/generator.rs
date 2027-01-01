//! Random password generation.

use serde::{Deserialize, Serialize};
use zeroize::Zeroizing;

use crate::model::Secret;

pub const MIN_LENGTH: usize = 8;
pub const MAX_LENGTH: usize = 128;

const LOWERCASE: &[u8] = b"abcdefghijklmnopqrstuvwxyz";
const UPPERCASE: &[u8] = b"ABCDEFGHIJKLMNOPQRSTUVWXYZ";
const DIGITS: &[u8] = b"0123456789";
const SYMBOLS: &[u8] = b"!@#$%^&*()-_=+[]{};:,.<>?/";

#[derive(Clone, Copy, Debug, PartialEq, Eq, Serialize, Deserialize)]
#[serde(default, deny_unknown_fields)]
pub struct GeneratorOptions {
    pub length: usize,
    pub lowercase: bool,
    pub uppercase: bool,
    pub digits: bool,
    pub symbols: bool,
}

impl Default for GeneratorOptions {
    fn default() -> Self {
        Self {
            length: 20,
            lowercase: true,
            uppercase: true,
            digits: true,
            symbols: true,
        }
    }
}

#[derive(Debug, thiserror::Error)]
pub enum GeneratorError {
    #[error("password length must be between {MIN_LENGTH} and {MAX_LENGTH}")]
    Length,
    #[error("select at least one kind of character")]
    NoCharacters,
    #[error("the operating system could not provide random data")]
    Random,
}

/// Returns a password containing at least one character of each selected kind,
/// chosen without modulo bias.
pub fn generate(options: &GeneratorOptions) -> Result<Secret, GeneratorError> {
    generate_from(options, |buffer| {
        getrandom::fill(buffer).map_err(|_| GeneratorError::Random)
    })
}

fn generate_from(
    options: &GeneratorOptions,
    fill: impl FnMut(&mut [u8]) -> Result<(), GeneratorError>,
) -> Result<Secret, GeneratorError> {
    if !(MIN_LENGTH..=MAX_LENGTH).contains(&options.length) {
        return Err(GeneratorError::Length);
    }
    let kinds: Vec<&[u8]> = [
        (options.lowercase, LOWERCASE),
        (options.uppercase, UPPERCASE),
        (options.digits, DIGITS),
        (options.symbols, SYMBOLS),
    ]
    .into_iter()
    .filter_map(|(selected, characters)| selected.then_some(characters))
    .collect();
    if kinds.is_empty() {
        return Err(GeneratorError::NoCharacters);
    }
    let alphabet = kinds.concat();
    let mut random = RandomBytes::new(fill);
    let mut password = Zeroizing::new(String::with_capacity(options.length));
    // Drawing the whole password again when a kind is missing keeps every
    // acceptable password equally likely.
    loop {
        password.clear();
        for _ in 0..options.length {
            let index = random.below(alphabet.len())?;
            password.push(char::from(alphabet[index]));
        }
        let complete = kinds
            .iter()
            .all(|kind| password.bytes().any(|c| kind.contains(&c)));
        if complete {
            return Ok(Secret::new(std::mem::take(&mut *password)));
        }
    }
}

/// Buffered random bytes, wiped on drop.
struct RandomBytes<F> {
    fill: F,
    buffer: Zeroizing<[u8; 64]>,
    used: usize,
}

impl<F: FnMut(&mut [u8]) -> Result<(), GeneratorError>> RandomBytes<F> {
    fn new(fill: F) -> Self {
        Self {
            fill,
            buffer: Zeroizing::new([0; 64]),
            used: 64,
        }
    }

    fn next(&mut self) -> Result<u8, GeneratorError> {
        if self.used == self.buffer.len() {
            (self.fill)(self.buffer.as_mut_slice())?;
            self.used = 0;
        }
        self.used += 1;
        Ok(self.buffer[self.used - 1])
    }

    /// A uniform number in `0..bound`, for `bound` from 1 to 256. Bytes in the
    /// incomplete last block of `bound` are discarded (rejection sampling).
    fn below(&mut self, bound: usize) -> Result<usize, GeneratorError> {
        debug_assert!((1..=256).contains(&bound));
        let limit = 256 - 256 % bound;
        loop {
            let value = usize::from(self.next()?);
            if value < limit {
                return Ok(value % bound);
            }
        }
    }
}

#[cfg(test)]
mod tests {
    use super::*;

    fn options(length: usize, kinds: [bool; 4]) -> GeneratorOptions {
        GeneratorOptions {
            length,
            lowercase: kinds[0],
            uppercase: kinds[1],
            digits: kinds[2],
            symbols: kinds[3],
        }
    }

    #[test]
    fn every_combination_uses_exactly_the_selected_kinds() {
        let sets = [LOWERCASE, UPPERCASE, DIGITS, SYMBOLS];
        for mask in 1..16u8 {
            let kinds = [0, 1, 2, 3].map(|bit| mask & (1 << bit) != 0);
            for _ in 0..100 {
                let password = generate(&options(MIN_LENGTH, kinds)).unwrap();
                let password = password.expose().as_bytes();
                assert_eq!(password.len(), MIN_LENGTH);
                for (set, selected) in sets.iter().zip(kinds) {
                    assert_eq!(password.iter().any(|c| set.contains(c)), selected);
                }
            }
        }
    }

    #[test]
    fn length_limits() {
        let all = [true; 4];
        for length in [0, MIN_LENGTH - 1, MAX_LENGTH + 1, usize::MAX] {
            assert!(matches!(
                generate(&options(length, all)),
                Err(GeneratorError::Length)
            ));
        }
        for length in [MIN_LENGTH, MAX_LENGTH] {
            let password = generate(&options(length, all)).unwrap();
            assert_eq!(password.expose().len(), length);
        }
    }

    #[test]
    fn needs_a_kind_of_character() {
        assert!(matches!(
            generate(&options(20, [false; 4])),
            Err(GeneratorError::NoCharacters)
        ));
    }

    #[test]
    fn passwords_differ() {
        let first = generate(&GeneratorOptions::default()).unwrap();
        let second = generate(&GeneratorOptions::default()).unwrap();
        assert_ne!(first.expose(), second.expose());
    }

    #[test]
    fn random_failure_is_reported() {
        let result = generate_from(&GeneratorOptions::default(), |_| {
            Err(GeneratorError::Random)
        });
        assert!(matches!(result, Err(GeneratorError::Random)));
    }

    /// Feeding every byte value once must give every index equally often.
    #[test]
    fn sampling_has_no_modulo_bias() {
        for bound in 1..=256usize {
            let mut next = 0usize;
            let mut random = RandomBytes::new(|buffer: &mut [u8]| {
                for byte in buffer {
                    *byte = (next % 256) as u8;
                    next += 1;
                }
                Ok(())
            });
            let mut counts = vec![0usize; bound];
            let accepted = 256 - 256 % bound;
            for _ in 0..accepted {
                counts[random.below(bound).unwrap()] += 1;
            }
            assert!(counts.iter().all(|&count| count == accepted / bound));
        }
    }
}
