//! The encrypted vault file.
//!
//! Key scheme: Argon2id turns the master password into a key that wraps a random
//! 256-bit vault key; the vault key encrypts the contents with XChaCha20-Poly1305
//! under a new random nonce on every save. The header is authenticated.
//!
//! Every method that changes the vault saves it before returning. If saving
//! fails, the in-memory vault is left as it was.
//!
//! Saving creates missing parent directories, writes atomically, keeps the
//! previous file as `<name>.bak`, and on Unix gives the file mode 0600. The one
//! exception is a password change, after which the `.bak` is a copy of the new
//! file, so that it no longer opens with the old password.

//!
//! File layout, integers little-endian:
//!
//! | Bytes | Field |
//! |---|---|
//! | 8 | magic |
//! | 2 | format version |
//! | 12 | Argon2id memory in KiB, iterations, lanes |
//! | 16 | salt |
//! | 24 | nonce of the wrapped vault key |
//! | 48 | wrapped vault key |
//! | 24 | nonce of the contents |
//! | rest | encrypted contents (JSON) |
//!
//! The wrapped key authenticates everything before its nonce, and the contents
//! authenticate the whole header.

mod file;

use std::{
    io::{self, Write},
    path::{Path, PathBuf},
    time::{SystemTime, UNIX_EPOCH},
};

use argon2::{Algorithm, Argon2, Block, Params, Version};
use chacha20poly1305::{
    XChaCha20Poly1305, XNonce,
    aead::{AeadInOut, KeyInit},
};
use serde::{Deserialize, Serialize};
use sha2::{Digest, Sha256};
use uuid::Uuid;
use zeroize::{Zeroize, Zeroizing};

use self::file::{MAX_FILE_BYTES, Staged};
use crate::model::{Entry, EntryDraft, Secret, Settings};

const MAGIC: [u8; 8] = *b"LOKIVLT\0";
const VERSION: u16 = 1;
const KEY_BYTES: usize = 32;
const SALT_BYTES: usize = 16;
const NONCE_BYTES: usize = 24;
const TAG_BYTES: usize = 16;
const WRAPPED_KEY_BYTES: usize = KEY_BYTES + TAG_BYTES;

/// End of the magic, version, KDF settings and salt: what the wrapped key
/// authenticates.
const KEY_HEADER_BYTES: usize = MAGIC.len() + 2 + 12 + SALT_BYTES;
/// Everything before the encrypted contents.
const HEADER_BYTES: usize = KEY_HEADER_BYTES + NONCE_BYTES + WRAPPED_KEY_BYTES + NONCE_BYTES;

type Key = Zeroizing<[u8; KEY_BYTES]>;

#[derive(Clone, Copy, Debug, PartialEq, Eq, Serialize, Deserialize)]
pub struct KdfParams {
    pub memory_kib: u32,
    pub iterations: u32,
    pub lanes: u32,
}

impl KdfParams {
    /// The weakest and strongest settings accepted from a file or a caller.
    pub const MIN: Self = Self {
        memory_kib: 19 * 1024,
        iterations: 2,
        lanes: 1,
    };
    pub const MAX: Self = Self {
        memory_kib: 1024 * 1024,
        iterations: 10,
        lanes: 16,
    };
}

impl Default for KdfParams {
    fn default() -> Self {
        Self {
            memory_kib: 256 * 1024,
            iterations: 3,
            lanes: 4,
        }
    }
}

impl KdfParams {
    fn check(&self) -> Result<(), VaultError> {
        let within = |value, min, max| (min..=max).contains(&value);
        if within(self.memory_kib, Self::MIN.memory_kib, Self::MAX.memory_kib)
            && within(self.iterations, Self::MIN.iterations, Self::MAX.iterations)
            && within(self.lanes, Self::MIN.lanes, Self::MAX.lanes)
        {
            Ok(())
        } else {
            Err(VaultError::BadKdfParams)
        }
    }
}

#[derive(Debug, thiserror::Error)]
pub enum VaultError {
    #[error("no vault was found")]
    NotFound,
    #[error("a vault already exists here")]
    AlreadyExists,
    #[error("wrong master password, or the vault file is damaged")]
    WrongPasswordOrCorrupt,
    #[error("this vault was written by an unsupported version of Loki")]
    UnsupportedVersion,
    #[error("the vault's key derivation settings are outside safe limits")]
    BadKdfParams,
    #[error("the vault file changed on disk; reload it before saving")]
    ChangedOnDisk,
    #[error("no such entry")]
    EntryNotFound,
    #[error("{0}")]
    Invalid(String),
    #[error("could not read or write the vault: {0}")]
    Io(#[from] std::io::Error),
}

/// The vault key and the header fields that stay the same between saves.
#[derive(Clone)]
struct Keys {
    params: KdfParams,
    salt: [u8; SALT_BYTES],
    wrap_nonce: [u8; NONCE_BYTES],
    wrapped_key: [u8; WRAPPED_KEY_BYTES],
    vault_key: Key,
}

impl Keys {
    /// A new random vault key, wrapped under the master password and a new salt.
    fn generate(master: &Secret, params: KdfParams) -> Result<Self, VaultError> {
        if master.is_empty() {
            return Err(VaultError::Invalid(
                "the master password must not be empty".into(),
            ));
        }
        params.check()?;
        let salt = random()?;
        let wrap_nonce = random()?;
        let mut vault_key = Key::default();
        fill_random(vault_key.as_mut_slice())?;

        let wrapping_key = derive_key(master, &salt, params)?;
        let mut wrapped = Zeroizing::new(Vec::with_capacity(WRAPPED_KEY_BYTES));
        wrapped.extend_from_slice(vault_key.as_slice());
        seal(
            &wrapping_key,
            &wrap_nonce,
            &key_header(params, &salt),
            &mut wrapped,
        )?;
        let mut wrapped_key = [0; WRAPPED_KEY_BYTES];
        wrapped_key.copy_from_slice(&wrapped);

        Ok(Self {
            params,
            salt,
            wrap_nonce,
            wrapped_key,
            vault_key,
        })
    }

    /// The header of an existing file, with the vault key still unknown.
    fn parse(bytes: &[u8]) -> Result<(Self, [u8; NONCE_BYTES]), VaultError> {
        let mut reader = Reader(bytes);
        if reader.array()? != MAGIC {
            return Err(VaultError::WrongPasswordOrCorrupt);
        }
        if u16::from_le_bytes(reader.array()?) != VERSION {
            return Err(VaultError::UnsupportedVersion);
        }
        let params = KdfParams {
            memory_kib: u32::from_le_bytes(reader.array()?),
            iterations: u32::from_le_bytes(reader.array()?),
            lanes: u32::from_le_bytes(reader.array()?),
        };
        let salt = reader.array()?;
        let wrap_nonce = reader.array()?;
        let wrapped_key = reader.array()?;
        let body_nonce = reader.array()?;
        if reader.0.len() < TAG_BYTES {
            return Err(VaultError::WrongPasswordOrCorrupt);
        }
        // Checked before anyone derives a key with them.
        params.check()?;
        let keys = Self {
            params,
            salt,
            wrap_nonce,
            wrapped_key,
            vault_key: Key::default(),
        };
        Ok((keys, body_nonce))
    }

    /// Recovers the vault key with the master password.
    fn unwrap_vault_key(&self, master: &Secret) -> Result<Key, VaultError> {
        let wrapping_key = derive_key(master, &self.salt, self.params)?;
        let mut buffer = Zeroizing::new(self.wrapped_key.to_vec());
        unseal(
            &wrapping_key,
            &self.wrap_nonce,
            &key_header(self.params, &self.salt),
            &mut buffer,
        )?;
        let mut vault_key = Key::default();
        vault_key.copy_from_slice(&buffer);
        Ok(vault_key)
    }

    /// The complete file for these contents, under a new nonce.
    fn encrypt(&self, contents: &Contents) -> Result<Vec<u8>, VaultError> {
        let body_nonce: [u8; NONCE_BYTES] = random()?;
        let mut header = Vec::with_capacity(HEADER_BYTES);
        header.extend_from_slice(&key_header(self.params, &self.salt));
        header.extend_from_slice(&self.wrap_nonce);
        header.extend_from_slice(&self.wrapped_key);
        header.extend_from_slice(&body_nonce);

        let mut body = serialize(contents)?;
        seal(&self.vault_key, &body_nonce, &header, &mut body)?;
        header.extend_from_slice(&body);
        Ok(header)
    }

    /// The contents of a file whose header was parsed into `self`.
    fn decrypt(
        &self,
        bytes: &[u8],
        body_nonce: &[u8; NONCE_BYTES],
    ) -> Result<Contents, VaultError> {
        let (header, body) = bytes.split_at(HEADER_BYTES);
        let mut body = Zeroizing::new(body.to_vec());
        unseal(&self.vault_key, body_nonce, header, &mut body)?;
        serde_json::from_slice(&body).map_err(|_| VaultError::WrongPasswordOrCorrupt)
    }
}

struct Reader<'a>(&'a [u8]);

impl Reader<'_> {
    fn array<const N: usize>(&mut self) -> Result<[u8; N], VaultError> {
        let (head, tail) = self
            .0
            .split_first_chunk::<N>()
            .ok_or(VaultError::WrongPasswordOrCorrupt)?;
        self.0 = tail;
        Ok(*head)
    }
}

fn key_header(params: KdfParams, salt: &[u8; SALT_BYTES]) -> [u8; KEY_HEADER_BYTES] {
    let mut header = [0; KEY_HEADER_BYTES];
    let fields: [&[u8]; 6] = [
        &MAGIC,
        &VERSION.to_le_bytes(),
        &params.memory_kib.to_le_bytes(),
        &params.iterations.to_le_bytes(),
        &params.lanes.to_le_bytes(),
        salt,
    ];
    let mut at = 0;
    for field in fields {
        header[at..at + field.len()].copy_from_slice(field);
        at += field.len();
    }
    header
}

fn fill_random(buffer: &mut [u8]) -> Result<(), VaultError> {
    getrandom::fill(buffer).map_err(|error| io::Error::other(error.to_string()).into())
}

fn random<const N: usize>() -> Result<[u8; N], VaultError> {
    let mut bytes = [0; N];
    fill_random(&mut bytes)?;
    Ok(bytes)
}

/// Argon2id. Its working memory is wiped and released before returning.
fn derive_key(master: &Secret, salt: &[u8], params: KdfParams) -> Result<Key, VaultError> {
    params.check()?;
    let params = Params::new(
        params.memory_kib,
        params.iterations,
        params.lanes,
        Some(KEY_BYTES),
    )
    .map_err(|_| VaultError::BadKdfParams)?;
    let block_count = params.block_count();
    let mut memory: Vec<Block> = Vec::new();
    memory
        .try_reserve_exact(block_count)
        .map_err(|_| io::Error::from(io::ErrorKind::OutOfMemory))?;
    memory.resize(block_count, Block::default());

    let mut key = Key::default();
    let result = Argon2::new(Algorithm::Argon2id, Version::V0x13, params)
        .hash_password_into_with_memory(
            master.expose().as_bytes(),
            salt,
            key.as_mut_slice(),
            memory.as_mut_slice(),
        );
    memory.zeroize();
    result.map_err(|_| VaultError::Invalid("could not derive a key from the password".into()))?;
    Ok(key)
}

/// Encrypts `buffer` in place and appends the tag. The buffer should already
/// have room for it, so that no unwiped copy is left behind.
fn seal(
    key: &Key,
    nonce: &[u8; NONCE_BYTES],
    associated_data: &[u8],
    buffer: &mut Vec<u8>,
) -> Result<(), VaultError> {
    XChaCha20Poly1305::new((&**key).into())
        .encrypt_in_place(&XNonce::from(*nonce), associated_data, buffer)
        .map_err(|_| VaultError::Invalid("could not encrypt the vault".into()))
}

fn unseal(
    key: &Key,
    nonce: &[u8; NONCE_BYTES],
    associated_data: &[u8],
    buffer: &mut Vec<u8>,
) -> Result<(), VaultError> {
    XChaCha20Poly1305::new((&**key).into())
        .decrypt_in_place(&XNonce::from(*nonce), associated_data, buffer)
        .map_err(|_| VaultError::WrongPasswordOrCorrupt)
}

#[derive(Clone, Default, Serialize, Deserialize)]
struct Contents {
    entries: Vec<Entry>,
    settings: Settings,
}

impl Drop for Contents {
    fn drop(&mut self) {
        self.entries.iter_mut().for_each(wipe);
    }
}

/// Wipes what `Secret` does not already wipe by itself.
fn wipe(entry: &mut Entry) {
    entry.title.zeroize();
    entry.username.zeroize();
    entry.password.zeroize();
    entry.urls.zeroize();
    entry.notes.zeroize();
    entry.tags.zeroize();
}

/// JSON in a buffer of the right size from the start, so that growing it never
/// leaves copies of the plaintext behind.
fn serialize(contents: &Contents) -> Result<Zeroizing<Vec<u8>>, VaultError> {
    struct Count(usize);

    impl Write for Count {
        fn write(&mut self, bytes: &[u8]) -> io::Result<usize> {
            self.0 += bytes.len();
            Ok(bytes.len())
        }

        fn flush(&mut self) -> io::Result<()> {
            Ok(())
        }
    }

    let mut count = Count(0);
    serde_json::to_writer(&mut count, contents).map_err(io::Error::from)?;
    if count.0 > MAX_FILE_BYTES - HEADER_BYTES - TAG_BYTES {
        return Err(VaultError::Invalid("the vault is too large".into()));
    }
    let mut body = Zeroizing::new(Vec::with_capacity(count.0 + TAG_BYTES));
    serde_json::to_writer(&mut *body, contents).map_err(io::Error::from)?;
    Ok(body)
}

fn read_vault_file(path: &Path) -> Result<Vec<u8>, VaultError> {
    match file::read(path) {
        Ok(Some(bytes)) => Ok(bytes),
        Ok(None) => Err(VaultError::WrongPasswordOrCorrupt),
        Err(error) if error.kind() == io::ErrorKind::NotFound => Err(VaultError::NotFound),
        Err(error) => Err(error.into()),
    }
}

fn now() -> u64 {
    SystemTime::now()
        .duration_since(UNIX_EPOCH)
        .map_or(0, |elapsed| elapsed.as_secs())
}

fn check_title(draft: &EntryDraft) -> Result<(), VaultError> {
    if draft.title.trim().is_empty() {
        return Err(VaultError::Invalid("the title must not be blank".into()));
    }
    Ok(())
}

/// What a save leaves in `<name>.bak`.
#[derive(Clone, Copy, PartialEq, Eq)]
enum Backup {
    PreviousFile,
    /// A copy of the file being saved, for a password change.
    NewFile,
}

/// An unlocked vault. Keys and contents are wiped when it is dropped.
pub struct Vault {
    path: PathBuf,
    keys: Keys,
    contents: Contents,
    /// SHA-256 of the file as last read or written.
    disk_hash: [u8; 32],
}

impl Vault {
    /// Creates and saves an empty vault with the default settings.
    pub fn create(path: &Path, master: &Secret) -> Result<Self, VaultError> {
        Self::create_with_params(path, master, KdfParams::default())
    }

    pub fn create_with_params(
        path: &Path,
        master: &Secret,
        params: KdfParams,
    ) -> Result<Self, VaultError> {
        // Only to answer quickly; the write below is what prevents overwriting.
        if path.symlink_metadata().is_ok() {
            return Err(VaultError::AlreadyExists);
        }
        let keys = Keys::generate(master, params)?;
        let contents = Contents::default();
        let bytes = keys.encrypt(&contents)?;
        file::create_parent_dirs(path)?;
        Staged::new(path, &bytes)?.create().map_err(|error| {
            if error.kind() == io::ErrorKind::AlreadyExists {
                VaultError::AlreadyExists
            } else {
                error.into()
            }
        })?;
        Ok(Self {
            path: path.to_path_buf(),
            keys,
            contents,
            disk_hash: Sha256::digest(&bytes).into(),
        })
    }

    pub fn open(path: &Path, master: &Secret) -> Result<Self, VaultError> {
        let bytes = read_vault_file(path)?;
        let (mut keys, body_nonce) = Keys::parse(&bytes)?;
        keys.vault_key = keys.unwrap_vault_key(master)?;
        let contents = keys.decrypt(&bytes, &body_nonce)?;
        Ok(Self {
            path: path.to_path_buf(),
            keys,
            contents,
            disk_hash: Sha256::digest(&bytes).into(),
        })
    }

    /// Re-reads the file with the current key, picking up outside changes.
    /// Fails with `WrongPasswordOrCorrupt` if the key or password changed.
    pub fn reload(&mut self) -> Result<(), VaultError> {
        let bytes = read_vault_file(&self.path)?;
        let (mut keys, body_nonce) = Keys::parse(&bytes)?;
        keys.vault_key = self.keys.vault_key.clone();
        self.contents = keys.decrypt(&bytes, &body_nonce)?;
        self.keys = keys;
        self.disk_hash = Sha256::digest(&bytes).into();
        Ok(())
    }

    /// Re-encrypts everything under a new salt and vault key, including the
    /// `.bak` copy. If this fails, the old password still opens the vault.
    pub fn change_password(&mut self, current: &Secret, new: &Secret) -> Result<(), VaultError> {
        self.keys.unwrap_vault_key(current)?;
        let keys = Keys::generate(new, self.keys.params)?;
        self.disk_hash = self.write(&keys, &self.contents, Backup::NewFile)?;
        self.keys = keys;
        Ok(())
    }

    pub fn entries(&self) -> &[Entry] {
        &self.contents.entries
    }

    pub fn get(&self, id: Uuid) -> Option<&Entry> {
        self.contents.entries.iter().find(|entry| entry.id == id)
    }

    /// Case-insensitive match on title, username, URLs and tags, sorted by title.
    /// Never searches passwords or notes. An empty query returns everything.
    pub fn search(&self, query: &str) -> Vec<&Entry> {
        let query = query.trim().to_lowercase();
        let found = |text: &String| text.to_lowercase().contains(&query);
        let mut entries: Vec<&Entry> = self
            .contents
            .entries
            .iter()
            .filter(|entry| {
                query.is_empty()
                    || found(&entry.title)
                    || found(&entry.username)
                    || entry.urls.iter().any(found)
                    || entry.tags.iter().any(found)
            })
            .collect();
        entries.sort_by_cached_key(|entry| (entry.title.to_lowercase(), entry.id));
        entries
    }

    /// The title must not be blank.
    pub fn add(&mut self, draft: EntryDraft) -> Result<Uuid, VaultError> {
        check_title(&draft)?;
        let id = Uuid::new_v4();
        let created_at = now();
        self.commit(|contents| {
            contents.entries.push(Entry {
                id,
                title: draft.title,
                username: draft.username,
                password: draft.password,
                urls: draft.urls,
                notes: draft.notes,
                tags: draft.tags,
                access: draft.access,
                created_at,
                updated_at: created_at,
            });
            Ok(())
        })?;
        Ok(id)
    }

    pub fn update(&mut self, id: Uuid, draft: EntryDraft) -> Result<(), VaultError> {
        check_title(&draft)?;
        self.commit(|contents| {
            let entry = contents
                .entries
                .iter_mut()
                .find(|entry| entry.id == id)
                .ok_or(VaultError::EntryNotFound)?;
            wipe(entry);
            entry.title = draft.title;
            entry.username = draft.username;
            entry.password = draft.password;
            entry.urls = draft.urls;
            entry.notes = draft.notes;
            entry.tags = draft.tags;
            entry.access = draft.access;
            entry.updated_at = now();
            Ok(())
        })
    }

    pub fn delete(&mut self, id: Uuid) -> Result<(), VaultError> {
        self.commit(|contents| {
            let index = contents
                .entries
                .iter()
                .position(|entry| entry.id == id)
                .ok_or(VaultError::EntryNotFound)?;
            wipe(&mut contents.entries.remove(index));
            Ok(())
        })
    }

    pub fn settings(&self) -> &Settings {
        &self.contents.settings
    }

    pub fn set_settings(&mut self, settings: Settings) -> Result<(), VaultError> {
        self.commit(|contents| {
            contents.settings = settings;
            Ok(())
        })
    }

    /// Applies a change to a copy of the contents and keeps it only once it has
    /// been saved.
    fn commit(
        &mut self,
        change: impl FnOnce(&mut Contents) -> Result<(), VaultError>,
    ) -> Result<(), VaultError> {
        let mut next = self.contents.clone();
        change(&mut next)?;
        self.disk_hash = self.write(&self.keys, &next, Backup::PreviousFile)?;
        self.contents = next;
        Ok(())
    }

    /// Replaces the file and its `.bak`, and returns the hash of the new file.
    fn write(
        &self,
        keys: &Keys,
        contents: &Contents,
        backup: Backup,
    ) -> Result<[u8; 32], VaultError> {
        let previous = self.unchanged_file()?;
        let bytes = keys.encrypt(contents)?;
        let target = file::resolve_link(&self.path)?;
        let backup_path = file::backup_path(&self.path);
        // Both files are written in full before either is replaced.
        let staged = Staged::new(&target, &bytes)?;
        let kept = match backup {
            Backup::PreviousFile => &previous,
            Backup::NewFile => &bytes,
        };
        // The backup goes first. If it cannot be replaced, nothing has changed,
        // and the vault is never newer in its password than its backup.
        Staged::new(&backup_path, kept)?.replace()?;
        // Look again before each attempt, to leave as little time as possible
        // for an outside change.
        let replaced = staged.replace_if(|| self.unchanged_file().map(drop));
        if replaced.is_err() && backup == Backup::NewFile {
            // The password did not change, so neither should the backup's. This
            // is best effort: the vault itself is untouched either way.
            let _ = Staged::new(&backup_path, &previous).and_then(Staged::replace);
        }
        replaced?;
        Ok(Sha256::digest(&bytes).into())
    }

    /// The file's bytes, if they are still the ones last read or written.
    fn unchanged_file(&self) -> Result<Vec<u8>, VaultError> {
        match file::read(&self.path) {
            Ok(Some(bytes)) if <[u8; 32]>::from(Sha256::digest(&bytes)) == self.disk_hash => {
                Ok(bytes)
            }
            Ok(_) => Err(VaultError::ChangedOnDisk),
            Err(error) if error.kind() == io::ErrorKind::NotFound => Err(VaultError::ChangedOnDisk),
            Err(error) => Err(error.into()),
        }
    }
}

#[cfg(test)]
mod tests {
    #[cfg(windows)]
    use std::time::{Duration, Instant};
    use std::{fs, sync::Barrier, thread};

    use tempfile::TempDir;

    use super::*;
    use crate::model::AccessPolicy;

    fn secret(value: &str) -> Secret {
        Secret::new(value)
    }

    fn master() -> Secret {
        secret("correct horse battery staple")
    }

    fn setup() -> (TempDir, PathBuf, Vault) {
        let dir = TempDir::new().unwrap();
        let path = dir.path().join("vault.loki");
        let vault = Vault::create_with_params(&path, &master(), KdfParams::MIN).unwrap();
        (dir, path, vault)
    }

    fn draft(title: &str) -> EntryDraft {
        EntryDraft {
            title: title.into(),
            username: format!("{title}-user"),
            password: secret("hunter2-password"),
            urls: vec!["https://example.com".into()],
            notes: "private-notes".into(),
            tags: vec!["work".into()],
            access: AccessPolicy::Ask.into(),
        }
    }

    fn open(path: &Path) -> Result<Vault, VaultError> {
        Vault::open(path, &master())
    }

    fn file_names(dir: &TempDir) -> Vec<String> {
        let mut names: Vec<String> = fs::read_dir(dir.path())
            .unwrap()
            .map(|entry| entry.unwrap().file_name().into_string().unwrap())
            .collect();
        names.sort();
        names
    }

    #[test]
    fn entries_and_settings_survive_a_round_trip() {
        let (dir, path, mut vault) = setup();
        let mut first = draft("Example");
        first.notes = "line one\nline \"two\" \u{1F511}".into();
        first.access = AccessPolicy::Allow.into();
        let id = vault.add(first).unwrap();
        let settings = Settings {
            auto_lock_minutes: 42,
            ..Settings::default()
        };
        vault.set_settings(settings).unwrap();
        drop(vault);

        let vault = open(&path).unwrap();
        assert_eq!(vault.entries().len(), 1);
        let entry = vault.get(id).unwrap();
        assert_eq!(entry.title, "Example");
        assert_eq!(entry.username, "Example-user");
        assert_eq!(entry.password.expose(), "hunter2-password");
        assert_eq!(entry.notes, "line one\nline \"two\" \u{1F511}");
        assert_eq!(entry.urls, ["https://example.com"]);
        assert_eq!(entry.tags, ["work"]);
        assert_eq!(entry.access, AccessPolicy::Allow.into());
        assert_eq!(entry.created_at, entry.updated_at);
        assert!(entry.created_at > 0);
        assert_eq!(vault.settings().auto_lock_minutes, 42);
        assert_eq!(file_names(&dir), ["vault.loki", "vault.loki.bak"]);
    }

    #[test]
    fn a_new_vault_has_default_settings_and_no_entries() {
        let (dir, path, vault) = setup();
        assert!(vault.entries().is_empty());
        assert_eq!(vault.settings().auto_lock_minutes, 10);
        assert!(open(&path).unwrap().entries().is_empty());
        assert_eq!(file_names(&dir), ["vault.loki"]);
    }

    #[test]
    fn nothing_readable_is_written() {
        let (_dir, path, mut vault) = setup();
        vault.add(draft("SecretTitle")).unwrap();
        let bytes = fs::read(path).unwrap();
        for text in [
            "SecretTitle",
            "hunter2-password",
            "private-notes",
            "example.com",
            "correct horse",
        ] {
            assert!(!bytes.windows(text.len()).any(|w| w == text.as_bytes()));
        }
    }

    #[test]
    fn wrong_password_is_rejected() {
        let (_dir, path, _vault) = setup();
        for wrong in ["", "Correct horse battery staple", "other"] {
            assert!(matches!(
                Vault::open(&path, &secret(wrong)),
                Err(VaultError::WrongPasswordOrCorrupt)
            ));
        }
    }

    #[test]
    fn open_reports_a_missing_vault() {
        let dir = TempDir::new().unwrap();
        assert!(matches!(
            open(&dir.path().join("none")),
            Err(VaultError::NotFound)
        ));
        assert!(matches!(open(dir.path()), Err(VaultError::Io(_))));
    }

    #[test]
    fn changing_any_header_byte_or_the_contents_is_detected() {
        let (_dir, path, mut vault) = setup();
        vault.add(draft("Example")).unwrap();
        let good = fs::read(&path).unwrap();
        let positions = (0..HEADER_BYTES).chain([HEADER_BYTES, good.len() - 1]);
        for position in positions {
            let mut bad = good.clone();
            bad[position] ^= 1;
            fs::write(&path, &bad).unwrap();
            let error = open(&path)
                .err()
                .unwrap_or_else(|| panic!("byte {position} was not checked"));
            assert!(
                matches!(
                    error,
                    VaultError::WrongPasswordOrCorrupt
                        | VaultError::UnsupportedVersion
                        | VaultError::BadKdfParams
                ),
                "byte {position}: {error}"
            );
        }
        fs::write(&path, &good).unwrap();
        assert!(open(&path).is_ok());
    }

    #[test]
    fn truncated_extended_and_foreign_files_are_rejected() {
        let (_dir, path, _vault) = setup();
        let good = fs::read(&path).unwrap();
        for length in [0, 4, 8, 10, 22, HEADER_BYTES, HEADER_BYTES + 15] {
            fs::write(&path, &good[..length]).unwrap();
            assert!(
                matches!(open(&path), Err(VaultError::WrongPasswordOrCorrupt)),
                "{length} bytes"
            );
        }
        for bad in [
            good[..good.len() - 1].to_vec(),
            [good.as_slice(), b"x"].concat(),
            b"PK\x03\x04 not a vault at all".repeat(20),
        ] {
            fs::write(&path, bad).unwrap();
            assert!(matches!(
                open(&path),
                Err(VaultError::WrongPasswordOrCorrupt)
            ));
        }
    }

    #[test]
    fn other_versions_are_reported() {
        let (_dir, path, _vault) = setup();
        let mut bytes = fs::read(&path).unwrap();
        bytes[8..10].copy_from_slice(&2u16.to_le_bytes());
        fs::write(&path, bytes).unwrap();
        assert!(matches!(open(&path), Err(VaultError::UnsupportedVersion)));
    }

    #[test]
    fn unsafe_kdf_settings_in_a_file_are_rejected() {
        let (_dir, path, _vault) = setup();
        let good = fs::read(&path).unwrap();
        for (offset, value) in [
            (10, KdfParams::MIN.memory_kib - 1),
            (10, KdfParams::MAX.memory_kib + 1),
            (10, u32::MAX),
            (14, KdfParams::MIN.iterations - 1),
            (14, KdfParams::MAX.iterations + 1),
            (18, 0),
            (18, KdfParams::MAX.lanes + 1),
        ] {
            let mut bad = good.clone();
            bad[offset..offset + 4].copy_from_slice(&value.to_le_bytes());
            fs::write(&path, bad).unwrap();
            assert!(matches!(open(&path), Err(VaultError::BadKdfParams)));
        }
    }

    #[test]
    fn oversized_files_are_not_read() {
        let (_dir, path, mut vault) = setup();
        let file = fs::OpenOptions::new().write(true).open(&path).unwrap();
        file.set_len(MAX_FILE_BYTES as u64 + 1).unwrap();
        drop(file);
        assert!(matches!(
            open(&path),
            Err(VaultError::WrongPasswordOrCorrupt)
        ));
        assert!(matches!(
            vault.add(draft("x")),
            Err(VaultError::ChangedOnDisk)
        ));
    }

    #[test]
    fn a_vault_that_would_be_too_large_is_not_saved() {
        let (_dir, path, mut vault) = setup();
        let before = fs::read(&path).unwrap();
        let mut large = draft("large");
        large.notes = "a".repeat(MAX_FILE_BYTES);
        assert!(matches!(vault.add(large), Err(VaultError::Invalid(_))));
        assert!(vault.entries().is_empty());
        assert_eq!(fs::read(path).unwrap(), before);
    }

    #[test]
    fn every_save_uses_a_new_nonce() {
        let (_dir, path, mut vault) = setup();
        let nonce = |bytes: &[u8]| bytes[HEADER_BYTES - NONCE_BYTES..HEADER_BYTES].to_vec();
        let first = fs::read(&path).unwrap();
        vault.set_settings(Settings::default()).unwrap();
        let second = fs::read(&path).unwrap();
        vault.set_settings(Settings::default()).unwrap();
        let third = fs::read(&path).unwrap();
        assert_ne!(nonce(&first), nonce(&second));
        assert_ne!(nonce(&second), nonce(&third));
        assert_ne!(first[HEADER_BYTES..], second[HEADER_BYTES..]);
        // The wrapped key only changes with the password.
        assert_eq!(
            first[..HEADER_BYTES - NONCE_BYTES],
            third[..HEADER_BYTES - NONCE_BYTES]
        );
    }

    #[test]
    fn the_previous_file_is_kept() {
        let (_dir, path, mut vault) = setup();
        vault.add(draft("one")).unwrap();
        let before = fs::read(&path).unwrap();
        vault.add(draft("two")).unwrap();
        let backup = file::backup_path(&path);
        assert_eq!(fs::read(&backup).unwrap(), before);
        assert_eq!(open(&backup).unwrap().entries().len(), 1);
    }

    #[test]
    fn create_never_overwrites() {
        let (_dir, path, _vault) = setup();
        let before = fs::read(&path).unwrap();
        assert!(matches!(
            Vault::create_with_params(&path, &secret("other"), KdfParams::MIN),
            Err(VaultError::AlreadyExists)
        ));
        assert_eq!(fs::read(&path).unwrap(), before);
        // The same holds if the file appears after the first check.
        let staged = Staged::new(&path, b"replacement").unwrap();
        let error = staged.create().unwrap_err();
        assert_eq!(error.kind(), io::ErrorKind::AlreadyExists);
        assert_eq!(fs::read(&path).unwrap(), before);
    }

    #[test]
    fn only_one_of_several_concurrent_creates_wins() {
        let dir = TempDir::new().unwrap();
        let path = dir.path().join("vault.loki");
        let barrier = Barrier::new(6);
        let results: Vec<_> = thread::scope(|scope| {
            let threads: Vec<_> = (0..6)
                .map(|i| {
                    let (path, barrier) = (&path, &barrier);
                    scope.spawn(move || {
                        barrier.wait();
                        let password = secret(&format!("password {i}"));
                        Vault::create_with_params(path, &password, KdfParams::MIN).map(|_| password)
                    })
                })
                .collect();
            threads.into_iter().map(|t| t.join().unwrap()).collect()
        });
        let mut winners = Vec::new();
        for result in results {
            match result {
                Ok(password) => winners.push(password),
                Err(error) => assert!(matches!(error, VaultError::AlreadyExists), "{error}"),
            }
        }
        assert_eq!(winners.len(), 1);
        assert!(Vault::open(&path, &winners[0]).is_ok());
        assert_eq!(file_names(&dir), ["vault.loki"]);
    }

    #[test]
    fn create_makes_parent_directories() {
        let dir = TempDir::new().unwrap();
        let path = dir.path().join("a").join("b").join("vault.loki");
        Vault::create_with_params(&path, &master(), KdfParams::MIN).unwrap();
        assert!(open(&path).is_ok());
    }

    #[test]
    fn create_rejects_bad_input_without_writing() {
        let dir = TempDir::new().unwrap();
        let path = dir.path().join("vault.loki");
        let weak = KdfParams {
            memory_kib: 8,
            ..KdfParams::MIN
        };
        assert!(matches!(
            Vault::create_with_params(&path, &master(), weak),
            Err(VaultError::BadKdfParams)
        ));
        assert!(matches!(
            Vault::create_with_params(&path, &secret(""), KdfParams::MIN),
            Err(VaultError::Invalid(_))
        ));
        assert!(!path.exists());
    }

    #[test]
    fn default_and_limit_params_are_accepted() {
        for params in [KdfParams::MIN, KdfParams::MAX, KdfParams::default()] {
            assert!(params.check().is_ok());
        }
    }

    #[test]
    fn outside_changes_are_not_overwritten() {
        let (_dir, path, mut vault) = setup();
        let id = vault.add(draft("mine")).unwrap();
        let mut other = open(&path).unwrap();
        other.add(draft("theirs")).unwrap();
        let theirs = fs::read(&path).unwrap();
        let backup = fs::read(file::backup_path(&path)).unwrap();

        assert!(matches!(
            vault.add(draft("new")),
            Err(VaultError::ChangedOnDisk)
        ));
        assert!(matches!(
            vault.update(id, draft("new")),
            Err(VaultError::ChangedOnDisk)
        ));
        assert!(matches!(vault.delete(id), Err(VaultError::ChangedOnDisk)));
        assert!(matches!(
            vault.set_settings(Settings::default()),
            Err(VaultError::ChangedOnDisk)
        ));
        assert!(matches!(
            vault.change_password(&master(), &secret("next")),
            Err(VaultError::ChangedOnDisk)
        ));
        assert_eq!(fs::read(&path).unwrap(), theirs);
        assert_eq!(fs::read(file::backup_path(&path)).unwrap(), backup);
        assert_eq!(vault.entries().len(), 1);
        assert_eq!(vault.get(id).unwrap().title, "mine");

        vault.reload().unwrap();
        assert_eq!(vault.entries().len(), 2);
        vault.add(draft("new")).unwrap();
        assert_eq!(open(&path).unwrap().entries().len(), 3);
    }

    #[test]
    fn a_deleted_file_counts_as_an_outside_change() {
        let (_dir, path, mut vault) = setup();
        fs::remove_file(&path).unwrap();
        assert!(matches!(
            vault.add(draft("x")),
            Err(VaultError::ChangedOnDisk)
        ));
        assert!(matches!(vault.reload(), Err(VaultError::NotFound)));
        assert!(!path.exists());
    }

    #[test]
    fn a_failed_save_changes_nothing() {
        let (dir, path, mut vault) = setup();
        let id = vault.add(draft("kept")).unwrap();
        // A directory in the backup's place makes saving fail.
        let backup = file::backup_path(&path);
        fs::remove_file(&backup).ok();
        fs::create_dir(&backup).unwrap();
        let before = fs::read(&path).unwrap();

        assert!(matches!(vault.add(draft("x")), Err(VaultError::Io(_))));
        assert!(matches!(
            vault.update(id, draft("x")),
            Err(VaultError::Io(_))
        ));
        assert!(matches!(vault.delete(id), Err(VaultError::Io(_))));
        let settings = Settings {
            auto_lock_minutes: 1,
            ..Settings::default()
        };
        assert!(matches!(
            vault.set_settings(settings),
            Err(VaultError::Io(_))
        ));
        assert!(matches!(
            vault.change_password(&master(), &secret("next")),
            Err(VaultError::Io(_))
        ));

        assert_eq!(vault.entries().len(), 1);
        assert_eq!(vault.get(id).unwrap().title, "kept");
        assert_eq!(vault.settings().auto_lock_minutes, 10);
        assert_eq!(fs::read(&path).unwrap(), before);
        assert_eq!(file_names(&dir), ["vault.loki", "vault.loki.bak"]);

        // The old keys are still the ones in use.
        fs::remove_dir(&backup).unwrap();
        vault.add(draft("after")).unwrap();
        assert_eq!(open(&path).unwrap().entries().len(), 2);
    }

    #[test]
    fn changing_the_password_replaces_salt_and_keys() {
        let (_dir, path, mut vault) = setup();
        vault.add(draft("Example")).unwrap();
        let before = fs::read(&path).unwrap();
        let mut stale = open(&path).unwrap();
        let next = secret("a different password");

        assert!(matches!(
            vault.change_password(&secret("wrong"), &next),
            Err(VaultError::WrongPasswordOrCorrupt)
        ));
        assert!(matches!(
            vault.change_password(&master(), &secret("")),
            Err(VaultError::Invalid(_))
        ));
        assert_eq!(fs::read(&path).unwrap(), before);

        let old_key = vault.keys.vault_key.clone();
        vault.change_password(&master(), &next).unwrap();
        assert_ne!(*vault.keys.vault_key, *old_key);
        let after = fs::read(&path).unwrap();
        assert_ne!(
            before[KEY_HEADER_BYTES - SALT_BYTES..KEY_HEADER_BYTES],
            after[KEY_HEADER_BYTES - SALT_BYTES..KEY_HEADER_BYTES]
        );
        assert!(matches!(
            open(&path),
            Err(VaultError::WrongPasswordOrCorrupt)
        ));
        assert_eq!(Vault::open(&path, &next).unwrap().entries().len(), 1);
        assert!(matches!(
            stale.reload(),
            Err(VaultError::WrongPasswordOrCorrupt)
        ));
        assert_eq!(stale.entries().len(), 1);

        vault.add(draft("more")).unwrap();
        vault.reload().unwrap();
        assert_eq!(vault.entries().len(), 2);
    }

    #[test]
    fn the_backup_no_longer_opens_with_the_old_password() {
        let (dir, path, mut vault) = setup();
        vault.add(draft("one")).unwrap();
        vault.add(draft("two")).unwrap();
        let backup = file::backup_path(&path);
        assert!(open(&backup).is_ok());

        let next = secret("a different password");
        vault.change_password(&master(), &next).unwrap();

        for name in file_names(&dir) {
            assert!(
                matches!(
                    open(&dir.path().join(&name)),
                    Err(VaultError::WrongPasswordOrCorrupt)
                ),
                "{name} still opens with the old password"
            );
        }
        assert_eq!(Vault::open(&backup, &next).unwrap().entries().len(), 2);

        // Ordinary saves go back to keeping the previous file.
        let before = fs::read(&path).unwrap();
        vault.add(draft("three")).unwrap();
        assert_eq!(fs::read(&backup).unwrap(), before);
    }

    /// The backup can be replaced here, but the vault itself cannot.
    #[cfg(windows)]
    #[test]
    fn a_password_change_that_fails_late_leaves_the_old_password() {
        use std::os::windows::fs::OpenOptionsExt;
        const FILE_SHARE_READ: u32 = 1;

        let (dir, path, mut vault) = setup();
        vault.add(draft("one")).unwrap();
        let before = fs::read(&path).unwrap();
        let guard = fs::OpenOptions::new()
            .read(true)
            .share_mode(FILE_SHARE_READ)
            .open(&path)
            .unwrap();

        let next = secret("a different password");
        assert!(matches!(
            vault.change_password(&master(), &next),
            Err(VaultError::Io(_))
        ));
        drop(guard);

        assert_eq!(fs::read(&path).unwrap(), before);
        assert_eq!(fs::read(file::backup_path(&path)).unwrap(), before);
        assert_eq!(file_names(&dir), ["vault.loki", "vault.loki.bak"]);
        vault.add(draft("two")).unwrap();
        assert_eq!(open(&path).unwrap().entries().len(), 2);
    }

    /// Holds a file open the way a scanner or sync tool might, then lets go.
    #[cfg(windows)]
    fn hold(path: &Path, share: u32, time: Duration) -> thread::JoinHandle<()> {
        use std::os::windows::fs::OpenOptionsExt;

        let file = fs::OpenOptions::new()
            .read(true)
            .share_mode(share)
            .open(path)
            .unwrap();
        thread::spawn(move || {
            thread::sleep(time);
            drop(file);
        })
    }

    #[cfg(windows)]
    const SHARE_NONE: u32 = 0;
    #[cfg(windows)]
    const SHARE_READ_WRITE: u32 = 1 | 2;
    #[cfg(windows)]
    const BRIEFLY: Duration = Duration::from_millis(600);

    /// The first save after `create`, while the new file is still being looked at.
    #[cfg(windows)]
    #[test]
    fn a_save_waits_for_the_vault_to_be_released() {
        let (dir, path, mut vault) = setup();
        let holder = hold(&path, SHARE_READ_WRITE, BRIEFLY);
        vault.add(draft("one")).unwrap();
        holder.join().unwrap();
        assert_eq!(open(&path).unwrap().entries().len(), 1);
        assert_eq!(file_names(&dir), ["vault.loki", "vault.loki.bak"]);
    }

    /// Blocks change detection, which reads the file, and the backup's rename.
    #[cfg(windows)]
    #[test]
    fn a_save_and_an_open_wait_for_unreadable_files() {
        let (_dir, path, mut vault) = setup();
        vault.add(draft("one")).unwrap();

        let holder = hold(&path, SHARE_NONE, BRIEFLY);
        vault.add(draft("two")).unwrap();
        holder.join().unwrap();

        let holder = hold(&path, SHARE_NONE, BRIEFLY);
        assert_eq!(open(&path).unwrap().entries().len(), 2);
        holder.join().unwrap();

        let holder = hold(&file::backup_path(&path), SHARE_READ_WRITE, BRIEFLY);
        vault.add(draft("three")).unwrap();
        holder.join().unwrap();
        assert_eq!(open(&path).unwrap().entries().len(), 3);
    }

    #[cfg(windows)]
    #[test]
    fn waiting_gives_up_and_changes_nothing() {
        let (dir, path, mut vault) = setup();
        vault.add(draft("one")).unwrap();
        let before = fs::read(&path).unwrap();
        let holder = hold(&path, SHARE_READ_WRITE, Duration::from_secs(5));
        let started = Instant::now();
        assert!(matches!(vault.add(draft("two")), Err(VaultError::Io(_))));
        let waited = started.elapsed();
        assert!(waited >= Duration::from_secs(2), "{waited:?}");
        assert!(waited < Duration::from_secs(5), "{waited:?}");
        holder.join().unwrap();
        assert_eq!(vault.entries().len(), 1);
        assert_eq!(fs::read(&path).unwrap(), before);
        assert_eq!(file_names(&dir), ["vault.loki", "vault.loki.bak"]);
    }

    #[cfg(windows)]
    #[test]
    fn a_read_only_vault_fails_at_once() {
        let (_dir, path, mut vault) = setup();
        let writable = fs::metadata(&path).unwrap().permissions();
        let mut read_only = writable.clone();
        read_only.set_readonly(true);
        fs::set_permissions(&path, read_only).unwrap();
        let started = Instant::now();
        assert!(matches!(vault.add(draft("one")), Err(VaultError::Io(_))));
        assert!(started.elapsed() < Duration::from_secs(1));
        assert!(vault.entries().is_empty());
        // So that the temporary directory can be removed.
        fs::set_permissions(&path, writable).unwrap();
    }

    /// An outside change made while a save is waiting must still be noticed.
    #[cfg(windows)]
    #[test]
    fn a_change_made_while_waiting_is_not_overwritten() {
        let (_dir, path, mut vault) = setup();
        let holder = hold(&path, SHARE_READ_WRITE, Duration::from_millis(1000));
        let outside = {
            let path = path.clone();
            thread::spawn(move || {
                thread::sleep(Duration::from_millis(300));
                fs::write(path, b"someone else's version").unwrap();
            })
        };
        assert!(matches!(
            vault.add(draft("one")),
            Err(VaultError::ChangedOnDisk)
        ));
        outside.join().unwrap();
        holder.join().unwrap();
        assert_eq!(fs::read(&path).unwrap(), b"someone else's version");
        assert!(vault.entries().is_empty());
    }

    #[test]
    fn titles_must_not_be_blank() {
        let (_dir, _path, mut vault) = setup();
        let id = vault.add(draft("ok")).unwrap();
        for title in ["", "   ", "\t\n"] {
            assert!(matches!(
                vault.add(draft(title)),
                Err(VaultError::Invalid(_))
            ));
            assert!(matches!(
                vault.update(id, draft(title)),
                Err(VaultError::Invalid(_))
            ));
        }
        assert_eq!(vault.entries().len(), 1);
    }

    #[test]
    fn update_and_delete() {
        let (_dir, path, mut vault) = setup();
        let id = vault.add(draft("before")).unwrap();
        let created_at = vault.get(id).unwrap().created_at;
        let mut changed = draft("after");
        changed.password = secret("new password");
        vault.update(id, changed).unwrap();

        let entry = open(&path).unwrap().get(id).unwrap().clone();
        assert_eq!(entry.title, "after");
        assert_eq!(entry.password.expose(), "new password");
        assert_eq!(entry.created_at, created_at);
        assert!(entry.updated_at >= created_at);

        let missing = Uuid::new_v4();
        assert!(vault.get(missing).is_none());
        assert!(matches!(
            vault.update(missing, draft("x")),
            Err(VaultError::EntryNotFound)
        ));
        assert!(matches!(
            vault.delete(missing),
            Err(VaultError::EntryNotFound)
        ));

        vault.delete(id).unwrap();
        assert!(vault.get(id).is_none());
        assert!(open(&path).unwrap().entries().is_empty());
    }

    #[test]
    fn search_ignores_case_passwords_and_notes() {
        let (_dir, _path, mut vault) = setup();
        for (title, url, tag) in [
            ("banana", "https://fruit.test", "Food"),
            ("Cherry", "https://other.test", "misc"),
            ("apple", "https://other.test", "misc"),
        ] {
            let mut entry = draft(title);
            entry.urls = vec![url.into()];
            entry.tags = vec![tag.into()];
            vault.add(entry).unwrap();
        }
        let titles = |query: &str| -> Vec<String> {
            vault
                .search(query)
                .iter()
                .map(|entry| entry.title.clone())
                .collect()
        };
        assert_eq!(titles(""), ["apple", "banana", "Cherry"]);
        assert_eq!(titles("  "), ["apple", "banana", "Cherry"]);
        assert_eq!(titles("CHER"), ["Cherry"]);
        assert_eq!(titles("apple-USER"), ["apple"]);
        assert_eq!(titles("FRUIT"), ["banana"]);
        assert_eq!(titles("food"), ["banana"]);
        assert!(titles("hunter2").is_empty());
        assert!(titles("private-notes").is_empty());
    }

    #[cfg(unix)]
    #[test]
    fn files_are_private_to_the_owner() {
        use std::os::unix::fs::PermissionsExt;

        let (_dir, path, mut vault) = setup();
        let mode = |path: &Path| fs::metadata(path).unwrap().permissions().mode() & 0o777;
        assert_eq!(mode(&path), 0o600);
        fs::set_permissions(&path, fs::Permissions::from_mode(0o644)).unwrap();
        vault.add(draft("x")).unwrap();
        assert_eq!(mode(&path), 0o600);
        assert_eq!(mode(&file::backup_path(&path)), 0o600);
    }

    #[cfg(unix)]
    #[test]
    fn saving_keeps_a_symbolic_link() {
        let (dir, path, _vault) = setup();
        let link = dir.path().join("link.loki");
        std::os::unix::fs::symlink(&path, &link).unwrap();
        let mut vault = open(&link).unwrap();
        vault.add(draft("x")).unwrap();
        assert!(fs::symlink_metadata(&link).unwrap().is_symlink());
        assert_eq!(open(&path).unwrap().entries().len(), 1);
    }
}
