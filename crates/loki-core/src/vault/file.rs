//! Reading and writing the vault file without ever leaving it half written.
//!
//! On Windows, virus scanners, indexers and sync tools hold files open for a
//! moment, often just after they were written, which makes other operations on
//! them fail. Every step here waits for that to pass, up to [`PATIENCE`].

use std::{
    ffi::OsString,
    fs::{self, File, OpenOptions},
    io::{self, Read, Write},
    path::{Path, PathBuf},
    thread,
    time::{Duration, Instant},
};

/// Larger files are neither read nor written.
pub(super) const MAX_FILE_BYTES: usize = 32 * 1024 * 1024;

/// The longest one step waits for another program to let go of a file.
const PATIENCE: Duration = Duration::from_secs(2);

/// Whether Windows may be refusing only because something else has the file.
fn is_transient(error: &io::Error) -> bool {
    // Access denied, sharing violation, lock violation, deletion pending, and
    // a file another program has mapped into memory.
    cfg!(windows) && matches!(error.raw_os_error(), Some(5 | 32 | 33 | 303 | 1224))
}

/// Refusals that waiting cannot cure.
fn is_permanent(target: &Path) -> bool {
    fs::metadata(target)
        .is_ok_and(|metadata| metadata.is_dir() || metadata.permissions().readonly())
}

/// Increasing pauses between attempts.
struct Backoff {
    started: Instant,
    pause: Duration,
}

impl Backoff {
    fn new() -> Self {
        Self {
            started: Instant::now(),
            pause: Duration::from_millis(5),
        }
    }

    /// Pauses and returns `true` if the failed operation is worth repeating.
    fn wait(&mut self, error: &io::Error) -> bool {
        if !is_transient(error) || self.started.elapsed() >= PATIENCE {
            return false;
        }
        thread::sleep(self.pause);
        self.pause = (self.pause * 2).min(Duration::from_millis(100));
        true
    }
}

fn retry<T>(mut operation: impl FnMut() -> io::Result<T>) -> io::Result<T> {
    let mut backoff = Backoff::new();
    loop {
        match operation() {
            Err(error) if backoff.wait(&error) => {}
            result => return result,
        }
    }
}

/// The whole file, or `None` if it is larger than [`MAX_FILE_BYTES`].
pub(super) fn read(path: &Path) -> io::Result<Option<Vec<u8>>> {
    retry(|| read_once(path))
}

fn read_once(path: &Path) -> io::Result<Option<Vec<u8>>> {
    // Checked before opening, because opening a named pipe would block.
    let metadata = fs::metadata(path)?;
    if !metadata.is_file() {
        return Err(io::Error::new(
            io::ErrorKind::InvalidInput,
            "the vault path is not a regular file",
        ));
    }
    if metadata.len() > MAX_FILE_BYTES as u64 {
        return Ok(None);
    }
    let mut bytes = Vec::with_capacity(metadata.len() as usize + 1);
    File::open(path)?
        .take(MAX_FILE_BYTES as u64 + 1)
        .read_to_end(&mut bytes)?;
    Ok((bytes.len() <= MAX_FILE_BYTES).then_some(bytes))
}

/// The file to replace when saving to `path`: the target if `path` is a
/// symbolic link, so that the link itself survives.
pub(super) fn resolve_link(path: &Path) -> io::Result<PathBuf> {
    if retry(|| fs::symlink_metadata(path))?
        .file_type()
        .is_symlink()
    {
        retry(|| fs::canonicalize(path))
    } else {
        Ok(path.to_path_buf())
    }
}

/// `<path>.bak`
pub(super) fn backup_path(path: &Path) -> PathBuf {
    let mut name = OsString::from(path);
    name.push(".bak");
    PathBuf::from(name)
}

fn parent_of(path: &Path) -> &Path {
    match path.parent() {
        Some(parent) if !parent.as_os_str().is_empty() => parent,
        _ => Path::new("."),
    }
}

pub(super) fn create_parent_dirs(path: &Path) -> io::Result<()> {
    let mut builder = fs::DirBuilder::new();
    builder.recursive(true);
    #[cfg(unix)]
    std::os::unix::fs::DirBuilderExt::mode(&mut builder, 0o700);
    retry(|| builder.create(parent_of(path)))
}

/// Creates a new file, readable only by the owner on Unix, and fills it.
/// Removes it again if it could not be written completely.
fn write_new(path: &Path, bytes: &[u8]) -> io::Result<()> {
    let mut options = OpenOptions::new();
    options.write(true).create_new(true);
    #[cfg(unix)]
    std::os::unix::fs::OpenOptionsExt::mode(&mut options, 0o600);
    let mut file = options.open(path)?;
    let written = (|| {
        // The umask may have removed more than intended.
        #[cfg(unix)]
        file.set_permissions(std::os::unix::fs::PermissionsExt::from_mode(0o600))?;
        file.write_all(bytes)?;
        file.sync_all()
    })();
    if written.is_err() {
        drop(file);
        let _ = fs::remove_file(path);
    }
    written
}

/// A complete, synced file beside its destination. Removed on drop unless it
/// was moved into place.
pub(super) struct Staged {
    temp: PathBuf,
    target: PathBuf,
}

impl Staged {
    pub(super) fn new(target: &Path, bytes: &[u8]) -> io::Result<Self> {
        let mut random = [0u8; 8];
        getrandom::fill(&mut random).map_err(|error| io::Error::other(error.to_string()))?;
        let mut name = OsString::from(".");
        name.push(target.file_name().unwrap_or_default());
        name.push(format!(".{:016x}.tmp", u64::from_le_bytes(random)));
        let temp = parent_of(target).join(name);
        retry(|| write_new(&temp, bytes))?;
        Ok(Self {
            temp,
            target: target.to_path_buf(),
        })
    }

    /// Atomically replaces the destination.
    pub(super) fn replace(self) -> io::Result<()> {
        self.replace_if(|| Ok::<_, io::Error>(()))
    }

    /// Like [`Staged::replace`], but `check` must pass before every attempt, so
    /// that waiting never widens the gap between checking and replacing.
    pub(super) fn replace_if<E: From<io::Error>>(
        self,
        mut check: impl FnMut() -> Result<(), E>,
    ) -> Result<(), E> {
        let mut backoff = Backoff::new();
        loop {
            check()?;
            match fs::rename(&self.temp, &self.target) {
                Ok(()) => break,
                Err(error) if !is_permanent(&self.target) && backoff.wait(&error) => {}
                Err(error) => return Err(error.into()),
            }
        }
        sync_parent(&self.target);
        Ok(())
    }

    /// Puts the file in place only if nothing is there yet, failing with
    /// `AlreadyExists` otherwise.
    pub(super) fn create(self) -> io::Result<()> {
        // Unlike a rename, a hard link never replaces an existing file.
        match retry(|| fs::hard_link(&self.temp, &self.target)) {
            Ok(()) => {}
            Err(error) if error.kind() == io::ErrorKind::AlreadyExists => return Err(error),
            // Some filesystems have no hard links. `create_new` still refuses
            // to overwrite, though a crash could leave a partial file.
            Err(_) => {
                let bytes = retry(|| fs::read(&self.temp))?;
                retry(|| write_new(&self.target, &bytes))?;
            }
        }
        sync_parent(&self.target);
        Ok(())
    }
}

impl Drop for Staged {
    fn drop(&mut self) {
        // Already gone after a successful rename.
        let _ = retry(|| fs::remove_file(&self.temp));
    }
}

#[cfg(all(test, windows))]
mod tests {
    use std::os::windows::fs::OpenOptionsExt;

    use tempfile::TempDir;

    use super::*;

    const SHARE_READ_WRITE: u32 = 1 | 2;

    /// Opens `path` without letting others rename or delete it, for a while.
    fn hold(path: &Path, time: Duration) -> thread::JoinHandle<()> {
        let file = OpenOptions::new()
            .read(true)
            .share_mode(SHARE_READ_WRITE)
            .open(path)
            .unwrap();
        thread::spawn(move || {
            thread::sleep(time);
            drop(file);
        })
    }

    #[test]
    fn replace_waits_for_the_staged_file_to_be_released() {
        let dir = TempDir::new().unwrap();
        let target = dir.path().join("target");
        fs::write(&target, b"old").unwrap();
        let staged = Staged::new(&target, b"new").unwrap();
        let holder = hold(&staged.temp, Duration::from_millis(600));
        staged.replace().unwrap();
        holder.join().unwrap();
        assert_eq!(fs::read(&target).unwrap(), b"new");
    }

    #[test]
    fn a_temporary_file_held_during_create_is_still_removed() {
        let dir = TempDir::new().unwrap();
        let target = dir.path().join("target");
        let staged = Staged::new(&target, b"new").unwrap();
        let temp = staged.temp.clone();
        let holder = hold(&temp, Duration::from_millis(600));
        staged.create().unwrap();
        holder.join().unwrap();
        assert!(!temp.exists());
        assert_eq!(fs::read(&target).unwrap(), b"new");
    }

    #[test]
    fn only_windows_sharing_errors_are_retried() {
        for code in [5, 32, 33, 303, 1224] {
            assert!(is_transient(&io::Error::from_raw_os_error(code)));
        }
        for code in [2, 3, 80, 112, 183] {
            assert!(!is_transient(&io::Error::from_raw_os_error(code)));
        }
    }
}

/// Makes the new directory entry durable. Failure is ignored: the file is
/// already in place, so reporting an error would be wrong.
fn sync_parent(path: &Path) {
    #[cfg(unix)]
    if let Ok(directory) = File::open(parent_of(path)) {
        let _ = directory.sync_all();
    }
    #[cfg(not(unix))]
    let _ = path;
}
