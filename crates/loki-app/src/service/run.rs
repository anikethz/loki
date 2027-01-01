//! `run_with_secret`: runs one native program, with no shell, and gives it the
//! password on standard input only.

use std::{
    ffi::{OsStr, OsString},
    fs::{self, File},
    io::{Read, Write},
    path::{Component, Path, PathBuf},
    process::{Child, Command, Stdio},
    sync::{Arc, Mutex, PoisonError, mpsc},
    thread,
    time::{Duration, Instant},
};

use loki_core::{Secret, protocol::RunOutput};
use zeroize::{Zeroize, Zeroizing};

use super::handler::is_deceptive;
use crate::session::ApprovalAction;

const MAX_ARGS: usize = 128;
/// All arguments together; a prompt longer than this cannot be reviewed.
const MAX_COMMAND_BYTES: usize = 8 * 1024;
const MAX_LINKS: usize = 32;
/// Returned instead of the output when the password was in it. Replacing only
/// the password would confirm a guess: run a list of words through `sort` and
/// see which line comes back masked.
pub const WITHHELD: &str = "[Loki withheld the output because it contained the password]";
const NOT_LOCAL: &str =
    "only files on this computer's own drives can be used, not network or device paths";

#[derive(Clone, Copy)]
pub struct Limits {
    pub time: Duration,
    /// Standard output and standard error together.
    pub output: usize,
}

pub const LIMITS: Limits = Limits {
    time: Duration::from_secs(60),
    output: 64 * 1024,
};

/// A checked command. What the user approves is exactly these fields.
pub struct Prepared {
    pub program: PathBuf,
    pub args: Vec<String>,
    pub cwd: PathBuf,
    /// Detects (on Windows, prevents) the program being swapped meanwhile.
    identity: Identity,
}

impl Prepared {
    pub fn approval(&self) -> ApprovalAction {
        ApprovalAction::RunCommand {
            program: self.program.clone(),
            args: self.args.clone(),
            cwd: self.cwd.clone(),
        }
    }
}

fn check_text(text: &str) -> Result<(), String> {
    if text.chars().any(is_deceptive) {
        return Err(
            "the program, arguments and folder must not contain control or invisible characters"
                .into(),
        );
    }
    Ok(())
}

/// Resolves and checks a command before the user is asked about it.
pub fn prepare(program: &str, args: Vec<String>, cwd: &str) -> Result<Prepared, String> {
    check_text(program)?;
    check_text(cwd)?;
    args.iter().try_for_each(|a| check_text(a))?;
    let size: usize = args.iter().map(String::len).sum();
    if args.len() > MAX_ARGS || size > MAX_COMMAND_BYTES {
        return Err("too many or too long arguments".into());
    }
    // Before the filesystem is touched: merely looking at a network path
    // connects to it, and sends the user's credentials along.
    if starts_with_two_separators(program) || starts_with_two_separators(cwd) {
        return Err(NOT_LOCAL.into());
    }
    if !Path::new(cwd).is_absolute() {
        return Err("the working folder must be an absolute path".into());
    }
    check_local(cwd)?;
    let absolute = Path::new(program).is_absolute();
    if absolute {
        check_local(program)?;
    }

    let cwd = local_path(Path::new(cwd)).map_err(|e| format!("the working folder: {e}"))?;
    if !cwd.is_dir() {
        return Err("the working folder is not a folder".into());
    }
    let program = if absolute {
        local_path(Path::new(program)).map_err(|e| format!("the program: {e}"))?
    } else {
        let search = std::env::var_os("PATH").unwrap_or_default();
        find(program, &search)?
    };
    // A link's target could carry characters the request did not.
    check_text(&program.to_string_lossy())?;
    check_text(&cwd.to_string_lossy())?;
    let identity = check_native(&program)?;
    Ok(Prepared {
        program,
        args,
        cwd,
        identity,
    })
}

fn starts_with_two_separators(path: &str) -> bool {
    matches!(path.as_bytes(), [b'/' | b'\\', b'/' | b'\\', ..])
}

/// Judges a path by its text and, on Windows, the kind of drive it is on.
fn check_local(path: &str) -> Result<(), String> {
    if starts_with_two_separators(path) {
        return Err(NOT_LOCAL.into());
    }
    #[cfg(windows)]
    check_drive(path)?;
    Ok(())
}

/// Only `X:\...` on a drive that is not a network share, with no alternate
/// stream and no device name such as `NUL` in it.
#[cfg(windows)]
fn check_drive(path: &str) -> Result<(), String> {
    use windows_sys::Win32::Storage::FileSystem::GetDriveTypeW;
    const DRIVE_REMOTE: u32 = 4;

    let [letter, b':', b'/' | b'\\', ..] = *path.as_bytes() else {
        return Err("give a path that starts with a drive letter".into());
    };
    if !letter.is_ascii_alphabetic() || path[2..].contains(':') {
        return Err(NOT_LOCAL.into());
    }
    let device = path[3..].split(['/', '\\']).any(|part| {
        let stem = part.split('.').next().unwrap_or_default().trim_end();
        let stem = stem.to_ascii_uppercase();
        matches!(stem.as_str(), "CON" | "PRN" | "AUX" | "NUL")
            || (stem.len() == 4
                && (stem.starts_with("COM") || stem.starts_with("LPT"))
                && stem.ends_with(|c: char| c.is_ascii_digit()))
    });
    let root = [u16::from(letter), u16::from(b':'), u16::from(b'\\'), 0];
    // SAFETY: the string ends in NUL.
    if device || unsafe { GetDriveTypeW(root.as_ptr()) } == DRIVE_REMOTE {
        return Err(NOT_LOCAL.into());
    }
    Ok(())
}

/// `\\?\C:\...` and `\??\C:\...` without the prefix; anything else unchanged.
fn without_verbatim(path: &str) -> &str {
    path.strip_prefix(r"\\?\")
        .or_else(|| path.strip_prefix(r"\??\"))
        .filter(|rest| rest.as_bytes().get(1) == Some(&b':'))
        .unwrap_or(path)
}

/// The first part of `path` that is a link or junction, and what follows it.
fn first_link(path: &Path) -> Result<Option<(PathBuf, PathBuf)>, String> {
    let mut prefix = PathBuf::new();
    let mut parts = path.components();
    while let Some(part) = parts.next() {
        prefix.push(part);
        if matches!(part, Component::Prefix(_) | Component::RootDir) {
            continue;
        }
        // Does not follow the last part, and the earlier ones are not links.
        let metadata = fs::symlink_metadata(&prefix).map_err(|_| "it does not exist")?;
        if metadata.file_type().is_symlink() {
            return Ok(Some((prefix, parts.as_path().to_owned())));
        }
    }
    Ok(None)
}

/// Removes `.` and `..` by the text alone.
fn normalized(path: &Path) -> PathBuf {
    let mut clean = PathBuf::new();
    for part in path.components() {
        match part {
            Component::CurDir => {}
            Component::ParentDir => {
                clean.pop();
            }
            part => clean.push(part),
        }
    }
    clean
}

/// The canonical form of an existing local path. Unlike `fs::canonicalize`, it
/// sees where each link leads before following it, so that a link to another
/// machine is refused rather than visited.
fn local_path(path: &Path) -> Result<PathBuf, String> {
    let mut path = path.to_owned();
    for _ in 0..MAX_LINKS {
        check_local(path.to_str().ok_or("it is not valid Unicode")?)?;
        let Some((link, rest)) = first_link(&path)? else {
            let full = canonical(&path).map_err(|_| "it could not be opened")?;
            check_local(without_verbatim(
                full.to_str().ok_or("it is not valid Unicode")?,
            ))?;
            return Ok(full);
        };
        let target = fs::read_link(&link).map_err(|_| "a link in it could not be read")?;
        let target = without_verbatim(target.to_str().ok_or("it is not valid Unicode")?);
        // What is left of a device or network form after the prefix is gone.
        if starts_with_two_separators(target) || target.starts_with(r"\??\") {
            return Err(NOT_LOCAL.into());
        }
        let mut next = match link.parent() {
            // `join` keeps an absolute target as it is.
            Some(parent) => parent.join(target),
            None => PathBuf::from(target),
        };
        if !rest.as_os_str().is_empty() {
            next.push(rest);
        }
        path = normalized(&next);
    }
    Err("it goes through too many links".into())
}

/// The canonical path, without Windows' `\\?\` prefix where it means the same.
fn canonical(path: &Path) -> std::io::Result<PathBuf> {
    let full = fs::canonicalize(path)?;
    #[cfg(windows)]
    if let Some(short) = full.to_str().map(without_verbatim).map(PathBuf::from)
        && short != full
        && fs::canonicalize(&short).is_ok_and(|again| again == full)
    {
        return Ok(short);
    }
    Ok(full)
}

/// A bare name looked up in the local, absolute entries of `search`, which is
/// the value of `PATH`. The working directory is never searched.
fn find(program: &str, search: &OsStr) -> Result<PathBuf, String> {
    let separators: &[char] = if cfg!(windows) {
        &['/', '\\', ':']
    } else {
        &['/']
    };
    if program.is_empty() || program == "." || program == ".." || program.contains(separators) {
        return Err("give the program as an absolute path or a bare name".into());
    }
    let name = if cfg!(windows) {
        let extension = Path::new(program)
            .extension()
            .and_then(|e| e.to_str())
            .map(str::to_ascii_lowercase);
        match extension.as_deref() {
            Some("exe") => program.to_owned(),
            Some("com" | "bat" | "cmd" | "ps1" | "vbs" | "js" | "msi") => {
                return Err(NOT_NATIVE.into());
            }
            // `python3.11` is `python3.11.exe`.
            _ => format!("{program}.exe"),
        }
    } else {
        program.to_owned()
    };
    std::env::split_paths(search)
        .filter(|dir| dir.is_absolute() && dir.to_str().is_some_and(|d| check_local(d).is_ok()))
        .filter_map(|dir| local_path(&dir.join(&name)).ok())
        .find(|found| found.is_file() && is_executable(found))
        .ok_or_else(|| "the program was not found on PATH".to_owned())
}

/// The variables a program needs in order to run. Anything else, such as
/// `PYTHONPATH`, `OPENSSL_CONF` or `LD_PRELOAD`, could make it load someone
/// else's code, and the environment may have been chosen by an AI client.
const KEPT_VARIABLES: &[&str] = if cfg!(windows) {
    &[
        "ALLUSERSPROFILE",
        "APPDATA",
        "COMMONPROGRAMFILES",
        "COMMONPROGRAMFILES(X86)",
        "COMMONPROGRAMW6432",
        "COMPUTERNAME",
        "HOMEDRIVE",
        "HOMEPATH",
        "LOCALAPPDATA",
        "NUMBER_OF_PROCESSORS",
        "OS",
        "PATHEXT",
        "PROCESSOR_ARCHITECTURE",
        "PROGRAMDATA",
        "PROGRAMFILES",
        "PROGRAMFILES(X86)",
        "PROGRAMW6432",
        "PUBLIC",
        "SYSTEMDRIVE",
        "SYSTEMROOT",
        "TEMP",
        "TMP",
        "USERDOMAIN",
        "USERNAME",
        "USERPROFILE",
        "WINDIR",
    ]
} else {
    &[
        "HOME",
        "LANG",
        "LANGUAGE",
        "LOGNAME",
        "TMPDIR",
        "TZ",
        "USER",
        "__CF_USER_TEXT_ENCODING",
    ]
};

fn clean_environment(
    variables: impl Iterator<Item = (OsString, OsString)>,
) -> impl Iterator<Item = (OsString, OsString)> {
    variables.filter_map(|(key, value)| {
        let name = key.to_str()?;
        // Windows ignores the case of names.
        let name = if cfg!(windows) {
            name.to_ascii_uppercase()
        } else {
            name.to_owned()
        };
        if name == "PATH" {
            let local = std::env::split_paths(&value).filter(|dir| {
                dir.is_absolute() && dir.to_str().is_some_and(|d| check_local(d).is_ok())
            });
            return Some((key, std::env::join_paths(local).ok()?));
        }
        let keep =
            KEPT_VARIABLES.contains(&name.as_str()) || (!cfg!(windows) && name.starts_with("LC_"));
        keep.then_some((key, value))
    })
}

#[cfg(unix)]
fn is_executable(path: &Path) -> bool {
    use std::os::unix::fs::PermissionsExt;
    fs::metadata(path).is_ok_and(|m| m.permissions().mode() & 0o111 != 0)
}

#[cfg(not(unix))]
fn is_executable(_: &Path) -> bool {
    true
}

const NOT_NATIVE: &str = "only native programs (.exe files on Windows) can be run; scripts and batch \
     files need a shell or interpreter";

/// Refuses anything that an interpreter would read: by extension on Windows,
/// and everywhere by the file's first bytes.
fn check_native(program: &Path) -> Result<Identity, String> {
    // Only `.exe`: the standard library appends it to any other name, and would
    // then run a different file from the one shown.
    #[cfg(windows)]
    if !program
        .extension()
        .is_some_and(|e| e.eq_ignore_ascii_case("exe"))
    {
        return Err(NOT_NATIVE.into());
    }
    if !program.is_file() || !is_executable(program) {
        return Err("the program is not an executable file".into());
    }
    let (identity, mut file) =
        Identity::open(program).map_err(|_| "the program could not be opened".to_owned())?;
    let mut magic = [0u8; 4];
    file.read_exact(&mut magic)
        .map_err(|_| NOT_NATIVE.to_owned())?;
    let native = if cfg!(windows) {
        magic.starts_with(b"MZ")
    } else if cfg!(target_os = "macos") {
        matches!(
            u32::from_be_bytes(magic),
            0xfeed_face | 0xfeed_facf | 0xcefa_edfe | 0xcffa_edfe | 0xcafe_babe | 0xcafe_babf
        )
    } else {
        magic == *b"\x7fELF"
    };
    if native {
        Ok(identity)
    } else {
        Err(NOT_NATIVE.into())
    }
}

/// On Windows, a handle that lets others read the file but not write, rename or
/// delete it, held until the program has started.
#[cfg(windows)]
struct Identity {
    _held: File,
}

#[cfg(windows)]
impl Identity {
    fn open(path: &Path) -> std::io::Result<(Self, File)> {
        use std::os::windows::fs::OpenOptionsExt;
        const FILE_SHARE_READ: u32 = 1;
        let held = File::options()
            .read(true)
            .share_mode(FILE_SHARE_READ)
            .open(path)?;
        let reader = held.try_clone()?;
        Ok((Self { _held: held }, reader))
    }

    fn still(&self, _: &Path) -> bool {
        true
    }
}

/// On Unix, the file's identity and change times, compared again before it runs.
#[cfg(unix)]
struct Identity([i64; 7]);

#[cfg(unix)]
impl Identity {
    fn of(path: &Path) -> std::io::Result<Self> {
        use std::os::unix::fs::MetadataExt;
        let m = fs::metadata(path)?;
        Ok(Self([
            m.dev() as i64,
            m.ino() as i64,
            m.size() as i64,
            m.mtime(),
            m.mtime_nsec(),
            m.ctime(),
            m.ctime_nsec(),
        ]))
    }

    fn open(path: &Path) -> std::io::Result<(Self, File)> {
        Ok((Self::of(path)?, File::open(path)?))
    }

    fn still(&self, path: &Path) -> bool {
        Self::of(path).is_ok_and(|now| now.0 == self.0)
    }
}

/// The program and anything it starts.
struct Tree {
    #[cfg(windows)]
    job: windows_sys::Win32::Foundation::HANDLE,
    #[cfg(windows)]
    process: windows_sys::Win32::Foundation::HANDLE,
    #[cfg(unix)]
    group: i32,
}

#[cfg(windows)]
impl Tree {
    fn of(child: &Child) -> Self {
        use std::os::windows::io::AsRawHandle;
        use windows_sys::Win32::System::JobObjects::{
            AssignProcessToJobObject, CreateJobObjectW, JOB_OBJECT_LIMIT_KILL_ON_JOB_CLOSE,
            JOBOBJECT_EXTENDED_LIMIT_INFORMATION, JobObjectExtendedLimitInformation,
            SetInformationJobObject,
        };
        let process = child.as_raw_handle();
        // SAFETY: the information structure is plain data, valid when zeroed,
        // and every pointer and handle is valid for its call.
        let job = unsafe {
            let job = CreateJobObjectW(std::ptr::null(), std::ptr::null());
            if !job.is_null() {
                let mut limits: JOBOBJECT_EXTENDED_LIMIT_INFORMATION = std::mem::zeroed();
                limits.BasicLimitInformation.LimitFlags = JOB_OBJECT_LIMIT_KILL_ON_JOB_CLOSE;
                SetInformationJobObject(
                    job,
                    JobObjectExtendedLimitInformation,
                    (&raw const limits).cast(),
                    size_of_val(&limits) as u32,
                );
                AssignProcessToJobObject(job, process);
            }
            job
        };
        Self { job, process }
    }

    /// Only while the `Child` is still alive, which keeps its handle open.
    fn kill(&self) {
        use windows_sys::Win32::System::{
            JobObjects::TerminateJobObject, Threading::TerminateProcess,
        };
        // SAFETY: both handles are open (or the job is null, which fails).
        unsafe {
            TerminateJobObject(self.job, 1);
            TerminateProcess(self.process, 1);
        }
    }
}

#[cfg(windows)]
impl Drop for Tree {
    fn drop(&mut self) {
        // Closing the job also ends anything left running in it.
        if !self.job.is_null() {
            // SAFETY: the handle is ours and closed once.
            unsafe {
                windows_sys::Win32::Foundation::CloseHandle(self.job);
            }
        }
    }
}

#[cfg(unix)]
impl Tree {
    fn of(child: &Child) -> Self {
        Self {
            group: child.id() as i32,
        }
    }

    fn kill(&self) {
        // SAFETY: takes no pointers. The group was created for this child.
        unsafe {
            libc::kill(-self.group, libc::SIGKILL);
        }
    }
}

#[cfg(unix)]
impl Drop for Tree {
    fn drop(&mut self) {
        self.kill();
    }
}

/// One form of the password, ready for searching a stream of bytes
/// (Knuth-Morris-Pratt).
struct Pattern {
    bytes: Zeroizing<Vec<u8>>,
    /// Where to resume after a mismatch.
    back: Vec<usize>,
}

impl Pattern {
    fn new(bytes: Vec<u8>) -> Self {
        let bytes = Zeroizing::new(bytes);
        let mut back = vec![0; bytes.len()];
        let mut matched = 0;
        for i in 1..bytes.len() {
            while matched > 0 && bytes[i] != bytes[matched] {
                matched = back[matched - 1];
            }
            if bytes[i] == bytes[matched] {
                matched += 1;
            }
            back[i] = matched;
        }
        Self { bytes, back }
    }

    /// Takes the next byte; true when the whole pattern has just been seen.
    fn advance(&self, matched: &mut usize, byte: u8) -> bool {
        while *matched > 0 && self.bytes[*matched] != byte {
            *matched = self.back[*matched - 1];
        }
        if self.bytes[*matched] == byte {
            *matched += 1;
        }
        if *matched == self.bytes.len() {
            *matched = self.back[*matched - 1];
            return true;
        }
        false
    }
}

/// Every character outside ASCII as `\uxxxx`, as some JSON writers do.
fn ascii_escaped(text: &str, upper: bool) -> String {
    let mut escaped = String::new();
    for c in text.chars() {
        if c.is_ascii() {
            escaped.push(c);
            continue;
        }
        for unit in c.encode_utf16(&mut [0; 2]) {
            escaped.push_str(&if upper {
                format!("\\u{unit:04X}")
            } else {
                format!("\\u{unit:04x}")
            });
        }
    }
    escaped
}

/// The ways a program might print the password: as it is or JSON-escaped, in
/// UTF-8 or UTF-16.
fn patterns(password: &str) -> Vec<Pattern> {
    let mut texts = vec![Zeroizing::new(password.to_owned())];
    // A program reading one line sees only the first.
    if let Some(line) = password.lines().next()
        && line.len() >= 4
    {
        texts.push(Zeroizing::new(line.to_owned()));
    }
    if let Ok(quoted) = serde_json::to_string(password).map(Zeroizing::new) {
        let json = &quoted[1..quoted.len() - 1];
        for form in [json.to_owned(), json.replace('/', "\\/")] {
            for upper in [false, true] {
                texts.push(Zeroizing::new(ascii_escaped(&form, upper)));
            }
            texts.push(Zeroizing::new(form));
        }
    }
    let mut forms: Vec<Zeroizing<Vec<u8>>> = Vec::new();
    for text in &texts {
        for form in [
            text.as_bytes().to_vec(),
            text.encode_utf16().flat_map(u16::to_le_bytes).collect(),
            text.encode_utf16().flat_map(u16::to_be_bytes).collect(),
        ] {
            let form = Zeroizing::new(form);
            if !form.is_empty() && !forms.contains(&form) {
                forms.push(form);
            }
        }
    }
    forms
        .into_iter()
        .map(|f| Pattern::new(f.to_vec()))
        .collect()
}

#[derive(Default)]
struct Captured {
    bytes: Vec<u8>,
    /// Some output was thrown away.
    cut: bool,
    /// The password was somewhere in the output, kept or not.
    found: bool,
    /// The output so far ends with the start of the password.
    partial: bool,
}

/// Reads a pipe to its end, keeping the first `limit` bytes, so that the
/// program never blocks on a full pipe. All of it is searched.
fn capture(
    mut pipe: impl Read + Send + 'static,
    limit: usize,
    patterns: Arc<Vec<Pattern>>,
    done: mpsc::Sender<()>,
) -> Arc<Mutex<Captured>> {
    let captured = Arc::new(Mutex::new(Captured::default()));
    let shared = Arc::clone(&captured);
    thread::spawn(move || {
        let mut chunk = Zeroizing::new(vec![0u8; 8 * 1024]);
        let mut matched = vec![0; patterns.len()];
        loop {
            match pipe.read(&mut chunk) {
                Ok(0) => break,
                Ok(read) => {
                    let mut found = false;
                    for (pattern, matched) in patterns.iter().zip(&mut matched) {
                        for byte in &chunk[..read] {
                            found |= pattern.advance(matched, *byte);
                        }
                    }
                    let mut captured = shared.lock().unwrap_or_else(PoisonError::into_inner);
                    captured.found |= found;
                    captured.partial = matched.iter().any(|m| *m > 0);
                    let keep = read.min(limit - captured.bytes.len());
                    captured.bytes.extend_from_slice(&chunk[..keep]);
                    captured.cut |= keep < read;
                }
                Err(e) if e.kind() == std::io::ErrorKind::Interrupted => {}
                Err(_) => break,
            }
        }
        let _ = done.send(());
    });
    captured
}

/// What one pipe gave: its text, whether it was cut, and whether all of the
/// output must be withheld. `incomplete` means the program was stopped, so it
/// may have been stopped partway through writing the password.
fn take(captured: &Mutex<Captured>, incomplete: bool) -> (String, bool, bool) {
    let mut captured = captured.lock().unwrap_or_else(PoisonError::into_inner);
    let reveals = captured.found || (incomplete && captured.partial);
    let text = String::from_utf8_lossy(&captured.bytes).into_owned();
    captured.bytes.zeroize();
    (text, captured.cut, reveals)
}

/// Shortens `text` to at most `limit` bytes; true if anything was removed.
fn truncate(text: &mut String, limit: usize) -> bool {
    if text.len() <= limit {
        return false;
    }
    let mut end = limit;
    while !text.is_char_boundary(end) {
        end -= 1;
    }
    text.truncate(end);
    true
}

impl Prepared {
    pub fn execute(self, password: &Secret, limits: Limits) -> Result<RunOutput, String> {
        if !self.identity.still(&self.program) {
            return Err("the program changed after it was approved".into());
        }
        let mut command = Command::new(&self.program);
        command
            .args(&self.args)
            .current_dir(&self.cwd)
            .env_clear()
            .envs(clean_environment(std::env::vars_os()))
            .stdin(Stdio::piped())
            .stdout(Stdio::piped())
            .stderr(Stdio::piped());
        #[cfg(windows)]
        {
            use std::os::windows::process::CommandExt;
            use windows_sys::Win32::System::Threading::CREATE_NO_WINDOW;
            command.creation_flags(CREATE_NO_WINDOW);
        }
        #[cfg(unix)]
        {
            use std::os::unix::process::CommandExt;
            command.process_group(0);
        }
        let mut child = command
            .spawn()
            .map_err(|e| format!("could not start the program: {e}"))?;
        // The program is running: let it be replaced again.
        #[cfg(windows)]
        drop(self.identity);
        let tree = Tree::of(&child);

        if let Some(mut stdin) = child.stdin.take() {
            let mut line = Zeroizing::new(Vec::with_capacity(password.expose().len() + 1));
            line.extend_from_slice(password.expose().as_bytes());
            line.push(b'\n');
            // A program that does not read it must not stall us.
            thread::spawn(move || {
                let _ = stdin.write_all(&line);
            });
        }
        let (done, finished) = mpsc::channel();
        let (Some(stdout), Some(stderr)) = (child.stdout.take(), child.stderr.take()) else {
            tree.kill();
            return Err("could not read the program's output".into());
        };
        let patterns = Arc::new(patterns(password.expose()));
        let stdout = capture(stdout, limits.output, Arc::clone(&patterns), done.clone());
        let stderr = capture(stderr, limits.output, patterns, done);

        let (exited, wait) = mpsc::channel();
        thread::spawn(move || {
            let status = child.wait();
            // The child goes back with its status, so its handle outlives any
            // attempt to kill it.
            let _ = exited.send((status, child));
        });
        let mut timed_out = false;
        let ended = match wait.recv_timeout(limits.time) {
            Ok(ended) => Some(ended),
            Err(_) => {
                timed_out = true;
                tree.kill();
                wait.recv_timeout(Duration::from_secs(5)).ok()
            }
        };

        // Something the program started may still hold the pipes open.
        let mut open = 2;
        let mut deadline = Instant::now() + Duration::from_secs(2);
        let mut killed = false;
        while open > 0 {
            match finished.recv_timeout(deadline.saturating_duration_since(Instant::now())) {
                Ok(()) => open -= 1,
                Err(mpsc::RecvTimeoutError::Timeout) if !killed => {
                    tree.kill();
                    killed = true;
                    deadline = Instant::now() + Duration::from_secs(1);
                }
                Err(_) => break,
            }
        }

        let incomplete = timed_out || open > 0;
        let (mut stdout, stdout_cut, stdout_reveals) = take(&stdout, incomplete);
        let (mut stderr, stderr_cut, stderr_reveals) = take(&stderr, incomplete);
        let mut truncated = stdout_cut || stderr_cut;
        if stdout_reveals || stderr_reveals {
            stdout.zeroize();
            stderr.zeroize();
            stderr.push_str(WITHHELD);
            truncated = false;
        }
        truncated |= truncate(&mut stdout, limits.output);
        truncated |= truncate(&mut stderr, limits.output - stdout.len());

        let exit_code = match &ended {
            Some((Ok(status), _)) if !timed_out => status.code(),
            _ => None,
        };
        Ok(RunOutput {
            exit_code,
            stdout,
            stderr,
            timed_out,
            truncated,
        })
    }
}

#[cfg(test)]
mod tests {
    use super::*;

    /// A native program that copies its input or a named file to its output.
    fn echo_program() -> &'static str {
        if cfg!(windows) { "sort" } else { "cat" }
    }

    fn sleep_command() -> (&'static str, Vec<String>) {
        if cfg!(windows) {
            ("ping", vec!["-n".into(), "30".into(), "127.0.0.1".into()])
        } else {
            ("sleep", vec!["30".into()])
        }
    }

    fn here() -> String {
        std::env::temp_dir().to_string_lossy().into_owned()
    }

    fn run(program: &str, args: Vec<String>, cwd: &str, limits: Limits) -> RunOutput {
        prepare(program, args, cwd)
            .unwrap()
            .execute(&Secret::new("s3cret-Pa55word"), limits)
            .unwrap()
    }

    #[test]
    fn password_arrives_on_stdin_and_an_echo_is_withheld() {
        let output = run(echo_program(), Vec::new(), &here(), LIMITS);
        assert_eq!(output.exit_code, Some(0));
        // It echoed the password, so nothing it wrote comes back.
        assert_eq!(
            (output.stdout.as_str(), output.stderr.as_str()),
            ("", WITHHELD)
        );
        assert!(!output.timed_out && !output.truncated);
    }

    #[test]
    fn a_word_list_learns_nothing_about_which_word_matched() {
        let dir = tempfile::tempdir().unwrap();
        let cwd = dir.path().to_string_lossy().into_owned();
        let mut words: String = (0..3000).map(|n| format!("{n:04}\n")).collect();
        // The password sits far beyond what is kept, too.
        words += &"filler line\n".repeat(8000);
        words += "s3cret-Pa55word\n";
        fs::write(dir.path().join("list.txt"), words).unwrap();
        let output = run(echo_program(), vec!["list.txt".into()], &cwd, LIMITS);
        assert!(!output.stdout.contains("s3cret"));
        assert_eq!(output.stderr, WITHHELD);
        assert!(output.stdout.is_empty() && !output.truncated);
    }

    #[test]
    fn finds_the_password_however_it_is_written() {
        let password = "a\"b/c\u{e9}-pw";
        let patterns = patterns(password);
        let found = |output: &[u8]| {
            patterns.iter().any(|p| {
                let mut matched = 0;
                output.iter().any(|b| p.advance(&mut matched, *b))
            })
        };
        let utf16: Vec<u8> = password.encode_utf16().flat_map(u16::to_le_bytes).collect();
        for form in [
            password.as_bytes().to_vec(),
            utf16,
            serde_json::to_vec(password).unwrap(),
            br#"{"p":"a\"b\/c\u00e9-pw"}"#.to_vec(),
            br#"a\"b/c\u00E9-pw"#.to_vec(),
        ] {
            assert!(found(&form), "{}", String::from_utf8_lossy(&form));
        }
        assert!(!found(b"a\"b/c-pw"));
        // Matches that overlap a failed start are not missed.
        let pattern = Pattern::new(b"aab".to_vec());
        let mut matched = 0;
        assert!(b"aaab".iter().any(|b| pattern.advance(&mut matched, *b)));
    }

    #[test]
    fn network_and_device_paths_are_refused_unvisited() {
        let dir = tempfile::tempdir().unwrap();
        let cwd = dir.path().to_string_lossy().into_owned();
        for path in [
            r"\\127.0.0.1\pipe\x",
            "//127.0.0.1/share/x.exe",
            r"\/server\share",
            r"\\.\pipe\x",
            r"\\?\UNC\server\share\x.exe",
            r"\\?\C:\Windows",
        ] {
            let refused = |r: Result<Prepared, String>| r.err().unwrap() == NOT_LOCAL;
            assert!(refused(prepare(echo_program(), Vec::new(), path)), "{path}");
            assert!(refused(prepare(path, Vec::new(), &cwd)), "{path}");
        }
        #[cfg(windows)]
        for path in [r"\Windows", r"C:\Windows\NUL", r"C:\x\a.txt:s.exe"] {
            assert!(prepare(path, Vec::new(), &cwd).is_err(), "{path}");
        }
        // Network entries of PATH are not searched.
        let search = OsString::from(r"\\127.0.0.1\share");
        assert!(find("sort", &search).is_err());
    }

    #[test]
    fn links_are_followed_only_to_local_places() {
        let dir = tempfile::tempdir().unwrap();
        let real = dir.path().join("real");
        fs::create_dir(&real).unwrap();
        let link = dir.path().join("link");
        #[cfg(windows)]
        {
            // A junction needs no special right.
            let made = Command::new("cmd")
                .args(["/c", "mklink", "/J"])
                .args([&link, &real])
                .stdout(Stdio::null())
                .status()
                .unwrap();
            assert!(made.success());
        }
        #[cfg(unix)]
        std::os::unix::fs::symlink(&real, &link).unwrap();
        assert_eq!(local_path(&link).unwrap(), local_path(&real).unwrap());

        let remote = dir.path().join("remote");
        #[cfg(windows)]
        let made = std::os::windows::fs::symlink_dir(r"\\127.0.0.1\share", &remote);
        #[cfg(unix)]
        let made = std::os::unix::fs::symlink("//127.0.0.1/share", &remote);
        // Windows needs developer mode for this one.
        if made.is_ok() {
            assert_eq!(local_path(&remote).unwrap_err(), NOT_LOCAL);
            assert_eq!(local_path(&remote.join("x")).unwrap_err(), NOT_LOCAL);
        }
    }

    #[cfg(windows)]
    #[test]
    fn only_the_exe_that_was_shown_can_run() {
        let dir = tempfile::tempdir().unwrap();
        let cwd = dir.path().to_string_lossy().into_owned();
        let system = PathBuf::from(std::env::var_os("SystemRoot").unwrap()).join("System32");
        fs::copy(system.join("sort.exe"), dir.path().join("tool.com")).unwrap();
        fs::copy(system.join("whoami.exe"), dir.path().join("tool.com.exe")).unwrap();
        let com = dir.path().join("tool.com").to_string_lossy().into_owned();
        assert!(prepare(&com, Vec::new(), &cwd).is_err());
        assert!(find("tool.com", dir.path().as_os_str()).is_err());
    }

    #[test]
    fn the_environment_is_cut_down() {
        let given = [
            "PATH",
            "PYTHONPATH",
            "OPENSSL_CONF",
            "LD_PRELOAD",
            "DYLD_INSERT_LIBRARIES",
            "LOKI_DATA_DIR",
            if cfg!(windows) { "SystemRoot" } else { "HOME" },
        ];
        let here = std::env::temp_dir();
        let path = std::env::join_paths([here.as_path(), Path::new("relative")]).unwrap();
        let kept: Vec<_> = clean_environment(given.iter().map(|name| {
            let value = if *name == "PATH" {
                path.clone()
            } else {
                "x".into()
            };
            (OsString::from(name), value)
        }))
        .collect();
        let names: Vec<_> = kept.iter().map(|(k, _)| k.to_str().unwrap()).collect();
        assert_eq!(names, ["PATH", given[6]]);
        assert_eq!(kept[0].1, here.as_os_str());
    }

    #[test]
    fn arguments_are_plain_text() {
        let dir = tempfile::tempdir().unwrap();
        let name = "a & echo pwned %PATH% $(id).txt";
        fs::write(dir.path().join(name), "file contents").unwrap();
        let output = run(
            echo_program(),
            vec![name.into()],
            &dir.path().to_string_lossy(),
            LIMITS,
        );
        assert_eq!(output.stdout.trim_end(), "file contents");
    }

    #[test]
    fn output_is_capped_without_blocking() {
        let dir = tempfile::tempdir().unwrap();
        let line = "x".repeat(99) + "\n";
        fs::write(dir.path().join("big.txt"), line.repeat(20_000)).unwrap();
        let output = run(
            echo_program(),
            vec!["big.txt".into()],
            &dir.path().to_string_lossy(),
            LIMITS,
        );
        assert!(output.truncated);
        assert!(output.stdout.len() + output.stderr.len() <= LIMITS.output);
        assert!(output.stdout.len() > LIMITS.output - 100);
        assert_eq!(output.exit_code, Some(0));
    }

    #[test]
    fn slow_programs_are_killed() {
        let (program, args) = sleep_command();
        let started = Instant::now();
        let limits = Limits {
            time: Duration::from_millis(500),
            ..LIMITS
        };
        let output = run(program, args, &here(), limits);
        assert!(output.timed_out);
        assert_eq!(output.exit_code, None);
        assert!(started.elapsed() < Duration::from_secs(10));
    }

    #[test]
    fn refuses_scripts_relative_paths_and_hidden_characters() {
        let dir = tempfile::tempdir().unwrap();
        let cwd = dir.path().to_string_lossy().into_owned();
        for name in ["x.bat", "x.cmd", "x.ps1", "x.sh", "x.exe"] {
            let path = dir.path().join(name);
            fs::write(&path, "#!/bin/sh\necho hi\n").unwrap();
            #[cfg(unix)]
            {
                use std::os::unix::fs::PermissionsExt;
                fs::set_permissions(&path, fs::Permissions::from_mode(0o755)).unwrap();
            }
            let path = path.to_string_lossy().into_owned();
            assert!(prepare(&path, Vec::new(), &cwd).is_err(), "{name}");
            // Never looked up in the working folder.
            assert!(prepare(name, Vec::new(), &cwd).is_err(), "bare {name}");
        }
        assert!(prepare("./x.exe", Vec::new(), &cwd).is_err());
        assert!(prepare(echo_program(), Vec::new(), "relative").is_err());
        assert!(prepare(echo_program(), vec!["a\nb".into()], &cwd).is_err());
        assert!(prepare(echo_program(), vec!["a\u{202e}b".into()], &cwd).is_err());
        let found = prepare(echo_program(), Vec::new(), &cwd).unwrap();
        assert!(found.program.is_absolute());
    }
}
