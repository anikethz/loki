//! Applies the access rules to one request.

use std::{
    cell::Cell,
    collections::VecDeque,
    io,
    sync::{
        Arc, Mutex, PoisonError,
        atomic::{AtomicBool, Ordering},
    },
    time::{Duration, Instant},
};

use loki_core::{
    Entry, EntryDraft, PairedBrowser, Permissions, Secret, Tool, Vault, VaultError,
    generator::{self, GeneratorOptions},
    matching,
    policy::needs_approval,
    protocol::{ClientKind, CreateFields, ErrorCode, Request, Response, UpdateFields},
};
use sha2::{Digest, Sha256};
use subtle::ConstantTimeEq;
use url::Url;
use uuid::Uuid;
use zeroize::Zeroizing;

use super::run;
use crate::{
    clipboard,
    session::{ApprovalAction, ApprovalRequest, Outcome, Session, UiEvent},
};

const MAX_NAME_CHARS: usize = 80;
const MAX_PAIRED_BROWSERS: usize = 32;
// Longer values or lists could push a change out of sight in a prompt, or
// flood the vault.
const MAX_TITLE_CHARS: usize = 256;
const MAX_USERNAME_CHARS: usize = 256;
const MAX_URL_CHARS: usize = 2048;
const MAX_URLS: usize = 32;
const MAX_TAG_CHARS: usize = 64;
const MAX_TAGS: usize = 32;
const MAX_NOTES_CHARS: usize = 10_000;
const MAX_PASSWORD_CHARS: usize = 1024;
const MAX_SHOWN_CHARS: usize = 200;
// New entries need no approval, so their number is limited.
const CREATES_PER_MINUTE: usize = 20;
const CREATES_PER_HOUR: usize = 200;

// Clients cannot make the entries larger than this in all, so that they cannot
// fill the vault and stop the user saving to it.
const MAX_ENTRY_BYTES: usize = 8 * 1024 * 1024;
// What an entry takes besides its texts: names, ID, times and setting.
const ENTRY_OVERHEAD_BYTES: usize = 256;

const DENIED: &str = "the request was denied";
const PAIRING_REFUSED: &str =
    "to pair, choose \"Pair a browser\" in Loki's Settings and type the code shown there";

/// Who is connected, as it described itself.
pub struct Client<'a> {
    pub kind: ClientKind,
    pub name: String,
    /// False once the client has gone, after which nothing may be done for it.
    waiting: &'a dyn Fn() -> bool,
    /// Whether the request being handled has put a prompt on screen.
    prompted: Cell<bool>,
}

fn still_connected() -> bool {
    true
}

impl Client<'static> {
    pub fn new(kind: ClientKind, name: &str) -> Self {
        Self {
            kind,
            name: clean_name(name),
            waiting: &still_connected,
            prompted: Cell::new(false),
        }
    }
}

impl<'a> Client<'a> {
    /// Ties the client's requests to its connection.
    pub fn while_waiting<'b>(self, waiting: &'b dyn Fn() -> bool) -> Client<'b> {
        Client {
            kind: self.kind,
            name: self.name,
            waiting,
            prompted: self.prompted,
        }
    }

    fn still_waiting(&self) -> Result<(), Failure> {
        if (self.waiting)() {
            Ok(())
        } else {
            Err(cancelled())
        }
    }
}

/// Characters that can hide or reorder text in a prompt. The zero-width joiners
/// are left alone: several scripts and emoji need them.
pub fn is_deceptive(c: char) -> bool {
    c.is_control()
        || matches!(c,
            '\u{00AD}' | '\u{061C}' | '\u{180E}' | '\u{200B}' | '\u{200E}' | '\u{200F}'
            | '\u{2028}'..='\u{202E}' | '\u{2060}'..='\u{206F}' | '\u{FEFF}'
            | '\u{FFF9}'..='\u{FFFB}' | '\u{E0000}'..='\u{E007F}')
}

/// One readable line: deceptive characters become visible escapes.
fn visible(text: &str) -> String {
    text.chars()
        .map(|c| {
            if is_deceptive(c) {
                c.escape_unicode().to_string()
            } else {
                c.to_string()
            }
        })
        .collect()
}

/// `text` made visible and cut to a length that keeps a prompt readable.
fn shortened(text: &str) -> String {
    let length = text.chars().count();
    if length <= MAX_SHOWN_CHARS {
        return visible(text);
    }
    let start: String = text.chars().take(MAX_SHOWN_CHARS).collect();
    format!("{}... ({length} characters)", visible(&start))
}

fn clean_name(name: &str) -> String {
    let clean: String = name
        .chars()
        .filter(|c| !is_deceptive(*c))
        .take(MAX_NAME_CHARS)
        .collect();
    match clean.trim() {
        "" => "unknown client".into(),
        trimmed => trimmed.into(),
    }
}

struct Failure {
    code: ErrorCode,
    message: String,
    /// What the activity log says, if not what `code` implies.
    label: Option<&'static str>,
}

fn failure(code: ErrorCode, message: impl Into<String>) -> Failure {
    Failure {
        code,
        message: message.into(),
        label: None,
    }
}

fn cancelled() -> Failure {
    Failure {
        label: Some("cancelled"),
        ..failure(ErrorCode::Denied, "the client went away")
    }
}

fn not_found() -> Failure {
    failure(ErrorCode::NotFound, "no such entry")
}

fn vault_failure(error: VaultError) -> Failure {
    let code = match error {
        VaultError::ChangedOnDisk => ErrorCode::ChangedOnDisk,
        VaultError::EntryNotFound => ErrorCode::NotFound,
        VaultError::Invalid(_) => ErrorCode::Invalid,
        _ => ErrorCode::Internal,
    };
    failure(code, error.to_string())
}

fn unchanged(a: &Entry, b: &Entry) -> bool {
    a.summary() == b.summary()
        && a.password == b.password
        && a.notes == b.notes
        && a.updated_at == b.updated_at
}

fn code_label(code: ErrorCode) -> &'static str {
    match code {
        ErrorCode::Locked => "locked",
        ErrorCode::Denied => "denied",
        ErrorCode::TimedOut => "timed out",
        ErrorCode::NotFound => "not found",
        ErrorCode::NotPaired => "not paired",
        ErrorCode::Invalid => "invalid request",
        ErrorCode::ChangedOnDisk => "vault changed on disk",
        ErrorCode::Internal => "failed",
    }
}

fn hex(bytes: &[u8]) -> String {
    bytes.iter().map(|b| format!("{b:02x}")).collect()
}

pub struct Handler {
    pub session: Arc<Session>,
    /// Replaced in tests, which must not touch the real clipboard.
    pub copy: fn(&Secret) -> Result<(), String>,
    /// Set while a pairing prompt is up: there is never more than one.
    pairing: AtomicBool,
    /// When entries were created in the last hour.
    created: Mutex<VecDeque<Instant>>,
}

impl Handler {
    pub fn new(session: Arc<Session>) -> Self {
        Self {
            session,
            copy: |secret| clipboard::copy_secret(secret).map_err(|e| e.to_string()),
            pairing: AtomicBool::new(false),
            created: Mutex::new(VecDeque::new()),
        }
    }

    pub fn handle(&self, client: &Client, request: Request) -> Response {
        // What goes in the activity log; left empty for requests not worth it.
        let mut activity = String::new();
        // Requests that release or change something when they succeed.
        let consequential = matches!(
            request,
            Request::GetPassword { .. }
                | Request::CopyPassword { .. }
                | Request::RunWithSecret { .. }
                | Request::CreateEntry(_)
                | Request::UpdateEntry(_)
                | Request::DeleteEntry { .. }
                | Request::BrowserPair { .. }
                | Request::BrowserFill { .. }
                | Request::BrowserSave { .. }
        );
        client.prompted.set(false);
        let result = if allowed(client.kind, &request) {
            self.dispatch(client, request, &mut activity)
        } else {
            Err(failure(
                ErrorCode::Denied,
                "this kind of client cannot make that request",
            ))
        };
        if let Some((end, _)) = activity.char_indices().nth(MAX_SHOWN_CHARS) {
            activity.truncate(end);
        }
        if !activity.is_empty() {
            let outcome = match &result {
                Ok(_) => "ok",
                Err(e) => e.label.unwrap_or_else(|| code_label(e.code)),
            };
            let name = client.name.as_str();
            // Everything else is kept apart, so that no number of failing
            // requests can push what matters out of the log.
            if client.prompted.get() || (consequential && result.is_ok()) {
                self.session.record_activity(name, activity, outcome);
            } else {
                self.session
                    .record_routine_activity(name, activity, outcome);
            }
        }
        result.unwrap_or_else(|e| Response::Error {
            code: e.code,
            message: e.message,
        })
    }

    /// Brings up the unlock window.
    fn locked(&self) -> Failure {
        self.session.notify(UiEvent::Show);
        failure(ErrorCode::Locked, "Loki is locked")
    }

    fn vault<T>(&self, f: impl FnOnce(&mut Vault) -> T) -> Result<T, Failure> {
        self.session.with_vault(f).ok_or_else(|| self.locked())
    }

    fn entry(&self, id: Uuid) -> Result<Entry, Failure> {
        self.vault(|v| v.get(id).cloned())?.ok_or_else(not_found)
    }

    fn approve(
        &self,
        client: &Client,
        entry: Option<&Entry>,
        action: ApprovalAction,
    ) -> Result<(), Failure> {
        self.approve_as(client, &client.name, entry, action)
    }

    fn approve_as(
        &self,
        client: &Client,
        shown_name: &str,
        entry: Option<&Entry>,
        action: ApprovalAction,
    ) -> Result<(), Failure> {
        let request = ApprovalRequest {
            client: client.kind,
            client_name: shown_name.to_owned(),
            entry: entry.map(Entry::summary),
            action,
        };
        // The session only asks after the client once the prompt is up.
        let waiting = || {
            client.prompted.set(true);
            (client.waiting)()
        };
        match self.session.request_approval_while(request, &waiting) {
            Outcome::Approved => Ok(()),
            outcome => Err(unapproved(outcome)),
        }
    }

    /// Runs `f` only if the entry is still exactly as it was when `seen` was
    /// read, which is what the user was asked about.
    fn if_unchanged<T>(
        &self,
        seen: &Entry,
        f: impl FnOnce(&mut Vault, &Entry) -> Result<T, Failure>,
    ) -> Result<T, Failure> {
        self.vault(|v| {
            let current = v.get(seen.id).cloned().ok_or_else(not_found)?;
            if !unchanged(seen, &current) {
                return Err(failure(
                    ErrorCode::Invalid,
                    "the entry changed while waiting for approval; try again",
                ));
            }
            f(v, &current)
        })?
    }

    /// The password of an entry, after asking if its setting calls for it.
    fn password_for(
        &self,
        client: &Client,
        entry: &Entry,
        tool: Tool,
        action: ApprovalAction,
    ) -> Result<Secret, Failure> {
        if !needs_approval(tool, entry.access) {
            return Ok(entry.password.clone());
        }
        self.approve(client, Some(entry), action)?;
        self.if_unchanged(entry, |_, current| Ok(current.password.clone()))
    }

    fn dispatch(
        &self,
        client: &Client,
        request: Request,
        activity: &mut String,
    ) -> Result<Response, Failure> {
        match request {
            Request::Hello { .. } => Err(failure(ErrorCode::Invalid, "already said hello")),
            Request::Status => {
                if client.kind == ClientKind::Mcp {
                    *activity = "check status".into();
                }
                let entry_count = self.session.with_vault(|v| v.entries().len());
                Ok(Response::Status {
                    locked: entry_count.is_none(),
                    vault_exists: self.session.vault_exists(),
                    entry_count,
                })
            }
            Request::ShowWindow => {
                self.session.notify(UiEvent::Show);
                Ok(Response::Ok)
            }
            Request::Search { query } => {
                *activity = "search entries".into();
                let entries =
                    self.vault(|v| v.search(&query).into_iter().map(Entry::summary).collect())?;
                Ok(Response::Entries { entries })
            }
            Request::GetEntry { id } => {
                *activity = "get entry".into();
                let entry = self.entry(id)?;
                *activity = format!("get entry {}", visible(&entry.title));
                Ok(Response::Entry {
                    entry: entry.summary(),
                })
            }
            Request::GetPassword { id } => {
                *activity = "get password".into();
                let entry = self.entry(id)?;
                *activity = format!("get password for {}", visible(&entry.title));
                let action = ApprovalAction::RevealPassword;
                let password = self.password_for(client, &entry, Tool::GetPassword, action)?;
                Ok(Response::Password { password })
            }
            Request::CopyPassword { id } => {
                *activity = "copy password".into();
                let entry = self.entry(id)?;
                *activity = format!("copy password for {}", visible(&entry.title));
                let action = ApprovalAction::CopyPassword;
                let password = self.password_for(client, &entry, Tool::CopyPassword, action)?;
                client.still_waiting()?;
                (self.copy)(&password)
                    .map_err(|e| failure(ErrorCode::Internal, format!("could not copy: {e}")))?;
                Ok(Response::Ok)
            }
            Request::RunWithSecret {
                id,
                program,
                args,
                cwd,
            } => {
                *activity = "run a program".into();
                let entry = self.entry(id)?;
                *activity = format!("run a program with {}", visible(&entry.title));
                let command = run::prepare(&program, args, &cwd)
                    .map_err(|e| failure(ErrorCode::Invalid, e))?;
                *activity = format!(
                    "run {} with {}",
                    command.program.display(),
                    visible(&entry.title)
                );
                let action = command.approval();
                let password = self.password_for(client, &entry, Tool::RunWithSecret, action)?;
                client.still_waiting()?;
                let output = command
                    .execute(&password, run::LIMITS)
                    .map_err(|e| failure(ErrorCode::Internal, e))?;
                Ok(Response::RunResult(output))
            }
            Request::CreateEntry(fields) => {
                // The title is not logged until it is known to hold no password.
                *activity = "create entry".into();
                self.create(fields, activity)
            }
            Request::UpdateEntry(fields) => {
                *activity = "update entry".into();
                let entry = self.entry(fields.id)?;
                *activity = format!("update entry {}", visible(&entry.title));
                self.update(client, &entry, fields)
            }
            Request::DeleteEntry { id } => {
                *activity = "delete entry".into();
                let entry = self.entry(id)?;
                *activity = format!("delete entry {}", visible(&entry.title));
                if needs_approval(Tool::DeleteEntry, entry.access) {
                    self.approve(client, Some(&entry), ApprovalAction::DeleteEntry)?;
                }
                self.if_unchanged(&entry, |v, _| {
                    client.still_waiting()?;
                    v.delete(id).map_err(vault_failure)
                })?;
                self.session.notify(UiEvent::StateChanged);
                Ok(Response::Ok)
            }
            Request::BrowserPair { name, code } => {
                let name = clean_name(&name);
                *activity = format!("pair browser {name}");
                self.pair(client, name, &code)
            }
            Request::BrowserLogins { token, url } => {
                *activity = match Url::parse(&url).ok().as_ref().and_then(Url::host_str) {
                    Some(host) => format!("find logins for {host}"),
                    None => "find logins".into(),
                };
                self.check_paired(&token)?;
                let entries = self.vault(|v| {
                    v.entries()
                        .iter()
                        .filter(|e| entry_matches(e, &url))
                        .map(Entry::summary)
                        .collect()
                })?;
                Ok(Response::Entries { entries })
            }
            Request::BrowserFill { token, id, url } => {
                *activity = "fill a login".into();
                self.check_paired(&token)?;
                let entry = self.entry(id)?;
                if !entry_matches(&entry, &url) {
                    return Err(failure(
                        ErrorCode::NotFound,
                        "that entry is not for this site",
                    ));
                }
                *activity = format!("fill {}", visible(&entry.title));
                // Filling a login counts as using Loki.
                self.session.touch();
                Ok(Response::Fill {
                    username: entry.username.clone(),
                    password: entry.password.clone(),
                })
            }
            Request::BrowserCheck {
                token,
                url,
                username,
                password,
            } => {
                let found = self.login(&token, &url, &username, &password)?;
                Ok(Response::SaveState {
                    save: !found.saved,
                    existing: found.existing.iter().map(Entry::summary).collect(),
                })
            }
            Request::BrowserSave {
                token,
                url,
                username,
                password,
                update,
            } => {
                let found = self.login(&token, &url, &username, &password)?;
                self.save(client, found, username, password, update, activity)
            }
        }
    }

    /// What is saved already for a login typed in the browser.
    fn login(
        &self,
        token: &Secret,
        url: &str,
        username: &str,
        password: &Secret,
    ) -> Result<TypedLogin, Failure> {
        // Signing in while Loki is locked must not keep raising its window.
        if self.session.is_locked() {
            return Err(failure(ErrorCode::Locked, "Loki is locked"));
        }
        self.check_paired(token)?;
        let (origin, host) = web_origin(url)
            .ok_or_else(|| failure(ErrorCode::Invalid, "only web logins can be saved"))?;
        if password.is_empty() {
            return Err(failure(ErrorCode::Invalid, "the password is empty"));
        }
        check_fields(
            Some(&host),
            Some(username),
            std::slice::from_ref(&origin),
            &[],
            None,
            Some(password),
        )?;
        let readable = [username.to_owned(), origin.clone(), host.clone()];
        refuse_password_in(readable.iter(), password)?;

        self.vault(|v| {
            let existing: Vec<Entry> = v
                .entries()
                .iter()
                // A change-password form often shows no username.
                .filter(|e| username.is_empty() || e.username == username)
                .filter(|e| entry_matches(e, url))
                .cloned()
                .collect();
            TypedLogin {
                saved: existing.iter().any(|e| e.password == *password),
                origin,
                host,
                existing,
            }
        })
    }

    /// Keeps a login the user chose to save in the extension.
    fn save(
        &self,
        client: &Client,
        found: TypedLogin,
        username: String,
        password: Secret,
        update: Option<Uuid>,
        activity: &mut String,
    ) -> Result<Response, Failure> {
        if found.saved {
            return Ok(Response::Ok);
        }
        *activity = format!("save login for {}", found.host);
        // No prompt is shown here, so the number of changes is limited.
        match update {
            None => {
                let draft = EntryDraft {
                    title: found.host,
                    username,
                    password,
                    urls: vec![found.origin],
                    notes: String::new(),
                    tags: Vec::new(),
                    access: Permissions::default(),
                };
                let size = draft_bytes(&draft);
                self.vault(|v| {
                    client.still_waiting()?;
                    check_room(v.entries(), 0, size)?;
                    self.count_new_entry()?;
                    v.add(draft).map_err(vault_failure)
                })??;
            }
            Some(id) => {
                let seen = found
                    .existing
                    .iter()
                    .find(|e| e.id == id)
                    .ok_or_else(not_found)?;
                *activity = format!("update password of {}", visible(&seen.title));
                self.if_unchanged(seen, |v, current| {
                    client.still_waiting()?;
                    self.count_new_entry()?;
                    let draft = EntryDraft {
                        title: current.title.clone(),
                        username: current.username.clone(),
                        password,
                        urls: current.urls.clone(),
                        notes: current.notes.clone(),
                        tags: current.tags.clone(),
                        access: current.access,
                    };
                    v.update(id, draft).map_err(vault_failure)
                })?;
            }
        }
        self.session.notify(UiEvent::StateChanged);
        Ok(Response::Ok)
    }

    fn create(&self, fields: CreateFields, activity: &mut String) -> Result<Response, Failure> {
        // Report a locked vault before complaining about the fields.
        self.vault(|_| ())?;
        let password = match (fields.password, fields.generate) {
            (Some(password), None) => password,
            (None, Some(options)) => generate(&options)?,
            _ => {
                return Err(failure(
                    ErrorCode::Invalid,
                    "give exactly one of password and generate",
                ));
            }
        };
        check_fields(
            Some(&fields.title),
            Some(&fields.username),
            &fields.urls,
            &fields.tags,
            Some(&fields.notes),
            Some(&password),
        )?;
        fields.urls.iter().try_for_each(|u| check_url(u))?;
        let hosts: Vec<String> = fields.urls.iter().filter_map(|u| host_of(u)).collect();
        let shown = [&fields.title, &fields.username]
            .into_iter()
            .chain(&fields.urls)
            .chain(&hosts)
            .chain(&fields.tags);
        refuse_password_in(shown, &password)?;
        *activity = format!("create entry {}", visible(&fields.title));
        let draft = EntryDraft {
            title: fields.title,
            username: fields.username,
            password,
            urls: fields.urls,
            notes: fields.notes,
            tags: fields.tags,
            access: Permissions::default(),
        };
        let size = draft_bytes(&draft);
        let id = self.vault(|v| {
            check_room(v.entries(), 0, size)?;
            self.count_new_entry()?;
            v.add(draft).map_err(vault_failure)
        })??;
        self.session.notify(UiEvent::StateChanged);
        Ok(Response::Created { id })
    }

    fn count_new_entry(&self) -> Result<(), Failure> {
        let now = Instant::now();
        let mut times = self.created.lock().unwrap_or_else(PoisonError::into_inner);
        let age = |time: &Instant| now.saturating_duration_since(*time);
        while times
            .front()
            .is_some_and(|t| age(t) >= Duration::from_secs(3600))
        {
            times.pop_front();
        }
        let last_minute = times
            .iter()
            .filter(|t| age(t) < Duration::from_secs(60))
            .count();
        if last_minute >= CREATES_PER_MINUTE || times.len() >= CREATES_PER_HOUR {
            return Err(failure(
                ErrorCode::Denied,
                "too many new entries; try again later",
            ));
        }
        times.push_back(now);
        Ok(())
    }

    fn update(
        &self,
        client: &Client,
        entry: &Entry,
        fields: UpdateFields,
    ) -> Result<Response, Failure> {
        let (password, password_note) = match (fields.password, fields.generate) {
            (None, None) => (None, None),
            (Some(password), None) => (
                Some(password),
                Some("Password: replaced with one supplied by the client".to_owned()),
            ),
            (None, Some(options)) => (
                Some(generate(&options)?),
                Some(format!(
                    "Password: replaced with a newly generated one ({} characters)",
                    options.length
                )),
            ),
            (Some(_), Some(_)) => {
                return Err(failure(
                    ErrorCode::Invalid,
                    "give at most one of password and generate",
                ));
            }
        };
        if fields.title.as_ref().is_some_and(|t| t.trim().is_empty()) {
            return Err(failure(ErrorCode::Invalid, "the title must not be blank"));
        }
        check_fields(
            fields.title.as_deref(),
            fields.username.as_deref(),
            fields.urls.as_deref().unwrap_or_default(),
            fields.tags.as_deref().unwrap_or_default(),
            fields.notes.as_deref(),
            password.as_ref(),
        )?;
        // What the request would newly put where it can be read without asking.
        let added_urls: Vec<&String> = fields
            .urls
            .iter()
            .flatten()
            .filter(|u| !entry.urls.contains(u))
            .collect();
        added_urls.iter().try_for_each(|u| check_url(u))?;
        // A host can spell the password in a way the URL's text does not.
        let added_hosts: Vec<String> = added_urls.iter().filter_map(|u| host_of(u)).collect();
        let shown: Vec<&String> = fields
            .title
            .iter()
            .filter(|t| **t != entry.title)
            .chain(fields.username.iter().filter(|u| **u != entry.username))
            .chain(added_urls)
            .chain(&added_hosts)
            .chain(
                fields
                    .tags
                    .iter()
                    .flatten()
                    .filter(|t| !entry.tags.contains(t)),
            )
            .collect();
        // A new password must not be anywhere it can be read, including what the
        // entry already holds. Clients can read all of that, so refusing at
        // once tells them nothing.
        if let Some(password) = &password {
            let urls = fields.urls.as_ref().unwrap_or(&entry.urls);
            let hosts: Vec<String> = urls.iter().filter_map(|u| host_of(u)).collect();
            let readable = [
                fields.title.as_ref().unwrap_or(&entry.title),
                fields.username.as_ref().unwrap_or(&entry.username),
            ]
            .into_iter()
            .chain(urls)
            .chain(&hosts)
            .chain(fields.tags.as_ref().unwrap_or(&entry.tags));
            refuse_password_in(readable, password)?;
        }
        // Refusing at once would tell a client, without asking anyone, whether
        // its guess at the current password was right. So the user is asked,
        // even if updates are allowed, and the answer is the same as a refusal
        // by the user.
        let holds_current = shown.iter().any(|t| holds(t, &entry.password));

        let draft = EntryDraft {
            title: fields.title.unwrap_or_else(|| entry.title.clone()),
            username: fields.username.unwrap_or_else(|| entry.username.clone()),
            password: password.unwrap_or_else(|| entry.password.clone()),
            urls: fields.urls.unwrap_or_else(|| entry.urls.clone()),
            notes: fields.notes.unwrap_or_else(|| entry.notes.clone()),
            tags: fields.tags.unwrap_or_else(|| entry.tags.clone()),
            access: entry.access,
        };
        // Refused before the user is asked, and again when saving.
        let (before, after) = (entry_bytes(entry), draft_bytes(&draft));
        self.vault(|v| check_room(v.entries(), before, after))??;
        if holds_current || needs_approval(Tool::UpdateEntry, entry.access) {
            let changes = if holds_current {
                vec![
                    "A new URL, title, username or tag contains this entry's password. \
                     Loki will change nothing, whatever you answer."
                        .to_owned(),
                ]
            } else {
                describe_changes(entry, &draft, password_note)
            };
            self.approve(client, Some(entry), ApprovalAction::UpdateEntry { changes })?;
        }
        if holds_current {
            return Err(Failure {
                label: Some("refused"),
                ..failure(ErrorCode::Denied, DENIED)
            });
        }
        self.if_unchanged(entry, |v, _| {
            client.still_waiting()?;
            check_room(v.entries(), before, after)?;
            v.update(entry.id, draft).map_err(vault_failure)
        })?;
        self.session.notify(UiEvent::StateChanged);
        Ok(Response::Ok)
    }

    /// Only with the one-time code the app is showing, so that no program can
    /// raise this prompt or pass itself off as the browser the user is holding.
    /// The prompt names the browser as the request does: the native host's own
    /// greeting cannot tell browsers apart.
    fn pair(&self, client: &Client, name: String, code: &str) -> Result<Response, Failure> {
        self.vault(|_| ())?;
        // Checked first: an attempt made meanwhile must not use up the code.
        if self.pairing.swap(true, Ordering::SeqCst) {
            return Err(failure(
                ErrorCode::Invalid,
                "another browser is waiting to be paired",
            ));
        }
        let _only = Lowered(&self.pairing);
        if !self.session.redeem_pairing_code(code.trim()) {
            return Err(failure(ErrorCode::Invalid, PAIRING_REFUSED));
        }
        self.approve_as(client, &name, None, ApprovalAction::PairBrowser)?;
        client.still_waiting()?;
        let mut random = Zeroizing::new([0u8; 32]);
        getrandom::fill(random.as_mut_slice())
            .map_err(|_| failure(ErrorCode::Internal, "no random data is available"))?;
        let token = Secret::new(hex(random.as_slice()));
        let browser = PairedBrowser {
            id: Uuid::from_bytes(random_id()?),
            name,
            token_sha256: Sha256::digest(token.expose()).into(),
            created_at: std::time::SystemTime::now()
                .duration_since(std::time::UNIX_EPOCH)
                .map_or(0, |d| d.as_secs()),
        };
        self.vault(|v| {
            let mut settings = v.settings().clone();
            settings.paired_browsers.push(browser);
            let excess = settings
                .paired_browsers
                .len()
                .saturating_sub(MAX_PAIRED_BROWSERS);
            settings.paired_browsers.drain(..excess);
            v.set_settings(settings)
        })?
        .map_err(vault_failure)?;
        self.session.notify(UiEvent::StateChanged);
        Ok(Response::Paired { token })
    }

    fn check_paired(&self, token: &Secret) -> Result<(), Failure> {
        let hash: [u8; 32] = Sha256::digest(token.expose()).into();
        let known = self.vault(|v| {
            v.settings()
                .paired_browsers
                .iter()
                .fold(subtle::Choice::from(0), |found, browser| {
                    found | browser.token_sha256.ct_eq(&hash)
                })
        })?;
        if bool::from(known) {
            Ok(())
        } else {
            Err(failure(
                ErrorCode::NotPaired,
                "this browser is not paired with Loki",
            ))
        }
    }
}

/// Clears a flag when dropped.
struct Lowered<'a>(&'a AtomicBool);

impl Drop for Lowered<'_> {
    fn drop(&mut self) {
        self.0.store(false, Ordering::SeqCst);
    }
}

/// The native host and a second copy of the app need only a few requests.
fn allowed(kind: ClientKind, request: &Request) -> bool {
    match kind {
        ClientKind::Mcp => true,
        ClientKind::Browser => matches!(
            request,
            Request::Status
                | Request::ShowWindow
                | Request::BrowserPair { .. }
                | Request::BrowserLogins { .. }
                | Request::BrowserFill { .. }
                | Request::BrowserCheck { .. }
                | Request::BrowserSave { .. }
        ),
        ClientKind::App => matches!(request, Request::Status | Request::ShowWindow),
    }
}

/// A typed login beside what the vault holds for its site.
struct TypedLogin {
    origin: String,
    host: String,
    /// An entry already has this password.
    saved: bool,
    existing: Vec<Entry>,
}

/// Why a prompt did not end in approval.
fn unapproved(outcome: Outcome) -> Failure {
    match outcome {
        Outcome::Cancelled => cancelled(),
        Outcome::TimedOut => failure(ErrorCode::TimedOut, "nobody answered the prompt in time"),
        // Locked while waiting: the user did that, so leave the window be.
        Outcome::Locked => failure(ErrorCode::Locked, "Loki was locked"),
        Outcome::Denied | Outcome::Approved => failure(ErrorCode::Denied, DENIED),
    }
}

/// The origin and host of a web page, or `None` for anything else.
fn web_origin(url: &str) -> Option<(String, String)> {
    let parsed = Url::parse(url).ok()?;
    if !matches!(parsed.scheme(), "http" | "https")
        || !parsed.username().is_empty()
        || parsed.password().is_some()
    {
        return None;
    }
    let host = parsed.host_str()?.to_owned();
    Some((parsed.origin().ascii_serialization(), host))
}

fn entry_matches(entry: &Entry, page: &str) -> bool {
    entry
        .urls
        .iter()
        .any(|saved| matching::matches(page, saved))
}

fn random_id() -> Result<[u8; 16], Failure> {
    let mut bytes = [0u8; 16];
    getrandom::fill(&mut bytes)
        .map_err(|_| failure(ErrorCode::Internal, "no random data is available"))?;
    // Version 4, RFC 4122 variant.
    bytes[6] = (bytes[6] & 0x0f) | 0x40;
    bytes[8] = (bytes[8] & 0x3f) | 0x80;
    Ok(bytes)
}

fn generate(options: &GeneratorOptions) -> Result<Secret, Failure> {
    generator::generate(options).map_err(|e| failure(ErrorCode::Invalid, e.to_string()))
}

/// The length of `value` as the vault stores it, without keeping a copy.
fn json_bytes(value: &impl serde::Serialize) -> usize {
    struct Count(usize);
    impl io::Write for Count {
        fn write(&mut self, bytes: &[u8]) -> io::Result<usize> {
            self.0 += bytes.len();
            Ok(bytes.len())
        }
        fn flush(&mut self) -> io::Result<()> {
            Ok(())
        }
    }
    let mut count = Count(0);
    // What cannot be measured counts as too large.
    serde_json::to_writer(&mut count, value).map_or(usize::MAX, |()| count.0)
}

/// The size of an entry for the client limit. The password is counted at a
/// fixed size: counting its real length would let a client that fills the vault
/// learn it from which changes are refused.
fn texts_bytes(
    title: &str,
    username: &str,
    urls: &[String],
    notes: &str,
    tags: &[String],
) -> usize {
    json_bytes(&(title, username, urls, notes, tags))
        .saturating_add(ENTRY_OVERHEAD_BYTES + MAX_PASSWORD_CHARS)
}

fn entry_bytes(e: &Entry) -> usize {
    texts_bytes(&e.title, &e.username, &e.urls, &e.notes, &e.tags)
}

fn draft_bytes(e: &EntryDraft) -> usize {
    texts_bytes(&e.title, &e.username, &e.urls, &e.notes, &e.tags)
}

/// Refuses a client's change if an entry of `before` bytes (0 for a new one)
/// growing to `after` would take the entries past the limit.
fn check_room(entries: &[Entry], before: usize, after: usize) -> Result<(), Failure> {
    if after <= before {
        return Ok(());
    }
    let total = entries
        .iter()
        .map(entry_bytes)
        .fold(after - before, usize::saturating_add);
    if total > MAX_ENTRY_BYTES {
        return Err(failure(
            ErrorCode::Invalid,
            "the vault is too large for a client to add more to it",
        ));
    }
    Ok(())
}

/// Checks sizes, and the text that later prompts will show.
fn check_fields(
    title: Option<&str>,
    username: Option<&str>,
    urls: &[String],
    tags: &[String],
    notes: Option<&str>,
    password: Option<&Secret>,
) -> Result<(), Failure> {
    let longer = |text: &str, limit: usize| text.chars().count() > limit;
    let too_long = if urls.len() > MAX_URLS || urls.iter().any(|u| longer(u, MAX_URL_CHARS)) {
        Some("too many or too long URLs")
    } else if tags.len() > MAX_TAGS || tags.iter().any(|t| longer(t, MAX_TAG_CHARS)) {
        Some("too many or too long tags")
    } else if title.is_some_and(|t| longer(t, MAX_TITLE_CHARS)) {
        Some("the title is too long")
    } else if username.is_some_and(|u| longer(u, MAX_USERNAME_CHARS)) {
        Some("the username is too long")
    } else if notes.is_some_and(|n| longer(n, MAX_NOTES_CHARS)) {
        Some("the notes are too long")
    } else if password.is_some_and(|p| longer(p.expose(), MAX_PASSWORD_CHARS)) {
        Some("the password is too long")
    } else {
        None
    };
    if let Some(message) = too_long {
        return Err(failure(ErrorCode::Invalid, message));
    }
    let mut texts = title
        .into_iter()
        .chain(username)
        .chain(urls.iter().chain(tags).map(String::as_str));
    if texts.any(|text| text.chars().any(is_deceptive)) {
        return Err(failure(
            ErrorCode::Invalid,
            "only notes may contain line breaks, control or invisible characters",
        ));
    }
    Ok(())
}

/// Whether the text starts with `scheme://`, as URL matching decides it.
fn has_scheme(text: &str) -> bool {
    text.split_once("://").is_some_and(|(scheme, _)| {
        scheme.starts_with(|c: char| c.is_ascii_alphabetic())
            && scheme
                .chars()
                .all(|c| c.is_ascii_alphanumeric() || matches!(c, '+' | '-' | '.'))
    })
}

/// Refuses the two ways of making one address look like another.
fn check_url(url: &str) -> Result<(), Failure> {
    let url = url.trim();
    let rest = match url.split_once("://") {
        Some((_, rest)) if has_scheme(url) => rest,
        _ => url,
    };
    let authority = rest.trim_start_matches('/').split(['/', '?', '#']).next();
    if url.contains('\\') || authority.is_some_and(|a| a.contains('@')) {
        return Err(failure(
            ErrorCode::Invalid,
            "URLs must not contain backslashes or a user name before the host",
        ));
    }
    Ok(())
}

/// A saved URL as matching reads it.
fn parse_saved(saved: &str) -> Option<Url> {
    let saved = saved.trim();
    if has_scheme(saved) {
        Url::parse(saved).ok()
    } else {
        Url::parse(&format!("https://{saved}")).ok()
    }
}

fn host_of(saved: &str) -> Option<String> {
    parse_saved(saved)?.host_str().map(str::to_owned)
}

/// The host a saved URL fills on, in the ASCII form that is matched, so that
/// look-alike letters show.
fn fills_on(saved: &str) -> String {
    let saved = saved.trim();
    let host = parse_saved(saved)
        .filter(|u| matching::matches(u.as_str(), saved))
        .and_then(|u| {
            let host = u.host_str()?;
            Some(match u.port() {
                Some(port) => format!("fills on {host}:{port}"),
                None => format!("fills on {host}"),
            })
        });
    host.unwrap_or_else(|| "never fills".into())
}

/// Whether `text` gives the password away. Very short passwords appear in
/// ordinary words, so those count only when they are the whole text.
fn holds(text: &str, password: &Secret) -> bool {
    let password = Zeroizing::new(password.expose().to_lowercase());
    let text = Zeroizing::new(text.to_lowercase());
    if password.chars().count() >= 4 {
        text.contains(password.as_str())
    } else {
        *text == *password
    }
}

fn refuse_password_in<'a>(
    mut texts: impl Iterator<Item = &'a String>,
    password: &Secret,
) -> Result<(), Failure> {
    if texts.any(|text| holds(text, password)) {
        return Err(failure(
            ErrorCode::Invalid,
            "a URL, title, username or tag must not contain the password",
        ));
    }
    Ok(())
}

/// One line per change for the approval prompt, the ones that decide where the
/// password can go first. No password appears in it.
fn describe_changes(old: &Entry, new: &EntryDraft, password: Option<String>) -> Vec<String> {
    let quoted = |text: &str| format!("\"{}\"", shortened(text));
    let mut changes = Vec::new();
    for url in old.urls.iter().filter(|u| !new.urls.contains(u)) {
        changes.push(format!("URL removed: {}", visible(url)));
    }
    if old.title != new.title {
        changes.push(format!(
            "Title: {} to {}",
            quoted(&old.title),
            quoted(&new.title)
        ));
    }
    if old.username != new.username {
        changes.push(format!(
            "Username: {} to {}",
            quoted(&old.username),
            quoted(&new.username)
        ));
    }
    if old.tags != new.tags {
        changes.push(format!(
            "Tags: {} to {}",
            quoted(&old.tags.join(", ")),
            quoted(&new.tags.join(", "))
        ));
    }
    if old.notes != new.notes {
        changes.push("Notes: changed".to_owned());
    }
    // An old value may hold the password; new ones have been checked.
    if old.password.expose().len() >= 4 {
        for line in &mut changes {
            *line = line.replace(old.password.expose(), "[password]");
        }
    }
    // Added afterwards, so that nothing is ever cut out of where the password
    // would go.
    let added = new
        .urls
        .iter()
        .filter(|u| !old.urls.contains(u))
        .map(|url| format!("URL added: {} ({})", shortened(url), fills_on(url)));
    let changes_before_urls = password.into_iter().chain(added);
    let mut changes: Vec<String> = changes_before_urls.chain(changes).collect();
    if changes.is_empty() {
        changes.push("No visible change".to_owned());
    }
    changes
}
