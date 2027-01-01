//! State shared between the service and the UI: the unlocked vault, the
//! auto-lock timer, pending approvals and the activity log.
//!
//! Only the UI may call [`Session::resolve`], [`Session::create`] and
//! [`Session::unlock`]. Nothing received on the local socket may reach them.

use std::{
    collections::{HashMap, VecDeque},
    path::{Path, PathBuf},
    sync::{Arc, Condvar, Mutex, MutexGuard, PoisonError},
    thread,
    time::{Duration, Instant, SystemTime},
};

use loki_core::{EntrySummary, Secret, Vault, VaultError, protocol::ClientKind};
use subtle::ConstantTimeEq;
use uuid::Uuid;

pub const APPROVAL_TIMEOUT: Duration = Duration::from_secs(60);
/// How long a pairing code shown by [`Session::open_pairing_window`] works.
pub const PAIRING_WINDOW: Duration = Duration::from_secs(120);
/// Requests to bring up the window closer together than this are dropped.
const SHOW_INTERVAL: Duration = Duration::from_secs(1);
const MAX_PENDING: usize = 5;
/// This many refused or ignored prompts within [`REFUSAL_PERIOD`] stop new ones.
const MAX_REFUSALS: usize = 10;
const REFUSAL_PERIOD: Duration = Duration::from_secs(60);
/// How often a waiting prompt checks that its client is still there.
const CLIENT_CHECK: Duration = Duration::from_millis(100);
/// Kept separately, so that routine reads cannot push password uses out.
const MAX_ACTIVITY: usize = 500;
const MAX_ROUTINE_ACTIVITY: usize = 200;

/// Sent to the UI from any thread.
#[derive(Clone, Copy, Debug, PartialEq, Eq)]
pub enum UiEvent {
    /// Bring up the window.
    Show,
    /// A prompt is waiting; bring up the window or draw attention to it.
    ApprovalRequested,
    /// The vault, its lock state or the pending prompts changed.
    StateChanged,
}

#[derive(Clone, Debug)]
pub enum ApprovalAction {
    RevealPassword,
    CopyPassword,
    RunCommand {
        /// The resolved, absolute path that will be run.
        program: PathBuf,
        args: Vec<String>,
        cwd: PathBuf,
    },
    UpdateEntry {
        /// One readable line per change. Never contains a password.
        changes: Vec<String>,
    },
    DeleteEntry,
    PairBrowser,
    /// Offers to keep a login typed in the browser. Answered with
    /// [`Session::resolve_save`].
    SaveLogin {
        /// The origin of the page.
        url: String,
        host: String,
        username: String,
        /// Entries for this site and username, any of which could be updated.
        existing: Vec<EntrySummary>,
    },
}

impl ApprovalAction {
    /// Save prompts are raised by the user's own sign-ins, not by a client
    /// asking for something, so they stay out of the refusal limit.
    fn is_save(&self) -> bool {
        matches!(self, Self::SaveLogin { .. })
    }
}

/// What the user chose at a save prompt.
#[derive(Clone, Copy, Debug, PartialEq, Eq)]
pub enum SaveChoice {
    New,
    Update(Uuid),
}

#[derive(Clone, Debug)]
pub struct ApprovalRequest {
    pub client: ClientKind,
    /// Self-reported by the client.
    pub client_name: String,
    pub entry: Option<EntrySummary>,
    pub action: ApprovalAction,
}

#[derive(Clone, Debug)]
pub struct PendingApproval {
    pub id: u64,
    pub request: ApprovalRequest,
    pub expires_at: Instant,
}

#[derive(Clone, Copy, Debug, PartialEq, Eq)]
pub enum Outcome {
    Approved,
    Denied,
    TimedOut,
    /// The vault is locked, or was locked while the prompt was waiting.
    Locked,
    /// The client went away, so nothing may be done.
    Cancelled,
}

#[derive(Clone, Debug)]
pub struct Activity {
    pub at: SystemTime,
    pub client_name: String,
    pub description: String,
    pub result: String,
    /// A read that used no password.
    pub routine: bool,
}

struct State {
    vault: Option<Vault>,
    active_at: Instant,
    /// Wall-clock copy of `active_at`, so that time asleep counts as idle.
    active_at_wall: SystemTime,
    pending: VecDeque<PendingApproval>,
    decisions: HashMap<u64, Outcome>,
    /// What was chosen at approved save prompts.
    choices: HashMap<u64, SaveChoice>,
    next_id: u64,
    activity: VecDeque<Activity>,
    refusals: VecDeque<Instant>,
    /// The one-time code and when it stops working.
    pairing: Option<(String, Instant)>,
    /// Set when the idle lock was applied while serving a call, so that the
    /// timer thread tells the UI.
    lock_unannounced: bool,
}

impl State {
    fn touch(&mut self) {
        self.active_at = Instant::now();
        self.active_at_wall = SystemTime::now();
    }

    /// Time left before auto-lock; `None` while locked.
    fn idle_remaining(&self) -> Option<Duration> {
        let minutes = self.vault.as_ref()?.settings().auto_lock_minutes.max(1);
        let limit = Duration::from_secs(u64::from(minutes) * 60);
        let idle = self
            .active_at
            .elapsed()
            .max(self.active_at_wall.elapsed().unwrap_or_default());
        Some(limit.saturating_sub(idle))
    }

    fn refused(&mut self) {
        self.refusals.push_back(Instant::now());
        while self.refusals.len() > MAX_REFUSALS {
            self.refusals.pop_front();
        }
    }

    fn flooded(&self) -> bool {
        self.refusals.len() >= MAX_REFUSALS
            && self
                .refusals
                .front()
                .is_some_and(|oldest| oldest.elapsed() < REFUSAL_PERIOD)
    }

    fn lock(&mut self) {
        self.vault = None;
        self.pairing = None;
        for pending in self.pending.drain(..) {
            self.decisions.insert(pending.id, Outcome::Locked);
        }
    }
}

type Notifier = Arc<dyn Fn(UiEvent) + Send + Sync>;

pub struct Session {
    vault_path: PathBuf,
    state: Mutex<State>,
    changed: Condvar,
    notifier: Mutex<Option<Notifier>>,
    last_show: Mutex<Option<Instant>>,
}

fn relock<T>(mutex: &Mutex<T>) -> MutexGuard<'_, T> {
    mutex.lock().unwrap_or_else(PoisonError::into_inner)
}

impl Session {
    pub fn new(vault_path: PathBuf) -> Arc<Self> {
        let session = Arc::new(Self {
            vault_path,
            state: Mutex::new(State {
                vault: None,
                active_at: Instant::now(),
                active_at_wall: SystemTime::now(),
                pending: VecDeque::new(),
                decisions: HashMap::new(),
                choices: HashMap::new(),
                next_id: 1,
                activity: VecDeque::new(),
                refusals: VecDeque::new(),
                pairing: None,
                lock_unannounced: false,
            }),
            changed: Condvar::new(),
            notifier: Mutex::new(None),
            last_show: Mutex::new(None),
        });
        let timer = Arc::clone(&session);
        thread::spawn(move || timer.run_auto_lock());
        session
    }

    /// Sleeps until the idle deadline or a state change; never polls.
    fn run_auto_lock(&self) {
        let mut state = relock(&self.state);
        loop {
            if state.lock_unannounced {
                state.lock_unannounced = false;
                drop(state);
                self.notify(UiEvent::StateChanged);
                state = relock(&self.state);
                continue;
            }
            match state.idle_remaining() {
                None => {
                    state = self
                        .changed
                        .wait(state)
                        .unwrap_or_else(PoisonError::into_inner);
                }
                Some(Duration::ZERO) => {
                    state.lock();
                    self.changed.notify_all();
                    drop(state);
                    self.notify(UiEvent::StateChanged);
                    state = relock(&self.state);
                }
                Some(remaining) => {
                    state = self
                        .changed
                        .wait_timeout(state, remaining)
                        .unwrap_or_else(PoisonError::into_inner)
                        .0;
                }
            }
        }
    }

    /// The state, locked first if the idle time has run out.
    fn state(&self) -> MutexGuard<'_, State> {
        let mut state = relock(&self.state);
        if state.idle_remaining() == Some(Duration::ZERO) {
            state.lock();
            state.lock_unannounced = true;
            self.changed.notify_all();
        }
        state
    }

    pub fn set_notifier(&self, notifier: impl Fn(UiEvent) + Send + Sync + 'static) {
        *relock(&self.notifier) = Some(Arc::new(notifier));
    }

    /// Does nothing until the UI has set a notifier.
    pub fn notify(&self, event: UiEvent) {
        if event == UiEvent::Show {
            let mut last = relock(&self.last_show);
            if last.is_some_and(|at| at.elapsed() < SHOW_INTERVAL) {
                return;
            }
            *last = Some(Instant::now());
        }
        let notifier = relock(&self.notifier).clone();
        if let Some(notifier) = notifier {
            notifier(event);
        }
    }

    fn announce_change(&self) {
        self.changed.notify_all();
        self.notify(UiEvent::StateChanged);
    }

    pub fn vault_path(&self) -> &Path {
        &self.vault_path
    }

    pub fn vault_exists(&self) -> bool {
        self.vault_path.exists()
    }

    pub fn is_locked(&self) -> bool {
        self.state().vault.is_none()
    }

    /// UI only. Slow: derives the key, so call it off the UI thread.
    pub fn create(&self, master: &Secret) -> Result<(), VaultError> {
        let vault = Vault::create(&self.vault_path, master)?;
        self.install(vault);
        Ok(())
    }

    /// UI only. Slow: derives the key, so call it off the UI thread.
    pub fn unlock(&self, master: &Secret) -> Result<(), VaultError> {
        let vault = Vault::open(&self.vault_path, master)?;
        self.install(vault);
        Ok(())
    }

    /// Starts a session with a vault that is already open.
    pub fn install(&self, vault: Vault) {
        {
            let mut state = relock(&self.state);
            state.vault = Some(vault);
            state.touch();
        }
        self.announce_change();
    }

    pub fn lock(&self) {
        relock(&self.state).lock();
        self.announce_change();
    }

    /// Runs `f` on the unlocked vault; `None` while locked. `f` must not call
    /// back into the session. This does not count as user activity.
    pub fn with_vault<T>(&self, f: impl FnOnce(&mut Vault) -> T) -> Option<T> {
        let result = self.state().vault.as_mut().map(f);
        // The auto-lock time may have been changed.
        self.changed.notify_all();
        result
    }

    /// Records user activity, postponing auto-lock.
    pub fn touch(&self) {
        let mut state = self.state();
        if state.vault.is_some() {
            state.touch();
        }
    }

    /// UI only: makes a new one-time code that lets one browser ask to pair
    /// within [`PAIRING_WINDOW`]. Does nothing while locked.
    pub fn open_pairing_window(&self) {
        let mut random = [0u8; 4];
        if getrandom::fill(&mut random).is_err() {
            return;
        }
        let code = format!("{:06}", u32::from_le_bytes(random) % 1_000_000);
        {
            let mut state = self.state();
            if state.vault.is_none() {
                return;
            }
            state.pairing = Some((code, Instant::now() + PAIRING_WINDOW));
            state.touch();
        }
        self.announce_change();
    }

    /// UI only: the code to show, while it still works.
    pub fn pairing_code(&self) -> Option<String> {
        let state = self.state();
        let (code, until) = state.pairing.as_ref()?;
        (*until > Instant::now()).then(|| code.clone())
    }

    /// Time left to use the pairing code; `None` if pairing is not allowed.
    pub fn pairing_window_remaining(&self) -> Option<Duration> {
        let remaining = self
            .state()
            .pairing
            .as_ref()?
            .1
            .saturating_duration_since(Instant::now());
        (!remaining.is_zero()).then_some(remaining)
    }

    /// Checks a code sent by a browser. The first attempt uses the code up,
    /// right or wrong, so it cannot be guessed and a refused prompt cannot be
    /// raised again.
    pub fn redeem_pairing_code(&self, attempt: &str) -> bool {
        let Some((code, until)) = self.state().pairing.take() else {
            return false;
        };
        self.announce_change();
        until > Instant::now() && bool::from(code.as_bytes().ct_eq(attempt.as_bytes()))
    }

    /// Asks the user, blocking until they answer, the prompt expires or the
    /// vault locks.
    pub fn request_approval(&self, request: ApprovalRequest) -> Outcome {
        self.request_approval_while(request, &|| true)
    }

    /// Like [`Session::request_approval`], but withdraws the prompt as soon as
    /// `client_waiting` returns `false`. It is called about every 100 ms, and
    /// once more before an approval is reported.
    pub fn request_approval_while(
        &self,
        request: ApprovalRequest,
        client_waiting: &dyn Fn() -> bool,
    ) -> Outcome {
        self.prompt(request, client_waiting).1
    }

    /// Asks whether to save a login, like [`Session::request_approval_while`].
    /// Only one such prompt waits at a time.
    pub fn request_save(
        &self,
        request: ApprovalRequest,
        client_waiting: &dyn Fn() -> bool,
    ) -> Result<SaveChoice, Outcome> {
        let (id, outcome) = self.prompt(request, client_waiting);
        let choice = id.and_then(|id| relock(&self.state).choices.remove(&id));
        match (outcome, choice) {
            (Outcome::Approved, Some(choice)) => Ok(choice),
            (Outcome::Approved, None) => Err(Outcome::Denied),
            (outcome, _) => Err(outcome),
        }
    }

    /// Returns the prompt's number, if one was raised, and how it ended.
    fn prompt(
        &self,
        request: ApprovalRequest,
        client_waiting: &dyn Fn() -> bool,
    ) -> (Option<u64>, Outcome) {
        let save = request.action.is_save();
        let (id, expires_at) = {
            let mut state = self.state();
            if state.vault.is_none() {
                return (None, Outcome::Locked);
            }
            let refused = if save {
                state.pending.iter().any(|p| p.request.action.is_save())
            } else {
                state.flooded()
            };
            if state.pending.len() >= MAX_PENDING || refused {
                return (None, Outcome::Denied);
            }
            let id = state.next_id;
            state.next_id += 1;
            let expires_at = Instant::now() + APPROVAL_TIMEOUT;
            state.pending.push_back(PendingApproval {
                id,
                request,
                expires_at,
            });
            (id, expires_at)
        };
        self.notify(UiEvent::ApprovalRequested);

        let outcome = loop {
            let waiting = client_waiting();
            let mut state = relock(&self.state);
            let decided = state.decisions.remove(&id);
            if !waiting {
                state.pending.retain(|p| p.id != id);
                state.choices.remove(&id);
                if !save {
                    state.refused();
                }
                break Outcome::Cancelled;
            }
            if let Some(outcome) = decided {
                break outcome;
            }
            let remaining = expires_at.saturating_duration_since(Instant::now());
            if remaining.is_zero() {
                state.pending.retain(|p| p.id != id);
                if !save {
                    state.refused();
                }
                break Outcome::TimedOut;
            }
            drop(
                self.changed
                    .wait_timeout(state, remaining.min(CLIENT_CHECK))
                    .unwrap_or_else(PoisonError::into_inner),
            );
        };
        self.notify(UiEvent::StateChanged);
        (Some(id), outcome)
    }

    /// The oldest prompt still waiting.
    pub fn pending_approval(&self) -> Option<PendingApproval> {
        let now = Instant::now();
        self.state()
            .pending
            .iter()
            .find(|p| p.expires_at > now)
            .cloned()
    }

    /// UI only: the user's answer to a prompt.
    pub fn resolve(&self, id: u64, approved: bool) {
        {
            let mut state = self.state();
            let now = Instant::now();
            let Some(index) = state
                .pending
                .iter()
                .position(|p| p.id == id && p.expires_at > now)
            else {
                return;
            };
            let save = state
                .pending
                .remove(index)
                .is_some_and(|p| p.request.action.is_save());
            let outcome = if approved {
                state.touch();
                if !save {
                    state.refusals.clear();
                }
                Outcome::Approved
            } else {
                if !save {
                    state.refused();
                }
                Outcome::Denied
            };
            state.decisions.insert(id, outcome);
        }
        self.announce_change();
    }

    /// UI only: the user's choice to save at a save prompt. To dismiss one,
    /// use [`Session::resolve`].
    pub fn resolve_save(&self, id: u64, choice: SaveChoice) {
        {
            let mut state = self.state();
            let waiting = state
                .pending
                .iter()
                .any(|p| p.id == id && p.expires_at > Instant::now() && p.request.action.is_save());
            if !waiting {
                return;
            }
            state.choices.insert(id, choice);
        }
        self.resolve(id, true);
    }

    pub fn record_activity(
        &self,
        client_name: impl Into<String>,
        description: impl Into<String>,
        result: impl Into<String>,
    ) {
        self.push_activity(client_name.into(), description.into(), result.into(), false);
    }

    /// For reads that used no password, such as searches.
    pub fn record_routine_activity(
        &self,
        client_name: impl Into<String>,
        description: impl Into<String>,
        result: impl Into<String>,
    ) {
        self.push_activity(client_name.into(), description.into(), result.into(), true);
    }

    fn push_activity(
        &self,
        client_name: String,
        description: String,
        result: String,
        routine: bool,
    ) {
        {
            let mut state = relock(&self.state);
            let limit = if routine {
                MAX_ROUTINE_ACTIVITY
            } else {
                MAX_ACTIVITY
            };
            if state
                .activity
                .iter()
                .filter(|a| a.routine == routine)
                .count()
                >= limit
                && let Some(oldest) = state.activity.iter().position(|a| a.routine == routine)
            {
                state.activity.remove(oldest);
            }
            state.activity.push_back(Activity {
                at: SystemTime::now(),
                client_name,
                description,
                result,
                routine,
            });
        }
        self.notify(UiEvent::StateChanged);
    }

    /// Oldest first.
    pub fn activity(&self) -> Vec<Activity> {
        relock(&self.state).activity.iter().cloned().collect()
    }
}
