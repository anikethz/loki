//! What the window shows, and the state that survives it being destroyed.

use std::{
    sync::Arc,
    time::{Duration, Instant},
};

use loki_core::{Secret, VaultError, generator::GeneratorOptions};

use super::{
    editor::Editor, list::ListState, prompt::Gate, settings::SettingsState, unlock::UnlockState,
};
use crate::{clipboard, session::Session};

/// How long a confirmation stays on screen.
const NOTICE_TIME: Duration = Duration::from_secs(5);

/// The result of work done off the UI thread.
pub enum JobDone {
    /// The vault was unlocked or created.
    Opened(Result<(), VaultError>),
    /// `None` if the vault had locked before the work started.
    PasswordChanged(Option<Result<(), VaultError>>),
    BrowserInstalled(Result<String, String>),
}

pub type Jobs = Arc<dyn Fn(JobDone) + Send + Sync>;

/// Requests from a screen to the event loop.
pub enum Command {
    Hide,
    /// The session changed under the screens' feet.
    Refresh,
}

pub enum Screen {
    Entries,
    Editor(Box<Editor>),
    Activity,
    Settings(Box<SettingsState>),
}

pub struct Notice {
    pub text: String,
    pub is_error: bool,
    until: Option<Instant>,
}

pub struct App {
    pub(super) session: Arc<Session>,
    pub(super) jobs: Jobs,
    commands: Vec<Command>,
    was_locked: bool,
    pub(super) screen: Screen,
    pub(super) unlock: UnlockState,
    pub(super) list: ListState,
    pub(super) generator: GeneratorOptions,
    pub(super) notice: Option<Notice>,
    /// A save was refused; offer to reload.
    pub(super) changed_on_disk: bool,
    pub(super) gate: Gate,
    /// The entry picked at a save prompt, and that prompt's number.
    pub(super) save_target: Option<(u64, uuid::Uuid)>,
    /// The session is locked up re-encrypting; it must not be asked anything.
    pub(super) changing_password: bool,
    pub(super) installing_browser: bool,
}

fn secret_focus_id() -> egui::Id {
    egui::Id::unique("loki-secret-has-focus")
}

/// Call while a field holding a secret has keyboard focus, so that copying from
/// it is treated like the copy buttons.
pub fn mark_secret_focus(ctx: &egui::Context) {
    ctx.data_mut(|data| data.insert_temp(secret_focus_id(), true));
}

impl App {
    pub fn new(session: Arc<Session>, jobs: Jobs) -> Self {
        Self {
            session,
            jobs,
            commands: Vec::new(),
            was_locked: true,
            screen: Screen::Entries,
            unlock: UnlockState::default(),
            list: ListState::default(),
            generator: GeneratorOptions::default(),
            notice: None,
            changed_on_disk: false,
            gate: Gate::default(),
            save_target: None,
            changing_password: false,
            installing_browser: false,
        }
    }

    pub fn take_commands(&mut self) -> Vec<Command> {
        std::mem::take(&mut self.commands)
    }

    pub(super) fn command(&mut self, command: Command) {
        self.commands.push(command);
    }

    pub fn vault_busy(&self) -> bool {
        self.changing_password
    }

    /// Called when the session reports a change.
    pub fn sync(&mut self, locked: bool, ctx: Option<&egui::Context>) {
        self.list.invalidate();
        self.apply_lock(locked, ctx);
    }

    /// Drops everything taken from the vault as soon as it is seen to be locked.
    fn apply_lock(&mut self, locked: bool, ctx: Option<&egui::Context>) {
        if locked && !self.was_locked {
            self.screen = Screen::Entries;
            self.list = ListState::default();
            self.unlock = UnlockState::default();
            self.generator = GeneratorOptions::default();
            self.notice = None;
            self.changed_on_disk = false;
            self.gate = Gate::default();
            // Includes the undo history of text fields.
            if let Some(ctx) = ctx {
                ctx.data_mut(egui::util::IdTypeMap::clear);
            }
        }
        self.was_locked = locked;
    }

    pub fn on_hide(&mut self) {
        if let Screen::Editor(editor) = &mut self.screen {
            editor.conceal();
        }
        self.unlock.conceal();
        self.list.invalidate();
        // The next window has a fresh egui context.
        self.unlock.forget_window();
        self.list.forget_window();
        self.gate = Gate::default();
    }

    pub fn on_focus(&mut self) {
        self.gate.rearm();
    }

    pub fn on_press(&mut self) {
        self.gate.press();
    }

    /// Sends copies made from secret fields through the clearing clipboard.
    pub fn guard_copy(ctx: &egui::Context, commands: &mut Vec<egui::OutputCommand>) {
        let secret = ctx
            .data_mut(|data| data.remove_temp::<bool>(secret_focus_id()))
            .unwrap_or(false);
        if !secret {
            return;
        }
        commands.retain(|command| match command {
            egui::OutputCommand::CopyText(text) => {
                // On failure nothing is copied, which is the safe outcome.
                let _ = clipboard::copy_secret(&Secret::new(text.clone()));
                false
            }
            _ => true,
        });
    }

    pub(super) fn say(&mut self, text: impl Into<String>) {
        self.notice = Some(Notice {
            text: text.into(),
            is_error: false,
            until: Some(Instant::now() + NOTICE_TIME),
        });
    }

    pub(super) fn complain(&mut self, text: impl Into<String>) {
        self.notice = Some(Notice {
            text: text.into(),
            is_error: true,
            until: None,
        });
    }

    /// Reports the outcome of a change to the vault; `true` if it was saved.
    pub(super) fn saved(&mut self, result: Option<Result<(), VaultError>>) -> bool {
        match result {
            Some(Ok(())) => {
                self.list.invalidate();
                self.changed_on_disk = false;
                true
            }
            Some(Err(VaultError::ChangedOnDisk)) => {
                self.changed_on_disk = true;
                false
            }
            Some(Err(error)) => {
                self.complain(format!("Not saved: {error}."));
                false
            }
            // Locked in the meantime; the next frame shows the unlock screen.
            None => false,
        }
    }

    pub(super) fn copy(&mut self, secret: &Secret, what: &str) {
        match clipboard::copy_secret(secret) {
            Ok(()) => self.say(format!(
                "{what} copied. The clipboard clears in {} seconds.",
                clipboard::CLEAR_AFTER.as_secs()
            )),
            Err(error) => self.complain(format!("Could not copy: {error}")),
        }
    }

    pub fn job_done(&mut self, done: JobDone) {
        match done {
            JobDone::Opened(result) => self.unlock.opened(result),
            JobDone::PasswordChanged(result) => {
                self.changing_password = false;
                let failed = matches!(result, Some(Err(_)));
                if self.saved(result) {
                    self.say("The master password was changed.");
                    if let Screen::Settings(settings) = &mut self.screen {
                        settings.clear_passwords();
                    }
                } else if failed && !self.changed_on_disk {
                    self.complain(
                        "The master password was not changed. Check the current password.",
                    );
                }
            }
            JobDone::BrowserInstalled(result) => {
                self.installing_browser = false;
                if let Screen::Settings(settings) = &mut self.screen {
                    settings.install_result = Some(result);
                }
            }
        }
    }

    /// Draws one frame.
    pub fn ui(&mut self, ui: &mut egui::Ui) {
        if self.changing_password {
            egui::CentralPanel::default().show(ui, |ui| {
                ui.centered_and_justified(|ui| ui.label("Changing the master password\u{2026}"));
            });
            return;
        }
        let locked = self.session.is_locked();
        self.apply_lock(locked, Some(ui.ctx()));

        // A waiting prompt takes the whole window, so nothing else can be hit.
        if !locked && let Some(pending) = self.session.pending_approval() {
            self.prompt_view(ui, &pending);
            return;
        }
        self.gate = Gate::default();
        self.notice_bar(ui);
        if locked {
            self.unlock_view(ui);
            return;
        }
        self.top_bar(ui);
        egui::CentralPanel::default().show(ui, |ui| match self.screen {
            Screen::Entries => self.list_view(ui),
            Screen::Editor(_) => self.editor_view(ui),
            Screen::Activity => self.activity_view(ui),
            Screen::Settings(_) => self.settings_view(ui),
        });
    }

    fn top_bar(&mut self, ui: &mut egui::Ui) {
        egui::Panel::top("top").show(ui, |ui| {
            ui.add_space(4.0);
            ui.horizontal(|ui| {
                let entries = matches!(self.screen, Screen::Entries | Screen::Editor(_));
                if ui.selectable_label(entries, "Entries").clicked() && !entries {
                    self.screen = Screen::Entries;
                    self.list.invalidate();
                }
                let activity = matches!(self.screen, Screen::Activity);
                if ui.selectable_label(activity, "MCP activity").clicked() {
                    self.screen = Screen::Activity;
                }
                let settings = matches!(self.screen, Screen::Settings(_));
                if ui.selectable_label(settings, "Settings").clicked() && !settings {
                    self.screen = Screen::Settings(Box::default());
                }
                ui.with_layout(egui::Layout::right_to_left(egui::Align::Center), |ui| {
                    if ui.button("Lock now").clicked() {
                        self.session.lock();
                        self.command(Command::Refresh);
                    }
                    if ui.button("Hide to tray").clicked() {
                        self.command(Command::Hide);
                    }
                });
            });
            ui.add_space(4.0);
        });
    }

    /// The reload offer and the latest message, along the bottom.
    fn notice_bar(&mut self, ui: &mut egui::Ui) {
        if let Some(until) = self.notice.as_ref().and_then(|notice| notice.until) {
            let left = until.saturating_duration_since(Instant::now());
            if left.is_zero() {
                self.notice = None;
            } else {
                ui.ctx().request_repaint_after(left);
            }
        }
        if self.notice.is_none() && !self.changed_on_disk {
            return;
        }
        egui::Panel::bottom("notice").show(ui, |ui| {
            ui.add_space(4.0);
            if self.changed_on_disk {
                ui.horizontal_wrapped(|ui| {
                    ui.colored_label(
                        ui.visuals().error_fg_color,
                        "The vault file changed on disk, so nothing was overwritten.",
                    );
                    if ui.button("Reload").clicked() {
                        self.reload();
                    }
                });
            }
            let mut dismiss = false;
            if let Some(notice) = &self.notice {
                ui.horizontal_wrapped(|ui| {
                    if notice.is_error {
                        ui.colored_label(ui.visuals().error_fg_color, &notice.text);
                        dismiss = ui.small_button("Dismiss").clicked();
                    } else {
                        ui.label(&notice.text);
                    }
                });
            }
            if dismiss {
                self.notice = None;
            }
            ui.add_space(4.0);
        });
    }

    fn reload(&mut self) {
        match self.session.with_vault(|vault| vault.reload()) {
            Some(Ok(())) => {
                self.changed_on_disk = false;
                self.list.invalidate();
                self.say("Reloaded. Save again if your change is still needed.");
            }
            Some(Err(VaultError::WrongPasswordOrCorrupt)) => self.complain(
                "Could not reload: the master password was changed elsewhere, or the file is \
                 damaged. Lock and unlock again.",
            ),
            Some(Err(error)) => self.complain(format!("Could not reload: {error}.")),
            None => {}
        }
    }
}
