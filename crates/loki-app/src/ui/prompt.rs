//! The approval prompt.
//!
//! It can appear over whatever the user is doing, so approving takes a
//! deliberate click: Allow stays disabled for a moment after the prompt appears
//! or the window gains focus, the click must start after that, and no key
//! presses it. A request too long for the window must also have been scrolled
//! to its end.

use std::time::{Duration, Instant};

use egui::{FontId, PointerButton, TextStyle};
use loki_core::protocol::ClientKind;
use uuid::Uuid;

use super::{app::App, settings::change_settings, visible};
use crate::session::{ApprovalAction, PendingApproval, SaveChoice};

const ARM_DELAY: Duration = Duration::from_secs(1);

/// Decides whether a click on Allow can be trusted.
#[derive(Default)]
pub struct Gate {
    shown: Option<Shown>,
    pressed_at: Option<Instant>,
    /// Part of the request is out of sight.
    more_below: bool,
}

struct Shown {
    id: u64,
    armed_at: Instant,
    /// The first layout is not trusted: panels are still finding their size.
    laid_out: bool,
    /// When the end of the request was first on screen.
    read_at: Option<Instant>,
}

impl Gate {
    /// The window gained focus: whatever was about to be clicked may have moved.
    pub fn rearm(&mut self) {
        if let Some(shown) = &mut self.shown {
            shown.armed_at = Instant::now() + ARM_DELAY;
        }
    }

    pub fn press(&mut self) {
        self.pressed_at = Some(Instant::now());
    }

    /// When Allow may be used for this prompt.
    fn armed_at(&mut self, id: u64, now: Instant) -> Instant {
        match &self.shown {
            Some(shown) if shown.id == id => shown.armed_at,
            _ => {
                let armed_at = now + ARM_DELAY;
                self.shown = Some(Shown {
                    id,
                    armed_at,
                    laid_out: false,
                    read_at: None,
                });
                self.more_below = false;
                armed_at
            }
        }
    }

    /// Notes, after a layout, whether the end of the request is on screen.
    /// Returns whether another frame is needed to show the result.
    fn laid_out(&mut self, id: u64, at_end: bool, now: Instant) -> bool {
        let changed = self.more_below == at_end;
        self.more_below = !at_end;
        let Some(shown) = self.shown.as_mut().filter(|shown| shown.id == id) else {
            return changed;
        };
        if !shown.laid_out {
            shown.laid_out = true;
            return true;
        }
        if at_end && shown.read_at.is_none() {
            shown.read_at = Some(now);
            return true;
        }
        changed
    }

    /// Whether the end of this request has been on screen.
    fn read(&self, id: u64) -> bool {
        matches!(&self.shown, Some(shown) if shown.id == id && shown.read_at.is_some())
    }

    fn accepts(&self, id: u64) -> bool {
        let (Some(shown), Some(pressed)) = (&self.shown, self.pressed_at) else {
            return false;
        };
        shown.id == id
            && pressed >= shown.armed_at
            && shown.read_at.is_some_and(|read| pressed >= read)
    }
}

fn wants(action: &ApprovalAction) -> &'static str {
    match action {
        ApprovalAction::RevealPassword => "wants to read a password",
        ApprovalAction::CopyPassword => "wants to copy a password to the clipboard",
        ApprovalAction::RunCommand { .. } => "wants to run a program with a password",
        ApprovalAction::UpdateEntry { .. } => "wants to change an entry",
        ApprovalAction::DeleteEntry => "wants to delete an entry",
        ApprovalAction::PairBrowser => "asks to be paired for autofill",
        ApprovalAction::SaveLogin { .. } => "offers to save a login",
    }
}

fn mono(ui: &egui::Ui) -> FontId {
    TextStyle::Monospace.resolve(ui.style())
}

/// A labelled value from outside, in its own box so its start and end show.
fn value(ui: &mut egui::Ui, label: &str, text: &str) {
    if !label.is_empty() {
        ui.label(egui::RichText::new(label).weak());
    }
    egui::Frame::group(ui.style())
        .inner_margin(egui::Margin::symmetric(6, 3))
        .show(ui, |ui| {
            ui.set_width(ui.available_width());
            let job = visible::job(ui, text, mono(ui));
            ui.add(egui::Label::new(job).wrap());
        });
}

/// Like [`value`], but never taller than a few lines: what comes after it, the
/// actual request, stays in view. The rest scrolls inside the box.
fn short_value(ui: &mut egui::Ui, label: &str, text: &str) {
    ui.label(egui::RichText::new(label).weak());
    egui::Frame::group(ui.style())
        .inner_margin(egui::Margin::symmetric(6, 3))
        .show(ui, |ui| {
            ui.set_width(ui.available_width());
            let height = ui.text_style_height(&TextStyle::Monospace) * 2.0;
            let output = egui::ScrollArea::vertical()
                .id_salt(label)
                .max_height(height)
                .min_scrolled_height(height)
                .show(ui, |ui| {
                    let job = visible::job(ui, text, mono(ui));
                    ui.add(egui::Label::new(job).wrap());
                });
            if output.content_size.y > output.inner_rect.height() + 1.0 {
                ui.colored_label(
                    ui.visuals().warn_fg_color,
                    "Longer than this box. Scroll inside it to read the rest.",
                );
            }
        });
}

/// The question asked by a save prompt, which names no client action.
fn save_details(ui: &mut egui::Ui, pending: &PendingApproval, target: &mut Option<Uuid>) {
    let ApprovalAction::SaveLogin {
        url,
        username,
        existing,
        ..
    } = &pending.request.action
    else {
        return;
    };
    ui.heading(if existing.is_empty() {
        "Save this password?"
    } else {
        "Update this password?"
    });
    ui.add_space(6.0);
    short_value(ui, "Website", url);
    ui.add_space(4.0);
    short_value(ui, "Username", username);
    ui.add_space(4.0);
    short_value(
        ui,
        "Sent by (self-reported, unverified)",
        &pending.request.client_name,
    );
    if !existing.is_empty() {
        ui.add_space(8.0);
        ui.label(
            "The password is different from the saved one. Updating replaces it. If you are \
             not sure the new one works, save it as a new entry.",
        );
        if existing.len() > 1 {
            ui.label(egui::RichText::new("Entry to update").weak());
            for entry in existing {
                let title = visible::line(&entry.title);
                ui.radio_value(target, Some(entry.id), title);
            }
        } else {
            short_value(ui, "Entry", &existing[0].title);
        }
    }
}

fn details(ui: &mut egui::Ui, pending: &PendingApproval) {
    let request = &pending.request;
    let kind = match request.client {
        ClientKind::Mcp => "An AI client",
        ClientKind::Browser => "A browser extension",
        ClientKind::App => "Another program",
    };
    ui.heading(format!("{kind} {}", wants(&request.action)));
    ui.add_space(6.0);
    short_value(
        ui,
        "Client name (self-reported, unverified)",
        &request.client_name,
    );
    if let Some(entry) = &request.entry {
        ui.add_space(4.0);
        short_value(ui, "Entry", &entry.title);
    }

    // The request itself comes before the rest of the entry, which can be long.
    ui.add_space(6.0);
    match &request.action {
        ApprovalAction::RevealPassword => {
            ui.label("The password will be sent to the client, and may reach its AI provider.");
        }
        ApprovalAction::CopyPassword => {
            ui.label(
                "The password will be put on the clipboard, where other programs can read it.",
            );
        }
        ApprovalAction::RunCommand { program, args, cwd } => {
            ui.label(
                "The program receives the password on its standard input. It runs with your \
                 permissions; allow it only if you trust all of it.",
            );
            let ascii = program.to_string_lossy().is_ascii()
                && cwd.to_string_lossy().is_ascii()
                && args.iter().all(|arg| arg.is_ascii());
            if !ascii {
                ui.colored_label(
                    ui.visuals().warn_fg_color,
                    "Contains characters outside plain English, some of which look like other \
                     letters. Check names with care.",
                );
            }
            ui.add_space(6.0);
            value(ui, "Program", &program.to_string_lossy());
            value(ui, "Working folder", &cwd.to_string_lossy());
            ui.label(
                egui::RichText::new(format!("Arguments ({}), one per box", args.len())).weak(),
            );
            for (number, arg) in args.iter().enumerate() {
                ui.horizontal_top(|ui| {
                    ui.monospace(format!("{:>3}", number + 1));
                    ui.vertical(|ui| value(ui, "", arg));
                });
            }
        }
        ApprovalAction::UpdateEntry { changes } => {
            ui.label(egui::RichText::new(format!("Changes ({})", changes.len())).weak());
            for change in changes {
                value(ui, "", change);
            }
        }
        ApprovalAction::DeleteEntry => {
            ui.label("The entry and its password will be removed from the vault.");
        }
        ApprovalAction::PairBrowser => {
            ui.label(
                "This is permanent, not a one-time permission. Once paired, the browser can \
                 fill any saved login on a matching site without asking, until you remove it \
                 under Settings, Paired browsers.",
            );
            ui.label("Pair it only if you just typed the pairing code into your own browser.");
        }
        // Drawn by `save_details` instead.
        ApprovalAction::SaveLogin { .. } => {}
    }

    if let Some(entry) = &request.entry
        && (!entry.username.is_empty() || !entry.urls.is_empty())
    {
        ui.add_space(8.0);
        ui.separator();
        if !entry.username.is_empty() {
            value(ui, "The entry's username", &entry.username);
        }
        if !entry.urls.is_empty() {
            ui.label(egui::RichText::new("The entry's addresses").weak());
            for url in &entry.urls {
                value(ui, "", url);
            }
        }
    }
}

/// Approving a pairing lasts, so its button must not say "once".
fn allow_label(action: &ApprovalAction) -> &'static str {
    match action {
        ApprovalAction::PairBrowser => "Pair this browser",
        _ => "Allow once",
    }
}

impl App {
    pub(super) fn prompt_view(&mut self, ui: &mut egui::Ui, pending: &PendingApproval) {
        let now = Instant::now();
        let id = pending.id;
        let armed_at = self.gate.armed_at(id, now);
        let armed = now >= armed_at;
        let left = pending.expires_at.saturating_duration_since(now);

        // Wake for the next change of the countdown, or when Allow arms.
        let mut next =
            Duration::from_nanos(u64::from(left.subsec_nanos())).max(Duration::from_millis(20));
        if !armed {
            next = next.min(armed_at - now);
        }
        ui.ctx().request_repaint_after(next);

        let mut answer = None;
        let save = match &pending.request.action {
            ApprovalAction::SaveLogin { host, existing, .. } => {
                Some((host.clone(), existing.first().map(|e| e.id)))
            }
            _ => None,
        };
        // The entry an update would change; the first until the user picks.
        let mut target = self
            .save_target
            .filter(|(prompt, _)| *prompt == id)
            .map(|(_, entry)| entry)
            .or_else(|| save.as_ref().and_then(|(_, first)| *first));
        let mut choice = None;
        let mut never = None;
        egui::Panel::bottom("prompt-buttons").show(ui, |ui| {
            ui.add_space(8.0);
            let read = self.gate.read(id);
            if self.gate.more_below && !read {
                ui.colored_label(
                    ui.visuals().warn_fg_color,
                    "There is more below. Scroll to the end before you can approve.",
                );
            }
            ui.horizontal_wrapped(|ui| {
                let size = egui::vec2(130.0, 32.0);
                let refuse = if save.is_some() { "Not now" } else { "Deny" };
                if ui.add(egui::Button::new(refuse).min_size(size)).clicked() {
                    answer = Some(false);
                }
                if let Some((host, _)) = &save
                    && ui
                        .add(egui::Button::new("Never for this site").min_size(size))
                        .clicked()
                {
                    never = Some(host.clone());
                }
                ui.add_space(24.0);
                let gate = &self.gate;
                let approve = |ui: &mut egui::Ui, label: &str| {
                    let button =
                        ui.add_enabled(armed && read, egui::Button::new(label).min_size(size));
                    // Only the mouse may press it, so never let it hold the
                    // keyboard.
                    if button.has_focus() {
                        button.surrender_focus();
                    }
                    button.clicked_by(PointerButton::Primary) && gate.accepts(id)
                };
                match (&save, target) {
                    (Some(_), Some(entry)) => {
                        if approve(ui, "Save as new") {
                            choice = Some(SaveChoice::New);
                        }
                        if approve(ui, "Update") {
                            choice = Some(SaveChoice::Update(entry));
                        }
                    }
                    (Some(_), None) => {
                        if approve(ui, "Save") {
                            choice = Some(SaveChoice::New);
                        }
                    }
                    (None, _) => {
                        if approve(ui, allow_label(&pending.request.action)) {
                            answer = Some(true);
                        }
                    }
                }
                ui.with_layout(egui::Layout::right_to_left(egui::Align::Center), |ui| {
                    let what = if save.is_some() { "Closes" } else { "Denied" };
                    ui.label(format!("{what} in {} s", left.as_secs_f32().ceil()));
                });
            });
            ui.add_space(8.0);
        });
        egui::CentralPanel::default().show(ui, |ui| {
            // Always drawn, so that overflowing content can't be missed.
            ui.spacing_mut().scroll = egui::style::ScrollStyle::solid();
            let output = egui::ScrollArea::vertical()
                // A new prompt starts at its top.
                .id_salt(id)
                .auto_shrink(false)
                .show(ui, |ui| {
                    if save.is_some() {
                        save_details(ui, pending, &mut target);
                    } else {
                        details(ui, pending);
                    }
                });
            let unseen = output.content_size.y
                - output.state.clamped_offset().y
                - output.inner_rect.height();
            if self.gate.laid_out(id, unseen <= 1.0, Instant::now()) {
                ui.ctx().request_repaint();
            }
        });

        self.save_target = target.map(|entry| (id, entry));
        if let Some(host) = never {
            // Written here: no message from a client can change settings.
            let result = self.session.with_vault(|vault| {
                change_settings(vault, |settings| {
                    if !settings.never_save_hosts.contains(&host) {
                        settings.never_save_hosts.push(host);
                    }
                })
            });
            self.saved(result);
            answer = Some(false);
        }
        if let Some(choice) = choice {
            self.session.resolve_save(id, choice);
            ui.ctx().request_repaint();
        }
        if let Some(approved) = answer {
            self.session.resolve(id, approved);
            ui.ctx().request_repaint();
        }
    }
}

#[cfg(test)]
mod tests {
    use super::*;

    /// The two layouts a request that fits gets when it appears.
    fn show_all(gate: &mut Gate, id: u64, at: Instant) {
        gate.laid_out(id, true, at);
        gate.laid_out(id, true, at);
    }

    #[test]
    fn allow_needs_a_press_after_the_prompt_has_been_up_a_while() {
        let mut gate = Gate::default();
        gate.press();
        let start = Instant::now();
        let armed_at = gate.armed_at(1, start);
        assert_eq!(armed_at, start + ARM_DELAY);
        show_all(&mut gate, 1, start);
        assert!(!gate.accepts(1), "pressed before the prompt appeared");

        gate.pressed_at = Some(armed_at - Duration::from_millis(1));
        assert!(!gate.accepts(1), "pressed too soon");

        gate.pressed_at = Some(armed_at);
        assert!(gate.accepts(1));
        assert!(!gate.accepts(2), "a different prompt");

        // The next prompt starts its own delay.
        gate.armed_at(2, armed_at);
        assert!(!gate.accepts(2));
    }

    #[test]
    fn the_next_queued_prompt_is_delayed_again() {
        let mut gate = Gate::default();
        let start = Instant::now() - ARM_DELAY * 3;
        gate.armed_at(1, start);
        show_all(&mut gate, 1, start);
        gate.press();
        assert!(gate.accepts(1));

        // The next one appears under the same click.
        let now = Instant::now();
        assert_eq!(gate.armed_at(2, now), now + ARM_DELAY);
        assert!(!gate.accepts(2), "the click that approved the first");
        show_all(&mut gate, 2, now);
        gate.press();
        assert!(!gate.accepts(2), "a second click straight after");
    }

    #[test]
    fn a_long_request_must_be_scrolled_to_its_end() {
        let mut gate = Gate::default();
        let start = Instant::now() - ARM_DELAY * 2;
        gate.armed_at(1, start);
        // Fitting in the very first layout does not count.
        gate.laid_out(1, true, start);
        gate.laid_out(1, false, start);
        gate.press();
        assert!(!gate.read(1));
        assert!(!gate.accepts(1), "the end was never on screen");

        gate.laid_out(1, true, Instant::now());
        assert!(!gate.accepts(1), "pressed before reaching the end");
        gate.press();
        assert!(gate.accepts(1));

        // Scrolling back up does not take it away.
        gate.laid_out(1, false, Instant::now());
        assert!(gate.accepts(1));

        // Nor does it carry over to the next prompt.
        gate.armed_at(2, start);
        assert!(!gate.read(2));
    }

    #[test]
    fn reading_to_the_end_does_not_skip_the_delay() {
        let mut gate = Gate::default();
        let now = Instant::now();
        gate.armed_at(1, now);
        show_all(&mut gate, 1, now);
        gate.press();
        assert!(!gate.accepts(1));
    }

    #[test]
    fn a_pairing_is_never_offered_as_once() {
        assert!(!allow_label(&ApprovalAction::PairBrowser).contains("once"));
    }

    #[test]
    fn gaining_focus_restarts_the_delay() {
        let mut gate = Gate::default();
        let start = Instant::now() - ARM_DELAY * 2;
        gate.armed_at(1, start);
        show_all(&mut gate, 1, start);
        gate.press();
        assert!(gate.accepts(1));
        gate.rearm();
        assert!(!gate.accepts(1));
    }
}
