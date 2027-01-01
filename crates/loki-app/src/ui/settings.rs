//! Auto-lock, master password, paired browsers and browser integration.

use std::{
    process::Command,
    sync::Arc,
    thread,
    time::{Duration, SystemTime, UNIX_EPOCH},
};

use loki_core::{Secret, Vault, VaultError};
use uuid::Uuid;
use zeroize::{Zeroize as _, Zeroizing};

use super::{
    app::{App, JobDone, Screen},
    visible,
    widgets::{ago, password_field},
};
use crate::session::PAIRING_WINDOW;

#[derive(Default)]
pub struct SettingsState {
    /// Being edited; saved when the edit ends.
    minutes: Option<u32>,
    current: Zeroizing<String>,
    new: Zeroizing<String>,
    confirm: Zeroizing<String>,
    password_error: Option<&'static str>,
    pub install_result: Option<Result<String, String>>,
    /// Scroll the new pairing code into view once.
    reveal_code: bool,
}

impl SettingsState {
    pub fn clear_passwords(&mut self) {
        self.current.zeroize();
        self.new.zeroize();
        self.confirm.zeroize();
        self.password_error = None;
    }
}

pub(super) fn change_settings(
    vault: &mut Vault,
    change: impl FnOnce(&mut loki_core::Settings),
) -> Result<(), VaultError> {
    let mut settings = vault.settings().clone();
    change(&mut settings);
    vault.set_settings(settings)
}

/// Registers the native messaging host with the installed browsers.
fn install_browser() -> Result<String, String> {
    let bridge = std::env::current_exe()
        .map_err(|error| error.to_string())?
        .with_file_name(format!("loki-bridge{}", std::env::consts::EXE_SUFFIX));
    if !bridge.is_file() {
        return Err(format!(
            "{} was not found next to Loki.",
            bridge.file_name().unwrap_or_default().to_string_lossy()
        ));
    }
    let mut command = Command::new(&bridge);
    command.arg("install-browser");
    #[cfg(windows)]
    {
        use std::os::windows::process::CommandExt as _;
        const CREATE_NO_WINDOW: u32 = 0x0800_0000;
        command.creation_flags(CREATE_NO_WINDOW);
    }
    let output = command.output().map_err(|error| error.to_string())?;
    let text = |bytes: &[u8]| String::from_utf8_lossy(bytes).trim().to_owned();
    if output.status.success() {
        let said = text(&output.stdout);
        Ok(if said.is_empty() {
            "Browser integration installed.".into()
        } else {
            said
        })
    } else {
        Err(format!("Installation failed. {}", text(&output.stderr)))
    }
}

impl App {
    pub(super) fn settings_view(&mut self, ui: &mut egui::Ui) {
        let Some((minutes, browsers, never_saved)) = self.session.with_vault(|vault| {
            let settings = vault.settings();
            (
                settings.auto_lock_minutes,
                settings.paired_browsers.clone(),
                settings.never_save_hosts.clone(),
            )
        }) else {
            return;
        };
        let pairing = self
            .session
            .pairing_code()
            .zip(self.session.pairing_window_remaining());
        let Screen::Settings(state) = &mut self.screen else {
            return;
        };
        let now = SystemTime::now()
            .duration_since(UNIX_EPOCH)
            .map_or(0, |time| time.as_secs());
        let mut new_minutes = None;
        let mut change = None;
        let mut remove: Option<Uuid> = None;
        let mut install = false;
        let mut offer_again: Option<String> = None;
        let mut pair = false;
        let installing = self.installing_browser;

        egui::ScrollArea::vertical()
            .auto_shrink(false)
            .show(ui, |ui| {
                ui.heading("Auto-lock");
                ui.horizontal(|ui| {
                    ui.label("Lock after");
                    let mut value = state.minutes.unwrap_or(minutes);
                    let edit = ui.add(egui::DragValue::new(&mut value).range(1..=1440));
                    ui.label("minutes without use");
                    if edit.changed() {
                        state.minutes = Some(value);
                    }
                    if !edit.dragged() && !edit.has_focus() {
                        new_minutes = state.minutes.take().filter(|&value| value != minutes);
                    }
                });

                ui.add_space(16.0);
                ui.heading("Master password");
                ui.scope(|ui| {
                    ui.set_max_width(320.0);
                    password_field(ui, &mut state.current, false, "Current master password");
                    password_field(ui, &mut state.new, false, "New master password");
                    password_field(ui, &mut state.confirm, false, "Repeat the new password");
                });
                let filled =
                    !state.current.is_empty() && !state.new.is_empty() && !state.confirm.is_empty();
                if ui
                    .add_enabled(filled, egui::Button::new("Change master password"))
                    .clicked()
                {
                    if state.new.chars().count() < 8 {
                        state.password_error = Some("Use at least 8 characters.");
                    } else if *state.new != *state.confirm {
                        state.password_error = Some("The two new passwords are different.");
                    } else {
                        state.password_error = None;
                        change = Some((
                            Secret::new(state.current.as_str()),
                            Secret::new(state.new.as_str()),
                        ));
                    }
                }
                if let Some(error) = state.password_error {
                    ui.colored_label(ui.visuals().error_fg_color, error);
                }
                ui.label(
                    egui::RichText::new(
                        "A forgotten master password cannot be recovered. Older copies of the \
                         vault file still open with the old one.",
                    )
                    .weak(),
                );

                ui.add_space(16.0);
                ui.heading("Paired browsers");
                if browsers.is_empty() {
                    ui.label(egui::RichText::new("None.").weak());
                }
                for browser in &browsers {
                    ui.push_id(browser.id, |ui| {
                        ui.horizontal(|ui| {
                            if ui.button("Remove").clicked() {
                                remove = Some(browser.id);
                            }
                            ui.label(format!(
                                "{}  (self-reported name; paired {})",
                                visible::line(&browser.name),
                                ago(now.saturating_sub(browser.created_at))
                            ));
                        });
                    });
                }

                if !never_saved.is_empty() {
                    ui.add_space(16.0);
                    ui.heading("Never offer to save");
                    for host in &never_saved {
                        ui.push_id(host, |ui| {
                            ui.horizontal(|ui| {
                                if ui.button("Remove").clicked() {
                                    offer_again = Some(host.clone());
                                }
                                ui.label(visible::line(host));
                            });
                        });
                    }
                }

                ui.add_space(16.0);
                ui.heading("Browser autofill");
                ui.label(
                    "Registers Loki with Chrome, Edge, Brave and Chromium for your account. Then \
                     load the extension folder with \u{201C}Load unpacked\u{201D}.",
                );
                if ui
                    .add_enabled(
                        !installing,
                        egui::Button::new("Install browser integration"),
                    )
                    .clicked()
                {
                    install = true;
                }
                match &state.install_result {
                    Some(Ok(text)) => {
                        ui.label(text);
                    }
                    Some(Err(text)) => {
                        ui.colored_label(ui.visuals().error_fg_color, text);
                    }
                    None => {}
                }
                ui.add_space(8.0);
                if let Some((code, left)) = pairing {
                    // Redraw as the next second passes, only while this is shown.
                    ui.ctx().request_repaint_after(
                        Duration::from_nanos(u64::from(left.subsec_nanos()))
                            .max(Duration::from_millis(20)),
                    );
                    ui.label("Type this code into the Loki extension popup, then click Pair.");
                    ui.horizontal(|ui| {
                        let code = egui::RichText::new(code).monospace().size(32.0).strong();
                        ui.add(egui::Label::new(code).selectable(false));
                        ui.label(format!("{} s left", left.as_secs_f32().ceil()));
                    });
                    let note = ui.label(
                        egui::RichText::new(
                            "The code works for one attempt. If it is refused, get a new one here.",
                        )
                        .weak(),
                    );
                    if std::mem::take(&mut state.reveal_code) {
                        note.scroll_to_me(Some(egui::Align::BOTTOM));
                    }
                } else {
                    ui.label(format!(
                        "To connect a browser, press this for a code and type it into the \
                         extension popup within {} seconds. Pairing is refused at any other time.",
                        PAIRING_WINDOW.as_secs()
                    ));
                    pair = ui.button("Pair a browser").clicked();
                }
            });

        if pair {
            self.session.open_pairing_window();
            state.reveal_code = true;
            ui.ctx().request_repaint();
        }

        if let Some(minutes) = new_minutes {
            let result = self.session.with_vault(|vault| {
                change_settings(vault, |settings| settings.auto_lock_minutes = minutes)
            });
            self.saved(result);
        }
        if let Some(id) = remove {
            let result = self.session.with_vault(|vault| {
                change_settings(vault, |settings| {
                    settings.paired_browsers.retain(|browser| browser.id != id);
                })
            });
            if self.saved(result) {
                self.say("Browser removed. It must pair again to fill logins.");
            }
        }
        if let Some(host) = offer_again {
            let result = self.session.with_vault(|vault| {
                change_settings(vault, |settings| {
                    settings.never_save_hosts.retain(|saved| *saved != host);
                })
            });
            self.saved(result);
        }
        if let Some((current, new)) = change {
            // Re-encrypting takes a while and holds the vault throughout.
            self.changing_password = true;
            let session = Arc::clone(&self.session);
            let jobs = Arc::clone(&self.jobs);
            thread::spawn(move || {
                let result = session.with_vault(|vault| vault.change_password(&current, &new));
                jobs(JobDone::PasswordChanged(result));
            });
        }
        if install {
            self.installing_browser = true;
            let jobs = Arc::clone(&self.jobs);
            thread::spawn(move || jobs(JobDone::BrowserInstalled(install_browser())));
        }
    }
}
