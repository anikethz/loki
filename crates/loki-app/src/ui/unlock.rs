//! Creating a vault and unlocking it.

use std::{sync::Arc, thread};

use loki_core::{Secret, VaultError};
use zeroize::{Zeroize as _, Zeroizing};

use super::{
    app::{App, Command, JobDone},
    icons,
    widgets::password_field,
};

const MIN_MASTER_CHARS: usize = 8;

/// Error messages start in lower case; make them read as a sentence.
fn sentence(message: &str) -> String {
    let mut chars = message.chars();
    let first = chars.next().map(|c| c.to_ascii_uppercase());
    first.into_iter().chain(chars).chain(['.']).collect()
}

#[derive(Default)]
pub struct UnlockState {
    master: Zeroizing<String>,
    confirm: Zeroizing<String>,
    reveal: bool,
    /// Argon2 is running.
    opening: bool,
    error: Option<String>,
    focused: bool,
    logo: Option<egui::TextureHandle>,
}

impl UnlockState {
    pub fn conceal(&mut self) {
        self.reveal = false;
    }

    /// Drops what belonged to a window that no longer exists.
    pub fn forget_window(&mut self) {
        self.logo = None;
        self.focused = false;
    }

    pub fn opened(&mut self, result: Result<(), VaultError>) {
        self.opening = false;
        self.focused = false;
        match result {
            Ok(()) => {
                self.master.zeroize();
                self.confirm.zeroize();
                self.error = None;
            }
            Err(error) => {
                self.master.zeroize();
                self.error = Some(sentence(&error.to_string()));
            }
        }
    }

    fn logo(&mut self, ctx: &egui::Context) -> Option<egui::TextureHandle> {
        if self.logo.is_none() {
            let image = icons::decode(icons::LOGO_MASK)?;
            let size = [image.width() as usize, image.height() as usize];
            let image = egui::ColorImage::from_rgba_unmultiplied(size, image.as_raw());
            self.logo = Some(ctx.load_texture("logo", image, egui::TextureOptions::LINEAR));
        }
        self.logo.clone()
    }
}

impl App {
    pub(super) fn unlock_view(&mut self, ui: &mut egui::Ui) {
        let create = !self.session.vault_exists();
        let mut submit = false;
        let mut hide = false;
        egui::CentralPanel::default().show(ui, |ui| {
            egui::ScrollArea::vertical()
                .auto_shrink(false)
                .show(ui, |ui| {
                    let state = &mut self.unlock;
                    ui.vertical_centered(|ui| {
                        ui.add_space(16.0);
                        if let Some(logo) = state.logo(ui.ctx()) {
                            let height = if create { 150.0 } else { 180.0 };
                            ui.add(
                                egui::Image::new(&logo)
                                    .max_height(height)
                                    .tint(ui.visuals().strong_text_color()),
                            );
                        }
                        ui.add_space(12.0);
                        ui.heading(if create {
                            "Create your vault"
                        } else {
                            "Unlock your vault"
                        });
                        ui.add_space(8.0);
                        ui.scope(|ui| {
                            ui.set_max_width(320.0);
                            let first = password_field(
                                ui,
                                &mut state.master,
                                state.reveal,
                                "Master password",
                            );
                            if !state.focused {
                                first.request_focus();
                                state.focused = true;
                            }
                            let mut last = first;
                            if create {
                                last = password_field(
                                    ui,
                                    &mut state.confirm,
                                    state.reveal,
                                    "Repeat the master password",
                                );
                            }
                            ui.checkbox(&mut state.reveal, "Show");
                            let enter = last.lost_focus()
                                && ui.input(|input| input.key_pressed(egui::Key::Enter));

                            if create {
                                ui.add_space(8.0);
                                ui.colored_label(
                                    ui.visuals().warn_fg_color,
                                    "A forgotten master password cannot be recovered. There is \
                                     no reset: the passwords in the vault would be lost.",
                                );
                            }
                            ui.add_space(8.0);
                            let label = match (state.opening, create) {
                                (true, _) => "Working\u{2026}",
                                (false, true) => "Create vault",
                                (false, false) => "Unlock",
                            };
                            let button = ui.add_enabled(
                                !state.opening && !state.master.is_empty(),
                                egui::Button::new(label).min_size(egui::vec2(140.0, 28.0)),
                            );
                            submit = !state.opening
                                && !state.master.is_empty()
                                && (button.clicked() || enter);
                        });
                        if let Some(error) = &state.error {
                            ui.add_space(8.0);
                            ui.colored_label(ui.visuals().error_fg_color, error);
                        }
                        ui.add_space(16.0);
                        hide = ui.button("Hide to tray").clicked();
                    });
                });
        });
        if hide {
            self.command(Command::Hide);
        }
        if submit {
            self.open_vault(create);
        }
    }

    /// Derives the key on another thread.
    fn open_vault(&mut self, create: bool) {
        let state = &mut self.unlock;
        if create {
            if state.master.chars().count() < MIN_MASTER_CHARS {
                state.error = Some(format!("Use at least {MIN_MASTER_CHARS} characters."));
                return;
            }
            if *state.master != *state.confirm {
                state.error = Some("The two passwords are different.".into());
                return;
            }
        }
        state.error = None;
        state.opening = true;
        state.reveal = false;
        let master = Secret::new(state.master.as_str());
        let session = Arc::clone(&self.session);
        let jobs = Arc::clone(&self.jobs);
        thread::spawn(move || {
            let result = if create {
                session.create(&master)
            } else {
                session.unlock(&master)
            };
            jobs(JobDone::Opened(result));
        });
    }
}
