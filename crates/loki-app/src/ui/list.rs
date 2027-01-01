//! The searchable list of entries.

use loki_core::{EntrySummary, Secret};
use uuid::Uuid;

use super::{
    app::{App, Screen},
    editor::Editor,
    visible,
    widgets::allow_badge,
};

#[derive(Default)]
pub struct ListState {
    search: String,
    /// Matches for `search`; `None` when they need reading again.
    rows: Option<Vec<EntrySummary>>,
    focused: bool,
}

impl ListState {
    pub fn invalidate(&mut self) {
        self.rows = None;
    }

    pub fn forget_window(&mut self) {
        self.focused = false;
    }
}

enum Clicked {
    New,
    Edit(Uuid),
    CopyUsername(String),
    CopyPassword(Uuid),
}

impl App {
    pub(super) fn list_view(&mut self, ui: &mut egui::Ui) {
        let mut clicked = None;
        ui.horizontal(|ui| {
            ui.with_layout(egui::Layout::right_to_left(egui::Align::Center), |ui| {
                if ui.button("New entry").clicked() {
                    clicked = Some(Clicked::New);
                }
                let search = ui.add(
                    egui::TextEdit::singleline(&mut self.list.search)
                        .hint_text("Search title, username, address or tag")
                        .desired_width(f32::INFINITY),
                );
                if search.changed() {
                    self.list.invalidate();
                }
                if !self.list.focused {
                    search.request_focus();
                    self.list.focused = true;
                }
            });
        });
        ui.separator();

        if self.list.rows.is_none() {
            let query = &self.list.search;
            self.list.rows = self.session.with_vault(|vault| {
                vault
                    .search(query)
                    .into_iter()
                    .map(|entry| entry.summary())
                    .collect()
            });
        }
        let Some(rows) = &self.list.rows else { return };

        if rows.is_empty() {
            ui.add_space(24.0);
            ui.vertical_centered(|ui| {
                ui.label(if self.list.search.is_empty() {
                    "No entries yet. Add one with \u{201C}New entry\u{201D}."
                } else {
                    "Nothing matches that search."
                });
            });
        }
        egui::ScrollArea::vertical()
            .auto_shrink(false)
            .show(ui, |ui| {
                for row in rows {
                    ui.push_id(row.id, |ui| entry_row(ui, row, &mut clicked));
                    ui.separator();
                }
            });

        match clicked {
            Some(Clicked::New) => self.screen = Screen::Editor(Box::new(Editor::new())),
            Some(Clicked::Edit(id)) => self.open_entry(id),
            Some(Clicked::CopyUsername(username)) => {
                ui.ctx().copy_text(username);
                self.say("Username copied.");
            }
            Some(Clicked::CopyPassword(id)) => {
                let password: Option<Secret> = self
                    .session
                    .with_vault(|vault| vault.get(id).map(|entry| entry.password.clone()))
                    .flatten();
                if let Some(password) = password {
                    self.copy(&password, "Password");
                }
            }
            None => {}
        }
    }
}

fn entry_row(ui: &mut egui::Ui, row: &EntrySummary, clicked: &mut Option<Clicked>) {
    ui.horizontal(|ui| {
        ui.with_layout(egui::Layout::right_to_left(egui::Align::Center), |ui| {
            if ui.button("Edit").clicked() {
                *clicked = Some(Clicked::Edit(row.id));
            }
            if ui.button("Copy password").clicked() {
                *clicked = Some(Clicked::CopyPassword(row.id));
            }
            if !row.username.is_empty() && ui.button("Copy username").clicked() {
                *clicked = Some(Clicked::CopyUsername(row.username.clone()));
            }
            ui.with_layout(egui::Layout::top_down(egui::Align::Min), |ui| {
                ui.horizontal(|ui| {
                    allow_badge(ui, row.access);
                    let title = egui::RichText::new(visible::line(&row.title)).strong();
                    let title = ui.add(
                        egui::Label::new(title)
                            .truncate()
                            .sense(egui::Sense::click()),
                    );
                    if title.clicked() {
                        *clicked = Some(Clicked::Edit(row.id));
                    }
                });
                let mut detail = visible::line(&row.username);
                if let Some(url) = row.urls.first() {
                    if !detail.is_empty() {
                        detail.push_str("  \u{00B7}  ");
                    }
                    detail.push_str(&visible::line(url));
                }
                ui.add(egui::Label::new(egui::RichText::new(detail).weak()).truncate());
            });
        });
    });
}
