//! Adding and changing an entry, with the password generator.

use loki_core::{
    AccessPolicy, EntryDraft, Permissions, Secret, Tool, generator,
    generator::{GeneratorOptions, MAX_LENGTH, MIN_LENGTH},
};
use uuid::Uuid;
use zeroize::Zeroizing;

use super::{
    app::{App, Screen, mark_secret_focus},
    visible,
    widgets::password_field,
};

#[derive(Default)]
pub struct Editor {
    /// `None` for a new entry.
    id: Option<Uuid>,
    /// When the entry had last changed as it was opened.
    loaded_at: u64,
    title: String,
    username: String,
    password: Zeroizing<String>,
    urls: String,
    tags: String,
    notes: Zeroizing<String>,
    access: Permissions,
    reveal: bool,
    show_generator: bool,
    confirm_delete: bool,
    focused: bool,
}

impl Editor {
    pub fn new() -> Self {
        Self::default()
    }

    pub fn conceal(&mut self) {
        self.reveal = false;
        self.confirm_delete = false;
    }

    fn draft(&self) -> EntryDraft {
        let split = |text: &str, separator: char| -> Vec<String> {
            text.split(separator)
                .map(str::trim)
                .filter(|part| !part.is_empty())
                .map(str::to_owned)
                .collect()
        };
        EntryDraft {
            title: self.title.trim().to_owned(),
            username: self.username.clone(),
            password: Secret::new(self.password.as_str()),
            urls: split(&self.urls, '\n'),
            notes: self.notes.to_string(),
            tags: split(&self.tags, ','),
            access: self.access,
        }
    }
}

enum Action {
    Save,
    Cancel,
    Delete,
}

fn generator_controls(ui: &mut egui::Ui, options: &mut GeneratorOptions) {
    ui.add(egui::Slider::new(&mut options.length, MIN_LENGTH..=MAX_LENGTH).text("characters"));
    ui.horizontal_wrapped(|ui| {
        ui.checkbox(&mut options.lowercase, "a-z");
        ui.checkbox(&mut options.uppercase, "A-Z");
        ui.checkbox(&mut options.digits, "0-9");
        ui.checkbox(&mut options.symbols, "Symbols");
    });
}

fn tool_label(tool: Tool) -> &'static str {
    match tool {
        Tool::GetPassword => "Read the password",
        Tool::CopyPassword => "Copy the password",
        Tool::RunWithSecret => "Run a program with it",
        Tool::UpdateEntry => "Change this entry",
        Tool::DeleteEntry => "Delete this entry",
    }
}

/// What allowing `tool` lets any program under the user's account do.
fn risk(tool: Tool) -> &'static str {
    match tool {
        Tool::GetPassword => "read this password",
        Tool::CopyPassword => "put this password on the clipboard and read it there",
        Tool::RunWithSecret => "run any program with this password, and so obtain it",
        Tool::UpdateEntry => {
            "change this password, or add a web address for autofill to offer it on"
        }
        Tool::DeleteEntry => "delete this entry",
    }
}

fn permission_controls(ui: &mut egui::Ui, permissions: &mut Permissions) {
    ui.label("When an AI client wants to");
    egui::Grid::new("permissions")
        .num_columns(3)
        .show(ui, |ui| {
            for tool in Tool::ALL {
                ui.label(tool_label(tool)).on_hover_text(tool.name());
                let mut policy = permissions.get(tool);
                ui.radio_value(&mut policy, AccessPolicy::Ask, "Ask");
                ui.radio_value(&mut policy, AccessPolicy::Allow, "Allow");
                permissions.set(tool, policy);
                ui.end_row();
            }
        });
    ui.horizontal(|ui| {
        for (text, policy) in [
            ("Ask for all", AccessPolicy::Ask),
            ("Allow all", AccessPolicy::Allow),
        ] {
            if ui.small_button(text).clicked() {
                for tool in Tool::ALL {
                    permissions.set(tool, policy);
                }
            }
        }
    });
    if permissions.allowed().next().is_some() {
        let mut warning =
            "While the vault is unlocked, any program running under your account can, \
             without asking you:"
                .to_owned();
        for tool in permissions.allowed() {
            warning.push_str("\n\u{2022} ");
            warning.push_str(risk(tool));
        }
        ui.colored_label(ui.visuals().warn_fg_color, warning);
    }
}

impl App {
    pub(super) fn open_entry(&mut self, id: Uuid) {
        let entry = self
            .session
            .with_vault(|vault| vault.get(id).cloned())
            .flatten();
        let Some(entry) = entry else {
            self.list.invalidate();
            return;
        };
        let mut password = Zeroizing::new(String::with_capacity(256));
        password.push_str(entry.password.expose());
        self.screen = Screen::Editor(Box::new(Editor {
            id: Some(id),
            loaded_at: entry.updated_at,
            title: entry.title.clone(),
            username: entry.username.clone(),
            password,
            urls: entry.urls.join("\n"),
            tags: entry.tags.join(", "),
            notes: Zeroizing::new(entry.notes.clone()),
            access: entry.access,
            ..Editor::default()
        }));
    }

    pub(super) fn editor_view(&mut self, ui: &mut egui::Ui) {
        let Screen::Editor(editor) = &mut self.screen else {
            return;
        };
        let options = &mut self.generator;
        let mut action = None;
        let mut copy: Option<(Secret, &str)> = None;
        let mut username_copied = false;
        let mut generator_error = None;

        ui.heading(if editor.id.is_some() {
            "Edit entry"
        } else {
            "New entry"
        });
        egui::Panel::bottom("editor-buttons").show(ui, |ui| {
            ui.add_space(6.0);
            ui.horizontal_wrapped(|ui| {
                if ui
                    .add_enabled(!editor.title.trim().is_empty(), egui::Button::new("Save"))
                    .clicked()
                {
                    action = Some(Action::Save);
                }
                if ui.button("Cancel").clicked() {
                    action = Some(Action::Cancel);
                }
                if editor.id.is_some() {
                    ui.add_space(24.0);
                    if editor.confirm_delete {
                        ui.label("Delete this entry?");
                        if ui.button("Yes, delete").clicked() {
                            action = Some(Action::Delete);
                        }
                        if ui.button("Keep it").clicked() {
                            editor.confirm_delete = false;
                        }
                    } else if ui.button("Delete\u{2026}").clicked() {
                        editor.confirm_delete = true;
                    }
                }
            });
        });
        egui::ScrollArea::vertical()
            .auto_shrink(false)
            .show(ui, |ui| {
                let full = f32::INFINITY;
                ui.label("Title");
                let title =
                    ui.add(egui::TextEdit::singleline(&mut editor.title).desired_width(full));
                if !editor.focused && editor.id.is_none() {
                    title.request_focus();
                }
                editor.focused = true;

                ui.add_space(4.0);
                ui.horizontal(|ui| {
                    ui.label("Username");
                    if ui.small_button("Copy").clicked() {
                        ui.ctx().copy_text(editor.username.clone());
                        username_copied = true;
                    }
                });
                ui.add(egui::TextEdit::singleline(&mut editor.username).desired_width(full));

                ui.add_space(4.0);
                ui.horizontal(|ui| {
                    ui.label("Password");
                    ui.checkbox(&mut editor.reveal, "Show");
                    if ui.small_button("Copy").clicked() {
                        copy = Some((Secret::new(editor.password.as_str()), "Password"));
                    }
                    if ui.small_button("Generate").clicked() {
                        match generator::generate(options) {
                            Ok(new) => {
                                editor.password.clear();
                                editor.password.push_str(new.expose());
                            }
                            Err(error) => generator_error = Some(error.to_string()),
                        }
                    }
                    ui.toggle_value(&mut editor.show_generator, "Options");
                });
                password_field(ui, &mut editor.password, editor.reveal, "");
                if editor.show_generator {
                    ui.group(|ui| generator_controls(ui, options));
                }

                ui.add_space(4.0);
                ui.label("Web addresses, one per line");
                ui.add(
                    egui::TextEdit::multiline(&mut editor.urls)
                        .desired_rows(2)
                        .hint_text("https://example.com")
                        .desired_width(full),
                );
                ui.add_space(4.0);
                ui.label("Tags, separated by commas");
                ui.add(egui::TextEdit::singleline(&mut editor.tags).desired_width(full));
                ui.add_space(4.0);
                ui.label("Notes");
                let notes = ui.add(
                    egui::TextEdit::multiline(&mut *editor.notes)
                        .desired_rows(3)
                        .desired_width(full),
                );
                if notes.has_focus() {
                    mark_secret_focus(ui.ctx());
                }

                ui.add_space(8.0);
                permission_controls(ui, &mut editor.access);
                // Other programs can write these fields, so show what is really in them.
                let odd = [&editor.title, &editor.username, &editor.urls]
                    .iter()
                    .any(|text| {
                        let text = text.replace('\n', " ");
                        visible::line(&text) != text
                    });
                if odd {
                    ui.colored_label(
                        ui.visuals().warn_fg_color,
                        "The title, username or an address contains invisible or \
                         direction-changing characters.",
                    );
                }
            });

        if username_copied {
            self.say("Username copied.");
        }
        if let Some((secret, what)) = copy {
            self.copy(&secret, what);
        }
        if let Some(error) = generator_error {
            self.complain(error);
        }
        match action {
            Some(Action::Save) => self.save_entry(),
            Some(Action::Cancel) => self.close_editor(),
            Some(Action::Delete) => self.delete_entry(),
            None => {}
        }
    }

    fn close_editor(&mut self) {
        self.screen = Screen::Entries;
        self.list.invalidate();
    }

    fn save_entry(&mut self) {
        let Screen::Editor(editor) = &mut self.screen else {
            return;
        };
        let (id, loaded_at, draft) = (editor.id, editor.loaded_at, editor.draft());
        let mut changed_since = None;
        let result = self.session.with_vault(|vault| match id {
            None => vault.add(draft).map(drop),
            Some(id) => {
                if let Some(entry) = vault.get(id)
                    && entry.updated_at != loaded_at
                {
                    changed_since = Some(entry.updated_at);
                    return Ok(());
                }
                vault.update(id, draft)
            }
        });
        if let Some(updated_at) = changed_since {
            editor.loaded_at = updated_at;
            self.complain(
                "Another program changed this entry after you opened it. Save again to replace \
                 its changes, or Cancel to see them.",
            );
        } else if self.saved(result) {
            self.say("Saved.");
            self.close_editor();
        }
    }

    fn delete_entry(&mut self) {
        let Screen::Editor(editor) = &self.screen else {
            return;
        };
        let Some(id) = editor.id else { return };
        let result = self.session.with_vault(|vault| vault.delete(id));
        if self.saved(result) {
            self.say("Entry deleted.");
            self.close_editor();
        }
    }
}
