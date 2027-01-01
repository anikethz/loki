//! What MCP clients and browsers have asked for this session.

use super::{app::App, visible, widgets::ago};

impl App {
    pub(super) fn activity_view(&mut self, ui: &mut egui::Ui) {
        let activity = self.session.activity();
        if activity.is_empty() {
            ui.label("Nothing has asked for anything since Loki started.");
            return;
        }
        ui.label(egui::RichText::new("Client names are self-reported and unverified.").weak());
        ui.separator();
        egui::ScrollArea::vertical()
            .auto_shrink(false)
            .show(ui, |ui| {
                for item in activity.iter().rev() {
                    let age = item.at.elapsed().map_or(0, |age| age.as_secs());
                    ui.horizontal_wrapped(|ui| {
                        ui.label(egui::RichText::new(ago(age)).weak());
                        ui.label(egui::RichText::new(visible::line(&item.client_name)).strong());
                        // Reads that used no password fade into the background.
                        let mut description = egui::RichText::new(visible::line(&item.description));
                        if item.routine {
                            description = description.weak();
                        }
                        ui.label(description);
                        ui.label(egui::RichText::new(visible::line(&item.result)).italics());
                    });
                    ui.separator();
                }
            });
    }
}
