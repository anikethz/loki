//! Small pieces shared by the screens.

use loki_core::AccessPolicy;
use zeroize::Zeroizing;

use super::app::mark_secret_focus;

/// A single-line field for a secret. Space is reserved up front so that typing
/// doesn't leave copies behind as the text grows.
pub fn password_field(
    ui: &mut egui::Ui,
    text: &mut Zeroizing<String>,
    reveal: bool,
    hint: &str,
) -> egui::Response {
    if text.capacity() < 256 {
        text.reserve(256);
    }
    let response = ui.add(
        egui::TextEdit::singleline(&mut **text)
            .password(!reveal)
            .hint_text(hint)
            .desired_width(f32::INFINITY),
    );
    // Copying a revealed password must clear like the copy buttons do.
    if response.has_focus() {
        mark_secret_focus(ui.ctx());
    }
    response
}

/// Marks entries that AI clients may read without asking.
pub fn allow_badge(ui: &mut egui::Ui, access: AccessPolicy) {
    if access != AccessPolicy::Allow {
        return;
    }
    let orange = egui::Color32::from_rgb(214, 126, 0);
    egui::Frame::new()
        .fill(orange)
        .corner_radius(4)
        .inner_margin(egui::Margin::symmetric(5, 1))
        .show(ui, |ui| {
            ui.label(
                egui::RichText::new("Allow")
                    .small()
                    .color(egui::Color32::BLACK),
            );
        })
        .response
        .on_hover_text("AI clients can read this password without asking");
}

/// "just now", "5 min ago" and so on; needs no time zone.
pub fn ago(seconds: u64) -> String {
    match seconds {
        0..60 => "just now".into(),
        60..3600 => format!("{} min ago", seconds / 60),
        3600..86400 => format!("{} h ago", seconds / 3600),
        _ => format!("{} days ago", seconds / 86400),
    }
}
