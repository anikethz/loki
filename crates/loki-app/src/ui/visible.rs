//! Makes text from other programs safe to read: control, bidirectional and
//! invisible characters are spelled out, so that what the user sees is what
//! will happen. Nothing is shortened.

use egui::{Color32, FontId, TextFormat, text::LayoutJob};

/// Characters that show as nothing, move other text around or pass for a space.
fn is_unsafe(c: char) -> bool {
    c.is_control()
        || (c != ' ' && c.is_whitespace())
        || matches!(c,
            '\u{00AD}'                  // soft hyphen
            | '\u{0300}'..='\u{036F}'   // combining marks
            | '\u{061C}'                // Arabic letter mark
            | '\u{115F}' | '\u{1160}' | '\u{3164}' | '\u{FFA0}' // invisible fillers
            | '\u{17B4}' | '\u{17B5}'
            | '\u{180B}'..='\u{180F}'
            | '\u{200B}'..='\u{200F}'   // zero width and direction marks
            | '\u{202A}'..='\u{202E}'   // embeddings and overrides
            | '\u{2060}'..='\u{206F}'   // invisible operators and isolates
            | '\u{2800}'                // blank braille
            | '\u{FE00}'..='\u{FE0F}'   // variation selectors
            | '\u{FEFF}'
            | '\u{FFF0}'..='\u{FFFF}'
            | '\u{E000}'..='\u{F8FF}'   // private use
            | '\u{E0000}'..='\u{E0FFF}' // tags
            | '\u{F0000}'..='\u{10FFFF}')
}

fn code(c: char) -> String {
    format!("[U+{:04X}]", u32::from(c))
}

/// For ordinary screens: unsafe characters become their code points.
pub fn line(text: &str) -> String {
    let mut out = String::with_capacity(text.len());
    for c in text.chars() {
        if is_unsafe(c) {
            out.push_str(&code(c));
        } else {
            out.push(c);
        }
    }
    out
}

#[derive(Debug, PartialEq)]
pub struct Piece {
    pub text: String,
    /// Stands for something in the original; drawn highlighted, so it can't be
    /// confused with the same characters typed literally.
    pub marked: bool,
}

/// Splits `text` for an approval prompt. Besides unsafe characters, this spells
/// out characters the font can't draw, and marks spaces that would otherwise go
/// unnoticed (at either end, or several together).
pub fn pieces(text: &str, mut has_glyph: impl FnMut(char) -> bool) -> Vec<Piece> {
    let chars: Vec<char> = text.chars().collect();
    let first = chars.iter().position(|&c| c != ' ').unwrap_or(chars.len());
    let last = chars.iter().rposition(|&c| c != ' ').unwrap_or(0);
    let mut out: Vec<Piece> = Vec::new();
    let mut push = |text: &str, marked: bool| match out.last_mut() {
        Some(piece) if piece.marked == marked => piece.text.push_str(text),
        _ => out.push(Piece {
            text: text.to_owned(),
            marked,
        }),
    };
    for (i, &c) in chars.iter().enumerate() {
        let mut buffer = [0; 4];
        if c == ' ' {
            let odd = i < first
                || i > last
                || (i > 0 && chars[i - 1] == ' ')
                || chars.get(i + 1) == Some(&' ');
            push(if odd { "\u{00B7}" } else { " " }, odd);
        } else if is_unsafe(c) || (!c.is_ascii() && !has_glyph(c)) {
            push(&code(c), true);
        } else {
            push(c.encode_utf8(&mut buffer), false);
        }
    }
    if chars.is_empty() {
        push("(empty)", true);
    }
    out
}

/// Lays out [`pieces`] for a label that wraps anywhere rather than truncating.
pub fn job(ui: &egui::Ui, text: &str, font: FontId) -> LayoutJob {
    let pieces = ui.fonts_mut(|fonts| pieces(text, |c| fonts.has_glyph(&font, c)));
    let color = ui.visuals().strong_text_color();
    let mut job = LayoutJob::default();
    job.wrap.break_anywhere = true;
    for piece in pieces {
        let mut format = TextFormat::simple(font.clone(), color);
        if piece.marked {
            format.color = Color32::WHITE;
            format.background = Color32::from_rgb(176, 32, 32);
        }
        job.append(&piece.text, 0.0, format);
    }
    job
}

#[cfg(test)]
mod tests {
    use super::*;

    fn flat(text: &str) -> Vec<(String, bool)> {
        pieces(text, |c| c != '\u{6F22}')
            .into_iter()
            .map(|p| (p.text, p.marked))
            .collect()
    }

    #[test]
    fn direction_overrides_and_line_breaks_are_spelled_out() {
        assert_eq!(line("a\u{202E}b\nc\u{200B}"), "a[U+202E]b[U+000A]c[U+200B]");
        assert_eq!(line("plain é text"), "plain é text");
    }

    #[test]
    fn spelled_out_characters_differ_from_literal_ones() {
        assert_eq!(flat("[U+202E]"), [("[U+202E]".into(), false)]);
        assert_eq!(flat("\u{202E}"), [("[U+202E]".into(), true)]);
    }

    #[test]
    fn empty_arguments_odd_spaces_and_missing_glyphs_are_marked() {
        assert_eq!(flat(""), [("(empty)".into(), true)]);
        assert_eq!(
            flat(" a b "),
            [
                ("\u{00B7}".into(), true),
                ("a b".into(), false),
                ("\u{00B7}".into(), true)
            ]
        );
        assert_eq!(flat("a  b")[1], ("\u{00B7}\u{00B7}".into(), true));
        assert_eq!(flat("\u{6F22}"), [("[U+6F22]".into(), true)]);
        assert_eq!(flat("\u{3000}"), [("[U+3000]".into(), true)]);
    }
}
