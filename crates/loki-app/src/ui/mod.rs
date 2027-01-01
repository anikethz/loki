//! The window, tray icon and resource saver mode.
//!
//! Owner: UI builder.

mod activity;
mod app;
mod editor;
mod gfx;
mod icons;
mod list;
mod platform;
mod prompt;
mod settings;
mod shell;
mod tray;
mod unlock;
mod visible;
mod widgets;

use std::sync::Arc;

use crate::session::Session;

/// Runs the event loop on the calling (main) thread until the user quits.
/// Registers itself with [`Session::set_notifier`].
pub fn run(session: Arc<Session>) -> anyhow::Result<()> {
    shell::run(session)
}
