//! The Loki desktop app. The session is shared by the service (local socket)
//! and the UI (window and tray), which do not call each other directly.

pub mod clipboard;
pub mod service;
pub mod session;
pub mod ui;
