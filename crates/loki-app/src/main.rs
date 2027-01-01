#![cfg_attr(all(windows, not(debug_assertions)), windows_subsystem = "windows")]

use loki_app::{clipboard, service, session::Session, ui};
use loki_core::paths;

/// The app may be started by an AI client's bridge, so what that client chose
/// (working folder, library overrides) must not decide which code gets loaded.
fn harden_process() {
    #[cfg(windows)]
    {
        use windows_sys::Win32::System::LibraryLoader::{
            LOAD_LIBRARY_SEARCH_DEFAULT_DIRS, SetDefaultDllDirectories,
        };
        // SAFETY: no pointers; called before any thread is started.
        unsafe {
            SetDefaultDllDirectories(LOAD_LIBRARY_SEARCH_DEFAULT_DIRS);
            std::env::remove_var("GLUTIN_WGL_OPENGL_DLL");
        }
    }
    if let Ok(exe) = std::env::current_exe()
        && let Some(folder) = exe.parent()
    {
        let _ = std::env::set_current_dir(folder);
    }
}

/// A release build on Windows has no console, so say why it could not start.
fn report_failure(error: &anyhow::Error) {
    #[cfg(all(windows, not(debug_assertions)))]
    {
        use windows_sys::Win32::UI::WindowsAndMessaging::{MB_ICONERROR, MB_OK, MessageBoxW};
        let wide = |text: &str| text.encode_utf16().chain([0]).collect::<Vec<u16>>();
        let (text, title) = (wide(&format!("{error:#}")), wide("Loki could not run"));
        // SAFETY: both strings are NUL-terminated and outlive the call.
        unsafe {
            MessageBoxW(
                std::ptr::null_mut(),
                text.as_ptr(),
                title.as_ptr(),
                MB_OK | MB_ICONERROR,
            );
        }
    }
    let _ = error;
}

fn main() -> anyhow::Result<()> {
    harden_process();
    run().inspect_err(report_failure)
}

fn run() -> anyhow::Result<()> {
    paths::check_environment().map_err(anyhow::Error::msg)?;
    let session = Session::new(paths::vault_path());
    let _service = match service::start(session.clone())? {
        service::Started::Running(service) => service,
        // The running copy has been asked to show its window.
        service::Started::AlreadyRunning => return Ok(()),
    };
    let result = ui::run(session.clone());
    session.lock();
    clipboard::clear_if_ours();
    result
}
