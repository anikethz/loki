//! Copies secrets to the clipboard and clears them again.

use std::{
    sync::{Mutex, PoisonError},
    thread,
    time::Duration,
};

use loki_core::Secret;

pub const CLEAR_AFTER: Duration = Duration::from_secs(30);

struct State {
    /// Kept alive because on Linux the owner serves the contents.
    clipboard: Option<arboard::Clipboard>,
    ours: Option<Secret>,
    generation: u64,
}

static STATE: Mutex<State> = Mutex::new(State {
    clipboard: None,
    ours: None,
    generation: 0,
});

/// Copies `secret`, asking the system to keep it out of clipboard history, and
/// clears it after [`CLEAR_AFTER`] unless something else was copied since.
pub fn copy_secret(secret: &Secret) -> Result<(), arboard::Error> {
    let generation = {
        let mut state = STATE.lock().unwrap_or_else(PoisonError::into_inner);
        if state.clipboard.is_none() {
            state.clipboard = Some(arboard::Clipboard::new()?);
        }
        if let Some(clipboard) = state.clipboard.as_mut() {
            let set = clipboard.set();
            #[cfg(windows)]
            let set = {
                use arboard::SetExtWindows;
                set.exclude_from_history().exclude_from_cloud()
            };
            #[cfg(target_os = "macos")]
            let set = {
                use arboard::SetExtApple;
                set.exclude_from_history()
            };
            #[cfg(target_os = "linux")]
            let set = {
                use arboard::SetExtLinux;
                set.exclude_from_history()
            };
            set.text(secret.expose())?;
        }
        state.ours = Some(secret.clone());
        state.generation += 1;
        state.generation
    };
    thread::spawn(move || {
        thread::sleep(CLEAR_AFTER);
        clear(Some(generation));
    });
    Ok(())
}

/// Clears the clipboard if it still holds the last secret Loki copied.
pub fn clear_if_ours() {
    clear(None);
}

fn clear(only_generation: Option<u64>) {
    let mut state = STATE.lock().unwrap_or_else(PoisonError::into_inner);
    if only_generation.is_some_and(|g| g != state.generation) {
        return;
    }
    let Some(ours) = state.ours.take() else {
        return;
    };
    if let Some(clipboard) = state.clipboard.as_mut()
        && clipboard
            .get_text()
            .is_ok_and(|current| current == ours.expose())
    {
        let _ = clipboard.clear();
    }
}
