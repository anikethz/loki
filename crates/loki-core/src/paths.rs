//! Locations and fixed identifiers shared by the app, the bridge and the extension.

use std::path::PathBuf;

/// Overrides the data directory. Used by tests to stay away from a real vault.
pub const DATA_DIR_ENV: &str = "LOKI_DATA_DIR";

/// Stops the bridge from starting the app. Used by tests.
pub const NO_AUTOSTART_ENV: &str = "LOKI_NO_AUTOSTART";

/// ID of the extension, fixed by the `key` field in `extension/manifest.json`.
pub const EXTENSION_ID: &str = "iiehhgdhbjfkifincifijdofgpinpmke";

/// Native messaging host name registered with the browser.
pub const NATIVE_HOST_NAME: &str = "com.loki.bridge";

/// Fails if [`DATA_DIR_ENV`] is set to a relative path, which would mean
/// something else in every process. Both programs call this at startup.
pub fn check_environment() -> Result<(), String> {
    match std::env::var_os(DATA_DIR_ENV) {
        Some(dir) if !dir.is_empty() && !std::path::Path::new(&dir).is_absolute() => {
            Err(format!("{DATA_DIR_ENV} must be an absolute path"))
        }
        _ => Ok(()),
    }
}

/// # Panics
///
/// If [`check_environment`] fails: falling back would open the real vault for
/// someone who believes they are using another one.
pub fn data_dir() -> PathBuf {
    if let Err(error) = check_environment() {
        panic!("{error}");
    }
    match std::env::var_os(DATA_DIR_ENV) {
        Some(dir) if !dir.is_empty() => PathBuf::from(dir),
        _ => dirs::data_local_dir()
            .unwrap_or_else(|| PathBuf::from("."))
            .join("loki"),
    }
}

pub fn vault_path() -> PathBuf {
    data_dir().join("vault.loki")
}
