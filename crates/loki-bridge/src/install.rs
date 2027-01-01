//! `loki-bridge install-browser`: registers the native messaging host for this
//! user. Where it writes is passed in, so tests leave the real system alone.
//!
//! Locations:
//! - Edge: Microsoft's native messaging documentation.
//! - Chrome and Chromium: Google's native messaging documentation.
//! - Brave: it has no location of its own on Windows or macOS. On Windows it
//!   reads Chromium's and Chrome's registry keys; `brave-core`'s
//!   `brave_main_delegate.cc` points macOS at Chrome's folder and Linux at
//!   Brave's own.

use std::{
    fs, io,
    path::{Path, PathBuf},
};

use loki_core::paths;
use serde_json::json;

#[derive(Clone, Copy, Debug, PartialEq, Eq)]
#[cfg_attr(not(test), allow(dead_code))] // Only one is built per system.
pub enum Os {
    Windows,
    Linux,
    Mac,
}

impl Os {
    fn current() -> Self {
        if cfg!(windows) {
            Self::Windows
        } else if cfg!(target_os = "macos") {
            Self::Mac
        } else {
            Self::Linux
        }
    }
}

/// Where per-user registrations go.
pub struct Layout {
    pub os: Os,
    pub home: PathBuf,
    /// Linux: `$XDG_CONFIG_HOME`, or `~/.config`.
    pub config: PathBuf,
    /// Windows: where the manifest the registry points to is kept.
    pub data: PathBuf,
}

impl Layout {
    fn current() -> io::Result<Self> {
        let home = std::env::home_dir()
            .filter(|home| home.is_absolute())
            .ok_or_else(|| io::Error::new(io::ErrorKind::NotFound, "no home directory"))?;
        let config = std::env::var_os("XDG_CONFIG_HOME")
            .map(PathBuf::from)
            .filter(|dir| dir.is_absolute())
            .unwrap_or_else(|| home.join(".config"));
        let data = std::path::absolute(paths::data_dir())?;
        Ok(Self {
            os: Os::current(),
            home,
            config,
            data,
        })
    }

    /// The manifest files, with the browsers that read each.
    fn manifests(&self) -> Vec<(&'static str, PathBuf)> {
        let file = format!("{}.json", paths::NATIVE_HOST_NAME);
        let hosts =
            |base: &Path, folder: &str| base.join(folder).join("NativeMessagingHosts").join(&file);
        match self.os {
            Os::Windows => vec![("all browsers", self.data.join(&file))],
            Os::Linux => [
                ("Chrome", "google-chrome"),
                ("Edge", "microsoft-edge"),
                ("Brave", "BraveSoftware/Brave-Browser"),
                ("Chromium", "chromium"),
            ]
            .map(|(browser, folder)| (browser, hosts(&self.config, folder)))
            .into(),
            Os::Mac => {
                let support = self.home.join("Library/Application Support");
                [
                    ("Chrome and Brave", "Google/Chrome"),
                    ("Edge", "Microsoft Edge"),
                    ("Chromium", "Chromium"),
                ]
                .map(|(browser, folder)| (browser, hosts(&support, folder)))
                .into()
            }
        }
    }

    /// Registry keys under `HKEY_CURRENT_USER`, with the browsers that read each.
    fn registry_keys(&self) -> Vec<(&'static str, String)> {
        if self.os != Os::Windows {
            return Vec::new();
        }
        [
            ("Chrome and Brave", r"Google\Chrome"),
            ("Edge", r"Microsoft\Edge"),
            ("Chromium and Brave", "Chromium"),
        ]
        .map(|(browser, vendor)| {
            let key = format!(
                r"Software\{vendor}\NativeMessagingHosts\{}",
                paths::NATIVE_HOST_NAME
            );
            (browser, key)
        })
        .into()
    }
}

/// The part of the Windows registry that is written.
pub trait Registry {
    /// Creates the key and sets its default value.
    fn set(&mut self, key: &str, value: &str) -> io::Result<()>;
    /// Removes the key; succeeds if it is not there.
    fn remove(&mut self, key: &str) -> io::Result<()>;
}

fn manifest(bridge: &Path) -> io::Result<String> {
    let path = bridge.to_str().ok_or_else(|| {
        io::Error::new(
            io::ErrorKind::InvalidData,
            "the path of loki-bridge is not valid Unicode",
        )
    })?;
    let manifest = json!({
        "name": paths::NATIVE_HOST_NAME,
        "description": "Loki password manager",
        "path": path,
        "type": "stdio",
        "allowed_origins": [format!("chrome-extension://{}/", paths::EXTENSION_ID)],
    });
    Ok(serde_json::to_string_pretty(&manifest)?)
}

/// Returns one line for each thing written.
pub fn install(
    layout: &Layout,
    bridge: &Path,
    registry: &mut impl Registry,
) -> io::Result<Vec<String>> {
    let text = manifest(bridge)?;
    let mut done = Vec::new();
    for (browser, path) in layout.manifests() {
        if let Some(parent) = path.parent() {
            fs::create_dir_all(parent)?;
        }
        fs::write(&path, &text)?;
        done.push(format!("{browser}: {}", path.display()));
    }
    let target = layout.manifests()[0].1.clone();
    for (browser, key) in layout.registry_keys() {
        registry.set(&key, &target.to_string_lossy())?;
        done.push(format!(r"{browser}: HKCU\{key}"));
    }
    Ok(done)
}

/// Returns one line for each thing removed.
pub fn uninstall(layout: &Layout, registry: &mut impl Registry) -> io::Result<Vec<String>> {
    let mut done = Vec::new();
    for (browser, key) in layout.registry_keys() {
        registry.remove(&key)?;
        done.push(format!(r"{browser}: HKCU\{key}"));
    }
    for (browser, path) in layout.manifests() {
        match fs::remove_file(&path) {
            Ok(()) => done.push(format!("{browser}: {}", path.display())),
            Err(e) if e.kind() == io::ErrorKind::NotFound => {}
            Err(e) => return Err(e),
        }
    }
    Ok(done)
}

pub fn run(remove: bool) -> anyhow::Result<()> {
    let layout = Layout::current()?;
    let mut registry = SystemRegistry;
    let done = if remove {
        uninstall(&layout, &mut registry)?
    } else {
        let bridge = std::env::current_exe()?;
        #[cfg(unix)]
        let bridge = bridge.canonicalize()?;
        install(&layout, &bridge, &mut registry)?
    };
    let verb = if remove { "Removed" } else { "Registered" };
    for line in done {
        println!("{verb} {line}");
    }
    Ok(())
}

struct SystemRegistry;

#[cfg(windows)]
fn wide(text: &str) -> Vec<u16> {
    text.encode_utf16().chain([0]).collect()
}

#[cfg(windows)]
fn check(status: u32) -> io::Result<()> {
    if status == 0 {
        Ok(())
    } else {
        Err(io::Error::from_raw_os_error(status as i32))
    }
}

#[cfg(windows)]
impl Registry for SystemRegistry {
    fn set(&mut self, key: &str, value: &str) -> io::Result<()> {
        use windows_sys::Win32::System::Registry::{HKEY_CURRENT_USER, REG_SZ, RegSetKeyValueW};
        let (key, value) = (wide(key), wide(value));
        // SAFETY: both strings end in NUL and the length is that of `value`.
        // A null value name means the default value; the key is created.
        check(unsafe {
            RegSetKeyValueW(
                HKEY_CURRENT_USER,
                key.as_ptr(),
                std::ptr::null(),
                REG_SZ,
                value.as_ptr().cast(),
                (value.len() * 2) as u32,
            )
        })
    }

    fn remove(&mut self, key: &str) -> io::Result<()> {
        use windows_sys::Win32::{
            Foundation::ERROR_FILE_NOT_FOUND,
            System::Registry::{HKEY_CURRENT_USER, RegDeleteKeyW},
        };
        let key = wide(key);
        // SAFETY: the string ends in NUL.
        match unsafe { RegDeleteKeyW(HKEY_CURRENT_USER, key.as_ptr()) } {
            ERROR_FILE_NOT_FOUND => Ok(()),
            status => check(status),
        }
    }
}

/// Only Windows registers through the registry; elsewhere no key is listed.
#[cfg(not(windows))]
impl Registry for SystemRegistry {
    fn set(&mut self, _: &str, _: &str) -> io::Result<()> {
        Err(io::ErrorKind::Unsupported.into())
    }

    fn remove(&mut self, _: &str) -> io::Result<()> {
        Err(io::ErrorKind::Unsupported.into())
    }
}

#[cfg(test)]
mod tests {
    use std::collections::BTreeMap;

    use serde_json::Value;

    use super::*;

    #[derive(Default)]
    struct Fake(BTreeMap<String, String>);

    impl Registry for Fake {
        fn set(&mut self, key: &str, value: &str) -> io::Result<()> {
            self.0.insert(key.into(), value.into());
            Ok(())
        }

        fn remove(&mut self, key: &str) -> io::Result<()> {
            self.0.remove(key);
            Ok(())
        }
    }

    fn layout(os: Os, root: &Path) -> Layout {
        Layout {
            os,
            home: root.join("home"),
            config: root.join("config"),
            data: root.join("data"),
        }
    }

    #[test]
    fn installs_and_removes_for_each_system() {
        for (os, files, keys) in [(Os::Windows, 1, 3), (Os::Linux, 4, 0), (Os::Mac, 3, 0)] {
            let root = tempfile::tempdir().unwrap();
            let layout = layout(os, root.path());
            let mut registry = Fake::default();
            let bridge = root.path().join("loki-bridge");

            let done = install(&layout, &bridge, &mut registry).unwrap();
            assert_eq!(done.len(), files + keys);
            assert_eq!(registry.0.len(), keys);
            for (_, path) in layout.manifests() {
                assert!(path.starts_with(root.path()));
                let manifest: Value =
                    serde_json::from_str(&fs::read_to_string(&path).unwrap()).unwrap();
                assert_eq!(manifest["name"], "com.loki.bridge");
                assert_eq!(manifest["type"], "stdio");
                assert_eq!(manifest["path"], bridge.to_str().unwrap());
                assert_eq!(
                    manifest["allowed_origins"],
                    json!(["chrome-extension://iiehhgdhbjfkifincifijdofgpinpmke/"])
                );
            }
            for value in registry.0.values() {
                assert!(Path::new(value).is_file());
            }

            uninstall(&layout, &mut registry).unwrap();
            assert!(registry.0.is_empty());
            assert!(layout.manifests().iter().all(|(_, path)| !path.exists()));
            // Removing twice is fine.
            assert!(uninstall(&layout, &mut registry).is_ok());
        }
    }
}
