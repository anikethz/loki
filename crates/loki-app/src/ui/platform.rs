//! The few things that need the operating system directly.

/// Whether the taskbar and tray are dark. Only Windows can be asked.
#[cfg(windows)]
pub fn dark_taskbar() -> bool {
    !light_theme("SystemUsesLightTheme")
}

/// Whether window title bars are dark.
#[cfg(windows)]
pub fn dark_apps() -> bool {
    !light_theme("AppsUseLightTheme")
}

#[cfg(windows)]
fn light_theme(value: &str) -> bool {
    use windows_sys::Win32::System::Registry::{HKEY_CURRENT_USER, RRF_RT_REG_DWORD, RegGetValueW};

    let wide = |text: &str| text.encode_utf16().chain([0]).collect::<Vec<u16>>();
    let key = wide(r"Software\Microsoft\Windows\CurrentVersion\Themes\Personalize");
    let value = wide(value);
    let mut data = 0u32;
    let mut size = size_of::<u32>() as u32;
    // SAFETY: the strings are nul-terminated and `data` has room for `size` bytes.
    let status = unsafe {
        RegGetValueW(
            HKEY_CURRENT_USER,
            key.as_ptr(),
            value.as_ptr(),
            RRF_RT_REG_DWORD,
            std::ptr::null_mut(),
            (&raw mut data).cast(),
            &raw mut size,
        )
    };
    status != 0 || data != 0
}
