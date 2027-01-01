//! Images made from the logo, embedded in the program.

/// The padlock mark, for the window and taskbar.
pub const MARK_BLACK: &[u8] = include_bytes!("../../../../assets/icon-black.png");
#[cfg(windows)]
pub const MARK_WHITE: &[u8] = include_bytes!("../../../../assets/icon-white.png");
/// Heavier strokes, for the tray.
#[cfg(any(windows, target_os = "macos"))]
pub const TRAY_BLACK: &[u8] = include_bytes!("../../../../assets/tray-black.png");
#[cfg(windows)]
pub const TRAY_WHITE: &[u8] = include_bytes!("../../../../assets/tray-white.png");
/// Black with a white outline, for panels whose colour is unknown.
#[cfg(target_os = "linux")]
pub const TRAY_OUTLINED: &[u8] = include_bytes!("../../../../assets/tray-outlined.png");
/// The whole logo as a white mask, tinted to suit the theme.
pub const LOGO_MASK: &[u8] = include_bytes!("../../../../assets/logo-mask.png");

/// Decodes one of the embedded images into RGBA pixels.
pub fn decode(png: &[u8]) -> Option<image::RgbaImage> {
    image::load_from_memory_with_format(png, image::ImageFormat::Png)
        .ok()
        .map(image::DynamicImage::into_rgba8)
}

pub fn window_icon(png: &[u8]) -> Option<winit::window::Icon> {
    let image = decode(png)?;
    let (width, height) = image.dimensions();
    winit::window::Icon::from_rgba(image.into_raw(), width, height).ok()
}
