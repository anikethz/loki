//! The tray icon and its menu: Open, Lock now, Quit.

#[derive(Clone, Copy, Debug)]
pub enum TrayCommand {
    Open,
    LockNow,
    Quit,
}

#[cfg(any(windows, target_os = "macos"))]
pub use desktop::Tray;
#[cfg(target_os = "linux")]
pub use linux::Tray;

#[cfg(any(windows, target_os = "macos"))]
mod desktop {
    use std::sync::Arc;

    use tray_icon::{
        Icon, MouseButton, MouseButtonState, TrayIcon, TrayIconBuilder, TrayIconEvent,
        menu::{Menu, MenuEvent, MenuItem, PredefinedMenuItem},
    };

    use super::TrayCommand;
    use crate::ui::icons;

    pub struct Tray {
        icon: TrayIcon,
        lock: MenuItem,
    }

    fn image() -> Option<Icon> {
        #[cfg(windows)]
        let png = if crate::ui::platform::dark_taskbar() {
            icons::TRAY_WHITE
        } else {
            icons::TRAY_BLACK
        };
        // macOS recolours a template image to match the menu bar.
        #[cfg(target_os = "macos")]
        let png = icons::TRAY_BLACK;
        let image = icons::decode(png)?;
        let (width, height) = image.dimensions();
        Icon::from_rgba(image.into_raw(), width, height).ok()
    }

    impl Tray {
        /// Must be called on the event loop's thread once the loop is running.
        pub fn new(send: impl Fn(TrayCommand) + Send + Sync + 'static) -> anyhow::Result<Self> {
            let send = Arc::new(send);
            let menu = Menu::new();
            let open = MenuItem::with_id("open", "Open Loki", true, None);
            let lock = MenuItem::with_id("lock", "Lock now", false, None);
            let quit = MenuItem::with_id("quit", "Quit", true, None);
            menu.append_items(&[&open, &lock, &PredefinedMenuItem::separator(), &quit])?;

            let on_menu = Arc::clone(&send);
            MenuEvent::set_event_handler(Some(Arc::new(move |event: MenuEvent| {
                match event.id.0.as_str() {
                    "open" => on_menu(TrayCommand::Open),
                    "lock" => on_menu(TrayCommand::LockNow),
                    "quit" => on_menu(TrayCommand::Quit),
                    _ => {}
                }
            })));
            TrayIconEvent::set_event_handler(Some(move |event: TrayIconEvent| {
                if let TrayIconEvent::Click {
                    button: MouseButton::Left,
                    button_state: MouseButtonState::Up,
                    ..
                } = event
                {
                    send(TrayCommand::Open);
                }
            }));

            let mut builder = TrayIconBuilder::new()
                .with_tooltip("Loki")
                .with_menu(Box::new(menu))
                .with_menu_on_left_click(false);
            if let Some(image) = image() {
                #[cfg(windows)]
                {
                    builder = builder.with_icon(image);
                }
                #[cfg(target_os = "macos")]
                {
                    builder = builder.with_icon_templated(image);
                }
            }
            Ok(Self {
                icon: builder.build()?,
                lock,
            })
        }

        pub fn set_unlocked(&self, unlocked: bool) {
            self.lock.set_enabled(unlocked);
        }

        /// Picks the icon colour again after the system theme may have changed.
        pub fn refresh_theme(&self) {
            #[cfg(windows)]
            let _ = self.icon.set_icon(image());
            #[cfg(target_os = "macos")]
            let _ = &self.icon;
        }
    }
}

#[cfg(target_os = "linux")]
mod linux {
    use ksni::{
        blocking::{Handle, TrayMethods as _},
        menu::{MenuItem, StandardItem},
    };

    use super::TrayCommand;
    use crate::ui::icons;

    type Send = Box<dyn Fn(TrayCommand) + std::marker::Send + Sync>;

    struct Item {
        send: Send,
        unlocked: bool,
    }

    impl ksni::Tray for Item {
        fn id(&self) -> String {
            "loki".into()
        }

        fn title(&self) -> String {
            "Loki".into()
        }

        fn icon_pixmap(&self) -> Vec<ksni::Icon> {
            let Some(image) = icons::decode(icons::TRAY_OUTLINED) else {
                return Vec::new();
            };
            let (width, height) = image.dimensions();
            let mut data = image.into_raw();
            for pixel in data.as_chunks_mut::<4>().0 {
                // RGBA to ARGB.
                pixel.rotate_right(1);
            }
            vec![ksni::Icon {
                width: width as i32,
                height: height as i32,
                data,
            }]
        }

        fn activate(&mut self, _x: i32, _y: i32, _xdg_token: Option<String>) {
            (self.send)(TrayCommand::Open);
        }

        fn menu(&self) -> Vec<MenuItem<Self>> {
            let item = |label: &str, enabled: bool, command: TrayCommand| {
                MenuItem::from(StandardItem {
                    label: label.into(),
                    enabled,
                    activate: Box::new(move |tray: &mut Self, _token| (tray.send)(command)),
                    ..Default::default()
                })
            };
            vec![
                item("Open Loki", true, TrayCommand::Open),
                item("Lock now", self.unlocked, TrayCommand::LockNow),
                MenuItem::Separator,
                item("Quit", true, TrayCommand::Quit),
            ]
        }
    }

    pub struct Tray {
        handle: Handle<Item>,
    }

    impl Tray {
        /// Fails on desktops without StatusNotifierItem support; Loki is then
        /// reopened from the launcher.
        pub fn new(
            send: impl Fn(TrayCommand) + std::marker::Send + Sync + 'static,
        ) -> anyhow::Result<Self> {
            let handle = Item {
                send: Box::new(send),
                unlocked: false,
            }
            .spawn()?;
            Ok(Self { handle })
        }

        pub fn set_unlocked(&self, unlocked: bool) {
            self.handle.update(|item| item.unlocked = unlocked);
        }

        pub fn refresh_theme(&self) {}
    }
}
