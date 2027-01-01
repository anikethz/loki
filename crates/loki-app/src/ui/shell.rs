//! The event loop. It outlives the window: hiding destroys [`Gfx`], waking
//! creates it again, and in between the thread sleeps until the tray, the
//! session or a background job has something to say.

use std::{
    panic::{AssertUnwindSafe, catch_unwind},
    sync::Arc,
    time::Instant,
};

use winit::{
    application::ApplicationHandler,
    dpi::{LogicalSize, PhysicalPosition, PhysicalSize},
    event::{ElementState, Ime, MouseButton, StartCause, TouchPhase, WindowEvent},
    event_loop::{ActiveEventLoop, ControlFlow, EventLoop, EventLoopProxy},
    window::{UserAttentionType, Window, WindowAttributes, WindowId},
};

use super::{
    app::{App, Command, JobDone},
    gfx::Gfx,
    icons,
    tray::{Tray, TrayCommand},
};
use crate::session::{Session, UiEvent};

enum UserEvent {
    Session(UiEvent),
    Tray(TrayCommand),
    Job(JobDone),
}

pub fn run(session: Arc<Session>) -> anyhow::Result<()> {
    let mut builder = EventLoop::<UserEvent>::with_user_event();
    #[cfg(target_os = "macos")]
    {
        use winit::platform::macos::{ActivationPolicy, EventLoopBuilderExtMacOS as _};
        // A menu bar app: nothing stays in the dock while the window is gone.
        builder.with_activation_policy(ActivationPolicy::Accessory);
    }
    let event_loop = builder.build()?;
    let proxy = event_loop.create_proxy();

    let notify = proxy.clone();
    session.set_notifier(move |event| {
        let _ = notify.send_event(UserEvent::Session(event));
    });

    let jobs = proxy.clone();
    let app = App::new(
        Arc::clone(&session),
        Arc::new(move |done| {
            let _ = jobs.send_event(UserEvent::Job(done));
        }),
    );

    let mut shell = Shell {
        session,
        app,
        proxy,
        gfx: None,
        tray: None,
        placement: None,
        woke_for_prompt: false,
        repaint_at: None,
    };
    event_loop.run_app(&mut shell)?;
    Ok(())
}

type Placement = (Option<PhysicalPosition<i32>>, PhysicalSize<u32>);

fn placement(window: &Window) -> Placement {
    (window.outer_position().ok(), window.inner_size())
}

struct Shell {
    session: Arc<Session>,
    app: App,
    proxy: EventLoopProxy<UserEvent>,
    /// `None` while hidden.
    gfx: Option<Gfx>,
    tray: Option<Tray>,
    /// Where the window was, to put it back.
    placement: Option<Placement>,
    /// A prompt brought up the window, so it hides again once answered.
    woke_for_prompt: bool,
    repaint_at: Option<Instant>,
}

impl Shell {
    fn attributes(&self) -> WindowAttributes {
        let mut attributes = Window::default_attributes()
            .with_title("Loki")
            .with_min_inner_size(LogicalSize::new(520.0, 520.0));
        attributes = match self.placement {
            Some((position, size)) => {
                if let Some(position) = position {
                    attributes = attributes.with_position(position);
                }
                attributes.with_inner_size(size)
            }
            None => attributes.with_inner_size(LogicalSize::new(760.0, 600.0)),
        };

        #[cfg(windows)]
        {
            use winit::platform::windows::WindowAttributesExtWindows as _;
            let pick = |dark: bool| {
                icons::window_icon(if dark {
                    icons::MARK_WHITE
                } else {
                    icons::MARK_BLACK
                })
            };
            attributes = attributes
                .with_window_icon(pick(super::platform::dark_apps()))
                .with_taskbar_icon(pick(super::platform::dark_taskbar()));
        }
        #[cfg(not(windows))]
        {
            attributes = attributes.with_window_icon(icons::window_icon(icons::MARK_BLACK));
        }
        #[cfg(target_os = "linux")]
        {
            use winit::platform::wayland::WindowAttributesExtWayland as _;
            attributes = attributes.with_name("loki", "loki");
        }
        attributes
    }

    /// Shows the window, creating it if it was destroyed. If that fails, the
    /// app carries on hidden, with the vault and socket, and tries again at the
    /// next wake.
    fn wake(&mut self, event_loop: &ActiveEventLoop) {
        if self.gfx.is_none() {
            let attributes = self.attributes();
            // Some OpenGL setup failures are panics inside the libraries.
            let created = catch_unwind(AssertUnwindSafe(|| Gfx::new(event_loop, attributes)))
                .unwrap_or_else(|_| Err(anyhow::anyhow!("the graphics setup crashed")));
            match created {
                Ok(gfx) => self.gfx = Some(gfx),
                Err(error) => return eprintln!("loki: could not open the window: {error:#}"),
            }
            if let Some(tray) = &self.tray {
                tray.refresh_theme();
            }
            // Paint before showing, so no blank window flashes up.
            self.paint();
        }
        let Some(gfx) = &self.gfx else { return };
        gfx.window.set_visible(true);
        gfx.window.set_minimized(false);
        gfx.window.focus_window();
        gfx.window.request_redraw();
    }

    /// Resource saver mode: the window, its GPU resources and fonts all go.
    fn hide(&mut self) {
        let Some(gfx) = self.gfx.take() else { return };
        // A minimised window reports a position and size that mean nothing.
        if gfx.window.is_minimized() != Some(true) {
            self.placement = Some(placement(&gfx.window));
        }
        drop(gfx);
        self.app.on_hide();
        self.woke_for_prompt = false;
        self.repaint_at = None;
    }

    fn paint(&mut self) {
        let Some(gfx) = &mut self.gfx else { return };
        let app = &mut self.app;
        let ctx = gfx.ctx.clone();
        match gfx.paint(|ui| app.ui(ui), |commands| App::guard_copy(&ctx, commands)) {
            Ok(delay) if delay.is_zero() => gfx.window.request_redraw(),
            Ok(delay) => self.repaint_at = Instant::now().checked_add(delay),
            Err(error) => {
                eprintln!("loki: could not draw the window: {error:#}");
                return self.hide();
            }
        }
        for command in self.app.take_commands() {
            match command {
                Command::Hide => self.hide(),
                Command::Refresh => self.refresh(),
            }
        }
    }

    /// Brings the screens and tray menu up to date with the session.
    fn refresh(&mut self) {
        // While the vault is busy re-encrypting, asking about it would block.
        if self.app.vault_busy() {
            return;
        }
        let locked = self.session.is_locked();
        self.app.sync(locked, self.gfx.as_ref().map(|gfx| &gfx.ctx));
        if let Some(tray) = &self.tray {
            tray.set_unlocked(!locked);
        }
        if self.woke_for_prompt && self.session.pending_approval().is_none() {
            self.hide();
        } else if let Some(gfx) = &self.gfx {
            gfx.window.request_redraw();
        }
    }

    fn quit(&mut self, event_loop: &ActiveEventLoop) {
        self.session.lock();
        event_loop.exit();
    }
}

impl ApplicationHandler<UserEvent> for Shell {
    fn new_events(&mut self, _: &ActiveEventLoop, cause: StartCause) {
        match cause {
            // The tray icon must be made once the loop is running.
            StartCause::Init => {
                let proxy = self.proxy.clone();
                match Tray::new(move |command| {
                    let _ = proxy.send_event(UserEvent::Tray(command));
                }) {
                    Ok(tray) => self.tray = Some(tray),
                    Err(error) => eprintln!("loki: no tray icon: {error}"),
                }
            }
            StartCause::ResumeTimeReached { .. } => {
                self.repaint_at = None;
                if let Some(gfx) = &self.gfx {
                    gfx.window.request_redraw();
                }
            }
            _ => {}
        }
    }

    fn resumed(&mut self, event_loop: &ActiveEventLoop) {
        if self.gfx.is_none() && self.placement.is_none() {
            self.wake(event_loop);
            self.refresh();
        }
    }

    fn user_event(&mut self, event_loop: &ActiveEventLoop, event: UserEvent) {
        match event {
            UserEvent::Session(UiEvent::Show) => {
                self.wake(event_loop);
                self.woke_for_prompt = false;
                self.refresh();
            }
            UserEvent::Session(UiEvent::ApprovalRequested) => {
                if self.app.vault_busy() || self.session.pending_approval().is_none() {
                    return;
                }
                let was_hidden = self.gfx.is_none();
                self.wake(event_loop);
                self.woke_for_prompt |= was_hidden && self.gfx.is_some();
                // If the system will not give up the foreground, flash instead.
                if let Some(gfx) = &self.gfx {
                    gfx.window
                        .request_user_attention(Some(UserAttentionType::Critical));
                }
                self.refresh();
            }
            UserEvent::Session(UiEvent::StateChanged) => self.refresh(),
            UserEvent::Tray(TrayCommand::Open) => {
                self.wake(event_loop);
                self.woke_for_prompt = false;
                self.refresh();
            }
            UserEvent::Tray(TrayCommand::LockNow) => self.session.lock(),
            UserEvent::Tray(TrayCommand::Quit) => self.quit(event_loop),
            UserEvent::Job(done) => {
                self.app.job_done(done);
                self.refresh();
            }
        }
    }

    fn window_event(&mut self, event_loop: &ActiveEventLoop, id: WindowId, event: WindowEvent) {
        let Some(gfx) = &mut self.gfx else { return };
        // Events can still arrive for a window that has been destroyed.
        if gfx.window.id() != id {
            return;
        }

        match &event {
            WindowEvent::CloseRequested => return self.quit(event_loop),
            WindowEvent::RedrawRequested => return self.paint(),
            WindowEvent::Resized(size) => gfx.resize(size.width, size.height),
            WindowEvent::Focused(true) => self.app.on_focus(),
            WindowEvent::ThemeChanged(_) => {
                if let Some(tray) = &self.tray {
                    tray.refresh_theme();
                }
            }
            WindowEvent::MouseInput {
                state: ElementState::Pressed,
                button: MouseButton::Left,
                ..
            } => self.app.on_press(),
            WindowEvent::Touch(touch) if touch.phase == TouchPhase::Started => self.app.on_press(),
            _ => {}
        }

        // Minimising enters resource saver mode.
        if matches!(
            event,
            WindowEvent::Resized(_)
                | WindowEvent::Moved(_)
                | WindowEvent::Focused(_)
                | WindowEvent::Occluded(_)
        ) && gfx.window.is_minimized() == Some(true)
        {
            return self.hide();
        }
        // Noted as it changes: a minimised window no longer knows where it was.
        if matches!(event, WindowEvent::Resized(_) | WindowEvent::Moved(_)) {
            self.placement = Some(placement(&gfx.window));
        }

        let response = gfx.input.on_window_event(&gfx.window, &event);
        if response.repaint {
            gfx.window.request_redraw();
        }

        // Only what the user does postpones auto-lock.
        let by_user = match &event {
            WindowEvent::KeyboardInput {
                event,
                is_synthetic,
                ..
            } => !is_synthetic && event.state.is_pressed(),
            WindowEvent::MouseInput { state, .. } => state.is_pressed(),
            WindowEvent::MouseWheel { .. } | WindowEvent::Touch(_) => true,
            WindowEvent::Ime(Ime::Commit(_)) => true,
            _ => false,
        };
        if by_user && !self.app.vault_busy() {
            self.session.touch();
        }
    }

    fn about_to_wait(&mut self, event_loop: &ActiveEventLoop) {
        event_loop.set_control_flow(match self.repaint_at {
            Some(at) if self.gfx.is_some() => ControlFlow::WaitUntil(at),
            _ => ControlFlow::Wait,
        });
    }

    fn exiting(&mut self, _event_loop: &ActiveEventLoop) {
        self.gfx = None;
        self.tray = None;
    }
}
