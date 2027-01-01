//! The window and everything that only exists while it does: the OpenGL context
//! and surface, the painter, egui's fonts and textures. Dropping [`Gfx`]
//! releases all of it; the event loop carries on without it.

use std::{num::NonZeroU32, sync::Arc, time::Duration};

use anyhow::{Context as _, anyhow};
use glutin::{
    config::{ConfigTemplateBuilder, GlConfig as _},
    context::{
        ContextApi, ContextAttributesBuilder, NotCurrentGlContext as _, PossiblyCurrentContext,
        PossiblyCurrentGlContext as _,
    },
    display::{GetGlDisplay as _, GlDisplay as _},
    surface::{GlSurface as _, Surface, SurfaceAttributesBuilder, SwapInterval, WindowSurface},
};
use glutin_winit::{ApiPreference, DisplayBuilder};
use raw_window_handle::HasWindowHandle as _;
use winit::{event_loop::ActiveEventLoop, window::Window, window::WindowAttributes};

// Field order is drop order: the surface and context go before the window.
pub struct Gfx {
    painter: egui_glow::Painter,
    pub input: egui_winit::State,
    pub ctx: egui::Context,
    surface: Surface<WindowSurface>,
    context: PossiblyCurrentContext,
    pub window: Window,
}

impl Gfx {
    /// Creates the window, hidden, so that the first frame can be painted
    /// before it is shown.
    pub fn new(event_loop: &ActiveEventLoop, attributes: WindowAttributes) -> anyhow::Result<Self> {
        let attributes = attributes.with_visible(false);
        let template = ConfigTemplateBuilder::new()
            .with_depth_size(0)
            .with_stencil_size(0);
        // On Windows the EGL fallback loads libEGL.dll by name. glutin does so
        // with LOAD_LIBRARY_SEARCH_DEFAULT_DIRS (and `main` sets the same as
        // the process default), so the working folder and PATH are not searched.
        let (window, config) = DisplayBuilder::new()
            .with_preference(ApiPreference::FallbackEgl)
            .with_window_attributes(Some(attributes.clone()))
            .build(event_loop, template, |configs| {
                configs
                    .min_by_key(|config| config.num_samples())
                    .expect("no OpenGL configuration is available")
            })
            .map_err(|error| anyhow!("could not set up OpenGL: {error}"))?;
        let display = config.display();
        let window = match window {
            Some(window) => window,
            None => glutin_winit::finalize_window(event_loop, attributes, &config)?,
        };
        let handle = window.window_handle()?.as_raw();

        let desktop = ContextAttributesBuilder::new().build(Some(handle));
        let embedded = ContextAttributesBuilder::new()
            .with_context_api(ContextApi::Gles(None))
            .build(Some(handle));
        // SAFETY: `handle` belongs to `window`, which outlives the context.
        let context = unsafe {
            display
                .create_context(&config, &desktop)
                .or_else(|_| display.create_context(&config, &embedded))
        }
        .context("could not create an OpenGL context")?;

        let size = window.inner_size();
        let surface_attributes = SurfaceAttributesBuilder::<WindowSurface>::new().build(
            handle,
            NonZeroU32::new(size.width).unwrap_or(NonZeroU32::MIN),
            NonZeroU32::new(size.height).unwrap_or(NonZeroU32::MIN),
        );
        // SAFETY: `handle` belongs to `window`, which outlives the surface.
        let surface = unsafe { display.create_window_surface(&config, &surface_attributes) }
            .context("could not create an OpenGL surface")?;
        let context = context
            .make_current(&surface)
            .context("could not use the OpenGL context")?;
        // Frames are drawn on demand, so never block the event loop on vsync.
        let _ = surface.set_swap_interval(&context, SwapInterval::DontWait);

        // SAFETY: the context that owns these functions is current.
        let gl = unsafe {
            glow::Context::from_loader_function_cstr(|name| display.get_proc_address(name))
        };
        let painter = egui_glow::Painter::new(Arc::new(gl), "", None, true)
            .map_err(|error| anyhow!("could not start the renderer: {error}"))?;

        let ctx = egui::Context::default();
        ctx.all_styles_mut(|style| {
            // A blinking cursor would redraw the window twice a second.
            style.visuals.text_cursor.blink = false;
        });
        let input = egui_winit::State::new(
            ctx.clone(),
            egui::ViewportId::ROOT,
            &window,
            Some(window.scale_factor() as f32),
            window.theme(),
            Some(painter.max_texture_side()),
        );

        Ok(Self {
            painter,
            input,
            ctx,
            surface,
            context,
            window,
        })
    }

    pub fn resize(&self, width: u32, height: u32) {
        if let (Some(width), Some(height)) = (NonZeroU32::new(width), NonZeroU32::new(height)) {
            self.surface.resize(&self.context, width, height);
        }
    }

    /// Runs one egui pass and shows it. `intercept` may take over platform
    /// commands (such as copying) before egui-winit handles them. Returns how
    /// soon egui wants to be drawn again.
    pub fn paint(
        &mut self,
        ui: impl FnMut(&mut egui::Ui),
        intercept: impl FnOnce(&mut Vec<egui::OutputCommand>),
    ) -> anyhow::Result<Duration> {
        let raw = self.input.take_egui_input(&self.window);
        let mut output = self.ctx.run_ui(raw, ui);
        let mut platform = output.platform_output;
        intercept(&mut platform.commands);
        self.input.handle_platform_output(&self.window, platform);

        let primitives = self.ctx.tessellate(output.shapes, output.pixels_per_point);
        let size = self.window.inner_size();
        let fill = self.ctx.global_style().visuals.panel_fill;
        self.painter
            .clear([size.width, size.height], fill.to_normalized_gamma_f32());
        self.painter.paint_and_update_textures(
            [size.width, size.height],
            output.pixels_per_point,
            &primitives,
            &mut output.textures_delta,
        );
        self.surface
            .swap_buffers(&self.context)
            .context("could not show the frame")?;

        Ok(output
            .viewport_output
            .get(&egui::ViewportId::ROOT)
            .map_or(Duration::MAX, |viewport| viewport.repaint_delay))
    }
}

impl Drop for Gfx {
    fn drop(&mut self) {
        self.painter.destroy();
        // EGL keeps a context alive for as long as it is current.
        let _ = self.context.make_not_current_in_place();
    }
}
