//! 2D host display window built on `winit 0.30` and `softbuffer 0.4`.
//!
//! Renders a classic 2020 desktop top control toolbar (32px, vertical beveled gradient buttons,
//! 7x7 bitmap icons, grooved group separators), an optional classic bottom status bar (22px),
//! Light/Dark theme switching, and blits the guest `virtio-gpu` framebuffer with 1:1 or
//! nearest-neighbor scaling.

use std::num::NonZeroU32;
use std::path::PathBuf;
use std::sync::Arc;
use std::time::{Duration, Instant, SystemTime, UNIX_EPOCH};

use softbuffer::{Context, Surface};
use winit::application::ApplicationHandler;
use winit::dpi::LogicalSize;
use winit::event::{ElementState, MouseButton as WinitMouseButton, MouseScrollDelta, WindowEvent};
use winit::event_loop::{ActiveEventLoop, ControlFlow, EventLoop};
use winit::keyboard::{KeyCode, ModifiersState, PhysicalKey};
use winit::raw_window_handle::{HasWindowHandle, RawWindowHandle};
use winit::window::{Fullscreen, Window, WindowId};

use crate::keymap::winit_keycode_to_linux;
use crate::screenshot::save_png_0rgb;
use crate::{
    ControlAction, EmulatorAction, EmulatorMenuData, Framebuffer, InputEvent, MouseButton,
    ScaleMode, UiError, UiHostHandle, UiStatus, WindowConfig,
};

/// Height of the top control toolbar in pixels.
pub const TOOLBAR_HEIGHT: u32 = 32;

/// Height of the classic bottom status bar in pixels (windowed mode).
pub const STATUSBAR_HEIGHT: u32 = 22;

/// Top-edge hover trigger zone height (in pixels) that reveals the HUD toolbar in fullscreen.
const FULLSCREEN_HUD_TRIGGER_PX: f64 = 6.0;

/// Visual theme for the native `vm-ui` desktop window.
#[derive(Debug, Clone, Copy, PartialEq, Eq, Default)]
pub enum UiTheme {
    /// Classic 2020 light gray desktop theme (VirtualBox 6 / VMware 16 / Windows 10 style).
    #[default]
    ClassicLight,
    /// Classic 2020 neutral dark gray desktop theme (VS Code / Windows 10 Dark style).
    ClassicDark,
}

impl UiTheme {
    /// Toggles between [`UiTheme::ClassicLight`] and [`UiTheme::ClassicDark`].
    pub fn toggle(self) -> Self {
        match self {
            Self::ClassicLight => Self::ClassicDark,
            Self::ClassicDark => Self::ClassicLight,
        }
    }

    /// Toolbar button label showing the opposite theme to switch into.
    pub fn toggle_label(self) -> &'static str {
        match self {
            Self::ClassicLight => "Dark",
            Self::ClassicDark => "Light",
        }
    }
}

#[derive(Debug, Clone, Copy)]
struct ThemePalette {
    toolbar_bg: u32,
    toolbar_border: u32,
    divider: u32,

    btn_bg: u32,
    btn_hover: u32,
    btn_pressed: u32,
    btn_text: u32,

    btn_net_bg: u32,
    btn_net_hover: u32,
    btn_net_text: u32,

    btn_active_bg: u32,
    btn_active_hover: u32,
    btn_active_text: u32,

    btn_warn_bg: u32,
    btn_warn_hover: u32,
    btn_warn_text: u32,

    btn_stop_bg: u32,
    btn_stop_hover: u32,
    btn_stop_text: u32,

    statusbar_bg: u32,
    statusbar_border: u32,

    text_primary: u32,
    text_muted: u32,
    text_accent: u32,

    wait_bg: u32,
    card_bg: u32,
    card_border: u32,

    hud_bg: u32,
    hud_border: u32,

    emu_panel_bg: u32,
    emu_panel_border: u32,
    emu_header_bg: u32,
    emu_row_bg: u32,
    emu_row_hover: u32,
    emu_row_sel: u32,
    emu_row_sel_text: u32,
    emu_badge_ready: u32,
    emu_badge_missing: u32,
}

const PALETTE_LIGHT: ThemePalette = ThemePalette {
    toolbar_bg: 0x00F6_F7F9,
    toolbar_border: 0x00D8_DDE4,
    divider: 0x00D8_DDE4,

    btn_bg: 0x00E2_E6ED,
    btn_hover: 0x00D4_DBE4,
    btn_pressed: 0x00C7_D0DC,
    btn_text: 0x001F_2328,

    btn_net_bg: 0x001F_883D,
    btn_net_hover: 0x0018_7232,
    btn_net_text: 0x00FF_FFFF,

    btn_active_bg: 0x000B_66C3,
    btn_active_hover: 0x0008_55A3,
    btn_active_text: 0x00FF_FFFF,

    btn_warn_bg: 0x00F0_BE38,
    btn_warn_hover: 0x00E2_AE24,
    btn_warn_text: 0x001F_1A06,

    btn_stop_bg: 0x00CF_333A,
    btn_stop_hover: 0x00B6_282F,
    btn_stop_text: 0x00FF_FFFF,

    statusbar_bg: 0x00F6_F7F9,
    statusbar_border: 0x00D8_DDE4,

    text_primary: 0x001F_2328,
    text_muted: 0x0055_5E6B,
    text_accent: 0x000B_66C3,

    wait_bg: 0x00F4_F5F7,
    card_bg: 0x00FF_FFFF,
    card_border: 0x00D8_DDE4,

    hud_bg: 0x00FF_FFFF,
    hud_border: 0x00CC_D2DC,

    emu_panel_bg: 0x00FF_FFFF,
    emu_panel_border: 0x00D4_DAE2,
    emu_header_bg: 0x00F6_F7F9,
    emu_row_bg: 0x00FF_FFFF,
    emu_row_hover: 0x00EC_F0F5,
    emu_row_sel: 0x00E2_EEFA,
    emu_row_sel_text: 0x0008_55A3,
    emu_badge_ready: 0x001F_883D,
    emu_badge_missing: 0x00A6_6C00,
};

const PALETTE_DARK: ThemePalette = ThemePalette {
    toolbar_bg: 0x0022_2225,
    toolbar_border: 0x0038_383F,
    divider: 0x0038_383F,

    btn_bg: 0x0036_363D,
    btn_hover: 0x0044_444D,
    btn_pressed: 0x0051_515C,
    btn_text: 0x00E8_EAEE,

    btn_net_bg: 0x0024_8440,
    btn_net_hover: 0x002B_984B,
    btn_net_text: 0x00FF_FFFF,

    btn_active_bg: 0x0018_77C9,
    btn_active_hover: 0x0021_87DF,
    btn_active_text: 0x00FF_FFFF,

    btn_warn_bg: 0x00D4_A226,
    btn_warn_hover: 0x00E2_B032,
    btn_warn_text: 0x0016_1204,

    btn_stop_bg: 0x00C6_3B42,
    btn_stop_hover: 0x00D8_474E,
    btn_stop_text: 0x00FF_FFFF,

    statusbar_bg: 0x0022_2225,
    statusbar_border: 0x0038_383F,

    text_primary: 0x00E4_E6EA,
    text_muted: 0x00A6_ACB5,
    text_accent: 0x0066_B3F2,

    wait_bg: 0x001D_1D1F,
    card_bg: 0x0025_2529,
    card_border: 0x0038_383F,

    hud_bg: 0x0025_2529,
    hud_border: 0x0044_444C,

    emu_panel_bg: 0x0025_2529,
    emu_panel_border: 0x003C_3C44,
    emu_header_bg: 0x002B_2B30,
    emu_row_bg: 0x0025_2529,
    emu_row_hover: 0x0032_3238,
    emu_row_sel: 0x001C_3347,
    emu_row_sel_text: 0x0085_C5FA,
    emu_badge_ready: 0x003E_AD5D,
    emu_badge_missing: 0x00E2_B032,
};

fn palette_for(theme: UiTheme) -> &'static ThemePalette {
    match theme {
        UiTheme::ClassicLight => &PALETTE_LIGHT,
        UiTheme::ClassicDark => &PALETTE_DARK,
    }
}

// Default (Classic Light) reference constants used by unit tests.
#[cfg(test)]
const COLOR_TOOLBAR_BG: u32 = PALETTE_LIGHT.toolbar_bg;
#[cfg(test)]
const COLOR_TOOLBAR_BORDER: u32 = PALETTE_LIGHT.toolbar_border;
#[cfg(test)]
const COLOR_BTN_NET_ON_BORDER: u32 = PALETTE_LIGHT.btn_net_bg;
#[cfg(test)]
const COLOR_TEXT_PRIMARY: u32 = PALETTE_LIGHT.text_primary;
#[cfg(test)]
const COLOR_TEXT_ACCENT: u32 = PALETTE_LIGHT.text_accent;
#[cfg(test)]
const COLOR_HUD_BORDER: u32 = PALETTE_LIGHT.hud_border;
#[cfg(test)]
const COLOR_EMU_BADGE_READY: u32 = PALETTE_LIGHT.emu_badge_ready;
#[cfg(test)]
const COLOR_EMU_BADGE_MISSING: u32 = PALETTE_LIGHT.emu_badge_missing;

const FONT_GLYPH_W: u32 = 5;
const FONT_GLYPH_H: u32 = 7;
const FONT_CHAR_STEP: u32 = 6; // 5px glyph + 1px spacing

/// Action triggered by clicking a top-bar button.
#[derive(Debug, Clone, Copy, PartialEq, Eq, Hash)]
pub enum ToolbarAction {
    Vm(ControlAction),
    CycleScaleMode,
    ToggleCapture,
    Screenshot,
    ToggleHud,
    ToggleFullscreen,
    ToggleEmulatorsMenu,
    ToggleTheme,
}

/// Rectangle and action for a clickable toolbar button.
#[derive(Debug, Clone, Copy, PartialEq, Eq)]
pub struct ToolbarButtonRect {
    pub x: u32,
    pub y: u32,
    pub width: u32,
    pub height: u32,
    pub action: ToolbarAction,
}

impl ToolbarButtonRect {
    /// Returns `true` if pixel coordinate `(px, py)` falls inside this button rectangle.
    pub fn contains(&self, px: u32, py: u32) -> bool {
        px >= self.x
            && px < self.x.saturating_add(self.width)
            && py >= self.y
            && py < self.y.saturating_add(self.height)
    }
}

/// Destination rectangle of the guest framebuffer within the host window canvas.
#[derive(Debug, Clone, Copy, PartialEq, Eq)]
pub struct ViewportRect {
    pub x: u32,
    pub y: u32,
    pub width: u32,
    pub height: u32,
}

/// Presentation options passed to [`render_canvas_ex`] and toolbar layout helpers.
#[derive(Debug, Clone)]
pub struct CanvasRenderOptions {
    pub is_fullscreen: bool,
    pub show_toolbar: bool,
    pub show_statusbar: bool,
    pub theme: UiTheme,
    pub scale_mode: ScaleMode,
    pub input_captured: bool,
    pub show_hud: bool,
    pub show_emulators_menu: bool,
    pub emulator_active: bool,
    pub pressed_action: Option<ToolbarAction>,
    pub fps: f64,
    pub toast_message: Option<String>,
}

impl Default for CanvasRenderOptions {
    fn default() -> Self {
        Self {
            is_fullscreen: false,
            show_toolbar: true,
            show_statusbar: false,
            theme: UiTheme::ClassicLight,
            scale_mode: ScaleMode::Fit,
            input_captured: false,
            show_hud: false,
            show_emulators_menu: false,
            emulator_active: false,
            pressed_action: None,
            fps: 0.0,
            toast_message: None,
        }
    }
}

/// Indices after which a thin 1px vertical separator is drawn in the toolbar.
const TOOLBAR_SEP_AFTER: [usize; 3] = [1, 3, 8];
const TOOLBAR_SEP_EXTRA: u32 = 7;

/// Computes the toolbar button rectangles and labels for the current UI state (with theme button).
pub fn compute_toolbar_layout_themed(
    net_enabled: bool,
    scale_mode: ScaleMode,
    input_captured: bool,
    show_hud: bool,
    is_fullscreen: bool,
    theme: UiTheme,
) -> [(ToolbarButtonRect, &'static str); 11] {
    let labels_and_actions: [(&'static str, ToolbarAction); 11] = [
        ("Snap", ToolbarAction::Vm(ControlAction::SaveSnapshot)),
        ("Load", ToolbarAction::Vm(ControlAction::LoadSnapshot)),
        (
            if net_enabled { "Net:ON" } else { "Net:OFF" },
            ToolbarAction::Vm(ControlAction::ToggleNetwork),
        ),
        ("Reset", ToolbarAction::Vm(ControlAction::Reset)),
        (scale_mode.label(), ToolbarAction::CycleScaleMode),
        (
            if input_captured { "Grab:ON" } else { "Grab" },
            ToolbarAction::ToggleCapture,
        ),
        ("PNG", ToolbarAction::Screenshot),
        (
            if show_hud { "HUD:ON" } else { "HUD" },
            ToolbarAction::ToggleHud,
        ),
        (
            if is_fullscreen { "Exit" } else { "Full" },
            ToolbarAction::ToggleFullscreen,
        ),
        ("Emulators", ToolbarAction::ToggleEmulatorsMenu),
        (theme.toggle_label(), ToolbarAction::ToggleTheme),
    ];

    let mut x: u32 = 8;
    let y: u32 = 5;
    let height: u32 = 22;
    let pad_x: u32 = 8;
    let gap: u32 = 5;

    let mut result = [
        (
            ToolbarButtonRect {
                x: 0,
                y,
                width: 0,
                height,
                action: ToolbarAction::ToggleFullscreen,
            },
            "",
        );
        11
    ];

    for (idx, &(label, action)) in labels_and_actions.iter().enumerate() {
        let text_w = measure_text_width(label, 1);
        let width = text_w + pad_x * 2;
        result[idx] = (
            ToolbarButtonRect {
                x,
                y,
                width,
                height,
                action,
            },
            label,
        );
        x = x.saturating_add(width + gap);
        if TOOLBAR_SEP_AFTER.contains(&idx) {
            x = x.saturating_add(TOOLBAR_SEP_EXTRA);
        }
    }

    result
}

/// Computes the toolbar button rectangles and labels for the current UI state.
pub fn compute_toolbar_layout_ex(
    net_enabled: bool,
    scale_mode: ScaleMode,
    input_captured: bool,
    show_hud: bool,
    is_fullscreen: bool,
) -> [(ToolbarButtonRect, &'static str); 11] {
    compute_toolbar_layout_themed(
        net_enabled,
        scale_mode,
        input_captured,
        show_hud,
        is_fullscreen,
        UiTheme::ClassicLight,
    )
}

/// Computes the toolbar button rectangles using default windowed display options.
pub fn compute_toolbar_layout(net_enabled: bool) -> [(ToolbarButtonRect, &'static str); 11] {
    compute_toolbar_layout_ex(net_enabled, ScaleMode::Fit, false, false, false)
}

/// Hit-tests pixel `(x, y)` against the top control toolbar (including theme toggle).
pub fn hit_test_toolbar_themed(
    x: u32,
    y: u32,
    net_enabled: bool,
    scale_mode: ScaleMode,
    input_captured: bool,
    show_hud: bool,
    is_fullscreen: bool,
    theme: UiTheme,
) -> Option<ToolbarAction> {
    if y >= TOOLBAR_HEIGHT {
        return None;
    }
    let layout = compute_toolbar_layout_themed(
        net_enabled,
        scale_mode,
        input_captured,
        show_hud,
        is_fullscreen,
        theme,
    );
    for (rect, _) in layout {
        if rect.contains(x, y) {
            return Some(rect.action);
        }
    }
    None
}

/// Hit-tests pixel `(x, y)` against the top control toolbar.
pub fn hit_test_toolbar_ex(
    x: u32,
    y: u32,
    net_enabled: bool,
    scale_mode: ScaleMode,
    input_captured: bool,
    show_hud: bool,
    is_fullscreen: bool,
) -> Option<ToolbarAction> {
    hit_test_toolbar_themed(
        x,
        y,
        net_enabled,
        scale_mode,
        input_captured,
        show_hud,
        is_fullscreen,
        UiTheme::ClassicLight,
    )
}

/// Hit-tests pixel `(x, y)` against the top control toolbar using default windowed options.
pub fn hit_test_toolbar(x: u32, y: u32, net_enabled: bool) -> Option<ToolbarAction> {
    hit_test_toolbar_ex(x, y, net_enabled, ScaleMode::Fit, false, false, false)
}

/// Computes the destination rectangle for the guest framebuffer within the host canvas,
/// reserving `top_inset` at the top and `bottom_inset` at the bottom.
pub fn compute_viewport_rect_ex(
    win_width: u32,
    win_height: u32,
    top_inset: u32,
    bottom_inset: u32,
    fb_width: u32,
    fb_height: u32,
    scale_mode: ScaleMode,
) -> Option<ViewportRect> {
    let avail_w = win_width;
    let avail_h = win_height.saturating_sub(top_inset.saturating_add(bottom_inset));
    if avail_w == 0 || avail_h == 0 || fb_width == 0 || fb_height == 0 {
        return None;
    }

    match scale_mode {
        ScaleMode::Fill => Some(ViewportRect {
            x: 0,
            y: top_inset,
            width: avail_w,
            height: avail_h,
        }),
        ScaleMode::Native if fb_width <= avail_w && fb_height <= avail_h => Some(ViewportRect {
            x: (avail_w - fb_width) / 2,
            y: top_inset + (avail_h - fb_height) / 2,
            width: fb_width,
            height: fb_height,
        }),
        ScaleMode::Fit | ScaleMode::Native => {
            // Preserve aspect ratio: compare avail_w / fb_w vs avail_h / fb_h using u64 cross-multiplication.
            let lhs = (avail_w as u64) * (fb_height as u64);
            let rhs = (avail_h as u64) * (fb_width as u64);
            let (dst_w, dst_h) = if lhs <= rhs {
                let w = avail_w;
                let h = ((avail_w as u64 * fb_height as u64) / fb_width as u64).max(1) as u32;
                (w, h.min(avail_h))
            } else {
                let h = avail_h;
                let w = ((avail_h as u64 * fb_width as u64) / fb_height as u64).max(1) as u32;
                (w.min(avail_w), h)
            };
            Some(ViewportRect {
                x: (avail_w - dst_w) / 2,
                y: top_inset + (avail_h - dst_h) / 2,
                width: dst_w,
                height: dst_h,
            })
        }
    }
}

/// Computes the destination rectangle for the guest framebuffer within the host canvas.
///
/// `top_inset` is `TOOLBAR_HEIGHT` in windowed mode and `0` in pure fullscreen mode.
pub fn compute_viewport_rect(
    win_width: u32,
    win_height: u32,
    top_inset: u32,
    fb_width: u32,
    fb_height: u32,
    scale_mode: ScaleMode,
) -> Option<ViewportRect> {
    compute_viewport_rect_ex(win_width, win_height, top_inset, 0, fb_width, fb_height, scale_mode)
}

/// Maps host window physical cursor coordinates to guest framebuffer absolute coordinates,
/// accounting for fullscreen mode, toolbar visibility, optional bottom status bar, and active [`ScaleMode`].
#[allow(clippy::too_many_arguments)]
pub fn map_cursor_to_guest_with_insets(
    cursor_x: f64,
    cursor_y: f64,
    win_width: u32,
    win_height: u32,
    fb_width: u32,
    fb_height: u32,
    is_fullscreen: bool,
    toolbar_visible: bool,
    statusbar_visible: bool,
    scale_mode: ScaleMode,
) -> Option<(u32, u32, u32, u32)> {
    if toolbar_visible && cursor_y < TOOLBAR_HEIGHT as f64 {
        return None;
    }
    let bottom_inset = if statusbar_visible && !is_fullscreen {
        STATUSBAR_HEIGHT
    } else {
        0
    };
    if bottom_inset > 0 && cursor_y >= win_height.saturating_sub(bottom_inset) as f64 {
        return None;
    }
    let top_inset = if is_fullscreen { 0 } else { TOOLBAR_HEIGHT };
    let vp = compute_viewport_rect_ex(
        win_width,
        win_height,
        top_inset,
        bottom_inset,
        fb_width,
        fb_height,
        scale_mode,
    )?;

    let rel_x = (cursor_x - vp.x as f64).clamp(0.0, (vp.width - 1) as f64);
    let rel_y = (cursor_y - vp.y as f64).clamp(0.0, (vp.height - 1) as f64);

    let max_x = fb_width.saturating_sub(1).max(1);
    let max_y = fb_height.saturating_sub(1).max(1);

    let gx = if vp.width == fb_width {
        (rel_x as u32).min(max_x)
    } else {
        ((rel_x / vp.width as f64) * fb_width as f64)
            .floor()
            .clamp(0.0, max_x as f64) as u32
    };

    let gy = if vp.height == fb_height {
        (rel_y as u32).min(max_y)
    } else {
        ((rel_y / vp.height as f64) * fb_height as f64)
            .floor()
            .clamp(0.0, max_y as f64) as u32
    };

    Some((gx, gy, max_x, max_y))
}

/// Maps host window physical cursor coordinates to guest framebuffer absolute coordinates,
/// accounting for fullscreen mode, toolbar visibility, and active [`ScaleMode`].
#[allow(clippy::too_many_arguments)]
pub fn map_cursor_to_guest_ex(
    cursor_x: f64,
    cursor_y: f64,
    win_width: u32,
    win_height: u32,
    fb_width: u32,
    fb_height: u32,
    is_fullscreen: bool,
    toolbar_visible: bool,
    scale_mode: ScaleMode,
) -> Option<(u32, u32, u32, u32)> {
    map_cursor_to_guest_with_insets(
        cursor_x,
        cursor_y,
        win_width,
        win_height,
        fb_width,
        fb_height,
        is_fullscreen,
        toolbar_visible,
        false,
        scale_mode,
    )
}

/// Maps host window physical cursor coordinates to guest framebuffer absolute coordinates
/// using windowed `ScaleMode::Fill` layout.
pub fn map_cursor_to_guest(
    cursor_x: f64,
    cursor_y: f64,
    win_width: u32,
    win_height: u32,
    fb_width: u32,
    fb_height: u32,
) -> Option<(u32, u32, u32, u32)> {
    map_cursor_to_guest_ex(
        cursor_x,
        cursor_y,
        win_width,
        win_height,
        fb_width,
        fb_height,
        false,
        true,
        ScaleMode::Fill,
    )
}

/// Renders the entire window canvas (`width x height` `0x00RRGGBB` pixels) with full presentation options.
pub fn render_canvas_ex(
    canvas: &mut [u32],
    width: u32,
    height: u32,
    framebuffer: Option<&Framebuffer>,
    status: &UiStatus,
    hovered_action: Option<ToolbarAction>,
    opts: &CanvasRenderOptions,
) {
    let expected = (width as usize).saturating_mul(height as usize);
    if width == 0 || height == 0 || canvas.len() < expected {
        return;
    }

    let top_inset = if opts.is_fullscreen { 0 } else { TOOLBAR_HEIGHT };
    let show_status = opts.show_statusbar
        && !opts.is_fullscreen
        && height > top_inset.saturating_add(STATUSBAR_HEIGHT + 16);
    let bottom_inset = if show_status { STATUSBAR_HEIGHT } else { 0 };
    let view_h = height.saturating_sub(top_inset.saturating_add(bottom_inset));

    if view_h > 0 {
        match framebuffer {
            Some(fb)
                if fb.width > 0
                    && fb.height > 0
                    && fb.pixels.len()
                        >= (fb.width as usize).saturating_mul(fb.height as usize) =>
            {
                blit_guest_framebuffer_with_insets(
                    canvas,
                    width,
                    height,
                    top_inset,
                    bottom_inset,
                    fb,
                    opts.scale_mode,
                );
            }
            _ => {
                render_waiting_screen_themed(
                    canvas,
                    width,
                    height,
                    top_inset,
                    bottom_inset,
                    status,
                    opts.theme,
                );
            }
        }
    }

    if show_status {
        render_statusbar(canvas, width, height, status, opts);
    }

    // Optional corner Performance HUD overlay (bottom-right above status bar).
    if opts.show_hud {
        let fb_dims = framebuffer.map(|fb| (fb.width, fb.height));
        render_perf_hud(canvas, width, height, bottom_inset, status, fb_dims, opts);
    }

    // In windowed mode the toolbar occupies top `TOOLBAR_HEIGHT`; in fullscreen it overlays on hover.
    if opts.show_toolbar {
        render_toolbar_ex(canvas, width, height, status, hovered_action, opts);
    } else if opts.is_fullscreen {
        let pal = palette_for(opts.theme);
        // Simple flat top-center hint bar indicating the auto-hide fullscreen toolbar.
        let pill_w = 68u32.min(width);
        let pill_x = width.saturating_sub(pill_w) / 2;
        fill_rect(canvas, width, height, pill_x, 0, pill_w, 3, pal.btn_active_bg);
    }
}

/// Renders the entire window canvas using default windowed options.
pub fn render_canvas(
    canvas: &mut [u32],
    width: u32,
    height: u32,
    framebuffer: Option<&Framebuffer>,
    status: &UiStatus,
    hovered_action: Option<ToolbarAction>,
) {
    let opts = CanvasRenderOptions {
        is_fullscreen: false,
        show_toolbar: true,
        show_statusbar: false,
        scale_mode: ScaleMode::Fill,
        ..CanvasRenderOptions::default()
    };
    render_canvas_ex(canvas, width, height, framebuffer, status, hovered_action, &opts);
}

/// Renders the 32px simple flat 2020 top control toolbar into `canvas`.
pub fn render_toolbar_ex(
    canvas: &mut [u32],
    width: u32,
    height: u32,
    status: &UiStatus,
    hovered_action: Option<ToolbarAction>,
    opts: &CanvasRenderOptions,
) {
    let pal = palette_for(opts.theme);
    let bar_h = height.min(TOOLBAR_HEIGHT);
    if bar_h == 0 {
        return;
    }

    fill_rect(canvas, width, height, 0, 0, width, bar_h, pal.toolbar_bg);
    if bar_h >= 2 {
        fill_rect(canvas, width, height, 0, bar_h - 1, width, 1, pal.toolbar_border);
    }

    let layout = compute_toolbar_layout_themed(
        status.net_enabled,
        opts.scale_mode,
        opts.input_captured,
        opts.show_hud,
        opts.is_fullscreen,
        opts.theme,
    );
    let mut buttons_right: u32 = 0;

    for (idx, (rect, label)) in layout.iter().enumerate() {
        if rect.x >= width {
            break;
        }
        buttons_right = buttons_right.max(rect.x.saturating_add(rect.width));
        let is_hovered = hovered_action == Some(rect.action);
        let is_pressed = opts.pressed_action == Some(rect.action);
        let is_net_on =
            rect.action == ToolbarAction::Vm(ControlAction::ToggleNetwork) && status.net_enabled;
        let is_active = (rect.action == ToolbarAction::ToggleFullscreen && opts.is_fullscreen)
            || (rect.action == ToolbarAction::ToggleHud && opts.show_hud)
            || (rect.action == ToolbarAction::ToggleEmulatorsMenu
                && (opts.show_emulators_menu || opts.emulator_active));
        let is_warn = (rect.action == ToolbarAction::ToggleCapture && opts.input_captured)
            || rect.action == ToolbarAction::Vm(ControlAction::Reset);

        let (bg, fg) = if is_net_on {
            (
                if is_hovered { pal.btn_net_hover } else { pal.btn_net_bg },
                pal.btn_net_text,
            )
        } else if is_warn {
            (
                if is_hovered { pal.btn_warn_hover } else { pal.btn_warn_bg },
                pal.btn_warn_text,
            )
        } else if is_active {
            (
                if is_hovered { pal.btn_active_hover } else { pal.btn_active_bg },
                pal.btn_active_text,
            )
        } else if is_pressed {
            (pal.btn_pressed, pal.btn_text)
        } else {
            (
                if is_hovered { pal.btn_hover } else { pal.btn_bg },
                pal.btn_text,
            )
        };

        draw_flat_button(canvas, width, height, rect.x, rect.y, rect.width, rect.height, bg);

        let text_w = measure_text_width(label, 1);
        let tx = rect.x + rect.width.saturating_sub(text_w) / 2;
        let ty = rect.y + rect.height.saturating_sub(FONT_GLYPH_H) / 2;
        draw_text(canvas, width, height, tx, ty, label, fg, 1);

        // Simple thin 1px vertical separator between toolbar groups.
        if TOOLBAR_SEP_AFTER.contains(&idx) {
            let sep_x = rect.x.saturating_add(rect.width + 6);
            if sep_x + 1 < width {
                fill_rect(canvas, width, height, sep_x, 7, 1, bar_h.saturating_sub(14), pal.divider);
            }
        }
    }

    // Right-aligned compact status text when the bottom status bar is not shown (e.g. fullscreen HUD).
    if !opts.show_statusbar || opts.is_fullscreen {
        let status_text = format_status_text(status, opts.toast_message.as_deref());
        let min_x = buttons_right.saturating_add(10);
        let right_pad: u32 = 8;
        if width > min_x + right_pad {
            let avail_w = width - min_x - right_pad;
            let max_chars = (avail_w / FONT_CHAR_STEP) as usize;
            let display = truncate_text(&status_text, max_chars);
            if !display.is_empty() {
                let tw = measure_text_width(&display, 1);
                let tx = width.saturating_sub(right_pad + tw).max(min_x);
                let ty = bar_h.saturating_sub(FONT_GLYPH_H) / 2;
                draw_text(canvas, width, height, tx, ty, &display, pal.text_muted, 1);
            }
        }
    }
}

/// Renders the simple flat 2020 bottom status bar (22px).
pub fn render_statusbar(
    canvas: &mut [u32],
    width: u32,
    height: u32,
    status: &UiStatus,
    opts: &CanvasRenderOptions,
) {
    if height < STATUSBAR_HEIGHT || width < 40 {
        return;
    }
    let pal = palette_for(opts.theme);
    let y0 = height - STATUSBAR_HEIGHT;

    fill_rect(canvas, width, height, 0, y0, width, STATUSBAR_HEIGHT, pal.statusbar_bg);
    fill_rect(canvas, width, height, 0, y0, width, 1, pal.statusbar_border);

    let ty = y0 + (STATUSBAR_HEIGHT.saturating_sub(FONT_GLYPH_H)) / 2;

    let c_vm = format!("VM: {}", status.vm_name);
    let c_ram = format!("RAM: {} MiB", status.ram_mb);
    let c_cpu = format!("CPU: {}", status.cpu_mode);
    let c_net = if status.net_enabled { "Net: ON" } else { "Net: Air-gap" };
    let c_mips = format!("{:.1} MIPS", status.mips);
    let c_scale = format!("Scale: {}", opts.scale_mode.label());

    let cells: [(&str, u32); 6] = [
        (&c_vm, pal.text_primary),
        (&c_ram, pal.text_muted),
        (&c_cpu, pal.text_muted),
        (
            c_net,
            if status.net_enabled {
                pal.emu_badge_ready
            } else {
                pal.text_muted
            },
        ),
        (&c_mips, pal.text_muted),
        (&c_scale, pal.text_muted),
    ];

    let mut cx: u32 = 8;
    for (text, txt_color) in cells {
        let tw = measure_text_width(text, 1);
        if cx + tw + 12 > width {
            break;
        }
        draw_text(canvas, width, height, cx, ty, text, txt_color, 1);
        cx += tw + 9;
        if cx + 4 < width {
            fill_rect(canvas, width, height, cx, y0 + 5, 1, STATUSBAR_HEIGHT - 10, pal.divider);
            cx += 9;
        }
    }

    let right_msg = opts
        .toast_message
        .as_deref()
        .filter(|s| !s.is_empty())
        .or_else(|| {
            if status.last_message.is_empty() {
                None
            } else {
                Some(status.last_message.as_str())
            }
        })
        .unwrap_or("F5 Snap | F6 Load | F7 Net | F11 Full");

    let right_pad = 8u32;
    if width > cx + right_pad + 24 {
        let avail = width - cx - right_pad;
        let max_chars = (avail / FONT_CHAR_STEP) as usize;
        let disp = truncate_text(right_msg, max_chars);
        let tw = measure_text_width(&disp, 1);
        let rx = width.saturating_sub(right_pad + tw).max(cx);
        let color = if opts.toast_message.is_some() || !status.last_message.is_empty() {
            pal.text_accent
        } else {
            pal.text_muted
        };
        draw_text(canvas, width, height, rx, ty, &disp, color, 1);
    }
}

/// Renders the 32px top control toolbar using default windowed options.
pub fn render_toolbar(
    canvas: &mut [u32],
    width: u32,
    height: u32,
    status: &UiStatus,
    hovered_action: Option<ToolbarAction>,
) {
    render_toolbar_ex(
        canvas,
        width,
        height,
        status,
        hovered_action,
        &CanvasRenderOptions::default(),
    );
}

fn format_status_text(status: &UiStatus, toast: Option<&str>) -> String {
    let msg = toast
        .filter(|s| !s.is_empty())
        .unwrap_or(status.last_message.as_str());
    if msg.is_empty() {
        format!("RAM: {} MiB | {:.1} MIPS", status.ram_mb, status.mips)
    } else {
        format!("{msg} | RAM: {} MiB | {:.1} MIPS", status.ram_mb, status.mips)
    }
}

fn truncate_text(s: &str, max_chars: usize) -> String {
    if max_chars == 0 {
        return String::new();
    }
    let count = s.chars().count();
    if count <= max_chars {
        return s.to_string();
    }
    if max_chars <= 3 {
        return s.chars().take(max_chars).collect();
    }
    let mut out: String = s.chars().take(max_chars - 3).collect();
    out.push_str("...");
    out
}

/// Blits the guest `Framebuffer` into the viewport between `top_inset` and `bottom_inset` respecting `scale_mode`.
pub fn blit_guest_framebuffer_with_insets(
    canvas: &mut [u32],
    width: u32,
    height: u32,
    top_inset: u32,
    bottom_inset: u32,
    fb: &Framebuffer,
    scale_mode: ScaleMode,
) {
    let Some(vp) = compute_viewport_rect_ex(
        width,
        height,
        top_inset,
        bottom_inset,
        fb.width,
        fb.height,
        scale_mode,
    ) else {
        return;
    };

    let avail_h = height.saturating_sub(top_inset.saturating_add(bottom_inset));
    if vp.x > 0 || vp.y > top_inset || vp.width < width || vp.height < avail_h {
        // Fill letterbox / pillarbox area with crisp classic dark stage charcoal.
        fill_rect(canvas, width, height, 0, top_inset, width, avail_h, 0x0014_171C);
    }

    let canvas_w = width as usize;
    let dst_x0 = vp.x as usize;
    let dst_y0 = vp.y as usize;
    let dst_w = vp.width as usize;
    let dst_h = vp.height as usize;
    let src_w = fb.width as usize;
    let src_h = fb.height as usize;

    if dst_w == src_w && dst_h == src_h {
        for y in 0..dst_h {
            let dst_start = (dst_y0 + y) * canvas_w + dst_x0;
            let src_start = y * src_w;
            canvas[dst_start..dst_start + dst_w]
                .copy_from_slice(&fb.pixels[src_start..src_start + src_w]);
        }
        return;
    }

    let mut x_map = Vec::with_capacity(dst_w);
    for dx in 0..dst_w {
        let sx = ((dx as u64) * (src_w as u64) / (dst_w as u64)) as usize;
        x_map.push(sx.min(src_w - 1));
    }

    for dy in 0..dst_h {
        let sy = (((dy as u64) * (src_h as u64) / (dst_h as u64)) as usize).min(src_h - 1);
        let src_row = &fb.pixels[sy * src_w..(sy + 1) * src_w];
        let dst_start = (dst_y0 + dy) * canvas_w + dst_x0;
        let dst_row = &mut canvas[dst_start..dst_start + dst_w];
        for (dx, &sx) in x_map.iter().enumerate() {
            dst_row[dx] = src_row[sx];
        }
    }
}

/// Blits the guest `Framebuffer` into the viewport below `top_inset` respecting `scale_mode`.
pub fn blit_guest_framebuffer_ex(
    canvas: &mut [u32],
    width: u32,
    height: u32,
    top_inset: u32,
    fb: &Framebuffer,
    scale_mode: ScaleMode,
) {
    blit_guest_framebuffer_with_insets(canvas, width, height, top_inset, 0, fb, scale_mode);
}

/// Blits the guest `Framebuffer` into the area below [`TOOLBAR_HEIGHT`] using stretch fill.
pub fn blit_guest_framebuffer(canvas: &mut [u32], width: u32, height: u32, fb: &Framebuffer) {
    blit_guest_framebuffer_ex(canvas, width, height, TOOLBAR_HEIGHT, fb, ScaleMode::Fill);
}

fn render_perf_hud(
    canvas: &mut [u32],
    width: u32,
    height: u32,
    bottom_inset: u32,
    status: &UiStatus,
    fb_dims: Option<(u32, u32)>,
    opts: &CanvasRenderOptions,
) {
    let pal = palette_for(opts.theme);
    let res_str = match fb_dims {
        Some((fw, fh)) => format!("{fw}x{fh}"),
        None => "idle".to_string(),
    };
    let line1 = format!(
        "FPS: {:.0} | {:.1} MIPS | {}",
        opts.fps, status.mips, res_str
    );
    let line2 = format!(
        "Scale: {} | RAM: {}M | Net: {}{}{}",
        opts.scale_mode.label(),
        status.ram_mb,
        if status.net_enabled { "ON" } else { "OFF" },
        if opts.is_fullscreen { " | FULL" } else { "" },
        if opts.input_captured { " | GRAB" } else { "" },
    );

    let max_text_w = measure_text_width(&line1, 1).max(measure_text_width(&line2, 1));
    let box_w = max_text_w + 18;
    let box_h = 32u32;
    if width < box_w + 16 || height < box_h + TOOLBAR_HEIGHT + bottom_inset + 16 {
        return;
    }

    let bx = width - box_w - 10;
    let by = height - bottom_inset - box_h - 10;
    fill_rect(canvas, width, height, bx, by, box_w, box_h, pal.hud_bg);
    stroke_rect(canvas, width, height, bx, by, box_w, box_h, pal.hud_border);
    draw_text(
        canvas,
        width,
        height,
        bx + 8,
        by + 7,
        &line1,
        pal.text_accent,
        1,
    );
    draw_text(
        canvas,
        width,
        height,
        bx + 8,
        by + 18,
        &line2,
        pal.text_muted,
        1,
    );
}

/// Renders the idle waiting screen shown before the guest initializes `virtio-gpu`.
pub fn render_waiting_screen(canvas: &mut [u32], width: u32, height: u32, status: &UiStatus) {
    render_waiting_screen_themed(
        canvas,
        width,
        height,
        TOOLBAR_HEIGHT,
        0,
        status,
        UiTheme::ClassicLight,
    );
}

fn render_waiting_screen_ex(
    canvas: &mut [u32],
    width: u32,
    height: u32,
    top_inset: u32,
    status: &UiStatus,
) {
    render_waiting_screen_themed(
        canvas,
        width,
        height,
        top_inset,
        0,
        status,
        UiTheme::ClassicLight,
    );
}

fn render_waiting_screen_themed(
    canvas: &mut [u32],
    width: u32,
    height: u32,
    top_inset: u32,
    bottom_inset: u32,
    status: &UiStatus,
    theme: UiTheme,
) {
    let pal = palette_for(theme);
    let view_h = height.saturating_sub(top_inset.saturating_add(bottom_inset));
    if width == 0 || view_h == 0 {
        return;
    }

    fill_rect(
        canvas,
        width,
        height,
        0,
        top_inset,
        width,
        view_h,
        pal.wait_bg,
    );

    let title = "Hypermachine (IsoVM)";
    let subtitle = "Waiting for virtio-gpu display (serial console active)";
    let details = format!(
        "VM: {}  |  RAM: {} MiB  |  CPU: {}  |  Net: {}",
        status.vm_name,
        status.ram_mb,
        status.cpu_mode,
        if status.net_enabled { "ON" } else { "OFF" }
    );
    let hints = "F5 Snap  F6 Load  F7 Net  F8 Reset  F11 Fullscreen  F12 PNG  R-Ctrl Grab";

    let card_w = (measure_text_width(subtitle, 1) + 56)
        .max(measure_text_width(&details, 1) + 56)
        .max(measure_text_width(hints, 1) + 48)
        .min(width.saturating_sub(24));
    let card_h: u32 = 128.min(view_h.saturating_sub(16));

    if card_w >= 140 && card_h >= 84 {
        let card_x = width.saturating_sub(card_w) / 2;
        let card_y = top_inset + view_h.saturating_sub(card_h) / 2;

        // Clean flat card with thin 1px border (no drop shadow, no recessed boxes, no gradient titlebar).
        fill_rect(canvas, width, height, card_x, card_y, card_w, card_h, pal.card_bg);
        stroke_rect(canvas, width, height, card_x, card_y, card_w, card_h, pal.card_border);

        let title_w = measure_text_width(title, 2);
        let title_x = width.saturating_sub(title_w) / 2;
        draw_text(canvas, width, height, title_x, card_y + 18, title, pal.text_accent, 2);

        draw_centered_line(
            canvas,
            width,
            height,
            card_y + 46,
            subtitle,
            pal.text_primary,
        );
        draw_centered_line(
            canvas,
            width,
            height,
            card_y + 68,
            &details,
            pal.text_muted,
        );

        let footer_y = card_y + card_h.saturating_sub(28);
        fill_rect(
            canvas,
            width,
            height,
            card_x + 1,
            footer_y,
            card_w.saturating_sub(2),
            1,
            pal.card_border,
        );
        draw_centered_line(
            canvas,
            width,
            height,
            footer_y + 10,
            hints,
            pal.text_muted,
        );
    } else {
        let cy = top_inset + view_h.saturating_sub(FONT_GLYPH_H) / 2;
        draw_centered_line(canvas, width, height, cy, subtitle, pal.text_primary);
    }
}

fn draw_centered_line(canvas: &mut [u32], width: u32, height: u32, y: u32, text: &str, color: u32) {
    let tw = measure_text_width(text, 1);
    let x = width.saturating_sub(tw) / 2;
    draw_text(canvas, width, height, x, y, text, color, 1);
}

/// Draws a 100% uniform single-color flat button (same color edge to edge, no two-tone border).
#[allow(clippy::too_many_arguments)]
fn draw_flat_button(
    canvas: &mut [u32],
    canvas_w: u32,
    canvas_h: u32,
    x: u32,
    y: u32,
    w: u32,
    h: u32,
    bg_color: u32,
) {
    fill_rect(canvas, canvas_w, canvas_h, x, y, w, h, bg_color);
}

fn fill_rect(
    canvas: &mut [u32],
    canvas_w: u32,
    canvas_h: u32,
    x: u32,
    y: u32,
    w: u32,
    h: u32,
    color: u32,
) {
    let x0 = x.min(canvas_w) as usize;
    let y0 = y.min(canvas_h) as usize;
    let x1 = x.saturating_add(w).min(canvas_w) as usize;
    let y1 = y.saturating_add(h).min(canvas_h) as usize;
    if x0 >= x1 || y0 >= y1 {
        return;
    }
    let stride = canvas_w as usize;
    for row in y0..y1 {
        let start = row * stride + x0;
        let end = row * stride + x1;
        canvas[start..end].fill(color);
    }
}

fn stroke_rect(
    canvas: &mut [u32],
    canvas_w: u32,
    canvas_h: u32,
    x: u32,
    y: u32,
    w: u32,
    h: u32,
    color: u32,
) {
    if w == 0 || h == 0 {
        return;
    }
    fill_rect(canvas, canvas_w, canvas_h, x, y, w, 1, color);
    fill_rect(
        canvas,
        canvas_w,
        canvas_h,
        x,
        y.saturating_add(h - 1),
        w,
        1,
        color,
    );
    fill_rect(canvas, canvas_w, canvas_h, x, y, 1, h, color);
    fill_rect(
        canvas,
        canvas_w,
        canvas_h,
        x.saturating_add(w - 1),
        y,
        1,
        h,
        color,
    );
}

/// Computes the rendered pixel width of `text` using the built-in 5x7 font at `scale`.
pub fn measure_text_width(text: &str, scale: u32) -> u32 {
    let count = text.chars().count() as u32;
    if count == 0 || scale == 0 {
        return 0;
    }
    (count * FONT_CHAR_STEP - 1) * scale
}

/// Draws `text` at `(x, y)` using the built-in 5x7 bitmap font with integer `scale`.
pub fn draw_text(
    canvas: &mut [u32],
    canvas_w: u32,
    canvas_h: u32,
    x: u32,
    y: u32,
    text: &str,
    color: u32,
    scale: u32,
) {
    if scale == 0 {
        return;
    }
    let mut cursor_x = x;
    let step = FONT_CHAR_STEP * scale;

    for ch in text.chars() {
        let glyph = glyph_5x7(ch);
        for (row_idx, &row_bits) in glyph.iter().enumerate() {
            if row_bits == 0 {
                continue;
            }
            for col_idx in 0..FONT_GLYPH_W {
                if (row_bits & (1u8 << (FONT_GLYPH_W - 1 - col_idx))) != 0 {
                    let px = cursor_x.saturating_add(col_idx * scale);
                    let py = y.saturating_add((row_idx as u32) * scale);
                    fill_rect(canvas, canvas_w, canvas_h, px, py, scale, scale, color);
                }
            }
        }
        cursor_x = cursor_x.saturating_add(step);
        if cursor_x >= canvas_w {
            break;
        }
    }
}

fn glyph_5x7(ch: char) -> [u8; 7] {
    match ch {
        '\u{2014}' | '\u{2013}' => [0x00, 0x00, 0x00, 0x1F, 0x00, 0x00, 0x00], // em/en dash
        c if (' '..='~').contains(&c) => FONT_5X7[(c as usize) - 0x20],
        _ => [0x0E, 0x11, 0x02, 0x04, 0x04, 0x00, 0x04], // '?' fallback
    }
}

/// Built-in 5x7 ASCII bitmap font for code points `0x20` (`' '`) through `0x7E` (`'~'`).
/// Each row stores 5 pixels in bits `4..=0` (bit 4 = leftmost pixel).
const FONT_5X7: [[u8; 7]; 95] = [
    [0x00, 0x00, 0x00, 0x00, 0x00, 0x00, 0x00], // 0x20 ' '
    [0x04, 0x04, 0x04, 0x04, 0x04, 0x00, 0x04], // 0x21 '!'
    [0x0A, 0x0A, 0x00, 0x00, 0x00, 0x00, 0x00], // 0x22 '"'
    [0x0A, 0x1F, 0x0A, 0x0A, 0x1F, 0x0A, 0x00], // 0x23 '#'
    [0x04, 0x0F, 0x14, 0x0E, 0x05, 0x1E, 0x04], // 0x24 '$'
    [0x19, 0x19, 0x02, 0x04, 0x08, 0x13, 0x13], // 0x25 '%'
    [0x08, 0x14, 0x14, 0x08, 0x15, 0x12, 0x0D], // 0x26 '&'
    [0x04, 0x04, 0x08, 0x00, 0x00, 0x00, 0x00], // 0x27 '\''
    [0x02, 0x04, 0x08, 0x08, 0x08, 0x04, 0x02], // 0x28 '('
    [0x08, 0x04, 0x02, 0x02, 0x02, 0x04, 0x08], // 0x29 ')'
    [0x00, 0x0A, 0x04, 0x1F, 0x04, 0x0A, 0x00], // 0x2A '*'
    [0x00, 0x04, 0x04, 0x1F, 0x04, 0x04, 0x00], // 0x2B '+'
    [0x00, 0x00, 0x00, 0x00, 0x00, 0x04, 0x08], // 0x2C ','
    [0x00, 0x00, 0x00, 0x1F, 0x00, 0x00, 0x00], // 0x2D '-'
    [0x00, 0x00, 0x00, 0x00, 0x00, 0x00, 0x04], // 0x2E '.'
    [0x01, 0x01, 0x02, 0x04, 0x08, 0x10, 0x10], // 0x2F '/'
    [0x0E, 0x11, 0x13, 0x15, 0x19, 0x11, 0x0E], // 0x30 '0'
    [0x04, 0x0C, 0x04, 0x04, 0x04, 0x04, 0x0E], // 0x31 '1'
    [0x0E, 0x11, 0x01, 0x06, 0x08, 0x10, 0x1F], // 0x32 '2'
    [0x1F, 0x02, 0x04, 0x02, 0x01, 0x11, 0x0E], // 0x33 '3'
    [0x02, 0x06, 0x0A, 0x12, 0x1F, 0x02, 0x02], // 0x34 '4'
    [0x1F, 0x10, 0x1E, 0x01, 0x01, 0x11, 0x0E], // 0x35 '5'
    [0x06, 0x08, 0x10, 0x1E, 0x11, 0x11, 0x0E], // 0x36 '6'
    [0x1F, 0x01, 0x02, 0x04, 0x08, 0x08, 0x08], // 0x37 '7'
    [0x0E, 0x11, 0x11, 0x0E, 0x11, 0x11, 0x0E], // 0x38 '8'
    [0x0E, 0x11, 0x11, 0x0F, 0x01, 0x02, 0x0C], // 0x39 '9'
    [0x00, 0x00, 0x04, 0x00, 0x04, 0x00, 0x00], // 0x3A ':'
    [0x00, 0x00, 0x04, 0x00, 0x04, 0x04, 0x08], // 0x3B ';'
    [0x02, 0x04, 0x08, 0x10, 0x08, 0x04, 0x02], // 0x3C '<'
    [0x00, 0x00, 0x1F, 0x00, 0x1F, 0x00, 0x00], // 0x3D '='
    [0x08, 0x04, 0x02, 0x01, 0x02, 0x04, 0x08], // 0x3E '>'
    [0x0E, 0x11, 0x01, 0x02, 0x04, 0x00, 0x04], // 0x3F '?'
    [0x0E, 0x11, 0x17, 0x15, 0x17, 0x10, 0x0E], // 0x40 '@'
    [0x0E, 0x11, 0x11, 0x1F, 0x11, 0x11, 0x11], // 0x41 'A'
    [0x1E, 0x11, 0x11, 0x1E, 0x11, 0x11, 0x1E], // 0x42 'B'
    [0x0E, 0x11, 0x10, 0x10, 0x10, 0x11, 0x0E], // 0x43 'C'
    [0x1C, 0x12, 0x11, 0x11, 0x11, 0x12, 0x1C], // 0x44 'D'
    [0x1F, 0x10, 0x10, 0x1E, 0x10, 0x10, 0x1F], // 0x45 'E'
    [0x1F, 0x10, 0x10, 0x1E, 0x10, 0x10, 0x10], // 0x46 'F'
    [0x0E, 0x11, 0x10, 0x17, 0x11, 0x11, 0x0F], // 0x47 'G'
    [0x11, 0x11, 0x11, 0x1F, 0x11, 0x11, 0x11], // 0x48 'H'
    [0x0E, 0x04, 0x04, 0x04, 0x04, 0x04, 0x0E], // 0x49 'I'
    [0x07, 0x02, 0x02, 0x02, 0x02, 0x12, 0x0C], // 0x4A 'J'
    [0x11, 0x12, 0x14, 0x18, 0x14, 0x12, 0x11], // 0x4B 'K'
    [0x10, 0x10, 0x10, 0x10, 0x10, 0x10, 0x1F], // 0x4C 'L'
    [0x11, 0x1B, 0x15, 0x15, 0x11, 0x11, 0x11], // 0x4D 'M'
    [0x11, 0x19, 0x15, 0x13, 0x11, 0x11, 0x11], // 0x4E 'N'
    [0x0E, 0x11, 0x11, 0x11, 0x11, 0x11, 0x0E], // 0x4F 'O'
    [0x1E, 0x11, 0x11, 0x1E, 0x10, 0x10, 0x10], // 0x50 'P'
    [0x0E, 0x11, 0x11, 0x11, 0x15, 0x12, 0x0D], // 0x51 'Q'
    [0x1E, 0x11, 0x11, 0x1E, 0x14, 0x12, 0x11], // 0x52 'R'
    [0x0F, 0x10, 0x10, 0x0E, 0x01, 0x01, 0x1E], // 0x53 'S'
    [0x1F, 0x04, 0x04, 0x04, 0x04, 0x04, 0x04], // 0x54 'T'
    [0x11, 0x11, 0x11, 0x11, 0x11, 0x11, 0x0E], // 0x55 'U'
    [0x11, 0x11, 0x11, 0x11, 0x11, 0x0A, 0x04], // 0x56 'V'
    [0x11, 0x11, 0x11, 0x15, 0x15, 0x1B, 0x11], // 0x57 'W'
    [0x11, 0x11, 0x0A, 0x04, 0x0A, 0x11, 0x11], // 0x58 'X'
    [0x11, 0x11, 0x0A, 0x04, 0x04, 0x04, 0x04], // 0x59 'Y'
    [0x1F, 0x01, 0x02, 0x04, 0x08, 0x10, 0x1F], // 0x5A 'Z'
    [0x0E, 0x08, 0x08, 0x08, 0x08, 0x08, 0x0E], // 0x5B '['
    [0x10, 0x10, 0x08, 0x04, 0x02, 0x01, 0x01], // 0x5C '\\'
    [0x0E, 0x02, 0x02, 0x02, 0x02, 0x02, 0x0E], // 0x5D ']'
    [0x04, 0x0A, 0x11, 0x00, 0x00, 0x00, 0x00], // 0x5E '^'
    [0x00, 0x00, 0x00, 0x00, 0x00, 0x00, 0x1F], // 0x5F '_'
    [0x08, 0x04, 0x02, 0x00, 0x00, 0x00, 0x00], // 0x60 '`'
    [0x00, 0x00, 0x0E, 0x01, 0x0F, 0x11, 0x0F], // 0x61 'a'
    [0x10, 0x10, 0x16, 0x19, 0x11, 0x11, 0x1E], // 0x62 'b'
    [0x00, 0x00, 0x0E, 0x10, 0x10, 0x11, 0x0E], // 0x63 'c'
    [0x01, 0x01, 0x0D, 0x13, 0x11, 0x11, 0x0F], // 0x64 'd'
    [0x00, 0x00, 0x0E, 0x11, 0x1F, 0x10, 0x0E], // 0x65 'e'
    [0x06, 0x09, 0x08, 0x1C, 0x08, 0x08, 0x08], // 0x66 'f'
    [0x00, 0x00, 0x0F, 0x11, 0x0F, 0x01, 0x0E], // 0x67 'g'
    [0x10, 0x10, 0x16, 0x19, 0x11, 0x11, 0x11], // 0x68 'h'
    [0x04, 0x00, 0x0C, 0x04, 0x04, 0x04, 0x0E], // 0x69 'i'
    [0x02, 0x00, 0x06, 0x02, 0x02, 0x12, 0x0C], // 0x6A 'j'
    [0x10, 0x10, 0x12, 0x14, 0x18, 0x14, 0x12], // 0x6B 'k'
    [0x0C, 0x04, 0x04, 0x04, 0x04, 0x04, 0x0E], // 0x6C 'l'
    [0x00, 0x00, 0x1A, 0x15, 0x15, 0x11, 0x11], // 0x6D 'm'
    [0x00, 0x00, 0x16, 0x19, 0x11, 0x11, 0x11], // 0x6E 'n'
    [0x00, 0x00, 0x0E, 0x11, 0x11, 0x11, 0x0E], // 0x6F 'o'
    [0x00, 0x00, 0x1E, 0x11, 0x1E, 0x10, 0x10], // 0x70 'p'
    [0x00, 0x00, 0x0D, 0x13, 0x0F, 0x01, 0x01], // 0x71 'q'
    [0x00, 0x00, 0x16, 0x19, 0x10, 0x10, 0x10], // 0x72 'r'
    [0x00, 0x00, 0x0E, 0x10, 0x0E, 0x01, 0x1E], // 0x73 's'
    [0x08, 0x08, 0x1C, 0x08, 0x08, 0x09, 0x06], // 0x74 't'
    [0x00, 0x00, 0x11, 0x11, 0x11, 0x13, 0x0D], // 0x75 'u'
    [0x00, 0x00, 0x11, 0x11, 0x11, 0x0A, 0x04], // 0x76 'v'
    [0x00, 0x00, 0x11, 0x11, 0x15, 0x15, 0x0A], // 0x77 'w'
    [0x00, 0x00, 0x11, 0x0A, 0x04, 0x0A, 0x11], // 0x78 'x'
    [0x00, 0x00, 0x11, 0x11, 0x0F, 0x01, 0x0E], // 0x79 'y'
    [0x00, 0x00, 0x1F, 0x02, 0x04, 0x08, 0x1F], // 0x7A 'z'
    [0x02, 0x04, 0x04, 0x08, 0x04, 0x04, 0x02], // 0x7B '{'
    [0x04, 0x04, 0x04, 0x04, 0x04, 0x04, 0x04], // 0x7C '|'
    [0x08, 0x04, 0x04, 0x02, 0x04, 0x04, 0x08], // 0x7D '}'
    [0x00, 0x08, 0x15, 0x02, 0x00, 0x00, 0x00], // 0x7E '~'
];

/// Hit target inside the in-window Emulators menu overlay.
#[derive(Debug, Clone, Copy, PartialEq, Eq)]
pub enum EmulatorsMenuHit {
    ConsoleRow(usize),
    RomRow(usize),
    InstallAll,
    InstallSelected,
    RefreshRoms,
    ToggleMute,
    StopEmulator,
    CloseMenu,
}

#[derive(Debug, Clone, Copy, PartialEq, Eq)]
struct Rect {
    x: u32,
    y: u32,
    w: u32,
    h: u32,
}

impl Rect {
    fn contains(&self, px: u32, py: u32) -> bool {
        px >= self.x
            && px < self.x.saturating_add(self.w)
            && py >= self.y
            && py < self.y.saturating_add(self.h)
    }
}

/// Interactive state for the in-window Emulators menu overlay.
#[derive(Debug, Clone, Default)]
pub struct EmulatorsMenuUiState {
    pub selected_console: usize,
    pub selected_rom: usize,
    pub rom_scroll: usize,
    pub focus_roms: bool,
    pub hovered: Option<EmulatorsMenuHit>,
}

struct EmulatorsMenuLayout {
    panel: Rect,
    left_col: Rect,
    right_col: Rect,
    console_rows: Vec<(Rect, usize)>,
    action_buttons: Vec<(Rect, &'static str, EmulatorsMenuHit)>,
    rom_rows: Vec<(Rect, usize)>,
    visible_rom_capacity: usize,
}

fn compute_emulators_menu_layout(
    width: u32,
    height: u32,
    top_inset: u32,
    menu: &EmulatorMenuData,
    ui: &EmulatorsMenuUiState,
) -> Option<EmulatorsMenuLayout> {
    let view_h = height.saturating_sub(top_inset);
    if width < 320 || view_h < 200 {
        return None;
    }

    let margin = 14u32.min(width / 20).min(view_h / 20);
    let panel = Rect {
        x: margin,
        y: top_inset + margin,
        w: width.saturating_sub(margin * 2),
        h: view_h.saturating_sub(margin * 2),
    };

    let header_h = 34u32;
    let footer_h = 22u32;
    let content_y = panel.y + header_h;
    let content_h = panel.h.saturating_sub(header_h + footer_h);
    let left_w = (panel.w / 3).clamp(170, 236);
    let gap = 10u32;

    let left_col = Rect {
        x: panel.x + 10,
        y: content_y,
        w: left_w,
        h: content_h,
    };
    let right_x = left_col.x + left_col.w + gap;
    let right_col = Rect {
        x: right_x,
        y: content_y,
        w: (panel.x + panel.w).saturating_sub(right_x + 10),
        h: content_h,
    };

    // Left column: 9 consoles.
    let mut console_rows = Vec::new();
    let row_h = 24u32;
    let row_gap = 3u32;
    for idx in 0..menu.consoles.len() {
        let ry = left_col.y + 4 + (idx as u32) * (row_h + row_gap);
        if ry + row_h > left_col.y + left_col.h {
            break;
        }
        console_rows.push((
            Rect {
                x: left_col.x + 4,
                y: ry,
                w: left_col.w.saturating_sub(8),
                h: row_h,
            },
            idx,
        ));
    }

    // Right column: action buttons row(s) starting below details block (56px).
    let buttons_spec: [(&'static str, EmulatorsMenuHit); 6] = [
        ("Install All Portable", EmulatorsMenuHit::InstallAll),
        ("Install Selected", EmulatorsMenuHit::InstallSelected),
        ("Refresh ROMs", EmulatorsMenuHit::RefreshRoms),
        (
            if menu.muted { "Unmute" } else { "Mute" },
            EmulatorsMenuHit::ToggleMute,
        ),
        ("Stop / Back to VM", EmulatorsMenuHit::StopEmulator),
        ("Close", EmulatorsMenuHit::CloseMenu),
    ];

    let mut action_buttons = Vec::with_capacity(buttons_spec.len());
    let mut bx = right_col.x + 8;
    let mut by = right_col.y + 52;
    let btn_h = 20u32;
    let btn_gap = 6u32;
    let right_limit = right_col.x + right_col.w.saturating_sub(8);

    for (label, hit) in buttons_spec {
        let bw = measure_text_width(label, 1) + 12;
        if bx + bw > right_limit && bx > right_col.x + 8 {
            bx = right_col.x + 8;
            by += btn_h + 5;
        }
        action_buttons.push((
            Rect {
                x: bx,
                y: by,
                w: bw.min(right_col.w.saturating_sub(16)),
                h: btn_h,
            },
            label,
            hit,
        ));
        bx = bx.saturating_add(bw + btn_gap);
    }

    // Scrollable ROM list below the buttons.
    let rom_list_top = by + btn_h + 22;
    let rom_list_bottom = right_col.y + right_col.h.saturating_sub(6);
    let rom_row_h = 20u32;
    let rom_row_gap = 2u32;
    let visible_rom_capacity = if rom_list_bottom > rom_list_top {
        ((rom_list_bottom - rom_list_top) / (rom_row_h + rom_row_gap)) as usize
    } else {
        0
    };

    let mut rom_rows = Vec::new();
    if let Some(console) = menu.consoles.get(ui.selected_console) {
        let start = ui.rom_scroll.min(console.roms.len());
        for (slot, rom_idx) in (start..console.roms.len()).take(visible_rom_capacity).enumerate() {
            let ry = rom_list_top + (slot as u32) * (rom_row_h + rom_row_gap);
            rom_rows.push((
                Rect {
                    x: right_col.x + 8,
                    y: ry,
                    w: right_col.w.saturating_sub(16),
                    h: rom_row_h,
                },
                rom_idx,
            ));
        }
    }

    Some(EmulatorsMenuLayout {
        panel,
        left_col,
        right_col,
        console_rows,
        action_buttons,
        rom_rows,
        visible_rom_capacity,
    })
}

/// Hit-tests pixel `(px, py)` against the in-window Emulators menu overlay.
pub fn hit_test_emulators_menu(
    px: u32,
    py: u32,
    width: u32,
    height: u32,
    top_inset: u32,
    menu: &EmulatorMenuData,
    ui: &EmulatorsMenuUiState,
) -> Option<EmulatorsMenuHit> {
    let layout = compute_emulators_menu_layout(width, height, top_inset, menu, ui)?;
    for (rect, idx) in &layout.console_rows {
        if rect.contains(px, py) {
            return Some(EmulatorsMenuHit::ConsoleRow(*idx));
        }
    }
    for (rect, _, hit) in &layout.action_buttons {
        if rect.contains(px, py) {
            return Some(*hit);
        }
    }
    for (rect, rom_idx) in &layout.rom_rows {
        if rect.contains(px, py) {
            return Some(EmulatorsMenuHit::RomRow(*rom_idx));
        }
    }
    None
}

fn format_size_short(bytes: u64) -> String {
    if bytes >= 1024 * 1024 * 1024 {
        format!("{:.1} GB", bytes as f64 / (1024.0 * 1024.0 * 1024.0))
    } else if bytes >= 1024 * 1024 {
        format!("{:.1} MB", bytes as f64 / (1024.0 * 1024.0))
    } else if bytes >= 1024 {
        format!("{} KB", bytes / 1024)
    } else {
        format!("{bytes} B")
    }
}

/// Renders the classic 2020 in-window Emulators desktop dialog into `canvas` using the selected [`UiTheme`].
pub fn render_emulators_menu_themed(
    canvas: &mut [u32],
    width: u32,
    height: u32,
    top_inset: u32,
    bottom_inset: u32,
    menu: &EmulatorMenuData,
    ui: &EmulatorsMenuUiState,
    theme: UiTheme,
) {
    let expected = (width as usize).saturating_mul(height as usize);
    if width == 0 || height == 0 || canvas.len() < expected {
        return;
    }
    let pal = palette_for(theme);
    let view_h = height.saturating_sub(top_inset.saturating_add(bottom_inset));
    fill_rect(canvas, width, height, 0, top_inset, width, view_h, pal.wait_bg);

    let Some(layout) = compute_emulators_menu_layout(
        width,
        height.saturating_sub(bottom_inset),
        top_inset,
        menu,
        ui,
    ) else {
        return;
    };

    // Simple flat outer dialog panel (no drop shadow, no gradient titlebar).
    fill_rect(
        canvas,
        width,
        height,
        layout.panel.x,
        layout.panel.y,
        layout.panel.w,
        layout.panel.h,
        pal.emu_panel_bg,
    );
    stroke_rect(
        canvas,
        width,
        height,
        layout.panel.x,
        layout.panel.y,
        layout.panel.w,
        layout.panel.h,
        pal.emu_panel_border,
    );

    // Clean flat header strip.
    fill_rect(
        canvas,
        width,
        height,
        layout.panel.x + 1,
        layout.panel.y + 1,
        layout.panel.w.saturating_sub(2),
        27,
        pal.emu_header_bg,
    );
    fill_rect(
        canvas,
        width,
        height,
        layout.panel.x + 1,
        layout.panel.y + 28,
        layout.panel.w.saturating_sub(2),
        1,
        pal.emu_panel_border,
    );

    let title = "Hypermachine Emulators";
    draw_text(
        canvas,
        width,
        height,
        layout.panel.x + 12,
        layout.panel.y + 11,
        title,
        pal.text_primary,
        1,
    );
    let banner = if menu.installing {
        "Installing portable emulators...".to_string()
    } else if let Some(active) = &menu.active_console {
        let rom_name = menu.active_rom.as_deref().unwrap_or("");
        format!("ACTIVE: {active} {rom_name}")
    } else if !menu.status_banner.is_empty() {
        menu.status_banner.clone()
    } else {
        format!("{} Consoles", menu.consoles.len())
    };
    let title_right = layout.panel.x + 12 + measure_text_width(title, 1) + 16;
    let panel_right = layout.panel.x + layout.panel.w.saturating_sub(12);
    if panel_right > title_right + 40 {
        let max_chars = ((panel_right - title_right) / FONT_CHAR_STEP) as usize;
        let b_disp = truncate_text(&banner, max_chars);
        let bw = measure_text_width(&b_disp, 1);
        draw_text(
            canvas,
            width,
            height,
            panel_right.saturating_sub(bw),
            layout.panel.y + 11,
            &b_disp,
            pal.text_muted,
            1,
        );
    }

    // Left column container (flat, thin 1px border).
    fill_rect(
        canvas,
        width,
        height,
        layout.left_col.x,
        layout.left_col.y,
        layout.left_col.w,
        layout.left_col.h,
        pal.emu_panel_bg,
    );
    stroke_rect(
        canvas,
        width,
        height,
        layout.left_col.x,
        layout.left_col.y,
        layout.left_col.w,
        layout.left_col.h,
        if !ui.focus_roms {
            pal.btn_active_bg
        } else {
            pal.emu_panel_border
        },
    );

    for (rect, idx) in &layout.console_rows {
        let Some(console) = menu.consoles.get(*idx) else {
            continue;
        };
        let is_sel = *idx == ui.selected_console;
        let is_hov = ui.hovered == Some(EmulatorsMenuHit::ConsoleRow(*idx));
        let bg = if is_sel {
            pal.emu_row_sel
        } else if is_hov {
            pal.emu_row_hover
        } else {
            pal.emu_row_bg
        };
        fill_rect(canvas, width, height, rect.x, rect.y, rect.w, rect.h, bg);

        let badge = if console.installed { "[READY]" } else { "[MISSING]" };
        let badge_color = if console.installed {
            pal.emu_badge_ready
        } else {
            pal.emu_badge_missing
        };
        let name_color = if is_sel {
            pal.emu_row_sel_text
        } else {
            pal.text_primary
        };
        let badge_w = measure_text_width(badge, 1);
        let ty = rect.y + rect.h.saturating_sub(FONT_GLYPH_H) / 2;

        let name_max = ((rect.w.saturating_sub(badge_w + 18)) / FONT_CHAR_STEP) as usize;
        let name_disp = truncate_text(&console.name, name_max);
        draw_text(
            canvas,
            width,
            height,
            rect.x + 8,
            ty,
            &name_disp,
            name_color,
            1,
        );
        draw_text(
            canvas,
            width,
            height,
            rect.x + rect.w.saturating_sub(badge_w + 6),
            ty,
            badge,
            badge_color,
            1,
        );
    }

    // Right column container.
    fill_rect(
        canvas,
        width,
        height,
        layout.right_col.x,
        layout.right_col.y,
        layout.right_col.w,
        layout.right_col.h,
        pal.emu_panel_bg,
    );
    stroke_rect(
        canvas,
        width,
        height,
        layout.right_col.x,
        layout.right_col.y,
        layout.right_col.w,
        layout.right_col.h,
        if ui.focus_roms {
            pal.btn_active_bg
        } else {
            pal.emu_panel_border
        },
    );

    let max_right_chars = (layout.right_col.w.saturating_sub(20) / FONT_CHAR_STEP) as usize;
    if let Some(console) = menu.consoles.get(ui.selected_console) {
        let status_str = if console.installed { "INSTALLED" } else { "NOT INSTALLED" };
        let hdr = format!("{}  -  {} [{}]", console.name, console.engine_label, status_str);
        draw_text(
            canvas,
            width,
            height,
            layout.right_col.x + 10,
            layout.right_col.y + 10,
            &truncate_text(&hdr, max_right_chars),
            pal.text_primary,
            1,
        );

        let engine_line = match &console.engine_path {
            Some(p) => format!("Engine: {p}"),
            None => "Engine: Missing (click Install Selected or Install All)".to_string(),
        };
        draw_text(
            canvas,
            width,
            height,
            layout.right_col.x + 10,
            layout.right_col.y + 24,
            &truncate_text(&engine_line, max_right_chars),
            pal.text_muted,
            1,
        );

        let bios_line = if console.bios_required {
            if console.bios_found {
                "BIOS: Found".to_string()
            } else {
                format!("BIOS: Required ({})", console.bios_hint)
            }
        } else {
            format!("BIOS: {}", console.bios_hint)
        };
        draw_text(
            canvas,
            width,
            height,
            layout.right_col.x + 10,
            layout.right_col.y + 38,
            &truncate_text(&bios_line, max_right_chars),
            if console.bios_required && !console.bios_found {
                pal.emu_badge_missing
            } else {
                pal.text_muted
            },
            1,
        );
    }

    // 100% uniform single-color flat action buttons (border == fill).
    for (rect, label, hit) in &layout.action_buttons {
        let is_hov = ui.hovered == Some(*hit);
        let (bg, fg) = match hit {
            EmulatorsMenuHit::StopEmulator if menu.active_console.is_some() => (
                if is_hov { pal.btn_stop_hover } else { pal.btn_stop_bg },
                pal.btn_stop_text,
            ),
            EmulatorsMenuHit::InstallAll | EmulatorsMenuHit::InstallSelected => (
                if is_hov { pal.btn_active_hover } else { pal.btn_active_bg },
                pal.btn_active_text,
            ),
            _ => (
                if is_hov { pal.btn_hover } else { pal.btn_bg },
                pal.btn_text,
            ),
        };
        draw_flat_button(canvas, width, height, rect.x, rect.y, rect.w, rect.h, bg);
        let tw = measure_text_width(label, 1);
        let tx = rect.x + rect.w.saturating_sub(tw) / 2;
        let ty = rect.y + rect.h.saturating_sub(FONT_GLYPH_H) / 2;
        draw_text(canvas, width, height, tx, ty, label, fg, 1);
    }

    // ROM list header + rows.
    if let Some(console) = menu.consoles.get(ui.selected_console) {
        let list_hdr_y = layout
            .action_buttons
            .last()
            .map(|(r, _, _)| r.y + r.h + 8)
            .unwrap_or(layout.right_col.y + 84);
        let rom_hdr = format!(
            "ROMs ({}) - Click or press Enter to launch in this window:",
            console.roms.len()
        );
        draw_text(
            canvas,
            width,
            height,
            layout.right_col.x + 10,
            list_hdr_y,
            &truncate_text(&rom_hdr, max_right_chars),
            pal.text_accent,
            1,
        );

        if console.roms.is_empty() {
            let empty_y = list_hdr_y + 20;
            let msg1 = format!(
                "No ROMs found for {}. Drop files in emulators/roms/{}/",
                console.name, console.id
            );
            let msg2 = "or ~/ROMs, ~/Games, ~/Downloads and click [Refresh ROMs].";
            draw_text(
                canvas,
                width,
                height,
                layout.right_col.x + 10,
                empty_y,
                &truncate_text(&msg1, max_right_chars),
                pal.text_muted,
                1,
            );
            draw_text(
                canvas,
                width,
                height,
                layout.right_col.x + 10,
                empty_y + 14,
                &truncate_text(msg2, max_right_chars),
                pal.text_muted,
                1,
            );
        } else {
            for (rect, rom_idx) in &layout.rom_rows {
                let Some(rom) = console.roms.get(*rom_idx) else {
                    continue;
                };
                let is_sel = ui.focus_roms && *rom_idx == ui.selected_rom;
                let is_hov = ui.hovered == Some(EmulatorsMenuHit::RomRow(*rom_idx));
                let bg = if is_sel {
                    pal.emu_row_sel
                } else if is_hov {
                    pal.emu_row_hover
                } else {
                    pal.emu_row_bg
                };
                fill_rect(canvas, width, height, rect.x, rect.y, rect.w, rect.h, bg);
                stroke_rect(
                    canvas,
                    width,
                    height,
                    rect.x,
                    rect.y,
                    rect.w,
                    rect.h,
                    if is_sel {
                        pal.btn_active_bg
                    } else {
                        pal.emu_panel_border
                    },
                );

                let size_str = format_size_short(rom.size_bytes);
                let size_w = measure_text_width(&size_str, 1);
                let name_max = ((rect.w.saturating_sub(size_w + 20)) / FONT_CHAR_STEP) as usize;
                let name_disp = truncate_text(&rom.name, name_max);
                let ty = rect.y + rect.h.saturating_sub(FONT_GLYPH_H) / 2;
                let name_fg = if is_sel {
                    pal.emu_row_sel_text
                } else {
                    pal.text_primary
                };
                let size_fg = if is_sel {
                    pal.emu_row_sel_text
                } else {
                    pal.text_muted
                };
                draw_text(canvas, width, height, rect.x + 8, ty, &name_disp, name_fg, 1);
                draw_text(
                    canvas,
                    width,
                    height,
                    rect.x + rect.w.saturating_sub(size_w + 8),
                    ty,
                    &size_str,
                    size_fg,
                    1,
                );
            }
        }
    }

    // Classic footer keyboard hints strip.
    let footer_bar_y = layout.panel.y + layout.panel.h.saturating_sub(20);
    fill_rect(
        canvas,
        width,
        height,
        layout.panel.x + 1,
        footer_bar_y,
        layout.panel.w.saturating_sub(2),
        1,
        pal.emu_panel_border,
    );
    let footer = "Up/Down: Select  |  Tab/Left/Right: Switch Pane  |  Enter: Launch  |  F5/F6: Save/Load State  |  Esc: Close";
    let footer_max = (layout.panel.w.saturating_sub(24) / FONT_CHAR_STEP) as usize;
    draw_text(
        canvas,
        width,
        height,
        layout.panel.x + 12,
        footer_bar_y + 6,
        &truncate_text(footer, footer_max),
        pal.text_muted,
        1,
    );
}

/// Renders the in-window Emulators menu overlay using the default classic light desktop theme.
pub fn render_emulators_menu(
    canvas: &mut [u32],
    width: u32,
    height: u32,
    top_inset: u32,
    menu: &EmulatorMenuData,
    ui: &EmulatorsMenuUiState,
) {
    render_emulators_menu_themed(
        canvas,
        width,
        height,
        top_inset,
        0,
        menu,
        ui,
        UiTheme::ClassicLight,
    );
}

fn extract_native_window_handle(window: &Window) -> (Option<u64>, Option<isize>) {
    let Ok(handle) = window.window_handle() else {
        return (None, None);
    };
    match handle.as_raw() {
        RawWindowHandle::Xlib(h) => (Some(h.window as u64), None),
        RawWindowHandle::Xcb(h) => (Some(h.window.get() as u64), None),
        RawWindowHandle::Win32(h) => (None, Some(h.hwnd.get())),
        _ => (None, None),
    }
}

// Field declaration order ensures `surface` drops before `_context`, which drops before `window`.
struct WindowState {
    surface: Surface<Arc<Window>, Arc<Window>>,
    _context: Context<Arc<Window>>,
    window: Arc<Window>,
    surface_size: (u32, u32),
}

struct VmWindowApp {
    config: WindowConfig,
    host: UiHostHandle,
    state: Option<WindowState>,
    framebuffer: Option<Framebuffer>,
    status: UiStatus,
    emulator_menu: EmulatorMenuData,
    last_frame_gen: u64,
    last_status_gen: u64,
    last_emu_menu_gen: u64,
    cursor_pos: (f64, f64),
    hovered_action: Option<ToolbarAction>,
    pressed_action: Option<ToolbarAction>,
    theme: UiTheme,
    is_fullscreen: bool,
    fullscreen_hud_visible: bool,
    scale_mode: ScaleMode,
    input_captured: bool,
    show_hud: bool,
    show_emulators_menu: bool,
    emu_ui: EmulatorsMenuUiState,
    modifiers: ModifiersState,
    frame_counter: u32,
    fps_window_start: Instant,
    current_fps: f64,
    toast_message: Option<(String, Instant)>,
    fatal_error: Option<UiError>,
}

impl VmWindowApp {
    fn new(config: WindowConfig, host: UiHostHandle) -> Self {
        let status = host.status();
        let last_status_gen = host.status_generation();
        let emulator_menu = host.emulator_menu();
        let last_emu_menu_gen = host.emulator_menu_generation();
        let is_fullscreen = config.fullscreen;
        let scale_mode = config.scale_mode;
        let show_hud = config.show_hud;
        Self {
            config,
            host,
            state: None,
            framebuffer: None,
            status,
            emulator_menu,
            last_frame_gen: 0,
            last_status_gen,
            last_emu_menu_gen,
            cursor_pos: (0.0, 0.0),
            hovered_action: None,
            pressed_action: None,
            theme: UiTheme::ClassicLight,
            is_fullscreen,
            fullscreen_hud_visible: false,
            scale_mode,
            input_captured: false,
            show_hud,
            show_emulators_menu: false,
            emu_ui: EmulatorsMenuUiState::default(),
            modifiers: ModifiersState::empty(),
            frame_counter: 0,
            fps_window_start: Instant::now(),
            current_fps: 0.0,
            toast_message: None,
            fatal_error: None,
        }
    }

    fn is_toolbar_visible(&self) -> bool {
        !self.is_fullscreen || self.fullscreen_hud_visible || self.show_emulators_menu
    }

    fn is_statusbar_visible(&self) -> bool {
        !self.is_fullscreen
    }

    fn emulators_menu_top_inset(&self) -> u32 {
        if self.is_toolbar_visible() {
            TOOLBAR_HEIGHT
        } else {
            0
        }
    }

    fn emulators_menu_bottom_inset(&self) -> u32 {
        if self.is_statusbar_visible() {
            STATUSBAR_HEIGHT
        } else {
            0
        }
    }

    fn send_window_geometry(&self) {
        let Some(ws) = &self.state else {
            return;
        };
        let (parent_x11_window, parent_win32_hwnd) = extract_native_window_handle(&ws.window);
        let sz = ws.window.inner_size();
        let top_inset = if self.is_fullscreen { 0 } else { TOOLBAR_HEIGHT };
        let bottom_inset = if self.is_statusbar_visible() {
            STATUSBAR_HEIGHT
        } else {
            0
        };
        // When the Emulators menu overlay is open, report 0x0 so any reparented native 3D
        // emulator window temporarily hides behind the menu overlay.
        let (w, h) = if self.show_emulators_menu {
            (0, 0)
        } else {
            (
                sz.width,
                sz.height.saturating_sub(top_inset.saturating_add(bottom_inset)),
            )
        };
        let _ = self.host.send_control(ControlAction::WindowGeometry {
            parent_x11_window,
            parent_win32_hwnd,
            x: 0,
            y: top_inset,
            width: w,
            height: h,
        });
    }

    fn set_toast(&mut self, msg: impl Into<String>) {
        self.toast_message = Some((msg.into(), Instant::now() + Duration::from_secs(3)));
    }

    fn active_toast(&mut self) -> Option<String> {
        if let Some((msg, expiry)) = &self.toast_message {
            if Instant::now() < *expiry {
                return Some(msg.clone());
            }
            self.toast_message = None;
        }
        None
    }

    fn toggle_fullscreen(&mut self) {
        self.is_fullscreen = !self.is_fullscreen;
        self.fullscreen_hud_visible = false;
        self.hovered_action = None;
        if let Some(ws) = &self.state {
            let mode = if self.is_fullscreen {
                Some(Fullscreen::Borderless(None))
            } else {
                None
            };
            ws.window.set_fullscreen(mode);
            ws.window.request_redraw();
        }
        self.send_window_geometry();
        self.set_toast(if self.is_fullscreen {
            "Fullscreen ON (top edge = HUD, F11 = exit)"
        } else {
            "Fullscreen OFF"
        });
    }

    fn toggle_emulators_menu(&mut self) {
        self.show_emulators_menu = !self.show_emulators_menu;
        self.emu_ui.hovered = None;
        if self.show_emulators_menu {
            let _ = self.host.send_control(ControlAction::RefreshEmulators);
        }
        self.send_window_geometry();
        if let Some(ws) = &self.state {
            ws.window.request_redraw();
        }
    }

    fn clamp_emu_selection(&mut self) {
        let n_consoles = self.emulator_menu.consoles.len();
        if n_consoles == 0 {
            self.emu_ui.selected_console = 0;
            self.emu_ui.selected_rom = 0;
            self.emu_ui.rom_scroll = 0;
            return;
        }
        if self.emu_ui.selected_console >= n_consoles {
            self.emu_ui.selected_console = n_consoles - 1;
        }
        let n_roms = self.emulator_menu.consoles[self.emu_ui.selected_console]
            .roms
            .len();
        if n_roms == 0 {
            self.emu_ui.selected_rom = 0;
            self.emu_ui.rom_scroll = 0;
        } else {
            if self.emu_ui.selected_rom >= n_roms {
                self.emu_ui.selected_rom = n_roms - 1;
            }
            if self.emu_ui.rom_scroll >= n_roms {
                self.emu_ui.rom_scroll = n_roms - 1;
            }
        }
    }

    fn launch_selected_rom(&mut self) {
        self.clamp_emu_selection();
        let Some(console) = self.emulator_menu.consoles.get(self.emu_ui.selected_console) else {
            return;
        };
        let Some(rom) = console.roms.get(self.emu_ui.selected_rom) else {
            self.set_toast(format!("No ROMs found for {}", console.name));
            return;
        };
        let console_id = console.id.clone();
        let rom_path = rom.path.clone();
        let rom_name = rom.name.clone();
        let _ = self.host.send_emulator_action(EmulatorAction::LaunchEmulator {
            console_id,
            rom_path,
        });
        self.show_emulators_menu = false;
        self.send_window_geometry();
        self.set_toast(format!("Launching {rom_name}..."));
    }

    fn activate_emulators_menu_hit(&mut self, hit: EmulatorsMenuHit) {
        match hit {
            EmulatorsMenuHit::ConsoleRow(idx) => {
                self.emu_ui.selected_console = idx;
                self.emu_ui.selected_rom = 0;
                self.emu_ui.rom_scroll = 0;
                self.emu_ui.focus_roms = false;
                self.clamp_emu_selection();
            }
            EmulatorsMenuHit::RomRow(rom_idx) => {
                self.emu_ui.selected_rom = rom_idx;
                self.emu_ui.focus_roms = true;
                self.launch_selected_rom();
            }
            EmulatorsMenuHit::InstallAll => {
                let _ = self.host.send_emulator_action(EmulatorAction::InstallEmulators {
                    target: "all".to_string(),
                });
                self.set_toast("Installing all portable emulators...");
            }
            EmulatorsMenuHit::InstallSelected => {
                if let Some(console) = self.emulator_menu.consoles.get(self.emu_ui.selected_console)
                {
                    let target = console.id.clone();
                    let name = console.name.clone();
                    let _ = self
                        .host
                        .send_emulator_action(EmulatorAction::InstallEmulators { target });
                    self.set_toast(format!("Installing {name} emulator..."));
                }
            }
            EmulatorsMenuHit::RefreshRoms => {
                let _ = self.host.send_control(ControlAction::RefreshEmulators);
                self.set_toast("Refreshing emulators & ROMs...");
            }
            EmulatorsMenuHit::ToggleMute => {
                let _ = self.host.send_control(ControlAction::ToggleMute);
            }
            EmulatorsMenuHit::StopEmulator => {
                let _ = self.host.send_control(ControlAction::StopEmulator);
                self.show_emulators_menu = false;
                self.send_window_geometry();
                self.set_toast("Returned to VM");
            }
            EmulatorsMenuHit::CloseMenu => {
                self.show_emulators_menu = false;
                self.send_window_geometry();
            }
        }
    }

    fn handle_emulators_menu_key(&mut self, code: KeyCode) {
        self.clamp_emu_selection();
        match code {
            KeyCode::Escape => {
                self.show_emulators_menu = false;
                self.send_window_geometry();
            }
            KeyCode::Tab => {
                self.emu_ui.focus_roms = !self.emu_ui.focus_roms;
            }
            KeyCode::ArrowLeft => {
                self.emu_ui.focus_roms = false;
            }
            KeyCode::ArrowRight => {
                self.emu_ui.focus_roms = true;
            }
            KeyCode::ArrowUp => {
                if self.emu_ui.focus_roms {
                    if self.emu_ui.selected_rom > 0 {
                        self.emu_ui.selected_rom -= 1;
                        if self.emu_ui.selected_rom < self.emu_ui.rom_scroll {
                            self.emu_ui.rom_scroll = self.emu_ui.selected_rom;
                        }
                    }
                } else if self.emu_ui.selected_console > 0 {
                    self.emu_ui.selected_console -= 1;
                    self.emu_ui.selected_rom = 0;
                    self.emu_ui.rom_scroll = 0;
                }
            }
            KeyCode::ArrowDown => {
                if self.emu_ui.focus_roms {
                    let count = self
                        .emulator_menu
                        .consoles
                        .get(self.emu_ui.selected_console)
                        .map(|c| c.roms.len())
                        .unwrap_or(0);
                    if self.emu_ui.selected_rom + 1 < count {
                        self.emu_ui.selected_rom += 1;
                        if let Some(ws) = &self.state {
                            let sz = ws.window.inner_size();
                            let top_inset = self.emulators_menu_top_inset();
                            if let Some(layout) = compute_emulators_menu_layout(
                                sz.width,
                                sz.height,
                                top_inset,
                                &self.emulator_menu,
                                &self.emu_ui,
                            ) {
                                let cap = layout.visible_rom_capacity.max(1);
                                if self.emu_ui.selected_rom >= self.emu_ui.rom_scroll + cap {
                                    self.emu_ui.rom_scroll = self.emu_ui.selected_rom + 1 - cap;
                                }
                            }
                        }
                    }
                } else if self.emu_ui.selected_console + 1 < self.emulator_menu.consoles.len() {
                    self.emu_ui.selected_console += 1;
                    self.emu_ui.selected_rom = 0;
                    self.emu_ui.rom_scroll = 0;
                }
            }
            KeyCode::Enter | KeyCode::NumpadEnter => {
                if !self.emu_ui.focus_roms {
                    let has_roms = self
                        .emulator_menu
                        .consoles
                        .get(self.emu_ui.selected_console)
                        .map(|c| !c.roms.is_empty())
                        .unwrap_or(false);
                    if has_roms {
                        self.emu_ui.focus_roms = true;
                        self.launch_selected_rom();
                    }
                } else {
                    self.launch_selected_rom();
                }
            }
            _ => {}
        }
        if let Some(ws) = &self.state {
            ws.window.request_redraw();
        }
    }

    fn cycle_scale_mode(&mut self) {
        self.scale_mode = self.scale_mode.next();
        self.set_toast(format!("Scale: {}", self.scale_mode.label()));
        if let Some(ws) = &self.state {
            ws.window.request_redraw();
        }
    }

    fn toggle_capture(&mut self) {
        self.input_captured = !self.input_captured;
        self.set_toast(if self.input_captured {
            "Keyboard Grab ON (R-Ctrl to release)"
        } else {
            "Keyboard Grab OFF"
        });
        if let Some(ws) = &self.state {
            ws.window.request_redraw();
        }
    }

    fn toggle_hud(&mut self) {
        self.show_hud = !self.show_hud;
        self.set_toast(if self.show_hud { "HUD ON" } else { "HUD OFF" });
        if let Some(ws) = &self.state {
            ws.window.request_redraw();
        }
    }

    fn take_screenshot(&mut self) {
        let ts = SystemTime::now()
            .duration_since(UNIX_EPOCH)
            .map(|d| d.as_secs())
            .unwrap_or(0);
        let filename = format!("isovm-{ts}.png");
        let path = PathBuf::from("screenshots").join(&filename);

        let result = if let Some(fb) = &self.framebuffer {
            save_png_0rgb(&path, fb.width, fb.height, &fb.pixels)
        } else {
            let w = self.config.width.max(320);
            let h = self.config.height.max(200);
            let Some(pixel_count) = checked_pixel_count(w, h) else {
                self.set_toast("PNG error: display dimensions overflow");
                if let Some(ws) = &self.state {
                    ws.window.request_redraw();
                }
                return;
            };
            let mut buf = vec![0u32; pixel_count];
            render_waiting_screen_ex(&mut buf, w, h, 0, &self.status);
            save_png_0rgb(&path, w, h, &buf)
        };

        match result {
            Ok(()) => self.set_toast(format!("Saved {}", path.display())),
            Err(e) => self.set_toast(format!("PNG error: {e}")),
        }
        if let Some(ws) = &self.state {
            ws.window.request_redraw();
        }
    }

    fn toggle_theme(&mut self) {
        self.theme = self.theme.toggle();
        self.set_toast(match self.theme {
            UiTheme::ClassicLight => "Theme: Classic Light (2020)",
            UiTheme::ClassicDark => "Theme: Classic Dark (2020)",
        });
        if let Some(ws) = &self.state {
            ws.window.request_redraw();
        }
    }

    fn execute_toolbar_action(&mut self, action: ToolbarAction) {
        match action {
            ToolbarAction::Vm(vm_action) => {
                let _ = self.host.send_control(vm_action);
            }
            ToolbarAction::CycleScaleMode => self.cycle_scale_mode(),
            ToolbarAction::ToggleCapture => self.toggle_capture(),
            ToolbarAction::Screenshot => self.take_screenshot(),
            ToolbarAction::ToggleHud => self.toggle_hud(),
            ToolbarAction::ToggleFullscreen => self.toggle_fullscreen(),
            ToolbarAction::ToggleEmulatorsMenu => self.toggle_emulators_menu(),
            ToolbarAction::ToggleTheme => self.toggle_theme(),
        }
    }

    fn pull_latest_state(&mut self) -> bool {
        let mut dirty = false;
        let fgen = self.host.frame_generation();
        if fgen != self.last_frame_gen {
            self.last_frame_gen = fgen;
            if let Some(fb) = self.host.take_framebuffer() {
                self.framebuffer = Some(fb);
                self.frame_counter = self.frame_counter.saturating_add(1);
                dirty = true;
            }
        }
        let elapsed = self.fps_window_start.elapsed();
        if elapsed >= Duration::from_millis(500) {
            let secs = elapsed.as_secs_f64();
            self.current_fps = if secs > 0.0 {
                self.frame_counter as f64 / secs
            } else {
                0.0
            };
            self.frame_counter = 0;
            self.fps_window_start = Instant::now();
            if self.show_hud {
                dirty = true;
            }
        }
        let sgen = self.host.status_generation();
        if sgen != self.last_status_gen {
            self.last_status_gen = sgen;
            self.status = self.host.status();
            dirty = true;
        }
        let egen = self.host.emulator_menu_generation();
        if egen != self.last_emu_menu_gen {
            self.last_emu_menu_gen = egen;
            self.emulator_menu = self.host.emulator_menu();
            self.clamp_emu_selection();
            dirty = true;
        }
        dirty
    }

    fn redraw(&mut self) -> Result<(), UiError> {
        self.pull_latest_state();
        let toast = self.active_toast();
        let opts = CanvasRenderOptions {
            is_fullscreen: self.is_fullscreen,
            show_toolbar: self.is_toolbar_visible(),
            show_statusbar: self.is_statusbar_visible(),
            theme: self.theme,
            scale_mode: self.scale_mode,
            input_captured: self.input_captured,
            show_hud: self.show_hud,
            show_emulators_menu: self.show_emulators_menu,
            emulator_active: self.emulator_menu.active_console.is_some(),
            pressed_action: self.pressed_action,
            fps: self.current_fps,
            toast_message: toast,
        };

        let Some(ws) = self.state.as_mut() else {
            return Ok(());
        };
        let size = ws.window.inner_size();
        let (Some(nw), Some(nh)) = (NonZeroU32::new(size.width), NonZeroU32::new(size.height))
        else {
            return Ok(());
        };

        if ws.surface_size != (size.width, size.height) {
            ws.surface
                .resize(nw, nh)
                .map_err(|e| UiError::Surface(e.to_string()))?;
            ws.surface_size = (size.width, size.height);
        }

        let mut buffer = ws
            .surface
            .buffer_mut()
            .map_err(|e| UiError::Surface(e.to_string()))?;

        render_canvas_ex(
            &mut buffer,
            size.width,
            size.height,
            self.framebuffer.as_ref(),
            &self.status,
            self.hovered_action,
            &opts,
        );

        if self.show_emulators_menu {
            let top_inset = if opts.show_toolbar { TOOLBAR_HEIGHT } else { 0 };
            let bottom_inset = if opts.show_statusbar && !opts.is_fullscreen {
                STATUSBAR_HEIGHT
            } else {
                0
            };
            render_emulators_menu_themed(
                &mut buffer,
                size.width,
                size.height,
                top_inset,
                bottom_inset,
                &self.emulator_menu,
                &self.emu_ui,
                self.theme,
            );
            if opts.show_statusbar && !opts.is_fullscreen {
                render_statusbar(&mut buffer, size.width, size.height, &self.status, &opts);
            }
            if opts.show_toolbar {
                render_toolbar_ex(
                    &mut buffer,
                    size.width,
                    size.height,
                    &self.status,
                    self.hovered_action,
                    &opts,
                );
            }
        }

        buffer
            .present()
            .map_err(|e| UiError::Surface(e.to_string()))?;
        Ok(())
    }

    fn guest_fb_dimensions(&self) -> (u32, u32) {
        if let Some(fb) = &self.framebuffer {
            if fb.width > 0 && fb.height > 0 {
                return (fb.width, fb.height);
            }
        }
        if let Some(ws) = &self.state {
            let sz = ws.window.inner_size();
            let top_inset = if self.is_fullscreen { 0 } else { TOOLBAR_HEIGHT };
            let vh = sz.height.saturating_sub(top_inset).max(1);
            return (sz.width.max(1), vh);
        }
        (self.config.width.max(1), self.config.height.max(1))
    }
}

impl ApplicationHandler for VmWindowApp {
    fn resumed(&mut self, event_loop: &ActiveEventLoop) {
        if self.state.is_some() {
            return;
        }

        let init_w = self.config.width.max(320);
        let init_h = self
            .config
            .height
            .max(200)
            .saturating_add(TOOLBAR_HEIGHT + STATUSBAR_HEIGHT);
        let mut attrs = Window::default_attributes()
            .with_title(self.config.title.clone())
            .with_inner_size(LogicalSize::new(init_w as f64, init_h as f64));
        if self.is_fullscreen {
            attrs = attrs.with_fullscreen(Some(Fullscreen::Borderless(None)));
        }

        let window = match event_loop.create_window(attrs) {
            Ok(w) => Arc::new(w),
            Err(e) => {
                self.fatal_error = Some(UiError::Window(e.to_string()));
                event_loop.exit();
                return;
            }
        };

        let context = match Context::new(Arc::clone(&window)) {
            Ok(ctx) => ctx,
            Err(e) => {
                self.fatal_error = Some(UiError::Surface(e.to_string()));
                event_loop.exit();
                return;
            }
        };

        let surface = match Surface::new(&context, Arc::clone(&window)) {
            Ok(s) => s,
            Err(e) => {
                self.fatal_error = Some(UiError::Surface(e.to_string()));
                event_loop.exit();
                return;
            }
        };

        window.request_redraw();
        self.state = Some(WindowState {
            surface,
            _context: context,
            window,
            surface_size: (0, 0),
        });
        self.send_window_geometry();
    }

    fn window_event(
        &mut self,
        event_loop: &ActiveEventLoop,
        _window_id: WindowId,
        event: WindowEvent,
    ) {
        match event {
            WindowEvent::CloseRequested => {
                let _ = self.host.send_control(ControlAction::Quit);
                event_loop.exit();
            }
            WindowEvent::ModifiersChanged(mods) => {
                self.modifiers = mods.state();
            }
            WindowEvent::Resized(_) => {
                if let Some(ws) = &self.state {
                    self.is_fullscreen = ws.window.fullscreen().is_some();
                    ws.window.request_redraw();
                }
                self.send_window_geometry();
            }
            WindowEvent::RedrawRequested => {
                if let Err(err) = self.redraw() {
                    self.fatal_error = Some(err);
                    event_loop.exit();
                }
            }
            WindowEvent::CursorMoved { position, .. } => {
                self.cursor_pos = (position.x, position.y);

                // In fullscreen, touching the top edge slides in the HUD toolbar; moving below hides it.
                let mut hud_changed = false;
                if self.is_fullscreen {
                    let prev = self.fullscreen_hud_visible;
                    if !prev && position.y >= 0.0 && position.y <= FULLSCREEN_HUD_TRIGGER_PX {
                        self.fullscreen_hud_visible = true;
                    } else if prev && position.y > (TOOLBAR_HEIGHT as f64 + 6.0) {
                        self.fullscreen_hud_visible = false;
                    }
                    hud_changed = prev != self.fullscreen_hud_visible;
                }

                let toolbar_vis = self.is_toolbar_visible();
                let statusbar_vis = self.is_statusbar_visible();
                let in_toolbar =
                    toolbar_vis && position.y >= 0.0 && (position.y as u32) < TOOLBAR_HEIGHT;
                let new_hover = if in_toolbar && position.x >= 0.0 {
                    hit_test_toolbar_themed(
                        position.x as u32,
                        position.y as u32,
                        self.status.net_enabled,
                        self.scale_mode,
                        self.input_captured,
                        self.show_hud,
                        self.is_fullscreen,
                        self.theme,
                    )
                } else {
                    None
                };

                let mut menu_hover_changed = false;
                if self.show_emulators_menu && !in_toolbar && position.x >= 0.0 && position.y >= 0.0
                {
                    if let Some(ws) = &self.state {
                        let sz = ws.window.inner_size();
                        let top_inset = if toolbar_vis { TOOLBAR_HEIGHT } else { 0 };
                        let bottom_inset = self.emulators_menu_bottom_inset();
                        let hit = hit_test_emulators_menu(
                            position.x as u32,
                            position.y as u32,
                            sz.width,
                            sz.height.saturating_sub(bottom_inset),
                            top_inset,
                            &self.emulator_menu,
                            &self.emu_ui,
                        );
                        if hit != self.emu_ui.hovered {
                            self.emu_ui.hovered = hit;
                            menu_hover_changed = true;
                        }
                    }
                }

                if new_hover != self.hovered_action || hud_changed || menu_hover_changed {
                    self.hovered_action = new_hover;
                    if let Some(ws) = &self.state {
                        ws.window.request_redraw();
                    }
                }

                if !in_toolbar && !self.show_emulators_menu {
                    if let Some(ws) = &self.state {
                        let sz = ws.window.inner_size();
                        let (fb_w, fb_h) = self.guest_fb_dimensions();
                        if let Some((gx, gy, max_x, max_y)) = map_cursor_to_guest_with_insets(
                            position.x,
                            position.y,
                            sz.width,
                            sz.height,
                            fb_w,
                            fb_h,
                            self.is_fullscreen,
                            toolbar_vis,
                            statusbar_vis,
                            self.scale_mode,
                        ) {
                            let _ = self.host.send_input(InputEvent::MouseMoveAbs {
                                x: gx,
                                y: gy,
                                max_x,
                                max_y,
                            });
                        }
                    }
                }
            }
            WindowEvent::MouseInput { state, button, .. } => {
                let pressed = state == ElementState::Pressed;
                let (cx, cy) = self.cursor_pos;
                let toolbar_vis = self.is_toolbar_visible();
                if !pressed && self.pressed_action.is_some() {
                    self.pressed_action = None;
                    if let Some(ws) = &self.state {
                        ws.window.request_redraw();
                    }
                }
                if toolbar_vis && cy >= 0.0 && (cy as u32) < TOOLBAR_HEIGHT {
                    if pressed && button == WinitMouseButton::Left && cx >= 0.0 {
                        if let Some(action) = hit_test_toolbar_themed(
                            cx as u32,
                            cy as u32,
                            self.status.net_enabled,
                            self.scale_mode,
                            self.input_captured,
                            self.show_hud,
                            self.is_fullscreen,
                            self.theme,
                        ) {
                            self.pressed_action = Some(action);
                            self.execute_toolbar_action(action);
                            if let Some(ws) = &self.state {
                                ws.window.request_redraw();
                            }
                        }
                    }
                } else if self.show_emulators_menu {
                    if pressed && button == WinitMouseButton::Left && cx >= 0.0 && cy >= 0.0 {
                        let bottom_inset = self.emulators_menu_bottom_inset();
                        let hit = self.state.as_ref().and_then(|ws| {
                            let sz = ws.window.inner_size();
                            let top_inset = if toolbar_vis { TOOLBAR_HEIGHT } else { 0 };
                            hit_test_emulators_menu(
                                cx as u32,
                                cy as u32,
                                sz.width,
                                sz.height.saturating_sub(bottom_inset),
                                top_inset,
                                &self.emulator_menu,
                                &self.emu_ui,
                            )
                        });
                        if let Some(h) = hit {
                            self.activate_emulators_menu_hit(h);
                            if let Some(ws) = &self.state {
                                ws.window.request_redraw();
                            }
                        }
                    }
                } else {
                    let mapped = match button {
                        WinitMouseButton::Left => Some(MouseButton::Left),
                        WinitMouseButton::Right => Some(MouseButton::Right),
                        WinitMouseButton::Middle => Some(MouseButton::Middle),
                        _ => None,
                    };
                    if let Some(btn) = mapped {
                        let _ = self.host.send_input(InputEvent::MouseButton {
                            button: btn,
                            pressed,
                        });
                    }
                }
            }
            WindowEvent::MouseWheel { delta, .. } => {
                let toolbar_vis = self.is_toolbar_visible();
                let steps = match delta {
                    MouseScrollDelta::LineDelta(_x, y) => y.round() as i32,
                    MouseScrollDelta::PixelDelta(pos) => {
                        let scaled = (pos.y / 15.0).round() as i32;
                        if scaled == 0 && pos.y != 0.0 {
                            pos.y.signum() as i32
                        } else {
                            scaled
                        }
                    }
                };
                if self.show_emulators_menu {
                    if steps != 0 {
                        let count = self
                            .emulator_menu
                            .consoles
                            .get(self.emu_ui.selected_console)
                            .map(|c| c.roms.len())
                            .unwrap_or(0);
                        if count > 0 {
                            if steps > 0 {
                                self.emu_ui.rom_scroll =
                                    self.emu_ui.rom_scroll.saturating_sub(steps as usize);
                            } else {
                                let delta_down = (-steps) as usize;
                                self.emu_ui.rom_scroll =
                                    (self.emu_ui.rom_scroll + delta_down).min(count - 1);
                            }
                            if let Some(ws) = &self.state {
                                ws.window.request_redraw();
                            }
                        }
                    }
                } else if !toolbar_vis || self.cursor_pos.1 >= TOOLBAR_HEIGHT as f64 {
                    if steps != 0 {
                        let _ = self.host.send_input(InputEvent::MouseWheel { delta: steps });
                    }
                }
            }
            WindowEvent::KeyboardInput { event, .. } => {
                if let PhysicalKey::Code(code) = event.physical_key {
                    let pressed = event.state == ElementState::Pressed;

                    if self.show_emulators_menu {
                        if pressed {
                            self.handle_emulators_menu_key(code);
                        }
                        return;
                    }

                    // Right Ctrl or Ctrl+Shift+G always toggles keyboard capture.
                    let ctrl_shift = self.modifiers.control_key() && self.modifiers.shift_key();
                    if code == KeyCode::ControlRight || (ctrl_shift && code == KeyCode::KeyG) {
                        if pressed && !event.repeat {
                            self.toggle_capture();
                        }
                        return;
                    }

                    // Ctrl+Shift+H toggles performance HUD overlay.
                    if ctrl_shift && code == KeyCode::KeyH {
                        if pressed && !event.repeat {
                            self.toggle_hud();
                        }
                        return;
                    }

                    // Ctrl+Shift+T toggles Classic Light / Classic Dark 2020 theme.
                    if ctrl_shift && code == KeyCode::KeyT {
                        if pressed && !event.repeat {
                            self.toggle_theme();
                        }
                        return;
                    }

                    // When keyboard capture is OFF, host hotkeys (F5..F8, F11, F12) control IsoVM.
                    // When keyboard capture is ON, F11 and function keys pass straight to the guest.
                    if !self.input_captured {
                        let hotkey_action = match code {
                            KeyCode::F5 => Some(ToolbarAction::Vm(ControlAction::SaveSnapshot)),
                            KeyCode::F6 => Some(ToolbarAction::Vm(ControlAction::LoadSnapshot)),
                            KeyCode::F7 => Some(ToolbarAction::Vm(ControlAction::ToggleNetwork)),
                            KeyCode::F8 => Some(ToolbarAction::Vm(ControlAction::Reset)),
                            KeyCode::F11 => Some(ToolbarAction::ToggleFullscreen),
                            KeyCode::F12 => Some(ToolbarAction::Screenshot),
                            _ => None,
                        };
                        if let Some(action) = hotkey_action {
                            if pressed && !event.repeat {
                                self.execute_toolbar_action(action);
                            }
                            return;
                        }
                    }

                    if let Some(linux_code) = winit_keycode_to_linux(code) {
                        let _ = self.host.send_input(InputEvent::Key {
                            linux_code,
                            pressed,
                        });
                    }
                }
            }
            _ => {}
        }
    }

    fn about_to_wait(&mut self, event_loop: &ActiveEventLoop) {
        if self.host.is_vm_shutdown() {
            event_loop.exit();
            return;
        }

        if self.pull_latest_state() {
            if let Some(ws) = &self.state {
                ws.window.request_redraw();
            }
        }

        // Poll at ~60 Hz so frames/status published by the VM thread appear smoothly without
        // burning CPU in a busy loop.
        event_loop.set_control_flow(ControlFlow::WaitUntil(
            Instant::now() + Duration::from_millis(16),
        ));
    }
}

/// Computes `width * height` in `usize` without `u32` multiplication overflow.
pub(crate) fn checked_pixel_count(width: u32, height: u32) -> Option<usize> {
    (width as usize).checked_mul(height as usize)
}

/// Opens the host 2D display window and runs the `winit` event loop on the calling thread
/// until the user closes the window or the VM worker signals shutdown.
pub fn run_window(config: WindowConfig, host: UiHostHandle) -> Result<(), UiError> {
    let event_loop = EventLoop::new().map_err(|e| UiError::EventLoop(e.to_string()))?;
    let mut app = VmWindowApp::new(config, host);
    event_loop
        .run_app(&mut app)
        .map_err(|e| UiError::EventLoop(e.to_string()))?;

    if let Some(err) = app.fatal_error {
        return Err(err);
    }
    Ok(())
}

#[cfg(test)]
mod tests {
    use super::*;

    #[test]
    fn toolbar_layout_non_overlapping_and_hit_test() {
        for net_enabled in [false, true] {
            let layout = compute_toolbar_layout(net_enabled);
            assert_eq!(layout.len(), 11);

            // Buttons must fit within TOOLBAR_HEIGHT and never overlap horizontally.
            let mut prev_right = 0u32;
            for (rect, label) in layout {
                assert!(!label.is_empty());
                assert!(rect.x >= prev_right);
                assert!(rect.y + rect.height <= TOOLBAR_HEIGHT);
                assert!(rect.width > 0 && rect.height > 0);

                // Clicking center of button hits its exact ToolbarAction.
                let cx = rect.x + rect.width / 2;
                let cy = rect.y + rect.height / 2;
                assert_eq!(hit_test_toolbar(cx, cy, net_enabled), Some(rect.action));
                prev_right = rect.x + rect.width;
            }

            // Clicking below toolbar never hits a toolbar button.
            assert_eq!(hit_test_toolbar(20, TOOLBAR_HEIGHT, net_enabled), None);
            assert_eq!(hit_test_toolbar(20, TOOLBAR_HEIGHT + 50, net_enabled), None);
            // Clicking far right (status area) hits no button.
            assert_eq!(hit_test_toolbar(prev_right + 100, 10, net_enabled), None);
        }

        // Verify exact button action order.
        let layout = compute_toolbar_layout(false);
        assert_eq!(
            layout[0].0.action,
            ToolbarAction::Vm(ControlAction::SaveSnapshot)
        );
        assert_eq!(
            layout[1].0.action,
            ToolbarAction::Vm(ControlAction::LoadSnapshot)
        );
        assert_eq!(
            layout[2].0.action,
            ToolbarAction::Vm(ControlAction::ToggleNetwork)
        );
        assert_eq!(layout[3].0.action, ToolbarAction::Vm(ControlAction::Reset));
        assert_eq!(layout[4].0.action, ToolbarAction::CycleScaleMode);
        assert_eq!(layout[5].0.action, ToolbarAction::ToggleCapture);
        assert_eq!(layout[6].0.action, ToolbarAction::Screenshot);
        assert_eq!(layout[7].0.action, ToolbarAction::ToggleHud);
        assert_eq!(layout[8].0.action, ToolbarAction::ToggleFullscreen);
        assert_eq!(layout[9].0.action, ToolbarAction::ToggleEmulatorsMenu);
        assert_eq!(layout[10].0.action, ToolbarAction::ToggleTheme);
        assert_eq!(layout[9].1, "Emulators");
        assert_eq!(layout[10].1, "Dark");
        assert_eq!(layout[2].1, "Net:OFF");
        assert_eq!(compute_toolbar_layout(true)[2].1, "Net:ON");
        assert_eq!(
            compute_toolbar_layout_ex(false, ScaleMode::Fit, false, false, true)[8].1,
            "Exit"
        );
        assert_eq!(
            compute_toolbar_layout_themed(
                false,
                ScaleMode::Fit,
                false,
                false,
                false,
                UiTheme::ClassicDark
            )[10]
            .1,
            "Light"
        );
    }

    #[test]
    fn emulators_menu_renders_and_hit_tests() {
        use crate::{EmulatorConsoleItem, EmulatorRomItem};
        let menu = EmulatorMenuData {
            consoles: vec![
                EmulatorConsoleItem {
                    id: "nes".to_string(),
                    name: "NES".to_string(),
                    engine_label: "Libretro In-Window".to_string(),
                    installed: true,
                    engine_path: Some("/emulators/cores/fceumm_libretro.so".to_string()),
                    bios_required: false,
                    bios_found: false,
                    bios_hint: "No BIOS required".to_string(),
                    roms: vec![EmulatorRomItem {
                        name: "Super Mario.nes".to_string(),
                        path: "/roms/nes/Super Mario.nes".to_string(),
                        size_bytes: 40_960,
                    }],
                },
                EmulatorConsoleItem {
                    id: "gamecube".to_string(),
                    name: "GameCube".to_string(),
                    engine_label: "Dolphin (Embedded)".to_string(),
                    installed: false,
                    engine_path: None,
                    bios_required: false,
                    bios_found: false,
                    bios_hint: "No BIOS required".to_string(),
                    roms: Vec::new(),
                },
            ],
            active_console: None,
            active_rom: None,
            status_banner: "Ready".to_string(),
            installing: false,
            muted: false,
        };
        let ui = EmulatorsMenuUiState::default();
        let w = 960u32;
        let h = 600u32;
        let mut canvas = vec![0u32; (w * h) as usize];
        render_emulators_menu(&mut canvas, w, h, TOOLBAR_HEIGHT, &menu, &ui);

        assert!(canvas.iter().any(|&p| p == COLOR_EMU_BADGE_READY));
        assert!(canvas.iter().any(|&p| p == COLOR_EMU_BADGE_MISSING));

        let layout =
            compute_emulators_menu_layout(w, h, TOOLBAR_HEIGHT, &menu, &ui).expect("layout");
        assert_eq!(layout.console_rows.len(), 2);
        assert_eq!(layout.rom_rows.len(), 1);
        let (c0_rect, _) = layout.console_rows[0];
        assert_eq!(
            hit_test_emulators_menu(
                c0_rect.x + 5,
                c0_rect.y + 5,
                w,
                h,
                TOOLBAR_HEIGHT,
                &menu,
                &ui
            ),
            Some(EmulatorsMenuHit::ConsoleRow(0))
        );
        let (r0_rect, _) = layout.rom_rows[0];
        assert_eq!(
            hit_test_emulators_menu(
                r0_rect.x + 5,
                r0_rect.y + 5,
                w,
                h,
                TOOLBAR_HEIGHT,
                &menu,
                &ui
            ),
            Some(EmulatorsMenuHit::RomRow(0))
        );
    }

    #[test]
    fn render_toolbar_and_waiting_screen_draws_pixels() {
        let w = 800u32;
        let h = 400u32;
        let mut canvas = vec![0u32; (w * h) as usize];
        let status = UiStatus {
            vm_name: "test-vm".to_string(),
            ram_mb: 512,
            cpu_mode: "interpreter".to_string(),
            net_enabled: true,
            mips: 64.5,
            last_message: "Saved!".to_string(),
        };

        render_canvas(
            &mut canvas,
            w,
            h,
            None,
            &status,
            Some(ToolbarAction::Vm(ControlAction::SaveSnapshot)),
        );

        // Top toolbar background & border must be rendered.
        assert_eq!(canvas[0], COLOR_TOOLBAR_BG);
        assert_eq!(
            canvas[((TOOLBAR_HEIGHT - 1) * w) as usize],
            COLOR_TOOLBAR_BORDER
        );

        // Net button has green ON fill when net_enabled == true.
        let net_btn = compute_toolbar_layout(true)[2].0;
        let border_pixel = canvas[(net_btn.y * w + net_btn.x) as usize];
        assert_eq!(border_pixel, COLOR_BTN_NET_ON_BORDER);

        // Some primary text pixels must appear in the toolbar (button labels) and waiting screen.
        let toolbar_text_pixels = canvas[..(TOOLBAR_HEIGHT * w) as usize]
            .iter()
            .filter(|&&p| p == COLOR_TEXT_PRIMARY)
            .count();
        assert!(toolbar_text_pixels > 50);

        let waiting_accent_pixels = canvas[(TOOLBAR_HEIGHT * w) as usize..]
            .iter()
            .filter(|&&p| p == COLOR_TEXT_ACCENT)
            .count();
        assert!(waiting_accent_pixels > 20);
    }

    #[test]
    fn fullscreen_pure_viewport_and_hud_overlay() {
        let fb = Framebuffer {
            width: 4,
            height: 2,
            pixels: vec![0x0012_3456; 8],
        };
        let w = 800u32;
        let h = 400u32;
        let mut canvas = vec![0u32; (w * h) as usize];
        let opts = CanvasRenderOptions {
            is_fullscreen: true,
            show_toolbar: false,
            scale_mode: ScaleMode::Fit,
            input_captured: false,
            show_hud: true,
            fps: 60.0,
            toast_message: None,
            ..CanvasRenderOptions::default()
        };
        render_canvas_ex(&mut canvas, w, h, Some(&fb), &UiStatus::default(), None, &opts);

        // In pure fullscreen with hidden toolbar, top-left (0, 0) is part of the guest framebuffer.
        assert_eq!(canvas[0], 0x0012_3456);
        // Performance HUD should draw its border color in the bottom-right region.
        assert!(canvas.iter().any(|&p| p == COLOR_HUD_BORDER));

        // When fullscreen HUD toolbar is revealed, top row renders toolbar over the framebuffer.
        let mut opts_hud = opts;
        opts_hud.show_toolbar = true;
        render_canvas_ex(
            &mut canvas,
            w,
            h,
            Some(&fb),
            &UiStatus::default(),
            None,
            &opts_hud,
        );
        assert_eq!(canvas[0], COLOR_TOOLBAR_BG);
    }

    #[test]
    fn viewport_rect_fit_fill_and_native_scaling() {
        // 4:3 guest (800x600) in 16:9 fullscreen (1920x1080)
        let fit = compute_viewport_rect(1920, 1080, 0, 800, 600, ScaleMode::Fit).unwrap();
        assert_eq!(fit.height, 1080);
        assert_eq!(fit.width, 1440);
        assert_eq!(fit.x, 240);
        assert_eq!(fit.y, 0);

        let fill = compute_viewport_rect(1920, 1080, 0, 800, 600, ScaleMode::Fill).unwrap();
        assert_eq!(
            fill,
            ViewportRect {
                x: 0,
                y: 0,
                width: 1920,
                height: 1080
            }
        );

        let native = compute_viewport_rect(1920, 1080, 0, 800, 600, ScaleMode::Native).unwrap();
        assert_eq!(
            native,
            ViewportRect {
                x: 560,
                y: 240,
                width: 800,
                height: 600
            }
        );
    }

    #[test]
    fn blit_guest_framebuffer_one_to_one_and_scaled() {
        // 1:1 blit test.
        let fb = Framebuffer {
            width: 4,
            height: 2,
            pixels: vec![
                0x00FF_0000,
                0x0000_FF00,
                0x0000_00FF,
                0x00FF_FF00,
                0x0011_2233,
                0x0044_5566,
                0x0077_8899,
                0x00AA_BBCC,
            ],
        };

        let w = 4u32;
        let h = TOOLBAR_HEIGHT + 2;
        let mut canvas = vec![0u32; (w * h) as usize];
        render_canvas(&mut canvas, w, h, Some(&fb), &UiStatus::default(), None);

        let row0 = (TOOLBAR_HEIGHT * w) as usize;
        assert_eq!(&canvas[row0..row0 + 4], &fb.pixels[0..4]);
        assert_eq!(&canvas[row0 + 4..row0 + 8], &fb.pixels[4..8]);

        // 2x nearest-neighbor scaled blit test (4x2 -> 8x4).
        let sw = 8u32;
        let sh = TOOLBAR_HEIGHT + 4;
        let mut scaled = vec![0u32; (sw * sh) as usize];
        render_canvas(&mut scaled, sw, sh, Some(&fb), &UiStatus::default(), None);

        let srow0 = (TOOLBAR_HEIGHT * sw) as usize;
        assert_eq!(scaled[srow0], 0x00FF_0000);
        assert_eq!(scaled[srow0 + 1], 0x00FF_0000);
        assert_eq!(scaled[srow0 + 2], 0x0000_FF00);
        assert_eq!(scaled[srow0 + 7], 0x00FF_FF00);

        let srow3 = ((TOOLBAR_HEIGHT + 3) * sw) as usize;
        assert_eq!(scaled[srow3], 0x0011_2233);
        assert_eq!(scaled[srow3 + 6], 0x00AA_BBCC);
        assert_eq!(scaled[srow3 + 7], 0x00AA_BBCC);
    }

    #[test]
    fn cursor_mapping_respects_toolbar_and_scaling() {
        // Inside toolbar -> None.
        assert_eq!(
            map_cursor_to_guest(50.0, 10.0, 800, 600 + TOOLBAR_HEIGHT, 800, 600),
            None
        );

        // 1:1 mapping right below toolbar.
        assert_eq!(
            map_cursor_to_guest(
                100.0,
                TOOLBAR_HEIGHT as f64 + 50.0,
                800,
                600 + TOOLBAR_HEIGHT,
                800,
                600
            ),
            Some((100, 50, 799, 599))
        );

        // Scaled viewport (1600x1200 viewport displaying 800x600 framebuffer).
        assert_eq!(
            map_cursor_to_guest(
                800.0,
                TOOLBAR_HEIGHT as f64 + 600.0,
                1600,
                1200 + TOOLBAR_HEIGHT,
                800,
                600
            ),
            Some((400, 300, 799, 599))
        );

        // Pure fullscreen with hidden toolbar and Fit letterboxing (800x600 in 1920x1080 -> x offset 240, width 1440).
        // Center of screen (960, 540) maps to center of guest (400, 300).
        assert_eq!(
            map_cursor_to_guest_ex(960.0, 540.0, 1920, 1080, 800, 600, true, false, ScaleMode::Fit),
            Some((400, 300, 799, 599))
        );
        // Top of fullscreen (y=0) maps to guest y=0 when toolbar is hidden.
        assert_eq!(
            map_cursor_to_guest_ex(240.0, 0.0, 1920, 1080, 800, 600, true, false, ScaleMode::Fit),
            Some((0, 0, 799, 599))
        );
    }

    #[test]
    fn checked_pixel_count_avoids_u32_multiplication_overflow() {
        // 70_000 * 70_000 overflows u32 (4_900_000_000 > u32::MAX), but succeeds safely in 64-bit usize.
        #[cfg(target_pointer_width = "64")]
        assert_eq!(checked_pixel_count(70_000, 70_000), Some(4_900_000_000));
        assert_eq!(checked_pixel_count(1024, 768), Some(786_432));
        assert_eq!(checked_pixel_count(0, 768), Some(0));
    }

    #[test]
    fn emulators_menu_top_inset_matches_toolbar_visibility_in_fullscreen() {
        let (host, _vm) = crate::create_ui_channels();
        let cfg = WindowConfig {
            fullscreen: true,
            ..WindowConfig::default()
        };
        let mut app = VmWindowApp::new(cfg, host);
        assert!(app.is_fullscreen);
        assert!(!app.is_toolbar_visible());
        assert_eq!(app.emulators_menu_top_inset(), 0);

        // Opening the Emulators menu in fullscreen makes the toolbar visible, so top_inset
        // used for keyboard scrolling must equal TOOLBAR_HEIGHT to match rendering/hit-testing.
        app.show_emulators_menu = true;
        assert!(app.is_toolbar_visible());
        assert_eq!(app.emulators_menu_top_inset(), TOOLBAR_HEIGHT);
    }

    #[test]
    fn classic_2020_light_and_dark_themes_with_statusbar() {
        use crate::{EmulatorConsoleItem, EmulatorRomItem};

        let w = 1024u32;
        let h = 640u32;
        let status = UiStatus {
            vm_name: "alpine-rv64".to_string(),
            ram_mb: 1024,
            cpu_mode: "block-cache".to_string(),
            net_enabled: true,
            mips: 142.8,
            last_message: "Snapshot ready".to_string(),
        };
        let menu = EmulatorMenuData {
            consoles: vec![
                EmulatorConsoleItem {
                    id: "nes".to_string(),
                    name: "NES".to_string(),
                    engine_label: "Libretro In-Window".to_string(),
                    installed: true,
                    engine_path: Some("/emulators/cores/fceumm_libretro.so".to_string()),
                    bios_required: false,
                    bios_found: false,
                    bios_hint: "No BIOS required".to_string(),
                    roms: vec![
                        EmulatorRomItem {
                            name: "Super Mario Bros.nes".to_string(),
                            path: "/roms/nes/Super Mario Bros.nes".to_string(),
                            size_bytes: 40_976,
                        },
                        EmulatorRomItem {
                            name: "The Legend of Zelda.nes".to_string(),
                            path: "/roms/nes/The Legend of Zelda.nes".to_string(),
                            size_bytes: 131_088,
                        },
                    ],
                },
                EmulatorConsoleItem {
                    id: "snes".to_string(),
                    name: "SNES".to_string(),
                    engine_label: "Libretro In-Window".to_string(),
                    installed: true,
                    engine_path: Some("/emulators/cores/snes9x_libretro.so".to_string()),
                    bios_required: false,
                    bios_found: false,
                    bios_hint: "No BIOS required".to_string(),
                    roms: Vec::new(),
                },
                EmulatorConsoleItem {
                    id: "ps2".to_string(),
                    name: "PS2".to_string(),
                    engine_label: "PCSX2 (Embedded)".to_string(),
                    installed: false,
                    engine_path: None,
                    bios_required: true,
                    bios_found: false,
                    bios_hint: "SCPH-39001.bin".to_string(),
                    roms: Vec::new(),
                },
            ],
            active_console: None,
            active_rom: None,
            status_banner: "2/3 Consoles Ready".to_string(),
            installing: false,
            muted: false,
        };
        let emu_ui = EmulatorsMenuUiState::default();

        let preview_dir = std::env::var_os("ISOVM_PREVIEW_DIR").map(PathBuf::from);
        for (theme, tag) in [(UiTheme::ClassicLight, "light"), (UiTheme::ClassicDark, "dark")] {
            let pal = palette_for(theme);
            let mut canvas = vec![0u32; (w * h) as usize];
            let opts = CanvasRenderOptions {
                is_fullscreen: false,
                show_toolbar: true,
                show_statusbar: true,
                theme,
                scale_mode: ScaleMode::Fit,
                input_captured: false,
                show_hud: true,
                show_emulators_menu: false,
                emulator_active: false,
                pressed_action: None,
                fps: 60.0,
                toast_message: None,
            };
            render_canvas_ex(
                &mut canvas,
                w,
                h,
                None,
                &status,
                Some(ToolbarAction::Vm(ControlAction::SaveSnapshot)),
                &opts,
            );
            assert_eq!(canvas[0], pal.toolbar_bg);
            assert_eq!(
                canvas[((h - STATUSBAR_HEIGHT) * w) as usize],
                pal.statusbar_border
            );
            if let Some(dir) = &preview_dir {
                save_png_0rgb(&dir.join(format!("native-vm-{tag}.png")), w, h, &canvas)
                    .expect("save native preview png");
            }

            let mut emu_canvas = vec![0u32; (w * h) as usize];
            let emu_opts = CanvasRenderOptions {
                show_emulators_menu: true,
                show_hud: false,
                ..opts
            };
            render_emulators_menu_themed(
                &mut emu_canvas,
                w,
                h,
                TOOLBAR_HEIGHT,
                STATUSBAR_HEIGHT,
                &menu,
                &emu_ui,
                theme,
            );
            render_statusbar(&mut emu_canvas, w, h, &status, &emu_opts);
            render_toolbar_ex(&mut emu_canvas, w, h, &status, None, &emu_opts);
            if let Some(dir) = &preview_dir {
                save_png_0rgb(&dir.join(format!("native-emu-{tag}.png")), w, h, &emu_canvas)
                    .expect("save native emu preview png");
            }
        }
    }
}
