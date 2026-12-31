//! 2D host display window built on `winit 0.30` and `softbuffer 0.4`.
//!
//! Renders a 28px top control toolbar using a zero-dependency built-in 5x7 bitmap font
//! and blits the guest `virtio-gpu` framebuffer below it with 1:1 or nearest-neighbor scaling.

use std::num::NonZeroU32;
use std::sync::Arc;
use std::time::{Duration, Instant};

use softbuffer::{Context, Surface};
use winit::application::ApplicationHandler;
use winit::dpi::LogicalSize;
use winit::event::{ElementState, MouseButton as WinitMouseButton, MouseScrollDelta, WindowEvent};
use winit::event_loop::{ActiveEventLoop, ControlFlow, EventLoop};
use winit::keyboard::{KeyCode, PhysicalKey};
use winit::window::{Window, WindowId};

use crate::keymap::winit_keycode_to_linux;
use crate::{
    ControlAction, Framebuffer, InputEvent, MouseButton, UiError, UiHostHandle, UiStatus,
    WindowConfig,
};

/// Height of the top control toolbar in pixels.
pub const TOOLBAR_HEIGHT: u32 = 28;

// Toolbar & waiting-screen palette (0x00RRGGBB).
const COLOR_TOOLBAR_BG: u32 = 0x001E_222A;
const COLOR_TOOLBAR_BORDER: u32 = 0x003B_4252;
const COLOR_BTN_BG: u32 = 0x002E_3440;
const COLOR_BTN_HOVER: u32 = 0x003E_4756;
const COLOR_BTN_BORDER: u32 = 0x004C_566A;
const COLOR_BTN_NET_ON_BG: u32 = 0x0023_4D35;
const COLOR_BTN_NET_ON_HOVER: u32 = 0x002E_6445;
const COLOR_BTN_NET_ON_BORDER: u32 = 0x0043_9B67;
const COLOR_TEXT_PRIMARY: u32 = 0x00EC_EFF4;
const COLOR_TEXT_MUTED: u32 = 0x00A7_B1C2;
const COLOR_TEXT_ACCENT: u32 = 0x0088_C0D0;
const COLOR_WAIT_BG: u32 = 0x0012_151C;
const COLOR_WAIT_CARD_BG: u32 = 0x001B_202B;
const COLOR_WAIT_CARD_BORDER: u32 = 0x0034_3D4F;

const FONT_GLYPH_W: u32 = 5;
const FONT_GLYPH_H: u32 = 7;
const FONT_CHAR_STEP: u32 = 6; // 5px glyph + 1px spacing

/// Rectangle and action for a clickable toolbar button.
#[derive(Debug, Clone, Copy, PartialEq, Eq)]
pub struct ToolbarButtonRect {
    pub x: u32,
    pub y: u32,
    pub width: u32,
    pub height: u32,
    pub action: ControlAction,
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

/// Computes the 4 toolbar button rectangles and labels for the current network state.
pub fn compute_toolbar_layout(net_enabled: bool) -> [(ToolbarButtonRect, &'static str); 4] {
    let labels_and_actions: [(&'static str, ControlAction); 4] = [
        ("F5 Snapshot", ControlAction::SaveSnapshot),
        ("F6 Restore", ControlAction::LoadSnapshot),
        (
            if net_enabled {
                "F7 Net: ON"
            } else {
                "F7 Net: OFF"
            },
            ControlAction::ToggleNetwork,
        ),
        ("F8 Reset", ControlAction::Reset),
    ];

    let mut x: u32 = 6;
    let y: u32 = 4;
    let height: u32 = 20;
    let pad_x: u32 = 6;
    let gap: u32 = 6;

    let mut result = [
        (
            ToolbarButtonRect {
                x: 0,
                y,
                width: 0,
                height,
                action: ControlAction::SaveSnapshot,
            },
            "",
        );
        4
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
    }

    result
}

/// Hit-tests pixel `(x, y)` against the top control toolbar.
pub fn hit_test_toolbar(x: u32, y: u32, net_enabled: bool) -> Option<ControlAction> {
    if y >= TOOLBAR_HEIGHT {
        return None;
    }
    let layout = compute_toolbar_layout(net_enabled);
    for (rect, _) in layout {
        if rect.contains(x, y) {
            return Some(rect.action);
        }
    }
    None
}

/// Maps host window physical cursor coordinates to guest framebuffer absolute coordinates.
///
/// Returns `Some((guest_x, guest_y, max_x, max_y))` when the cursor is within the guest
/// viewport below the toolbar, or `None` when over the toolbar or when the viewport is empty.
pub fn map_cursor_to_guest(
    cursor_x: f64,
    cursor_y: f64,
    win_width: u32,
    win_height: u32,
    fb_width: u32,
    fb_height: u32,
) -> Option<(u32, u32, u32, u32)> {
    let view_h = win_height.saturating_sub(TOOLBAR_HEIGHT);
    if win_width == 0 || view_h == 0 || fb_width == 0 || fb_height == 0 {
        return None;
    }
    if cursor_y < TOOLBAR_HEIGHT as f64 {
        return None;
    }

    let rel_x = cursor_x.clamp(0.0, (win_width - 1) as f64);
    let rel_y = (cursor_y - TOOLBAR_HEIGHT as f64).clamp(0.0, (view_h - 1) as f64);

    let max_x = fb_width.saturating_sub(1).max(1);
    let max_y = fb_height.saturating_sub(1).max(1);

    let gx = if win_width == fb_width {
        (rel_x as u32).min(max_x)
    } else {
        ((rel_x / win_width as f64) * fb_width as f64)
            .floor()
            .clamp(0.0, max_x as f64) as u32
    };

    let gy = if view_h == fb_height {
        (rel_y as u32).min(max_y)
    } else {
        ((rel_y / view_h as f64) * fb_height as f64)
            .floor()
            .clamp(0.0, max_y as f64) as u32
    };

    Some((gx, gy, max_x, max_y))
}

/// Renders the entire window canvas (`width x height` `0x00RRGGBB` pixels):
/// top 28px toolbar + guest framebuffer (or waiting screen if no framebuffer yet).
pub fn render_canvas(
    canvas: &mut [u32],
    width: u32,
    height: u32,
    framebuffer: Option<&Framebuffer>,
    status: &UiStatus,
    hovered_action: Option<ControlAction>,
) {
    let expected = (width as usize).saturating_mul(height as usize);
    if width == 0 || height == 0 || canvas.len() < expected {
        return;
    }

    render_toolbar(canvas, width, height, status, hovered_action);

    let view_h = height.saturating_sub(TOOLBAR_HEIGHT);
    if view_h == 0 {
        return;
    }

    match framebuffer {
        Some(fb)
            if fb.width > 0
                && fb.height > 0
                && fb.pixels.len() >= (fb.width as usize).saturating_mul(fb.height as usize) =>
        {
            blit_guest_framebuffer(canvas, width, height, fb);
        }
        _ => {
            render_waiting_screen(canvas, width, height, status);
        }
    }
}

/// Renders the 28px top control toolbar and right-aligned status bar into `canvas`.
pub fn render_toolbar(
    canvas: &mut [u32],
    width: u32,
    height: u32,
    status: &UiStatus,
    hovered_action: Option<ControlAction>,
) {
    let bar_h = height.min(TOOLBAR_HEIGHT);
    fill_rect(canvas, width, height, 0, 0, width, bar_h, COLOR_TOOLBAR_BG);
    if bar_h > 0 {
        fill_rect(
            canvas,
            width,
            height,
            0,
            bar_h - 1,
            width,
            1,
            COLOR_TOOLBAR_BORDER,
        );
    }

    let layout = compute_toolbar_layout(status.net_enabled);
    let mut buttons_right: u32 = 0;

    for (rect, label) in layout {
        buttons_right = buttons_right.max(rect.x.saturating_add(rect.width));
        let is_hovered = hovered_action == Some(rect.action);
        let is_net_on = rect.action == ControlAction::ToggleNetwork && status.net_enabled;

        let (bg, border) = if is_net_on {
            (
                if is_hovered {
                    COLOR_BTN_NET_ON_HOVER
                } else {
                    COLOR_BTN_NET_ON_BG
                },
                COLOR_BTN_NET_ON_BORDER,
            )
        } else {
            (
                if is_hovered {
                    COLOR_BTN_HOVER
                } else {
                    COLOR_BTN_BG
                },
                COLOR_BTN_BORDER,
            )
        };

        fill_rect(
            canvas,
            width,
            height,
            rect.x,
            rect.y,
            rect.width,
            rect.height,
            bg,
        );
        stroke_rect(
            canvas,
            width,
            height,
            rect.x,
            rect.y,
            rect.width,
            rect.height,
            border,
        );

        let text_w = measure_text_width(label, 1);
        let tx = rect.x + rect.width.saturating_sub(text_w) / 2;
        let ty = rect.y + rect.height.saturating_sub(FONT_GLYPH_H) / 2;
        draw_text(canvas, width, height, tx, ty, label, COLOR_TEXT_PRIMARY, 1);
    }

    // Right-aligned status text: optional toast message + RAM + MIPS.
    let status_text = format_status_text(status);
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
            draw_text(canvas, width, height, tx, ty, &display, COLOR_TEXT_MUTED, 1);
        }
    }
}

fn format_status_text(status: &UiStatus) -> String {
    if status.last_message.is_empty() {
        format!("RAM: {} MiB | {:.1} MIPS", status.ram_mb, status.mips)
    } else {
        format!(
            "{} | RAM: {} MiB | {:.1} MIPS",
            status.last_message, status.ram_mb, status.mips
        )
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

/// Blits the guest `Framebuffer` into the area below [`TOOLBAR_HEIGHT`].
/// Uses fast row copies when dimensions match 1:1, or nearest-neighbor scaling otherwise.
pub fn blit_guest_framebuffer(canvas: &mut [u32], width: u32, height: u32, fb: &Framebuffer) {
    let view_w = width as usize;
    let view_h = height.saturating_sub(TOOLBAR_HEIGHT) as usize;
    let src_w = fb.width as usize;
    let src_h = fb.height as usize;

    if view_w == 0 || view_h == 0 || src_w == 0 || src_h == 0 {
        return;
    }

    let y_offset = TOOLBAR_HEIGHT as usize;

    if view_w == src_w && view_h == src_h {
        for y in 0..view_h {
            let dst_start = (y_offset + y) * view_w;
            let src_start = y * src_w;
            canvas[dst_start..dst_start + view_w]
                .copy_from_slice(&fb.pixels[src_start..src_start + src_w]);
        }
        return;
    }

    // Nearest-neighbor scaling.
    let mut x_map = Vec::with_capacity(view_w);
    for dx in 0..view_w {
        let sx = ((dx as u64) * (src_w as u64) / (view_w as u64)) as usize;
        x_map.push(sx.min(src_w - 1));
    }

    for dy in 0..view_h {
        let sy = (((dy as u64) * (src_h as u64) / (view_h as u64)) as usize).min(src_h - 1);
        let src_row = &fb.pixels[sy * src_w..(sy + 1) * src_w];
        let dst_start = (y_offset + dy) * view_w;
        let dst_row = &mut canvas[dst_start..dst_start + view_w];
        for (dx, &sx) in x_map.iter().enumerate() {
            dst_row[dx] = src_row[sx];
        }
    }
}

/// Renders the idle waiting screen shown before the guest initializes `virtio-gpu`.
pub fn render_waiting_screen(canvas: &mut [u32], width: u32, height: u32, status: &UiStatus) {
    let view_h = height.saturating_sub(TOOLBAR_HEIGHT);
    if width == 0 || view_h == 0 {
        return;
    }

    fill_rect(
        canvas,
        width,
        height,
        0,
        TOOLBAR_HEIGHT,
        width,
        view_h,
        COLOR_WAIT_BG,
    );

    let title = "IsoVM";
    let subtitle = "IsoVM \u{2014} Waiting for virtio-gpu display (serial console active)";
    let details = format!(
        "VM: {}  |  RAM: {} MiB  |  CPU: {}  |  Net: {}",
        status.vm_name,
        status.ram_mb,
        status.cpu_mode,
        if status.net_enabled { "ON" } else { "OFF" }
    );
    let hints = "Hotkeys: [F5] Snapshot   [F6] Restore   [F7] Toggle Net   [F8] Reset";

    let card_w = (measure_text_width(subtitle, 1) + 48)
        .max(measure_text_width(&details, 1) + 48)
        .max(measure_text_width(hints, 1) + 48)
        .min(width.saturating_sub(24));
    let card_h: u32 = 124.min(view_h.saturating_sub(16));

    if card_w >= 80 && card_h >= 60 {
        let card_x = width.saturating_sub(card_w) / 2;
        let card_y = TOOLBAR_HEIGHT + view_h.saturating_sub(card_h) / 2;
        fill_rect(
            canvas,
            width,
            height,
            card_x,
            card_y,
            card_w,
            card_h,
            COLOR_WAIT_CARD_BG,
        );
        stroke_rect(
            canvas,
            width,
            height,
            card_x,
            card_y,
            card_w,
            card_h,
            COLOR_WAIT_CARD_BORDER,
        );

        let title_w = measure_text_width(title, 2);
        let title_x = width.saturating_sub(title_w) / 2;
        let title_y = card_y + 18;
        draw_text(
            canvas,
            width,
            height,
            title_x,
            title_y,
            title,
            COLOR_TEXT_ACCENT,
            2,
        );

        draw_centered_line(
            canvas,
            width,
            height,
            card_y + 46,
            subtitle,
            COLOR_TEXT_PRIMARY,
        );
        draw_centered_line(
            canvas,
            width,
            height,
            card_y + 72,
            &details,
            COLOR_TEXT_MUTED,
        );
        draw_centered_line(canvas, width, height, card_y + 96, hints, COLOR_TEXT_MUTED);
    } else {
        let cy = TOOLBAR_HEIGHT + view_h.saturating_sub(FONT_GLYPH_H) / 2;
        draw_centered_line(canvas, width, height, cy, subtitle, COLOR_TEXT_PRIMARY);
    }
}

fn draw_centered_line(canvas: &mut [u32], width: u32, height: u32, y: u32, text: &str, color: u32) {
    let tw = measure_text_width(text, 1);
    let x = width.saturating_sub(tw) / 2;
    draw_text(canvas, width, height, x, y, text, color, 1);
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
    last_frame_gen: u64,
    last_status_gen: u64,
    cursor_pos: (f64, f64),
    hovered_action: Option<ControlAction>,
    fatal_error: Option<UiError>,
}

impl VmWindowApp {
    fn new(config: WindowConfig, host: UiHostHandle) -> Self {
        let status = host.status();
        let last_status_gen = host.status_generation();
        Self {
            config,
            host,
            state: None,
            framebuffer: None,
            status,
            last_frame_gen: 0,
            last_status_gen,
            cursor_pos: (0.0, 0.0),
            hovered_action: None,
            fatal_error: None,
        }
    }

    fn pull_latest_state(&mut self) -> bool {
        let mut dirty = false;
        let fgen = self.host.frame_generation();
        if fgen != self.last_frame_gen {
            self.last_frame_gen = fgen;
            if let Some(fb) = self.host.take_framebuffer() {
                self.framebuffer = Some(fb);
                dirty = true;
            }
        }
        let sgen = self.host.status_generation();
        if sgen != self.last_status_gen {
            self.last_status_gen = sgen;
            self.status = self.host.status();
            dirty = true;
        }
        dirty
    }

    fn redraw(&mut self) -> Result<(), UiError> {
        self.pull_latest_state();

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

        render_canvas(
            &mut buffer,
            size.width,
            size.height,
            self.framebuffer.as_ref(),
            &self.status,
            self.hovered_action,
        );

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
            let vh = sz.height.saturating_sub(TOOLBAR_HEIGHT).max(1);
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
        let init_h = self.config.height.max(200).saturating_add(TOOLBAR_HEIGHT);
        let attrs = Window::default_attributes()
            .with_title(self.config.title.clone())
            .with_inner_size(LogicalSize::new(init_w as f64, init_h as f64));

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
            WindowEvent::Resized(_) => {
                if let Some(ws) = &self.state {
                    ws.window.request_redraw();
                }
            }
            WindowEvent::RedrawRequested => {
                if let Err(err) = self.redraw() {
                    self.fatal_error = Some(err);
                    event_loop.exit();
                }
            }
            WindowEvent::CursorMoved { position, .. } => {
                self.cursor_pos = (position.x, position.y);
                let in_toolbar = position.y >= 0.0 && (position.y as u32) < TOOLBAR_HEIGHT;
                let new_hover = if in_toolbar && position.x >= 0.0 {
                    hit_test_toolbar(
                        position.x as u32,
                        position.y as u32,
                        self.status.net_enabled,
                    )
                } else {
                    None
                };

                if new_hover != self.hovered_action {
                    self.hovered_action = new_hover;
                    if let Some(ws) = &self.state {
                        ws.window.request_redraw();
                    }
                }

                if !in_toolbar {
                    if let Some(ws) = &self.state {
                        let sz = ws.window.inner_size();
                        let (fb_w, fb_h) = self.guest_fb_dimensions();
                        if let Some((gx, gy, max_x, max_y)) = map_cursor_to_guest(
                            position.x, position.y, sz.width, sz.height, fb_w, fb_h,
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
                if cy >= 0.0 && (cy as u32) < TOOLBAR_HEIGHT {
                    if pressed && button == WinitMouseButton::Left && cx >= 0.0 {
                        if let Some(action) =
                            hit_test_toolbar(cx as u32, cy as u32, self.status.net_enabled)
                        {
                            let _ = self.host.send_control(action);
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
                if self.cursor_pos.1 >= TOOLBAR_HEIGHT as f64 {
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
                    if steps != 0 {
                        let _ = self.host.send_input(InputEvent::MouseWheel { delta: steps });
                    }
                }
            }
            WindowEvent::KeyboardInput { event, .. } => {
                if let PhysicalKey::Code(code) = event.physical_key {
                    let pressed = event.state == ElementState::Pressed;

                    // Host control hotkeys: F5..F8.
                    let hotkey_action = match code {
                        KeyCode::F5 => Some(ControlAction::SaveSnapshot),
                        KeyCode::F6 => Some(ControlAction::LoadSnapshot),
                        KeyCode::F7 => Some(ControlAction::ToggleNetwork),
                        KeyCode::F8 => Some(ControlAction::Reset),
                        _ => None,
                    };
                    if let Some(action) = hotkey_action {
                        if pressed && !event.repeat {
                            let _ = self.host.send_control(action);
                        }
                        return;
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
            assert_eq!(layout.len(), 4);

            // Buttons must fit within TOOLBAR_HEIGHT and never overlap horizontally.
            let mut prev_right = 0u32;
            for (rect, label) in layout {
                assert!(!label.is_empty());
                assert!(rect.x >= prev_right);
                assert!(rect.y + rect.height <= TOOLBAR_HEIGHT);
                assert!(rect.width > 0 && rect.height > 0);

                // Clicking center of button hits its exact ControlAction.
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
        assert_eq!(layout[0].0.action, ControlAction::SaveSnapshot);
        assert_eq!(layout[1].0.action, ControlAction::LoadSnapshot);
        assert_eq!(layout[2].0.action, ControlAction::ToggleNetwork);
        assert_eq!(layout[3].0.action, ControlAction::Reset);
        assert_eq!(layout[2].1, "F7 Net: OFF");
        assert_eq!(compute_toolbar_layout(true)[2].1, "F7 Net: ON");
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
            Some(ControlAction::SaveSnapshot),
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
    }
}
