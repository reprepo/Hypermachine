//! Mapping from `winit::keyboard::KeyCode` to Linux evdev keycodes (`linux/input-event-codes.h`).

use winit::keyboard::KeyCode;

pub const KEY_ESC: u16 = 1;
pub const KEY_1: u16 = 2;
pub const KEY_2: u16 = 3;
pub const KEY_3: u16 = 4;
pub const KEY_4: u16 = 5;
pub const KEY_5: u16 = 6;
pub const KEY_6: u16 = 7;
pub const KEY_7: u16 = 8;
pub const KEY_8: u16 = 9;
pub const KEY_9: u16 = 10;
pub const KEY_0: u16 = 11;
pub const KEY_MINUS: u16 = 12;
pub const KEY_EQUAL: u16 = 13;
pub const KEY_BACKSPACE: u16 = 14;
pub const KEY_TAB: u16 = 15;
pub const KEY_Q: u16 = 16;
pub const KEY_W: u16 = 17;
pub const KEY_E: u16 = 18;
pub const KEY_R: u16 = 19;
pub const KEY_T: u16 = 20;
pub const KEY_Y: u16 = 21;
pub const KEY_U: u16 = 22;
pub const KEY_I: u16 = 23;
pub const KEY_O: u16 = 24;
pub const KEY_P: u16 = 25;
pub const KEY_LEFTBRACE: u16 = 26;
pub const KEY_RIGHTBRACE: u16 = 27;
pub const KEY_ENTER: u16 = 28;
pub const KEY_LEFTCTRL: u16 = 29;
pub const KEY_A: u16 = 30;
pub const KEY_S: u16 = 31;
pub const KEY_D: u16 = 32;
pub const KEY_F: u16 = 33;
pub const KEY_G: u16 = 34;
pub const KEY_H: u16 = 35;
pub const KEY_J: u16 = 36;
pub const KEY_K: u16 = 37;
pub const KEY_L: u16 = 38;
pub const KEY_SEMICOLON: u16 = 39;
pub const KEY_APOSTROPHE: u16 = 40;
pub const KEY_GRAVE: u16 = 41;
pub const KEY_LEFTSHIFT: u16 = 42;
pub const KEY_BACKSLASH: u16 = 43;
pub const KEY_Z: u16 = 44;
pub const KEY_X: u16 = 45;
pub const KEY_C: u16 = 46;
pub const KEY_V: u16 = 47;
pub const KEY_B: u16 = 48;
pub const KEY_N: u16 = 49;
pub const KEY_M: u16 = 50;
pub const KEY_COMMA: u16 = 51;
pub const KEY_DOT: u16 = 52;
pub const KEY_SLASH: u16 = 53;
pub const KEY_RIGHTSHIFT: u16 = 54;
pub const KEY_KPASTERISK: u16 = 55;
pub const KEY_LEFTALT: u16 = 56;
pub const KEY_SPACE: u16 = 57;
pub const KEY_CAPSLOCK: u16 = 58;
pub const KEY_F1: u16 = 59;
pub const KEY_F2: u16 = 60;
pub const KEY_F3: u16 = 61;
pub const KEY_F4: u16 = 62;
pub const KEY_F5: u16 = 63;
pub const KEY_F6: u16 = 64;
pub const KEY_F7: u16 = 65;
pub const KEY_F8: u16 = 66;
pub const KEY_F9: u16 = 67;
pub const KEY_F10: u16 = 68;
pub const KEY_NUMLOCK: u16 = 69;
pub const KEY_SCROLLLOCK: u16 = 70;
pub const KEY_KP7: u16 = 71;
pub const KEY_KP8: u16 = 72;
pub const KEY_KP9: u16 = 73;
pub const KEY_KPMINUS: u16 = 74;
pub const KEY_KP4: u16 = 75;
pub const KEY_KP5: u16 = 76;
pub const KEY_KP6: u16 = 77;
pub const KEY_KPPLUS: u16 = 78;
pub const KEY_KP1: u16 = 79;
pub const KEY_KP2: u16 = 80;
pub const KEY_KP3: u16 = 81;
pub const KEY_KP0: u16 = 82;
pub const KEY_KPDOT: u16 = 83;
pub const KEY_102ND: u16 = 86;
pub const KEY_F11: u16 = 87;
pub const KEY_F12: u16 = 88;
pub const KEY_KPENTER: u16 = 96;
pub const KEY_RIGHTCTRL: u16 = 97;
pub const KEY_KPSLASH: u16 = 98;
pub const KEY_SYSRQ: u16 = 99;
pub const KEY_RIGHTALT: u16 = 100;
pub const KEY_HOME: u16 = 102;
pub const KEY_UP: u16 = 103;
pub const KEY_PAGEUP: u16 = 104;
pub const KEY_LEFT: u16 = 105;
pub const KEY_RIGHT: u16 = 106;
pub const KEY_END: u16 = 107;
pub const KEY_DOWN: u16 = 108;
pub const KEY_PAGEDOWN: u16 = 109;
pub const KEY_INSERT: u16 = 110;
pub const KEY_DELETE: u16 = 111;
pub const KEY_KPEQUAL: u16 = 117;
pub const KEY_PAUSE: u16 = 119;
pub const KEY_KPCOMMA: u16 = 121;
pub const KEY_LEFTMETA: u16 = 125;
pub const KEY_RIGHTMETA: u16 = 126;
pub const KEY_COMPOSE: u16 = 127;

/// Translates a `winit::keyboard::KeyCode` physical key to a Linux evdev `KEY_*` scancode.
pub fn winit_keycode_to_linux(code: KeyCode) -> Option<u16> {
    let linux = match code {
        KeyCode::Escape => KEY_ESC,
        KeyCode::Digit1 => KEY_1,
        KeyCode::Digit2 => KEY_2,
        KeyCode::Digit3 => KEY_3,
        KeyCode::Digit4 => KEY_4,
        KeyCode::Digit5 => KEY_5,
        KeyCode::Digit6 => KEY_6,
        KeyCode::Digit7 => KEY_7,
        KeyCode::Digit8 => KEY_8,
        KeyCode::Digit9 => KEY_9,
        KeyCode::Digit0 => KEY_0,
        KeyCode::Minus => KEY_MINUS,
        KeyCode::Equal => KEY_EQUAL,
        KeyCode::Backspace => KEY_BACKSPACE,
        KeyCode::Tab => KEY_TAB,

        KeyCode::KeyQ => KEY_Q,
        KeyCode::KeyW => KEY_W,
        KeyCode::KeyE => KEY_E,
        KeyCode::KeyR => KEY_R,
        KeyCode::KeyT => KEY_T,
        KeyCode::KeyY => KEY_Y,
        KeyCode::KeyU => KEY_U,
        KeyCode::KeyI => KEY_I,
        KeyCode::KeyO => KEY_O,
        KeyCode::KeyP => KEY_P,
        KeyCode::BracketLeft => KEY_LEFTBRACE,
        KeyCode::BracketRight => KEY_RIGHTBRACE,
        KeyCode::Enter => KEY_ENTER,
        KeyCode::ControlLeft => KEY_LEFTCTRL,

        KeyCode::KeyA => KEY_A,
        KeyCode::KeyS => KEY_S,
        KeyCode::KeyD => KEY_D,
        KeyCode::KeyF => KEY_F,
        KeyCode::KeyG => KEY_G,
        KeyCode::KeyH => KEY_H,
        KeyCode::KeyJ => KEY_J,
        KeyCode::KeyK => KEY_K,
        KeyCode::KeyL => KEY_L,
        KeyCode::Semicolon => KEY_SEMICOLON,
        KeyCode::Quote => KEY_APOSTROPHE,
        KeyCode::Backquote => KEY_GRAVE,
        KeyCode::ShiftLeft => KEY_LEFTSHIFT,
        KeyCode::Backslash => KEY_BACKSLASH,

        KeyCode::KeyZ => KEY_Z,
        KeyCode::KeyX => KEY_X,
        KeyCode::KeyC => KEY_C,
        KeyCode::KeyV => KEY_V,
        KeyCode::KeyB => KEY_B,
        KeyCode::KeyN => KEY_N,
        KeyCode::KeyM => KEY_M,
        KeyCode::Comma => KEY_COMMA,
        KeyCode::Period => KEY_DOT,
        KeyCode::Slash => KEY_SLASH,
        KeyCode::ShiftRight => KEY_RIGHTSHIFT,
        KeyCode::NumpadMultiply => KEY_KPASTERISK,
        KeyCode::AltLeft => KEY_LEFTALT,
        KeyCode::Space => KEY_SPACE,
        KeyCode::CapsLock => KEY_CAPSLOCK,

        KeyCode::F1 => KEY_F1,
        KeyCode::F2 => KEY_F2,
        KeyCode::F3 => KEY_F3,
        KeyCode::F4 => KEY_F4,
        KeyCode::F5 => KEY_F5,
        KeyCode::F6 => KEY_F6,
        KeyCode::F7 => KEY_F7,
        KeyCode::F8 => KEY_F8,
        KeyCode::F9 => KEY_F9,
        KeyCode::F10 => KEY_F10,
        KeyCode::F11 => KEY_F11,
        KeyCode::F12 => KEY_F12,

        KeyCode::NumLock => KEY_NUMLOCK,
        KeyCode::ScrollLock => KEY_SCROLLLOCK,
        KeyCode::Numpad7 => KEY_KP7,
        KeyCode::Numpad8 => KEY_KP8,
        KeyCode::Numpad9 => KEY_KP9,
        KeyCode::NumpadSubtract => KEY_KPMINUS,
        KeyCode::Numpad4 => KEY_KP4,
        KeyCode::Numpad5 => KEY_KP5,
        KeyCode::Numpad6 => KEY_KP6,
        KeyCode::NumpadAdd => KEY_KPPLUS,
        KeyCode::Numpad1 => KEY_KP1,
        KeyCode::Numpad2 => KEY_KP2,
        KeyCode::Numpad3 => KEY_KP3,
        KeyCode::Numpad0 => KEY_KP0,
        KeyCode::NumpadDecimal => KEY_KPDOT,
        KeyCode::IntlBackslash => KEY_102ND,
        KeyCode::NumpadEnter => KEY_KPENTER,
        KeyCode::ControlRight => KEY_RIGHTCTRL,
        KeyCode::NumpadDivide => KEY_KPSLASH,
        KeyCode::PrintScreen => KEY_SYSRQ,
        KeyCode::AltRight => KEY_RIGHTALT,

        KeyCode::Home => KEY_HOME,
        KeyCode::ArrowUp => KEY_UP,
        KeyCode::PageUp => KEY_PAGEUP,
        KeyCode::ArrowLeft => KEY_LEFT,
        KeyCode::ArrowRight => KEY_RIGHT,
        KeyCode::End => KEY_END,
        KeyCode::ArrowDown => KEY_DOWN,
        KeyCode::PageDown => KEY_PAGEDOWN,
        KeyCode::Insert => KEY_INSERT,
        KeyCode::Delete => KEY_DELETE,

        KeyCode::NumpadEqual => KEY_KPEQUAL,
        KeyCode::Pause => KEY_PAUSE,
        KeyCode::NumpadComma => KEY_KPCOMMA,
        KeyCode::SuperLeft => KEY_LEFTMETA,
        KeyCode::SuperRight => KEY_RIGHTMETA,
        KeyCode::ContextMenu => KEY_COMPOSE,

        _ => return None,
    };
    Some(linux)
}

#[cfg(test)]
mod tests {
    use super::*;

    #[test]
    fn maps_digits_and_letters() {
        assert_eq!(winit_keycode_to_linux(KeyCode::Escape), Some(1));
        assert_eq!(winit_keycode_to_linux(KeyCode::Digit1), Some(2));
        assert_eq!(winit_keycode_to_linux(KeyCode::Digit9), Some(10));
        assert_eq!(winit_keycode_to_linux(KeyCode::Digit0), Some(11));

        assert_eq!(winit_keycode_to_linux(KeyCode::KeyQ), Some(16));
        assert_eq!(winit_keycode_to_linux(KeyCode::KeyP), Some(25));
        assert_eq!(winit_keycode_to_linux(KeyCode::KeyA), Some(30));
        assert_eq!(winit_keycode_to_linux(KeyCode::KeyL), Some(38));
        assert_eq!(winit_keycode_to_linux(KeyCode::KeyZ), Some(44));
        assert_eq!(winit_keycode_to_linux(KeyCode::KeyM), Some(50));
    }

    #[test]
    fn maps_modifiers_whitespace_and_navigation() {
        assert_eq!(winit_keycode_to_linux(KeyCode::Backspace), Some(14));
        assert_eq!(winit_keycode_to_linux(KeyCode::Tab), Some(15));
        assert_eq!(winit_keycode_to_linux(KeyCode::Enter), Some(28));
        assert_eq!(winit_keycode_to_linux(KeyCode::ControlLeft), Some(29));
        assert_eq!(winit_keycode_to_linux(KeyCode::ShiftLeft), Some(42));
        assert_eq!(winit_keycode_to_linux(KeyCode::ShiftRight), Some(54));
        assert_eq!(winit_keycode_to_linux(KeyCode::AltLeft), Some(56));
        assert_eq!(winit_keycode_to_linux(KeyCode::Space), Some(57));
        assert_eq!(winit_keycode_to_linux(KeyCode::ControlRight), Some(97));
        assert_eq!(winit_keycode_to_linux(KeyCode::AltRight), Some(100));
        assert_eq!(winit_keycode_to_linux(KeyCode::SuperLeft), Some(125));
        assert_eq!(winit_keycode_to_linux(KeyCode::SuperRight), Some(126));

        assert_eq!(winit_keycode_to_linux(KeyCode::ArrowUp), Some(103));
        assert_eq!(winit_keycode_to_linux(KeyCode::ArrowLeft), Some(105));
        assert_eq!(winit_keycode_to_linux(KeyCode::ArrowRight), Some(106));
        assert_eq!(winit_keycode_to_linux(KeyCode::ArrowDown), Some(108));
        assert_eq!(winit_keycode_to_linux(KeyCode::Home), Some(102));
        assert_eq!(winit_keycode_to_linux(KeyCode::End), Some(107));
        assert_eq!(winit_keycode_to_linux(KeyCode::PageUp), Some(104));
        assert_eq!(winit_keycode_to_linux(KeyCode::PageDown), Some(109));
        assert_eq!(winit_keycode_to_linux(KeyCode::Insert), Some(110));
        assert_eq!(winit_keycode_to_linux(KeyCode::Delete), Some(111));
    }

    #[test]
    fn maps_function_and_numpad_keys() {
        assert_eq!(winit_keycode_to_linux(KeyCode::F1), Some(59));
        assert_eq!(winit_keycode_to_linux(KeyCode::F5), Some(63));
        assert_eq!(winit_keycode_to_linux(KeyCode::F6), Some(64));
        assert_eq!(winit_keycode_to_linux(KeyCode::F7), Some(65));
        assert_eq!(winit_keycode_to_linux(KeyCode::F8), Some(66));
        assert_eq!(winit_keycode_to_linux(KeyCode::F10), Some(68));
        assert_eq!(winit_keycode_to_linux(KeyCode::F11), Some(87));
        assert_eq!(winit_keycode_to_linux(KeyCode::F12), Some(88));

        assert_eq!(winit_keycode_to_linux(KeyCode::Numpad0), Some(82));
        assert_eq!(winit_keycode_to_linux(KeyCode::NumpadEnter), Some(96));
        assert_eq!(winit_keycode_to_linux(KeyCode::NumpadAdd), Some(78));
        assert_eq!(winit_keycode_to_linux(KeyCode::NumpadSubtract), Some(74));
    }
}
