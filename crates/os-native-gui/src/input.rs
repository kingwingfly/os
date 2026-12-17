//! Native `tao` keyboard, mouse, and shortcut translation into `Boundary::Gui` v1
//! (`os_gui_proto::{InputEvent, KeyInput, Shortcut, HitRegion}`).

use os_gui_proto::{HitRegion, InputEvent, KeyInput, Shortcut, SurfaceId};
use std::time::{SystemTime, UNIX_EPOCH};
use tao::event::MouseButton;
use tao::keyboard::{Key, KeyCode, ModifiersState};

/// Translate a `tao::event::MouseButton` into the DOM `PointerEvent.button` code expected by
/// `Boundary::Gui` v1 (`0 = left`, `1 = middle`, `2 = right`, `3 = back`, `4 = forward`).
pub fn mouse_button_code(button: MouseButton) -> i16 {
    match button {
        MouseButton::Left => 0,
        MouseButton::Middle => 1,
        MouseButton::Right => 2,
        MouseButton::Other(n) => i16::try_from(n).unwrap_or(0),
        _ => 0,
    }
}

/// Convert a `tao::keyboard::KeyCode` into its W3C DOM `KeyboardEvent.code` name.
pub fn key_code_name(code: KeyCode) -> String {
    match code {
        KeyCode::Escape => "Escape".into(),
        KeyCode::Enter => "Enter".into(),
        KeyCode::Tab => "Tab".into(),
        KeyCode::Space => "Space".into(),
        KeyCode::Backspace => "Backspace".into(),
        KeyCode::Delete => "Delete".into(),
        KeyCode::Insert => "Insert".into(),
        KeyCode::Home => "Home".into(),
        KeyCode::End => "End".into(),
        KeyCode::PageUp => "PageUp".into(),
        KeyCode::PageDown => "PageDown".into(),
        KeyCode::ArrowUp => "ArrowUp".into(),
        KeyCode::ArrowDown => "ArrowDown".into(),
        KeyCode::ArrowLeft => "ArrowLeft".into(),
        KeyCode::ArrowRight => "ArrowRight".into(),
        KeyCode::Backquote => "Backquote".into(),
        KeyCode::Minus => "Minus".into(),
        KeyCode::Equal => "Equal".into(),
        KeyCode::BracketLeft => "BracketLeft".into(),
        KeyCode::BracketRight => "BracketRight".into(),
        KeyCode::Backslash => "Backslash".into(),
        KeyCode::Semicolon => "Semicolon".into(),
        KeyCode::Quote => "Quote".into(),
        KeyCode::Comma => "Comma".into(),
        KeyCode::Period => "Period".into(),
        KeyCode::Slash => "Slash".into(),
        KeyCode::ShiftLeft => "ShiftLeft".into(),
        KeyCode::ShiftRight => "ShiftRight".into(),
        KeyCode::ControlLeft => "ControlLeft".into(),
        KeyCode::ControlRight => "ControlRight".into(),
        KeyCode::AltLeft => "AltLeft".into(),
        KeyCode::AltRight => "AltRight".into(),
        KeyCode::SuperLeft => "MetaLeft".into(),
        KeyCode::SuperRight => "MetaRight".into(),
        other => format!("{other:?}"),
    }
}

/// Convert a `tao::keyboard::Key` (logical key) into its W3C DOM `KeyboardEvent.key` string.
pub fn logical_key_name(key: &Key<'_>, fallback_code: KeyCode) -> String {
    match key {
        Key::Character(s) => s.to_string(),
        Key::Enter => "Enter".into(),
        Key::Tab => "Tab".into(),
        Key::Space => " ".into(),
        Key::Backspace => "Backspace".into(),
        Key::Delete => "Delete".into(),
        Key::Escape => "Escape".into(),
        Key::ArrowUp => "ArrowUp".into(),
        Key::ArrowDown => "ArrowDown".into(),
        Key::ArrowLeft => "ArrowLeft".into(),
        Key::ArrowRight => "ArrowRight".into(),
        Key::Home => "Home".into(),
        Key::End => "End".into(),
        Key::PageUp => "PageUp".into(),
        Key::PageDown => "PageDown".into(),
        Key::Insert => "Insert".into(),
        Key::Shift => "Shift".into(),
        Key::Control => "Control".into(),
        Key::Alt => "Alt".into(),
        Key::Super => "Meta".into(),
        Key::F1 => "F1".into(),
        Key::F2 => "F2".into(),
        Key::F3 => "F3".into(),
        Key::F4 => "F4".into(),
        Key::F5 => "F5".into(),
        Key::F6 => "F6".into(),
        Key::F7 => "F7".into(),
        Key::F8 => "F8".into(),
        Key::F9 => "F9".into(),
        Key::F10 => "F10".into(),
        Key::F11 => "F11".into(),
        Key::F12 => "F12".into(),
        _ => key_code_name(fallback_code),
    }
}

/// Build an [`os_gui_proto::KeyInput`] from a `tao` logical key, physical code, and modifiers.
pub fn translate_key_input(
    logical: &Key<'_>,
    physical: KeyCode,
    mods: ModifiersState,
) -> KeyInput {
    KeyInput {
        key: logical_key_name(logical, physical),
        code: key_code_name(physical),
        ctrl: mods.control_key(),
        alt: mods.alt_key(),
        shift: mods.shift_key(),
        meta: mods.super_key(),
        composing: false,
    }
}

/// True when `input` matches the reserved `Ctrl+Alt+L` Lock Screen shortcut.
pub fn is_lock_shortcut(input: &KeyInput) -> bool {
    input.ctrl
        && input.alt
        && !input.meta
        && !input.composing
        && (input.key.eq_ignore_ascii_case("l") || input.code == "KeyL")
}

/// Recognize compositor-reserved desktop shortcuts (`Alt+F4`, `Alt+Backquote`,
/// `Ctrl+Alt+ArrowLeft/Right/Up/Down`) matching `Boundary::Gui` v1.
pub fn reserved_shortcut(input: &KeyInput) -> Option<Shortcut> {
    if input.alt && !input.ctrl && !input.meta {
        if input.key == "F4" || input.code == "F4" {
            return Some(Shortcut::Close);
        }
        if input.code == "Backquote" || input.key == "`" || input.key == "~" {
            return Some(if input.shift {
                Shortcut::Previous
            } else {
                Shortcut::Next
            });
        }
    }
    if input.ctrl && input.alt && !input.meta {
        return match input.key.as_str() {
            "ArrowLeft" => Some(Shortcut::Left),
            "ArrowRight" => Some(Shortcut::Right),
            "ArrowUp" => Some(Shortcut::Maximize),
            "ArrowDown" => Some(Shortcut::Restore),
            _ => None,
        };
    }
    None
}

/// True when a key press represents standard paste (`Ctrl+V` / `Meta+V` / `Shift+Insert`).
pub fn is_paste_key(input: &KeyInput) -> bool {
    ((input.ctrl || input.meta) && !input.alt && input.key.eq_ignore_ascii_case("v"))
        || (input.shift && !input.ctrl && !input.alt && input.key == "Insert")
}

/// Translate a key press into either a reserved [`InputEvent::Shortcut`] or [`InputEvent::Key`].
pub fn key_event_to_input(surface_id: SurfaceId, input: KeyInput) -> InputEvent {
    if let Some(key) = reserved_shortcut(&input) {
        return InputEvent::Shortcut { surface_id, key };
    }
    let paste = is_paste_key(&input);
    InputEvent::Key {
        surface_id,
        paste,
        input,
    }
}

/// Current monotonic-style wall timestamp in milliseconds for `PointerDown.timestamp_ms`.
pub fn now_ms() -> u64 {
    SystemTime::now()
        .duration_since(UNIX_EPOCH)
        .map(|d| d.as_millis() as u64)
        .unwrap_or(0)
}

/// Construct a content-area [`InputEvent::PointerDown`] for `surface_id`.
pub fn pointer_down(
    surface_id: SurfaceId,
    x: i32,
    y: i32,
    button: i16,
    timestamp_ms: u64,
) -> InputEvent {
    InputEvent::PointerDown {
        surface_id,
        hit_region: HitRegion::Content,
        x,
        y,
        pointer_id: 1,
        timestamp_ms,
        button,
    }
}

#[cfg(test)]
mod tests {
    use super::*;

    #[test]
    fn translates_keys_modifiers_and_shortcuts() {
        let del = translate_key_input(&Key::Delete, KeyCode::Delete, ModifiersState::empty());
        assert_eq!(del.key, "Delete");
        assert_eq!(del.code, "Delete");
        assert!(matches!(
            key_event_to_input(7, del),
            InputEvent::Key {
                surface_id: 7,
                paste: false,
                ..
            }
        ));

        let paste = translate_key_input(
            &Key::Character("v"),
            KeyCode::KeyV,
            ModifiersState::CONTROL,
        );
        assert!(matches!(
            key_event_to_input(7, paste),
            InputEvent::Key {
                surface_id: 7,
                paste: true,
                ..
            }
        ));

        let alt_f4 = translate_key_input(&Key::F4, KeyCode::F4, ModifiersState::ALT);
        assert_eq!(
            key_event_to_input(7, alt_f4),
            InputEvent::Shortcut {
                surface_id: 7,
                key: Shortcut::Close
            }
        );

        let snap_left = translate_key_input(
            &Key::ArrowLeft,
            KeyCode::ArrowLeft,
            ModifiersState::CONTROL | ModifiersState::ALT,
        );
        assert_eq!(
            key_event_to_input(7, snap_left),
            InputEvent::Shortcut {
                surface_id: 7,
                key: Shortcut::Left
            }
        );

        let lock = translate_key_input(
            &Key::Character("l"),
            KeyCode::KeyL,
            ModifiersState::CONTROL | ModifiersState::ALT,
        );
        assert!(is_lock_shortcut(&lock));
        assert_eq!(reserved_shortcut(&lock), None);
    }

    #[test]
    fn mouse_button_codes_match_dom_pointer_buttons() {
        assert_eq!(mouse_button_code(MouseButton::Left), 0);
        assert_eq!(mouse_button_code(MouseButton::Middle), 1);
        assert_eq!(mouse_button_code(MouseButton::Right), 2);
    }
}
