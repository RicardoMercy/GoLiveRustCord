//! Parsing, validation, formatting, and Windows VK mapping for customizable global hotkeys.

use global_hotkey::hotkey::{Code, HotKey, Modifiers};

pub const DEFAULT_HOTKEY: &str = "Ctrl+Shift+G";

struct KeyEntry {
    vk: u32,
    name: &'static str,
    code: Code,
    allow_unmodified: bool,
}

const KEY_TABLE: &[KeyEntry] = &[
    // Letters A-Z
    KeyEntry { vk: 0x41, name: "A", code: Code::KeyA, allow_unmodified: false },
    KeyEntry { vk: 0x42, name: "B", code: Code::KeyB, allow_unmodified: false },
    KeyEntry { vk: 0x43, name: "C", code: Code::KeyC, allow_unmodified: false },
    KeyEntry { vk: 0x44, name: "D", code: Code::KeyD, allow_unmodified: false },
    KeyEntry { vk: 0x45, name: "E", code: Code::KeyE, allow_unmodified: false },
    KeyEntry { vk: 0x46, name: "F", code: Code::KeyF, allow_unmodified: false },
    KeyEntry { vk: 0x47, name: "G", code: Code::KeyG, allow_unmodified: false },
    KeyEntry { vk: 0x48, name: "H", code: Code::KeyH, allow_unmodified: false },
    KeyEntry { vk: 0x49, name: "I", code: Code::KeyI, allow_unmodified: false },
    KeyEntry { vk: 0x4A, name: "J", code: Code::KeyJ, allow_unmodified: false },
    KeyEntry { vk: 0x4B, name: "K", code: Code::KeyK, allow_unmodified: false },
    KeyEntry { vk: 0x4C, name: "L", code: Code::KeyL, allow_unmodified: false },
    KeyEntry { vk: 0x4D, name: "M", code: Code::KeyM, allow_unmodified: false },
    KeyEntry { vk: 0x4E, name: "N", code: Code::KeyN, allow_unmodified: false },
    KeyEntry { vk: 0x4F, name: "O", code: Code::KeyO, allow_unmodified: false },
    KeyEntry { vk: 0x50, name: "P", code: Code::KeyP, allow_unmodified: false },
    KeyEntry { vk: 0x51, name: "Q", code: Code::KeyQ, allow_unmodified: false },
    KeyEntry { vk: 0x52, name: "R", code: Code::KeyR, allow_unmodified: false },
    KeyEntry { vk: 0x53, name: "S", code: Code::KeyS, allow_unmodified: false },
    KeyEntry { vk: 0x54, name: "T", code: Code::KeyT, allow_unmodified: false },
    KeyEntry { vk: 0x55, name: "U", code: Code::KeyU, allow_unmodified: false },
    KeyEntry { vk: 0x56, name: "V", code: Code::KeyV, allow_unmodified: false },
    KeyEntry { vk: 0x57, name: "W", code: Code::KeyW, allow_unmodified: false },
    KeyEntry { vk: 0x58, name: "X", code: Code::KeyX, allow_unmodified: false },
    KeyEntry { vk: 0x59, name: "Y", code: Code::KeyY, allow_unmodified: false },
    KeyEntry { vk: 0x5A, name: "Z", code: Code::KeyZ, allow_unmodified: false },
    // Digits 0-9
    KeyEntry { vk: 0x30, name: "0", code: Code::Digit0, allow_unmodified: false },
    KeyEntry { vk: 0x31, name: "1", code: Code::Digit1, allow_unmodified: false },
    KeyEntry { vk: 0x32, name: "2", code: Code::Digit2, allow_unmodified: false },
    KeyEntry { vk: 0x33, name: "3", code: Code::Digit3, allow_unmodified: false },
    KeyEntry { vk: 0x34, name: "4", code: Code::Digit4, allow_unmodified: false },
    KeyEntry { vk: 0x35, name: "5", code: Code::Digit5, allow_unmodified: false },
    KeyEntry { vk: 0x36, name: "6", code: Code::Digit6, allow_unmodified: false },
    KeyEntry { vk: 0x37, name: "7", code: Code::Digit7, allow_unmodified: false },
    KeyEntry { vk: 0x38, name: "8", code: Code::Digit8, allow_unmodified: false },
    KeyEntry { vk: 0x39, name: "9", code: Code::Digit9, allow_unmodified: false },
    // Function keys F1-F12
    KeyEntry { vk: 0x70, name: "F1", code: Code::F1, allow_unmodified: true },
    KeyEntry { vk: 0x71, name: "F2", code: Code::F2, allow_unmodified: true },
    KeyEntry { vk: 0x72, name: "F3", code: Code::F3, allow_unmodified: true },
    KeyEntry { vk: 0x73, name: "F4", code: Code::F4, allow_unmodified: true },
    KeyEntry { vk: 0x74, name: "F5", code: Code::F5, allow_unmodified: true },
    KeyEntry { vk: 0x75, name: "F6", code: Code::F6, allow_unmodified: true },
    KeyEntry { vk: 0x76, name: "F7", code: Code::F7, allow_unmodified: true },
    KeyEntry { vk: 0x77, name: "F8", code: Code::F8, allow_unmodified: true },
    KeyEntry { vk: 0x78, name: "F9", code: Code::F9, allow_unmodified: true },
    KeyEntry { vk: 0x79, name: "F10", code: Code::F10, allow_unmodified: true },
    KeyEntry { vk: 0x7A, name: "F11", code: Code::F11, allow_unmodified: true },
    KeyEntry { vk: 0x7B, name: "F12", code: Code::F12, allow_unmodified: true },
    // Numpad
    KeyEntry { vk: 0x60, name: "Num0", code: Code::Numpad0, allow_unmodified: true },
    KeyEntry { vk: 0x61, name: "Num1", code: Code::Numpad1, allow_unmodified: true },
    KeyEntry { vk: 0x62, name: "Num2", code: Code::Numpad2, allow_unmodified: true },
    KeyEntry { vk: 0x63, name: "Num3", code: Code::Numpad3, allow_unmodified: true },
    KeyEntry { vk: 0x64, name: "Num4", code: Code::Numpad4, allow_unmodified: true },
    KeyEntry { vk: 0x65, name: "Num5", code: Code::Numpad5, allow_unmodified: true },
    KeyEntry { vk: 0x66, name: "Num6", code: Code::Numpad6, allow_unmodified: true },
    KeyEntry { vk: 0x67, name: "Num7", code: Code::Numpad7, allow_unmodified: true },
    KeyEntry { vk: 0x68, name: "Num8", code: Code::Numpad8, allow_unmodified: true },
    KeyEntry { vk: 0x69, name: "Num9", code: Code::Numpad9, allow_unmodified: true },
    KeyEntry { vk: 0x6A, name: "Num*", code: Code::NumpadMultiply, allow_unmodified: false },
    KeyEntry { vk: 0x6B, name: "Num+", code: Code::NumpadAdd, allow_unmodified: false },
    KeyEntry { vk: 0x6D, name: "Num-", code: Code::NumpadSubtract, allow_unmodified: false },
    KeyEntry { vk: 0x6F, name: "Num/", code: Code::NumpadDivide, allow_unmodified: false },
    // Navigation & control keys
    KeyEntry { vk: 0x2D, name: "Insert", code: Code::Insert, allow_unmodified: true },
    KeyEntry { vk: 0x2E, name: "Delete", code: Code::Delete, allow_unmodified: false },
    KeyEntry { vk: 0x24, name: "Home", code: Code::Home, allow_unmodified: false },
    KeyEntry { vk: 0x23, name: "End", code: Code::End, allow_unmodified: false },
    KeyEntry { vk: 0x21, name: "PageUp", code: Code::PageUp, allow_unmodified: false },
    KeyEntry { vk: 0x22, name: "PageDown", code: Code::PageDown, allow_unmodified: false },
    KeyEntry { vk: 0x13, name: "Pause", code: Code::Pause, allow_unmodified: true },
    KeyEntry { vk: 0x20, name: "Space", code: Code::Space, allow_unmodified: false },
    KeyEntry { vk: 0x09, name: "Tab", code: Code::Tab, allow_unmodified: false },
    KeyEntry { vk: 0x08, name: "Backspace", code: Code::Backspace, allow_unmodified: false },
    KeyEntry { vk: 0x26, name: "Up", code: Code::ArrowUp, allow_unmodified: false },
    KeyEntry { vk: 0x28, name: "Down", code: Code::ArrowDown, allow_unmodified: false },
    KeyEntry { vk: 0x25, name: "Left", code: Code::ArrowLeft, allow_unmodified: false },
    KeyEntry { vk: 0x27, name: "Right", code: Code::ArrowRight, allow_unmodified: false },
    // OEM punctuation
    KeyEntry { vk: 0xBD, name: "-", code: Code::Minus, allow_unmodified: false },
    KeyEntry { vk: 0xBB, name: "=", code: Code::Equal, allow_unmodified: false },
    KeyEntry { vk: 0xDB, name: "[", code: Code::BracketLeft, allow_unmodified: false },
    KeyEntry { vk: 0xDD, name: "]", code: Code::BracketRight, allow_unmodified: false },
    KeyEntry { vk: 0xBA, name: ";", code: Code::Semicolon, allow_unmodified: false },
    KeyEntry { vk: 0xDE, name: "'", code: Code::Quote, allow_unmodified: false },
    KeyEntry { vk: 0xBC, name: ",", code: Code::Comma, allow_unmodified: false },
    KeyEntry { vk: 0xBE, name: ".", code: Code::Period, allow_unmodified: false },
    KeyEntry { vk: 0xBF, name: "/", code: Code::Slash, allow_unmodified: false },
    KeyEntry { vk: 0xC0, name: "`", code: Code::Backquote, allow_unmodified: false },
    KeyEntry { vk: 0xDC, name: "\\", code: Code::Backslash, allow_unmodified: false },
];

pub fn is_modifier_vk(vk: u32) -> bool {
    matches!(vk, 0x10..=0x12 | 0xA0..=0xA5 | 0x5B | 0x5C)
}

pub fn format_shortcut(ctrl: bool, alt: bool, shift: bool, win: bool, key_name: &str) -> String {
    let mut parts = Vec::with_capacity(5);
    if ctrl {
        parts.push("Ctrl");
    }
    if alt {
        parts.push("Alt");
    }
    if shift {
        parts.push("Shift");
    }
    if win {
        parts.push("Win");
    }
    parts.push(key_name);
    parts.join("+")
}

fn find_by_vk(vk: u32) -> Option<&'static KeyEntry> {
    KEY_TABLE.iter().find(|e| e.vk == vk)
}

fn find_by_name(name: &str) -> Option<&'static KeyEntry> {
    KEY_TABLE.iter().find(|e| e.name.eq_ignore_ascii_case(name))
}

fn validate_combo(entry: &KeyEntry, ctrl: bool, alt: bool, shift: bool, win: bool) -> Result<(), &'static str> {
    if alt && !ctrl && !shift && !win && entry.vk == 0x73 {
        return Err("Alt+F4 não pode ser usado");
    }
    if !entry.allow_unmodified && !(ctrl || alt || win) {
        return Err("Use Ctrl, Alt ou F1–F12");
    }
    Ok(())
}

pub fn from_vk_and_modifiers(
    vk: u32,
    ctrl: bool,
    alt: bool,
    shift: bool,
    win: bool,
) -> Result<String, &'static str> {
    let entry = find_by_vk(vk).ok_or("Tecla não suportada")?;
    validate_combo(entry, ctrl, alt, shift, win)?;
    Ok(format_shortcut(ctrl, alt, shift, win, entry.name))
}

pub fn parse_shortcut(raw: &str) -> Option<(Modifiers, Code, String)> {
    let trimmed = raw.trim();
    if trimmed.is_empty() {
        return None;
    }

    // Handle trailing '+' representing either OEM '=' or 'Num+' safely via splitting carefully.
    let mut tokens: Vec<&str> = Vec::new();
    let mut start = 0usize;
    let bytes = trimmed.as_bytes();
    let mut i = 0usize;
    while i < bytes.len() {
        if bytes[i] == b'+' {
            if i == start {
                // Lone '+' token (e.g. "Ctrl++")
                tokens.push("+");
                start = i + 1;
            } else {
                let seg = trimmed[start..i].trim();
                if seg.eq_ignore_ascii_case("Num") && i + 1 == bytes.len() {
                    tokens.push("Num+");
                    start = bytes.len();
                    break;
                }
                if !seg.is_empty() {
                    tokens.push(seg);
                }
                start = i + 1;
            }
        }
        i += 1;
    }
    if start < bytes.len() {
        let tail = trimmed[start..].trim();
        if !tail.is_empty() {
            tokens.push(tail);
        }
    }
    if tokens.is_empty() {
        return None;
    }

    let mut ctrl = false;
    let mut alt = false;
    let mut shift = false;
    let mut win = false;
    let mut key_entry: Option<&'static KeyEntry> = None;

    for tok in tokens {
        let lower = tok.to_ascii_lowercase();
        match lower.as_str() {
            "ctrl" | "control" => ctrl = true,
            "alt" => alt = true,
            "shift" => shift = true,
            "win" | "super" | "meta" => win = true,
            _ => {
                if key_entry.is_some() {
                    return None;
                }
                key_entry = find_by_name(tok);
                key_entry?;
            }
        }
    }

    let entry = key_entry?;
    validate_combo(entry, ctrl, alt, shift, win).ok()?;

    let mut mods = Modifiers::empty();
    if ctrl {
        mods |= Modifiers::CONTROL;
    }
    if alt {
        mods |= Modifiers::ALT;
    }
    if shift {
        mods |= Modifiers::SHIFT;
    }
    if win {
        mods |= Modifiers::SUPER;
    }

    let canonical = format_shortcut(ctrl, alt, shift, win, entry.name);
    Some((mods, entry.code, canonical))
}

pub fn normalize_shortcut(raw: &str) -> String {
    parse_shortcut(raw)
        .map(|(_, _, canon)| canon)
        .unwrap_or_else(|| DEFAULT_HOTKEY.to_string())
}

pub fn to_global_hotkey(raw: &str) -> Option<HotKey> {
    let (mods, code, _) = parse_shortcut(raw)?;
    Some(HotKey::new(if mods.is_empty() { None } else { Some(mods) }, code))
}

#[cfg(test)]
mod tests {
    use super::*;

    #[test]
    fn parses_and_normalizes_valid_shortcuts() {
        let (mods, code, canon) = parse_shortcut("shift+ctrl+g").unwrap();
        assert_eq!(mods, Modifiers::CONTROL | Modifiers::SHIFT);
        assert_eq!(code, Code::KeyG);
        assert_eq!(canon, "Ctrl+Shift+G");

        assert_eq!(normalize_shortcut("alt+f9"), "Alt+F9");
        assert_eq!(normalize_shortcut("f8"), "F8");
        assert_eq!(normalize_shortcut("num5"), "Num5");
        assert_eq!(normalize_shortcut("control+alt+space"), "Ctrl+Alt+Space");
        assert_eq!(normalize_shortcut("num+"), DEFAULT_HOTKEY); // requires modifier
        assert_eq!(normalize_shortcut("ctrl+num+"), "Ctrl+Num+");
        assert_eq!(normalize_shortcut("meta+k"), "Win+K");
    }

    #[test]
    fn rejects_invalid_and_reserved_shortcuts() {
        assert_eq!(from_vk_and_modifiers(0x47, false, false, false, false), Err("Use Ctrl, Alt ou F1–F12"));
        assert_eq!(from_vk_and_modifiers(0x47, false, false, true, false), Err("Use Ctrl, Alt ou F1–F12"));
        assert_eq!(from_vk_and_modifiers(0x73, false, true, false, false), Err("Alt+F4 não pode ser usado"));
        assert_eq!(from_vk_and_modifiers(0xFF, true, false, false, false), Err("Tecla não suportada"));
        assert!(parse_shortcut("G").is_none());
        assert!(parse_shortcut("Alt+F4").is_none());
        assert!(parse_shortcut("Ctrl+Shift").is_none());
        assert_eq!(normalize_shortcut("bad-key"), DEFAULT_HOTKEY);
    }

    #[test]
    fn builds_global_hotkey_instances() {
        let hk_combo = to_global_hotkey("Ctrl+Shift+G").unwrap();
        assert_eq!(hk_combo.mods, Modifiers::CONTROL | Modifiers::SHIFT);
        assert_eq!(hk_combo.key, Code::KeyG);

        let hk_single = to_global_hotkey("F8").unwrap();
        assert_eq!(hk_single.mods, Modifiers::empty());
        assert_eq!(hk_single.key, Code::F8);
        assert!(to_global_hotkey("Alt+F4").is_none());
    }

    #[test]
    fn identifies_modifier_vks() {
        assert!(is_modifier_vk(0x10));
        assert!(is_modifier_vk(0x11));
        assert!(is_modifier_vk(0x12));
        assert!(is_modifier_vk(0xA2));
        assert!(is_modifier_vk(0x5B));
        assert!(!is_modifier_vk(0x47));
        assert!(!is_modifier_vk(0x77));
    }
}
