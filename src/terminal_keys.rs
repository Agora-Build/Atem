use crossterm::event::{
    KeyCode, KeyEvent, KeyModifiers, MouseButton, MouseEvent, MouseEventKind as Mouse,
};
use vt100::{MouseProtocolEncoding, MouseProtocolMode};

/// Encode the classic xterm keyboard protocol used by Atem's terminal emulator.
pub fn encode(key: KeyEvent, application_cursor: bool) -> Option<String> {
    let shift = key.modifiers.contains(KeyModifiers::SHIFT);
    let alt = key.modifiers.contains(KeyModifiers::ALT);
    let ctrl = key.modifiers.contains(KeyModifiers::CONTROL);
    let modifier = 1 + u8::from(shift) + 2 * u8::from(alt) + 4 * u8::from(ctrl);
    let csi = |suffix: char| {
        if modifier != 1 {
            format!("\x1b[1;{modifier}{suffix}")
        } else if application_cursor {
            format!("\x1bO{suffix}")
        } else {
            format!("\x1b[{suffix}")
        }
    };
    let tilde = |number: u8| {
        if modifier != 1 {
            format!("\x1b[{number};{modifier}~")
        } else {
            format!("\x1b[{number}~")
        }
    };
    let mut plain = match key.code {
        KeyCode::Up => return Some(csi('A')),
        KeyCode::Down => return Some(csi('B')),
        KeyCode::Right => return Some(csi('C')),
        KeyCode::Left => return Some(csi('D')),
        KeyCode::Home => return Some(csi('H')),
        KeyCode::End => return Some(csi('F')),
        KeyCode::Insert => return Some(tilde(2)),
        KeyCode::Delete => return Some(tilde(3)),
        KeyCode::PageUp => return Some(tilde(5)),
        KeyCode::PageDown => return Some(tilde(6)),
        KeyCode::F(n @ 1..=4) => {
            return Some(if modifier == 1 {
                format!("\x1bO{}", (b'P' + n - 1) as char)
            } else {
                format!("\x1b[1;{modifier}{}", (b'P' + n - 1) as char)
            });
        }
        KeyCode::F(n @ 5..=12) => {
            return Some(tilde([15, 17, 18, 19, 20, 21, 23, 24][usize::from(n - 5)]));
        }
        KeyCode::Char(c) if ctrl => match c.to_ascii_lowercase() {
            'a'..='z' => ((c.to_ascii_lowercase() as u8 - b'a' + 1) as char).to_string(),
            ' ' | '@' | '2' => "\0".into(),
            '[' | '3' => "\x1b".into(),
            '\\' | '4' => "\x1c".into(),
            ']' | '5' => "\x1d".into(),
            '^' | '6' => "\x1e".into(),
            '_' | '7' | '/' => "\x1f".into(),
            '?' | '8' => "\x7f".into(),
            _ => return None,
        },
        KeyCode::Char(c) => c.to_string(),
        KeyCode::Enter => "\r".into(),
        KeyCode::Backspace => if ctrl { "\x08" } else { "\x7f" }.into(),
        KeyCode::Tab => if shift { "\x1b[Z" } else { "\t" }.into(),
        KeyCode::BackTab => "\x1b[Z".into(),
        KeyCode::Esc => "\x1b".into(),
        _ => return None,
    };
    if alt {
        plain.insert(0, '\x1b');
    }
    Some(plain)
}

/// A mouse event as the agent whose `screen` this is asked for it, with the
/// `shown` rows and columns of it here; `None` when it asked for none like
/// it, and for one elsewhere. A pointer that only moves isn't sent: nothing
/// it changes is worth its many events.
pub fn mouse(event: MouseEvent, screen: &vt100::Screen, shown: (u16, u16)) -> Option<Vec<u8>> {
    let mode = screen.mouse_protocol_mode();
    let button = |button| match button {
        MouseButton::Left => 0,
        MouseButton::Middle => 1,
        MouseButton::Right => 2,
    };
    let (code, released) = match event.kind {
        Mouse::Down(b) => (button(b), false),
        Mouse::Up(b) if mode != MouseProtocolMode::Press => (button(b), true),
        Mouse::Drag(b)
            if matches!(
                mode,
                MouseProtocolMode::ButtonMotion | MouseProtocolMode::AnyMotion
            ) =>
        {
            (button(b) + 32, false)
        }
        Mouse::ScrollUp => (64, false),
        Mouse::ScrollDown => (65, false),
        Mouse::ScrollLeft => (66, false),
        Mouse::ScrollRight => (67, false),
        _ => return None,
    };
    let (rows, cols) = screen.size();
    let (rows, cols) = (rows.min(shown.0), cols.min(shown.1));
    let inside = event.row < rows && event.column < cols;
    // A drag may leave the agent's screen and end outside it.
    let dragged = matches!(event.kind, Mouse::Up(_) | Mouse::Drag(_));
    if mode == MouseProtocolMode::None || !(inside || dragged) {
        return None;
    }
    let held = |modifier, bit| {
        if event.modifiers.contains(modifier) {
            bit
        } else {
            0
        }
    };
    let modifiers =
        held(KeyModifiers::SHIFT, 4) + held(KeyModifiers::ALT, 8) + held(KeyModifiers::CONTROL, 16);
    let (column, row) = (cols.min(event.column + 1), rows.min(event.row + 1));
    // Beyond these a position doesn't fit the older encodings.
    let most = match screen.mouse_protocol_encoding() {
        MouseProtocolEncoding::Sgr => {
            let last = if released { 'm' } else { 'M' };
            return Some(format!("\x1b[<{};{column};{row}{last}", code + modifiers).into_bytes());
        }
        MouseProtocolEncoding::Default => 0xff,
        MouseProtocolEncoding::Utf8 => 0x7f,
    };
    let code = if released { 3 } else { code };
    let mut bytes = b"\x1b[M".to_vec();
    for value in [code + modifiers, column, row] {
        bytes.push(u8::try_from(value + 32).ok().filter(|b| *b <= most)?);
    }
    Some(bytes)
}

pub fn paste(text: &str, bracketed: bool) -> String {
    if bracketed {
        // Strip an embedded end marker so paste cannot escape bracketed mode.
        format!("\x1b[200~{}\x1b[201~", text.replace('\x1b', ""))
    } else {
        text.replace("\r\n", "\r").replace('\n', "\r")
    }
}

#[cfg(test)]
mod tests {
    use super::*;
    #[test]
    fn modifiers_and_application_cursor() {
        assert_eq!(
            encode(KeyEvent::new(KeyCode::Left, KeyModifiers::ALT), false).unwrap(),
            "\x1b[1;3D"
        );
        assert_eq!(
            encode(KeyEvent::new(KeyCode::Up, KeyModifiers::NONE), true).unwrap(),
            "\x1bOA"
        );
        assert_eq!(
            encode(KeyEvent::new(KeyCode::Char('b'), KeyModifiers::ALT), false).unwrap(),
            "\x1bb"
        );
        assert_eq!(
            encode(
                KeyEvent::new(KeyCode::Char(' '), KeyModifiers::CONTROL),
                false
            )
            .unwrap(),
            "\0"
        );
    }
    /// The mouse goes to an agent as the agent asked for it.
    #[test]
    fn mouse_events_follow_the_agents_mode_and_encoding() {
        const LEFT: MouseButton = MouseButton::Left;
        let event = |kind, column, row, modifiers| MouseEvent {
            kind,
            column,
            row,
            modifiers,
        };
        let sent = |modes: &str, event| {
            let mut parser = vt100::Parser::new(10, 200, 0);
            parser.process(modes.as_bytes());
            let shown = (10, 300);
            mouse(event, parser.screen(), shown)
                .map(|bytes| String::from_utf8_lossy(&bytes).into_owned())
        };
        // Claude's modes.
        let all = "\x1b[?1000h\x1b[?1002h\x1b[?1003h\x1b[?1006h";
        let none = KeyModifiers::NONE;
        for (kind, column, row, modifiers, expected) in [
            (Mouse::ScrollUp, 4, 2, none, Some("\x1b[<64;5;3M")),
            (Mouse::ScrollDown, 4, 2, none, Some("\x1b[<65;5;3M")),
            (
                Mouse::ScrollDown,
                4,
                2,
                KeyModifiers::SHIFT | KeyModifiers::CONTROL,
                Some("\x1b[<85;5;3M"),
            ),
            (Mouse::Down(LEFT), 0, 0, none, Some("\x1b[<0;1;1M")),
            (Mouse::Drag(LEFT), 199, 9, none, Some("\x1b[<32;200;10M")),
            (
                Mouse::Up(MouseButton::Right),
                4,
                2,
                none,
                Some("\x1b[<2;5;3m"),
            ),
            (Mouse::Moved, 4, 2, none, None),
            // The status row is Atem's; a drag that ends there ends.
            (Mouse::ScrollUp, 4, 10, none, None),
            (Mouse::Down(LEFT), 4, 10, none, None),
            (Mouse::Up(LEFT), 4, 10, none, Some("\x1b[<0;5;10m")),
        ] {
            assert_eq!(
                sent(all, event(kind, column, row, modifiers)).as_deref(),
                expected,
                "{kind:?}"
            );
        }
        let old = |modes, kind, column| sent(modes, event(kind, column, 2, none));
        assert_eq!(old("\x1b[?1000h", Mouse::ScrollUp, 4).unwrap(), "\x1b[M`%#");
        assert_eq!(old("\x1b[?1000h", Mouse::Up(LEFT), 4).unwrap(), "\x1b[M#%#");
        assert_eq!(old("\x1b[?1000h", Mouse::Drag(LEFT), 4), None);
        assert_eq!(old("\x1b[?1000h\x1b[?1005h", Mouse::ScrollUp, 150), None);
        assert_eq!(old("\x1b[?9h", Mouse::Up(LEFT), 4), None);
        assert_eq!(old("", Mouse::ScrollUp, 4), None);
    }

    #[test]
    fn multiline_paste_stays_inside_one_bracketed_paste() {
        assert_eq!(paste("one\ntwo", true), "\x1b[200~one\ntwo\x1b[201~");
        assert_eq!(
            paste("one\x1b[201~two", true),
            "\x1b[200~one[201~two\x1b[201~"
        );
    }
}
