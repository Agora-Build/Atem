//! The output of a `!` command as the part `output` of its message shows it
//! (designs/agent-chat-host.md "Shell commands").
use crate::runtime::command_runs;

/// The most bytes of an output's text, the line about what is missing
/// included.
pub const MAX_OUTPUT: usize = 16 * 1024;

/// What a command printed: plain and without credentials' values, as in the
/// CMD tab, and cut in the middle.
pub fn output(printed: &str) -> String {
    let text = command_runs::shown(printed);
    if text.len() <= MAX_OUTPUT {
        return text;
    }
    let line = |missing: usize| format!("\n[{missing} bytes are missing here]\n");
    let edge = (MAX_OUTPUT - line(text.len()).len()) / 2;
    let head = &text[..text.floor_char_boundary(edge)];
    let tail = &text[text.ceil_char_boundary(text.len() - edge)..];
    let missing = text.len() - head.len() - tail.len();
    format!("{head}{}{tail}", line(missing))
}

#[cfg(test)]
mod tests {
    use super::*;

    #[test]
    fn an_output_is_plain_and_has_no_credentials_values() {
        let token = format!("ghp_{}", "a1B2".repeat(9));
        let printed = format!("\x1b[31mred\x1b[0m\ta\rb\u{7}\r\ntoken {token}\n");
        assert_eq!(output(&printed), "red\ta\nb\ntoken [redacted]\n");
        assert_eq!(output(""), "");
    }

    #[test]
    fn a_long_output_is_cut_in_the_middle() {
        let whole = "x".repeat(MAX_OUTPUT);
        assert_eq!(output(&whole), whole);

        let printed = format!("first{}last", "é\n".repeat(MAX_OUTPUT));
        let text = output(&printed);
        assert!(text.len() <= MAX_OUTPUT && text.len() > MAX_OUTPUT - 8);
        let (head, rest) = text.split_once("\n[").unwrap();
        let (missing, tail) = rest.split_once(" bytes are missing here]\n").unwrap();
        assert!(head.starts_with("first") && tail.ends_with("last"));
        let missing: usize = missing.parse().unwrap();
        assert_eq!(head.len() + missing + tail.len(), printed.len());
    }

    #[test]
    fn a_value_at_the_cut_is_taken_out_whole() {
        let token = format!("ghp_{}", "a1B2".repeat(9));
        for before in MAX_OUTPUT / 2 - 60..MAX_OUTPUT / 2 {
            let printed = format!("{} {token} {}", "x".repeat(before), "y ".repeat(MAX_OUTPUT));
            assert!(!output(&printed).contains("a1B2"));
        }
    }
}
