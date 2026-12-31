//! "Implement this plan?", which Codex asks after a turn in Plan mode
//! (codex-cli 0.180.0, captured): its menu on the screen. The plan itself is an
//! item of the rollout. No hook tells of the menu or answers it, so the worker
//! types the answer (`runtime::worker_codex_asks`).

use super::questions::{Place, plain};

/// What its card is called.
pub const TOOL: &str = "plan";
/// The message Codex sends itself at a yes.
pub const YES: &str = "Implement the plan.";

const TITLE: &str = "Implement this plan?";
const CHOICES: [&str; 3] = [
    "Yes, implement this plan",
    "Yes, clear context and implement",
    "No, stay in Plan mode",
];

/// The menu on the screen.
#[derive(Debug, Clone, PartialEq, Eq)]
pub struct Menu {
    /// The marked entry, from 0.
    marked: usize,
    /// Escape leaves it: the person's own keys may be others.
    escape: bool,
}

impl Menu {
    /// As Codex first shows it. Else somebody at the terminal was there.
    pub fn untouched(&self) -> bool {
        self.marked == 0
    }

    pub fn stops(&self) -> bool {
        self.escape
    }

    pub fn place(&self) -> Place {
        (0, Some(self.marked), false)
    }
}

/// The menu at the end of `screen`. `None`: it isn't there, or something this
/// doesn't know.
pub fn menu(screen: &str) -> Option<Menu> {
    let lines: Vec<&str> = screen.trim_end().lines().collect();
    let (footer, lines) = lines.split_last()?;
    let keys: Vec<&str> = footer.split(" · ").map(str::trim).collect();
    if !keys.iter().any(|key| key.ends_with(" back")) {
        return None;
    }
    let title = lines.iter().rposition(|l| l.trim() == TITLE)?;
    let (mut rows, mut marked) = (0, None);
    for line in lines[title + 1..].iter().filter(|l| !l.trim().is_empty()) {
        let (mark, rest) = match line.strip_prefix('›') {
            Some(rest) => (true, rest),
            None => (false, line.strip_prefix(' ')?),
        };
        match rest.strip_prefix(&format!(" {}. ", rows + 1)) {
            // The words of an entry may break after the first ones.
            Some(text) => {
                let head: String = plain(CHOICES.get(rows)?).chars().take(8).collect();
                if !plain(text).starts_with(&head) {
                    return None;
                }
                if mark && marked.replace(rows).is_some() {
                    return None;
                }
                rows += 1;
            }
            // An entry goes on.
            None if rows > 0 && !mark && rest.starts_with("    ") => {}
            None => return None,
        }
    }
    (rows == CHOICES.len()).then_some(Menu {
        marked: marked?,
        escape: keys.contains(&"esc back"),
    })
}

#[cfg(test)]
mod tests {
    use super::*;

    const SHOWN: &str = "\
• Proposed Plan

  1. Create drink.txt.

  Implement this plan?


› 1. Yes, implement this plan          Switch to Default and start coding
  2. Yes, clear context and implement  Start a fresh thread (current context:
                                       89% used)
  3. No, stay in Plan mode             Continue planning with the model

  enter select · esc back

";

    #[test]
    fn the_menu_is_seen_as_codex_draws_it() {
        let seen = menu(SHOWN).unwrap();
        assert!(seen.untouched() && seen.stops());
        let moved = SHOWN.replace("› 1.", "  1.").replace("  3.", "› 3.");
        assert!(!menu(&moved).unwrap().untouched());
        // The person's own key for "back".
        let keys = SHOWN.replace("esc back", "q back");
        assert!(!menu(&keys).unwrap().stops());
        // A narrow terminal.
        let narrow = "  Implement this plan?\n\n\n› 1. Yes, implement this\n     plan\n  \
                      2. Yes, clear context\n     and implement\n  3. No, stay in Plan\n     \
                      mode\n\n  enter select · esc back\n";
        assert!(menu(narrow).unwrap().untouched());
    }

    #[test]
    fn another_screen_is_not_the_menu() {
        for (from, to) in [
            ("  enter select · esc back\n", ""),
            ("Implement this plan?", "Implement that plan?"),
            ("  2. Yes, clear", "  2. Yes, but clear"),
            (
                "  3. No, stay in Plan mode             Continue planning with the model\n",
                "",
            ),
            ("› 1.", "  1."),
            ("  2. Yes", "› 2. Yes"),
            // The input box is back, the menu a line of the conversation.
            ("esc back\n", "esc back\n\n› Ask Codex to do anything\n"),
        ] {
            let other = SHOWN.replace(from, to);
            assert_ne!(other, SHOWN, "{from}");
            assert_eq!(menu(&other), None, "{to}");
        }
    }
}
