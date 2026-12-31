//! Send Anyway one step at a time, on a made-up clock and with programs that
//! do what Claude Code 2.1.358 and Codex 0.180.0 were measured to do: what
//! goes, which keys are pressed, and where the typed text is afterwards.
use super::*;

const RULE: &str = "────────────────────────────────────────";
const PROMPT_CLAUDE: &str = "\u{276f} ";
const PROMPT_CODEX: &str = "\u{203a} ";

/// One of the two programs, as far as its input box goes.
struct Program {
    kind: Provider,
    text: String,
    /// Claude Code's draft that was set aside.
    stash: Option<String>,
    /// Codex's history, and where Up is in it.
    history: Vec<String>,
    at: Option<usize>,
    /// What an empty box says.
    hint: &'static str,
    /// How many keys do something.
    works: usize,
    /// Up brings something else than what was typed.
    forgets: bool,
    /// Draws a message in its box before it takes it.
    shows: bool,
    keys: Vec<&'static [u8]>,
    sent: Vec<String>,
    screen: vt100::Parser,
}

impl Program {
    fn new(kind: Provider, typed: &str) -> Self {
        let mut program = Self {
            kind,
            text: typed.into(),
            stash: None,
            history: vec!["an older prompt".into()],
            at: None,
            hint: if kind == Provider::Codex {
                HINTS[0]
            } else {
                ""
            },
            works: usize::MAX,
            forgets: false,
            shows: false,
            keys: Vec::new(),
            sent: Vec::new(),
            screen: vt100::Parser::new(24, 80, 0),
        };
        program.draw();
        program
    }

    fn key(&mut self, key: &'static [u8]) {
        self.keys.push(key);
        if self.keys.len() > self.works {
            return;
        }
        match key {
            CTRL_S if self.text.is_empty() => self.text = self.stash.take().unwrap_or_default(),
            CTRL_S => {
                let lost = self.stash.replace(std::mem::take(&mut self.text));
                assert_eq!(lost, None, "a draft was set aside before");
            }
            CTRL_C => {
                assert!(!self.text.is_empty(), "Ctrl+C on an empty box");
                let text = std::mem::take(&mut self.text);
                if !self.forgets {
                    self.history.push(text);
                }
                self.at = None;
            }
            UP => {
                let at = self.at.unwrap_or(self.history.len()).saturating_sub(1);
                self.at = Some(at);
                self.text = self.history[at].clone();
            }
            _ => unreachable!(),
        }
        self.draw();
    }

    fn message(&mut self, text: &str) {
        self.sent.push(std::mem::take(&mut self.text) + text);
        self.at = None;
        if self.kind == Provider::Codex {
            self.history.push(text.into());
        } else if !self.forgets
            && self
                .stash
                .as_ref()
                .is_some_and(|s| !s.starts_with(['!', '/']))
        {
            self.text = self.stash.take().unwrap();
        }
        self.draw();
    }

    fn draw(&mut self) {
        let (sign, rule) = match self.kind {
            Provider::Claude => (PROMPT_CLAUDE, RULE),
            Provider::Codex => (PROMPT_CODEX, ""),
        };
        let (sign, text) = match self.text.strip_prefix('!') {
            Some(command) => ("! ", command),
            None => (sign, self.text.as_str()),
        };
        let said = if self.stash.is_some() {
            "draft stashed"
        } else {
            ""
        };
        let shown = if self.text.is_empty() {
            self.hint
        } else {
            text
        };
        let lines = shown.replace('\n', "\r\n  ");
        let screen = format!(
            "\x1b[2J\x1b[H● pong\r\n\r\n      {said}\r\n{rule}\r\n{sign}{lines}\r\n{rule}\r\n  the footer\x1b[5;1H"
        );
        self.screen.process(screen.as_bytes());
        // The cursor is where the next letter goes.
        let to_there = match self.text.is_empty() {
            true => sign.to_string(),
            false => format!("{sign}{lines}"),
        };
        self.screen.process(to_there.as_bytes());
    }

    fn look(&self) -> Seen {
        look(self.screen.screen(), self.kind)
    }
}

/// A Send Anyway of `messages`; a dialog comes up once `dialog` of them went.
/// Where the draft is afterwards, and how long the keys at the terminal waited.
fn send(
    program: &mut Program,
    messages: &[&str],
    dialog: Option<usize>,
) -> (Option<Draft>, Duration) {
    let start = Instant::now();
    let mut now = start;
    let seen = (program.look(), now - DRAWN);
    let mut aside = Aside::new(7, messages.len(), program.kind, seen, None, now);
    let mut drawn: Option<Instant> = None;
    let mut shown = None;
    let mut going = messages.iter().zip(1..);
    loop {
        // What a key does is on the screen a moment later.
        if drawn.is_some_and(|at| now >= at) {
            drawn = None;
            if let Some(text) = shown.take() {
                program.text.clear();
                program.message(text);
            }
            aside.on_screen(program.look(), now);
        }
        let held = dialog.is_some_and(|n| program.sent.len() >= n);
        match aside.step(now, held) {
            Some(Do::Press(key)) => program.key(key),
            Some(Do::Next) => {
                let Some((text, seq)) = going.next() else {
                    continue;
                };
                assert!(aside.takes());
                aside.writes(seq, now);
                assert!(!aside.takes(), "one at a time");
                aside.written(seq, true, now);
                if program.shows {
                    program.text = text.to_string();
                    program.draw();
                    aside.on_screen(program.look(), now);
                    shown = Some(text);
                } else {
                    program.message(text);
                }
            }
            Some(Do::Over(draft)) => return (draft, now - start),
            None => {
                now += Duration::from_millis(10);
                assert!(now - start < Duration::from_secs(20), "it never ends");
                continue;
            }
        }
        drawn = Some(now + Duration::from_millis(40));
    }
}

const DRAFTS: [&str; 5] = [
    "fix the login",
    "first line\nsecond line",
    "a paragraph\n\nand another",
    "!echo draft",
    "/mod",
];

#[test]
fn the_messages_go_alone_and_the_typed_text_is_back() {
    for kind in [Provider::Claude, Provider::Codex] {
        for draft in DRAFTS {
            for messages in [&["one"][..], &["one", "two", "three"]] {
                let mut program = Program::new(kind, draft);
                assert!(program.look().can_be_set_aside(), "{draft}");
                let (back, took) = send(&mut program, messages, None);
                let case = format!("{kind:?} {draft:?} {messages:?}");
                assert_eq!(back, Some(Draft::Back), "{case}");
                assert_eq!(program.sent, messages, "{case}");
                assert_eq!(program.text, draft, "{case}");
                assert_eq!(program.stash, None, "{case}");
                assert!(took < Duration::from_secs(4), "{case} took {took:?}");
            }
        }
    }
}

/// A message with the words of the typed text stands in the box for a moment: it
/// isn't the typed text.
#[test]
fn a_message_with_the_same_words_isnt_the_typed_text() {
    for (kind, keys) in [
        (Provider::Claude, &[CTRL_S][..]),
        // Up brings the message, which has its words.
        (Provider::Codex, &[CTRL_C, UP]),
    ] {
        let mut program = Program::new(kind, "fix it");
        program.shows = true;
        assert_eq!(send(&mut program, &["fix it"], None).0, Some(Draft::Back));
        assert_eq!(program.sent, ["fix it"]);
        assert_eq!((program.text.as_str(), &program.keys[..]), ("fix it", keys));
        assert_eq!(program.stash, None);
    }
}

/// Claude Code: a key before each message, and one more only for a draft that
/// doesn't come back by itself. Codex: one key, then Up through what was sent.
#[test]
fn no_other_key_is_pressed() {
    let keys = |kind, draft: &str, messages: &[&str]| {
        let mut program = Program::new(kind, draft);
        send(&mut program, messages, None);
        program.keys
    };
    let (claude, codex) = (Provider::Claude, Provider::Codex);
    assert_eq!(keys(claude, "fix it", &["one"]), [CTRL_S]);
    assert_eq!(keys(claude, "fix it", &["one", "two"]), [CTRL_S, CTRL_S]);
    assert_eq!(keys(claude, "!ls", &["one", "two"]), [CTRL_S, CTRL_S]);
    assert_eq!(keys(codex, "fix it", &["one"]), [CTRL_C, UP, UP]);
    assert_eq!(keys(codex, "fix it", &["one", "two"]), [CTRL_C, UP, UP, UP]);
}

/// Claude Code holds a draft set aside before: another would replace it.
#[test]
fn an_older_draft_set_aside_is_never_lost() {
    let mut program = Program::new(Provider::Claude, "a newer draft");
    program.stash = Some("an older draft".into());
    program.draw();
    assert!(!program.look().can_be_set_aside());
    assert_eq!(send(&mut program, &["one"], None).0, None);
    assert!(program.keys.is_empty() && program.sent.is_empty());
}

/// Nothing goes into a box that still holds the text.
#[test]
fn a_box_that_never_empties_gets_no_message() {
    for (kind, key) in [(Provider::Claude, CTRL_S), (Provider::Codex, CTRL_C)] {
        let mut program = Program::new(kind, "fix it");
        program.works = 0;
        let (draft, took) = send(&mut program, &["one"], None);
        assert_eq!(draft, Some(Draft::Back), "it never left the box");
        assert_eq!(program.keys, [key], "pressed once");
        assert!(program.sent.is_empty());
        assert!(took >= EMPTIED && took < Duration::from_secs(4));
    }
}

#[test]
fn a_text_that_doesnt_come_back_leaves_an_empty_box() {
    // Claude Code still has it: its key brings it back, or did nothing.
    for (works, is) in [(2, Draft::Back), (1, Draft::SetAside)] {
        let mut claude = Program::new(Provider::Claude, "fix it");
        (claude.forgets, claude.works) = (true, works);
        assert_eq!(send(&mut claude, &["one"], None).0, Some(is));
        assert_eq!(claude.keys, [CTRL_S, CTRL_S]);
        assert_eq!(claude.stash.is_some(), is == Draft::SetAside);
    }

    let mut codex = Program::new(Provider::Codex, "fix it");
    codex.forgets = true;
    let (draft, took) = send(&mut codex, &["one", "two"], None);
    assert_eq!(draft, Some(Draft::SetAside));
    // Up for each message and once more, then the box is emptied of what Up
    // brought.
    assert_eq!(codex.keys, [CTRL_C, UP, UP, UP, CTRL_C]);
    assert_eq!(codex.text, "");
    assert!(took < Duration::from_secs(4));

    // Up does nothing.
    let mut codex = Program::new(Provider::Codex, "fix it");
    codex.works = 1;
    assert_eq!(send(&mut codex, &["one"], None).0, Some(Draft::SetAside));
    assert_eq!(codex.keys, [CTRL_C, UP]);
}

/// A dialog that comes up takes the keys: no other message goes and nothing is
/// pressed.
#[test]
fn a_dialog_halfway_ends_it() {
    for (kind, draft) in [
        (Provider::Claude, Draft::Back),
        (Provider::Codex, Draft::SetAside),
    ] {
        let mut program = Program::new(kind, "fix it");
        let (is, _) = send(&mut program, &["one", "two", "three"], Some(1));
        assert_eq!(program.sent, ["one"]);
        assert_eq!(program.keys.len(), 1, "{:?}", program.keys);
        // Claude Code put it back itself, under the dialog.
        assert!(is == Some(draft) || is == Some(Draft::SetAside), "{is:?}");
    }
    // One that is there from the start.
    let mut program = Program::new(Provider::Codex, "fix it");
    assert_eq!(send(&mut program, &["one"], Some(0)).0, None);
    assert!(program.keys.is_empty());
}

/// The text that was there may have been sent by the keys typed last: nothing
/// is pressed before the screen shows what they did.
#[test]
fn the_keys_typed_last_are_on_the_screen_first() {
    let mut program = Program::new(Provider::Codex, "fix it");
    let t = Instant::now();
    let mut aside = Aside::new(1, 1, program.kind, (program.look(), t), Some(t), t);
    assert_eq!(aside.step(t, false), None);
    // An Enter sent it.
    program.text.clear();
    program.draw();
    aside.on_screen(program.look(), t + Duration::from_millis(50));
    assert_eq!(aside.step(t + TYPED, false), Some(Do::Over(None)));
}

/// The first look may meet half a frame: half the text isn't what was typed.
#[test]
fn half_a_frame_isnt_the_typed_text() {
    let mut program = Program::new(Provider::Claude, "fix the");
    let t = Instant::now();
    let mut aside = Aside::new(1, 1, program.kind, (program.look(), t), None, t);
    assert_eq!(aside.step(t, false), None);
    let whole = t + DRAWN / 2;
    program.text = "fix the login".into();
    program.draw();
    aside.on_screen(program.look(), whole);
    assert_eq!(aside.step(t + DRAWN, false), None);
    assert_eq!(aside.step(whole + DRAWN, false), Some(Do::Press(CTRL_S)));
    assert_eq!(aside.draft.as_deref(), Some("fixthelogin"));

    // A box that never rests isn't touched.
    let mut aside = Aside::new(1, 1, program.kind, (program.look(), t), None, t);
    aside.changed = t + EMPTIED;
    assert_eq!(aside.step(t + EMPTIED, false), Some(Do::Over(None)));
}

/// Claude Code with `fix it` set aside at `t`, two messages waiting.
fn emptied(t: Instant) -> (Program, Aside) {
    let mut program = Program::new(Provider::Claude, "fix it");
    let seen = (program.look(), t - DRAWN);
    let mut aside = Aside::new(1, 2, program.kind, seen, None, t);
    let Some(Do::Press(key)) = aside.step(t, false) else {
        panic!("not set aside");
    };
    program.key(key);
    aside.on_screen(program.look(), t);
    (program, aside)
}

/// The message asked for is taken whenever it comes, also while a dialog came up
/// (its write says so), and none is asked for that no time is left for.
#[test]
fn a_message_asked_for_is_waited_for() {
    let t = Instant::now();
    let (_, mut aside) = emptied(t);
    assert_eq!(aside.step(t, false), Some(Do::Next));
    let late = t + GIVING + Duration::from_millis(500);
    assert_eq!(aside.step(late, false), None);
    assert_eq!(aside.step(late, true), None);
    assert!(aside.takes());

    let (_, mut aside) = emptied(t);
    aside.began = t - GIVING;
    assert_eq!(aside.step(t, false), None);
    assert!(!aside.takes());
}

/// The host has none to give, or is gone, or doesn't answer: the text goes back.
#[test]
fn an_empty_box_doesnt_wait_for_good() {
    let mut t = Instant::now();
    let (mut program, mut aside) = emptied(t);
    assert_eq!(aside.step(t, false), Some(Do::Next));
    let began = t;
    assert_eq!(aside.step(t + ANSWER - DRAWN, false), None);
    aside.no_more();
    let key = loop {
        match aside.step(t, false) {
            None => t += Duration::from_millis(10),
            Some(Do::Press(key)) => break key,
            other => panic!("{other:?}"),
        }
    };
    assert!(t - began <= STAYS);
    program.key(key);
    aside.on_screen(program.look(), t);
    assert_eq!(aside.step(t, false), Some(Do::Over(Some(Draft::Back))));
}

/// Twenty messages may take too long: those left wait again.
#[test]
fn it_ends_after_a_few_seconds() {
    let messages: Vec<String> = (0..20).map(|n| format!("message {n}")).collect();
    let messages: Vec<&str> = messages.iter().map(String::as_str).collect();
    let mut program = Program::new(Provider::Claude, "!ls");
    let (draft, took) = send(&mut program, &messages, None);
    assert_eq!(draft, Some(Draft::Back));
    assert!(program.sent.len() > 4 && program.sent.len() < 20);
    assert!(took < GIVING + EMPTIED, "{took:?}");
    let mut program = Program::new(Provider::Codex, "fix it");
    let (draft, took) = send(&mut program, &messages, None);
    assert_eq!((draft, program.sent.len()), (Some(Draft::Back), 20));
    assert!(took < GIVING + EMPTIED, "{took:?}");
}

/// Only the row above Claude Code's box says whether a draft is set aside, and
/// a list on the box covers it (screens of 2.1.358).
#[test]
fn the_row_above_the_box_says_whether_a_draft_is_set_aside() {
    let see = |above: &str, input: &str| {
        let mut parser = vt100::Parser::new(24, 120, 0);
        let screen = format!("{above}\n{RULE}\n❯ {input}\n{RULE}\n  ⏵⏵ auto mode on");
        parser.process(screen.replace('\n', "\r\n").as_bytes());
        look(parser.screen(), Provider::Claude)
    };
    let right = |notice: &str| format!("✻ Crunched for 1s · done 7:34 PM\n{notice:>119}");
    for notice in [
        "draft stashed",
        "◐ medium · /effort · draft stashed",
        "draft restored · draft stashed",
    ] {
        assert_eq!(
            see(&right(notice), "fix it").stashed,
            Some(true),
            "{notice}"
        );
    }
    for above in [
        right(""),
        right("draft restored"),
        right("◐ medium · /effort"),
        "● The row said draft stashed.\n".into(),
        "✻ Crunched for 1s · done 7:34 PM".into(),
    ] {
        assert_eq!(see(&above, "fix it").stashed, Some(false), "{above}");
        assert!(see(&above, "fix it").can_be_set_aside());
    }
    let list = "  ❯ /model                      Switch model (currently Haiku 5.5)
    /auto-mode-setup            Teach auto mode about your environment";
    assert_eq!(see(list, "/mod").stashed, None);
    assert!(!see(list, "/mod").can_be_set_aside());
}

/// What Claude Code's box says of a draft set aside, `above` it, in a terminal
/// of `cols` columns.
fn says(above: &str, input: &str, cols: u16) -> Option<bool> {
    let mut parser = vt100::Parser::new(24, cols, 0);
    let screen = format!("{above}\n{RULE}\n❯ {input}\n{RULE}\n  ⏵⏵ auto mode on");
    parser.process(screen.replace('\n', "\r\n").as_bytes());
    let seen = look(parser.screen(), Provider::Claude);
    assert!(!seen.can_be_set_aside() || seen.stashed == Some(false));
    seen.stashed
}

/// A list's last entry may take two rows, and the second stands as far to the
/// right as a notice: with a command or a file in the box only a blank row, or the
/// words, tell.
#[test]
fn the_second_row_of_a_lists_last_entry_says_nothing() {
    let list = format!(
        "  /review                       Review a pull request, its description\n{:32}and its comments",
        ""
    );
    let notice = format!("{:>119}", "◐ medium · /effort");
    let stashed = format!("{:>119}", "draft stashed");
    for input in ["/re", "look at @src/re", "look at\n  @src/re"] {
        assert_eq!(says(&list, input, 120), None, "{input}");
        assert_eq!(says(&notice, input, 120), None, "{input}");
        assert_eq!(says("● pong\n", input, 120), Some(false), "{input}");
        assert_eq!(says(&stashed, input, 120), Some(true), "{input}");
    }
    for input in ["fix it", "mail me@home", "and/or"] {
        assert_eq!(says(&notice, input, 120), Some(false), "{input}");
    }
}

/// Claude Code writes a tip, or that it was interrupted, right over the box.
#[test]
fn a_tip_covers_no_notice() {
    let tip =
        "✻ Bloviating… (7s · ↓ 82 tokens)\n  ⎿  Tip: Use /memory to view and manage Claude memory";
    assert_eq!(says(tip, "fix it", 120), Some(false));
    assert_eq!(says(tip, "/mem", 120), None);
}

/// The longest notice takes 51 columns: where it doesn't fit, its last words may
/// be missing.
#[test]
fn a_narrow_terminal_says_only_what_it_shows() {
    for cols in [45, 51] {
        assert_eq!(says("● pong\n", "fix it", cols), None);
        assert_eq!(says("  draft stashed", "fix it", cols), Some(true));
    }
    assert_eq!(says("● pong\n", "fix it", 52), Some(false));
    let cut = format!("{:>60}", "◐ medium · /effort · draft restored · dra…");
    assert_eq!(says(&cut, "fix it", 60), None);
}

/// After an Enter beside a draft set aside, the box tells what became of that:
/// the draft is back, or the box stays empty for 3 s, from its last change on.
#[test]
fn an_empty_box_waits_for_its_draft() {
    let start = Instant::now();
    let at = |ms: u64| start + Duration::from_millis(ms);
    let see = |input, stashed| Seen { input, stashed };
    let text = || Input::Text("fix it".into());
    let empty = see(Input::Empty, Some(true));
    assert!(!is_known(&empty, at(0), at(1000), at(3999)));
    assert!(is_known(&empty, at(0), at(1000), at(4000)));
    assert!(!is_known(&empty, at(2500), at(1000), at(5499)));
    assert!(is_known(&empty, at(2500), at(1000), at(5500)));
    assert!(is_known(
        &see(text(), Some(false)),
        at(1100),
        at(1000),
        at(1200)
    ));
    // The message itself, before its Enter; a row that tells nothing.
    for stashed in [Some(true), None] {
        assert!(!is_known(
            &see(text(), stashed),
            at(1100),
            at(1000),
            at(1200)
        ));
    }
}

/// What the box shows counts once the agent drew what the last key did.
#[test]
fn a_box_that_wasnt_drawn_since_the_last_key_says_nothing() {
    let start = Instant::now();
    let at = |ms: u64| start + Duration::from_millis(ms);
    let since = |ms: u64| Some(at(ms));
    assert!(rests(at(0), None, None, at(100)));
    assert!(!rests(at(0), None, None, at(99)), "half a frame");
    // The key at 1000, drawn at 1010.
    assert!(!rests(at(0), since(1000), since(1010), at(1999)));
    assert!(rests(at(0), since(1000), since(1010), at(2000)));
    // The agent hangs, or the key changed nothing.
    assert!(!rests(at(0), since(1000), since(990), at(5999)));
    assert!(rests(at(0), since(1000), since(990), at(6000)));
}

#[test]
fn what_the_box_shows() {
    let see = |kind, lines: &str, cursor: (u16, u16)| {
        let mut parser = vt100::Parser::new(24, 100, 0);
        parser.process(lines.replace('\n', "\r\n").as_bytes());
        let (row, col) = (cursor.0 + 1, cursor.1 + 1);
        parser.process(format!("\x1b[{row};{col}H").as_bytes());
        look(parser.screen(), kind).input
    };
    let text = |t: &str| Input::Text(t.into());
    let claude = |above: &str, input: &str| {
        let screen = format!("{above}\n{RULE}\n{input}\n{RULE}\n  ? for shortcuts");
        see(Provider::Claude, &screen, (20, 0))
    };
    assert_eq!(claude("", "❯"), Input::Empty);
    assert_eq!(claude("", "❯ draft one"), text("draftone"));
    assert_eq!(claude("", "❯ one\n\n  two"), text("onetwo"));
    assert_eq!(claude("", "! echo draft"), text("!echodraft"));
    // A message there would run as a command.
    assert_eq!(claude("", "!"), Input::Unclear);
    assert_eq!(
        claude("", "❯ Press up to edit queued messages"),
        Input::Empty
    );
    // Claude Code's cursor on the first letter: a hint, or a draft.
    let hint = "❯ \x1b[7mT\x1b[27mry \"fix the tests\"";
    assert_eq!(claude("", hint), Input::Unclear);
    let stashed = format!("{:>99}", "draft stashed");
    assert_eq!(claude(&stashed, hint), Input::Empty);
    assert_eq!(claude("", "❯ dra\x1b[7mf\x1b[27mt"), text("draft"));
    assert_eq!(
        see(Provider::Claude, "● pong\n❯ 1. Yes\n  2. No", (0, 0)),
        Input::Unclear
    );

    let codex = |input: &str, cursor| {
        let screen = format!("› an older one\n• pong\n\n{input}\n\n  GPT-6.2 Sol low · ~/p");
        see(Provider::Codex, &screen, cursor)
    };
    assert_eq!(codex("› Ask Codex to do anything", (3, 2)), Input::Empty);
    assert_eq!(codex("› draft one", (3, 11)), text("draftone"));
    assert_eq!(codex("› one\n\n  two", (5, 5)), text("onetwo"));
    assert_eq!(codex("! echo draft", (3, 12)), text("!echodraft"));
    // Codex doesn't know the terminal's colors: a rule above the box and one below.
    let ruled = |input: &str, cursor| {
        let rule = "─".repeat(60);
        let above = "• Queued follow-up inputs\n  ? 1 question\n    shift+← to answer\n";
        let footer = "  GPT-6.2 Sol low · ~/p\n  ← for agents · ? for shortcuts";
        let screen = format!("{above}{rule}\n{input}\n{rule}\n{footer}");
        see(Provider::Codex, &screen, cursor)
    };
    assert_eq!(ruled("› Ask Codex to do anything", (4, 2)), Input::Empty);
    assert_eq!(ruled("› one\n  two", (5, 5)), text("onetwo"));
    assert_eq!(ruled("› one\n\n  two", (6, 5)), text("onetwo"));
    assert_eq!(ruled("›\n  two", (5, 5)), text("two"));
    // Another hint than this version's, or the cursor moved to the start.
    assert_eq!(codex("› Explain this codebase", (3, 2)), Input::Unclear);
    assert_eq!(codex("› Explain this codebase", (0, 5)), Input::Unclear);
    // What is typed is never printed.
    assert_eq!(format!("{:?}", text("secret")), "Text(..)");
}
