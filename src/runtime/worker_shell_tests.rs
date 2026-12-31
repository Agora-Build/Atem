//! `!` commands on the screens the two programs draw (captured with Claude
//! Code 2.1.358 and Codex 0.180.0), and their end and the keys on a made-up
//! clock.
use super::*;

const TEXT: &str = "!sleep 23.72; echo out";

fn ms(n: u64) -> Duration {
    Duration::from_millis(n)
}

fn drawn(rows: &[&str], cols: u16) -> vt100::Screen {
    let mut screen = vt100::Parser::new(24, cols, 0);
    screen.process(rows.join("\r\n").as_bytes());
    screen.screen().clone()
}

const RULE: &str = "────────────────────────────────────────────────────────────";

/// Claude Code's screen: what is above the box, its lines, what is under it.
fn claude(above: &str, input: &[&str], under: &str) -> vt100::Screen {
    let mut rows = vec![above, RULE];
    rows.extend(input);
    rows.extend([RULE, under]);
    drawn(&rows, 60)
}

fn is(seen: Option<InBox>, wanted: InBox) -> bool {
    seen == Some(wanted)
}

fn shell(command: &str) -> InBox {
    InBox::Shell(bare(command))
}

#[test]
fn claudes_box_and_its_line() {
    let idle = "  ⏵⏵ auto mode on (shift+tab to cycle)";
    let works = "  ⏵⏵ auto mode on (shift+tab to cycle) · esc to interrupt";
    let runs = claude("  ⎿  Running… (4s)", &["❯ "], works);
    assert!(is(in_box(&runs, Provider::Claude), InBox::Empty));
    assert!(crate::chat::claude::works_on_screen(&runs.contents()));
    // With a message in its queue the box has a hint.
    let hint = ["❯ Press up to edit queued messages"];
    let queued = claude("  ⎿  Queued · ctrl+x ctrl+s to send now", &hint, works);
    assert!(is(in_box(&queued, Provider::Claude), InBox::Empty));
    // The words count under the box only, also on a line that is broken.
    let said = claude("● Press esc to interrupt", &["❯ "], idle);
    assert!(!crate::chat::claude::works_on_screen(&said.contents()));
    let narrow = drawn(
        &[RULE, "❯ ", RULE, "  auto mode on · esc to", "  interrupt"],
        60,
    );
    assert!(crate::chat::claude::works_on_screen(&narrow.contents()));

    let line = "  ! for shell mode";
    let back = claude("", &["! sleep 23.72; echo out"], line);
    assert!(is(in_box(&back, Provider::Claude), shell(TEXT)));
    assert!(!crate::chat::claude::works_on_screen(&back.contents()));
    let broken = claude("", &["! sleep 23.72;", "  echo out"], line);
    assert!(is(in_box(&broken, Provider::Claude), shell(TEXT)));
    let sign = claude("", &["! "], line);
    assert!(is(in_box(&sign, Provider::Claude), shell("!")));
    let typed = claude("", &["❯ hello"], idle);
    assert!(is(in_box(&typed, Provider::Claude), InBox::Other));
    let menu = drawn(&["Select a model", "❯ 1. One"], 60);
    assert!(in_box(&menu, Provider::Claude).is_none());
}

#[test]
fn codexs_box() {
    let codex = |input: &str, under: &str| drawn(&[RULE, input, RULE, under], 60);
    let hint = codex("› Ask Codex to do anything", "  none default · ~/proj");
    assert!(is(in_box(&hint, Provider::Codex), InBox::Empty));
    let left = codex("! sleep 23.72; echo out", "  Shell mode");
    assert!(is(in_box(&left, Provider::Codex), shell(TEXT)));
    // All its rows, also when the first is empty: no `!` alone.
    for rows in [["! echo", "  out"], ["!", "  echo out"]] {
        let rows = drawn(&[RULE, rows[0], rows[1], RULE, "  Shell mode"], 60);
        let seen = in_box(&rows, Provider::Codex);
        assert!(is(seen, shell("!echo out")));
    }
    // It has no shell mode (`shell_commands_enabled`).
    let sign = codex("› !", "  none default · ~/proj\x1b[2;4H");
    assert!(is(in_box(&sign, Provider::Codex), InBox::Sign));
}

/// The rest goes once the box shows shell mode with nothing in it, never after
/// anything else came between.
#[test]
fn a_command_is_typed_in_two_steps() {
    let t = Instant::now();
    let drawn = Some(t + ms(20));
    let on = || Some(shell("!"));
    let mut typing = Typing::new(true, t);
    assert_eq!(typing.step(Some(&InBox::Empty), true, None, t), None);
    let step = typing.step(on().as_ref(), true, drawn, t + ms(20));
    assert_eq!((step, typing.is_ours()), (Some(true), true));
    // What looked like a text was the program's hint.
    let mut typing = Typing::new(false, t);
    assert!(!typing.is_ours());
    assert_eq!(typing.step(on().as_ref(), true, drawn, t), Some(true));
    assert!(typing.is_ours());
    // Also where the `!` is no sign, and is taken out then.
    let mut typing = Typing::new(false, t);
    assert_eq!(typing.step(Some(&InBox::Sign), true, drawn, t), None);
    assert!(typing.is_ours());
    // Another text in shell mode, or no shell mode at all.
    for seen in [
        None,
        Some(shell("!ls")),
        Some(InBox::Sign),
        Some(InBox::Other),
    ] {
        let mut typing = Typing::new(true, t);
        let mut step = |drawn, at| typing.step(seen.as_ref(), true, drawn, at);
        assert_eq!(step(drawn, t + SIGN - ms(1)), None);
        assert_eq!(step(None, t + SIGN), None, "it hangs");
        assert_eq!(step(None, t + HANGS), Some(false));
        assert_eq!(step(drawn, t + SIGN), Some(false));
    }
    // A key, the app's Stop, a dialog.
    for (key, stop, free) in [
        (true, false, true),
        (false, true, true),
        (false, false, false),
    ] {
        let mut typing = Typing::new(true, t);
        if key || stop {
            typing.end(key);
        }
        let before = typing.step(Some(&InBox::Empty), free, None, t + ms(20));
        assert_eq!(before, None, "the `!` isn't drawn");
        for seen in [on(), Some(InBox::Empty), None] {
            let step = typing.step(seen.as_ref(), free, drawn, t + ms(30));
            assert_eq!(step, Some(false));
        }
        assert_eq!(typing.is_ours(), !key);
    }
}

fn only() -> Option<String> {
    Some(bare(TEXT))
}

/// A key at a time, each once what the one before did is drawn.
#[test]
fn a_command_is_taken_out_of_the_box() {
    for (program, all) in [
        (Provider::Claude, &b"\x15"[..]),
        (Provider::Codex, b"\x05\x15"),
    ] {
        let t = Instant::now();
        let mut clear = Clear::new(only(), program, t);
        let press = |keys| Some(Step::Press(keys));
        assert_eq!(clear.step(Some(&shell(TEXT)), t), press(all));
        assert_eq!(clear.step(Some(&shell(TEXT)), t + ms(200)), None);
        assert_eq!(clear.step(None, t + ms(300)), None, "half a frame");
        assert_eq!(clear.step(Some(&shell("!")), t + ms(400)), press(BACKSPACE));
        assert_eq!(clear.step(Some(&shell("!")), t + ms(600)), None);
        let over = Some(Step::Over { left: false });
        assert_eq!(clear.step(Some(&InBox::Empty), t + ms(800)), over);
    }
}

/// What isn't that command is never touched, nor what somebody typed in, and a
/// box that doesn't change ends it.
#[test]
fn another_text_stays_in_the_box() {
    let t = Instant::now();
    let left = Some(Step::Over { left: true });
    for held in [
        InBox::Other,
        shell("!sleep 23.72; echo out; ls"),
        shell("!sleep"),
    ] {
        let mut clear = Clear::new(only(), Provider::Claude, t);
        assert_eq!(clear.step(Some(&held), t), None);
        assert_eq!(clear.step(Some(&held), t + KEY - ms(1)), None);
        assert_eq!(clear.step(Some(&held), t + KEY), left);
    }
    let mut clear = Clear::new(only(), Provider::Claude, t);
    clear.typed();
    assert_eq!(clear.step(Some(&shell(TEXT)), t), left);
    // The key does nothing.
    let mut clear = Clear::new(only(), Provider::Claude, t);
    clear.step(Some(&shell(TEXT)), t);
    assert_eq!(clear.step(Some(&shell(TEXT)), t + KEY), left);
    // It comes back again and again.
    let mut clear = Clear::new(only(), Provider::Claude, t);
    let mut now = t;
    let mut pressed = 0;
    let end = loop {
        let held = if pressed % 2 == 0 { TEXT } else { "!" };
        match clear.step(Some(&shell(held)), now) {
            Some(Step::Press(_)) => pressed += 1,
            other => break other,
        }
        now += ms(200);
    };
    assert_eq!((end, now), (left, t + CLEARING));
}

/// A box as the programs edit it, `cols` wide, with its rows and line ends.
struct Editor {
    shell: bool,
    lines: Vec<String>,
    cols: usize,
}

impl Editor {
    fn new(text: &str, cols: usize) -> Self {
        let lines = text.split('\n').map(str::to_owned).collect();
        Self {
            shell: true,
            lines,
            cols,
        }
    }

    fn seen(&self) -> InBox {
        match self.shell {
            true => InBox::Shell(self.lines.concat().split_whitespace().collect()),
            false => InBox::Empty,
        }
    }

    fn press(&mut self, key: &[u8]) {
        let line = self.lines.last_mut().unwrap();
        if key.ends_with(b"\x15") {
            // The row the cursor stands on.
            line.truncate(line.len().saturating_sub(1) / self.cols * self.cols);
        } else if line.pop().is_none() {
            self.lines.pop();
            if self.lines.is_empty() {
                (self.shell, self.lines) = (false, vec![String::new()]);
            }
        }
    }
}

/// Where nothing is but the command's, all of it goes: on several rows, folded, and
/// from under a line's end that shows nothing.
#[test]
fn all_that_is_the_commands_is_taken_out() {
    let long = "echo ".repeat(180);
    for program in [Provider::Claude, Provider::Codex] {
        for text in [
            "",
            " ",
            "echo end\n",
            "echo end\n\n",
            "a\nb\n",
            "[Pasted text #1]",
            &long,
        ] {
            let t = Instant::now();
            let (mut now, mut keys) = (t, 0);
            let mut editor = Editor::new(text, 44);
            let mut clear = Clear::new(None, program, t);
            loop {
                match clear.step(Some(&editor.seen()), now) {
                    Some(Step::Press(key)) => {
                        // Nothing is pressed into the box once it is empty.
                        assert!(editor.shell);
                        editor.press(key);
                        keys += 1;
                    }
                    Some(over) => break assert_eq!(over, Step::Over { left: false }, "{text:?}"),
                    None => {}
                }
                now += ms(20);
            }
            assert!(keys < 30, "{keys} for {text:?}");
        }
    }
}

/// It ends once the box is in shell mode no more, somebody typed, or no key does
/// anything.
#[test]
fn clearing_ends_where_the_command_does() {
    let t = Instant::now();
    let left = Some(Step::Over { left: true });
    let new = || Clear::new(None, Provider::Codex, t);
    assert_eq!(new().step(Some(&InBox::Other), t), left);
    let mut clear = new();
    assert!(matches!(
        clear.step(Some(&shell("!a")), t),
        Some(Step::Press(_))
    ));
    clear.typed();
    assert_eq!(clear.step(Some(&shell("!a")), t + AGAIN), left);
    let mut clear = new();
    let steps = (0..).map(|n| clear.step(Some(&shell("!a")), t + AGAIN * n));
    let mut keys: Vec<_> = steps.take(21).collect();
    assert_eq!(keys.pop().unwrap(), left);
    let press = |keys| Some(Step::Press(keys));
    assert_eq!(
        keys[..3],
        [press(b"\x05\x15"), press(BACKSPACE), press(b"\x05\x15")]
    );
    // A `!` that is no sign, in a box that was empty; or one that the agent didn't
    // read yet.
    let over = Some(Step::Over { left: false });
    for seen in [InBox::Sign, InBox::Empty] {
        let mut clear = new();
        assert_eq!(clear.step(Some(&seen), t), press(BACKSPACE));
        assert_eq!(clear.step(Some(&InBox::Empty), t + ms(20)), over);
    }
    let mut clear = new();
    clear.typed();
    assert_eq!(clear.step(Some(&InBox::Empty), t), left);
    // Under a dialog the time doesn't count.
    let (mut clear, later) = (new(), t + CLEARING * 2);
    assert_eq!(clear.step(None, t), None);
    assert_eq!(clear.step(None, later), None);
    assert_eq!(clear.step(Some(&shell("")), later), press(BACKSPACE));
    assert_eq!(clear.step(Some(&InBox::Empty), later), over);
}

/// A command that runs since `t`, and says so.
fn running(t: Instant) -> Run {
    let mut run = Run::new(TEXT, Provider::Claude, true, t);
    run.on_screen(true, t);
    run
}

fn over(stopped: bool, left: bool) -> Option<Do> {
    Some(Do::Over { stopped, left })
}

#[test]
fn a_command_runs_while_the_agent_says_so() {
    let t = Instant::now();
    let mut run = running(t);
    for hour in 1..4 {
        let now = t + Duration::from_secs(3600 * hour);
        assert_eq!(run.step(Some(InBox::Empty), false, now), None);
    }
    assert!(!run.holds_messages());
}

/// The app's Stop: the text that came back is taken out, then it is over.
#[test]
fn the_apps_stop_clears_the_box() {
    let t = Instant::now();
    let mut run = running(t);
    run.escape(true, t);
    assert!(run.holds_messages());
    assert_eq!(run.step(Some(InBox::Empty), false, t + ms(100)), None);
    run.on_screen(false, t + ms(150));
    assert_eq!(run.step(Some(shell(TEXT)), false, t + ms(200)), None);
    let at = t + STOPPED;
    let press = |keys| Some(Do::Press(keys));
    assert_eq!(run.step(Some(shell(TEXT)), false, at), press(b"\x15"));
    assert!(run.holds_messages());
    assert_eq!(
        run.step(Some(shell("!")), false, at + ms(200)),
        press(BACKSPACE)
    );
    let end = run.step(Some(InBox::Empty), false, at + ms(400));
    assert_eq!(end, over(true, false));
}

/// An Escape at the terminal leaves the text to who pressed it, and so does the
/// app's Stop once somebody typed.
#[test]
fn a_text_that_is_somebodys_stays() {
    let t = Instant::now();
    for typed in [false, true] {
        let mut run = running(t);
        run.escape(typed, t);
        if typed {
            run.typed();
        }
        run.on_screen(false, t + ms(150));
        assert_eq!(
            run.step(Some(shell(TEXT)), false, t + STOPPED),
            over(true, true)
        );
    }
    // Typed while it is cleared.
    let mut run = running(t);
    run.escape(true, t);
    run.on_screen(false, t + ms(150));
    assert!(run.step(Some(shell(TEXT)), false, t + STOPPED).is_some());
    run.typed();
    let end = run.step(Some(shell("!")), false, t + STOPPED + ms(200));
    assert_eq!(end, over(true, true));
}

/// What came back is all the command's, whatever the agent made of it, as long as
/// nothing else went to it: what waited there comes back too, and is somebody's.
#[test]
fn a_stop_takes_out_what_is_only_the_commands() {
    let t = Instant::now();
    for (message, key) in [(false, false), (true, false), (false, true)] {
        let mut run = running(t);
        if message {
            run.message();
        }
        if key {
            run.typed();
        }
        run.escape(true, t);
        run.on_screen(false, t + ms(150));
        let step = run.step(Some(shell("![Pasted text #1]")), false, t + GONE);
        let expected = match message || key {
            true => over(true, true),
            false => Some(Do::Press(b"\x15")),
        };
        assert_eq!(step, expected, "{message} {key}");
        // The very text is the command's.
        let mut run = running(t);
        run.message();
        run.escape(true, t);
        run.on_screen(false, t + ms(150));
        let step = run.step(Some(shell(TEXT)), false, t + STOPPED);
        assert_eq!(step, Some(Do::Press(b"\x15")));
    }
}

/// Codex records what it began: this is only for a command that it never did.
#[test]
fn a_command_that_codex_never_began() {
    let t = Instant::now();
    let mut run = Run::new(TEXT, Provider::Codex, true, t);
    run.escape(true, t + ms(100));
    assert!(!run.holds_messages(), "nothing comes back");
    let at = t + STILL;
    assert_eq!(run.step(Some(InBox::Empty), false, at - ms(1)), None);
    assert_eq!(run.step(Some(InBox::Empty), false, at), over(true, false));
}

/// Without the text it takes longer to say that it is over: the text may still
/// come.
#[test]
fn a_stop_without_the_text() {
    let t = Instant::now();
    let mut run = running(t);
    run.escape(true, t);
    run.on_screen(false, t + ms(150));
    assert_eq!(run.step(Some(InBox::Empty), false, t + GONE - ms(1)), None);
    assert_eq!(
        run.step(Some(InBox::Empty), false, t + GONE),
        over(true, false)
    );
    // A dialog has the screen: nothing is known.
    let mut run = running(t);
    run.escape(true, t);
    run.on_screen(false, t + ms(150));
    assert_eq!(run.step(None, false, t + ms(9000)), None);
}

/// An Escape that ended nothing is forgotten.
#[test]
fn an_escape_that_ends_nothing() {
    let t = Instant::now();
    let mut run = running(t);
    run.escape(true, t);
    run.on_screen(true, t + ms(1900));
    assert_eq!(run.step(Some(InBox::Empty), false, t + ms(1999)), None);
    assert!(run.holds_messages());
    assert_eq!(run.step(Some(InBox::Empty), false, t + FORGOTTEN), None);
    assert!(!run.holds_messages());
}

/// Nobody pressed an Escape here, nothing says that it runs and nothing is
/// drawn: it is over, and done when it was recorded.
#[test]
fn a_still_screen_ends_it() {
    let t = Instant::now();
    for (recorded, wait) in [(false, STILL), (true, RECORDED)] {
        let mut run = running(t);
        let at = t + ms(700);
        run.on_screen(false, at);
        let step = |run: &mut Run, now| run.step(Some(InBox::Empty), recorded, now);
        assert_eq!(step(&mut run, at + wait - ms(1)), None);
        assert_eq!(step(&mut run, at + wait), over(!recorded, false));
        // One that never said so, but draws how long it runs.
        let mut run = Run::new(TEXT, Provider::Claude, true, t);
        for second in 1..20 {
            let now = t + Duration::from_secs(second);
            run.on_screen(false, now);
            assert_eq!(step(&mut run, now + ms(900)), None);
        }
    }
}
