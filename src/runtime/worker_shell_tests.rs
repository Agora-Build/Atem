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
}

/// A key at a time, each once what the one before did is drawn.
#[test]
fn a_command_is_taken_out_of_the_box() {
    for (program, all) in [
        (Provider::Claude, &b"\x15"[..]),
        (Provider::Codex, b"\x05\x15"),
    ] {
        let t = Instant::now();
        let mut clear = Clear::new(TEXT, program, t);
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
        Some(InBox::Other),
        Some(shell("!sleep 23.72; echo out; ls")),
        Some(shell("!sleep")),
        None,
    ] {
        let mut clear = Clear::new(TEXT, Provider::Claude, t);
        assert_eq!(clear.step(held.as_ref(), t), None);
        assert_eq!(clear.step(held.as_ref(), t + KEY - ms(1)), None);
        assert_eq!(clear.step(held.as_ref(), t + KEY), left);
    }
    let mut clear = Clear::new(TEXT, Provider::Claude, t);
    clear.typed();
    assert_eq!(clear.step(Some(&shell(TEXT)), t), left);
    // The key does nothing.
    let mut clear = Clear::new(TEXT, Provider::Claude, t);
    clear.step(Some(&shell(TEXT)), t);
    assert_eq!(clear.step(Some(&shell(TEXT)), t + KEY), left);
    // It comes back again and again.
    let mut clear = Clear::new(TEXT, Provider::Claude, t);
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

/// A command that runs since `t`, and says so.
fn running(t: Instant) -> Run {
    let mut run = Run::new(TEXT, t);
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
        let mut run = Run::new(TEXT, t);
        for second in 1..20 {
            let now = t + Duration::from_secs(second);
            run.on_screen(false, now);
            assert_eq!(step(&mut run, now + ms(900)), None);
        }
    }
}
