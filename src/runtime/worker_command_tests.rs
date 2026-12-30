//! The commands typed from the chat, one step at a time on a made-up clock:
//! what a menu is and how it ends, what became of a command, the messages
//! that wait for that, and how a menu is closed.
use super::*;
use crate::chat::adapter::{AgentEvent, LogItem};

fn ms(n: u64) -> Duration {
    Duration::from_millis(n)
}

/// The box was seen, empty, and `/x` was typed and written at `t`.
fn typed(t: Instant, working: bool) -> Commands {
    let mut c = Commands::default();
    c.on_screen(Some(""), t);
    c.typed(1, "r1".into(), "/x one".into(), 5, working);
    assert!(c.written(1, t));
    assert!(!c.written(2, t), "another write's answer");
    c
}

/// A menu that opened at `t` and was told.
fn menu(t: Instant) -> Commands {
    let mut c = typed(t, false);
    c.on_screen(None, t);
    assert!(c.looked(t + DRAWN, false).expect("opened").ran);
    assert!(c.menu(t + DRAWN, false));
    c
}

fn ran(c: &mut Commands, at: Instant) -> Option<bool> {
    c.looked(at, false).map(|l| l.ran)
}

fn user(text: &str) -> LogItem {
    LogItem::UserMessage {
        id: "u".into(),
        turn_id: "t".into(),
        text: text.into(),
        created_at_ms: 6,
    }
}

fn hook(text: &str) -> AgentEvent {
    AgentEvent::PromptSubmitted {
        text: text.into(),
        turn_id: None,
        at_ms: Some(6),
    }
}

#[test]
fn a_menu_is_the_input_box_gone_after_a_command() {
    let t = Instant::now();
    let mut c = Commands::default();
    c.on_screen(Some(""), t);
    // At the terminal: no command from the chat was typed.
    c.on_screen(None, t);
    assert!(!c.menu(t + ms(5000), false));
    let mut c = typed(t, true);
    c.on_screen(None, t);
    assert!(!c.menu(t + DRAWN - ms(1), false), "half a frame");
    assert!(c.menu(t + DRAWN, false));
    assert!(!c.menu(t + DRAWN, true), "an approval took the screen");
    c.on_screen(Some(""), t + ms(500));
    assert!(!c.menu(t + ms(5000), false), "the box is back");
}

/// The box takes a moment to come back after an approval or a question.
#[test]
fn an_answered_approval_leaves_no_menu() {
    let t = Instant::now();
    let mut c = typed(t, true);
    c.on_screen(None, t);
    c.held(t + ms(4000));
    assert!(!c.menu(t + ms(4000) + DRAWN - ms(1), false));
    c.on_screen(Some(""), t + ms(4100));
    assert!(!c.menu(t + ms(9000), false));
}

/// An agent whose box was never seen (another version draws it another way)
/// has no menu, and its messages wait for the look only.
#[test]
fn a_box_never_seen_makes_no_menu() {
    let t = Instant::now();
    let mut c = Commands::default();
    c.on_screen(None, t);
    c.typed(1, "r1".into(), "/x".into(), 5, false);
    c.written(1, t);
    c.on_screen(None, t + ms(10));
    assert!(c.waits(t + ms(1000), false));
    assert_eq!(ran(&mut c, t + LOOK), Some(true), "nothing says otherwise");
    assert!(!c.menu(t + ms(60_000), false));
    assert!(!c.waits(t + ms(60_000), false));
}

/// The watch ends once the agent rested with its box there: a view opened at
/// the terminal later is no menu. A queued command keeps it.
#[test]
fn the_watch_ends_when_the_agent_rests() {
    let t = Instant::now();
    let watches = |mut c: Commands, t: Instant| {
        c.on_screen(None, t);
        c.menu(t + DRAWN, false)
    };
    let looked = |t: Instant| {
        let mut c = typed(t, true);
        assert_eq!(ran(&mut c, t + LOOK), Some(true));
        c
    };
    let t2 = t + LOOK;
    let mut c = looked(t);
    c.rest(t2, false);
    c.rest(t2 + RESTED, false);
    assert!(!watches(c, t2 + RESTED));
    // It works, or starts to before the time is over.
    let mut c = looked(t);
    c.rest(t2, false);
    c.rest(t2 + ms(1000), true);
    c.rest(t2 + RESTED, false);
    assert!(watches(c, t2 + RESTED));
    // The command waits in Claude's queue.
    let mut c = looked(t);
    c.on_screen(Some(crate::chat::claude::INPUT_QUEUED), t2);
    c.rest(t2, false);
    c.rest(t2 + RESTED, false);
    assert!(watches(c, t2 + RESTED));
}

/// What hides the box in the turn a command started is no menu; one typed
/// before it may still open its own.
#[test]
fn a_command_that_starts_a_turn_opens_no_menu() {
    let t = Instant::now();
    let mut c = typed(t, false);
    c.read(&[hook("/x  one")], &[]);
    assert_eq!(ran(&mut c, t), Some(true));
    c.on_screen(None, t);
    assert!(!c.menu(t + ms(1000), false));
    let mut c = typed(t, true);
    assert_eq!(ran(&mut c, t + LOOK), Some(true));
    c.typed(2, "r2".into(), "/y".into(), 7, true);
    c.written(2, t + LOOK);
    c.read(&[], &[user("/y")]);
    c.on_screen(None, t + LOOK);
    assert!(c.menu(t + LOOK + DRAWN, false));
}

#[test]
fn what_tells_that_a_command_ran() {
    let t = Instant::now();
    let session = AgentEvent::SessionStarted {
        session_id: "s".into(),
        log_path: "/x".into(),
        source: "clear".into(),
        same_log: false,
    };
    let turn = LogItem::TurnStarted {
        turn_id: "t".into(),
    };
    for (events, log) in [
        (vec![hook("/x one")], vec![]),
        (vec![session], vec![]),
        (vec![], vec![user("/x one")]),
        (vec![], vec![LogItem::CommandEnded]),
        (vec![], vec![turn.clone()]),
    ] {
        let mut c = typed(t, false);
        assert_eq!(ran(&mut c, t + ms(100)), None);
        c.read(&events, &log);
        assert_eq!(ran(&mut c, t + ms(100)), Some(true), "{events:?} {log:?}");
        assert_eq!(ran(&mut c, t + ms(5000)), None, "told once");
    }
    // Another prompt's records, or the running turn's, say nothing: it is
    // queued, or it printed, when the box is empty at the end of the look.
    let mut c = typed(t, true);
    c.read(&[hook("go")], &[user("go"), turn]);
    assert_eq!(ran(&mut c, t + LOOK - ms(1)), None);
    assert_eq!(ran(&mut c, t + LOOK), Some(true));
    // One whose agent exited (`/exit`).
    let mut c = typed(t, false);
    c.exited();
    assert_eq!(ran(&mut c, t), Some(true));
    // One whose write failed is answered as that.
    let mut c = typed(t, false);
    c.not_written(1);
    assert_eq!(ran(&mut c, t + LOOK), None);
    assert!(!c.waits(t + LOOK, false));
}

/// Claude says so in its records, with an empty box; Codex leaves the command
/// in its box.
#[test]
fn an_unknown_command_is_told_apart() {
    let t = Instant::now();
    let unknown = |name: &str| LogItem::UnknownCommand { name: name.into() };
    let mut c = typed(t, false);
    c.read(&[], &[unknown("y")]);
    assert_eq!(ran(&mut c, t), None, "another one, queued before");
    c.read(&[], &[unknown("x")]);
    let looked = c.looked(t, false).expect("told");
    assert_eq!((looked.ran, looked.left), (false, false));
    let mut c = typed(t, true);
    c.on_screen(Some("/x one"), t + ms(100));
    assert!(
        c.looked(t + LOOK - ms(1), false).is_none(),
        "it may take it yet"
    );
    let looked = c.looked(t + LOOK, false).expect("told");
    assert_eq!((looked.ran, looked.left), (false, true));
    assert_eq!(looked.look.seq, Some(1));
    // Its first line, as far as the box shows it; not the box's own hint.
    for (input, left) in [("/x o", true), ("Ask Codex to do anything", false)] {
        let mut c = typed(t, false);
        c.on_screen(Some(input), t);
        assert_eq!(c.looked(t + LOOK, false).unwrap().left, left, "{input}");
    }
}

/// From wherever the cursor is: Codex puts it at the start.
#[test]
fn the_keys_that_empty_the_input() {
    assert_eq!(clear_keys("/x one"), b"\x05\x15");
    assert_eq!(
        clear_keys("/x one\ntwo\nthree"),
        b"\x05\x15\x0b\x0b\x0b\x0b"
    );
}

/// Agreed point 8: messages wait for the look, in their order, and one for
/// the time in which a box that is gone may be half a frame.
#[test]
fn messages_wait_until_it_is_known_what_the_command_did() {
    let t = Instant::now();
    let message = |epoch| BrokerMsg::SetInputEpoch { epoch };
    let mut c = typed(t, false);
    assert!(c.waits(t, false));
    c.wait(message(1));
    c.wait(message(2));
    assert_eq!(c.next_waiting(t + ms(100), false), None);
    c.on_screen(None, t + ms(1950));
    assert_eq!(ran(&mut c, t + LOOK), Some(true));
    assert_eq!(c.next_waiting(t + LOOK, false), None);
    assert_eq!(c.next_waiting(t + ms(2100), false), Some(message(1)));
    assert!(c.waits(t + ms(2100), false), "behind the one that waits");
    assert_eq!(c.next_waiting(t + ms(2100), false), Some(message(2)));
    assert!(!c.waits(t + ms(2100), false));
    // A broker that is gone asked for nothing any more.
    let mut c = typed(t, false);
    c.wait(message(1));
    c.broker_gone();
    assert_eq!(c.looked(t + LOOK, false).unwrap().look.seq, None);
    assert_eq!(c.next_waiting(t + LOOK, false), None);
}

/// Agreed point 4: one Escape, and another only once the agent drew what that
/// one did and its box isn't back.
#[test]
fn a_menu_is_closed_one_escape_at_a_time() {
    let t = Instant::now();
    let mut c = menu(t);
    let at = |n: u64| t + ms(1000 + n);
    c.close(7, at(0));
    assert_eq!(c.close_step(at(0), false), Some(Close::Escape));
    assert_eq!(c.close_step(at(100), false), None);
    // Another request to close it is answered with it.
    c.close(8, at(150));
    assert_eq!(c.close_step(at(150), false), None);
    // The first level is closed, the second still there.
    c.on_screen(None, at(200));
    assert_eq!(c.close_step(at(999), false), None);
    assert_eq!(c.close_step(at(1000), false), Some(Close::Escape));
    c.on_screen(Some(""), at(1100));
    assert_eq!(
        c.close_step(at(1100), false),
        Some(Close::Over(vec![7, 8], true))
    );
    assert_eq!(c.close_step(at(9999), false), None);
    // Already closed at the terminal: no Escape at all.
    c.close(9, at(9999));
    assert_eq!(
        c.close_step(at(9999), false),
        Some(Close::Over(vec![9], true))
    );
}

/// An Escape the agent hasn't answered on its screen isn't followed by one:
/// two on an empty box open Claude's rewind menu.
#[test]
fn no_second_escape_while_the_agent_draws_nothing() {
    let t = Instant::now();
    let mut c = menu(t);
    let at = |n: u64| t + ms(1000 + n);
    c.close(7, at(0));
    assert_eq!(c.close_step(at(0), false), Some(Close::Escape));
    assert_eq!(c.close_step(at(2999), false), None);
    assert_eq!(
        c.close_step(at(3000), false),
        Some(Close::Over(vec![7], false))
    );
}

/// At most eight. A close that failed holds nothing any more: perhaps there
/// was no menu, and the box is drawn another way.
#[test]
fn a_menu_that_does_not_close_is_given_up() {
    let t = Instant::now();
    let mut c = menu(t);
    let mut now = t + ms(1000);
    c.close(7, now);
    let mut escapes = 0;
    let closed = loop {
        match c.close_step(now, false) {
            Some(Close::Escape) => escapes += 1,
            Some(Close::Over(seqs, closed)) => break (seqs, closed),
            None => {}
        }
        c.on_screen(None, now);
        now += ms(100);
    };
    assert_eq!((closed, escapes), ((vec![7], false), MAX_ESCAPES));
    assert!(now.duration_since(t) <= ms(1000) + CLOSING);
    assert!(!c.menu(now + ms(60_000), false));
    assert!(!c.waits(now, false));
    // Until the box is seen and another command is typed.
    c.on_screen(Some(""), now);
    c.typed(2, "r2".into(), "/y".into(), 9, false);
    c.on_screen(None, now);
    assert!(c.menu(now + DRAWN, false));
}

/// An approval over the menu is the agent's own dialog: no Escape goes in.
#[test]
fn a_menu_under_an_approval_is_not_closed() {
    let t = Instant::now();
    let mut c = menu(t);
    c.close(7, t + ms(1000));
    assert_eq!(
        c.close_step(t + ms(1000), true),
        Some(Close::Over(vec![7], false))
    );
}
