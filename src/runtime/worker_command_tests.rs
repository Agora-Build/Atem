//! The commands typed from the chat, one step at a time on a made-up clock:
//! what a menu is and how it ends, what became of a command, the messages
//! that wait for that, and how a menu is closed.
use super::*;
use crate::chat::adapter::{AgentEvent, LogItem};

fn ms(n: u64) -> Duration {
    Duration::from_millis(n)
}

/// The box was seen, empty, and `/x` was typed and written at `t`.
fn typed(t: Instant) -> Commands {
    let mut c = Commands::default();
    c.on_screen(Some(""), t);
    c.typed(1, "r1".into(), "/x one".into(), 5);
    assert!(c.written(1, t));
    assert!(!c.written(2, t), "another write's answer");
    c
}

/// A menu that opened at `t` and was told.
fn menu(t: Instant) -> Commands {
    let mut c = typed(t);
    c.on_screen(None, t);
    assert!(c.looked(t + DRAWN, false, None).expect("opened").ran);
    assert!(c.menu(t + DRAWN, false));
    c
}

fn ran(c: &mut Commands, at: Instant) -> Option<bool> {
    c.looked(at, false, None).map(|l| l.ran)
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
    let mut c = typed(t);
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
    let mut c = typed(t);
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
    c.typed(1, "r1".into(), "/x".into(), 5);
    c.written(1, t);
    c.on_screen(None, t + ms(10));
    assert!(c.waits(t + ms(1000), false));
    assert_eq!(ran(&mut c, t + LOOK), Some(true), "nothing says otherwise");
    assert!(!c.menu(t + ms(60_000), false));
    assert!(!c.waits(t + ms(60_000), false));
}

/// The watch ends once the box stood for 2 s, whether the agent works or not:
/// a view opened at the terminal later is no menu, and an interrupt stops the
/// turn. What waits in Claude's queue keeps it, until that is empty.
#[test]
fn the_watch_ends_when_the_box_stands() {
    let t = Instant::now();
    let watches = |c: &mut Commands, t: Instant| {
        c.on_screen(None, t);
        let menu = c.menu(t + DRAWN, false);
        c.on_screen(Some(""), t + DRAWN);
        menu
    };
    let looked = || {
        let mut c = typed(t);
        assert_eq!(ran(&mut c, t + LOOK), Some(true));
        c.rest(t + LOOK);
        c
    };
    let at = |n: u64| t + LOOK + ms(n);
    let mut c = looked();
    c.rest(at(1999));
    assert!(watches(&mut c, at(1999)), "not yet");
    let mut c = looked();
    c.rest(at(2000));
    assert!(!watches(&mut c, at(8000)));
    let queue = |waits| [LogItem::Queued { waits }];
    let mut c = looked();
    c.read(&[], &queue(true));
    c.read(&[], &queue(true));
    c.read(&[], &queue(false));
    c.rest(at(60_000));
    assert!(watches(&mut c, at(60_000)), "one still waits");
    c.read(&[], &queue(false));
    c.rest(at(61_000));
    c.rest(at(63_000));
    assert!(!watches(&mut c, at(63_000)));
}

/// A command whose write failed leaves the watch as it was before it.
#[test]
fn a_command_that_was_not_written_is_not_watched() {
    let t = Instant::now();
    let mut c = Commands::default();
    c.on_screen(Some(""), t);
    c.typed(1, "r1".into(), "/x".into(), 5);
    c.not_written(1);
    c.on_screen(None, t);
    assert!(!c.menu(t + ms(5000), false));
    let mut c = typed(t);
    assert_eq!(ran(&mut c, t + LOOK), Some(true));
    c.typed(2, "r2".into(), "/y".into(), 6);
    c.not_written(2);
    c.on_screen(None, t + LOOK);
    assert!(c.menu(t + LOOK + DRAWN, false), "the one before it");
}

/// The turn of a prompt pasted just before the command isn't the command's:
/// nothing is decided while the box holds the command, and its menu is told.
#[test]
fn another_prompts_turn_decides_nothing() {
    let t = Instant::now();
    let turn = LogItem::TurnStarted {
        turn_id: "t".into(),
        by_user: true,
    };
    let mut c = typed(t);
    c.on_screen(Some("/x one"), t);
    c.read(&[], &[turn.clone(), LogItem::CommandEnded]);
    assert_eq!(ran(&mut c, t + ms(100)), None);
    c.on_screen(None, t + ms(200));
    assert!(c.menu(t + ms(200) + DRAWN, false));
    // Nor with the command not drawn yet.
    let mut c = typed(t);
    c.read(&[], &[turn]);
    assert_eq!(ran(&mut c, t), None);
    c.on_screen(Some("/x one"), t + ms(50));
    assert_eq!(ran(&mut c, t + LOOK), Some(false));
}

/// What hides the box in the turn a command started is no menu; one typed
/// before it may still open its own.
#[test]
fn a_command_that_starts_a_turn_opens_no_menu() {
    let t = Instant::now();
    let mut c = typed(t);
    c.read(&[hook("/x  one")], &[]);
    assert_eq!(ran(&mut c, t), Some(true));
    c.on_screen(None, t);
    assert!(!c.menu(t + ms(1000), false));
    let mut c = typed(t);
    assert_eq!(ran(&mut c, t + LOOK), Some(true));
    c.typed(2, "r2".into(), "/y".into(), 7);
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
    for (events, log) in [
        (vec![hook("/x one")], vec![]),
        (vec![session], vec![]),
        (vec![], vec![user("/x one")]),
        (vec![], vec![LogItem::CommandEnded]),
    ] {
        let mut c = typed(t);
        assert_eq!(ran(&mut c, t + ms(100)), None);
        c.read(&events, &log);
        assert_eq!(ran(&mut c, t + ms(100)), Some(true), "{events:?} {log:?}");
        assert_eq!(ran(&mut c, t + ms(5000)), None, "told once");
    }
    // Another prompt's records, or the running turn's, say nothing: it is
    // queued, or it printed, when the box is empty at the end of the look.
    let mut c = typed(t);
    c.read(&[hook("go")], &[user("go")]);
    assert_eq!(ran(&mut c, t + LOOK - ms(1)), None);
    assert_eq!(ran(&mut c, t + LOOK), Some(true));
    // One whose agent exited (`/exit`).
    let mut c = typed(t);
    c.on_screen(Some("/x one"), t);
    c.exited();
    assert_eq!(ran(&mut c, t), Some(true));
    // One whose write failed is answered as that.
    let mut c = Commands::default();
    c.typed(1, "r1".into(), "/x".into(), 5);
    c.not_written(1);
    assert!(!c.waits(t, false));
}

/// Claude says so in its records, with an empty box; Codex leaves the command
/// in its box.
#[test]
fn an_unknown_command_is_told_apart() {
    let t = Instant::now();
    let unknown = |name: &str| LogItem::UnknownCommand { name: name.into() };
    let mut c = typed(t);
    c.read(&[], &[unknown("y")]);
    assert_eq!(ran(&mut c, t), None, "another one, queued before");
    c.read(&[], &[unknown("x")]);
    let looked = c.looked(t, false, None).expect("told");
    assert_eq!((looked.ran, looked.left), (false, false));
    let mut c = Commands::default();
    c.typed(1, "r1".into(), "/x.".into(), 5);
    c.written(1, t);
    c.read(&[], &[unknown("x")]);
    assert_eq!(ran(&mut c, t), Some(false), "the sentence's point");
    let mut c = typed(t);
    c.on_screen(Some("/x one"), t + ms(100));
    assert!(
        c.looked(t + LOOK - ms(1), false, None).is_none(),
        "it may take it yet"
    );
    let looked = c.looked(t + LOOK, false, None).expect("told");
    assert_eq!((looked.ran, looked.left), (false, true));
    assert_eq!(looked.look.answers(), Some(1));
    // As far as the box shows it; not the box's own hint.
    for (input, left) in [("/x o", true), ("Ask Codex to do anything", false)] {
        let mut c = typed(t);
        c.on_screen(Some(input), t);
        assert_eq!(
            c.looked(t + LOOK, false, None).unwrap().left,
            left,
            "{input}"
        );
    }
}

/// Agreed point 8: messages wait for the look, in their order, and one for
/// the time in which a box that is gone may be half a frame.
#[test]
fn messages_wait_until_it_is_known_what_the_command_did() {
    let t = Instant::now();
    let message = |epoch| BrokerMsg::SetInputEpoch { epoch };
    let mut c = typed(t);
    assert!(c.waits(t, false));
    c.wait(message(1), 4);
    c.wait(message(2), 5);
    assert_eq!(c.next_waiting(t + ms(100), false), None);
    c.on_screen(None, t + ms(1950));
    assert_eq!(ran(&mut c, t + LOOK), Some(true));
    assert_eq!(c.next_waiting(t + LOOK, false), None);
    assert_eq!(c.next_waiting(t + ms(2100), false), Some((message(1), 4)));
    assert!(c.waits(t + ms(2100), false), "behind the one that waits");
    assert_eq!(c.next_waiting(t + ms(2100), false), Some((message(2), 5)));
    assert!(!c.waits(t + ms(2100), false));
}

/// A broker that is gone asked for nothing any more; its command's look ends
/// all the same, also when the write is done only then. The next broker's
/// writes have numbers of their own.
#[test]
fn a_look_ends_without_its_broker() {
    let t = Instant::now();
    let mut c = Commands::default();
    c.on_screen(Some(""), t);
    c.typed(1, "r1".into(), "/x".into(), 5);
    c.wait(BrokerMsg::SetInputEpoch { epoch: 1 }, 0);
    c.broker_gone();
    assert!(c.written(1, t));
    assert!(!c.written(1, t + ms(10)), "the next broker's");
    c.not_written(1);
    let looked = c.looked(t + LOOK, false, None).expect("over");
    assert!(looked.ran);
    assert_eq!(looked.look.answers(), None);
    assert!(!c.waits(t + LOOK, false));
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
    c.typed(2, "r2".into(), "/y".into(), 9);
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

/// `!ls -l` was typed and written at `t`, the box still empty.
fn shell(t: Instant) -> Commands {
    let mut c = Commands::default();
    c.on_screen(Some(""), t);
    c.typed(1, "r1".into(), "!ls -l".into(), 5);
    assert!(c.written(1, t));
    c
}

/// What is known of a `!` command while the box holds `seen`.
fn bang(c: &mut Commands, at: Instant, seen: Option<InBox>) -> Option<bool> {
    c.looked(at, false, seen.as_ref()).map(|l| l.ran)
}

fn stands(text: &str) -> Option<InBox> {
    Some(InBox::Shell(text.into()))
}

fn wrote(text: &str) -> LogItem {
    LogItem::Shell {
        id: "u".into(),
        turn_id: "t".into(),
        text: text.into(),
        created_at_ms: 6,
    }
}

fn begins(by_user: bool) -> LogItem {
    LogItem::TurnStarted {
        turn_id: "t".into(),
        by_user,
    }
}

/// A `!` command ran once the agent says that it works, began a turn or wrote
/// the command down; else when the box is empty after 2 s.
#[test]
fn a_shell_command_that_was_taken() {
    let t = Instant::now();
    let empty = || Some(InBox::Empty);
    let mut c = shell(t);
    c.works(t);
    assert_eq!(
        bang(&mut c, t + ms(100), empty()),
        None,
        "it said so before"
    );
    c.works(t + ms(150));
    assert_eq!(bang(&mut c, t + ms(150), empty()), Some(true));
    // Somebody typed right behind it: what works is the command.
    let mut c = shell(t);
    c.on_screen(None, t + ms(20));
    assert_eq!(bang(&mut c, t + ms(20), Some(InBox::Other)), None);
    c.works(t + ms(30));
    assert_eq!(bang(&mut c, t + ms(30), Some(InBox::Other)), Some(true));
    // The record comes first, whatever the box shows yet.
    for item in [begins(false), wrote("! ls -l")] {
        for seen in [empty(), stands("ls-l"), None] {
            let mut c = shell(t);
            c.on_screen(Some("ls -l"), t + ms(20));
            c.read(&[], std::slice::from_ref(&item));
            assert_eq!(bang(&mut c, t + ms(50), seen), Some(true));
        }
    }
    let mut c = shell(t);
    c.read(&[], &[wrote("!ls"), begins(true), user("!ls")]);
    assert_eq!(bang(&mut c, t + LOOK - ms(1), empty()), None);
    assert_eq!(bang(&mut c, t + LOOK, empty()), Some(true));
}

/// A message with its text is no command that ran: the agent took it for one. One
/// from before it was typed is another.
#[test]
fn a_shell_command_that_went_as_a_message() {
    let t = Instant::now();
    let mut c = shell(t);
    c.read(&[], &[begins(true), user("!ls -l")]);
    assert_eq!(bang(&mut c, t, Some(InBox::Empty)), Some(false));
    let mut c = shell(t);
    let mut earlier = user("!ls -l");
    if let LogItem::UserMessage { created_at_ms, .. } = &mut earlier {
        *created_at_ms = 4;
    }
    c.read(&[], &[earlier]);
    assert_eq!(bang(&mut c, t + LOOK, Some(InBox::Empty)), Some(true));
}

/// It opens no menu: a box that is gone while it runs means something else, and
/// nothing is known until it is back.
#[test]
fn a_shell_command_opens_no_menu() {
    let t = Instant::now();
    let mut c = shell(t);
    c.on_screen(None, t + ms(50));
    assert!(!c.menu(t + ms(1000), false));
    assert_eq!(bang(&mut c, t + LOOK, None), None);
    assert!(c.waits(t + LOOK, false));
    assert_eq!(bang(&mut c, t + ms(3000), Some(InBox::Empty)), Some(true));
}

/// Whatever stands in the box after the look, it isn't a command that ran: also
/// another text, and a hint that isn't one. An agent that drew nothing since may
/// still take it.
#[test]
fn a_shell_command_that_was_left() {
    let t = Instant::now();
    for seen in [
        stands("ls-l"),
        stands(""),
        stands("!ls"),
        Some(InBox::Other),
    ] {
        let mut c = shell(t);
        c.on_screen(Some("ls -l"), t + ms(50));
        if seen != Some(InBox::Other) {
            c.works(t + ms(60));
        }
        assert!(c.waits(t + ms(100), false), "messages wait");
        assert_eq!(bang(&mut c, t + LOOK - ms(1), seen.clone()), None);
        assert_eq!(bang(&mut c, t + LOOK, seen.clone()), Some(false));
        let mut c = shell(t);
        assert_eq!(bang(&mut c, t + HANGS - ms(1), seen.clone()), None);
        assert_eq!(bang(&mut c, t + HANGS, seen), Some(false));
    }
}

/// Of one whose agent is gone only its record tells.
#[test]
fn an_exit_says_nothing_of_a_shell_command() {
    let t = Instant::now();
    let mut c = shell(t);
    c.exited();
    assert_eq!(bang(&mut c, t + LOOK, None), None);
    c.read(&[], &[wrote("!ls -l")]);
    assert_eq!(bang(&mut c, t + LOOK, None), Some(true));
}
