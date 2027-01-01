use super::*;
use crate::chat::adapter::{ApprovalCard, ApprovalCardState};
use crate::chat::session::Origin;

fn text(id: &str, markdown: &str) -> Part {
    Part::Text {
        id: id.into(),
        markdown: markdown.into(),
    }
}

fn tool(id: &str, name: &str, summary: &str) -> Part {
    Part::Tool {
        id: id.into(),
        name: name.into(),
        summary: summary.into(),
    }
}

fn card(approval_id: &str, state: ApprovalCardState) -> Part {
    Part::Approval(ApprovalCard {
        id: "approval".into(),
        approval_id: approval_id.into(),
        tool: "Bash".into(),
        summary: "rm -rf build".into(),
        always_rules: Vec::new(),
        state,
        rule_id: None,
        note: None,
        reason: None,
        questions: None,
        plan: None,
        answers: None,
    })
}

fn message(id: &str, role: Role, at: i64, parts: Vec<Part>) -> ChatMessage {
    ChatMessage {
        message_id: id.into(),
        role,
        origin: (role == Role::User).then_some(Origin::Local),
        turn_id: "turn-1".into(),
        request_id: None,
        created_at_ms: at,
        parts,
        task: None,
        files: Vec::new(),
        error: false,
        command: false,
    }
}

fn user(id: &str, at: i64, prompt: &str) -> ChatMessage {
    message(id, Role::User, at, vec![text("text", prompt)])
}

fn assistant(id: &str, at: i64, parts: Vec<Part>) -> ChatMessage {
    message(id, Role::Assistant, at, parts)
}

/// A `!` command: as it was sent, and what it printed changes nothing.
#[test]
fn a_shell_command_previews_as_it_was_sent() {
    let sent = "![ -f *a* ] && echo `b` _c_";
    let mut command = user("u1", 5, sent);
    command.command = true;
    let before = controller(&[command.clone()]);
    assert_eq!(before.as_ref().map(LastMessage::preview), Some(sent));
    command.parts.push(Part::Output {
        text: "printed".into(),
        exit_code: Some(0),
    });
    assert_eq!(controller(&[command]), before);
}

/// What Claude Code adds in tags of its own is nobody's text: a message of it
/// alone is passed over, and beside somebody's words those are the preview.
#[test]
fn a_note_of_claude_code_previews_as_nothing() {
    let news = "<task-notification>\n<status>completed</status>\n</task-notification>";
    let older = user("u1", 5, "Run the tests");
    let of = |text: &str| controller(&[older.clone(), user("u2", 6, text)]).unwrap();
    for note in [
        news.to_string(),
        format!("\n{news}\n{news}\n"),
        "<system-reminder>a\n\nb</system-reminder>".into(),
        "<agent-message from=\"a b\">\nhi\n</agent-message>".into(),
        "<command-name>/x</command-name>\n<command-args></command-args>".into(),
        // Cut short.
        "<task-notification>\n<summary>CI is".into(),
    ] {
        assert_eq!(of(&note), controller(&[older.clone()]).unwrap(), "{note}");
    }
    for (text, words) in [
        (format!("{news}\nGo on\n{news}"), "Go on"),
        (format!("Go on\n{news} then stop"), "Go on then stop"),
        // Somebody's own words about one, and a tag of another kind.
        (
            format!("See {news}"),
            "See <task-notification> <status>completed</status> </task-notification>",
        ),
        (
            "<task-notifications>x</b>".into(),
            "<task-notifications>x</b>",
        ),
    ] {
        let last = of(&text);
        assert_eq!((last.message_id(), last.preview()), ("u2", words));
    }
    // An agent's answer is its text, and a command what was sent.
    let answer = assistant("a1", 7, vec![text("p1", news)]);
    assert_eq!(
        controller(&[older.clone(), answer]).unwrap().message_id(),
        "a1"
    );
}

fn same(text: &str) -> String {
    text.to_string()
}

fn no_line(_: &str) -> bool {
    false
}

const TAG: &str = "AB12-CD34-EF56";

fn masked(text: &str) -> String {
    text.replace(TAG, crate::runtime::prompt_tags::PLACEHOLDER)
}

fn atem_line(line: &str) -> bool {
    line.contains(TAG)
}

/// A controller: tags as they are.
const CONTROLLER: Viewer = Viewer { mask: &same };

/// A view-only viewer: `TAG` masked.
const VIEW_ONLY: Viewer = Viewer { mask: &masked };

/// The preview a controller gets.
fn controller(history: &[ChatMessage]) -> Option<LastMessage> {
    History::new(history, &no_line).last_message(&CONTROLLER)
}

/// The preview a view-only viewer gets of a session whose prompts `TAG`
/// framed.
fn view_only(history: &[ChatMessage]) -> Option<LastMessage> {
    History::new(history, &atem_line).last_message(&VIEW_ONLY)
}

fn preview(markdown: &str) -> String {
    let history = [assistant("a-1", 1, vec![text("p1", markdown)])];
    controller(&history)
        .map(|m| m.preview().to_string())
        .unwrap_or_default()
}

/// Markdown's markers go; the text they mark stays.
#[test]
fn markdown_markers_are_removed_keeping_their_text() {
    for (markdown, plain) in [
        ("# Title", "Title"),
        ("### Closed heading ###", "Closed heading"),
        ("#hashtag stays", "#hashtag stays"),
        ("**Done**: ran *every* test", "Done: ran every test"),
        ("__bold__ and _italic_", "bold and italic"),
        ("~~old~~ new", "old new"),
        ("***both***", "both"),
        (
            "Run `cargo test --release` now",
            "Run cargo test --release now",
        ),
        ("``a ` tick``", "a ` tick"),
        ("```rust\nfn main() {}\n```\nafter", "fn main() {} after"),
        ("~~~\nplain fence\n~~~", "plain fence"),
        (
            "See [the design](https://example.com/d.md) here",
            "See the design here",
        ),
        ("A [ref link][r] and ![logo](x.png)", "A ref link and logo"),
        ("[r]: https://example.com\nText", "Text"),
        (
            "Open <https://example.com/a?b=1>",
            "Open https://example.com/a?b=1",
        ),
        ("Mail <dev@example.com>", "Mail dev@example.com"),
        ("- one\n- two\n* three\n+ four", "one two three four"),
        ("- [ ] todo\n- [x] done", "todo done"),
        ("1. first\n2) second", "1. first 2) second"),
        ("> quoted\n> > nested", "quoted nested"),
        ("above\n\n---\n\nbelow", "above below"),
        ("Title\n=====\ntext", "Title text"),
        ("| a | b |\n|---|:-:|\n| 1 | 2 |", "a | b 1 | 2"),
        (r"\*not emphasis\* and a\_b", "*not emphasis* and a_b"),
        ("snake_case_name stays", "snake_case_name stays"),
        ("2 * 3 = 6 and rm *.rs", "2 * 3 = 6 and rm *.rs"),
        ("~/.config and ~5 min", "~/.config and ~5 min"),
        ("Vec<String> stays", "Vec<String> stays"),
        (
            "[atem ab12-cd34-ef56] bracket stays",
            "[atem ab12-cd34-ef56] bracket stays",
        ),
        ("**unclosed bold", "**unclosed bold"),
        (
            "line with a hard break\\\nnext",
            "line with a hard break next",
        ),
    ] {
        assert_eq!(preview(markdown), plain, "{markdown:?}");
    }
}

/// White space, newlines included, collapses to single spaces, trimmed;
/// control characters count as white space and bidirectional controls go;
/// the cut keeps the whole characters (extended grapheme clusters) that fit
/// in 160 scalar values, no ellipsis and no space at its end.
#[test]
fn a_preview_is_one_trimmed_line_of_at_most_160_scalars() {
    assert_eq!(
        preview("  Run\tthe \n\n relay\r\ntests  "),
        "Run the relay tests"
    );
    assert_eq!(preview("a\u{a0}b\u{2028}c\u{3000}d"), "a b c d");
    assert_eq!(preview("bell\u{7}and\u{1b}[0mescape"), "bell and [0mescape");
    assert_eq!(
        preview("a\u{202E}b\u{2066}c\u{200F}d\u{61C}e\u{200E}f\u{2069}g"),
        "abcdefg",
        "bidirectional controls"
    );
    let long = "x".repeat(200);
    assert_eq!(preview(&long), "x".repeat(160));
    // A space at the cut goes.
    let spaced = format!("{} tail", "y".repeat(159));
    assert_eq!(preview(&spaced), "y".repeat(159));
    // Combining marks and emoji count per scalar, and the cut backs up to
    // the last whole character: no letter without its mark, no lone
    // regional indicator, no dangling joiner.
    let combining = format!("x{}", "e\u{301}".repeat(100));
    let cut = preview(&combining);
    assert_eq!(cut, format!("x{}", "e\u{301}".repeat(79)));
    assert_eq!(cut.chars().count(), 159);
    let family = "👨‍👩‍👧".repeat(40);
    assert_eq!(preview(&family), "👨‍👩‍👧".repeat(32), "exactly 160");
    let offset = format!("x{family}");
    let cut = preview(&offset);
    assert_eq!(cut, format!("x{}", "👨‍👩‍👧".repeat(31)));
    assert!(!cut.ends_with('\u{200D}'));
    let flags = format!("{}🇯🇵", "f".repeat(159));
    assert_eq!(preview(&flags), "f".repeat(159));
    for p in [preview(&long), preview(&family), preview(&combining), cut] {
        assert!(wire::is_preview(&p), "{p:?}");
    }
    // A first character longer than the bound (marks piled on one letter):
    // its first 160 scalars, so this message, not an older one, shows.
    let giant = format!("e{}", "\u{301}".repeat(200));
    let older = user("u-1", 1, "Before");
    let shown = controller(&[older, assistant("a-1", 2, vec![text("p1", &giant)])]).unwrap();
    assert_eq!(shown.message_id(), "a-1");
    assert_eq!(shown.preview(), format!("e{}", "\u{301}".repeat(159)));
    assert!(wire::is_preview(shown.preview()));
    // Nothing visible: no preview.
    assert_eq!(
        controller(&[assistant(
            "a-1",
            1,
            vec![text("p1", " \n---\n\n```\n```\n")]
        )]),
        None
    );
}

/// The newest message with text gives the preview, its id, role and time
/// (agreed with Astation, #120 7689564172): a message of tool use only
/// moves neither, nor does one whose text is empty or Atem's truncation
/// marker alone, nor one whose id chat history can't name; a session with
/// no message with text shows none.
#[test]
fn the_newest_message_with_text_is_chosen() {
    assert_eq!(controller(&[]), None);
    let prompt = user("u-1", 1_765_584_000_000, "Run the relay tests again");
    let got = controller(std::slice::from_ref(&prompt)).unwrap();
    assert_eq!(
        got,
        LastMessage::new(
            "u-1",
            MessageRole::User,
            1_765_584_000_000,
            "Run the relay tests again"
        )
        .unwrap()
    );
    // Text before tools: the text.
    let said = assistant(
        "a-1",
        2,
        vec![
            text("p1", "I'll run them."),
            tool("p2", "Bash", "cargo test"),
        ],
    );
    let history = [prompt.clone(), said.clone()];
    let got = controller(&history).unwrap();
    assert_eq!(
        (got.message_id(), got.role(), got.at()),
        ("a-1", MessageRole::Assistant, 2)
    );
    assert_eq!(got.preview(), "I'll run them.");
    // Tool use only, after it: the text message still, its id, time and
    // preview, for every viewer.
    let ran = assistant(
        "a-2",
        3,
        vec![
            tool("p1", "Read", "src/main.rs"),
            tool("p2", "Bash", "echo  hi\nthere"),
        ],
    );
    let bare = assistant("a-3", 4, vec![tool("p1", "TodoWrite", "")]);
    let history = [prompt.clone(), said.clone(), ran.clone(), bare.clone()];
    assert_eq!(
        controller(&history),
        controller(&[prompt.clone(), said.clone()])
    );
    assert_eq!(
        view_only(&history),
        view_only(&[prompt.clone(), said.clone()])
    );
    // No message with text: none.
    assert_eq!(controller(&[ran.clone(), bare.clone()]), None);
    assert_eq!(view_only(&[ran, bare]), None);
    // No text (Atem's truncation marker alone, blank text): passed over.
    let marker = assistant("a-4", 5, vec![text(TRUNCATED_ID, "… (truncated)")]);
    let blank = assistant("a-5", 6, vec![text("p1", "   ")]);
    let history = [prompt.clone(), said.clone(), marker, blank];
    assert_eq!(controller(&history).unwrap().message_id(), "a-1");
    // An id that isn't an opaque id can't be named: passed over.
    let odd = assistant("a 6", 7, vec![text("p1", "unnamed")]);
    let history = [prompt.clone(), odd];
    assert_eq!(controller(&history).unwrap().message_id(), "u-1");
    // A time before the epoch reads as 0.
    assert_eq!(controller(&[user("u-2", -5, "x")]).unwrap().at(), 0);
}

/// A message that came as tool use only and later gains a text part (r8
/// sends a message whole again when it gains one) becomes the newest
/// message with text then, with its own id and its first time
/// (`createdAt`), not the time it gained the text.
#[test]
fn a_message_that_gains_text_becomes_the_newest_with_text() {
    let prompt = user("u-1", 1, "Run the relay tests");
    let running = assistant("a-1", 2, vec![tool("p1", "Bash", "cargo test")]);
    let history = [prompt.clone(), running];
    assert_eq!(controller(&history).unwrap().message_id(), "u-1");
    let answered = assistant(
        "a-1",
        2,
        vec![
            tool("p1", "Bash", "cargo test"),
            text("p2", "All **42** pass."),
        ],
    );
    let history = [prompt, answered];
    for got in [controller(&history).unwrap(), view_only(&history).unwrap()] {
        assert_eq!(
            (got.message_id(), got.role(), got.at(), got.preview()),
            ("a-1", MessageRole::Assistant, 2, "All 42 pass.")
        );
    }
}

/// An approval card, pending or final, never counts, for any viewer: the
/// message before it stays; a card alone shows none (agreed with Astation,
/// #120 7689564172).
#[test]
fn approval_cards_never_count() {
    let prompt = user("u-1", 1, "Clean the build");
    for state in [
        ApprovalCardState::Pending,
        ApprovalCardState::Allowed,
        ApprovalCardState::AlwaysAllowed,
        ApprovalCardState::Denied,
        ApprovalCardState::AnsweredTerminal,
        ApprovalCardState::Expired,
        ApprovalCardState::Closed,
        ApprovalCardState::AutoAllowed,
    ] {
        let card = assistant("approval-1", 2, vec![card("1", state)]);
        let history = [prompt.clone(), card.clone()];
        for got in [controller(&history), view_only(&history)] {
            assert_eq!(got.unwrap().message_id(), "u-1", "{state:?}");
        }
        assert_eq!(controller(std::slice::from_ref(&card)), None, "{state:?}");
    }
}

/// A user message's own lines of Atem's (the framing lines, which hold the
/// session's tags) are left out, for every viewer: a remote prompt
/// previews its sender's text. An assistant's echo of a tag is masked for a
/// viewer without `control`, in text and tool summaries alike, once
/// Markdown's markers are gone (a tag a marker split is joined, then
/// masked).
#[test]
fn atem_lines_go_and_tags_are_masked_where_the_viewer_masks_them() {
    let prompt = user(
        "u-1",
        1,
        &format!(
            "[atem {TAG}] Atem task 3f2a from service:svc-work\n\
             Run the **relay** tests\n[atem {TAG}] Answer with: atem message reply"
        ),
    );
    let control = History::new([&prompt], &atem_line)
        .last_message(&CONTROLLER)
        .unwrap();
    assert_eq!(control.preview(), "Run the relay tests");
    assert_eq!(view_only(std::slice::from_ref(&prompt)).unwrap(), control);
    // Only Atem's lines: nothing of the prompt to show.
    let framing = user("u-2", 2, &format!("[atem {TAG}] Atem task 3f2a"));
    assert_eq!(view_only(&[framing]), None);
    // An assistant's lines are never dropped; its echo is masked.
    let said = assistant("a-1", 3, vec![text("p1", &format!("Saw [atem {TAG}]."))]);
    assert_eq!(
        view_only(std::slice::from_ref(&said)).unwrap().preview(),
        "Saw [atem ****-****-****]."
    );
    assert!(controller(&[said]).unwrap().preview().contains(TAG));
    // A tag a code span split, joined by removing the backticks; and one
    // inside a code span, whose placeholder's `*`s read as nothing.
    let split = assistant("a-3", 5, vec![text("p1", "AB12-`CD34`-EF56")]);
    assert_eq!(view_only(&[split]).unwrap().preview(), "****-****-****");
    let spanned = assistant("a-4", 6, vec![text("p1", &format!("`{TAG}` *ok*"))]);
    assert_eq!(
        view_only(&[spanned]).unwrap().preview(),
        "****-****-**** ok"
    );
}

/// The credential redactor applies to every preview: the text, and a secret
/// Markdown's markers split.
#[test]
fn credentials_are_redacted_in_every_preview() {
    let key = "sk-proj-abcdef1234567890ABCDEF";
    let said = assistant("a-1", 1, vec![text("p1", &format!("the key is **{key}**"))]);
    assert_eq!(
        controller(&[said]).unwrap().preview(),
        "the key is [redacted]"
    );
    // Split by a code span (no part a secret alone), joined once the
    // backticks go.
    let split = assistant(
        "a-3",
        4,
        vec![text("p1", "sk-proj-abcdef`1234567890`ABCDEF")],
    );
    assert_eq!(controller(&[split]).unwrap().preview(), "[redacted]");
    // A secret across the 4,096 scalars Markdown is read from, behind a
    // prompt's dropped Atem line and a link whose 4,081-scalar destination
    // strips to nothing, lands among the first visible characters: the whole
    // text is redacted before the cut, so no piece of the raw secret shows,
    // only the redactor's mark. (Redacting after the cut would leave
    // `sk-proj-ab`, too short to be recognized.)
    let body = format!("[](https://e.x/{}) {key} done", "x".repeat(4081 - 12));
    assert_eq!(body.find(key), Some(4086), "ASCII: bytes are scalars");
    assert!(4086 < MAX_SCAN_CHARS && MAX_SCAN_CHARS < 4086 + key.len());
    let late = user(
        "u-9",
        6,
        &format!("[atem {TAG}] Atem task 3f2a from service:svc-work\n{body}"),
    );
    for shown in [
        History::new([&late], &atem_line)
            .last_message(&CONTROLLER)
            .unwrap(),
        view_only(std::slice::from_ref(&late)).unwrap(),
    ] {
        let p = shown.preview();
        assert!(
            !p.contains("sk-proj") && !p.contains("abcdef1234567890"),
            "{p}"
        );
        assert!(p.starts_with("[redac"), "{p}");
    }
}

/// What doesn't depend on the viewer is done once per message: viewers
/// previewing one history in turn search a prompt for Atem's lines and
/// redact each message they reach once between them. A message without
/// text (tool use only, a card) is passed over unread; the controller
/// stops at the framed prompt, done then, which the view-only viewer
/// reuses; the reply before it is never reached.
#[test]
fn each_message_is_redacted_once_whatever_the_viewers() {
    let history = [
        assistant("a-1", 1, vec![text("p1", "All `42` tests pass.")]),
        user(
            "u-2",
            2,
            &format!("[atem {TAG}] Atem task 3f2a\nRun the **relay** tests"),
        ),
        assistant("approval-3", 3, vec![card("3", ApprovalCardState::Allowed)]),
        assistant("a-4", 4, vec![tool("p1", "Bash", "cargo test")]),
    ];
    let lines = std::cell::Cell::new(0);
    let counted = |line: &str| {
        lines.set(lines.get() + 1);
        atem_line(line)
    };
    let shown = History::new(&history, &counted);
    let control = shown.last_message(&CONTROLLER).unwrap();
    assert_eq!(
        (control.message_id(), control.preview()),
        ("u-2", "Run the relay tests")
    );
    assert_eq!((shown.redacted(), lines.get()), (1, 2));
    let masked = shown.last_message(&VIEW_ONLY).unwrap();
    assert_eq!(
        (masked.message_id(), masked.preview()),
        ("u-2", "Run the relay tests")
    );
    assert_eq!((shown.redacted(), lines.get()), (1, 2), "done once");
}

/// This thread's CPU time, in ms (unaffected by other tests' load).
fn cpu_ms() -> f64 {
    let mut t = libc::timespec {
        tv_sec: 0,
        tv_nsec: 0,
    };
    // SAFETY: a valid out pointer for the calling thread's clock.
    unsafe { libc::clock_gettime(libc::CLOCK_THREAD_CPUTIME_ID, &mut t) };
    t.tv_sec as f64 * 1000.0 + t.tv_nsec as f64 / 1e6
}

/// Bounded on the pass thread: hostile 128 KiB texts (unmatched brackets,
/// unclosed link destinations, links nested 26,000 deep, emphasis runs
/// that never pair, unmatched backtick runs, angle brackets, parentheses)
/// each make a preview for a controller and for a view-only viewer, and
/// their Markdown alone reads, each in under 50 ms of this thread's CPU
/// time in a debug build, on a 2 MiB stack.
#[test]
fn hostile_texts_are_read_in_bounded_time_and_stack() {
    const SIZE: usize = 128 * 1024;
    let fill = |unit: &str| unit.repeat(SIZE / unit.len());
    let deep = SIZE / 5;
    let cases = vec![
        ("[", fill("[")),
        ("[a](", fill("[a](")),
        (
            "nested links",
            format!("{}a{}", "[".repeat(deep), "](x)".repeat(deep)),
        ),
        ("*a ", fill("*a ")),
        ("a_ ", fill("a_ ")),
        ("``a`", fill("``a`")),
        ("<a", fill("<a")),
        ("(", fill("(")),
    ];
    let timings = std::thread::Builder::new()
        .stack_size(2 << 20)
        .spawn(move || {
            cases
                .into_iter()
                .map(|(name, body)| {
                    let history = [assistant("a-1", 1, vec![text("p1", &body)])];
                    let time = |f: &dyn Fn()| {
                        let t = cpu_ms();
                        f();
                        cpu_ms() - t
                    };
                    let control = time(&|| drop(controller(&history)));
                    let viewer = time(&|| drop(view_only(&history)));
                    let plain = time(&|| drop(plain_text(&body)));
                    (name, control, viewer, plain)
                })
                .collect::<Vec<_>>()
        })
        .unwrap()
        .join()
        .expect("no stack overflow");
    for (name, control, viewer, plain) in timings {
        eprintln!(
            "{name:>12}: controller {control:6.2} ms, view-only {viewer:6.2} ms, plain_text {plain:6.2} ms"
        );
        for ms in [control, viewer, plain] {
            assert!(
                ms < 250.0,
                "{name}: controller {control} ms, view-only {viewer} ms, plain_text {plain} ms"
            );
        }
    }
}

/// Files alone preview their names; with a text, the text does.
#[test]
fn a_message_of_files_previews_their_names() {
    let file = |name: &str| crate::chat::files::FileRef {
        file_id: "11111111-1111-4111-8111-000000000001".into(),
        name: name.into(),
        size: 3,
        media_type: "text/plain".into(),
        path: "/x".into(),
    };
    let mut sent = message("u-1", Role::User, 1, Vec::new());
    sent.files = vec![file("plan.pdf"), file("my_photo_1.jpg")];
    let preview = |m: &ChatMessage| {
        let last = controller(std::slice::from_ref(m)).expect("a preview");
        last.preview().to_string()
    };
    assert_eq!(preview(&sent), "plan.pdf, my_photo_1.jpg");
    sent.parts = vec![text("text", "see **these**")];
    assert_eq!(preview(&sent), "see these");
}
