use super::*;
use crate::chat::adapter::ApprovalCard;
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
    }
}

fn user(id: &str, at: i64, prompt: &str) -> ChatMessage {
    message(id, Role::User, at, vec![text("text", prompt)])
}

fn assistant(id: &str, at: i64, parts: Vec<Part>) -> ChatMessage {
    message(id, Role::Assistant, at, parts)
}

fn same(text: &str) -> String {
    text.to_string()
}

/// The preview a controller (shown cards, tags as they are) gets.
fn controller(history: &[ChatMessage]) -> Option<LastMessage> {
    last_message(history.iter(), true, &same)
}

fn preview(markdown: &str) -> String {
    let history = [assistant("a-1", 1, vec![text("p1", markdown)])];
    controller(&history).map(|m| m.preview).unwrap_or_default()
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
/// control characters count as white space; the cut keeps 160 scalar
/// values on a scalar boundary, no ellipsis and no space at its end.
#[test]
fn a_preview_is_one_trimmed_line_of_at_most_160_scalars() {
    assert_eq!(
        preview("  Run\tthe \n\n relay\r\ntests  "),
        "Run the relay tests"
    );
    assert_eq!(preview("a\u{a0}b\u{2028}c\u{3000}d"), "a b c d");
    assert_eq!(preview("bell\u{7}and\u{1b}[0mescape"), "bell and [0mescape");
    let long = "x".repeat(200);
    assert_eq!(preview(&long), "x".repeat(160));
    // A space at the cut goes.
    let spaced = format!("{} tail", "y".repeat(159));
    assert_eq!(preview(&spaced), "y".repeat(159));
    // Combining marks and emoji count per scalar: the cut may split a
    // grapheme, never a scalar.
    let combining = format!("x{}", "e\u{301}".repeat(100));
    let cut = preview(&combining);
    assert_eq!(cut.chars().count(), 160);
    assert!(cut.ends_with('e'), "the last mark cut off its letter");
    let family = "👨‍👩‍👧".repeat(40);
    let cut = preview(&family);
    assert_eq!(cut.chars().count(), 160);
    assert_eq!(cut, "👨‍👩‍👧".repeat(32));
    let flags = format!("{}🇯🇵", "f".repeat(159));
    assert_eq!(preview(&flags), format!("{}🇯", "f".repeat(159)));
    for p in [preview(&long), preview(&family), preview(&combining)] {
        assert!(wire::is_preview(&p), "{p:?}");
    }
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

/// The newest message gives the preview, its id, role and time; a message
/// without text gives its last tool's title and summary; one with neither,
/// or whose id chat history can't name, is passed over.
#[test]
fn the_newest_message_with_text_or_tool_use_is_chosen() {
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
        (got.message_id.as_str(), got.role),
        ("a-1", MessageRole::Assistant)
    );
    assert_eq!(got.preview, "I'll run them.");
    // Tool use only: the last tool's title and summary.
    let ran = assistant(
        "a-2",
        3,
        vec![
            tool("p1", "Read", "src/main.rs"),
            tool("p2", "Bash", "echo  hi\nthere"),
        ],
    );
    let history = [prompt.clone(), said.clone(), ran];
    let got = controller(&history).unwrap();
    assert_eq!(
        (got.message_id.as_str(), got.preview.as_str()),
        ("a-2", "Bash: echo hi there")
    );
    let bare = assistant("a-3", 4, vec![tool("p1", "TodoWrite", "")]);
    assert_eq!(controller(&[bare]).unwrap().preview, "TodoWrite");
    // No text and no tool (Atem's truncation marker alone, blank text):
    // the newest that has one.
    let marker = assistant("a-4", 5, vec![text(TRUNCATED_ID, "… (truncated)")]);
    let blank = assistant("a-5", 6, vec![text("p1", "   ")]);
    let history = [prompt.clone(), said.clone(), marker, blank];
    assert_eq!(controller(&history).unwrap().message_id, "a-1");
    // An id that isn't an opaque id can't be named: passed over.
    let odd = assistant("a 6", 7, vec![text("p1", "unnamed")]);
    let history = [prompt.clone(), odd];
    assert_eq!(controller(&history).unwrap().message_id, "u-1");
    // A time before the epoch reads as 0.
    assert_eq!(controller(&[user("u-2", -5, "x")]).unwrap().at, 0);
}

/// Per viewer: an approval card only for a viewer shown cards, and only in
/// its final state; a view-only viewer gets the newest message it sees.
#[test]
fn cards_count_only_for_a_viewer_shown_them_once_final() {
    let prompt = user("u-1", 1, "Clean the build");
    let pending = assistant("approval-1", 2, vec![card("1", ApprovalCardState::Pending)]);
    let history = [prompt.clone(), pending];
    assert_eq!(controller(&history).unwrap().message_id, "u-1", "not final");
    let allowed = assistant("approval-1", 2, vec![card("1", ApprovalCardState::Allowed)]);
    let history = [prompt.clone(), allowed];
    let got = controller(&history).unwrap();
    assert_eq!(
        (got.message_id.as_str(), got.role, got.preview.as_str()),
        ("approval-1", MessageRole::Assistant, "Bash: rm -rf build")
    );
    let viewer = last_message(history.iter(), false, &same).unwrap();
    assert_eq!(viewer.message_id, "u-1", "history leaves cards out");
}

/// A prompt's framing tags are masked for a viewer without `control`, in
/// text and tool summaries alike, once Markdown's markers are gone (a tag
/// a marker split is joined, then masked).
#[test]
fn tags_are_masked_where_the_viewer_masks_them() {
    let tag = "AB12-CD34-EF56";
    let mask = |t: &str| t.replace(tag, crate::runtime::prompt_tags::PLACEHOLDER);
    let prompt = user(
        "u-1",
        1,
        &format!("[atem {tag}] Atem task 3f2a from service:svc-work\nDo it"),
    );
    let viewer = last_message(std::iter::once(&prompt), false, &mask).unwrap();
    assert_eq!(
        viewer.preview,
        "[atem ****-****-****] Atem task 3f2a from service:svc-work Do it"
    );
    let control = controller(std::slice::from_ref(&prompt)).unwrap();
    assert!(control.preview.contains(tag));
    let echoed = assistant("a-1", 2, vec![tool("p1", "Bash", &format!("echo {tag}"))]);
    let viewer = last_message(std::iter::once(&echoed), false, &mask).unwrap();
    assert_eq!(viewer.preview, "Bash: echo ****-****-****");
    // A tag a code span split, joined by removing the backticks.
    let split = assistant("a-2", 3, vec![text("p1", "AB12-`CD34`-EF56")]);
    let viewer = last_message(std::iter::once(&split), false, &mask).unwrap();
    assert_eq!(viewer.preview, "****-****-****");
}

/// The credential redactor applies to every preview: text, tool summaries,
/// a card's summary, and a secret Markdown's markers split.
#[test]
fn credentials_are_redacted_in_every_preview() {
    let key = "sk-proj-abcdef1234567890ABCDEF";
    let said = assistant("a-1", 1, vec![text("p1", &format!("the key is **{key}**"))]);
    assert_eq!(
        controller(&[said]).unwrap().preview,
        "the key is [redacted]"
    );
    let ran = assistant(
        "a-2",
        2,
        vec![tool(
            "p1",
            "Bash",
            &format!("curl -H 'Authorization: {key}'"),
        )],
    );
    let p = controller(&[ran]).unwrap().preview;
    assert!(!p.contains("abcdef1234567890"), "{p}");
    assert!(p.contains("[redacted]"), "{p}");
    let mut leaky = card("1", ApprovalCardState::Denied);
    if let Part::Approval(c) = &mut leaky {
        c.summary = format!("export KEY={key}");
    }
    let p = controller(&[assistant("approval-1", 3, vec![leaky])])
        .unwrap()
        .preview;
    assert!(!p.contains("abcdef1234567890"), "{p}");
    // Split by a code span (no part a secret alone), joined once the
    // backticks go.
    let split = assistant(
        "a-3",
        4,
        vec![text("p1", "sk-proj-abcdef`1234567890`ABCDEF")],
    );
    assert_eq!(controller(&[split]).unwrap().preview, "[redacted]");
}
