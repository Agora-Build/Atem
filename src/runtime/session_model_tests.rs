use super::*;

fn names(list: &[&str]) -> Vec<String> {
    list.iter().map(|s| s.to_string()).collect()
}

fn text(markdown: &str) -> LogItem {
    LogItem::AssistantPart {
        message_id: "m".into(),
        part: Part::Text {
            id: "p".into(),
            markdown: markdown.into(),
        },
        turn_id: "t".into(),
        created_at_ms: 0,
        error: false,
    }
}

#[test]
fn only_a_claude_session_with_two_or_more_models_offers_them() {
    let two = names(&["sonnet", "opus[1m]"]);
    assert_eq!(switchable("claude", &two), two);
    assert!(switchable("claude", &names(&["sonnet"])).is_empty());
    assert!(switchable("claude", &[]).is_empty());
    // Codex's `/model` takes no name yet.
    assert!(switchable("codex", &two).is_empty());
}

#[test]
fn a_switch_types_the_model_command() {
    assert_eq!(keys("opus[1m]"), "/model opus[1m]");
}

#[test]
fn a_switch_is_refused_for_an_unlisted_name_then_a_busy_agent() {
    let offered = names(&["sonnet", "opus"]);
    assert_eq!(refusal(&offered, "opus", false), None);
    assert_eq!(refusal(&offered, "haiku", false), Some(NOT_OFFERED));
    // An unlisted name says so even while the agent is busy.
    assert_eq!(refusal(&offered, "haiku", true), Some(NOT_OFFERED));
    assert_eq!(refusal(&offered, "opus", true), Some(BUSY));
    // A session that offers none (Codex, one model) refuses every name.
    assert_eq!(refusal(&[], "opus", false), Some(NOT_OFFERED));
}

#[test]
fn the_screen_flags_the_line_only_as_an_answer_to_input() {
    let line = format!("> hi\n  ⎿  {SIGNED_OUT_LINE}\n");
    let mut watch = SignInWatch::default();
    // Printed with no input before it (a banner, a redraw): not counted.
    assert!(!watch.screen(&line));
    watch.input();
    assert!(!watch.screen("> hi\n"), "nothing new yet");
    let twice = format!("{line}> again\n  ⎿  {SIGNED_OUT_LINE}\n");
    assert!(watch.screen(&twice), "a new answer");
    // Once per input: a redraw that drops and reprints it isn't another.
    assert!(!watch.screen("> hi\n"));
    assert!(!watch.screen(&twice));
    // The next prompt's answer is.
    watch.input();
    let thrice = format!("{twice}> more\n  ⎿  {SIGNED_OUT_LINE}\n");
    assert!(watch.screen(&thrice));
    // Near misses never match.
    let mut other = SignInWatch::default();
    other.input();
    for near in [
        "Not logged in",
        "Not logged in. Please run /login",
        "Invalid API key · Please run /login",
    ] {
        assert!(!other.screen(near), "{near}");
    }
}

#[test]
fn the_chat_sets_on_the_line_and_clears_on_any_other_answer() {
    assert_eq!(SignInWatch::chat(&text(SIGNED_OUT_LINE)), Some(true));
    assert_eq!(
        SignInWatch::chat(&text(&format!("{SIGNED_OUT_LINE}\n"))),
        Some(true)
    );
    assert_eq!(SignInWatch::chat(&text("reply 1")), Some(false));
    assert_eq!(
        SignInWatch::chat(&text(&format!("Hello. {SIGNED_OUT_LINE}"))),
        Some(false)
    );
    let tool = LogItem::AssistantPart {
        message_id: "m".into(),
        part: Part::Tool {
            id: "p".into(),
            name: "Bash".into(),
            summary: "ls".into(),
        },
        turn_id: "t".into(),
        created_at_ms: 0,
        error: false,
    };
    assert_eq!(SignInWatch::chat(&tool), Some(false));
    let prompt = LogItem::UserMessage {
        id: "u".into(),
        turn_id: "t".into(),
        text: SIGNED_OUT_LINE.into(),
        created_at_ms: 0,
    };
    assert_eq!(SignInWatch::chat(&prompt), None);
    assert_eq!(
        SignInWatch::chat(&LogItem::Backfill(Box::new(text(SIGNED_OUT_LINE)))),
        None
    );
}
