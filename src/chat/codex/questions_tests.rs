//! Codex's question view as codex-cli 0.180.0 drew it, 110 and 44 columns wide.

use super::*;
use serde_json::json;

const ABOVE: &str =
    "\n  >_ OpenAI Codex (v0.180.0)\n     ~/proj\n\n› Ask me about the drink.\n\n\n";
const KEYS: &str =
    "  tab to add notes | enter to submit answer | ←/→ to navigate questions | esc to interrupt";

const FIRST: &str = "
  Question 1/2 (2 unanswered)
  Which drink should the example use?

  › 1. Tea (Recommended)  Warm, and quick to make.
    2. Coffee             Stronger, takes longer.
    3. Water              Nothing to prepare at all, only a clean glass and a tap that works.
    4. None of the above  Optionally, add details in notes (tab)

";

const FIRST_NARROW: &str = "
  Question 1/2 (2 unanswered)
  Which drink should the example use?

  › 1. Tea (Recommended)  Warm, and quick
                          to make.
    2. Coffee             Stronger, takes
                          longer.
    3. Water              Nothing to
                          prepare at all,
                          only a clean
                          glass and a tap
                          that works.
    4. None of the above  Optionally, add
                          details in notes
                          (tab)

  tab to add notes
  enter to submit answer
  ←/→ to navigate questions
  esc to interrupt
";

const WORDS_NARROW: &str = "
  Question 2/2 (1 unanswered)
  How large should the cup be?

    1. Small              One sip.
    2. Large              A whole pot.
  › 3. None of the above  Optionally, add
                          details in notes
                          (tab)

  ────────────────────────────────────────
  › As large as a bucket,
    or larger
  ────────────────────────────────────────

  tab or esc to clear notes
  enter to submit all
";

fn input() -> Value {
    let option =
        |label: &str, description: &str| json!({"label": label, "description": description});
    json!({"questions": [
        {"id": "drink", "header": "Drink", "question": "Which drink should the example use?",
         "options": [option("Tea (Recommended)", "Warm, and quick to make."),
            option("Coffee", "Stronger, takes longer."),
            option("Water", "Nothing to prepare at all, only a clean glass and a tap that works.")]},
        {"id": "size", "header": "Size", "question": "How large should the cup be?",
         "options": [option("Small", "One sip."), option("Large", "A whole pot.")]}]})
}

fn ask() -> Ask {
    Ask::read(&input()).unwrap()
}

fn wide(view: &str) -> String {
    format!("{ABOVE}{view}{KEYS}\n\n")
}

fn answer(options: &[u32], text: Option<&str>) -> QuestionAnswer {
    QuestionAnswer {
        options: options.to_vec(),
        text: text.map(str::to_string),
    }
}

#[test]
fn a_call_is_read_and_what_no_card_shows_is_none() {
    let ask = ask();
    assert_eq!(ask.count(), 2);
    assert_eq!(ask.card[0].header, "Drink");
    assert_eq!(ask.card[0].options[1].label, "Coffee");
    assert!(ask.card.iter().all(|q| !q.multi_select));
    let without = |change: fn(&mut Value)| {
        let mut input = input();
        change(&mut input);
        Ask::read(&input).is_none()
    };
    assert!(without(|v| v["questions"][1]["options"] = Value::Null));
    assert!(without(|v| v["questions"][1]["id"] = json!("drink")));
    assert!(without(|v| v["questions"][1]["id"] = Value::Null));
    assert!(without(
        |v| v["questions"][0]["options"][1]["label"] = json!("Water")
    ));
}

#[test]
fn codex_says_what_it_got() {
    let got = |answers: Value| {
        let text = json!({"answers": answers}).to_string();
        ask().got(&Value::String(text))
    };
    let words = "user_note: As large as a bucket,\nor larger";
    assert_eq!(
        got(
            json!({"size": {"answers": ["None of the above", words]}, "drink": {"answers": ["Coffee"]}})
        ),
        Some(Got::Answers(vec![
            answer(&[1], None),
            answer(&[], Some("As large as a bucket,\nor larger")),
        ]))
    );
    // At the terminal an option may come with a note, or a question without an
    // answer. Outside Plan mode Codex goes on by itself, with nothing.
    assert_eq!(
        got(
            json!({"drink": {"answers": ["Tea (Recommended)", "user_note: with milk"]}, "size": {"answers": []}})
        ),
        Some(Got::Answers(vec![
            answer(&[0], Some("with milk")),
            answer(&[], None)
        ]))
    );
    assert_eq!(got(json!({})), Some(Got::Nobody));
    // An option may be called like the one Codex adds.
    let mut input = input();
    input["questions"][1]["options"][1]["label"] = json!("None of the above");
    let got = |answers: Value| Ask::read(&input).unwrap().got(&json!({"answers": answers}));
    let mine = json!({"answers": ["None of the above", "user_note: Mine"]});
    assert_eq!(
        got(json!({"drink": {"answers": []}, "size": mine})),
        Some(Got::Answers(vec![
            answer(&[], None),
            answer(&[], Some("Mine"))
        ]))
    );
    let option = json!({"answers": ["None of the above"]});
    assert_eq!(
        got(json!({"drink": {"answers": []}, "size": option})),
        Some(Got::Answers(vec![answer(&[], None), answer(&[1], None)]))
    );
    assert_eq!(ask().got(&json!("aborted by user")), None);
    assert!(same(&answer(&[], Some("so \n")), &answer(&[], Some("so"))));
    assert!(!same(&answer(&[1], None), &answer(&[0], None)));
}

#[test]
fn a_question_is_seen_as_codex_draws_it() {
    let wide_first = wide(FIRST);
    for screen in [wide_first.as_str(), FIRST_NARROW] {
        let view = look(screen, &ask()).unwrap();
        assert!(view.untouched(0, 2) && view.stops(), "{view:?}");
        assert!(!view.takes_words(0) && !view.untouched(1, 2));
        assert!(on_screen(screen));
    }
    // The countdown changes nothing.
    let counts = wide_first.replace("unanswered)", "unanswered) · auto-resolves in 1m 00s");
    assert!(look(&counts, &ask()).unwrap().untouched(0, 2));

    // Somebody at the terminal moved, or answered a question.
    let moved = FIRST.replace("› 1.", "  1.").replace("    2.", "  › 2.");
    assert!(!look(&wide(&moved), &ask()).unwrap().untouched(0, 2));
    let none = FIRST.replace("› 1.", "  1.");
    assert!(!look(&wide(&none), &ask()).unwrap().untouched(0, 2));
    let back = wide_first.replace("(2 unanswered)", "(1 unanswered)");
    assert!(!look(&back, &ask()).unwrap().untouched(0, 2));

    let view = look(WORDS_NARROW, &ask()).unwrap();
    assert!(view.holds(1, "As large as a bucket,\nor larger"));
    assert!(
        !view.holds(1, "As large as a bucket")
            && !view.holds(0, "As large as a bucket,\nor larger")
    );
    assert!(!view.stops() && !view.takes_words(1));
    let no_notes = WORDS_NARROW.replace("tab or esc to clear notes", "tab to add notes");
    let start = no_notes.find("  ───").unwrap();
    let end = no_notes.find("  tab to add").unwrap();
    let no_notes = format!("{}{}", &no_notes[..start], &no_notes[end..]);
    assert!(look(&no_notes, &ask()).unwrap().takes_words(1));
}

#[test]
fn long_words_are_known_by_their_end_or_their_placeholder() {
    let shows = |notes: &str| {
        let screen = WORDS_NARROW.replace("As large as a bucket,\n    or larger", notes);
        look(&screen, &ask()).unwrap()
    };
    let lines: Vec<String> = (1..=9).map(|n| format!("line {n} of the answer")).collect();
    let tail = lines[4..].join("\n    ");
    assert!(shows(&tail).holds(1, &lines.join("\n")));
    assert!(!shows(&tail).holds(1, &lines[..8].join("\n")));
    assert!(!shows("wer").holds(1, &lines.join("\n")));
    // Short lines: from the beginning of one of them.
    let short = "1\n2\n3\n4\n5\n6\n7\n18";
    assert!(shows("3\n    4\n    5\n    6\n    7\n    18").holds(1, short));
    assert!(!shows("8").holds(1, short));
    let long = "é".repeat(1001);
    assert!(shows("[Pasted Content 1001 chars]").holds(1, &long));
    assert!(!shows("[Pasted Content 1002 chars]").holds(1, &long));
}

/// Codex draws a joined emoji as one character two columns wide, and what follows
/// it there; the terminal's model has its parts side by side, the second one under
/// what follows.
#[test]
fn joined_emoji_are_known_by_their_first() {
    let shows = |notes: &str| {
        let mut parser = vt100::Parser::new(24, 80, 0);
        let mut column = 5;
        let mut drawn = String::from("  › ");
        for (text, wide) in clusters(notes) {
            drawn += &format!("\x1b[{column}G{text}");
            column += if wide { 2 } else { 1 };
        }
        parser.process(drawn.as_bytes());
        let row = parser.screen().rows(0, 80).next().unwrap();
        let shown = row.strip_prefix("  › ").unwrap().to_string();
        let screen = WORDS_NARROW.replace("As large as a bucket,\n    or larger", &shown);
        look(&screen, &ask()).unwrap()
    };
    for words in [
        "👍🏽 for me",
        "👩\u{200d}💻 at work",
        "❤\u{fe0f}\u{200d}🔥👍🏽🎉 so",
        "yes 👩\u{200d}💻",
        "🎉🎉",
    ] {
        assert!(shows(words).holds(1, words), "{words}");
    }
    assert!(!shows("👍🏽 for me").holds(1, "👍🏽 for you"));
    assert!(!shows("👍 for me").holds(1, "🎉 for me"));
}

#[test]
fn a_page_of_a_long_question_is_enough() {
    let text: Vec<String> = (1..=12)
        .map(|n| format!("Sentence {n} is part of it."))
        .collect();
    let mut input = input();
    input["questions"][0]["question"] = json!(text.join("\n"));
    let ask = Ask::read(&input).unwrap();
    let page = |lines: &[String], first: &str| {
        let question = format!("  {}", lines.join("\n  "));
        wide(FIRST)
            .replace("  Which drink should the example use?", &question)
            .replace("  Question 1/2 (2 unanswered)", first)
    };
    let first = "  Question 1/2 (2 unanswered) · page 1/2 (⌥pgup/⌥pgdn)";
    for (lines, first) in [(&text[..8], first), (&text[8..], "  page 2/2 · Q1/2")] {
        let view = look(&page(lines, first), &ask).unwrap();
        assert!(view.untouched(0, 2), "{view:?}");
    }
    // Without the pages it would be another question.
    let whole = page(&text[..8], "  Question 1/2 (2 unanswered)");
    assert_eq!(look(&whole, &ask), None);
    let other = page(&["Another one.".to_string()], first);
    assert_eq!(look(&other, &ask), None);
}

#[test]
fn some_options_may_not_fit() {
    let part = "
  Question 1/2 (2 unanswered)
  Which drink should the example use?

  › 1. Tea (Recommended)  Warm, and quick to make.
    2. Coffee             Stronger, takes longer.

  option 1/4 | tab to add notes | enter to submit answer | esc to interrupt";
    assert!(look(part, &ask()).unwrap().untouched(0, 2));
    // Unsaid, or of another number, they are another question's.
    assert_eq!(look(&part.replace("option 1/4 | ", ""), &ask()), None);
    assert_eq!(look(&part.replace("1/4", "1/5"), &ask()), None);
}

/// Whatever isn't clearly the question is none.
#[test]
fn another_screen_is_not_the_question() {
    let screen = wide(FIRST);
    let not = |from: &str, to: &str| {
        let other = screen.replace(from, to);
        assert_ne!(other, screen, "{from}");
        assert_eq!(look(&other, &ask()), None, "{to}");
    };
    not("Which drink", "Which other drink");
    not("example use?", "example use? Say it.");
    not("Coffee  ", "Cocoa   ");
    not("Question 1/2", "Question 1/3");
    not("Question 1/2", "Question 3/2");
    not(
        "esc to interrupt\n\n",
        "esc to interrupt\n\n› Ask Codex to do anything\n",
    );
    not("    3. Water", "    5. Water");
    not("  tab to add notes", "  Press enter to confirm");
    // In the conversation, the input box below it.
    let past = format!("{screen}\n› Ask Codex to do anything\n\n  none default · ~/proj\n");
    assert_eq!(look(&past, &ask()), None);
    assert!(!on_screen(&past));
    // A question that quotes one is only itself.
    let quoted = "Which drink?\nQuestion 1/2 (2 unanswered)\nWhich drink should the example use?";
    let mut input = input();
    input["questions"][0]["question"] = json!(quoted);
    let quoting = Ask::read(&input).unwrap();
    let shown = screen.replace(
        "  Which drink should the example use?",
        &format!("  {}", quoted.replace('\n', "\n  ")),
    );
    assert!(look(&shown, &quoting).unwrap().untouched(0, 2));
}

/// The second question holds the first one's lines, and its options are the same:
/// what stands on the screen may be either. It is seen, but no key goes in.
#[test]
fn a_question_that_looks_like_another_takes_no_key() {
    let mut input = input();
    let quoted = "Question 1/2 (2 unanswered)\nWhich drink should the example use?";
    input["questions"][1]["question"] = json!(quoted);
    let read = |input: &Value| Ask::read(input).unwrap();
    let options = std::mem::take(&mut input["questions"][1]["options"]);
    let second = wide(FIRST).replace(
        "  Question 1/2 (2 unanswered)",
        &format!(
            "  Question 2/2 (1 unanswered)\n  {}",
            "Question 1/2 (2 unanswered)"
        ),
    );
    // With other options it is only itself.
    input["questions"][1]["options"] = options;
    let size = second
        .replace("1. Tea (Recommended)", "1. Small            ")
        .replace("2. Coffee", "2. Large ")
        .replace("    3. Water              Nothing to prepare at all, only a clean glass and a tap that works.\n", "")
        .replace("4. None", "3. None");
    assert!(look(&size, &read(&input)).unwrap().untouched(1, 2));
    input["questions"][1]["options"] = input["questions"][0]["options"].clone();
    let view = look(&second, &read(&input)).unwrap();
    for at in [0, 1] {
        assert!(!view.untouched(at, 2) && !view.takes_words(at), "{view:?}");
    }
}

/// Codex's characters: emoji with what is joined to them, else one each.
fn clusters(text: &str) -> Vec<(String, bool)> {
    let mut clusters: Vec<(String, bool)> = Vec::new();
    for c in text.chars() {
        let joins = matches!(c, '\u{200d}' | '\u{fe0f}' | '🏽');
        match clusters.last_mut() {
            Some((last, _)) if joins || last.ends_with('\u{200d}') => last.push(c),
            _ => clusters.push((c.into(), c >= '\u{2600}')),
        }
    }
    clusters
}
