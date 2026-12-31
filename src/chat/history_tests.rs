use super::*;
use crate::chat::adapter::{ApprovalCard, ApprovalCardState};
use crate::chat::session::{Origin, Out};
use serde_json::json;

const GEN: &str = "22222222-2222-4222-8222-222222222222";
const RID: &str = "44444444-4444-4444-8444-000000000001";

fn msg(id: &str, turn: &str, role: Role, text: &str) -> ChatMessage {
    ChatMessage {
        message_id: id.into(),
        role,
        origin: (role == Role::User).then_some(Origin::Local),
        turn_id: turn.into(),
        request_id: None,
        created_at_ms: 0,
        parts: vec![Part::Text {
            id: "p1".into(),
            markdown: text.into(),
        }],
        task: None,
        files: Vec::new(),
        error: false,
        command: false,
    }
}

fn card(id: &str, turn: &str) -> ChatMessage {
    ChatMessage {
        message_id: format!("approval-{id}"),
        role: Role::Assistant,
        origin: None,
        turn_id: turn.into(),
        request_id: None,
        created_at_ms: 0,
        parts: vec![Part::Approval(ApprovalCard {
            id: "approval".into(),
            approval_id: id.into(),
            tool: "Bash".into(),
            summary: "ls".into(),
            always_rules: Vec::new(),
            state: ApprovalCardState::Pending,
            rule_id: None,
            note: None,
            reason: None,
            questions: None,
            plan: None,
            answers: None,
        })],
        task: None,
        files: Vec::new(),
        error: false,
        command: false,
    }
}

/// `n` turns of a user and an assistant message (`m-0001`, … in turns
/// `turn-1`, …), `bytes` of text each.
fn chat_of(n: usize, bytes: usize) -> ChatSession {
    let mut chat = ChatSession::new(GEN.into(), 0);
    for t in 1..=n {
        let turn = format!("turn-{t}");
        chat.put_message(msg(
            &format!("m-{:04}", 2 * t - 1),
            &turn,
            Role::User,
            &"x".repeat(bytes),
        ));
        chat.put_message(msg(
            &format!("m-{:04}", 2 * t),
            &turn,
            Role::Assistant,
            &"x".repeat(bytes),
        ));
    }
    chat
}

fn cx<'a>(attachment: &'a str, conversation: &'a str) -> Context<'a> {
    Context {
        attachment,
        conversation,
        session: "ses-aaaaaaaaaaaa",
        process_gen: GEN,
    }
}

fn to<'a>(c: Context<'a>, page_id: Option<&'a str>, control: bool) -> PageFor<'a> {
    PageFor {
        cx: c,
        page_id,
        control,
    }
}

fn data(e: &ChatEnvelope) -> Value {
    serde_json::to_value(e).unwrap()
}

/// (message ids, the history_end's data) of a page.
fn split(page: &[ChatEnvelope]) -> (Vec<String>, Value) {
    let (end, messages) = page.split_last().unwrap();
    let ids = messages
        .iter()
        .map(|m| data(m)["messageId"].as_str().unwrap().to_string())
        .collect();
    (ids, data(end))
}

fn ids(range: std::ops::RangeInclusive<usize>) -> Vec<String> {
    range.map(|i| format!("m-{i:04}")).collect()
}

#[test]
fn a_newest_page_and_its_next_pages_go_backwards_in_bounds() {
    let chat = chat_of(60, 10);
    let key = HistoryKey::random();
    let c = cx("a1", "conv-1");
    let page = page(&chat, &key, &to(c, None, true), Select::Newest, 1).unwrap();
    let (got, end) = split(&page);
    assert_eq!(got, ids(71..=120));
    assert_eq!(end["op"], "history_end");
    assert_eq!(end["sequence"], 51);
    assert!(end.get("page_id").is_none(), "the open's page has none");
    let p = &end["page"];
    assert_eq!(p["selector"], "newest");
    assert_eq!(p["count"], 50);
    let content: usize = chat.retained().skip(70).map(ChatMessage::bytes).sum();
    assert_eq!(p["content_bytes"], content);
    assert_eq!(p["end"], false);
    assert_eq!(p["coverage"], "complete");
    assert_eq!(p["oldest_retained"], "m-0001");
    assert_eq!(p["truncated"], false);
    assert_eq!(p["holes"], json!([]));
    let wire: usize = page.iter().map(wire_size).sum();
    assert_eq!(p["wire_bytes"], wire, "the sum of the page's envelopes");
    // Sequences are consecutive, the messages carry history: true.
    for (k, e) in page.iter().enumerate() {
        assert_eq!(data(e)["sequence"], 1 + k as u64);
    }
    assert_eq!(data(&page[0])["history"], true);
    let next = p["next"].as_str().unwrap().to_string();
    assert!(next.len() <= 512 && is_base64url(&next));
    let more = page_fn(
        &chat,
        &key,
        &to(c, Some("p2"), true),
        Select::Next(next),
        52,
    );
    let (got, end) = split(&more.unwrap());
    assert_eq!(got, ids(21..=70));
    assert_eq!(end["page_id"], "p2");
    assert_eq!(
        end["page"]["selector"], "newest",
        "a continuation keeps its selector"
    );
    let next = end["page"]["next"].as_str().unwrap().to_string();
    let (got, end) = split(
        &page_fn(
            &chat,
            &key,
            &to(c, Some("p3"), true),
            Select::Next(next),
            103,
        )
        .unwrap(),
    );
    assert_eq!(got, ids(1..=20));
    assert_eq!(end["page"]["end"], true);
    assert!(end["page"].get("next").is_none());
}

/// `page` under another name (the test functions shadow it).
fn page_fn(
    chat: &ChatSession,
    key: &HistoryKey,
    to: &PageFor,
    select: Select,
    first_seq: u64,
) -> Result<Vec<ChatEnvelope>, Stale> {
    super::page(chat, key, to, select, first_seq)
}

#[test]
fn pages_stop_at_the_content_and_serialized_bounds() {
    // 120 KiB messages: two fit the 256 KiB content bound.
    let chat = chat_of(3, 120 * 1024);
    let key = HistoryKey::random();
    let c = cx("a1", "conv-1");
    let (got, end) = split(&page(&chat, &key, &to(c, None, true), Select::Newest, 1).unwrap());
    assert_eq!(got.len(), 2);
    let content: usize = chat.retained().skip(4).map(ChatMessage::bytes).sum();
    assert_eq!(end["page"]["content_bytes"], content);
    assert!(content > 2 * 120 * 1024 && content <= PAGE_CONTENT_BYTES);
    // Control characters escape to 6 bytes: the serialized bound cuts.
    let mut chat = ChatSession::new(GEN.into(), 0);
    for n in 1..=40 {
        chat.put_message(msg(
            &format!("m-{n:04}"),
            "turn-1",
            Role::Assistant,
            &"\u{1}".repeat(6000),
        ));
    }
    let page = page(&chat, &key, &to(c, None, true), Select::Newest, 1).unwrap();
    let wire: usize = page.iter().map(wire_size).sum();
    assert!(wire <= PAGE_WIRE_BYTES, "{wire}");
    let (got, end) = split(&page);
    assert!(got.len() < 40 && got.len() * 6000 < PAGE_CONTENT_BYTES);
    assert_eq!(end["page"]["wire_bytes"], wire);
    // One more message would pass the bound.
    assert!(wire + 36_200 > PAGE_WIRE_BYTES, "{wire}");
}

/// designs/task-results.md §3.5: a task turn's mark counts in its
/// message's content bytes (its strings and a part's overhead) and in the
/// serialized bound, so a page of marked messages keeps both, and its
/// user messages carry their marks.
#[test]
fn task_marks_count_in_the_page_bounds() {
    use crate::chat::session::TaskMark;
    let key = HistoryKey::random();
    let c = cx("a1", "conv-1");
    // Turns of a 60 KiB user message and a 1 KiB reply: unmarked, all six
    // messages fit 256 KiB; each user message marked with a 30 KiB prompt,
    // the third one would pass it.
    let mut chat = ChatSession::new(GEN.into(), 0);
    for t in 1..=3 {
        let turn = format!("turn-{t}");
        let user = format!("m-{:04}", 2 * t - 1);
        chat.put_message(msg(&user, &turn, Role::User, &"x".repeat(60 * 1024)));
        let reply = format!("m-{:04}", 2 * t);
        chat.put_message(msg(&reply, &turn, Role::Assistant, &"x".repeat(1024)));
    }
    let unmarked: usize = chat.retained().map(ChatMessage::bytes).sum();
    assert!(unmarked <= PAGE_CONTENT_BYTES);
    for user in ["m-0001", "m-0003", "m-0005"] {
        let mark = TaskMark::of(&format!("task-{user}"), &"y".repeat(30 * 1024));
        assert!(chat.mark_task(user, mark));
    }
    let (got, end) = split(&page(&chat, &key, &to(c, None, true), Select::Newest, 1).unwrap());
    assert_eq!(
        got,
        ids(2..=6),
        "the third marked message would pass 256 KiB"
    );
    let content: usize = chat.retained().skip(1).map(ChatMessage::bytes).sum();
    assert_eq!(end["page"]["content_bytes"], content);
    assert!(content > 2 * 90 * 1024 && content <= PAGE_CONTENT_BYTES);
    let page = page_fn(&chat, &key, &to(c, None, true), Select::Newest, 1).unwrap();
    let marked: Vec<String> = page
        .iter()
        .map(data)
        .filter(|d| d.get("task").is_some())
        .map(|d| d["task"]["task_id"].as_str().unwrap().to_string())
        .collect();
    assert_eq!(marked, ["task-m-0003", "task-m-0005"]);
    // Prompts that escape to 6 bytes a character: the serialized bound cuts
    // where content alone wouldn't.
    let mut chat = ChatSession::new(GEN.into(), 0);
    for n in 1..=10 {
        let id = format!("m-{n:04}");
        chat.put_message(msg(&id, &format!("turn-{n}"), Role::User, "task"));
        chat.mark_task(
            &id,
            TaskMark {
                task_id: format!("task-{n}"),
                prompt: Some("\u{1}".repeat(25_000)),
            },
        );
    }
    let page = page_fn(&chat, &key, &to(c, None, true), Select::Newest, 1).unwrap();
    let wire: usize = page.iter().map(wire_size).sum();
    assert!(wire <= PAGE_WIRE_BYTES, "{wire}");
    let (got, end) = split(&page);
    assert!(got.len() < 10, "{}", got.len());
    assert_eq!(end["page"]["wire_bytes"], wire);
    let content: usize = chat.retained().map(ChatMessage::bytes).sum();
    assert!(
        content <= PAGE_CONTENT_BYTES,
        "all ten would fit the content bound"
    );
}

#[test]
fn a_lookup_goes_forwards_through_the_turn_at_its_first_snapshot() {
    let mut chat = ChatSession::new(GEN.into(), 0);
    let mut user = msg("t9-u", "turn-9", Role::User, "go");
    user.request_id = Some(RID.into());
    user.origin = Some(Origin::Remote);
    chat.put_message(msg("m-0000", "turn-8", Role::User, "before"));
    chat.put_message(user);
    for n in 1..=60 {
        chat.put_message(msg(&format!("t9-a-{n:04}"), "turn-9", Role::Assistant, "r"));
    }
    let key = HistoryKey::random();
    let c = cx("a1", "conv-1");
    let first = page(
        &chat,
        &key,
        &to(c, Some("p1"), true),
        Select::Request(RID.into()),
        5,
    )
    .unwrap();
    let (got, end) = split(&first);
    assert_eq!(got.len(), 50);
    assert_eq!(got[0], "t9-u");
    assert_eq!(end["page"]["selector"], "request_id");
    assert_eq!(end["page"]["coverage"], "complete");
    // Later messages of the turn arrive live, not in the lookup.
    chat.put_message(msg("t9-a-0061", "turn-9", Role::Assistant, "late"));
    let next = end["page"]["next"].as_str().unwrap().to_string();
    let (got, end) = split(
        &page(
            &chat,
            &key,
            &to(c, Some("p1-2"), true),
            Select::Next(next),
            56,
        )
        .unwrap(),
    );
    assert_eq!(got.first().unwrap(), "t9-a-0050");
    assert_eq!(got.last().unwrap(), "t9-a-0060");
    assert_eq!(end["page"]["end"], true);
    assert_eq!(end["page"]["selector"], "request_id");
    // By turn id: the same turn, nothing of another.
    let (got, _) = split(
        &page(
            &chat,
            &key,
            &to(c, Some("t"), true),
            Select::Turn("turn-8".into()),
            1,
        )
        .unwrap(),
    );
    assert_eq!(got, ["m-0000"]);
    // Nothing retained: an empty page, unavailable, not an error.
    for select in [
        Select::Turn("turn-1".into()),
        Select::Request("44444444-4444-4444-8444-000000000009".into()),
    ] {
        let (got, end) = split(&page(&chat, &key, &to(c, Some("x"), true), select, 1).unwrap());
        assert!(got.is_empty());
        assert_eq!(end["page"]["count"], 0);
        assert_eq!(end["page"]["end"], true);
        assert_eq!(end["page"]["coverage"], "unavailable");
    }
}

#[test]
fn a_next_token_is_bound_to_its_context_snapshot_and_run() {
    let mut chat = chat_of(40, 1);
    let key = HistoryKey::random();
    let c = cx("a1", "conv-1");
    let (_, end) = split(&page(&chat, &key, &to(c, None, true), Select::Newest, 1).unwrap());
    let token = end["page"]["next"].as_str().unwrap().to_string();
    let next = |chat: &ChatSession, key: &HistoryKey, c: Context, token: &str| {
        page(
            chat,
            key,
            &to(c, Some("p"), true),
            Select::Next(token.into()),
            60,
        )
    };
    assert!(next(&chat, &key, c, &token).is_ok());
    // Another attachment, conversation, session or process; another run's
    // key; an altered token.
    let other = Context {
        session: "ses-bbbbbbbbbbbb",
        ..c
    };
    let process = Context {
        process_gen: "22222222-2222-4222-8222-222222222223",
        ..c
    };
    for c2 in [cx("a2", "conv-1"), cx("a1", "conv-2"), other, process] {
        assert_eq!(next(&chat, &key, c2, &token), Err(Stale));
    }
    assert_eq!(next(&chat, &HistoryKey::random(), c, &token), Err(Stale));
    let mut altered = token.clone().into_bytes();
    altered[3] = if altered[3] == b'A' { b'B' } else { b'A' };
    assert_eq!(
        next(&chat, &key, c, &String::from_utf8(altered).unwrap()),
        Err(Stale)
    );
    assert_eq!(next(&chat, &key, c, &format!("{token}x")), Err(Stale));
    // A reload: another snapshot.
    let mut reloaded = chat_of(40, 1);
    let all: Vec<ChatMessage> = reloaded.retained().cloned().collect();
    reloaded.reload(all);
    assert_eq!(next(&reloaded, &key, c, &token), Err(Stale));
    // Its continuation point evicted.
    chat.evict(30);
    assert_eq!(next(&chat, &key, c, &token), Err(Stale));
}

#[test]
fn a_before_no_longer_retained_is_stale() {
    let mut chat = chat_of(3, 1);
    let key = HistoryKey::random();
    let c = cx("a1", "conv-1");
    let before = |chat: &ChatSession, id: &str| {
        page(
            chat,
            &key,
            &to(c, Some("p"), true),
            Select::Before(id.into()),
            1,
        )
    };
    let (got, end) = split(&before(&chat, "m-0003").unwrap());
    assert_eq!(got, ids(1..=2));
    assert_eq!(end["page"]["selector"], "before");
    chat.evict(3);
    assert_eq!(before(&chat, "m-0003"), Err(Stale));
    assert_eq!(before(&chat, "m-9999"), Err(Stale));
}

#[test]
fn coverage_shows_truncation_and_holes() {
    let mut chat = chat_of(5, 1);
    let key = HistoryKey::random();
    let c = cx("a1", "conv-1");
    chat.evict(3);
    let (got, end) = split(&page(&chat, &key, &to(c, None, true), Select::Newest, 1).unwrap());
    assert_eq!(got, ids(4..=10));
    let p = &end["page"];
    assert_eq!(
        (p["truncated"].clone(), p["oldest_retained"].clone()),
        (json!(true), json!("m-0004"))
    );
    assert_eq!(p["coverage"], "partial");
    // turn-2 lost m-0003: partial; turn-3 is whole; turn-1 is gone.
    let turn = |chat: &ChatSession, t: &str| {
        let (_, end) = split(
            &page(
                chat,
                &key,
                &to(c, Some("t"), true),
                Select::Turn(t.into()),
                1,
            )
            .unwrap(),
        );
        end["page"]["coverage"].clone()
    };
    assert_eq!(turn(&chat, "turn-2"), "partial");
    assert_eq!(turn(&chat, "turn-3"), "complete");
    assert_eq!(turn(&chat, "turn-1"), "unavailable");
    // A hole after m-0006 (inside turn-3's neighbourhood).
    assert!(chat.add_hole(Some("m-0006"), Some("m-0007"), Some(2)));
    assert_eq!(turn(&chat, "turn-3"), "partial");
    assert_eq!(turn(&chat, "turn-4"), "partial");
    assert_eq!(turn(&chat, "turn-5"), "complete");
    let (_, end) = split(&page(&chat, &key, &to(c, None, true), Select::Newest, 1).unwrap());
    assert_eq!(
        end["page"]["holes"],
        json!([{"after_message_id": "m-0006", "before_message_id": "m-0007", "count": 2}])
    );
    // A page without the hole's newer neighbour doesn't list it.
    let (_, end) = split(
        &page(
            &chat,
            &key,
            &to(c, Some("b"), true),
            Select::Before("m-0006".into()),
            1,
        )
        .unwrap(),
    );
    assert_eq!(end["page"]["holes"], json!([]));
    // A hole older than what is retained is truncation.
    chat.evict(3);
    assert!(chat.holes().is_empty());
    assert!(!chat.add_hole(Some("m-0001"), Some("m-0008"), None));
}

#[test]
fn a_page_lists_at_most_16_holes() {
    let mut chat = chat_of(20, 1);
    for n in 1..=20 {
        chat.add_hole(
            Some(&format!("m-{:04}", 2 * n - 1)),
            Some(&format!("m-{:04}", 2 * n)),
            None,
        );
    }
    let key = HistoryKey::random();
    let (_, end) = split(
        &page(
            &chat,
            &key,
            &to(cx("a", "c"), None, true),
            Select::Newest,
            1,
        )
        .unwrap(),
    );
    assert_eq!(end["page"]["holes"].as_array().unwrap().len(), 16);
    assert_eq!(end["page"]["holes_more"], true);
    assert!(
        end["page"]["holes"][0].get("count").is_none(),
        "count only when known"
    );
}

#[test]
fn cards_are_left_out_for_a_view_only_attachment_and_dont_count() {
    let mut chat = ChatSession::new(GEN.into(), 0);
    chat.put_message(msg("m-0001", "turn-1", Role::User, "hi"));
    for n in 0..60 {
        chat.put_card(card(&format!("a{n}"), "turn-1"));
    }
    let key = HistoryKey::random();
    let (got, end) = split(
        &page(
            &chat,
            &key,
            &to(cx("a", "c"), None, false),
            Select::Newest,
            1,
        )
        .unwrap(),
    );
    assert_eq!(got, ["m-0001"]);
    assert_eq!(end["page"]["end"], true);
    let (got, _) = split(
        &page(
            &chat,
            &key,
            &to(cx("a", "c"), None, true),
            Select::Newest,
            1,
        )
        .unwrap(),
    );
    assert_eq!(got.len(), 50);
}

#[test]
fn history_requests_follow_the_field_rules() {
    let base = json!({"v": 1, "op": "history", "conversationId": "c", "agentId": "ses-aaaaaaaaaaaa",
                      "generation": GEN, "page_id": "p1"});
    let with = |extra: Value| {
        let mut d = base.clone();
        d.as_object_mut()
            .unwrap()
            .extend(extra.as_object().unwrap().clone());
        d
    };
    assert_eq!(
        parse_request(&with(json!({"turn_id": "turn-1"})))
            .unwrap()
            .select,
        Select::Turn("turn-1".into())
    );
    assert_eq!(
        parse_request(&with(json!({"request_id": RID})))
            .unwrap()
            .select,
        Select::Request(RID.into())
    );
    for bad in [
        json!({}),
        json!({"before": "m-1", "turn_id": "t"}),
        json!({"before": "m-1", "next": "abc"}),
        json!({"request_id": "not-a-uuid"}),
        json!({"request_id": "44444444-4444-4444-8444-00000000000A"}),
        json!({"turn_id": "t".repeat(129)}),
        json!({"turn_id": ""}),
        json!({"before": "m 1"}),
        json!({"next": "x".repeat(513)}),
        json!({"next": "not base64url!"}),
        json!({"before": 5}),
    ] {
        assert_eq!(
            parse_request(&with(bad.clone())),
            Err(Some("p1".into())),
            "{bad}"
        );
    }
    let mut d = with(json!({"turn_id": "t"}));
    d["page_id"] = json!("this page id has spaces");
    assert_eq!(parse_request(&d), Err(None));
    d["page_id"] = json!("p".repeat(65));
    assert_eq!(parse_request(&d), Err(None));
    let mut d = with(json!({"turn_id": "t"}));
    d.as_object_mut().unwrap().remove("generation");
    assert_eq!(parse_request(&d), Err(Some("p1".into())));
}

fn opening<'a>(conversation: &'a str, attachment: &'a str, status: &'a Status) -> Opening<'a> {
    Opening {
        conversation,
        agent: "ses-aaaaaaaaaaaa",
        attachment,
        control: true,
        status,
        unavailable: &[],
        rules: &[],
    }
}

#[test]
fn conversations_page_in_their_stream_and_answer_errors_there() {
    let chat = chat_of(2, 1);
    let key = HistoryKey::random();
    let status = chat.status().clone();
    let mut convs = Conversations::default();
    let opened = convs.open(&chat, &key, &opening("conv-1", "a1", &status));
    let ops: Vec<String> = opened.iter().map(|e| e.op.clone()).collect();
    assert_eq!(
        ops,
        [
            "opened",
            "message",
            "message",
            "message",
            "message",
            "history_end"
        ]
    );
    fn call<'a>(d: &'a Value, attachment: &'static str, now_ms: u64) -> HistoryCall<'a> {
        HistoryCall {
            data: d,
            conversation: "conv-1",
            agent: "ses-aaaaaaaaaaaa",
            attachment,
            control: true,
            now_ms,
        }
    }
    let req = |extra: Value| {
        let mut d = json!({"generation": GEN, "page_id": "p1"});
        d.as_object_mut()
            .unwrap()
            .extend(extra.as_object().unwrap().clone());
        d
    };
    // An invalid request: a sequenced error with its page id.
    let bad = req(json!({}));
    let out = convs.history(&chat, &key, &call(&bad, "a1", 0));
    assert_eq!(
        data(&out[0]),
        json!({"v": 1, "op": "error", "conversationId": "conv-1", "agentId": "ses-aaaaaaaaaaaa",
               "generation": GEN, "sequence": 6, "code": "invalid_request",
               "text": INVALID_TEXT, "page_id": "p1"})
    );
    // Another attachment's conversation: stale_target, unsequenced.
    let ok = req(json!({"turn_id": "turn-1"}));
    let out = convs.history(&chat, &key, &call(&ok, "a2", 0));
    assert_eq!(data(&out[0])["code"], "stale_target");
    assert!(data(&out[0]).get("sequence").is_none());
    // Another generation: stale_target.
    let mut other = ok.clone();
    other["generation"] = json!("22222222-2222-4222-8222-222222222223");
    let out = convs.history(&chat, &key, &call(&other, "a1", 0));
    assert_eq!(data(&out[0])["code"], "stale_target");
    assert_eq!(data(&out[0])["sequence"], 7);
    // A page, then at most 8 a second (invalid ones don't count).
    let out = convs.history(&chat, &key, &call(&ok, "a1", 0));
    assert_eq!(data(&out[0])["sequence"], 8);
    assert_eq!(data(out.last().unwrap())["op"], "history_end");
    for _ in 0..7 {
        let out = convs.history(&chat, &key, &call(&ok, "a1", 500));
        assert_eq!(data(out.last().unwrap())["op"], "history_end");
    }
    let out = convs.history(&chat, &key, &call(&ok, "a1", 999));
    assert_eq!(data(&out[0])["code"], "busy");
    let out = convs.history(&chat, &key, &call(&ok, "a1", 1000));
    assert_eq!(data(out.last().unwrap())["op"], "history_end");
    // Another attachment can't close it.
    assert!(!convs.close("conv-1", "a2"));
    assert!(convs.close("conv-1", "a1"));
}

#[test]
fn a_ninth_conversation_closes_the_oldest_with_its_reason() {
    let chat = chat_of(1, 1);
    let key = HistoryKey::random();
    let status = chat.status().clone();
    let mut convs = Conversations::default();
    for n in 1..=8 {
        let out = convs.open(&chat, &key, &opening(&format!("conv-{n}"), "a1", &status));
        assert_eq!(out[0].op, "opened");
    }
    let out = convs.open(&chat, &key, &opening("conv-9", "a1", &status));
    assert_eq!(
        data(&out[0]),
        json!({"v": 1, "op": "close", "conversationId": "conv-1",
               "agentId": "ses-aaaaaaaaaaaa", "reason": "evicted"})
    );
    assert_eq!(out[1].op, "opened");
    assert_eq!(convs.map.len(), 8);
}

#[test]
fn turn_replies_are_partial_with_a_hole_in_the_turn() {
    let mut chat = ChatSession::new(GEN.into(), 0);
    chat.put_message(msg("t7-u", "t7", Role::User, "go"));
    chat.put_message(msg("t7-a1", "t7", Role::Assistant, "a"));
    chat.put_message(msg("t7-a2", "t7", Role::Assistant, "b"));
    let r = turn_replies(&chat, "t7", "t7-u");
    assert_eq!((r.ids.len(), r.coverage), (2, Coverage::Complete));
    chat.add_hole(Some("t7-a1"), Some("t7-a2"), None);
    assert_eq!(
        turn_replies(&chat, "t7", "t7-u").coverage,
        Coverage::Partial
    );
}

/// A view-only attachment never sees cards: a hole next to a card is named
/// by the nearest visible neighbours, in pages and in `coverage`.
#[test]
fn a_view_only_attachment_sees_holes_by_their_visible_neighbours() {
    let mut chat = ChatSession::new(GEN.into(), 0);
    chat.put_message(msg("m-0001", "turn-1", Role::User, "hi"));
    chat.put_card(card("a1", "turn-1"));
    chat.put_message(msg("m-0002", "turn-1", Role::Assistant, "ok"));
    assert!(chat.add_hole(Some("m-0001"), Some("approval-a1"), Some(1)));
    let key = HistoryKey::random();
    let (got, end) = split(
        &page(
            &chat,
            &key,
            &to(cx("a", "c"), None, false),
            Select::Newest,
            1,
        )
        .unwrap(),
    );
    assert_eq!(got, ["m-0001", "m-0002"]);
    assert_eq!(
        end["page"]["holes"],
        json!([{"after_message_id": "m-0001", "before_message_id": "m-0002", "count": 1}])
    );
    assert_eq!(end["page"]["coverage"], "partial");
    let (_, end) = split(
        &page(
            &chat,
            &key,
            &to(cx("a", "c"), None, true),
            Select::Newest,
            1,
        )
        .unwrap(),
    );
    assert_eq!(end["page"]["holes"][0]["before_message_id"], "approval-a1");
    // A hole after the card: after its visible predecessor.
    let mut chat2 = ChatSession::new(GEN.into(), 0);
    chat2.put_card(card("a0", "turn-0"));
    chat2.put_message(msg("m-0001", "turn-1", Role::User, "hi"));
    chat2.put_card(card("a1", "turn-1"));
    chat2.add_hole(Some("approval-a1"), None, None);
    chat2.add_hole(Some("approval-a0"), Some("m-0001"), None);
    let seen = coverage_for(&chat2, false);
    assert_eq!(seen.oldest_retained.as_deref(), Some("m-0001"));
    assert_eq!(
        seen.holes,
        [Hole {
            after: "m-0001".into(),
            before: None,
            count: None
        }],
        "the hole after the oldest card is older than anything seen"
    );
    assert_eq!(coverage_for(&chat2, true).holes.len(), 2);
    // The hole left out is truncation for the view-only attachment only.
    assert!(seen.truncated, "a dropped hole is reported as truncation");
    assert!(!coverage_for(&chat2, true).truncated);
    let (_, end) = split(
        &page(
            &chat2,
            &key,
            &to(cx("a", "c"), None, false),
            Select::Newest,
            1,
        )
        .unwrap(),
    );
    assert_eq!(end["page"]["truncated"], true);
    assert_eq!(end["page"]["coverage"], "partial");
}

/// A view-only attachment never saw a card: `before` naming one is stale.
#[test]
fn before_a_card_is_stale_for_a_view_only_attachment() {
    let mut chat = ChatSession::new(GEN.into(), 0);
    chat.put_message(msg("m-0001", "turn-1", Role::User, "hi"));
    chat.put_card(card("a1", "turn-1"));
    chat.put_message(msg("m-0002", "turn-1", Role::Assistant, "ok"));
    let key = HistoryKey::random();
    let before = || Select::Before("approval-a1".into());
    assert!(page(&chat, &key, &to(cx("a", "c"), None, false), before(), 1).is_err());
    let (got, _) = split(&page(&chat, &key, &to(cx("a", "c"), None, true), before(), 1).unwrap());
    assert_eq!(got, ["m-0001"]);
}

/// The serialized reserve covers the 16 largest holes, whichever a page
/// lists.
#[test]
fn the_reserve_takes_the_largest_holes() {
    let mut holes: Vec<Hole> = (0..20)
        .map(|n| Hole {
            after: format!("s{n}"),
            before: Some(format!("t{n}")),
            count: None,
        })
        .collect();
    holes[19].after = "x".repeat(128);
    holes[18].before = Some("\u{1}".repeat(100));
    let largest = largest_holes(&holes);
    assert_eq!(largest.len(), 16);
    assert_eq!(
        largest[0].before.as_deref(),
        Some("\u{1}".repeat(100).as_str())
    );
    assert_eq!(largest[1].after, "x".repeat(128));
    assert!(largest.iter().all(|h| h.count == Some(u64::MAX)));
}

/// A recovered message always carries `after_message_id`, `null` when it is
/// the oldest, so it never looks like an open's page message.
#[test]
fn a_recovered_message_names_what_it_follows_even_when_nothing() {
    let m = msg("m-0001", "turn-1", Role::User, "hi");
    let first = Out::Recovered {
        message: m.clone(),
        after: None,
    };
    let v = data(&chat_wire::event("c", "ses-aaaaaaaaaaaa", GEN, 3, &first));
    assert_eq!(v["history"], true);
    assert_eq!(v.get("after_message_id"), Some(&Value::Null));
    let page = data(&chat_wire::history_message(
        "c",
        "ses-aaaaaaaaaaaa",
        GEN,
        3,
        &m,
        None,
    ));
    assert!(page.get("after_message_id").is_none());
}

/// An assistant message of `parts` (`(kind, text)`: `text` or `tool`).
fn parts(id: &str, turn: &str, parts: &[(&str, &str)]) -> ChatMessage {
    let mut m = msg(id, turn, Role::Assistant, "");
    m.parts = parts
        .iter()
        .enumerate()
        .map(|(k, (kind, text))| match *kind {
            "text" => Part::Text {
                id: format!("p{k}"),
                markdown: (*text).into(),
            },
            _ => Part::Tool {
                id: format!("p{k}"),
                name: "Bash".into(),
                summary: (*text).into(),
            },
        })
        .collect();
    m
}

/// A turn `t7` (user message `t7-u`) of `assistant` messages, after a
/// turn `t6` of its own.
fn turn_of(assistant: Vec<ChatMessage>) -> ChatSession {
    let mut chat = ChatSession::new(GEN.into(), 0);
    chat.put_message(msg("t6-u", "t6", Role::User, "before"));
    chat.put_message(msg(
        "t6-a",
        "t6",
        Role::Assistant,
        "the earlier turn's text",
    ));
    chat.put_message(msg("t7-u", "t7", Role::User, "go"));
    for m in assistant {
        chat.put_message(m);
    }
    chat
}

fn text(text: &str) -> Answer {
    Answer::Text {
        text: text.into(),
        cut: false,
    }
}

/// designs/task-results.md §1.3's table: the turn retained whole gives its
/// last text, or none; its oldest messages evicted and its last text
/// retained, that text; a hole after the last text retained, or at the
/// live edge after it, unreadable; nothing of the turn retained,
/// unreadable; retained in part with no text, unreadable; its last text the
/// agent's word for an error, failed, and one it went on after, nothing.
#[test]
fn a_turns_answer_is_its_last_text_as_its_history_retains_it() {
    let whole = turn_of(vec![
        msg("t7-a1", "t7", Role::Assistant, "first"),
        msg("t7-a2", "t7", Role::Assistant, "the answer"),
    ]);
    assert_eq!(turn_answer(&whole, "t7", "t7-u"), text("the answer"));
    let mut error = msg("t7-a2", "t7", Role::Assistant, "API Error: 529 Overloaded");
    error.error = true;
    let answer = msg("t7-a3", "t7", Role::Assistant, "the answer");
    let failed = turn_of(vec![error.clone()]);
    assert_eq!(turn_answer(&failed, "t7", "t7-u"), Answer::Failed);
    let went_on = turn_of(vec![error, answer]);
    assert_eq!(turn_answer(&went_on, "t7", "t7-u"), text("the answer"));
    // Another turn's text is never this turn's.
    let silent = turn_of(vec![parts("t7-a1", "t7", &[("tool", "ls")])]);
    assert_eq!(turn_answer(&silent, "t7", "t7-u"), Answer::None);
    let mut no_message = turn_of(vec![]);
    assert_eq!(turn_answer(&no_message, "t7", "t7-u"), Answer::None);

    // Its oldest messages evicted (its user message among them), its last
    // text retained: that text.
    let mut evicted = turn_of(vec![
        msg("t7-a1", "t7", Role::Assistant, "first"),
        msg("t7-a2", "t7", Role::Assistant, "the answer"),
    ]);
    evicted.evict(3);
    assert_eq!(evicted.oldest_retained(), Some("t7-a1"));
    assert_eq!(turn_answer(&evicted, "t7", "t7-u"), text("the answer"));
    // Retained in part with no text: the text may have gone with it.
    let mut part = turn_of(vec![
        msg("t7-a1", "t7", Role::Assistant, "evicted text"),
        parts("t7-a2", "t7", &[("tool", "ls")]),
    ]);
    part.evict(4);
    assert_eq!(part.oldest_retained(), Some("t7-a2"));
    assert_eq!(turn_answer(&part, "t7", "t7-u"), Answer::Unreadable);

    // A hole after the last text retained, within the turn.
    let mut holed = turn_of(vec![
        msg("t7-a1", "t7", Role::Assistant, "first"),
        msg("t7-a2", "t7", Role::Assistant, "not the last"),
        parts("t7-a3", "t7", &[("tool", "ls")]),
    ]);
    assert!(holed.add_hole(Some("t7-a3"), None, Some(1)));
    assert_eq!(turn_answer(&holed, "t7", "t7-u"), Answer::Unreadable);
    let mut holed = turn_of(vec![
        msg("t7-a1", "t7", Role::Assistant, "first"),
        msg("t7-a2", "t7", Role::Assistant, "not the last"),
        parts("t7-a3", "t7", &[("tool", "ls")]),
    ]);
    assert!(holed.add_hole(Some("t7-a2"), Some("t7-a3"), Some(2)));
    assert_eq!(turn_answer(&holed, "t7", "t7-u"), Answer::Unreadable);
    // At the live edge after it, even past the turn.
    let mut edge = turn_of(vec![msg("t7-a1", "t7", Role::Assistant, "the answer")]);
    edge.put_message(msg("t8-u", "t8", Role::User, "next"));
    assert!(edge.add_hole(Some("t8-u"), None, None));
    assert_eq!(turn_answer(&edge, "t7", "t7-u"), Answer::Unreadable);
    // A hole before the candidate leaves it the last text.
    let mut before = turn_of(vec![
        msg("t7-a1", "t7", Role::Assistant, "first"),
        msg("t7-a2", "t7", Role::Assistant, "the answer"),
    ]);
    assert!(before.add_hole(Some("t7-a1"), Some("t7-a2"), None));
    assert_eq!(turn_answer(&before, "t7", "t7-u"), text("the answer"));
    // A hole in a later turn, its neighbours known, isn't this turn's.
    let mut later = turn_of(vec![msg("t7-a1", "t7", Role::Assistant, "the answer")]);
    later.put_message(msg("t8-u", "t8", Role::User, "next"));
    later.put_message(msg("t8-a", "t8", Role::Assistant, "later"));
    assert!(later.add_hole(Some("t8-u"), Some("t8-a"), Some(1)));
    assert_eq!(turn_answer(&later, "t7", "t7-u"), text("the answer"));
    // A hole within the turn with no text in it: the coverage is partial.
    assert!(no_message.add_hole(Some("t7-u"), None, None));
    assert_eq!(turn_answer(&no_message, "t7", "t7-u"), Answer::Unreadable);

    // Nothing of the turn retained.
    assert_eq!(turn_answer(&whole, "t9", "t9-u"), Answer::Unreadable);
    // Its user message not retained (a reload's history without it).
    assert_eq!(turn_answer(&silent, "t7", "t7-other"), Answer::Unreadable);
}

/// The candidate is the newest assistant message with text: its text parts
/// joined with `\n`, its tool parts and approval cards left out; a last
/// message of tool parts only is passed over.
#[test]
fn a_turns_answer_joins_its_last_text_parts_and_skips_tools_and_cards() {
    let chat = turn_of(vec![
        msg("t7-a1", "t7", Role::Assistant, "older"),
        parts(
            "t7-a2",
            "t7",
            &[
                ("text", "line one"),
                ("tool", "cargo test"),
                ("text", "line two"),
            ],
        ),
        parts("t7-a3", "t7", &[("tool", "git status")]),
        card("a1", "t7"),
    ]);
    assert_eq!(turn_answer(&chat, "t7", "t7-u"), text("line one\nline two"));
    // Empty text parts are no text.
    let chat = turn_of(vec![
        msg("t7-a1", "t7", Role::Assistant, "the answer"),
        parts("t7-a2", "t7", &[("text", ""), ("tool", "ls")]),
    ]);
    assert_eq!(turn_answer(&chat, "t7", "t7-u"), text("the answer"));
}

/// §1.7: the answer is redacted again, its control characters but newline
/// and tab dropped, and cut to 16 KiB at a character boundary with no
/// marker; a text blank once cleaned is no answer.
#[test]
fn a_turns_answer_is_cleaned_and_cut_as_a_reply_carries_it() {
    let one = |t: &str| turn_of(vec![msg("t7-a1", "t7", Role::Assistant, t)]);
    let key = "sk-proj-abcdef1234567890ABCDEF";
    assert_eq!(
        turn_answer(&one(&format!("the key is {key}")), "t7", "t7-u"),
        text("the key is [redacted]")
    );
    assert_eq!(
        turn_answer(&one("a\u{7}b\u{1b}[0m\r\n\tc\u{85}d"), "t7", "t7-u"),
        text("ab[0m\n\tcd")
    );
    // Exactly the bound: whole.
    let whole = "x".repeat(MAX_ANSWER_BYTES);
    assert_eq!(turn_answer(&one(&whole), "t7", "t7-u"), text(&whole));
    // A multibyte character across the bound: cut before it.
    let long = format!("{}é and more", "x".repeat(MAX_ANSWER_BYTES - 1));
    let Answer::Text {
        text: cut_text,
        cut,
    } = turn_answer(&one(&long), "t7", "t7-u")
    else {
        panic!("a text");
    };
    assert!(cut);
    assert_eq!(cut_text, "x".repeat(MAX_ANSWER_BYTES - 1));
    let long = format!("{}é", "x".repeat(MAX_ANSWER_BYTES - 2));
    assert_eq!(
        turn_answer(&one(&format!("{long}tail")), "t7", "t7-u"),
        Answer::Text {
            text: long,
            cut: true
        }
    );
    // Controls dropped before the cut: what is kept counts.
    let padded = format!("{}{}", "\u{7}".repeat(10), "y".repeat(MAX_ANSWER_BYTES));
    assert_eq!(
        turn_answer(&one(&padded), "t7", "t7-u"),
        text(&"y".repeat(MAX_ANSWER_BYTES))
    );
    // Blank once cleaned: no answer, whatever came before it.
    let blank = turn_of(vec![
        msg("t7-a1", "t7", Role::Assistant, "older"),
        msg("t7-a2", "t7", Role::Assistant, " \n\t\u{7}"),
    ]);
    assert_eq!(turn_answer(&blank, "t7", "t7-u"), Answer::None);
}
