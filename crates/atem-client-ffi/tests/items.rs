//! Items of v0.20.0 (designs/messages-and-tasks.md) through the bindings'
//! exports, over `designs/protocol/fixtures/host-work/items-v1.json`: every
//! status and what holds of it, every reason beside its status (the table's,
//! unknown ones kept, texts that are none refused), every item and activity
//! entry read or refused with the vectors' `why`, every address parsed and
//! formatted back, every target the builders make, the eight requests (read,
//! and gated by their features), their results read and correlated, and
//! `activity_changed`. The Swift, Kotlin and JS suites run the same vectors
//! against the same exports.
use atem_client_ffi::AtemError;
use atem_client_ffi::items::{
    ActivityEntry, ActivityTo, ItemAddress, ItemInfo, ItemKind, ItemReason, ItemReasonKind,
    ItemResult, ItemStatus, activity_changed_read, activity_entry_read, item_address_format,
    item_address_parse, item_finished, item_read, item_reason_read, item_replaces,
    item_request_available, item_request_check, item_result_answers, item_result_read,
    item_status_info, item_status_read, item_target_group, item_target_session,
};
use serde_json::{Value, json};

fn vectors() -> Value {
    serde_json::from_str(include_str!(
        "../../../designs/protocol/fixtures/host-work/items-v1.json"
    ))
    .unwrap()
}

fn cases<'a>(file: &'a Value, section: &str, count: usize) -> &'a Vec<Value> {
    let cases = file[section].as_array().unwrap();
    assert_eq!(cases.len(), count, "{section}");
    cases
}

fn text(v: &Value) -> String {
    v.as_str()
        .unwrap_or_else(|| panic!("not a string: {v}"))
        .to_owned()
}

fn optional(v: &Value) -> Option<String> {
    v.as_str().map(str::to_owned)
}

fn status(v: &Value) -> ItemStatus {
    item_status_read(text(v)).unwrap_or_else(|| panic!("no status {v}"))
}

/// A refusal's code and detail: `malformed` with the core's reason.
fn refusal<T: std::fmt::Debug>(read: Result<T, AtemError>) -> (String, String) {
    match read {
        Err(AtemError::Invalid { code, detail }) => (code, detail),
        other => panic!("not a refusal: {other:?}"),
    }
}

fn malformed(why: &Value) -> (String, String) {
    ("malformed".into(), text(why))
}

/// A `host_work_result`'s or request's `data` as the session message a
/// `ClientEvent::Family` carries.
fn session(data: &Value) -> String {
    json!({"type": "session", "data": data}).to_string()
}

/// A reason's name in the vectors: its kind's name in snake case.
fn kind_name(kind: ItemReasonKind) -> String {
    let mut name = String::new();
    for c in format!("{kind:?}").chars() {
        if c.is_ascii_uppercase() && !name.is_empty() {
            name.push('_');
        }
        name.push(c.to_ascii_lowercase());
    }
    name
}

/// A reason as the vectors' `reason` object writes it.
fn reason_json(reason: &ItemReason) -> Value {
    let mut out = json!({"name": kind_name(reason.kind)});
    if let Some(host) = &reason.host {
        out["host"] = json!(host);
    }
    if let (Some(k), Some(n)) = (reason.k, reason.n) {
        out["k"] = json!(k);
        out["n"] = json!(n);
    }
    if !reason.sessions.is_empty() {
        out["sessions"] = json!(reason.sessions);
    }
    if let Some(over) = reason.turn_over {
        out["turn_over"] = json!(over);
    }
    out
}

/// What was read, written again as the item object it came from.
fn item_json(item: &ItemInfo) -> Value {
    let mut out = json!({
        "id": item.id,
        "kind": kind_text(item.kind),
        "status": item_status_info(item.status).name,
        "n": item.n,
        "at": item.at,
    });
    if let Some(reason) = &item.reason {
        out["reason"] = json!(reason.text);
        assert_eq!(
            item_reason_read(item.status, reason.text.clone()).as_ref(),
            Some(reason)
        );
    }
    if let Some(content) = &item.content {
        out["text"] = json!(content.text);
        out["context"] = content
            .context
            .iter()
            .map(|snapshot| serde_json::from_str::<Value>(snapshot).unwrap())
            .collect();
        if let Some(session) = &content.from_session {
            out["from_session"] = json!(session);
        }
    }
    out
}

fn kind_text(kind: ItemKind) -> &'static str {
    match kind {
        ItemKind::Message => "message",
        ItemKind::Task => "task",
    }
}

/// What was read, written again as the entry object it came from.
fn entry_json(entry: &ActivityEntry) -> Value {
    let mut out = json!({
        "seq": entry.seq,
        "id": entry.id,
        "kind": kind_text(entry.kind),
        "status": item_status_info(entry.status).name,
        "n": entry.n,
        "created_at": entry.created_at,
        "changed_at": entry.changed_at,
        "from": {"sender": entry.from.sender},
    });
    if let Some(group) = &entry.group_id {
        out["group_id"] = json!(group);
    }
    if let Some(schedule) = &entry.schedule_id {
        out["schedule_id"] = json!(schedule);
    }
    if let Some(session) = &entry.from.session {
        out["from"]["session"] = json!(session);
    }
    out["to"] = match &entry.to {
        ActivityTo::Astation => json!({"astation": true}),
        ActivityTo::Host { host_id, sessions } if sessions.is_empty() => {
            json!({"host_id": host_id})
        }
        ActivityTo::Host { host_id, sessions } => json!({"host_id": host_id, "sessions": sessions}),
    };
    if let Some(reason) = &entry.reason {
        out["reason"] = json!(reason.text);
    }
    out
}

#[test]
fn every_status_reads_as_the_vectors_say() {
    let file = vectors();
    let mut names = Vec::new();
    for case in cases(&file, "statuses", 8) {
        let read = status(&case["status"]);
        let info = item_status_info(read);
        assert_eq!(
            json!({
                "status": info.name,
                "finished_message": item_finished(ItemKind::Message, read),
                "finished_task": item_finished(ItemKind::Task, read),
                "receipt": info.in_receipt,
                "message": info.message,
                "task": info.task,
            }),
            *case
        );
        names.push(info.name);
    }
    assert_eq!(
        names,
        [
            "sent",
            "relayed",
            "delivered",
            "consumed",
            "working",
            "paused",
            "completed",
            "cancelled"
        ]
    );
    for name in ["", "Sent", "done", "failed", "sent "] {
        assert_eq!(item_status_read(name.into()), None, "{name:?}");
    }
}

#[test]
fn every_reason_reads_as_the_vectors_say() {
    let file = vectors();
    for case in cases(&file, "reasons", 28) {
        let reason = item_reason_read(status(&case["status"]), text(&case["text"])).unwrap();
        assert_eq!(reason.text, text(&case["text"]));
        assert_eq!(reason_json(&reason), case["reason"], "{}", case["text"]);
    }
    for case in cases(&file, "reasons_unknown", 30) {
        let reason = item_reason_read(status(&case["status"]), text(&case["text"])).unwrap();
        assert_eq!(
            reason,
            ItemReason {
                text: text(&case["text"]),
                kind: ItemReasonKind::Unknown,
                host: None,
                k: None,
                n: None,
                sessions: vec![],
                turn_over: None,
            },
            "{}",
            case["text"]
        );
    }
    for case in cases(&file, "reasons_refused", 10) {
        for name in file["statuses"].as_array().unwrap() {
            assert_eq!(
                item_reason_read(status(&name["status"]), text(&case["text"])),
                None,
                "{}",
                case["name"]
            );
        }
    }
}

#[test]
fn every_item_reads_as_the_vectors_say() {
    let file = vectors();
    for case in cases(&file, "items", 26) {
        assert_eq!(case["result"]["kind"], "item");
        let object = &case["result"]["item"];
        let item =
            item_read(object.to_string()).unwrap_or_else(|e| panic!("{}: {e:?}", case["name"]));
        assert_eq!(item_json(&item), *object, "{}", case["name"]);
    }
    // A sending host's own status of an item it sent, before the target's
    // first receipt: Sent, Relayed, or a Cancelled it recorded, with `n` 0.
    let own: Vec<ItemInfo> = cases(&file, "items", 26)
        .iter()
        .map(|case| item_read(case["result"]["item"].to_string()).unwrap())
        .filter(|item| item.n == 0)
        .collect();
    assert_eq!(own.len(), 7);
    for status in [ItemStatus::Sent, ItemStatus::Relayed, ItemStatus::Cancelled] {
        assert!(own.iter().any(|item| item.status == status), "{status:?}");
    }
    assert!(own.iter().all(|item| matches!(
        item.status,
        ItemStatus::Sent | ItemStatus::Relayed | ItemStatus::Cancelled
    )));
    for case in cases(&file, "items_refused", 47) {
        assert_eq!(
            refusal(item_read(case["result"]["item"].to_string())),
            malformed(&case["why"]),
            "{}",
            case["name"]
        );
    }
    // JSON that isn't strict is refused before the item's reader.
    let object = file["items"][0]["result"]["item"].to_string();
    let twice = object.replacen("\"n\":", "\"n\":9,\"n\":", 1);
    assert_ne!(twice, object);
    assert_eq!(refusal(item_read(twice)).0, "not_strict_json");
    assert_eq!(refusal(item_read("not json".into())).0, "not_strict_json");
    // Of two statuses of one item on one host, the higher counter is kept.
    for (n, held, replaces) in [(2, 1, true), (1, 1, false), (1, 2, false), (1, 0, true)] {
        assert_eq!(item_replaces(n, held), replaces, "{n} over {held}");
    }
}

#[test]
fn every_address_reads_as_the_vectors_say() {
    let file = vectors();
    for case in cases(&file, "addresses", 15) {
        let address = item_address_parse(text(&case["text"])).unwrap();
        if case["astation"] == true {
            assert_eq!(address, ItemAddress::Astation);
            continue;
        }
        let parts = (
            text(&case["group"]),
            optional(&case["host"]),
            optional(&case["repo"]),
            optional(&case["session"]),
        );
        assert_eq!(
            address,
            ItemAddress::Group {
                group: parts.0.clone(),
                host: parts.1.clone(),
                repo: parts.2.clone(),
                session: parts.3.clone(),
            },
            "{}",
            case["text"]
        );
        assert_eq!(
            item_address_format(parts.0, parts.1, parts.2, parts.3).unwrap(),
            text(&case["text"])
        );
    }
    for word in ["Astation", "ASTATION"] {
        assert_eq!(
            item_address_parse(word.into()).unwrap(),
            ItemAddress::Astation
        );
    }
    for case in cases(&file, "addresses_refused", 27) {
        assert_eq!(
            refusal(item_address_parse(text(&case["text"]))),
            malformed(&case["why"]),
            "{}",
            case["text"]
        );
    }
    // A repo or session part needs the host part; the word is no group;
    // no repo part that would read back as another address.
    for (group, host, repo, session, why) in [
        ("atem", None, Some("atem"), None, "host"),
        ("atem", None, None, Some("ses-aaaaaaaaaaaa"), "host"),
        ("astation", None, None, None, "group"),
        ("atem", Some("Genie"), Some("a//b"), None, "repo"),
        ("atem", Some("Genie"), Some("my repo"), None, "repo"),
        (
            "atem",
            Some("Genie"),
            Some("atem/ses-aaaaaaaaaaaa"),
            None,
            "repo",
        ),
        ("atem", Some("Genie"), None, Some("ses-A"), "session"),
    ] {
        assert_eq!(
            refusal(item_address_format(
                group.into(),
                host.map(str::to_owned),
                repo.map(str::to_owned),
                session.map(str::to_owned),
            )),
            ("malformed".into(), why.into()),
            "{group} {host:?} {repo:?} {session:?}"
        );
    }
}

/// The target the builders make from a `target` object's members; none
/// for one their arguments can't express (a member of another type or one
/// the builders don't have, both forms or neither).
fn build_target(target: &Value) -> Option<Result<String, AtemError>> {
    let members = target.as_object()?;
    let known = [
        "account_id",
        "atem_device_id",
        "host_trust_gen",
        "session_id",
        "process_gen",
        "group_id",
        "repo",
        "session",
    ];
    if members.keys().any(|k| !known.contains(&k.as_str())) {
        return None;
    }
    let string = |name: &str| members.get(name).map(|v| v.as_str().map(str::to_owned));
    let account = string("account_id")??;
    let device = string("atem_device_id")??;
    let generation = members.get("host_trust_gen")?.as_u64()?;
    let aimed = ["session_id", "process_gen", "group_id", "repo", "session"]
        .iter()
        .filter(|name| members.contains_key(**name))
        .count();
    if let (Some(session_id), Some(process_gen)) = (string("session_id"), string("process_gen")) {
        if aimed != 2 {
            return None;
        }
        return Some(item_target_session(
            account,
            device,
            generation,
            session_id?,
            process_gen?,
        ));
    }
    if members.contains_key("session_id") || members.contains_key("process_gen") {
        return None;
    }
    let group = string("group_id")??;
    let repo = match string("repo") {
        Some(repo) => Some(repo?),
        None => None,
    };
    let session = match string("session") {
        Some(session) => Some(session?),
        None => None,
    };
    Some(item_target_group(
        account, device, generation, group, repo, session,
    ))
}

#[test]
fn every_target_is_built_as_the_vectors_say() {
    let file = vectors();
    for case in cases(&file, "targets", 6) {
        let built = build_target(&case["target"])
            .unwrap_or_else(|| panic!("{}", case["name"]))
            .unwrap();
        assert_eq!(
            serde_json::from_str::<Value>(&built).unwrap(),
            case["target"],
            "{}",
            case["name"]
        );
        // Canonical: the members in order, no white space.
        assert_eq!(built, case["target"].to_string(), "{}", case["name"]);
    }
    // The refused targets the builders' arguments can express, each with
    // its reason; the others (a missing or unknown member, both forms, a
    // value of another type) can't be asked of a builder at all.
    let mut built = Vec::new();
    for case in cases(&file, "targets_refused", 22) {
        if let Some(target) = build_target(&case["target"]) {
            assert_eq!(refusal(target), malformed(&case["why"]), "{}", case["name"]);
            built.push(text(&case["name"]));
        }
    }
    assert_eq!(
        built,
        [
            "an empty account_id",
            "a session_id that is no session id",
            "a process_gen that is no UUID v4",
            "a group_id that is no UUID v4",
            "an empty repo",
            "a repo over 256 bytes",
            "a session that is no session id",
            "a repo with a space",
            "a repo with a control character",
            "a repo with a format character",
        ]
    );
}

#[test]
fn every_request_reads_as_the_vectors_say() {
    let file = vectors();
    let requests = cases(&file, "requests", 13);
    // A `work_interrupt` that carries a `rollback`: it needs
    // `host.interrupt_rollback` beside its feature.
    let asks_rollback = |case: &Value| case["message"]["data"].get("rollback").is_some();
    for case in requests {
        let message = case["message"].to_string();
        assert_eq!(
            item_request_check(message.clone()),
            Ok(()),
            "{}",
            case["name"]
        );
        assert_eq!(
            item_request_available(message.clone(), vec![text(&case["feature"])]),
            !asks_rollback(case),
            "{}",
            case["name"]
        );
        assert!(
            item_request_available(
                message.clone(),
                vec![text(&case["feature"]), "host.interrupt_rollback".into()]
            ),
            "{}",
            case["name"]
        );
        assert!(!item_request_available(message, vec![]), "{}", case["name"]);
    }
    assert_eq!(requests.iter().filter(|c| asks_rollback(c)).count(), 1);
    for case in cases(&file, "requests_refused", 47) {
        let message = case["message"].to_string();
        assert_eq!(
            refusal(item_request_check(message.clone())),
            malformed(&case["why"]),
            "{}",
            case["name"]
        );
        assert!(
            !item_request_available(message, vec!["host.work".into(), "host.activity".into()]),
            "{}",
            case["name"]
        );
    }
    for gate in cases(&file, "gates", 20) {
        // `rollback: true` names the interrupt that carries a rollback.
        let rollback = gate.get("rollback").is_some();
        let request = requests
            .iter()
            .find(|c| c["message"]["data"]["op"] == gate["request"] && asks_rollback(c) == rollback)
            .unwrap_or_else(|| panic!("{}", gate["request"]));
        let features: Vec<String> = serde_json::from_value(gate["features"].clone()).unwrap();
        assert_eq!(
            item_request_available(request["message"].to_string(), features),
            gate["available"].as_bool().unwrap(),
            "{gate}"
        );
    }
    // Only a whole session message is one: its `data` alone isn't, nor is
    // text that is no JSON.
    assert_eq!(
        refusal(item_request_check(
            requests[0]["message"]["data"].to_string()
        )),
        ("malformed".into(), "not a session message".into())
    );
    assert_eq!(
        refusal(item_request_check("not json".into())).0,
        "not_strict_json"
    );
}

#[test]
fn every_entry_reads_as_the_vectors_say() {
    let file = vectors();
    for case in cases(&file, "entries", 12) {
        let entry = activity_entry_read(case["entry"].to_string())
            .unwrap_or_else(|e| panic!("{}: {e:?}", case["name"]));
        assert_eq!(entry_json(&entry), case["entry"], "{}", case["name"]);
        if let Some(reason) = &entry.reason {
            assert_eq!(
                item_reason_read(entry.status, reason.text.clone()).as_ref(),
                Some(reason)
            );
        }
    }
    for case in cases(&file, "entries_refused", 44) {
        assert_eq!(
            refusal(activity_entry_read(case["entry"].to_string())),
            malformed(&case["why"]),
            "{}",
            case["name"]
        );
    }
}

#[test]
fn every_result_reads_as_the_vectors_say() {
    let file = vectors();
    for case in cases(&file, "results", 18) {
        let data = &case["result"];
        let read =
            item_result_read(session(data)).unwrap_or_else(|e| panic!("{}: {e:?}", case["name"]));
        assert_eq!(read.id, text(&data["id"]));
        assert_eq!(read.re, text(&data["re"]));
        match read.result {
            ItemResult::Item { item } => {
                assert_eq!(data["result"]["kind"], "item", "{}", case["name"]);
                assert_eq!(item_json(&item), data["result"]["item"], "{}", case["name"]);
            }
            ItemResult::Activity { page } => {
                assert_eq!(data["result"]["kind"], "activity", "{}", case["name"]);
                let entries: Vec<Value> = page.entries.iter().map(entry_json).collect();
                assert_eq!(
                    json!({
                        "kind": "activity",
                        "entries": entries,
                        "next": page.next,
                        "more": page.more,
                    }),
                    data["result"],
                    "{}",
                    case["name"]
                );
            }
            // Theirs are in `schedules-v1.json` (tests/schedules.rs).
            other => panic!("{}: {other:?}", case["name"]),
        }
        // The message's `data` alone is no session message.
        assert_eq!(
            refusal(item_result_read(data.to_string())),
            ("malformed".into(), "not a session message".into())
        );
    }
    for case in cases(&file, "results_refused", 19) {
        assert_eq!(
            refusal(item_result_read(session(&case["result"]))),
            malformed(&case["why"]),
            "{}",
            case["name"]
        );
    }
}

#[test]
fn every_answers_case_correlates_as_the_vectors_say() {
    let file = vectors();
    let answers = cases(&file, "answers", 48);
    for case in answers {
        assert_eq!(
            item_result_answers(case["request"].to_string(), session(&case["result"])),
            case["answers"].as_bool().unwrap(),
            "{}",
            case["name"]
        );
    }
    // A result the reader refuses, and a request it refuses, answer nothing.
    let first = &answers[0];
    assert_eq!(first["answers"], true);
    let mut bad = first["result"].clone();
    bad["id"] = json!("not-a-uuid");
    assert!(!item_result_answers(
        first["request"].to_string(),
        session(&bad)
    ));
    let mut bad = first["request"].clone();
    bad["data"]["v"] = json!(2);
    assert!(!item_result_answers(
        bad.to_string(),
        session(&first["result"])
    ));
}

#[test]
fn every_activity_changed_reads_as_the_vectors_say() {
    let file = vectors();
    for case in cases(&file, "activity_changed", 3) {
        let message = &case["message"];
        let changed = activity_changed_read(message.to_string())
            .unwrap_or_else(|e| panic!("{}: {e:?}", case["name"]));
        assert_eq!(changed.id, text(&message["data"]["id"]));
        assert_eq!(
            entry_json(&changed.entry),
            message["data"]["entry"],
            "{}",
            case["name"]
        );
    }
    for case in cases(&file, "activity_changed_refused", 8) {
        assert_eq!(
            refusal(activity_changed_read(case["message"].to_string())),
            malformed(&case["why"]),
            "{}",
            case["name"]
        );
    }
}
