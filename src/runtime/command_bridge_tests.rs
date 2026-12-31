//! Commands of the agent's own sent from the chat (designs/agent-chat-api.md
//! §3.7), over the whole runtime in this process: `fake-agent.py` with Claude
//! Code's input box, its commands and a menu two Escapes deep.
use super::*;

const MENU_OPEN: &str = "a menu is open in the agent; close it, then send";

/// A session of the fake agent, its chat open as `conv-1` and its lease
/// held.
struct Rig {
    rt: Runtime,
    sid: String,
    pg: String,
    control: PathBuf,
    lease: u64,
}

impl Rig {
    async fn start() -> Self {
        python_ready();
        let mut rt = Runtime::start_pinned().await;
        let control = rt.dir.path().join("control");
        std::fs::create_dir(&control).unwrap();
        std::fs::write(control.join("box"), "").unwrap();
        let fake = PathBuf::from(env!("CARGO_MANIFEST_DIR"))
            .join("tests/fixtures/approvals/fake-agent.py");
        let run = format!(
            "export FAKE_DIR='{}'\nexec /usr/bin/env python3 -I '{}' \"$@\"",
            control.display(),
            fake.display()
        );
        let agent = script(rt.dir.path(), "boxed-agent", &run);
        let mut client = rt.client().await;
        let session = rt.launch(&mut client, "claude", &agent, None).await;
        let (sid, pg) = (session.id, session.generation);
        rt.peer.hello().await;
        listed(&mut rt.peer, &sid).await;
        open_chat(&mut rt.peer, "conv-1", &sid, &pg).await;
        let lease = rt.peer.acquire(&sid, &pg).await;
        Self {
            rt,
            sid,
            pg,
            control,
            lease,
        }
    }

    /// Sends a submission; its request id. The answer is `answer`'s.
    fn submit(&self, kind: &str, payload: Value) -> String {
        let request_id = uuid::Uuid::new_v4().to_string();
        self.submit_as(&request_id, kind, payload);
        request_id
    }

    fn submit_as(&self, request_id: &str, kind: &str, payload: Value) -> String {
        let peer = &self.rt.peer;
        let binding = peer.binding(&self.sid, &self.pg, Some(self.lease));
        peer.request(
            "submit",
            json!({"binding": binding, "request_id": request_id, "kind": kind,
                   "payload": payload}),
        )
    }

    fn prompt(&self, text: &str) -> String {
        self.submit("prompt", json!({ "text": text }))
    }

    /// The final receipt of `request_id`: its state and detail.
    async fn settled(&mut self, request_id: &str) -> (String, String) {
        let receipt = final_receipt(&mut self.rt.peer, request_id).await;
        let of = |key: &str| receipt[key].as_str().unwrap_or_default().to_string();
        assert!(
            receipt.get("result").is_none_or(Value::is_null),
            "{receipt}"
        );
        (of("state"), of("detail"))
    }

    /// What the agent did, a line each, without its raw input's.
    fn did(&self) -> Vec<String> {
        let events = std::fs::read_to_string(self.control.join("events")).unwrap_or_default();
        (events.lines())
            .filter(|l| !l.starts_with("input ") && *l != "winch" && *l != "started")
            .map(str::to_string)
            .collect()
    }

    async fn until_it_did(&self, what: &str) {
        let start = Instant::now();
        while !self.did().iter().any(|l| l == what) {
            assert!(start.elapsed() < WAIT, "never {what}: {:?}", self.did());
            tokio::time::sleep(Duration::from_millis(20)).await;
        }
    }

    /// Waits until it did `wanted`, and nothing else. It may write a line after
    /// what the host knows it from.
    async fn it_did(&self, wanted: &[&str]) {
        let start = Instant::now();
        while self.did() != wanted && start.elapsed() < WAIT {
            tokio::time::sleep(Duration::from_millis(20)).await;
        }
        assert_eq!(self.did(), wanted);
    }

    /// The index of the first message from `from` on that `pick` accepts.
    async fn chat_from(&mut self, from: usize, op: &str, pick: impl Fn(&Value) -> bool) -> usize {
        self.rt
            .peer
            .wait_from(from, |v| is_chat(v, op) && pick(&v["data"]))
            .await
    }

    /// Types `keys` at the terminal, on the device's stream of it, after
    /// `typed` inputs.
    async fn type_keys(&mut self, stream: &str, typed: &mut u64, keys: &[u8]) {
        let fields =
            json!({"stream_id": stream, "sequence": *typed, "bytes": STANDARD.encode(keys)});
        let peer = &mut self.rt.peer;
        peer.terminal("input", &self.sid, &self.pg, fields, Some(self.lease));
        let written = |v: &Value| is_terminal(v, "written") && v["data"]["sequence"] == *typed;
        peer.wait(written).await;
        *typed += 1;
    }

    /// `/config` sent and its menu told.
    async fn open_menu(&mut self) {
        let from = self.rt.peer.seen.len();
        let command = self.prompt("/config");
        assert_eq!(self.settled(&command).await, done("sent as a command"));
        self.chat_from(from, "status", |d| d["menu"] == true).await;
    }

    /// The messages of a newly opened conversation's page.
    async fn page(&mut self, conversation: &str) -> Vec<Value> {
        let from = self.rt.peer.seen.len();
        open_chat_any(&mut self.rt.peer, conversation, &self.sid, &self.pg).await;
        take_page(&mut self.rt.peer, from, conversation, None)
            .await
            .0
    }
}

fn done(detail: &str) -> (String, String) {
    ("completed".into(), detail.into())
}

fn refused(detail: &str) -> (String, String) {
    ("rejected".into(), detail.into())
}

/// Agreed points 1, 2 and 9: the message is the device's, live and in a page,
/// with a `turnId` of its own; the chat form completes with `outcome: "done"`
/// and no turn; what the command printed isn't in the chat.
#[test]
fn a_command_completes_and_its_message_stays() {
    local(async {
        let mut rig = Rig::start().await;
        let (sid, pg, lease) = (rig.sid.clone(), rig.pg.clone(), rig.lease);
        let rid = uuid::Uuid::new_v4().to_string();
        let peer = &mut rig.rt.peer;
        let text = "\u{feff}/context \n";
        let seen = submit_until_complete(peer, "conv-1", &sid, &pg, lease, &rid, text).await;
        let complete = &seen.last().unwrap()["data"];
        assert_eq!(complete["op"], "complete", "{complete}");
        assert_eq!(complete["outcome"], "done");
        assert_eq!(complete.get("turnId"), None);
        let at = rig
            .chat_from(0, "message", |d| d["requestId"] == rid.as_str())
            .await;
        let live = rig.rt.peer.seen[at]["data"].clone();
        let turn = format!("command-{rid}");
        for (key, value) in [
            ("role", json!("user")),
            ("origin", json!("remote")),
            ("command", json!(true)),
            ("turnId", json!(turn)),
        ] {
            assert_eq!(live[key], value, "{live}");
        }
        assert_eq!(live["parts"][0]["markdown"], "/context", "{live}");
        rig.it_did(&["printed /context"]).await;
        // A prompt after it is another turn.
        let prompt = rig.prompt("go");
        std::fs::write(rig.control.join("complete"), "").unwrap();
        final_receipt(&mut rig.rt.peer, &prompt).await;
        let page = rig.page("conv-2").await;
        let said: Vec<_> = page.iter().map(|m| (&m["turnId"], &m["command"])).collect();
        assert_eq!(said[0], (&json!(turn), &json!(true)), "{page:#?}");
        let others = &said[1..];
        assert!(others.iter().all(|(t, c)| **t != turn && c.is_null()));
        assert!(!json!(page).to_string().contains("Context usage"));
        rig.rt.shutdown().await;
    });
}

/// Claude Code reads a `\` before the Enter as a new line. A message, one sent
/// while it works and a command go in all the same, and show as they were sent.
#[test]
fn a_text_may_end_in_a_backslash() {
    local(async {
        let mut rig = Rig::start().await;
        std::fs::write(rig.control.join("queue"), "text").unwrap();
        let shows = async |rig: &mut Rig, id: &str, text: &str| {
            let at = rig.chat_from(0, "message", |d| d["requestId"] == id).await;
            let message = &rig.rt.peer.seen[at]["data"];
            assert_eq!(message["parts"][0]["markdown"], text, "{message}");
        };
        let first = rig.prompt("look in C:\\");
        shows(&mut rig, &first, "look in C:\\").await;
        let payload = json!({"text": "and D:\\"});
        let behind = uuid::Uuid::new_v4().to_string();
        let binding = rig.rt.peer.binding(&rig.sid, &rig.pg, Some(rig.lease));
        let submit = json!({"binding": binding, "request_id": behind, "kind": "prompt",
            "payload": payload, "deliver": "queue"});
        rig.rt.peer.request("submit", submit);
        assert_eq!(rig.settled(&behind).await, done("delivered while busy"));
        rig.it_did(&["queued and D:\\ "]).await;
        std::fs::write(rig.control.join("complete"), "").unwrap();
        final_receipt(&mut rig.rt.peer, &first).await;
        shows(&mut rig, &behind, "and D:\\").await;
        let from = rig.rt.peer.seen.len();
        std::fs::write(rig.control.join("complete"), "").unwrap();
        rig.chat_from(from, "status", |d| d["state"] == "ready")
            .await;
        let command = rig.prompt("/context \\");
        assert_eq!(rig.settled(&command).await, done("sent as a command"));
        shows(&mut rig, &command, "/context \\").await;
        rig.rt.shutdown().await;
    });
}

/// Agreed points 3, 3b, 4 and 5: an open menu is told before anything is
/// refused for it, in the `status` event and in `opened`; what is refused is
/// not recorded, so the same request goes in afterwards; an `interrupt` closes
/// the menu, one Escape a level, and one just after it presses nothing.
#[test]
fn an_open_menu_is_told_refuses_and_is_closed() {
    local(async {
        let mut rig = Rig::start().await;
        rig.open_menu().await;
        let (sid, pg) = (rig.sid.clone(), rig.pg.clone());
        let opened = open_chat(&mut rig.rt.peer, "conv-2", &sid, &pg).await;
        assert_eq!(opened["data"]["status"]["menu"], true, "{opened}");
        assert_eq!(opened["data"].get("menu"), None);
        let ready = opened["data"]["status"]["state"] == "ready";
        assert!(ready, "whatever the state: {opened}");
        let prompt = uuid::Uuid::new_v4().to_string();
        for (kind, payload) in [
            ("prompt", json!({"text": "go"})),
            ("prompt", json!({"text": "/context"})),
            ("model", json!({"model": "opus"})),
        ] {
            let id = rig.submit_as(&prompt, kind, payload);
            let reply = rig.rt.peer.reply(&id).await;
            assert_eq!(
                (&reply["op"], &reply["code"], &reply["detail"]),
                (&json!("error"), &json!("busy"), &json!(MENU_OPEN)),
                "{reply}"
            );
        }

        let from = rig.rt.peer.seen.len();
        let interrupt = rig.submit("interrupt", json!({}));
        assert_eq!(rig.settled(&interrupt).await, done("the menu is closed"));
        let at = rig.chat_from(from, "status", |d| d["menu"].is_null()).await;
        assert_eq!(rig.rt.peer.seen[at]["data"]["state"], "ready");
        let closed = ["menu 2", "menu 1", "menu 0"];
        rig.it_did(&closed).await;
        let again = rig.submit("interrupt", json!({}));
        assert_eq!(rig.settled(&again).await, done("the menu is closed"));
        assert_eq!(rig.did(), closed, "no key pressed");

        // The same request, now that the menu is closed.
        let id = rig.submit_as(&prompt, "prompt", json!({"text": "go"}));
        assert_eq!(rig.rt.peer.reply(&id).await["op"], "receipt");
        std::fs::write(rig.control.join("complete"), "").unwrap();
        let receipt = final_receipt(&mut rig.rt.peer, &prompt).await;
        assert_eq!(receipt["state"], "completed", "{receipt}");
        rig.rt.shutdown().await;
    });
}

/// Agreed points 5b and 8: messages sent right after a command wait until it
/// is known what it did. One that meets a menu then is `rejected`, with
/// nothing but the agreed words, after the menu was told.
#[test]
fn messages_sent_right_after_a_command_meet_its_menu() {
    local(async {
        let mut rig = Rig::start().await;
        let command = rig.prompt("/config");
        let prompt = rig.prompt("go");
        let switch = rig.prompt("/context");
        assert_eq!(rig.settled(&command).await, done("sent as a command"));
        assert_eq!(rig.settled(&prompt).await, refused(MENU_OPEN));
        assert_eq!(rig.settled(&switch).await, refused(MENU_OPEN));
        let seen = &rig.rt.peer.seen;
        let told = seen
            .iter()
            .position(|v| is_chat(v, "status") && v["data"]["menu"] == true);
        let refusal = seen.iter().position(|v| {
            is_session(v, "receipt")
                && v["data"]["request_id"] == prompt.as_str()
                && v["data"]["state"] == "rejected"
        });
        assert!(told.unwrap() < refusal.unwrap(), "{seen:#?}");
        assert_eq!(rig.did(), ["menu 2"], "nothing went into the menu");
        rig.rt.shutdown().await;
    });
}

/// Agreed point 8, and a command the agent doesn't know: its input is emptied
/// before the message that waited goes in.
#[test]
fn an_unknown_command_leaves_nothing_in_the_input() {
    local(async {
        let mut rig = Rig::start().await;
        // It stays in the box (as in Codex).
        let command = rig.prompt("/stuck");
        let prompt = rig.prompt("go");
        let unknown = refused("the agent doesn't know this command");
        assert_eq!(rig.settled(&command).await, unknown);
        let at = rig
            .chat_from(0, "message", |d| d["requestId"] == prompt.as_str())
            .await;
        let message = rig.rt.peer.seen[at]["data"].clone();
        assert_eq!(message["parts"][0]["markdown"], "go", "{message}");
        rig.it_did(&["stuck /stuck", "emptied"]).await;
        std::fs::write(rig.control.join("complete"), "").unwrap();
        final_receipt(&mut rig.rt.peer, &prompt).await;
        for text in ["/context\ngo", "/model opus\ngo"] {
            let command = rig.prompt(text);
            assert_eq!(
                rig.settled(&command).await,
                refused("a command is one line")
            );
        }
        // Claude says it in its records.
        let command = rig.prompt("/nosuch");
        assert_eq!(rig.settled(&command).await, unknown);
        let page = rig.page("conv-2").await;
        assert!(page.iter().all(|m| m["command"].is_null()), "{page:#?}");
        rig.rt.shutdown().await;
    });
}

/// A command that starts a turn is one message, followed by that turn; one
/// that clears the agent's own conversation leaves the chat's open, as typed
/// at the terminal.
#[test]
fn a_command_starts_a_turn_or_clears_the_agent() {
    local(async {
        let mut rig = Rig::start().await;
        let command = rig.prompt("/hello");
        assert_eq!(rig.settled(&command).await, done("sent as a command"));
        let from = rig
            .chat_from(0, "status", |d| d["state"] == "working")
            .await;
        std::fs::write(rig.control.join("complete"), "").unwrap();
        rig.chat_from(from, "status", |d| d["state"] == "ready")
            .await;
        let page = rig.page("conv-2").await;
        let said: Vec<_> = page.iter().map(|m| (&m["role"], &m["turnId"])).collect();
        let turn = json!(format!("command-{command}"));
        assert_eq!(
            said,
            [
                (&json!("user"), &turn),
                (&json!("assistant"), &json!("turn-1"))
            ],
            "{page:#?}"
        );
        // Another transcript: the conversation goes on.
        let command = rig.prompt("/clear");
        assert_eq!(rig.settled(&command).await, done("sent as a command"));
        rig.chat_from(0, "message", |d| d["requestId"] == command.as_str())
            .await;
        let prompt = rig.prompt("go");
        rig.chat_from(0, "message", |d| d["requestId"] == prompt.as_str())
            .await;
        let closed = rig.rt.peer.seen.iter().any(|v| is_chat(v, "close"));
        assert!(!closed);
        rig.rt.shutdown().await;
    });
}

/// A command that ends the agent ran.
#[test]
fn a_command_that_ends_the_agent_completes() {
    local(async {
        let mut rig = Rig::start().await;
        let command = rig.prompt("/exit");
        assert_eq!(rig.settled(&command).await, done("sent as a command"));
        rig.chat_from(0, "message", |d| d["requestId"] == command.as_str())
            .await;
        rig.rt.shutdown().await;
    });
}

/// A person at the terminal, while a turn runs: what they type into the menu
/// is no draft once they closed it there; a view they open later isn't the
/// command's menu; what they type into the input box is a draft.
#[test]
fn a_menu_used_at_the_terminal_leaves_no_draft() {
    local(async {
        let mut rig = Rig::start().await;
        let (sid, pg) = (rig.sid.clone(), rig.pg.clone());
        let peer = &mut rig.rt.peer;
        peer.terminal("subscribe", &sid, &pg, json!({}), None);
        let attached = peer.wait(|v| is_terminal(v, "attached")).await;
        let stream = attached["data"]["stream_id"].as_str().unwrap().to_string();
        let mut typed = 0;
        rig.prompt("go");
        rig.chat_from(0, "status", |d| d["state"] == "working")
            .await;
        rig.open_menu().await;
        let from = rig.rt.peer.seen.len();
        for (keys, did) in [
            ("auto", "into the menu auto"),
            ("\x1b", "menu 1"),
            ("\x1b", "menu 0"),
        ] {
            rig.type_keys(&stream, &mut typed, keys.as_bytes()).await;
            rig.until_it_did(did).await;
        }
        rig.chat_from(from, "status", |d| d["menu"].is_null()).await;
        let command = rig.prompt("/stuck");
        let unknown = refused("the agent doesn't know this command");
        assert_eq!(rig.settled(&command).await, unknown, "typed: no draft");

        // The box has to stand for 2 s first.
        tokio::time::sleep(Duration::from_millis(2500)).await;
        rig.type_keys(&stream, &mut typed, b"\x0f").await;
        rig.until_it_did("view").await;
        tokio::time::sleep(Duration::from_millis(500)).await;
        let opened = open_chat_any(&mut rig.rt.peer, "conv-2", &sid, &pg).await;
        let status = &opened["data"]["status"];
        assert_eq!(
            (&status["state"], &status["menu"]),
            (&json!("working"), &Value::Null)
        );
        rig.type_keys(&stream, &mut typed, b"\x1b").await;

        let from = rig.rt.peer.seen.len();
        std::fs::write(rig.control.join("complete"), "").unwrap();
        rig.chat_from(from, "status", |d| d["state"] == "ready")
            .await;
        let command = rig.prompt("/context");
        assert_eq!(rig.settled(&command).await, done("sent as a command"));
        rig.type_keys(&stream, &mut typed, b"fix").await;
        let command = rig.prompt("/context");
        let draft = refused("the terminal has unsent input; finish or clear it there");
        assert_eq!(rig.settled(&command).await, draft);
        rig.rt.shutdown().await;
    });
}

/// A menu that takes no Escape: one is pressed, the interrupt is refused, and
/// the session doesn't refuse messages for good.
#[test]
fn a_menu_that_does_not_close_holds_nothing_for_good() {
    local(async {
        let mut rig = Rig::start().await;
        rig.open_menu().await;
        std::fs::write(rig.control.join("deaf"), "").unwrap();
        let from = rig.rt.peer.seen.len();
        let interrupt = rig.submit("interrupt", json!({}));
        let refusal = refused("the menu didn't close; use the terminal");
        assert_eq!(rig.settled(&interrupt).await, refusal);
        rig.it_did(&["menu 2", "deaf"]).await;
        rig.chat_from(from, "status", |d| d["menu"].is_null()).await;
        let prompt = rig.prompt("go");
        rig.until_it_did("into the menu go").await;
        // The next interrupt is one again: no "the menu is closed".
        let interrupt = rig.submit("interrupt", json!({}));
        assert_eq!(rig.settled(&interrupt).await, done("no turn was running"));
        drop(prompt);
        rig.rt.shutdown().await;
    });
}
