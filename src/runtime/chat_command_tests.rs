// A `!` command of the chat (session-v1 R9.19 "`!` in the chat") in the
// bridge, over the devices' real channels (`Astation`, `command_pass_tests.rs`).
// The agent is `fake-agent.py` with Claude Code's input box and its shell mode.
// The rules of the lease and of the restart are in `session_protocol/host_tests.rs`,
// what the worker sees on the screen in `worker_shell_tests.rs`.

use atem_client::session::wire as session_wire;
use base64::{Engine as _, engine::general_purpose::STANDARD};

/// What the bridge sends beside `host.commands`: a session message or a
/// chat-v1 one, as its `data`.
fn other_message(event: atem_client::connect::Event) -> Option<Value> {
    use atem_client::connect::Event;
    match event {
        Event::Session(message) => {
            let message = session_wire::Envelope::Session(message);
            Some(session_wire::to_value(&message)["data"].take())
        }
        Event::Family(family) => family.data,
        _ => None,
    }
}

/// The rig with the agent's input box, commands turned on, and the chats of the
/// phone and the tablet open.
async fn with_shell(root: &Path) -> (LocalRig, Astation) {
    std::fs::create_dir_all(root.join("fake")).unwrap();
    std::fs::write(root.join("fake/box"), "").unwrap();
    let mut rig = LocalRig::new(root).await;
    // The agent is ready before it draws its box, whose last line this is.
    let drawn = |r: &LocalRig| r.sessions[&r.sid].screen().contents();
    rig.until(|r| drawn(r).contains("? for shortcuts")).await;
    let mut a = Astation::new(&mut rig, root);
    assert_eq!(a.set(&mut rig, "mac", true)["on"], true);
    for handle in ["phone", "tablet"] {
        a.open_chat(&mut rig, handle);
    }
    a.events(&mut rig);
    a.heard.clear();
    (rig, a)
}

impl Astation {
    fn open_chat(&mut self, rig: &mut LocalRig, handle: &str) {
        let sid = rig.sid.to_string();
        let client = self.client(handle);
        let binding = client.binding(&sid, 1).unwrap();
        let open = json!({"type": "agentChat", "data": {"v": 1, "op": "open",
            "conversationId": format!("c-{handle}"), "agentId": sid, "binding": binding}});
        let frame = client.send(&open, 1).unwrap();
        envelope_in(rig, &envelope::frame(handle, &frame));
        passes(rig, 1);
        self.read(rig);
        let opened = |(to, data): &(&str, Value)| *to == handle && data["op"] == "opened";
        assert!(self.heard.iter().any(opened), "{:?}", self.heard);
    }

    /// What `handle`'s device signs to have the rig's agent run `text`.
    fn shell(&self, rig: &LocalRig, handle: &str, text: &str) -> Command {
        let client = &self.clients[handle];
        let request = client.chat_command_request(&self.log.log, rig.sid.as_str(), text, 1);
        request.unwrap().statement().clone()
    }

    fn sign_shell(&self, rig: &LocalRig, handle: &str, text: &str) -> SignedStatement {
        self.sign_as(device_of(handle), &self.shell(rig, handle, text))
    }

    /// Sent as the core sends it: the answer.
    fn submit(&mut self, rig: &mut LocalRig, handle: &str, signed: &SignedStatement) -> Value {
        let sent = self.client(handle).submit_chat_command(signed, 1).unwrap();
        self.answer(rig, handle, sent)
    }

    /// `text` confirmed on `handle`'s device: the request's id and the answer.
    fn bang(&mut self, rig: &mut LocalRig, handle: &str, text: &str) -> (String, Value) {
        let command = self.shell(rig, handle, text);
        let signed = self.sign_as(device_of(handle), &command);
        (command.run_id, self.submit(rig, handle, &signed))
    }

    /// An acquiring prompt with `payload`, `change` made to its `data`, with none
    /// of the core's own checks: its frame and the message's id.
    fn prompt_frame(
        &mut self,
        rig: &LocalRig,
        handle: &str,
        request_id: &str,
        payload: Value,
        change: impl FnOnce(&mut Value),
    ) -> (String, Vec<u8>) {
        let (id, client) = (id(), self.client(handle));
        let mut binding = json!(client.binding(rig.sid.as_str(), 1).unwrap());
        binding.as_object_mut().unwrap().remove("lease_epoch");
        let mut message = json!({"type": "session", "data": {
            "v": 1, "op": "submit", "id": id, "binding": binding, "request_id": request_id,
            "kind": "prompt", "payload": payload, "acquire": true,
        }});
        change(&mut message["data"]);
        let frame = client.seal_unchecked(&message, 1).unwrap();
        (id, frame)
    }

    /// `prompt_frame` sent: the answer.
    fn prompt_as(
        &mut self,
        rig: &mut LocalRig,
        handle: &str,
        request_id: &str,
        payload: Value,
        change: impl FnOnce(&mut Value),
    ) -> Value {
        let sent = self.prompt_frame(rig, handle, request_id, payload, change);
        self.answer(rig, handle, sent)
    }

    /// Passes until `handle` got a message that `what` accepts.
    async fn hears(
        &mut self,
        rig: &mut LocalRig,
        handle: &str,
        what: impl Fn(&Value) -> bool,
    ) -> Value {
        let start = Instant::now();
        loop {
            passes(rig, 1);
            self.read(rig);
            let wanted = |(to, data): &(&str, Value)| *to == handle && what(data);
            if let Some(at) = self.heard.iter().position(wanted) {
                return self.heard.remove(at).1;
            }
            assert!(
                start.elapsed() < Duration::from_secs(20),
                "{handle} never heard it: {:?}, the agent {:?}",
                self.chat_of(handle),
                did(rig)
            );
            tokio::time::sleep(Duration::from_millis(5)).await;
        }
    }

    /// What `handle` got of the chat and of its requests.
    fn chat_of(&self, handle: &str) -> Vec<&Value> {
        let ops = [
            "receipt", "message", "status", "accepted", "complete", "error",
        ];
        let of = |(to, data): &&(&str, Value)| {
            *to == handle && ops.contains(&data["op"].as_str().unwrap_or_default())
        };
        self.heard.iter().filter(of).map(|(_, data)| data).collect()
    }

    /// The final receipt of `request_id`: its state and its detail.
    async fn settled(
        &mut self,
        rig: &mut LocalRig,
        handle: &str,
        request_id: &str,
    ) -> (String, String) {
        let receipt = self
            .hears(rig, handle, |data| {
                let state = data["state"].as_str().unwrap_or_default();
                let last = !matches!(state, "accepted" | "executing");
                data["op"] == "receipt" && data["request_id"] == request_id && last
            })
            .await;
        assert!(receipt["result"].is_null(), "{receipt}");
        let of = |key: &str| receipt[key].as_str().unwrap_or_default().to_owned();
        (of("state"), of("detail"))
    }

    async fn is(&mut self, rig: &mut LocalRig, handle: &str, state: &str) -> Value {
        let is = |data: &Value| data["op"] == "status" && data["state"] == state;
        self.hears(rig, handle, is).await
    }

    /// The end of the turn of `request_id`, as chat-v1 tells it.
    async fn over(&mut self, rig: &mut LocalRig, handle: &str, request_id: &str) -> Value {
        let over = |data: &Value| data["op"] == "complete" && data["requestId"] == request_id;
        self.hears(rig, handle, over).await
    }

    fn release(&mut self, rig: &mut LocalRig, handle: &str) {
        let sid = rig.sid.to_string();
        let sent = self.client(handle).release(&sid, 1).unwrap();
        self.answer(rig, handle, sent);
    }

    /// Stop, under the lease `handle` holds: the request's id.
    fn interrupt(&mut self, rig: &mut LocalRig, handle: &str) -> String {
        let (request_id, sid) = (id(), rig.sid.to_string());
        let client = self.client(handle);
        let binding = client.binding(&sid, 1).unwrap();
        assert!(binding.lease_epoch.is_some(), "{handle} holds the lease");
        let message = json!({"type": "session", "data": {
            "v": 1, "op": "submit", "id": id(), "binding": binding,
            "request_id": request_id, "kind": "interrupt", "payload": {},
        }});
        let frame = client.send(&message, 1).unwrap();
        envelope_in(rig, &envelope::frame(handle, &frame));
        request_id
    }
}

/// The payload of a prompt that carries `signed`.
fn shell_payload(text: &str, signed: &SignedStatement) -> Value {
    json!({"text": text, "command": {
        "statement": STANDARD.encode(&signed.statement),
        "signature": STANDARD.encode(&signed.signature),
    }})
}

/// What the agent did, a line each, without its raw input's.
fn did(rig: &LocalRig) -> Vec<String> {
    let events = std::fs::read_to_string(rig.fake.join("events")).unwrap_or_default();
    (events.lines())
        .filter(|l| !l.starts_with("input ") && *l != "winch" && *l != "started")
        .map(str::to_owned)
        .collect()
}

/// Passes until the agent did `wanted`, and nothing else. It writes the line of
/// a turn's end after the record that the host knows the end from.
async fn it_did(rig: &mut LocalRig, wanted: &[&str]) {
    let late = Instant::now() + Duration::from_secs(20);
    rig.until(|r| did(r) == wanted || Instant::now() > late)
        .await;
    assert_eq!(did(rig), wanted);
}

fn tell(rig: &LocalRig, what: &str) {
    std::fs::write(rig.fake.join(what), "").unwrap();
}

fn receipt(answer: &Value) -> &str {
    assert_eq!(answer["op"], "receipt", "{answer}");
    answer["state"].as_str().unwrap()
}

const TYPED: (&str, &str) = ("completed", "sent as a command");

fn as_strs((state, detail): &(String, String)) -> (&str, &str) {
    (state, detail)
}

const BUSY: &str = "the agent is busy; wait for the current turn to finish";

/// One command from its confirmation to the agent's answer. Its message is on
/// every device at once, and the record joins it; the agent works until its
/// answer ended. A run of the CMD tab beside it changes nothing.
#[test]
fn a_shell_command_runs_and_is_told_to_its_end() {
    local_test(async |root| {
        let (mut rig, mut a) = with_shell(root).await;
        let (run, answer) = a.run(&mut rig, "mac", "sleep 600");
        assert_eq!(answer["op"], "command", "{answer}");

        let text = "!echo \"<out> & $((6 * 7))\"; until [ -e go ]; do sleep 0.05; done";
        let command = a.shell(&rig, "phone", &format!(" {text}\n"));
        let CommandKind::Chat(chat) = &command.kind else {
            panic!("{command:?}")
        };
        assert_eq!(chat.text, text, "the blanks around it are left out");
        let signed = a.sign_as("dev-phone", &command);
        let id = command.run_id.clone();
        assert_eq!(receipt(&a.submit(&mut rig, "phone", &signed)), "accepted");
        let settled = a.settled(&mut rig, "phone", &id).await;
        assert_eq!(as_strs(&settled), TYPED);
        let its_message = |data: &Value| data["op"] == "message" && data["requestId"] == *id;
        let mut messages = Vec::new();
        for handle in ["phone", "tablet"] {
            let message = a.hears(&mut rig, handle, its_message).await;
            assert_eq!(message["command"], true, "{message}");
            assert_eq!(message["parts"][0]["markdown"], text, "{message}");
            assert_eq!(message["parts"].as_array().unwrap().len(), 1, "{message}");
            a.is(&mut rig, handle, "working").await;
            messages.push(message["messageId"].clone());
        }
        it_did(&mut rig, &[&format!("shell {text}")]).await;
        assert_eq!(messages[0], messages[1]);
        // One more while it runs, and the same one again.
        assert_eq!(
            error(&a.bang(&mut rig, "phone", "!x").1),
            ("busy", Some(BUSY))
        );
        let again = a.submit(&mut rig, "phone", &signed);
        assert_eq!(
            (receipt(&again), &again["detail"]),
            ("completed", &json!(TYPED.1))
        );

        std::fs::write(rig.sessions[&rig.sid].cwd.join("go"), "").unwrap();
        for handle in ["phone", "tablet"] {
            let printed = |data: &Value| its_message(data) && !data["parts"][1].is_null();
            let message = a.hears(&mut rig, handle, printed).await;
            assert_eq!(message["messageId"], messages[0], "{message}");
            let output = &message["parts"][1];
            assert_eq!(
                (&output["kind"], &output["text"]),
                (&json!("output"), &json!("<out> & 42"))
            );
        }
        assert_eq!(
            rig.sessions[&rig.sid].chat.status().state,
            ChatState::Working
        );
        tell(&rig, "complete");
        for handle in ["phone", "tablet"] {
            assert_eq!(a.over(&mut rig, handle, &id).await["outcome"], "done");
            a.is(&mut rig, handle, "ready").await;
        }
        // It wasn't typed again, and the other one still runs.
        let lines = ["shell", "ran"].map(|did| format!("{did} {text}"));
        it_did(&mut rig, &[&lines[0], &lines[1], "completed turn-1"]).await;
        let sid = rig.sid.to_string();
        assert_eq!(a.stop(&mut rig, "mac", &sid, &run)["op"], "command");
    });
}

/// Stop: the command ends, its text is taken out of the agent's input, and the
/// next message is a message.
#[test]
fn a_stop_leaves_nothing_of_a_shell_command() {
    local_test(async |root| {
        let (mut rig, mut a) = with_shell(root).await;
        let (shell, answer) = a.bang(&mut rig, "phone", "!sleep 600");
        assert_eq!(receipt(&answer), "accepted");
        a.settled(&mut rig, "phone", &shell).await;
        a.is(&mut rig, "phone", "working").await;
        let stop = a.interrupt(&mut rig, "phone");
        let settled = a.settled(&mut rig, "phone", &stop).await;
        assert_eq!(settled.0, "completed", "{settled:?}");
        for handle in ["phone", "tablet"] {
            let over = a.over(&mut rig, handle, &shell).await;
            assert_eq!(over["outcome"], "interrupted");
            let ready = a.is(&mut rig, handle, "ready").await;
            assert!(ready["detail"].is_null(), "{ready}");
        }
        let stopped = ["shell !sleep 600", "stopped !sleep 600", "emptied"];
        it_did(&mut rig, &stopped).await;
        let (after, sid) = (id(), rig.sid.to_string());
        let sent = a
            .client("phone")
            .submit_prompt(&sid, &after, "hello", &[], None, 1);
        assert_eq!(
            receipt(&a.answer(&mut rig, "phone", sent.unwrap())),
            "accepted"
        );
        rig.until(|r| input(r).contains("hello")).await;
        tell(&rig, "complete");
        a.over(&mut rig, "phone", &after).await;
        it_did(&mut rig, &[&stopped[..], &["completed turn-2"]].concat()).await;
    });
}

/// What is sent while Claude Code runs a command waits here, not in its queue:
/// from there a Stop would put it back into the box, beside the command. A `/`
/// command never waits, so it is refused. Once the output is there Claude answers,
/// and takes a message as in any turn.
#[test]
fn what_is_sent_while_claude_runs_a_command_waits_here() {
    local_test(async |root| {
        let (mut rig, mut a) = with_shell(root).await;
        let text = "!until [ -e go ]; do sleep 0.05; done";
        let (shell, answer) = a.bang(&mut rig, "phone", text);
        assert_eq!(receipt(&answer), "accepted");
        assert_eq!(as_strs(&a.settled(&mut rig, "phone", &shell).await), TYPED);
        let sends = |a: &mut Astation, rig: &mut LocalRig, text: &str| {
            let (request_id, sid) = (id(), rig.sid.to_string());
            let queue = Some(session_wire::Deliver::Queue);
            let sent = (a.client("phone")).submit_prompt(&sid, &request_id, text, &[], queue, 1);
            assert_eq!(receipt(&a.answer(rig, "phone", sent.unwrap())), "accepted");
            request_id
        };
        let slash = sends(&mut a, &mut rig, "/context");
        let settled = a.settled(&mut rig, "phone", &slash).await;
        assert_eq!(as_strs(&settled), ("rejected", BUSY));
        let said = sends(&mut a, &mut rig, "hello");
        let waits = |data: &Value| data["waiting"]["reason"] == "agent";
        let status = a.hears(&mut rig, "phone", waits).await;
        assert_eq!(status["state"], "working", "{status}");
        assert_eq!(status["waiting"], json!({"n": 1, "reason": "agent"}));
        assert!(!input(&rig).contains("hello"));

        std::fs::write(rig.sessions[&rig.sid].cwd.join("go"), "").unwrap();
        let settled = a.settled(&mut rig, "phone", &said).await;
        assert_eq!(as_strs(&settled), ("completed", "delivered while busy"));
        let ran = [format!("shell {text}"), format!("ran {text}")];
        it_did(&mut rig, &[&ran[0], &ran[1]]).await;
    });
}

/// A draft that was set aside with Ctrl+S is somebody's unsent input for a `!`. A
/// message goes in beside it, also right after a `!` was refused.
#[test]
fn a_shell_command_beside_a_draft_holds_up_no_message() {
    local_test(async |root| {
        let (mut rig, mut a) = with_shell(root).await;
        let sid = rig.sid.clone();
        tell(&rig, "stash");
        for keys in [&b"abc"[..], b"\x13"] {
            rig.sessions.get_mut(&sid).unwrap().write(keys).unwrap();
        }
        rig.until(|r| {
            let session = &r.sessions[&sid];
            session.draft_aside && !session.chat.has_unsent_input(session.draft_count())
        })
        .await;
        let (_, refused) = a.bang(&mut rig, "phone", "!echo x");
        let client = a.client("phone");
        let sent = client.submit_prompt(sid.as_str(), &id(), "hello", &[], None, 1);
        let said = a.answer(&mut rig, "phone", sent.unwrap());
        assert_eq!(
            (&refused["op"], &said["op"]),
            (&json!("error"), &json!("receipt"))
        );
        assert_eq!(
            error(&refused),
            (
                "busy",
                Some(crate::session_protocol::host::DETAIL_UNSENT_INPUT)
            )
        );
        rig.until(|r| input(r).contains("hello")).await;
    });
}

/// One that the agent leaves in its input is taken out, and never ran, nor does
/// one that Claude Code wouldn't take.
#[test]
fn a_shell_command_that_isnt_taken_is_rejected() {
    local_test(async |root| {
        let (mut rig, mut a) = with_shell(root).await;
        tell(&rig, "untaken");
        let (id, answer) = a.bang(&mut rig, "phone", "!echo x");
        assert_eq!(receipt(&answer), "accepted");
        let settled = a.settled(&mut rig, "phone", &id).await;
        let why = "the agent didn't take the command";
        assert_eq!(as_strs(&settled), ("rejected", why));
        it_did(&mut rig, &["left !echo x", "emptied"]).await;
        std::fs::remove_file(rig.fake.join("untaken")).unwrap();
        let (id, answer) = a.bang(&mut rig, "phone", "!echo x\\");
        assert_eq!(receipt(&answer), "accepted", "{answer}");
        let settled = a.settled(&mut rig, "phone", &id).await;
        let why = "Claude Code reads a \\ at the end as a new line";
        assert_eq!(as_strs(&settled), ("rejected", why));
        let (id, answer) = a.bang(&mut rig, "phone", "!echo x");
        assert_eq!(receipt(&answer), "accepted", "{answer}");
        assert_eq!(as_strs(&a.settled(&mut rig, "phone", &id).await), TYPED);
    });
}

/// What the host refuses is told in one order, whatever else is wrong, and
/// types nothing. A submit that has everything wrong gets the first line; each
/// next one has that right.
#[test]
fn the_refusals_of_a_shell_command_come_in_their_order() {
    local_test(async |root| {
        let (mut rig, mut a) = with_shell(root).await;
        // The tablet has the lease, and the agent works for it.
        let sid = rig.sid.to_string();
        let prompt = id();
        let sent = (a.client("tablet")).submit_prompt(&sid, &prompt, "hello", &[], None, 1);
        assert_eq!(
            receipt(&a.answer(&mut rig, "tablet", sent.unwrap())),
            "accepted"
        );
        a.is(&mut rig, "phone", "working").await;
        a.set(&mut rig, "mac", false);

        // `text` in a statement of the phone's own, signed as it is.
        let signed = |a: &Astation, rig: &LocalRig, text: &str| {
            let mut command = a.shell(rig, "phone", "!x");
            if let CommandKind::Chat(chat) = &mut command.kind {
                chat.text = text.into();
            }
            (command.run_id.clone(), a.sign_as("dev-phone", &command))
        };
        let extra = |files: bool, deliver: bool| {
            move |data: &mut Value| {
                if files {
                    data["payload"]["files"] = json!([id()]);
                }
                if deliver {
                    data["deliver"] = json!("queue");
                }
            }
        };
        let unsigned = json!({"text": "!\u{202e}\n"});
        let all = |a: &mut Astation, rig: &mut LocalRig| {
            a.prompt_as(rig, "phone", &id(), unsigned.clone(), extra(true, true))
        };
        assert_eq!(error(&all(&mut a, &mut rig)), IS_OFF);
        a.set(&mut rig, "mac", true);
        let why = "a ! command needs its confirmation";
        assert_eq!(
            error(&all(&mut a, &mut rig)),
            ("invalid_request", Some(why))
        );
        for (text, files, deliver, why) in [
            (" x\u{202e}\n", true, true, "text has a hidden character"),
            (" !\n", true, true, "a ! command starts with the !"),
            ("! \n", true, true, "a ! command is empty"),
            ("!a\nb", true, true, "a command is one line"),
            ("!a", true, true, "a ! command takes no files"),
            ("!a", false, true, "a ! command never waits"),
        ] {
            let (run, signed) = signed(&a, &rig, text);
            let payload = shell_payload(text, &signed);
            let answer = a.prompt_as(&mut rig, "phone", &run, payload, extra(files, deliver));
            assert_eq!(error(&answer), ("invalid_request", Some(why)), "{text:?}");
        }
        // The statement's own.
        let (run, good) = signed(&a, &rig, "!touch ran");
        let mut wrong = good.clone();
        wrong.signature[5] ^= 1;
        let payload = shell_payload("!touch ran", &wrong);
        let answer = a.prompt_as(&mut rig, "phone", &run, payload, |_| {});
        assert_eq!(error(&answer), DOESNT_FIT);
        for (request_id, text) in [(id(), "!touch ran"), (run.clone(), "!touch it")] {
            let payload = shell_payload(text, &good);
            let answer = a.prompt_as(&mut rig, "phone", &request_id, payload, |_| {});
            assert_eq!(error(&answer), DOESNT_FIT, "{text}");
        }
        let run_of_tab = a.command(&rig, "phone", "!touch ran");
        let payload = shell_payload("!touch ran", &a.sign_as("dev-phone", &run_of_tab));
        let answer = a.prompt_as(&mut rig, "phone", &run_of_tab.run_id, payload, |_| {});
        let why = "the statement's kind isn't chat";
        assert_eq!(error(&answer), ("invalid_request", Some(why)));
        // It was verified for this connection above, so it is used up.
        let used = ("request_id_reused", None);
        assert_eq!(error(&a.submit(&mut rig, "phone", &good)), used);

        // The lease's, then the agent's.
        let (_, answer) = a.bang(&mut rig, "phone", "!touch ran");
        assert_eq!(error(&answer), ("lease_held", None));
        let sent = a.client("tablet").release(&sid, 1).unwrap();
        a.answer(&mut rig, "tablet", sent);
        let busy = signed(&a, &rig, "!touch ran").1;
        let answer = a.submit(&mut rig, "phone", &busy);
        assert_eq!(error(&answer), ("busy", Some(BUSY)));
        assert_eq!(rig.bridge.host.lease_holder(&sid), None, "no lease moved");
        tell(&rig, "complete");
        a.is(&mut rig, "phone", "ready").await;
        assert_eq!(error(&a.submit(&mut rig, "phone", &busy)), used);
        it_did(&mut rig, &["completed turn-1"]).await;

        // Nothing is wrong now.
        let (shell, answer) = a.bang(&mut rig, "phone", "!touch ran");
        assert_eq!(receipt(&answer), "accepted");
        a.settled(&mut rig, "phone", &shell).await;
        let ran = rig.sessions[&rig.sid].cwd.join("ran");
        rig.until(|_| ran.exists()).await;
    });
}

/// The switch turned off, and a `!` of another device right behind it: both are
/// read in one pass, and the second doesn't run.
#[test]
fn the_switch_counts_for_what_is_read_after_it() {
    local_test(async |root| {
        let (mut rig, mut a) = with_shell(root).await;
        let off = a.client("mac").send_commands_set(None, 1).unwrap();
        let signed = a.sign_shell(&rig, "phone", "!touch ran");
        let bang = a.client("phone").submit_chat_command(&signed, 1).unwrap();
        for (handle, frame) in [("mac", &off.1), ("phone", &bang.1)] {
            envelope_in(&mut rig, &envelope::frame(handle, frame));
        }
        passes(&mut rig, 1);
        a.read(&mut rig);
        let mut got = a.heard.iter().chain(&a.events);
        let of = |(to, data): &&(&str, Value)| *to == "phone" && data["re"] == *bang.0;
        assert_eq!(error(&got.find(of).expect("an answer").1), IS_OFF);
        assert_eq!(did(&rig), [""; 0]);
    });
}

/// The lease's holder keeps it: the command is refused and used up. A new one
/// with the takeover goes in.
#[test]
fn a_shell_command_takes_the_lease_over_only_when_it_says_so() {
    local_test(async |root| {
        let (mut rig, mut a) = with_shell(root).await;
        let sid = rig.sid.to_string();
        let sent = a.client("tablet").acquire(&sid, false, 1).unwrap();
        a.answer(&mut rig, "tablet", sent);
        let refused = a.sign_shell(&rig, "phone", "!echo x");
        let answer = a.submit(&mut rig, "phone", &refused);
        assert_eq!(error(&answer), ("lease_held", None));
        let holder = rig
            .bridge
            .host
            .descriptor_of(&sid)
            .unwrap()
            .controller
            .clone();
        let holder = json!(holder.expect("the tablet's"));
        let over = |data: &mut Value| {
            data["takeover"] = json!(true);
            data["expected_controller"] = holder.clone();
        };
        for (text, signed, state) in [
            ("!echo x", refused, None),
            (
                "!echo y",
                a.sign_shell(&rig, "phone", "!echo y"),
                Some("accepted"),
            ),
        ] {
            let run = Command::parse(&signed.statement).unwrap().run_id;
            let payload = shell_payload(text, &signed);
            let answer = a.prompt_as(&mut rig, "phone", &run, payload, over);
            match state {
                Some(state) => assert_eq!(receipt(&answer), state),
                None => assert_eq!(error(&answer), ("request_id_reused", None)),
            }
        }
        rig.until(|r| did(r).iter().any(|l| l == "ran !echo y"))
            .await;
    });
}

/// The CMD tab and the chat have one memory of the ids: none counts twice on a
/// connection.
#[test]
fn an_id_counts_once_in_the_tab_and_the_chat() {
    local_test(async |root| {
        let (mut rig, mut a) = with_shell(root).await;
        let in_tab = a.command(&rig, "phone", "true");
        let of_id = |command: &Command, run_id: &str| Command {
            run_id: run_id.into(),
            ..command.clone()
        };
        let signed = a.sign_as("dev-phone", &in_tab);
        assert_eq!(a.send(&mut rig, "phone", &signed)["op"], "command");
        let in_chat = of_id(&a.shell(&rig, "phone", "!echo x"), &in_tab.run_id);
        let signed = a.sign_as("dev-phone", &in_chat);
        let used = ("request_id_reused", None);
        assert_eq!(error(&a.submit(&mut rig, "phone", &signed)), used);
        // Also when the tab's run is another device's.
        a.connect(&mut rig, "mac-2");
        let in_chat = of_id(&a.shell(&rig, "mac-2", "!echo x"), &in_tab.run_id);
        let signed = a.sign_as(MAC, &in_chat);
        assert_eq!(error(&a.submit(&mut rig, "mac-2", &signed)), used);

        let (shell, answer) = a.bang(&mut rig, "phone", "!echo x");
        assert_eq!(receipt(&answer), "accepted");
        let again = of_id(&a.command(&rig, "phone", "true"), &shell);
        let signed = a.sign_as("dev-phone", &again);
        assert_eq!(error(&a.send(&mut rig, "phone", &signed)), used);
    });
}

/// It counts for five minutes from its confirmation, and one that comes later
/// is used up.
#[test]
fn a_shell_command_counts_for_five_minutes() {
    local_test(async |root| {
        let (mut rig, mut a) = with_shell(root).await;
        // The host's answer to `signed` when it comes `later` ms later.
        let held = |rig: &mut LocalRig, a: &mut Astation, signed: &SignedStatement, later: u64| {
            let (id, frame) = a.client("phone").submit_chat_command(signed, 1).unwrap();
            let text = envelope::frame("phone", &frame);
            let _ = rig.bridge.r9_call(|r9, parts| r9.on_envelope(&text, parts));
            let mut calls = rig.bridge.r9.take_chat_commands();
            assert_eq!(calls.len(), 1);
            let mut call = calls.remove(0);
            call.elapsed_ms += later;
            let mut cx = Cx {
                client: &rig.app.astation_client,
                sessions: &mut rig.sessions,
            };
            rig.bridge.chat_command(call, &mut cx);
            passes(rig, 1);
            a.read(rig);
            let of = |(_, data): &(&str, Value)| data["re"] == *id;
            let mut got = std::mem::take(&mut a.events);
            got.append(&mut a.heard);
            got.into_iter().find(of).expect("an answer").1
        };
        const MINUTES: u64 = 5 * 60 * 1000;
        let [old, now] = ["!echo old", "!echo now"].map(|text| a.sign_shell(&rig, "phone", text));
        let ahead = Command {
            age_ms: 60_000,
            ..a.shell(&rig, "phone", "!echo ahead")
        };
        let ahead = a.sign_as("dev-phone", &ahead);
        let late = held(&mut rig, &mut a, &old, MINUTES + 1);
        assert_eq!(
            error(&late),
            ("stale_target", Some("confirmed too long ago"))
        );
        let early = held(&mut rig, &mut a, &ahead, 0);
        assert_eq!(
            error(&early),
            ("stale_target", Some("its time doesn't fit"))
        );
        let again = held(&mut rig, &mut a, &old, 0);
        assert_eq!(error(&again), ("request_id_reused", None));
        let taken = held(&mut rig, &mut a, &now, MINUTES - 60_000);
        assert_eq!(receipt(&taken), "accepted");
        let id = Command::parse(&now.statement).unwrap().run_id;
        assert_eq!(as_strs(&a.settled(&mut rig, "phone", &id).await), TYPED);
        // One that was taken gets its receipt also much later.
        assert_eq!(
            receipt(&held(&mut rig, &mut a, &now, MINUTES + 1)),
            "completed"
        );
    });
}

/// `command_open` and `receipt_query` on a new connection, one right after the
/// other: from the first one on nothing that is read of the older connection
/// runs, in the chat or in the CMD tab, also when the host refuses it.
#[test]
fn a_question_on_a_new_connection_ends_the_older_one_at_once() {
    local_test(async |root| {
        let (mut rig, mut a) = with_shell(root).await;
        let (sid, nowhere) = (rig.sid.to_string(), SessionId::new().to_string());
        let query = |a: &mut Astation, handle: &str, run: &str| {
            let ids = [run.to_owned()];
            a.client(handle).receipt_query(&sid, &ids, 1, None).unwrap()
        };
        let send = |rig: &mut LocalRig, handle: &str, frame: &[u8]| {
            envelope_in(rig, &envelope::frame(handle, frame));
        };
        let mut old = "phone";
        for (new, on, session, waiting) in [
            ("phone-2", true, &sid, 0),
            ("phone-3", false, &sid, 0),
            ("phone-4", true, &nowhere, 0),
            ("phone-5", true, &sid, 64),
        ] {
            let shell = a.shell(&rig, old, "!touch old");
            let signed = a.sign_as("dev-phone", &shell);
            let submit = a.client(old).submit_chat_command(&signed, 1).unwrap();
            let run = a.command(&rig, old, "touch old");
            let run = a.sign_as("dev-phone", &run);
            let run = a.client(old).send_command_run(&run, 1).unwrap();
            a.connect(&mut rig, new);
            a.set(&mut rig, "mac", on);
            // What waits in the host's queue already.
            for _ in 0..waiting {
                let [_, _, _, read] = unsigned(&sid);
                let frame = a.client("mac").seal_unchecked(&read.to_json(), 1);
                send(&mut rig, "mac", &frame.unwrap());
            }
            let open = a.client(new).send_command_open(Some(session), 1).unwrap();
            let query = query(&mut a, new, &shell.run_id);
            for (handle, frame) in [
                (new, &open.1),
                (new, &query.1),
                (old, &submit.1),
                (old, &run.1),
            ] {
                send(&mut rig, handle, frame);
            }
            passes(&mut rig, 1);
            a.read(&mut rig);
            let answer = |a: &Astation, handle: &str, id: &str| {
                let got = a.events.iter().chain(&a.heard);
                let mut of = got.filter(|(to, data)| *to == handle && data["re"] == *id);
                of.next().expect("an answer").1.clone()
            };
            let opened = answer(&a, new, &open.0);
            match (on, waiting) {
                (true, 0) if *session == sid => assert_eq!(opened["runs"], json!([])),
                (true, 0) => assert_eq!(error(&opened).0, "unknown_session"),
                (true, _) => assert_eq!(error(&opened).0, "busy"),
                (false, _) => assert_eq!(error(&opened), IS_OFF),
            }
            let queried = answer(&a, new, &query.0);
            assert_eq!(queried["receipts"], json!([]), "{queried}");
            let refused = match on {
                true => ("stale_target", None),
                false => IS_OFF,
            };
            assert_eq!(error(&answer(&a, old, &submit.0)), refused, "{new}");
            assert_eq!(
                error(&answer(&a, old, &run.0)),
                ("stale_target", None),
                "{new}"
            );
            a.set(&mut rig, "mac", true);
            a.events.clear();
            a.heard.clear();
            old = new;
        }
        assert!(did(&rig).is_empty(), "{:?}", did(&rig));
        assert!(rig.bridge.commands.runs.list(&sid).is_empty());

        // What was read before it ran, and the answers say so.
        let shell = a.shell(&rig, old, "!sleep 600");
        let signed = a.sign_as("dev-phone", &shell);
        let submit = a.client(old).submit_chat_command(&signed, 1).unwrap();
        let run = a.command(&rig, old, "sleep 600");
        let of_tab = a.sign_as("dev-phone", &run);
        let sent = a.client(old).send_command_run(&of_tab, 1).unwrap();
        a.connect(&mut rig, "phone-6");
        let open = a
            .client("phone-6")
            .send_command_open(Some(&sid), 1)
            .unwrap();
        send(&mut rig, old, &submit.1);
        send(&mut rig, old, &sent.1);
        send(&mut rig, "phone-6", &open.1);
        let query = query(&mut a, "phone-6", &shell.run_id);
        let answer = a.answer(&mut rig, "phone-6", query);
        let state = answer["receipts"][0]["state"].as_str().unwrap();
        assert!(["accepted", "executing"].contains(&state), "{answer}");
        let of = |(to, data): &&(&str, Value)| *to == "phone-6" && data["re"] == *open.0;
        let runs = &a.events.iter().find(of).expect("the runs").1["runs"];
        assert_eq!(runs[0]["run_id"], *run.run_id);
        it_did(&mut rig, &["shell !sleep 600"]).await;
    });
}

/// A service and a browser grant send the prompt alone: with all five
/// permissions it runs, with less, or with a statement, it doesn't.
#[test]
fn an_integration_needs_all_five_permissions() {
    local_test(async |root| {
        let (mut rig, mut a) = with_shell(root).await;
        let sid = rig.sid.to_string();
        let service = |id: &str| Identity::service(id, auth(id));
        a.connect_as(&mut rig, "bot", service("svc-bot"));
        a.connect_as(&mut rig, "full", service("svc-full"));
        let wall = host_now().wall_ms;
        for (handle, ops) in [("web", &FULL_OPS[1..]), ("web-full", &FULL_OPS[..])] {
            let (grant, key) = (a.log).grant(
                "dev-phone",
                &id(),
                "host",
                1,
                None,
                ops,
                wall,
                wall + BROWSER_MS,
            );
            a.connect_as(&mut rig, handle, Identity::browser(grant, key).unwrap());
        }
        a.set(&mut rig, "mac", false);
        let plain = || json!({"text": "!echo x"});
        for handle in ["bot", "web", "full", "web-full"] {
            let answer = a.prompt_as(&mut rig, handle, &id(), plain(), |_| {});
            assert_eq!(error(&answer), IS_OFF, "{handle}");
        }
        a.set(&mut rig, "mac", true);
        let all_five = ("forbidden", Some("a ! command needs all five permissions"));
        for handle in ["bot", "web"] {
            let answer = a.prompt_as(&mut rig, handle, &id(), plain(), |_| {});
            assert_eq!(error(&answer), all_five, "{handle}");
        }
        let mut lines = Vec::new();
        for (handle, turn) in [
            ("full", "completed turn-1"),
            ("web-full", "completed turn-2"),
        ] {
            let of_phone = shell_payload("!echo x", &a.sign_shell(&rig, "phone", "!echo x"));
            let answer = a.prompt_as(&mut rig, handle, &id(), of_phone, |_| {});
            assert_eq!(error(&answer), DOESNT_FIT, "{handle}");
            let queue = |data: &mut Value| data["deliver"] = json!("queue");
            let answer = a.prompt_as(&mut rig, handle, &id(), plain(), queue);
            let why = Some("a ! command never waits");
            assert_eq!(error(&answer), ("invalid_request", why), "{handle}");

            let shell = id();
            let sent = (a.client(handle)).submit_prompt(&sid, &shell, "!echo x", &[], None, 1);
            let answer = a.answer(&mut rig, handle, sent.unwrap());
            assert_eq!(receipt(&answer), "accepted", "{handle}");
            assert_eq!(as_strs(&a.settled(&mut rig, handle, &shell).await), TYPED);
            lines.extend(["shell !echo x", "ran !echo x"]);
            it_did(&mut rig, &lines).await;
            tell(&rig, "complete");
            a.over(&mut rig, "phone", &shell).await;
            a.is(&mut rig, "phone", "ready").await;
            lines.push(turn);
            it_did(&mut rig, &lines).await;
            a.release(&mut rig, handle);
        }
    });
}

/// chat-v1's submit, which a service may use: `accepted` once it is let in, and
/// one `complete`, when the command and its answer are over. A device's needs the
/// statement that it has no place for.
#[test]
fn a_shell_command_in_chat_v1_completes_at_its_end() {
    local_test(async |root| {
        let (mut rig, mut a) = with_shell(root).await;
        a.connect_as(
            &mut rig,
            "full",
            Identity::service("svc-full", auth("svc-full")),
        );
        a.open_chat(&mut rig, "full");
        let submit = |a: &mut Astation, rig: &mut LocalRig, handle: &str, request_id: &str| {
            let sid = rig.sid.to_string();
            let client = a.client(handle);
            let mut binding = json!(client.binding(&sid, 1).unwrap());
            binding.as_object_mut().unwrap().remove("lease_epoch");
            let submit = json!({"type": "agentChat", "data": {"v": 1, "op": "submit",
                "conversationId": format!("c-{handle}"), "agentId": sid, "requestId": request_id,
                "generation": binding["target"]["process_gen"], "text": "!echo x",
                "binding": binding, "acquire": true}});
            let frame = client.seal_unchecked(&submit, 1).unwrap();
            envelope_in(rig, &envelope::frame(handle, &frame));
        };
        let refused = id();
        submit(&mut a, &mut rig, "phone", &refused);
        let its = |id: &str| {
            let id = id.to_owned();
            move |data: &Value| data["requestId"] == *id && data["op"] != "message"
        };
        let answer = a.hears(&mut rig, "phone", its(&refused)).await;
        let why = "a ! command needs its confirmation";
        assert_eq!(
            (&answer["code"], &answer["text"]),
            (&json!("invalid_request"), &json!(why))
        );

        let shell = id();
        submit(&mut a, &mut rig, "full", &shell);
        let answer = a.hears(&mut rig, "full", its(&shell)).await;
        assert_eq!(answer["op"], "accepted", "{answer}");
        it_did(&mut rig, &["shell !echo x", "ran !echo x"]).await;
        passes(&mut rig, 3);
        a.read(&mut rig);
        assert!(
            !a.heard
                .iter()
                .any(|(to, data)| *to == "full" && its(&shell)(data))
        );
        tell(&rig, "complete");
        let over = a.hears(&mut rig, "full", its(&shell)).await;
        assert_eq!(
            (&over["op"], &over["outcome"]),
            (&json!("complete"), &json!("done"))
        );
        a.is(&mut rig, "full", "ready").await;
        assert!(
            !a.heard
                .iter()
                .any(|(to, data)| *to == "full" && its(&shell)(data))
        );
    });
}

/// The agent takes one only when it is ready, with nothing in the way: each
/// thing is told by its name, nothing is typed, and no lease moves.
#[test]
fn a_shell_command_needs_an_agent_that_is_ready() {
    local_test(async |root| {
        let (mut rig, mut a) = with_shell(root).await;
        let sid = rig.sid.to_string();
        let refused = |a: &mut Astation, rig: &mut LocalRig, why: &str| {
            let had = input(rig);
            let (_, answer) = a.bang(rig, "phone", "!touch no");
            assert_eq!(error(&answer), ("busy", Some(why)));
            assert_eq!(rig.bridge.host.lease_holder(&sid), None, "{why}");
            assert_eq!(input(rig), had, "{why}");
        };
        // Its own command `text`, typed by the tablet, which gives the lease back.
        let sends = async |a: &mut Astation, rig: &mut LocalRig, text: &str| {
            let (request_id, sid) = (id(), rig.sid.to_string());
            let sent = (a.client("tablet")).submit_prompt(&sid, &request_id, text, &[], None, 1);
            assert_eq!(receipt(&a.answer(rig, "tablet", sent.unwrap())), "accepted");
        };
        // A rollback goes before all that waits.
        rig.bridge.waiting.rollbacks = Some([sid.clone()].into());
        refused(&mut a, &mut rig, "a task is running; send when it ends");
        rig.bridge.waiting.rollbacks = None;
        sends(&mut a, &mut rig, "hello").await;
        a.is(&mut rig, "phone", "working").await;
        a.release(&mut rig, "tablet");
        refused(&mut a, &mut rig, BUSY);
        // A permission, then a question that has a card too, then one without.
        let question = json!({"question": "Which?", "header": "Which", "multiSelect": false,
            "options": [{"label": "Red", "description": "r"}, {"label": "Blue", "description": "b"}]});
        let card = "an approval is waiting; answer it, then send";
        for (n, tool, input) in [
            (1, "Bash", json!({"command": "ls"})),
            (2, "AskUserQuestion", json!({"questions": [question]})),
        ] {
            let ask = json!({"tool_name": tool, "tool_input": input});
            std::fs::write(rig.fake.join(format!("ask-{n}.json")), ask.to_string()).unwrap();
            rig.until(|r| r.sessions[&r.sid].held.is_some()).await;
            rig.until(|r| !r.bridge.host.pending_approvals(r.sid.as_str()).is_empty())
                .await;
            refused(&mut a, &mut rig, card);
            tell(&rig, &format!("terminal-yes-{n}"));
            rig.until(|r| r.sessions[&r.sid].held.is_none()).await;
        }
        tell(&rig, "question-1");
        rig.until(|r| r.sessions[&r.sid].held.is_some()).await;
        let asks = "the agent is asking a question in the terminal; answer it there, then send";
        refused(&mut a, &mut rig, asks);
        tell(&rig, "answer-1");
        rig.until(|r| r.sessions[&r.sid].held.is_none()).await;
        tell(&rig, "complete");
        a.is(&mut rig, "phone", "ready").await;
        sends(&mut a, &mut rig, "/config").await;
        rig.until(|r| r.sessions[&r.sid].menu()).await;
        a.release(&mut rig, "tablet");
        refused(
            &mut a,
            &mut rig,
            "a menu is open in the agent; close it, then send",
        );
        assert!(!rig.sessions[&rig.sid].cwd.join("no").exists());
    });
}

/// No task and no message of another agent starts one: its text is framed, with
/// Atem's line first, whatever stands in it.
#[test]
fn work_for_an_agent_never_starts_a_shell_command() {
    local_test(async |root| {
        let rig = LocalRig::new(root).await;
        let mut task = rig.task();
        for text in ["!ls", " \n!ls", "\u{feff}\u{2800}!ls"] {
            task.task_id = id();
            task.prompt = text.into();
            rig.enqueue(&task);
            let record = rig.work(&task);
            let rendered = |record: &WorkRecord| {
                let prompt = rig.bridge.render_task_prompt(record, &[]).unwrap();
                prompt.expect("a prompt").0
            };
            for kind in [Kind::Task, Kind::Message] {
                let mut record = record.clone();
                record.state.kind = kind;
                let mut prompts = vec![rendered(&record)];
                if !text.contains('\n') {
                    record.atem_line = true;
                    prompts.push(rendered(&record));
                }
                for prompt in prompts {
                    assert!(prompt.contains("!ls"), "{prompt}");
                    assert!(!atem_client::commands::is_chat_command(&prompt), "{prompt}");
                }
            }
        }
    });
}
