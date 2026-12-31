//! `session.model` and the signed-out session through the bridge, with a
//! real worker in this process running the fake Claude CLI
//! (designs/agent-auth.md §4, §5).
use super::*;
use crate::runtime::adopt::{Adoption, SpawnRequest};
use crate::runtime::broker::{InProcess, Launcher};
use crate::runtime::protocol::LaunchEnv;
use crate::session_protocol::host::WaitReason;
use std::path::PathBuf;

const WAIT: Duration = Duration::from_secs(60);

fn short_dir() -> tempfile::TempDir {
    tempfile::Builder::new()
        .prefix("atem-sm")
        .tempdir_in("/tmp")
        .unwrap()
}

fn idle_app() -> App {
    let mut app = App::new();
    app.hosted = Some(Default::default());
    app.astation_reconnect = false;
    app
}

/// A `claude` session offering `models`, its worker running fake-claude.sh
/// with `env` added; once its chat is ready.
async fn claude(
    dir: &Path,
    model: Option<&str>,
    models: &[&str],
    env: &[(&str, String)],
) -> BrokerSession {
    let launcher = Launcher::InProcess(InProcess {
        state: dir.join("state"),
        socket_dir: dir.join("ws"),
        chat_root: dir.join("chat"),
    });
    let request = SpawnRequest {
        group_id: None,
        model: model.map(str::to_owned),
        models: models.iter().map(|m| m.to_string()).collect(),
        session_id: SessionId::new(),
        process_gen: uuid::Uuid::new_v4().to_string(),
        provider: Provider::Claude,
        args: vec![],
        cwd: dir.to_path_buf(),
        rows: 24,
        cols: 80,
        repo_key: None,
        workspace: None,
        no_repo_config: false,
        cred_rows: Default::default(),
        credentials: false,
        profile_id: None,
    };
    let fake = PathBuf::from(env!("CARGO_MANIFEST_DIR")).join("tests/fixtures/chat/fake-claude.sh");
    let mut vars = vec![
        ("PATH".to_string(), "/usr/bin:/bin".to_string()),
        ("CLAUDE_CLI_BIN".to_string(), fake.display().to_string()),
    ];
    vars.extend(env.iter().map(|(k, v)| (k.to_string(), v.clone())));
    let (handle, created_at_ms) = launcher
        .spawn(request.clone(), LaunchEnv(vars))
        .await
        .unwrap();
    let mut session = BrokerSession::launched(handle, &request, created_at_ms);
    until(&mut session, "the chat to be ready", |s| {
        s.chat_v1 && s.chat.status().state == ChatState::Ready
    })
    .await;
    session
}

async fn until(session: &mut BrokerSession, what: &str, done: impl Fn(&BrokerSession) -> bool) {
    tokio::time::timeout(WAIT, async {
        while !done(session) {
            session.pump();
            tokio::time::sleep(Duration::from_millis(20)).await;
        }
    })
    .await
    .unwrap_or_else(|_| panic!("timed out waiting for {what}"));
}

/// The session's worker record, as a restarted broker reads it.
fn record(dir: &Path, sid: &str) -> Value {
    let path = crate::runtime::worker::record_path(&dir.join("state"), sid);
    serde_json::from_slice(&std::fs::read(path).unwrap()).unwrap()
}

/// A broker restart: this one lets the worker go, a new one adopts it.
async fn adopted(dir: &Path, session: BrokerSession) -> BrokerSession {
    drop(session);
    let mut adoptions = crate::runtime::adopt::adopt(&dir.join("state")).await;
    assert_eq!(adoptions.len(), 1);
    let adoption = adoptions.remove(0);
    assert!(matches!(adoption, Adoption::Adopted(..)), "not adopted");
    BrokerSession::from_adoption(adoption).unwrap()
}

async fn stopped(mut session: BrokerSession) {
    session.stop().unwrap();
    until(&mut session, "the agent to exit", |s| !s.is_live()).await;
}

/// A bridge with a welcomed controller (view and control).
struct Rig {
    bridge: HostBridge,
    controller: String,
}

impl Rig {
    fn open(dir: &Path, app: &mut App) -> Self {
        let mut bridge = HostBridge::open(&dir.join("journal"), None, Clock::default()).unwrap();
        bridge.tick(app, &mut BTreeMap::new(), false);
        let controller = uuid::Uuid::new_v4().to_string();
        bridge
            .host
            .connect(Attach {
                client: "c1".into(),
                principal: "c1".into(),
                attachment_gen: controller.clone(),
                permissions: vec![Permission::View, Permission::Control],
                authorization_ms: 24 * 60 * 60 * 1000,
            })
            .unwrap();
        bridge
            .host
            .welcome_r9(&controller, bridge.clock.now())
            .unwrap();
        Self { bridge, controller }
    }

    fn send(&mut self, data: Value, cx: &mut Cx) {
        let message = json!({"type": "session", "data": data}).to_string();
        let now = self.bridge.clock.now();
        let effects = self
            .bridge
            .host
            .receive(&self.controller, message.as_bytes(), now);
        self.bridge.exec(effects, cx);
    }

    fn binding(&self, sid: &str, lease: Option<u64>) -> Value {
        let ctx = self.bridge.host().context();
        let process_gen = self.descriptor(sid).process_gen;
        let mut binding = json!({
            "target": {"account_id": ctx.account_id, "atem_device_id": ctx.atem_device_id,
                       "host_trust_gen": ctx.host_trust_gen, "session_id": sid,
                       "process_gen": process_gen},
            "attachment_gen": self.controller,
        });
        if let Some(epoch) = lease {
            binding["lease_epoch"] = epoch.into();
        }
        binding
    }

    /// `id` registered with the host, its lease held by the controller.
    fn serve(&mut self, id: &SessionId, cx: &mut Cx) -> u64 {
        self.bridge.register(id, cx);
        let sid = id.as_str();
        let binding = self.binding(sid, None);
        self.send(
            json!({"v": 1, "op": "acquire", "id": uuid::Uuid::new_v4().to_string(),
                   "binding": binding, "takeover": false}),
            cx,
        );
        self.bridge.host().lease_epoch(sid).expect("leased")
    }

    /// A `model` submission's receipt once final, the worker's answers
    /// handed to the bridge meanwhile.
    async fn switch(
        &mut self,
        id: &SessionId,
        lease: u64,
        model: &str,
        cx: &mut Cx<'_>,
    ) -> wire::Receipt {
        let binding = self.binding(id.as_str(), Some(lease));
        self.send(
            json!({"v": 1, "op": "renew", "id": uuid::Uuid::new_v4().to_string(),
                   "binding": binding}),
            cx,
        );
        let request_id = uuid::Uuid::new_v4().to_string();
        let binding = self.binding(id.as_str(), Some(lease));
        self.send(
            json!({"v": 1, "op": "submit", "id": uuid::Uuid::new_v4().to_string(),
                   "binding": binding, "request_id": request_id, "kind": "model",
                   "payload": {"model": model}}),
            cx,
        );
        tokio::time::timeout(WAIT, async {
            loop {
                let receipt = self.bridge.host().receipt(&request_id).expect("accepted");
                if !matches!(
                    receipt.state,
                    ReceiptState::Accepted | ReceiptState::Executing
                ) {
                    return receipt;
                }
                let session = cx.sessions.get_mut(id).unwrap();
                session.pump();
                for result in session.take_results() {
                    self.bridge.write_result(id.as_str(), result, cx);
                }
                tokio::time::sleep(Duration::from_millis(20)).await;
            }
        })
        .await
        .expect("the switch settles")
    }

    fn descriptor(&self, sid: &str) -> wire::Descriptor {
        self.bridge.host().descriptor_of(sid).unwrap()
    }
}

fn rejected(receipt: &wire::Receipt, detail: &str) {
    assert_eq!(receipt.state, ReceiptState::Rejected, "{receipt:?}");
    assert_eq!(receipt.detail.as_deref(), Some(detail));
}

/// A name the session doesn't offer, or a busy agent, is refused with
/// nothing typed. Otherwise `/model <name>` and Enter reach the agent and
/// the receipt completes; the descriptor and the worker record then hold
/// the model, and a restarted broker adopts it with the worker.
#[tokio::test]
async fn a_switch_is_typed_and_its_model_kept_across_adoption() {
    let _profile = crate::test_profile::temp();
    let dir = short_dir();
    let dir = dir.path();
    let model_file = dir.join("model");
    let session = claude(
        dir,
        Some("sonnet"),
        &["sonnet", "opus[1m]"],
        &[("FAKE_MODEL_FILE", model_file.display().to_string())],
    )
    .await;
    let id = session.id.clone();
    let sid = id.to_string();
    let mut app = idle_app();
    let mut rig = Rig::open(dir, &mut app);
    let mut sessions = BTreeMap::from([(id.clone(), session)]);
    let mut cx = Cx {
        client: &app.astation_client,
        sessions: &mut sessions,
    };
    let lease = rig.serve(&id, &mut cx);
    let d = rig.descriptor(&sid);
    assert_eq!(d.model.as_deref(), Some("sonnet"));
    assert_eq!(d.models, ["sonnet", "opus[1m]"]);
    assert_eq!(d.sign_in, None);

    let receipt = rig.switch(&id, lease, "haiku", &mut cx).await;
    rejected(&receipt, session_model::NOT_OFFERED);
    // A prompt still out.
    rig.bridge.prompts.insert("busy".into(), sid.clone());
    let receipt = rig.switch(&id, lease, "opus[1m]", &mut cx).await;
    rejected(&receipt, session_model::BUSY);
    rig.bridge.prompts.remove("busy");
    assert!(!model_file.exists(), "nothing was typed");

    let receipt = rig.switch(&id, lease, "opus[1m]", &mut cx).await;
    assert_eq!(receipt.state, ReceiptState::Completed, "{receipt:?}");
    assert_eq!(receipt.detail, None);
    assert_eq!(rig.descriptor(&sid).model.as_deref(), Some("opus[1m]"));
    assert_eq!(std::fs::read_to_string(&model_file).unwrap(), "opus[1m]\n");
    let session = cx.sessions.get_mut(&id).unwrap();
    until(session, "the agent's answer", |s| {
        s.screen().contents().contains("Set model to opus[1m]")
    })
    .await;
    assert_eq!(session.input_count, 0, "not terminal input");
    assert!(!session.sign_in);
    let kept = record(dir, &sid);
    assert_eq!(kept["model"], "opus[1m]");
    assert_eq!(kept["models"], json!(["sonnet", "opus[1m]"]));

    let session = sessions.remove(&id).unwrap();
    let session = adopted(dir, session).await;
    assert_eq!(session.model.as_deref(), Some("opus[1m]"));
    assert_eq!(session.models, ["sonnet", "opus[1m]"]);
    rig.bridge.close_cleanly();
    drop(rig);
    let mut rig = Rig::open(dir, &mut app);
    let mut sessions = BTreeMap::from([(id.clone(), session)]);
    let mut cx = Cx {
        client: &app.astation_client,
        sessions: &mut sessions,
    };
    rig.serve(&id, &mut cx);
    assert_eq!(rig.descriptor(&sid).model.as_deref(), Some("opus[1m]"));
    stopped(sessions.remove(&id).unwrap()).await;
}

/// A prompt answered with Claude Code's signed-out line marks the session
/// `sign_in: "needed"`, kept in the worker record across adoption; its
/// next normal answer clears it. A session without `models` refuses any
/// `model` submission.
#[tokio::test]
async fn a_signed_out_answer_marks_the_session_until_a_normal_one() {
    let _profile = crate::test_profile::temp();
    let dir = short_dir();
    let dir = dir.path();
    let auth = dir.join("auth");
    let session = claude(
        dir,
        None,
        &[],
        &[
            ("FAKE_AUTH_STATUS", "signed_out".into()),
            ("FAKE_PROMPT_AUTH_FILE", auth.display().to_string()),
        ],
    )
    .await;
    let id = session.id.clone();
    let sid = id.to_string();
    let mut app = idle_app();
    let mut rig = Rig::open(dir, &mut app);
    let mut sessions = BTreeMap::from([(id.clone(), session)]);
    let mut cx = Cx {
        client: &app.astation_client,
        sessions: &mut sessions,
    };
    let lease = rig.serve(&id, &mut cx);
    let d = rig.descriptor(&sid);
    assert_eq!((d.model, d.models, d.sign_in), (None, vec![], None));
    let receipt = rig.switch(&id, lease, "opus", &mut cx).await;
    rejected(&receipt, session_model::NOT_OFFERED);

    let session = cx.sessions.get_mut(&id).unwrap();
    session.paste("hello", None).unwrap();
    until(session, "the signed-out mark", |s| s.sign_in).await;
    assert_eq!(record(dir, &sid)["sign_in"], true);
    rig.bridge.sync_model(&sid, &mut cx);
    assert_eq!(rig.descriptor(&sid).sign_in.as_deref(), Some("needed"));

    let session = sessions.remove(&id).unwrap();
    let mut session = adopted(dir, session).await;
    assert!(session.sign_in, "adopted with the mark");
    std::fs::write(&auth, "signed_in").unwrap();
    session.paste("again", None).unwrap();
    until(&mut session, "the mark cleared", |s| !s.sign_in).await;
    assert_eq!(record(dir, &sid).get("sign_in"), None);
    rig.bridge.close_cleanly();
    drop(rig);
    let mut rig = Rig::open(dir, &mut app);
    let mut sessions = BTreeMap::from([(id.clone(), session)]);
    let mut cx = Cx {
        client: &app.astation_client,
        sessions: &mut sessions,
    };
    rig.serve(&id, &mut cx);
    assert_eq!(rig.descriptor(&sid).sign_in, None);
    stopped(sessions.remove(&id).unwrap()).await;
}

/// Busy is refused with nothing typed (designs/agent-auth.md §5): an
/// approval open for the session, text typed at the terminal and not sent,
/// and Claude Code's own approval dialog on the screen (the worker holds
/// the keys back, as it does a prompt, since their Enter would answer it).
#[tokio::test]
async fn a_switch_is_refused_while_an_approval_input_or_a_dialog_waits() {
    let _profile = crate::test_profile::temp();
    let dir = short_dir();
    let dir = dir.path();
    let model_file = dir.join("model");
    let dialog = dir.join("dialog");
    let session = claude(
        dir,
        Some("sonnet"),
        &["sonnet", "opus"],
        &[
            ("FAKE_MODEL_FILE", model_file.display().to_string()),
            ("FAKE_DIALOG_FILE", dialog.display().to_string()),
        ],
    )
    .await;
    let id = session.id.clone();
    let sid = id.to_string();
    let mut app = idle_app();
    let mut rig = Rig::open(dir, &mut app);
    let mut sessions = BTreeMap::from([(id.clone(), session)]);
    let mut cx = Cx {
        client: &app.astation_client,
        sessions: &mut sessions,
    };
    let lease = rig.serve(&id, &mut cx);

    // An approval open for the session.
    rig.bridge.approvals.insert(
        "a1".into(),
        OpenApproval {
            sid: sid.clone(),
            worker_id: "w1".into(),
            receipt: None,
            card: None,
        },
    );
    let receipt = rig.switch(&id, lease, "opus", &mut cx).await;
    rejected(&receipt, session_model::BUSY);
    rig.bridge.approvals.remove("a1");

    // Text typed at the terminal, not sent.
    cx.sessions.get_mut(&id).unwrap().input_count += 1;
    let receipt = rig.switch(&id, lease, "opus", &mut cx).await;
    rejected(&receipt, session_model::BUSY);
    cx.sessions.get_mut(&id).unwrap().input_count -= 1;
    assert!(!model_file.exists(), "nothing was typed");

    // Claude Code's approval dialog on the screen after a turn.
    std::fs::write(&dialog, "").unwrap();
    let session = cx.sessions.get_mut(&id).unwrap();
    session.paste("hello", None).unwrap();
    until(session, "the dialog after the turn", |s| {
        s.chat.status().state == ChatState::Ready && s.screen().contents().contains("Esc to cancel")
    })
    .await;
    let receipt = rig.switch(&id, lease, "opus", &mut cx).await;
    rejected(
        &receipt,
        crate::runtime::worker_protocol::APPROVAL_IN_DIALOG,
    );
    assert!(!model_file.exists(), "nothing was typed");
    assert_eq!(rig.descriptor(&sid).model.as_deref(), Some("sonnet"));
    stopped(sessions.remove(&id).unwrap()).await;
}

// ── A chat message and a question on the screen ──

/// Sends `data` from the controller; the session-v1 reply to it, if one.
fn submit_reply(rig: &mut Rig, data: Value, cx: &mut Cx) -> Value {
    let id = data["id"].as_str().unwrap().to_string();
    let message = json!({"type": "session", "data": data}).to_string();
    let now = rig.bridge.clock.now();
    let effects = rig
        .bridge
        .host
        .receive(&rig.controller, message.as_bytes(), now);
    let reply = effects
        .iter()
        .find_map(|e| match e {
            crate::session_protocol::host::Effect::Send {
                message: wire::Envelope::Session(m),
                ..
            } if m.re.as_deref() == Some(id.as_str()) => {
                Some(wire::to_value(&wire::Envelope::Session(m.clone()))["data"].clone())
            }
            _ => None,
        })
        .unwrap_or(Value::Null);
    rig.bridge.exec(effects, cx);
    reply
}

/// A question on the screen keeps a chat message only while the agent works;
/// the agent ready, the message goes as a prompt.
#[tokio::test]
async fn a_question_keeps_a_message_only_while_the_agent_works() {
    use crate::chat::adapter::AgentEvent;
    use crate::runtime::worker_protocol::Held;
    let _profile = crate::test_profile::temp();
    let dir = short_dir();
    let dir = dir.path();
    let session = claude(dir, None, &[], &[]).await;
    let id = session.id.clone();
    let sid = id.to_string();
    let mut app = idle_app();
    let mut rig = Rig::open(dir, &mut app);
    let mut sessions = BTreeMap::from([(id.clone(), session)]);
    let mut cx = Cx {
        client: &app.astation_client,
        sessions: &mut sessions,
    };
    let lease = rig.serve(&id, &mut cx);
    {
        let session = cx.sessions.get_mut(&id).unwrap();
        until(session, "its worker's word", |s| s.chat_v1).await;
        session.held = Some(Held::Question);
        assert_eq!(wait_reason(session, false, false), None, "ready");
        session.chat.on_event(
            AgentEvent::PromptSubmitted {
                text: "typed".into(),
                turn_id: None,
                at_ms: Some(1),
            },
            1,
            session.input_count,
        );
        assert_eq!(
            wait_reason(session, false, false),
            Some(WaitReason::Question)
        );
        assert_eq!(wait_reason(session, true, false), Some(WaitReason::Task));
    }
    // Through the host: taken, and kept while the agent works. A plain prompt is
    // taken as in any working turn.
    rig.bridge.sync_state(&id, &mut cx);
    let binding = rig.binding(&sid, Some(lease));
    let reply = submit_reply(
        &mut rig,
        json!({"v": 1, "op": "submit", "id": uuid::Uuid::new_v4().to_string(),
               "binding": binding, "request_id": uuid::Uuid::new_v4().to_string(),
               "kind": "prompt", "payload": {"text": "a plain one"}}),
        &mut cx,
    );
    assert_eq!(reply["state"], "accepted", "{reply}");
    let request_id = uuid::Uuid::new_v4().to_string();
    let reply = submit_reply(
        &mut rig,
        json!({"v": 1, "op": "submit", "id": uuid::Uuid::new_v4().to_string(),
               "binding": binding, "request_id": request_id,
               "kind": "prompt", "payload": {"text": "say hi"}, "deliver": "queue"}),
        &mut cx,
    );
    assert_eq!(reply["state"], "accepted", "{reply}");
    assert_eq!(rig.bridge.host().kept(&sid).len(), 1);
    assert!(!rig.bridge.prompts.contains_key(&request_id));
    // Its agent ready again: a prompt, run to its end.
    {
        let session = cx.sessions.get_mut(&id).unwrap();
        session.chat.on_event(
            AgentEvent::TurnEnded { at_ms: Some(2) },
            2,
            session.input_count,
        );
        assert_eq!(wait_reason(session, false, false), None, "ready again");
        session.held = None;
    }
    rig.bridge.sync_state(&id, &mut cx);
    assert!(
        rig.bridge.prompts.contains_key(&request_id),
        "a plain prompt"
    );
    stopped(sessions.remove(&id).unwrap()).await;
}

/// Codex's plan-implementation and rate-limit prompts show while the agent
/// reads ready (`prompts_held` with `all`): a plain prompt and a `model`
/// switch are refused `busy` with the question's text at admission, nothing
/// recorded; a chat message waits. A question of a running turn leaves a plain
/// prompt to a ready agent as it was.
#[tokio::test]
async fn a_question_shown_while_ready_holds_every_prompt_and_model_switch() {
    use crate::runtime::worker_protocol::Held;
    let _profile = crate::test_profile::temp();
    let dir = short_dir();
    let dir = dir.path();
    let session = claude(dir, None, &["sonnet", "opus"], &[]).await;
    let id = session.id.clone();
    let sid = id.to_string();
    let mut app = idle_app();
    let mut rig = Rig::open(dir, &mut app);
    let mut sessions = BTreeMap::from([(id.clone(), session)]);
    let mut cx = Cx {
        client: &app.astation_client,
        sessions: &mut sessions,
    };
    let lease = rig.serve(&id, &mut cx);
    {
        let session = cx.sessions.get_mut(&id).unwrap();
        until(session, "its worker's word", |s| s.chat_v1).await;
        session.held = Some(Held::Question);
        session.held_all = true;
        assert_eq!(
            wait_reason(session, false, false),
            Some(WaitReason::ReadyQuestion),
            "ready too"
        );
    }
    rig.bridge.sync_state(&id, &mut cx);
    let binding = rig.binding(&sid, Some(lease));
    let submit = |kind: &str, payload: Value, deliver: Option<&str>| {
        let mut data = json!({"v": 1, "op": "submit", "id": uuid::Uuid::new_v4().to_string(),
               "binding": binding,
               "request_id": uuid::Uuid::new_v4().to_string(), "kind": kind, "payload": payload});
        if let Some(d) = deliver {
            data["deliver"] = json!(d);
        }
        data
    };
    for data in [
        submit("prompt", json!({"text": "go on"}), None),
        submit("model", json!({"model": "opus"}), None),
    ] {
        let request_id = data["request_id"].as_str().unwrap().to_string();
        let reply = submit_reply(&mut rig, data, &mut cx);
        assert_eq!(
            (&reply["code"], &reply["detail"]),
            (
                &json!("busy"),
                &json!(
                    "the agent is asking a question in the terminal; answer it there, then send"
                )
            ),
            "{reply}"
        );
        assert!(rig.bridge.host().receipt(&request_id).is_none(), "recorded");
    }
    let data = submit("prompt", json!({"text": "go on"}), Some("queue"));
    let reply = submit_reply(&mut rig, data, &mut cx);
    assert_eq!(reply["state"], "accepted", "{reply}");
    let kept = rig.bridge.host().kept(&sid)[0].request_id.clone();
    let controller = rig.controller.clone();
    let (_, effects) = rig.bridge.host.cancel(&controller, &sid, &kept);
    rig.bridge.exec(effects, &mut cx);
    cx.sessions.get_mut(&id).unwrap().held_all = false;
    rig.bridge.sync_state(&id, &mut cx);
    let data = submit("prompt", json!({"text": "say hi"}), None);
    let request_id = data["request_id"].as_str().unwrap().to_string();
    rig.send(data, &mut cx);
    assert!(
        rig.bridge.prompts.contains_key(&request_id),
        "a plain prompt"
    );
    cx.sessions.get_mut(&id).unwrap().held = None;
    stopped(sessions.remove(&id).unwrap()).await;
}

// ── Commands from the chat (designs/agent-chat-api.md §3.7) ──

/// A prompt of `text`, sent and settled.
async fn sent(rig: &mut Rig, id: &SessionId, lease: u64, text: &str, cx: &mut Cx<'_>) -> Value {
    rig.bridge.sync_state(id, cx);
    let request_id = uuid::Uuid::new_v4().to_string();
    let binding = rig.binding(id.as_str(), Some(lease));
    rig.send(
        json!({"v": 1, "op": "submit", "id": uuid::Uuid::new_v4().to_string(),
               "binding": binding, "request_id": request_id, "kind": "prompt",
               "payload": {"text": text}}),
        cx,
    );
    tokio::time::timeout(WAIT, async {
        loop {
            let receipt = rig.bridge.host().receipt(&request_id).expect("accepted");
            if !matches!(
                receipt.state,
                ReceiptState::Accepted | ReceiptState::Executing
            ) {
                let state = format!("{:?}", receipt.state);
                return json!({"id": request_id, "state": state, "detail": receipt.detail});
            }
            cx.sessions.get_mut(id).unwrap().pump();
            rig.bridge.worker_reports(cx);
            tokio::time::sleep(Duration::from_millis(20)).await;
        }
    })
    .await
    .expect("it settles")
}

/// The commands in the session's conversation: their text and turn.
fn commands(session: &BrokerSession) -> Vec<(String, String)> {
    (session.chat.retained().filter(|m| m.command))
        .map(|m| match &m.parts[..] {
            [crate::chat::adapter::Part::Text { markdown, .. }] => {
                (markdown.clone(), m.turn_id.clone())
            }
            other => panic!("{other:?}"),
        })
        .collect()
}

/// Agreed point 7: `/model NAME` is the `model` submission of that name. Its
/// message comes once the switch was made, here and in the worker (a
/// restarted broker's); a refused one has none.
#[tokio::test]
async fn a_model_command_is_the_switch_and_its_message_follows() {
    let _profile = crate::test_profile::temp();
    let dir = short_dir();
    let dir = dir.path();
    let model_file = dir.join("model");
    let session = claude(
        dir,
        Some("sonnet"),
        &["sonnet", "opus"],
        &[("FAKE_MODEL_FILE", model_file.display().to_string())],
    )
    .await;
    let id = session.id.clone();
    let mut app = idle_app();
    let mut rig = Rig::open(dir, &mut app);
    let mut sessions = BTreeMap::from([(id.clone(), session)]);
    let mut cx = Cx {
        client: &app.astation_client,
        sessions: &mut sessions,
    };
    let lease = rig.serve(&id, &mut cx);
    let refused = sent(&mut rig, &id, lease, "/model haiku", &mut cx).await;
    assert_eq!(refused["state"], "Rejected", "{refused}");
    assert_eq!(refused["detail"], session_model::NOT_OFFERED);
    rig.bridge.prompts.insert("busy".into(), id.to_string());
    let refused = sent(&mut rig, &id, lease, "/model opus", &mut cx).await;
    assert_eq!(refused["detail"], session_model::BUSY, "{refused}");
    rig.bridge.prompts.remove("busy");
    assert!(!model_file.exists(), "nothing was typed");
    assert_eq!(commands(&cx.sessions[&id]), []);

    let made = sent(&mut rig, &id, lease, " /model  opus", &mut cx).await;
    assert_eq!(made["state"], "Completed", "{made}");
    assert_eq!(made["detail"], "sent as a command");
    assert_eq!(std::fs::read_to_string(&model_file).unwrap(), "opus\n");
    assert_eq!(rig.descriptor(id.as_str()).model.as_deref(), Some("opus"));
    let turn = format!("command-{}", made["id"].as_str().unwrap());
    let message = [("/model opus".to_string(), turn)];
    assert_eq!(commands(&cx.sessions[&id]), message);
    let session = sessions.remove(&id).unwrap();
    let mut session = adopted(dir, session).await;
    until(&mut session, "the worker's history", |s| {
        commands(s) == message
    })
    .await;
    stopped(session).await;
}

/// A worker of an older build, which can't tell what became of a command,
/// gets none: it is refused with nothing typed. So is a lone `/`, whose
/// Enter would take the first command the agent lists.
#[tokio::test]
async fn an_older_worker_gets_no_command() {
    let _profile = crate::test_profile::temp();
    let dir = short_dir();
    let dir = dir.path();
    let mut session = claude(dir, None, &[], &[]).await;
    assert!(session.commands, "this build's");
    session.commands = false;
    let id = session.id.clone();
    let mut app = idle_app();
    let mut rig = Rig::open(dir, &mut app);
    let mut sessions = BTreeMap::from([(id.clone(), session)]);
    let mut cx = Cx {
        client: &app.astation_client,
        sessions: &mut sessions,
    };
    let lease = rig.serve(&id, &mut cx);
    for text in ["/context", "/model opus"] {
        let refused = sent(&mut rig, &id, lease, text, &mut cx).await;
        assert_eq!(refused["state"], "Rejected", "{refused}");
        assert_eq!(refused["detail"], REOPEN_FOR_COMMANDS);
    }
    cx.sessions.get_mut(&id).unwrap().commands = true;
    let refused = sent(&mut rig, &id, lease, " / ", &mut cx).await;
    assert_eq!(refused["detail"], DETAIL_UNKNOWN_COMMAND, "{refused}");
    assert!(rig.bridge.pending.is_empty(), "nothing was typed");
    assert_eq!(commands(&cx.sessions[&id]), []);
    stopped(sessions.remove(&id).unwrap()).await;
}
