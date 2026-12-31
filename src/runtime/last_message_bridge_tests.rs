//! `session.last_message` through the bridge, with a real worker in this
//! process running the fake Claude CLI: each viewer's `last_message` in the
//! descriptors it gets, and an update only to the viewers whose own changed,
//! only when a message is final, each in its attachment's sequence.
use super::*;
use crate::chat::adapter::Part;
use crate::chat::session::{ChatMessage, Origin, Role};
use crate::runtime::adopt::SpawnRequest;
use crate::runtime::broker::{InProcess, Launcher};
use crate::runtime::protocol::LaunchEnv;
use crate::session_protocol::wire::{LastMessage, MessageRole, Op, SessionMessage};
use atem_client::session::framing::Tag;
use std::path::PathBuf;

const WAIT: Duration = Duration::from_secs(60);
const TAG: &str = "7QK2-M9XD-4TPA";

fn short_dir() -> tempfile::TempDir {
    tempfile::Builder::new()
        .prefix("atem-lm")
        .tempdir_in("/tmp")
        .unwrap()
}

/// A `claude` session running fake-claude.sh, once its chat is ready.
async fn claude(dir: &Path) -> BrokerSession {
    let launcher = Launcher::InProcess(InProcess {
        state: dir.join("state"),
        socket_dir: dir.join("ws"),
        chat_root: dir.join("chat"),
    });
    let request = SpawnRequest {
        group_id: None,
        model: None,
        models: Vec::new(),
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
    let env = LaunchEnv(vec![
        ("PATH".into(), "/usr/bin:/bin".into()),
        ("CLAUDE_CLI_BIN".into(), fake.display().to_string()),
    ]);
    let (handle, created_at_ms) = launcher.spawn(request.clone(), env).await.unwrap();
    let mut session = BrokerSession::launched(handle, &request, created_at_ms);
    tokio::time::timeout(WAIT, async {
        while !(session.chat_v1 && session.chat.status().state == ChatState::Ready) {
            session.pump();
            tokio::time::sleep(Duration::from_millis(20)).await;
        }
    })
    .await
    .expect("the chat gets ready");
    session
}

/// A bridge with two subscribed viewers: a controller (view and control)
/// and a viewer (view only). Every registry message the host
/// sends them goes through `run`, which records each one's `seq` and
/// `last_message` as filled for it.
struct Rig {
    bridge: HostBridge,
    controller: String,
    viewer: String,
    /// Each attachment's registry `seq`s, in order.
    seqs: HashMap<String, Vec<u64>>,
    /// Each attachment's latest `last_message` of each session.
    delivered: HashMap<(String, String), Option<LastMessage>>,
}

impl Rig {
    fn open(dir: &Path, app: &mut App) -> Self {
        let mut bridge = HostBridge::open(&dir.join("journal"), None, Clock::default()).unwrap();
        bridge.tick(app, &mut BTreeMap::new(), false);
        let mut attach = |name: &str, permissions: Vec<Permission>| {
            let gen_ = uuid::Uuid::new_v4().to_string();
            bridge
                .host
                .connect(Attach {
                    client: name.into(),
                    principal: name.into(),
                    attachment_gen: gen_.clone(),
                    permissions,
                    authorization_ms: 24 * 60 * 60 * 1000,
                })
                .unwrap();
            bridge.host.welcome_r9(&gen_, bridge.clock.now()).unwrap();
            gen_
        };
        let controller = attach("c1", vec![Permission::View, Permission::Control]);
        let viewer = attach("v1", vec![Permission::View]);
        Self {
            bridge,
            controller,
            viewer,
            seqs: HashMap::new(),
            delivered: HashMap::new(),
        }
    }

    /// Runs `effects` as the bridge does; each registry message is filled
    /// for its attachment first and recorded. Its `session_changed`s, as
    /// (attachment, session).
    fn run(&mut self, effects: Vec<Effect>, cx: &mut Cx) -> Vec<(String, String)> {
        let mut changed = Vec::new();
        for effect in &effects {
            let Effect::Send {
                attachment,
                message,
            } = effect
            else {
                continue;
            };
            let mut message = message.clone();
            self.bridge.fill_last_messages(attachment, &mut message, cx);
            let Envelope::Session(m) = &message else {
                continue;
            };
            let (seq, descriptors) = match &m.op {
                Op::Sessions { seq, sessions, .. } => (*seq, sessions.clone()),
                Op::SessionChanged {
                    seq, descriptor, ..
                } => {
                    changed.push((attachment.clone(), descriptor.session_id.clone()));
                    (*seq, vec![descriptor.clone()])
                }
                _ => continue,
            };
            self.seqs.entry(attachment.clone()).or_default().push(seq);
            for d in descriptors {
                self.delivered
                    .insert((attachment.clone(), d.session_id), d.last_message);
            }
        }
        self.bridge.exec(effects, cx);
        changed
    }

    /// `id` registered, and both viewers subscribed to the registry.
    fn serve(&mut self, id: &SessionId, cx: &mut Cx) {
        self.bridge.register(id, cx);
        for att in [self.controller.clone(), self.viewer.clone()] {
            let list = json!({"type": "session",
                "data": {"v": 1, "op": "list", "id": uuid::Uuid::new_v4().to_string()}})
            .to_string();
            let now = self.bridge.clock.now();
            let effects = self.bridge.host.receive(&att, list.as_bytes(), now);
            self.run(effects, cx);
        }
    }

    /// The pass: which viewers it sent `sid`'s descriptor, controller first
    /// (`c`) then viewer (`v`); each at most once.
    fn pass(&mut self, sid: &str, cx: &mut Cx) -> String {
        let effects = self.bridge.last_message_effects(cx);
        let changed = self.run(effects, cx);
        let mut who = String::new();
        for (att, mark) in [(&self.controller, 'c'), (&self.viewer, 'v')] {
            let n = changed.iter().filter(|(a, s)| a == att && s == sid).count();
            assert!(n <= 1, "{mark} got {n} updates of one change");
            if n == 1 {
                who.push(mark);
            }
        }
        who
    }

    fn shown(&self, attachment: &str, sid: &str) -> Option<LastMessage> {
        self.delivered
            .get(&(attachment.to_string(), sid.to_string()))
            .cloned()
            .flatten()
    }

    fn previews(&self, sid: &str) -> (Option<String>, Option<String>) {
        let preview = |att: &str| self.shown(att, sid).map(|m| m.preview().to_string());
        (preview(&self.controller), preview(&self.viewer))
    }

    /// Each attachment's registry `seq`s ran on, one after another.
    fn assert_sequences(&self) {
        for (att, seqs) in &self.seqs {
            let expected: Vec<u64> = (seqs[0]..seqs[0] + seqs.len() as u64).collect();
            assert_eq!(seqs, &expected, "{att}");
        }
    }
}

fn chat<'a>(cx: &'a mut Cx<'_>, sid: &str) -> &'a mut crate::chat::session::ChatSession {
    &mut session_of(cx, sid).unwrap().chat
}

fn message(id: &str, role: Role, parts: Vec<Part>) -> ChatMessage {
    ChatMessage {
        message_id: id.into(),
        role,
        origin: (role == Role::User).then_some(Origin::Remote),
        turn_id: "turn-1".into(),
        request_id: None,
        created_at_ms: 1_765_584_000_000,
        parts,
        task: None,
        files: Vec::new(),
        error: false,
        command: false,
    }
}

fn text(id: &str, markdown: &str) -> Part {
    Part::Text {
        id: id.into(),
        markdown: markdown.into(),
    }
}

fn card(state: ApprovalCardState) -> ApprovalCard {
    ApprovalCard {
        id: "approval".into(),
        approval_id: "a1".into(),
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
    }
}

/// An agent can echo any session's tag: a tag drawn in another session
/// that this session's newest message holds (here whole only once
/// Markdown's markers go) is masked in this session's masked view once it
/// is drawn, the viewer alone sent the change. Only that brings this
/// session's views to be computed again: a tag drawn in the other session
/// that this session's text doesn't hold computes none of them again.
#[tokio::test]
async fn another_sessions_new_tag_in_this_sessions_text_is_masked() {
    let _profile = crate::test_profile::temp();
    let dir = short_dir();
    let dir = dir.path();
    let session = claude(dir).await;
    let id = session.id.clone();
    let sid = id.to_string();
    let other = SessionId::new().to_string();
    let mut app = App::new();
    app.hosted = Some(Default::default());
    app.astation_reconnect = false;
    let mut rig = Rig::open(dir, &mut app);
    let mut sessions = BTreeMap::from([(id.clone(), session)]);
    let mut cx = Cx {
        client: &app.astation_client,
        sessions: &mut sessions,
    };
    rig.serve(&id, &mut cx);
    std::fs::create_dir_all(dir.join("workers")).unwrap();
    const ECHOED: &str = "3RRW-0B9C-KQ1T";
    chat(&mut cx, &sid).put_message(message(
        "a-1",
        Role::Assistant,
        vec![text("p1", "Saw 3RRW-`0B9C`-KQ1T.")],
    ));
    assert_eq!(rig.pass(&sid, &mut cx), "cv");
    let unmasked = format!("Saw {ECHOED}.");
    assert_eq!(
        rig.previews(&sid),
        (Some(unmasked.clone()), Some(unmasked.clone()))
    );
    let computed = rig.bridge.last_messages.computed;

    // A tag elsewhere: nothing computed again, nothing sent.
    rig.bridge
        .prompt_tags
        .record(dir, &other, &Tag::parse("ZZZZ-ZZZZ-ZZZZ").unwrap())
        .unwrap();
    assert_eq!(rig.pass(&sid, &mut cx), "");
    assert_eq!(rig.bridge.last_messages.computed, computed);

    // The echoed one, drawn in the other session: masked for the viewer.
    rig.bridge
        .prompt_tags
        .record(dir, &other, &Tag::parse(ECHOED).unwrap())
        .unwrap();
    assert_eq!(rig.pass(&sid, &mut cx), "v");
    assert_eq!(
        rig.previews(&sid),
        (Some(unmasked), Some("Saw ****-****-****.".into()))
    );
    assert_eq!(rig.bridge.last_messages.computed, computed + 1);
    assert_eq!(rig.pass(&sid, &mut cx), "", "idle");

    // A text holding more tag-shaped strings than are kept for it: its
    // views are computed again at any change of the tags, and masked as
    // they must be.
    let many: Vec<String> = (1..=70)
        .map(|n| Tag::from_bits(n).as_str().to_string())
        .collect();
    chat(&mut cx, &sid).put_message(message(
        "a-2",
        Role::Assistant,
        vec![text("p1", &many.join(" "))],
    ));
    assert_eq!(rig.pass(&sid, &mut cx), "cv");
    let computed = rig.bridge.last_messages.computed;
    rig.bridge
        .prompt_tags
        .record(dir, &other, &Tag::from_bits(1000))
        .unwrap();
    assert_eq!(rig.pass(&sid, &mut cx), "");
    assert_eq!(rig.bridge.last_messages.computed, computed + 1);
    rig.bridge
        .prompt_tags
        .record(dir, &other, &Tag::parse(&many[0]).unwrap())
        .unwrap();
    assert_eq!(rig.pass(&sid, &mut cx), "v");
    let (control, viewer) = rig.previews(&sid);
    assert!(
        control
            .unwrap()
            .starts_with(&format!("{} {}", many[0], many[1]))
    );
    assert!(
        viewer
            .as_deref()
            .unwrap()
            .starts_with(&format!("****-****-**** {}", many[1])),
        "{viewer:?}"
    );
    rig.assert_sequences();

    let session = sessions.remove(&id).unwrap();
    session.stop().unwrap();
}

/// A message with text that the history evicts (it keeps 500 messages, 8
/// MiB, so a long run of tool steps pushes it out) stays each viewer's
/// `last_message` until a newer message with text: the eviction and the
/// tool steps after it send nobody anything, and no update clears the
/// preview. A tag drawn after the eviction that the kept preview holds is
/// masked in it for the viewer (its message is gone, so the kept preview is
/// masked again); a new reply replaces it for both.
#[tokio::test]
async fn an_evicted_last_message_stays_until_a_newer_message_with_text() {
    let _profile = crate::test_profile::temp();
    let dir = short_dir();
    let dir = dir.path();
    let session = claude(dir).await;
    let id = session.id.clone();
    let sid = id.to_string();
    let mut app = App::new();
    app.hosted = Some(Default::default());
    app.astation_reconnect = false;
    let mut rig = Rig::open(dir, &mut app);
    let mut sessions = BTreeMap::from([(id.clone(), session)]);
    let mut cx = Cx {
        client: &app.astation_client,
        sessions: &mut sessions,
    };
    rig.serve(&id, &mut cx);
    std::fs::create_dir_all(dir.join("workers")).unwrap();
    const LATER: &str = "3RRW-0B9C-KQ1T";
    let said = format!("Saw {LATER}.");
    chat(&mut cx, &sid).put_message(message("a-1", Role::Assistant, vec![text("p1", &said)]));
    assert_eq!(rig.pass(&sid, &mut cx), "cv");
    let before = rig.shown(&rig.controller, &sid).unwrap();
    assert_eq!(before.message_id(), "a-1");

    // Tool steps until `a-1` is evicted, and one more: nobody.
    let tool = |n: usize| {
        message(
            &format!("t-{n}"),
            Role::Assistant,
            vec![Part::Tool {
                id: "p1".into(),
                name: "Bash".into(),
                summary: format!("step {n}"),
            }],
        )
    };
    let mut n = 0;
    while chat(&mut cx, &sid)
        .retained()
        .any(|m| m.message_id == "a-1")
    {
        n += 1;
        chat(&mut cx, &sid).put_message(tool(n));
    }
    assert!(n <= crate::chat::session::MAX_HISTORY_MESSAGES);
    assert_eq!(rig.pass(&sid, &mut cx), "", "the eviction");
    chat(&mut cx, &sid).put_message(tool(n + 1));
    assert_eq!(rig.pass(&sid, &mut cx), "", "a tool step after it");
    assert_eq!(rig.shown(&rig.controller, &sid), Some(before.clone()));
    assert_eq!(rig.previews(&sid), (Some(said.clone()), Some(said.clone())));

    // A tag drawn now: masked in the kept preview, for the viewer only.
    rig.bridge
        .prompt_tags
        .record(dir, &sid, &Tag::parse(LATER).unwrap())
        .unwrap();
    assert_eq!(rig.pass(&sid, &mut cx), "v");
    assert_eq!(
        rig.previews(&sid),
        (Some(said), Some("Saw ****-****-****.".into()))
    );
    let viewer = rig.shown(&rig.viewer, &sid).unwrap();
    assert_eq!(
        (viewer.message_id(), viewer.at()),
        (before.message_id(), before.at())
    );

    // A newer message with text: both.
    chat(&mut cx, &sid).put_message(message("a-2", Role::Assistant, vec![text("p1", "Done.")]));
    assert_eq!(rig.pass(&sid, &mut cx), "cv");
    assert_eq!(
        rig.previews(&sid),
        (Some("Done.".into()), Some("Done.".into()))
    );
    rig.assert_sequences();

    let session = sessions.remove(&id).unwrap();
    session.stop().unwrap();
}

/// A framed prompt reaches both viewers as its sender's text (Atem's lines
/// left out); an agent's echo of the tag is masked for the viewer, also of
/// a tag drawn after the echo (the views follow the tag set); a card,
/// pending or final, a status change, a message of tool use only and a
/// message growing by a tool part update nobody (agreed with Astation,
/// #120 7689564172: nothing a chat list shows changed); a reply both, once
/// each, and so does a tool-only message once it gains text, with its
/// first time; an idle pass sends nothing; a final message that goes out
/// with a host's own update isn't sent again; every attachment's registry
/// `seq`s run on, host updates and these mixed; a descriptor of another
/// process carries none.
#[tokio::test]
async fn each_viewer_gets_its_own_last_message_when_a_message_is_final() {
    let _profile = crate::test_profile::temp();
    let dir = short_dir();
    let dir = dir.path();
    let session = claude(dir).await;
    let id = session.id.clone();
    let sid = id.to_string();
    let mut app = App::new();
    app.hosted = Some(Default::default());
    app.astation_reconnect = false;
    let mut rig = Rig::open(dir, &mut app);
    let mut sessions = BTreeMap::from([(id.clone(), session)]);
    let mut cx = Cx {
        client: &app.astation_client,
        sessions: &mut sessions,
    };
    rig.serve(&id, &mut cx);
    assert_eq!(rig.pass(&sid, &mut cx), "", "no message yet");
    assert_eq!(rig.previews(&sid), (None, None));
    assert!(rig.bridge.last_message_effects(&mut cx).is_empty(), "idle");

    // A framed prompt, its tag drawn by this runtime: its sender's text.
    std::fs::create_dir_all(dir.join("workers")).unwrap();
    rig.bridge
        .prompt_tags
        .record(dir, &sid, &Tag::parse(TAG).unwrap())
        .unwrap();
    let prompt = format!(
        "[atem {TAG}] Atem task 3f2a from service:svc-work\n**Run** the tests\n\
         [atem {TAG}] Answer with: atem message reply"
    );
    chat(&mut cx, &sid).put_message(message("u-1", Role::User, vec![text("text", &prompt)]));
    assert_eq!(rig.pass(&sid, &mut cx), "cv");
    let control = rig.shown(&rig.controller, &sid).unwrap();
    assert_eq!(
        (control.message_id(), control.role(), control.at()),
        ("u-1", MessageRole::User, 1_765_584_000_000)
    );
    assert_eq!(
        rig.previews(&sid),
        (Some("Run the tests".into()), Some("Run the tests".into()))
    );
    assert!(rig.bridge.last_message_effects(&mut cx).is_empty(), "idle");

    // The agent echoes the tag: masked for the viewer only.
    chat(&mut cx, &sid).put_message(message(
        "a-0",
        Role::Assistant,
        vec![text("p1", &format!("Read [atem {TAG}]."))],
    ));
    assert_eq!(rig.pass(&sid, &mut cx), "cv");
    assert_eq!(
        rig.previews(&sid),
        (
            Some(format!("Read [atem {TAG}].")),
            Some("Read [atem ****-****-****].".into())
        )
    );

    // A tag drawn after a message already echoed it (an agent can echo any
    // session's tag): the masked view is computed again with the new tag
    // set, and the viewer alone is sent the change.
    const LATER: &str = "3RRW-0B9C-KQ1T";
    chat(&mut cx, &sid).put_message(message(
        "a-00",
        Role::Assistant,
        vec![text("p1", &format!("Also {LATER}."))],
    ));
    assert_eq!(rig.pass(&sid, &mut cx), "cv");
    rig.bridge
        .prompt_tags
        .record(dir, &sid, &Tag::parse(LATER).unwrap())
        .unwrap();
    assert_eq!(rig.pass(&sid, &mut cx), "v");
    assert_eq!(
        rig.previews(&sid),
        (
            Some(format!("Also {LATER}.")),
            Some("Also ****-****-****.".into())
        )
    );

    // A pending card isn't final; a status change is no message.
    session_of(&mut cx, &sid)
        .unwrap()
        .approval_card(card(ApprovalCardState::Pending), 1_765_584_001_000);
    chat(&mut cx, &sid).on_event(crate::chat::adapter::AgentEvent::ToolStarted, 2, 0);
    assert_eq!(rig.pass(&sid, &mut cx), "");

    // Its final state: nobody either (a card never counts).
    session_of(&mut cx, &sid)
        .unwrap()
        .approval_card(card(ApprovalCardState::Allowed), 1_765_584_002_000);
    assert_eq!(rig.pass(&sid, &mut cx), "");
    assert_eq!(
        rig.previews(&sid),
        (
            Some(format!("Also {LATER}.")),
            Some("Also ****-****-****.".into())
        )
    );

    // A message of tool use only: nobody; the newest message with text
    // stays, its id and time too.
    let tool = |id: &str, summary: &str| Part::Tool {
        id: id.into(),
        name: "Bash".into(),
        summary: summary.into(),
    };
    chat(&mut cx, &sid).put_message(message(
        "a-t",
        Role::Assistant,
        vec![tool("p1", "cargo test")],
    ));
    assert_eq!(rig.pass(&sid, &mut cx), "");
    let control = rig.shown(&rig.controller, &sid).unwrap();
    assert_eq!(control.message_id(), "a-00");

    // A reply: both, once each. Growing by a tool part, it keeps its
    // text: nobody.
    chat(&mut cx, &sid).put_message(message(
        "a-1",
        Role::Assistant,
        vec![text("p1", "All `42` tests pass.")],
    ));
    assert_eq!(rig.pass(&sid, &mut cx), "cv");
    assert_eq!(
        rig.previews(&sid),
        (
            Some("All 42 tests pass.".into()),
            Some("All 42 tests pass.".into())
        )
    );
    chat(&mut cx, &sid).put_message(message(
        "a-1",
        Role::Assistant,
        vec![text("p1", "All `42` tests pass."), tool("p2", "git status")],
    ));
    assert_eq!(rig.pass(&sid, &mut cx), "");

    // A tool-only message that gains a text part: both, once each, with its
    // id and its first time.
    let mut ran = message("a-2", Role::Assistant, vec![tool("p1", "git diff")]);
    ran.created_at_ms = 1_765_584_003_000;
    chat(&mut cx, &sid).put_message(ran.clone());
    assert_eq!(rig.pass(&sid, &mut cx), "");
    ran.parts.push(text("p2", "No changes."));
    chat(&mut cx, &sid).put_message(ran);
    assert_eq!(rig.pass(&sid, &mut cx), "cv");
    for att in [rig.controller.clone(), rig.viewer.clone()] {
        let shown = rig.shown(&att, &sid).unwrap();
        assert_eq!(
            (shown.message_id(), shown.at(), shown.preview()),
            ("a-2", 1_765_584_003_000, "No changes.")
        );
    }

    // A final message read with a host update of its own (here the model;
    // a turn's end and its activity alike) goes out in that one update.
    chat(&mut cx, &sid).put_message(message("u-2", Role::User, vec![text("text", "Thanks")]));
    let effects = rig
        .bridge
        .host
        .set_model_state(&sid, Some("sonnet".into()), false);
    let changed = rig.run(effects, &mut cx);
    assert_eq!(changed.len(), 2, "{changed:?}");
    assert_eq!(
        rig.previews(&sid),
        (Some("Thanks".into()), Some("Thanks".into()))
    );
    assert_eq!(rig.pass(&sid, &mut cx), "", "already sent");
    assert!(rig.bridge.last_message_effects(&mut cx).is_empty(), "idle");
    rig.assert_sequences();

    // A descriptor of another process carries none.
    let mut descriptor = rig.bridge.host().descriptor_of(&sid).unwrap();
    descriptor.process_gen = uuid::Uuid::new_v4().to_string();
    let mut message = Envelope::Session(SessionMessage {
        id: uuid::Uuid::new_v4().to_string(),
        re: None,
        op: Op::Sessions {
            runtime_gen: uuid::Uuid::new_v4().to_string(),
            runtime_epoch: 1,
            seq: 1,
            sessions: vec![descriptor, rig.bridge.host().descriptor_of(&sid).unwrap()],
        },
    });
    let controller = rig.controller.clone();
    rig.bridge
        .fill_last_messages(&controller, &mut message, &mut cx);
    let Envelope::Session(SessionMessage {
        op: Op::Sessions {
            sessions: listed, ..
        },
        ..
    }) = message
    else {
        unreachable!()
    };
    assert_eq!(listed[0].last_message, None);
    assert_eq!(listed[1].last_message.as_ref().unwrap().preview(), "Thanks");
    assert_eq!(rig.bridge.last_messages.sent_of(&sid), 2);

    // The session removed: its removal goes out, then what each attachment
    // was sent of it goes (none left behind by the removal's own fill).
    let session = sessions.remove(&id).unwrap();
    let mut cx = Cx {
        client: &app.astation_client,
        sessions: &mut sessions,
    };
    rig.bridge.sync_sessions(&mut cx);
    assert_eq!(rig.bridge.last_messages.sent_of(&sid), 0);
    session.stop().unwrap();
}
