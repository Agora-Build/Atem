//! `session.last_message` through the bridge, with a real worker in this
//! process running the fake Claude CLI: each viewer's `last_message` in the
//! descriptors it gets, and an update only to the viewers whose own changed,
//! only when a message is final.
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
        model: None,
        models: Vec::new(),
        session_id: SessionId::new(),
        process_gen: uuid::Uuid::new_v4().to_string(),
        provider: Provider::Claude,
        args: vec![],
        cwd: dir.to_path_buf(),
        rows: 24,
        cols: 80,
        workspace: None,
        no_repo_config: false,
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

/// A bridge with two subscribed viewers: a controller (view and control,
/// shown cards) and a viewer (view only).
struct Rig {
    bridge: HostBridge,
    controller: String,
    viewer: String,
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
                    client_kind: ClientKind::Native,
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
        }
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
            self.bridge.exec(effects, cx);
        }
    }

    /// The viewers the next pass would update for `sid`, controller first
    /// (`c`) then viewer (`v`).
    fn updated(&mut self, sid: &str, cx: &mut Cx) -> String {
        let changes = self.bridge.last_message_changes(cx);
        let Some((_, atts)) = changes.into_iter().find(|(s, _)| s == sid) else {
            return String::new();
        };
        let mut who = String::new();
        if atts.contains(&self.controller) {
            who.push('c');
        }
        if atts.contains(&self.viewer) {
            who.push('v');
        }
        who
    }

    /// `sid`'s descriptor as `attachment` gets it.
    fn shown(&self, attachment: &str, sid: &str) -> Option<LastMessage> {
        let descriptor = self.bridge.host().descriptor_of(sid).unwrap();
        let mut message = Envelope::Session(SessionMessage {
            id: uuid::Uuid::new_v4().to_string(),
            re: None,
            op: Op::SessionChanged {
                runtime_gen: uuid::Uuid::new_v4().to_string(),
                runtime_epoch: 1,
                seq: 1,
                descriptor,
            },
        });
        self.bridge.fill_last_messages(attachment, &mut message);
        let Envelope::Session(SessionMessage {
            op: Op::SessionChanged { descriptor, .. },
            ..
        }) = message
        else {
            unreachable!()
        };
        descriptor.last_message
    }

    fn previews(&self, sid: &str) -> (Option<String>, Option<String>) {
        (
            self.shown(&self.controller, sid).map(|m| m.preview),
            self.shown(&self.viewer, sid).map(|m| m.preview),
        )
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
    }
}

/// A framed prompt reaches both viewers (its tag masked for the viewer);
/// a pending card, a status change and a message growing by a tool part
/// update nobody; a card's final state updates the controller only; a
/// reply both; a descriptor of another process carries none.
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
    assert_eq!(rig.updated(&sid, &mut cx), "", "no message yet");
    assert_eq!(rig.previews(&sid), (None, None));

    // A framed prompt, its tag drawn by this runtime.
    std::fs::create_dir_all(dir.join("workers")).unwrap();
    rig.bridge
        .prompt_tags
        .record(dir, &sid, &Tag::parse(TAG).unwrap())
        .unwrap();
    let prompt = format!("[atem {TAG}] Atem task 3f2a from service:svc-work\n\n**Run** the tests");
    chat(&mut cx, &sid).put_message(message("u-1", Role::User, vec![text("text", &prompt)]));
    assert_eq!(rig.updated(&sid, &mut cx), "cv");
    let control = rig.shown(&rig.controller, &sid).unwrap();
    assert_eq!(
        (control.message_id.as_str(), control.role, control.at),
        ("u-1", MessageRole::User, 1_765_584_000_000)
    );
    assert_eq!(
        control.preview,
        format!("[atem {TAG}] Atem task 3f2a from service:svc-work Run the tests")
    );
    assert_eq!(
        rig.shown(&rig.viewer, &sid).unwrap().preview,
        "[atem ****-****-****] Atem task 3f2a from service:svc-work Run the tests"
    );
    assert_eq!(rig.updated(&sid, &mut cx), "", "nothing changed since");

    // A pending card isn't final; a status change is no message.
    session_of(&mut cx, &sid)
        .unwrap()
        .approval_card(card(ApprovalCardState::Pending), 1_765_584_001_000);
    chat(&mut cx, &sid).on_event(crate::chat::adapter::AgentEvent::ToolStarted, 2, 0);
    assert_eq!(rig.updated(&sid, &mut cx), "");

    // Its final state: the controller only (the viewer is shown no card).
    session_of(&mut cx, &sid)
        .unwrap()
        .approval_card(card(ApprovalCardState::Allowed), 1_765_584_002_000);
    assert_eq!(rig.updated(&sid, &mut cx), "c");
    let previews = rig.previews(&sid);
    assert_eq!(previews.0.as_deref(), Some("Bash: rm -rf build"));
    assert!(previews.1.unwrap().contains("****-****-****"));

    // A reply: both. Growing by a tool part, it keeps its text: nobody.
    chat(&mut cx, &sid).put_message(message(
        "a-1",
        Role::Assistant,
        vec![text("p1", "All `42` tests pass.")],
    ));
    assert_eq!(rig.updated(&sid, &mut cx), "cv");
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
        vec![
            text("p1", "All `42` tests pass."),
            Part::Tool {
                id: "p2".into(),
                name: "Bash".into(),
                summary: "git status".into(),
            },
        ],
    ));
    assert_eq!(rig.updated(&sid, &mut cx), "");

    // The pass sends each updated viewer the descriptor in its sequence.
    chat(&mut cx, &sid).put_message(message("u-2", Role::User, vec![text("text", "Thanks")]));
    rig.bridge.last_message_pass(&mut cx);
    assert_eq!(rig.updated(&sid, &mut cx), "", "the pass kept the views");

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
    rig.bridge.fill_last_messages(&rig.controller, &mut message);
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
    assert_eq!(listed[1].last_message.as_ref().unwrap().preview, "Thanks");

    let session = sessions.remove(&id).unwrap();
    session.stop().unwrap();
}
