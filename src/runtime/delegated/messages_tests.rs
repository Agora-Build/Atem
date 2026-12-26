// Messages (designs/messages-and-tasks.md §1, §3 to §5, §8 to §11, §13), in
// the bridge: the rig as a host of project `build` with host B (`host-b`),
// its own session and others the tests add as agents in `build`. A message
// comes from B's mail (`ad_*`), over the phone's channel, or from a session
// here; the sending side seals to B and C (`sp_*`, `rb_*`). Included beside
// those tests, whose helpers it shares; every name here starts with `ms_`.

use crate::runtime::collab::{Replied, ReplyRequest};

/// An agent in `build` on this host: its session, and its fake's directory.
struct MsAgent {
    sid: SessionId,
    fake: PathBuf,
}

impl MsAgent {
    /// What its terminal was given, in order.
    fn input(&self) -> String {
        std::fs::read_to_string(self.fake.join("input")).unwrap_or_default()
    }

    /// The turn it runs ends.
    fn completes(&self) {
        std::fs::write(self.fake.join("complete"), "").unwrap();
    }
}

/// The rig's own session, in `build`, and `more` agents added there.
async fn ms_agents(rig: &mut LocalRig, root: &Path, more: usize) -> Vec<MsAgent> {
    let mut agents = vec![MsAgent {
        sid: rig.sid.clone(),
        fake: rig.fake.clone(),
    }];
    for n in 0..more {
        let fake = format!("fake-{n}");
        agents.push(MsAgent {
            sid: start_agent(rig, &root.join("project"), &fake_agent(), &fake).await,
            fake: root.join(fake),
        });
    }
    for agent in &agents {
        rig.joins(&agent.sid).await;
        rig.until(|r| {
            let s = &r.sessions[&agent.sid];
            s.chat_v1 && s.chat.status().state == ChatState::Ready
        })
        .await;
    }
    agents
}

/// A task of this host's own for `agent`, which runs its turn when this
/// returns: its id.
async fn ms_busy(rig: &mut LocalRig, agent: &MsAgent, prompt: &str) -> String {
    let id = ms_queue(rig, agent, prompt);
    rig.until(|r| said(r, &id) == "working" && agent.input().contains(prompt))
        .await;
    id
}

/// A task of this host's own queued for `agent`: its id.
fn ms_queue(rig: &mut LocalRig, agent: &MsAgent, prompt: &str) -> String {
    let named = wire::Target {
        session_id: agent.sid.to_string(),
        process_gen: rig.sessions[&agent.sid].process_gen.clone(),
        ..rig.agent()
    };
    let task = WorkTask {
        target: session_at(&named),
        prompt: prompt.into(),
        expires_at: host_now().wall_ms + HOUR,
        ..rig.task()
    };
    rig.enqueue(&task);
    task.task_id
}

/// A message of `who`'s to the agents of `build` on this host.
fn ms_message(rig: &LocalRig, who: &Authority, text: &str) -> items::Message {
    let created_at = host_now().wall_ms;
    items::Message {
        message_id: uuid::Uuid::new_v4().to_string(),
        workflow_id: uuid::Uuid::new_v4().to_string(),
        sender: who.name(),
        created_at,
        expires_at: created_at + HOUR,
        target: ad_item(rig).target,
        text: text.into(),
        context: vec![],
    }
}

/// `who` publishes `message` over its channel.
fn ms_publish(
    rig: &mut LocalRig,
    who: &Authority,
    message: &items::Message,
) -> Result<ResultBody, HostWorkError> {
    let req = hw::Request::Item(items::Request::MessagePublish {
        v: 1,
        id: uuid::Uuid::new_v4().to_string(),
        host: rig.bridge.work_host(),
        message: Box::new(message.clone()),
    });
    ask_req(rig, who, &req)
}

/// `who`'s `message_query` of the item `id`.
fn ms_query(rig: &mut LocalRig, who: &Authority, id: &str) -> Result<ResultBody, HostWorkError> {
    let req = hw::Request::Item(items::Request::MessageQuery {
        v: 1,
        id: uuid::Uuid::new_v4().to_string(),
        host: rig.bridge.work_host(),
        message_id: id.into(),
    });
    ask_req(rig, who, &req)
}

/// `message` to `agent` alone.
fn ms_to(rig: &LocalRig, agent: &MsAgent, message: &mut items::Message) {
    let aim = Aim::Project {
        project_id: mb_item().project_id,
        repo: None,
        session: Some(agent.sid.to_string()),
    };
    message.target = Target::new(rig.bridge.work_host(), aim).unwrap();
}

/// The rows of the message `id`'s agents.
fn ms_rows(rig: &LocalRig, id: &str) -> Vec<WorkRecord> {
    let store = rig.bridge.work.store.as_ref().unwrap();
    store.agents_of(id).unwrap()
}

/// Two agents, the rig's own running a turn, and a message of `who`'s for 10
/// minutes, `MS_HALF`, that the other one took: the agents, that turn's task
/// and the message's id.
async fn ms_half_taken(
    rig: &mut LocalRig,
    root: &Path,
    who: &Authority,
) -> (Vec<MsAgent>, String, String) {
    let agents = ms_agents(rig, root, 1).await;
    let busy = ms_queue(rig, &agents[0], "MS_BUSY");
    turn_journaled(rig, &busy, "MS_BUSY").await;
    let mut message = ms_message(rig, who, "MS_HALF");
    message.expires_at = message.created_at + 10 * MIN;
    ms_publish(rig, who, &message).unwrap();
    waits(rig, &message.message_id, "taken by 1 of 2 agents").await;
    rig.until(|_| agents[1].input().contains("MS_HALF")).await;
    (agents, busy, message.message_id)
}

/// `busy`, the turn the rig's own agent runs, ends, and that agent gets a new
/// task: `MS_HALF` never reached it.
async fn ms_never_gets_it(rig: &mut LocalRig, agent: &MsAgent, busy: &str) {
    complete(rig, busy).await;
    ms_queue(rig, agent, "MS_NEXT_TASK");
    rig.until(|_| agent.input().contains("MS_NEXT_TASK")).await;
    assert!(!agent.input().contains("MS_HALF"), "{}", agent.input());
}

/// A crash and a restart (`restart`), the agents in the project again and the
/// host's gate open, which the recovery closed.
async fn ms_restart(rig: &mut LocalRig, root: &Path, os: &ManualOs, agents: &[MsAgent]) {
    restart(rig, root, os, false, false);
    for agent in agents {
        rig.joins(&agent.sid).await;
    }
    rig.bridge.start_view().gates.open_own_station(ORIGIN);
}

/// `atem message reply` by `agent`.
fn ms_reply(rig: &mut LocalRig, agent: &MsAgent, id: &str, text: &str) -> Result<Replied, String> {
    let request = ReplyRequest {
        id: id.into(),
        text: text.into(),
        memory: vec![],
        vault: vec![],
    };
    rig.bridge
        .collab_reply(&agent.sid, request, &rig.sessions)
        .map_err(|e| e.to_string())
}

/// `atem message send` of a message by `from`, or by the owner's terminal.
fn ms_send(
    rig: &mut LocalRig,
    from: Option<&SessionId>,
    to: &str,
    text: &str,
) -> Result<(String, Vec<String>), String> {
    let request = crate::runtime::collab::SendRequest {
        kind: Kind::Message,
        text: text.into(),
        expires_ms: HOUR,
        ..send_request(to)
    };
    rig.bridge
        .collab_send(from, request, &rig.sessions)
        .map_err(|e| e.to_string())
}

/// What this host shows of the item `id` it sent, on each host.
fn ms_hosts(rig: &mut LocalRig, id: &str) -> Vec<String> {
    let item = rig.bridge.collab_status(None, id).unwrap();
    let of = |h: &crate::runtime::collab::HostView| {
        let host = h.host_id.as_deref().unwrap_or("astation");
        format!("{host}: {}", h.state())
    };
    item.hosts.iter().map(of).collect()
}

/// `atem message list` in the session `caller`, or on the owner's terminal:
/// each entry's item, and whether that session sent it.
fn ms_list(rig: &mut LocalRig, caller: Option<&SessionId>) -> Vec<(String, bool)> {
    let (_, page) = rig.bridge.collab_list(caller, 0).unwrap();
    let sent = |entry: &items::Entry| entry.from().session.as_deref() == caller.map(|s| s.as_str());
    page.entries()
        .iter()
        .map(|entry| (entry.id().to_owned(), sent(entry)))
        .collect()
}

/// `sp_host` with its mailbox read to its head on a link the passes keep:
/// what host B sent may start.
fn ms_mail_host(rig: &mut LocalRig, root: &Path, os: &ManualOs) -> MbHost {
    let mut host = sp_host(rig, root, os);
    r9_link_up(rig);
    ad_deliver(rig, &mut host, &[]);
    host
}

/// B's message `text`, from its session [`OTHER_SESSION`], in reply to
/// `reply_to`, admitted here: its item.
fn ms_from_b(
    rig: &mut LocalRig,
    host: &mut MbHost,
    text: &str,
    reply_to: Option<&str>,
) -> WorkTask {
    let item = WorkTask {
        prompt: text.into(),
        ..ad_item(rig)
    };
    ad_inbox_item(rig, Kind::Message, &item, Some((OTHER_SESSION, reply_to)));
    ad_admit(rig);
    mb_tick(rig, host, 0);
    item
}

/// §5, §7, §11: B's message goes to every agent of the project here, each
/// after the turn it runs. It is Consumed once every one of them took it, and
/// Delivered, `taken by <k> of <n> agents`, until then. Its receipts to B
/// count each change once, whatever number of passes follow; each agent gets
/// it once, under the message's first line, and how to answer it.
#[test]
fn a_message_reaches_each_agent_and_its_receipts_count_its_changes() {
    local_test(async |root| {
        let mut rig = LocalRig::new(root).await;
        let os = ManualOs::at(host_now().wall_ms);
        let mut host = ms_mail_host(&mut rig, root, &os);
        let agents = ms_agents(&mut rig, root, 2).await;
        for agent in &agents {
            ms_busy(&mut rig, agent, "MS_BUSY").await;
        }
        let item = ms_from_b(&mut rig, &mut host, "MS_TO_ALL", None);
        let id = &item.task_id;
        waits(&mut rig, id, "agent working").await;
        rig.bridge.mail_receipts();
        for (k, agent) in agents.iter().enumerate() {
            assert!(!agent.input().contains("MS_TO_ALL"), "inside a turn");
            agent.completes();
            let status = match k + 1 {
                3 => "consumed".to_owned(),
                k => format!("delivered (taken by {k} of 3 agents)"),
            };
            rig.until(|r| said(r, id) == status).await;
            rig.bridge.mail_receipts();
        }
        passes(&mut rig, 5);
        rig.bridge.mail_receipts();
        assert_eq!(
            ad_told(&rig, id),
            [
                "delivered n 1",
                "delivered (agent working) n 2",
                "delivered (taken by 1 of 3 agents) n 3",
                "delivered (taken by 2 of 3 agents) n 4",
                "consumed n 5",
            ]
        );
        let first = format!(
            "Atem message {id} / workflow {} from host:host-b",
            item.workflow_id
        );
        let answer = format!("Answer with: atem message reply {id} ");
        for agent in &agents {
            rig.until(|_| agent.input().contains("MS_TO_ALL")).await;
            let input = agent.input();
            for once in [first.as_str(), "MS_TO_ALL", &answer] {
                assert_eq!(input.matches(once).count(), 1, "{once}: {input}");
            }
        }
        assert_eq!(counted(&rig, &format!("receive:{}", item.workflow_id)), 1);
        // The set is fixed: an agent that joins later doesn't get it.
        let item = rig.bridge.collab_status(None, id).unwrap();
        assert_eq!(item.hosts[0].sessions.len(), 3);
    });
}

/// §11: on one agent a message waits for the running turn, then goes ahead of
/// every queued task; the next task starts when the message's turn ended.
#[test]
fn a_message_goes_ahead_of_the_queued_tasks() {
    local_test(async |root| {
        let mut rig = LocalRig::new(root).await;
        let os = ManualOs::at(host_now().wall_ms);
        let s = host_senders_host(&mut rig, root, &os);
        let agent = ms_agents(&mut rig, root, 0).await.remove(0);
        ms_busy(&mut rig, &agent, "MS_FIRST_TASK").await;
        let queued = ms_queue(&mut rig, &agent, "MS_QUEUED_TASK");
        waits(&mut rig, &queued, "agent working").await;
        let message = ms_message(&rig, &s.phone, "MS_AHEAD");
        assert_eq!(
            answered(&ms_publish(&mut rig, &s.phone, &message).unwrap()),
            "delivered n 1"
        );
        waits(&mut rig, &message.message_id, "agent working").await;
        agent.completes();
        rig.until(|r| said(r, &message.message_id) == "consumed")
            .await;
        rig.until(|_| agent.input().contains("MS_AHEAD")).await;
        passes(&mut rig, 5);
        assert!(!agent.input().contains("MS_QUEUED_TASK"));
        rig.until(|r| r.sessions[&agent.sid].chat.current_turn_id().is_some())
            .await;
        agent.completes();
        rig.until(|_| agent.input().contains("MS_QUEUED_TASK"))
            .await;
        let query = ms_query(&mut rig, &s.phone, &message.message_id);
        let ResultBody::Item { item } = query.unwrap() else {
            panic!("an item");
        };
        assert_eq!(
            (item.status(), item.kind()),
            (Status::Consumed, Kind::Message)
        );
        assert!(item.content().is_none(), "its sender has it");
    });
}

/// §11: a rollback task runs right after the turn it undoes, ahead of a
/// message that waits there too.
#[test]
fn a_rollback_task_goes_ahead_of_a_message() {
    local_test(async |root| {
        let mut rig = LocalRig::new(root).await;
        let start = host_now().wall_ms;
        let os = ManualOs::at(start);
        let s = host_senders_host(&mut rig, root, &os);
        ms_agents(&mut rig, root, 0).await;
        let task = phone_task(&mut rig, &s.phone, "MS_UNDONE", start + HOUR);
        turn_journaled(&mut rig, &task, "MS_UNDONE").await;
        let message = ms_message(&rig, &s.phone, "MS_BEHIND");
        ms_publish(&mut rig, &s.phone, &message).unwrap();
        waits(&mut rig, &message.message_id, "agent working").await;
        let undo = rollback_id();
        ask(&mut rig, &s.phone, Q::InterruptRollback(&task, &undo)).unwrap();
        settle(&mut rig).await;
        rig.until(|r| escs(r) == 1).await;
        turn_interrupted(&mut rig, &task).await;
        let line = atem_client::session::framing::rollback_line(&task, true);
        turn_journaled(&mut rig, &undo, &line).await;
        passes(&mut rig, 3);
        assert!(!input(&rig).contains("MS_BEHIND"));
        complete(&mut rig, &undo).await;
        rig.until(|r| said(r, &message.message_id) == "consumed")
            .await;
        rig.until(|r| input(r).contains("MS_BEHIND")).await;
    });
}

/// §10: a message ends until it is Consumed: by its sender's `work_cancel`,
/// and at its expiry. An agent that hasn't taken it never gets it; one that
/// has keeps its turn. A request about a message names it as one.
#[test]
fn a_cancelled_or_expired_message_reaches_no_further_agent() {
    local_test(async |root| {
        let mut rig = LocalRig::new(root).await;
        let os = ManualOs::at(host_now().wall_ms);
        let s = host_senders_host(&mut rig, root, &os);
        let agents = ms_agents(&mut rig, root, 1).await;
        let busy = ms_busy(&mut rig, &agents[1], "MS_BUSY").await;
        let [cancelled, expired] = ["MS_CANCELLED", "MS_EXPIRED"].map(|text| {
            let message = ms_message(&rig, &s.phone, text);
            ms_publish(&mut rig, &s.phone, &message).unwrap();
            message.message_id
        });
        waits(&mut rig, &cancelled, "taken by 1 of 2 agents").await;
        assert_eq!(ask(&mut rig, &s.phone, Q::Query(&cancelled)), forbidden());
        assert_eq!(
            ask(&mut rig, &s.phone, Q::Interrupt(&cancelled)),
            forbidden()
        );
        assert_eq!(ms_query(&mut rig, &s.phone, &busy), forbidden());
        let ended = ask(&mut rig, &s.phone, Q::Cancel(&cancelled)).unwrap();
        assert_eq!(item_state(&ended).to_string(), "cancelled (by sender)");
        rig.until(|r| r.sessions[&agents[0].sid].chat.current_turn_id().is_some())
            .await;
        agents[0].completes();
        waits(&mut rig, &expired, "taken by 1 of 2 agents").await;
        os.pass(2 * HOUR);
        rig.until(|r| said(r, &expired) == "cancelled (expired)")
            .await;
        // A task behind them is what the second agent gets next.
        agents[1].completes();
        let next = WorkTask {
            expires_at: host_now().wall_ms + 3 * HOUR,
            ..ad_item(&rig)
        };
        let named = wire::Target {
            session_id: agents[1].sid.to_string(),
            process_gen: rig.sessions[&agents[1].sid].process_gen.clone(),
            ..rig.agent()
        };
        rig.enqueue(&WorkTask {
            target: session_at(&named),
            prompt: "MS_NEXT".into(),
            ..next
        });
        rig.until(|_| agents[1].input().contains("MS_NEXT")).await;
        for text in ["MS_CANCELLED", "MS_EXPIRED"] {
            assert!(agents[0].input().contains(text), "{text}");
            assert!(!agents[1].input().contains(text), "{text}");
        }
        for (id, status) in [
            (&cancelled, "cancelled (by sender)"),
            (&expired, "cancelled (expired)"),
        ] {
            assert_eq!(said(&rig, id), status);
            // It names the agent that took it, no other.
            let item = rig.bridge.collab_status(None, id).unwrap();
            assert_eq!(item.hosts[0].sessions, [agents[0].sid.to_string()]);
        }
    });
}

/// §3, §5: the agents are fixed the first time there is one. One whose
/// process ended before it took the message is no longer one of them: with
/// the others' taken it is Consumed; with none left and none that took it, it
/// waits, `no agent running`, for the next agent there, until its expiry.
#[test]
fn an_agent_that_exits_leaves_a_message() {
    local_test(async |root| {
        let mut rig = LocalRig::new(root).await;
        let os = ManualOs::at(host_now().wall_ms);
        let s = host_senders_host(&mut rig, root, &os);
        let early = ms_message(&rig, &s.phone, "MS_EARLY");
        ms_publish(&mut rig, &s.phone, &early).unwrap();
        waits(&mut rig, &early.message_id, "no agent running").await;
        let agents = ms_agents(&mut rig, root, 1).await;
        rig.until(|r| said(r, &early.message_id) == "consumed")
            .await;
        // Its agents were those that had joined by then: one, or both.
        let took = ms_rows(&rig, &early.message_id);
        for agent in &agents {
            if took
                .iter()
                .any(|row| row.session_id() == agent.sid.as_str())
            {
                rig.until(|r| {
                    let chat = &r.sessions[&agent.sid].chat;
                    agent.input().contains("MS_EARLY") && chat.current_turn_id().is_some()
                })
                .await;
                agent.completes();
            }
        }
        ms_busy(&mut rig, &agents[1], "MS_BUSY").await;
        let shared = ms_message(&rig, &s.phone, "MS_SHARED");
        ms_publish(&mut rig, &s.phone, &shared).unwrap();
        waits(&mut rig, &shared.message_id, "taken by 1 of 2 agents").await;
        let mut alone = ms_message(&rig, &s.phone, "MS_ALONE");
        ms_to(&rig, &agents[1], &mut alone);
        ms_publish(&mut rig, &s.phone, &alone).unwrap();
        waits(&mut rig, &alone.message_id, "agent working").await;
        rig.sessions[&agents[1].sid].stop().unwrap();
        rig.until(|r| said(r, &shared.message_id) == "consumed")
            .await;
        waits(&mut rig, &alone.message_id, "no agent running").await;
        // The one agent left, in the turn of `MS_SHARED`, ends too: another
        // that comes gets what it hadn't taken.
        let again = ms_message(&rig, &s.phone, "MS_AGAIN");
        ms_publish(&mut rig, &s.phone, &again).unwrap();
        waits(&mut rig, &again.message_id, "agent working").await;
        rig.sessions[&agents[0].sid].stop().unwrap();
        waits(&mut rig, &again.message_id, "no agent running").await;
        assert!(ms_rows(&rig, &again.message_id).is_empty());
        let cwd = root.join("project");
        let sid = start_agent(&mut rig, &cwd, &fake_agent(), "fake-new").await;
        rig.joins(&sid).await;
        rig.until(|r| said(r, &again.message_id) == "consumed")
            .await;
        let taken = ms_rows(&rig, &again.message_id);
        assert_eq!(taken.len(), 1);
        assert_eq!(taken[0].session_id(), sid.as_str());
        os.pass(2 * HOUR);
        rig.until(|r| said(r, &alone.message_id) == "cancelled (expired)")
            .await;
    });
}

/// §10, host-work-v1 §11.6: on a host whose device list stopped opening, a
/// message past its expiry ends as it does with a list; one whose attempt waits
/// behind its agent's turn ends once the list opens. Hosting goes on then, and
/// the agent gets neither.
#[test]
fn a_message_expires_without_a_device_list() {
    local_test(async |root| {
        let mut rig = LocalRig::new(root).await;
        let os = ManualOs::at(host_now().wall_ms);
        let s = host_senders_host(&mut rig, root, &os);
        let (agents, busy, id) = ms_half_taken(&mut rig, root, &s.phone).await;
        let mut alone = ms_message(&rig, &s.phone, "MS_ALONE");
        alone.expires_at = alone.created_at + 10 * MIN;
        ms_to(&rig, &agents[0], &mut alone);
        ms_publish(&mut rig, &s.phone, &alone).unwrap();
        waits(&mut rig, &alone.message_id, "agent working").await;
        let shown = rig.bridge.collab_status(None, &alone.message_id).unwrap();
        assert_eq!(shown.hosts[0].sessions, [agents[0].sid.to_string()]);
        let row = ms_rows(&rig, &alone.message_id).remove(0).task.task_id;
        attempt_behind_the_turn(&mut rig, &row, "MS_ALONE");
        rig.list_fails();
        passes(&mut rig, 1);
        assert_eq!(said(&rig, &id), "delivered (taken by 1 of 2 agents)");
        os.pass(20 * MIN);
        passes(&mut rig, 2);
        assert_eq!(said(&rig, &id), "cancelled (expired)");
        assert_eq!(said(&rig, &alone.message_id), "delivered (agent working)");
        assert!(!rig.bridge.work.error);
        assert!(stored(&rig, &busy).in_turn());
        rig.list_opens();
        rig.until(|r| said(r, &alone.message_id) == "cancelled (expired)")
            .await;
        ms_never_gets_it(&mut rig, &agents[0], &busy).await;
        assert!(!agents[0].input().contains("MS_ALONE"));
    });
}

/// §5, host-work-v1 §11.6 "Restart": after a crash the agent that took a
/// message isn't given it again, and the one that waits gets it once, also
/// when the crash came between its attempt's commit and its submit. The
/// restart itself changes no status, so `n` stays.
#[test]
fn a_restart_gives_a_message_to_the_agent_that_waits() {
    for committed in [false, true] {
        local_test(async |root| {
            let mut rig = LocalRig::new(root).await;
            let os = ManualOs::at(host_now().wall_ms);
            let s = host_senders_host(&mut rig, root, &os);
            let (agents, busy, id) = ms_half_taken(&mut rig, root, &s.phone).await;
            let rows = ms_rows(&rig, &id);
            let waiting = rows.iter().find(|r| !r.state.finished()).unwrap();
            let row = waiting.task.task_id.clone();
            let lost = committed.then(|| committed_attempt(&mut rig, &row));
            let before = stored(&rig, &id);
            ms_restart(&mut rig, root, &os, &agents).await;
            passes(&mut rig, 3);
            assert_eq!(stored(&rig, &id), before);
            complete(&mut rig, &busy).await;
            rig.until(|r| said(r, &id) == "consumed").await;
            rig.until(|_| agents[0].input().contains("MS_HALF")).await;
            passes(&mut rig, 5);
            assert_eq!(stored(&rig, &id).n, before.n + 1);
            for agent in &agents {
                assert_eq!(agent.input().matches("MS_HALF").count(), 1);
            }
            let made = attempts(&rig, &row);
            assert_eq!(made.len(), 1 + usize::from(committed));
            assert_eq!(made.last().unwrap().1.as_deref(), Some("started"));
            if let Some(lost) = lost {
                assert_eq!(made[0], (lost, Some("not_started".into())));
            }
        });
    }
}

/// §10: a message whose expiry passes while the runtime is down is Cancelled
/// at its start: the agent that waited never gets it.
#[test]
fn a_message_that_expired_while_the_runtime_was_down_ends_at_its_start() {
    local_test(async |root| {
        let mut rig = LocalRig::new(root).await;
        let os = ManualOs::at(host_now().wall_ms);
        let s = host_senders_host(&mut rig, root, &os);
        let (agents, busy, id) = ms_half_taken(&mut rig, root, &s.phone).await;
        os.pass(20 * MIN);
        ms_restart(&mut rig, root, &os, &agents).await;
        assert_eq!(said(&rig, &id), "cancelled (expired)");
        ms_never_gets_it(&mut rig, &agents[0], &busy).await;
    });
}

/// §10: the project's messaging turned off ends another host's message on the
/// agent that waits, its agents set before; the one that took it keeps it.
#[test]
fn messaging_turned_off_ends_a_message_its_agents_wait_for() {
    local_test(async |root| {
        let mut rig = LocalRig::new(root).await;
        let os = ManualOs::at(host_now().wall_ms);
        let mut host = ms_mail_host(&mut rig, root, &os);
        let agents = ms_agents(&mut rig, root, 1).await;
        let busy = ms_busy(&mut rig, &agents[0], "MS_BUSY").await;
        let id = ms_from_b(&mut rig, &mut host, "MS_HALF", None).task_id;
        waits(&mut rig, &id, "taken by 1 of 2 agents").await;
        rig.bridge.mail_receipts();
        sign_and_carry(&mut rig, &mut host.s, hs_muted());
        rig.until(|r| said(r, &id) == "cancelled (messaging off)")
            .await;
        rig.bridge.mail_receipts();
        let told = ad_told(&rig, &id);
        let last = told.last().unwrap();
        assert!(last.starts_with("cancelled (messaging off) n "), "{last}");
        let left = ms_rows(&rig, &id);
        assert_eq!(left.len(), 1);
        assert_eq!(left[0].session_id(), agents[1].sid.as_str());
        ms_never_gets_it(&mut rig, &agents[0], &busy).await;
    });
}

/// §6, §10: a service's hold keeps its message from the agents that haven't
/// taken it, `sender on hold`, until its release; its revoke ends the message,
/// `sender removed`.
#[test]
fn a_services_message_waits_on_its_hold_and_ends_with_its_revoke() {
    local_test(async |root| {
        let mut rig = LocalRig::new(root).await;
        let start = host_now().wall_ms;
        let os = ManualOs::at(start);
        let until = start + 3 * HOUR;
        let mut s = delegated_host(&mut rig, root, &os, until, BotScope::Projects, &BOT_OPS);
        let repos = Some(project_document().repos_hash());
        s.log.set_project_repos("build", &["host"], true, repos);
        let entry = s.log.entries.last().unwrap().object().to_json();
        carry(&mut rig, &s.log, entry);
        let control = |rig: &mut LocalRig, action: ControlAction, n: u64| {
            feed(rig, &s.log, &[&bot_record(&s.log, action, n)]);
        };
        control(&mut rig, ControlAction::Cover, 1);
        let (agents, busy, id) = ms_half_taken(&mut rig, root, &s.bot).await;
        control(&mut rig, ControlAction::Hold, 2);
        let waiting: Vec<String> = ms_rows(&rig, &id)
            .iter()
            .filter(|r| !r.state.finished())
            .map(|r| r.state.to_string())
            .collect();
        assert_eq!(waiting, ["delivered (sender on hold)"]);
        complete(&mut rig, &busy).await;
        passes(&mut rig, 5);
        assert!(!agents[0].input().contains("MS_HALF"));
        control(&mut rig, ControlAction::Release, 3);
        rig.until(|r| said(r, &id) == "consumed").await;
        // Both agents are in the turn of `MS_HALF`.
        let next = ms_message(&rig, &s.bot, "MS_REVOKED");
        ms_publish(&mut rig, &s.bot, &next).unwrap();
        waits(&mut rig, &next.message_id, "agent working").await;
        control(&mut rig, ControlAction::Hold, 4);
        waits(&mut rig, &next.message_id, "sender on hold").await;
        control(&mut rig, revoke(false), 5);
        assert_eq!(said(&rig, &next.message_id), "cancelled (sender removed)");
        assert!(ms_rows(&rig, &next.message_id).is_empty());
    });
}

/// §3, §13: a message goes to at most 32 agents of a host: with more it is
/// Cancelled, `not accepted`, and none gets it.
#[test]
fn a_message_to_more_than_32_agents_is_not_accepted() {
    local_test(async |root| {
        let mut rig = LocalRig::new(root).await;
        let os = ManualOs::at(host_now().wall_ms);
        let s = host_senders_host(&mut rig, root, &os);
        // Agents that only read their terminals.
        let cat = root.join("cat-agent");
        std::fs::write(&cat, "#!/bin/sh\nexec cat\n").unwrap();
        let mode = std::os::unix::fs::PermissionsExt::from_mode(0o755);
        std::fs::set_permissions(&cat, mode).unwrap();
        for _ in 0..atem_client::session::items::MAX_AGENTS {
            let sid = start_agent(&mut rig, &root.join("project"), &cat, "fake-cat").await;
            rig.joins(&sid).await;
        }
        let sid = rig.sid.clone();
        rig.joins(&sid).await;
        let message = ms_message(&rig, &s.phone, "MS_TOO_MANY");
        ms_publish(&mut rig, &s.phone, &message).unwrap();
        rig.until(|r| said(r, &message.message_id) == "cancelled (not accepted)")
            .await;
        assert!(!input(&rig).contains("MS_TOO_MANY"));
    });
}

/// §4.2: what a published message is refused for: a sender that isn't its
/// channel's principal, a browser, an id that is another sender's or another
/// message's, a creation over a minute ahead of this host's clock, and a
/// target that isn't this host. Sent again it is the message's status.
#[test]
fn a_published_message_is_checked_as_a_task_is() {
    local_test(async |root| {
        let mut rig = LocalRig::new(root).await;
        let start = host_now().wall_ms;
        let os = ManualOs::at(start);
        let mut s = with_bot(&mut rig, root, &os, start + 3 * HOUR);
        let project = s.log.set_project("build", &["host"], true);
        assert_eq!(project, mb_item().project_id);
        let entry = s.log.entries.last().unwrap().object().to_json();
        carry(&mut rig, &s.log, entry);
        let phone = s.phone.clone();
        let refused = |rig: &mut LocalRig, who: &Authority, message: &items::Message| {
            ms_publish(rig, who, message).unwrap_err().code
        };
        let message = ms_message(&rig, &phone, "MS_CHECKED");
        assert_eq!(refused(&mut rig, &s.mac, &message), "forbidden");
        let (_, browser) = phones_browser(&mut s, &["message", "notify", "prompt", "view"]);
        let theirs = ms_message(&rig, &browser, "MS_BROWSER");
        assert_eq!(refused(&mut rig, &browser, &theirs), "forbidden");
        assert_eq!(rows(&rig, "work"), 0);
        for _ in 0..2 {
            let state = ms_publish(&mut rig, &phone, &message).unwrap();
            assert_eq!(answered(&state), "delivered n 1");
        }
        assert_eq!(rows(&rig, "work"), 1);
        let mut other = message.clone();
        other.text = "another".into();
        assert_eq!(refused(&mut rig, &phone, &other), "request_id_reused");
        other.sender = s.mac.name();
        assert_eq!(refused(&mut rig, &s.mac, &other), "forbidden");
        // Its sender's clock may be a minute ahead, no more; its lifetime
        // counts from its creation.
        let day = 24 * HOUR;
        for (ahead, taken) in [(50_000, true), (70_000, false)] {
            let mut message = ms_message(&rig, &phone, "MS_AHEAD_OF_CLOCK");
            message.created_at += ahead;
            message.expires_at = message.created_at + day;
            assert_eq!(ms_publish(&mut rig, &phone, &message).is_ok(), taken);
        }
        assert_eq!(rows(&rig, "work"), 2);
    });
}

/// §8: an agent's reply to a member device's message is the message's one
/// reply, which the device reads with `reply_query`: the first one made.
/// Nothing is counted for it, nor for the message.
#[test]
fn a_device_reads_the_reply_to_its_message() {
    local_test(async |root| {
        let mut rig = LocalRig::new(root).await;
        let os = ManualOs::at(host_now().wall_ms);
        let s = host_senders_host(&mut rig, root, &os);
        let agents = ms_agents(&mut rig, root, 1).await;
        let message = ms_message(&rig, &s.phone, "MS_ASKED");
        let id = message.message_id.clone();
        ms_publish(&mut rig, &s.phone, &message).unwrap();
        rig.until(|r| said(r, &id) == "consumed").await;
        assert!(matches!(
            ask(&mut rig, &s.phone, Q::Reply(&id)),
            Ok(ResultBody::Reply { reply: None })
        ));
        let Replied::Reply(row) = ms_reply(&mut rig, &agents[0], &id, "MS_ANSWER").unwrap() else {
            panic!("the reply object");
        };
        assert_eq!(row.state, ReplyState::Submitted);
        assert_eq!(
            reply_text(ask(&mut rig, &s.phone, Q::Reply(&id))),
            "MS_ANSWER"
        );
        // The same again is the same reply; another agent's is refused.
        assert!(ms_reply(&mut rig, &agents[0], &id, "MS_ANSWER").is_ok());
        assert_eq!(
            ms_reply(&mut rig, &agents[1], &id, "MS_OTHER").unwrap_err(),
            format!("message {id} has a reply already")
        );
        assert_eq!(rows(&rig, "counters"), 0);
        assert_eq!(rows(&rig, "outbox"), 0);
    });
}

/// §8: a message's expiry ends its delivery only: an agent that took it
/// replies after it, and the reply's context is published after it too. Once
/// the message's own content went, its reply is kept as any other.
#[test]
fn an_agent_that_took_a_message_replies_after_its_expiry() {
    local_test(async |root| {
        let mut rig = LocalRig::new(root).await;
        let os = ManualOs::at(host_now().wall_ms);
        let s = host_senders_host(&mut rig, root, &os);
        let agent = ms_agents(&mut rig, root, 0).await.remove(0);
        let [late, later] = ["MS_LATE", "MS_LATER"].map(|text| {
            let message = ms_message(&rig, &s.phone, text);
            ms_publish(&mut rig, &s.phone, &message).unwrap();
            message.message_id
        });
        rig.until(|r| r.sessions[&agent.sid].chat.current_turn_id().is_some())
            .await;
        agent.completes();
        rig.until(|r| said(r, &later) == "consumed").await;
        os.pass(2 * HOUR);
        ms_reply(&mut rig, &agent, &late, "MS_ANSWER").unwrap();
        // Its context, published at the next pass.
        let (done, published) = tokio::sync::oneshot::channel();
        done.send(Ok(vec![snapshot("the published context")]))
            .unwrap();
        let row = tr_reply(&rig, &late).unwrap();
        let jobs = &mut rig.bridge.work.context_jobs;
        jobs.insert(row.result_id, published);
        tr_publishing(&rig, &late, true);
        passes(&mut rig, 2);
        let row = tr_reply(&rig, &late).unwrap();
        assert_eq!(
            (row.state, row.reply.context.len()),
            (ReplyState::Submitted, 1)
        );
        let days = host_now().wall_ms + 3 * 24 * HOUR;
        let drops = |rig: &LocalRig| {
            let store = rig.bridge.work.store.as_ref().unwrap();
            store.drop_payloads(days).unwrap();
            store.db.query_row(
                "SELECT count(*) FROM results WHERE kept_bytes IS NOT NULL",
                [],
                |r| r.get::<_, i64>(0),
            )
        };
        assert_eq!(drops(&rig), Ok(1));
        ms_reply(&mut rig, &agent, &later, "MS_LATER_ANSWER").unwrap();
        assert_eq!(drops(&rig), Ok(2));
        for (id, text) in [(&late, "MS_ANSWER"), (&later, "MS_LATER_ANSWER")] {
            assert_eq!(reply_text(ask(&mut rig, &s.phone, Q::Reply(id))), text);
        }
    });
}

/// §3, §8, §13: a session's message to this host by its name goes to the
/// other agents of the project here, never to it. A reply is a message back
/// to that session, with `reply_to`, of the same workflow; it counts nothing,
/// its prompt asks for no answer and it takes none, and an agent makes one
/// alone. `atem message list` shows a session what it sent and received.
#[test]
fn a_reply_to_a_sessions_message_is_a_message_back() {
    local_test(async |root| {
        let mut rig = LocalRig::new(root).await;
        let os = ManualOs::at(host_now().wall_ms);
        let _s = host_senders_host(&mut rig, root, &os);
        let agents = ms_agents(&mut rig, root, 1).await;
        let (a, b) = (&agents[0], &agents[1]);
        let (id, left_out) = ms_send(&mut rig, Some(&a.sid), "build/host", "MS_LOCAL").unwrap();
        assert!(left_out.is_empty());
        rig.until(|r| said(r, &id) == "consumed").await;
        rig.until(|_| b.input().contains("MS_LOCAL")).await;
        assert!(b.input().contains(&format!("local session {}", a.sid)));
        assert_eq!(rows(&rig, "mail_outbox"), 0, "nothing for the Station");
        assert_eq!(counted(&rig, &format!("hour:{}", a.sid)), 1);
        assert_eq!(rows(&rig, "return_grants"), 0);
        let not_its = ms_reply(&mut rig, a, &id, "MS_NO").unwrap_err();
        assert_eq!(
            not_its,
            format!("mismatch: item {id} was not sent to this session")
        );
        let Replied::Message(back) = ms_reply(&mut rig, b, &id[..8], "MS_BACK").unwrap() else {
            panic!("a message back");
        };
        rig.until(|r| said(r, &back) == "consumed").await;
        rig.until(|_| a.input().contains("MS_BACK")).await;
        let input = a.input();
        assert!(input.contains(&format!("Atem message {back} / workflow")));
        assert!(!input.contains("Answer with:"), "{input}");
        assert_eq!(counted(&rig, &format!("hour:{}", b.sid)), 0);
        assert_eq!(
            ms_reply(&mut rig, b, &id, "MS_BACK").unwrap_err(),
            format!(
                "message {id} has this session's reply already ({back}); `atem message send` sends a new message"
            )
        );
        assert_eq!(
            ms_reply(&mut rig, a, &back, "MS_ON_AND_ON").unwrap_err(),
            format!(
                "message {back} is itself a reply and takes none; `atem message send` sends a new message"
            )
        );
        let db = &rig.bridge.work.store.as_ref().unwrap().db;
        let (_, scans) = crate::runtime::host_work::kept_table_scans(
            db,
            crate::runtime::collab::MESSAGE_BACK_OF,
        );
        assert!(scans.is_empty(), "{scans:?}");
        let item = rig.bridge.collab_status(Some(&a.sid), &back).unwrap();
        assert_eq!(
            (item.sent, item.reply_to.as_ref(), item.hosts[0].state()),
            (false, Some(&id), "consumed".into())
        );
        for (agent, sent) in [(a, [true, false]), (b, [false, true])] {
            let listed = ms_list(&mut rig, Some(&agent.sid));
            assert_eq!(listed, [(id.clone(), sent[0]), (back.clone(), sent[1])]);
        }
        assert_eq!(ms_list(&mut rig, Some(&SessionId::new())), []);
        assert_eq!(ms_list(&mut rig, None).len(), 2);
        // One from the owner's terminal has nobody to answer.
        let (told, _) = ms_send(&mut rig, None, "build/host", "MS_TERMINAL").unwrap();
        rig.until(|r| said(r, &told).starts_with("delivered ("))
            .await;
        rig.until(|r| r.sessions[&b.sid].chat.current_turn_id().is_some())
            .await;
        b.completes();
        rig.until(|_| b.input().contains("MS_TERMINAL")).await;
        let why = format!(
            "message {told} came from a host's terminal: no session or device reads a reply to it"
        );
        rig.until(|r| {
            let rows = ms_rows(r, &told);
            let row = rows.iter().find(|row| row.session_id() == b.sid.as_str());
            row.is_some_and(|row| row.state.status == Status::Consumed)
        })
        .await;
        assert_eq!(ms_reply(&mut rig, b, &told, "MS_NOBODY").unwrap_err(), why);
    });
}

/// §8: a reply to a message that a session on B sent goes back to that
/// session in an envelope to B, naming the message it answers. B's message
/// in reply to one of this host's counts nothing here.
#[test]
fn a_reply_to_another_hosts_session_goes_back_in_an_envelope() {
    local_test(async |root| {
        let mut rig = LocalRig::new(root).await;
        let os = ManualOs::at(host_now().wall_ms);
        let mut host = ms_mail_host(&mut rig, root, &os);
        let agent = ms_agents(&mut rig, root, 0).await.remove(0);
        let item = ms_from_b(&mut rig, &mut host, "MS_FROM_B", None);
        rig.until(|r| said(r, &item.task_id) == "consumed").await;
        let Replied::Message(back) = ms_reply(&mut rig, &agent, &item.task_id, "MS_TO_B").unwrap()
        else {
            panic!("a message back");
        };
        let request = sp_request(&rig, &back);
        assert_eq!(request.reply_to.as_ref(), Some(&item.task_id));
        assert_eq!(request.target.session.as_deref(), Some(OTHER_SESSION));
        assert_eq!(request.from_session.as_deref(), Some(agent.sid.as_str()));
        assert_eq!(
            (request.text.as_str(), &request.workflow_id),
            ("MS_TO_B", &item.workflow_id)
        );
        assert_eq!(counted(&rig, &format!("send:{}", item.workflow_id)), 0);
        assert_eq!(ms_hosts(&mut rig, &back), ["host-b: sent"]);
        // One from B in reply.
        let answer = ms_from_b(&mut rig, &mut host, "MS_B_ANSWERS", Some(&back));
        assert_eq!(counted(&rig, &format!("receive:{}", answer.workflow_id)), 0);
        let shown = rig.bridge.collab_status(None, &answer.task_id).unwrap();
        assert_eq!(shown.reply_to.as_ref(), Some(&back));
        // Its one reply, unless B refused it.
        ms_reply(&mut rig, &agent, &item.task_id, "MS_SECOND").unwrap_err();
        let refused = rb_for(&back, Reason::NotAccepted, 1);
        rb_receive(&mut rig, &mut host, &[refused]);
        assert_eq!(
            ms_hosts(&mut rig, &back),
            ["host-b: cancelled (not accepted)"]
        );
        ms_reply(&mut rig, &agent, &item.task_id, "MS_CORRECTED").unwrap();
        ms_reply(&mut rig, &agent, &item.task_id, "MS_SECOND").unwrap_err();
    });
}

/// §8: a reply cancelled before its session took it never arrived, so the
/// agent makes another, and that is its one reply.
#[test]
fn a_reply_that_never_arrived_is_made_again() {
    local_test(async |root| {
        let mut rig = LocalRig::new(root).await;
        let os = ManualOs::at(host_now().wall_ms);
        let _s = host_senders_host(&mut rig, root, &os);
        let agents = ms_agents(&mut rig, root, 1).await;
        let (a, b) = (&agents[0], &agents[1]);
        let (id, _) = ms_send(&mut rig, Some(&a.sid), "build/host", "MS_ASKED").unwrap();
        rig.until(|r| said(r, &id) == "consumed").await;
        ms_busy(&mut rig, a, "MS_BUSY").await;
        let Replied::Message(gone) = ms_reply(&mut rig, b, &id, "MS_WRONG").unwrap() else {
            panic!("a message back");
        };
        waits(&mut rig, &gone, "agent working").await;
        ms_reply(&mut rig, b, &id, "MS_RIGHT").unwrap_err();
        collab_cancel(&mut rig, Some(&b.sid), &gone).unwrap();
        let Replied::Message(back) = ms_reply(&mut rig, b, &id, "MS_RIGHT").unwrap() else {
            panic!("a message back");
        };
        a.completes();
        rig.until(|r| said(r, &back) == "consumed").await;
        rig.until(|_| a.input().contains("MS_RIGHT")).await;
        assert!(!a.input().contains("MS_WRONG"), "{}", a.input());
        ms_reply(&mut rig, b, &id, "MS_AGAIN").unwrap_err();
    });
}

/// §3, §7, §10: a message with no host part goes to every other host of the
/// project, in an envelope of its own under the one id, with one status for
/// each; a host with no encryption key is left out and named. A receipt
/// changes its own host's status alone, and a cancel goes to each host where
/// the message isn't finished.
#[test]
fn a_message_goes_to_each_other_host_with_a_status_for_each() {
    use crate::session_protocol::membership::r9log::secret;
    local_test(async |root| {
        let mut rig = LocalRig::new(root).await;
        let os = ManualOs::at(host_now().wall_ms);
        let mut host = sp_host(&mut rig, root, &os);
        let entries = mb_add_c(&mut host);
        mb_carry_c(&mut rig, &host, entries);
        mb_tick(&mut rig, &mut host, 0);
        let (_, left_out) = ms_send(&mut rig, None, "build", "MS_NO_KEY").unwrap();
        assert_eq!(left_out, ["host-c"]);
        assert_eq!(
            ms_send(&mut rig, None, "build/host-c", "MS_NO_KEY").unwrap_err(),
            "host host-c has no encryption key in the device list yet; nothing can be sent there"
        );
        // C's key, made as B's (`sp_b_key`).
        let mut keys = atem_client::SoftwareKeys::new();
        let (host_key, enc) = (atem_client::KeyId::new("c"), atem_client::KeyId::new("enc"));
        keys.insert_ed25519(host_key.clone(), &secret("host c"));
        keys.insert_x25519(enc.clone(), &secret("host c enc"));
        let enc_key = atem_client::KeyProvider::public_key(&keys, &enc).unwrap();
        let sig = atem_client::membership::sign_host_enc_key(
            &keys,
            &host_key,
            "acct",
            &host.s.log.genesis_hash(),
            "host-c",
            1,
            enc_key.as_32().unwrap(),
        )
        .unwrap();
        let action =
            atem_client::membership::host_enc_key("host-c", 1, &enc_key, &sig, false, 0).unwrap();
        sign_and_carry(&mut rig, &mut host.s, action);
        mb_tick(&mut rig, &mut host, 0);
        let sid = rig.sid.clone();
        let before = sp_out(&mut rig).len();
        assert_eq!(before, 1, "the first message's");
        let (id, left_out) = ms_send(&mut rig, Some(&sid), "build", "MS_EVERYWHERE").unwrap();
        assert!(left_out.is_empty());
        assert_eq!(counted(&rig, &format!("hour:{sid}")), 1, "one item");
        assert_eq!(ms_hosts(&mut rig, &id), ["host-b: sent", "host-c: sent"]);
        let puts = sp_out(&mut rig);
        let to: Vec<(String, String)> = puts
            .iter()
            .map(|put| {
                let (_, body) = put.mail().unwrap();
                assert_eq!(body.item.unwrap().kind, Kind::Message);
                (body.id, body.recipient.host_id)
            })
            .collect();
        assert_eq!(
            to,
            [(id.clone(), "host-b".into()), (id.clone(), "host-c".into())]
        );
        assert_eq!(sp_request(&rig, &id).text, "MS_EVERYWHERE");
        sp_stored_for(&mut rig, &puts[1], false);
        assert_eq!(
            ms_hosts(&mut rig, &id),
            ["host-b: sent", "host-c: relayed (host-c is offline)"]
        );
        let consumed = rb_is(&id, Status::Consumed, 2);
        rb_receive(&mut rig, &mut host, &[consumed]);
        assert_eq!(
            ms_hosts(&mut rig, &id),
            ["host-b: consumed", "host-c: relayed (host-c is offline)"]
        );
        collab_cancel(&mut rig, Some(&sid), &id).unwrap();
        let store = rig.bridge.work.store.as_ref().unwrap();
        let cancelling = |host: &str| {
            let cancel = Decision::Cancel;
            crate::runtime::delegated::remote_send::decided(&store.db, &id, host, cancel, "")
                .unwrap()
        };
        assert_eq!((cancelling("host-b"), cancelling("host-c")), (false, true));
    });
}

/// §4.3: `--to astation` keeps the message on this host, Sent, `n` 0, with
/// one push hint to the members holding `manage`; the first read by one of
/// them is Consumed, `n` 1, and carries its text and its session; the phone,
/// which holds `control`, reads nothing. Unread by its expiry it is
/// Cancelled. A task can't go there.
#[test]
fn a_message_to_astation_is_consumed_by_the_first_manager_to_read_it() {
    use crate::session_protocol::membership::r9log::enc;
    use atem_client::push::AstationMessageHint;
    local_test(async |root| {
        let mut rig = LocalRig::new(root).await;
        let start = host_now().wall_ms;
        let os = ManualOs::at(start);
        let s = with_bot(&mut rig, root, &os, start + 3 * HOUR);
        task_hints_on(&mut rig);
        relay_up(&mut rig);
        relay_out(&mut rig);
        let sid = rig.sid.clone();
        let refused = send(&mut rig, send_request("astation")).unwrap_err();
        assert_eq!(refused, "a task goes to an agent, not to astation");
        let (id, left_out) = ms_send(&mut rig, Some(&sid), "astation", "MS_PEOPLE").unwrap();
        assert!(left_out.is_empty());
        assert_eq!(ms_hosts(&mut rig, &id), ["astation: sent"]);
        assert_eq!(rows(&rig, "mail_outbox"), 0);
        assert_eq!(counted(&rig, &format!("hour:{sid}")), 1);
        // The one hint, to the Mac, once.
        passes(&mut rig, 3);
        let hints: Vec<Value> = relay_out(&mut rig)
            .iter()
            .filter(|m| m["op"] == "push_hint")
            .flat_map(|m| m["hints"].as_array().unwrap().clone())
            .collect();
        assert_eq!(hints.len(), 1);
        let hint = AstationMessageHint::verify(
            &atem_client::SignedObject::parse(hints[0].to_string().as_bytes()).unwrap(),
            &s.log.log,
            host_now().wall_ms,
            atem_client::push::Verifier::Client,
        )
        .unwrap();
        let told = hint.open(&s.log.keys, &enc(MAC), MAC).unwrap();
        assert_eq!(
            (told.message_id, told.from_session, told.text.as_str()),
            (id.clone(), Some(sid.to_string()), "MS_PEOPLE")
        );
        for who in [&s.phone, &s.bot, &s.viewer] {
            assert_eq!(ms_query(&mut rig, who, &id), forbidden());
        }
        assert_eq!(ms_hosts(&mut rig, &id), ["astation: sent"]);
        for _ in 0..2 {
            let read = ms_query(&mut rig, &s.mac, &id).unwrap();
            assert_eq!(answered(&read), "consumed n 1");
            let ResultBody::Item { item } = read else {
                panic!("an item");
            };
            let content = item.content().unwrap();
            assert_eq!(content.text, "MS_PEOPLE");
            assert_eq!(content.from_session.as_deref(), Some(sid.as_str()));
        }
        assert_eq!(ms_hosts(&mut rig, &id), ["astation: consumed"]);
        assert!(collab_cancel(&mut rig, Some(&sid), &id).is_err());
        // Cancelled by its sender, by the owner at the terminal and by a
        // member device, and unread at its expiry: never read.
        let [cancelled, at_home, away] = ["MS_CANCELLED", "MS_AT_HOME", "MS_AWAY"].map(|text| {
            let (id, _) = ms_send(&mut rig, Some(&sid), "astation", text).unwrap();
            id
        });
        collab_cancel(&mut rig, Some(&sid), &cancelled).unwrap();
        collab_cancel(&mut rig, None, &at_home).unwrap();
        ask(&mut rig, &s.mac, Q::Cancel(&away)).unwrap();
        let (expired, _) = ms_send(&mut rig, None, "astation", "MS_EXPIRED").unwrap();
        let store = rig.bridge.work.store.as_ref().unwrap();
        crate::runtime::collab::expire_astation(&store.db, host_now().wall_ms + 2 * HOUR).unwrap();
        for (id, status) in [
            (&cancelled, "cancelled (by sender)"),
            (&at_home, "cancelled (by owner)"),
            (&away, "cancelled (by owner)"),
            (&expired, "cancelled (expired)"),
        ] {
            assert_eq!(ms_hosts(&mut rig, id), [format!("astation: {status}")]);
            let ResultBody::Item { item } = ms_query(&mut rig, &s.mac, id).unwrap() else {
                panic!("an item");
            };
            assert!(item.content().is_none());
            assert_eq!(item.status(), Status::Cancelled);
        }
    });
}
