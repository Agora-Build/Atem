//! The runtime's server in this process: a temp socket, fake agents (sh
//! scripts) and the async client.
use super::broker::{InProcess, Launcher};
use super::client::RuntimeClient;
use super::protocol::{
    ClientMsg, LaunchEnv, PROTOCOL, RuntimeMsg, SessionSummary, decode_runtime, unb64,
};
use super::server::{Options, serve};
use crate::app::App;
use std::os::unix::fs::PermissionsExt;
use std::path::{Path, PathBuf};
use std::time::{Duration, Instant};
use tokio::io::{AsyncBufReadExt, AsyncWriteExt, BufReader};

/// The longest a "wait until" helper waits. A passing run never gets near it;
/// a slow runner (the Intel macOS CI one takes ~340 s for ~45 s of tests) needs
/// the slack, and a hung test still ends.
const WAIT: Duration = Duration::from_secs(60);

/// Unix socket paths are limited to ~100 bytes; keep them short.
fn short_dir() -> tempfile::TempDir {
    tempfile::Builder::new()
        .prefix("atem-rt")
        .tempdir_in("/tmp")
        .unwrap()
}

/// `body` on a current-thread runtime with a `LocalSet` (the App stays on one task).
fn local<F: std::future::Future>(body: F) -> F::Output {
    // Never the user's profile (src/test_profile.rs).
    let profile = tempfile::tempdir().unwrap();
    let _profile = crate::test_profile::use_dir(profile.path());
    let runtime = tokio::runtime::Builder::new_current_thread()
        .enable_all()
        .build()
        .unwrap();
    tokio::task::LocalSet::new().block_on(&runtime, body)
}

fn own_uid() -> u32 {
    unsafe { libc::getuid() }
}

/// An App for a runtime in `root` (workers' chat can't be prepared under
/// `root/file`, so Claude runs its binary as given).
fn app(root: &Path) -> App {
    std::fs::write(root.join("file"), b"").unwrap();
    App::new()
}

/// An executable sh script `name` in `dir`.
fn script(dir: &Path, name: &str, body: &str) -> PathBuf {
    let path = dir.join(name);
    std::fs::write(&path, format!("#!/bin/sh\n{body}\n")).unwrap();
    std::fs::set_permissions(&path, std::fs::Permissions::from_mode(0o755)).unwrap();
    path
}

/// A shell line that waits until `marker` exists. A fake agent that must
/// outlive the test's attach ends with it: a session that ends with no
/// frontend attached tells runtime.log, never a client.
fn until_exists(marker: &Path) -> String {
    format!("while [ ! -e '{}' ]; do sleep 0.05; done", marker.display())
}

/// Prints its name and `HOME` (the runtime's own environment must not leak
/// in), then echoes its input.
fn echo_agent(dir: &Path) -> PathBuf {
    script(
        dir,
        "echo-agent",
        "printf 'READY %s HOME=[%s]\\r\\n' \"$FAKE_NAME\" \"$HOME\"\nexec cat",
    )
}

struct Runtime {
    dir: std::rc::Rc<tempfile::TempDir>,
    socket: PathBuf,
    stop: Option<tokio::sync::oneshot::Sender<()>>,
    server: tokio::task::JoinHandle<anyhow::Result<()>>,
}

/// Workers served in this process, with their records under `<root>/state`.
fn launcher(root: &Path) -> Launcher {
    Launcher::InProcess(InProcess {
        state: root.join("state"),
        socket_dir: root.join("ws"),
        chat_root: root.join("file/run"),
    })
}

impl Runtime {
    /// A server for a fresh App on a temp socket (call inside `local`).
    fn start(idle: Duration, uid: u32) -> Self {
        Self::start_in(std::rc::Rc::new(short_dir()), "rt.sock", idle, uid)
    }

    /// A server in `dir` (another broker of the same state dir).
    fn start_in(
        dir: std::rc::Rc<tempfile::TempDir>,
        socket: &str,
        idle: Duration,
        uid: u32,
    ) -> Self {
        Self::start_for(dir, socket, idle, uid, None)
    }

    /// [`Runtime::start_in`], serving `profile`.
    fn start_for(
        dir: std::rc::Rc<tempfile::TempDir>,
        socket: &str,
        idle: Duration,
        uid: u32,
        profile: Option<crate::profile::Sources>,
    ) -> Self {
        let socket = dir.path().join(socket);
        let listener = tokio::net::UnixListener::bind(&socket).unwrap();
        let (stop, stopped) = tokio::sync::oneshot::channel::<()>();
        let app = app(dir.path());
        let options = Options {
            idle,
            uid,
            launcher: launcher(dir.path()),
            profile,
            clock: Default::default(),
            ops: crate::runtime::ops::OpEnv::unavailable(),
        };
        let server = tokio::task::spawn_local(serve(app, listener, options, async {
            let _ = stopped.await;
        }));
        Self {
            dir,
            socket,
            stop: Some(stop),
            server,
        }
    }

    fn state(&self) -> PathBuf {
        self.dir.path().join("state")
    }

    fn new() -> Self {
        Self::start(Duration::from_secs(600), own_uid())
    }

    async fn client(&self) -> RuntimeClient {
        RuntimeClient::connect_at(&self.socket).await.unwrap()
    }

    async fn shutdown(mut self) {
        let _ = self.stop.take().unwrap().send(());
        tokio::time::timeout(WAIT, &mut self.server)
            .await
            .expect("the server stops")
            .unwrap()
            .unwrap();
    }

    fn launch(&self, provider: &str, name: &str, binary: &Path) -> ClientMsg {
        let var = if provider == "claude" {
            "CLAUDE_CLI_BIN"
        } else {
            "CODEX_CLI_BIN"
        };
        ClientMsg::Launch {
            provider: provider.into(),
            args: vec![],
            cwd: self.dir.path().to_path_buf(),
            env: LaunchEnv(vec![
                ("PATH".into(), "/usr/bin:/bin".into()),
                ("FAKE_NAME".into(), name.into()),
                (var.into(), binary.display().to_string()),
            ]),
            rows: 24,
            cols: 80,
            group: None,
        }
    }
}

/// The next message `pick` accepts (others skipped), within `WAIT`.
async fn expect<T>(client: &mut RuntimeClient, mut pick: impl FnMut(RuntimeMsg) -> Option<T>) -> T {
    tokio::time::timeout(WAIT, async {
        loop {
            let message = client.recv().await.unwrap().expect("the runtime closed");
            if let Some(value) = pick(message) {
                return value;
            }
        }
    })
    .await
    .expect("timed out waiting for a message")
}

async fn launched(client: &mut RuntimeClient) -> SessionSummary {
    expect(client, |m| match m {
        RuntimeMsg::Launched { session } => Some(session),
        RuntimeMsg::Error { text, .. } => panic!("launch failed: {text}"),
        _ => None,
    })
    .await
}

async fn attached(client: &mut RuntimeClient) -> (SessionSummary, Vec<u8>, u64) {
    expect(client, |m| match m {
        RuntimeMsg::Attached {
            session,
            restore,
            offset,
        } => Some((session, unb64(&restore).unwrap(), offset)),
        RuntimeMsg::Error { text, .. } => panic!("attach failed: {text}"),
        _ => None,
    })
    .await
}

/// A frontend's view: the restore, then output in order.
struct View {
    screen: vt100::Parser,
    offset: u64,
    restores: usize,
    output: Vec<u8>,
}

impl View {
    fn new() -> Self {
        Self {
            screen: vt100::Parser::new(24, 80, 0),
            offset: 0,
            restores: 0,
            output: Vec::new(),
        }
    }

    /// Applies `message`; true when it was for this view.
    fn apply(&mut self, message: &RuntimeMsg) -> bool {
        match message {
            RuntimeMsg::Attached {
                session,
                restore,
                offset,
            } => {
                self.screen = vt100::Parser::new(session.rows, session.cols, 0);
                self.screen.process(&unb64(restore).unwrap());
                self.offset = *offset;
                self.restores += 1;
                true
            }
            RuntimeMsg::Output { bytes, offset, .. } => {
                assert_eq!(*offset, self.offset, "output continues the stream");
                let bytes = unb64(bytes).unwrap();
                self.offset += bytes.len() as u64;
                self.screen.process(&bytes);
                self.output.extend_from_slice(&bytes);
                true
            }
            _ => false,
        }
    }

    async fn until(&mut self, client: &mut RuntimeClient, text: &str) {
        let found = tokio::time::timeout(WAIT, async {
            while !self.screen.screen().contents().contains(text) {
                let message = client.recv().await.unwrap().expect("the runtime closed");
                self.apply(&message);
            }
        })
        .await;
        assert!(
            found.is_ok(),
            "{text:?} never showed; screen:\n{}",
            self.screen.screen().contents()
        );
    }
}

#[test]
fn hello_launch_two_sessions_and_list_them() {
    local(async {
        let runtime = Runtime::new();
        let agent = echo_agent(runtime.dir.path());
        let mut client = runtime.client().await;
        assert_eq!(client.welcome.protocol, PROTOCOL);
        assert_eq!(client.welcome.pid, std::process::id());
        assert_eq!(client.welcome.build, crate::memory::cred_agent::build_id());
        client
            .send(&runtime.launch("codex", "one", &agent))
            .await
            .unwrap();
        let one = launched(&mut client).await;
        client
            .send(&runtime.launch("claude", "two", &agent))
            .await
            .unwrap();
        let two = launched(&mut client).await;
        assert_ne!(one.id, two.id);
        assert!(crate::session::SessionId::parse(&one.id).is_some());
        assert_eq!(
            (one.provider.as_str(), two.provider.as_str()),
            ("codex", "claude")
        );
        assert_eq!(one.cwd, runtime.dir.path());
        assert!(!one.attached && one.exited.is_none());
        client.send(&ClientMsg::List).await.unwrap();
        let sessions = expect(&mut client, |m| match m {
            RuntimeMsg::Sessions { sessions } => Some(sessions),
            _ => None,
        })
        .await;
        let ids: Vec<_> = sessions.iter().map(|s| s.id.clone()).collect();
        assert_eq!(ids, vec![one.id, two.id]);
        runtime.shutdown().await;
    });
}

/// A local launch of Claude Code whose arguments pass `--settings` (its
/// own, or `CLAUDE_CLI_ARGS` in its environment) is refused with a clear
/// message and starts nothing: Atem passes Claude Code its own settings
/// file (designs/agent-auth.md §1). Codex isn't concerned, and Claude Code
/// launches without it.
#[test]
fn a_local_claude_launch_passing_settings_is_refused() {
    local(async {
        let runtime = Runtime::new();
        let agent = echo_agent(runtime.dir.path());
        let mut client = runtime.client().await;
        let with = |args: &[&str], cli_args: Option<&str>| {
            let mut launch = runtime.launch("claude", "set", &agent);
            if let ClientMsg::Launch {
                args: a, env: e, ..
            } = &mut launch
            {
                *a = args.iter().map(|s| s.to_string()).collect();
                if let Some(value) = cli_args {
                    e.0.push(("CLAUDE_CLI_ARGS".into(), value.into()));
                }
            }
            launch
        };
        for launch in [
            with(&["--settings", "/etc/agent.json"], None),
            with(&["--verbose", "--settings=/etc/agent.json"], None),
            with(&[], Some("--settings /etc/agent.json")),
        ] {
            client.send(&launch).await.unwrap();
            let (text, op) = expect(&mut client, |m| match m {
                RuntimeMsg::Error { text, op } => Some((text, op)),
                RuntimeMsg::Launched { session } => panic!("launched {}", session.id),
                _ => None,
            })
            .await;
            assert_eq!(op.as_deref(), Some("launch"));
            assert_eq!(text, crate::runtime::agent_auth::LOCAL_SETTINGS_ARGS);
        }
        let workers = runtime.state().join("workers");
        let specs = std::fs::read_dir(&workers)
            .map(|d| d.filter_map(Result::ok).count())
            .unwrap_or(0);
        assert_eq!(specs, 0, "nothing started");
        client
            .send(&with(&["--setting-sources", "user"], None))
            .await
            .unwrap();
        launched(&mut client).await;
        let mut codex = runtime.launch("codex", "other", &agent);
        if let ClientMsg::Launch { args, .. } = &mut codex {
            *args = vec!["--settings".into(), "x".into()];
        }
        client.send(&codex).await.unwrap();
        launched(&mut client).await;
        runtime.shutdown().await;
    });
}

#[test]
fn attach_restores_then_streams_output_and_input_and_resize_reach_the_pty() {
    local(async {
        let runtime = Runtime::new();
        let agent = echo_agent(runtime.dir.path());
        let mut client = runtime.client().await;
        client
            .send(&runtime.launch("codex", "one", &agent))
            .await
            .unwrap();
        let session = launched(&mut client).await;
        client
            .send(&ClientMsg::Attach {
                session_id: session.id.clone(),
                rows: 24,
                cols: 80,
            })
            .await
            .unwrap();
        let mut view = View::new();
        let message = expect(&mut client, |m| {
            matches!(m, RuntimeMsg::Attached { .. }).then_some(m)
        })
        .await;
        view.apply(&message);
        let RuntimeMsg::Attached { session: info, .. } = &message else {
            unreachable!()
        };
        assert!(info.attached);
        // The launch environment, and only it, reached the agent.
        view.until(&mut client, "READY one HOME=[]").await;
        client
            .send(&ClientMsg::input(&session.id, b"typed locally\r"))
            .await
            .unwrap();
        view.until(&mut client, "typed locally").await;
        // A resize changes the canonical screen; a fresh restore follows.
        client
            .send(&ClientMsg::Resize {
                session_id: session.id.clone(),
                rows: 30,
                cols: 100,
            })
            .await
            .unwrap();
        let (resized, _, _) = attached(&mut client).await;
        assert_eq!((resized.rows, resized.cols), (30, 100));
        // Reclaim answers with a fresh restore too.
        client
            .send(&ClientMsg::Reclaim {
                session_id: session.id.clone(),
            })
            .await
            .unwrap();
        attached(&mut client).await;
        runtime.shutdown().await;
    });
}

#[test]
fn a_second_attach_moves_the_session_and_stop_reports_the_exit() {
    local(async {
        let runtime = Runtime::new();
        let agent = echo_agent(runtime.dir.path());
        let mut first = runtime.client().await;
        let mut second = runtime.client().await;
        first
            .send(&runtime.launch("codex", "one", &agent))
            .await
            .unwrap();
        let session = launched(&mut first).await;
        let attach = ClientMsg::Attach {
            session_id: session.id.clone(),
            rows: 24,
            cols: 80,
        };
        first.send(&attach).await.unwrap();
        attached(&mut first).await;
        second.send(&attach).await.unwrap();
        attached(&mut second).await;
        let reason = expect(&mut first, |m| match m {
            RuntimeMsg::Detached { session_id, reason } => {
                assert_eq!(session_id, session.id);
                Some(reason)
            }
            _ => None,
        })
        .await;
        assert_eq!(reason, "attached elsewhere");
        // The detached frontend can't type into it any more.
        first
            .send(&ClientMsg::input(&session.id, b"x"))
            .await
            .unwrap();
        expect(&mut first, |m| match m {
            RuntimeMsg::Error { op, .. } => {
                assert_eq!(op.as_deref(), Some("input"));
                Some(())
            }
            _ => None,
        })
        .await;
        // Stop: the attached frontend hears of the exit.
        first
            .send(&ClientMsg::Stop {
                session_id: session.id.clone(),
            })
            .await
            .unwrap();
        let exited = expect(&mut second, |m| match m {
            RuntimeMsg::Exited {
                session_id,
                generation,
                status,
            } => Some((session_id, generation, status)),
            _ => None,
        })
        .await;
        assert_eq!(exited.0, session.id);
        assert_eq!(exited.1, session.generation);
        second.send(&ClientMsg::List).await.unwrap();
        let sessions = expect(&mut second, |m| match m {
            RuntimeMsg::Sessions { sessions } => Some(sessions),
            _ => None,
        })
        .await;
        assert!(sessions[0].exited.is_some());
        assert_eq!(sessions[0].state, "exited");
        // The broker released the worker: it removed its record.
        let record = record_file(&runtime, &session.id);
        assert!(
            within(WAIT.as_secs(), || !record.exists()).await,
            "the record stayed"
        );
        runtime.shutdown().await;
    });
}

#[test]
fn a_slow_frontend_gets_a_fresh_restore_instead_of_unbounded_output() {
    local(async {
        let runtime = Runtime::new();
        let agent = script(
            runtime.dir.path(),
            "flood",
            "read line\nhead -c 6000000 /dev/zero | tr '\\0' 'x'\nprintf '\\r\\nFLOOD DONE\\r\\n'\nexec cat",
        );
        let mut client = runtime.client().await;
        client
            .send(&runtime.launch("codex", "one", &agent))
            .await
            .unwrap();
        let session = launched(&mut client).await;
        client
            .send(&ClientMsg::Attach {
                session_id: session.id.clone(),
                rows: 24,
                cols: 80,
            })
            .await
            .unwrap();
        let mut view = View::new();
        let message = expect(&mut client, |m| {
            matches!(m, RuntimeMsg::Attached { .. }).then_some(m)
        })
        .await;
        view.apply(&message);
        client
            .send(&ClientMsg::input(&session.id, b"go\r"))
            .await
            .unwrap();
        // Don't read while the agent floods.
        tokio::time::sleep(Duration::from_secs(3)).await;
        view.until(&mut client, "FLOOD DONE").await;
        assert!(
            view.restores >= 2,
            "no fresh restore after the backlog overflowed"
        );
        assert!(
            view.output.len() < 6_000_000,
            "every byte was queued: {}",
            view.output.len()
        );
        runtime.shutdown().await;
    });
}

#[test]
fn input_is_never_dropped_while_the_pty_queue_is_full() {
    local(async {
        let runtime = Runtime::new();
        // Raw, no echo: the agent reads nothing for two seconds, then
        // records everything it reads (and echoes it). What it read is the
        // check: the echo the frontend gets may lawfully be replaced by a
        // screen restore when this client lags (it reads nothing while it
        // writes, so its backlog passes `BACKLOG_LIMIT` wherever the
        // socket buffer is small, as on macOS).
        let got = runtime.dir.path().join("got");
        let agent = script(
            runtime.dir.path(),
            "sleepy",
            &format!(
                "stty raw -echo\nprintf 'SLEEPING\\r\\n'\nsleep 2\nexec tee '{}'",
                got.display()
            ),
        );
        let mut client = runtime.client().await;
        client
            .send(&runtime.launch("codex", "one", &agent))
            .await
            .unwrap();
        let session = launched(&mut client).await;
        client
            .send(&ClientMsg::Attach {
                session_id: session.id.clone(),
                rows: 24,
                cols: 80,
            })
            .await
            .unwrap();
        let mut view = View::new();
        view.until(&mut client, "SLEEPING").await;
        let count = 300;
        let mut sent = Vec::new();
        let writer = async {
            for i in 0..count {
                let mut chunk = format!("M{i:04}").into_bytes();
                chunk.resize(1000, b'.');
                chunk.extend_from_slice(b"\r\n");
                sent.extend_from_slice(&chunk);
                client
                    .send(&ClientMsg::input(&session.id, &chunk))
                    .await
                    .unwrap();
            }
            client
        };
        let client = tokio::time::timeout(WAIT, writer)
            .await
            .expect("the runtime kept reading");
        // Until the agent has read as much as was sent (bounded), the
        // client keeps reading: no input may be refused on the way. `recv`
        // isn't cancel-safe, so a task owns the reading half and hands
        // over whole messages; the loop times out on the channel instead.
        let (reader, _writer) = client.split();
        let (messages, mut inbox) = tokio::sync::mpsc::unbounded_channel();
        tokio::task::spawn_local(async move {
            let mut reader = reader;
            while let Ok(Some(message)) = reader.recv().await {
                if messages.send(message).is_err() {
                    break;
                }
            }
        });
        let deadline = Instant::now() + Duration::from_secs(60);
        loop {
            let read = std::fs::read(&got).unwrap_or_default();
            if read.len() >= sent.len() {
                assert!(read == sent, "the agent read other bytes than were sent");
                break;
            }
            assert!(
                Instant::now() < deadline,
                "the agent read {} of {} bytes",
                read.len(),
                sent.len()
            );
            if let Ok(message) = tokio::time::timeout(Duration::from_millis(50), inbox.recv()).await
            {
                let message = message.expect("closed or unreadable");
                if let RuntimeMsg::Error { text, .. } = &message {
                    panic!("input refused: {text}");
                }
            }
        }
        runtime.shutdown().await;
    });
}

/// A raw connection to `socket`: write `line`, read every reply line until EOF.
async fn raw_exchange(socket: &Path, lines: &[&str]) -> Vec<RuntimeMsg> {
    let stream = tokio::net::UnixStream::connect(socket).await.unwrap();
    let (read, mut write) = stream.into_split();
    for line in lines {
        write.write_all(line.as_bytes()).await.unwrap();
        write.write_all(b"\n").await.unwrap();
    }
    let mut reader = BufReader::new(read);
    let mut replies = Vec::new();
    tokio::time::timeout(WAIT, async {
        let mut line = String::new();
        while reader.read_line(&mut line).await.unwrap_or(0) > 0 {
            replies.push(decode_runtime(&line).unwrap());
            line.clear();
        }
    })
    .await
    .expect("the runtime didn't close the connection");
    replies
}

#[test]
fn hello_comes_first_and_another_protocol_is_refused() {
    local(async {
        let runtime = Runtime::new();
        let replies = raw_exchange(&runtime.socket, &[r#"{"v":1,"op":"list"}"#]).await;
        assert!(
            matches!(&replies[..], [RuntimeMsg::Error { text, .. }] if text.contains("hello")),
            "{replies:?}"
        );
        // Another protocol while a session lives: refused, the runtime stays.
        let agent = echo_agent(runtime.dir.path());
        let mut client = runtime.client().await;
        client
            .send(&runtime.launch("codex", "one", &agent))
            .await
            .unwrap();
        launched(&mut client).await;
        let replies = raw_exchange(
            &runtime.socket,
            &[r#"{"v":1,"op":"hello","protocol":2,"build":"other"}"#],
        )
        .await;
        assert!(
            matches!(&replies[..], [RuntimeMsg::Error { text, .. }] if text.contains("stop your sessions")),
            "{replies:?}"
        );
        client.send(&ClientMsg::List).await.unwrap();
        expect(&mut client, |m| {
            matches!(m, RuntimeMsg::Sessions { .. }).then_some(())
        })
        .await;
        runtime.shutdown().await;
    });
}

#[test]
fn another_protocol_restarts_a_runtime_without_sessions() {
    local(async {
        let mut runtime = Runtime::new();
        let replies = raw_exchange(
            &runtime.socket,
            &[r#"{"v":1,"op":"hello","protocol":2,"build":"other"}"#],
        )
        .await;
        assert!(
            matches!(&replies[..], [RuntimeMsg::Error { text, .. }] if text.contains(super::client::RESTARTING)),
            "{replies:?}"
        );
        tokio::time::timeout(WAIT, &mut runtime.server)
            .await
            .expect("the runtime exits for the restart")
            .unwrap()
            .unwrap();
    });
}

#[test]
fn a_peer_of_another_user_is_dropped() {
    local(async {
        // The listener expects another uid than ours: we look like a stranger.
        let runtime = Runtime::start(Duration::from_secs(600), own_uid() + 1);
        let replies = raw_exchange(
            &runtime.socket,
            &[r#"{"v":1,"op":"hello","protocol":1,"build":"x"}"#],
        )
        .await;
        assert!(replies.is_empty(), "{replies:?}");
        runtime.shutdown().await;
    });
}

#[test]
fn an_idle_runtime_exits_and_a_client_keeps_it_up() {
    local(async {
        let mut runtime = Runtime::start(Duration::from_secs(1), own_uid());
        let client = runtime.client().await;
        tokio::time::sleep(Duration::from_millis(2500)).await;
        assert!(
            !runtime.server.is_finished(),
            "exited with a client connected"
        );
        drop(client);
        let started = Instant::now();
        tokio::time::timeout(WAIT, &mut runtime.server)
            .await
            .expect("the idle runtime didn't exit")
            .unwrap()
            .unwrap();
        assert!(started.elapsed() >= Duration::from_millis(900));
    });
}

/// A paired host's runtime never exits when idle, whatever its idle time
/// says: the account's devices reach it at any time. Once the pairing
/// record is gone (`atem unpair`), the idle exit applies again, counted
/// from then.
#[test]
fn a_paired_hosts_runtime_never_exits_when_idle() {
    local(async {
        let dir = std::rc::Rc::new(short_dir());
        let profile = dir.path().join("profile");
        std::fs::create_dir_all(&profile).unwrap();
        crate::pairing::tests::write_bound(
            &profile,
            "astation-1",
            1,
            "binding-1",
            ("session-1", "token-1"),
        );
        let src = crate::profile::Sources::in_dir(&profile);
        let mut runtime = Runtime::start_for(
            dir,
            "rt.sock",
            Duration::from_secs(1),
            own_uid(),
            Some(src.clone()),
        );
        tokio::time::sleep(Duration::from_millis(2500)).await;
        assert!(
            !runtime.server.is_finished(),
            "a paired host's runtime exited when idle"
        );
        crate::pairing::unpair(&src).unwrap();
        assert!(!crate::status::profile_paired(&src));
        let unpaired = Instant::now();
        tokio::time::timeout(WAIT, &mut runtime.server)
            .await
            .expect("the unpaired profile's idle runtime didn't exit")
            .unwrap()
            .unwrap();
        assert!(unpaired.elapsed() >= Duration::from_millis(900));
    });
}

/// With no profile (config.toml doesn't load) the default profile's
/// pairing record counts the same way (`App::default_pairing`).
#[test]
fn a_pairing_record_keeps_a_runtime_with_no_profile_up_too() {
    local(async {
        let dir = short_dir();
        let pairing = crate::paths::ProfilePaths::in_dir(&dir.path().join("profile")).pairing;
        crate::paths::write_test_file(&pairing.record, b"a record");
        let socket = dir.path().join("rt.sock");
        let listener = tokio::net::UnixListener::bind(&socket).unwrap();
        let (_stop, stopped) = tokio::sync::oneshot::channel::<()>();
        let mut app = app(dir.path());
        app.default_pairing = Some(pairing.clone());
        let options = Options {
            idle: Duration::from_secs(1),
            uid: own_uid(),
            launcher: launcher(dir.path()),
            profile: None,
            clock: Default::default(),
            ops: crate::runtime::ops::OpEnv::unavailable(),
        };
        let mut server = tokio::task::spawn_local(serve(app, listener, options, async {
            let _ = stopped.await;
        }));
        tokio::time::sleep(Duration::from_millis(2500)).await;
        assert!(!server.is_finished(), "exited beside a pairing record");
        std::fs::remove_file(&pairing.record).unwrap();
        tokio::time::timeout(WAIT, &mut server)
            .await
            .expect("the idle runtime didn't exit once the record was gone")
            .unwrap()
            .unwrap();
    });
}

#[test]
fn connect_or_start_starts_a_runtime_when_none_answers() {
    local(async {
        let dir = short_dir();
        let locator = super::client::Locator {
            socket: dir.path().join("rt.sock"),
            record: dir.path().join("runtime.socket"),
            log: dir.path().join("runtime.log"),
            lock: dir.path().join("runtime.lock"),
            replaced: dir.path().join("runtime.replaced"),
        };
        let socket = locator.socket.clone();
        let root = dir.path().to_path_buf();
        // Kept until the end: dropping it stops the server.
        let (_stop, stopped) = tokio::sync::oneshot::channel::<()>();
        let stopped = std::cell::RefCell::new(Some(stopped));
        let start = || {
            let stopped = stopped.borrow_mut().take().expect("started once");
            let listener = tokio::net::UnixListener::bind(&socket)?;
            tokio::task::spawn_local(serve(
                app(&root),
                listener,
                Options {
                    idle: Duration::from_secs(600),
                    uid: own_uid(),
                    launcher: launcher(&root),
                    profile: None,
                    clock: Default::default(),
                    ops: crate::runtime::ops::OpEnv::unavailable(),
                },
                async {
                    let _ = stopped.await;
                },
            ));
            Ok(())
        };
        assert!(
            RuntimeClient::existing_at(&locator, false)
                .await
                .unwrap()
                .is_none(),
            "nothing runs yet"
        );
        let client = RuntimeClient::connect_or_start_with(&locator, start, Duration::from_secs(5))
            .await
            .unwrap();
        assert_eq!(client.welcome.pid, std::process::id());
        assert!(
            RuntimeClient::existing_at(&locator, false)
                .await
                .unwrap()
                .is_some()
        );
    });
}

/// A runtime that dies with the hello unread resets the connection
/// (`ECONNRESET`): the client takes it for none answering and starts one,
/// as after a refused connect.
#[test]
fn a_runtime_that_dies_under_the_hello_counts_as_none() {
    local(async {
        let dir = short_dir();
        let locator = super::client::Locator::in_dir(dir.path());
        let socket = locator.socket.clone();
        let root = dir.path().to_path_buf();
        let dying = tokio::net::UnixListener::bind(&socket).unwrap();
        tokio::task::spawn_local(async move {
            let (stream, _) = dying.accept().await.unwrap();
            // The hello is in, unread: closing now resets the client.
            stream.readable().await.unwrap();
            drop(stream);
            drop(dying);
        });
        let (_stop, stopped) = tokio::sync::oneshot::channel::<()>();
        let stopped = std::cell::RefCell::new(Some(stopped));
        let start = || {
            let stopped = stopped.borrow_mut().take().expect("started once");
            // The dead runtime's socket file is left behind.
            std::fs::remove_file(&socket)?;
            let listener = tokio::net::UnixListener::bind(&socket)?;
            tokio::task::spawn_local(serve(
                app(&root),
                listener,
                Options {
                    idle: Duration::from_secs(600),
                    uid: own_uid(),
                    launcher: launcher(&root),
                    profile: None,
                    clock: Default::default(),
                    ops: crate::runtime::ops::OpEnv::unavailable(),
                },
                async {
                    let _ = stopped.await;
                },
            ));
            Ok(())
        };
        let client = RuntimeClient::connect_or_start_with(&locator, start, Duration::from_secs(5))
            .await
            .unwrap();
        assert_eq!(client.welcome.pid, std::process::id());
        assert!(stopped.borrow().is_none(), "a runtime was started");
    });
}

/// A runtime still exiting holds `runtime.lock` after its socket stopped
/// answering (a reset, or refused): the client waits for the lock before
/// it starts one, which would otherwise find the lock held and exit, and
/// the start then answers (cleanup review, minor 3).
#[test]
fn a_start_waits_for_a_runtime_still_exiting() {
    local(async {
        let dir = short_dir();
        let locator = super::client::Locator::in_dir(dir.path());
        let held = crate::daemon::lock_exclusive_with_pid(&locator.lock)
            .unwrap()
            .expect("the exiting runtime's lock");
        let exiting = std::thread::spawn(move || {
            std::thread::sleep(Duration::from_millis(300));
            drop(held);
        });
        let (socket, lock) = (locator.socket.clone(), locator.lock.clone());
        let root = dir.path().to_path_buf();
        let (_stop, stopped) = tokio::sync::oneshot::channel::<()>();
        let start = move || {
            // As `atem runtime` does: a held lock is another runtime's.
            if crate::daemon::lock_is_held(&lock) == Some(true) {
                return Ok(());
            }
            let listener = tokio::net::UnixListener::bind(&socket)?;
            tokio::task::spawn_local(serve(
                app(&root),
                listener,
                Options {
                    idle: Duration::from_secs(600),
                    uid: own_uid(),
                    launcher: launcher(&root),
                    profile: None,
                    clock: Default::default(),
                    ops: crate::runtime::ops::OpEnv::unavailable(),
                },
                async {
                    let _ = stopped.await;
                },
            ));
            Ok(())
        };
        let client = RuntimeClient::connect_or_start_with(&locator, start, Duration::from_secs(3))
            .await
            .unwrap();
        assert_eq!(client.welcome.pid, std::process::id());
        exiting.join().unwrap();
    });
}

/// `atem runtime restart` beside another client's restart: whenever it looks, it
/// waits for the runtime which that client starts, and leaves one of this build
/// alone.
#[test]
fn a_restart_beside_another_waits_for_the_next_runtime() {
    for looks in [
        "as it is told to end",
        "as it ends",
        "before the next starts",
    ] {
        restart_beside_another(looks);
    }
}

fn restart_beside_another(looks: &'static str) {
    use super::client::{record_replacement, restart_runtime};
    use tokio::io::{AsyncReadExt, AsyncWriteExt};
    local(async move {
        let dir = short_dir();
        let locator = super::client::Locator::in_dir(dir.path());
        let (socket, replaced) = (locator.socket.clone(), locator.replaced.clone());
        let root = dir.path().to_path_buf();
        let held = (looks != "before the next starts").then(|| {
            let lock = crate::daemon::lock_exclusive_with_pid(&locator.lock);
            lock.unwrap().expect("the old runtime's lock")
        });
        let old = (looks == "as it is told to end")
            .then(|| tokio::net::UnixListener::bind(&socket).unwrap());
        if held.is_none() {
            record_replacement(&replaced, "old", "new");
        }
        let (_stop, stopped) = tokio::sync::oneshot::channel::<()>();
        tokio::task::spawn_local(async move {
            if let Some(old) = old {
                let (mut stream, _) = old.accept().await.unwrap();
                let mut hello = [0; 512];
                assert!(stream.read(&mut hello).await.unwrap() > 0);
                let text = format!("{} for a client", super::client::RESTARTING);
                let reply = RuntimeMsg::error(text, Some("hello"));
                let reply = super::protocol::encode_runtime(&reply);
                stream.write_all(reply.as_bytes()).await.unwrap();
                std::fs::remove_file(&socket).unwrap();
            }
            tokio::time::sleep(Duration::from_millis(200)).await;
            if held.is_some() {
                drop(held);
                tokio::time::sleep(Duration::from_millis(100)).await;
                record_replacement(&replaced, "old", "new");
            }
            // As after a start soon after another, which launchd holds back.
            tokio::time::sleep(Duration::from_millis(1500)).await;
            serve(
                app(&root),
                tokio::net::UnixListener::bind(&socket).unwrap(),
                Options {
                    idle: Duration::from_secs(600),
                    uid: own_uid(),
                    launcher: launcher(&root),
                    profile: None,
                    clock: Default::default(),
                    ops: crate::runtime::ops::OpEnv::unavailable(),
                },
                async {
                    let _ = stopped.await;
                },
            )
            .await
        });
        let wait = Duration::from_secs(10);
        let found = RuntimeClient::to_restart(&locator, wait).await.unwrap();
        assert!(found.as_ref().is_some_and(|(_, next)| *next), "{looks}");
        let own = crate::memory::cred_agent::build_id();
        let start = || panic!("it runs already");
        let said = restart_runtime(found, &locator, own, &start, wait).await;
        assert_eq!(
            said.unwrap(),
            format!("Atem's runtime restarted as build {own}; sessions kept: 0 running.")
        );
    });
}

/// With no runtime, or one that ends for good, a restart doesn't wait for another.
#[test]
fn a_restart_of_nothing_says_so_soon() {
    local(async {
        let dir = short_dir();
        let locator = super::client::Locator::in_dir(dir.path());
        let since = std::time::Instant::now();
        let wait = Duration::from_secs(30);
        let found = RuntimeClient::to_restart(&locator, wait).await;
        assert!(found.unwrap().is_none());
        assert!(since.elapsed() < Duration::from_secs(1));
        let held = crate::daemon::lock_exclusive_with_pid(&locator.lock)
            .unwrap()
            .expect("the lock of one that ends");
        let ending = std::thread::spawn(move || {
            std::thread::sleep(Duration::from_millis(200));
            drop(held);
        });
        let found = RuntimeClient::to_restart(&locator, wait).await;
        assert!(found.unwrap().is_none());
        assert!(since.elapsed() < Duration::from_secs(10));
        ending.join().unwrap();
    });
}

/// A window whose runtime went away waits for the one someone else starts,
/// and hears when none comes.
#[test]
fn a_window_waits_for_the_next_runtime() {
    local(async {
        let dir = short_dir();
        let locator = super::client::Locator::in_dir(dir.path());
        let none = RuntimeClient::next_at(&locator, Duration::from_millis(200)).await;
        assert!(none.unwrap().is_none(), "nothing runs");
        let socket = locator.socket.clone();
        let root = dir.path().to_path_buf();
        let (_stop, stopped) = tokio::sync::oneshot::channel::<()>();
        tokio::task::spawn_local(async move {
            tokio::time::sleep(Duration::from_millis(300)).await;
            serve(
                app(&root),
                tokio::net::UnixListener::bind(&socket).unwrap(),
                Options {
                    idle: Duration::from_secs(600),
                    uid: own_uid(),
                    launcher: launcher(&root),
                    profile: None,
                    clock: Default::default(),
                    ops: crate::runtime::ops::OpEnv::unavailable(),
                },
                async {
                    let _ = stopped.await;
                },
            )
            .await
        });
        let next = RuntimeClient::next_at(&locator, Duration::from_secs(5)).await;
        let next = next.unwrap().expect("the runtime that came");
        assert_eq!(next.welcome.pid, std::process::id());
    });
}

/// A lock whose holder never answers nor exits: no start is tried (it
/// would lose the lock), and the error names the holder.
#[test]
fn a_held_lock_that_never_answers_is_named() {
    local(async {
        let dir = short_dir();
        let locator = super::client::Locator::in_dir(dir.path());
        let _held = crate::daemon::lock_exclusive_with_pid(&locator.lock)
            .unwrap()
            .expect("the lock");
        let started = std::cell::Cell::new(false);
        let error = RuntimeClient::connect_or_start_with(
            &locator,
            || {
                started.set(true);
                Ok(())
            },
            Duration::from_millis(300),
        )
        .await
        .err()
        .expect("nothing answers");
        assert!(!started.get(), "no start against a held lock");
        let text = error.to_string();
        assert!(
            text.contains(&format!("is held by pid {}", std::process::id())),
            "{text}"
        );
    });
}

/// The wait for an exiting runtime's lock and the wait for the started one
/// share one budget (re-review N5): a lock held for most of it, then a
/// start that never answers, fails at the budget, not at twice it.
#[test]
fn a_start_after_a_lock_wait_keeps_one_budget() {
    local(async {
        let dir = short_dir();
        let locator = super::client::Locator::in_dir(dir.path());
        let held = crate::daemon::lock_exclusive_with_pid(&locator.lock)
            .unwrap()
            .expect("the exiting runtime's lock");
        let exiting = std::thread::spawn(move || {
            std::thread::sleep(Duration::from_millis(700));
            drop(held);
        });
        let began = Instant::now();
        let result =
            RuntimeClient::connect_or_start_with(&locator, || Ok(()), Duration::from_secs(1)).await;
        let took = began.elapsed();
        exiting.join().unwrap();
        assert!(result.is_err(), "nothing answers");
        assert!(took < Duration::from_millis(1500), "{took:?}");
    });
}

#[test]
fn the_runtime_environment_is_sanitized() {
    use std::ffi::OsString;
    let vars = [
        ("PATH", "/bin"),
        ("HOME", "/home/u"),
        ("XDG_RUNTIME_DIR", "/run/user/1"),
        ("ATEM_TERMINAL_PREFIX", "C-a"),
        ("ASTATION_RELAY_URL", "http://x"),
        ("RUST_LOG", "debug"),
        ("ANTHROPIC_API_KEY", "secret"),
        ("CLAUDE_CLI_BIN", "/x"),
        ("SSH_AUTH_SOCK", "/tmp/a"),
        // Test hooks are set by tests on the process they start, never
        // passed on to a runtime a client starts.
        ("ATEM_TEST_CLOCK_FILE", "/tmp/clock"),
        ("ATEM_TEST_PTY_FAULTS", "/tmp/faults"),
        // The delegated host-work hook too.
        ("ATEM_TEST_HOST_WORK_DRIVE", "/tmp/drive"),
    ]
    .map(|(k, v)| (OsString::from(k), OsString::from(v)));
    let kept: Vec<String> = super::client::runtime_env_from(vars.clone().into_iter(), &[])
        .into_iter()
        .map(|(k, _)| k.into_string().unwrap())
        .collect();
    assert_eq!(
        kept,
        [
            "PATH",
            "HOME",
            "XDG_RUNTIME_DIR",
            "ATEM_TERMINAL_PREFIX",
            "ASTATION_RELAY_URL",
            "RUST_LOG"
        ]
    );
    let kept: Vec<String> = super::client::runtime_env_from(
        vars.into_iter(),
        &[
            "ANTHROPIC_API_KEY",
            "ATEM_TEST_CLOCK_FILE",
            "ATEM_TEST_HOST_WORK_DRIVE",
        ],
    )
    .into_iter()
    .map(|(key, _)| key.into_string().unwrap())
    .collect();
    assert!(kept.iter().any(|key| key == "ANTHROPIC_API_KEY"));
    assert!(!kept.iter().any(|key| key == "CLAUDE_CLI_BIN"));
    assert!(!kept.iter().any(|key| key.starts_with("ATEM_TEST_")));
}

async fn list(client: &mut RuntimeClient) -> Vec<SessionSummary> {
    client.send(&ClientMsg::List).await.unwrap();
    expect(client, |m| match m {
        RuntimeMsg::Sessions { sessions } => Some(sessions),
        _ => None,
    })
    .await
}

async fn attach(client: &mut RuntimeClient, sid: &str) -> View {
    client
        .send(&ClientMsg::Attach {
            session_id: sid.into(),
            rows: 24,
            cols: 80,
        })
        .await
        .unwrap();
    let mut view = View::new();
    let message = expect(client, |m| match m {
        RuntimeMsg::Attached { .. } => Some(m),
        RuntimeMsg::Error { text, .. } => panic!("attach failed: {text}"),
        _ => None,
    })
    .await;
    view.apply(&message);
    view
}

fn record_file(runtime: &Runtime, sid: &str) -> PathBuf {
    super::worker::record_path(&runtime.state(), sid)
}

/// `done` holds within `secs` (polled without blocking the in-process workers).
async fn within(secs: u64, mut done: impl FnMut() -> bool) -> bool {
    let deadline = Instant::now() + Duration::from_secs(secs);
    while Instant::now() < deadline {
        if done() {
            return true;
        }
        tokio::time::sleep(Duration::from_millis(20)).await;
    }
    false
}

#[test]
fn launch_runs_the_session_in_a_worker_that_records_it() {
    local(async {
        let runtime = Runtime::new();
        let agent = echo_agent(runtime.dir.path());
        let mut client = runtime.client().await;
        client
            .send(&runtime.launch("codex", "one", &agent))
            .await
            .unwrap();
        let session = launched(&mut client).await;
        assert_eq!(session.state, "running");
        let record = super::worker::read_record(&record_file(&runtime, &session.id)).unwrap();
        assert_eq!(record.session_id, session.id);
        assert_eq!(record.process_gen, session.generation);
        assert_eq!(record.provider, "codex");
        assert!(record.agent_pid.is_some());
        // The record holds no environment.
        let text = std::fs::read_to_string(record_file(&runtime, &session.id)).unwrap();
        assert!(!text.contains("CODEX_CLI_BIN"), "{text}");
        runtime.shutdown().await;
    });
}

#[test]
fn a_new_broker_adopts_the_running_session_and_attach_restores_it() {
    local(async {
        let first = Runtime::new();
        let agent = echo_agent(first.dir.path());
        let mut client = first.client().await;
        client
            .send(&first.launch("codex", "one", &agent))
            .await
            .unwrap();
        let session = launched(&mut client).await;
        let mut view = attach(&mut client, &session.id).await;
        view.until(&mut client, "READY one").await;
        client
            .send(&ClientMsg::input(&session.id, b"before restart\r"))
            .await
            .unwrap();
        view.until(&mut client, "before restart").await;
        drop(client);
        let dir = first.dir.clone();
        first.shutdown().await;

        // The worker outlived the broker: the next one adopts it.
        let second = Runtime::start_in(dir, "rt2.sock", Duration::from_secs(600), own_uid());
        let mut client = second.client().await;
        let sessions = list(&mut client).await;
        assert_eq!(sessions.len(), 1);
        let adopted = &sessions[0];
        assert_eq!(
            (adopted.id.as_str(), adopted.state.as_str()),
            (session.id.as_str(), "running")
        );
        assert_eq!(adopted.generation, session.generation);
        assert_eq!(adopted.provider, "codex");
        assert_eq!(adopted.created_at_ms, session.created_at_ms);
        let mut view = attach(&mut client, &session.id).await;
        // The restore is the worker's screen, from before the restart.
        assert!(
            view.screen.screen().contents().contains("before restart"),
            "{}",
            view.screen.screen().contents()
        );
        client
            .send(&ClientMsg::input(&session.id, b"after restart\r"))
            .await
            .unwrap();
        view.until(&mut client, "after restart").await;
        // Stop ends the worker: its record goes.
        client
            .send(&ClientMsg::Stop {
                session_id: session.id.clone(),
            })
            .await
            .unwrap();
        expect(&mut client, |m| {
            matches!(m, RuntimeMsg::Exited { .. }).then_some(())
        })
        .await;
        let record = record_file(&second, &session.id);
        assert!(
            within(WAIT.as_secs(), || !record.exists()).await,
            "the record stayed"
        );
        second.shutdown().await;
    });
}

#[test]
fn an_adopted_worker_whose_agent_exited_is_released_and_its_record_removed() {
    local(async {
        let first = Runtime::new();
        let agent = script(
            first.dir.path(),
            "quitter",
            "printf 'READY\\r\\n'\nread line\nsleep 1\nexit 3",
        );
        let mut client = first.client().await;
        client
            .send(&first.launch("codex", "one", &agent))
            .await
            .unwrap();
        let session = launched(&mut client).await;
        let mut view = attach(&mut client, &session.id).await;
        view.until(&mut client, "READY").await;
        client
            .send(&ClientMsg::input(&session.id, b"bye\r"))
            .await
            .unwrap();
        view.until(&mut client, "bye").await;
        drop(client);
        let dir = first.dir.clone();
        first.shutdown().await;
        // The agent exits with no broker: the worker records it and waits.
        let record = super::worker::record_path(&dir.path().join("state"), &session.id);
        assert!(
            within(WAIT.as_secs(), || super::worker::read_record(&record)
                .is_ok_and(|r| r.exited.is_some()))
            .await,
            "the exit was never recorded"
        );

        let second = Runtime::start_in(dir, "rt2.sock", Duration::from_secs(600), own_uid());
        let mut client = second.client().await;
        let sessions = list(&mut client).await;
        assert_eq!(sessions[0].state, "exited");
        assert_eq!(sessions[0].id, session.id);
        assert!(sessions[0].exited.is_some());
        // Released: the worker removed its record and ended.
        assert!(
            within(WAIT.as_secs(), || !record.exists()).await,
            "the record stayed"
        );
        second.shutdown().await;
    });
}

#[test]
fn a_record_without_its_worker_is_listed_interrupted_and_stop_removes_it() {
    local(async {
        let runtime = Runtime::new();
        let sid = crate::session::SessionId::new().to_string();
        // A worker pid that is gone.
        let mut child = std::process::Command::new("true").spawn().unwrap();
        let pid = child.id();
        child.wait().unwrap();
        let record = super::worker_protocol::WorkerRecord {
            group_id: None,
            model: None,
            models: Vec::new(),
            sign_in: false,
            session_id: sid.clone(),
            process_gen: uuid::Uuid::new_v4().to_string(),
            provider: "claude".into(),
            cwd: runtime.dir.path().to_path_buf(),
            created_at_ms: 1,
            socket: runtime.dir.path().join("gone.sock"),
            worker_pid: pid,
            start_time: 1,
            agent_pid: None,
            agent_start_time: None,
            exited: None,
            repo_key: None,
            workspace_id: None,
            credentials: false,
            profile_id: None,
        };
        super::worker::write_record(&runtime.state(), &record).unwrap();
        let lock = super::worker::lock_path(&runtime.state(), &sid);
        let log = super::worker::log_path(&runtime.state(), &sid);
        std::fs::write(&lock, "").unwrap();
        std::fs::write(&log, "worker output").unwrap();
        // This broker already scanned at start: another one adopts it.
        let dir = runtime.dir.clone();
        runtime.shutdown().await;
        let runtime = Runtime::start_in(dir, "rt2.sock", Duration::from_secs(600), own_uid());
        let mut client = runtime.client().await;
        let sessions = list(&mut client).await;
        assert_eq!(
            (sessions[0].id.as_str(), sessions[0].state.as_str()),
            (sid.as_str(), "interrupted")
        );
        assert_eq!(sessions[0].provider, "claude");
        client
            .send(&ClientMsg::Attach {
                session_id: sid.clone(),
                rows: 24,
                cols: 80,
            })
            .await
            .unwrap();
        expect(&mut client, |m| match m {
            RuntimeMsg::Error { op, text } => {
                assert_eq!(op.as_deref(), Some("attach"));
                assert!(text.contains("interrupted"), "{text}");
                Some(())
            }
            _ => None,
        })
        .await;
        client
            .send(&ClientMsg::Stop {
                session_id: sid.clone(),
            })
            .await
            .unwrap();
        expect(&mut client, |m| match m {
            RuntimeMsg::Stopped {
                session_id,
                removed: true,
            } if session_id == sid => Some(()),
            _ => None,
        })
        .await;
        assert!(!record_file(&runtime, &sid).exists());
        // Its lock and log go with it.
        assert!(!lock.exists() && !log.exists());
        assert!(list(&mut client).await.is_empty());
        runtime.shutdown().await;
    });
}

#[test]
fn two_sessions_run_concurrently_each_in_its_own_worker() {
    local(async {
        let runtime = Runtime::new();
        let agent = echo_agent(runtime.dir.path());
        let mut one = runtime.client().await;
        let mut two = runtime.client().await;
        one.send(&runtime.launch("codex", "one", &agent))
            .await
            .unwrap();
        two.send(&runtime.launch("claude", "two", &agent))
            .await
            .unwrap();
        let (first, second) = (launched(&mut one).await, launched(&mut two).await);
        let records = [&first, &second]
            .map(|s| super::worker::read_record(&record_file(&runtime, &s.id)).unwrap());
        assert_ne!(records[0].agent_pid, records[1].agent_pid);
        let mut view_one = attach(&mut one, &first.id).await;
        let mut view_two = attach(&mut two, &second.id).await;
        view_one.until(&mut one, "READY one").await;
        view_two.until(&mut two, "READY two").await;
        one.send(&ClientMsg::input(&first.id, b"to the first\r"))
            .await
            .unwrap();
        two.send(&ClientMsg::input(&second.id, b"to the second\r"))
            .await
            .unwrap();
        view_one.until(&mut one, "to the first").await;
        view_two.until(&mut two, "to the second").await;
        assert!(
            !view_one
                .screen
                .screen()
                .contents()
                .contains("to the second")
        );
        assert!(!view_two.screen.screen().contents().contains("to the first"));
        runtime.shutdown().await;
    });
}

/// A worker this test plays: its record (this process's pid and start time,
/// so adoption verifies it) and its socket, speaking the worker protocol.
struct FakeWorker {
    sid: String,
    /// Raw lines to send; an empty one closes the connection.
    lines: tokio::sync::mpsc::UnboundedSender<Vec<u8>>,
    /// What the broker sent.
    heard: tokio::sync::mpsc::UnboundedReceiver<serde_json::Value>,
}

impl FakeWorker {
    /// Records a running worker in `root`'s state dir (adopted by the next
    /// broker there) whose output stream is at `offset`.
    fn start(root: &Path, offset: u64) -> Self {
        use super::worker_protocol::{WorkerMsg, WorkerRecord, encode_worker};
        let sid = crate::session::SessionId::new().to_string();
        let process_gen = uuid::Uuid::new_v4().to_string();
        let socket = root.join("ws").join(format!("{sid}.sock"));
        let listener = super::worker::listen(&socket).unwrap();
        let pid = std::process::id();
        let start_time = super::adopt::process_start_time(pid).unwrap();
        let record = WorkerRecord {
            group_id: None,
            model: None,
            models: Vec::new(),
            sign_in: false,
            session_id: sid.clone(),
            process_gen: process_gen.clone(),
            provider: "codex".into(),
            cwd: root.to_path_buf(),
            created_at_ms: 7,
            socket,
            worker_pid: pid,
            start_time,
            agent_pid: None,
            agent_start_time: None,
            exited: None,
            repo_key: None,
            workspace_id: None,
            credentials: false,
            profile_id: None,
        };
        super::worker::write_record(&root.join("state"), &record).unwrap();
        let hello = encode_worker(&WorkerMsg::Hello {
            model: None,
            models: Vec::new(),
            sign_in: false,
            session_id: sid.clone(),
            process_gen,
            pid,
            start_time,
            agent_pid: None,
            agent_start_time: None,
            offset,
            input_epoch: 0,
            dropped: 0,
            exited: None,
            chat: false,
            build: "b".into(),
            credentials: false,
            commands: false,
            shell: false,
        });
        let (lines, mut to_send) = tokio::sync::mpsc::unbounded_channel::<Vec<u8>>();
        let (heard_tx, heard) = tokio::sync::mpsc::unbounded_channel();
        tokio::task::spawn_local(async move {
            let (stream, _) = listener.accept().await.unwrap();
            let (read, mut write) = stream.into_split();
            write.write_all(hello.as_bytes()).await.unwrap();
            let mut reader = BufReader::new(read);
            let mut line = String::new();
            loop {
                tokio::select! {
                    next = to_send.recv() => match next {
                        Some(bytes) if !bytes.is_empty() => {
                            if write.write_all(&bytes).await.is_err() {
                                return;
                            }
                        }
                        _ => return,
                    },
                    read = reader.read_line(&mut line) => {
                        if !matches!(read, Ok(n) if n > 0) {
                            return;
                        }
                        let _ = heard_tx.send(serde_json::from_str(&line).unwrap());
                        line.clear();
                    }
                }
            }
        });
        Self { sid, lines, heard }
    }

    fn send(&self, message: &super::worker_protocol::WorkerMsg) {
        let line = super::worker_protocol::encode_worker(message);
        self.lines.send(line.into_bytes()).unwrap();
    }

    fn screen(&self, text: &str, offset: u64, rows: u16, cols: u16) {
        self.send(&super::worker_protocol::WorkerMsg::Screen {
            restore: super::worker_protocol::b64(format!("\x1bc{text}").as_bytes()),
            offset,
            rows,
            cols,
        });
    }

    fn output(&self, text: &str, offset: u64) {
        self.send(&super::worker_protocol::WorkerMsg::output(
            text.as_bytes(),
            offset,
        ));
    }

    /// Closes the connection (the worker "process", this one, still runs).
    fn close(&self) {
        let _ = self.lines.send(Vec::new());
    }

    /// The broker's next message with `op` (others skipped), within `WAIT`.
    async fn heard(&mut self, op: &str) -> serde_json::Value {
        tokio::time::timeout(WAIT, async {
            loop {
                let message = self.heard.recv().await.expect("the broker closed");
                if message["op"] == op {
                    return message;
                }
            }
        })
        .await
        .unwrap_or_else(|_| panic!("the broker never sent {op}"))
    }
}

/// A runtime started on `dir` after `prepare` put fake workers there.
fn runtime_on(dir: std::rc::Rc<tempfile::TempDir>) -> Runtime {
    Runtime::start_in(dir, "rt.sock", Duration::from_secs(600), own_uid())
}

#[test]
fn list_waits_for_adoption_and_attach_before_the_screen_gets_the_exit_if_the_worker_goes() {
    local(async {
        let dir = std::rc::Rc::new(short_dir());
        let fake = FakeWorker::start(dir.path(), 100);
        let runtime = runtime_on(dir);
        let mut client = runtime.client().await;
        // Held until adoption finished: the adopted session is there.
        let sessions = list(&mut client).await;
        assert_eq!(sessions.len(), 1, "{sessions:?}");
        assert_eq!(sessions[0].state, "running");
        client
            .send(&ClientMsg::Attach {
                session_id: fake.sid.clone(),
                rows: 24,
                cols: 80,
            })
            .await
            .unwrap();
        // No screen yet; the worker goes away: the frontend hears of it.
        tokio::time::sleep(Duration::from_millis(200)).await;
        fake.close();
        let status = expect(&mut client, |m| match m {
            RuntimeMsg::Exited { status, .. } => Some(status),
            RuntimeMsg::Attached { .. } => panic!("restored without a screen"),
            _ => None,
        })
        .await;
        assert_eq!(status, "interrupted");
        runtime.shutdown().await;
    });
}

#[test]
fn an_adopted_session_takes_the_frontend_size_once_its_screen_arrives() {
    local(async {
        let dir = std::rc::Rc::new(short_dir());
        let mut fake = FakeWorker::start(dir.path(), 100);
        let runtime = runtime_on(dir);
        let mut client = runtime.client().await;
        fake.heard("request_screen").await;
        client
            .send(&ClientMsg::Attach {
                session_id: fake.sid.clone(),
                rows: 24,
                cols: 80,
            })
            .await
            .unwrap();
        // Unsynced: forwarded even though it equals the placeholder size.
        let resize = fake.heard("resize").await;
        assert_eq!(
            (resize["rows"].as_u64(), resize["cols"].as_u64()),
            (Some(24), Some(80))
        );
        // The screen arrives at the worker's own (old) size: the frontend's
        // size is applied again, and the restore has it.
        fake.screen("WIDE", 100, 50, 200);
        let resize = fake.heard("resize").await;
        assert_eq!(
            (resize["rows"].as_u64(), resize["cols"].as_u64()),
            (Some(24), Some(80))
        );
        let (session, restore, _) = attached(&mut client).await;
        assert_eq!((session.rows, session.cols), (24, 80));
        assert!(String::from_utf8_lossy(&restore).contains("WIDE"));
        runtime.shutdown().await;
    });
}

#[test]
fn an_output_gap_asks_for_the_screen_and_resyncs_the_frontend() {
    local(async {
        let dir = std::rc::Rc::new(short_dir());
        let mut fake = FakeWorker::start(dir.path(), 0);
        let runtime = runtime_on(dir);
        let mut client = runtime.client().await;
        fake.heard("request_screen").await;
        fake.screen("FIRST", 0, 24, 80);
        let mut view = attach(&mut client, &fake.sid).await;
        assert!(view.screen.screen().contents().contains("FIRST"));
        fake.output(" more", 0);
        view.until(&mut client, "FIRST more").await;
        // Bytes 5..100 never came: the broker asks for the screen again.
        fake.output("lost", 100);
        fake.heard("request_screen").await;
        fake.screen("RESYNCED", 200, 24, 80);
        let (_, restore, offset) = attached(&mut client).await;
        assert!(String::from_utf8_lossy(&restore).contains("RESYNCED"));
        assert_eq!(offset, 200);
        runtime.shutdown().await;
    });
}

#[test]
fn stop_after_the_worker_went_away_names_a_worker_that_still_runs() {
    local(async {
        let dir = std::rc::Rc::new(short_dir());
        let mut fake = FakeWorker::start(dir.path(), 0);
        let runtime = runtime_on(dir);
        let mut client = runtime.client().await;
        fake.heard("request_screen").await;
        fake.close();
        let deadline = Instant::now() + WAIT;
        while list(&mut client).await[0].state != "interrupted" {
            assert!(Instant::now() < deadline, "never interrupted");
            tokio::time::sleep(Duration::from_millis(20)).await;
        }
        client
            .send(&ClientMsg::Stop {
                session_id: fake.sid.clone(),
            })
            .await
            .unwrap();
        // The recorded worker pid (this process) still runs: named, kept.
        let text = expect(&mut client, |m| match m {
            RuntimeMsg::Notice { text } => Some(text),
            RuntimeMsg::Error { text, .. } => Some(text),
            _ => None,
        })
        .await;
        assert!(text.contains(&std::process::id().to_string()), "{text}");
        assert!(record_file(&runtime, &fake.sid).exists());
        assert_eq!(list(&mut client).await.len(), 1);
        runtime.shutdown().await;
    });
}

#[test]
fn an_undecodable_worker_line_is_an_error_and_reading_goes_on() {
    local(async {
        let dir = short_dir();
        let mut fake = FakeWorker::start(dir.path(), 0);
        let record = super::worker::read_record(&super::worker::record_path(
            &dir.path().join("state"),
            &fake.sid,
        ))
        .unwrap();
        let expect_hello = super::adopt::Expect {
            session_id: record.session_id.clone(),
            process_gen: record.process_gen.clone(),
            pid: record.worker_pid,
            start_time: Some(record.start_time),
        };
        let mut handle = super::adopt::WorkerHandle::connect(&record.socket, &expect_hello, None)
            .await
            .unwrap();
        fake.lines.send(b"\xff\xfe not text\n".to_vec()).unwrap();
        fake.output("still here", 0);
        let first = tokio::time::timeout(WAIT, handle.recv()).await.unwrap();
        assert!(
            matches!(first, Some(super::worker_protocol::WorkerMsg::Error { .. })),
            "{first:?}"
        );
        let second = tokio::time::timeout(WAIT, handle.recv()).await.unwrap();
        assert!(
            matches!(
                second,
                Some(super::worker_protocol::WorkerMsg::Output { .. })
            ),
            "{second:?}"
        );
        drop(fake.heard.try_recv());
    });
}

#[test]
fn reclaim_without_a_remote_lease_keeps_queued_local_input() {
    local(async {
        let runtime = Runtime::new();
        // Raw, no echo: reads nothing for two seconds.
        let agent = script(
            runtime.dir.path(),
            "sleepy",
            "stty raw -echo\nprintf 'SLEEPING\\r\\n'\nsleep 2\nexec cat",
        );
        let mut client = runtime.client().await;
        client
            .send(&runtime.launch("codex", "one", &agent))
            .await
            .unwrap();
        let session = launched(&mut client).await;
        let mut view = attach(&mut client, &session.id).await;
        view.until(&mut client, "SLEEPING").await;
        for text in ["x1 ", "x2 ", "END"] {
            client
                .send(&ClientMsg::input(&session.id, text.as_bytes()))
                .await
                .unwrap();
        }
        tokio::time::sleep(Duration::from_millis(300)).await;
        client
            .send(&ClientMsg::Reclaim {
                session_id: session.id.clone(),
            })
            .await
            .unwrap();
        // Nothing queued is dropped: no remote lease was held.
        view.until(&mut client, "x1 x2 END").await;
        runtime.shutdown().await;
    });
}

#[test]
fn the_frontend_hears_the_station_link_and_its_session_summary_changes() {
    local(async {
        let dir = std::rc::Rc::new(short_dir());
        let mut fake = FakeWorker::start(dir.path(), 0);
        let runtime = runtime_on(dir);
        let mut client = runtime.client().await;
        // No pairing: the welcome says the link is down.
        assert!(!client.welcome.station);
        fake.heard("request_screen").await;
        fake.screen("HERE", 0, 24, 80);
        let view = attach(&mut client, &fake.sid).await;
        assert!(view.screen.screen().contents().contains("HERE"));
        // The worker's activity reaches the attached frontend as a summary.
        fake.send(&super::worker_protocol::WorkerMsg::Activity {
            state: super::worker_protocol::Activity::Working,
        });
        let session = expect(&mut client, |m| match m {
            RuntimeMsg::Session { session } => Some(session),
            _ => None,
        })
        .await;
        assert_eq!(session.id, fake.sid);
        assert_eq!(session.status, "working");
        assert!(session.attached && session.remote_control.is_none());
        runtime.shutdown().await;
    });
}

#[test]
fn a_passive_client_never_keeps_the_runtime_up() {
    local(async {
        let mut runtime = Runtime::start(Duration::from_secs(1), own_uid());
        // The menu's lightweight look: connected, but not counted.
        let _menu = RuntimeClient::connect_passive_at(&runtime.socket)
            .await
            .unwrap();
        tokio::time::timeout(WAIT, &mut runtime.server)
            .await
            .expect("a passive client kept the idle runtime up")
            .unwrap()
            .unwrap();
    });
}

#[test]
fn stop_answers_stopped_for_that_session() {
    local(async {
        let runtime = Runtime::new();
        let agent = echo_agent(runtime.dir.path());
        let mut client = runtime.client().await;
        client
            .send(&runtime.launch("codex", "one", &agent))
            .await
            .unwrap();
        let sid = launched(&mut client).await.id;
        client
            .send(&ClientMsg::Stop {
                session_id: sid.clone(),
            })
            .await
            .unwrap();
        let (stopped, removed) = expect(&mut client, |m| match m {
            RuntimeMsg::Stopped {
                session_id,
                removed,
            } => Some((session_id, removed)),
            _ => None,
        })
        .await;
        assert_eq!((stopped, removed), (sid, false));
        runtime.shutdown().await;
    });
}

#[test]
fn a_session_with_output_leaves_its_log_and_summary_when_it_ends() {
    local(async {
        let runtime = Runtime::new();
        let go = runtime.dir.path().join("go");
        let agent = script(
            runtime.dir.path(),
            "talker",
            &format!(
                "printf 'HELLO-LOG line one\\r\\nline two\\r\\n'\n{}",
                until_exists(&go)
            ),
        );
        let mut client = runtime.client().await;
        client
            .send(&runtime.launch("codex", "one", &agent))
            .await
            .unwrap();
        let sid = launched(&mut client).await.id;
        client
            .send(&ClientMsg::Attach {
                session_id: sid.clone(),
                rows: 24,
                cols: 80,
            })
            .await
            .unwrap();
        attached(&mut client).await;
        std::fs::write(&go, "").unwrap();
        // The worker writes them at the exit; the frontend is told where.
        let notice = expect(&mut client, |m| match m {
            RuntimeMsg::Notice { text } if text.contains("log saved to") => Some(text),
            _ => None,
        })
        .await;
        let logs = runtime.dir.path().join("logs");
        let dir = logs.join(&sid);
        let (log, summary) = (dir.join("session.ansi"), dir.join("summary.md"));
        assert!(notice.contains(&log.display().to_string()), "{notice}");
        assert!(
            notice.contains(&format!("Summary saved to {}", summary.display())),
            "{notice}"
        );
        let text = std::fs::read_to_string(&log).unwrap();
        assert!(text.contains("HELLO-LOG line one"), "{text:?}");
        assert!(text.contains("Codex CLI session ended."), "{text:?}");
        let written = std::fs::read_to_string(&summary).unwrap();
        assert!(
            written.starts_with("# Codex Session Summary\n\n"),
            "{written}"
        );
        assert!(written.contains("Commands executed: 0\n"), "{written}");
        assert!(
            written.contains("Total output lines captured: 2\n"),
            "{written}"
        );
        assert!(
            written.contains(&format!("Full log saved at: {}\n", log.display())),
            "{written}"
        );
        let mode = |p: &Path| std::fs::metadata(p).unwrap().permissions().mode() & 0o777;
        assert_eq!(mode(&logs), 0o700);
        assert_eq!(mode(&dir), 0o700);
        assert_eq!(mode(&log), 0o600);
        assert_eq!(mode(&summary), 0o600);
        // The launch environment is never in them.
        assert!(!text.contains("FAKE_NAME") && !written.contains("/usr/bin:/bin"));
        runtime.shutdown().await;
    });
}

#[test]
fn a_session_without_output_writes_no_log() {
    local(async {
        let runtime = Runtime::new();
        let go = runtime.dir.path().join("go");
        let agent = script(runtime.dir.path(), "silent", &until_exists(&go));
        let mut client = runtime.client().await;
        client
            .send(&runtime.launch("codex", "one", &agent))
            .await
            .unwrap();
        let sid = launched(&mut client).await.id;
        client
            .send(&ClientMsg::Attach {
                session_id: sid.clone(),
                rows: 24,
                cols: 80,
            })
            .await
            .unwrap();
        attached(&mut client).await;
        std::fs::write(&go, "").unwrap();
        let notice = expect(&mut client, |m| match m {
            RuntimeMsg::Notice { text } if text.contains("session ended") => Some(text),
            _ => None,
        })
        .await;
        assert_eq!(notice, "Codex session ended (no output captured).");
        assert!(!runtime.dir.path().join("logs").join(&sid).exists());
        runtime.shutdown().await;
    });
}

/// A damaged runtime epoch is never reset silently: the host stays off and
/// every frontend (and `atem agent list`) is told why.
#[test]
fn a_damaged_runtime_epoch_disables_remote_sessions_and_says_so() {
    local(async {
        let dir = std::rc::Rc::new(short_dir());
        let journal = dir.path().join("state").join("journal");
        std::fs::create_dir_all(&journal).unwrap();
        std::fs::set_permissions(
            dir.path().join("state"),
            std::fs::Permissions::from_mode(0o700),
        )
        .unwrap();
        std::fs::set_permissions(&journal, std::fs::Permissions::from_mode(0o700)).unwrap();
        let epoch = journal.join("runtime_epoch");
        std::fs::write(&epoch, "not a number").unwrap();
        let runtime = Runtime::start_in(dir, "rt.sock", Duration::from_secs(600), own_uid());
        let client = runtime.client().await;
        let expected = format!(
            "remote sessions disabled: {} is damaged; move it aside to reset the runtime epoch",
            epoch.display()
        );
        assert_eq!(
            client.welcome.host_error.as_deref(),
            Some(expected.as_str())
        );
        let listed = super::commands::format_list(&client.welcome, &[]);
        assert!(listed.contains(&expected), "{listed}");
        // Never reset behind the user's back.
        assert_eq!(std::fs::read_to_string(&epoch).unwrap(), "not a number");
        runtime.shutdown().await;
    });
}

/// A client of another build replaces the runtime by its own (here: a new
/// broker on the same state dir), whose sessions it adopts; a second
/// replacement within a minute is refused (two builds would flap); a
/// runtime whose workers this build can't adopt is kept.
/// Whatever `runtime.toml` says: one that isn't TOML keeps no runtime.
#[test]
fn a_runtime_of_another_build_is_replaced_and_its_sessions_kept() {
    use super::client::{Kept, Locator, kept_message, replace_other_build};
    local(async {
        let dir = std::rc::Rc::new(short_dir());
        let first = runtime_on(dir.clone());
        let agent = echo_agent(dir.path());
        let mut client = first.client().await;
        client
            .send(&first.launch("codex", "one", &agent))
            .await
            .unwrap();
        let session = launched(&mut client).await;
        let locator = Locator::in_dir(dir.path());
        assert_eq!(locator.socket, first.socket);
        let config = dir.path().join("runtime.toml");
        std::fs::write(&config, "not = [toml\n").unwrap();
        std::fs::set_permissions(&config, std::fs::Permissions::from_mode(0o600)).unwrap();
        let second = std::cell::RefCell::new(None);
        let start = || {
            // The old broker left its socket file behind.
            let _ = std::fs::remove_file(&locator.socket);
            *second.borrow_mut() = Some(runtime_on(dir.clone()));
            Ok(())
        };
        let mut notes = Vec::new();
        let mut client = replace_other_build(
            client,
            &locator,
            "0.0.0+another-build",
            &start,
            Duration::from_secs(5),
            |line| notes.push(line),
        )
        .await
        .unwrap();
        assert_eq!(
            notes,
            [format!(
                "Atem's runtime updated to {} (was {}); sessions kept.",
                client.welcome.build, client.welcome.build
            )]
        );
        tokio::time::timeout(WAIT, first.server)
            .await
            .expect("the old broker exited")
            .unwrap()
            .unwrap();
        // The new broker adopted the session.
        let sessions = list(&mut client).await;
        assert_eq!(sessions.len(), 1);
        assert_eq!(
            (sessions[0].id.as_str(), sessions[0].state.as_str()),
            (session.id.as_str(), "running")
        );
        assert!(locator.replaced.exists(), "the replacement is recorded");

        // Within a minute another build doesn't replace it again.
        let mut notes = Vec::new();
        let start_again = || anyhow::bail!("not replaced again");
        let client = replace_other_build(
            client,
            &locator,
            "0.0.0+a-third-build",
            &start_again,
            Duration::from_secs(5),
            |line| notes.push(line),
        )
        .await
        .unwrap();
        assert_eq!(notes.len(), 1);
        assert!(notes[0].contains("less than a minute ago"), "{notes:?}");
        // The same build: nothing happens.
        let mut notes = Vec::new();
        let own = client.welcome.build.clone();
        let mut client = replace_other_build(
            client,
            &locator,
            &own,
            &start_again,
            Duration::from_secs(5),
            |line| notes.push(line),
        )
        .await
        .unwrap();
        assert!(notes.is_empty());
        client
            .send(&ClientMsg::Stop {
                session_id: session.id.clone(),
            })
            .await
            .unwrap();
        drop(client);
        let second = second.borrow_mut().take().unwrap();
        second.shutdown().await;
        // Sessions of another worker protocol block a replacement.
        let text = kept_message(
            &Kept::Incompatible {
                worker_protocol: 2,
                sessions: vec!["ses-aaaaaaaaaaaa".into()],
            },
            "0.9.0+1",
            "0.8.0+1",
        );
        assert!(text.contains("ses-aaaaaaaaaaaa"), "{text}");
        assert!(text.contains("worker protocol 2"), "{text}");
        assert!(text.contains("atem runtime restart"), "{text}");
    });
}

/// A runtime whose welcome names another worker protocol is kept: this
/// build couldn't adopt its sessions.
#[test]
fn a_runtime_of_another_worker_protocol_is_kept() {
    use super::client::{Locator, replace_other_build};
    local(async {
        let dir = short_dir();
        let locator = Locator::in_dir(dir.path());
        let socket = locator.socket.clone();
        // A fake runtime: welcome with worker protocol 9, one running session.
        let listener = tokio::net::UnixListener::bind(&socket).unwrap();
        tokio::task::spawn_local(async move {
            let (stream, _) = listener.accept().await.unwrap();
            let (read, mut write) = stream.into_split();
            let mut reader = BufReader::new(read);
            let mut line = String::new();
            while reader.read_line(&mut line).await.unwrap_or(0) > 0 {
                let reply = match super::protocol::decode_client(&line).unwrap() {
                    ClientMsg::Hello { .. } => RuntimeMsg::Welcome {
                        protocol: PROTOCOL,
                        build: "9.9.9+1".into(),
                        pid: 1,
                        station: false,
                        host_error: None,
                        worker_protocol: 9,
                        device_list: None,
                    },
                    ClientMsg::List => RuntimeMsg::Sessions {
                        sessions: vec![SessionSummary {
                            id: "ses-bbbbbbbbbbbb".into(),
                            provider: "claude".into(),
                            cwd: "/w".into(),
                            created_at_ms: 1,
                            state: "running".into(),
                            status: "ready".into(),
                            attached: false,
                            remote_control: None,
                            waiting: 0,
                            exited: None,
                            rows: 24,
                            cols: 80,
                            generation: "g".into(),
                            worker_build: Some("9.9.9+1".into()),
                        }],
                    },
                    other => panic!("unexpected {other:?}"),
                };
                let text = super::protocol::encode_runtime(&reply);
                write.write_all(text.as_bytes()).await.unwrap();
                line.clear();
            }
        });
        let client = RuntimeClient::connect_at(&socket).await.unwrap();
        let mut notes = Vec::new();
        let start = || anyhow::bail!("never started");
        let client = replace_other_build(
            client,
            &locator,
            "0.0.0+this-build",
            &start,
            Duration::from_secs(5),
            |line| notes.push(line),
        )
        .await
        .unwrap();
        assert_eq!(client.welcome.build, "9.9.9+1", "kept");
        assert_eq!(notes.len(), 1);
        assert!(notes[0].contains("ses-bbbbbbbbbbbb"), "{notes:?}");
        assert!(notes[0].contains("worker protocol 9"), "{notes:?}");
    });
}

/// A fake runtime on `locator`'s socket: it welcomes with `protocol`, `build`
/// and `pid`, answers nothing else and records every op it received.
fn fake_runtime(
    locator: &super::client::Locator,
    protocol: u32,
    build: &str,
) -> std::rc::Rc<std::cell::RefCell<Vec<&'static str>>> {
    let seen = std::rc::Rc::new(std::cell::RefCell::new(Vec::new()));
    let listener = tokio::net::UnixListener::bind(&locator.socket).unwrap();
    let (log, build) = (seen.clone(), build.to_string());
    tokio::task::spawn_local(async move {
        loop {
            let (stream, _) = listener.accept().await.unwrap();
            let (log, build) = (log.clone(), build.clone());
            tokio::task::spawn_local(async move {
                let (read, mut write) = stream.into_split();
                let mut reader = BufReader::new(read);
                let mut line = String::new();
                while reader.read_line(&mut line).await.unwrap_or(0) > 0 {
                    let message = super::protocol::decode_client(&line).unwrap();
                    log.borrow_mut().push(message.op());
                    if matches!(message, ClientMsg::Hello { .. }) {
                        let welcome = RuntimeMsg::Welcome {
                            protocol,
                            build: build.clone(),
                            pid: 1,
                            station: false,
                            host_error: None,
                            worker_protocol: 9,
                            device_list: None,
                        };
                        let text = super::protocol::encode_runtime(&welcome);
                        write.write_all(text.as_bytes()).await.unwrap();
                    }
                    line.clear();
                }
            });
        }
    });
    seen
}

/// `atem message …` runs inside the runtime: it connects
/// to the one that is running and never starts or replaces one.
#[test]
fn agent_commands_connect_only_to_the_running_runtime() {
    use super::client::Locator;
    local(async {
        let dir = short_dir();
        let locator = Locator::in_dir(dir.path());
        let error = RuntimeClient::connect_existing_at(&locator)
            .await
            .err()
            .expect("nothing runs");
        assert_eq!(
            error.to_string(),
            "no Atem runtime is running; agents run inside one"
        );
        assert!(!locator.socket.exists(), "nothing was started");

        // Another build of the same protocol (and another worker protocol, so
        // that a replacement would have been refused too): used as it is,
        // and nothing but the greeting is sent.
        let seen = fake_runtime(&locator, PROTOCOL, "9.9.9+other-build");
        let client = RuntimeClient::connect_existing_at(&locator).await.unwrap();
        assert_eq!(client.welcome.build, "9.9.9+other-build");
        assert_ne!(
            client.welcome.build,
            crate::memory::cred_agent::build_id(),
            "another build"
        );
        assert_eq!(*seen.borrow(), vec!["hello"], "never asked to restart");
    });
}

/// `atem cred` asks the runtime which session it is in: one that is
/// restarting is waited for and one that isn't running is started; one that
/// can't be asked leaves the place untold (exit 1), never "in no session".
#[test]
fn a_session_is_never_told_without_the_runtimes_answer() {
    use super::client::{Locator, RESTARTING};
    use crate::creds::place::{UNTOLD, of_session};
    use crate::runtime::session_group::Caller;
    local(async {
        let dir = short_dir();
        let locator = Locator::in_dir(dir.path());
        let socket = locator.socket.clone();
        let restarting = tokio::net::UnixListener::bind(&socket).unwrap();
        let gone = tokio::task::spawn_local(async move {
            let (stream, _) = restarting.accept().await.unwrap();
            let (read, mut write) = stream.into_split();
            let mut hello = String::new();
            BufReader::new(read).read_line(&mut hello).await.unwrap();
            let refused = super::protocol::encode_runtime(&RuntimeMsg::Error {
                text: format!("{RESTARTING} for a client"),
                op: Some("hello".into()),
            });
            write.write_all(refused.as_bytes()).await.unwrap();
        });
        let root = dir.path().to_path_buf();
        let (_stop, stopped) = tokio::sync::oneshot::channel::<()>();
        let start = || {
            assert!(gone.is_finished(), "started once the other one is gone");
            std::fs::remove_file(&socket)?;
            let listener = tokio::net::UnixListener::bind(&socket)?;
            tokio::task::spawn_local(serve(
                app(&root),
                listener,
                Options {
                    idle: Duration::from_secs(600),
                    uid: own_uid(),
                    launcher: launcher(&root),
                    profile: None,
                    clock: Default::default(),
                    ops: crate::runtime::ops::OpEnv::unavailable(),
                },
                async {
                    let _ = stopped.await;
                },
            ));
            Ok(())
        };
        let runtime =
            RuntimeClient::connect_or_start_with(&locator, start, Duration::from_secs(5)).await;
        assert_eq!(of_session(runtime).await, Ok(Caller::default()));

        // One that can't be started.
        let dir = short_dir();
        let locator = Locator::in_dir(dir.path());
        let start = || anyhow::bail!("no runtime here");
        let runtime =
            RuntimeClient::connect_or_start_with(&locator, start, Duration::from_secs(5)).await;
        let failure = of_session(runtime).await.unwrap_err();
        assert_eq!((failure.exit, failure.code.as_str()), (1, UNTOLD));
        assert_eq!(failure.detail, "no runtime here");
    });
}

#[test]
fn agent_commands_name_both_protocols_when_the_runtime_speaks_another() {
    use super::client::Locator;
    local(async {
        let dir = short_dir();
        let locator = Locator::in_dir(dir.path());
        let seen = fake_runtime(&locator, PROTOCOL + 6, "9.9.9+future");
        let error = RuntimeClient::connect_existing_at(&locator)
            .await
            .err()
            .expect("another protocol");
        let text = error.to_string();
        assert!(
            text.contains(&format!("speaks protocol {}", PROTOCOL + 6))
                && text.contains(&format!("this atem speaks protocol {PROTOCOL}")),
            "{text}"
        );
        assert_eq!(*seen.borrow(), vec!["hello"]);
    });
}

/// Two clients of this build replace the same old runtime: the slower one
/// finds the new runtime already serving (another pid) and connects to it
/// instead of waiting for the socket to go quiet or starting a second one.
#[test]
fn a_replacement_already_done_by_another_client_is_joined() {
    use super::client::{Locator, replace_other_build};
    local(async {
        let dir = short_dir();
        let locator = Locator::in_dir(dir.path());
        let listener = tokio::net::UnixListener::bind(&locator.socket).unwrap();
        let own = crate::memory::cred_agent::build_id().to_string();
        // Pid 1 until it answers `restart`; then pid 2 of this build (the
        // runtime the other client started) answers on the same socket.
        let restarted = std::rc::Rc::new(std::cell::Cell::new(false));
        tokio::task::spawn_local(async move {
            loop {
                let (stream, _) = listener.accept().await.unwrap();
                let (restarted, own) = (restarted.clone(), own.clone());
                tokio::task::spawn_local(async move {
                    let (read, mut write) = stream.into_split();
                    let mut reader = BufReader::new(read);
                    let mut line = String::new();
                    while reader.read_line(&mut line).await.unwrap_or(0) > 0 {
                        let reply = match super::protocol::decode_client(&line).unwrap() {
                            ClientMsg::Hello { .. } => {
                                let (pid, build) = if restarted.get() {
                                    (2, own.clone())
                                } else {
                                    (1, "0.0.0+old".to_string())
                                };
                                RuntimeMsg::Welcome {
                                    protocol: PROTOCOL,
                                    build,
                                    pid,
                                    station: false,
                                    host_error: None,
                                    worker_protocol: 1,
                                    device_list: None,
                                }
                            }
                            ClientMsg::Restart => {
                                restarted.set(true);
                                RuntimeMsg::Restarting
                            }
                            other => panic!("unexpected {other:?}"),
                        };
                        let text = super::protocol::encode_runtime(&reply);
                        write.write_all(text.as_bytes()).await.unwrap();
                        line.clear();
                    }
                });
            }
        });
        let client = RuntimeClient::connect_at(&locator.socket).await.unwrap();
        assert_eq!(client.welcome.pid, 1);
        let start = || anyhow::bail!("a second runtime was started");
        let own = crate::memory::cred_agent::build_id();
        let mut notes = Vec::new();
        let client = replace_other_build(
            client,
            &locator,
            own,
            &start,
            Duration::from_secs(5),
            |line| notes.push(line),
        )
        .await
        .unwrap();
        assert_eq!(client.welcome.pid, 2);
        assert_eq!(notes.len(), 1, "{notes:?}");
        assert!(notes[0].contains("(was 0.0.0+old)"), "{notes:?}");
    });
}

/// Once a restart is asked for, nothing new starts in the exiting runtime
/// (a launch is refused with `RESTARTING_NOW`), and the other frontends hear
/// `restarting` so they reattach to the next one.
#[test]
fn a_restarting_runtime_starts_nothing_new_and_tells_the_frontends() {
    local(async {
        let mut runtime = Runtime::new();
        let agent = echo_agent(runtime.dir.path());
        let mut frontend = runtime.client().await;
        frontend
            .send(&runtime.launch("codex", "one", &agent))
            .await
            .unwrap();
        let session = launched(&mut frontend).await;
        attach(&mut frontend, &session.id).await;
        let mut other = runtime.client().await;
        other.send(&ClientMsg::Restart).await.unwrap();
        other
            .send(&runtime.launch("codex", "two", &agent))
            .await
            .unwrap();
        expect(&mut other, |m| {
            matches!(m, RuntimeMsg::Restarting).then_some(())
        })
        .await;
        let refused = expect(&mut other, |m| match m {
            RuntimeMsg::Error { text, op } if op.as_deref() == Some("launch") => Some(text),
            _ => None,
        })
        .await;
        assert_eq!(refused, super::server::RESTARTING_NOW);
        expect(&mut frontend, |m| {
            matches!(m, RuntimeMsg::Restarting).then_some(())
        })
        .await;
        tokio::time::timeout(WAIT, &mut runtime.server)
            .await
            .expect("the runtime exits for the restart")
            .unwrap()
            .unwrap();
    });
}
/// Spec section 10, "Who sees what": an agent's command acts for the
/// nearest agent in its verified process ancestry; a verified process with
/// no agent there is the owner. A peer that can't be verified (no
/// credentials, or it ended or was replaced since it connected) is refused,
/// never taken for the owner.
#[test]
fn an_unverified_peer_is_refused_and_one_without_an_agent_is_the_owner() {
    use super::server::{Caller, caller_of};
    use crate::session::SessionId;
    let sid = SessionId::new();
    let agents = [(sid.clone(), (200, 7))];
    let start = |pid: u32| match pid {
        100 => Some(5),
        200 => Some(7),
        300 => Some(9),
        _ => None,
    };
    let tree = |pid: u32| match pid {
        100 => vec![100, 150, 200, 1],
        _ => vec![pid, 1],
    };
    assert_eq!(
        caller_of(Some((100, 5)), start, tree, &agents, &[]),
        Caller::Session(sid.clone())
    );
    assert_eq!(
        caller_of(Some((300, 9)), start, tree, &agents, &[]),
        Caller::Owner
    );
    // An agent's pid now used by another process is no agent.
    let reused = [(sid, (200, 8))];
    assert_eq!(
        caller_of(Some((100, 5)), start, tree, &reused, &[]),
        Caller::Owner
    );
    // The peer was replaced, or ended, since it connected; no credentials.
    assert_eq!(
        caller_of(Some((100, 4)), start, tree, &agents, &[]),
        Caller::Unverified
    );
    assert_eq!(
        caller_of(Some((400, 1)), start, tree, &agents, &[]),
        Caller::Unverified
    );
    assert_eq!(
        caller_of(None, start, tree, &agents, &[]),
        Caller::Unverified
    );
    // A live agent whose start time isn't known: a process under it is
    // unverified, never the owner; a verified agent nearer the peer still
    // names its session.
    assert_eq!(
        caller_of(Some((100, 5)), start, tree, &[], &[200]),
        Caller::Unverified
    );
    assert_eq!(
        caller_of(Some((100, 5)), start, tree, &[], &[150]),
        Caller::Unverified
    );
    let nearer = [(SessionId::new(), (150, 6))];
    let start_150 = |pid: u32| if pid == 150 { Some(6) } else { start(pid) };
    assert!(matches!(
        caller_of(Some((100, 5)), start_150, tree, &nearer, &[200]),
        Caller::Session(_)
    ));
    assert_eq!(
        caller_of(Some((300, 9)), start, tree, &[], &[200]),
        Caller::Owner
    );
}
