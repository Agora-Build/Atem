use super::*;
use serde_json::json;
use std::fs;
use std::io::Write;
use std::process::{Child, Command, Stdio};
use std::time::{Duration, Instant};

/// The longest a "wait until" helper waits. A passing run never gets near it;
/// a slow runner (the Intel macOS CI one takes ~340 s for ~45 s of tests) needs
/// the slack, and a hung test still ends.
const WAIT: Duration = Duration::from_secs(60);

fn fixture(name: &str) -> String {
    fs::read_to_string(
        Path::new(env!("CARGO_MANIFEST_DIR"))
            .join("tests/fixtures/approvals")
            .join(name),
    )
    .unwrap()
}

/// A session directory with `approvals/` and the installed script.
fn session() -> tempfile::TempDir {
    let dir = tempfile::tempdir().unwrap();
    fs::create_dir(approvals_dir(dir.path())).unwrap();
    install_script(&dir.path().join(SCRIPT_NAME)).unwrap();
    dir
}

/// Runs `command` like an agent does (`sh -c`, stdin piped then closed).
fn spawn(command: &str, env: &[(&str, &Path)], stdin: &str) -> Child {
    let mut cmd = Command::new("/bin/sh");
    cmd.arg("-c")
        .arg(command)
        .env_remove(ENV)
        .stdin(Stdio::piped())
        .stdout(Stdio::piped())
        .stderr(Stdio::piped());
    for (k, v) in env {
        cmd.env(k, v);
    }
    // As an agent starts it: no signal ignored. A shell can't trap a signal
    // ignored when it started (POSIX), which a test run started in the
    // background of a non-interactive shell would pass on for SIGINT.
    use std::os::unix::process::CommandExt;
    // SAFETY: `signal` is async-signal-safe.
    unsafe {
        cmd.pre_exec(|| {
            for signal in [libc::SIGHUP, libc::SIGINT, libc::SIGTERM] {
                libc::signal(signal, libc::SIG_DFL);
            }
            Ok(())
        });
    }
    let mut child = cmd.spawn().unwrap();
    // A command that exits at once (outside Atem) may be gone before it
    // could read it.
    match child.stdin.take().unwrap().write_all(stdin.as_bytes()) {
        Err(e) if e.kind() == std::io::ErrorKind::BrokenPipe => {}
        written => written.unwrap(),
    }
    child
}

fn finish(child: Child) -> (bool, String, String) {
    let out = child.wait_with_output().unwrap();
    (
        out.status.success(),
        String::from_utf8(out.stdout).unwrap(),
        String::from_utf8(out.stderr).unwrap(),
    )
}

/// The id of the one request the hook wrote (waits up to `WAIT`).
fn wait_request(dir: &Path) -> String {
    let deadline = Instant::now() + WAIT;
    loop {
        for e in fs::read_dir(approvals_dir(dir)).unwrap().flatten() {
            let name = e.file_name().to_string_lossy().into_owned();
            if let Some(id) = name
                .strip_prefix("req-")
                .and_then(|n| n.strip_suffix(".json"))
            {
                return id.to_string();
            }
        }
        assert!(Instant::now() < deadline, "no request written");
        std::thread::sleep(Duration::from_millis(20));
    }
}

fn decide(dir: &Path, id: &str, output: &str) {
    crate::runtime::worker::write_atomic(
        &approvals_dir(dir).join(format!("dec-{id}.json")),
        output.as_bytes(),
    )
    .unwrap();
}

/// Runs Claude's real command on the fixture, answers with `output` and
/// returns what the hook printed.
fn claude_round(output: &str) -> String {
    let s = session();
    let input = fixture("claude-permission-request.json");
    let child = spawn(&claude_command(s.path()), &[], &input);
    let id = wait_request(s.path());
    let req = approvals_dir(s.path()).join(format!("req-{id}.json"));
    assert_eq!(fs::read_to_string(&req).unwrap(), input);
    let ids = fs::read_to_string(approvals_dir(s.path()).join(format!("pid-{id}"))).unwrap();
    let ids: Vec<u32> = ids.split_whitespace().map(|p| p.parse().unwrap()).collect();
    assert_eq!(
        ids,
        [child.id(), std::process::id()],
        "the hook's pid (the process the agent started) and its parent's"
    );
    decide(s.path(), &id, output);
    let (ok, stdout, stderr) = finish(child);
    assert!(ok && stderr.is_empty(), "{stderr}");
    assert!(
        !approvals_dir(s.path())
            .join(format!("dec-{id}.json"))
            .exists()
            && !approvals_dir(s.path())
                .join(format!("taken-{id}.json"))
                .exists()
            && approvals_dir(s.path())
                .join(format!("claimed-{id}"))
                .exists(),
        "the hook claimed the decision, read it and set it aside"
    );
    stdout
}

fn claude_request() -> Request {
    let input: Value = serde_json::from_str(&fixture("claude-permission-request.json")).unwrap();
    request(Agent::Claude, &input).unwrap()
}

#[test]
fn claude_allow_once_is_printed_exactly() {
    let r = claude_request();
    let out = decision_output(&r, ApprovalDecision::AllowOnce, None, None, None).unwrap();
    assert_eq!(
        claude_round(&out),
        r#"{"hookSpecificOutput":{"hookEventName":"PermissionRequest","decision":{"behavior":"allow"}}}"#
    );
}

#[test]
fn claude_allow_always_echoes_the_chosen_suggestion() {
    let r = claude_request();
    assert_eq!(r.info.always_rules.len(), 1);
    let rule = &r.info.always_rules[0];
    assert_eq!(rule.label, "Allow access to /tmp");
    assert_eq!(rule.scope, "this session only");
    let out = decision_output(
        &r,
        ApprovalDecision::AllowAlways,
        Some(&rule.rule_id),
        None,
        None,
    )
    .unwrap();
    assert_eq!(
        claude_round(&out),
        r#"{"hookSpecificOutput":{"hookEventName":"PermissionRequest","decision":{"behavior":"allow","updatedPermissions":[{"destination":"session","directories":["/tmp"],"type":"addDirectories"}]}}}"#
    );
    // Only an offered rule.
    assert!(decision_output(&r, ApprovalDecision::AllowAlways, Some("r9-x"), None, None).is_none());
    assert!(decision_output(&r, ApprovalDecision::AllowAlways, None, None, None).is_none());
}

#[test]
fn claude_deny_carries_the_message() {
    let r = claude_request();
    let out = decision_output(
        &r,
        ApprovalDecision::Deny,
        None,
        Some("not \"now\"\nuse the staging db"),
        None,
    )
    .unwrap();
    assert_eq!(
        claude_round(&out),
        r#"{"hookSpecificOutput":{"hookEventName":"PermissionRequest","decision":{"behavior":"deny","message":"not \"now\"\nuse the staging db"}}}"#
    );
    let plain = decision_output(&r, ApprovalDecision::Deny, None, None, None).unwrap();
    assert!(plain.contains(r#""message":"Denied from Astation""#));
}

/// Claude Code's request for a question or a plan, as 2.1.358 sends it.
fn asks(tool: &str, input: Value) -> Value {
    json!({"session_id": "s-1", "hook_event_name": "PermissionRequest", "tool_name": tool,
           "tool_input": input, "permission_suggestions":
               [{"type": "setMode", "mode": "acceptEdits", "destination": "session"}]})
}

fn question(question: &str, labels: &[&str]) -> Value {
    let options: Vec<Value> = labels
        .iter()
        .map(|l| json!({"label": l, "description": format!("Pick {l}")}))
        .collect();
    json!({"question": question, "header": "Drink", "options": options, "multiSelect": false})
}

/// What the hook tells Claude Code for `answers`, on `r`'s card.
fn told(r: &Request, answers: &[QuestionAnswer]) -> Value {
    let out = decision_output(r, ApprovalDecision::Answer, None, None, Some(answers)).unwrap();
    let mut out: Value = serde_json::from_str(&out).unwrap();
    assert_eq!(
        out["hookSpecificOutput"]["hookEventName"],
        "PermissionRequest"
    );
    out["hookSpecificOutput"]["decision"].take()
}

fn chosen(options: &[u32], text: Option<&str>) -> QuestionAnswer {
    QuestionAnswer {
        options: options.to_vec(),
        text: text.map(str::to_string),
    }
}

/// The shapes are those of the real Claude Code 2.1.358: the questions back as
/// they came, and an answer for each under its text.
#[test]
fn an_answer_gives_claude_its_own_questions_back_with_the_chosen_labels() {
    let mut several = question("What goes in it?", &["Milk", "Sugar", "Lemon"]);
    several["multiSelect"] = json!(true);
    several["options"][1]["preview"] = json!("a cup");
    let input = json!({"questions": [question("Tea or coffee?", &["Tea", "Coffee"]), several],
                       "metadata": {"source": "x"}});
    let r = request(Agent::Claude, &asks(ASK, input.clone())).unwrap();
    assert_eq!(r.info.summary, "Tea or coffee?");
    assert!(r.info.always_rules.is_empty() && r.rules.is_empty() && r.info.plan.is_none());
    let questions = r.info.questions.clone().unwrap();
    assert_eq!(questions[0].header, "Drink");
    assert!(!questions[0].multi_select && questions[1].multi_select);
    assert_eq!(questions[1].options[1].label, "Sugar");
    assert_eq!(questions[1].options[1].description, "Pick Sugar");

    let with = |answers: Value| {
        let mut input = input.clone();
        input["answers"] = answers;
        json!({"behavior": "allow", "updatedInput": input})
    };
    assert_eq!(
        told(&r, &[chosen(&[1], None), chosen(&[0, 2], None)]),
        with(json!({"Tea or coffee?": "Coffee", "What goes in it?": "Milk, Lemon"}))
    );
    let words = "Mint, but\n\tonly half a cup";
    assert_eq!(
        told(&r, &[chosen(&[], Some(words)), chosen(&[1], Some("rum"))]),
        with(json!({"Tea or coffee?": words, "What goes in it?": "Sugar, rum"}))
    );
    // Not for what it can't answer.
    let output = |decision, answers: Option<&[QuestionAnswer]>| {
        decision_output(&r, decision, None, None, answers)
    };
    assert_eq!(output(ApprovalDecision::AllowOnce, None), None);
    assert_eq!(output(ApprovalDecision::Answer, None), None);
    let one = [chosen(&[1], None)];
    assert_eq!(output(ApprovalDecision::Answer, Some(&one)), None);
    let away = [chosen(&[1], None), chosen(&[3], None)];
    assert_eq!(output(ApprovalDecision::Answer, Some(&away)), None);
    assert!(output(ApprovalDecision::Deny, None).is_some());
}

#[test]
fn a_yes_to_a_plan_gives_claude_its_own_input_back() {
    let input = json!({"plan": "\n## Move the auth code\n1. Extract\tit\n",
                       "planFilePath": "/p/plans/x.md"});
    let mut r = request(Agent::Claude, &asks(PLAN, input.clone())).unwrap();
    assert_eq!(r.info.summary, "## Move the auth code");
    assert_eq!(
        r.info.plan.as_deref(),
        Some("## Move the auth code\n1. Extract\tit")
    );
    assert!(r.info.always_rules.is_empty() && r.info.questions.is_none());
    let yes = |r: &Request| -> Value {
        let out = decision_output(r, ApprovalDecision::AllowOnce, None, None, None).unwrap();
        serde_json::from_str::<Value>(&out).unwrap()["hookSpecificOutput"]["decision"].take()
    };
    let asking = json!([{"type": "setMode", "mode": "default", "destination": "session"}]);
    assert_eq!(
        yes(&r),
        json!({"behavior": "allow", "updatedInput": input, "updatedPermissions": asking})
    );
    // It asked less before the plan: Claude goes back to that mode by itself.
    r.asks_less = true;
    assert_eq!(yes(&r), json!({"behavior": "allow", "updatedInput": input}));
    let deny = decision_output(&r, ApprovalDecision::Deny, None, Some("name it b"), None).unwrap();
    assert!(deny.contains(r#""message":"name it b""#));
    let answers = [chosen(&[0], None)];
    assert!(
        decision_output(&r, ApprovalDecision::Answer, None, None, Some(&answers)).is_none(),
        "it asks no question"
    );
}

/// Every text that comes from Claude fits the contract whatever it holds, with
/// the secrets out before the cut; the answer goes with the untouched ones.
#[test]
fn long_texts_are_cut_on_the_card_only() {
    let secret = "sk-proj-abcdef1234567890ABCDEF";
    let long = |n: usize| format!("{secret} {}", "ü".repeat(n));
    let label = long(200);
    let input = json!({"questions": [{
        "question": format!("a\r\nb\tc\u{1b}[1m {}", long(2000)),
        "header": long(100),
        "options": [{"label": label, "description": long(1000)}],
    }]});
    let r = request(Agent::Claude, &asks(ASK, input)).unwrap();
    let q = &r.info.questions.as_ref().unwrap()[0];
    assert!(q.question.starts_with("a\nb c [1m [redacted] ü") && q.question.ends_with('…'));
    for (text, max) in [
        (&q.question, MAX_QUESTION_BYTES),
        (&q.header, MAX_HEADER_BYTES),
        (&q.options[0].label, MAX_LABEL_BYTES),
        (&q.options[0].description, MAX_DESCRIPTION_BYTES),
    ] {
        assert!(text.len() <= max && text.len() > max - 4, "{}", text.len());
        assert!(text.contains("[redacted]") && !text.contains(secret));
    }
    assert!(!r.info.summary.contains('\n') && !r.info.summary.contains(secret));
    assert_eq!(
        atem_client::session::questions::validate(r.info.questions.as_deref(), None),
        Ok(())
    );
    let given = told(&r, &[chosen(&[0], None)]);
    let answers = given["updatedInput"]["answers"].as_object().unwrap();
    assert_eq!(answers.values().next().unwrap(), &json!(label));

    let plan = format!("{}\n{secret}", "a line\n".repeat(6000));
    let r = request(Agent::Claude, &asks(PLAN, json!({"plan": plan}))).unwrap();
    let shown = r.info.plan.clone().unwrap();
    assert!(shown.len() <= MAX_PLAN_BYTES && shown.ends_with('…'));
    assert_eq!(r.tool_input["plan"], json!(plan));
}

/// No card for a form the apps can't show: the terminal asks alone.
#[test]
fn a_question_that_does_not_fit_gets_no_card() {
    let one = question("Which?", &["a", "b"]);
    let many = |n: usize| -> Vec<Value> {
        let q = |i| question(&format!("q{i}"), &["a"]);
        (0..n).map(q).collect()
    };
    let changed = |path: &str, to: Value| {
        let mut q = one.clone();
        *q.pointer_mut(path).unwrap() = to;
        json!({"questions": [q]})
    };
    let options = |n: usize| {
        let labels: Vec<String> = (0..n).map(|i| format!("l{i}")).collect();
        let labels: Vec<&str> = labels.iter().map(String::as_str).collect();
        json!({"questions": [question("Which?", &labels)]})
    };
    let card = |input: &Value| request(Agent::Claude, &asks(ASK, input.clone())).is_some();
    for (shown, input) in [
        (true, json!({"questions": many(4)})),
        (false, json!({"questions": many(5)})),
        (false, json!({"questions": []})),
        (false, json!({"questions": "Which?"})),
        (false, json!({})),
        (true, options(8)),
        (false, options(9)),
        (false, options(0)),
        (
            false,
            json!({"questions": [question("Same?", &["a"]), question("Same?", &["b"])]}),
        ),
        (
            true,
            json!({"questions": [question("One?", &["a"]), question("Two?", &["a"])]}),
        ),
        (true, changed("/header", json!(""))),
        (false, changed("/header", json!(7))),
        (true, changed("/options/0/description", json!(""))),
        (false, changed("/question", json!(" \n"))),
        (false, changed("/options/1/label", json!(""))),
        (false, changed("/options/1/label", json!("a"))),
        (false, changed("/options/1", json!("b"))),
        (false, changed("/multiSelect", json!("yes"))),
    ] {
        assert_eq!(card(&input), shown, "{input}");
    }
    let plan = |input| request(Agent::Claude, &asks(PLAN, input)).is_some();
    assert!(plan(json!({"plan": "x"})));
    assert!(!plan(json!({"plan": " \n"})) && !plan(json!({"plan": 7})) && !plan(json!({})));
}

/// The question's own `PostToolUse` says it was answered (2.1.358: the answers
/// beside the questions, a plan's input empty), by the agent that asked only.
#[test]
fn a_question_knows_its_own_answer_from_the_terminal() {
    let input = json!({"questions": [question("Tea?", &["Yes", "No"])]});
    let r = request(Agent::Claude, &asks(ASK, input.clone())).unwrap();
    let main = asker(&json!({"session_id": "s-1"}));
    let sub = asker(&json!({"session_id": "s-1", "agent_id": "a-1"}));
    let mut after = input;
    after["answers"] = json!({"Tea?": "Yes"});
    after["annotations"] = json!({});
    assert!(r.answered_by(ASK, &after, main.as_ref()));
    assert!(!r.answered_by(ASK, &after, sub.as_ref()));
    assert!(!r.answered_by(ASK, &after, None));
    let other = json!({"questions": [question("Coffee?", &["Yes", "No"])]});
    assert!(!r.answered_by(ASK, &other, main.as_ref()));
    let plan = request(Agent::Claude, &asks(PLAN, json!({"plan": "x"}))).unwrap();
    assert!(plan.answered_by(PLAN, &json!({}), main.as_ref()));
    assert!(!plan.answered_by(ASK, &after, main.as_ref()));
}

#[test]
fn answers_are_shown_without_their_secrets() {
    let secret = "use sk-proj-abcdef1234567890ABCDEF\nplease";
    let shown = shown_answers(&[chosen(&[2], None), chosen(&[], Some(secret))]);
    assert_eq!(
        shown,
        [
            chosen(&[2], None),
            chosen(&[], Some("use [redacted]\nplease"))
        ]
    );
}

#[test]
fn no_decision_prints_nothing() {
    assert_eq!(claude_round(""), "");
}

#[test]
fn the_hook_gives_up_at_its_timeout_silently() {
    let s = session();
    let script = s.path().join(SCRIPT_NAME);
    let cmd = format!(
        "exec /bin/sh {} claude 1",
        shell_quote(&script.to_string_lossy())
    );
    let started = Instant::now();
    let child = spawn(&cmd, &[(ENV, s.path())], "{}");
    wait_request(s.path());
    let (ok, stdout, stderr) = finish(child);
    assert!(ok && stdout.is_empty() && stderr.is_empty());
    let took = started.elapsed();
    assert!(
        took >= Duration::from_millis(900) && took < Duration::from_secs(5),
        "{took:?}"
    );
    no_decision_taken(s.path());
}

/// A program `name` of the shell line `body`, and the start of a command that
/// finds it before the system's.
fn in_place_of(dir: &Path, name: &str, body: &str) -> String {
    use std::os::unix::fs::PermissionsExt;
    let bin = dir.join("bin");
    fs::create_dir(&bin).unwrap();
    fs::write(bin.join(name), format!("#!/bin/sh\n{body}\n")).unwrap();
    fs::set_permissions(bin.join(name), fs::Permissions::from_mode(0o755)).unwrap();
    format!("export PATH={}:$PATH;", shell_quote(&bin.to_string_lossy()))
}

/// Past its first ten minutes the hook looks every two seconds, and still
/// takes the decision and ends at the timeout.
#[test]
fn a_hook_that_waits_long_looks_less_often() {
    let s = session();
    let script = s.path().join(SCRIPT_NAME);
    let soon = SCRIPT.replace("often=6000", "often=3");
    assert_ne!(soon, SCRIPT);
    fs::write(&script, soon).unwrap();
    // `sleep`: writes down how long, then sleeps.
    let naps = s.path().join("naps");
    let noted = shell_quote(&naps.to_string_lossy());
    let sleep = format!("echo \"$1\" >> {noted}; exec /bin/sleep \"$1\"");
    let path = in_place_of(s.path(), "sleep", &sleep);
    let run = |limit: u64| {
        let script = shell_quote(&script.to_string_lossy());
        spawn(
            &format!("{path} exec /bin/sh {script} claude {limit}"),
            &[(ENV, s.path())],
            "{}",
        )
    };
    let slept = || fs::read_to_string(&naps).unwrap_or_default();
    let less_often = "0.1\n0.1\n0.1\n2\n";
    let child = run(60);
    let id = wait_request(s.path());
    let deadline = Instant::now() + WAIT;
    while !slept().starts_with(less_often) {
        assert!(Instant::now() < deadline, "{}", slept());
        std::thread::sleep(Duration::from_millis(20));
    }
    decide(s.path(), &id, "yes");
    let (ok, stdout, stderr) = finish(child);
    assert!(ok && stdout == "yes" && stderr.is_empty(), "{stderr}");
    fs::remove_file(approvals_dir(s.path()).join(format!("req-{id}.json"))).unwrap();
    fs::remove_file(&naps).unwrap();
    let (ok, stdout, _) = finish(run(2));
    assert!(ok && stdout.is_empty());
    assert_eq!(slept(), less_often);
}

/// The clock decides how long the hook has waited, not its polls: after a
/// machine's sleep it gives up at once.
#[test]
fn a_hook_ends_by_the_clock() {
    let s = session();
    let first = s.path().join("asked");
    // `date`: a day later from the second time on.
    let date = format!(
        "if [ -e {0} ]; then echo 100086400; else : > {0}; echo 100000000; fi",
        shell_quote(&first.to_string_lossy())
    );
    let path = in_place_of(s.path(), "date", &date);
    let started = Instant::now();
    let command = format!("{path} {}", claude_command(s.path()));
    let (ok, stdout, stderr) = finish(spawn(&command, &[], "{}"));
    assert!(ok && stdout.is_empty() && stderr.is_empty(), "{stderr}");
    assert!(started.elapsed() < Duration::from_secs(20));
    assert!(first.exists());
    no_decision_taken(s.path());
}

/// Nothing was decided: no decision taken or claimed.
fn no_decision_taken(dir: &Path) {
    for e in fs::read_dir(approvals_dir(dir)).unwrap().flatten() {
        let name = e.file_name().to_string_lossy().into_owned();
        assert!(
            !name.starts_with("taken-") && !name.starts_with("claimed-"),
            "{name}"
        );
    }
}

/// Whether `pid` still exists.
fn alive(pid: i32) -> bool {
    unsafe { libc::kill(pid, 0) == 0 }
}

/// The hook's own pid, from its `pid-<id>` file.
fn hook_pid(dir: &Path, id: &str) -> i32 {
    let ids = fs::read_to_string(approvals_dir(dir).join(format!("pid-{id}"))).unwrap();
    ids.split_whitespace().next().unwrap().parse().unwrap()
}

#[test]
fn the_hook_exits_promptly_and_silently_on_sigterm_hup_and_int() {
    for signal in [libc::SIGTERM, libc::SIGHUP, libc::SIGINT] {
        let s = session();
        let child = spawn(&claude_command(s.path()), &[], "{}");
        let id = wait_request(s.path());
        assert_eq!(hook_pid(s.path(), &id), child.id() as i32);
        unsafe {
            libc::kill(child.id() as i32, signal);
        }
        let started = Instant::now();
        let (ok, stdout, stderr) = finish(child);
        assert!(
            started.elapsed() < Duration::from_secs(1),
            "{signal}: {:?}",
            started.elapsed()
        );
        assert!(
            ok && stdout.is_empty() && stderr.is_empty(),
            "{signal}: {stderr}"
        );
        no_decision_taken(s.path());
    }
}

#[test]
fn the_hook_exits_when_its_agent_is_gone() {
    let s = session();
    // The "agent": a shell that started the hook and waits for it.
    let cmd = format!("{} <&0 & wait", claude_command(s.path()));
    let mut agent = spawn(&cmd, &[], "{}");
    let id = wait_request(s.path());
    let hook = hook_pid(s.path(), &id);
    assert_ne!(hook, agent.id() as i32);
    agent.kill().unwrap();
    agent.wait().unwrap();
    let started = Instant::now();
    while alive(hook) && started.elapsed() < Duration::from_secs(3) {
        std::thread::sleep(Duration::from_millis(20));
    }
    let took = started.elapsed();
    if alive(hook) {
        unsafe {
            libc::kill(hook, libc::SIGKILL);
        }
    }
    assert!(took < Duration::from_millis(1200), "{took:?}");
    // Its stdout (shared with the agent) got nothing: EOF, empty.
    let mut out = String::new();
    std::io::Read::read_to_string(&mut agent.stdout.take().unwrap(), &mut out).unwrap();
    assert!(out.is_empty(), "{out}");
    no_decision_taken(s.path());
}

#[test]
fn a_withdrawn_request_ends_the_wait() {
    let s = session();
    let child = spawn(&claude_command(s.path()), &[], "{}");
    let id = wait_request(s.path());
    fs::remove_file(approvals_dir(s.path()).join(format!("req-{id}.json"))).unwrap();
    let (ok, stdout, stderr) = finish(child);
    assert!(ok && stdout.is_empty() && stderr.is_empty());
}

#[test]
fn outside_atem_the_hook_exits_at_once_without_output() {
    let s = session();
    let script = s.path().join(SCRIPT_NAME);
    let cmd = format!(
        "/bin/sh {} codex 300",
        shell_quote(&script.to_string_lossy())
    );
    let input = fixture("codex-permission-request.json");
    for env in [vec![], vec![(ENV, Path::new(""))]] {
        let started = Instant::now();
        let (ok, stdout, stderr) = finish(spawn(&cmd, &env, &input));
        assert!(ok && stdout.is_empty() && stderr.is_empty());
        assert!(started.elapsed() < Duration::from_secs(2));
    }
    // A directory without approvals/ (not a session): the same.
    let plain = tempfile::tempdir().unwrap();
    let (ok, stdout, _) = finish(spawn(&cmd, &[(ENV, plain.path())], &input));
    assert!(ok && stdout.is_empty());
    assert_eq!(fs::read_dir(approvals_dir(s.path())).unwrap().count(), 0);
}

#[test]
fn codex_round_trip_with_the_stable_command() {
    let s = session();
    let script = s.path().join(SCRIPT_NAME);
    let cmd = crate::chat::codex::hook_command(&script);
    let input = fixture("codex-permission-request.json");
    let value: Value = serde_json::from_str(&input).unwrap();
    let r = request(Agent::Codex, &value).unwrap();
    assert_eq!(r.info.tool, "Bash");
    assert_eq!(r.info.summary, "touch probe.txt");
    // Codex takes no persistent rule: the card offers an Atem session rule,
    // and the hook only ever gets a plain allow.
    let [rule] = r.info.always_rules.as_slice() else {
        panic!("one session rule: {:?}", r.info.always_rules)
    };
    assert_eq!(
        rule.label,
        "Always allow `touch probe.txt` in /home/user/proj for this session"
    );
    assert_eq!(rule.scope, "session");
    assert!(rule.rule_id.starts_with("s-") && rule.rule_id.len() == 18);
    let rule_id = rule.rule_id.clone();
    for (decision, rule_id, message, expected) in [
        (
            ApprovalDecision::AllowOnce,
            None,
            None,
            r#"{"hookSpecificOutput":{"hookEventName":"PermissionRequest","decision":{"behavior":"allow"}}}"#,
        ),
        (
            ApprovalDecision::AllowAlways,
            Some(rule_id.as_str()),
            None,
            r#"{"hookSpecificOutput":{"hookEventName":"PermissionRequest","decision":{"behavior":"allow"}}}"#,
        ),
        (
            ApprovalDecision::Deny,
            None,
            Some("Denied by phone"),
            r#"{"hookSpecificOutput":{"hookEventName":"PermissionRequest","decision":{"behavior":"deny","message":"Denied by phone"}}}"#,
        ),
    ] {
        let child = spawn(&cmd, &[(ENV, s.path())], &input);
        let id = wait_request(s.path());
        decide(
            s.path(),
            &id,
            &decision_output(&r, decision, rule_id, message, None).unwrap(),
        );
        let (ok, stdout, stderr) = finish(child);
        assert!(ok && stderr.is_empty());
        assert_eq!(stdout, expected);
        for f in ["req", "pid"] {
            let _ = fs::remove_file(approvals_dir(s.path()).join(match f {
                "req" => format!("req-{id}.json"),
                _ => format!("pid-{id}"),
            }));
        }
    }
    assert!(decision_output(&r, ApprovalDecision::AllowAlways, Some("r0-x"), None, None).is_none());
    // Outside Atem the stable command does nothing, even without the script.
    let (ok, stdout, stderr) = finish(spawn(&cmd, &[], &input));
    assert!(ok && stdout.is_empty() && stderr.is_empty());
    let missing = crate::chat::codex::hook_command(&s.path().join("gone.sh"));
    let (ok, stdout, stderr) = finish(spawn(&missing, &[(ENV, s.path())], &input));
    assert!(ok && stdout.is_empty() && stderr.is_empty());
}

#[test]
fn post_files_are_written_only_while_a_request_waits() {
    let s = session();
    let post = claude_post_command(s.path());
    let posts = |dir: &Path| {
        fs::read_dir(approvals_dir(dir))
            .unwrap()
            .flatten()
            .filter(|e| e.file_name().to_string_lossy().starts_with("post-"))
            .count()
    };
    let (ok, stdout, _) = finish(spawn(&post, &[], r#"{"tool_name":"Bash"}"#));
    assert!(ok && stdout.is_empty());
    assert_eq!(posts(s.path()), 0);
    fs::write(approvals_dir(s.path()).join("req-abc.json"), "{}").unwrap();
    let (ok, stdout, _) = finish(spawn(&post, &[], r#"{"tool_name":"Bash"}"#));
    assert!(ok && stdout.is_empty());
    assert_eq!(posts(s.path()), 1);
}

#[test]
fn the_summary_is_short_and_redacted() {
    let j = |s: &str| serde_json::from_str::<Value>(s).unwrap();
    let bash = j(
        r#"{"command":"curl -H 'Authorization: Bearer sk-proj-abcdef1234567890ABCDEF' https://x.example\nrm -rf /","description":"d"}"#,
    );
    let s = summary("Bash", &bash);
    assert!(s.contains("[redacted]") && !s.contains("sk-proj"), "{s}");
    assert!(!s.contains("rm -rf"), "first line only: {s}");
    assert_eq!(
        summary(
            "Write",
            &j(r#"{"file_path":"/w/a.rs","content":"SECRET BODY"}"#)
        ),
        "/w/a.rs"
    );
    assert_eq!(
        summary("Edit", &j(r#"{"file_path":"/w/b.rs","old_string":"x"}"#)),
        "/w/b.rs"
    );
    assert_eq!(
        summary(
            "WebFetch",
            &j(r#"{"url":"https://u:p@h/x","prompt":"Sum up"}"#)
        ),
        "https://u:[redacted]@h/x"
    );
    assert_eq!(
        summary("WebSearch", &j(r#"{"query":"rust pem"}"#)),
        "rust pem"
    );
    assert_eq!(summary("WebFetch", &j(r#"{"url":""}"#)), "WebFetch");
    assert_eq!(
        summary(
            "apply_patch",
            &j(
                r#"{"command":"*** Begin Patch\n*** Update File: src/a.rs\n+secret\n*** Add File: b.txt\n*** End Patch"}"#
            )
        ),
        "src/a.rs, b.txt"
    );
    let long = j(&format!(r#"{{"command":"echo {}"}}"#, "é".repeat(400)));
    let s = summary("Bash", &long);
    assert!(s.len() <= MAX_APPROVAL_SUMMARY_BYTES && s.ends_with('…'));
    assert_eq!(summary("Bash", &j(r#"{"command":"a\tb\u0007c"}"#)), "a b c");
}

/// Who allows an MCP call sees all that goes out, not one field of it.
#[test]
fn the_card_of_an_mcp_call_shows_its_whole_input() {
    let s = |input: Value| summary("mcp__docs__search", &input);
    assert_eq!(s(json!({"query": "token\nserver"})), "token server");
    for nothing in [json!({}), json!(null)] {
        assert_eq!(s(nothing), "mcp__docs__search");
    }
    // All else as it is: another field, an empty one, one whose name says what it
    // does, a path that isn't all.
    for whole in [
        r#"{"query":"tea","text":"and this too\nall of it"}"#,
        r#"{"filter":{}}"#,
        r#"{"assignee":null,"labels":[],"text":"Done"}"#,
        r#"{"remove":[{"url":"https://a.example"}]}"#,
        r#"{"queries":[{"query":"token server"}]}"#,
        r#"{"content":"x","path":"/w/a"}"#,
        r#"{"query":" "}"#,
        r#"{"link":"https://meet.example","to":"bob@x.example"}"#,
        r#"["a",1]"#,
    ] {
        assert_eq!(s(serde_json::from_str(whole).unwrap()), whole);
    }
    // A secret alone, behind a line break (`\n` in JSON), as a field's name; a cut.
    let key = "sk-proj-abcdef1234567890ABCDEF";
    assert_eq!(s(json!({ "query": key })), "[redacted]");
    let hidden = s(json!({"query": "x", "text": format!("a\n{key}")}));
    assert_eq!(hidden, r#"{"query":"x","text":"a\n[redacted]"}"#);
    let names = s(json!({ key: 1, format!("{key}G"): 2 }));
    assert_eq!(names, r#"{"[redacted]":1,"[redacted]*2":2}"#);
    let long = s(json!({"query": "x", "text": "é".repeat(400)}));
    assert!(long.len() <= MAX_APPROVAL_SUMMARY_BYTES && long.ends_with('…'));
    // What the apps take: they refuse the whole approval otherwise. JSON leaves
    // U+007F to U+009F as they are.
    let odd: String = (0..0xa0).filter_map(char::from_u32).collect();
    for input in [
        json!({ "query": odd }),
        json!({ "query": odd, "text": odd }),
        json!({ &odd: 1 }),
        json!({ "query": odd.repeat(9) }),
        json!({ "query": "x", "text": "é\u{85}".repeat(400) }),
    ] {
        let shown = s(input);
        let valid = atem_client::session::wire::validate_approval_info("mcp__a__b", &shown, &[]);
        assert_eq!(valid, Ok(()), "{shown:?}");
    }
    // As much as Codex keeps of a call, all of it secrets, also as names.
    let much = json!({ "a": format!("{key} ").repeat(8000) });
    assert!(s(much).starts_with(r#"{"a":"[redacted] [redacted]"#));
    let names: serde_json::Map<_, _> = (0..8000).map(|n| (format!("{key}{n}"), json!(n))).collect();
    let began = Instant::now();
    assert!(s(names.into()).starts_with(r#"{"[redacted]":0,"[redacted]*10":"#));
    assert!(
        began.elapsed() < Duration::from_secs(10),
        "{:?}",
        began.elapsed()
    );
    let named = "mcp__s3_gateway__GetObjectVersionTorrentById";
    assert_eq!(summary(named, &json!({})), named);
}

#[test]
fn rules_are_the_agents_own_allow_suggestions() {
    let input = serde_json::json!({
        "tool_name": "Bash",
        "tool_input": {"command": "npm test"},
        "permission_suggestions": [
            {"type":"addRules","rules":[{"toolName":"Bash","ruleContent":"npm test:*"}],"behavior":"allow","destination":"localSettings"},
            {"type":"addRules","rules":[{"toolName":"Bash","ruleContent":"rm:*"}],"behavior":"deny","destination":"session"},
            {"type":"setMode","mode":"bypassPermissions","destination":"session"},
            {"type":"setMode","mode":"acceptEdits","destination":"session"},
            {"type":"removeRules","rules":[],"behavior":"allow","destination":"session"},
            {"type":"addRules","rules":[{"toolName":"Bash","ruleContent":"export K=sk-proj-abcdef1234567890ABCDEF"}],"behavior":"allow","destination":"userSettings"}
        ]
    });
    let r = request(Agent::Claude, &input).unwrap();
    let labels: Vec<(&str, &str)> = r
        .info
        .always_rules
        .iter()
        .map(|x| (x.label.as_str(), x.scope.as_str()))
        .collect();
    assert_eq!(
        labels,
        [
            (
                "Allow Bash(npm test:*)",
                "this project, only you (.claude/settings.local.json)"
            ),
            ("Accept edits without asking", "this session only"),
            (
                "Allow Bash(export K=[redacted])",
                "all your projects (~/.claude/settings.json)"
            ),
        ]
    );
    crate::session_protocol::wire::validate_approval_info(
        &r.info.tool,
        &r.info.summary,
        &r.info.always_rules,
    )
    .unwrap();
    // The raw rule is echoed (the redaction is only for the card).
    let id = &r.info.always_rules[2].rule_id;
    assert!(id.starts_with("r5-"));
    let out = decision_output(&r, ApprovalDecision::AllowAlways, Some(id), None, None).unwrap();
    assert!(out.contains("sk-proj-abcdef1234567890ABCDEF"));
    // Codex: never any rule.
    assert!(
        request(Agent::Codex, &input)
            .unwrap()
            .info
            .always_rules
            .is_empty()
    );
    assert!(request(Agent::Claude, &serde_json::json!({})).is_none());
}

#[test]
fn settings_default_to_claude_on_and_codex_off() {
    let dir = tempfile::tempdir().unwrap();
    let config = dir.path().join("config.toml");
    assert!(enabled(&config, Agent::Claude));
    assert!(!enabled(&config, Agent::Codex));
    fs::write(&config, "[codex]\napprovals_hook = true\n").unwrap();
    assert!(
        !enabled(&config, Agent::Codex),
        "the setting is [codex] hooks"
    );
    fs::write(&config, "[codex]\nhooks = true\n").unwrap();
    assert!(enabled(&config, Agent::Claude));
    assert!(enabled(&config, Agent::Codex));
    fs::write(&config, "[claude]\napprovals_hook = false\n").unwrap();
    assert!(!enabled(&config, Agent::Claude));
    assert_eq!(read_setting(&config, Agent::Claude).unwrap(), Some(false));
    // An unreadable config.toml turns both off.
    fs::write(&config, "not = = toml").unwrap();
    assert!(!enabled(&config, Agent::Claude));
    assert!(!enabled(&config, Agent::Codex));
}

#[test]
fn a_codex_session_rule_matches_exactly_what_was_asked() {
    let ask = |tool: &str, input: Value, cwd: Option<&str>| {
        let mut v = json!({"tool_name": tool, "tool_input": input});
        if let Some(cwd) = cwd {
            v["cwd"] = json!(cwd);
        }
        request(Agent::Codex, &v).unwrap()
    };
    let r = ask("Bash", json!({"command": "npm test"}), Some("/p"));
    assert_eq!(
        r.matcher,
        Some(RuleMatch {
            tool: "Bash".into(),
            command: "npm test".into(),
            cwd: "/p".into(),
        })
    );
    // Each request offers its own rule id.
    let again = ask("Bash", json!({"command": "npm test"}), Some("/p"));
    assert_eq!(r.matcher, again.matcher);
    assert_ne!(
        r.info.always_rules[0].rule_id,
        again.info.always_rules[0].rule_id
    );
    // Not the same request: anything that differs at all.
    for other in [
        ask("Bash", json!({"command": "npm test; rm -rf ~"}), Some("/p")),
        ask("Bash", json!({"command": "npm test "}), Some("/p")),
        ask("Bash", json!({"command": "npm test"}), Some("/q")),
        ask("shell", json!({"command": "npm test"}), Some("/p")),
    ] {
        assert_ne!(r.matcher, other.matcher, "{:?}", other.matcher);
    }
    // A description is fine (it doesn't change what runs).
    let described = ask(
        "Bash",
        json!({"command": "npm test", "description": "run the tests"}),
        Some("/p"),
    );
    assert_eq!(r.matcher, described.matcher);
    // No cwd, a tool it can't tell exactly, or any other input key (it
    // could change what runs, e.g. a workdir or env): no rule offered.
    for none in [
        ask("Bash", json!({"command": "npm test"}), None),
        ask("Bash", json!({"command": ["npm", "test"]}), Some("/p")),
        ask("WebFetch", json!({"url": "https://x"}), Some("/p")),
        ask(
            "Bash",
            json!({"command": "npm test", "workdir": "/etc"}),
            Some("/p"),
        ),
        ask(
            "exec_command",
            json!({"command": "npm test", "env": {"A": "1"}}),
            Some("/p"),
        ),
        ask(
            "Bash",
            json!({"command": "npm test", "description": "d", "timeout": 5}),
            Some("/p"),
        ),
    ] {
        assert!(none.matcher.is_none() && none.session_rule.is_none());
        assert!(none.info.always_rules.is_empty());
    }
    // A multi-line command: the label shows its first line and says how
    // many more there are; the rule matches all of it.
    let multi = ask(
        "Bash",
        json!({"command": "echo one\necho two\necho three"}),
        Some("/p"),
    );
    assert_eq!(
        multi.info.always_rules[0].label,
        "Always allow `echo one` (+2 more lines) in /p for this session"
    );
}

#[test]
fn a_file_change_never_offers_or_matches_a_session_rule() {
    // An apply_patch card offers Allow once and Deny only: a patch's rule
    // would have to understand the patch, so none is offered — including
    // an indented header that a line-based matcher would skip.
    for patch in [
        "*** Begin Patch\n*** Update File: a\n@@\n-x\n+y\n*** End Patch",
        "*** Begin Patch\n*** Update File: a\n@@\n-x\n+y\n  *** Delete File: b\n*** End Patch",
    ] {
        let v = json!({"tool_name": "apply_patch", "cwd": "/p", "tool_input": {"command": patch}});
        let r = request(Agent::Codex, &v).unwrap();
        assert!(r.matcher.is_none() && r.session_rule.is_none(), "{patch}");
        assert!(r.info.always_rules.is_empty());
        assert!(
            decision_output(&r, ApprovalDecision::AllowAlways, Some("s-x"), None, None).is_none()
        );
    }
}

#[test]
fn a_session_rule_label_is_redacted_and_claude_gets_none() {
    let secret = "sk-proj-abcdef1234567890ABCDEF";
    let v = json!({"tool_name": "Bash", "cwd": "/p",
                   "tool_input": {"command": format!("curl -H 'x-api-key: {secret}' https://x")}});
    let r = request(Agent::Codex, &v).unwrap();
    let label = &r.info.always_rules[0].label;
    assert!(!label.contains(secret), "{label}");
    // The matcher keeps the exact command (it never leaves the worker).
    assert!(matches!(&r.matcher, Some(m) if m.command.contains(secret)));
    // An allow_always naming another id is not deliverable.
    assert!(
        decision_output(
            &r,
            ApprovalDecision::AllowAlways,
            Some("s-other"),
            None,
            None
        )
        .is_none()
    );
    // Claude keeps its own suggestions only.
    let claude = request(Agent::Claude, &v).unwrap();
    assert!(claude.matcher.is_none() && claude.session_rule.is_none());
    assert!(claude.info.always_rules.is_empty());
}
