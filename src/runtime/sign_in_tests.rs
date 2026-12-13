//! The terminal's parsing directly, and whole sign-ins against fake login
//! programs (`/bin/sh` scripts in a temp dir).

use super::*;
use std::collections::BTreeSet;
use std::os::unix::fs::PermissionsExt;
use std::path::PathBuf;

/// The longest a "wait until" helper waits: slack for a loaded CI runner,
/// and a hung test still ends.
const WAIT: Duration = Duration::from_secs(60);
const NOW_MS: u64 = 1_765_560_000_000;
const CLAUDE_URL: &str = "https://claude.ai/oauth/authorize?code=true&client_id=c1&state=s1";

// --- Parsing -----------------------------------------------------------------

fn url_in(raw: &[u8], cols: usize, last: bool) -> Option<String> {
    first_url(&clean(raw), cols, last).map(|(url, _)| url)
}

fn text_of(raw: &[u8]) -> String {
    String::from_utf8(clean(raw).text.clone()).unwrap()
}

#[test]
fn clean_drops_csi_and_keeps_text() {
    assert_eq!(
        text_of(b"\x1b[1;34mblue\x1b[0m plain\x1b[2K\x1b[1G!"),
        "blue plain!"
    );
    assert_eq!(text_of(b"a\x1b(Bb\x1b7c\x1b=d"), "abcd");
    assert_eq!(text_of(b"\x1b\x1b[31mx"), "x");
}

#[test]
fn clean_drops_osc_dcs_and_control_characters() {
    assert_eq!(text_of(b"\x1b]0;window title\x07after"), "after");
    assert_eq!(text_of(b"\x1b]2;title\x1b\\after"), "after");
    assert_eq!(text_of(b"\x1bPq#0;2;0;0;0\x1b\\x"), "x");
    assert_eq!(text_of(b"a\x08b\x07c\x00d\tx"), "abcd\tx");
    assert!(clean(b"\x1b]0;https://claude.ai/x\x07").links.is_empty());
}

#[test]
fn clean_reads_cr_lf_and_a_lone_cr_as_one_line_break() {
    assert_eq!(text_of(b"a\r\nb\r\r\nc\rd\n"), "a\nb\nc\nd\n");
    // A CR at the end may be the start of a CR LF.
    assert_eq!(text_of(b"a\r"), "a");
}

#[test]
fn clean_drops_an_unfinished_sequence_at_the_end() {
    assert_eq!(text_of(b"abc\x1b[3"), "abc");
    assert_eq!(text_of(b"abc\x1b"), "abc");
    let partial = clean(b"go \x1b]8;;https://claude.ai/x");
    assert_eq!(partial.text, b"go ");
    assert!(partial.links.is_empty());
}

#[test]
fn clean_keeps_an_osc_8_target_at_its_text() {
    for end in [&b"\x07"[..], b"\x1b\\"] {
        let mut raw = b"see \x1b]8;id=1;https://claude.ai/a?b=1;c=2".to_vec();
        raw.extend_from_slice(end);
        raw.extend_from_slice(b"\x1b[4mlink\x1b[24m\x1b]8;;");
        raw.extend_from_slice(end);
        raw.extend_from_slice(b" done");
        let clean = clean(&raw);
        assert_eq!(clean.text, b"see link done");
        assert_eq!(
            clean.links,
            vec![(4, b"https://claude.ai/a?b=1;c=2".to_vec())]
        );
    }
}

#[test]
fn the_first_https_url_is_taken() {
    let raw = b"Go to http://claude.ai/no then \x1b[36mhttps://claude.ai/first\x1b[0m or https://claude.ai/second\n";
    assert_eq!(
        url_in(raw, 1000, false).as_deref(),
        Some("https://claude.ai/first")
    );
}

#[test]
fn a_hyperlink_target_is_taken_over_its_shortened_text() {
    let raw = format!(
        "Use the url below:\n\x1b]8;;{CLAUDE_URL}\x1b\\\x1b[34mhttps://claude.ai/oauth/auth\u{2026}\x1b[39m\x1b]8;;\x1b\\\n"
    );
    assert_eq!(
        url_in(raw.as_bytes(), 1000, false).as_deref(),
        Some(CLAUDE_URL)
    );
    // An earlier URL in the text still comes first.
    let raw = format!("https://claude.ai/earlier \x1b]8;;{CLAUDE_URL}\x07x\x1b]8;;\x07\n");
    assert_eq!(
        url_in(raw.as_bytes(), 1000, false).as_deref(),
        Some("https://claude.ai/earlier")
    );
    // A non-https target is passed over.
    let raw = b"\x1b]8;;file:///tmp/x\x07https://claude.ai/text\x1b]8;;\x07\n";
    assert_eq!(
        url_in(raw, 1000, false).as_deref(),
        Some("https://claude.ai/text")
    );
}

#[test]
fn a_url_ends_at_a_byte_no_url_has_and_drops_closing_punctuation() {
    assert_eq!(
        url_in(
            b"(see https://claude.ai/x?a=1&b=%20#f). Next\n",
            1000,
            false
        )
        .as_deref(),
        Some("https://claude.ai/x?a=1&b=%20#f")
    );
    assert_eq!(
        url_in(b"\"https://claude.ai/q\"\n", 1000, false).as_deref(),
        Some("https://claude.ai/q")
    );
    assert_eq!(
        url_in(
            "\u{2192}https://claude.ai/u\u{2190}\n".as_bytes(),
            1000,
            false
        )
        .as_deref(),
        Some("https://claude.ai/u")
    );
}

#[test]
fn a_url_at_the_end_of_the_output_waits_for_more_unless_it_is_the_last() {
    assert_eq!(
        url_in(b"Visit https://claude.ai/oauth/auth", 1000, false),
        None
    );
    assert_eq!(
        url_in(b"Visit https://claude.ai/oauth/auth", 1000, true).as_deref(),
        Some("https://claude.ai/oauth/auth")
    );
    assert_eq!(url_in(b"nothing yet", 1000, true), None);
}

#[test]
fn a_url_wrapped_at_the_terminal_width_is_joined() {
    // 20 columns: "go: " plus 16 URL bytes fill the line exactly.
    let raw = b"go: https://claude.a\ni/oauth?s=1\nnext\n";
    assert_eq!(
        url_in(raw, 20, false).as_deref(),
        Some("https://claude.ai/oauth?s=1")
    );
    // Wrapped twice.
    let raw = b"https://claude.ai/aa\nbbbbbbbbbbbbbbbbbbbb\ncc done\n";
    assert_eq!(
        url_in(raw, 20, false).as_deref(),
        Some("https://claude.ai/aabbbbbbbbbbbbbbbbbbbbcc")
    );
    // Wider than the line: not wrapped.
    assert_eq!(
        url_in(b"go: https://claude.a\ni/oauth\n", 21, false).as_deref(),
        Some("https://claude.a")
    );
    // The continuation hasn't come yet.
    assert_eq!(url_in(b"go: https://claude.a\n", 20, false), None);
    // Visible width: escape sequences and a multi-byte character count as
    // what they show.
    let raw = "\u{2192}\x1b[34m https://claude.a\ni/x\n".as_bytes();
    assert_eq!(
        url_in(raw, 18, false).as_deref(),
        Some("https://claude.ai/x")
    );
}

#[test]
fn a_host_must_be_one_of_the_provider_domains_exactly() {
    let claude = SignInProvider::Claude.domains();
    for (url, domain) in [
        ("https://claude.ai/oauth/authorize?x=1", Some("claude.ai")),
        (
            "https://console.anthropic.com/oauth",
            Some("console.anthropic.com"),
        ),
        ("https://platform.claude.com", Some("platform.claude.com")),
        ("https://CLAUDE.AI/x", Some("claude.ai")),
        ("https://claude.ai?x", Some("claude.ai")),
        ("https://claude.ai#x", Some("claude.ai")),
        ("https://evil.example/claude.ai", None),
        ("https://claude.ai.evil.example/", None),
        ("https://evil.claude.ai/", None),
        ("https://claude.ai@evil.example/", None),
        ("https://user@claude.ai/", None),
        ("https://claude.ai:8443/", None),
        ("https://claude.ai./", None),
        ("https:///claude.ai", None),
        ("http://claude.ai/", None),
        ("https://auth.openai.com/codex/device", None),
    ] {
        assert_eq!(allowed_domain(url, claude), domain, "{url}");
    }
    assert_eq!(
        allowed_domain(
            "https://auth.openai.com/codex/device",
            SignInProvider::Codex.domains()
        ),
        Some("auth.openai.com")
    );
    assert_eq!(
        allowed_domain("https://claude.ai/", SignInProvider::Codex.domains()),
        None
    );
}

#[test]
fn a_hyperlink_is_judged_by_its_target_not_its_text() {
    let raw = b"\x1b]8;;https://evil.example/x\x07https://claude.ai/x\x1b]8;;\x07\n";
    let url = url_in(raw, 1000, false).unwrap();
    assert_eq!(allowed_domain(&url, SignInProvider::Claude.domains()), None);
}

#[test]
fn a_device_user_code_is_two_groups_of_capitals_or_digits() {
    let code = |text: &str, last| find_user_code(text.as_bytes(), 0, last);
    assert_eq!(
        code(
            "2. Enter this one-time code (expires in 15 minutes)\n   ABCD-12345\n",
            false
        )
        .as_deref(),
        Some("ABCD-12345")
    );
    assert_eq!(code("WXYZ-9876 ", false).as_deref(), Some("WXYZ-9876"));
    assert_eq!(code("AB12C-3D4E5\n", false).as_deref(), Some("AB12C-3D4E5"));
    for text in [
        "abcd-1234\n",
        "ABC-1234\n",
        "ABCDEF-1234\n",
        "ABCD-1234-EFGH\n",
        "ABCD_1234\n",
        "one-time UTF-8\n",
    ] {
        assert_eq!(code(text, false), None, "{text}");
    }
    // Possibly still growing ("ABCD-1234" of "ABCD-12345"), unless last.
    assert_eq!(code("code: ABCD-1234", false), None);
    assert_eq!(code("code: ABCD-1234", true).as_deref(), Some("ABCD-1234"));
    // Only after the link.
    assert_eq!(
        find_user_code(b"ABCD-1234 then EFGH-5678\n", 9, false).as_deref(),
        Some("EFGH-5678")
    );
}

#[test]
fn a_code_is_1_to_4096_bytes_without_whitespace_or_controls() {
    assert!(check_code("abc#DEF-123_x.y").is_ok());
    assert!(check_code(&"a".repeat(4096)).is_ok());
    for bad in [
        "",
        "a b",
        "a\tb",
        "ab\r",
        "a\nb",
        "a\u{7}b",
        "a\u{a0}b",
        "a\u{1b}[b",
    ] {
        let error = check_code(bad).unwrap_err().to_string();
        assert!(bad.is_empty() || !error.contains(bad));
    }
    assert!(check_code(&"a".repeat(4097)).is_err());
}

#[test]
fn the_output_keeps_only_the_newest_bytes_up_to_its_cap() {
    let mut output = Output::default();
    output.append(b"0123456789", 8);
    assert_eq!(output.bytes, b"23456789");
    output.append(b"ab", 8);
    assert_eq!(output.bytes, b"456789ab");
    assert_eq!(output.seq, 2);
    output.discard = true;
    output.append(b"cd", 8);
    assert_eq!(output.seq, 2);
    assert_eq!(output.bytes, b"456789ab");
}

#[test]
fn wire_names() {
    for (kind, name) in [
        (SignInKind::ClaudeAi, "claudeai"),
        (SignInKind::Console, "console"),
        (SignInKind::Sso, "sso"),
    ] {
        assert_eq!(kind.as_str(), name);
        assert_eq!(SignInKind::parse(name), Some(kind));
        assert_eq!(serde_json::to_string(&kind).unwrap(), format!("\"{name}\""));
    }
    assert_eq!(SignInKind::parse("claude_ai"), None);
    for (provider, name) in [
        (SignInProvider::Claude, "claude"),
        (SignInProvider::Codex, "codex"),
    ] {
        assert_eq!(provider.as_str(), name);
        assert_eq!(SignInProvider::parse(name), Some(provider));
        assert_eq!(
            serde_json::to_string(&provider).unwrap(),
            format!("\"{name}\"")
        );
    }
    for (failure, refusal) in [
        (SignInFailure::LinkRejected, "sign_in_link_rejected"),
        (SignInFailure::NoLink, "sign_in_failed"),
        (SignInFailure::Expired, "sign_in_expired"),
        (SignInFailure::Canceled, "sign_in_canceled"),
    ] {
        assert_eq!(failure.refusal(), refusal);
    }
    for (state, name) in [
        (SignInState::Opening, "opening"),
        (SignInState::Verifying, "verifying"),
        (SignInState::Exited { success: true }, "exited"),
        (SignInState::Failed(SignInFailure::NoLink), "failed"),
    ] {
        assert_eq!(state.name(), name);
    }
}

#[test]
fn a_state_never_shows_its_link_or_user_code() {
    let state = SignInState::Open {
        url: CLAUDE_URL.into(),
        domain: "auth.openai.com",
        code_required: false,
        user_code: Some("ABCD-12345".into()),
    };
    let shown = format!("{state:?}");
    assert!(shown.contains("auth.openai.com"));
    assert!(!shown.contains("oauth") && !shown.contains("s1") && !shown.contains("ABCD"));
    assert_eq!(state.name(), "open");
}

// --- Sign-ins against fake logins ----------------------------------------------

struct Fake {
    dir: tempfile::TempDir,
}

impl Fake {
    fn new() -> Self {
        Self {
            dir: tempfile::Builder::new()
                .prefix("atem-sign-in")
                .tempdir()
                .unwrap(),
        }
    }

    /// The directory, resolved (macOS's `/tmp` is a link), as `pwd -P` says.
    fn root(&self) -> PathBuf {
        self.dir.path().canonicalize().unwrap()
    }

    fn path(&self, name: &str) -> PathBuf {
        self.root().join(name)
    }

    /// A login program running `body`.
    fn login(&self, body: &str) -> PathBuf {
        let path = self.path("login");
        std::fs::write(&path, format!("#!/bin/sh\n{body}\n")).unwrap();
        std::fs::set_permissions(&path, std::fs::Permissions::from_mode(0o755)).unwrap();
        path
    }

    /// `PATH` and the fake's files, by name.
    fn env(&self, extra: &[(&str, &str)]) -> LaunchEnv {
        let mut env = vec![("PATH".to_string(), "/usr/bin:/bin".to_string())];
        for name in ["ARGV_OUT", "ENV_OUT", "PWD_OUT", "CHILD_PID", "GO"] {
            env.push((name.into(), self.path(name).display().to_string()));
        }
        env.extend(extra.iter().map(|(k, v)| (k.to_string(), v.to_string())));
        LaunchEnv(env)
    }
}

fn config() -> SignInConfig {
    SignInConfig {
        link_timeout: WAIT,
        expiry: 2 * WAIT,
        cols: 1000,
    }
}

/// Retries while the script is busy (`ETXTBSY`): on Linux a fork by another
/// test can hold it open for writing for a moment after it was written.
fn start(
    config: SignInConfig,
    provider: SignInProvider,
    kind: Option<SignInKind>,
    bin: &Path,
    env: &LaunchEnv,
    cwd: &Path,
) -> SignIn {
    let deadline = Instant::now() + WAIT;
    loop {
        match SignIn::start_with(
            config,
            provider,
            kind,
            bin.to_str().unwrap(),
            env,
            cwd,
            NOW_MS,
        ) {
            Ok(sign_in) => return sign_in,
            Err(error)
                if Instant::now() < deadline
                    && error
                        .chain()
                        .filter_map(|e| e.downcast_ref::<io::Error>())
                        .any(|e| e.raw_os_error() == Some(libc::ETXTBSY)) =>
            {
                std::thread::sleep(Duration::from_millis(20));
            }
            Err(error) => panic!("{error:#}"),
        }
    }
}

fn poll_until(sign_in: &mut SignIn, done: impl Fn(&SignInState) -> bool) -> SignInState {
    let deadline = Instant::now() + WAIT;
    loop {
        let state = sign_in.poll().clone();
        if done(&state) {
            return state;
        }
        assert!(Instant::now() < deadline, "still {state:?}");
        std::thread::sleep(Duration::from_millis(20));
    }
}

fn poll_until_open(sign_in: &mut SignIn) -> SignInState {
    poll_until(sign_in, |s| s.name() != "opening")
}

fn poll_until_finished(sign_in: &mut SignIn) -> SignInState {
    poll_until(sign_in, SignInState::is_finished)
}

fn wait_for_file(path: &Path) -> String {
    let deadline = Instant::now() + WAIT;
    loop {
        if let Ok(text) = std::fs::read_to_string(path)
            && text.ends_with('\n')
        {
            return text;
        }
        assert!(Instant::now() < deadline, "no {}", path.display());
        std::thread::sleep(Duration::from_millis(20));
    }
}

/// Dead: gone, or a zombie waiting for an init that may never reap it (a
/// container without one).
fn wait_dead(pid: u32) {
    let deadline = Instant::now() + WAIT;
    loop {
        let zombie = || {
            std::process::Command::new("ps")
                .args(["-o", "stat=", "-p", &pid.to_string()])
                .output()
                .is_ok_and(|out| out.stdout.trim_ascii_start().starts_with(b"Z"))
        };
        if is_gone(pid) || zombie() {
            return;
        }
        assert!(Instant::now() < deadline, "process {pid} is still running");
        std::thread::sleep(Duration::from_millis(20));
    }
}

fn is_gone(pid: u32) -> bool {
    // SAFETY: signal 0 only checks that the process exists.
    let checked = unsafe { libc::kill(pid as libc::pid_t, 0) };
    checked == -1 && io::Error::last_os_error().raw_os_error() == Some(libc::ESRCH)
}

/// Claude's login as `auth login` prints it: a coloured link inside an OSC 8
/// hyperlink whose text is shortened, then the prompt. Exits 0 for the code
/// `EXPECTED`.
const CLAUDE_LOGIN: &str = r#"
printf 'Opening browser to sign in\342\200\246\n'
printf '\033[2mBrowser did not open? Use the url below to sign in:\033[22m\n\n'
printf '\033]8;;https://claude.ai/oauth/authorize?code=true&client_id=c1&state=s1\033\\\033[36mhttps://claude.ai/oauth/authorize?code=true\342\200\246\033[39m\033]8;;\033\\\n\n'
printf 'Paste code here if prompted > '
IFS= read -r code
[ "$code" = "$EXPECTED" ] && exit 0
exit 1
"#;

#[test]
fn a_claude_sign_in_opens_takes_the_code_and_exits() {
    let fake = Fake::new();
    let login = fake.login(CLAUDE_LOGIN);
    let env = fake.env(&[("EXPECTED", "abc#DEF-123_x")]);
    let mut sign_in = start(
        config(),
        SignInProvider::Claude,
        Some(SignInKind::ClaudeAi),
        &login,
        &env,
        &fake.root(),
    );
    assert_eq!(sign_in.provider(), SignInProvider::Claude);
    assert_eq!(sign_in.kind(), Some(SignInKind::ClaudeAi));
    assert_eq!(sign_in.expires_at(), NOW_MS + 2 * WAIT.as_millis() as u64);
    assert_eq!(
        poll_until_open(&mut sign_in),
        SignInState::Open {
            url: CLAUDE_URL.into(),
            domain: "claude.ai",
            code_required: true,
            user_code: None,
        }
    );
    let shown = format!("{sign_in:?}");
    assert!(
        !shown.contains("oauth") && !shown.contains("state="),
        "{shown}"
    );
    // The output isn't kept once the link is taken.
    assert!(sign_in.shared.output().bytes.is_empty());

    for bad in ["", "abc def", "abc\u{1b}[A", &"x".repeat(4097)] {
        assert!(sign_in.submit_code(bad).is_err());
        assert_eq!(sign_in.state().name(), "open");
    }
    sign_in.submit_code("abc#DEF-123_x").unwrap();
    assert_eq!(sign_in.state(), &SignInState::Verifying);
    assert!(sign_in.submit_code("abc#DEF-123_x").is_err());
    assert_eq!(
        poll_until_finished(&mut sign_in),
        SignInState::Exited { success: true }
    );
    assert!(is_gone(sign_in.process_id()));
    assert!(sign_in.cancel().is_err());
    assert!(sign_in.submit_code("abc").is_err());
}

#[test]
fn a_wrong_code_exits_without_success() {
    let fake = Fake::new();
    let login = fake.login(CLAUDE_LOGIN);
    let env = fake.env(&[("EXPECTED", "right")]);
    let mut sign_in = start(
        config(),
        SignInProvider::Claude,
        Some(SignInKind::Console),
        &login,
        &env,
        &fake.root(),
    );
    assert_eq!(poll_until_open(&mut sign_in).name(), "open");
    sign_in.submit_code("wrong").unwrap();
    assert_eq!(
        poll_until_finished(&mut sign_in),
        SignInState::Exited { success: false }
    );
}

#[test]
fn a_codex_device_sign_in_shows_its_user_code_and_exits() {
    let fake = Fake::new();
    let login = fake.login(
        r#"
printf '\nWelcome to Codex [v\033[90m0.177.3\033[0m]\n\033[90mOpenAI'"'"'s command-line coding agent\033[0m\n\n'
printf 'Follow these steps to sign in with ChatGPT using device code authorization:\n\n'
printf '1. Open this link in your browser and sign in to your account\n   \033[94mhttps://auth.openai.com/codex/device\033[0m\n\n'
printf '2. Enter this one-time code \033[90m(expires in 15 minutes)\033[0m\n   \033[94mABCD-12345\033[0m\n\n'
while [ ! -e "$GO" ]; do sleep 0.05; done
exit 0
"#,
    );
    let env = fake.env(&[]);
    // A kind is ignored for Codex.
    let mut sign_in = start(
        config(),
        SignInProvider::Codex,
        Some(SignInKind::Sso),
        &login,
        &env,
        &fake.root(),
    );
    assert_eq!(sign_in.kind(), None);
    let open = poll_until(&mut sign_in, |s| {
        matches!(
            s,
            SignInState::Open {
                user_code: Some(_),
                ..
            }
        )
    });
    assert_eq!(
        open,
        SignInState::Open {
            url: "https://auth.openai.com/codex/device".into(),
            domain: "auth.openai.com",
            code_required: false,
            user_code: Some("ABCD-12345".into()),
        }
    );
    assert!(!format!("{sign_in:?}").contains("ABCD"));
    assert!(sign_in.submit_code("ABCD-12345").is_err());
    std::fs::write(fake.path("GO"), "").unwrap();
    assert_eq!(
        poll_until_finished(&mut sign_in),
        SignInState::Exited { success: true }
    );
}

#[test]
fn a_link_off_the_provider_list_is_rejected_and_never_shown() {
    let fake = Fake::new();
    let login = fake.login(
        r#"
printf 'Visit \033[4mhttps://evil.example/claude.ai/oauth?state=s1\033[24m to sign in\n'
printf 'then https://claude.ai/oauth/authorize?state=s2\n'
exec sleep 30
"#,
    );
    let env = fake.env(&[]);
    let mut sign_in = start(
        config(),
        SignInProvider::Claude,
        Some(SignInKind::ClaudeAi),
        &login,
        &env,
        &fake.root(),
    );
    let pid = sign_in.process_id();
    assert_eq!(
        poll_until_finished(&mut sign_in),
        SignInState::Failed(SignInFailure::LinkRejected)
    );
    assert_eq!(
        SignInFailure::LinkRejected.refusal(),
        "sign_in_link_rejected"
    );
    let shown = format!("{sign_in:?} {:?}", sign_in.state());
    assert!(
        !shown.contains("evil") && !shown.contains("oauth"),
        "{shown}"
    );
    assert!(sign_in.shared.output().bytes.is_empty());
    assert!(is_gone(pid));
}

#[test]
fn no_link_within_the_link_timeout_fails() {
    let fake = Fake::new();
    let login = fake.login("printf 'Starting\\n'\nexec sleep 30");
    let env = fake.env(&[]);
    let mut sign_in = start(
        SignInConfig {
            link_timeout: Duration::from_millis(300),
            ..config()
        },
        SignInProvider::Claude,
        Some(SignInKind::ClaudeAi),
        &login,
        &env,
        &fake.root(),
    );
    let pid = sign_in.process_id();
    assert_eq!(
        poll_until_finished(&mut sign_in),
        SignInState::Failed(SignInFailure::NoLink)
    );
    assert!(is_gone(pid));
}

#[test]
fn a_login_that_exits_without_a_link_fails() {
    let fake = Fake::new();
    let login = fake.login("echo 'Something went wrong'\nexit 1");
    let env = fake.env(&[]);
    let mut sign_in = start(
        config(),
        SignInProvider::Codex,
        None,
        &login,
        &env,
        &fake.root(),
    );
    assert_eq!(
        poll_until_finished(&mut sign_in),
        SignInState::Failed(SignInFailure::NoLink)
    );
}

#[test]
fn a_link_printed_just_before_the_exit_is_still_read() {
    let fake = Fake::new();
    let login = fake.login("printf 'https://auth.openai.com/codex/device\\n  WXYZ-9876'\nexit 0");
    let env = fake.env(&[]);
    let mut sign_in = start(
        config(),
        SignInProvider::Codex,
        None,
        &login,
        &env,
        &fake.root(),
    );
    // Wait for the exit before the first poll: everything is read then.
    let pid = sign_in.process_id();
    let deadline = Instant::now() + WAIT;
    while !matches!(wait_state(pid), Wait::Exited) {
        assert!(Instant::now() < deadline);
        std::thread::sleep(Duration::from_millis(20));
    }
    assert_eq!(sign_in.poll(), &SignInState::Exited { success: true });
}

/// Prints a link, starts a helper in its process group, and waits.
const SLOW_LOGIN: &str = r#"
sleep 30 &
echo $! > "$CHILD_PID"
printf 'https://claude.ai/oauth/authorize?state=s1\n'
wait
"#;

#[test]
fn cancel_kills_the_whole_process_group() {
    let fake = Fake::new();
    let login = fake.login(SLOW_LOGIN);
    let env = fake.env(&[]);
    let mut sign_in = start(
        config(),
        SignInProvider::Claude,
        Some(SignInKind::Sso),
        &login,
        &env,
        &fake.root(),
    );
    assert_eq!(poll_until_open(&mut sign_in).name(), "open");
    let helper: u32 = wait_for_file(&fake.path("CHILD_PID"))
        .trim()
        .parse()
        .unwrap();
    let pid = sign_in.process_id();
    sign_in.cancel().unwrap();
    assert_eq!(
        sign_in.state(),
        &SignInState::Failed(SignInFailure::Canceled)
    );
    assert!(is_gone(pid));
    wait_dead(helper);
    assert!(sign_in.cancel().is_err());
    assert_eq!(
        sign_in.poll(),
        &SignInState::Failed(SignInFailure::Canceled)
    );
}

#[test]
fn expiry_kills_the_login() {
    let fake = Fake::new();
    let login = fake.login(SLOW_LOGIN);
    let env = fake.env(&[]);
    let config = SignInConfig {
        expiry: Duration::from_millis(700),
        ..config()
    };
    let mut sign_in = start(
        config,
        SignInProvider::Claude,
        Some(SignInKind::ClaudeAi),
        &login,
        &env,
        &fake.root(),
    );
    assert_eq!(sign_in.expires_at(), NOW_MS + 700);
    let helper: u32 = wait_for_file(&fake.path("CHILD_PID"))
        .trim()
        .parse()
        .unwrap();
    let pid = sign_in.process_id();
    assert_eq!(
        poll_until_finished(&mut sign_in),
        SignInState::Failed(SignInFailure::Expired)
    );
    assert!(is_gone(pid));
    wait_dead(helper);
}

#[test]
fn dropping_a_sign_in_kills_the_login() {
    let fake = Fake::new();
    let login = fake.login(SLOW_LOGIN);
    let env = fake.env(&[]);
    let sign_in = start(
        config(),
        SignInProvider::Claude,
        Some(SignInKind::ClaudeAi),
        &login,
        &env,
        &fake.root(),
    );
    let helper: u32 = wait_for_file(&fake.path("CHILD_PID"))
        .trim()
        .parse()
        .unwrap();
    let pid = sign_in.process_id();
    drop(sign_in);
    assert!(is_gone(pid));
    wait_dead(helper);
}

#[test]
fn the_login_gets_exactly_the_given_environment_and_directory() {
    let fake = Fake::new();
    let login = fake.login(
        r#"
/usr/bin/env > "$ENV_OUT.tmp" && mv "$ENV_OUT.tmp" "$ENV_OUT"
pwd -P > "$PWD_OUT"
printf 'https://auth.openai.com/codex/device\n   WXYZ-9876\n'
"#,
    );
    let cwd = fake.path("workspace");
    std::fs::create_dir(&cwd).unwrap();
    let env = fake.env(&[("GIVEN", "value one")]);
    let mut sign_in = start(config(), SignInProvider::Codex, None, &login, &env, &cwd);
    assert_eq!(
        poll_until_finished(&mut sign_in),
        SignInState::Exited { success: true }
    );
    let seen = wait_for_file(&fake.path("ENV_OUT"));
    assert!(seen.lines().any(|line| line == "GIVEN=value one"), "{seen}");
    let names: BTreeSet<&str> = seen
        .lines()
        .filter_map(|line| line.split_once('=').map(|(name, _)| name))
        .collect();
    let given: BTreeSet<&str> = env.0.iter().map(|(name, _)| name.as_str()).collect();
    // What a shell sets itself.
    let shell = ["PWD", "OLDPWD", "SHLVL", "_"];
    for name in &names {
        assert!(
            given.contains(name) || shell.contains(name),
            "unexpected {name}"
        );
    }
    for name in ["HOME", "SHELL", "TERM", "USER"] {
        assert!(!names.contains(name), "{name} leaked");
    }
    assert_eq!(
        wait_for_file(&fake.path("PWD_OUT")).trim_end(),
        cwd.display().to_string()
    );
}

#[test]
fn each_login_runs_with_its_provider_arguments() {
    let fake = Fake::new();
    let login = fake.login(
        r#"
printf '%s\n' "$@" > "$ARGV_OUT.tmp" && mv "$ARGV_OUT.tmp" "$ARGV_OUT"
"#,
    );
    let env = fake.env(&[]);
    let argv_out = fake.path("ARGV_OUT");
    let cases = [
        (
            SignInProvider::Claude,
            Some(SignInKind::ClaudeAi),
            "auth\nlogin\n--claudeai\n",
        ),
        (
            SignInProvider::Claude,
            Some(SignInKind::Console),
            "auth\nlogin\n--console\n",
        ),
        (
            SignInProvider::Claude,
            Some(SignInKind::Sso),
            "auth\nlogin\n--sso\n",
        ),
        (SignInProvider::Codex, None, "login\n--device-auth\n"),
    ];
    for (provider, kind, argv) in cases {
        let _ = std::fs::remove_file(&argv_out);
        let mut sign_in = start(config(), provider, kind, &login, &env, &fake.root());
        poll_until_finished(&mut sign_in);
        assert_eq!(wait_for_file(&argv_out), argv, "{provider:?} {kind:?}");
    }
}

#[test]
fn a_claude_sign_in_needs_a_kind_and_a_login_that_exists() {
    let fake = Fake::new();
    let env = fake.env(&[]);
    let login = fake.login(CLAUDE_LOGIN);
    let error = SignIn::start(
        SignInProvider::Claude,
        None,
        login.to_str().unwrap(),
        &env,
        &fake.root(),
        NOW_MS,
    )
    .unwrap_err();
    assert!(error.to_string().contains("kind"));
    assert!(
        SignIn::start(
            SignInProvider::Codex,
            None,
            "atem-no-such-login",
            &env,
            &fake.root(),
            NOW_MS,
        )
        .is_err()
    );
    assert!(
        SignIn::start(
            SignInProvider::Codex,
            None,
            login.to_str().unwrap(),
            &env,
            &fake.path("missing"),
            NOW_MS,
        )
        .is_err()
    );
}

#[test]
fn the_default_config_waits_a_minute_for_a_link_and_ten_for_the_sign_in() {
    let config = SignInConfig::default();
    assert_eq!(config.link_timeout, Duration::from_secs(60));
    assert_eq!(config.expiry, Duration::from_secs(600));
    assert_eq!(config.cols, 1000);
}

/// A descriptor this process holds without close-on-exec (another thread's
/// agent PTY, say) isn't inherited by the login, which can live ten
/// minutes; the login still starts (std's own close-on-exec pipe stays).
#[test]
fn the_login_inherits_no_stray_descriptor() {
    let fake = Fake::new();
    let held = std::fs::File::create(fake.path("held")).unwrap();
    // SAFETY: a copy of an open descriptor, without close-on-exec.
    let stray = unsafe { libc::dup(held.as_raw_fd()) };
    assert!(stray > 2);
    let login = fake.login(
        r#"
if [ -e "/dev/fd/$STRAY" ]; then seen=open; else seen=closed; fi
printf '%s\n' "$seen" > "$FD_OUT.tmp" && mv "$FD_OUT.tmp" "$FD_OUT"
printf 'https://auth.openai.com/codex/device\n   WXYZ-9876\n'
"#,
    );
    let fd_out = fake.path("FD_OUT");
    let env = fake.env(&[
        ("STRAY", &stray.to_string()),
        ("FD_OUT", fd_out.to_str().unwrap()),
    ]);
    let mut sign_in = start(
        config(),
        SignInProvider::Codex,
        None,
        &login,
        &env,
        &fake.root(),
    );
    let finished = poll_until_finished(&mut sign_in);
    // SAFETY: the copy made above, closed once.
    unsafe { libc::close(stray) };
    assert_eq!(finished, SignInState::Exited { success: true });
    assert_eq!(wait_for_file(&fd_out), "closed\n");
}
