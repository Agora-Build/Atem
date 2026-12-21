#[cfg(test)]
use crate::pty_session;
#[cfg(test)]
use anyhow::Result;
use std::ffi::OsString;
#[cfg(test)]
pub type CodexSession = pty_session::PtySession;

#[derive(Clone, Debug)]
pub struct CodexClient {
    binary: String,
    extra_args: Vec<String>,
}

impl CodexClient {
    /// From Atem's own environment (`CODEX_CLI_BIN`, `CODEX_CLI_ARGS`).
    pub fn new() -> Self {
        Self::from_vars(|name| std::env::var(name).ok())
    }

    /// From a launch environment instead of Atem's own.
    pub fn from_env(env: &[(OsString, OsString)]) -> Self {
        Self::from_vars(|name| {
            env.iter()
                .rev()
                .find(|(key, _)| key == name)
                .and_then(|(_, value)| value.to_str().map(str::to_string))
        })
    }

    fn from_vars(var: impl Fn(&str) -> Option<String>) -> Self {
        let binary = var("CODEX_CLI_BIN").unwrap_or_else(|| "codex".to_string());
        let extra_args = var("CODEX_CLI_ARGS")
            .map(|raw| raw.split_whitespace().map(|s| s.to_string()).collect())
            .unwrap_or_default();
        Self { binary, extra_args }
    }

    #[cfg(test)]
    pub async fn start_session(&self) -> Result<CodexSession> {
        pty_session::spawn(&self.binary, &self.extra_args)
    }

    pub fn binary(&self) -> &str {
        &self.binary
    }

    /// The arguments every spawn gets first (`CODEX_CLI_ARGS`, then appended ones).
    pub fn launch_args(&self) -> &[String] {
        &self.extra_args
    }
}

/// The display name of Atem's model provider: never "OpenAI", which Codex
/// reads as its built-in provider's (remote compaction, image generation,
/// standalone search).
pub const PROXY_PROVIDER_NAME: &str = "Atem key proxy";

/// A fresh id for Atem's model provider: `atem_` and 16 lowercase hex
/// digits from the OS's random source (no dot: Codex splits `-c` keys on
/// dots), new for every launch, so no configuration layer can name it.
pub fn proxy_provider_id() -> String {
    use rand::RngCore;
    let mut bytes = [0u8; 8];
    rand::rngs::OsRng.fill_bytes(&mut bytes);
    let hex: String = bytes.iter().map(|b| format!("{b:02x}")).collect();
    format!("atem_{hex}")
}

/// The arguments a `credentials` launch puts after every other one
/// (designs/agent-auth.md §2; research on Codex 0.173): `--no-daemon`
/// (unless `args` hold it already: Codex refuses a flag given twice), so
/// the TUI never attaches to a shared background server with its own
/// environment and configuration; then, last, a model provider of Atem's
/// own (`id`, [`proxy_provider_id`]) chosen with `-c model_provider` and
/// defined whole by `-c`: its `base_url` the key proxy's
/// (`http://127.0.0.1:<port>/v1`, Codex posting to `/responses` under it),
/// its token in `env_key`'s variable (sent as `Authorization: Bearer`,
/// ahead of any stored login, and an error when missing: no fallback),
/// `wire_api = "responses"`, `requires_openai_auth = false` (the stored
/// login is never asked for the model's requests) and
/// `supports_websockets = false` (HTTP streams only). Each value is a TOML
/// string or boolean, as `-c` reads one. Never `forced_login_method` (on a
/// mismatch Codex deletes the user's stored login).
pub fn proxy_provider_args(
    args: &[String],
    id: &str,
    base_url: &str,
    env_key: &str,
) -> Vec<String> {
    let mut out = Vec::new();
    if !args.iter().any(|a| a == "--no-daemon") {
        out.push("--no-daemon".to_string());
    }
    let key = |field: &str| format!("model_providers.{id}.{field}");
    for setting in [
        format!("model_provider=\"{id}\""),
        format!("{}=\"{PROXY_PROVIDER_NAME}\"", key("name")),
        format!("{}=\"{base_url}\"", key("base_url")),
        format!("{}=\"{env_key}\"", key("env_key")),
        format!("{}=\"responses\"", key("wire_api")),
        format!("{}=false", key("requires_openai_auth")),
        format!("{}=false", key("supports_websockets")),
    ] {
        out.push("-c".to_string());
        out.push(setting);
    }
    out
}

#[cfg(test)]
mod tests {
    use super::*;

    #[test]
    fn client_struct_holds_binary_and_args() {
        let client = CodexClient {
            binary: "my-codex".to_string(),
            extra_args: vec!["-n".to_string(), "hello".to_string()],
        };
        assert_eq!(client.binary, "my-codex");
        assert_eq!(client.extra_args, vec!["-n", "hello"]);
    }

    #[test]
    fn a_launch_environment_sets_binary_and_default_arguments() {
        let env = [
            (
                OsString::from("CODEX_CLI_BIN"),
                OsString::from("/opt/agent"),
            ),
            (
                OsString::from("CODEX_CLI_ARGS"),
                OsString::from(" --a  --b "),
            ),
        ];
        let client = CodexClient::from_env(&env);
        assert_eq!(client.binary(), "/opt/agent");
        assert_eq!(client.launch_args(), ["--a", "--b"]);
        let client = CodexClient::from_env(&[]);
        assert_eq!(client.binary(), "codex");
        assert!(client.launch_args().is_empty());
    }

    /// Atem's provider, last, exactly as Codex's `-c` reads it: TOML
    /// strings and booleans, the key path split on dots.
    #[test]
    fn a_credentials_launch_names_its_own_provider_last() {
        let id = proxy_provider_id();
        assert!(id.starts_with("atem_") && id.len() == 21, "{id}");
        assert!(
            id[5..]
                .bytes()
                .all(|b| b.is_ascii_hexdigit() && !b.is_ascii_uppercase())
        );
        assert_ne!(id, proxy_provider_id(), "a fresh id per launch");
        let args = proxy_provider_args(
            &["-m".into(), "gpt-5".into()],
            "atem_0123456789abcdef",
            "http://127.0.0.1:4242/v1",
            "ATEM_CODEX_PROXY_TOKEN",
        );
        assert_eq!(
            args,
            [
                "--no-daemon",
                "-c",
                r#"model_provider="atem_0123456789abcdef""#,
                "-c",
                r#"model_providers.atem_0123456789abcdef.name="Atem key proxy""#,
                "-c",
                r#"model_providers.atem_0123456789abcdef.base_url="http://127.0.0.1:4242/v1""#,
                "-c",
                r#"model_providers.atem_0123456789abcdef.env_key="ATEM_CODEX_PROXY_TOKEN""#,
                "-c",
                r#"model_providers.atem_0123456789abcdef.wire_api="responses""#,
                "-c",
                "model_providers.atem_0123456789abcdef.requires_openai_auth=false",
                "-c",
                "model_providers.atem_0123456789abcdef.supports_websockets=false",
            ]
        );
        // Each value as TOML reads it.
        for pair in args.iter().skip(2).step_by(2) {
            let (_, value) = pair.split_once('=').unwrap();
            let parsed: toml::Table = toml::from_str(&format!("v = {value}")).unwrap();
            assert!(parsed["v"].is_str() || parsed["v"].is_bool(), "{pair}");
        }
        // `--no-daemon` once: Codex refuses a flag given twice.
        let again = proxy_provider_args(&["--no-daemon".into()], "atem_x", "b", "E");
        assert!(!again.contains(&"--no-daemon".to_string()));
        assert!(!args.iter().any(|a| a.contains("forced_login_method")));
    }

    #[test]
    fn client_default_binary_is_codex() {
        let client = CodexClient::new();
        assert!(!client.binary.is_empty());
    }

    #[tokio::test]
    async fn session_with_echo_produces_output() {
        let client = CodexClient {
            binary: "echo".to_string(),
            extra_args: vec!["hello from codex pty".to_string()],
        };
        let mut session = client.start_session().await.unwrap();

        let mut combined = String::new();
        let deadline = tokio::time::Instant::now() + tokio::time::Duration::from_secs(5);
        loop {
            match tokio::time::timeout_at(deadline, session.receiver.recv()).await {
                Ok(Some(pty_session::PtyEvent::Output(chunk))) => {
                    combined.push_str(&String::from_utf8_lossy(&chunk))
                }
                Ok(Some(_)) => {}
                _ => break,
            }
        }
        assert!(
            combined.contains("hello from codex pty"),
            "expected echo output in: {}",
            combined
        );
    }

    #[tokio::test]
    async fn session_with_cat_receives_sent_input() {
        let client = CodexClient {
            binary: "cat".to_string(),
            extra_args: vec![],
        };
        let mut session = client.start_session().await.unwrap();

        session.sender.respond(b"codex_ping\n".to_vec()).unwrap();

        let mut combined = String::new();
        let deadline = tokio::time::Instant::now() + tokio::time::Duration::from_secs(5);
        loop {
            match tokio::time::timeout_at(deadline, session.receiver.recv()).await {
                Ok(Some(pty_session::PtyEvent::Output(chunk))) => {
                    combined.push_str(&String::from_utf8_lossy(&chunk));
                    if combined.contains("codex_ping") {
                        break;
                    }
                }
                _ => break,
            }
        }
        assert!(
            combined.contains("codex_ping"),
            "expected 'codex_ping' in output: {}",
            combined
        );
    }

    #[tokio::test]
    async fn session_reports_exit_on_process_end() {
        let client = CodexClient {
            binary: "true".to_string(),
            extra_args: vec![],
        };
        let mut session = client.start_session().await.unwrap();

        let deadline = tokio::time::Instant::now() + tokio::time::Duration::from_secs(5);
        loop {
            match tokio::time::timeout_at(deadline, session.receiver.recv()).await {
                Ok(Some(pty_session::PtyEvent::Exit(status))) => {
                    assert!(status.contains("0") || status.contains("Success"));
                    break;
                }
                Ok(Some(_)) => {}
                other => panic!("expected a typed exit event: {other:?}"),
            }
        }
    }

    #[tokio::test]
    async fn resize_handle_works() {
        let client = CodexClient {
            binary: "cat".to_string(),
            extra_args: vec![],
        };
        let session = client.start_session().await.unwrap();
        let result = session.resize_handle.resize(50, 100);
        assert!(result.is_ok(), "resize failed: {:?}", result.err());
    }

    #[tokio::test]
    async fn nonexistent_binary_fails() {
        let client = CodexClient {
            binary: "/nonexistent/binary/xyz_12345".to_string(),
            extra_args: vec![],
        };
        let result = client.start_session().await;
        assert!(result.is_err());
    }
}
