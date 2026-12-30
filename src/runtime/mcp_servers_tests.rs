//! What a launch hands its worker and what the worker tells its agent; the
//! whole way, with the runtime and an agent's program, is in
//! tests/mcp_servers_binary.rs.
use super::*;
use crate::creds::read::Failure;
use crate::memory::cred_keys::CRED_LOCKED;
use crate::runtime::cred_launch::CredRefused;
use crate::runtime::protocol::LaunchEnv;
use crate::runtime::worker_protocol::WireCredential;
use atem_client::credentials::Reference;
use std::os::unix::fs::PermissionsExt;
use zeroize::Zeroizing;

const SECRET: &str = "dummy-mcp-secret-0001";
const URL: &str = "https://mcp.example.com/mcp";

/// Answers with these servers, by name.
struct Has(Vec<(&'static str, Result<ServerMembers, Failure>)>);

impl CredResolver for Has {
    fn resolve(
        &self,
        _: Provider,
        _: &Place,
        _: &mut crate::creds::read::KeptRows,
    ) -> Result<WireCredential, CredRefused> {
        unreachable!("no key is asked for")
    }

    fn values(
        &self,
        _: &Place,
        _: &BTreeMap<String, String>,
    ) -> Result<BTreeMap<String, Zeroizing<String>>, CredRefused> {
        unreachable!("no value is asked for")
    }

    fn servers(&self, _: &Result<Place, String>) -> Vec<Server> {
        let server = |(name, members): &(&str, Result<ServerMembers, Failure>)| Server {
            reference: Reference::parse(&format!("MCP:{name}")).unwrap(),
            members: members.clone(),
        };
        self.0.iter().map(server).collect()
    }
}

fn members(public: &[(&str, &str)], secret: &[(&str, &str)]) -> ServerMembers {
    let public = public.iter().map(|(k, v)| (k.to_string(), v.to_string()));
    let secret = secret
        .iter()
        .map(|(k, v)| (k.to_string(), v.to_string().into()));
    ServerMembers {
        public: public.collect(),
        secret: secret.collect(),
    }
}

/// A launch's environment whose `PATH` has the program `npx`.
fn with_npx(dir: &Path) -> LaunchEnv {
    let npx = dir.join("npx");
    std::fs::write(&npx, "#!/bin/sh\n").unwrap();
    std::fs::set_permissions(&npx, std::fs::Permissions::from_mode(0o755)).unwrap();
    LaunchEnv(vec![("PATH".into(), dir.to_str().unwrap().into())])
}

#[test]
fn a_launch_gets_the_servers_that_can_be_given() {
    let dir = tempfile::tempdir().unwrap();
    let headers = format!(r#"{{"Authorization":"Bearer {SECRET}"}}"#);
    let env = format!(r#"{{"TOKEN":"{SECRET}"}}"#);
    let has = Has(vec![
        (
            "GitHub Copilot",
            Ok(members(&[("url", URL)], &[("headers", &headers)])),
        ),
        (
            "Files",
            Ok(members(
                &[("command", "npx"), ("args", r#"["-y"]"#)],
                &[("env", &env)],
            )),
        ),
        ("Off", Ok(members(&[("url", URL), ("off", "1")], &[]))),
        ("Gone", Ok(members(&[("command", "not-here")], &[]))),
        ("Shut", Err(Failure::new(4, CRED_LOCKED, "unlock it"))),
    ]);
    let found = look_up(&has, &Ok(Place::default()), &with_npx(dir.path()));
    let copilot = McpServer {
        name: "GitHub Copilot".into(),
        url: Some(URL.into()),
        headers: [(
            "Authorization".to_string(),
            format!("Bearer {SECRET}").into(),
        )]
        .into(),
        query: None,
    };
    // A program's name alone: `atem mcp-server` reads the rest.
    let files = McpServer {
        name: "Files".into(),
        url: None,
        headers: BTreeMap::new(),
        query: None,
    };
    assert_eq!(found.servers, [copilot, files]);
    assert_eq!(
        found.left_out,
        [
            "MCP server Gone was left out: not-here isn't installed here",
            "MCP server Shut was left out: this host is locked",
        ]
    );
    assert!(!format!("{found:?}").contains(SECRET), "{found:?}");
}

/// Where a company manages Claude Code's servers, it takes none of ours: one
/// line says so, whatever was found. Codex isn't held to that file.
#[test]
fn a_managed_claude_code_gets_none() {
    let dir = tempfile::tempdir().unwrap();
    let (there, absent) = (dir.path().join("managed-mcp.json"), dir.path().join("no"));
    std::fs::write(&there, "{}").unwrap();
    let found = |managed: &Path, provider| {
        let docs = McpServer {
            name: "Docs".into(),
            url: Some(URL.into()),
            headers: BTreeMap::new(),
            query: None,
        };
        let found = LookedUp {
            servers: vec![docs],
            left_out: vec!["MCP server Gone was left out: why".into()],
        };
        let found = found.taken_by(provider, managed);
        (found.servers.len(), found.left_out)
    };
    let (servers, said) = found(&there, Provider::Claude);
    let line = "MCP servers were left out: a company manages Claude Code's on this computer (managed-mcp.json)";
    assert_eq!((servers, said), (0, vec![line.to_string()]));
    for (managed, provider) in [(&there, Provider::Codex), (&absent, Provider::Claude)] {
        let (servers, said) = found(managed, provider);
        assert_eq!((servers, said.len()), (1, 1));
        assert!(said[0].contains("Gone"), "{said:?}");
    }
    // An account without servers has nothing to say.
    let none = LookedUp::default().taken_by(Provider::Claude, &there);
    assert!(none.left_out.is_empty());
}

/// One of each kind: with headers, with nothing secret, a program.
async fn three() -> Servers {
    let server = |name: &str, url: Option<&str>| McpServer {
        name: name.into(),
        url: url.map(str::to_owned),
        headers: BTreeMap::new(),
        query: None,
    };
    let copilot = McpServer {
        headers: [("X-Key".to_string(), SECRET.to_string().into())].into(),
        ..server("GitHub Copilot", Some(URL))
    };
    let docs = server("Docs", Some("https://docs.example.com/mcp"));
    let (servers, missing) = Servers::start(vec![copilot, docs, server("My Files", None)]).await;
    assert!(missing.is_empty(), "{missing:?}");
    servers
}

/// The port and the token of the one proxy.
fn proxy_of(servers: &Servers) -> (u16, String) {
    let proxy = &servers._proxies[0];
    (proxy.port(), proxy.token().to_string())
}

#[tokio::test]
async fn claude_code_takes_them_from_a_private_file() {
    let dir = tempfile::tempdir().unwrap();
    let file = dir.path().join("ses-x.mcp");
    let mut servers = three().await;
    let (port, token) = proxy_of(&servers);

    let env = Some(vec![("PATH".into(), "/bin".into())]);
    let env = servers.env(Provider::Claude, env).unwrap();
    let named = |name: &str| env.iter().find(|(var, _)| var == name).map(|(_, v)| v);
    assert!(
        named("NO_PROXY").is_some(),
        "no proxy of the host's between"
    );
    assert!(!format!("{env:?}").contains(&token), "{env:?}");

    let args = vec!["--resume".to_string(), "x".into()];
    let atem = Path::new("/opt/a b/atem");
    let args = servers.args(Provider::Claude, args, atem, file.clone());
    let told = format!("--mcp-config={}", file.display());
    assert_eq!(args.unwrap(), [told.as_str(), "--resume", "x"]);

    let mode = std::fs::metadata(&file).unwrap().permissions().mode();
    assert_eq!(mode & 0o777, 0o600);
    let text = std::fs::read_to_string(&file).unwrap();
    assert!(!text.contains(SECRET), "{text}");
    let settings: serde_json::Value = serde_json::from_str(&text).unwrap();
    let expected = json!({"mcpServers": {
        "atem_github_copilot": {
            "type": "http",
            "url": format!("http://127.0.0.1:{port}/mcp"),
            "headers": {"Authorization": format!("Bearer {token}")},
        },
        "atem_docs": {"type": "http", "url": "https://docs.example.com/mcp"},
        "atem_my_files": {
            "type": "stdio",
            "command": "/opt/a b/atem",
            "args": ["mcp-server", "My Files"],
        },
    }});
    assert_eq!(settings, expected);

    // With its agent the file is gone, and its proxies listen no more.
    drop(servers);
    assert!(!file.exists());
    tokio::time::timeout(std::time::Duration::from_secs(5), async {
        while tokio::net::TcpStream::connect(("127.0.0.1", port))
            .await
            .is_ok()
        {
            tokio::time::sleep(std::time::Duration::from_millis(10)).await;
        }
    })
    .await
    .expect("the proxy still listens");
}

#[tokio::test]
async fn codex_takes_them_from_its_arguments() {
    let dir = tempfile::tempdir().unwrap();
    let file = dir.path().join("ses-x.mcp");
    let mut servers = three().await;
    let (port, token) = proxy_of(&servers);

    // One left from an outer session is replaced.
    let env = Some(vec![("CODEX_ATEM_MCP_TOKEN_2".into(), "old".into())]);
    let env = servers.env(Provider::Codex, env).unwrap();
    let tokens: Vec<_> = (env.iter())
        .filter(|(name, _)| name.to_str().unwrap().starts_with(CODEX_TOKEN_ENV))
        .collect();
    let var = OsString::from("CODEX_ATEM_MCP_TOKEN_2");
    assert_eq!(tokens, [&(var, token.clone().into())]);

    let atem = Path::new("/opt/a \"b\"/atem");
    let given = vec!["resume".to_string(), "x".into()];
    let args = servers.args(Provider::Codex, given, atem, file.clone());
    let args = args.unwrap();
    let url = format!("mcp_servers.atem_github_copilot.url=\"http://127.0.0.1:{port}/mcp\"");
    let expected = [
        "resume",
        "x",
        "-c",
        "mcp_servers.atem_docs.url=\"https://docs.example.com/mcp\"",
        "-c",
        &url,
        "-c",
        "mcp_servers.atem_github_copilot.bearer_token_env_var=\"CODEX_ATEM_MCP_TOKEN_2\"",
        "-c",
        "mcp_servers.atem_my_files.command='/opt/a \"b\"/atem'",
        "-c",
        "mcp_servers.atem_my_files.args=[\"mcp-server\", \"My Files\"]",
        "-c",
        "mcp_servers.atem_my_files.env_vars=[\"ASTATION_RELAY_URL\"]",
    ];
    assert_eq!(args, expected);
    assert!(!args.concat().contains(&token));
    assert!(!file.exists(), "Codex needs none");

    // As Codex reads each override: a TOML value.
    let overrides = args.iter().filter(|arg| arg.starts_with("mcp_servers."));
    let whole: String = overrides.map(|set| format!("{set}\n")).collect();
    let read: toml::Value = toml::from_str(&whole).unwrap();
    let files = &read["mcp_servers"]["atem_my_files"];
    assert_eq!(files["command"].as_str(), atem.to_str());

    // A subcommand, which takes fewer options, gets the same `-c` pairs and
    // nothing else.
    for subcommand in [&["exec", "say hi"][..], &["review"], &["mcp", "list"]] {
        let given: Vec<String> = subcommand.iter().map(|arg| arg.to_string()).collect();
        let args = servers.args(Provider::Codex, given, atem, file.clone());
        let args = args.unwrap();
        let (kept, told) = args.split_at(subcommand.len());
        assert_eq!(kept, subcommand);
        assert_eq!(told, &expected[2..]);
        let mut pairs = told.chunks(2);
        assert!(pairs.all(|pair| pair[0] == "-c" && pair[1].starts_with("mcp_servers.atem_")));
    }
}

#[tokio::test]
async fn a_session_without_servers_starts_as_before() {
    let dir = tempfile::tempdir().unwrap();
    for provider in [Provider::Claude, Provider::Codex] {
        let file = dir.path().join("none");
        let (mut servers, _) = Servers::start(Vec::new()).await;
        assert_eq!(servers.env(provider, None), None);
        let given = vec!["x".to_string()];
        let args = servers.args(
            provider,
            given.clone(),
            Path::new("/opt/atem"),
            file.clone(),
        );
        assert_eq!(args.unwrap(), given);
        assert!(!file.exists());
    }
}
