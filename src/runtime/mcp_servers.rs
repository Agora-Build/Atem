//! The account's MCP servers in a session (designs/credentials.md "MCP
//! servers"). The runtime looks them up right before a launch's spawn
//! ([`look_up`]) and hands them to the session's worker in `start`, nowhere
//! else. The worker gives them to its agent for that session only
//! ([`Servers`]), beside the servers the user has in the agent's own files:
//!
//! - one over HTTP that needs no secret by its own address; one that needs
//!   one by a key proxy of its own in the worker (`key_proxy::Api::Mcp`) and
//!   that proxy's token, both gone when the agent ends;
//! - a program as `atem mcp-server <name>` (`creds::mcp_server`), which
//!   takes the program's environment itself: the worker never has it.
//!
//! Claude Code takes them from a private file (`--mcp-config`), Codex from
//! `-c mcp_servers.…` and, for a token, its environment. The names of a
//! session's servers may stand on a command line and in a log, their
//! secrets on none.
use std::collections::BTreeMap;
use std::ffi::OsString;
use std::path::{Path, PathBuf};
use std::sync::Arc;

use atem_client::credentials::mcp;
use serde_json::json;

use super::agent_auth;
use super::cred_launch::{CredResolver, Resolver};
use super::key_proxy::{self, Api, Held, KeyHeader, KeyProxy, MCP_PATH, UpstreamKey};
use super::protocol::LaunchEnv;
use super::session_group::Place;
use super::worker_creds;
use super::worker_protocol::McpServer;
use crate::creds::cmd::message;
use crate::creds::read::Server;
use crate::memory::cred_keys::ServerMembers;
use crate::session::Provider;

/// How Codex's variables with the proxies' tokens begin; a number follows.
/// `CODEX_` for the reason of [`key_proxy::CODEX_TOKEN_ENV`].
const CODEX_TOKEN_ENV: &str = "CODEX_ATEM_MCP_TOKEN_";

/// Where a company sets Claude Code's MCP servers for a whole computer: with
/// this file there it takes none at its start.
const CLAUDE_MANAGED: &str = if cfg!(target_os = "macos") {
    "/Library/Application Support/ClaudeCode/managed-mcp.json"
} else {
    "/etc/claude-code/managed-mcp.json"
};

/// What a launch's lookup found.
#[derive(Debug, Default)]
pub struct LookedUp {
    pub servers: Vec<McpServer>,
    /// A line for each server that is left out, saying why.
    pub left_out: Vec<String>,
}

impl LookedUp {
    /// What of it an agent of `provider`'s takes: Claude Code none where the
    /// file `managed` ([`CLAUDE_MANAGED`]) is.
    fn taken_by(self, provider: Provider, managed: &Path) -> Self {
        let none = self.servers.is_empty() && self.left_out.is_empty();
        if none || provider != Provider::Claude || !managed.exists() {
            return self;
        }
        let why = "MCP servers were left out: a company manages Claude Code's on this computer (managed-mcp.json)";
        Self {
            servers: Vec::new(),
            left_out: vec![why.to_owned()],
        }
    }
}

/// The MCP servers of a launch from `place` with the environment `env`.
/// Nothing of it stops the launch. Blocking, for at most
/// `creds::cmd::SERVERS_WAIT`.
pub fn look_up(
    resolver: &dyn CredResolver,
    place: &Result<Place, String>,
    env: &LaunchEnv,
) -> LookedUp {
    let mut found = LookedUp::default();
    for Server { reference, members } in resolver.servers(place) {
        let name = mcp::server_name(&reference).unwrap_or_default();
        let given = members.map_err(|failure| match failure.exit {
            4 => "this host is locked".to_owned(),
            _ => message(&failure),
        });
        match given.and_then(|members| given_to_agent(name, members, env)) {
            Ok(server) => found.servers.extend(server),
            Err(why) => found.left_out.push(left_out(name, &why)),
        }
    }
    found
}

/// [`look_up`] off the async threads, for an agent of `provider`'s.
pub async fn for_launch(
    resolver: Resolver,
    place: Result<Place, String>,
    provider: Provider,
    env: &LaunchEnv,
) -> LookedUp {
    let env = env.clone();
    tokio::task::spawn_blocking(move || look_up(resolver.as_ref(), &place, &env))
        .await
        .unwrap_or_default()
        .taken_by(provider, Path::new(CLAUDE_MANAGED))
}

/// The line that says why the server `name` is left out.
fn left_out(name: &str, why: &str) -> String {
    let line = format!("MCP server {name} was left out: {why}");
    crate::creds::station::plain(&line, 400)
}

/// The server `name` as the worker gets it: none when it isn't ticked. A
/// program's environment stays out of it.
fn given_to_agent(
    name: &str,
    members: ServerMembers,
    env: &LaunchEnv,
) -> Result<Option<McpServer>, String> {
    if members.off() {
        return Ok(None);
    }
    if let Some(program) = members.command()
        && agent_auth::program(env, program).is_none()
    {
        return Err(format!("{program} isn't installed here"));
    }
    Ok(Some(McpServer {
        name: name.to_owned(),
        url: members.url().map(str::to_owned),
        headers: members.headers(),
        query: members.query().cloned(),
    }))
}

/// One server as its agent is told of it.
enum Entry {
    /// An address, and the token its proxy asks for.
    Url(String, Option<String>),
    /// The name of the server `atem mcp-server` starts.
    Program(String),
}

/// The MCP servers a session's agent has. Its proxies, and the file with
/// their tokens, are gone once it is dropped.
#[derive(Default)]
pub struct Servers {
    /// By the name the agent sees.
    entries: BTreeMap<String, Entry>,
    _proxies: Vec<KeyProxy>,
    /// Claude Code's.
    file: Option<PathBuf>,
}

impl Drop for Servers {
    fn drop(&mut self) {
        if let Some(file) = &self.file {
            let _ = std::fs::remove_file(file);
        }
    }
}

impl Servers {
    /// Starts the proxies `servers` need; also a line for each server left
    /// out because its proxy didn't start.
    pub async fn start(servers: Vec<McpServer>) -> (Self, Vec<String>) {
        let mut started = Self::default();
        let mut missing = Vec::new();
        for server in servers {
            let McpServer {
                name,
                url,
                headers,
                query,
            } = server;
            let entry = match url {
                None => Entry::Program(name.clone()),
                Some(url) if headers.is_empty() && query.is_none() => Entry::Url(url, None),
                Some(base_url) => {
                    let header = KeyHeader::Mcp { headers, query };
                    match proxy(UpstreamKey { base_url, header }).await {
                        Ok(proxy) => {
                            let url = format!("http://127.0.0.1:{}{MCP_PATH}", proxy.port());
                            let token = proxy.token().to_owned();
                            started._proxies.push(proxy);
                            Entry::Url(url, Some(token))
                        }
                        Err(error) => {
                            missing.push(left_out(&name, &format!("{error:#}")));
                            continue;
                        }
                    }
                }
            };
            started.entries.insert(mcp::agent_name(&name), entry);
        }
        (started, missing)
    }

    /// The agent's environment: no HTTP proxy of the host's sits before a
    /// key proxy, and Codex finds the tokens in it.
    pub fn env(
        &self,
        provider: Provider,
        env: Option<Vec<(OsString, OsString)>>,
    ) -> Option<Vec<(OsString, OsString)>> {
        if self._proxies.is_empty() {
            return env;
        }
        let env = env.unwrap_or_else(|| std::env::vars_os().collect());
        let mut vars = worker_creds::to_loopback(env);
        if provider == Provider::Codex {
            for (i, entry) in self.entries.values().enumerate() {
                if let Entry::Url(_, Some(token)) = entry {
                    let var = OsString::from(token_var(i));
                    vars.retain(|(name, _)| *name != var);
                    vars.push((var, token.into()));
                }
            }
        }
        Some(vars)
    }

    /// The agent's arguments: `args` with what tells it of the servers.
    /// `atem` is this program, `file` where Claude Code's settings go.
    pub fn args(
        &mut self,
        provider: Provider,
        args: Vec<String>,
        atem: &Path,
        file: PathBuf,
    ) -> anyhow::Result<Vec<String>> {
        if self.entries.is_empty() {
            return Ok(args);
        }
        let atem = atem
            .to_str()
            .ok_or_else(|| anyhow::anyhow!("Atem's own path isn't UTF-8"))?;
        Ok(match provider {
            Provider::Claude => {
                let settings = self.claude_settings(atem);
                self.file = Some(file.clone());
                crate::memory::crypto::write_private(&file, settings.to_string().as_bytes())?;
                // One argument: the option takes every one after it that
                // doesn't begin with a dash.
                [vec![format!("--mcp-config={}", file.display())], args].concat()
            }
            // Last, as a `credentials` session's model provider.
            Provider::Codex => [args, self.codex_args(atem)].concat(),
        })
    }

    /// Claude Code's `--mcp-config` file.
    fn claude_settings(&self, atem: &str) -> serde_json::Value {
        let server = |entry: &Entry| match entry {
            Entry::Url(url, None) => json!({"type": "http", "url": url}),
            Entry::Url(url, Some(token)) => json!({
                "type": "http",
                "url": url,
                "headers": {"Authorization": format!("Bearer {token}")},
            }),
            Entry::Program(name) => json!({
                "type": "stdio",
                "command": atem,
                "args": program_args(name),
            }),
        };
        let servers = self.entries.iter();
        let servers: serde_json::Map<_, _> = servers
            .map(|(name, entry)| (name.clone(), server(entry)))
            .collect();
        json!({"mcpServers": servers})
    }

    /// Codex's overrides, each value as TOML, and nothing else: every
    /// subcommand takes them, and with one Codex doesn't use its shared
    /// background server, which would start the programs outside the session.
    fn codex_args(&self, atem: &str) -> Vec<String> {
        let mut out = Vec::new();
        for (i, (name, entry)) in self.entries.iter().enumerate() {
            let mut set = |key: &str, value: toml::Value| {
                out.push("-c".to_owned());
                out.push(format!("mcp_servers.{name}.{key}={value}"));
            };
            match entry {
                Entry::Url(url, token) => {
                    set("url", url.as_str().into());
                    if token.is_some() {
                        set("bearer_token_env_var", token_var(i).into());
                    }
                }
                Entry::Program(server) => {
                    set("command", atem.into());
                    set("args", program_args(server).to_vec().into());
                    // Codex passes a program few variables it isn't told of;
                    // by this one `atem` finds another Station.
                    set("env_vars", vec!["ASTATION_RELAY_URL"].into());
                }
            }
        }
        out
    }
}

/// Codex's variable with the token of the server at `i` among them.
fn token_var(i: usize) -> String {
    format!("{CODEX_TOKEN_ENV}{}", i + 1)
}

/// `atem`'s arguments that start the program of the server `name`.
fn program_args(name: &str) -> [String; 2] {
    ["mcp-server".to_owned(), name.to_owned()]
}

/// The proxy of the one server `key` is for. What holds a secret can't be
/// read by another process of this user's.
async fn proxy(key: UpstreamKey) -> anyhow::Result<KeyProxy> {
    // The tests' worker is the test itself.
    if !cfg!(test) {
        worker_creds::harden();
    }
    worker_creds::lock_key(&key);
    let limits = worker_creds::proxy_limits(Api::Mcp, &key.base_url);
    key_proxy::start(Arc::new(Held(Arc::new(key))), limits).await
}

#[cfg(test)]
#[path = "mcp_servers_tests.rs"]
mod tests;
