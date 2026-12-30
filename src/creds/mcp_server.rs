//! `atem mcp-server NAME` (designs/credentials.md "MCP servers"), hidden:
//! what an agent that Atem started runs for a server that is a program. It
//! looks the server up from the session it is in, as every read does, and
//! becomes the program: the server's `env` in that program's environment
//! alone, stdin, stdout, stderr, the signals and the exit code the
//! program's own. The agent's settings hold the server's name only.
//!
//! What stops it goes to stderr with an exit code of its own, as `atem cred
//! get`'s; stdout carries the server's messages and nothing of Atem's.
use std::convert::Infallible;
use std::os::unix::process::CommandExt;

use atem_client::credentials::mcp;

use super::Exit;
use super::cmd::{AskUnlock, Lookups};
use super::place::Told;
use super::read::{Failure, Take};
use crate::memory::cred_keys::OpenedContent;
use crate::runtime::worker_creds;

/// Becomes the program of the MCP server `name`; returns only what stopped
/// it.
pub async fn run(name: String) -> anyhow::Result<()> {
    worker_creds::harden();
    match become_program(&name).await {
        Ok(never) => match never {},
        Err(failure) => Err(Exit::of("atem mcp-server", &failure).into()),
    }
}

fn refused(detail: String) -> Failure {
    Failure::new(1, "mcp_server", detail)
}

async fn become_program(name: &str) -> Result<Infallible, Failure> {
    let lookups = Lookups::default();
    // Nothing is read for a caller in no session.
    if !lookups.of_a_session().await? {
        let who = "only an agent that Atem started gets an MCP server";
        return Err(refused(who.into()));
    }
    let word = format!("{}:{name}", mcp::SERVICE);
    let words = vec![word.clone()];
    let found = lookups
        .read(
            words,
            &Told::default(),
            AskUnlock::Never,
            move |reader, order, defaults| reader.find(order, &word, defaults, &Take::Server),
        )
        .await?;
    let name = found.reference.as_str();
    let OpenedContent::Server(server) = &found.content else {
        return Err(refused(format!("{name} is no MCP server")));
    };
    if server.off() {
        return Err(refused(format!("{name} isn't ticked any more")));
    }
    let Some(program) = server.command() else {
        return Err(refused(format!("{name} has an address and no program")));
    };
    let env = server.env();
    let env = env.iter().map(|(var, value)| (var, value.as_str()));
    let mut command = std::process::Command::new(program);
    let error = command.args(server.args()).envs(env).exec();
    Err(refused(format!("{program}: {error}")))
}
