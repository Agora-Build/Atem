mod ai_client;
mod app;
mod auth;
mod claude_client;
mod cli;
mod codex_client;
mod pty_open;
mod pty_session;
mod session;
mod terminal_share;
mod terminal_keys;
mod diagnostics;
mod config;
mod convo_config;
mod convo_test_server;
mod convo_wizard;
mod identity;
mod creds;
mod repl;
mod time_sync;
mod token;
mod tui;
mod vault_client;
mod memory;
mod pair_folders;
mod pair_verify;
mod pairing;
mod pairing_wire;
mod station_route;
mod machine_key;
mod machine_proof;
mod paths;
mod profile;
mod records;
mod service;
mod status;
mod version;
mod chat;
mod daemon;
mod runtime;
mod session_protocol;
#[cfg(test)]
mod test_profile;
// Agora RTM client: kept but unused for now (voice coding was removed in atem-session r6).
#[allow(dead_code)]
mod rtm_client;
mod websocket_client;
// Agent status on the Astation wire
// Shared HTTPS scaffolding
mod web_server;
// RTC test server
mod rtc_test_server;
// Static-file HTTPS server (atem serv files)
mod files_server;
// Local Agora webhook receiver + ngrok tunnel
mod webhook_server;

#[cfg(unix)]
mod log_time;

use anyhow::Result;

fn main() -> Result<()> {
    let cli_args = cli::Cli::read();
    // A detached runtime's or worker's log, and the cred agent's, get a UTC time on every line.
    #[cfg(unix)]
    if !cli_args.version
        && matches!(
            cli_args.command,
            Some(cli::Commands::CredAgent)
                | Some(cli::Commands::Worker { .. })
                | Some(cli::Commands::Runtime { command: None })
        )
    {
        log_time::install_if_log_file();
    }
    // An older Atem's profile is set aside before anything reads it.
    if cli_args.uses_profile() {
        profile::ready()?;
    }
    // The cred agent runs on its own one-thread runtime, built after it has
    // locked its memory: no worker threads to lock (designs/e2e-encryption.md,
    // "Performance", F5).
    #[cfg(unix)]
    if !cli_args.version && matches!(cli_args.command, Some(cli::Commands::CredAgent)) {
        return memory::agent_socket::cred_agent_main();
    }
    let runtime = tokio::runtime::Builder::new_multi_thread()
        .enable_all()
        .build()?;
    let screen = !cli_args.version && cli_args.command.is_none();
    let result = runtime.block_on(run(cli_args));
    if screen {
        // A read of the screen's that still waits for its answer isn't waited
        // for.
        runtime.shutdown_background();
    } else {
        drop(runtime);
    }
    // A command with exit codes of its own (`atem cred get`): its message
    // on stderr, then its code, once every handle above is dropped.
    if let Err(error) = &result
        && let Some(exit) = error.downcast_ref::<creds::Exit>()
    {
        if !exit.message.is_empty() {
            eprintln!("{}", exit.message);
        }
        std::process::exit(i32::from(exit.code));
    }
    result
}

async fn run(cli_args: cli::Cli) -> Result<()> {
    if cli_args.version {
        print!("{}", tokio::task::spawn_blocking(version::text).await?);
        return Ok(());
    }
    if let Some(command) = cli_args.command {
        cli::handle_cli_command(command).await
    } else {
        tui::run_tui().await
    }
}
