pub mod hosted;
pub mod op_route;
mod reauth;
mod relay_only;
pub(crate) mod retry;
mod station_route;
pub mod suspension;
#[cfg(test)]
mod session_tests;

use anyhow::Result;
use crossterm::{
    execute,
    terminal::{
        EnterAlternateScreen, LeaveAlternateScreen, disable_raw_mode,
        enable_raw_mode,
    },
};
use std::{
    io,
    process::Command,
    time::Instant,
};
use tokio::time::Duration;

use crate::agora_api::{BffProject, format_projects};
use crate::config::AtemConfig;
use crate::runtime::protocol::SessionSummary;
use crate::websocket_client::{AstationClient, AstationMessage};

/// Why the connect loop tried nothing: the pairing record can't be read.
pub const PAIRING_UNREADABLE: &str = "the pairing record can't be read; not connecting to Astation (neither locally nor through the relay). Restore it from a backup, or run `atem unpair`, then `atem pair`";

/// The close code ("try again later") the Station closes a just-verified
/// host's socket with, so it reconnects and proves its route under the new
/// device list (Astation PR #81).
pub const REPROOF_CLOSE: u16 = 1013;

/// Legacy ID-only notifications cannot authenticate a task sender or transfer files.
pub const MARK_UPGRADE_REQUIRED: &str =
    "Chisel/mark requires message_publish with a mark payload and uploaded screenshot; upgrade the Astation/Chisel sender";

#[derive(Debug, Clone)]
pub enum AppMode {
    MainMenu,
    TokenGeneration,
    CommandExecution,
    AgentPanel,
}

/// Actions available in the main menu. Agent entries launch and attach
/// sessions through `atem runtime`, which owns them and the Astation link.
#[derive(Debug, Clone, Copy, PartialEq, Eq)]
pub enum MenuAction {
    ListProjects,
    LaunchClaude,
    LaunchCodex,
    ExecuteShell,
    AgentPanel,
    Help,
    Exit,
}

/// Whether this runtime's host is paired as the link rules read it
/// ([`App::paired_host`]): a host with a device list (`device_list`: one
/// pinned, whose route proof, custody's puts and Station calls go over the
/// relay, or device-list files that exist but don't open while a pairing
/// record exists, which fail closed: a host that was paired never takes the
/// local link because its list can't be read; see
/// [`device_list_files_pair`]), or one that reads its Station's control feed
/// (`HostFeatures::controls`: opted in, or opted out with a control state
/// kept). Such a host connects only through the relay (the owner's decision
/// of 2026-12-20: Astation dropped its local Station proxy, #234
/// 7879564098; `App::set_paired_host`).
pub fn paired_host_for(
    features: crate::runtime::test_hooks::HostFeatures,
    device_list: bool,
) -> bool {
    features.controls || device_list
}

/// Whether this profile's device-list files pair the host for the link
/// rules before its list opens (the runtime's start), or where it can't
/// open one (no profile: config.toml doesn't load): any device-list file
/// while a pairing record exists. With no record they don't: the local link
/// is for pairing (`atem pair`, whose ceremony replaces them, as a pin
/// does), and nothing is paired to protect.
pub fn device_list_files_pair(pairing: &crate::paths::PairingPaths) -> bool {
    crate::session_protocol::membership::store::present(&pairing.record)
        && crate::session_protocol::membership::has_device_list_files(pairing)
}

pub struct App {
    pub last_session_refresh: Option<Instant>,
    pub mode: AppMode,
    pub selected_index: usize,
    pub main_menu_items: Vec<String>,
    pub menu_actions: Vec<MenuAction>,
    pub output_text: String,
    pub input_text: String,
    pub show_popup: bool,
    pub popup_message: String,
    pub status_message: Option<String>,
    pub astation_client: AstationClient,
    pub astation_connected: bool,
    pub astation_connected_at: Option<Instant>,
    /// Inside `atem runtime`: the relay link is routed for r9 only on a host
    /// route proof (§R9.7b), no Astation authenticated it. It carries channel
    /// envelopes and push relay messages, nothing of Astation's; held
    /// (no reconnect) until it drops, is refused, or Astation's
    /// `auth_required` makes it an authenticated link.
    pub astation_routed: bool,
    /// When the routed link was routed, or Astation last failed to
    /// authenticate it: a routed link that drops soon after either retries
    /// in 30 s, never at once (`routed_retry_at`).
    pub astation_routed_at: Option<Instant>,
    /// Counts the times the Astation link became authenticated (a connect or
    /// a re-authentication): the session host gives each one its own attachment.
    pub astation_link_gen: u64,
    /// The r9 channel layer's link generation (session-v1 R9.7a, "Scope of
    /// a handle": channels are keyed by it and their handle). It moves with
    /// every new socket's link (a connect, a routed connect, a pairing's
    /// link), never at a re-authentication over the same socket: an
    /// unchanged one keeps the link's channels, which end only when it
    /// fails (the socket closes) or comes with another host identity
    /// (`HostBridge::sync_identity`). Atem's amendment of R9.7a item 6 at
    /// Astation's request (#120 7669966860). The Station link and
    /// Astation's own traffic keep `astation_link_gen`.
    pub r9_channel_gen: u64,
    /// Reconnect after the link drops (tests turn it off: they never reach a real Astation).
    pub astation_reconnect: bool,
    /// Inside `atem runtime`: the broker's sessions and the session-family
    /// messages for its session host (see `app/hosted.rs`). `None` in the TUI,
    /// which refuses remote session, terminal and chat messages.
    pub hosted: Option<hosted::Hosted>,
    /// The host route state the broker keeps current (§R9.7b): the relay
    /// link answers the relay's `host_challenge` from it.
    pub host_route: crate::session_protocol::r9::route::RouteHandle,
    /// Host-work feature settings from runtime startup, shared with the broker.
    pub host_features: crate::runtime::test_hooks::HostFeatures,
    /// The mode runtime startup decided them by, and why (`atem status`'s
    /// `Host senders:` line keeps the start's reason).
    pub host_mode: Option<crate::runtime::host_work::HostMode>,
    /// Inside `atem runtime`, the host is paired as the link rules read it
    /// (see [`paired_host_for`]: a device list pinned, device-list files
    /// that don't open while a pairing record exists, or the control feeds
    /// on): it connects only through
    /// the relay (the owner's decision of 2026-12-20: Astation dropped its
    /// local Station proxy): the connect loop skips the local step and a
    /// local link up then is dropped (`app/relay_only.rs`). Read when a connect
    /// starts; the broker sets it again at every pass, as a list is pinned
    /// or unpinned (`HostBridge::tick`, `App::set_paired_host`).
    pub paired_host: bool,
    /// Inside `atem runtime` with no profile (config.toml doesn't load):
    /// the default profile's pairing files
    /// (`ProfilePaths::default_paths`), which the broker reads for
    /// `paired_host` (`device_list_files_pair`), so a broken config.toml
    /// never opens a paired host's local link.
    pub link_pairing: Option<crate::paths::PairingPaths>,
    /// The host became able to answer the relay's challenge (a device list
    /// pinned, a held one reconciled) while its relay link may have answered
    /// none: the link reconnects once to prove its route (§R9.7b), when no
    /// Astation operation runs (`hosted::App::route_reconnect_due`): when
    /// that happened.
    pub route_reconnect: Option<Instant>,
    /// With the control feeds on (opted in, or controls only), the host's
    /// identity changed while its link was up (a re-verify on the live link,
    /// a new trust generation, account or genesis), or, in every build, the
    /// relay link's route found another route identity at a fresh challenge
    /// (§R9.7b): that link's socket is reconnected once, so the next one is
    /// authenticated, and proves its route, under the new identity
    /// (host-work-v1 §11.4, "An identity change";
    /// `hosted::App::identity_reconnect_due`): when that happened, and the
    /// socket (`AstationClient::socket_id`).
    pub identity_reconnect: Option<(Instant, u64)>,
    /// A device verification's certificate (`deviceVerified`) went to its
    /// operation over a relay link: if that link drops (the Station closes
    /// it with 1013 so the host proves its route under the new device
    /// list), the next connect attempt (the whole attempt, its local step
    /// too) waits until the operation ended and, when it ended ok, until the
    /// broker's next pass read the list it pinned, so the new link proves
    /// its route with the new `host_channel_key` at the new head (§R9.7b);
    /// at most `op_route::VERIFY_HOLD`.
    pub verify_hold: Option<op_route::VerifyHold>,
    pub force_terminal_redraw: bool,
    pub show_certificates: bool,
    pub cached_projects: Vec<BffProject>,
    pub config: AtemConfig,
    pub pairing_code: Option<String>,
    /// The menu: the runtime's sessions as its last `list` gave them (the
    /// agent panel), or why it couldn't be asked.
    pub runtime_sessions: Vec<SessionSummary>,
    pub runtime_note: Option<String>,
    /// Cursor position in the AgentPanel list.
    pub agent_panel_selected: usize,
    /// Background Astation connection result channel (set up at startup).
    pub astation_connect_rx: Option<tokio::sync::oneshot::Receiver<
        Result<(crate::websocket_client::AstationClient, Option<String>)>
    >>,
    /// When to next retry the Astation connection.
    /// Uses `Instant` (monotonic clock — pauses during system sleep on both Linux and macOS),
    /// so retries only fire when the device is actively awake. No battery drain while sleeping.
    pub astation_reconnect_at: Option<Instant>,
    /// The failed connects since the last link came up, for the retry's
    /// pace (`app/retry.rs`).
    pub(crate) connect_retry: retry::ConnectRetry,
    /// Deadline of a re-authentication proof sent over the open socket that
    /// Astation has not accepted yet (see `app/reauth.rs`).
    pub astation_reauth: Option<Instant>,
    /// The running Astation operation's replies (`atem runtime`; see
    /// `app/op_route.rs`).
    pub op_route: Option<op_route::OpRoute>,
    /// Why the last background connect failed, when the saved session was
    /// the problem (shown to a pairing or unlock waiting for the link).
    pub astation_connect_error: Option<String>,
    /// The local link a paired host drops (relay only) once the Astation
    /// operation running on it ends: its link generation
    /// (`app/relay_only.rs`).
    pub relay_only_drop: Option<u64>,
    station_routing: station_route::Routing,
    /// The runtime.log lines for stationRoute messages that don't read.
    station_route_log: station_route::ParseLog,
    /// The unreadable pairing record error last logged by the connect loop
    /// (logged again only when it changes).
    pub pairing_unreadable: Option<String>,
    /// The Station's suspension of this host's service, as last read (the
    /// delegated host-work design III.5; `app/suspension.rs`): shown by
    /// `atem status`; never a trust or state change.
    pub service_suspension: Option<suspension::Suspension>,
    /// The 10 s drop of a relay or routed link a suspension came on.
    pub suspension_drop: Option<suspension::SuspensionDrop>,
    /// The Station's `service_suspended` notices read in this run.
    suspension_notices: u64,
    /// One runtime.log line per suspension text an hour.
    suspension_lines: suspension::Lines,
    /// How many times the connect loop logged it (tests).
    #[cfg(test)]
    pub pairing_unreadable_logged: usize,
}

impl App {
    pub fn new() -> Self {
        let config = crate::config::AtemConfig::load().unwrap_or_default();
        let mut app = Self {
            last_session_refresh: None,
            mode: AppMode::MainMenu,
            selected_index: 0,
            main_menu_items: Vec::new(),
            menu_actions: Vec::new(),
            output_text: String::new(),
            input_text: String::new(),
            show_popup: false,
            popup_message: String::new(),
            status_message: None,
            astation_client: AstationClient::new(),
            astation_connected: false,
            astation_connected_at: None,
            astation_routed: false,
            astation_routed_at: None,
            astation_link_gen: 0,
            r9_channel_gen: 0,
            astation_reconnect: true,
            hosted: None,
            host_route: crate::session_protocol::r9::route::new_handle(),
            host_features: Default::default(),
            host_mode: None,
            paired_host: false,
            link_pairing: None,
            route_reconnect: None,
            identity_reconnect: None,
            verify_hold: None,
            force_terminal_redraw: false,
            show_certificates: false,
            cached_projects: Vec::new(),
            config,
            pairing_code: None,
            runtime_sessions: Vec::new(),
            runtime_note: None,
            agent_panel_selected: 0,
            astation_connect_rx: None,
            astation_reconnect_at: None,
            connect_retry: retry::ConnectRetry::default(),
            astation_reauth: None,
            op_route: None,
            astation_connect_error: None,
            relay_only_drop: None,
            station_routing: station_route::Routing::default(),
            station_route_log: station_route::ParseLog::default(),
            pairing_unreadable: None,
            service_suspension: None,
            suspension_drop: None,
            suspension_notices: 0,
            suspension_lines: suspension::Lines::default(),
            #[cfg(test)]
            pairing_unreadable_logged: 0,
        };
        app.rebuild_menu();
        app
    }

    pub fn next_item(&mut self) {
        if !self.main_menu_items.is_empty() {
            self.selected_index = (self.selected_index + 1) % self.main_menu_items.len();
        }
    }

    pub fn previous_item(&mut self) {
        if !self.main_menu_items.is_empty() {
            self.selected_index = if self.selected_index == 0 {
                self.main_menu_items.len() - 1
            } else {
                self.selected_index - 1
            };
        }
    }

    /// The menu: projects, the agent entries (through the runtime), the
    /// shell, help. The agent panel lists the runtime's sessions.
    pub fn rebuild_menu(&mut self) {
        self.menu_actions.clear();
        self.main_menu_items.clear();

        self.menu_actions.push(MenuAction::ListProjects);
        self.main_menu_items.push("\u{1f4cb} List Agora Projects".to_string());

        self.menu_actions.push(MenuAction::LaunchClaude);
        self.main_menu_items.push("Launch Claude Code".into());
        self.menu_actions.push(MenuAction::LaunchCodex);
        self.main_menu_items.push("Launch Codex".into());

        self.menu_actions.push(MenuAction::AgentPanel);
        let running = self.runtime_sessions.iter().filter(|s| s.state == "running").count();
        self.main_menu_items.push(format!("\u{1f916} Agent Sessions ({running} running)"));

        self.menu_actions.push(MenuAction::ExecuteShell);
        self.main_menu_items.push("\u{1f4bb} Execute Shell Command".to_string());

        self.menu_actions.push(MenuAction::Help);
        self.main_menu_items.push("\u{2753} Help".to_string());

        self.menu_actions.push(MenuAction::Exit);
        self.main_menu_items.push("\u{1f6aa} Exit".to_string());

        // Clamp selected_index so it doesn't point past the new list
        if self.selected_index >= self.menu_actions.len() {
            self.selected_index = self.menu_actions.len().saturating_sub(1);
        }
    }

    pub async fn handle_selection(&mut self) -> Result<()> {
        self.status_message = None;
        let action = self.menu_actions.get(self.selected_index).copied();
        match action {
            Some(MenuAction::ListProjects) => {
                // List Agora Projects - Always fetch directly from Agora REST API
                self.mode = AppMode::TokenGeneration; // Reusing this mode for project listing
                self.output_text = "\u{1f4cb} Fetching Agora Projects...\n\n".to_string();

                // Fetch projects with the user's own login (`atem login`).
                let fetch_result = async {
                    let token = crate::sso_auth::valid_token(self.config.effective_sso_url()).await
                        .map_err(|e| anyhow::anyhow!("{}", e))?;
                    crate::agora_api::fetch_projects(&token, self.config.effective_bff_url()).await
                }.await;

                match fetch_result {
                    Ok(projects) => {
                        self.show_certificates = false;
                        let info = format_projects(&projects, self.show_certificates);
                        self.cached_projects = projects;
                        self.output_text = format!(
                            "Agora Projects\n\n{}",
                            info
                        );
                    }
                    Err(e) => {
                        self.cached_projects.clear();
                        self.output_text = format!(
                            "Failed to fetch Agora projects: {}\n\n\
                            Run `atem login` to authenticate via SSO.\n\n\
                            Press 'b' to go back to main menu",
                            e
                        );
                    }
                }
            }
            Some(MenuAction::LaunchClaude | MenuAction::LaunchCodex) => {
                // The TUI loop launches through the runtime (it owns the terminal).
            }
            Some(MenuAction::ExecuteShell) => {
                // Execute Shell Command
                self.mode = AppMode::CommandExecution;
                self.output_text = "\u{1f4bb} Shell Command Mode\n\n\
                    \u{1f4dd} Example commands:\n\
                    \u{2022} atem token rtc create  (generate RTC token)\n\
                    \u{2022} export API_KEY=your_key  (set environment variables)\n\
                    \u{2022} ls -la  (list files)\n\
                    \u{2022} git status  (check git status)\n\
                    \u{2022} claude  (launch Claude AI)\n\n\
                    Type your command and press Enter\n\
                    Press 'b' to go back to main menu"
                    .to_string();
                self.input_text.clear();
            }
            Some(MenuAction::AgentPanel) => {
                // Agent Panel
                self.mode = AppMode::AgentPanel;
                self.agent_panel_selected = 0;
            }
            Some(MenuAction::Help) => {
                // Help
                self.show_help_popup();
            }
            Some(MenuAction::Exit) | None => {
                // Exit - handled by caller
            }
        }
        Ok(())
    }

    pub fn show_help_popup(&mut self) {
        self.show_popup = true;
        self.popup_message = "\u{1f680} Atem - Agora.io AI CLI Tool\n\n\
            Navigation:\n\
            \u{2022} \u{2191}/\u{2193} or j/k: Navigate menu\n\
            \u{2022} Enter: Select item\n\
            \u{2022} b: Go back\n\
            \u{2022} q: Quit\n\n\
            Features:\n\
            \u{2022} \u{1f4cb} List Agora.io projects\n\
            \u{2022} \u{1f916} Launch Claude Code or Codex (sessions run in the atem runtime)\n\
            \u{2022} \u{1f916} Agent Sessions: open a running session\n\
            \u{2022} \u{1f4bb} Execute shell commands\n\
            \u{2022} \u{1f3af} Generate RTC tokens (via shell)\n\
            \u{2022} In a session, the prefix then h detaches; it keeps running\n\n\
            Token Generation:\n\
            Use '\u{1f4bb} Execute Shell Command' and run:\n\
            atem token rtc create\n\n\
            Press any key to close this help"
            .to_string();
    }

    pub async fn execute_command(&mut self, command: &str) -> Result<()> {
        self.output_text = format!("Executing: {}\n\n", command);

        // Check if this is an interactive command that needs terminal access
        let interactive_commands = [
            "vi", "vim", "nano", "emacs", "less", "more", "man", "claude",
        ];
        let is_interactive = interactive_commands
            .iter()
            .any(|&cmd| command.trim().starts_with(cmd));

        if is_interactive {
            // Handle interactive commands by temporarily exiting TUI
            disable_raw_mode()?;
            execute!(io::stdout(), LeaveAlternateScreen)?;

            let result = tokio::task::spawn_blocking({
                let cmd = command.to_string();
                move || -> Result<String> {
                    match Command::new("sh").arg("-c").arg(&cmd).status() {
                        Ok(status) => {
                            if status.success() {
                                Ok(format!("\u{2705} Command '{}' completed successfully.", cmd))
                            } else {
                                Ok(format!("\u{26a0}\u{fe0f} Command '{}' exited with non-zero status.", cmd))
                            }
                        }
                        Err(e) => Ok(format!("\u{274c} Error executing '{}': {}", cmd, e)),
                    }
                }
            })
            .await??;

            // Restore TUI state
            enable_raw_mode()?;
            execute!(io::stdout(), EnterAlternateScreen)?;
            self.force_terminal_redraw = true;

            self.output_text.push_str(&result);
        } else {
            // Handle non-interactive commands normally
            let output = tokio::task::spawn_blocking({
                let cmd = command.to_string();
                move || -> Result<String> {
                    let output = if cmd.starts_with("export ") {
                        // Handle export commands
                        if let Some(eq_pos) = cmd.find('=') {
                            let var_part = &cmd[7..eq_pos].trim();
                            let val_part = &cmd[eq_pos + 1..].trim();
                            unsafe {
                                std::env::set_var(var_part, val_part);
                            }
                            format!("\u{2705} Environment variable set: {}={}", var_part, val_part)
                        } else {
                            "\u{274c} Invalid export syntax".to_string()
                        }
                    } else {
                        // Execute regular command
                        match Command::new("sh").arg("-c").arg(&cmd).output() {
                            Ok(output) => {
                                let stdout = String::from_utf8_lossy(&output.stdout);
                                let stderr = String::from_utf8_lossy(&output.stderr);
                                format!("{}{}", stdout, stderr)
                            }
                            Err(e) => format!("\u{274c} Error: {}", e),
                        }
                    };
                    Ok(output)
                }
            })
            .await??;

            self.output_text.push_str(&output);
        }

        self.output_text
            .push_str("\n\nPress 'b' to go back or type another command");
        Ok(())
    }

    /// Process the runtime's Astation link; executable work belongs to the broker.
    pub async fn tick_host(&mut self) {
        self.poll_astation_connect();
        self.check_astation_reconnect();
        self.process_astation_messages().await;
    }

    /// Spawn a background task that connects to Astation without blocking.
    /// Poll the result each loop tick with `poll_astation_connect()`.
    pub fn spawn_astation_connect(&mut self) {
        if self.astation_connected || self.astation_routed || self.astation_connect_rx.is_some() {
            return;
        }
        // Pairing can learn the relay identity while the TUI is already running.
        // Refresh before every attempt so the next reconnect can use it immediately.
        let config = AtemConfig::load().unwrap_or_else(|_| self.config.clone());
        self.config = config.clone();
        let (tx, rx) = tokio::sync::oneshot::channel();
        self.astation_connect_rx = Some(rx);
        let host_route = self.host_route.clone();
        let paired_host = self.paired_host;
        let host_features = self.host_features;
        let src = crate::profile::Sources {
            config: config.clone(),
            paths: crate::paths::ProfilePaths::default_paths(),
            query_agent: false,
            runtime: None,
            service: None,
        };
        tokio::spawn(async move {
            // Connection priority:
            // 1. Local URL (from config or default ws://127.0.0.1:8080/ws)
            //    - Works for: same machine, LAN IP, VPN IP (Netbird, Tailscale, etc.)
            //    - Skipped by a paired host, which is relay only
            // 2. Relay (wss://station.agora.build) - remote connection

            let local_url = config.astation_ws();
            let mut client = crate::websocket_client::AstationClient::new()
                .with_profile(src.clone())
                .with_runtime_host_features(host_features);

            // A refused or missing saved session is worth telling a
            // pairing or unlock that waits for this link.
            let mut session_problem = None;
            let mut note = |error: anyhow::Error| {
                if error.downcast_ref::<crate::websocket_client::SessionError>().is_some() {
                    session_problem = Some(error);
                }
            };

            // An unreadable record is not "no pairing": a damaged profile
            // never gets a local link, and without its Astation id there is
            // no relay room either. Fail closed: no attempt, the error
            // (logged by `poll_astation_connect`), the 30 s retry. The
            // record's place doesn't depend on config.toml.
            let loaded = relay_only::stored_record();
            let destination = crate::station_route::destination(&src, &client.device_atem_id());
            let relay_url = match destination {
                Ok(destination) => destination,
                Err(_) => {
                    let _ = tx.send(Err(anyhow::Error::new(crate::runtime::ops::SessionAdvice(
                        "selected Station state unreadable; no routing fallback".into(),
                    ))));
                    return;
                }
            };
            // A paired host connects only through the relay (the owner's
            // decision of 2026-12-20: Astation dropped its local Station
            // proxy): the local link is for pairing only.
            let local_allowed = loaded.is_ok() && !paired_host;
            let record = match loaded {
                Ok(record) => record,
                Err(error) => {
                    let text = format!("{PAIRING_UNREADABLE} ({error:#})");
                    let _ = tx.send(Err(anyhow::Error::new(crate::runtime::ops::SessionAdvice(text))));
                    return;
                }
            };
            // The paired Astation's identity room: the relay link's room.
            let room = record.map(|record| record.astation_id);

            // Local first: the pairing's saved session, else the loopback
            // bootstrap proof (never pairing).
            if local_allowed {
                match client.connect_without_pairing(local_url).await {
                    Ok(()) => {
                        let _ = tx.send(Ok((client, Some("local".to_string()))));
                        return;
                    }
                    Err(error) => note(error),
                }
            }

            // Local unavailable or not allowed: the paired Astation's
            // identity room on the relay (no pairing, no relay connection).
            // The relay's own answer, typed: a suspension, or a refusal
            // that paces the retries (`app/retry.rs`).
            let mut suspended = None;
            if let Some(relay_code) = room {
                let mut relay_client = crate::websocket_client::AstationClient::new()
                    .with_profile(src)
                    .with_runtime_host_features(host_features)
                    .with_host_route(host_route);
                match relay_client
                    .connect_relay_identity_without_pairing(&relay_url, &relay_code)
                    .await
                {
                    Ok(()) => {
                        let _ = tx.send(Ok((relay_client, Some(relay_code))));
                        return;
                    }
                    // The Station suspended this host's service (III.5):
                    // the App records its text (`app/suspension.rs`).
                    Err(error)
                        if error
                            .downcast_ref::<crate::websocket_client::ServiceSuspendedError>()
                            .is_some() =>
                    {
                        suspended = Some(error);
                    }
                    Err(error) if retry::Failure::of(&error) != retry::Failure::Other => {
                        suspended = Some(error);
                    }
                    Err(error) => note(error),
                }
            }
            // The relay's answer first, carrying the local link's session
            // advice, if any, for a pairing or unlock waiting for the link
            // (review L10).
            if let Some(error) = suspended {
                let error = match session_problem
                    .map(crate::runtime::ops::session_advice)
                    .and_then(|advice| {
                        advice
                            .downcast_ref::<crate::runtime::ops::SessionAdvice>()
                            .map(|a| a.0.clone())
                    }) {
                    Some(advice) => error.context(crate::runtime::ops::SessionAdvice(advice)),
                    None => error,
                };
                let _ = tx.send(Err(error));
                return;
            }

            let _ = tx.send(Err(match session_problem {
                Some(error) => crate::runtime::ops::session_advice(error),
                None => anyhow::anyhow!("Astation not reachable"),
            }));
        });
    }

    /// Check if the background Astation connection has completed, and if so apply it.
    pub fn poll_astation_connect(&mut self) {
        if let Some(rx) = &mut self.astation_connect_rx {
            match rx.try_recv() {
                Ok(Ok((client, _))) if crate::session_protocol::membership::store::present(
                    &crate::paths::ProfilePaths::default_paths().pairing.station_route,
                ) && !client.selected_destination_current() => {
                    self.astation_connect_rx = None;
                    self.astation_reconnect_at = Some(Instant::now());
                    self.status_message = Some("The selected Station changed while connecting; retrying".into());
                }
                Ok(Ok((client, code))) if client.routed() => {
                    // §R9.7b: the relay routed this host on its proof; no
                    // Astation authenticated the link (r9 traffic only).
                    self.astation_connect_rx = None;
                    self.astation_reconnect_at = None;
                    // Nothing of a replaced client's window outlives it.
                    self.astation_reauth = None;
                    self.astation_client = client;
                    self.astation_routed = true;
                    self.astation_routed_at = Some(Instant::now());
                    self.connect_retry.linked();
                    self.astation_link_gen += 1;
                    self.r9_channel_gen += 1;
                    self.astation_connect_error = None;
                    // `host_route_ok` on a relay link (III.5).
                    self.suspension_lifted();
                    self.pairing_code = code;
                    self.rebuild_menu();
                    eprintln!("atem runtime: r9: relay route held (no Astation)");
                    self.status_message = Some("Relay route held (no Astation)".to_string());
                    // Routed while Astation was authenticating it (its
                    // `auth_required` came first): finished as on a link
                    // routed first (`app/reauth.rs`).
                    match self.astation_client.take_routed_auth() {
                        Some(crate::websocket_client::RoutedAuth::Pending) => {
                            self.astation_reauth =
                                Some(Instant::now() + reauth::ROUTED_AUTH_TIMEOUT);
                            self.status_message =
                                Some("Astation authenticating the routed link…".to_string());
                        }
                        Some(crate::websocket_client::RoutedAuth::Failed(error)) => {
                            self.fail_routed_auth(error)
                        }
                        None => {}
                    }
                }
                Ok(Ok((client, code))) => {
                    self.astation_connect_rx = None;
                    self.astation_reconnect_at = None; // Clear any pending retry
                    // Nothing of a replaced client's window outlives it.
                    self.astation_reauth = None;
                    self.astation_client = client;
                    self.astation_connected = true;
                    self.astation_connected_at = Some(Instant::now());
                    self.connect_retry.linked();
                    self.astation_link_gen += 1;
                    self.r9_channel_gen += 1;
                    self.astation_connect_error = None;
                    self.pairing_unreadable = None;
                    // Astation authenticated a relay link: a suspension is
                    // lifted; a local link (no Station on it) keeps a
                    // relay's record (III.5).
                    if !matches!(
                        self.astation_client.via(),
                        Some(crate::websocket_client::LinkVia::Local)
                    ) {
                        self.suspension_lifted();
                    }
                    self.pairing_code = code;
                    self.rebuild_menu();
                    self.status_message = Some("Connected to Astation".to_string());
                    // The host may have become paired meanwhile.
                    self.drop_local_link_if_relay_only();
                }
                Ok(Err(error)) => {
                    self.astation_connect_error = error
                        .downcast_ref::<crate::runtime::ops::SessionAdvice>()
                        .map(|advice| advice.0.clone());
                    // Connection failed — schedule a background retry, every
                    // 30 s, slower while the relay refuses this host's route
                    // `unknown_host`, sooner once after an HTTP 503 at the
                    // upgrade (`app/retry.rs`). Instant is monotonic and
                    // pauses during system sleep, so the timer only counts
                    // awake time — no battery drain while the device sleeps.
                    self.astation_connect_rx = None;
                    let failure = retry::Failure::of(&error);
                    let wait = self.connect_retry.failed(failure);
                    self.astation_reconnect_at = Some(Instant::now() + wait);
                    let unreadable = self
                        .astation_connect_error
                        .clone()
                        .filter(|error| error.starts_with(PAIRING_UNREADABLE));
                    if let Some(text) = unreadable {
                        if self.note_pairing_unreadable(&text) {
                            crate::diagnostics::warn(format!("atem runtime: {text}"));
                            #[cfg(test)]
                            {
                                self.pairing_unreadable_logged += 1;
                            }
                        }
                        self.status_message = Some(format!("Astation: {text}"));
                    } else if let Some(suspended) =
                        error.downcast_ref::<crate::websocket_client::ServiceSuspendedError>()
                    {
                        // III.5: the text for `atem status`; the usual 30 s
                        // retry, set above.
                        self.pairing_unreadable = None;
                        self.suspended_at_connect(suspended);
                    } else if failure == retry::Failure::UnknownHost {
                        self.pairing_unreadable = None;
                        let text = crate::session_protocol::membership::HOST_UNKNOWN_TO_STATION;
                        eprintln!(
                            "atem runtime: relay: {text}; next try in {} s",
                            wait.as_secs()
                        );
                        self.status_message = Some(format!("Astation: {text}"));
                    } else if failure == retry::Failure::Unavailable {
                        self.pairing_unreadable = None;
                        eprintln!(
                            "atem runtime: relay: HTTP 503 at the WebSocket upgrade; next try in {} ms",
                            wait.as_millis()
                        );
                        self.status_message = Some("Astation offline — retrying…".to_string());
                    } else {
                        self.pairing_unreadable = None;
                        self.status_message = Some(
                            "Astation offline — retrying…".to_string()
                        );
                    }
                }
                Err(tokio::sync::oneshot::error::TryRecvError::Empty) => {
                    // Still pending
                }
                Err(tokio::sync::oneshot::error::TryRecvError::Closed) => {
                    // Task dropped without sending — treat as failure, schedule retry
                    self.astation_connect_rx = None;
                    let wait = self.connect_retry.failed(retry::Failure::Other);
                    self.astation_reconnect_at = Some(Instant::now() + wait);
                }
            }
        }
    }

    /// Remembers the connect loop's unreadable-record error: whether it is
    /// new (the first failure, or another error), so it is logged once.
    pub(crate) fn note_pairing_unreadable(&mut self, text: &str) -> bool {
        if self.pairing_unreadable.as_deref() == Some(text) {
            return false;
        }
        self.pairing_unreadable = Some(text.to_string());
        true
    }

    pub async fn handle_astation_message(&mut self, message: AstationMessage) {
        // §R9.7a item 7: a channel envelope is demultiplexed before any other
        // handling of the link's messages. Its authority is `atem-ch1`'s and
        // the device list's, never Astation's: it is served on a routed link
        // and while Astation authenticates the link again too.
        let message = match message {
            AstationMessage::Channel(text) => {
                self.channel_envelope(text);
                return;
            }
            AstationMessage::ChannelTooLarge(handle) => {
                self.channel_refused(handle, crate::session_protocol::r9::envelope::reason::TOO_LARGE);
                return;
            }
            message => message,
        };
        // The Station's suspension of this host's service (III.5), on any
        // link, re-authenticating or not: recorded, never an operation's.
        let message = match message {
            AstationMessage::ServiceSuspended(text) => {
                self.service_suspended(text);
                return;
            }
            AstationMessage::HostRouteSuspended(text) => {
                // A verdict counts once, at connect; one on an open link
                // (a relay that answered late) ends it as a refusal does.
                let shown = suspension::shown(&text);
                self.service_suspended(text);
                if self.astation_routed && !self.astation_connected {
                    self.drop_astation_link(format!("{shown}; retrying"));
                    self.astation_reconnect_at = Some(Instant::now() + suspension::RETRY_AFTER);
                }
                return;
            }
            message => message,
        };
        if self.intercept_astation_reauth(&message).await {
            return;
        }
        // §R9.7b: a link routed for r9 only serves channel envelopes (above)
        // and push relay messages; nothing of Astation's (operations,
        // encryption, mark tasks, r8 session messages).
        if self.astation_routed && !self.astation_connected {
            match message {
                AstationMessage::Relay(text, stamp) => self.relay_message(text, stamp),
                AstationMessage::RelayTooLarge(bytes) => self.relay_dropped(bytes),
                AstationMessage::HostRouteRefused(code) => {
                    self.drop_astation_link(format!("The relay refused this host's route ({code}); reconnecting"));
                    // `unknown_host` paces the reconnect (`app/retry.rs`).
                    let failure = retry::Failure::of_code(&code);
                    let wait = self.connect_retry.failed(failure);
                    if failure == retry::Failure::UnknownHost {
                        self.astation_reconnect_at = Some(Instant::now() + wait);
                    }
                }
                _ => {}
            }
            return;
        }
        // A running pairing or unlock's replies are its own.
        if let AstationMessage::StationRoute(text) = &message {
            self.receive_station_route(text);
            return;
        }
        let Some(message) = self.route_to_op(message) else {
            return;
        };
        if self
            .astation_client
            .answer_project_list_request(&message)
            .await
        {
            return;
        }
        match message {
            AstationMessage::ProjectListResponse {
                projects,
                timestamp: _,
            } => {
                let projects_info = projects
                    .iter()
                    .map(|p| {
                        format!(
                            "\u{2022} {} (ID: {}) - {} [{}]",
                            p.name, p.id, p.description, p.status
                        )
                    })
                    .collect::<Vec<_>>()
                    .join("\n");

                self.output_text = format!(
                    "\u{1f4cb} Agora Projects List (from Astation)\n\n\
                    {}\n\n\
                    \u{1f4a1} To generate RTC tokens, use:\n\
                    \u{2022} Go to '\u{1f4bb} Execute Shell Command'\n\
                    \u{2022} Run: atem token rtc create --channel <name> --uid <id>\n\n\
                    Press 'b' to go back to main menu",
                    projects_info
                );
            }
            AstationMessage::TokenResponse {
                token,
                channel,
                uid,
                expires_in,
                timestamp: _,
            } => {
                self.output_text = format!(
                    "\u{1f511} RTC Token Generated (from Astation):\n\n\
                    Channel: {}\n\
                    UID: {}\n\
                    Token: {}\n\
                    Expires: {}\n\n\
                    Press 'b' to go back to main menu",
                    channel, uid, token, expires_in
                );
            }
            AstationMessage::ClaudeLaunchResponse {
                success,
                message,
                timestamp: _,
            } => {
                if success {
                    self.output_text = format!(
                        "\u{2705} Claude Code launched from Astation: {}\n\nPress 'b' to go back to main menu",
                        message
                    );
                } else {
                    self.output_text = format!(
                        "\u{274c} Failed to launch Claude Code from Astation: {}\n\nPress 'b' to go back to main menu",
                        message
                    );
                }
            }
            AstationMessage::StatusUpdate { status: _, data: _ } => {
                // `auth_required` and auth replies were handled by
                // `intercept_astation_reauth`; other status updates need nothing.
            }
            AstationMessage::MarkTaskAssignment { task_id, .. } => {
                let _ = self.astation_client
                    .send_mark_result(&task_id, false, MARK_UPGRADE_REQUIRED).await;
            }
            AstationMessage::SessionWire(text) => {
                self.session_wire(text);
            }
            AstationMessage::Relay(text, stamp) => {
                self.relay_message(text, stamp);
            }
            AstationMessage::RelayTooLarge(bytes) => {
                self.relay_dropped(bytes);
            }
            AstationMessage::SessionOversize { id, family } => {
                self.session_oversize(id, &family);
            }
            AstationMessage::RemovedOp { detail } => {
                // r6 §0: refused, with no effect.
                self.session_refusal(
                    None,
                    crate::session_protocol::wire::ErrorCode::UnsupportedVersion,
                    Some(detail.as_str()),
                );
            }
            _ => {
                // Unknown/unhandled message type — ignore silently
            }
        }
    }

    pub async fn process_astation_messages(&mut self) {
        self.poll_station_route();
        // Drain all pending messages (non-blocking try_recv loop)
        let mut message_count = 0;
        while message_count < 32 {
            let Some(message) = self.astation_client.recv_message() else { break; };
            self.handle_astation_message(message).await;
            message_count += 1;
        }
        self.check_suspension_drop();
        self.check_astation_reauth_deadline();
        self.check_relay_only_drop();
        self.check_station_switch();

        // Detect WebSocket disconnect: only once everything the reader queued
        // before the socket closed was handled above (over as many passes as
        // it takes), so a reply just before the close (a `deviceVerified`
        // before the Station's 1013) is never dropped with the client.
        if self.astation_routed && self.astation_client.is_ws_closed() {
            // The routed link dropped: reconnect as today (after 30 s once
            // the Station suspended this host's service on it, III.5).
            let socket = self.astation_client.socket_id();
            self.astation_routed = false;
            self.astation_client = crate::websocket_client::AstationClient::new();
            self.astation_reconnect_at = Some(self.suspension_retry_at(socket, self.routed_retry_at()));
            self.status_message = Some("The relay route dropped — reconnecting…".to_string());
        }
        if self.astation_connected && self.astation_client.is_ws_closed() {
            // The Station's 1013 right after a verification's certificate
            // (`verify_hold`) asks the host to reconnect and prove its route
            // under the new device list: no short-link backoff for it.
            let reproof = self.verify_hold.is_some()
                && self.astation_client.peer_close_code() == Some(REPROOF_CLOSE);
            let socket = self.astation_client.socket_id();
            self.astation_connected = false;
            self.astation_client = crate::websocket_client::AstationClient::new();
            self.rebuild_menu();
            // A short-lived link backs off instead of flickering repeatedly;
            // so does one the Station suspended this host's service on
            // (III.5: after 30 s, never at once).
            let at = if reproof {
                Instant::now()
            } else {
                self.connected_retry_at()
            };
            self.astation_reconnect_at = Some(self.suspension_retry_at(socket, at));
            self.status_message = Some("Astation disconnected — reconnecting…".to_string());
        }

        // Refresh session activity if we received any messages
        if message_count > 0 && self.last_session_refresh.is_none_or(|last| last.elapsed() >= Duration::from_secs(60)) {
            self.last_session_refresh = Some(Instant::now());
            let _ = self.astation_client.refresh_session();
        }
    }

    /// When to reconnect after a routed link dropped (§R9.7b): at once,
    /// unless it dropped within 10 s of being routed or of a failed
    /// Astation authentication; then after the usual 30 s, so a relay or
    /// Astation that closes at once can't make a connect/prove/close loop.
    pub fn routed_retry_at(&self) -> Instant {
        let now = Instant::now();
        match self.astation_routed_at {
            Some(at) if now.duration_since(at) < Duration::from_secs(10) => {
                now + Duration::from_secs(30)
            }
            _ => now,
        }
    }

    pub fn connected_retry_at(&self) -> Instant {
        let now = Instant::now();
        if self.astation_connected_at.is_some_and(|at| now.duration_since(at) < Duration::from_secs(10)) {
            now + Duration::from_secs(30)
        } else {
            now
        }
    }

    /// Check if it is time to retry the Astation connection.
    ///
    /// Uses `Instant` (monotonic clock) which pauses during system sleep on both
    /// Linux (CLOCK_MONOTONIC) and macOS (mach_absolute_time / CLOCK_UPTIME_RAW).
    /// This means the retry timer only counts awake time — no battery drain while
    /// the device is suspended, and no OS wake lock is held.
    pub fn check_astation_reconnect(&mut self) {
        if self.astation_link_live() || self.astation_connect_rx.is_some() {
            // Already connected (Astation authenticating the link again
            // included) or a connect attempt is already in flight — clear retry
            self.astation_reconnect_at = None;
            return;
        }
        if !self.astation_reconnect {
            return;
        }
        let due = self
            .astation_reconnect_at
            .is_some_and(|reconnect_at| Instant::now() >= reconnect_at);
        // A verification's relay link: after its operation and the list it
        // pinned (`verify_hold`), so the new link proves its route under it.
        if due && !self.reconnect_held() {
            self.astation_reconnect_at = None;
            self.spawn_astation_connect();
        }
    }
}

#[cfg(test)]
mod tests {
    use super::*;

    #[test]
    fn test_pairing_code_default_is_none() {
        let _profile = crate::test_profile::temp();
        let app = App::new();
        assert!(app.pairing_code.is_none());
    }

    // ── Menu tests ──────────────────────────────────────────────────────

    #[test]
    fn the_menu_launches_and_lists_agents_through_the_runtime() {
        let _profile = crate::test_profile::temp();
        let app = App::new();
        // The menu never opens its own Astation connection.
        assert!(!app.astation_connected && app.astation_connect_rx.is_none());
        assert_eq!(
            app.menu_actions,
            [
                MenuAction::ListProjects,
                MenuAction::LaunchClaude,
                MenuAction::LaunchCodex,
                MenuAction::AgentPanel,
                MenuAction::ExecuteShell,
                MenuAction::Help,
                MenuAction::Exit,
            ]
        );
        assert_eq!(app.main_menu_items.len(), 7);
        assert_eq!(app.main_menu_items[3], "\u{1f916} Agent Sessions (0 running)");
    }

    #[test]
    fn the_agent_entry_counts_the_runtime_sessions() {
        let _profile = crate::test_profile::temp();
        let mut app = App::new();
        let session = |id: &str, state: &str| SessionSummary {
            id: id.into(),
            provider: "codex".into(),
            cwd: "/tmp".into(),
            created_at_ms: 1,
            state: state.into(),
            status: "unknown".into(),
            attached: false,
            remote_controlled: false,
            exited: None,
            rows: 24,
            cols: 80,
            generation: "g".into(),
            self_tags: vec![],
            worker_build: None,
        };
        app.runtime_sessions = vec![
            session("ses-aaaaaaaaaaaa", "running"),
            session("ses-bbbbbbbbbbbb", "exited"),
            session("ses-cccccccccccc", "running"),
        ];
        app.selected_index = 99;
        app.rebuild_menu();
        assert_eq!(app.main_menu_items[3], "\u{1f916} Agent Sessions (2 running)");
        assert_eq!(app.selected_index, 6); // clamped to last valid index
    }

    /// Which runtimes' hosts are paired as the link rules read it (and so
    /// connect only through the relay): with the control feeds on, whatever
    /// the list; with a pinned device list; otherwise none.
    #[test]
    fn the_paired_host_is_the_control_feeds_or_a_pinned_list() {
        use crate::runtime::test_hooks::HostFeatures;
        let controls = HostFeatures {
            controls: true,
            ..HostFeatures::default()
        };
        for (features, pinned, answers) in [
            (HostFeatures::default(), false, false),
            (HostFeatures::default(), true, true),
            (controls, false, true),
            (controls, true, true),
        ] {
            assert_eq!(
                paired_host_for(features, pinned),
                answers,
                "{features:?} pinned {pinned}"
            );
        }
    }

}
