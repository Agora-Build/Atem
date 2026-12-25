use anyhow::Result;
use std::net::SocketAddr;

use crate::creds::Exit;
use crate::creds::agora::{self, Project};
use crate::creds::cmd::Lookups;
use crate::web_server::browser::open_browser;
use crate::web_server::net::{get_lan_ip, sslip_host};
use crate::web_server::tunnels::field;
use std::path::PathBuf;
use std::sync::Arc;
use tokio::net::TcpListener;
use tokio_rustls::TlsAcceptor;

/// Configuration for the RTC test server.
pub struct RtcTestConfig {
    /// None → auto-generate via gen_channel().
    pub channel: Option<String>,
    pub port: u16,
    pub expire_secs: u32,
    /// Optional RTC user id / account. None → server default ("0" / auto-assign).
    /// Honours the same `s/` prefix convention as `atem token rtc create`.
    pub rtc_user_id: Option<String>,
    /// When true, issue an RTC+RTM combined token and render the RTM UI.
    pub with_rtm: bool,
    /// RTM user account to embed. Only used when `with_rtm` is true.
    /// If None, falls back to `rtc_user_id`.
    pub rtm_user_id: Option<String>,
    pub no_browser: bool,
    pub background: bool,
    pub _daemon: bool,
}

/// A registered background server tracked via a JSON file.
#[derive(serde::Serialize, serde::Deserialize, Debug, Default)]
pub struct ServerEntry {
    pub id: String,
    pub pid: u32,
    pub kind: String,
    pub port: u16,
    pub channel: String,
    pub local_url: String,
    pub network_url: String,
    pub started_at: u64,
    /// The App ID the voice agent was started with (convo only):
    /// `atem serv attach` joins that project.
    #[serde(default, skip_serializing_if = "Option::is_none")]
    pub app_id: Option<String>,
    /// Last status returned by Agora's GET /agents/{id} (convo only).
    /// Polled by the daemon every 60s. None on initial registration
    /// before the first poll completes.
    #[serde(default, skip_serializing_if = "Option::is_none")]
    pub last_status: Option<String>,
    /// Unix seconds when last_status was last updated.
    #[serde(default, skip_serializing_if = "Option::is_none")]
    pub last_checked_at: Option<u64>,
    /// Why the voice agent couldn't be told to leave (convo only), written by
    /// a daemon that ends: `atem serv kill` says it and removes the entry.
    #[serde(default, skip_serializing_if = "Option::is_none")]
    pub not_told: Option<String>,
    /// The page's other URLs as printed at start (`Cloudflared`, `Ngrok`,
    /// `Custom`), each with the access code, filled in once the daemon's
    /// tunnels reported.
    #[serde(default, skip_serializing_if = "Vec::is_empty")]
    pub links: Vec<ServerLink>,
}

/// One more URL of a server's page, labelled as `atem serv` prints it.
#[derive(serde::Serialize, serde::Deserialize, Debug, Clone, PartialEq, Eq)]
pub struct ServerLink {
    pub label: String,
    pub url: String,
}

// ── Server registry ─────────────────────────────────────────────────────

/// Directory where server JSON files are stored.
pub fn servers_dir() -> PathBuf {
    #[cfg(test)]
    return crate::test_profile::dir().join("servers");
    #[cfg(not(test))]
    dirs::config_dir()
        .unwrap_or_else(|| PathBuf::from("."))
        .join("atem")
        .join("servers")
}

/// Build a deterministic server ID.
pub fn server_id(kind: &str, channel: &str, port: u16) -> String {
    format!("{}-{}-{}", kind, channel, port)
}

/// Write a server entry JSON file.
pub fn register_server(entry: &ServerEntry) -> Result<()> {
    let dir = servers_dir();
    std::fs::create_dir_all(&dir)?;
    let path = dir.join(format!("{}.json", entry.id));
    let json = serde_json::to_string_pretty(entry)?;
    // Its URLs carry the server's access code: this user only.
    use std::io::Write;
    use std::os::unix::fs::OpenOptionsExt;
    let mut file = std::fs::OpenOptions::new()
        .write(true)
        .create(true)
        .truncate(true)
        .mode(0o600)
        .open(&path)?;
    std::fs::set_permissions(&path, std::os::unix::fs::PermissionsExt::from_mode(0o600))?;
    file.write_all(json.as_bytes())?;
    Ok(())
}

/// Remove a server entry JSON file.
pub fn unregister_server(id: &str) -> Result<()> {
    let path = servers_dir().join(format!("{}.json", id));
    match std::fs::remove_file(path) {
        Ok(()) => Ok(()),
        Err(error) if error.kind() == std::io::ErrorKind::NotFound => Ok(()),
        Err(error) => Err(error.into()),
    }
}

/// The entry of server `id`, `None` when there is none.
pub fn read_entry(id: &str) -> Result<Option<ServerEntry>> {
    match std::fs::read(servers_dir().join(format!("{id}.json"))) {
        Ok(data) => Ok(Some(serde_json::from_slice(&data)?)),
        Err(error) if error.kind() == std::io::ErrorKind::NotFound => Ok(None),
        Err(error) => Err(error.into()),
    }
}

/// Changes the entry of server `id`, if it has one: for its daemon, its only
/// writer.
pub fn update_entry(id: &str, change: impl FnOnce(&mut ServerEntry)) {
    if let Ok(Some(mut entry)) = read_entry(id) {
        change(&mut entry);
        let _ = register_server(&entry);
    }
}

/// What is said when the voice agent of server `id` couldn't be told to
/// leave.
pub fn not_told(id: &str, why: &str) -> String {
    format!("The voice agent of '{id}' wasn't told to leave ({why}); it ends at its idle timeout.")
}

/// Whether process `pid` runs. On Linux one that ended and is never reaped
/// (a container without an init) doesn't.
fn is_pid_alive(pid: u32) -> bool {
    let ended = std::fs::read_to_string(format!("/proc/{pid}/stat"))
        .is_ok_and(|stat| stat.rsplit(") ").next().is_some_and(|rest| rest.starts_with('Z')));
    !ended && unsafe { libc::kill(pid as i32, 0) == 0 }
}

/// List all registered servers, filtering out dead PIDs.
fn list_servers() -> Vec<ServerEntry> {
    let dir = servers_dir();
    let entries = match std::fs::read_dir(&dir) {
        Ok(e) => e,
        Err(_) => return Vec::new(),
    };
    let mut servers = Vec::new();
    for entry in entries.flatten() {
        let path = entry.path();
        if path.extension().and_then(|e| e.to_str()) != Some("json") {
            continue;
        }
        let data = match std::fs::read_to_string(&path) {
            Ok(d) => d,
            Err(_) => continue,
        };
        let server: ServerEntry = match serde_json::from_str(&data) {
            Ok(s) => s,
            Err(_) => continue,
        };
        if is_pid_alive(server.pid) {
            servers.push(server);
        } else {
            // Stale entry — clean up
            let _ = std::fs::remove_file(&path);
        }
    }
    servers.sort_by(|a, b| a.started_at.cmp(&b.started_at));
    servers
}

/// Ends `servers` and removes their entries. A ConvoAI daemon first tells its
/// voice agent to leave; one that couldn't is said.
fn kill_servers(servers: &[ServerEntry]) -> Result<()> {
    for s in servers.iter().filter(|s| is_pid_alive(s.pid)) {
        unsafe { libc::kill(s.pid as i32, libc::SIGTERM); }
    }
    for s in servers {
        if s.kind == "convo" && let Some(why) = daemon_ended(s) {
            println!("{}", not_told(&s.id, &why));
        }
        // The daemon may have removed it itself.
        unregister_server(&s.id)?;
    }
    Ok(())
}

/// Waits until the ConvoAI daemon of `server` is done with its voice agent:
/// it removed its entry, or wrote there why the agent wasn't told to leave,
/// or it ended before it had an agent.
fn daemon_ended(server: &ServerEntry) -> Option<String> {
    loop {
        let alive = is_pid_alive(server.pid);
        match read_entry(&server.id) {
            Ok(None) => return None,
            Ok(Some(entry)) if entry.not_told.is_some() => return entry.not_told,
            // Unchanged, or read while it was written.
            _ if !alive => return None,
            _ => std::thread::sleep(std::time::Duration::from_millis(50)),
        }
    }
}

// ── CLI command handlers ────────────────────────────────────────────────

/// Accept either a literal id (e.g. `atem-convo-...`) or a 1-based
/// index from `atem serv list` (e.g. `3`). Returns the resolved id.
pub fn resolve_id_or_index(input: &str) -> Result<String> {
    if let Ok(idx) = input.parse::<usize>() {
        let servers = list_servers();
        if idx < 1 || idx > servers.len() {
            anyhow::bail!(
                "Index {} out of range. `atem serv list` has {} entries.",
                idx, servers.len()
            );
        }
        return Ok(servers[idx - 1].id.clone());
    }
    Ok(input.to_string())
}

pub fn cmd_list_servers() -> Result<()> {
    let servers = list_servers();
    if servers.is_empty() {
        println!("No running servers.");
        return Ok(());
    }
    // Determine ID column width — wide enough for the longest id but
    // not narrower than 24 chars (legacy rtc-* ids fit in that).
    let id_width = servers.iter().map(|s| s.id.len()).max().unwrap_or(24).max(24);
    let statuses: Vec<String> = servers.iter().map(server_status).collect();
    let dir = servers_dir();
    let status_width = statuses.iter().map(|s| s.chars().count()).max().unwrap_or(6).max(6);
    println!(
        "{:>3}  {:<width$} {:>8} {:>6}  {:<swidth$}  {}",
        "#", "ID", "PID", "PORT", "STATUS", "URL", width = id_width, swidth = status_width
    );
    for (i, (s, status)) in servers.iter().zip(&statuses).enumerate() {
        println!(
            "{:>3}  {:<width$} {:>8} {:>6}  {:<swidth$}  {}",
            i + 1, s.id, s.pid, s.port, status, list_url(s, &dir).as_deref().unwrap_or("—"),
            width = id_width, swidth = status_width
        );
    }
    Ok(())
}

/// The page to open: the network URL, else the local one (webhooks); `None`
/// for a server without a page (a ConvoAI background agent: `serv attach`).
fn page_url(s: &ServerEntry) -> Option<&str> {
    [s.network_url.as_str(), s.local_url.as_str()].into_iter().find(|u| !u.is_empty())
}

/// The Custom URLs the server printed (`extra_hostnames`): its registry
/// `links`, else, for an entry from before they were stored, the `Custom:`
/// lines at the start of its log (what it printed, matching its
/// certificate; never rebuilt from today's config).
fn custom_urls(s: &ServerEntry, dir: &std::path::Path) -> Vec<String> {
    use std::io::Read;
    if !s.links.is_empty() {
        return s.links.iter().filter(|l| l.label == "Custom").map(|l| l.url.clone()).collect();
    }
    let mut head = String::new();
    if let Ok(file) = std::fs::File::open(dir.join(format!("{}.log", s.id))) {
        let _ = file.take(64 * 1024).read_to_string(&mut head);
    }
    head.lines()
        .filter_map(|line| line.trim_start().strip_prefix("Custom:"))
        .filter_map(|rest| rest.split_whitespace().next())
        .filter(|url| url.starts_with("https://") || url.starts_with("http://"))
        .map(str::to_string)
        .collect()
}

/// `serv list`'s URL: a Custom one (the user's own hostname) if the server
/// has one, else the page URL (LAN, else local).
fn list_url(s: &ServerEntry, dir: &std::path::Path) -> Option<String> {
    custom_urls(s, dir)
        .into_iter()
        .next()
        .or_else(|| page_url(s).map(str::to_string))
}

/// The URL carries an access code (`?t=`, servers started by 0.8.1 or later).
fn has_access_code(url: &str) -> bool {
    url.split_once('?')
        .is_some_and(|(_, query)| query.split('&').any(|kv| kv.starts_with("t=")))
}

/// STATUS: a ConvoAI agent's state from its daemon's 60 s poll (`—` before
/// the first); any other listed server is running (dead ones are pruned),
/// flagged when its page has no access code (started before 0.8.1, open to
/// anyone on the network).
fn server_status(s: &ServerEntry) -> String {
    if s.kind == "convo" {
        return s.last_status.clone().unwrap_or_else(|| "—".into());
    }
    match page_url(s) {
        Some(url) if !has_access_code(url) => "running (no access code)".into(),
        _ => "running".into(),
    }
}

/// `atem serv list <id|#>`: everything the registry knows about one
/// server: kind, process, status, start, channel, its URLs (with the access
/// code when it has one) and its log.
pub fn cmd_server_info(id: &str) -> Result<()> {
    let id = resolve_id_or_index(id)?;
    let servers = list_servers();
    let s = servers
        .iter()
        .find(|s| s.id == id)
        .ok_or_else(|| anyhow::anyhow!("No running server '{id}'. See `atem serv list`."))?;
    print!("{}", server_info(s, now_secs(), &servers_dir()));
    Ok(())
}

fn now_secs() -> u64 {
    std::time::SystemTime::now()
        .duration_since(std::time::UNIX_EPOCH)
        .map(|d| d.as_secs())
        .unwrap_or(0)
}

/// `serv list <id>`'s text for `s` at `now` (unix seconds).
fn server_info(s: &ServerEntry, now: u64, dir: &std::path::Path) -> String {
    use crate::memory::model::format_datetime;
    let ago = |secs: u64| {
        let d = now.saturating_sub(secs);
        match d {
            0..=119 => format!("{d} s ago"),
            120..=7199 => format!("{} min ago", d / 60),
            7200..=172_799 => format!("{} h ago", d / 3600),
            _ => format!("{} days ago", d / 86_400),
        }
    };
    let mut out = String::new();
    let mut line = |label: &str, value: String| out.push_str(&format!("{label:<13}{value}\n"));
    line("ID:", s.id.clone());
    line("Kind:", s.kind.clone());
    line("PID:", s.pid.to_string());
    line("Port:", s.port.to_string());
    line("Status:", server_status(s));
    if let Some(checked) = s.last_checked_at {
        line("Polled:", format!("{} UTC ({})", format_datetime(checked as i64), ago(checked)));
    }
    line(
        "Started:",
        format!("{} UTC ({})", format_datetime(s.started_at as i64), ago(s.started_at)),
    );
    if !s.channel.is_empty() {
        line("Channel:", s.channel.clone());
    }
    if let Some(app_id) = &s.app_id {
        line("App ID:", app_id.clone());
    }
    if !s.local_url.is_empty() {
        line("Local:", s.local_url.clone());
    }
    if !s.network_url.is_empty() {
        line("LAN:", s.network_url.clone());
    }
    for link in &s.links {
        line(&format!("{}:", link.label), link.url.clone());
    }
    if s.links.is_empty() {
        // An entry from before links were stored: its log's Custom lines.
        for url in custom_urls(s, dir) {
            line("Custom:", url);
        }
    }
    match page_url(s) {
        None => line("Page:", format!("none (a ConvoAI background agent: `atem serv attach {}`)", s.id)),
        Some(url) if has_access_code(url) => {
            line("Access:", "access code in every URL (`?t=…`); open them as printed".into())
        }
        Some(_) => line(
            "Access:",
            "no access code (started before 0.8.1): anyone on the network can open it; \
             restart it to get one"
                .into(),
        ),
    }
    line("Log:", dir.join(format!("{}.log", s.id)).display().to_string());
    out
}

pub fn cmd_kill_server(id: &str) -> Result<()> {
    let id = resolve_id_or_index(id)?;
    let server = read_entry(&id)?.ok_or_else(|| anyhow::anyhow!("No server with id '{id}'"))?;
    kill_servers(&[server])?;
    println!("Killed server '{}'", id);
    Ok(())
}

pub fn cmd_kill_all_servers() -> Result<()> {
    let servers = list_servers();
    if servers.is_empty() {
        println!("No running servers.");
        return Ok(());
    }
    kill_servers(&servers)?;
    println!("Killed {} server(s).", servers.len());
    Ok(())
}

/// Run the HTTPS server for RTC testing.
pub async fn run_server(mut config: RtcTestConfig) -> Result<()> {
    let lookups = Arc::new(if config._daemon { Lookups::handed() } else { Lookups::default() });
    let project = Project::resolve(&lookups, agora::DEFAULT)
        .await
        .map_err(|failure| Exit::of("atem serv rtc", &failure))?;
    let app_id = project.app_id().to_string();

    // Resolve channel: explicit --channel wins, else auto-generate
    // `atem-rtc-<app_id[..12]>-<ts>-<rand4>` so each run gets a unique
    // channel and you can't accidentally step on another session.
    // User-provided strings may use `{appid}`/`{ts}` placeholders for
    // for-loop fleet launches.
    let channel: String = config.channel.take()
        .map(|s| crate::web_server::net::expand_channel_template(&s, &app_id))
        .unwrap_or_else(|| crate::web_server::net::gen_channel(&app_id, "rtc"));
    // From this point `channel` is the authoritative value; the rest
    // of the code reads it from a local shadow instead of config.channel.
    config.channel = Some(channel.clone());

    let lan_ip = get_lan_ip();
    let sslip = sslip_host(&lan_ip);
    let extra_hostnames = crate::config::AtemConfig::load()
        .map(|c| c.extra_hostnames())
        .unwrap_or_default();

    // Generate self-signed cert (covers loopback, LAN sslip, + any tunnel
    // hostnames the user listed in config.toml's `extra_hostnames`).
    let (certs, key) =
        crate::web_server::cert::generate_self_signed_cert(&lan_ip, &extra_hostnames)?;

    let tls_config = rustls::ServerConfig::builder()
        .with_no_client_auth()
        .with_single_cert(certs, key)?;
    let acceptor = TlsAcceptor::from(Arc::new(tls_config));

    // Bind listener
    let bind_addr = SocketAddr::from(([0, 0, 0, 0], config.port));
    let listener = TcpListener::bind(bind_addr).await?;
    let local_addr = listener.local_addr()?;
    let port = local_addr.port();

    // Every page and API needs this server's access code (in its URLs).
    let access = Arc::new(crate::web_server::access::AccessCode::for_server(port, true));
    let local_url = access.url(&format!("https://localhost:{}/", port));
    let network_url = access.url(&format!("https://{}:{}/", sslip, port));
    let custom_urls: Vec<String> = extra_hostnames
        .iter()
        .map(|h| access.url(&format!("https://{}:{}/", h.trim(), port)))
        .collect();

    // ── Background mode: re-exec as daemon ──────────────────────────────
    if config.background && !config._daemon {
        let exe = std::env::current_exe()?;
        let log_dir = servers_dir();
        std::fs::create_dir_all(&log_dir)?;
        let sid = server_id("rtc", &channel, port);
        let log_path = log_dir.join(format!("{}.log", sid));
        let log_file = std::fs::File::create(&log_path)?;

        let mut daemon_args: Vec<String> = vec![
            "serv".into(),
            "rtc".into(),
            "--channel".into(),
            channel.clone(),
            "--port".into(),
            port.to_string(),
            "--expire".into(),
            config.expire_secs.to_string(),
        ];
        if let Some(uid) = &config.rtc_user_id {
            daemon_args.push("--rtc-user-id".into());
            daemon_args.push(uid.clone());
        }
        if config.with_rtm {
            daemon_args.push("--with-rtm".into());
        }
        if let Some(rtm_uid) = &config.rtm_user_id {
            daemon_args.push("--rtm-user-id".into());
            daemon_args.push(rtm_uid.clone());
        }
        daemon_args.push("--no-browser".into());
        daemon_args.push("--serv-daemon".into());

        // The daemon must bind this port before it can announce its tunnels.
        drop(listener);
        let tunnels = crate::web_server::tunnels::BackgroundReport::new()?;
        let mut daemon = std::process::Command::new(exe);
        daemon
            .args(&daemon_args)
            .env(crate::web_server::access::ENV, access.code())
            .env(crate::web_server::tunnels::REPORT_ENV, tunnels.path())
            .stdin(std::process::Stdio::null())
            .stdout(log_file.try_clone()?)
            .stderr(log_file);
        lookups.hand_to(&mut daemon);
        let mut child = daemon.spawn()?;

        let mut entry = ServerEntry {
            id: sid.clone(),
            pid: child.id(),
            kind: "rtc".to_string(),
            port,
            channel: channel.clone(),
            local_url: local_url.clone(),
            network_url: network_url.clone(),
            started_at: std::time::SystemTime::now()
                .duration_since(std::time::UNIX_EPOCH)
                .unwrap_or_default()
                .as_secs(),
            ..Default::default()
        };
        register_server(&entry)?;

        println!("RTC server started in background:");
        let report = tunnels.read(&mut child).await;
        // Every URL it printed (after the daemon's own registration), for
        // `atem serv list <id>`.
        entry.links = report.links(&access, "/", &custom_urls);
        register_server(&entry)?;
        report.print_urls(&access, "/", &local_url, &network_url, &custom_urls);
        field("ID", &sid);
        field("PID", child.id());
        field("Log", log_path.display());
        println!();
        report.print_warnings();
        println!("Use `atem serv list` to see running servers.");
        println!("Use `atem serv kill {}` to stop it.", sid);
        return Ok(());
    }

    // ── Daemon mode: register self and set up cleanup ───────────────────
    if config._daemon {
        let sid = server_id("rtc", &channel, port);
        let entry = ServerEntry {
            id: sid.clone(),
            pid: std::process::id(),
            kind: "rtc".to_string(),
            port,
            channel: channel.clone(),
            local_url: local_url.clone(),
            network_url: network_url.clone(),
            started_at: std::time::SystemTime::now()
                .duration_since(std::time::UNIX_EPOCH)
                .unwrap_or_default()
                .as_secs(),
            ..Default::default()
        };
        register_server(&entry)?;
    }

    // ── Foreground output ───────────────────────────────────────────────
    println!("RTC Test Server running:");

    let project = Arc::new(project);
    let channel = Arc::new(channel);
    let expire_secs = config.expire_secs;
    let rtc_user_id = Arc::new(config.rtc_user_id);
    let with_rtm = config.with_rtm;
    let rtm_user_id = Arc::new(config.rtm_user_id);

    let serve = async {
        loop {
            let (stream, peer) = listener.accept().await?;
            let acceptor = acceptor.clone();
            let project = project.clone();
            let channel = channel.clone();
            let rtc_user_id = rtc_user_id.clone();
            let rtm_user_id = rtm_user_id.clone();
            let access = access.clone();

            tokio::spawn(async move {
                let tls_stream = match acceptor.accept(stream).await {
                    Ok(s) => s,
                    Err(e) => {
                        // TLS handshake failures are expected (cert warnings, probes)
                        let _ = e;
                        return;
                    }
                };

                if let Err(e) = handle_connection(
                    tls_stream,
                    peer,
                    &access,
                    &project,
                    &channel,
                    expire_secs,
                    rtc_user_id.as_deref(),
                    with_rtm,
                    rtm_user_id.as_deref(),
                )
                .await
                {
                    eprintln!("[{}] Error: {}", peer, e);
                }
            });
        }
    };
    let result = crate::web_server::tunnels::serve(port, serve, |report| {
        report.print_urls(&access, "/", &local_url, &network_url, &custom_urls);
        println!();
        field("App ID", &app_id);
        if let Some(connection) = project.connection() {
            field("Connection", connection);
        }
        field("Channel", &channel);
        println!();
        report.print_warnings();
        println!("Press Ctrl+C to stop.");
        if !config.no_browser {
            if let Err(e) = open_browser(&local_url) {
                eprintln!("Could not open browser: {}", e);
            }
        }
    }).await;
    if config._daemon {
        let _ = unregister_server(&server_id("rtc", &channel, port));
    }
    result
}

/// Handle a single TLS connection — parse the HTTP request and route.
#[allow(clippy::too_many_arguments)]
async fn handle_connection(
    mut stream: tokio_rustls::server::TlsStream<tokio::net::TcpStream>,
    _peer: SocketAddr,
    access: &crate::web_server::access::AccessCode,
    project: &Project,
    default_channel: &str,
    expire_secs: u32,
    rtc_user_id: Option<&str>,
    with_rtm: bool,
    rtm_user_id: Option<&str>,
) -> Result<()> {
    // Read until we have the full request (headers + Content-Length bytes of body).
    // A single .read() can return only the headers if the browser splits the POST
    // across TLS records — that previously caused intermittent 400s on /api/token.
    let buf = match crate::web_server::request::read_full_http_request(&mut stream).await {
        Ok(Some(b)) => b,
        Ok(None) => return Ok(()),
        Err(e) => {
            eprintln!("[rtc_test_server] read error: {e}");
            return Ok(());
        }
    };
    let request = String::from_utf8_lossy(&buf);
    if !crate::web_server::access::admit(&mut stream, access, &request).await? {
        return Ok(());
    }

    // Parse first line: METHOD PATH HTTP/1.x
    let first_line = request.lines().next().unwrap_or("");
    let parts: Vec<&str> = first_line.split_whitespace().collect();
    if parts.len() < 2 {
        crate::web_server::request::send_response(&mut stream, 400, "text/plain", b"Bad Request").await?;
        return Ok(());
    }
    let method = parts[0];
    let path = parts[1];

    match (method, path) {
        ("GET", "/") => {
            let default_uid = rtc_user_id.unwrap_or("0");
            let default_rtm_uid = rtm_user_id.unwrap_or(default_uid);
            let html = build_html_page(
                project.app_id(), project.connection(), default_channel, default_uid, with_rtm, default_rtm_uid,
            );
            crate::web_server::request::send_response(&mut stream, 200, "text/html; charset=utf-8", html.as_bytes()).await?;
        }
        ("GET", "/favicon.ico") => {
            crate::web_server::request::send_response(&mut stream, 204, "text/plain", b"").await?;
        }
        ("GET", "/vendor/agora-rtm-sdk.js") => {
            // Vendored SDK embedded at compile time — no CDN dependency.
            const RTM_SDK: &str = include_str!("../assets/agora-rtm-sdk.js");
            crate::web_server::request::send_response(
                &mut stream,
                200,
                "application/javascript; charset=utf-8",
                RTM_SDK.as_bytes(),
            )
            .await?;
        }
        ("POST", "/api/token") => {
            let body = crate::web_server::request::extract_body(&request);
            crate::web_server::token_endpoint::handle_token_api(
                &mut stream, &body, project, expire_secs, with_rtm, rtm_user_id,
            )
            .await?;
        }
        _ => {
            crate::web_server::request::send_response(&mut stream, 404, "text/plain", b"Not Found").await?;
        }
    }

    Ok(())
}

/// Build the self-contained HTML page for RTC testing.
fn build_html_page(
    app_id: &str,
    connection: Option<&str>,
    default_channel: &str,
    default_uid: &str,
    with_rtm: bool,
    default_rtm_uid: &str,
) -> String {
    // Show the full App ID — operators frequently need to copy it
    // into Agora Console / SDK params, and the truncated `abc...wxyz`
    // form caused enough "is that the right project?" confusion.
    let app_id_display = app_id.to_string();
    let app_id_label = crate::web_server::html::app_id_label(connection);

    // Fragments that are only rendered when --with-rtm is active.
    let rtm_css = if with_rtm {
        // RTM-only styles. The two input rows reuse `.controls` and the log
        // reuses `#log`'s visual treatment (inherits block background), so
        // RTC and RTM blocks look identical. Only dot state + line colours
        // live here.
        r##"#rtmLog { max-height:200px; overflow-y:auto; padding:8px 16px; font-size:11px; font-family:monospace; color:#7d8590; }
#rtmLog div { padding:1px 0; }
#rtmLog .inbound  { color:#79c0ff; }
#rtmLog .outbound { color:#3fb950; }
#rtmLog .info     { color:#7d8590; }
#rtmLog .error    { color:#f85149; }
#rtmDot.ok  { background:#3fb950 !important; }
#rtmDot.err { background:#f85149 !important; }"##
    } else {
        ""
    };

    let rtm_section = if with_rtm {
        format!(r##"
<section class="block">
  <h2 class="block-title"><span class="status-dot disconnected" id="rtmDot"></span>Signaling (RTM) — <span id="rtmStatusText" style="font-weight:400;color:#7d8590">not logged in</span></h2>
  <div class="controls">
    <label>RTM User</label>
    <input id="rtmUserInput" type="text" value="{default_rtm_uid}" placeholder="user id" oninput="updateFetchState()">
    <button id="rtmLoginBtn" class="btn btn-mute" onclick="rtmLogin()">Login</button>
    <button id="rtmLogoutBtn" class="btn btn-leave" onclick="rtmLogout()" style="display:none">Logout</button>
  </div>
  <div class="controls">
    <label>Send to</label>
    <input id="rtmPeerInput" type="text" placeholder="peer user id (leave blank = channel)" style="width:360px">
  </div>
  <div class="controls">
    <label>Message</label>
    <input id="rtmMsgInput" type="text" placeholder="message" style="flex:1;min-width:200px">
    <button id="rtmSendBtn" class="btn btn-mute" onclick="rtmSend()" disabled>Send</button>
  </div>
  <div id="rtmLog"></div>
</section>"##,
            default_rtm_uid = default_rtm_uid)
    } else {
        String::new()
    };

    // RTM SDK v2 served from atem itself (vendored at build time from
    // agora-rtm-sdk@2.2.4). Avoids CDN flakiness / 404s and works offline.
    let rtm_sdk_script = if with_rtm {
        r#"<script src="/vendor/agora-rtm-sdk.js"></script>"#
    } else {
        ""
    };

    let rtm_js = if with_rtm {
        r##"
// ── Signaling (RTM v2) ────────────────────────────────────────────
let rtm = null;
let rtmChannelName = null;
function rtmLog(msg, cls) {
  const el = document.getElementById('rtmLog');
  const d = document.createElement('div');
  d.textContent = '[' + new Date().toLocaleTimeString() + '] ' + msg;
  if (cls) d.className = cls;
  el.appendChild(d);
  el.scrollTop = el.scrollHeight;
}
function rtmSetStatus(state, text) {
  // Preserve `status-dot` base class; state ∈ {'', 'ok', 'err'}
  const dot = document.getElementById('rtmDot');
  dot.className = 'status-dot' + (state ? ' ' + state : ' disconnected');
  document.getElementById('rtmStatusText').textContent = text;
}
async function rtmLogin() {
  const actualUser = document.getElementById('rtmUserInput').value.trim();
  if (!actualUser) { rtmLog('Enter an RTM user id first', 'error'); return; }
  if (!window.AgoraRTM) { rtmLog('RTM SDK not loaded', 'error'); return; }

  // Use the token that's already in the textbox. If the user changed the RTM
  // user id but didn't click Fetch, the existing token won't match and RTM
  // will reject the login — which is the correct behaviour.
  const token = document.getElementById('tokenInput').value.trim();
  if (!token) {
    rtmLog('No token — click Fetch first', 'error');
    return;
  }

  try {
    rtm = new AgoraRTM.RTM(APP_ID, actualUser);
    rtm.addEventListener('message', (evt) => {
      const from = evt.publisher || '?';
      const chan = evt.channelName ? ' [' + evt.channelName + ']' : '';
      rtmLog('← ' + from + chan + ': ' + evt.message, 'inbound');
    });
    rtm.addEventListener('status', (evt) => {
      rtmLog('RTM status: ' + evt.state + (evt.reason ? ' (' + evt.reason + ')' : ''), 'info');
    });
    await rtm.login({ token });

    // Subscribe to the RTC channel so channel messages arrive here too.
    rtmChannelName = document.getElementById('channelInput').value.trim() || 'test';
    try {
      await rtm.subscribe(rtmChannelName);
      rtmLog('Subscribed to channel ' + rtmChannelName, 'info');
    } catch (e) {
      rtmLog('Subscribe failed (non-fatal): ' + e.message, 'info');
    }

    rtmSetStatus('ok', 'logged in as ' + actualUser);
    document.getElementById('rtmLoginBtn').style.display = 'none';
    document.getElementById('rtmLogoutBtn').style.display = '';
    document.getElementById('rtmSendBtn').disabled = false;
    rtmLog('Logged in as ' + actualUser, 'info');
  } catch (e) {
    rtmLog('Login failed: ' + e.message, 'error');
    rtmSetStatus('err', 'login failed');
  }
}
async function rtmLogout() {
  if (!rtm) return;
  try {
    if (rtmChannelName) {
      try { await rtm.unsubscribe(rtmChannelName); } catch (_) {}
      rtmChannelName = null;
    }
    await rtm.logout();
  } catch (e) {
    rtmLog('Logout error: ' + e.message, 'error');
  }
  rtm = null;
  rtmSetStatus('', 'not logged in');
  document.getElementById('rtmLoginBtn').style.display = '';
  document.getElementById('rtmLogoutBtn').style.display = 'none';
  document.getElementById('rtmSendBtn').disabled = true;
  rtmLog('Logged out', 'info');
}
async function rtmSend() {
  if (!rtm) { rtmLog('Not logged in', 'error'); return; }
  const peer = document.getElementById('rtmPeerInput').value.trim();
  const msg  = document.getElementById('rtmMsgInput').value;
  if (!msg) { rtmLog('Enter a message', 'error'); return; }
  try {
    if (peer) {
      await rtm.publish(peer, msg, { channelType: 'USER' });
      rtmLog('→ ' + peer + ': ' + msg, 'outbound');
    } else {
      const chan = rtmChannelName || (document.getElementById('channelInput').value.trim() || 'test');
      await rtm.publish(chan, msg);
      rtmLog('→ [' + chan + ']: ' + msg, 'outbound');
    }
    document.getElementById('rtmMsgInput').value = '';
  } catch (e) {
    rtmLog('Send failed: ' + e.message, 'error');
  }
}
"##
    } else {
        ""
    };

    format!(
        r##"<!DOCTYPE html>
<html lang="en">
<head>
<meta charset="utf-8">
<meta name="viewport" content="width=device-width, initial-scale=1">
<title>Hello, Agora RTC</title>
<style>
* {{ margin: 0; padding: 0; box-sizing: border-box; }}
body {{ font-family: -apple-system, BlinkMacSystemFont, 'Segoe UI', system-ui, sans-serif; background: #0d1117; color: #e6edf3; min-height: 100vh; }}
.header {{ background: #161b22; border-bottom: 1px solid #30363d; padding: 12px 20px; display: flex; align-items: center; gap: 12px; }}
.header h1 {{ font-size: 16px; font-weight: 600; }}
.header .app-id {{ font-size: 12px; color: #7d8590; font-family: monospace; }}
.controls {{ background: #161b22; border-bottom: 1px solid #30363d; padding: 12px 20px; display: flex; align-items: center; gap: 10px; flex-wrap: wrap; }}
.controls input {{ background: #0d1117; border: 1px solid #30363d; color: #e6edf3; padding: 6px 10px; border-radius: 6px; font-size: 14px; width: 180px; }}
#channelInput {{ width: 360px; }}
.controls input:focus {{ border-color: #58a6ff; outline: none; }}
.controls label {{ font-size: 12px; color: #7d8590; }}
.btn {{ padding: 6px 14px; border: 1px solid #30363d; border-radius: 6px; font-size: 13px; cursor: pointer; font-weight: 500; transition: 0.15s; }}
.btn-join {{ background: #238636; border-color: #238636; color: #fff; }}
.btn-join:hover {{ background: #2ea043; }}
.btn-leave {{ background: #da3633; border-color: #da3633; color: #fff; }}
.btn-leave:hover {{ background: #f85149; }}
.btn-mute {{ background: #21262d; color: #e6edf3; }}
.btn-mute:hover {{ background: #30363d; }}
.btn-mute.active {{ background: #da3633; border-color: #da3633; }}
.btn-stats {{ background: #21262d; color: #e6edf3; }}
.btn-stats:hover {{ background: #30363d; }}
.btn-stats.active {{ background: #1f6feb; border-color: #1f6feb; }}
.token-row {{ background: #161b22; border-bottom: 1px solid #30363d; padding: 8px 20px; display: flex; align-items: center; gap: 10px; }}
.token-row label {{ font-size: 12px; color: #7d8590; white-space: nowrap; }}
.token-row textarea {{ background: #0d1117; border: 1px solid #30363d; color: #e6edf3; padding: 6px 10px; border-radius: 6px; font-size: 12px; font-family: monospace; flex: 1; resize: vertical; min-height: 32px; max-height: 120px; line-height: 1.4; }}
.token-row textarea:focus {{ border-color: #58a6ff; outline: none; }}
.token-row .btn {{ flex-shrink: 0; }}
.video-grid {{ display: grid; grid-template-columns: repeat(auto-fill, minmax(320px, 1fr)); gap: 12px; padding: 16px; flex: 1; }}
.video-cell {{ background: #161b22; border: 1px solid #30363d; border-radius: 8px; overflow: hidden; position: relative; aspect-ratio: 16/9; }}
/* The Agora SDK injects <video> inside a wrapper div; make the wrapper fill the cell. */
.video-cell > div {{ position: absolute; inset: 0; }}
.video-cell video {{ width: 100%; height: 100%; object-fit: cover; }}
.video-label {{ position: absolute; bottom: 8px; left: 8px; background: rgba(0,0,0,0.7); padding: 3px 8px; border-radius: 4px; font-size: 12px; color: #e6edf3; }}
.status-bar {{ background: #161b22; border-top: 1px solid #30363d; padding: 8px 20px; font-size: 12px; color: #7d8590; display: flex; justify-content: space-between; }}
.status-dot {{ display: inline-block; width: 8px; height: 8px; border-radius: 50%; margin-right: 6px; vertical-align: middle; }}
.status-dot.disconnected {{ background: #7d8590; }}
.status-dot.connected {{ background: #3fb950; }}
.status-dot.connecting {{ background: #d29922; }}
.stats-panel {{ display: none; background: #161b22; border: 1px solid #30363d; border-radius: 8px; padding: 12px 16px; margin: 0 16px; font-size: 12px; font-family: monospace; color: #7d8590; line-height: 1.6; }}
.stats-panel.visible {{ display: block; }}
#log {{ max-height: 200px; overflow-y: auto; padding: 8px 16px; font-size: 11px; font-family: monospace; color: #7d8590; }}
#log div {{ padding: 1px 0; }}
#log .error   {{ color: #f85149; }}
#log .warning {{ color: #d29922; }}
#log .success {{ color: #3fb950; }}
.copy-btn {{ background: none; border: 1px solid #555; color: #8b949e; padding: 2px 8px; border-radius: 4px; cursor: pointer; font-size: 12px; margin-left: 6px; }}
.copy-btn:hover {{ border-color: #58a6ff; color: #c9d1d9; }}
.device-banner {{ margin: 8px 16px; padding: 10px 14px; border-radius: 6px; font-size: 13px; line-height: 1.5; }}
.device-banner.warning {{ background: #2d1f00; border: 1px solid #d29922; color: #e3b341; }}
.device-banner.info {{ background: #0d1f2d; border: 1px solid #388bfd; color: #79c0ff; }}
.device-banner.success {{ background: #0d2818; border: 1px solid #3fb950; color: #56d364; }}
.device-banner .grant-btn {{ background: #388bfd; color: #fff; border: none; padding: 4px 12px; border-radius: 4px; cursor: pointer; font-size: 12px; margin-left: 8px; }}
.device-banner .grant-btn:hover {{ background: #58a6ff; }}
/* Block sections — General / RTC / RTM */
.block {{ margin: 16px 20px; border: 1px solid #30363d; border-radius: 8px; background: #161b22; overflow: hidden; }}
.block-title {{ padding: 10px 16px; background: #1c2128; border-bottom: 1px solid #30363d; font-size: 14px; font-weight: 600; color: #c9d1d9; }}
.block .controls, .block .token-row {{ border-bottom: 1px solid #30363d; background: transparent; }}
.block .controls:last-child, .block .token-row:last-child, .block .status-bar {{ border-bottom: none; }}
.app-id-value {{ font-family: monospace; font-size: 13px; color: #c9d1d9; }}
.btn:disabled {{ opacity: 0.5; cursor: not-allowed; }}
#slogan {{ font-size: 13px; font-weight: 400; color: #7d8590; }}
.header [data-atem-copy-link] {{ margin-left: auto; }}
{rtm_css}
</style>
</head>
<body>

<div class="header">
  <h1>Welcome to Agora, <span id="slogan">real-time is the only time</span></h1>
  {copy}
</div>

<!-- ── General ─────────────────────────────────────────────────── -->
<section class="block">
  <h2 class="block-title">General</h2>
  <div class="controls">
    <label>{app_id_label}</label>
    <span class="app-id-value">{app_id_display}</span>
    <button class="copy-btn" onclick="copyText('{app_id}')">Copy</button>
  </div>
  <div class="controls">
    <label>Channel</label>
    <input id="channelInput" type="text" value="{default_channel}" placeholder="channel name" oninput="updateFetchState()">
  </div>
  <div class="token-row">
    <label>Access Token</label>
    <textarea id="tokenInput" rows="1" placeholder="Auto-generated on Join — or paste your own token here"></textarea>
    <button id="fetchBtn" class="btn btn-mute" onclick="fetchToken()" disabled>Fetch</button>
    <button class="copy-btn" onclick="copyText(document.getElementById('tokenInput').value)">Copy</button>
  </div>
  <div class="controls">
    <label>Encryption</label>
    <select id="encModeSelect" style="width:200px">
      <option value="0">None</option>
      <option value="8" selected>AES_256_GCM2</option>
      <option value="7">AES_128_GCM2</option>
      <option value="6">AES_256_GCM</option>
      <option value="5">AES_128_GCM</option>
      <option value="3">AES_256_XTS</option>
      <option value="1">AES_128_XTS</option>
      <option value="2">AES_128_ECB</option>
      <option value="4">SM4_128_ECB</option>
    </select>
    <input id="encKeyInput" type="text" placeholder="Encryption key (empty = unencrypted)" style="flex:1">
  </div>
  <div class="token-row" id="encSaltRow">
    <label>Salt</label>
    <textarea id="encSaltInput" rows="1" placeholder="Base64 32-byte salt (auto-generated; shared across tabs/agent)"></textarea>
    <button class="btn btn-mute" onclick="regenSalt()">Regen</button>
    <button class="copy-btn" onclick="copyText(document.getElementById('encSaltInput').value)">Copy</button>
  </div>
  <div class="controls">
    <label>Geofence</label>
    <select id="geoAreaSelect" style="width:200px">
      <option value="GLOBAL" selected>Global (no fence)</option>
      <option value="NORTH_AMERICA">North America</option>
      <option value="EUROPE">Europe</option>
      <option value="ASIA">Asia</option>
      <option value="JAPAN">Japan</option>
      <option value="INDIA">India</option>
    </select>
  </div>
</section>

<!-- ── RTC ─────────────────────────────────────────────────────── -->
<section class="block">
  <h2 class="block-title"><span class="status-dot disconnected" id="statusDot"></span>RTC — <span id="statusText" style="font-weight:400;color:#7d8590">Disconnected</span></h2>
  <div class="controls">
    <label>RTC User</label>
    <input id="uidInput" type="text" placeholder="auto" value="{default_uid}" style="width:100px" oninput="updateFetchState()">
    <button id="joinBtn" class="btn btn-join" onclick="doJoin()">Join</button>
    <button id="leaveBtn" class="btn btn-leave" onclick="doLeave()" style="display:none">Leave</button>
    <button id="muteAudioBtn" class="btn btn-mute" onclick="toggleMuteAudio()">Mute Mic</button>
    <button id="muteVideoBtn" class="btn btn-mute" onclick="toggleMuteVideo()">Mute Cam</button>
    <button id="statsBtn" class="btn btn-stats" onclick="toggleStats()">Stats</button>
    <span id="networkQuality" style="margin-left:auto;font-size:12px;color:#7d8590"></span>
  </div>
  <div id="deviceBanner" class="device-banner" style="display:none"></div>
  <div id="statsPanel" class="stats-panel"></div>
  <div class="video-grid" id="videoGrid">
    <div class="video-cell" id="localCell" style="display:none">
      <div id="localVideo"></div>
      <span class="video-label" id="localLabel">Local</span>
    </div>
  </div>
  <div id="log"></div>
</section>

{rtm_section}

<script src="https://download.agora.io/sdk/release/AgoraRTC_N-4.23.0.js"></script>
{rtm_sdk_script}
<script>
const APP_ID = "{app_id}";

// ── Encryption helpers ───────────────────────────────────────────
// Mode IDs match the Agora ConvoAI REST API integer table; the strings
// are what AgoraRTC.setEncryptionConfig expects. gcm2 modes (7, 8)
// require a 32-byte salt; both peers must use the SAME key AND salt
// or audio comes back as noise / silence.
const ENC_MODE_NAMES = {{
  1: 'aes-128-xts', 2: 'aes-128-ecb', 3: 'aes-256-xts', 4: 'sm4-128-ecb',
  5: 'aes-128-gcm', 6: 'aes-256-gcm', 7: 'aes-128-gcm2', 8: 'aes-256-gcm2',
}};
function randSalt32() {{
  const a = new Uint8Array(32);
  crypto.getRandomValues(a);
  return a;
}}
function saltBase64(arr) {{
  let s = '';
  for (const b of arr) s += String.fromCharCode(b);
  return btoa(s);
}}
function saltFromBase64(b64) {{
  const bin = atob(b64);
  const a = new Uint8Array(bin.length);
  for (let i = 0; i < bin.length; i++) a[i] = bin.charCodeAt(i);
  return a;
}}
function regenSalt() {{
  document.getElementById('encSaltInput').value = saltBase64(randSalt32());
}}
// Salt only matters for gcm2 modes (7, 8). Hide the row + clear the
// value for any other mode so the UI shows only what's actually used.
function syncSaltRow() {{
  const id = parseInt(document.getElementById('encModeSelect').value, 10);
  const isGcm2 = id === 7 || id === 8;
  const row = document.getElementById('encSaltRow');
  const input = document.getElementById('encSaltInput');
  if (!row || !input) return;
  if (isGcm2) {{
    row.style.display = '';
    if (!input.value) input.value = saltBase64(randSalt32());
  }} else {{
    row.style.display = 'none';
    input.value = '';
  }}
}}
window.addEventListener('DOMContentLoaded', () => {{
  document.getElementById('encModeSelect').addEventListener('change', syncSaltRow);
  syncSaltRow();
}});

function copyText(text) {{
  if (!text) return;
  navigator.clipboard.writeText(text).then(() => {{
    log('Copied to clipboard', 'success');
  }});
}}
let client = null;
let localAudio = null;
let localVideo = null;
let audioMuted = false;
let videoMuted = false;
let creatingAudio = false;
let creatingVideo = false;
let hasMic = false;
let hasCam = false;
let permissionGranted = false;

async function checkDevices() {{
  const banner = document.getElementById('deviceBanner');
  try {{
    const devices = await navigator.mediaDevices.enumerateDevices();
    hasMic = devices.some(d => d.kind === 'audioinput' && d.deviceId);
    hasCam = devices.some(d => d.kind === 'videoinput' && d.deviceId);
    // If labels are empty, permission not yet granted
    const hasLabels = devices.some(d => d.label);

    if (!hasMic && !hasCam) {{
      banner.className = 'device-banner warning';
      banner.innerHTML = 'No microphone or camera detected. You can still join as a viewer.';
      banner.style.display = '';
    }} else if (!hasLabels) {{
      banner.className = 'device-banner info';
      banner.innerHTML = 'Microphone and camera access needed for audio/video. <button class="grant-btn" onclick="requestPermission()">Grant Access</button>';
      banner.style.display = '';
    }} else {{
      const parts = [];
      if (hasMic) parts.push('Mic');
      if (hasCam) parts.push('Camera');
      banner.className = 'device-banner success';
      banner.innerHTML = parts.join(' + ') + ' ready';
      banner.style.display = '';
      permissionGranted = true;
    }}
  }} catch (e) {{
    banner.className = 'device-banner warning';
    banner.innerHTML = 'Cannot detect devices: ' + e.message;
    banner.style.display = '';
  }}
}}

async function requestPermission() {{
  const banner = document.getElementById('deviceBanner');
  try {{
    const stream = await navigator.mediaDevices.getUserMedia({{ audio: true, video: true }});
    stream.getTracks().forEach(t => t.stop());
    permissionGranted = true;
    await checkDevices();
    log('Device access granted', 'success');
  }} catch (e) {{
    if (e.name === 'NotAllowedError') {{
      banner.className = 'device-banner warning';
      banner.innerHTML = 'Permission denied. Check browser settings to allow microphone/camera access.';
      log('Device permission denied', 'error');
    }} else if (e.name === 'NotFoundError') {{
      // Try audio only
      try {{
        const stream = await navigator.mediaDevices.getUserMedia({{ audio: true }});
        stream.getTracks().forEach(t => t.stop());
        permissionGranted = true;
        await checkDevices();
        log('Microphone access granted (no camera)', 'success');
      }} catch (e2) {{
        banner.className = 'device-banner warning';
        banner.innerHTML = 'No devices available. You can join as a viewer.';
        log('No media devices found', 'warning');
      }}
    }} else {{
      banner.className = 'device-banner warning';
      banner.innerHTML = 'Device error: ' + e.message;
      log('Device error: ' + e.message, 'error');
    }}
  }}
}}

checkDevices();
let statsInterval = null;

function log(msg, cls) {{
  const el = document.getElementById('log');
  const d = document.createElement('div');
  d.textContent = '[' + new Date().toLocaleTimeString() + '] ' + msg;
  if (cls) d.className = cls;
  el.appendChild(d);
  el.scrollTop = el.scrollHeight;
}}

function setStatus(state, text) {{
  const dot = document.getElementById('statusDot');
  const txt = document.getElementById('statusText');
  dot.className = 'status-dot ' + state;
  txt.textContent = text;
}}

// Mirror the server-side RtcAccount::parse rules exactly:
//   - all digits         → int uid (uint32)
//   - non-digits         → string account
//   - `s/` prefix        → string account (prefix stripped — so s/1232 means "1232" as string)
// Never silently coerces "423dd" to 423 like parseInt does.
//
// Returns:
//   kind       : 'int' | 'str'
//   num        : Number when kind==='int'
//   account    : String when kind==='str' (stripped of s/ prefix)
//   tokenArg   : what to send in the /api/token "uid" field (raw input is fine;
//                server understands s/ prefix). We just send the unmodified raw.
//   joinArg    : what to pass to AgoraRTC client.join (number or string)
//   label      : human-readable mode tag for logs
function classifyUid(raw) {{
  if (!raw) return {{ kind: 'int', num: 0, account: '',  tokenArg: '0',   joinArg: null,  label: 'int (auto)' }};

  // Rule 3 first — "s/" prefix forces string even for all-digit payloads
  if (raw.startsWith('s/')) {{
    const stripped = raw.slice(2);
    return {{ kind: 'str', num: 0, account: stripped, tokenArg: raw, joinArg: stripped, label: 'string account' }};
  }}
  // Rule 1 — all digits within u32 range
  if (/^\d+$/.test(raw)) {{
    const n = Number(raw);
    if (Number.isFinite(n) && n >= 0 && n <= 4294967295) {{
      return {{ kind: 'int', num: n, account: '', tokenArg: String(n), joinArg: n, label: 'int' }};
    }}
  }}
  // Rule 2 — fallback: everything else is a string account
  return {{ kind: 'str', num: 0, account: raw, tokenArg: raw, joinArg: raw, label: 'string account' }};
}}

async function fetchToken() {{
  const channel = document.getElementById('channelInput').value.trim() || 'test';
  const uidInput = document.getElementById('uidInput').value.trim();
  const uidKind = classifyUid(uidInput);

  // When the RTM panel is present, include the requested RTM user so the
  // fetched token covers both RTC + RTM for a consistent (uid, rtm_user) pair.
  // The server may override rtm_user_id when --rtm-user-id was pinned; we
  // reflect the authoritative value back into the input below.
  // Send the raw uid as typed. The server's RtcAccount::parse mirrors the
  // client rules: "423" → int, "423dd" → string, "s/1232" → string "1232".
  const body = {{ channel: channel, uid: uidKind.tokenArg }};
  const rtmInput = document.getElementById('rtmUserInput');
  if (rtmInput) {{
    const requested = rtmInput.value.trim();
    if (requested) body.rtm_user_id = requested;
  }}

  try {{
    const resp = await fetch('/api/token', {{
      method: 'POST',
      headers: {{ 'Content-Type': 'application/json' }},
      body: JSON.stringify(body)
    }});
    const data = await resp.json();
    if (data.error) throw new Error(data.error);
    document.getElementById('tokenInput').value = data.token;

    log('Token fetched' + (data.with_rtm ? ' (RTC + RTM)' : ''), 'success');
  }} catch (err) {{
    log('Fetch token error: ' + err.message, 'error');
  }}
}}

async function doJoin() {{
  const channel = document.getElementById('channelInput').value.trim() || 'test';
  const uidInput = document.getElementById('uidInput').value.trim();
  const uidKind = classifyUid(uidInput);
  // Agora RTC Web SDK accepts either a number (int uid) or a string (user
  // account). classifyUid gives us the correctly-typed value — never
  // coerced. `joinArg` is null when uid=0 (auto-assign by server).
  const joinUid = uidKind.joinArg;

  setStatus('connecting', 'Connecting...');
  log('Joining channel: ' + channel + ' uid: ' + (joinUid === null ? 'auto' : joinUid)
      + ' (' + uidKind.label + ')');

  // Use the token that's already in the textbox. If the user edited
  // channel/UID without clicking Fetch, the token won't match and the
  // RTC server rejects with invalid-token — which is what we want.
  const token = document.getElementById('tokenInput').value.trim();
  if (!token) {{
    log('No token — click Fetch first', 'error');
    setStatus('disconnected', 'No token');
    return;
  }}
  try {{
    log('Using token from textbox', 'success');
    console.log('App ID:', APP_ID);
    console.log('Channel:', channel);
    console.log('Token:', token);

    // Geofence — restrict media routing to a region. Must be set
    // BEFORE createClient. "GLOBAL" leaves the SDK at its default.
    const geoArea = document.getElementById('geoAreaSelect').value;
    if (geoArea && geoArea !== 'GLOBAL') {{
      AgoraRTC.setArea({{ areaCode: geoArea }});
      log('Geofence: ' + geoArea);
    }}

    // Create client
    client = AgoraRTC.createClient({{ mode: 'rtc', codec: 'vp8' }});

    client.on('user-published', async (user, mediaType) => {{
      await client.subscribe(user, mediaType);
      log('Subscribed to user ' + user.uid + ' (' + mediaType + ')', 'success');
      if (mediaType === 'video') {{
        addRemoteVideo(user);
      }}
      if (mediaType === 'audio') {{
        user.audioTrack.play();
      }}
    }});

    client.on('user-unpublished', (user, mediaType) => {{
      log('User ' + user.uid + ' unpublished ' + mediaType);
      if (mediaType === 'video') {{
        removeRemoteVideo(user.uid);
      }}
    }});

    client.on('user-left', (user) => {{
      log('User ' + user.uid + ' left');
      removeRemoteVideo(user.uid);
    }});

    client.on('network-quality', (stats) => {{
      const q = ['', 'Excellent', 'Good', 'Poor', 'Bad', 'Very Bad', 'Down'];
      const up = q[stats.uplinkNetworkQuality] || 'Unknown';
      const down = q[stats.downlinkNetworkQuality] || 'Unknown';
      document.getElementById('networkQuality').textContent = 'Up: ' + up + ' / Down: ' + down;
    }});

    client.on('connection-state-change', (curState, prevState) => {{
      log('Connection: ' + prevState + ' -> ' + curState);
      if (curState === 'CONNECTED') {{
        setStatus('connected', 'Connected - ' + channel);
      }} else if (curState === 'RECONNECTING') {{
        setStatus('connecting', 'Reconnecting...');
      }} else if (curState === 'DISCONNECTED') {{
        setStatus('disconnected', 'Disconnected');
      }}
    }});

    // Encryption (must be configured BEFORE client.join). Empty key →
    // no encryption. gcm2 modes pass the 32-byte salt from the input;
    // other modes accept just the key.
    const encModeId = parseInt(document.getElementById('encModeSelect').value, 10);
    const encKey    = document.getElementById('encKeyInput').value;
    if (encModeId !== 0 && encKey) {{
      const modeStr = ENC_MODE_NAMES[encModeId];
      const isGcm2  = encModeId === 7 || encModeId === 8;
      if (isGcm2) {{
        const saltB64 = document.getElementById('encSaltInput').value.trim();
        let salt;
        try {{ salt = saltFromBase64(saltB64); }}
        catch (e) {{ log('Salt is not valid base64', 'error'); return; }}
        if (salt.length !== 32) {{
          log('Salt must decode to 32 bytes (got ' + salt.length + ')', 'error');
          return;
        }}
        client.setEncryptionConfig(modeStr, encKey, salt);
        log('Encryption: ' + modeStr + ' (salt: ' + saltB64.slice(0, 12) + '…)');
      }} else {{
        client.setEncryptionConfig(modeStr, encKey);
        log('Encryption: ' + modeStr);
      }}
    }}

    // Join
    const joinedUid = await client.join(APP_ID, channel, token, joinUid);
    log('Joined as uid: ' + joinedUid, 'success');
    document.getElementById('joinBtn').style.display = 'none';
    document.getElementById('leaveBtn').style.display = '';

    // Create local tracks (skip gracefully if no devices)
    const tracks = [];
    try {{
      localAudio = await AgoraRTC.createMicrophoneAudioTrack();
      tracks.push(localAudio);
    }} catch (e) {{
      log('No microphone found, joining without audio', 'warning');
    }}
    try {{
      localVideo = await AgoraRTC.createCameraVideoTrack();
      tracks.push(localVideo);
      const localCell = document.getElementById('localCell');
      localCell.style.display = '';
      localVideo.play('localVideo');
    }} catch (e) {{
      log('No camera found, joining without video', 'warning');
    }}
    document.getElementById('localLabel').textContent = 'Local (uid: ' + joinedUid + ')';

    if (tracks.length > 0) {{
      await client.publish(tracks);
      log('Published local tracks (' + tracks.length + ')', 'success');
    }} else {{
      log('No media devices, joined as viewer only', 'warning');
    }}

  }} catch (err) {{
    log('Error: ' + err.message, 'error');
    setStatus('disconnected', 'Error');
  }}
}}

async function doLeave() {{
  try {{
    if (localAudio) {{ localAudio.close(); localAudio = null; }}
    if (localVideo) {{ localVideo.close(); localVideo = null; }}
    if (client) {{ await client.leave(); client = null; }}

    document.getElementById('localCell').style.display = 'none';
    // Remove all remote cells
    document.querySelectorAll('.remote-cell').forEach(el => el.remove());

    audioMuted = false;
    videoMuted = false;
    document.getElementById('muteAudioBtn').classList.remove('active');
    document.getElementById('muteAudioBtn').textContent = 'Mute Mic';
    document.getElementById('muteVideoBtn').classList.remove('active');
    document.getElementById('muteVideoBtn').textContent = 'Mute Cam';

    setStatus('disconnected', 'Disconnected');
    document.getElementById('joinBtn').style.display = '';
    document.getElementById('leaveBtn').style.display = 'none';
    document.getElementById('networkQuality').textContent = '';
    log('Left channel');
  }} catch (err) {{
    log('Leave error: ' + err.message, 'error');
  }}
}}

function addRemoteVideo(user) {{
  let cell = document.getElementById('remote-' + user.uid);
  if (!cell) {{
    cell = document.createElement('div');
    cell.className = 'video-cell remote-cell';
    cell.id = 'remote-' + user.uid;
    cell.innerHTML = '<div id="player-' + user.uid + '"></div><span class="video-label">Remote (uid: ' + user.uid + ')</span>';
    document.getElementById('videoGrid').appendChild(cell);
  }}
  user.videoTrack.play('player-' + user.uid);
}}

function removeRemoteVideo(uid) {{
  const cell = document.getElementById('remote-' + uid);
  if (cell) cell.remove();
}}

async function toggleMuteAudio() {{
  if (!client) return;
  if (creatingAudio) return;
  const btn = document.getElementById('muteAudioBtn');
  if (!localAudio) {{
    creatingAudio = true;
    try {{
      localAudio = await AgoraRTC.createMicrophoneAudioTrack();
      await client.publish([localAudio]);
      audioMuted = false;
      btn.classList.remove('active');
      btn.textContent = 'Mute Mic';
      log('Microphone enabled', 'success');
    }} catch (e) {{
      log('Cannot access microphone: ' + e.message, 'error');
    }} finally {{
      creatingAudio = false;
    }}
    return;
  }}
  audioMuted = !audioMuted;
  await localAudio.setEnabled(!audioMuted);
  btn.classList.toggle('active', audioMuted);
  btn.textContent = audioMuted ? 'Unmute Mic' : 'Mute Mic';
}}

async function toggleMuteVideo() {{
  if (!client) return;
  if (creatingVideo) return;
  const btn = document.getElementById('muteVideoBtn');
  if (!localVideo) {{
    creatingVideo = true;
    try {{
      localVideo = await AgoraRTC.createCameraVideoTrack();
      await client.publish([localVideo]);
      const localCell = document.getElementById('localCell');
      localCell.style.display = '';
      localVideo.play('localVideo');
      videoMuted = false;
      btn.classList.remove('active');
      btn.textContent = 'Mute Cam';
      log('Camera enabled', 'success');
    }} catch (e) {{
      log('Cannot access camera: ' + e.message, 'error');
    }} finally {{
      creatingVideo = false;
    }}
    return;
  }}
  videoMuted = !videoMuted;
  await localVideo.setEnabled(!videoMuted);
  btn.classList.toggle('active', videoMuted);
  btn.textContent = videoMuted ? 'Unmute Cam' : 'Mute Cam';
}}

function toggleStats() {{
  const panel = document.getElementById('statsPanel');
  const btn = document.getElementById('statsBtn');
  const visible = panel.classList.toggle('visible');
  btn.classList.toggle('active', visible);
  if (visible) {{
    updateStats();
    statsInterval = setInterval(updateStats, 1000);
  }} else {{
    clearInterval(statsInterval);
    statsInterval = null;
  }}
}}

async function updateStats() {{
  if (!client) {{ document.getElementById('statsPanel').textContent = 'Not connected'; return; }}
  try {{
    const rtcStats = client.getRTCStats();
    const localStats = localVideo ? client.getLocalVideoStats() : {{}};
    let text = 'Duration: ' + rtcStats.Duration + 's\n';
    text += 'Users: ' + rtcStats.UserCount + '\n';
    text += 'Send bitrate: ' + ((rtcStats.SendBitrate || 0) / 1000).toFixed(0) + ' kbps\n';
    text += 'Recv bitrate: ' + ((rtcStats.RecvBitrate || 0) / 1000).toFixed(0) + ' kbps\n';
    if (localStats.sendResolutionWidth) {{
      text += 'Video: ' + localStats.sendResolutionWidth + 'x' + localStats.sendResolutionHeight + ' @ ' + localStats.sendFrameRate + 'fps\n';
    }}
    document.getElementById('statsPanel').textContent = text;
  }} catch(e) {{
    document.getElementById('statsPanel').textContent = 'Error: ' + e.message;
  }}
}}

// ── Slogan: random per page load, fixed for the session ─────────
const SLOGANS = [
  // real-time / networking
  "real-time is the only time",
  "latency is a suggestion, not a law",
  "every millisecond matters",
  "speed of thought, speed of sound",
  "bits in motion, minds in sync",
  "zero delay, all play",
  "the network is now",
  "ping travels at the speed of light",
  "if it's not real-time, it's history",
  "packets fly, conversations thrive",
  // voice / natural conversation
  "your true voice, heard",
  "nature's voice, zero friction",
  "real conversations, at the speed of speech",
  "voice is better, always",
  "speak naturally, be understood",
  "no keyboards, no clicks — just talk",
  "the fastest interface is your voice",
  "from thought to speech to action",
  "say it once, mean it always",
  "talk like you mean it",
  "conversations that flow",
  "every word in its moment",
  "audio is the new UI",
  "speech was the first API",
  "presence over pixels",
];
document.getElementById('slogan').textContent = SLOGANS[Math.floor(Math.random() * SLOGANS.length)];

// ── Fetch button enable/disable ─────────────────────────────────
// Enabled only when all required user-id fields are filled. The token
// is NOT auto-cleared when inputs change — the user drives it: if they
// edit without clicking Fetch, Join/Login will use the stale token and
// the server will reject with an invalid-token error, which is
// intentional and informative.
function updateFetchState() {{
  const channel = document.getElementById('channelInput').value.trim();
  const uid     = document.getElementById('uidInput').value.trim();
  const rtmIn   = document.getElementById('rtmUserInput');
  const rtmVal  = rtmIn ? rtmIn.value.trim() : 'n/a';
  const ok = channel && uid && rtmVal;
  const btn = document.getElementById('fetchBtn');
  if (btn) btn.disabled = !ok;
}}
updateFetchState();

// Auto-fetch on load only if all inputs are ready.
if (!document.getElementById('fetchBtn').disabled) {{
  fetchToken();
}}

{rtm_js}
</script>
{copy_link}
</body>
</html>"##,
        app_id_display = app_id_display,
        app_id_label = app_id_label,
        default_channel = default_channel,
        default_uid = default_uid,
        app_id = app_id,
        rtm_css = rtm_css,
        rtm_section = rtm_section,
        rtm_sdk_script = rtm_sdk_script,
        rtm_js = rtm_js,
        copy = crate::web_server::access::copy_link_button("copy-btn"),
        copy_link = crate::web_server::access::COPY_LINK,
    )
}

#[cfg(test)]
mod tests {
    use super::*;

    #[test]
    fn server_cleanup_tolerates_another_remover_but_preserves_other_errors() {
        let _profile = crate::test_profile::temp();
        let dir = servers_dir();
        std::fs::create_dir_all(&dir).unwrap();
        let path = dir.join("cleanup.json");
        std::fs::write(&path, "registered").unwrap();
        unregister_server("cleanup").unwrap();
        // The command and daemon both clean up the same registration.
        unregister_server("cleanup").unwrap();
        std::fs::create_dir(&path).unwrap();
        assert!(unregister_server("cleanup").is_err());
    }

    fn entry(kind: &str, local: &str, lan: &str) -> ServerEntry {
        ServerEntry {
            id: format!("{kind}-1"),
            pid: 7,
            kind: kind.into(),
            port: 8443,
            channel: String::new(),
            local_url: local.into(),
            network_url: lan.into(),
            started_at: 1_000_000,
            ..Default::default()
        }
    }

    /// STATUS: a ConvoAI agent's polled state; any other listed server is
    /// running, flagged when its page has no access code.
    #[test]
    fn status_and_url_of_each_kind() {
        let coded = entry("files", "https://localhost:1/?t=abc", "https://lan:1/a.md?x=1&t=abc");
        assert_eq!(server_status(&coded), "running");
        assert_eq!(page_url(&coded), Some("https://lan:1/a.md?x=1&t=abc"));
        let old = entry("files", "https://localhost:1/", "https://lan:1/");
        assert_eq!(server_status(&old), "running (no access code)");
        // A query named like the code isn't one.
        assert!(!has_access_code("https://lan:1/?at=1&tt=2"));
        // Webhooks: the console is local only.
        let hooks = entry("webhooks", "http://127.0.0.1:9090/?t=abc", "");
        assert_eq!(page_url(&hooks), Some("http://127.0.0.1:9090/?t=abc"));
        // A ConvoAI background agent: its polled state, no page.
        let mut convo = entry("convo", "", "");
        assert_eq!(server_status(&convo), "—");
        convo.last_status = Some("RUNNING".into());
        assert_eq!(server_status(&convo), "RUNNING");
        assert_eq!(page_url(&convo), None);
    }

    /// `serv list <id>` shows every URL the server printed, each with its code,
    /// and says whether it has one.
    #[test]
    fn info_shows_every_url() {
        let mut s = entry("files", "https://localhost:1/?t=abc", "https://lan:1/?t=abc");
        s.links = vec![
            ServerLink { label: "Cloudflared".into(), url: "https://x.trycloudflare.com/?t=abc".into() },
            ServerLink { label: "Custom".into(), url: "https://dev.box:1/?t=abc".into() },
        ];
        let text = server_info(&s, 1_000_000 + 7200, std::path::Path::new("/srv"));
        assert_eq!(
            text,
            "ID:          files-1\n\
             Kind:        files\n\
             PID:         7\n\
             Port:        8443\n\
             Status:      running\n\
             Started:     1970-01-12 13:46 UTC (2 h ago)\n\
             Local:       https://localhost:1/?t=abc\n\
             LAN:         https://lan:1/?t=abc\n\
             Cloudflared: https://x.trycloudflare.com/?t=abc\n\
             Custom:      https://dev.box:1/?t=abc\n\
             Access:      access code in every URL (`?t=…`); open them as printed\n\
             Log:         /srv/files-1.log\n"
        );
        let old = server_info(&entry("files", "https://localhost:1/", ""), 1_000_000, std::path::Path::new("/srv"));
        assert!(old.contains("Access:      no access code (started before 0.8.1)"), "{old}");
        let convo = server_info(&entry("convo", "", ""), 1_000_000, std::path::Path::new("/srv"));
        assert!(convo.contains("Page:        none (a ConvoAI background agent: `atem serv attach convo-1`)"), "{convo}");
    }

    /// The list shows a Custom URL first (stored links; for an older entry,
    /// its log's `Custom:` lines), else LAN, else local.
    #[test]
    fn the_list_prefers_custom_urls() {
        let dir = tempfile::tempdir().unwrap();
        let mut s = entry("files", "https://localhost:1/a.md?t=abc", "https://lan:1/a.md?t=abc");
        assert_eq!(list_url(&s, dir.path()).as_deref(), Some("https://lan:1/a.md?t=abc"));
        s.links = vec![
            ServerLink { label: "Cloudflared".into(), url: "https://x.trycloudflare.com/a.md?t=abc".into() },
            ServerLink { label: "Custom".into(), url: "https://box.vpn:1/a.md?t=abc".into() },
        ];
        assert_eq!(list_url(&s, dir.path()).as_deref(), Some("https://box.vpn:1/a.md?t=abc"));
        // An older entry: no links; its log has what it printed.
        let old = entry("files", "https://localhost:2/", "https://lan:2/");
        std::fs::write(
            dir.path().join("files-1.log"),
            "atem serv files\n  Local:   https://localhost:2/\n  Network: https://lan:2/\n  Custom:  https://genie.vpn:2/\nGET /\n",
        )
        .unwrap();
        assert_eq!(list_url(&old, dir.path()).as_deref(), Some("https://genie.vpn:2/"));
        let info = server_info(&old, 1_000_000, dir.path());
        assert!(info.contains("Custom:      https://genie.vpn:2/\n"), "{info}");
    }

    /// Entries written before `links` existed still parse.
    #[test]
    fn entries_without_links_still_parse() {
        let old = r#"{"id":"files-1","pid":7,"kind":"files","port":1,"channel":"","local_url":"","network_url":"","started_at":1}"#;
        let e: ServerEntry = serde_json::from_str(old).unwrap();
        assert!(e.links.is_empty());
    }

    #[test]
    fn server_entry_round_trip_with_status_field() {
        // Regression: serializing/deserializing must preserve the new
        // last_status / last_checked_at fields. Also: entries written
        // before this field existed (no key in JSON) must still parse.
        let e = ServerEntry {
            id: "atem-convo-x".into(),
            pid: 1234,
            kind: "convo".into(),
            port: 0,
            channel: "atem-convo-x".into(),
            local_url: String::new(),
            network_url: String::new(),
            started_at: 1700000000,
            last_status: Some("RUNNING".into()),
            last_checked_at: Some(1700000060),
            ..Default::default()
        };
        let json = serde_json::to_string(&e).unwrap();
        let back: ServerEntry = serde_json::from_str(&json).unwrap();
        assert_eq!(back.last_status.as_deref(), Some("RUNNING"));
        assert_eq!(back.last_checked_at, Some(1700000060));

        // Pre-status-field entries (no last_status / last_checked_at
        // keys) — serde defaults them to None thanks to #[serde(default)].
        let legacy = r#"{
            "id": "rtc-x",
            "pid": 1,
            "kind": "rtc",
            "port": 8443,
            "channel": "x",
            "local_url": "https://localhost:8443",
            "network_url": "https://192-168-1-1.sslip.io:8443",
            "started_at": 1700000000
        }"#;
        let parsed: ServerEntry = serde_json::from_str(legacy).unwrap();
        assert!(parsed.last_status.is_none());
        assert!(parsed.last_checked_at.is_none());
    }

    #[test]
    fn resolve_id_or_index_passes_through_literal_id() {
        // Non-numeric strings are returned verbatim — no registry lookup.
        let out = resolve_id_or_index("atem-convo-some-channel-0001").unwrap();
        assert_eq!(out, "atem-convo-some-channel-0001");
    }

    #[test]
    fn resolve_id_or_index_rejects_invalid_index() {
        let _profile = crate::test_profile::temp();
        // 0 (out of 1-based range) and very large numbers should fail
        // when no servers are running. Without writing real registry
        // files we can at least confirm the error path triggers.
        assert!(resolve_id_or_index("0").is_err());
        assert!(resolve_id_or_index("999").is_err());
    }

    #[test]
    fn html_page_contains_app_id_and_channel() {
        let _profile = crate::test_profile::temp();
        let html = build_html_page(
            "abc123def456ghij", None, "my-test-channel", "0", false, "0",
        );
        // Full App ID is shown in both the visible header and the
        // JS config — truncation was removed; operators want to copy
        // the whole thing.
        assert!(html.contains("abc123def456ghij"));
        assert!(html.contains("my-test-channel"));
        assert!(html.contains("data-atem-copy-link"), "Copy link missing");
        assert!(html.contains(crate::web_server::access::LINK_PATH));
    }

    #[test]
    fn html_page_has_rtm_section_when_enabled() {
        let _profile = crate::test_profile::temp();
        let html = build_html_page(
            "abc123def456ghij", None, "chan", "42", true, "alice",
        );
        // RTM SDK loaded
        assert!(html.contains("agora-rtm"), "RTM SDK script missing");
        // RTM UI region visible
        assert!(html.contains("Signaling"),      "RTM UI header missing");
        assert!(html.contains("rtmLoginBtn"),    "RTM login button missing");
        assert!(html.contains("rtmSendBtn"),     "RTM send button missing");
        // Default RTM user is embedded
        assert!(html.contains("alice"),          "default RTM user missing");
    }

    #[test]
    fn html_page_has_no_rtm_section_when_disabled() {
        let _profile = crate::test_profile::temp();
        let html = build_html_page(
            "abc123def456ghij", None, "chan", "42", false, "0",
        );
        assert!(!html.contains("Signaling"),   "RTM UI should not render without --with-rtm");
        assert!(!html.contains("rtmLoginBtn"), "RTM button should not render");
    }

    #[test]
    fn server_id_format() {
        assert_eq!(server_id("rtc", "demo", 8443), "rtc-demo-8443");
        assert_eq!(server_id("rtc", "test", 0), "rtc-test-0");
    }

    #[test]
    fn servers_dir_under_config() {
        let _profile = crate::test_profile::temp();
        let dir = servers_dir();
        let dir_str = dir.to_string_lossy();
        assert!(dir_str.contains("atem"));
        assert!(dir_str.ends_with("servers"));
    }
}
