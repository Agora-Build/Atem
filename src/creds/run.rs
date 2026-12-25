//! `atem cred run NAME… [--env-file FILE] -- COMMAND`
//! (designs/credentials.md "`atem cred run`", "Connections on the host"): a
//! command with credentials in its environment.
//!
//! Every credential is looked up before anything starts, all in one read
//! ([`Lookups::read`], as `atem cred get`'s): one that fails ends it with
//! its exit code. The command then runs as this process's child:
//!
//! - a named value is the variable of its name; an Agora connection sets
//!   `AGORA_APP_ID`, by which `atem token` and `atem serv` find it again; a
//!   connection with a `base_url` sets `<SERVICE>_BASE_URL` and
//!   `<SERVICE>_API_KEY`: the address of a key proxy in this process
//!   (`runtime::key_proxy`) and its token, both gone when the command ends;
//! - outside a session it has this process's own input and output. In one,
//!   its output passes through here and each value and token in it is
//!   replaced ([`Hidden`]).
use std::collections::BTreeMap;
use std::ffi::OsString;
use std::io::Write;
use std::os::fd::{AsRawFd, RawFd};
use std::os::unix::process::ExitStatusExt;
use std::path::PathBuf;
use std::process::{ExitStatus, Stdio};
use std::sync::Arc;

use atem_client::credentials::{Reference, Scope};
use tokio::io::{AsyncRead, AsyncReadExt};
use tokio::process::Child;
use tokio::signal::unix::{SignalKind, signal};
use zeroize::Zeroizing;

use super::Exit;
use super::agora;
use super::cmd::Lookups;
use super::hidden::Hidden;
use super::names::HostDefault;
use super::place::Told;
use super::read::{Failure, Reader, Take};
use crate::memory::cred_keys::OpenedContent;
use crate::runtime::key_proxy::{
    self, Api, KeyHeader, KeyProxy, KeySource, ProxyRefusal, UpstreamKey,
};
use crate::runtime::{dotenv, worker_creds};

const AGORA_APP_ID: &str = "AGORA_APP_ID";
const AGORA_APP_CERTIFICATE: &str = "AGORA_APP_CERTIFICATE";

/// `atem cred run`: ends with the command's own exit code, a signal's as a
/// shell reports it.
pub async fn run(
    names: Vec<String>,
    env_file: Option<PathBuf>,
    command: Vec<OsString>,
) -> anyhow::Result<()> {
    worker_creds::harden();
    let status = ran(names, env_file, command)
        .await
        .map_err(|failure| Exit::of("atem cred", &failure))?;
    let code = status
        .code()
        .unwrap_or_else(|| 128 + status.signal().unwrap_or_default());
    match u8::try_from(code) {
        Ok(0) => Ok(()),
        code => Err(Exit {
            code: code.unwrap_or(1),
            message: String::new(),
        }
        .into()),
    }
}

fn usage(detail: impl Into<String>) -> Failure {
    Failure::new(1, "usage", detail)
}

async fn ran(
    names: Vec<String>,
    env_file: Option<PathBuf>,
    command: Vec<OsString>,
) -> Result<ExitStatus, Failure> {
    let lines = match &env_file {
        Some(path) => {
            let file = path.display().to_string();
            let bytes = std::fs::read(path).map_err(|e| usage(format!("{file}: {e}")))?;
            dotenv::parse(&file, &bytes, None).map_err(|e| usage(e.to_string()))?
        }
        None => BTreeMap::new(),
    };
    let lookups = Lookups::default();
    let (named, lines) = lookups
        .read(&Told::default(), true, move |reader, order, defaults| {
            let find = |word: &str| {
                Credential::find(reader, order, word, defaults).map_err(|f| f.naming(word))
            };
            let named: Vec<Credential> = names.iter().map(|n| find(n)).collect::<Result<_, _>>()?;
            let mut filled = Vec::new();
            for (var, text) in lines {
                filled.push(match agora::reference(&text) {
                    Some(word) => (var, Line::Credential(find(word)?)),
                    None => (var, Line::Text(text)),
                });
            }
            Ok((named, filled))
        })
        .await?;
    let mut environment = Environment::default();
    for credential in named {
        environment.name(credential).await?;
    }
    for (var, line) in lines {
        environment.line(&var, line)?;
    }
    environment.run(&command, lookups.in_session()).await
}

/// A line of an env file.
enum Line {
    Text(String),
    /// `credential:REF`.
    Credential(Credential),
}

/// A credential found, and what a command gets of it.
struct Credential {
    reference: Reference,
    gives: Gives,
}

enum Gives {
    /// A named value's value.
    Value(Zeroizing<String>),
    /// An Agora connection's App ID.
    AppId(String),
    /// A connection's `base_url` and `api_key`, for the local address.
    Service(UpstreamKey),
}

impl Credential {
    /// The one `word` means, by the lookup of `atem cred get`; a
    /// connection's `api_key` is taken only when there is a `base_url` to
    /// send it to.
    fn find(
        reader: &Reader<'_>,
        order: &[Scope],
        word: &str,
        defaults: &[HostDefault],
    ) -> Result<Self, Failure> {
        let found = reader.find(order, word, defaults, &Take::Content)?;
        let name = found.reference.as_str();
        let gives = match (&found.content, found.app_id()) {
            (OpenedContent::Value(value), _) => Gives::Value(value.clone()),
            (_, Some(app_id)) => Gives::AppId(app_id.to_string()),
            (OpenedContent::Connection(public), None) => {
                let Some(base_url) = public.get("base_url") else {
                    return Err(usage(format!(
                        "{name} has no base_url, so there is nothing a command can use"
                    )));
                };
                let key = reader.find(order, name, defaults, &Take::Key)?;
                // Never one version's key to another's address.
                if (&key.scope, key.version) != (&found.scope, found.version) {
                    return Err(Failure::unavailable(format!(
                        "{name} was changed while it was read; run it again"
                    )));
                }
                let OpenedContent::Value(key) = key.content else {
                    return Err(agora::another_answer());
                };
                Gives::Service(UpstreamKey {
                    base_url: base_url.clone(),
                    header: KeyHeader::Bearer(key),
                })
            }
            _ => return Err(agora::another_answer()),
        };
        Ok(Self {
            reference: found.reference,
            gives,
        })
    }
}

/// The one key of a command's local address.
struct Held(Arc<UpstreamKey>);

impl KeySource for Held {
    fn current(&self) -> Result<Arc<UpstreamKey>, ProxyRefusal> {
        Ok(self.0.clone())
    }

    /// The command keeps what it was given.
    fn invalidate(&self, _: &Arc<UpstreamKey>) {}
}

/// Whether `name` can be a variable's.
fn is_variable(name: &str) -> bool {
    !name.starts_with(|c: char| c.is_ascii_digit())
        && name.chars().all(|c| c.is_ascii_alphanumeric() || c == '_')
}

/// How the variables of a connection to `service` begin: its letters in
/// upper case, `_` for every other character.
fn prefix(service: &str) -> String {
    let of = |c: char| match c {
        c if c.is_ascii_alphabetic() => c.to_ascii_uppercase(),
        _ => '_',
    };
    service.chars().map(of).collect()
}

/// What the command's environment gets.
#[derive(Default)]
struct Environment {
    set: BTreeMap<String, Zeroizing<String>>,
    /// The secrets in it, each with what is shown in its place.
    hidden: Vec<(Zeroizing<String>, String)>,
    /// Held while the command runs.
    addresses: Vec<KeyProxy>,
}

impl Environment {
    fn set(&mut self, var: &str, value: Zeroizing<String>) -> Result<(), Failure> {
        match self.set.insert(var.to_string(), value) {
            Some(_) => Err(usage(format!("{var} would be set twice"))),
            None => Ok(()),
        }
    }

    /// `value`, `reference`'s, as the variable `var`; hidden in the output.
    fn secret(
        &mut self,
        var: &str,
        value: Zeroizing<String>,
        reference: &Reference,
    ) -> Result<(), Failure> {
        let shown = format!("[{} hidden by Atem]", reference.as_str());
        self.hidden.push((value.clone(), shown));
        self.set(var, value)
    }

    /// A credential named on the command line.
    async fn name(&mut self, credential: Credential) -> Result<(), Failure> {
        let Credential { reference, gives } = credential;
        let name = reference.as_str();
        match gives {
            Gives::Value(value) if is_variable(name) => self.secret(name, value, &reference),
            Gives::Value(_) => Err(usage(format!(
                "{name} isn't a valid variable name; write VAR=credential:{name} in a file and give it with --env-file"
            ))),
            Gives::AppId(app_id) => self.set(AGORA_APP_ID, app_id.into()),
            Gives::Service(key) => {
                let proxy = address(key).await.map_err(|e| {
                    Failure::unavailable(format!("no local address for {name}: {e:#}"))
                })?;
                let service = prefix(reference.service().unwrap_or_default());
                let url = format!("http://127.0.0.1:{}", proxy.port());
                let token = proxy.token().to_string();
                self.addresses.push(proxy);
                self.set(&format!("{service}_BASE_URL"), url.into())?;
                self.secret(&format!("{service}_API_KEY"), token.into(), &reference)
            }
        }
    }

    /// A line of the env file.
    fn line(&mut self, var: &str, line: Line) -> Result<(), Failure> {
        let Credential { reference, gives } = match line {
            Line::Text(text) => return self.set(var, text.into()),
            Line::Credential(credential) => credential,
        };
        match gives {
            Gives::Value(value) => self.secret(var, value, &reference),
            Gives::AppId(app_id) => self.set(var, app_id.into()),
            Gives::Service(_) => {
                let service = prefix(reference.service().unwrap_or_default());
                Err(usage(format!(
                    "{} can't fill in {var}: it gives two variables, {service}_BASE_URL and {service}_API_KEY; name it on the command line",
                    reference.as_str()
                )))
            }
        }
    }

    /// The command's whole environment: this process's with what is set. An
    /// App ID that is set comes without the certificate another one had.
    fn whole(&self) -> Vec<(OsString, OsString)> {
        let app = self.set.contains_key(AGORA_APP_ID);
        let mut vars: Vec<(OsString, OsString)> = std::env::vars_os()
            .filter(|(name, _)| !(app && name == AGORA_APP_CERTIFICATE))
            .collect();
        let set = self.set.iter();
        vars.extend(set.map(|(var, value)| (var.into(), value.as_str().into())));
        if self.addresses.is_empty() {
            vars
        } else {
            worker_creds::to_loopback(vars)
        }
    }

    /// Runs `command` to its end, through [`Relay`]s in a session. Ctrl-C
    /// and Ctrl-\ are the command's to act on, as the terminal sends them
    /// to it too; what asks this process to end is passed on to it.
    async fn run(self, command: &[OsString], in_session: bool) -> Result<ExitStatus, Failure> {
        let program = command[0].display();
        let failed = |e: std::io::Error| Failure::new(1, "command", format!("{program}: {e}"));
        let mut child = tokio::process::Command::new(&command[0]);
        child.args(&command[1..]).env_clear().envs(self.whole());
        if in_session {
            child.stdout(Stdio::piped()).stderr(Stdio::piped());
        }
        let _typed = [SignalKind::interrupt(), SignalKind::quit()].map(signal);
        let mut terminate = signal(SignalKind::terminate()).map_err(failed)?;
        let mut hangup = signal(SignalKind::hangup()).map_err(failed)?;
        let mut child = child.spawn().map_err(failed)?;
        let hidden = Hidden::new(self.hidden);
        let mut out = Relay::new(child.stdout.take(), std::io::stdout(), &hidden);
        let mut err = Relay::new(child.stderr.take(), std::io::stderr(), &hidden);
        let status = loop {
            tokio::select! {
                () = out.pass() => {}
                () = err.pass() => {}
                status = child.wait() => break status.map_err(failed)?,
                _ = terminate.recv() => pass_on(&child, libc::SIGTERM),
                _ = hangup.recv() => pass_on(&child, libc::SIGHUP),
            }
        };
        out.end().await;
        err.end().await;
        Ok(status)
    }
}

/// Sends `child`, not waited for yet, `signal`.
fn pass_on(child: &Child, signal: libc::c_int) {
    if let Some(pid) = child.id() {
        // SAFETY: the pid is this process's own child, not reaped.
        unsafe { libc::kill(pid as libc::pid_t, signal) };
    }
}

/// The local address for `key`.
async fn address(mut key: UpstreamKey) -> anyhow::Result<KeyProxy> {
    #[cfg(debug_assertions)]
    if let KeyHeader::Bearer(value) = &mut key.header {
        crate::runtime::cred_launch::to_test_upstream(&mut key.base_url, value);
    }
    #[cfg(not(debug_assertions))]
    let _ = &mut key;
    worker_creds::lock_key(&key);
    let limits = worker_creds::proxy_limits(Api::Connection, &key.base_url);
    key_proxy::start(Arc::new(Held(Arc::new(key))), limits).await
}

/// One output of the command, passed on with the values in it hidden.
struct Relay<'a, R, W> {
    /// Until its end, or until nobody reads it here any more.
    from: Option<R>,
    to: W,
    hidden: &'a Hidden,
    /// Read and not passed on: it may be the start of a value.
    held: Vec<u8>,
}

impl<'a, R: AsyncRead + AsRawFd + Unpin, W: Write> Relay<'a, R, W> {
    fn new(from: Option<R>, to: W, hidden: &'a Hidden) -> Self {
        Self {
            from,
            to,
            hidden,
            held: Vec::new(),
        }
    }

    /// Passes on what the next read gives; never done once it is closed.
    async fn pass(&mut self) {
        let Some(from) = &mut self.from else {
            return std::future::pending().await;
        };
        let mut buf = [0; 8 << 10];
        let n = from.read(&mut buf).await.unwrap_or(0);
        self.write(&buf[..n], n > 0);
        if n == 0 {
            self.from = None;
        }
    }

    /// The command ended: what it had written by then. A program it left
    /// running isn't waited for.
    async fn end(&mut self) {
        let Some(from) = &mut self.from else { return };
        let mut rest = vec![0; unread(from.as_raw_fd())];
        if from.read_exact(&mut rest).await.is_ok() {
            self.write(&rest, false);
        }
    }

    fn write(&mut self, bytes: &[u8], more: bool) {
        self.held.extend_from_slice(bytes);
        let (text, done) = self.hidden.pass(&self.held, more);
        self.held.drain(..done);
        if self
            .to
            .write_all(&text)
            .and_then(|()| self.to.flush())
            .is_err()
        {
            self.from = None;
        }
    }
}

/// The bytes waiting in the pipe `fd`.
fn unread(fd: RawFd) -> usize {
    let mut waiting: libc::c_int = 0;
    // SAFETY: FIONREAD writes one int, to `waiting`.
    unsafe { libc::ioctl(fd, libc::FIONREAD, &mut waiting) };
    usize::try_from(waiting).unwrap_or(0)
}
