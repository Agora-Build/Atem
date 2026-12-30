//! `load` (session-v1 R9.18): what is used of this machine, for the owner's
//! apps, as the terminal's status row shows it. `crate::health` reads it,
//! never this pass.
//!
//! Each native member's attachment that may view gets the newest reading
//! once it was sent its first `sessions`, then every next one, with the disks
//! of the sessions it sees. No service, integration or browser grant gets
//! any. Nothing of it is stored or logged.
use super::*;
use crate::health::{Reading, Watch};
use atem_client::session::load::Load;

#[derive(Default)]
pub(super) struct Loads {
    /// From the first pass on.
    pub(super) watch: Option<Watch>,
    /// The number of the reading each attachment was last sent.
    sent: HashMap<String, u64>,
    /// The field of a `load` that couldn't be made, logged once.
    pub(super) refused: Option<&'static str>,
}

impl Loads {
    /// An attachment that is gone.
    pub(super) fn forget_attachment(&mut self, attachment: &str) {
        self.sent.remove(attachment);
    }
}

impl HostBridge {
    pub(super) fn load_pass(&mut self, cx: &Cx) {
        let folders = cx.sessions.values().map(|session| &session.cwd);
        let watch = self
            .loads
            .watch
            .get_or_insert_with(|| Watch::start(folders.clone()));
        watch.set_folders(folders);
        let now = watch.now();
        if now.number == 0 {
            return;
        }
        for attachment in self.host.registry_subscribers() {
            if self.loads.sent.get(&attachment) == Some(&now.number)
                || !self.r9.is_native(&attachment)
            {
                continue;
            }
            match self.load_of(&now, &attachment, cx) {
                Ok(load) => self.r9.send_load(&attachment, &load, host_now().mono_ms),
                // An app would close its channel on it.
                Err(field) => {
                    if self.loads.refused.replace(field).is_none() {
                        eprintln!("atem runtime: the machine's numbers aren't sent: {field}");
                    }
                }
            }
            self.loads.sent.insert(attachment, now.number);
        }
    }

    /// `now` for `attachment`: the disks of the sessions it sees. `Err`: the
    /// field that breaks its rule.
    pub(super) fn load_of(
        &self,
        now: &Reading,
        attachment: &str,
        cx: &Cx,
    ) -> Result<Load, &'static str> {
        let disks = cx
            .sessions
            .iter()
            .filter_map(|(id, session)| Some((id.to_string(), *now.disks.get(&session.cwd)?)))
            .filter(|(sid, _)| self.per.get(sid).is_some_and(|per| per.registered))
            .filter(|(sid, _)| self.host.sees_session(attachment, sid))
            .collect();
        Load::new(now.cpu, now.cpu_long, now.memory, disks)
    }
}
