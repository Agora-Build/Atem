//! Who may ask about a task, in the bridge (design I.4.5, I.5.5; host-work-v1
//! §11.2 "Authority"; step 4's Decision 15): the interaction rule
//! ([`interaction`]) on the host's own grounds, and what a service is refused
//! while its control standing decides. The requests of this host's own
//! agents and terminal (`local`) don't come here: the bridge answers them for
//! the task's own session or the owner's terminal (`collab_reply`,
//! `collab_cancel`).
use super::*;
use crate::runtime::delegated::authority::{Caller, Grounds, Refused, interaction};
use crate::runtime::delegated::start::StartTask;

impl HostBridge {
    /// A service sender's requests while its control standing decides
    /// them (design I.5.5 step 2, ruling T32b): `busy` while the control state can't
    /// be read (its revocation and hold are unknown: I1's answer, before
    /// any other refusal), and
    /// `forbidden` once a control record revoked it: the host refuses all
    /// its future requests, whatever they ask (a new task or a notice, an
    /// attachment, a launch or its query, the profiles, its own tasks),
    /// from the standings committed (Decision 16). Natives, browser grants
    /// and `local` don't depend on control records: nothing.
    pub(super) fn service_refused(&self, a: &Sender) -> Result<(), HostWorkError> {
        let Some(authority) = a.remote() else {
            return Ok(());
        };
        let principal = authority.name();
        let Some(list) = self.open_list() else {
            return Ok(());
        };
        if crate::runtime::delegated::active_service(&principal, list).is_none() {
            return Ok(());
        }
        if self.controls_unchecked() {
            return Err("busy".into());
        }
        let revoked = self
            .start_view()
            .standings
            .get(&principal)
            .is_some_and(|standing| standing.revoked.is_some());
        if revoked {
            return Err("forbidden".into());
        }
        Ok(())
    }

    /// Who `a` is to the task `r` (design I.4.5, Decision 15): its sender with
    /// current authority, or the owner. A service sender is
    /// `Refused::Unchecked` (`busy`) while the control state can't be read
    /// (ruling T32b); the owner still reads. Read on the host's device list
    /// while it is open and serving, the sender's control standing, and a
    /// grant's expiry against the later of the wall clock (what resolved the
    /// caller's channel authority) and the delegated clock's `D`, which never
    /// trails it in a real build.
    pub(super) fn delegated_caller(&self, a: &Sender, r: &WorkRecord) -> Result<Caller, Refused> {
        self.delegated_caller_by(a, r, interaction)
    }

    /// [`HostBridge::delegated_caller`] under `rule` ([`interaction`], or
    /// `work_interrupt`'s `interrupter`), on the same grounds.
    pub(super) fn delegated_caller_by(
        &self,
        a: &Sender,
        r: &WorkRecord,
        rule: crate::runtime::delegated::authority::Rule,
    ) -> Result<Caller, Refused> {
        let Some(authority) = a.remote() else {
            return Err(Refused::NotTheSender);
        };
        let Some(list) = self.open_list() else {
            return Err(Refused::NoList);
        };
        let standing = self
            .start_view()
            .standings
            .get(&r.delegated.principal)
            .cloned()
            .unwrap_or_default();
        let now_d = self.start_view().now_d_ms.unwrap_or(0);
        let host_id = self.host.context().atem_device_id.clone();
        let task = StartTask::of(r);
        let (session, project) = task.reaches(&self.projects());
        rule(
            &authority.name(),
            authority.key.as_bytes(),
            &r.delegated,
            session,
            &Grounds {
                list,
                standing: &standing,
                // A service's standing can't be checked (ruling T32b).
                unchecked: self.controls_unchecked(),
                host_id: &host_id,
                now_ms: host_now().wall_ms.max(now_d),
                project: project.as_deref(),
            },
        )
    }
}
