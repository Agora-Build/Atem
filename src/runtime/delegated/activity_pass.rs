//! (`impl HostBridge`) The activity list on a channel
//! (designs/messages-and-tasks.md §12): its pages, read by a member device
//! holding `manage` at the committed head, and each later change of an entry
//! its channel's latest answered request admits.
use super::*;
use crate::runtime::delegated::authority;
use crate::runtime::store_busy::store_busy;
use atem_client::session::items::Entry;

/// A channel after an answered `activity_list`.
pub(super) struct Follower {
    /// That request's `project_id`.
    project_id: Option<String>,
    /// The number of the last change it was told of, or needn't be: the
    /// list's last when the request was answered.
    told: u64,
}

impl HostBridge {
    /// `a`'s `activity_list` on `attachment`: the page after `after`. The
    /// changes that follow go there from here on ([`Self::activity_pass`]).
    pub(super) fn activity_list(
        &mut self,
        attachment: &str,
        a: &Sender,
        project_id: Option<&str>,
        after: u64,
    ) -> Result<ResultBody, HostWorkError> {
        if !self.holds(a, authority::manager) {
            return Err("forbidden".into());
        }
        let store = self.work.store.as_ref().ok_or("busy")?;
        let told = store.activity_seq().map_err(store_busy("activity"))?;
        if after > told {
            return Err("stale_target".into());
        }
        let page = store
            .activity(&self.work_host().atem_device_id, project_id, after)
            .map_err(store_busy("activity"))?;
        self.work.followers.insert(
            attachment.to_owned(),
            Follower {
                project_id: project_id.map(str::to_owned),
                told,
            },
        );
        Ok(ResultBody::Activity(page))
    }

    /// The changes since the last pass to each channel that follows the list,
    /// a page of them at a time: an entry as it is now, once, however often it
    /// changed since. A channel whose device no longer holds `manage` is told
    /// nothing more until it asks again; while nobody's authority can be told
    /// (the device list doesn't serve) the changes wait.
    pub(super) fn activity_pass(&mut self) {
        if self.work.followers.is_empty() {
            return;
        }
        let open: HashSet<String> = self.work_attachments().into_iter().collect();
        self.work.followers.retain(|at, _| open.contains(at));
        let Some(last) = self
            .work
            .store
            .as_ref()
            .and_then(|store| store.activity_seq().ok())
        else {
            return;
        };
        let behind = |f: &Follower| f.told < last;
        let due: Vec<String> = self
            .work
            .followers
            .iter()
            .filter(|(_, f)| behind(f))
            .map(|(attachment, _)| attachment.clone())
            .collect();
        for attachment in due {
            let Some(a) = self.work_authority(&attachment) else {
                continue;
            };
            if !self.holds(&a, authority::manager) {
                self.work.followers.remove(&attachment);
                continue;
            }
            let me = self.work_host().atem_device_id;
            let (Some(f), Some(store)) = (
                self.work.followers.get_mut(&attachment),
                self.work.store.as_ref(),
            ) else {
                continue;
            };
            let Ok(page) = store.activity(&me, f.project_id.as_deref(), f.told) else {
                continue;
            };
            f.told = if page.more() { page.next() } else { last };
            for entry in page.entries() {
                self.send_change(&attachment, entry.clone());
            }
        }
    }

    fn send_change(&mut self, attachment: &str, entry: Entry) {
        #[cfg(test)]
        self.work
            .changes_sent
            .push((attachment.to_owned(), entry.clone()));
        let now = self.clock.now();
        self.r9.activity_changed(attachment, entry, now);
    }
}
