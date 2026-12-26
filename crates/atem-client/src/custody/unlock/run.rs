//! Which answers end an unlock (e2e-encryption.md "Unlock custody (#234)",
//! "Unlock requests: the carrier", "What ends an unlock"; agreed with
//! Astation, #120 7727695614). A locked host asks every custodian at once;
//! the first valid grant wins. Only a grant, the owner's denial
//! (`code: "owner_denied"`) or expiry ends an unlock: the owner's one
//! authenticated decision (Astation #327). A custodian's automatic refusals
//! (`no_custody`, `storage_kid_not_current`, `not_a_custodian`, `time`,
//! `bad_request`, and `copy_too_old` outside the stale-key path) are
//! recorded, and `atem cred unlock` shows them, but the unlock stays open
//! for the other custodians. So a just-promoted custodian with no copy can't
//! end an unlock before the owner answers elsewhere.
//!
//! [`UnlockRun`] is the host's record of one `atem cred unlock`: its
//! requests (by `unlock_id`), what each custodian last answered (one
//! recorded refusal per request and custodian, the latest, so a custodian
//! can't grow the record), and what ended it. It is told only what the host
//! accepted: [`Answer::Granted`] is a grant whose step 5 completed (it
//! passed [`super::check_grant`], opened with `E`, and its key opened the
//! sealed file that carries that kid); a grant that didn't is no answer here
//! (`unlock_result` `refused` to its custodian), so a current custodian with
//! a wrong key of the right kid can't end an unlock without unlocking it.
//! A `denied.code` this core doesn't know isn't an [`Answer`] at all (its
//! reader refuses it), so it never ends an unlock either.
//!
//! **The retry for a held kid.** "A `storage_kid_not_current` naming a kid
//! the host has a file for is asked again once, with that kid; one naming
//! any other kid ends the unlock" (e2e-encryption.md "Files across a
//! crash"). With the carrier's rule that automatic refusals are recorded,
//! the plan reads it so (posted to Astation on #234 7761400937; agreed with
//! Astation, #234 7777373284 items 2 and 3):
//! - plan ruling O10, [`UnlockRun::retry_kid`] and [`UnlockRun::retry`]: the
//!   retry is a new unlock: a fresh `unlock_id`, `E`, request and hints to
//!   every custodian (a new request has a new hash, and the hints' sealed
//!   `request_hash` names the first). The first stays open; the first grant
//!   on either ends both. One retry per run;
//! - plan ruling O11: a `storage_kid_not_current` naming any other kid (one
//!   no file of the host carries, or the kid already asked) is recorded and
//!   the unlock stays open, as every automatic refusal; it never ends it.
//!
//! And, Atem's readings beyond the plan, for Astation's agreement: the
//! owner's denial on either request ends both, as a grant does (the owner's
//! one decision covers the unlock); each request expires on its own (at its
//! `created_at` + 300 s, [`UNLOCK_TTL_MS`]), and the run ends `expired` only
//! when no request of it is open. The cost of the first, for the apps: after
//! a retry one `atem cred unlock` can show the owner two prompts nothing
//! links, and denying one as a duplicate fails the unlock. Astation's answer
//! (#234 7777373284 item 3, agreed): the retry is a new unlock and no field
//! links the two (a custodian holds one kid per host, so on any one device
//! only one of the two reaches a prompt); when the run ends the host signs a
//! resolved hint for both `unlock_id`s ([`crate::push::HostEpisode::close`],
//! with [`crate::push::UnlockReason::of_end`]).
//!
//! **`revoked`** (plan ruling O16): the owner's "Deny and revoke" is
//! `owner_denied` with `revoked`; [`Ended::OwnerDenied`] keeps it with the
//! custodian that sent it, so the host can name it in the command's error.
//! It isn't recorded (that custodian's `remove_host` entry is the
//! revocation); only a `revoked` over the Astation link is, and it blocks a
//! new verification. Beside an automatic
//! refusal `revoked` means nothing and is dropped (Atem's reading, for
//! Astation's agreement: "Deny and revoke" is the owner's).
use super::check::{DeniedCode, HeldKid};

/// An unlock's lifetime: its hints' `expires_at` is `created_at` + this
/// (300,000 ms).
pub const UNLOCK_TTL_MS: u64 = 300_000;

/// A custodian's answer to one of the run's requests, as the host took it.
#[derive(Debug, Clone, PartialEq, Eq)]
pub enum Answer {
    /// A grant the host accepted: steps 1 to 4 passed, it opened with `E`,
    /// and its key opened the sealed file that carries that kid (step 5
    /// complete).
    Granted,
    /// `denied{code, reason, revoked?, held?}`.
    Denied {
        code: DeniedCode,
        revoked: bool,
        held: Option<HeldKid>,
    },
}

/// An automatic refusal, recorded: which request, which custodian, its code,
/// and for `storage_kid_not_current` the kid and epoch it holds.
#[derive(Debug, Clone, PartialEq, Eq)]
pub struct Recorded {
    pub unlock_id: String,
    pub custodian: String,
    pub code: DeniedCode,
    pub held: Option<HeldKid>,
}

/// What ended the run.
#[derive(Debug, Clone, PartialEq, Eq)]
pub enum Ended {
    /// A custodian's grant, the first that the host accepted.
    Granted {
        unlock_id: String,
        custodian: String,
    },
    /// The owner's denial on a custodian, with "Deny and revoke"'s
    /// `revoked` (plan ruling O16).
    OwnerDenied {
        unlock_id: String,
        custodian: String,
        revoked: bool,
    },
    /// Every request of the run expired.
    Expired,
}

impl Ended {
    /// `granted`, `owner_denied` or `expired`: the resolved hint's
    /// `reason` is `granted`, `denied` or `expired`.
    pub const fn by(&self) -> &'static str {
        match self {
            Ended::Granted { .. } => "granted",
            Ended::OwnerDenied { .. } => "owner_denied",
            Ended::Expired => "expired",
        }
    }
}

/// What an answer did.
#[derive(Debug, Clone, Copy, PartialEq, Eq, Hash)]
pub enum Step {
    /// It ended the run (`unlock_result` `accepted` for a grant).
    Ended,
    /// It was recorded; the run stays open (`recorded`).
    Recorded,
    /// The run had ended, or the request isn't one of its open ones:
    /// nothing changed (`ended`, or `stale_target` for an `unlock_id` the
    /// host doesn't know).
    Closed,
}

#[derive(Debug, Clone, PartialEq, Eq)]
struct Asked {
    unlock_id: String,
    storage_kid: String,
    open: bool,
}

/// One `atem cred unlock`: its request, at most one retry (plan ruling
/// O10), the recorded refusals and what ended it.
#[derive(Debug, Clone, PartialEq, Eq)]
pub struct UnlockRun {
    asked: Vec<Asked>,
    recorded: Vec<Recorded>,
    ended: Option<Ended>,
}

impl UnlockRun {
    /// A run of one request, `unlock_id`, asking for `storage_kid` (the
    /// kid of the host's newest sealed file).
    pub fn new(unlock_id: impl Into<String>, storage_kid: impl Into<String>) -> Self {
        UnlockRun {
            asked: vec![Asked {
                unlock_id: unlock_id.into(),
                storage_kid: storage_kid.into(),
                open: true,
            }],
            recorded: Vec::new(),
            ended: None,
        }
    }

    fn open_mut(&mut self, unlock_id: &str) -> Option<&mut Asked> {
        if self.ended.is_some() {
            return None;
        }
        self.asked
            .iter_mut()
            .find(|a| a.open && a.unlock_id == unlock_id)
    }

    fn end(&mut self, ended: Ended) -> Step {
        for asked in &mut self.asked {
            asked.open = false;
        }
        self.ended = Some(ended);
        Step::Ended
    }

    /// `custodian`'s answer to the open request `unlock_id`. A grant or
    /// the owner's denial ends the run (every request of it); an automatic
    /// refusal is recorded. Nothing changes once the run ended, or for a
    /// request that isn't one of its open ones.
    pub fn answer(&mut self, unlock_id: &str, custodian: &str, answer: Answer) -> Step {
        if self.open_mut(unlock_id).is_none() {
            return Step::Closed;
        }
        match answer {
            Answer::Granted => self.end(Ended::Granted {
                unlock_id: unlock_id.to_owned(),
                custodian: custodian.to_owned(),
            }),
            Answer::Denied { code, revoked, .. } if code.ends_unlock() => {
                self.end(Ended::OwnerDenied {
                    unlock_id: unlock_id.to_owned(),
                    custodian: custodian.to_owned(),
                    revoked,
                })
            }
            Answer::Denied { code, held, .. } => {
                // One entry per request and custodian: its latest answer.
                self.recorded
                    .retain(|r| !(r.unlock_id == unlock_id && r.custodian == custodian));
                self.recorded.push(Recorded {
                    unlock_id: unlock_id.to_owned(),
                    custodian: custodian.to_owned(),
                    code,
                    held: held.filter(|_| code == DeniedCode::StorageKidNotCurrent),
                });
                Step::Recorded
            }
        }
    }

    /// The request `unlock_id` expired (at its `created_at` + 300 s). Gives
    /// whether that ended the run: when no request of it is still open.
    pub fn expire(&mut self, unlock_id: &str) -> bool {
        let Some(asked) = self.open_mut(unlock_id) else {
            return false;
        };
        asked.open = false;
        if self.asked.iter().any(|a| a.open) {
            return false;
        }
        self.end(Ended::Expired);
        true
    }

    /// The kid to ask again for, after a `storage_kid_not_current` naming
    /// `held` (plan rulings O10 and O11, Atem's readings, for Astation's
    /// agreement): its kid when a file of the host carries it (`file_kids`:
    /// the kids of the current file, `.next` and `.prev`), no request of the
    /// run asked for it yet, the run made no retry yet and is still open.
    /// None otherwise: the refusal stays recorded and the run open.
    pub fn retry_kid(&self, held: &HeldKid, file_kids: &[&str]) -> Option<String> {
        let kid = held.storage_kid.as_str();
        (self.ended.is_none()
            && self.asked.len() == 1
            && file_kids.contains(&kid)
            && self.asked.iter().all(|a| a.storage_kid != kid))
        .then(|| kid.to_owned())
    }

    /// Adds the retry, a new unlock (`unlock_id`, fresh, with its own `E`,
    /// request and hints) asking for `storage_kid`, beside the first, which
    /// stays open (plan ruling O10). Only one per run, while it is open, and
    /// never for a kid already asked or an `unlock_id` already used.
    pub fn retry(&mut self, unlock_id: impl Into<String>, storage_kid: impl Into<String>) -> bool {
        let (unlock_id, storage_kid) = (unlock_id.into(), storage_kid.into());
        if self.ended.is_some()
            || self.asked.len() != 1
            || self
                .asked
                .iter()
                .any(|a| a.unlock_id == unlock_id || a.storage_kid == storage_kid)
        {
            return false;
        }
        self.asked.push(Asked {
            unlock_id,
            storage_kid,
            open: true,
        });
        true
    }

    /// Whether `unlock_id` is one of the run's requests still open.
    pub fn is_open(&self, unlock_id: &str) -> bool {
        self.ended.is_none()
            && self
                .asked
                .iter()
                .any(|a| a.open && a.unlock_id == unlock_id)
    }

    /// The kid `unlock_id` asked for, if it is one of the run's requests.
    pub fn storage_kid(&self, unlock_id: &str) -> Option<&str> {
        self.asked
            .iter()
            .find(|a| a.unlock_id == unlock_id)
            .map(|a| a.storage_kid.as_str())
    }

    /// What ended the run, if it ended.
    pub fn ended(&self) -> Option<&Ended> {
        self.ended.as_ref()
    }

    /// The automatic refusals recorded: each custodian's latest per
    /// request, in the order of those answers.
    pub fn recorded(&self) -> &[Recorded] {
        &self.recorded
    }
}

#[cfg(test)]
mod tests {
    use super::*;

    fn denied(code: DeniedCode) -> Answer {
        Answer::Denied {
            code,
            revoked: false,
            held: None,
        }
    }

    fn held(kid: &str, epoch: u64) -> HeldKid {
        HeldKid {
            storage_kid: kid.into(),
            epoch,
        }
    }

    /// Every automatic code is recorded; only a grant or the owner's denial
    /// ends a run; after the end nothing changes.
    #[test]
    fn only_a_grant_a_denial_or_expiry_ends_a_run() {
        for code in DeniedCode::ALL {
            let mut run = UnlockRun::new("u-1", "5c6d7e8f");
            let step = run.answer("u-1", "dev-mac", denied(code));
            if code == DeniedCode::OwnerDenied {
                assert_eq!(step, Step::Ended);
                assert_eq!(run.ended().unwrap().by(), "owner_denied");
                assert!(run.recorded().is_empty());
            } else {
                assert_eq!(step, Step::Recorded, "{code:?}");
                assert_eq!(run.ended(), None);
                assert!(run.is_open("u-1"));
                assert_eq!(run.recorded()[0].code, code);
            }
        }
        let mut run = UnlockRun::new("u-1", "5c6d7e8f");
        assert_eq!(run.answer("u-1", "dev-mac", Answer::Granted), Step::Ended);
        assert_eq!(
            run.ended(),
            Some(&Ended::Granted {
                unlock_id: "u-1".into(),
                custodian: "dev-mac".into()
            })
        );
        // A later grant, denial or expiry changes nothing: the first wins.
        assert_eq!(
            run.answer("u-1", "dev-phone", Answer::Granted),
            Step::Closed
        );
        assert_eq!(
            run.answer("u-1", "dev-phone", denied(DeniedCode::OwnerDenied)),
            Step::Closed
        );
        assert_eq!(
            run.answer("u-1", "dev-phone", denied(DeniedCode::Time)),
            Step::Closed
        );
        assert!(!run.expire("u-1"));
        assert!(run.recorded().is_empty());
        assert_eq!(run.ended().unwrap().by(), "granted");
        // An unknown request changes nothing.
        let mut run = UnlockRun::new("u-1", "5c6d7e8f");
        assert_eq!(run.answer("u-9", "dev-mac", Answer::Granted), Step::Closed);
        assert!(!run.expire("u-9"));
        assert_eq!(run.ended(), None);
        assert_eq!(UNLOCK_TTL_MS, 300_000);
    }

    /// M4: a custodian answering again replaces its recorded refusal for that
    /// request; the record holds one entry per request and custodian.
    #[test]
    fn a_custodian_cant_grow_the_record() {
        let mut run = UnlockRun::new("u-1", "5c6d7e8f");
        for _ in 0..1000 {
            run.answer("u-1", "dev-mac", denied(DeniedCode::Time));
        }
        run.answer("u-1", "dev-phone", denied(DeniedCode::NoCustody));
        run.answer("u-1", "dev-mac", denied(DeniedCode::BadRequest));
        let recorded: Vec<_> = run
            .recorded()
            .iter()
            .map(|r| (r.custodian.as_str(), r.code))
            .collect();
        assert_eq!(
            recorded,
            [
                ("dev-phone", DeniedCode::NoCustody),
                ("dev-mac", DeniedCode::BadRequest)
            ]
        );
        // Per request: the retry's answers are its own.
        assert!(run.retry("u-2", "4e5f6a7b"));
        run.answer("u-2", "dev-mac", denied(DeniedCode::Time));
        assert_eq!(run.recorded().len(), 3);
    }

    /// O16: `revoked` is kept with the owner's denial and the custodian
    /// that sent it; beside an automatic refusal it is dropped, and `held`
    /// is kept only for `storage_kid_not_current`.
    #[test]
    fn revoked_counts_only_with_the_owners_denial() {
        let mut run = UnlockRun::new("u-1", "5c6d7e8f");
        let refused = Answer::Denied {
            code: DeniedCode::NoCustody,
            revoked: true,
            held: Some(held("4e5f6a7b", 1)),
        };
        assert_eq!(run.answer("u-1", "dev-phone", refused), Step::Recorded);
        assert_eq!(run.recorded()[0].held, None);
        assert_eq!(run.ended(), None);
        let revoke = Answer::Denied {
            code: DeniedCode::OwnerDenied,
            revoked: true,
            held: None,
        };
        assert_eq!(run.answer("u-1", "dev-mac", revoke), Step::Ended);
        assert_eq!(
            run.ended(),
            Some(&Ended::OwnerDenied {
                unlock_id: "u-1".into(),
                custodian: "dev-mac".into(),
                revoked: true
            })
        );
    }

    /// O10: a held kid a file carries is asked again once, as a new unlock
    /// beside the first; the first grant on either ends both.
    #[test]
    fn the_retry_is_a_new_unlock_beside_the_first() {
        let files = ["5c6d7e8f", "4e5f6a7b"];
        let mut run = UnlockRun::new("u-1", "5c6d7e8f");
        let h = held("4e5f6a7b", 1);
        let refused = Answer::Denied {
            code: DeniedCode::StorageKidNotCurrent,
            revoked: false,
            held: Some(h.clone()),
        };
        assert_eq!(run.answer("u-1", "dev-mac", refused), Step::Recorded);
        assert_eq!(run.recorded()[0].held, Some(h.clone()));
        let kid = run.retry_kid(&h, &files).unwrap();
        assert_eq!(kid, "4e5f6a7b");
        assert!(!run.retry("u-1", &kid), "a fresh unlock_id");
        assert!(run.retry("u-2", &kid));
        assert_eq!(run.storage_kid("u-2"), Some("4e5f6a7b"));
        assert!(run.is_open("u-1") && run.is_open("u-2"));
        // One retry per run, whatever kid a later refusal names.
        assert_eq!(run.retry_kid(&h, &files), None);
        assert_eq!(
            run.retry_kid(&held("6d7e8f90", 3), &["5c6d7e8f", "4e5f6a7b", "6d7e8f90"]),
            None
        );
        assert!(!run.retry("u-3", "6d7e8f90"));
        // The first grant on either ends both.
        let mut a = run.clone();
        assert_eq!(a.answer("u-2", "dev-mac", Answer::Granted), Step::Ended);
        assert!(!a.is_open("u-1") && !a.is_open("u-2"));
        assert_eq!(a.answer("u-1", "dev-phone", Answer::Granted), Step::Closed);
        let mut b = run.clone();
        assert_eq!(b.answer("u-1", "dev-phone", Answer::Granted), Step::Ended);
        assert_eq!(b.answer("u-2", "dev-mac", Answer::Granted), Step::Closed);
        // The owner's denial on either ends both (Atem's reading).
        let mut c = run.clone();
        assert_eq!(
            c.answer("u-2", "dev-phone", denied(DeniedCode::OwnerDenied)),
            Step::Ended
        );
        assert!(!c.is_open("u-1"));
        // Each request expires on its own; the run ends with the last.
        let mut d = run.clone();
        assert!(!d.expire("u-1"));
        assert!(!d.is_open("u-1") && d.is_open("u-2"));
        assert_eq!(d.answer("u-1", "dev-mac", Answer::Granted), Step::Closed);
        assert_eq!(d.ended(), None);
        assert!(d.expire("u-2"));
        assert_eq!(d.ended(), Some(&Ended::Expired));
    }

    /// O11: a held kid no file carries, or the kid already asked, is no
    /// retry: recorded, and the run stays open.
    #[test]
    fn any_other_held_kid_is_recorded_and_the_run_stays_open() {
        let run = UnlockRun::new("u-1", "5c6d7e8f");
        assert_eq!(
            run.retry_kid(&held("90a1b2c3", 7), &["5c6d7e8f", "4e5f6a7b"]),
            None
        );
        assert_eq!(run.retry_kid(&held("5c6d7e8f", 2), &["5c6d7e8f"]), None);
        assert_eq!(run.retry_kid(&held("4e5f6a7b", 1), &[]), None);
        assert_eq!(run.ended(), None);
        let mut ended = run.clone();
        ended.answer("u-1", "dev-mac", Answer::Granted);
        assert_eq!(ended.retry_kid(&held("4e5f6a7b", 1), &["4e5f6a7b"]), None);
        assert!(!ended.retry("u-2", "4e5f6a7b"));
    }
}
