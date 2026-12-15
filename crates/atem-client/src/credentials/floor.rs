//! A floor (e2e-encryption.md "Reading", "Floors"; #236 question 1, review
//! I1): what a host keeps per account in `cred/state.json`, and what each
//! writing manager keeps of its own, `(counter, hash or none)`, starting at
//! `(0, none)`.
//!
//! - A grant's `dir_counter` above the floor's counter raises the counter to
//!   it and clears the hash; one at or below it changes nothing.
//! - A directory below the floor's counter is refused. One at the floor's
//!   counter is accepted when no hash is recorded (its hash is then
//!   recorded), and only with identical bytes when one is. One above is
//!   accepted. An accepted directory's counter and hash become the floor,
//!   written before anything from the directory is used.
//! - The floor only rises. There is no local reset: a Station that serves a
//!   stale directory shows exactly a floor jam's symptom, so a reset would
//!   let it roll the host back (#236 re-review N-I1).
use super::{COUNTER_MAX, CredResult, Refusal};
use crate::encoding::Hash32;

/// A floor. Its counter is at most 2^62 (a counter above it is malformed),
/// so no statement or stored value can jam it beyond what a directory can
/// follow; it only rises.
#[derive(Debug, Clone, Copy, PartialEq, Eq)]
pub struct Floor {
    counter: u64,
    /// SHA-256 of the statement of the directory accepted at `counter`, or
    /// none (the start, or a grant raised the counter).
    hash: Option<Hash32>,
}

impl Default for Floor {
    fn default() -> Self {
        Floor::START
    }
}

fn above_cap(what: &str) -> Refusal {
    Refusal::malformed(format!("{what} is above 2^62"))
}

impl Floor {
    /// `(0, none)`.
    pub const START: Floor = Floor {
        counter: 0,
        hash: None,
    };

    /// A stored floor read back: refused (`malformed`) with a counter above
    /// 2^62, or a hash at counter 0 (only a directory, from 1, records one).
    pub fn new(counter: u64, hash: Option<Hash32>) -> CredResult<Floor> {
        if counter > COUNTER_MAX {
            return Err(above_cap("a floor's counter"));
        }
        if counter == 0 && hash.is_some() {
            return Err(Refusal::malformed("a floor at 0 records no hash"));
        }
        Ok(Floor { counter, hash })
    }

    pub fn counter(&self) -> u64 {
        self.counter
    }

    pub fn hash(&self) -> Option<Hash32> {
        self.hash
    }

    /// After a verified grant whose `dir_counter` is `dir_counter` (above
    /// 2^62: `malformed`, the floor unchanged).
    pub fn after_grant(self, dir_counter: u64) -> CredResult<Floor> {
        if dir_counter > COUNTER_MAX {
            return Err(above_cap("dir_counter"));
        }
        Ok(if dir_counter > self.counter {
            Floor {
                counter: dir_counter,
                hash: None,
            }
        } else {
            self
        })
    }

    /// The floor after a verified directory at `counter` whose statement's
    /// SHA-256 is `hash`, or `mismatch` (the floor unchanged): below the
    /// floor, or other bytes at it. The refusal's reason names the floor. A
    /// counter above 2^62 (or 0) is `malformed`.
    pub fn accept_directory(self, counter: u64, hash: Hash32) -> CredResult<Floor> {
        if counter > COUNTER_MAX {
            return Err(above_cap("counter"));
        }
        if counter == 0 {
            return Err(Refusal::malformed("counter is 0"));
        }
        if counter < self.counter {
            return Err(Refusal::mismatch(format!(
                "directory counter {counter} is below this host's floor {}",
                self.counter
            )));
        }
        if counter == self.counter
            && let Some(recorded) = self.hash
            && recorded != hash
        {
            return Err(Refusal::mismatch(format!(
                "another directory at this host's floor {}",
                self.counter
            )));
        }
        Ok(Floor {
            counter,
            hash: Some(hash),
        })
    }
}

#[cfg(test)]
mod tests {
    use super::*;

    #[test]
    fn the_floor_only_rises() {
        let h = |b: u8| Hash32([b; 32]);
        let f = Floor::START.after_grant(7).unwrap();
        assert_eq!(f, Floor::new(7, None).unwrap());
        let f = f.accept_directory(7, h(1)).unwrap();
        assert_eq!(f.hash(), Some(h(1)));
        assert_eq!(
            f.accept_directory(7, h(2)).unwrap_err().reason,
            "another directory at this host's floor 7"
        );
        assert_eq!(f.accept_directory(7, h(1)).unwrap(), f);
        assert_eq!(f.after_grant(7).unwrap(), f);
        assert_eq!(f.after_grant(6).unwrap(), f);
        let f = f.after_grant(9).unwrap();
        assert_eq!((f.counter(), f.hash()), (9, None));
        assert_eq!(
            f.accept_directory(8, h(3)).unwrap_err().reason,
            "directory counter 8 is below this host's floor 9"
        );
        assert_eq!(f.accept_directory(10, h(3)).unwrap().counter(), 10);
    }

    /// No value jams a floor beyond what a directory can follow (#236
    /// re-review N-I1): a counter above 2^62 is refused wherever it comes
    /// from, and 2^62 itself is a valid counter.
    #[test]
    fn a_floor_never_passes_the_cap() {
        let h = Hash32([1; 32]);
        for (what, refused) in [
            (
                "a floor's counter is above 2^62",
                Floor::new(COUNTER_MAX + 1, None),
            ),
            (
                "a floor's counter is above 2^62",
                Floor::new(u64::MAX, Some(h)),
            ),
            (
                "dir_counter is above 2^62",
                Floor::START.after_grant(u64::MAX),
            ),
            (
                "counter is above 2^62",
                Floor::START.accept_directory(COUNTER_MAX + 1, h),
            ),
            ("counter is 0", Floor::START.accept_directory(0, h)),
            ("a floor at 0 records no hash", Floor::new(0, Some(h))),
        ] {
            let r = refused.unwrap_err();
            assert_eq!((r.code(), r.reason.as_str()), ("malformed", what));
        }
        let top = Floor::START.after_grant(COUNTER_MAX).unwrap();
        assert_eq!(top.counter(), COUNTER_MAX);
        assert_eq!(
            top.accept_directory(COUNTER_MAX, h).unwrap().counter(),
            COUNTER_MAX
        );
        assert!(Floor::new(COUNTER_MAX, Some(h)).is_ok());
    }
}
