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
use super::{CredResult, Refusal};
use crate::encoding::Hash32;

#[derive(Debug, Clone, Copy, PartialEq, Eq)]
pub struct Floor {
    pub counter: u64,
    /// SHA-256 of the statement of the directory accepted at `counter`, or
    /// none (the start, or a grant raised the counter).
    pub hash: Option<Hash32>,
}

impl Default for Floor {
    fn default() -> Self {
        Floor::START
    }
}

impl Floor {
    /// `(0, none)`.
    pub const START: Floor = Floor {
        counter: 0,
        hash: None,
    };

    /// After a verified grant whose `dir_counter` is `dir_counter`.
    pub fn after_grant(self, dir_counter: u64) -> Floor {
        if dir_counter > self.counter {
            Floor {
                counter: dir_counter,
                hash: None,
            }
        } else {
            self
        }
    }

    /// The floor after a verified directory at `counter` whose statement's
    /// SHA-256 is `hash`, or `mismatch` (the floor unchanged): below the
    /// floor, or other bytes at it. The refusal's reason names the floor.
    pub fn accept_directory(self, counter: u64, hash: Hash32) -> CredResult<Floor> {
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
        let f = Floor::START.after_grant(7);
        assert_eq!(
            f,
            Floor {
                counter: 7,
                hash: None
            }
        );
        let f = f.accept_directory(7, h(1)).unwrap();
        assert_eq!(f.hash, Some(h(1)));
        assert_eq!(
            f.accept_directory(7, h(2)).unwrap_err().reason,
            "another directory at this host's floor 7"
        );
        assert_eq!(f.accept_directory(7, h(1)).unwrap(), f);
        assert_eq!(f.after_grant(7), f);
        assert_eq!(f.after_grant(6), f);
        let f = f.after_grant(9);
        assert_eq!(
            f,
            Floor {
                counter: 9,
                hash: None
            }
        );
        assert_eq!(
            f.accept_directory(8, h(3)).unwrap_err().reason,
            "directory counter 8 is below this host's floor 9"
        );
        assert_eq!(f.accept_directory(10, h(3)).unwrap().counter, 10);
    }
}
