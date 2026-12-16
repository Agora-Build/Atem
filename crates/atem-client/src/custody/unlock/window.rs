//! Old disk images: the time bound (e2e-encryption.md "Unlock custody
//! (#234)", "Old disk images: the time bound"; the mechanism agreed with
//! Astation, #120 7727695614; W = 7 days, owner decision 2026-12-14):
//!
//! 1. **The window.** A custodian refuses to release from a copy whose
//!    `created_at` is more than [`W_MS`] before its clock (`copy_too_old`,
//!    [`super::check_request`]). Beyond W it releases only through a second,
//!    distinct stale-key confirmation, which states the key's age in days,
//!    the host and the date `created_at` + 24 hours ([`StaleKey`]): "The
//!    age, the host and the date are normative; the wording is the app's"
//!    ([`StaleKey::text`] is the vectors' example). Auto-unlock never
//!    releases beyond W.
//! 2. **The keep-alive.** An unlocked host rotates at least every
//!    [`KEEP_ALIVE_MS`] (24 hours), so while it is in use its newest copy is
//!    never older than a day: the stale-key date allows that day.
//! 3. **The release log.** Each custodian keeps, durably, a log per host of
//!    what it released ([`Released`]: the copy's order, kid and
//!    `created_at`, and the time of the release). A copy of a higher order
//!    whose `created_at` is more than [`RELEASE_MARGIN_MS`] (10 minutes: the
//!    300 s request window plus the 5-minute allowance) before a logged
//!    release of a lower one raises the alarm ([`release_alarm`]): "a copy
//!    of `<host>`'s disk from before `<date>` may be open: reset it and
//!    rotate K". Inside the 10 minutes it raises none (two custodians may
//!    both release; a skew under 5 minutes).
//!
//! The dates are UTC days, `YYYY-MM-DD` ([`utc_date`]; plan ruling O23: the
//! alarm's date is the newer copy's `created_at`, the stale-key date
//! `created_at` + 24 hours, both in UTC, as the vectors' generator writes
//! them).
use serde_json::{Value, json};

use crate::canonical::MAX_SAFE_INTEGER;
use crate::custody::object::{CustodyBody, Order, kid_ok};

/// W: a custodian releases from a copy at most this long after its
/// `created_at` without the stale-key confirmation (7 days; owner decision
/// 2026-12-14). Exactly W still releases.
pub const W_MS: u64 = 604_800_000;

/// The keep-alive: an unlocked host rotates at least this often (24
/// hours), so the stale-key date is `created_at` + this.
pub const KEEP_ALIVE_MS: u64 = 86_400_000;

/// A day, for the stale-key confirmation's age in days.
pub const DAY_MS: u64 = 86_400_000;

/// The release log's margin: a newer copy made more than this before a
/// logged release of an older one raises the alarm (10 minutes; exactly 10
/// minutes raises none).
pub const RELEASE_MARGIN_MS: u64 = 600_000;

/// `ms` since the Unix epoch as its UTC day, `YYYY-MM-DD`.
pub fn utc_date(ms: u64) -> String {
    // Howard Hinnant's `civil_from_days`, on days since 1970-01-01.
    let z = ms / DAY_MS + 719_468;
    let era = z / 146_097;
    let doe = z - era * 146_097;
    let yoe = (doe - doe / 1_460 + doe / 36_524 - doe / 146_096) / 365;
    let doy = doe - (365 * yoe + yoe / 4 - yoe / 100);
    let mp = (5 * doy + 2) / 153;
    let day = doy - (153 * mp + 2) / 5 + 1;
    let month = if mp < 10 { mp + 3 } else { mp - 9 };
    let year = yoe + era * 400 + u64::from(month <= 2);
    format!("{year:04}-{month:02}-{day:02}")
}

/// The stale-key confirmation's facts, which are normative: the key's age
/// in whole days at the custodian's clock, the host, and the date after
/// which a use of the host means a copy of its disk is in use
/// (`created_at` + 24 hours, UTC: the keep-alive lets an honest host run up
/// to a day past its newest copy, and an earlier date would flag that use).
#[derive(Debug, Clone, PartialEq, Eq)]
pub struct StaleKey {
    pub days: u64,
    pub host: String,
    pub date: String,
}

impl StaleKey {
    /// The facts for the copy `held` at the custodian's clock `now_ms`.
    pub fn of(held: &CustodyBody, now_ms: u64) -> StaleKey {
        let created_at = held.rotation.created_at;
        StaleKey {
            days: now_ms.saturating_sub(created_at) / DAY_MS,
            host: held.rotation.host_id.clone(),
            date: utc_date(created_at.saturating_add(KEEP_ALIVE_MS)),
        }
    }

    /// The vectors' example wording, not byte-normative: "This storage key
    /// of `<host>` is `<days>` days old. If `<host>` was used after
    /// `<date>`, deny and reset it." The wording is the app's.
    pub fn text(&self) -> String {
        format!(
            "This storage key of {host} is {days} days old. If {host} was used after {date}, deny and reset it.",
            host = self.host,
            days = self.days,
            date = self.date,
        )
    }
}

/// One entry of a custodian's release log for a host: the order, kid and
/// `created_at` of the copy it released from, and when it released (its
/// clock, [`crate::custody::custodian_now`]).
#[derive(Debug, Clone, PartialEq, Eq)]
pub struct Released {
    pub host_trust_gen: u64,
    pub epoch: u64,
    pub storage_kid: String,
    pub created_at: u64,
    pub released_at: u64,
}

impl Released {
    /// The entry for a release from `held` at `released_at`.
    pub fn of(held: &CustodyBody, released_at: u64) -> Released {
        let r = &held.rotation;
        Released {
            host_trust_gen: r.host_trust_gen,
            epoch: r.epoch,
            storage_kid: r.storage_kid.clone(),
            created_at: r.created_at,
            released_at,
        }
    }

    pub fn order(&self) -> Order {
        Order {
            host_trust_gen: self.host_trust_gen,
            epoch: self.epoch,
        }
    }

    /// `{"host_trust_gen", "epoch", "storage_kid", "created_at",
    /// "released_at"}` (the vectors' form), to keep it durably.
    pub fn to_json(&self) -> Value {
        json!({
            "host_trust_gen": self.host_trust_gen,
            "epoch": self.epoch,
            "storage_kid": self.storage_kid,
            "created_at": self.created_at,
            "released_at": self.released_at,
        })
    }

    /// Exactly those five fields, by a copy's bounds: the generation and
    /// epoch from 1, the times from 0, each at most 2^53−1; the kid 8
    /// lowercase hex.
    pub fn from_json(value: &Value) -> Option<Released> {
        let o = value.as_object().filter(|o| o.len() == 5)?;
        let integer = |k: &str, low: u64| {
            o.get(k)?
                .as_u64()
                .filter(|n| (low..=MAX_SAFE_INTEGER).contains(n))
        };
        Some(Released {
            host_trust_gen: integer("host_trust_gen", 1)?,
            epoch: integer("epoch", 1)?,
            storage_kid: o
                .get("storage_kid")?
                .as_str()
                .filter(|k| kid_ok(k))?
                .to_owned(),
            created_at: integer("created_at", 0)?,
            released_at: integer("released_at", 0)?,
        })
    }
}

/// The release log's alarm: a released key the Station had already
/// replaced. A copy of `<host>`'s disk from before `date` may be open.
#[derive(Debug, Clone, PartialEq, Eq)]
pub struct ReleaseAlarm {
    pub host: String,
    /// The kid of the logged release the newer copy predates.
    pub released: String,
    /// The newer copy's `created_at`, as its UTC day (plan ruling O23).
    pub date: String,
}

impl ReleaseAlarm {
    /// The vectors' wording: "A copy of `<host>`'s disk from before
    /// `<date>` may be open: reset `<host>` and rotate K."
    pub fn text(&self) -> String {
        format!(
            "A copy of {host}'s disk from before {date} may be open: reset {host} and rotate K.",
            host = self.host,
            date = self.date,
        )
    }
}

/// The alarm `newer` raises against a custodian's release `log` for its host
/// (`newer.rotation.host_id`'s log): the first logged release of a lower
/// order than `newer`'s that came more than 10 minutes after `newer` was
/// made. `newer` is a copy the custodian read whose host signature verified
/// (a read's checks 2 to 13 passed, [`crate::custody::check_copy`]): its
/// `created_at` is the host's word.
pub fn release_alarm(log: &[Released], newer: &CustodyBody) -> Option<ReleaseAlarm> {
    let created_at = newer.rotation.created_at;
    log.iter()
        .find(|released| {
            released.order() < newer.order()
                && created_at.saturating_add(RELEASE_MARGIN_MS) < released.released_at
        })
        .map(|released| ReleaseAlarm {
            host: newer.rotation.host_id.clone(),
            released: released.storage_kid.clone(),
            date: utc_date(created_at),
        })
}

/// The date `atem status` names when a host unlocked through its home
/// Astation's branch hasn't pinned its list yet: "run `atem pair verify`
/// before `<date>`" (e2e-encryption.md "The home Astation's branch"; plan
/// ruling O14). The home drops the legacy key W after its first v2 release,
/// `legacy_release_at` (recorded at the host's first v2 grant from its
/// home); the date shown is a day early, so the UTC day of
/// `legacy_release_at` + W − 24 hours.
pub fn legacy_pin_by(legacy_release_at: u64) -> String {
    utc_date(
        legacy_release_at
            .saturating_add(W_MS)
            .saturating_sub(KEEP_ALIVE_MS),
    )
}

#[cfg(test)]
mod tests {
    use super::*;

    #[test]
    fn utc_dates() {
        for (ms, date) in [
            (0, "1970-01-01"),
            (DAY_MS - 1, "1970-01-01"),
            (DAY_MS, "1970-01-02"),
            (951_782_400_000, "2000-02-29"),
            (951_868_800_000, "2000-03-01"),
            (4_107_456_000_000, "2100-02-28"),
            (4_107_542_400_000, "2100-03-01"),
            (1_793_264_100_000, "2026-10-29"),
            (1_793_350_500_000, "2026-10-30"),
            (253_402_300_799_999, "9999-12-31"),
            (253_402_300_800_000, "10000-01-01"),
        ] {
            assert_eq!(utc_date(ms), date, "{ms}");
        }
        // No overflow at the bounds.
        assert_eq!(utc_date(MAX_SAFE_INTEGER), "287396-10-12");
        assert_eq!(utc_date(u64::MAX), "584556019-04-03");
    }

    #[test]
    fn the_constants() {
        assert_eq!(W_MS, 7 * DAY_MS);
        assert_eq!(KEEP_ALIVE_MS, 24 * 60 * 60 * 1000);
        assert_eq!(RELEASE_MARGIN_MS, 10 * 60 * 1000);
    }

    #[test]
    fn a_release_reads_back_exactly() {
        let released = Released {
            host_trust_gen: 1,
            epoch: 2,
            storage_kid: "5c6d7e8f".into(),
            created_at: 0,
            released_at: MAX_SAFE_INTEGER,
        };
        let v = released.to_json();
        assert_eq!(Released::from_json(&v), Some(released));
        for bad in [
            json!({"host_trust_gen": 0, "epoch": 2, "storage_kid": "5c6d7e8f", "created_at": 0, "released_at": 1}),
            json!({"host_trust_gen": 1, "epoch": 0, "storage_kid": "5c6d7e8f", "created_at": 0, "released_at": 1}),
            json!({"host_trust_gen": 1, "epoch": 2, "storage_kid": "5C6D7E8F", "created_at": 0, "released_at": 1}),
            json!({"host_trust_gen": 1, "epoch": 2, "storage_kid": "5c6d7e8f", "created_at": 0, "released_at": MAX_SAFE_INTEGER + 1}),
            json!({"host_trust_gen": 1, "epoch": 2, "storage_kid": "5c6d7e8f", "created_at": 0}),
            json!({"host_trust_gen": 1, "epoch": 2, "storage_kid": "5c6d7e8f", "created_at": 0, "released_at": 1, "x": 1}),
            json!(null),
        ] {
            assert_eq!(Released::from_json(&bad), None, "{bad}");
        }
    }

    /// O14: the home drops a legacy key W after its first v2 release; the
    /// date is shown a day early.
    #[test]
    fn the_legacy_pin_date_is_a_day_early() {
        // 2026-10-29 00:00 UTC.
        let release = 1_793_232_000_000;
        assert_eq!(utc_date(release), "2026-10-29");
        assert_eq!(utc_date(release + W_MS), "2026-11-05");
        assert_eq!(legacy_pin_by(release), "2026-11-04");
        assert_eq!(legacy_pin_by(release + DAY_MS - 1), "2026-11-04");
        assert_eq!(legacy_pin_by(u64::MAX), utc_date(u64::MAX - DAY_MS));
    }
}
