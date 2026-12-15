//! A host's announcement to its Station of what this connection supports:
//! `{"type":"relay","op":"host_features","v":1,"features":["host.senders"]}`
//! (agreed with Astation, #120 7428460136).
//!
//! The host sends it once after each verified route proof on a connection
//! (the relay's `host_route_ok` for its latest proof), on that same socket;
//! the Station takes it only on a link whose latest proof verified. It is
//! unsigned and grants nothing: the proof already authenticated the
//! connection. Host to Station only.
//!
//! Exactly the keys `type`, `op`, `v` and `features`, at most
//! [`MAX_HOST_FEATURES_BYTES`] as received; `features` holds at most
//! [`MAX_FEATURES`] distinct names, each 1 to [`MAX_NAME_BYTES`] bytes of
//! `[a-z0-9._-]`. The reader keeps every well-formed name, a name it doesn't
//! know included (a newer host may list more), and [`HostFeatures::known`],
//! [`HostFeatures::lists_senders`] and [`HostFeatures::lists_native_mail`]
//! look only at the names this build defines: `host.senders` and
//! `host.native_mail` (designs/offline-tasks.md §2.4, agreed with Astation,
//! #120 7689760742: the Station's second announcement per link, which adds
//! `heads.native_mailbox` on that connection). Anything else is not a
//! `host_features`.
use std::collections::BTreeSet;

use serde::Deserialize;
use serde_json::{Value, json};

use crate::canonical::{self, Numbers, StrictError};
use crate::error::{Error, Result};

/// The message's `op`.
pub const OP_HOST_FEATURES: &str = "host_features";
/// A `host_features` message is at most this many bytes as received.
pub const MAX_HOST_FEATURES_BYTES: usize = 1024;
/// This connection's host takes work from other hosts (delegated host
/// work, Part II): the Station adds `heads.mailbox`.
pub const HOST_SENDERS: &str = "host.senders";
/// This connection's host reads natives' sealed objects from its native
/// mailbox (designs/offline-tasks.md §2.4): the Station adds
/// `heads.native_mailbox`.
pub const HOST_NATIVE_MAIL: &str = "host.native_mail";
/// At most this many names.
pub const MAX_FEATURES: usize = 8;
/// A name is at most this many bytes.
pub const MAX_NAME_BYTES: usize = 64;

/// The features this build defines, in the order [`HostFeatures::known`]
/// lists them.
const DEFINED: [&str; 2] = [HOST_SENDERS, HOST_NATIVE_MAIL];

/// `{"type":"relay","op":"host_features","v":1,"features"}`.
#[derive(Debug, Clone, PartialEq, Eq)]
pub struct HostFeatures {
    features: Vec<String>,
}

fn name_ok(name: &str) -> bool {
    (1..=MAX_NAME_BYTES).contains(&name.len())
        && name
            .bytes()
            .all(|b| matches!(b, b'a'..=b'z' | b'0'..=b'9' | b'.' | b'_' | b'-'))
}

impl HostFeatures {
    /// The announcement of a host that takes work from other hosts.
    pub fn senders() -> Self {
        HostFeatures {
            features: vec![HOST_SENDERS.to_owned()],
        }
    }

    /// An announcement of `names` (the name rule, at most 8, distinct, else
    /// `Malformed("features")`). An empty list lists nothing.
    pub fn new<S: AsRef<str>>(names: &[S]) -> Result<Self> {
        let mut seen = BTreeSet::new();
        if names.len() > MAX_FEATURES
            || !names
                .iter()
                .all(|n| name_ok(n.as_ref()) && seen.insert(n.as_ref()))
        {
            return Err(Error::Malformed("features"));
        }
        Ok(HostFeatures {
            features: names.iter().map(|n| n.as_ref().to_owned()).collect(),
        })
    }

    /// Every name listed, as sent (unknown ones included).
    pub fn names(&self) -> &[String] {
        &self.features
    }

    /// The listed names this build defines (unknown ones ignored).
    pub fn known(&self) -> Vec<&str> {
        DEFINED
            .into_iter()
            .filter(|d| self.features.iter().any(|f| f == d))
            .collect()
    }

    /// Whether `host.senders` is listed.
    pub fn lists_senders(&self) -> bool {
        self.features.iter().any(|f| f == HOST_SENDERS)
    }

    /// Whether `host.native_mail` is listed.
    pub fn lists_native_mail(&self) -> bool {
        self.features.iter().any(|f| f == HOST_NATIVE_MAIL)
    }

    pub fn to_json(&self) -> String {
        json!({"type": "relay", "op": OP_HOST_FEATURES, "v": 1, "features": self.features})
            .to_string()
    }

    /// Exactly the message: strict I-JSON of at most
    /// [`MAX_HOST_FEATURES_BYTES`] (`TooLarge` beyond; `Strict` when it isn't
    /// strict JSON), `type` `relay`, its `op`, integer `v` 1, `features` an
    /// array of valid distinct names, no other key (`Malformed`).
    pub fn parse(bytes: &[u8]) -> Result<Self> {
        let value = canonical::parse_strict(bytes, MAX_HOST_FEATURES_BYTES, Numbers::IntegersOnly)
            .map_err(|e| match e {
                StrictError::TooLarge => Error::TooLarge,
                e => Error::Strict(e),
            })?;
        let o = value.as_object().ok_or(Error::Malformed("not an object"))?;
        if o.get("type").and_then(Value::as_str) != Some("relay") {
            return Err(Error::Malformed("type"));
        }
        if o.get("op").and_then(Value::as_str) != Some(OP_HOST_FEATURES) {
            return Err(Error::Malformed("op"));
        }
        if o.get("v").and_then(Value::as_u64) != Some(1) {
            return Err(Error::Malformed("v"));
        }
        if o.len() != 4
            || !o
                .keys()
                .all(|k| ["type", "op", "v", "features"].contains(&k.as_str()))
        {
            return Err(Error::Malformed("fields"));
        }
        let list = o
            .get("features")
            .and_then(Value::as_array)
            .ok_or(Error::Malformed("features"))?;
        let names = list
            .iter()
            .map(|v| v.as_str().ok_or(Error::Malformed("features")))
            .collect::<Result<Vec<_>>>()?;
        HostFeatures::new(&names)
    }
}

/// Whether `text` names the message's `op` at its top level: a peek that
/// builds no tree (the other fields are skipped, not kept), for a reader to
/// route a relay message to [`HostFeatures::parse`]. Text over
/// [`MAX_HOST_FEATURES_BYTES`] is no `host_features` (the reader would
/// refuse it `TooLarge`), and isn't peeked at all: the peek's cost stays
/// bounded whatever the caller read.
pub fn is_host_features(text: &str) -> bool {
    if text.len() > MAX_HOST_FEATURES_BYTES {
        return false;
    }
    #[derive(Deserialize)]
    struct Peek<'a> {
        #[serde(borrow, rename = "type")]
        kind: Option<&'a str>,
        #[serde(borrow)]
        op: Option<&'a str>,
    }
    serde_json::from_str::<Peek>(text)
        .ok()
        .is_some_and(|p| p.kind == Some("relay") && p.op == Some(OP_HOST_FEATURES))
}

#[cfg(test)]
mod tests {
    use super::*;

    const WIRE: &str = r#"{"type":"relay","op":"host_features","v":1,"features":["host.senders"]}"#;

    fn code(text: &str) -> &'static str {
        HostFeatures::parse(text.as_bytes()).unwrap_err().code()
    }

    #[test]
    fn the_announcement_round_trips_and_is_the_agreed_wire() {
        let f = HostFeatures::senders();
        let parsed: Value = serde_json::from_str(&f.to_json()).unwrap();
        assert_eq!(parsed, serde_json::from_str::<Value>(WIRE).unwrap());
        assert!(f.lists_senders());
        assert_eq!(f.known(), vec![HOST_SENDERS]);
        assert_eq!(HostFeatures::parse(f.to_json().as_bytes()), Ok(f));
        assert_eq!(
            HostFeatures::parse(WIRE.as_bytes()).unwrap(),
            HostFeatures::senders()
        );
        assert!(is_host_features(WIRE));
        assert!(!is_host_features(
            r#"{"type":"relay","op":"service_suspended","v":1,"text":"t"}"#
        ));
        assert!(!is_host_features(
            r#"{"type":"channel","op":"host_features"}"#
        ));
        assert!(!is_host_features("nope"));
        // Over the bound: not peeked, no `host_features`; at it, peeked.
        let at_bound = format!("{WIRE}{}", " ".repeat(MAX_HOST_FEATURES_BYTES - WIRE.len()));
        assert!(is_host_features(&at_bound));
        assert!(!is_host_features(&format!("{at_bound} ")));
    }

    #[test]
    fn native_mail_is_defined_beside_senders() {
        // designs/offline-tasks.md §2.4: both announcements in one message.
        let both = HostFeatures::new(&[HOST_NATIVE_MAIL, HOST_SENDERS]).unwrap();
        assert!(both.lists_senders() && both.lists_native_mail());
        assert_eq!(both.known(), vec![HOST_SENDERS, HOST_NATIVE_MAIL]);
        assert_eq!(HostFeatures::parse(both.to_json().as_bytes()), Ok(both));
        let native = HostFeatures::new(&[HOST_NATIVE_MAIL]).unwrap();
        assert!(!native.lists_senders() && native.lists_native_mail());
        assert_eq!(native.known(), vec![HOST_NATIVE_MAIL]);
        assert!(!HostFeatures::senders().lists_native_mail());
        assert_eq!(HOST_NATIVE_MAIL, "host.native_mail");
        // The welcome's feature is the same name (offline-tasks.md §7.1).
        assert_eq!(
            crate::session::host_work::NATIVE_MAIL_FEATURE,
            HOST_NATIVE_MAIL
        );
    }

    #[test]
    fn unknown_names_are_kept_but_ignored_and_empty_lists_nothing() {
        let f = HostFeatures::new(&["host.future", "host.senders"]).unwrap();
        assert!(f.lists_senders());
        assert_eq!(f.known(), vec![HOST_SENDERS]);
        assert_eq!(f.names().len(), 2);
        let g = HostFeatures::new(&["host.future"]).unwrap();
        assert!(!g.lists_senders());
        assert!(g.known().is_empty());
        let e = HostFeatures::new::<&str>(&[]).unwrap();
        assert!(!e.lists_senders());
        assert_eq!(HostFeatures::parse(e.to_json().as_bytes()), Ok(e));
    }

    #[test]
    fn the_reader_is_strict() {
        let at = |rest: &str| format!(r#"{{"type":"relay","op":"host_features",{rest}}}"#);
        let cases: Vec<(String, &str)> = vec![
            (at(r#""v":1"#), "malformed"),
            (at(r#""features":[]"#), "malformed"),
            (at(r#""v":1,"features":[],"x":1"#), "malformed"),
            (at(r#""v":2,"features":[]"#), "malformed"),
            (at(r#""v":1.0,"features":[]"#), "not_strict_json"),
            (at(r#""v":"1","features":[]"#), "malformed"),
            (at(r#""v":1,"features":"host.senders""#), "malformed"),
            (at(r#""v":1,"features":null"#), "malformed"),
            (at(r#""v":1,"features":[7]"#), "malformed"),
            (
                at(r#""v":1,"features":["host.senders","host.senders"]"#),
                "malformed",
            ),
            (at(r#""v":1,"features":[""]"#), "malformed"),
            (at(r#""v":1,"features":["Host"]"#), "malformed"),
            (at(r#""v":1,"features":["host senders"]"#), "malformed"),
            (at(r#""v":1,"features":["hé"]"#), "malformed"),
            (
                at(&format!(r#""v":1,"features":["{}"]"#, "a".repeat(65))),
                "malformed",
            ),
            (
                at(r#""v":1,"features":["a","b","c","d","e","f","g","h","i"]"#),
                "malformed",
            ),
            (
                at(r#""v":1,"features":[],"features":[]"#),
                "not_strict_json",
            ),
            (
                at(&format!(
                    r#""v":1,"features":[],"pad":"{}""#,
                    "a".repeat(1000)
                )),
                "too_large",
            ),
            (
                r#"{"type":"relay","op":"service_suspended","v":1,"features":[]}"#.into(),
                "malformed",
            ),
            (
                r#"{"type":"channel","op":"host_features","v":1,"features":[]}"#.into(),
                "malformed",
            ),
            ("[]".into(), "malformed"),
        ];
        for (text, want) in cases {
            assert_eq!(code(&text), want, "{text}");
        }
        // `type` and `op` are told apart, and a key's case counts.
        let refusal = |text: &str| HostFeatures::parse(text.as_bytes()).unwrap_err();
        assert_eq!(
            refusal(r#"{"type":"channel","op":"host_features","v":1,"features":[]}"#),
            Error::Malformed("type")
        );
        assert_eq!(
            refusal(r#"{"type":"relay","op":"service_suspended","v":1,"features":[]}"#),
            Error::Malformed("op")
        );
        assert_eq!(
            refusal(r#"{"Type":"relay","op":"host_features","v":1,"features":[]}"#),
            Error::Malformed("type")
        );
        assert_eq!(
            refusal(r#"{"type":"relay","op":"host_features","v":1,"Features":[]}"#),
            Error::Malformed("fields")
        );
        // 64 bytes and 8 names are the limits and read; 1 KiB exactly reads.
        let max = HostFeatures::new(&["a".repeat(64)]).unwrap();
        assert!(HostFeatures::parse(max.to_json().as_bytes()).is_ok());
        let eight = ["a", "b", "c", "d", "e", "f", "g", "h"];
        assert!(HostFeatures::new(&eight).is_ok());
        let body = r#"{"type":"relay","op":"host_features","v":1,"features":[]}"#;
        let spaced = format!("{body}{}", " ".repeat(MAX_HOST_FEATURES_BYTES - body.len()));
        assert!(HostFeatures::parse(spaced.as_bytes()).is_ok());
        assert_eq!(code(&format!("{spaced} ")), "too_large");
    }

    #[test]
    fn the_builder_refuses_what_the_reader_refuses() {
        let nine = ["a", "b", "c", "d", "e", "f", "g", "h", "i"];
        assert_eq!(HostFeatures::new(&nine), Err(Error::Malformed("features")));
        for bad in ["", "A", "a b", &"a".repeat(65)] {
            assert_eq!(HostFeatures::new(&[bad]), Err(Error::Malformed("features")));
        }
        assert_eq!(
            HostFeatures::new(&["a", "a"]),
            Err(Error::Malformed("features"))
        );
    }
}
