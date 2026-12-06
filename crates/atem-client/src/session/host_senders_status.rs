//! Read-only discovery of an ordinary host's effective host-sender setting.
use serde_json::{Value, json};

use super::wire::is_uuid_v4;

/// Capability advertised independently of the host's ability to send work.
pub const FEATURE: &str = "host.senders.status";
pub const REQUEST: &str = "host_senders_status";
pub const RESULT: &str = "host_senders_status_result";

#[derive(Clone, Copy, Debug, PartialEq, Eq)]
pub enum State {
    Disabled,
    Paused,
    Enabled,
}

impl State {
    pub fn as_str(self) -> &'static str {
        match self {
            Self::Disabled => "disabled",
            Self::Paused => "paused",
            Self::Enabled => "enabled",
        }
    }
}

pub fn request(id: &str) -> Value {
    json!({"type": "session", "data": {"v": 1, "op": REQUEST, "id": id}})
}

pub fn request_id(message: &Value) -> Result<&str, &'static str> {
    if !message.as_object().is_some_and(|o| o.len() == 2) || message["type"] != "session" {
        return Err("host senders status envelope");
    }
    let data = &message["data"];
    if !data.as_object().is_some_and(|o| o.len() == 3)
        || data["v"].as_u64() != Some(1)
        || data["op"] != REQUEST
    {
        return Err("host senders status request");
    }
    status_id(data, "id")
}

pub fn read_request(plain: &[u8]) -> Result<String, &'static str> {
    let message =
        crate::canonical::parse_strict(plain, 512, crate::canonical::Numbers::AllowFractions)
            .map_err(|_| "not strict host senders status JSON")?;
    request_id(&message).map(str::to_owned)
}

fn status_id<'a>(data: &'a Value, field: &'static str) -> Result<&'a str, &'static str> {
    data[field].as_str().filter(|s| is_uuid_v4(s)).ok_or(field)
}

#[derive(Clone, Debug, PartialEq, Eq)]
pub struct Status {
    pub id: String,
    pub re: String,
    pub state: State,
}

impl Status {
    pub fn to_json(&self) -> Value {
        json!({"type": "session", "data": {
            "v": 1, "op": RESULT, "id": self.id, "re": self.re, "state": self.state.as_str()
        }})
    }

    pub fn from_message(message: &Value) -> Result<Self, &'static str> {
        let data = &message["data"];
        if !message.as_object().is_some_and(|o| o.len() == 2)
            || message["type"] != "session"
            || !data.as_object().is_some_and(|o| o.len() == 5)
            || data["v"].as_u64() != Some(1)
            || data["op"] != RESULT
        {
            return Err("host senders status result");
        }
        let state = match data["state"].as_str() {
            Some("disabled") => State::Disabled,
            Some("paused") => State::Paused,
            Some("enabled") => State::Enabled,
            _ => return Err("host senders status state"),
        };
        Ok(Self {
            id: status_id(data, "id")?.to_owned(),
            re: status_id(data, "re")?.to_owned(),
            state,
        })
    }
}

#[cfg(test)]
mod tests {
    use super::*;

    const ID: &str = "aaaaaaaa-0000-4000-8000-000000000001";
    const RE: &str = "aaaaaaaa-0000-4000-8000-000000000002";

    fn read(message: &Value) -> Result<String, &'static str> {
        read_request(message.to_string().as_bytes())
    }

    fn edited(f: impl Fn(&mut Value)) -> Value {
        let mut message = request(ID);
        f(&mut message);
        message
    }

    /// The request: exactly `{type: session, data: {v: 1, op, id}}` with a
    /// lowercase UUID v4 `id`, strict JSON of at most 512 bytes; anything
    /// else refused.
    #[test]
    fn the_request_reader_is_strict() {
        assert_eq!(read(&request(ID)), Ok(ID.to_owned()));
        assert_eq!(request_id(&request(ID)), Ok(ID));
        for (name, message) in [
            ("an extra field", edited(|m| m["data"]["extra"] = json!(1))),
            ("an extra envelope field", edited(|m| m["extra"] = json!(1))),
            ("v 2", edited(|m| m["data"]["v"] = json!(2))),
            ("v 1.5", edited(|m| m["data"]["v"] = json!(1.5))),
            ("v as a string", edited(|m| m["data"]["v"] = json!("1"))),
            (
                "an uppercase UUID",
                edited(|m| m["data"]["id"] = json!(ID.to_uppercase())),
            ),
            (
                "a UUID v5",
                edited(|m| m["data"]["id"] = json!("6ba7b810-9dad-51d1-80b4-00c04fd430c8")),
            ),
            ("a null id", edited(|m| m["data"]["id"] = Value::Null)),
            (
                "no id",
                edited(|m| {
                    m["data"].as_object_mut().unwrap().remove("id");
                }),
            ),
            ("another op", edited(|m| m["data"]["op"] = json!(RESULT))),
            (
                "not a session message",
                edited(|m| m["type"] = json!("terminal")),
            ),
        ] {
            assert!(read(&message).is_err(), "{name}");
            assert!(request_id(&message).is_err(), "{name}");
        }
        let duplicate = format!(
            r#"{{"type":"session","data":{{"v":1,"op":"{REQUEST}","id":"{ID}","id":"{RE}"}}}}"#
        );
        assert!(
            read_request(duplicate.as_bytes()).is_err(),
            "a duplicate key"
        );
        assert!(read_request(b"{").is_err(), "not JSON");
        // The bound: whitespace counts, as received.
        let text = request(ID).to_string();
        let at = format!("{text}{}", " ".repeat(512 - text.len()));
        assert_eq!(
            read_request(at.as_bytes()),
            Ok(ID.to_owned()),
            "at 512 bytes"
        );
        let over = format!("{at} ");
        assert!(read_request(over.as_bytes()).is_err(), "over 512 bytes");
    }

    /// The result: exactly `{type: session, data: {v: 1, op, id, re,
    /// state}}`, `id` and `re` lowercase UUID v4s, `state` one of the three
    /// words; written back as read.
    #[test]
    fn the_result_reader_is_strict() {
        for state in [State::Disabled, State::Paused, State::Enabled] {
            let status = Status {
                id: ID.into(),
                re: RE.into(),
                state,
            };
            let message = status.to_json();
            assert_eq!(message["data"]["state"], state.as_str());
            assert_eq!(Status::from_message(&message), Ok(status.clone()));
        }
        let valid = Status {
            id: ID.into(),
            re: RE.into(),
            state: State::Paused,
        }
        .to_json();
        let edited = |f: &dyn Fn(&mut Value)| {
            let mut message = valid.clone();
            f(&mut message);
            message
        };
        for (name, message) in [
            ("an extra field", edited(&|m| m["data"]["extra"] = json!(1))),
            (
                "an extra envelope field",
                edited(&|m| m["extra"] = json!(1)),
            ),
            ("v 2", edited(&|m| m["data"]["v"] = json!(2))),
            (
                "an unknown state",
                edited(&|m| m["data"]["state"] = json!("on")),
            ),
            (
                "an uppercase state",
                edited(&|m| m["data"]["state"] = json!("Enabled")),
            ),
            (
                "a null state",
                edited(&|m| m["data"]["state"] = Value::Null),
            ),
            (
                "no state",
                edited(&|m| {
                    m["data"].as_object_mut().unwrap().remove("state");
                }),
            ),
            (
                "an uppercase id",
                edited(&|m| m["data"]["id"] = json!(ID.to_uppercase())),
            ),
            (
                "an uppercase re",
                edited(&|m| m["data"]["re"] = json!(RE.to_uppercase())),
            ),
            (
                "no re",
                edited(&|m| {
                    m["data"].as_object_mut().unwrap().remove("re");
                }),
            ),
            (
                "the request's op",
                edited(&|m| m["data"]["op"] = json!(REQUEST)),
            ),
            (
                "not a session message",
                edited(&|m| m["type"] = json!("terminal")),
            ),
        ] {
            assert!(Status::from_message(&message).is_err(), "{name}");
        }
    }
}
