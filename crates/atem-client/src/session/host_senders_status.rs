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
    let message = crate::canonical::parse_strict(plain, 512, crate::canonical::Numbers::AllowFractions)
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
