//! What is used of a host's machine (session-v1 R9.18): `load`, the numbers
//! Atem's status row shows (`C12M43D84`), as each attached native member that
//! may view gets them about once a minute. An event: it answers no request.
//!
//! Vectors: `designs/protocol/fixtures/session/load-v1.json`.
use std::collections::BTreeMap;

use serde_json::{Value, json};

use super::keys::{exact, session, uuid};
use super::wire::is_session_id;

/// `load{id, cpu, cpu_long, memory, disks}` (H→C), in whole percent.
#[derive(Debug, Clone, PartialEq, Eq)]
pub struct Load {
    pub id: String,
    /// `None`: not known.
    pub cpu: Option<u8>,
    /// The CPU has been above 90 for five minutes without a break; never
    /// while `cpu` isn't known.
    pub cpu_long: bool,
    /// `None`: not known.
    pub memory: Option<u8>,
    /// By session id, the disk with that session's folder. A session whose
    /// disk isn't known is left out.
    pub disks: BTreeMap<String, u8>,
}

impl Load {
    /// The host's event (a fresh `id`). `Err` names the field a reader would
    /// refuse, which closes its channel.
    pub fn new(
        cpu: Option<u8>,
        cpu_long: bool,
        memory: Option<u8>,
        disks: BTreeMap<String, u8>,
    ) -> Result<Load, &'static str> {
        let id = crate::session::new_id();
        Load::from_data(
            &Load {
                id,
                cpu,
                cpu_long,
                memory,
                disks,
            }
            .to_json()["data"],
        )
    }

    /// The wire message.
    pub fn to_json(&self) -> Value {
        session(json!({
            "v": 1, "op": "load", "id": self.id, "cpu": self.cpu,
            "cpu_long": self.cpu_long, "memory": self.memory, "disks": self.disks,
        }))
    }

    /// Reads a `load`'s `data`: exactly its fields. `Err` names the one that
    /// breaks its rule (`fields` for a missing or an unknown one).
    pub fn from_data(data: &Value) -> Result<Load, &'static str> {
        let o = data.as_object().ok_or("data")?;
        exact(o, "load", &["id", "cpu", "cpu_long", "memory", "disks"]).ok_or("fields")?;
        let known = |key: &'static str| match &o[key] {
            Value::Null => Ok(None),
            value => percent(value).map(Some).ok_or(key),
        };
        let cpu = known("cpu")?;
        Ok(Load {
            id: uuid(o, "id")?,
            cpu,
            cpu_long: o["cpu_long"]
                .as_bool()
                .filter(|long| !long || cpu.is_some())
                .ok_or("cpu_long")?,
            memory: known("memory")?,
            disks: o["disks"]
                .as_object()
                .ok_or("disks")?
                .iter()
                .map(|(sid, used)| Some((sid.clone(), percent(used)?)))
                .collect::<Option<BTreeMap<_, _>>>()
                .filter(|disks| disks.keys().all(|sid| is_session_id(sid)))
                .ok_or("disks")?,
        })
    }
}

/// A whole number from 0 to 100.
fn percent(value: &Value) -> Option<u8> {
    let percent = u8::try_from(value.as_u64()?).ok()?;
    (percent <= 100).then_some(percent)
}
