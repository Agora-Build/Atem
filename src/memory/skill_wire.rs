//! A skill version as the Station's `/api/skills` routes carry it
//! (designs/atem-memory.md "Relay API"): its four scope fields, and its files
//! sealed by the shared core (`atem_client::rows::skill`), named `e1-text`.
//! A row in any other form refuses its page. Values are never logged.
use std::collections::BTreeMap;

use atem_client::rows::scope::RowScope;
use atem_client::rows::skill::{FILES_ENCODING, SealedFiles};
use serde::de::Error;
use serde::{Deserialize, Deserializer, Serialize};

use crate::memory::model::Skill;

#[derive(Debug, Clone, PartialEq, Serialize, Deserialize)]
pub struct WireSkill {
    #[serde(flatten)]
    pub scope: RowScope,
    pub name: String,
    pub version: i64,
    #[serde(deserialize_with = "encoding")]
    pub files_encoding: String,
    #[serde(deserialize_with = "sealed")]
    pub files: SealedFiles,
    pub content_hash: String,
    pub source_agent: String,
    pub source_machine: String,
    pub created_at: i64,
    pub deleted: bool,
    pub seq: i64,
}

fn encoding<'de, D: Deserializer<'de>>(deserializer: D) -> Result<String, D::Error> {
    let named = String::deserialize(deserializer)?;
    if named != FILES_ENCODING {
        return Err(D::Error::custom("unsupported skill files encoding"));
    }
    Ok(named)
}

fn sealed<'de, D: Deserializer<'de>>(deserializer: D) -> Result<SealedFiles, D::Error> {
    SealedFiles::read(BTreeMap::deserialize(deserializer)?).map_err(D::Error::custom)
}

impl WireSkill {
    /// `skill` sealed as the agent answered it.
    pub fn sealed(skill: Skill, scope: RowScope, files: SealedFiles, content_hash: String) -> Self {
        Self {
            scope,
            name: skill.name,
            version: skill.version,
            files_encoding: FILES_ENCODING.into(),
            files,
            content_hash,
            source_agent: skill.source_agent,
            source_machine: skill.source_machine,
            created_at: skill.created_at,
            deleted: skill.deleted,
            seq: skill.seq,
        }
    }

    /// The version with its opened `files`, under `scope`.
    pub fn opened(
        self,
        scope: crate::memory::model::Scope,
        files: BTreeMap<String, Vec<u8>>,
    ) -> Skill {
        Skill {
            scope,
            name: self.name,
            version: self.version,
            content_hash: crate::memory::model::skill_hash(&files),
            files,
            source_agent: self.source_agent,
            source_machine: self.source_machine,
            created_at: self.created_at,
            deleted: self.deleted,
            seq: self.seq,
        }
    }
}

#[cfg(test)]
#[path = "skill_wire_tests.rs"]
mod tests;
