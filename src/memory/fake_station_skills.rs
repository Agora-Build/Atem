//! Test only: the Station's skill routes (designs/atem-memory.md "Relay API"),
//! for the fake relays, which keep their rows as they were sent. Written
//! apart from the client's `skill_wire` and the shared core (its own check of
//! the sealed form and of the scope fields), so each side checks the other.
//!
//! Versions (the compare-and-set): a push carries `skill.version =
//! base_version + 1` and is stored at exactly that version only when its base
//! is the skill's latest version, tombstones and purged records included;
//! otherwise the op answers `version_conflict` with `current_version`, and
//! nothing is stored.
//!
//! A batch is refused as the Station refuses it, in its order: `ops` not an
//! array (400 `invalid batch`), more than 16 ops (413), a missing, unknown or
//! non-string files encoding (400 `UNSUPPORTED`), malformed files (400
//! `INVALID`), then an unknown op or one missing a field (400 `invalid
//! batch`). Not modelled: the 16 MiB bound on the body, and authentication.

use base64::{Engine, engine::general_purpose::STANDARD};
use serde_json::{Value, json};

use crate::memory::skill_wire::WireSkill;

/// The Station's answers (HTTP 400) to a batch whose files encoding is
/// missing, unknown or not a string, or whose files are malformed.
pub(crate) const UNSUPPORTED: &str = "unsupported skill files encoding; update Atem";
pub(crate) const INVALID: &str = "invalid skill files encoding";

/// The Station's bound on a skills batch.
pub(crate) const MAX_OPS: usize = 16;

/// The largest version the Station accepts (JavaScript's safe integers).
pub(crate) const MAX_SKILL_VERSION: i64 = 9_007_199_254_740_991;

/// The version a push of the skill whose stored versions are `existing`
/// (tombstones and purged records included) is stored at, or the per-op
/// answer (`invalid skill version`, or `version_conflict` with
/// `current_version`).
pub(crate) fn push_version(
    push: &Value,
    existing: impl IntoIterator<Item = i64>,
) -> Result<i64, Value> {
    let current = existing.into_iter().max().unwrap_or(0);
    let invalid = || json!({"ok": false, "error": "invalid skill version"});
    let version = push["skill"]["version"].as_i64().ok_or_else(invalid)?;
    let base = push["base_version"].as_i64().ok_or_else(invalid)?;
    if !(0..MAX_SKILL_VERSION).contains(&base) || version != base + 1 {
        return Err(invalid());
    }
    if base != current {
        return Err(json!({
            "ok": false, "error": "version_conflict", "current_version": current,
        }));
    }
    Ok(version)
}

/// The Station's `/api/skills/version` answer for `stored` (one stored
/// row, if any): the row, 410 for a purged one, else 404.
pub(crate) fn version_answer(stored: Option<&WireSkill>, purged: bool) -> (u16, Value) {
    match stored {
        Some(_) if purged => (410, json!({"error": "skill version purged"})),
        Some(skill) => (200, json!({"skill": skill})),
        None => (404, json!({"error": "no such skill version"})),
    }
}

/// A page of the skill collection.
pub(crate) fn page<'a>(rows: impl IntoIterator<Item = &'a WireSkill>) -> Value {
    json!({"skills": rows.into_iter().collect::<Vec<_>>()})
}

/// `e1`, a kid of 8 lowercase hex digits, and standard base64 of at least a
/// nonce and a tag (40 bytes).
fn sealed(text: &str) -> bool {
    let mut parts = text.splitn(3, '.');
    let kid = |kid: &str| {
        kid.len() == 8
            && kid
                .bytes()
                .all(|b| b.is_ascii_digit() || (b'a'..=b'f').contains(&b))
    };
    let payload = |payload: &str| {
        STANDARD
            .decode(payload)
            .is_ok_and(|bytes| bytes.len() >= 40)
    };
    parts.next() == Some("e1") && parts.next().is_some_and(kid) && parts.next().is_some_and(payload)
}

/// Why `row` (a `push`'s skill, or a `rewrite`) refuses its batch, if it does.
fn refused_files(row: &Value) -> Result<(), &'static str> {
    if row["files_encoding"] != "e1-text" {
        return Err(UNSUPPORTED);
    }
    let files = row["files"].as_object().ok_or(INVALID)?;
    let fits = files.iter().all(|(path, file)| {
        sealed(path)
            && file
                .as_str()
                .is_some_and(|text| text.is_empty() || sealed(text))
    });
    if fits { Ok(()) } else { Err(INVALID) }
}

/// Whether `row`'s four scope fields fit the contract's table
/// (designs/memory-and-vault-scopes.md "The scope on a row"): the one its
/// scope names is set, and no other.
pub(crate) fn scope_fits(row: &Value) -> bool {
    let set: Option<Vec<&str>> = ["host", "project", "repo"]
        .into_iter()
        .filter_map(|field| match row[field].as_str() {
            Some("") => None,
            Some(_) => Some(Some(field)),
            None => Some(None),
        })
        .collect();
    match (row["scope"].as_str(), set.as_deref()) {
        (Some("global"), Some([])) => true,
        (Some(scope), Some([field])) => scope == *field,
        _ => false,
    }
}

/// An op the Station knows, with its fields.
fn known_op(op: &Value) -> bool {
    match op["op"].as_str() {
        Some("push") => op["skill"].is_object() && op["base_version"].is_i64(),
        Some("delete") | Some("purge") => op["name"].is_string(),
        Some("rewrite") => {
            op["name"].is_string()
                && op["version"].is_i64()
                && op["old_repo"].is_string()
                && op["content_hash"].is_string()
        }
        _ => false,
    }
}

/// A batch: every op is checked first, in the Station's order (a refusal
/// applies nothing), then `apply` gets each op; one whose scope fields don't
/// fit is answered `invalid skill`.
pub(crate) fn batch(body: &Value, mut apply: impl FnMut(&Value) -> Value) -> (u16, Value) {
    let refused = |status: u16, error: &str| (status, json!({"error": error}));
    let Some(ops) = body.get("ops").and_then(Value::as_array) else {
        return refused(400, "invalid batch");
    };
    if ops.len() > MAX_OPS {
        return refused(413, "too many ops");
    }
    let rows = ops.iter().filter_map(|op| match op["op"].as_str() {
        Some("push") => Some(&op["skill"]),
        Some("rewrite") => Some(op),
        _ => None,
    });
    for row in rows {
        if let Err(error) = refused_files(row) {
            return refused(400, error);
        }
    }
    if !ops.iter().all(known_op) {
        return refused(400, "invalid batch");
    }
    let results: Vec<Value> = ops
        .iter()
        .map(|op| {
            let row = op.get("skill").unwrap_or(op);
            if scope_fits(row) {
                apply(op)
            } else {
                json!({"ok": false, "error": "invalid skill"})
            }
        })
        .collect();
    (200, json!({"results": results}))
}

/// `batch` for a fake relay that can't answer 400: a refusal panics.
pub(crate) fn batch_ok(body: &Value, apply: impl FnMut(&Value) -> Value) -> Value {
    match batch(body, apply) {
        (200, results) => results,
        (_, error) => panic!("the fake Station refused a batch: {error}"),
    }
}

#[cfg(test)]
mod tests {
    use super::*;

    fn text(marker: u8, bytes: usize) -> String {
        format!("e1.0123abcd.{}", STANDARD.encode(vec![marker; bytes]))
    }

    fn push(files: Value) -> Value {
        json!({"op": "push", "base_version": 0, "skill": {
            "scope": "global", "host": "", "project": "", "repo": "",
            "name": "demo", "version": 1, "files_encoding": "e1-text", "files": files,
            "content_hash": format!("h1.0123abcd.{}", "a".repeat(64)),
            "source_agent": "test", "source_machine": "synthetic",
            "created_at": 1, "deleted": false, "seq": 0,
        }})
    }

    /// The Station's refusals, in its order, and nothing applied.
    #[test]
    fn a_batch_is_refused_as_the_station_refuses_it() {
        let valid = push(json!({text(1, 40): text(2, 40)}));
        let unsealed = push(json!({text(1, 40): "plaintext"}));
        let mut unencoded = valid.clone();
        unencoded["skill"]["files_encoding"] = json!("base64");
        let cases = [
            (json!({}), 400, "invalid batch"),
            (json!({"ops": {}}), 400, "invalid batch"),
            (
                json!({"ops": vec![valid.clone(); MAX_OPS + 1]}),
                413,
                "too many ops",
            ),
            (json!({"ops": [valid.clone(), unsealed]}), 400, INVALID),
            (json!({"ops": [valid.clone(), unencoded]}), 400, UNSUPPORTED),
            // An unknown op is refused only after the encodings passed.
            (
                json!({"ops": [valid.clone(), {"op": "unknown"}]}),
                400,
                "invalid batch",
            ),
            (
                json!({"ops": [{"op": "delete", "scope": "global"}]}),
                400,
                "invalid batch",
            ),
        ];
        for (body, status, error) in cases {
            let mut applied = 0;
            let answer = batch(&body, |_| {
                applied += 1;
                json!({"ok": true})
            });
            assert_eq!(answer, (status, json!({"error": error})), "{error}");
            assert_eq!(applied, 0, "{error}");
        }
        let answer = batch(
            &json!({"ops": vec![valid; MAX_OPS]}),
            |_| json!({"ok": true}),
        );
        assert_eq!(answer.0, 200);
        assert_eq!(answer.1["results"].as_array().unwrap().len(), MAX_OPS);
    }

    #[test]
    fn a_row_whose_scope_fields_dont_fit_is_an_invalid_skill() {
        let mut op = push(json!({}));
        op["skill"]["project"] = json!("x");
        let answer = batch(&json!({"ops": [op]}), |_| panic!("applied"));
        assert_eq!(answer.1["results"][0]["error"], "invalid skill");
    }
}
