//! Host work (host-work-v1) over `atem_client::session::host_work`: the
//! derivation and the checks an app needs beside the connection's own.
//!
//! `ClientConnection` already checks what the core checks: a host-work
//! request the app sends (`send_json`) is refused before it is sealed when
//! it isn't valid (a `message_publish` whose Message has a `select`
//! recipient included: no channel admits one, host-work-v1 §11.5), and a
//! `host_work_result` it reads is taken only when it answers its request (a
//! `reply_query`'s non-null reply only with the asked task's `result_id`;
//! a `work` status only of the task the request named; a `routes` result
//! to a `host_routes` naming one session only when every route lists that
//! session at the process generation asked; a `workspace_routes` result only
//! to a `host_routes` with `include_workspace: true`, and a `routes` result
//! only to one without it). One that answers
//! nothing fails `on_frame` with `malformed` and the connection closes the
//! channel, like any unbound result: the app reconnects and asks again with
//! a new id. (The Rust core's `Attached` returns the error and leaves the
//! request pending.)
//!
//! - [`host_work_result_id`] gives an app the same derivation, for a reply
//!   it holds or shows;
//! - [`host_work_request_valid`] is the reader `send_json` applies, for an
//!   app's own check before it sends (the owner's `work_query`,
//!   `reply_query`, `work_interrupt` and `work_resolve` name a host sender's
//!   selector task, its UUID v5, as well as a UUID v4: host-work-v1 §11.2,
//!   §11.5);
//! - [`host_work_result_answers`] is the strict reader and the request
//!   correlation the connection applies to a result, for a result an app
//!   holds (not its binding to the channel, which it has none of);
//! - [`host_work_workspace_routes_allowed`] is the gate `send_json`
//!   applies to `host_routes`' workspace form, for an app deciding whether
//!   to ask for it;
//! - [`host_work_interrupt_rollback_allowed`] is the gate `send_json`
//!   applies to `work_interrupt` with `rollback` (`host.interrupt_rollback`),
//!   for an app deciding whether to offer "stop and roll back";
//! - [`host_work_request_available`] is `send_json`'s whole feature check
//!   of a request (its op's feature and each gated form's own), run over
//!   the vectors' `gates`;
//! - [`host_work_rollback_refused`] reads a `work_interrupt` refusal's
//!   `detail`: whether only its `rollback` part was refused, so the stop
//!   alone would be served, with the contract texts in
//!   [`host_work_rollback_refusal_texts`] (agreed with Astation, #120
//!   7808168877), run over the vectors' `rollback_refusals`.

use atem_client::session::host_work::{Request, Response};

/// A task's one `result_id`, the same for every reply to it, a corrected
/// one included (host-work-v1 §11.5, "`result_id`"):
/// `UUIDv5(NAMESPACE_OID, "result:" + task_id)`, with `task_id` as written
/// in the request (lowercase, with hyphens), the shared core's derivation.
/// A reply to `reply_query{task_id}` whose `result_id` isn't this one
/// doesn't answer it.
#[cfg_attr(feature = "uniffi", uniffi::export)]
pub fn host_work_result_id(task_id: String) -> String {
    atem_client::session::host_work::result_id(&task_id)
}

/// Whether the shared core's strict reader takes `message_json`, a whole
/// host-work request (`{"type":"session","data":{…}}`, host-work-v1 §1):
/// the check `ClientConnection::send_json` makes before it seals one (the
/// welcome's features and host aside). The owner's `work_query`,
/// `reply_query`, `work_interrupt` and `work_resolve` may name a host
/// sender's selector task (a lowercase UUID v5, §11.2, §11.5); every other
/// op naming a task takes a UUID v4. Valid says nothing of who may name
/// the task: the host answers a caller that may not exactly as it answers
/// a missing task.
#[cfg_attr(feature = "uniffi", uniffi::export)]
pub fn host_work_request_valid(message_json: String) -> bool {
    Request::decode(message_json.as_bytes()).is_ok()
}

/// Whether `result_json`, a `host_work_result`'s `data` (host-work-v1 §7),
/// reads and answers the host-work request `request_json` (a whole request,
/// as [`host_work_request_valid`] takes it). False when either doesn't
/// read. What it checks:
///
/// - `result_json` is strict JSON as the connection reads a record (no
///   duplicate key, an escaped spelling of one included; at most 1 MiB)
///   and the shared core's `host_work_result` reader takes it (its exact
///   fields and their forms);
/// - it answers the request: its `re` is the request's `id`, its `host`
///   the request's, and its body the request's own (a `work` status of the
///   task the request named, a reply with that task's `result_id` or none
///   yet, and so on: `Response::answers`).
///
/// Not checked: the channel binding. The connection also takes a result
/// only with its own channel's `attachment_gen` and `channel_id` and only
/// for a request it still waits for; this function has no channel, so it
/// checks only that both fields are well formed.
#[cfg_attr(feature = "uniffi", uniffi::export)]
pub fn host_work_result_answers(request_json: String, result_json: String) -> bool {
    let Ok(request) = Request::decode(request_json.as_bytes()) else {
        return false;
    };
    let Ok(value) = atem_client::canonical::parse_strict(
        result_json.as_bytes(),
        atem_client::channel::MAX_PLAINTEXT,
        atem_client::canonical::Numbers::AllowFractions,
    ) else {
        return false;
    };
    Response::from_data(&value).is_ok_and(|response| response.answers(&request))
}

/// Whether a host whose welcome lists `features` may be asked for
/// `host_routes`' workspace form (`"include_workspace": true`, answered by a
/// `workspace_routes` result whose sessions each carry a `workspace_id`;
/// Astation's choice, #120 comment 7476817767): only when both
/// `host.routes` and `host.workspaces` are listed. `ClientConnection::send_json`
/// refuses that request otherwise (`host feature not available`), so a
/// host's welcome alone never makes the app receive that form.
#[cfg_attr(feature = "uniffi", uniffi::export)]
pub fn host_work_workspace_routes_allowed(features: Vec<String>) -> bool {
    atem_client::session::host_work::workspace_routes_allowed(&features)
}

/// Whether a host whose welcome lists `features` may be sent
/// `work_interrupt` with `rollback` (`host.interrupt_rollback`; owner
/// decision 2026-12-15, for Astation's agreement): both `host.delegated` and
/// `host.interrupt_rollback` listed. `ClientConnection::send_json` refuses
/// that request otherwise (`host feature not available`); the same
/// interrupt without `rollback` needs `host.delegated` only.
#[cfg_attr(feature = "uniffi", uniffi::export)]
pub fn host_work_interrupt_rollback_allowed(features: Vec<String>) -> bool {
    atem_client::session::host_work::interrupt_rollback_allowed(&features)
}

/// Whether a host whose welcome lists `features` takes `message_json`, a
/// whole host-work request: false when the shared core's reader refuses
/// it ([`host_work_request_valid`]), else the feature check
/// `ClientConnection::send_json` makes before it seals one (its op's
/// feature listed; for `host_routes`' workspace form `host.workspaces` too,
/// for a launch with `auth` or `model` `host.agent_options`, for
/// `work_interrupt` with `rollback` `host.interrupt_rollback`). The host
/// target and the welcome's other fields aren't checked.
#[cfg_attr(feature = "uniffi", uniffi::export)]
pub fn host_work_request_available(message_json: String, features: Vec<String>) -> bool {
    Request::decode(message_json.as_bytes()).is_ok_and(|request| request.available_in(&features))
}

record! {
    /// The contract texts of a `work_interrupt` refused for its `rollback`
    /// part (host-work-v1 §11.2; agreed with Astation, #120 7808168877):
    /// every such refusal's `detail` is `prefix` then why, one of the three
    /// reasons below or the rollback task's own check's detail (else its
    /// code: `rollback task refused: forbidden`).
    pub struct RollbackRefusalTexts {
        /// `rollback task refused: `.
        pub prefix: String,
        /// `a rollback task can't be rolled back` (`forbidden`).
        pub rollback_of_a_rollback: String,
        /// `the task already has a rollback task` (`forbidden`).
        pub already_rolled_back: String,
        /// `hosting is paused` (`busy`).
        pub hosting_paused: String,
    }
}

/// The contract texts of a `work_interrupt` refused for its `rollback`
/// part, for an app that shows a reason of its own for one of them.
#[cfg_attr(feature = "uniffi", uniffi::export)]
pub fn host_work_rollback_refusal_texts() -> RollbackRefusalTexts {
    use atem_client::session::host_work as hw;
    RollbackRefusalTexts {
        prefix: hw::ROLLBACK_REFUSED_PREFIX.into(),
        rollback_of_a_rollback: hw::ROLLBACK_OF_A_ROLLBACK.into(),
        already_rolled_back: hw::ALREADY_ROLLED_BACK.into(),
        hosting_paused: hw::ROLLBACK_HOSTING_PAUSED.into(),
    }
}

/// Whether `detail`, a `work_interrupt` refusal's (`""` when it has none),
/// refuses only its `rollback` part: it starts with `rollback task
/// refused: `, exactly. Then the same stop without `rollback` would be
/// served, so the app offers the stop alone. False for a refusal of the
/// stop itself.
#[cfg_attr(feature = "uniffi", uniffi::export)]
pub fn host_work_rollback_refused(detail: String) -> bool {
    atem_client::session::host_work::rollback_refused(&detail)
}
