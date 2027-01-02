//! Bindings over `atem-client` (atem-session r9's client core) for
//! Astation's native apps (Swift and Kotlin through UniFFI) and for
//! browsers and Node bots (WASM through wasm-bindgen, feature `wasm`).
//!
//! A deliberately small surface; every check stays in `atem-client`:
//!
//! - [`provider`]: the app's key store as a foreign trait
//!   ([`provider::AppKeyProvider`]); each signing request names its
//!   [`types::SigningPurpose`] so the app applies the 5-minute reuse
//!   (channel) or a fresh owner confirmation (entries, recovery, kit);
//! - [`log`]: the membership log ([`log::MembershipLog`]): verify, extend
//!   with fetched or carried entries, members, hosts, pending recovery,
//!   drafts, and its durable snapshot (`stored_json` / `from_stored`);
//! - [`publish`]: the entry publisher (§R9.4 CAS rules) and the K-backup
//!   writer;
//! - [`kit`]: the Recovery Kit, K-backup envelopes and the restore flow;
//! - [`push`]: push hints (verify, dedup, open), the escalation schedule,
//!   seen, acks and browser grants;
//! - [`connection`]: `atem-ch1` plus the r9 hello/welcome and r8's
//!   session-v1 machines as one byte-in/byte-out object
//!   ([`connection::ClientConnection`]); the app owns the socket and the
//!   clock;
//! - [`service`]: service member builders (`add`/`set_roles` action JSON,
//!   renewal, narrowing) and the repo key with its `h1.` keyed hash;
//! - [`host_actions`]: groups (designs/groups.md: `group_set`,
//!   `group_remove`, the address made from a name) and a host's
//!   encryption key (`host_enc_key`): their builders, the host's `enc_sig`
//!   check and the log's queries over the state they derive;
//! - [`control`]: control records of delegated host work (build, parse,
//!   verify) and the reference control state with its per-effect results,
//!   production exports for Station builders;
//! - [`station`]: the Station's side of delegated host work: the relay
//!   calls (strict readers and builders), the reference acknowledgment
//!   ledger with its reports to the Portal, and a replacement feed's
//!   snapshot checked for consistency (never completeness) with what a
//!   restored Station retained, production exports for Station builders;
//! - [`mailbox`]: host senders' mailbox calls (host-work-v1 §11.5): the
//!   strict readers of a host's calls and of its Station's answers, their
//!   correlation and an object's `object_hash`, for Station builders (a
//!   mailbox-aware `heads` is [`station::relay_decode_to_host_with`]'s);
//! - `host_mail` (feature `host`; planned, host role only): envelopes and
//!   results between hosts, sealed and judged by the receiver's checks;
//! - [`native_mail`]: a phone's native mail (designs/offline-tasks.md
//!   §7.3): a task or a stop sealed to a host for its native mailbox, the
//!   recipient and the pin from the phone's own verified list (purpose
//!   `NativeMail`), and whether a host can take it; the receiver's checks
//!   only with `host`;
//! - [`member_report`]: a member's signed verifier report (session-v1 R9.2,
//!   Astation #101): the minter's challenge and verifier, the reporter's
//!   synchronous signer and its immutable `VerifierReportRequest`; and its
//!   [`member_report::signer`], a native manager's signed report of its
//!   signing journal (host-work-v1 §11.1, Astation #114 item 4), with its
//!   immutable `SignerReportRequest`;
//! - [`station_binding`]: a native manager's Station binding proof
//!   (delegated host-work III.5 (b)): the Station's challenge and verifier,
//!   the manager's synchronous signer (a fresh confirmation every time) and
//!   its immutable `StationBindingRequest`;
//! - [`credentials`]: account Credentials (e2e-encryption.md
//!   "Credentials formats (build step 5)"): the scope and name hmacs, the
//!   `c1.` seal, the four statements (build, parse, verify against the
//!   log), grants' seals, a manager's floor and the checks across a read,
//!   the base-URL and key rules, the agent tools and MCP servers
//!   (credentials.md), and the immutable `CredStatementRequest` with its
//!   synchronous signer (purpose `Credentials`, a fresh
//!   confirmation every time);
//! - [`host_lock`]: the host lock statement (designs/credentials.md
//!   "Unlock", "Lock by hand, and the off switch"): a manager's
//!   `HostLockRequest` (the counter set, the confirmation the statement
//!   asks decided by the core: purpose `HostLockRoutine`, no confirmation,
//!   or `HostLock`, a fresh one; the host's previous statement passed as
//!   a Station gave it and checked by the core) with its synchronous
//!   signer, the strict reader, and the three verifiers (a Station's, a
//!   custodian's and the host's own);
//! - [`custody`]: unlock custody (e2e-encryption.md "Unlock custody
//!   (#234)"): the custody object for a custodian (the strict read, the
//!   seal's `info`, `key_check`, a read in two phases around the app's own
//!   HPKE open, the bridge), the Station's put check and deletions, a
//!   custodian's checks of an unlock request, its release log and its grant
//!   (`UnlockGrantRequest`, purpose `UnlockGrant`, a fresh confirmation
//!   every time, or `UnlockGrantRoutine` for an automatic unlock, finished
//!   at the list and clock after the prompt), the
//!   host's check of a grant, and the `host.unlock` ops' messages; the
//!   `unlock_requested` hint is [`push`]'s;
//! - [`auto_unlock`]: what an unlock says of itself (`ask`, its machine
//!   proof) and automatic unlock (designs/credentials.md "Unlock"):
//!   `unlock_check_request_auto` decides whether a custodian's app grants a
//!   request with no confirmation, or which condition sends it to a person;
//! - [`cred_requests`]: credential requests and a host's lock state
//!   (designs/credentials.md "Requests", "Lock states"): the access request
//!   and its `cred_requested` hint, the answers to the `host.creds` ops
//!   (`ClientConnection::send_cred_requests`, `send_cred_answer`,
//!   `send_host_lock` and `send_unlock_begin` send them), and `CredState`,
//!   a welcome's `cred` and a `cred_changed`'s;
//! - [`account_key`]: K rotation v2 (e2e-encryption.md "K rotation v2
//!   (#234)"): the current kid at a log's head, a manager's state and grant
//!   (`KeyStatementRequest`, purpose `KeyState` or `KeyGrant`, both
//!   routine; `K` never returned) and its synchronous signer, a
//!   state judged against the log, the migration report's check, and the
//!   `host.keys` ops' messages (`ClientConnection::send_key_get` and
//!   `send_key_put` send them); the `key_needed` hint is [`push`]'s;
//! - [`field_seal`]: the `e1.` field seal under the account key
//!   (e2e-encryption.md "What gets encrypted");
//! - [`group_repos`]: a group's repos document (designs/groups.md
//!   §3): built, read, hashed, sealed under the account key, opened, and
//!   accepted for a signed group entry;
//! - [`rows`]: the memory, skill and vault rows
//!   (designs/memory-and-vault-scopes.md): their scope fields, a fact, a
//!   skill version and a vault, and a stored row sealed again when the account key changes;
//! - [`host_work`]: a task's `result_id` (host-work-v1 §11.5), the
//!   derivation the connection checks a `reply_query`'s reply against, and
//!   the request reader and result correlation the connection applies;
//! - [`items`]: items of v0.20.0 (designs/messages-and-tasks.md): a
//!   message's or a task's status and its reason, the
//!   status shape a request is answered with, the activity list's entries
//!   and pages, an address and a channel request's target, and the checks
//!   the connection applies to `work_resume`, `work_done`,
//!   `message_publish`, `work_cancel`, `work_query`, `message_query`,
//!   `work_interrupt` and `activity_list` (`ClientConnection::send_json` sends
//!   a `message_publish`; `send_work_resume`, `send_work_done`,
//!   `send_work_cancel`, `send_work_query`, `send_message_query`,
//!   `send_work_interrupt` and `send_activity_list` the others); the
//!   `astation_message` hint is [`push`]'s;
//! - [`schedules`]: schedules (designs/messages-and-tasks.md §16): a
//!   schedule and its runs, and what a new one may hold
//!   (`ClientConnection::send_schedule_list`, `send_schedule_get`,
//!   `send_schedule_put` and `send_schedule_act` send the requests,
//!   [`items`] reads their answers);
//! - [`files`]: files in chat (session-v1 §6 "Files"): a file as its sender
//!   describes it, its rules, a disk name made valid, and the limits
//!   (`ClientConnection::send_file_open`, `send_file_put` and
//!   `send_file_drop` send them, `submit_prompt` names them, `send_file_get`
//!   reads a message's);
//! - [`approvals`]: an approval's card with Claude's questions or plan
//!   (session-v1 §6a), its reader, and the check of an answer to a question
//!   (`ClientConnection::submit_approval` sends it);
//! - [`load`]: what is used of a host's machine (session-v1 R9.18): the `load`
//!   message's reader;
//! - [`commands`]: the owner's commands (session-v1 R9.19): the signed
//!   statement (`CommandRequest`, purpose `Command`, a fresh confirmation
//!   every time; the connection builds it) with its synchronous signer, the
//!   check of a text and the reader of the host's messages
//!   (`ClientConnection::send_commands_set`, `send_command_open`,
//!   `send_command_run`, `send_command_stop` and `send_command_read` send the
//!   requests);
//! - [`encoding`]: canonical JSON, `enc`, signing inputs and hashes;
//! - [`framing`]: the prompt framing's escaping and marker check, the
//!   Unicode version pinned for them and a task's preflight size check
//!   (III.2; the host renders every prompt, a client never does, so
//!   rendering is exported only for the vectors, feature `test-vectors`);
//! - [`identity`]: a host's identity (designs/atem-identity.md): the
//!   `atem_id` rule (ASCII only) and the `display_name` rule (any script),
//!   the ones a welcome's `display_name` is read by.
//!
//! Contract for Astation: `designs/protocol/atem-client-bindings.md`.
// The provider-taking `*_with` helpers are called by the UniFFI and WASM
// layers; a build with neither only type-checks them.
#![cfg_attr(
    not(any(feature = "uniffi", all(feature = "wasm", feature = "software-keys"))),
    allow(dead_code)
)]

#[cfg(feature = "uniffi")]
uniffi::setup_scaffolding!();

#[macro_use]
mod macros;

pub mod account_key;
pub mod approvals;
pub mod auto_unlock;
pub mod commands;
pub mod connection;
pub mod control;
pub mod cred_requests;
pub mod credentials;
pub mod custody;
pub mod encoding;
pub mod error;
pub mod field_seal;
pub mod files;
pub mod framing;
pub mod group_repos;
pub mod host_actions;
pub mod host_lock;
#[cfg(feature = "host")]
pub mod host_mail;
pub mod host_work;
pub mod identity;
pub mod items;
pub mod kit;
pub mod load;
pub mod log;
pub mod mailbox;
pub mod member_report;
pub mod native_mail;
pub mod provider;
pub mod publish;
pub mod push;
pub mod rows;
pub mod schedules;
pub mod service;
pub mod session_group;
pub mod station;
pub mod station_binding;
pub mod station_route;
pub mod types;
#[cfg(feature = "wasm")]
pub mod wasm;

pub use error::AtemError;
