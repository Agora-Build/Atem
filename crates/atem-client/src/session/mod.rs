//! Session-family messages inside the channel.
//!
//! - [`wire`]: atem-session v1's wire types and strict decoder (r8, §1–§7);
//! - [`client`]: the r8 client machines ([`client::LeaseClient`],
//!   [`client::RegistryClient`], [`client::ChatClient`]); they moved here
//!   from the atem binary
//!   (`src/session_protocol/`, which re-exports them) so apps and their
//!   bindings run the same code inside the channel;
//! - [`terminal`], [`chat`]: terminal-v1's messages from the host and
//!   chat-v1's inbound envelope, which the decoder checks;
//! - [`revision`]: r8's feature names;
//! - [`r9`]: the r9 `hello` (built by the crate around `sig_c`, parsed by the
//!   host), `welcome`, the r9 session errors and the new session ops of
//!   §R9.8 (`membership`, `membership_head`, `revoke_grant`,
//!   `grant_revoked`, `approval_seen`, `seen`);
//! - [`files`]: files in chat: what a device uploads and names in a prompt;
//! - [`framing`]: the prompt framing sender text can't imitate (delegated
//!   host-work design III.2): per-prompt tags, counted blocks, escaping;
//! - [`workspace`]: agent workspaces' wire types and validators
//!   (designs/agent-workspaces.md §4, `host.workspaces`);
//! - [`agent_options`]: agent sign-in modes and models' wire types and
//!   validators (designs/agent-auth.md §3 and §4, `host.agent_options`);
//! - [`unlock`]: unlock custody's ops (`unlock_get`, `unlock_pending`,
//!   `unlock_answer`, `unlock_result`; e2e-encryption.md "Unlock custody
//!   (#234)", `host.unlock`), who may call them, and the host's memo of the
//!   outcomes a resend gets again;
//! - [`keys`]: K delivery's ops (`key_get`, `key_info`, `key_put`,
//!   `key_put_result`; e2e-encryption.md "K rotation v2 (#234)",
//!   `host.keys`) and who may call them;
//! - [`creds`]: a host's credentials' ops (`cred_requests`, `cred_answer`,
//!   `host_lock`, `unlock_begin`; designs/credentials.md, `host.creds`);
//! - [`questions`]: Claude Code's questions and plans on an approval's card,
//!   the answer to them, and its check against the card;
//! - [`load`]: what is used of the host's machine, in percent (`load`);
//! - [`commands`]: the owner's shell commands in a session's folder
//!   (`commands_set`, `command_open`, `command_run`, `command_stop`,
//!   `command_read` and what the host answers and tells; `host.commands`);
//! - [`items`]: v0.20.0's items (designs/messages-and-tasks.md): kinds,
//!   statuses, reasons, the status shape and the receipt, addresses, the
//!   channel target, `work_resume`, `work_done` and the activity list.
use rand_core::{OsRng, RngCore};

pub mod agent_options;
pub mod attachments;
pub mod chat;
pub mod client;
pub mod commands;
pub mod creds;
pub mod files;
pub mod framing;
pub mod host_work;
pub mod items;
pub mod keys;
pub mod load;
pub mod mark;
pub mod questions;
pub mod r9;
pub mod revision;
pub mod terminal;
pub mod unlock;
pub mod wire;
pub mod workspace;

/// A fresh UUID v4 (lowercase, hyphenated): request and message ids.
pub fn new_id() -> String {
    let mut b = [0u8; 16];
    OsRng.fill_bytes(&mut b);
    b[6] = (b[6] & 0x0f) | 0x40;
    b[8] = (b[8] & 0x3f) | 0x80;
    let h = crate::encoding::hex(&b);
    format!(
        "{}-{}-{}-{}-{}",
        &h[0..8],
        &h[8..12],
        &h[12..16],
        &h[16..20],
        &h[20..32]
    )
}
