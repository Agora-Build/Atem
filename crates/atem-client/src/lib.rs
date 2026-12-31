//! `atem-client`: the shared client core of atem-session r9
//! (`designs/protocol/atem-session-v1.md`, appendix r9). Sans-I/O: no
//! networking, no filesystem, no clocks; secret keys stay behind
//! [`KeyProvider`].
//!
//! This first part covers §R9.1–§R9.2's encodings and signatures and the
//! Recovery Kit / K-backup formats of §R9.5:
//!
//! - [`encoding`]: `enc`, `u64`, `b64u`, hex, [`Hash32`] (constant-time `==`);
//! - [`canonical`]: strict I-JSON parsing and RFC 8785 `jcs`;
//! - [`domain`]: every label; [`SigningInput`] can only be built with a
//!   [`SignLabel`];
//! - [`keys`]: [`PublicKey`] with its pinned [`Alg`], verification (P-256
//!   low S, Ed25519 `verify_strict`), Ed25519 → X25519;
//! - [`signed`]: [`SignedObject`] (body/sig/kit_sig, set and sequence rules,
//!   `entry_hash`, `grant_hash`);
//! - [`hpke`]: the one HPKE suite (base mode, X25519, HKDF-SHA256,
//!   ChaCha20-Poly1305);
//! - [`kit`]: Recovery Kit v2 derivations and `kit_tag`;
//! - [`backup`]: the `atem-k-backup-v2` envelope;
//! - [`provider`]: [`KeyProvider`], and `SoftwareKeys` with the
//!   `software-keys` feature.
//!
//! The membership log (§R9.2–§R9.5), pure functions and state machines the
//! host and the clients call:
//!
//! - [`membership`]: typed entries and their schemas, [`membership::Membership`]
//!   (chain verification, signer authority, carriage evaluation, the
//!   conflict rule and freeze, the recovery state machine on the verifier's
//!   clock, the membership side of admission); `publish`, the manager's
//!   CAS append rules;
//! - [`backup_writer`]: K-backup version allocation, upload and `k_backup`
//!   publication with their `409` paths;
//! - [`restore`]: the Recovery Kit restore over the fetched log, envelope
//!   and host-signed heads.
//!
//! The channel (§R9.7):
//!
//! - [`channel`]: `atem-ch1` in both roles (initiator and responder state
//!   machines, transcript and key schedule, records, limits and errors).
//!
//! The client machines and formats of §R9.6, §R9.8 and §R9.9 (Task 4):
//!
//! - [`session`]: r8's session-v1 wire and client machines (moved here from
//!   the atem binary, which re-exports them) and r9's `hello` (built by the
//!   crate around `sig_c`), `welcome`, errors and new ops;
//! - [`connect`]: a client's connection: handshake, carriage, the checked
//!   welcome, then r8's lease/registry/chat machines inside the channel;
//! - [`principal`]: native, service and browser principals, scope, ops,
//!   expiry, browser grants (the checks a host runs at admission);
//! - [`push`]: sealed push hints, seen, acks, the relay's schedule from the
//!   signed `created_at` (a pure function), a reference relay ledger, and
//!   the host's per-approval seen state and resend outbox;
//! - [`restore::RestoreFlow`]: the Recovery Kit restore as a client
//!   machine (withheld until a host-signed head confirms the log).
//!
//! The relay route (§R9.7b):
//!
//! - [`host_route`]: the host route proof a host signs for the relay's
//!   challenge, and the relay's verifier against its log; a Station's
//!   `service_suspended` refusal of a proof that verified;
//! - [`station_notice`]: a Station's `service_suspended` notice on a
//!   host's open link (the delegated host-work design III.5);
//! - [`host_features`]: a host's `host_features` announcement to its Station
//!   after a verified route proof (`host.senders`; #120).
//!
//! A verifier that isn't a host (R9.2 "How a verifier reports itself"):
//!
//! - [`member_report`]: a native member's or a service's signed report of
//!   the device-list verifier its loaded core runs, for a minter's
//!   single-use challenge, and the minter's verifier against its log; and
//!   on the same core a native manager's signed report of its
//!   control-record signing journal, for a Station recovering from a
//!   rollback (host-work-v1 §11.1 "The signer report", Astation #114).
//!
//! A Station's service ownership (delegated host-work III.5 (b)):
//!
//! - [`station_binding`]: a native manager's signed proof that binds,
//!   transfers or unbinds an R9 account's Agora.Build owner at a Station
//!   (`atem-station-binding-v1`): the Station's single-use challenge, the
//!   manager's builder that checks every field before it asks, and the
//!   Station's verifier against its log.
//!
//! Account Credentials (designs/credentials.md; e2e-encryption.md
//! "Credentials formats (build step 5)", Atem #236):
//!
//! - [`credentials`]: the one definition of the credential statements
//!   (row, manifest, scope directory, grant), the index subkeys and the
//!   `scope_hmac`/`name_hmac` of the four scopes (global, host, group,
//!   repo), a row's reference and its sealed value (a named value, a
//!   connection, the list of names, the agent tools), the `c1.` seal, a
//!   host's floor, the checks across statements of a read, the grant's
//!   seal, the base-URL and key rules, an MCP server's members and the
//!   reader of pasted ones, and the signer rule (any current P-256 manager
//!   by the device list); a manager's builder and signer, the builder of a
//!   whole commit (which says the confirmation it asks) and who holds which
//!   key.
//!
//! Commands of the owner (session-v1 R9.19):
//!
//! - [`commands`]: the statement a shell command from an app, and the switch
//!   that allows them, are signed with: its strict reader, the app's request
//!   for a fresh confirmation, the host's verifier; the messages are
//!   [`session::commands`].
//!
//! Unlock custody (e2e-encryption.md "Unlock custody (#234)", agreed with
//! Astation, #120 7727695614):
//!
//! - [`custody`]: the custody object (`atem-custody`), a host's copy of its
//!   storage key for one custodian, signed by its `host_channel_key` and
//!   sealed to the custodian's `enc_key`: its strict reader, the seal's
//!   `info`, `key_check` and `sealed_hash`, the host's builder; the
//!   custodians at a head (P-256 managers in effect); a custodian's read
//!   (checks 1 to 15, in two phases around the app's own open) with its
//!   floor and high-water clock; the bridge's check of a handed-over copy;
//!   unlock requests, a custodian's checks and the v2 grant
//!   (`custody::unlock`);
//! - the carrier: [`push`]'s `unlock_requested` hint (open and resolved, to
//!   every custodian) and [`session::unlock`]'s `host.unlock` ops
//!   (`unlock_get`, `unlock_answer`).
//!
//! K rotation v2 (e2e-encryption.md "K rotation v2 (#234)", agreed on
//! #234):
//!
//! - [`account_key`]: a manager's `atem-account-state-v2` and
//!   `atem-grant-v2`, built and read strictly, the host's judgement of each
//!   at its committed head, the book of what counts (the current kid is
//!   `kids[0]` of the newest `k_backup`), a manager's builders and signer,
//!   and a host's migration report;
//! - the carrier: [`session::keys`]'s `host.keys` ops (`key_get`,
//!   `key_put`) and [`push`]'s `key_needed` hint.
//!
//! Sealed under the account key:
//!
//! - [`field_seal`]: the `e1.` field seal, the one definition the host's
//!   cred agent and the apps use;
//! - [`group_repos`]: a group's repos document (designs/groups.md
//!   §3), its `repos_hash`, seal and a host's acceptance;
//! - [`session_group`]: which group a session belongs to (§4), from the
//!   list's groups and the accepted documents;
//! - [`rows`]: the memory, skill and vault rows
//!   (designs/memory-and-vault-scopes.md): a row's scope fields, and a fact,
//!   a skill version and a vault built and opened.
//!
//! Delegated host work:
//!
//! - [`control`]: control records (`atem-host-work-control`, I.5.3), the
//!   signed stops of a principal: strict parse, build and sign; their
//!   verification against the device list (I.5.4); a host's control state
//!   with per-effect application results (I.5.5, I.5.8).
//!
//! Delegated host work's host-to-host objects (design II.4):
//!
//! - [`host_principal`]: the `host:<host_id>` principal of a host sender;
//! - [`host_mail`]: `atem-envelope` and `atem-result`, built, sealed to the
//!   receiving host's `enc_key`, signed by the sending host's `host_key`,
//!   and opened by a receiver's checks 1 to 6 (II.4.2) and the sending host's
//!   check of a result (II.4.4).

pub mod account_key;
pub mod backup;
pub mod backup_writer;
pub mod canonical;
pub mod ceremony;
pub mod channel;
pub mod commands;
pub mod connect;
pub mod control;
pub mod credentials;
pub mod custody;
pub mod domain;
pub mod encoding;
pub mod error;
pub mod field_seal;
pub mod group_repos;
pub mod host_features;
pub mod host_mail;
pub mod host_principal;
pub mod host_route;
pub mod hpke;
pub mod identity;
pub mod keys;
pub mod kit;
pub mod member_report;
pub mod membership;
pub mod principal;
pub mod provider;
pub mod push;
pub mod repo;
pub mod restore;
pub mod rows;
pub mod session;
pub mod session_group;
pub mod signed;
#[cfg(feature = "software-keys")]
pub mod software;
pub mod station_binding;
pub mod station_notice;
pub mod station_route;

pub use domain::{SignLabel, SigningInput};
pub use encoding::Hash32;
pub use error::{Error, Result};
pub use keys::{Alg, PublicKey};
pub use provider::{KeyId, KeyProvider};
pub use signed::SignedObject;
#[cfg(feature = "software-keys")]
pub use software::SoftwareKeys;
