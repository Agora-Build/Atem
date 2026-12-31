//! The plain data the bindings pass: records (structs of values) and enums.
//! Swift/Kotlin get them as generated value types; JS as plain objects
//! (camelCase fields; enums with data as `{type, …}`, unit enums as
//! strings). Hashes and genesis hashes are lowercase hex; keys are raw
//! bytes with their algorithm; JSON values are canonical JSON text.
use crate::items::{ItemReason, ItemStatus};

unit_enum! {
    /// §R9.1's algorithms. `X25519` keys encrypt and never sign.
    pub enum KeyAlg {
        P256,
        Ed25519,
        X25519,
    }
}

record! {
    /// A public key: SEC1 uncompressed (65 bytes) for P-256, 32 bytes
    /// otherwise.
    pub struct PublicKeyData {
        pub alg: KeyAlg,
        #[cfg_attr(feature = "wasm", serde(with = "serde_bytes"))]
        pub raw: Vec<u8>,
    }
}

unit_enum! {
    /// Why a key signs (R9.6 "Keys and owner confirmation"). `Channel` may
    /// reuse one owner confirmation for at most 5 minutes (cleared on lock
    /// and background); every other client purpose needs a fresh
    /// confirmation bound to the exact body shown (`SignRequest.body_json`)
    /// and is never given in the background or a notification extension.
    pub enum SigningPurpose {
        /// `sig_c`: the routine channel signature (every connection). The
        /// automatic unlock's channel needs no confirmation (R9.6 rule 3).
        Channel,
        /// A native member's sealed object for a host's native mailbox
        /// (`atem-native-envelope`, designs/offline-tasks.md §1.3): a task,
        /// or a cancel, an interrupt or a complete of one, sent while the
        /// host may be offline. **R9.6 rule 3's routine class**, as the
        /// channel signature that carries a `work_enqueue` today: one owner
        /// confirmation reused for at most 5 minutes (cleared on lock and
        /// background), signed in the foreground only, never in a
        /// notification extension; not rule 4's fresh confirmation (agreed
        /// with Astation, #120 7689760742 item 3). The app shows the task
        /// before it is sent; a resend is the same bytes and never signs
        /// again. `body_json` is the envelope's body (its plaintext is
        /// sealed: show what the app composed).
        NativeMail,
        /// The account's first entry (account setup).
        Genesis,
        /// `add` (a device or service joins).
        Enroll,
        /// `remove`.
        Remove,
        /// `set_roles`.
        Roles,
        /// `add_host` / `remove_host`.
        Host,
        /// `group_set` / `group_remove` (designs/groups.md §2): a
        /// group's whole state (show its name, its address, its hosts,
        /// whether they may message each other and whether it has repos),
        /// or that it is removed.
        Group,
        /// `host_enc_key`: install a host's encryption key, the one it
        /// vouched for itself (`enc_sig`), which other hosts seal mail to
        /// (show the host, its trust generation, the key's `enc_kid`, and
        /// `retire_previous`: the key it replaces stops opening mail at
        /// once). Not the host's own `enc_sig`, which is `HostSigning`.
        HostEncKey,
        /// A native manager's control record (`atem-host-work-control`,
        /// delegated host-work I.5.3, `signer` `member:<device_id>`): a
        /// signed stop of a service, `revoke` or `interrupt_running` only.
        /// A fresh confirmation of the exact body: show the principal, the
        /// action and `interrupt_running`.
        ControlRecord,
        /// A control record signed with the principal's own service key
        /// (`signer` equal to `principal`, `service:<id>`): the Station that
        /// hosts the integration signs it on its own, from the Portal's
        /// feed (`cover`, `hold`, `release`, `revoke`,
        /// `interrupt_running`). No owner confirmation; never asked of a
        /// native member's key (a native app's provider refuses it: such a
        /// signature would never verify).
        ServiceControl,
        /// `recovery_add`, `recovery_approve`, `recovery_veto`.
        Recovery,
        /// `set_recovery_key` and the current kit's co-signature.
        Kit,
        /// `k_backup` (naming a new K backup envelope).
        KeyBackup,
        /// A browser grant (a QR handed to a browser).
        BrowserGrant,
        /// Host-only signatures (`sig_h`, push hints, seens, a host's
        /// `enc_sig`): never asked of a phone or a desktop client.
        HostSigning,
        /// A member's signed verifier report (`atem-verifier-report`,
        /// session-v1 R9.2 "How a verifier reports itself"; agreed for
        /// implementation on Astation #101): read-only reporting of the
        /// verifier this app's core runs, for a minter's challenge. **Never
        /// prompts**: sign only when the key can sign with no interaction
        /// (R9.6 rule 3's live window included), else return
        /// `ProviderError::Cancelled` and the slot stays unconfirmed. Before
        /// signing without a prompt, check that `label` is
        /// `atem-verifier-report-v1` (and `input` is `enc([label,
        /// body_json])`); never sign another label without its own prompt.
        /// The core never creates, rekeys or enrolls a key for it, and
        /// builds the body itself (`body_json` shows it).
        VerifierReport,
        /// A native manager's signed report of its control-record signing
        /// journal (`atem-signer-report`, host-work-v1 §11.1 "The signer
        /// report"; agreed with Astation, #114 comment 7089435073), for a
        /// Station recovering from a rollback. A fresh confirmation of the
        /// exact body, never in the background or a notification
        /// extension: show the plan (the recovery's `generation`, `plan_id`
        /// and `candidate_feed_id`), the Station (`challenge.origin`), the
        /// counts (`journal.records`, `journal.drafts`), and that this
        /// device's recovery barrier holds its stops of the plan (a
        /// service's `revoke` or `interrupt_running` at that origin) until
        /// the plan ends.
        /// The core builds the body from the journal's own bodies
        /// (`body_json` shows it); the barrier itself is the app's.
        SignerReport,
        /// A native manager's Station binding proof
        /// (`atem-station-binding`, delegated host-work III.5 (b); Atem's
        /// answer on #120 comment 7207827118): it decides which Agora.Build
        /// account's state controls whether a Station serves this R9
        /// account's hosts. **A fresh confirmation every time**: never the
        /// 5-minute reuse, never in the background or a notification
        /// extension, never reused for another body. Show the Station
        /// (`origin`), the action (`bind`, `transfer`, `unbind`), the R9
        /// account (`account_id`), the Agora.Build account in `subject`
        /// (for a transfer, the old owner too, `expected_binding.owner`), and
        /// one line: "This decides which Agora.Build account's state
        /// controls whether <Station> serves this account's hosts." For a
        /// bind, also say that rooms of other Agora.Build accounts move only
        /// with their owners' consent (the body names no rooms; **Atem's
        /// request (#120 7234876387 point 2), for Astation's agreement**).
        /// The body is the Station's challenge, exactly (`body_json` shows
        /// it); the core checks every field before it asks.
        StationBinding,
        /// A manager's account Credentials statement
        /// (`atem-cred-row-v1`, `atem-cred-manifest-v1`,
        /// `atem-scope-directory-v1` or `atem-cred-grant-v1`;
        /// e2e-encryption.md "Credentials formats (build step 5)", #236
        /// review M4): signed over its fields by a current manager's P-256
        /// `auth_key`. **A fresh confirmation every time**, never a cached
        /// approval: one confirmation may cover the statements of one
        /// write (show the scope, the names and what changes) or of one
        /// grant (the host and the scope); how is the app's. The statement
        /// isn't JSON: `body_json` is absent, and the request's
        /// `statement()` shows its fields.
        Credentials,
        /// A statement of a credentials commit the core found routine
        /// (designs/credentials.md "The two kinds"): every change in it is
        /// a connection's new version, with the same reference in the same
        /// scopes, or the removal of ended sessions from a `sessions` row;
        /// or all it does is add connections' entries with no scope to the
        /// list of names, tick agent tools, or tick one MCP server.
        /// **Routine**: no confirmation, as `KeyState`; the Mac signs it in
        /// the background, a phone while Astation is in the foreground.
        /// Asked only by `CredCommit.sign_requests()` (and
        /// `sign_cred_commit`), which decides it from the commit's changes:
        /// a credential statement signed any other way is `Credentials`.
        /// No `body_json`.
        CredentialsRoutine,
        /// A manager's host lock statement (`atem-host-lock-v1`;
        /// designs/credentials.md "Unlock", "Lock by hand, and the off
        /// switch") that moves a flag toward access against the host's
        /// previous statement: it clears `locked` (the lock by hand ends),
        /// or sets `auto` (automatic unlock is allowed again). Signed over
        /// its fields by the manager's P-256 `auth_key`. **A fresh
        /// confirmation every time**, never a cached approval, never in
        /// the background or a notification extension: show the host and
        /// what changes. The statement isn't JSON: `body_json` is absent,
        /// and `HostLockRequest.statement()` shows its fields. A host lock
        /// statement signed any other way than through
        /// `HostLockRequest.sign_request()` (or `sign_host_lock`) asks
        /// this purpose.
        HostLock,
        /// A host lock statement the core found routine: no flag moves
        /// toward access against the host's previous statement (`locked`
        /// set, `auto` cleared, or both flags as they were; with no
        /// previous statement the host counts as `locked` clear and `auto`
        /// set). **Routine**: no confirmation, as `KeyState`; the Mac
        /// signs it in the background, a phone while Astation is in the
        /// foreground. Asked only by `HostLockRequest.sign_request()` (and
        /// `sign_host_lock`), which decides it from the previous
        /// statement. No `body_json`.
        HostLockRoutine,
        /// A custodian's unlock grant (`atem-unlock-grant-v2`;
        /// e2e-encryption.md "Unlock custody (#234)", "The grant back"):
        /// releases one host's storage key to one unlock request, signed by
        /// the custodian's P-256 `auth_key` over the statement's fields. **A
        /// fresh confirmation every time**: never the 5-minute reuse, never
        /// remembered or batched, never in the background or a notification
        /// extension. `body_json` (always present for this purpose: a
        /// provider refuses an `UnlockGrant` request without it) is the
        /// statement's fields and what the owner confirms:
        /// `{"type":"atem-unlock-grant-v2","account","signer","device_id",
        /// "storage_kid","request_hash","sealed_hash","confirmations",
        /// "stale_key"?}`, canonical JSON. `confirmations` lists, in order,
        /// what the provider asks before it signs: `["fresh"]`, or
        /// `["fresh","stale_key"]` for a copy beyond W through the stale-key
        /// path, whose second confirmation is distinct, after the first,
        /// and states `stale_key`'s facts, which are normative (`days`, the
        /// key's age in whole days; `host`; `date`, after which a use of the
        /// host means a copy of its disk is in use: "If `host` was used after
        /// `date`, deny and reset it"; the wording is the app's). Return the
        /// signature only once every listed confirmation was given, else
        /// `ProviderError.Cancelled`.
        UnlockGrant,
        /// A custodian's unlock grant the core found automatic
        /// (designs/credentials.md "Unlock", "Automatic unlock"): every
        /// condition of `unlock_check_request_auto` held. **Routine**: no
        /// confirmation, as `KeyState`; the Mac signs it in the background,
        /// a phone while Astation is in the foreground. Asked only by
        /// `UnlockGrantRequest.sign_request()` (and `sign_unlock_grant`) of
        /// an `AutoRelease` verdict; `body_json` as `UnlockGrant`'s, its
        /// `confirmations` empty.
        UnlockGrantRoutine,
        /// A manager's signed state of one account key `K`
        /// (`atem-account-state-v2`; e2e-encryption.md "K rotation v2
        /// (#234)"): `enabling` starts the kid's migration on every host,
        /// `on` finishes it (a field under an older kid is refused from
        /// then). Signed over its fields by the manager's P-256 `auth_key`.
        /// **Routine** (owner decision 2026-12-20, #234): no confirmation,
        /// as `KeyGrant`; the Mac signs it in the background, a phone while
        /// Astation is in the foreground. The kid and the mode are
        /// `KeyStatementRequest.statement()` (the statement isn't JSON, so
        /// `body_json` is absent).
        KeyState,
        /// A manager's grant of one account key `K` to one host
        /// (`atem-grant-v2`), sealed to the host's device key, answering
        /// the host's `key_needed` hint over its channel. **Routine** (owner
        /// decision 2026-12-20, #234): it hands a key the account already
        /// shares to a host the device list holds current, so the Mac signs
        /// it in the background and a phone while Astation is in the
        /// foreground. The host and the kid are
        /// `KeyStatementRequest.statement()` (no `body_json`).
        KeyGrant,
        /// A device's statement for the owner's commands
        /// (`atem-command-v1`; session-v1 R9.19): turn commands on at a
        /// host (`on`), or run one text in a session's folder (`run`).
        /// Signed over its fields by the device's `auth_key`. **A fresh
        /// confirmation every time**: never the 5-minute reuse, never in the
        /// background, a notification or a watch. The app shows the whole
        /// text with the host and the session on its own page first, from
        /// `CommandRequest.statement()`, whose bytes are what is signed; the
        /// system's window shows the start of it. For `on` both name the
        /// host. The statement isn't JSON: `body_json` is absent.
        Command,
    }
}

impl SigningPurpose {
    /// Whether R9.6 rule 4 asks for a fresh confirmation (everything but the
    /// channel signature and a native's mail, rule 3's routine class, host
    /// signing, a service key's own control records, a verifier report,
    /// which never prompts, a manager's `K` state and grant, routine:
    /// owner decision 2026-12-20, a routine credentials commit, a routine
    /// host lock statement and an automatic unlock's grant).
    pub fn needs_fresh_confirmation(self) -> bool {
        !matches!(
            self,
            SigningPurpose::Channel
                | SigningPurpose::NativeMail
                | SigningPurpose::HostSigning
                | SigningPurpose::ServiceControl
                | SigningPurpose::VerifierReport
                | SigningPurpose::KeyState
                | SigningPurpose::KeyGrant
                | SigningPurpose::CredentialsRoutine
                | SigningPurpose::HostLockRoutine
                | SigningPurpose::UnlockGrantRoutine
        )
    }
}

unit_enum! {
    /// The signing labels of §R9.1 (domain separation).
    pub enum SignLabelKind {
        MembershipEntry,
        RecoveryCosign,
        BrowserGrant,
        PushHint,
        Seen,
        ChannelHost,
        ChannelClient,
        /// `atem-host-work-control-v1`: control records (delegated host
        /// work I.5.3).
        HostWorkControl,
        /// `atem-verifier-report-v1`: a member's verifier report
        /// (`verify_verifier_report`).
        VerifierReport,
        /// `atem-signer-report-v2`: a native manager's signer report
        /// (`verify_signer_report`; v2, its process roster: v1 is refused).
        SignerReport,
        /// `atem-station-binding-v1`: a native manager's Station binding
        /// proof (`verify_station_binding`).
        StationBinding,
        /// `atem-cred-row-v1`: a credential's row (account Credentials).
        CredRow,
        /// `atem-cred-manifest-v1`: a scope's manifest.
        CredManifest,
        /// `atem-scope-directory-v1`: the account's scope directory.
        ScopeDirectory,
        /// `atem-cred-grant-v1`: an index or scope grant.
        CredGrant,
        /// `atem-host-lock-v1`: a manager's host lock statement (over
        /// fields: its bytes are its own signing input).
        HostLock,
        /// `atem-custody-v1`: a host's custody copy of its storage key
        /// (unlock custody, #234), signed by its `host_channel_key`.
        Custody,
        /// `atem-unlock-grant-v2`: a custodian's unlock grant (a statement
        /// over fields: its bytes are its own signing input).
        UnlockGrantV2,
        /// `atem-account-state-v2`: a manager's state of one account key
        /// (K rotation v2, #234; over fields).
        AccountStateV2,
        /// `atem-grant-v2`: a manager's grant of one account key to one
        /// host (over fields).
        GrantV2,
        /// `atem-command-v1`: a device's statement for the owner's commands
        /// (over fields: its bytes are its own signing input).
        Command,
    }
}

record! {
    /// One signature the core needs. `input` is exactly the bytes to sign
    /// (P-256: ECDSA over SHA-256 of `input`, 64-byte `r‖s`, either S;
    /// Ed25519: over `input`). `body_json` is the canonical body being
    /// signed, to show the owner (absent for the channel signature, whose
    /// input is a transcript hash).
    pub struct SignRequest {
        pub key_id: String,
        pub purpose: SigningPurpose,
        pub fresh_confirmation: bool,
        pub label: String,
        #[cfg_attr(feature = "wasm", serde(with = "serde_bytes"))]
        pub input: Vec<u8>,
        pub body_json: Option<String>,
    }
}

record! {
    /// The verifier's clock: wall time (ms since the epoch), a monotonic
    /// reading (ms) and the boot it belongs to. Pending recoveries wait 24 h
    /// of both (§R9.5).
    pub struct HostClock {
        pub wall_ms: u64,
        pub mono_ms: u64,
        pub boot_id: String,
    }
}

io_record! {
    /// A chain position (taken as an argument too: `signed_at_head`).
    pub struct LogHead {
        pub seq: u64,
        pub hash: String,
    }
}

data_enum! {
    /// What a client does after the host refused its hello.
    pub enum NextStep {
        /// Reconnect with a new `ClientConnection` (pass `need_before` to
        /// it: the next hello carries the earlier window).
        Reconnect { need_before: Option<u64> },
        /// This device is behind a pending recovery: show it, retry after
        /// `effective_at`.
        WaitForRecovery { entry_hash: String, effective_at: u64 },
        /// `busy` naming a recovery: the host was paired during the
        /// account's recovery and waits for it (#234 item 2), usable once
        /// the recovery `entry_hash` (lowercase hex) takes effect at
        /// `effective_at` (ms, the host's clock; earlier once a manager
        /// approves it): show when the host becomes usable, retry after it.
        HostWaitsForRecovery { entry_hash: String, effective_at: u64 },
        /// `busy` carrying `unknown_action`: the host's device list is held
        /// at the entry `seq`, whose `action` its Atem doesn't know
        /// (designs/groups.md §8). It serves no client until its Atem is
        /// updated: say so, naming the host; don't retry on a timer.
        HostNeedsUpdate { seq: u64, action: String },
        /// `busy`: retry later.
        RetryLater,
        /// Show the error; don't loop.
        Stop,
    }
}

unit_enum! {
    pub enum MemberStatusKind {
        Active,
        /// The subject of a pending `recovery_add`: holds nothing yet.
        Pending,
        Cancelled,
        Removed,
    }
}

record! {
    /// A member as the verified log says.
    pub struct MemberInfo {
        pub device_id: String,
        /// `native` or `service`.
        pub kind: String,
        /// Native roles (`control`, `manage`, `view`), or `["service"]`.
        pub roles: Vec<String>,
        pub status: MemberStatusKind,
        pub pending_entry_hash: Option<String>,
        pub auth_key: PublicKeyData,
        /// A native member's push key.
        pub enc_key: Option<PublicKeyData>,
        /// A service's scope (canonical JSON).
        pub scope_json: Option<String>,
        pub expires_at: Option<u64>,
        /// The member object as signed (canonical JSON).
        pub member_json: String,
    }
}

record! {
    pub struct HostInfo {
        pub host_id: String,
        pub host_trust_gen: u64,
        pub host_key: PublicKeyData,
        /// The machine proof the host revealed at pairing, when it gave
        /// one.
        pub machine: Option<MachineInfo>,
    }
}

record! {
    /// The newest `k_backup` record.
    pub struct KBackupInfo {
        pub blob_version: u64,
        pub kids: Vec<String>,
        pub recovery_key: PublicKeyData,
        pub backup_hash: String,
    }
}

record! {
    /// A pending recovery entry (show it: "Recovery of <subject> pending,
    /// takes effect <effective_at>: approve or cancel").
    pub struct PendingRecoveryInfo {
        pub entry_hash: String,
        pub seq: u64,
        pub action: String,
        pub subject: String,
        pub effective_at: u64,
    }
}

record! {
    /// The log is frozen (two current managers signed conflicting entries;
    /// §R9.4): both are kept for a manager to look at.
    pub struct FreezeInfo {
        pub seq: u64,
        pub ours_json: String,
        pub theirs_json: String,
        pub at: u64,
    }
}

unit_enum! {
    /// How close the log (or one of its limits) is to full (D23).
    pub enum CapacityLevelKind {
        Ok,
        /// At or above 90 % of a limit: renewals use one entry each.
        NearlyFull,
        /// A limit reached: no entry at all (entries; the account needs
        /// re-pairing), no `add` (members), or no `add_host` of a new host
        /// (hosts).
        Full,
    }
}

record! {
    /// The log's use of its limits (§R9.2), by the verifier's own counts.
    /// `members` counts members in effect and the subjects of pending
    /// `recovery_add`s (removed ones free their place; ids stay used),
    /// `hosts` current hosts. `level` is the highest of the three limits'
    /// levels.
    pub struct CapacityInfo {
        pub entries: u64,
        pub max_entries: u64,
        pub members: u64,
        pub max_members: u64,
        pub hosts: u64,
        pub max_hosts: u64,
        pub level: CapacityLevelKind,
        pub entries_level: CapacityLevelKind,
        pub members_level: CapacityLevelKind,
        pub hosts_level: CapacityLevelKind,
    }
}

record! {
    /// What a device-list verifier reports about itself (session-v1 R9.2
    /// "How a verifier reports itself"; Atem's proposal, for Astation's
    /// agreement): `version` (from 1) names its action set,
    /// `actions` are the actions it knows, sorted by bytes, each once.
    /// `verifier_inventory()` is this binding's own verifier;
    /// `WelcomeInfo.verifier` is the host's, when its welcome carried one.
    /// It is a claim, not a proof: an unknown, offline or unconfirmed
    /// verifier still fails the device check (designs/groups.md §9).
    pub struct VerifierInventory {
        pub version: u32,
        pub actions: Vec<String>,
    }
}

impl From<&atem_client::membership::VerifierInventory> for VerifierInventory {
    fn from(v: &atem_client::membership::VerifierInventory) -> Self {
        VerifierInventory {
            version: v.version(),
            actions: v.actions().to_vec(),
        }
    }
}

unit_enum! {
    /// Which kind of member signed a verifier report.
    pub enum ReportSignerKind {
        /// `member:<device_id>`: a native member, with its `auth_key`.
        Native,
        /// `service:<device_id>`: a service, with its own key.
        Service,
    }
}

record! {
    /// A verifier report's challenge as the minter issues and stores it
    /// (`verifier_report_challenge`, `parse_verifier_report_challenge`):
    /// `signer` (`member:<id>` or `service:<id>`), `slot`, `origin` (the
    /// Station, exact as `normalize_relay` writes it), `connection` (the
    /// slot's generation, 1 to 2^53 − 1), `nonce` (32 bytes, base64url),
    /// and the lease `0 < expires_at − issued_at ≤ 30000` ms.
    pub struct VerifierReportChallenge {
        pub signer: String,
        pub slot: String,
        pub origin: String,
        pub connection: u64,
        pub nonce: String,
        pub issued_at: u64,
        pub expires_at: u64,
    }
}

record! {
    /// A verified report (`verify_verifier_report`): who signed it and as
    /// which kind, in which slot and process (base64url, 16 bytes), for
    /// which `connection`, at which head of the reporter's list (`at_head`
    /// when it is the verifier's own head, false at an ancestor: the
    /// consumer decides whether that suffices), its verifier `inventory`
    /// (read for its shape only) and the challenge's `expires_at`.
    pub struct VerifiedReport {
        pub signer: String,
        pub kind: ReportSignerKind,
        pub slot: String,
        pub process: String,
        pub connection: u64,
        pub head: LogHead,
        pub at_head: bool,
        pub inventory: VerifierInventory,
        pub expires_at: u64,
    }
}

record! {
    /// The recovery a signer report is for (`signer_report_challenge`,
    /// `parse_signer_report_challenge`, `VerifiedSignerReport`): the
    /// Station's recovery `generation` (a canonical decimal string, 1 to
    /// 2^63 − 1: no sign, no leading zero; a string because it may exceed
    /// 2^53), the plan (`plan_id`) and its candidate feed
    /// (`candidate_feed_id`), both UUID v4, and the commitments the
    /// collection is based on (`source_hash`, `evidence_hash`, lowercase hex
    /// SHA-256).
    pub struct SignerReportRecovery {
        pub generation: String,
        pub plan_id: String,
        pub candidate_feed_id: String,
        pub source_hash: String,
        pub evidence_hash: String,
    }
}

record! {
    /// A signer report's challenge as the minter issues and stores it
    /// (`signer_report_challenge`, `parse_signer_report_challenge`): the
    /// verifier report's fields (`signer` a native member,
    /// `member:<device_id>`; `nonce` base64url) and the `recovery`.
    pub struct SignerReportChallenge {
        pub signer: String,
        pub slot: String,
        pub origin: String,
        pub connection: u64,
        pub nonce: String,
        pub issued_at: u64,
        pub expires_at: u64,
        pub recovery: SignerReportRecovery,
    }
}

record! {
    /// What a native manager's signing journal holds for the plan, as the
    /// app's adapter hands it to `SignerReportRequest` under its journal
    /// lock: the journal's `id` (16 random bytes made with the journal,
    /// base64url), `since` (the device-list `seq` at its creation, at least
    /// 1), `revision` (the count of every append ever made), and the
    /// bodies themselves (each a control record's body as JSON): `records`,
    /// the plan's records it put into `signing` or `signed` (a body in
    /// `signing` with no saved signature included), and `drafts`, its
    /// unsigned drafts of the plan's records. The core counts and hashes
    /// them; the app supplies no hash. `processes` is the journal's
    /// process roster: every process generation attached to this journal
    /// (each 16 bytes, base64url as a report writes `process`, at most
    /// 4,096), this loaded core's own (`verifier_report_process()`) among
    /// them: your adapter durably appends `attach{process}` the first time
    /// a process takes the journal's lock, before that process can append
    /// any `signing` entry (B6).
    pub struct SignerJournalView {
        pub id: String,
        pub since: u64,
        pub revision: u64,
        pub records: Vec<String>,
        pub drafts: Vec<String>,
        pub processes: Vec<String>,
    }
}

data_enum! {
    /// `signer_report_plan_record`'s answer: whether a control record's
    /// body is one of a signer report's plan's records for a member and an
    /// origin (B2), by the rule `SignerReportRequest` reads a journal's
    /// bodies with.
    pub enum SignerPlanRecord {
        /// One of the plan's records: the request takes it in `records` or
        /// `drafts`; while the plan's barrier holds, your adapter refuses
        /// to draft or sign it.
        InPlan,
        /// Not one of the plan's records: leave it out of this plan's
        /// report (handed to the request it is `Report{malformed}`); this
        /// plan's barrier doesn't hold it. `reason`, in the order checked:
        /// `another_account`, `another_genesis`, `another_signer` (another
        /// member, or the principal's own key), `another_origin` (a
        /// service's `revoke` or `interrupt_running` naming another
        /// origin). These reasons and their order are Atem's reading,
        /// agreed with Astation (Astation #114 comment 7209301522).
        NotInPlan { reason: String },
    }
}

record! {
    /// A signer report's `journal` as signed: the journal's `id`
    /// (base64url), `since` and `revision`, and each set's count and hash
    /// (`records_hash`, `drafts_hash`, `processes_hash`: lowercase hex), its
    /// process roster's among them.
    pub struct SignerReportJournal {
        pub id: String,
        pub since: u64,
        pub revision: u64,
        pub records: u64,
        pub records_hash: String,
        pub drafts: u64,
        pub drafts_hash: String,
        pub processes: u64,
        pub processes_hash: String,
    }
}

record! {
    /// A verified signer report (`verify_signer_report`): who signed it
    /// (`member:<device_id>`), in which slot and process (base64url, 16
    /// bytes), for which `connection`, at which head of the reporter's list
    /// (`at_head` false at an ancestor), the `recovery` and `journal` it
    /// signed, `records`, the exported records it verified (canonical
    /// JSON, in the order given): exactly the report's records, and
    /// `processes`, the exported roster it verified (base64url, sorted by
    /// bytes): exactly the report's, `process` among them. It proves the
    /// report's signature and that the export matches it; consistency only,
    /// never completeness of anything outside the journal. `processes` says
    /// the signer attested that these processes attached to journal `id`:
    /// your adapter's word under B6, exactly as strong as `records`, never
    /// evidence about a process absent from the set nor about another
    /// journal. A displaced process P of member M is accounted for by a
    /// verified report R iff R's signer is M and P is in R's `processes`;
    /// comparing journals and generations is the Station's.
    pub struct VerifiedSignerReport {
        pub signer: String,
        pub slot: String,
        pub process: String,
        pub connection: u64,
        pub head: LogHead,
        pub at_head: bool,
        pub recovery: SignerReportRecovery,
        pub journal: SignerReportJournal,
        pub records: Vec<String>,
        pub processes: Vec<String>,
    }
}

unit_enum! {
    /// What a Station binding proof does (`atem-station-binding`,
    /// delegated host-work III.5 (b)): `Bind` a never-bound, unbound or
    /// released R9 account to `subject`; `Transfer` a bound one to
    /// `subject`, the intended new owner; `Unbind` a bound one, `subject`
    /// its current owner (the same proof as a bind: owner decision
    /// 2026-11-27; agreed by Auth/Portal, owner-approved, Portal #41
    /// comment 7212286584).
    pub enum BindingAction {
        Bind,
        Transfer,
        Unbind,
    }
}

data_enum! {
    /// The service-ownership record a Station binding names
    /// (`expected_binding`): none yet (`NeverBound`), or the record in its
    /// state with its `binding_id` (1–128 bytes of `[A-Za-z0-9._:-]`),
    /// `version` (1 to 2^53 − 1) and `owner`, the exact `sub` of the
    /// Agora.Build account it names (the owner, or the owner let go). A `Bind`
    /// names `NeverBound`, `Unbound` or `Released`; a `Transfer` and an
    /// `Unbind` name `Bound`. `owner` in every recorded state: Atem's proposal,
    /// agreed with Astation (Atem #210 comment 7209922243). In JS: `{type:
    /// "never_bound"}` or `{type: "bound" | "unbound" | "released", bindingId,
    /// version, owner}`.
    pub enum ExpectedBinding {
        NeverBound,
        Bound {
            binding_id: String,
            version: u64,
            owner: String,
        },
        Unbound {
            binding_id: String,
            version: u64,
            owner: String,
        },
        Released {
            binding_id: String,
            version: u64,
            owner: String,
        },
    }
}

record! {
    /// The Agora.Build sign-in a Station binding names, from the token the
    /// Station verified: its exact `iss` (`issuer`) and `sub` (`subject`),
    /// 1–256 bytes of printable ASCII, and its `auth_time` in Unix
    /// **seconds**. The app hands `StationBindingRequest` what it was told:
    /// always its own login's, for a transfer too, since the new owner's
    /// authenticated session makes a transfer request (Atem's proposal,
    /// agreed with Astation, Atem #210 comment 7209922243; Astation's
    /// answer, #120 comments 7210632733 and 7234537291). **Never fill it
    /// from the challenge or anything the Station sent**; else
    /// `binding_mismatch` can never fire.
    pub struct AuthClaims {
        pub issuer: String,
        pub subject: String,
        pub auth_time: u64,
    }
}

record! {
    /// A Station binding's challenge as the Station mints and stores it, and
    /// the body the manager signs (`station_binding_challenge`,
    /// `parse_station_binding_challenge`): its fields but `type` and `v`
    /// (`nonce` base64url, `genesis_hash` and `head.hash` lowercase hex,
    /// times in ms, `auth_time` in seconds).
    pub struct StationBindingChallenge {
        pub action: BindingAction,
        pub origin: String,
        pub issuer: String,
        pub subject: String,
        pub auth_time: u64,
        pub account_id: String,
        pub genesis_hash: String,
        pub head: LogHead,
        pub signer: String,
        pub expected_binding: ExpectedBinding,
        pub nonce: String,
        pub issued_at: u64,
        pub expires_at: u64,
    }
}

record! {
    /// A verified Station binding proof (`verify_station_binding`): what it
    /// does, who signed it (`member:<device_id>`, holding `manage` at the
    /// verifier's head), at which head of its list (`at_head` false at an
    /// ancestor: **the Station requires `at_head`**), for which R9 account,
    /// which Agora.Build sign-in (`issuer`, `subject`, `auth_time`) and
    /// which record (`expected_binding`), its `nonce` (base64url, for the
    /// Station's single use) and `expires_at`.
    pub struct VerifiedStationBinding {
        pub action: BindingAction,
        pub signer: String,
        pub head: LogHead,
        pub at_head: bool,
        pub account_id: String,
        pub genesis_hash: String,
        pub issuer: String,
        pub subject: String,
        pub auth_time: u64,
        pub expected_binding: ExpectedBinding,
        pub nonce: String,
        pub expires_at: u64,
    }
}

record! {
    /// The exact action and minimum reported verifier version required before
    /// signing this membership body. The caller authenticates and enumerates
    /// every verifier; this result alone never authorizes a signature.
    pub struct VerifierRequirement {
        pub action: String,
        pub minimum_version: u32,
    }
}

data_enum! {
    /// Why a signer shouldn't draft a change now
    /// (`MembershipLog::check_change`; advisory, the verifier still accepts
    /// any valid entry).
    pub enum ChangeRefusalInfo {
        /// 1024 entries: no verifier takes another, a removal included.
        LogFull,
        /// 256 members: no `add`, and no `recovery_add` either (a Recovery
        /// Kit can't bring the account back), until one is removed: keep
        /// expired or unused services removed so a place stays free.
        MembersFull,
        /// 64 current hosts: no `add_host` of a new host until one is
        /// removed (a current host's new key still fits).
        HostsFull,
        /// A service change that grants anything new within 24 h of that
        /// service's last grant (its add, or a change that granted
        /// something new; signed at `last_signed_at`): retry at `retry_at`.
        ServiceChangeTooSoon { last_signed_at: u64, retry_at: u64 },
        /// 64 live groups: no `group_set` of a new group until one
        /// is removed (a live group's new state still fits).
        GroupsFull,
        /// A `host_enc_key` of a key already set for that host since its
        /// newest `add_host` (current, previous, retired or no longer
        /// kept): ask the host for a new key.
        EncKeyReused,
        /// A `k_backup` whose `kids` leave out `kid`, which the newest
        /// committed `k_backup` lists (not declared pruned,
        /// `check_k_backup_prune`): it would roll the account's keys back.
        KBackupDropsKid { kid: String },
        /// A `k_backup` whose current kid (`kids[0]`), `kid`, a committed
        /// `k_backup` listed before, isn't the newest one's current kid.
        KBackupOlderKidFirst { kid: String },
        /// `check_k_backup_prune` was told `kid` is pruned, but it isn't a
        /// trailing kid of the newest committed `k_backup` after its
        /// current one, or the action isn't a `k_backup`.
        KBackupPruneNotTrailing { kid: String },
        /// A `k_backup` whose `kids` put `kid` out of order: a kept kid
        /// moved against the others the newest committed `k_backup` lists,
        /// a never-listed kid anywhere but first, or a re-listed kid (one
        /// an earlier committed `k_backup` listed) before a kept one.
        KBackupOutOfOrder { kid: String },
    }
}

data_enum! {
    /// What became of the `k_backup` entry in a saved writer state
    /// (`k_backup_saved_entry`, for a state `KBackupWriter::resume`
    /// refuses, an earlier build's): never resend its bytes.
    pub enum SavedEntryInfo {
        /// No entry was prepared: nothing was signed.
        Nothing,
        /// Prepared, never signed: never sent.
        Unsigned,
        /// The log holds it at `seq`: it committed.
        Committed { seq: u64 },
        /// Another entry holds `seq`, or the log goes on from another head:
        /// it never commits.
        Lost { seq: u64 },
        /// The log still ends at the head it was built on: it never landed,
        /// or its answer was lost; an entry drafted now takes `seq` too.
        Unanswered { seq: u64 },
        /// The log is behind the head it was built on: fetch first.
        Behind,
    }
}

data_enum! {
    /// What a signer should be told about a change `check_change` lets
    /// through (`MembershipLog::change_advisories`): never a refusal. Show
    /// it and ask for an explicit confirmation; it bypasses neither
    /// `check_change`'s refusals nor the device check.
    pub enum ChangeAdvisoryInfo {
        /// A `host_enc_key` for a host whose previous key isn't retired,
        /// replaced by an entry signed less than 24 h before this one
        /// (approximate, optimistic: the signers' clocks stand in for the
        /// host's application, which comes later, so a window the host
        /// opened late can still be open unreported): the list keeps one previous key only, so this rotation (routine
        /// or `retire_previous`) ends the window in which the host still
        /// opens mail sealed to `previous_enc_kid` (24 h on the host's own
        /// clock from when it applied the entry at `replaced_at_seq`), and
        /// mail still in flight to it is refused. A routine early second
        /// rotation needs the owner's explicit confirmation that it
        /// shortens that window; a compromise rotation stays possible.
        PreviousKeyWindow {
            host_id: String,
            /// 16 lowercase hex characters.
            previous_enc_kid: String,
            replaced_at_seq: u64,
            /// That entry's `signed_at` (its signer's clock: display only).
            replaced_signed_at: u64,
        },
    }
}

record! {
    /// `MembershipLog::change_advisories`: `check_change`'s refusal, if
    /// any (then no advisory: the refusal stands), and the advisories of a
    /// change it lets through. A UI reading only this sees a refusal too.
    pub struct ChangeReviewInfo {
        pub refusal: Option<ChangeRefusalInfo>,
        pub advisories: Vec<ChangeAdvisoryInfo>,
    }
}

record! {
    /// A service scope (§R9.6) to build an `add` or `set_roles` from: the
    /// lists in any order (the builder sorts them and drops duplicates);
    /// `view` is added to `ops`; `groups`/`sessions` absent don't
    /// restrict. Also what `MembershipLog::service_grant` returns
    /// (canonical order).
    pub struct ServiceScopeInfo {
        pub hosts: Vec<String>,
        /// Group ids (lowercase UUID v4, 1 to 64): the service reaches the
        /// sessions that belong to one of them (designs/groups.md §7).
        pub groups: Option<Vec<String>>,
        /// `ses-…` session ids.
        pub sessions: Option<Vec<String>>,
        pub ops: Vec<String>,
    }
}

record! {
    /// A service member's grant in effect: its scope and expiry.
    pub struct ServiceGrantInfo {
        pub scope: ServiceScopeInfo,
        pub expires_at: u64,
    }
}

record! {
    /// A group (designs/groups.md §2): a live one as a log holds it, or
    /// the whole state a `group_set` signs.
    pub struct GroupInfo {
        /// A lowercase UUID v4. It never changes; a removed id never
        /// returns.
        pub id: String,
        /// 1 to 256 bytes of UTF-8 with no control character. Apply the
        /// display-name rule (`display_name_check`) before signing one and
        /// when showing one.
        pub name: String,
        /// 1 to 32 of `[A-Za-z0-9-]`, never `astation`, unique among the
        /// live groups ignoring ASCII case (`group_address_from_name`
        /// makes one).
        pub address: String,
        /// The hosts in the group (sorted). On a log: the hosts in it
        /// now, a host a `remove_host` took out left out.
        pub hosts: Vec<String>,
        /// Whether the group's hosts may message each other.
        pub messaging: bool,
        /// The SHA-256 of the repos document's exact bytes (lowercase
        /// hex); `None`: the group has no repos.
        pub repos_hash: Option<String>,
    }
}

record! {
    /// The entry a list is held at (designs/groups.md §8): its `seq` and
    /// its `action`, which this verifier doesn't know.
    pub struct UnknownActionInfo {
        pub seq: u64,
        pub action: String,
    }
}

record! {
    /// A host's machine proof as its `add_host` carries it
    /// (designs/groups.md §1): `kind` is `secure_enclave` or `tpm2` with
    /// a P-256 `key`, or `fingerprint` with `value` (64 lowercase hex).
    /// The verifier checks its form only.
    pub struct MachineInfo {
        pub kind: String,
        pub key: Option<PublicKeyData>,
        pub value: Option<String>,
    }
}

record! {
    /// A host encryption key as a `host_enc_key` entry set it (II.4.1).
    pub struct HostEncKeyInfo {
        /// R9.9's `enc_kid` of `key` (16 hex characters).
        pub enc_kid: String,
        /// X25519.
        pub key: PublicKeyData,
        /// The `seq` of the entry that set it.
        pub seq: u64,
        /// The host's trust generation it is bound to.
        pub host_trust_gen: u64,
    }
}

record! {
    /// The key a rotation replaced.
    pub struct PreviousHostEncKeyInfo {
        pub key: HostEncKeyInfo,
        /// Retired at once (`retire_previous`): it opens nothing. Otherwise
        /// the host keeps it for 24 h on its own clock from when it applied
        /// the entry at `replaced_at_seq`.
        pub retired: bool,
        /// The `seq` of the entry that replaced it.
        pub replaced_at_seq: u64,
    }
}

record! {
    /// A host's encryption keys for its current trust generation.
    pub struct HostEncKeysInfo {
        pub current: HostEncKeyInfo,
        pub previous: Option<PreviousHostEncKeyInfo>,
    }
}

data_enum! {
    /// A state change the verifier committed (or would commit).
    pub enum MembershipEffect {
        Appended { head: LogHead },
        MemberAdded { device_id: String },
        MemberRemoved { device_id: String },
        RolesChanged { device_id: String },
        HostKeyChanged { host_id: String },
        HostRemoved { host_id: String },
        RecoveryPending { entry_hash: String },
        RecoveryActive { entry_hash: String, reason: String },
        RecoveryCancelled { entry_hash: String, reason: String },
        RecoveryKeyReplaced,
        KBackupRecorded { blob_version: u64 },
        GroupSet { group_id: String },
        GroupRemoved { group_id: String },
        HostEncKeySet { host_id: String, retire_previous: bool },
        VetoReplaced { head: LogHead },
        Evidence { reason: String },
        Frozen,
    }
}

data_enum! {
    /// Where an evaluation of entries stopped (the valid prefix applies).
    pub enum CarriageStop {
        Frozen,
        /// `membership_invalid` at `index` (`code` the detail).
        Invalid { index: u64, code: String },
        /// The divergence is before the window: carry from before `seq`.
        NeedBefore { index: u64, seq: u64 },
        /// Depends on the pending entry `on`: stopped without an error.
        Deferred { index: u64, on: String },
        /// A conflicting entry: `freeze`, `ignored:<reason>` or
        /// `replaced_veto`.
        Conflict { index: u64, outcome: String },
        /// The entry at `index` names an action this verifier doesn't know
        /// and holds the list (designs/groups.md §8): the entries before
        /// it apply, nothing from it on. Neither a conflict nor an invalid
        /// entry; nothing is frozen.
        UnknownAction { index: u64, seq: u64, action: String },
    }
}

record! {
    /// The result of evaluating entries against a log.
    pub struct CarriageResult {
        pub appended: u64,
        /// The head after the valid prefix.
        pub head: LogHead,
        pub stop: Option<CarriageStop>,
        pub effects: Vec<MembershipEffect>,
        /// Whether the log object now holds this state.
        pub committed: bool,
    }
}

unit_enum! {
    /// How a log relates to a head another party signed.
    pub enum HeadRelationKind {
        Same,
        /// The log holds that head and more.
        HostBehind,
        /// The head is beyond the log: fetch and verify up to it.
        HostAhead,
        Diverged,
    }
}

data_enum! {
    /// The membership side of admitting a carrier (host role, feature
    /// `host`).
    #[cfg(feature = "host")]
    pub enum AdmissionInfo {
        Frozen,
        Invalid { head: LogHead, index: u64, code: String, need_before: Option<u64> },
        Incomplete { head: LogHead },
        RecoveryPending { entry_hash: String, effective_at: u64 },
        Unauthorized { detail: String },
        /// The list is held: `busy`, `this host needs an update`, with
        /// `unknown_action{seq, action}`.
        UnknownAction { seq: u64, action: String },
        Member { head: LogHead, device_id: String },
    }
}

record! {
    /// An append to send: `POST …/entries {"entry": <entry_json>,
    /// "expected": {"seq", "hash"}}`. Resend exactly this after an
    /// uncertain outcome.
    pub struct AppendRequest {
        pub entry_json: String,
        pub entry_hash: String,
        pub expected: LogHead,
    }
}

data_enum! {
    /// What an append came to (§R9.4 rules 2–3).
    pub enum PublishOutcome {
        /// In the relay's log and in ours.
        Committed { head: LogHead },
        /// Stored at the relay; joins our log when the pending entry `on`
        /// takes effect here.
        StoredPending { head: LogHead, on: String },
        /// `409`: our body was discarded; the log moved to `head`. A new
        /// body needs a new owner confirmation.
        LostRace { head: LogHead },
        /// `409` with more: discarded; fetch entries after `after`, extend,
        /// decide again.
        FetchMore { after: u64 },
        /// The relay showed conflicting signed history: stop signing
        /// entries; carry the window to hosts.
        Diverged,
        /// The relay's log goes beyond the pending entry `on`: wait.
        Waiting { on: String },
        /// The relay's answer didn't move our log to its head: refetch
        /// later; never rebuild on the unchanged head.
        RelayInconsistent { head: LogHead },
        /// The relay returned entries that don't verify.
        RelayInvalid { index: u64, code: String },
    }
}

data_enum! {
    /// The K-backup writer's next step (the app performs it and feeds the
    /// answer back).
    pub enum BackupStep {
        /// Seal the keys of `kids`, in this order, at this version
        /// (`seal_k_backup`), then call `sealed`: the job re-based on the
        /// newest committed `k_backup` (its own new current kid, then every
        /// kid that backup lists but the pruned), each one of the job's.
        Seal { blob_version: u64, kids: Vec<String> },
        /// The body to sign is stored: ask the manager's key (`sign`).
        Sign { body_json: String },
        /// Upload these envelope bytes (put-if-absent at this version).
        Put { blob_version: u64, bytes: String },
        /// Append this entry with the log CAS.
        Append { request: AppendRequest },
        /// Fetch entries after `after`, then call `fetched`.
        Fetch { after: u64 },
        /// The newest committed backup covers the job.
        Done { committed: u64 },
        /// Stopped. `k_backup_missing_key` (`detail` the kid): the newest
        /// committed `k_backup` lists a kid the job neither holds nor
        /// prunes, so it would drop it, or the job re-lists a kid it
        /// doesn't hold: get its grant, then back up again;
        /// `k_backup_too_many_kids`: prune retired kids first;
        /// `k_backup_no_kids`: the job names no kid; `k_backup_bad_relist`
        /// (`detail` the kid): `relist` names a pruned kid or the job's
        /// current one; a `check_k_backup_prune` refusal by its code
        /// (`k_backup_prune_not_trailing`, `k_backup_older_kid_first`,
        /// `k_backup_out_of_order`, `detail` the kid; `log_full`, `detail`
        /// the core's error text); the relay's and the writer's own
        /// (`relay_misbehaviour`, `wrong_envelope`, `relay_invalid`,
        /// `diverged`, `sign`, `waiting`, `relay_inconsistent`,
        /// `unexpected_reply`, `detail` the core's error text).
        Failed { code: String, detail: String },
    }
}

record! {
    /// An account key `K` (secret: store it in the platform key store at
    /// once and drop this value).
    pub struct AccountKey {
        pub kid: String,
        #[cfg_attr(feature = "wasm", serde(with = "serde_bytes"))]
        pub k: Vec<u8>,
    }
}

record! {
    /// A restore that passed (§R9.5 steps 1–5): store `keys`, then enroll.
    pub struct RestoredInfo {
        pub head: LogHead,
        pub keys: Vec<AccountKey>,
    }
}

data_enum! {
    pub enum EnrollmentOutcome {
        /// Stored: takes effect after the 24 h wait unless approved or
        /// vetoed.
        Published { head: LogHead },
        /// `409`: run `attempt` again on the new head, then enroll again.
        Rebuild,
        /// The relay misbehaved: stop; nothing was published.
        Stopped { detail: String },
    }
}

record! {
    /// A host's `init`/`accept` pair (its signed head), for the restore.
    pub struct HostAcceptPair {
        pub init_json: String,
        pub accept_json: String,
    }
}

unit_enum! {
    /// Who verifies a push hint (the clock rules differ, §R9.9).
    pub enum PushVerifier {
        Client,
        Relay,
    }
}

record! {
    /// The approval a hint or seen is about.
    pub struct ApprovalRef {
        pub account_id: String,
        pub genesis_hash: String,
        pub host_id: String,
        pub host_trust_gen: u64,
        pub session_id: String,
        pub process_gen: String,
        pub approval_id: String,
    }
}

record! {
    /// The task a `task_status` hint is about (designs/offline-tasks.md
    /// §4.4): its `hint_id` (a UUID v4 the host drew at the task's
    /// admission, never the task id, which only the sealed part names)
    /// within the host's account, genesis and trust generation. A task's
    /// hints share it: its notifications collapse on it.
    pub struct TaskHintRef {
        pub account_id: String,
        pub genesis_hash: String,
        pub host_id: String,
        pub host_trust_gen: u64,
        pub hint_id: String,
    }
}

data_enum! {
    /// Where a hint stands: an approval's `open` or `resolved`, or a
    /// `task_status` hint (designs/offline-tasks.md §4.4) naming, like an
    /// open hint, its recipient and sealed part.
    pub enum HintStateInfo {
        Open { device_id: String, enc_kid: String, sealed_hash: String },
        Resolved { reason: String, resolved_at: u64 },
        TaskStatus { device_id: String, enc_kid: String, sealed_hash: String },
    }
}

data_enum! {
    /// A hint's sealed content: an approval's redacted tool and summary, or
    /// a `task_status` hint's task, its status and the reason beside it
    /// (designs/messages-and-tasks.md §5, §6).
    pub enum HintContent {
        Approval { tool: String, summary: String },
        TaskStatus { task_id: String, status: ItemStatus, reason: Option<ItemReason> },
    }
}

unit_enum! {
    pub enum HintOffer {
        /// New: show it (client) / schedule it (relay).
        Accepted,
        /// The same bytes again.
        Idempotent,
        /// An open for an approval (or an unlock) already resolved, or a
        /// task's hint earlier than one of it already accepted.
        IgnoredAfterResolved,
    }
}

unit_enum! {
    pub enum DeviceKind {
        Desktop,
        Mobile,
    }
}

record! {
    /// A recipient as the relay's schedule sees it.
    pub struct PushRecipient {
        pub device_class: DeviceKind,
        /// A desktop Astation of this device is connected.
        pub connected: bool,
        /// A mobile device that opted in to immediate pushes.
        pub immediate_mobile: bool,
    }
}

unit_enum! {
    pub enum PushStage {
        InApp,
        DesktopOs,
        MobileImmediate,
        Mobile,
    }
}

record! {
    pub struct PushStageDue {
        pub stage: PushStage,
        pub due: u64,
        pub provider_push: bool,
    }
}

record! {
    pub struct SeenInfo {
        pub approval: ApprovalRef,
        pub created_at: u64,
        pub device_id: String,
        pub seen_at: u64,
    }
}

record! {
    pub struct BrowserGrantInfo {
        pub grant_id: String,
        pub account_id: String,
        pub genesis_hash: String,
        pub issuer: String,
        pub browser_key: PublicKeyData,
        pub host_id: String,
        pub host_trust_gen: u64,
        pub session_id: Option<String>,
        pub ops: Vec<String>,
        pub issued_at: u64,
        pub expires_at: u64,
        pub grant_hash: String,
    }
}

unit_enum! {
    pub enum PrincipalKind {
        Native,
        Service,
        Browser,
    }
}

record! {
    /// Who connects: a native member or a service by `device_id`, or a
    /// browser with its grant; `key_id` names its key in the provider (a
    /// browser's WebCrypto key).
    pub struct ClientIdentity {
        pub kind: PrincipalKind,
        pub device_id: Option<String>,
        pub key_id: String,
        pub grant_json: Option<String>,
    }
}

record! {
    /// A request to send: its message `id` (replies carry it as `re`) and
    /// the channel frame.
    pub struct Outgoing {
        pub id: String,
        #[cfg_attr(feature = "wasm", serde(with = "serde_bytes"))]
        pub frame: Vec<u8>,
    }
}

record! {
    pub struct WelcomeInfo {
        pub principal: String,
        pub client_kind: String,
        pub permissions: Vec<String>,
        pub revision: u64,
        pub features: Vec<String>,
        pub account_id: String,
        pub atem_device_id: String,
        pub host_trust_gen: u64,
        pub attachment_gen: String,
        pub controller_session: String,
        pub runtime_gen: String,
        pub authorization_ms_left: u64,
        pub server_time: u64,
        pub head: LogHead,
        pub pending_recovery: Vec<PendingRecoveryInfo>,
        pub channel_id: String,
        pub scope_json: Option<String>,
        /// The host verifier's report, absent when the host sent none
        /// (Atem's proposal, for Astation's agreement).
        pub verifier: Option<VerifierInventory>,
        /// What a person calls the host, any script, in its canonical form
        /// (designs/atem-identity.md), absent when the host sent none (a
        /// host sends it to native members only). Show it beside the
        /// host's `atem_device_id`, never in its place (names aren't
        /// unique), in a bidi isolate (Atem's proposal and asks, for
        /// Astation's agreement: designs/atem-identity.md "Showing a
        /// name").
        pub display_name: Option<String>,
        /// The host's lock state (designs/credentials.md "Lock states"),
        /// absent when the host sent none (a host sends it to native
        /// members only). `ClientEvent::CredChanged` replaces it.
        pub cred: Option<crate::cred_requests::CredState>,
        /// The whole welcome (canonical JSON).
        pub json: String,
    }
}

record! {
    /// A session as the registry holds it.
    pub struct SessionInfo {
        pub session_id: String,
        pub process_gen: String,
        pub provider: String,
        pub cwd_label: String,
        pub state: String,
        pub activity: String,
        pub controller_session: Option<String>,
        pub lease_epoch: Option<u64>,
        pub capabilities: Vec<String>,
        /// The model as Atem last set it (designs/agent-auth.md §5).
        pub model: Option<String>,
        /// The models `submit_model` may switch to; empty when none.
        pub models: Vec<String>,
        /// `"needed"` when the session turned out signed out (§4).
        pub sign_in: Option<String>,
        /// The session's newest message as this attachment's chat history
        /// shows it (`session.last_message`); absent while it shows none.
        pub last_message: Option<LastMessageInfo>,
        /// The id of the group the session belongs to
        /// (designs/groups.md §4); absent when it belongs to none.
        pub group_id: Option<String>,
        pub json: String,
    }
}

record! {
    /// A descriptor's `last_message` (`session.last_message`): what a chat
    /// list shows for the session, and what its unread state compares,
    /// keyed by `(session_id, process_gen, message_id)`.
    pub struct LastMessageInfo {
        /// The id chat history gives the message (stable within one agent
        /// process).
        pub message_id: String,
        /// `"user"` (any prompt) or `"assistant"`.
        pub role: String,
        /// When the message became final, ms since the epoch.
        pub at: u64,
        /// Plain text on one line, at most 160 Unicode scalar values; no
        /// ellipsis (the app adds its own when it cuts the line).
        pub preview: String,
    }
}

record! {
    /// This attachment's lease on a session.
    pub struct LeaseInfo {
        pub controls: bool,
        pub input_enabled: bool,
        pub lease_epoch: Option<u64>,
        pub deadline_ms: Option<u64>,
    }
}

unit_enum! {
    pub enum ConnectionState {
        New,
        AwaitAccept,
        AwaitSignature,
        AwaitWelcome,
        Attached,
        Closed,
    }
}

unit_enum! {
    /// A prompt's delivery mode (`deliver`, session-v1 §6): sent only to a
    /// host whose welcome lists its feature (`chat.<mode>`).
    pub enum Deliver {
        /// `queue` (`chat.queue`): given to the agent at once when it can
        /// be, also while it works, else kept until it can.
        Queue,
    }
}

impl From<Deliver> for atem_client::session::wire::Deliver {
    fn from(d: Deliver) -> Self {
        match d {
            Deliver::Queue => atem_client::session::wire::Deliver::Queue,
        }
    }
}

unit_enum! {
    pub enum ApprovalChoice {
        AllowOnce,
        AllowAlways,
        Deny,
        /// Answers Claude's questions.
        Answer,
    }
}

data_enum! {
    /// Something that happened on an attachment.
    pub enum ClientEvent {
        /// A session-v1 message (receipts, `lease_changed`, `sessions`,
        /// approvals (`approval_request_read`), errors with `re`, …): `op`,
        /// its `id`/`re`, the JSON.
        Session { op: String, id: String, re: Option<String>, json: String },
        /// What the registry did with a `sessions`/`session_changed`/
        /// approval message (`applied`, `stale_epoch`, …).
        Registry { outcome: String },
        /// What a session's lease client did with a reply (`applied`,
        /// `applied_expired`, `unknown_re`, `deadline_passed`, `mismatch`,
        /// `stale_epoch`, …).
        Lease { session_id: String, outcome: String },
        /// terminal-v1 or chat-v1 (`family` `terminal` / `agentChat`), or a
        /// `session` message with a reader of its own (`op` `load`:
        /// `load_read`; `commands`, `command`, `command_runs` and
        /// `command_text`: `command_message_read`).
        Family { family: String, op: Option<String>, json: String },
        /// Send this frame now (a chat resync `open`).
        Outgoing {
            #[cfg_attr(feature = "wasm", serde(with = "serde_bytes"))]
            frame: Vec<u8>,
        },
        /// The host's head moved or pending entries changed: fetch and
        /// verify up to `head` when it is beyond the log (`fetch_to`).
        MembershipHead { re: Option<String>, head: LogHead, pending_recovery: Vec<PendingRecoveryInfo> },
        GrantRevoked { re: String },
        Seen { re: String },
        /// The host's lock state changed: it replaces the welcome's `cred`.
        CredChanged { cred: crate::cred_requests::CredState },
        /// A session error.
        Error { code: String, re: Option<String>, detail: Option<String>, json: String },
        /// The attachment is over (`unauthorized`/`account_frozen` without
        /// `re`): the channel is closed; reconnect to learn more.
        Fenced { code: String, detail: Option<String>, json: String },
    }
}

// ------------------------------------- control records (delegated host work)

record! {
    /// A control record's body (`atem-host-work-control`, delegated host
    /// work I.5.3; host-work-v1 §11.1), field by field. A record is about
    /// a service (`principal` `service:<id>`): its Station's `origin` and
    /// `feed_id`, its `principal_key` (the integration's `r9Svc`:
    /// `service_key_fingerprint` of its `auth_key`) and `integration_id`.
    /// `interrupt_running` is present exactly on `revoke` (`None` is
    /// omitted from the body).
    pub struct ControlRecordBody {
        pub account_id: String,
        /// Lowercase hex.
        pub genesis_hash: String,
        /// The Station's exact origin (`https://…`).
        pub origin: String,
        /// The Station feed's UUID v4.
        pub feed_id: String,
        /// `service:<device_id>`.
        pub principal: String,
        /// Lowercase hex SHA-256 of the principal's `auth_key` bytes.
        pub principal_key: String,
        /// The principal itself, or `member:<device_id>` (a native manager).
        pub signer: String,
        /// `cover`, `revoke`, `hold`, `release` or `interrupt_running`.
        pub action: String,
        pub interrupt_running: Option<bool>,
        /// A fresh UUID v4: the record's identity, kept before it is sent.
        pub record_id: String,
        /// Milliseconds since the epoch (orders covers by `(issued_at,
        /// record_id)`).
        pub issued_at: u64,
        /// `about.integration_id`: Auth's client id (`i-…`).
        pub integration_id: String,
        /// `about.by`: a label of 1 to 32 characters of `[a-z_]`; display
        /// only (an unknown value is accepted).
        pub by: String,
    }
}

record! {
    /// A current manager's re-signed copy that discharges its original
    /// (`check_resigned_copy`; host-work-v1 §11.1, condition (c)): the two
    /// records' ids, the copy's signer (`member:<device_id>`, a current
    /// native manager), the principal, the stop (`revoke` or
    /// `interrupt_running`), and which feed the copy names: `original`
    /// (the original's) or `candidate` (the plan's candidate feed).
    pub struct ResignedCopy {
        pub original_record_id: String,
        pub copy_record_id: String,
        pub signer: String,
        pub principal: String,
        pub action: String,
        pub feed: String,
    }
}

data_enum! {
    /// A record against a device list (`verify_control_record`, I.5.4).
    pub enum ControlCheckInfo {
        /// Signed by a key allowed to sign it: the verified `signer`
        /// (`service:<id>` for the principal's own key, from the entry at
        /// `key_seq`; `member:<device_id>` for a current native manager), at
        /// the list's `head`.
        Valid {
            signer: String,
            key_seq: Option<u64>,
            head: LogHead,
        },
        /// Not verifiable yet (`principal_unknown`, `signer_unknown`): keep
        /// it and verify again after every device-list advance.
        Pending { reason: String },
        /// Refused against this list (`wrong_account`, `bad_signature`,
        /// `key_mismatch`, `signer_not_allowed`, `removed_manager`,
        /// `not_a_service`): keep it as evidence.
        Refused { reason: String },
    }
}

unit_enum! {
    /// An application result (I.5.8): of a record, or of one effect.
    pub enum ControlResultKind {
        /// This record put the effect in force on this host.
        Applied,
        /// The host already had it in force (for the revocation: "already
        /// in force on this host", decision 8).
        Duplicate,
        /// Not in force yet; apply the record again later.
        Pending,
        /// Not in force, and never from this record.
        Refused,
    }
}

unit_enum! {
    /// One effect a record carries (I.5.8).
    pub enum ControlEffectKind {
        /// The principal's revocation.
        Revocation,
        /// The interrupt for that revocation.
        Interrupt,
        Hold,
        Release,
        Cover,
    }
}

record! {
    /// One effect's result.
    pub struct ControlEffectResult {
        pub effect: ControlEffectKind,
        pub result: ControlResultKind,
        /// Why the effect isn't in force (O5; **for Astation**, amended for
        /// step 4): set exactly when `result` is `pending` or `refused`,
        /// else `None` (JS `null`). Information only: it never changes
        /// `result` and counts nothing. A code of the shared vocabulary
        /// (`ControlApplied.why`'s), or, read from a `control_ack`, a
        /// well-formed one this build doesn't know (1 to 64 bytes of
        /// `[a-z0-9_]`), given as it came: a code outside
        /// `control_why_codes()` is unrecognized. A builder refuses one beside `applied` or
        /// `duplicate`, or one that isn't well formed (`malformed`).
        pub why: Option<String>,
    }
}

data_enum! {
    /// What the host does in the transaction that applies a record (I.5.5).
    /// Principals are named in full (`service:<id>`).
    pub enum ControlHostAction {
        /// Refuse the service's requests, fence it, cancel its unstarted
        /// tasks.
        Revoke { principal: String },
        /// An interrupt intent for each started task of `principal`
        /// admitted before `revocation` (the revoking record's
        /// `record_id`).
        Interrupt {
            principal: String,
            revocation: String,
        },
        /// Hold its unstarted tasks.
        Hold { principal: String },
        /// Let them run again.
        Release { principal: String },
        /// Its future tasks are delegated under `origin`'s gate, from the
        /// feed `feed_id`.
        Cover {
            principal: String,
            origin: String,
            feed_id: String,
        },
    }
}

record! {
    /// What `ControlStateHandle::apply` did with one record.
    pub struct ControlApplied {
        /// The record's result: `applied` when any effect is, `duplicate`
        /// when every effect is, else `pending` or `refused`. Read
        /// `effects`, not only this.
        pub result: ControlResultKind,
        /// Every effect the record carries, with its result.
        pub effects: Vec<ControlEffectResult>,
        /// What the host does, in the same transaction.
        pub actions: Vec<ControlHostAction>,
        /// Keep the record as evidence and alert (I.5.4): it failed
        /// verification, or it reuses a `record_id` of the same principal
        /// with another body (a stop still applies then; see `effects`).
        pub evidence: bool,
        /// Why it is `pending` or `refused`, or kept as evidence: set
        /// exactly then (a colliding record is `collision`, whatever its
        /// result), `None` (JS `null`) for a record that counted without
        /// question. The verifier's reason (`principal_unknown`,
        /// `signer_unknown`; `wrong_account`, `bad_signature`,
        /// `key_mismatch`, `signer_not_allowed`, `removed_manager`,
        /// `not_a_service`), or the state's: `list_frozen`, `not_revoked`,
        /// `order`, `after_revoke`, `collision`, `not_newer`,
        /// `possible_replay`, `not_after_hold` (host-work-v1 §11.1).
        pub why: Option<String>,
    }
}

record! {
    /// What a control state has in force for one principal
    /// (`ControlStateHandle::standing`; I.5.5). A principal the state holds
    /// nothing for has nothing in force.
    pub struct ControlStanding {
        /// Its revocation: the `record_id` of the revoke that revoked it.
        pub revoked: Option<String>,
        /// Its revocation's interrupt is in force.
        pub interrupted: bool,
        /// A hold is in force.
        pub held: bool,
        /// The covering feed: its future tasks are delegated, under that
        /// origin's gate. `None`: not covered.
        pub coverage: Option<ControlCoverage>,
    }
}

record! {
    /// A covering feed: its Station's exact origin and current `feed_id`.
    pub struct ControlCoverage {
        pub origin: String,
        pub feed_id: String,
    }
}

record! {
    /// One principal's part of a control state, as `ControlStateHandle::part`
    /// writes it (canonical JSON), for a store that keeps one row per
    /// principal (`control_state_from_parts`).
    pub struct ControlStatePart {
        /// `service:<id>`.
        pub principal: String,
        pub part_json: String,
    }
}

record! {
    /// Where a record was read: its feed's Station `origin` and `feed_id`,
    /// and its position (`feed_seq`). A record counts
    /// as read at its own feed's position only when its body names the
    /// same `origin` and `feed_id`. `origin` is always the Station origin
    /// you sync the feed from (a host's own configured Station), never one
    /// taken from a page or the record: that bounds a part's `order`.
    pub struct ControlFeedPos {
        pub origin: String,
        pub feed_id: String,
        pub feed_seq: u64,
    }
}

// ---------------------------------------- Station calls and acknowledgments

record! {
    /// The verified association of the link a host's call arrived on
    /// (I.5.8, "Which host is calling"): the account and its root
    /// (`genesis_hash`, lowercase hex), the host and its trust generation,
    /// and the Station's id of the authenticated connection (1 to 128
    /// characters of `[A-Za-z0-9._:-]`). The Station takes it from its
    /// authenticated link, never from the call.
    pub struct LinkAssociationInfo {
        pub account_id: String,
        pub genesis_hash: String,
        pub host_id: String,
        pub host_trust_gen: u64,
        pub connection_id: String,
    }
}

data_enum! {
    /// A report the Station owes the Portal, keyed by integration. The
    /// Portal's HTTP body is Auth/Portal's (`platform.md`: `state` is the
    /// variant's name, with `host` and `recordId`, or `outcome` and
    /// `pendingHosts`, and `reportId`).
    pub enum StationReport {
        /// The revocation is in force on `host`, as the result for
        /// `record_id` said first.
        RevocationApplied {
            integration_id: String,
            host: String,
            record_id: String,
        },
        /// The revocation is done: `outcome` `all_applied` (no pending
        /// host) or `deadline_passed` (the hosts that didn't confirm,
        /// sorted, never none).
        Revoked {
            integration_id: String,
            outcome: String,
            pending_hosts: Vec<String>,
        },
    }
}

record! {
    /// A report, with its `report_id` (the Portal's `reportId`). Send it
    /// only as the committed state's `pending_reports()` offers it (in the
    /// order its principal's reports were made, never while reporting is
    /// stopped), until it is settled: confirmed, refused, or dropped by a
    /// resume under another report client ID.
    pub struct ReportIntentInfo {
        pub report_id: String,
        pub report: StationReport,
        /// Sorted.
        pub not_before: Vec<String>,
    }
}

data_enum! {
    /// An operator alert a ledger transition raises, once (the ledger keeps
    /// what it is about: raise it again from `refused_reports`,
    /// `stopped_client_id` and `dropped_reports` after a restart if you may
    /// have lost it).
    pub enum LedgerAlertInfo {
        /// The Portal refused this report for good: done, never sent again.
        ReportRefused { report_id: String },
        /// The Portal refused the reports of the report client `client_id`
        /// (`403`): every report is held, none sent, until a resume.
        ReportingStopped { client_id: String },
        /// Reporting resumed under another report client ID than
        /// `client_id`, the stopped one (another Station at Auth): each
        /// report pending then, `dropped`, is done unsent; every revocation
        /// reports on as usual.
        ReportsDropped {
            client_id: String,
            dropped: Vec<String>,
        },
    }
}

record! {
    /// A service principal's mark for `check_control_snapshot_consistency`:
    /// a record the service's own key signs anew in the snapshot is
    /// issued strictly after `mark_ms` (`U_p`, or the mark the Station
    /// signs above; ms since the epoch). A retained stop carried unchanged
    /// needs no mark.
    pub struct ControlSnapshotMark {
        /// `service:<id>`.
        pub principal: String,
        pub mark_ms: u64,
    }
}

data_enum! {
    /// `check_control_snapshot_consistency`'s answer. **Consistency only:**
    /// `Consistent` says that nothing handed in (the records the restored
    /// Station retained, the marks, the covered set) contradicts the
    /// snapshot, never that the retained records are the whole history,
    /// that a mark bounds every time the old deployment signed or
    /// reserved, or that every author's stops reached the Station.
    pub enum ControlSnapshotConsistency {
        /// Nothing handed in contradicts the snapshot.
        Consistent,
        /// The first check that failed. `code`, in the order the checks
        /// run: `invalid_retained` (a retained record that isn't valid at
        /// the head, but a removed manager's stop; `reason`: the
        /// verifier's code; `index`: its position in the retained
        /// records: verify them at a head that includes them, or drop what
        /// doesn't verify, never re-sign it), `invalid_record` (`reason`:
        /// the verifier's pending or refusal code), `wrong_origin`,
        /// `not_signed_anew`, `not_candidate_feed`, `cover_not_first`,
        /// `uncovered_cover`, `not_above_mark`, then `coverage_dropped` (a
        /// provisioned service neither covered, nor revoked by the
        /// snapshot, nor removed at the head; no `record_id`; Atem's
        /// reading, for Astation's agreement: a provisioned service the
        /// list doesn't hold at the head is neither, so it fails closed:
        /// leave it out of `provisioned` until its `service_add` is in the
        /// list), then `stop_lost` or `stop_not_resigned` (a removed
        /// manager's retained stop, `reason` `removed_manager`: a current
        /// manager signs it again; `effect`: `revocation` or
        /// `interrupt`). `index` is
        /// otherwise the snapshot record's position (from 0), or the
        /// snapshot's length for what only the whole snapshot shows (a
        /// covered principal with no cover, `coverage_dropped`, a retained
        /// stop's effect not kept). `record_id` is that snapshot record's,
        /// or the retained record's.
        Inconsistent {
            index: u64,
            code: String,
            principal: String,
            record_id: Option<String>,
            reason: Option<String>,
            effect: Option<String>,
        },
    }
}

unit_enum! {
    /// What a Station does with the Portal's answer to a report
    /// (`report_answer`; the classes are Auth/Portal's).
    pub enum ReportAnswerKind {
        /// `200` (a repeat's recorded `200` too): `confirm`.
        Confirm,
        /// Send the same report again later, with backoff: a network error
        /// or timeout, a 5xx, `408`, `429` (after `Retry-After`), `401`
        /// (after refreshing the `station.report` token).
        Retry,
        /// Final, with an operator alert: `refuse`. Never follow a 3xx.
        Refuse,
        /// `403`: `stop_reporting` under the Station's report client ID (one
        /// alert; every report held until `resume_reporting`).
        StopReporting,
    }
}

record! {
    /// One record of a control feed at its position. `record_json` is the
    /// record's JSON text: for a builder, a record the control parser
    /// accepts (a Station serves only what it validated at intake); as
    /// decoded, the value the Station sent, of any JSON type (judge it with
    /// `parse_control_record`, and keep one it refuses as evidence).
    pub struct RelayFeedRecord {
        pub feed_seq: u64,
        pub record_json: String,
    }
}

record! {
    /// One feed's head announcement (I.5.2).
    pub struct RelayFeedHead {
        pub origin: String,
        pub feed_id: String,
        pub head: u64,
        /// The Station's clock, ms since the epoch (I.6.5).
        pub station_time: u64,
    }
}

record! {
    /// One result of a `control_ack` (I.5.8): a record's, per effect.
    pub struct RelayAckResult {
        pub record_id: String,
        pub effects: Vec<ControlEffectResult>,
    }
}

record! {
    /// A `control_ack`: the host's scan `cursor` in the feed
    /// `(origin, feed_id)` and its durable per-effect results. The account,
    /// root, host and trust generation are the host's claim, refused when
    /// they aren't its link's.
    pub struct ControlAckInfo {
        pub account_id: String,
        pub genesis_hash: String,
        pub host_id: String,
        pub host_trust_gen: u64,
        pub origin: String,
        pub feed_id: String,
        pub cursor: u64,
        pub results: Vec<RelayAckResult>,
    }
}

data_enum! {
    /// A host's call to its Station, as `relay_decode_to_station` reads it.
    pub enum RelayToStation {
        /// `request_id` names the call: answer it with the same id and
        /// its `after` (`relay_control_sync_result`).
        ControlSync {
            request_id: String,
            origin: String,
            feed_id: Option<String>,
            after: u64,
        },
        ControlAck { ack: ControlAckInfo },
        MembershipFetch { after: u64 },
        /// `custody_put` (unlock custody, #234): store `object_json`, a
        /// host's custody copy for one custodian, its exact text as received
        /// (judge it with `custody_put_check`; the link's route proof is the
        /// put's credential). Answer `relay_custody_put_result` with the
        /// same `request_id`.
        CustodyPut { request_id: String, object_json: String },
    }
}

unit_enum! {
    /// Why a Station refused a host's call on the link (`code`): exactly
    /// `forbidden` in this version.
    pub enum RelayRefusalCode {
        /// Not authorized on this link: another account's feed or device
        /// list, or an ack whose claimed association isn't the link's.
        Forbidden,
    }
}

data_enum! {
    /// A Station's message to a host, as `relay_decode_to_host` reads it.
    /// A refusal is an authorization failure on the link, never a page or
    /// an acknowledgment: advance nothing on it, open no gate, complete or
    /// correlate no request, and keep the link's synchronization gates
    /// closed while the association is repaired and resynchronized.
    pub enum RelayToHost {
        /// The answer to the call `request_id` names, echoing its `after`
        /// (whether it answers a given call: `relay_control_sync_answers`).
        ControlSyncResult {
            request_id: String,
            origin: String,
            feed_id: String,
            after: u64,
            head: u64,
            station_time: u64,
            records: Vec<RelayFeedRecord>,
        },
        Heads {
            feeds: Vec<RelayFeedHead>,
            membership: LogHead,
        },
        MembershipFetchResult {
            head: LogHead,
            entries: Vec<String>,
        },
        /// `control_sync_refused`: the Station refused this link's
        /// `control_sync`.
        ControlSyncRefused { code: RelayRefusalCode },
        /// `membership_fetch_refused`.
        MembershipFetchRefused { code: RelayRefusalCode },
        /// `control_ack_refused`.
        ControlAckRefused { code: RelayRefusalCode },
        /// `custody_put_result` (unlock custody, #234): the answer to the
        /// put `request_id` names. `outcome` is one of the put's
        /// (`custody_put_check`'s); `stored_json` the object the slot holds
        /// after the put, its exact text as received (always for `stored`,
        /// `unchanged`, `custody_conflict` and `custody_superseded`, never
        /// for `malformed` and `not_this_host`, else when the slot holds a
        /// copy). The host reads an answer by its outcome and its `stored`.
        CustodyPutResult {
            request_id: String,
            outcome: String,
            stored_json: Option<String>,
        },
    }
}

record! {
    /// The optional fields a reader takes beyond §11.4's
    /// (`relay_decode_to_host_with`). Every reader is strict unless its host
    /// turned a field on.
    pub struct RelayAccept {
        /// `heads.mailbox` (host-work-v1 §11.5 rule 6): only a host that
        /// announced `host.senders` on the connection (`host_features`)
        /// reads it (a Station sends it on no other connection); any other
        /// host refuses it.
        pub mailbox: bool,
        /// `heads.native_mailbox` (designs/offline-tasks.md §2.4): only a
        /// host that announced `host.native_mail` on the connection reads
        /// it; any other host refuses it. Defaults to off.
        #[cfg_attr(feature = "uniffi", uniffi(default = false))]
        pub native_mailbox: bool,
    }
}

record! {
    /// The calling host's own mailbox, as `heads` announces it: its id, a
    /// lowercase UUID v4, and its last position (0: none yet).
    pub struct RelayMailboxHead {
        pub mailbox_id: String,
        pub head: u64,
    }
}

record! {
    /// A Station's message to a host as `relay_decode_to_host_with` reads it:
    /// the message, and beside a `heads` the calling host's mailbox and its
    /// native mailbox, each when the Station announces it (`None` for every
    /// other message, and for a `heads` that announces none).
    pub struct RelayToHostWithMailbox {
        pub message: RelayToHost,
        pub mailbox: Option<RelayMailboxHead>,
        /// The host's native mailbox (designs/offline-tasks.md §2.4), read
        /// only with `RelayAccept.native_mailbox`.
        pub native_mailbox: Option<RelayMailboxHead>,
    }
}

unit_enum! {
    /// Whether a `control_sync_result` answers a `control_sync`
    /// (`relay_control_sync_answers`): `Answers`, or the first field that
    /// differs, in this order.
    pub enum RelaySyncVerdict {
        /// The same `request_id`, origin, feed (when the call named one) and
        /// `after`. With `head` below `after` (no records), the feed went
        /// back: rescan from 0, never move the cursor.
        Answers,
        /// Another call's id: a retired, timed-out or old generation's call,
        /// or none.
        RequestId,
        /// Another Station's.
        Origin,
        /// Another feed than the one the call named.
        FeedId,
        /// Another `after` than the call's.
        After,
    }
}
