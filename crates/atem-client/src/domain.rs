//! Domain separation (§R9.1). Every signature is over
//! `enc([label, …])` with a label of `SignLabel`; every hash, KDF and seal
//! input starts with its own label from this module. No label is used for
//! two purposes, and `enc`'s length prefixes keep fields from shifting.
use crate::encoding::enc;

/// Labels of signing inputs. A `SigningInput` can only be built with one, so
/// nothing in this crate signs bytes without a domain.
#[derive(Debug, Clone, Copy, PartialEq, Eq)]
pub enum SignLabel {
    /// `atem-membership-entry` bodies.
    MembershipEntry,
    /// `kit_sig` beside a `set_recovery_key` entry with `kit: "current"`.
    RecoveryCosign,
    /// `atem-browser-grant` bodies.
    BrowserGrant,
    /// `atem-push-hint` bodies.
    PushHint,
    /// `atem-seen` bodies.
    Seen,
    /// `sig_h` over `th2` (§R9.7).
    ChannelHost,
    /// `sig_c` over `th3` (§R9.7).
    ChannelClient,
    /// `atem-host-route` bodies (§R9.7b).
    HostRoute,
    /// A host's `enc_sig` inside a `host_enc_key` entry (delegated
    /// host-work design II.4.1): Ed25519 by its `host_key` over
    /// [`SigningInput::fields`], not over a body.
    HostEncKey,
    /// `atem-host-work-control` bodies: control records (delegated
    /// host-work design I.5.3).
    HostWorkControl,
    /// `atem-envelope` bodies (delegated host-work design II.4.2): a host
    /// sender's request, cancel or complete, signed by its `host_key`.
    Envelope,
    /// `atem-result` bodies (II.4.4): the status or result the host that ran
    /// the work sends back, signed by its `host_key`.
    Result,
    /// `atem-native-envelope` bodies (designs/offline-tasks.md §1, agreed
    /// with Astation, #120 7689760742): a native member's task, cancel,
    /// interrupt or complete, signed by its device-list `auth_key` and
    /// sealed to a host, for the host's native mailbox at the Station. Its
    /// own label, so neither a host's object nor a native's passes for the
    /// other.
    NativeEnvelope,
    /// `atem-verifier-report` bodies (`member_report`; session-v1 R9.2 "How
    /// a verifier reports itself", agreed for implementation on Astation
    /// #101): a native member's or a service's signed report of the
    /// verifier its loaded core runs, for a minter's challenge.
    VerifierReport,
    /// `atem-signer-report` bodies (`member_report::signer`; host-work-v1
    /// §11.1 "The signer report", agreed with Astation, #114 comment
    /// 7089435073): a native manager's signed report of its control-record
    /// signing journal, for a Station's recovery from a rollback. Version
    /// 2 (its process roster, Astation #114 comment 7208700195): the only
    /// body with `v: 2`, under `atem-signer-report-v2`; v1 is refused.
    SignerReport,
    /// `atem-station-binding` bodies (`station_binding`; delegated
    /// host-work design III.5 (b) "Creating it", Atem's answer on #120
    /// comment 7207827118): a native manager's signed proof that binds,
    /// transfers or unbinds an R9 account's Agora.Build owner at a
    /// Station. The body is the Station's challenge, exactly.
    StationBinding,
    /// `atem-cred-row-v1` (`credentials`; e2e-encryption.md "Credentials
    /// formats (build step 5)", Atem #236): one credential's row, signed
    /// over its fields (the statement is `enc([label, f1, …])`, no JSON
    /// body) by a current P-256 manager's `auth_key`.
    CredRow,
    /// `atem-cred-manifest-v1`: one scope's manifest, over fields.
    CredManifest,
    /// `atem-scope-directory-v1`: the account's scope directory, over
    /// fields.
    ScopeDirectory,
    /// `atem-cred-grant-v1`: an index or scope key sealed to a host, over
    /// fields (its own statement, never `atem-grant-v1`).
    CredGrant,
    /// `atem-host-lock-v1` (`credentials::host_lock`; designs/credentials.md
    /// "Unlock", "Lock by hand, and the off switch"): a manager's statement
    /// of one host's lock by hand and of its automatic unlock's off switch,
    /// over fields (`enc([label, account, signer, host_id, u64(counter),
    /// locked, auto, u64(time)])`, no JSON body), P-256 by its device-list
    /// `auth_key`.
    HostLock,
    /// `atem-custody` bodies (`custody`; e2e-encryption.md "Unlock custody
    /// (#234)", agreed with Astation, #120 7727695614): a host's copy of its
    /// storage key for one custodian, signed by its `host_channel_key` (its
    /// newest `add_host`'s `host_key`), its sealed part beside it. A label
    /// nothing else uses.
    Custody,
    /// `atem-unlock-request-v1` (`custody::unlock`; e2e-encryption.md
    /// "Wire messages (build step 2a)", unchanged by "Unlock custody
    /// (#234)"): a host's request for its storage key, over fields (the
    /// statement is `enc([label, account, device_id, boot_id, ticket, e_pub,
    /// nonce, u64(time), storage_kid])`, no JSON body), Ed25519 by its
    /// unlock-auth key. The cred agent signs it with its own key; a
    /// custodian checks it with the `unlock_auth_pub` its copy names.
    UnlockRequest,
    /// `atem-machine-proof-v1` (`custody::unlock::ask`;
    /// designs/credentials.md "The machine proof"): a host's proof that it
    /// runs on the machine it registered, for one unlock request, over
    /// fields (`enc([label, account, host_id, request_hash])`), P-256 by the
    /// key its newest `add_host` names in `machine`, in the machine's Secure
    /// Enclave or TPM. Not a key of the device list.
    MachineProof,
    /// `atem-unlock-grant-v2` (`custody::unlock`; e2e-encryption.md "The
    /// grant back: `atem-unlock-grant-v2`", agreed with Astation, #120
    /// 7727695614): a custodian's answer to one unlock request, over
    /// fields, P-256 by its device-list `auth_key`, with a fresh
    /// confirmation every time. It replaces `atem-unlock-grant-v1`.
    UnlockGrantV2,
    /// `atem-account-state-v2` (`account_key`; e2e-encryption.md "K
    /// rotation v2 (#234)"): a current manager's signed state of one
    /// account key `K` (`enabling` or `on` for one kid), over fields, P-256
    /// by its device-list `auth_key`. It replaces `atem-account-state-v1`,
    /// which Astation's pinned key signed.
    AccountStateV2,
    /// `atem-grant-v2` (`account_key`): a current manager's grant of one
    /// account key `K` to one host, sealed to its device key, over fields,
    /// P-256 by its device-list `auth_key`. It replaces `atem-grant-v1`.
    GrantV2,
    /// `atem-command-v1` (`commands`; session-v1 R9.19): a shell command of
    /// the owner's, or the switch that allows them on a host, over fields
    /// (`enc([label, account, signer, host_id, channel_id, u64(age_ms), kind,
    /// session_id, process_gen, run_id, text])`, no JSON body), by the
    /// device's P-256 `auth_key`, with a fresh confirmation every time.
    Command,
}

impl SignLabel {
    pub const fn as_str(self) -> &'static str {
        match self {
            SignLabel::MembershipEntry => "atem-membership-entry-v1",
            SignLabel::RecoveryCosign => "atem-recovery-cosign-v1",
            SignLabel::BrowserGrant => "atem-browser-grant-v1",
            SignLabel::PushHint => "atem-push-hint-v1",
            SignLabel::Seen => "atem-seen-v1",
            SignLabel::ChannelHost => "atem-ch1-host-sig-v1",
            SignLabel::ChannelClient => "atem-ch1-client-sig-v1",
            SignLabel::HostRoute => "atem-host-route-v1",
            SignLabel::HostEncKey => "atem-host-enc-key-v1",
            SignLabel::HostWorkControl => "atem-host-work-control-v1",
            SignLabel::Envelope => "atem-envelope-v1",
            SignLabel::Result => "atem-result-v1",
            SignLabel::NativeEnvelope => "atem-native-envelope-v1",
            SignLabel::VerifierReport => "atem-verifier-report-v1",
            SignLabel::SignerReport => "atem-signer-report-v2",
            SignLabel::StationBinding => "atem-station-binding-v1",
            SignLabel::CredRow => "atem-cred-row-v1",
            SignLabel::CredManifest => "atem-cred-manifest-v1",
            SignLabel::ScopeDirectory => "atem-scope-directory-v1",
            SignLabel::CredGrant => "atem-cred-grant-v1",
            SignLabel::HostLock => "atem-host-lock-v1",
            SignLabel::Custody => "atem-custody-v1",
            SignLabel::UnlockRequest => "atem-unlock-request-v1",
            SignLabel::MachineProof => "atem-machine-proof-v1",
            SignLabel::UnlockGrantV2 => "atem-unlock-grant-v2",
            SignLabel::AccountStateV2 => "atem-account-state-v2",
            SignLabel::GrantV2 => "atem-grant-v2",
            SignLabel::Command => "atem-command-v1",
        }
    }

    /// The `v` a body of this label carries: 1, but a signer report's 2 (its
    /// process roster; the v1 report is refused, no compatibility path).
    pub const fn body_version(self) -> u64 {
        match self {
            SignLabel::SignerReport => 2,
            _ => 1,
        }
    }

    /// What a body of this label at another `v` is refused with: its
    /// [`body_version`](Self::body_version), in words.
    pub const fn version_refusal(self) -> &'static str {
        match self.body_version() {
            2 => "v must be 2",
            _ => "v must be 1",
        }
    }

    /// The label of a signed body's `type` (§R9.1 table). The co-signature,
    /// the channel signatures and a host's `enc_sig` have no body type.
    pub fn of_body_type(body_type: &str) -> Option<Self> {
        match body_type {
            "atem-membership-entry" => Some(SignLabel::MembershipEntry),
            "atem-browser-grant" => Some(SignLabel::BrowserGrant),
            "atem-push-hint" => Some(SignLabel::PushHint),
            "atem-seen" => Some(SignLabel::Seen),
            "atem-host-route" => Some(SignLabel::HostRoute),
            "atem-host-work-control" => Some(SignLabel::HostWorkControl),
            "atem-envelope" => Some(SignLabel::Envelope),
            "atem-result" => Some(SignLabel::Result),
            "atem-native-envelope" => Some(SignLabel::NativeEnvelope),
            "atem-verifier-report" => Some(SignLabel::VerifierReport),
            "atem-signer-report" => Some(SignLabel::SignerReport),
            "atem-station-binding" => Some(SignLabel::StationBinding),
            "atem-custody" => Some(SignLabel::Custody),
            _ => None,
        }
    }
}

/// Exactly the bytes a signer signs: `enc([label, payload])`, or
/// `enc([label, f1, …])` for a signature over fields ([`Self::fields`]).
/// The label is always the first field.
#[derive(Debug, Clone, PartialEq, Eq)]
pub struct SigningInput {
    label: SignLabel,
    bytes: Vec<u8>,
}

impl SigningInput {
    /// `enc([label, jcs(body)])` for a signed object, or
    /// `enc([label, th])` for a channel signature.
    pub fn new(label: SignLabel, payload: &[u8]) -> Self {
        Self::fields(label, &[payload])
    }

    /// `enc([label, f1, …])`: a signature over fields rather than a body
    /// (a host's `enc_sig`, II.4.1). `new(label, p)` is `fields(label, &[p])`.
    pub fn fields(label: SignLabel, fields: &[&[u8]]) -> Self {
        let mut all = Vec::with_capacity(fields.len() + 1);
        all.push(label.as_str().as_bytes());
        all.extend_from_slice(fields);
        SigningInput {
            label,
            bytes: enc(&all),
        }
    }

    pub fn label(&self) -> SignLabel {
        self.label
    }

    pub fn as_bytes(&self) -> &[u8] {
        &self.bytes
    }
}

// Hash, KDF and seal domains (never signing inputs).
pub const MEMBERSHIP_HASH: &str = "atem-membership-hash-v1";
pub const BROWSER_GRANT_HASH: &str = "atem-browser-grant-hash-v1";
pub const CH1_TH2: &str = "atem-ch1-th2";
pub const CH1_TH3: &str = "atem-ch1-th3";
pub const CH1_TH4: &str = "atem-ch1-th4";
pub const CH1_FINISH_KEY: &str = "atem-ch1 finish c2h";
pub const CH1_AP_C2H: &str = "atem-ch1 ap c2h";
pub const CH1_AP_H2C: &str = "atem-ch1 ap h2c";
pub const CH1_FINISH_AAD: &str = "atem-ch1-finish";
pub const CH1_RECORD_AAD: &str = "atem-ch1-rec";
pub const PUSH_SEAL: &str = "atem-push-seal-v1";
/// The HPKE `info` label of an `atem-envelope`'s sealed part (II.4.2).
pub const ENVELOPE_SEAL: &str = "atem-envelope-seal-v1";
/// The HPKE `info` label of an `atem-result`'s sealed part (II.4.4).
pub const RESULT_SEAL: &str = "atem-result-seal-v1";
/// The HPKE `info` label of an `atem-native-envelope`'s sealed part
/// (designs/offline-tasks.md §1.4).
pub const NATIVE_ENVELOPE_SEAL: &str = "atem-native-envelope-seal-v1";
pub const ENC_KID: &str = "atem-enc-kid-v1";
pub const K_BACKUP: &str = "atem-k-backup-v2";
pub const RECOVERY_KIT: &str = "atem-recovery-kit-v2";
pub const RECOVERY_KIT_TAG: &str = "atem-recovery-kit-tag-v1";
pub const K_BACKUP_HASH: &str = "atem-k-backup-hash-v1";
pub const RECOVERY_SIGN: &str = "atem-recovery-sign-v1";
pub const SAFETY_CODE: &str = "atem-safety-code-v2";
/// A Station's report ids to the Portal (`control::ledger`).
pub const STATION_REPORT_ID: &str = "atem-station-report-id-v1";
/// The `mailbox_id`s the reference mailbox mints from its seed
/// (`host_mail::reference`).
pub const REFERENCE_MAILBOX_ID: &str = "atem-reference-mailbox-id-v1";
/// The native mailboxes' `mailbox_id`s the reference mailbox mints
/// (`host_mail::reference`, designs/offline-tasks.md §2.1).
pub const REFERENCE_NATIVE_MAILBOX_ID: &str = "atem-reference-native-mailbox-id-v1";
/// A signer report's `journal.records_hash`: SHA-256 over this label and
/// the sorted SHA-256 of each record body (`member_report::signer`).
pub const SIGNER_REPORT_RECORDS: &str = "atem-signer-report-records-v1";
/// A signer report's `journal.drafts_hash`, the same over its drafts.
pub const SIGNER_REPORT_DRAFTS: &str = "atem-signer-report-drafts-v1";
/// A signer report's `journal.processes_hash`: SHA-256 over this label and
/// the attached process generations (16 raw bytes each), sorted by bytes.
pub const SIGNER_REPORT_PROCESSES: &str = "atem-signer-report-processes-v1";
/// Account Credentials (`credentials`; e2e-encryption.md "Credentials
/// formats (build step 5)"): a value's `c1.` associated data.
pub const CRED_VALUE: &str = "atem-cred-v1";
/// A display name's `c1.` associated data.
pub const CRED_NAME: &str = "atem-cred-name-v1";
/// The HPKE `info` of an index or scope grant.
pub const CRED_GRANT_INFO: &str = "atem-cred-grant-info-v1";
/// `I_name = HKDF-SHA256(salt = empty, IKM = index key, info = this)`.
pub const IDX_NAME: &str = "atem-idx-name-v1";
/// `I_scope`, the same under this `info`.
pub const IDX_SCOPE: &str = "atem-idx-scope-v1";
/// Unlock custody (`custody`; e2e-encryption.md "Unlock custody (#234)"):
/// the HPKE `info` label of a custody copy's sealed part.
pub const CUSTODY_SEAL: &str = "atem-custody-seal-v1";
/// A custody copy's `key_check`: `SHA-256(enc([this, account_id, host_id,
/// u64(host_trust_gen), u64(epoch), storage_kid, storage_key]))`.
pub const CUSTODY_KEY_CHECK: &str = "atem-custody-key-check-v1";
/// Reserved (session-v1 R9.1; plan ruling O17): a custodian's signature
/// over the Station's short-lived read challenge, routine, with no owner
/// confirmation. The challenge's format is Astation's, so nothing signs
/// under it yet: no [`SignLabel`] until Astation gives it.
pub const ASTATION_CUSTODY_READ: &str = "astation-custody-read-v1";
/// Reserved (designs/memory-and-vault-scopes.md): an app's signature, by
/// its device's `auth_key`, of its request to its Station for memory, skill
/// and vault rows. The request's format is Astation's and the apps build
/// it: the core neither signs nor reads under it, so no [`SignLabel`].
pub const ASTATION_ROWS_REQUEST: &str = "astation-rows-request-v1";
/// Reserved (designs/credentials.md "Unlock"): a custodian's report to its
/// Station that a host accepted its grant and was unlocked. The report's
/// format is Astation's: the core neither signs nor reads under it, so no
/// [`SignLabel`].
pub const ASTATION_HOST_UNLOCKED: &str = "astation-host-unlocked-v1";
/// The HPKE `info` label of a storage key released to an unlock request's
/// `e_pub` (`custody::unlock::unlock_info`; step 2a's, unchanged): `enc([this,
/// account, device_id, storage_kid, SHA-256(request statement bytes)])`.
pub const UNLOCK_INFO: &str = "atem-unlock-info-v1";
/// K rotation v2 (`account_key`; e2e-encryption.md "K rotation v2
/// (#234)"): the HPKE `info` label of a `K` sealed to a host's device key,
/// `enc([this, account, device_id, device_pub, kid])`. Its own v2 label, so
/// no v1 seal opens under a v2 statement.
pub const GRANT_INFO_V2: &str = "atem-grant-info-v2";
/// A host's migration report (`account_key::report`): the first field of
/// `proof_input = enc([this, account, device_id, kid, state_hash,
/// u64(MIGRATION_STORES), u64(remaining)])` (7, and the rows the pass
/// left: `account_key::report`).
pub const MIGRATION_COMPLETE_V2: &str = "atem-migration-complete-v2";
/// The report's proof key: `HKDF-SHA256(K, salt = empty, info = this,
/// 32)`, the HKDF step v1's proof used (kept: only the input moved).
pub const MIGRATION_PROOF: &str = "atem-migration-proof-v1";

#[cfg(test)]
mod tests {
    use super::*;

    /// Every label, in one list. The match fails to compile until a new
    /// label is listed here too, so the distinctness test covers it.
    const LABELS: [SignLabel; 28] = [
        SignLabel::MembershipEntry,
        SignLabel::RecoveryCosign,
        SignLabel::BrowserGrant,
        SignLabel::PushHint,
        SignLabel::Seen,
        SignLabel::ChannelHost,
        SignLabel::ChannelClient,
        SignLabel::HostRoute,
        SignLabel::HostEncKey,
        SignLabel::HostWorkControl,
        SignLabel::Envelope,
        SignLabel::Result,
        SignLabel::VerifierReport,
        SignLabel::SignerReport,
        SignLabel::StationBinding,
        SignLabel::CredRow,
        SignLabel::CredManifest,
        SignLabel::ScopeDirectory,
        SignLabel::CredGrant,
        SignLabel::NativeEnvelope,
        SignLabel::Custody,
        SignLabel::UnlockRequest,
        SignLabel::UnlockGrantV2,
        SignLabel::AccountStateV2,
        SignLabel::GrantV2,
        SignLabel::HostLock,
        SignLabel::MachineProof,
        SignLabel::Command,
    ];

    const fn listed(label: SignLabel) -> usize {
        match label {
            SignLabel::MembershipEntry => 0,
            SignLabel::RecoveryCosign => 1,
            SignLabel::BrowserGrant => 2,
            SignLabel::PushHint => 3,
            SignLabel::Seen => 4,
            SignLabel::ChannelHost => 5,
            SignLabel::ChannelClient => 6,
            SignLabel::HostRoute => 7,
            SignLabel::HostEncKey => 8,
            SignLabel::HostWorkControl => 9,
            SignLabel::Envelope => 10,
            SignLabel::Result => 11,
            SignLabel::VerifierReport => 12,
            SignLabel::SignerReport => 13,
            SignLabel::StationBinding => 14,
            SignLabel::CredRow => 15,
            SignLabel::CredManifest => 16,
            SignLabel::ScopeDirectory => 17,
            SignLabel::CredGrant => 18,
            SignLabel::NativeEnvelope => 19,
            SignLabel::Custody => 20,
            SignLabel::UnlockRequest => 21,
            SignLabel::UnlockGrantV2 => 22,
            SignLabel::AccountStateV2 => 23,
            SignLabel::GrantV2 => 24,
            SignLabel::HostLock => 25,
            SignLabel::MachineProof => 26,
            SignLabel::Command => 27,
        }
    }

    #[test]
    fn every_label_is_listed() {
        for (i, label) in LABELS.iter().enumerate() {
            assert_eq!(listed(*label), i, "{label:?}");
        }
    }

    #[test]
    fn a_fields_input_is_enc_with_the_label_first() {
        let input = SigningInput::fields(SignLabel::HostEncKey, &[b"a", b"", b"bc"]);
        assert_eq!(input.label(), SignLabel::HostEncKey);
        assert_eq!(
            crate::encoding::dec(input.as_bytes()).unwrap(),
            [&b"atem-host-enc-key-v1"[..], b"a", b"", b"bc"]
        );
        assert_eq!(
            SigningInput::new(SignLabel::Seen, b"{}"),
            SigningInput::fields(SignLabel::Seen, &[b"{}"])
        );
        // Not a body's label.
        assert_eq!(SignLabel::of_body_type("atem-host-enc-key"), None);
    }

    #[test]
    fn the_mailbox_objects_have_their_own_labels() {
        assert_eq!(
            SignLabel::of_body_type("atem-envelope"),
            Some(SignLabel::Envelope)
        );
        assert_eq!(
            SignLabel::of_body_type("atem-result"),
            Some(SignLabel::Result)
        );
        assert_eq!(SignLabel::Envelope.as_str(), "atem-envelope-v1");
        assert_eq!(SignLabel::Result.as_str(), "atem-result-v1");
        assert_eq!(ENVELOPE_SEAL, "atem-envelope-seal-v1");
        assert_eq!(RESULT_SEAL, "atem-result-seal-v1");
    }

    /// A native member's sealed object (designs/offline-tasks.md §1.1): a
    /// third mailbox object under its own body type, signing label and seal
    /// label, distinct from a host's (`every_domain_string_is_distinct`).
    #[test]
    fn the_native_envelope_has_its_own_labels() {
        assert_eq!(
            SignLabel::of_body_type("atem-native-envelope"),
            Some(SignLabel::NativeEnvelope)
        );
        assert_eq!(
            SignLabel::NativeEnvelope.as_str(),
            "atem-native-envelope-v1"
        );
        assert_eq!(NATIVE_ENVELOPE_SEAL, "atem-native-envelope-seal-v1");
        assert_eq!(SignLabel::of_body_type("atem-native-envelope-v1"), None);
    }

    /// A member's signed verifier report (Astation #101): its own body
    /// type and label, distinct from every route, channel, control and
    /// membership label (`every_domain_string_is_distinct`).
    #[test]
    fn the_verifier_report_has_its_own_label() {
        assert_eq!(
            SignLabel::of_body_type("atem-verifier-report"),
            Some(SignLabel::VerifierReport)
        );
        assert_eq!(
            SignLabel::VerifierReport.as_str(),
            "atem-verifier-report-v1"
        );
    }

    /// A native manager's signed report of its signing journal (Astation
    /// #114 item 4): its own body type and label, version 2 (its process
    /// roster, #114 comment 7208700195), and its three set-hash domains,
    /// distinct from every other domain string
    /// (`every_domain_string_is_distinct`). The set-hash labels keep `-v1`:
    /// only the report's own label moved.
    #[test]
    fn the_signer_report_has_its_own_label() {
        assert_eq!(
            SignLabel::of_body_type("atem-signer-report"),
            Some(SignLabel::SignerReport)
        );
        assert_eq!(SignLabel::SignerReport.as_str(), "atem-signer-report-v2");
        assert_eq!(SignLabel::SignerReport.body_version(), 2);
        assert_eq!(SIGNER_REPORT_RECORDS, "atem-signer-report-records-v1");
        assert_eq!(SIGNER_REPORT_DRAFTS, "atem-signer-report-drafts-v1");
        assert_eq!(SIGNER_REPORT_PROCESSES, "atem-signer-report-processes-v1");
        // Every other body is still v1.
        for label in LABELS {
            if label != SignLabel::SignerReport {
                assert_eq!(label.body_version(), 1, "{label:?}");
            }
        }
    }

    /// A native manager's Station binding proof (delegated host-work III.5
    /// (b)): its own body type and label, distinct from every report,
    /// route, channel, control and membership label
    /// (`every_domain_string_is_distinct`).
    #[test]
    fn the_station_binding_has_its_own_label() {
        assert_eq!(
            SignLabel::of_body_type("atem-station-binding"),
            Some(SignLabel::StationBinding)
        );
        assert_eq!(
            SignLabel::StationBinding.as_str(),
            "atem-station-binding-v1"
        );
        // Neither the label nor a near spelling is another body's type.
        assert_eq!(SignLabel::of_body_type("atem-station-binding-v1"), None);
        assert_eq!(SignLabel::of_body_type("atem-station-binding-2"), None);
    }

    /// Account Credentials' four statements (e2e-encryption.md
    /// "Credentials formats (build step 5)", #236 review M4): signing
    /// inputs over fields, no body type of their own, and their five other
    /// domain strings, never signing inputs.
    #[test]
    fn the_credential_statements_have_their_own_labels() {
        let labels = [
            (SignLabel::CredRow, "atem-cred-row-v1"),
            (SignLabel::CredManifest, "atem-cred-manifest-v1"),
            (SignLabel::ScopeDirectory, "atem-scope-directory-v1"),
            (SignLabel::CredGrant, "atem-cred-grant-v1"),
        ];
        for (label, text) in labels {
            assert_eq!(label.as_str(), text);
            // No JSON body carries them.
            assert_eq!(SignLabel::of_body_type(text), None);
            assert_eq!(SignLabel::of_body_type(text.trim_end_matches("-v1")), None);
        }
        assert_eq!(CRED_VALUE, "atem-cred-v1");
        assert_eq!(CRED_NAME, "atem-cred-name-v1");
        assert_eq!(CRED_GRANT_INFO, "atem-cred-grant-info-v1");
        assert_eq!(IDX_NAME, "atem-idx-name-v1");
        assert_eq!(IDX_SCOPE, "atem-idx-scope-v1");
    }

    /// The host lock statement (designs/credentials.md "Unlock", "Lock by
    /// hand, and the off switch"): a signing input over fields with a label
    /// of its own, no JSON body.
    #[test]
    fn the_host_lock_statement_has_its_own_label() {
        assert_eq!(SignLabel::HostLock.as_str(), "atem-host-lock-v1");
        assert_eq!(SignLabel::of_body_type("atem-host-lock-v1"), None);
        assert_eq!(SignLabel::of_body_type("atem-host-lock"), None);
        assert_eq!(SignLabel::HostLock.body_version(), 1);
    }

    /// The owner's commands (session-v1 R9.19): a signing input over fields
    /// with a label of its own, no JSON body.
    #[test]
    fn the_command_statement_has_its_own_label() {
        assert_eq!(SignLabel::Command.as_str(), "atem-command-v1");
        assert_eq!(SignLabel::of_body_type("atem-command-v1"), None);
        assert_eq!(SignLabel::of_body_type("atem-command"), None);
    }

    /// Unlock custody's copy (e2e-encryption.md "Unlock custody (#234)"):
    /// its own body type, signing label and seal and key-check domains,
    /// and the Station's read label reserved (no signer yet: its challenge
    /// is Astation's), each distinct from every other domain string
    /// (`every_domain_string_is_distinct`).
    #[test]
    fn the_custody_object_has_its_own_labels() {
        assert_eq!(
            SignLabel::of_body_type("atem-custody"),
            Some(SignLabel::Custody)
        );
        assert_eq!(SignLabel::Custody.as_str(), "atem-custody-v1");
        assert_eq!(SignLabel::Custody.body_version(), 1);
        assert_eq!(SignLabel::of_body_type("atem-custody-v1"), None);
        assert_eq!(CUSTODY_SEAL, "atem-custody-seal-v1");
        assert_eq!(CUSTODY_KEY_CHECK, "atem-custody-key-check-v1");
        assert_eq!(ASTATION_CUSTODY_READ, "astation-custody-read-v1");
        // Reserved only: no body type and no signing label carries it.
        assert_eq!(SignLabel::of_body_type(ASTATION_CUSTODY_READ), None);
        assert!(LABELS.iter().all(|l| l.as_str() != ASTATION_CUSTODY_READ));
    }

    /// Astation's own labels the core reserves (an app's request for
    /// memory, skill and vault rows, designs/memory-and-vault-scopes.md; a
    /// custodian's report that a host was unlocked, designs/credentials.md
    /// "Unlock"): the strings exactly, no Atem label equal to either, no
    /// body type and no signing label, each distinct from every other
    /// domain string (`every_domain_string_is_distinct`).
    #[test]
    fn astations_own_labels_are_reserved() {
        assert_eq!(ASTATION_ROWS_REQUEST, "astation-rows-request-v1");
        assert_eq!(ASTATION_HOST_UNLOCKED, "astation-host-unlocked-v1");
        for reserved in [ASTATION_ROWS_REQUEST, ASTATION_HOST_UNLOCKED] {
            assert_eq!(SignLabel::of_body_type(reserved), None, "{reserved}");
            assert!(LABELS.iter().all(|l| l.as_str() != reserved), "{reserved}");
        }
    }

    /// Unlock custody's statements (e2e-encryption.md "Unlock custody
    /// (#234)": "A custodian's checks of an unlock request", "The grant
    /// back"; "Wire messages (build step 2a)"): the host's unlock request,
    /// unchanged since step 2a, and a custodian's v2 grant, each signed over
    /// fields with no body type, and the seal's `info` label, distinct from
    /// every other domain string (`every_domain_string_is_distinct`, which
    /// also keeps the retired v1 grant's and storage statements' labels from
    /// ever being reused).
    #[test]
    fn the_unlock_statements_have_their_own_labels() {
        assert_eq!(SignLabel::UnlockRequest.as_str(), "atem-unlock-request-v1");
        assert_eq!(SignLabel::UnlockGrantV2.as_str(), "atem-unlock-grant-v2");
        for label in [SignLabel::UnlockRequest, SignLabel::UnlockGrantV2] {
            // No JSON body carries them.
            assert_eq!(SignLabel::of_body_type(label.as_str()), None);
            assert_eq!(
                SignLabel::of_body_type(label.as_str().trim_end_matches("-v1")),
                None
            );
        }
        assert_eq!(UNLOCK_INFO, "atem-unlock-info-v1");
        // A request's signing input is its statement: the label, then the
        // fields.
        let input = SigningInput::fields(SignLabel::UnlockRequest, &[b"acct", b"dev"]);
        assert_eq!(
            crate::encoding::dec(input.as_bytes()).unwrap(),
            [&b"atem-unlock-request-v1"[..], b"acct", b"dev"]
        );
    }

    /// K rotation v2's statements (e2e-encryption.md "K rotation v2
    /// (#234)"): a manager's state and grant, signed over fields with no
    /// body type, the grant's seal `info` and the migration report's two
    /// domains, distinct from every other domain string
    /// (`every_domain_string_is_distinct`, which also keeps v1's retired
    /// labels from ever being reused).
    #[test]
    fn the_key_statements_have_their_own_labels() {
        assert_eq!(SignLabel::AccountStateV2.as_str(), "atem-account-state-v2");
        assert_eq!(SignLabel::GrantV2.as_str(), "atem-grant-v2");
        for label in [SignLabel::AccountStateV2, SignLabel::GrantV2] {
            assert_eq!(SignLabel::of_body_type(label.as_str()), None);
            assert_eq!(label.body_version(), 1);
        }
        assert_eq!(GRANT_INFO_V2, "atem-grant-info-v2");
        assert_eq!(MIGRATION_COMPLETE_V2, "atem-migration-complete-v2");
        assert_eq!(MIGRATION_PROOF, "atem-migration-proof-v1");
    }

    #[test]
    fn every_domain_string_is_distinct() {
        let signing = LABELS.map(SignLabel::as_str);
        let others = [
            MEMBERSHIP_HASH,
            BROWSER_GRANT_HASH,
            CH1_TH2,
            CH1_TH3,
            CH1_TH4,
            CH1_FINISH_KEY,
            CH1_AP_C2H,
            CH1_AP_H2C,
            CH1_FINISH_AAD,
            CH1_RECORD_AAD,
            PUSH_SEAL,
            ENVELOPE_SEAL,
            RESULT_SEAL,
            NATIVE_ENVELOPE_SEAL,
            ENC_KID,
            K_BACKUP,
            RECOVERY_KIT,
            RECOVERY_KIT_TAG,
            K_BACKUP_HASH,
            RECOVERY_SIGN,
            SAFETY_CODE,
            STATION_REPORT_ID,
            REFERENCE_MAILBOX_ID,
            REFERENCE_NATIVE_MAILBOX_ID,
            SIGNER_REPORT_RECORDS,
            SIGNER_REPORT_DRAFTS,
            SIGNER_REPORT_PROCESSES,
            CRED_VALUE,
            CRED_NAME,
            CRED_GRANT_INFO,
            IDX_NAME,
            IDX_SCOPE,
            CUSTODY_SEAL,
            CUSTODY_KEY_CHECK,
            ASTATION_CUSTODY_READ,
            ASTATION_ROWS_REQUEST,
            ASTATION_HOST_UNLOCKED,
            UNLOCK_INFO,
            GRANT_INFO_V2,
            MIGRATION_COMPLETE_V2,
            MIGRATION_PROOF,
            // The signer report's retired v1 label: never reused.
            "atem-signer-report-v1",
            // Labels nothing signs or seals under (e2e-encryption.md "Signed
            // statements"): never reused.
            "atem-unlock-grant-v1",
            "atem-storage-rotate-v1",
            "atem-storage-ack-v1",
            "atem-storage-confirm-v1",
            "atem-storage-abandon-v1",
            "atem-storage-key-info-v1",
            // The labels K rotation v2 retires (e2e-encryption.md "K
            // rotation v2 (#234)"): never reused.
            "atem-account-state-v1",
            "atem-grant-v1",
            "atem-grant-info-v1",
            "atem-migration-complete-v1",
        ];
        let mut all: Vec<&str> = signing.iter().chain(others.iter()).copied().collect();
        let n = all.len();
        all.sort_unstable();
        all.dedup();
        assert_eq!(all.len(), n);
    }
}
