//! One error type for every binding call. Each variant names the layer that
//! refused; `code` is the stable machine name (the crate's own codes, the
//! wire error codes of §R9.11 and r8), `detail` is for logs and humans and
//! may change.
use atem_client::channel::ChannelError;
use atem_client::connect::ConnectError;
use atem_client::membership::Invalid;
use atem_client::membership::publish::PublishError;
use atem_client::restore::RestoreError;
use atem_client::session::framing::FramingError;

use crate::types::NextStep;

#[derive(Debug, Clone, PartialEq, Eq)]
#[cfg_attr(feature = "uniffi", derive(uniffi::Error))]
pub enum AtemError {
    /// Input that isn't what it must be: not strict JSON, a bad key or
    /// signature, an unknown type (`atem_client::Error::code`: `malformed`,
    /// `bad_signature`, `high_s`, `wrong_alg`, `kit_tag_mismatch`, …).
    /// `check_resigned_copy`'s refusals too: `malformed`, `not_a_stop`,
    /// `original_invalid`, `copy_invalid`, `same_record_id`,
    /// `intent_mismatch`, `feed_mismatch` (`detail`: what the refusal
    /// names); `resigned_copy_codes()` lists them. And
    /// `verify_removed_host_route`'s, the route proof's ten in its order:
    /// `malformed`, `frozen`, `wrong_account`, `unknown_host`,
    /// `bad_signature`, `stale_log`, `fork`, `nonce_mismatch`,
    /// `room_mismatch`, `atem_id_mismatch`.
    Invalid { code: String, detail: String },
    /// A membership entry or chain the verifier refuses
    /// (`membership_invalid` details: `bad_signature`, `gap`,
    /// `signer_not_manager`, …); `index` is the entry's position in what
    /// was passed, when known.
    Membership {
        code: String,
        detail: String,
        index: Option<u64>,
    },
    /// The channel failed (`handshake_failed`, `stale_target`,
    /// `account_frozen`, `busy`, `record_rejected`, `limit`, `closed`,
    /// `signing_failed`, `unknown_host`, …). Close the transport.
    Channel { code: String, detail: String },
    /// The host refused the hello (its encrypted first record): the session
    /// error's `code`/`detail`, its JSON, and what to do next. A host paired
    /// during the account's recovery refuses `busy` naming the recovery:
    /// `next` is `NextStep::HostWaitsForRecovery{entry_hash, effective_at}`
    /// (#234 item 2), when it becomes usable on its clock; a host whose
    /// list is held at an unknown action refuses `busy` with
    /// `unknown_action`: `next` is `NextStep::HostNeedsUpdate{seq, action}`
    /// (`refused_next_step` reads an `error_json` the same way).
    Refused {
        code: String,
        detail: Option<String>,
        error_json: String,
        next: NextStep,
    },
    /// A welcome that contradicts what the client verified; `check` names
    /// it (`revision`, `re`, `channel_id`, `principal`, `account_id`,
    /// `host`, `head`). The channel was dropped.
    BadWelcome { check: String },
    /// A request this attachment can't make now (`unknown session`,
    /// `no lease`, `too many requests in flight`, `not attached`, …).
    Request { detail: String },
    /// The restore stopped (`kit_tag_mismatch`, `genesis_mismatch`,
    /// `membership_invalid`, `no_host_reachable`, `log_behind_host`,
    /// `kit_not_current`, `no_backup`, `backup_hash_mismatch`,
    /// `backup_invalid`).
    Restore { code: String, detail: String },
    /// An append can't start or continue (`outstanding`, `not_on_head`,
    /// `nothing_prepared`, `sign`).
    Publish { code: String, detail: String },
    /// A push hint or seen refused (`malformed`, `binding`,
    /// `bad_signature`, `invalid_times`, `skew`, `stale`, `bad_sealed`,
    /// `duplicate`).
    Push { code: String, detail: String },
    /// A durable log snapshot (`MembershipLog::stored_json`) refused at
    /// load (`too_large`, `malformed`, `account_mismatch`,
    /// `genesis_mismatch`, `stored_invalid`). Nothing was restored: keep
    /// the adapter halted, never fall back to an unverified state.
    Stored { code: String, detail: String },
    /// The object was used out of order (a step already taken, a state it
    /// isn't in).
    State { detail: String },
    /// A member's verifier report, its challenge or its build refused
    /// (`atem_client::member_report`; Astation #101): the verifier's codes
    /// in their order (`malformed`, `frozen`, `wrong_account`,
    /// `unknown_signer`, `signer_expired`, `bad_signature`, `stale_log`,
    /// `fork`, `signer_mismatch`, `slot_mismatch`, `challenge_mismatch`,
    /// `expired`), and the reporter's `origin_mismatch` (a challenge for
    /// another Station) and `signing_failed` (the provider declined or
    /// failed). A manager's signer report (Astation #114 item 4) adds
    /// `not_a_manager`, `recovery_mismatch`, `records_mismatch` and (v2,
    /// its process roster) `processes_mismatch` in its own order. A
    /// manager's Station binding proof (delegated host-work III.5 (b))
    /// uses `malformed`, `frozen`, `wrong_account`, `unknown_signer`,
    /// `not_a_manager`, `bad_signature`, `stale_log`, `fork`,
    /// `challenge_mismatch` and `expired` in its verifier's order,
    /// and its builder adds `origin_mismatch`, `signer_mismatch` and
    /// `binding_mismatch` (an `issuer`, `subject` or `auth_time` other than
    /// the app was told). A new variant: an app that switches over
    /// `AtemError` exhaustively needs a source change.
    Report { code: String, detail: String },
    /// An account Credentials statement, value, grant, floor or read
    /// refused (`atem_client::credentials`; e2e-encryption.md "Credentials
    /// formats (build step 5)"): `code` its class, in the reader's order
    /// (`malformed`, `signer_unknown`, `signer_not_manager`,
    /// `signer_not_p256`, `bad_signature`, `mismatch`), a read's
    /// `no_grant` and `not_listed`, and a manager's `signer_mismatch`,
    /// `counter_refused`, `too_large` and `signing_failed`; `detail` the
    /// reason, in the vectors' words. `cred_refusal_exit(code)` is `atem
    /// cred get`'s exit code for it. A new variant: an app that switches
    /// over `AtemError` exhaustively needs a source change.
    Credential { code: String, detail: String },
    /// Unlock custody (#234) refused (`atem_client::custody`;
    /// e2e-encryption.md "Unlock custody (#234)"): `code` the core's stable
    /// code, `detail` the reason in the vectors' words. A custodian's read
    /// of a copy and the bridge (`malformed`, `binding`, `list_behind`,
    /// `host_not_current`, `host_trust_gen_not_current`, `bad_signature`,
    /// `head_mismatch`, `not_for_this_device`, `not_a_custodian`,
    /// `not_for_this_key`, `bad_sealed`, `created_in_future`, `stale`,
    /// `conflict`, `open_failed`, `key_check_mismatch`, and `unavailable`:
    /// the key store failed, nothing decided); a custodian's checks of an
    /// unlock request and its grant's builder (`not_a_custodian`,
    /// `bad_request`, `no_custody`, `storage_kid_not_current`, `time`,
    /// `copy_too_old`), each with `denied`, the `unlock_answer` denial to
    /// send as it is (its `held` for `storage_kid_not_current`); the host's
    /// check of a grant (`malformed`, `signer_unknown`, `signer_not_p256`,
    /// `signer_not_custodian`, `bad_signature`, `mismatch`, `open_failed`);
    /// a machine proof's (`host_not_current`, `no_machine`, `other_kind`,
    /// `bad_signature`, `other_fingerprint`); and a grant's signing (`cancelled`: the owner declined, answer
    /// nothing; `signing_failed`: the provider failed otherwise;
    /// `confirmations`: not the owner's confirmations the verdict asks;
    /// `bad_signature`). A new variant: an app that switches over
    /// `AtemError` exhaustively needs a source change.
    Custody {
        code: String,
        detail: String,
        denied: Option<crate::custody::UnlockDenied>,
    },
    /// K rotation v2 refused (`atem_client::account_key`; e2e-encryption.md
    /// "K rotation v2 (#234)"): `code` the host's judgement's, in its order
    /// (`malformed`, `signer_unknown`, `signer_not_p256`,
    /// `signer_not_manager`, `bad_signature`, `mismatch`, `kid_not_listed`,
    /// `not_current_kid`, `locked`, `open_failed`, `key_conflict`), which a
    /// manager's builder refuses with too, and its signer's
    /// `signing_failed` (the provider declined or failed); `detail` the
    /// reason. A new variant: an app that switches over `AtemError`
    /// exhaustively needs a source change.
    Keys { code: String, detail: String },
    /// A field sealed under the account key doesn't seal or open
    /// (`field_seal`, `rows`): `code` the core's (`malformed`,
    /// `unavailable_kid`, `invalid`, `too_short`, `auth_failed`; a seal's
    /// `bad_kid`, `seal_failed`; `project_repos_open`'s `too_long`; a
    /// malformed row's `bad_row`), `bad_key` for a key that isn't 32 bytes,
    /// or a reseal's `key_conflict` (one kid with two keys). A new variant:
    /// an exhaustive switch needs a source change.
    Field { code: String, detail: String },
    /// A project's repos document refused (`project_repos`): `code` the
    /// step's (`digest_mismatch`, `malformed`, `unsupported_version`,
    /// `wrong_project`), `detail` the reason in the vectors' words. A new
    /// variant: an exhaustive switch needs a source change.
    Repos { code: String, detail: String },
}

impl AtemError {
    /// The stable code of any variant.
    pub fn code(&self) -> String {
        match self {
            AtemError::Invalid { code, .. }
            | AtemError::Membership { code, .. }
            | AtemError::Channel { code, .. }
            | AtemError::Refused { code, .. }
            | AtemError::Restore { code, .. }
            | AtemError::Publish { code, .. }
            | AtemError::Push { code, .. }
            | AtemError::Stored { code, .. }
            | AtemError::Report { code, .. }
            | AtemError::Credential { code, .. }
            | AtemError::Custody { code, .. }
            | AtemError::Keys { code, .. }
            | AtemError::Field { code, .. }
            | AtemError::Repos { code, .. } => code.clone(),
            AtemError::BadWelcome { .. } => "bad_welcome".into(),
            AtemError::Request { .. } => "request".into(),
            AtemError::State { .. } => "state".into(),
        }
    }

    pub(crate) fn state(detail: &str) -> Self {
        AtemError::State {
            detail: detail.into(),
        }
    }

    pub(crate) fn request(detail: &str) -> Self {
        AtemError::Request {
            detail: detail.into(),
        }
    }

    pub(crate) fn malformed(detail: &str) -> Self {
        AtemError::Invalid {
            code: "malformed".into(),
            detail: detail.into(),
        }
    }

    pub(crate) fn stored(code: &str, detail: impl Into<String>) -> Self {
        AtemError::Stored {
            code: code.into(),
            detail: detail.into(),
        }
    }

    pub(crate) fn membership(reason: &Invalid, index: Option<usize>) -> Self {
        AtemError::Membership {
            code: "membership_invalid".into(),
            detail: reason.code().into(),
            index: index.map(|i| i as u64),
        }
    }
}

impl std::fmt::Display for AtemError {
    fn fmt(&self, f: &mut std::fmt::Formatter<'_>) -> std::fmt::Result {
        match self {
            AtemError::Invalid { code, detail }
            | AtemError::Channel { code, detail }
            | AtemError::Restore { code, detail }
            | AtemError::Publish { code, detail }
            | AtemError::Push { code, detail }
            | AtemError::Stored { code, detail }
            | AtemError::Report { code, detail }
            | AtemError::Credential { code, detail }
            | AtemError::Custody { code, detail, .. }
            | AtemError::Keys { code, detail }
            | AtemError::Field { code, detail }
            | AtemError::Repos { code, detail } => write!(f, "{code}: {detail}"),
            AtemError::Membership { detail, index, .. } => match index {
                Some(i) => write!(f, "membership_invalid at {i}: {detail}"),
                None => write!(f, "membership_invalid: {detail}"),
            },
            AtemError::Refused { code, detail, .. } => {
                write!(f, "refused: {code} {}", detail.as_deref().unwrap_or(""))
            }
            AtemError::BadWelcome { check } => write!(f, "bad welcome: {check}"),
            AtemError::Request { detail } => write!(f, "request: {detail}"),
            AtemError::State { detail } => write!(f, "state: {detail}"),
        }
    }
}

impl std::error::Error for AtemError {}

impl From<atem_client::Error> for AtemError {
    fn from(e: atem_client::Error) -> Self {
        AtemError::Invalid {
            code: e.code().into(),
            detail: e.to_string(),
        }
    }
}

impl From<ChannelError> for AtemError {
    fn from(e: ChannelError) -> Self {
        AtemError::Channel {
            code: e.code().into(),
            detail: e.to_string(),
        }
    }
}

impl From<ConnectError> for AtemError {
    fn from(e: ConnectError) -> Self {
        match e {
            ConnectError::Channel(c) => c.into(),
            ConnectError::Carry(c) => AtemError::Channel {
                code: "cannot_carry".into(),
                detail: format!("{c:?}"),
            },
            ConnectError::Refused { error, next } => AtemError::Refused {
                code: error.code.clone(),
                detail: error.detail.clone(),
                error_json: error.to_json().to_string(),
                next: NextStep::from(&next),
            },
            ConnectError::BadWelcome(check) => AtemError::BadWelcome {
                check: check.into(),
            },
            ConnectError::Malformed(what) => AtemError::malformed(what),
            ConnectError::Request(what) => AtemError::request(what),
        }
    }
}

impl From<RestoreError> for AtemError {
    fn from(e: RestoreError) -> Self {
        let detail = match &e {
            RestoreError::ChainInvalid { index, reason } => {
                format!("entry {index}: {}", reason.code())
            }
            RestoreError::Withheld { hosts } => format!("waiting for a host: {}", hosts.join(", ")),
            other => other.code().to_string(),
        };
        AtemError::Restore {
            code: e.code().into(),
            detail,
        }
    }
}

impl From<PublishError> for AtemError {
    fn from(e: PublishError) -> Self {
        let (code, detail) = match e {
            PublishError::Outstanding => ("outstanding", "one append in flight per device".into()),
            PublishError::NotOnHead => {
                ("not_on_head", "the body doesn't chain from the head".into())
            }
            PublishError::NothingPrepared => ("nothing_prepared", "nothing is prepared".into()),
            PublishError::Sign(reason) => ("sign", reason.code().to_string()),
        };
        AtemError::Publish {
            code: code.into(),
            detail,
        }
    }
}

impl From<atem_client::push::Refusal> for AtemError {
    fn from(r: atem_client::push::Refusal) -> Self {
        AtemError::Push {
            code: r.code().into(),
            detail: format!("{r:?}"),
        }
    }
}

impl From<atem_client::control::ControlError> for AtemError {
    /// A record its parse refuses (delegated host-work I.5.3):
    /// `Invalid{code}` with the signed-object layer's code, or
    /// `wrong_type`, `unknown_field`, `malformed`, `field_not_allowed`;
    /// `detail` names the field.
    fn from(e: atem_client::control::ControlError) -> Self {
        AtemError::Invalid {
            code: e.code().into(),
            detail: e.to_string(),
        }
    }
}

impl From<atem_client::control::RelayError> for AtemError {
    /// A Station call a strict reader or builder refuses (I.5.8):
    /// `Invalid{code}`, `too_large`, `not_strict`, `wrong_message`,
    /// `unknown_field` or `malformed` (`detail` names the field).
    fn from(e: atem_client::control::RelayError) -> Self {
        AtemError::Invalid {
            code: e.code().into(),
            detail: e.to_string(),
        }
    }
}

impl From<atem_client::control::AckRefusal> for AtemError {
    /// An ack the Station's ledger refuses whole, nothing of it counted:
    /// `Invalid{code}`, `incomplete_link`, `malformed`, `not_the_link`,
    /// `other_account`, `other_station` or `not_the_record`.
    fn from(e: atem_client::control::AckRefusal) -> Self {
        AtemError::Invalid {
            code: e.code().into(),
            detail: e.to_string(),
        }
    }
}

impl From<atem_client::control::LearnRefusal> for AtemError {
    /// A learned revocation time the Station's ledger refuses:
    /// `Invalid{code}`, `unknown_revocation` or `malformed`.
    fn from(e: atem_client::control::LearnRefusal) -> Self {
        AtemError::Invalid {
            code: e.code().into(),
            detail: e.to_string(),
        }
    }
}

impl From<atem_client::control::RecordRefusal> for AtemError {
    /// A record the Station's ledger refuses: `Invalid{code}`,
    /// `other_account`, `other_station`, `record_id_reused` or
    /// `malformed`.
    fn from(e: atem_client::control::RecordRefusal) -> Self {
        AtemError::Invalid {
            code: e.code().into(),
            detail: e.to_string(),
        }
    }
}

impl From<atem_client::control::CopyRefusal> for AtemError {
    /// A copy that doesn't discharge its original (`check_resigned_copy`):
    /// `Invalid{code}`, `malformed`, `not_a_stop`, `original_invalid`,
    /// `copy_invalid`, `same_record_id`, `intent_mismatch` or
    /// `feed_mismatch`, `detail` exactly what the refusal names (the first
    /// field of the intent that differs, the copy's verdict, the part that
    /// doesn't read), else empty.
    fn from(e: atem_client::control::CopyRefusal) -> Self {
        AtemError::Invalid {
            code: e.code().into(),
            detail: e.detail().unwrap_or_default().into(),
        }
    }
}

/// What the framing refuses to render (a line of Atem's that isn't one
/// line, a snapshot that doesn't match its digest, a prompt that doesn't
/// read back) is input that isn't what it must be: `Invalid` `malformed`.
impl From<FramingError> for AtemError {
    fn from(e: FramingError) -> Self {
        AtemError::malformed(&e.to_string())
    }
}

impl From<atem_client::member_report::ReportRefusal> for AtemError {
    /// A report, challenge or build refused: `Report{code}`, `detail` the
    /// refusal as text (a `malformed` names the part).
    fn from(r: atem_client::member_report::ReportRefusal) -> Self {
        AtemError::Report {
            code: r.code().into(),
            detail: r.to_string(),
        }
    }
}

impl From<Invalid> for AtemError {
    fn from(reason: Invalid) -> Self {
        AtemError::membership(&reason, None)
    }
}

pub type Result<T> = std::result::Result<T, AtemError>;
